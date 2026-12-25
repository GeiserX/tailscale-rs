//! Host tests of the install cutover: one per transition of the running `PeerTracker` (a map, a
//! replay, the timer, control's clock, the authority, a reset, disco, a republish), one per
//! behaviour change from the pre-cutover tracker, the three Go ports, the disco cases, the in-place
//! path's host gates, the merge of held maps and the order of what the runner publishes, all through the running `PeerTracker`
//! actor. A test drives it with `Install` / `Reset` exactly as the control runner does (the
//! differential test's `Branch` driver) and reads what an outside observer sees: the `PeerState`s
//! published on the bus, the peer watch, the netmap cache on disk, the parked queries and the
//! installed rows (`Obs`).
//!
//! Through the runner's own code: every replay goes through `replay_netmap_cache`
//! (`control_runner::test_support::replay`), and a logout through the driver's copy of
//! `ControlRunner::enter_epoch` (epoch cell, then `Reset`). The `Status` handler's `Install`
//! construction needs a live control client, so `Branch::map` builds it the same way from the same
//! projection.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use kameo::{
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use ts_control::{ControlTimeSample, Epoch, FoldedMap, SessionOpen, StateUpdate};
use ts_transport::PeerId;

use super::{
    Branch,
    script::{
        Harness, Lock, Obs, P, Patch, Step, after, changed, clocked, dns_only, online_change,
        other_trusted, patched, resolve, scripts, self_json, trusted, whole,
    },
};
use crate::{
    control_runner::{map_messages, test_support},
    peer_tracker::{ControlTimeChanged, Install, LegacyBits, PeerState, PeerTracker, Reset},
};

/// What a test reads off the tracker besides the bus: whether it has an expiry timer armed (and
/// whether that task has run to its end), the self node, the installed rows' tags and the profiles.
struct Probe;

#[derive(Debug, kameo::Reply)]
struct Probed {
    timer: Option<bool>,
    self_id: Option<i64>,
    peers: Vec<(i64, Vec<String>, i64)>,
    profiles: Vec<(i64, String)>,
    /// Where the profile table's first entry lives: the same while the table is not rebuilt.
    table: usize,
    /// How many peers the host holds disco state for.
    overlay: usize,
    /// How many whole peer sets the backend has judged: an in-place install judges none.
    whole_sets: usize,
}

impl Message<Probe> for PeerTracker {
    type Reply = Probed;

    async fn handle(&mut self, _: Probe, _: &mut Context<Self, Self::Reply>) -> Probed {
        let mut peers = self
            .node
            .peers()
            .peers()
            .values()
            .map(|n| (n.id, n.tags.clone(), n.user_id))
            .collect::<Vec<_>>();
        peers.sort();
        let mut profiles = self
            .user_profiles
            .values()
            .map(|p| (p.id, p.login_name.clone()))
            .collect::<Vec<_>>();
        profiles.sort();
        Probed {
            timer: self.expiry_timer.as_ref().map(|t| t.is_finished()),
            overlay: self.endpoint_disco.len(),
            whole_sets: self.node.verdicts().sets,
            self_id: self.self_node.as_ref().map(|n| n.id),
            peers,
            profiles,
            table: self
                .user_profiles
                .values()
                .next()
                .map_or(0, |p| std::ptr::from_ref(p) as usize),
        }
    }
}

/// A harness with the branch's driver and one-call steps.
struct Rig(Harness, Option<crate::peer_tracker::test_clock::Guard>);

impl Rig {
    async fn new(name: &str) -> Self {
        Self(Harness::new(&format!("host-{name}")).await, None)
    }

    /// Run one step and observe what it did.
    async fn step(&mut self, step: Step) -> Obs {
        self.0.step::<Branch>(&step).await;
        self.0.observe().await
    }

    async fn map(&mut self, open: SessionOpen, frame: String, ack: bool) -> Obs {
        self.step(Step::Map { open, frame, ack }).await
    }

    async fn fresh(&mut self, frame: String) -> Obs {
        self.map(SessionOpen::Fresh, frame, true).await
    }

    async fn cont(&mut self, frame: String) -> Obs {
        self.map(SessionOpen::Continuing, frame, true).await
    }

    async fn probe(&self) -> Probed {
        self.0.settle().await;
        self.0
            .tracker
            .ask(Probe)
            .await
            .expect("the tracker is alive")
    }

    /// Run the named script of the differential test and keep every step's observation.
    async fn script(name: &str) -> (Self, Vec<Obs>) {
        let script = scripts()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no script {name}"));
        let clock = clocked(&script);
        let mut rig = Self::new(name).await;
        rig.1 = clock;
        let mut all = Vec::new();
        for (_, step) in &script.steps {
            all.push(rig.step(step.clone()).await);
        }
        (rig, all)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0.cache_dir).ok();
    }
}

fn up(o: &Obs) -> Vec<String> {
    o.states.iter().flat_map(|s| s.up.clone()).collect()
}

fn del(o: &Obs) -> Vec<String> {
    o.states.iter().flat_map(|s| s.del.clone()).collect()
}

/// What the two parked queries answer when the installed peers are `ids`: the lookup of 192.0.2.12
/// (peer 2's address) and the `WhoIs` of the same address.
fn replies(ids: &[i64]) -> Vec<(String, String)> {
    let hit = ids.contains(&2);
    vec![
        (
            "by-ip".into(),
            if hit {
                "answered, found=Some((2, \"node2\"))".into()
            } else {
                "answered, found=None".into()
            },
        ),
        (
            "whois".into(),
            if hit {
                "answered, Some((2, None))".into()
            } else {
                "answered, None".into()
            },
        ),
    ]
}

/// The installed row of control peer `id`, as the observation's token.
fn row(o: &Obs, id: i64) -> &str {
    o.installed
        .iter()
        .find(|r| r.starts_with(&format!("{id}:")))
        .unwrap_or_else(|| panic!("control peer {id} is not installed: {:?}", o.installed))
}

// ---- behaviour changes from the pre-cutover tracker -----------------------------------------------------------------------------------

/// A tick under a lock: `local.go:2255-2270` (`handleNetmapExpiry`), `node_backend.go:646` (`SetNetMap` installs the
/// filtered peers), `tailnet-lock.go:207-213` (an expired key fails the lock). Under a lock B (the
/// rotation successor of A, expiring) is installed and A, its predecessor, is filtered. When B's key
/// expires the pass re-judges the installed rows only: B leaves (its broken key fails the lock), A
/// is not brought back, and the cache holds the installed set (none). A timer fire changes nothing
/// more. The next `Install` judges control's rows again and admits A.
#[tokio::test]
async fn a_tick_under_a_lock_keeps_the_filtered_predecessor_out_until_the_next_install() {
    let (_rig, o) =
        Rig::script("a_tick_under_a_lock_does_not_bring_the_filtered_predecessor_back").await;
    // The map: only B is installed, A is filtered; the cache holds the installed set.
    assert_eq!(up(&o[1]), ["3"]);
    assert_eq!(o[1].cache, "peers=[3] dns=None");
    // B's expiry under the lock: B is deleted, A does not come back, the cache follows.
    assert_eq!(up(&o[2]), Vec::<String>::new());
    assert_eq!(del(&o[2]), ["3"]);
    assert!(o[2].installed.is_empty());
    assert_eq!(o[2].cache, "no peers dns=None");
    assert!(o[2].watched.is_empty() && o[2].watch_changed);
    // The timer: nothing.
    assert!(o[3].states.is_empty() && o[3].installed.is_empty());
    // The next map admits A.
    assert_eq!(up(&o[4]), ["2"]);
    assert!(row(&o[4], 2).contains(",x=0,"));
    assert_eq!(o[4].cache, "peers=[2] dns=Some([\"dns5.example.ts.net\"])");
}

/// A backward clock step: `expiry.go:64-75` (`onControlTime` only stores the offset), `expiry.go:100-109` and `local.go:2268-2270` (the
/// timer re-judges the installed netmap). After an unlocked expiry, control's clock stepping back
/// does not restore the peer: it stays expired, through the step and a timer fire, until the next
/// `Install` judges control's row again.
#[tokio::test]
async fn a_backward_clock_step_leaves_an_expired_peer_expired_until_the_next_install() {
    let (_rig, o) = Rig::script("a_backward_clock_step_does_not_restore_an_expired_peer").await;
    assert!(
        row(&o[1], 2).contains(",x=1,"),
        "A expired: {:?}",
        o[1].installed
    );
    assert_eq!(up(&o[1]), ["2"]);
    for step in [2, 3] {
        assert!(
            row(&o[step], 2).contains(",x=1,"),
            "step {step}: A stays expired"
        );
        // The step back publishes one snapshot with no change, for the dataplane to judge its
        // refused claims again; the timer publishes nothing.
        assert_eq!(o[step].states.len(), 3 - step, "step {step}");
        assert!(up(&o[step]).is_empty() && del(&o[step]).is_empty());
        assert_eq!(o[step].watched, ["node2!", "node3"]);
    }
    assert_eq!(up(&o[4]), ["2"]);
    assert!(
        row(&o[4], 2).contains(",x=0,"),
        "the next map judges A again"
    );
    assert_eq!(o[4].watched, ["node2", "node3"]);
}

/// A backward clock step amid patches (`expiry.go:64-75`: the step only stores the offset). A, expired
/// by control's clock running two hours ahead, stays flagged and nothing is published when the clock
/// steps back (step 12); B's next patch is the first install to judge the rows at the restored
/// clock, so it restores A and applies B's change in one publication (step 13).
#[tokio::test]
async fn a_patch_after_a_backward_step_restores_the_expired_peer_in_its_own_publication() {
    let (_rig, o) = Rig::script("patches_after_a_clock_a_timer_and_an_authority_pass").await;
    assert!(
        row(&o[12], 2).contains(",x=1,"),
        "A stays flagged: {:?}",
        o[12].installed
    );
    assert_eq!(
        o[12].states.len(),
        1,
        "the step back publishes one empty snapshot"
    );
    assert!(up(&o[12]).is_empty() && del(&o[12]).is_empty());
    assert_eq!(o[12].watched, ["node2!", "node3"]);
    assert_eq!(o[13].states.len(), 1, "one publication carries both");
    assert_eq!(up(&o[13]), ["2", "3"]);
    assert!(del(&o[13]).is_empty());
    assert!(
        row(&o[13], 2).contains(",x=0,"),
        "A is restored: {:?}",
        o[13].installed
    );
    assert!(row(&o[13], 3).contains(",on=1,"), "B's patch applied");
    assert_eq!(o[13].watched, ["node2", "node3"]);
}

/// A logout: `local.go:8836,8864` (`resetForProfileChangeLocked` -> `setNetMapLocked(nil)`). A logout
/// publishes every installed peer as a deletion and empties the watch, and does not rewrite the
/// cache; a lock turned on afterwards installs nothing of the old map, the timer after it does
/// nothing, and a republish carries no peer.
#[tokio::test]
async fn a_logout_deletes_every_installed_peer_and_nothing_of_the_old_map_comes_back() {
    let (_rig, o) = Rig::script("a_logout_deletes_every_installed_peer").await;
    assert_eq!(up(&o[0]), ["2", "3"]);
    assert_eq!(up(&o[1]), Vec::<String>::new());
    assert_eq!(del(&o[1]), ["2", "3"]);
    assert!(o[1].installed.is_empty() && o[1].watched.is_empty() && o[1].watch_changed);
    assert_eq!(
        o[1].cache, "peers=[2, 3] dns=None",
        "the reset map is not written to the cache"
    );
    // The lock turning on after the logout, and the timer: nothing is installed or published.
    for step in [2, 3] {
        assert!(o[step].states.is_empty() && o[step].installed.is_empty());
        assert!(!o[step].watch_changed);
    }
    // A republish: the empty set, no deltas.
    assert_eq!(o[4].states.len(), 1);
    assert!(up(&o[4]).is_empty() && del(&o[4]).is_empty() && o[4].states[0].rows.is_empty());
    // The new session's first map is judged under the lock afresh (C is unsigned: kept out).
    assert!(o[5].installed.is_empty());
    // The cache: the logout leaves it; the runner's removal of the cached peers when the lock turns
    // on is the last write, and nothing re-writes it from the empty tracker until the new map.
    for step in [2, 3, 4] {
        assert_eq!(o[step].cache, "absent", "step {step}");
    }
    assert_eq!(o[5].cache, "no peers dns=None");
}

// ---- Map: an accepted map ---------------------------------------------------------------------

/// Map: the first map answers the queries parked before it, updates the watch, publishes the
/// peers it installed, and acknowledges to the cache with the installed set.
#[tokio::test]
async fn map_a_first_map_releases_the_queries_and_the_watch_publishes_the_peers_and_acks() {
    let mut rig = Rig::new("map-first").await;
    let parked = rig.step(Step::Query).await;
    assert!(parked.queries.iter().all(|(_, s)| s == "pending"));
    assert!(!parked.watch_changed);

    let o = rig.fresh(whole(&[P::new(2, 2), P::new(3, 3)])).await;
    assert_eq!(
        o.queries,
        replies(&[2, 3]),
        "the parked queries are answered with the installed peers"
    );
    assert_eq!(up(&o), ["2", "3"]);
    assert!(del(&o).is_empty());
    assert!(o.watch_changed);
    assert_eq!(o.watched, ["node2", "node3"]);
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
}

/// Map: under a lock the cache acknowledgement carries the installed set, not the offered one.
#[tokio::test]
async fn map_a_locked_map_publishes_and_acknowledges_the_installed_set() {
    let mut rig = Rig::new("map-locked").await;
    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig
        .fresh(whole(&[
            P::new(2, 2).signed(&trusted()),
            P::new(3, 3), // unsigned: kept out
        ]))
        .await;
    assert_eq!(up(&o), ["2"]);
    assert_eq!(o.watched, ["node2"]);
    assert_eq!(o.cache, "peers=[2] dns=None");
}

/// Map: a quiet continuing map (nothing changed, no self restated) updates the watch and
/// acknowledges the cache, and publishes no `PeerState`.
#[tokio::test]
async fn map_a_quiet_continuing_map_updates_the_watch_and_publishes_nothing() {
    let mut rig = Rig::new("map-quiet").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    for (frame, what) in [
        (changed(&[P::new(2, 2)]), "A restated unchanged"),
        ("{}".to_string(), "nothing at all"),
    ] {
        let o = rig.cont(frame).await;
        assert!(o.states.is_empty(), "{what}: no PeerState");
        assert!(o.watch_changed, "{what}: the watch is refreshed");
        assert_eq!(o.watched, ["node2"]);
        assert_eq!(o.cache, "peers=[2] dns=None", "{what}: acknowledged");
    }
}

/// Map: a map the runner did not acknowledge to the cache (no live acknowledgement) leaves the cache
/// as it was, while the peers it carries are installed and published.
#[tokio::test]
async fn map_a_map_without_an_acknowledgement_does_not_touch_the_cache() {
    let mut rig = Rig::new("map-noack").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    let o = rig
        .map(SessionOpen::Continuing, changed(&[P::new(3, 3)]), false)
        .await;
    assert_eq!(up(&o), ["3"]);
    assert_eq!(o.cache, "peers=[2] dns=None");
}

/// Map: a `Fresh` (or `Resumed`) open restates the self node, so the map is published even when no
/// peer changed: the snapshot carries the self node's attributes. A map that restates nothing is
/// not (the quiet test above).
#[tokio::test]
async fn map_a_fresh_open_restating_self_publishes_with_empty_deltas() {
    let mut rig = Rig::new("map-fresh-self").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    let o = rig.fresh(whole(&[P::new(2, 2)])).await;
    assert_eq!(o.states.len(), 1, "published once");
    assert!(up(&o).is_empty() && del(&o).is_empty());
    assert_eq!(o.peer_ids, ["2=same"]);

    let o = rig
        .map(
            SessionOpen::Resumed,
            format!(r#"{{"Node": {}}}"#, self_json()),
            true,
        )
        .await;
    assert_eq!(o.states.len(), 1, "a resumed open restating self publishes");
    assert!(up(&o).is_empty() && del(&o).is_empty());
}

/// Map: a self-only first map (control omits `Peers` when there are none) releases the parked queries
/// and the watch, and publishes the (empty) first state.
#[tokio::test]
async fn map_a_self_only_first_map_releases_the_parked_queries() {
    let (_rig, o) = Rig::script("pending_queries_are_released_by_a_self_only_first_map").await;
    assert!(o[0].queries.iter().all(|(_, s)| s == "pending"));
    assert_eq!(o[1].queries, replies(&[]));
    assert!(o[1].watch_changed && o[1].watched.is_empty());
    assert_eq!(o[1].states.len(), 1);
    assert_eq!(up(&o[2]), ["2"]);
}

/// Map, "clock sample of another epoch used": the map's clock is the sample of its own epoch. A
/// sample of the epoch before a logout, still in the cell, is not this map's: nothing expires.
#[tokio::test]
async fn map_an_install_ignores_a_clock_sample_of_another_epoch() {
    let mut rig = Rig::new("map-other-epoch").await;
    rig.step(Step::Logout).await; // the epoch moves on
    let stale = ControlTimeSample {
        epoch: Epoch::initial(),
        control: after(7200),
        local_at_receive: after(0),
    };
    rig.0.write_time(Some(stale)).await;
    let o = rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    assert!(
        row(&o, 2).contains(",x=0,"),
        "judged on the local clock: {:?}",
        o.installed
    );
    assert_eq!(o.watched, ["node2"]);
}

/// Map, "arm after ack": the timer is aimed before the cache acknowledgement, so a slow cache
/// (the removal of a withdrawn grant waits for the worker) does not delay the expiry. The first map
/// has no expiry; the second withdraws the cache grant and has A expiring in a second or two. The
/// acknowledgement blocks on the held I/O, the wall clock crosses A's expiry and the virtual clock
/// the timer's deadline; when the I/O is released the timer's fire is in the mailbox, and A is
/// flagged. Armed after the acknowledgement, the timer would only start then.
#[tokio::test]
async fn map_the_timer_is_armed_before_the_cache_acknowledgement() {
    tokio::time::pause();
    let base = chrono::DateTime::from_timestamp(1_800_000_000, 0).expect("a valid time");
    let clock = crate::peer_tracker::test_clock::install(base);
    let mut rig = Rig::new("map-arm-before-ack").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    assert_eq!(rig.probe().await.timer, None, "no expiry, no timer");

    let withdrawn = format!(
        r#"{{"Node": {}, "Peers": [{}]}}"#,
        self_json().replace(
            r#""CapMap": {"cache-network-maps": null}"#,
            r#""CapMap": {}"#
        ),
        P::new(2, 2).expiring(2).json()
    );
    // A receiver of the peer watch, taken before the I/O is held: reading it never asks the tracker.
    let mut watch = rig
        .0
        .tracker
        .ask(crate::peer_tracker::WatchNetmap)
        .await
        .expect("the tracker is alive");
    watch.mark_unchanged();
    let live = |nodes: &Vec<crate::status::StatusNode>| matches!(nodes.as_slice(), [n] if n.stable_id.0 == "node2" && !n.expired);
    let held = rig.0.writer.hold_io().await;
    let step = Step::Map {
        open: SessionOpen::Continuing,
        frame: withdrawn,
        ack: true,
    };
    let install = rig.0.step::<Branch>(&step);
    let release = async {
        // The barrier: with the cache I/O still held, wait until the peer watch (read without
        // asking the blocked tracker) has been republished by this map's install and shows A
        // installed and not expired, so the clock crosses A's expiry only after the tracker has
        // installed the map with A live.
        let mut spins = 0;
        while !watch.has_changed().expect("the tracker is alive") || !live(&watch.borrow()) {
            spins += 1;
            assert!(
                spins < 10_000,
                "A was never installed live: {:?}",
                watch.borrow()
            );
            tokio::task::yield_now().await;
        }
        // The clock (wall and virtual move together) crosses A's expiry and the timer's deadline.
        tokio::time::advance(Duration::from_secs(
            ts_control::EXPIRY_TIMER_SLACK_SECS as u64 + 5,
        ))
        .await;
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        drop(held);
    };
    tokio::join!(install, release);
    rig.0.settle().await;
    let db = rig.0.snapshot().await;
    drop(clock);
    tokio::time::resume();
    let rows = Harness::rows(&db);
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].contains(",x=1,"),
        "the timer armed before the acknowledgement flagged A: {rows:?}"
    );
}

// ---- Replay: cold-start replay -------------------------------------------------------------------

/// Replay: a replay with peers installs them, publishes them, releases the parked queries and the
/// watch; the first live map then adds to them keeping the `PeerId` of the replayed peer.
#[tokio::test]
async fn replay_a_replay_with_peers_installs_publishes_and_releases() {
    let (_rig, o) = Rig::script("replay_with_peers_then_the_first_live_map").await;
    assert_eq!(up(&o[1]), ["2"]);
    assert_eq!(o[1].queries, replies(&[2]));
    assert_eq!(o[1].watched, ["node2"]);
    assert_eq!(up(&o[2]), ["3"]);
    assert_eq!(o[2].peer_ids, ["2=same", "3=new"]);
}

/// Replay: a replay that carries no peers (metadata only: no `Peers` key; empty; or the peers withheld
/// by the lock check) publishes no `PeerState`, but releases the parked queries and the watch.
#[tokio::test]
async fn replay_a_replay_without_peers_releases_the_queries_and_publishes_nothing() {
    for name in [
        "replay_metadata_only_then_the_first_live_map",
        "replay_empty_peer_set_then_the_first_live_map",
        "replay_withheld_peers_then_the_first_live_map",
    ] {
        let (_rig, o) = Rig::script(name).await;
        assert!(o[1].states.is_empty(), "{name}: no PeerState");
        assert!(o[1].installed.is_empty());
        assert!(o[1].watch_changed, "{name}: the watch is released");
        assert_eq!(o[1].queries, replies(&[]), "{name}");
        assert_eq!(up(&o[2]), ["2"], "{name}: the first live map installs A");
    }
}

/// Go `TestLoadCachedNetMap` (`ipn/ipnlocal/local_test.go:555`, v1.106.0): a small netmap is written
/// to the cache (a self node granted `cache-network-maps`, one user profile, a peer and a tagged
/// peer), and a backend started over it holds it. Here the netmap is written as a live node writes
/// it and replayed by the runner's own `replay_netmap_cache`; the tracker must hold the self node,
/// the profile and both peers with their tags and users. (Go's `ControlKnobs` half has no host
/// analogue: the cache grant is the writer's, pinned by the netmap cache's own tests.)
#[tokio::test]
async fn go_load_cached_net_map_through_install() {
    let node_key = |b: u8| format!("nodekey:{}", format!("{b:02x}").repeat(32));
    let frame = format!(
        r#"{{"Node": {{"ID": 1, "StableID": "node1", "Name": "example.ts.net.", "User": 1,
                "Key": "{}", "Addresses": ["192.0.2.4/32"],
                "CapMap": {{"cache-network-maps": null}}}},
            "UserProfiles": [{{"ID": 1, "LoginName": "amelie@example.com",
                               "DisplayName": "Amelie du Pangoline"}}],
            "Peers": [
              {{"ID": 601, "StableID": "n601FAKE", "Name": "some-peer.example.ts.net.", "User": 1,
                "Key": "{}", "Addresses": ["192.0.2.5/32"]}},
              {{"ID": 602, "StableID": "n602FAKE", "Name": "some-tagged-peer.example.ts.net.",
                "User": 1, "Tags": ["tag:server", "tag:test"],
                "Key": "{}", "Addresses": ["192.0.2.6/32"]}}]}}"#,
        node_key(0xee),
        node_key(0x59),
        node_key(0x5a)
    );
    let mut rig = Rig::new("go-load-cached").await;
    let o = rig.step(Step::Replay { frame }).await;
    assert_eq!(up(&o), ["601", "602"]);
    let probed = rig.probe().await;
    assert_eq!(probed.self_id, Some(1));
    assert_eq!(
        probed.peers,
        vec![
            (601, vec![], 1),
            (
                602,
                vec!["tag:server".to_string(), "tag:test".to_string()],
                1
            )
        ]
    );
    assert_eq!(probed.profiles, vec![(1, "amelie@example.com".to_string())]);
}

/// The metadata-only case of the same port: the cache holds a self node and a DERP map and no
/// `Peers` key at all. The tracker learns the self node and installs no peer, and
/// publishes nothing.
#[tokio::test]
async fn go_load_cached_net_map_metadata_only() {
    let frame = format!(
        r#"{{"Node": {}, "DERPMap": {{"Regions": {{"3": {{"RegionID": 3, "RegionCode": "tst",
                "RegionName": "Test", "Nodes": []}}}}}}}}"#,
        self_json()
    );
    let mut rig = Rig::new("go-load-cached-meta").await;
    let o = rig.step(Step::Replay { frame }).await;
    assert!(o.states.is_empty() && o.installed.is_empty());
    let probed = rig.probe().await;
    assert_eq!(probed.self_id, Some(1));
    assert!(probed.peers.is_empty());
}

// ---- Timer: the expiry timer --------------------------------------------------------------------

/// Timer: the timer's fire re-judges the installed rows: the row whose key expired is flagged,
/// published, watched and (the installed set being the same) the cache is as it was; a second fire
/// is idempotent. A timer is still armed once the script has run (the probe follows all its
/// steps, so it does not pin which pass armed it: the deadline test does that).
#[tokio::test]
async fn timer_the_timer_flags_the_expired_row_once_and_a_second_fire_changes_nothing() {
    let (rig, o) = Rig::script("expiry_by_the_timer_and_by_a_clock_sample_unlocked").await;
    assert_eq!(o[0].cache, "peers=[2, 3, 4] dns=None");
    // The wall clock crosses A's expiry (step 1); the timer fires (step 2).
    assert_eq!(up(&o[2]), ["2"]);
    assert!(row(&o[2], 2).contains(",x=1,"));
    assert!(row(&o[2], 3).contains(",x=0,"));
    assert_eq!(o[2].watched, ["node2!", "node3", "node4"]);
    assert_eq!(o[2].cache, "peers=[2, 3, 4] dns=None");
    // A second fire: nothing.
    assert!(o[3].states.is_empty() && !o[3].watch_changed);
    // B's expiry (an hour) is the next one, so a timer is armed (and has not run).
    assert_eq!(rig.probe().await.timer, Some(false));
}

/// Timer: a stale wake before any map (a notification queued past an abort) is harmless: nothing
/// published, nothing armed.
#[tokio::test]
async fn timer_a_stale_wake_before_any_map_changes_nothing() {
    let mut rig = Rig::new("timer-stale").await;
    let o = rig.step(Step::Timer).await;
    assert!(o.states.is_empty() && o.installed.is_empty() && !o.watch_changed);
    assert_eq!(rig.probe().await.timer, None);
}

/// Timer: the timer's deadline is the soonest expiry plus the slack, and after a wake it is the next
/// installed expiry plus the slack. Wall time moves only with tokio's paused clock
/// (`test_clock`), so every margin below is exact. A expires 100 s after the map and B 50 s after
/// the first fire. The clock moves to 5 s short of A's expiry plus the slack (A's expiry is past, no
/// fire, A not flagged) and 10 s on (the timer fires and flags A). B is then the next installed
/// expiry: the clock moves to 5 s short of B's expiry plus the slack (B not flagged: the new
/// deadline has the slack) and 10 s on (B flagged: it is B's, not a later one). A map without an
/// expiry then stops the timer.
#[tokio::test]
async fn timer_the_timer_fires_at_the_expiry_plus_the_slack_and_a_map_without_expiry_stops_it() {
    let slack = ts_control::EXPIRY_TIMER_SLACK_SECS;
    tokio::time::pause();
    let base = chrono::DateTime::from_timestamp(1_800_000_000, 0).expect("a valid time");
    let clock = crate::peer_tracker::test_clock::install(base);
    let (a_expiry, b_expiry) = (100, 100 + slack + 50);
    let mut rig = Rig::new("timer-deadline").await;
    rig.fresh(whole(&[
        P::new(2, 2).expiring(a_expiry),
        P::new(3, 3).expiring(b_expiry),
    ]))
    .await;
    assert_eq!(rig.probe().await.timer, Some(false));
    let advance = |secs: i64| tokio::time::advance(Duration::from_secs(secs as u64));
    // A's expiry has passed; the timer is aimed at it plus the slack.
    advance(a_expiry + slack - 5).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[0].contains(",x=0,"),
        "not before the expiry plus the slack"
    );
    advance(10).await;
    let db = rig.0.snapshot().await;
    let armed = rig.probe().await.timer;
    let rows = Harness::rows(&db);
    assert!(rows[0].contains(",x=1,"), "A flagged by the timer");
    assert!(rows[1].contains(",x=0,"), "B is not yet due");
    assert_eq!(
        armed,
        Some(false),
        "the fire aimed the timer at the next expiry (B's)"
    );

    // B's expiry passes; the timer the wake armed is aimed at B's expiry plus the slack.
    // At A's expiry plus the slack plus 5 s; B's deadline is its expiry plus the slack.
    advance(b_expiry - a_expiry - 10).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[1].contains(",x=0,"),
        "B is not flagged before its expiry plus the slack"
    );
    advance(10).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[1].contains(",x=1,"),
        "B flagged by the timer the first wake armed"
    );
    drop(clock);
    tokio::time::resume();

    let mut rig = Rig::new("timer-deadline-stop").await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    assert_eq!(rig.probe().await.timer, Some(false));
    rig.fresh(whole(&[P::new(2, 2)])).await;
    assert_eq!(
        rig.probe().await.timer,
        None,
        "no expiry left: the old timer is stopped"
    );
}

// ---- Clock: control's clock ---------------------------------------------------------------------

/// Clock: a sample of the installed map's epoch moves the clock and re-judges the rows: the expired
/// row is published once and watched, the timer stays armed for the later expiry, and the same sample
/// again changes nothing.
#[tokio::test]
async fn clock_a_sample_of_the_maps_epoch_refilters_and_publishes_once() {
    let mut rig = Rig::new("clock-matching").await;
    rig.fresh(whole(&[
        P::new(2, 2).expiring(3600),
        P::new(3, 3).expiring(30 * 86400),
    ]))
    .await;
    let o = rig.step(Step::Sample { ahead: 7200 }).await;
    assert_eq!(up(&o), ["2"]);
    assert!(row(&o, 2).contains(",x=1,"));
    assert_eq!(o.watched, ["node2!", "node3"]);
    assert_eq!(
        rig.probe().await.timer,
        Some(false),
        "B's expiry is still ahead"
    );
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
    let again = rig.step(Step::Sample { ahead: 7200 }).await;
    assert!(again.states.is_empty(), "the row is already flagged");
}

/// Clock: a sample of the map's epoch re-aims the timer at the next installed expiry. A's key expires
/// in 30 s and B's in 104 s; control's clock is 100 s ahead (the manager ignores a skew under a
/// minute), so the sample flags A at once and B is the next expiry. The timer armed for A (at 40 s)
/// must not be left running: the clock (wall and virtual, paused) moves 100 s (past A's old
/// deadline of 40 s, which a timer left running would fire at, and short of B's 114 s: B not
/// flagged) and then 15 more (past B's: the timer the sample armed fires and flags B).
#[tokio::test]
async fn clock_a_sample_aims_the_timer_at_the_next_expiry_by_the_new_clock() {
    tokio::time::pause();
    let base = chrono::DateTime::from_timestamp(1_800_000_000, 0).expect("a valid time");
    let clock = crate::peer_tracker::test_clock::install(base);
    let mut rig = Rig::new("clock-deadline").await;
    rig.fresh(whole(&[
        P::new(2, 2).expiring(30),
        P::new(3, 3).expiring(104),
    ]))
    .await;
    let o = rig.step(Step::Sample { ahead: 100 }).await;
    assert_eq!(up(&o), ["2"], "A is expired by control's clock");
    assert_eq!(rig.probe().await.timer, Some(false));
    // The timer for B is aimed at its expiry (104 s on the local clock) plus the slack: 114 s on.
    tokio::time::advance(Duration::from_secs(100)).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[1].contains(",x=0,"),
        "B is not flagged by the timer armed for A: {:?}",
        Harness::rows(&db)
    );
    tokio::time::advance(Duration::from_secs(15)).await;
    let db = rig.0.snapshot().await;
    drop(clock);
    tokio::time::resume();
    assert!(
        Harness::rows(&db)[1].contains(",x=1,"),
        "the timer the sample armed flagged B"
    );
}

/// Clock, "clock sample of another epoch used": a sample of an earlier epoch arriving after the new
/// epoch's map was installed is not applied, so nothing expires.
#[tokio::test]
async fn clock_a_sample_of_another_epoch_is_ignored() {
    let mut rig = Rig::new("clock-other-epoch").await;
    rig.step(Step::Logout).await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    rig.0
        .write_time(Some(ControlTimeSample {
            epoch: Epoch::initial(),
            control: after(7200),
            local_at_receive: after(0),
        }))
        .await;
    let o = rig.step(Step::Republish).await;
    assert!(row(&o, 2).contains(",x=0,"), "{:?}", o.installed);
    assert_eq!(o.watched, ["node2"]);
    // A sample of the map's own epoch does apply.
    let o = rig.step(Step::Sample { ahead: 7200 }).await;
    assert_eq!(up(&o), ["2"]);
    assert!(row(&o, 2).contains(",x=1,"));
}

// ---- Authority: the authority -----------------------------------------------------------------------

/// Authority: an authority that does not trust a row evicts it within the epoch: the deletion is published,
/// the watch and the cache (the installed set) follow.
#[tokio::test]
async fn authority_an_authority_change_readmits_within_the_epoch_and_rewrites_the_cache() {
    let mut rig = Rig::new("authority-evict").await;
    let o = rig
        .fresh(whole(&[P::new(2, 2).signed(&trusted()), P::new(3, 3)]))
        .await;
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
    let o = rig.step(Step::Authority(Lock::Trusting)).await;
    assert_eq!(del(&o), ["3"]);
    assert!(up(&o).is_empty());
    assert_eq!(o.watched, ["node2"]);
    assert_eq!(
        o.cache, "peers=[2] dns=None",
        "the cache holds the kept peers"
    );
    // Turning it off again admits the row from the retained map.
    let o = rig.step(Step::Authority(Lock::Off)).await;
    assert_eq!(up(&o), ["3"]);
    assert_eq!(o.watched, ["node2", "node3"]);
}

/// Authority: a row the new authority admits, whose expiry control's clock had passed, is judged again
/// from the retained map and the timer is aimed at its expiry plus the slack. A (expiring in 3 s) is
/// flagged by control's clock two hours ahead (no timer is left: nothing else expires), the clock
/// steps back (A stays flagged) and the authority change judges control's row afresh: A is
/// live and a timer is armed. The clock (paused, wall and virtual together) then moves 12
/// seconds (short of the 13 s deadline: A kept) and 2 more (past it: the timer fires and the lock,
/// which drops an expired row, deletes A).
#[tokio::test]
async fn authority_a_readmitted_row_arms_the_timer_for_its_expiry_plus_the_slack() {
    tokio::time::pause();
    let base = chrono::DateTime::from_timestamp(1_800_000_000, 0).expect("a valid time");
    let clock = crate::peer_tracker::test_clock::install(base);
    let mut rig = Rig::new("authority-arm").await;
    rig.fresh(whole(&[
        P::new(2, 2).signed(&trusted()).expiring(3),
        P::new(3, 3).expiring(30 * 86_400),
    ]))
    .await;
    assert_eq!(rig.probe().await.timer, Some(false));
    rig.step(Step::Sample { ahead: 7200 }).await;
    let o = rig.step(Step::Sample { ahead: 0 }).await;
    assert!(row(&o, 2).contains(",x=1,"));
    assert_eq!(rig.probe().await.timer, Some(false), "B still expires");
    let o = rig.step(Step::Authority(Lock::Trusting)).await;
    assert_eq!(up(&o), ["2"]);
    assert!(row(&o, 2).contains(",x=0,"));
    assert_eq!(rig.probe().await.timer, Some(false));

    // A expires 3 s after the map; the timer's deadline is that plus the slack, 13 s.
    tokio::time::advance(Duration::from_secs(12)).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[0].contains(",x=0,"),
        "not before the deadline"
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    let db = rig.0.snapshot().await;
    drop(clock);
    tokio::time::resume();
    assert!(
        db.peers().is_empty(),
        "the timer fired: A is expired and the lock drops it: {:?}",
        Harness::rows(&db)
    );
}

/// Authority, "without the epoch guard": once the runner's epoch cell has moved (a logout has begun) and
/// before `Reset` arrives, an authority change does not re-judge the old map.
#[tokio::test]
async fn authority_an_authority_change_after_the_epoch_moved_judges_nothing() {
    let mut rig = Rig::new("authority-guard").await;
    rig.fresh(whole(&[P::new(2, 2).signed(&trusted()), P::new(3, 3)]))
        .await;
    let moved = rig.0.epoch.next();
    rig.0.epoch_tx.send_replace(moved); // only the cell, as `Backend::logout` does first
    let o = rig.step(Step::Authority(Lock::Trusting)).await;
    assert!(o.states.is_empty(), "no deletion: {:?}", o.states);
    assert_eq!(o.installed.len(), 2);
    assert_eq!(o.watched, ["node2", "node3"]);
}

// ---- Reset: the epoch changes -------------------------------------------------------------------

/// Reset: `Reset` publishes every installed peer as a deletion, stops the timer, leaves the cache
/// alone, and a timer's late fire does nothing.
#[tokio::test]
async fn reset_a_reset_deletes_stops_the_timer_and_leaves_the_cache() {
    let mut rig = Rig::new("reset-reset").await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600), P::new(3, 3)]))
        .await;
    assert_eq!(rig.probe().await.timer, Some(false));
    let o = rig.step(Step::Logout).await;
    assert_eq!(del(&o), ["2", "3"]);
    assert!(o.installed.is_empty() && o.watched.is_empty());
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
    assert_eq!(rig.probe().await.timer, None);
    let o = rig.step(Step::Timer).await;
    assert!(o.states.is_empty() && o.installed.is_empty());
}

#[tokio::test]
async fn reset_clears_silent_disco_even_without_peers() {
    for peers in [vec![], vec![P::new(2, 2)]] {
        let mut rig = Rig::new("reset-silent").await;
        let frame = whole(&peers).replace(
            r#""cache-network-maps": null"#,
            r#""cache-network-maps": null, "silent-disco": null"#,
        );
        rig.fresh(frame).await;
        assert_eq!(rig.probe().await.self_id, Some(1));
        let reset = rig.step(Step::Logout).await;
        assert_eq!(rig.probe().await.self_id, None);
        assert_eq!(reset.states.len(), 1);
        assert!(!reset.states[0].silent);
        assert!(rig.step(Step::Logout).await.states.is_empty());
    }
}

#[tokio::test]
async fn a_replay_without_self_cannot_claim_the_epoch_or_set_the_clock() {
    let (mut tracker, _authority) =
        PeerTracker::for_test(crate::peer_tracker::tka_tests::test_env(), None);
    let now = after(0);
    let install = Install {
        epoch: Epoch::initial(),
        open: SessionOpen::Fresh,
        blocked: false,
        map: Arc::default(),
        cache_ack: None,
        legacy: LegacyBits {
            control_time: Some(now + chrono::TimeDelta::hours(2)),
            ..Default::default()
        },
        update: None,
    };
    assert!(tracker.install_in_epoch(&install, None, now).is_none());
    assert_eq!(tracker.map_epoch, None);
    assert!(tracker.expiry.clock_delta().is_zero());
}

/// Reset: the disco state does not outlive the session: the host holds none after a logout, and a
/// peer of the same control ID comes back with control's key only, not the TSMP key the old session
/// learned.
#[tokio::test]
async fn reset_a_reset_clears_the_disco_state() {
    let mut rig = Rig::new("reset-disco").await;
    rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
    let o = rig.step(Step::Tsmp { peer: 2, key: 0x11 }).await;
    assert!(row(&o, 2).contains(",d=11,i=10,"));
    assert_eq!(rig.probe().await.overlay, 1);
    rig.step(Step::Logout).await;
    assert_eq!(
        rig.probe().await.overlay,
        0,
        "the host's disco state is gone"
    );
    let o = rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
    assert!(row(&o, 2).contains(",d=10,i=-,"), "{:?}", o.installed);
    assert_eq!(o.peer_ids, ["2=new"]);
}

/// Reset/Clock: after a `Reset` the host holds no map and so no epoch, whatever the epoch cell says: a
/// clock sample of the epoch that just ended (one the runner had not yet cleared) is not applied,
/// and leaves no offset behind for the next session's map. The cell is left on that epoch here, so
/// only the host's own record of the map's epoch stands between the sample and the offset.
#[tokio::test]
async fn reset_a_sample_of_the_ended_epoch_is_not_applied_after_a_reset() {
    let mut rig = Rig::new("reset-stale-sample").await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    let epoch = rig.0.epoch;
    rig.0
        .env
        .publish(Reset { epoch })
        .await
        .expect("the bus is alive");
    // The tracker has handled the `Reset` before the sample exists, and handles the sample's
    // change explicitly before the sample is cleared.
    rig.0.settle().await;
    rig.0
        .write_time(Some(ControlTimeSample {
            epoch,
            control: after(7200),
            local_at_receive: after(0),
        }))
        .await;
    rig.0
        .tracker
        .ask(ControlTimeChanged)
        .await
        .expect("the tracker is alive");
    rig.0.write_time(None).await;
    rig.0.projection.reset();
    rig.0.settle().await;
    let o = rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    assert!(row(&o, 2).contains(",x=0,"), "{:?}", o.installed);
}

/// Reset/Clock: between a logout's move to a new epoch and its `Reset`, a sample of the old epoch
/// (the installed map's) is not applied either: its offset would otherwise survive `Reset` and
/// judge the next session's first map, which carries no sample, by the old session's clock.
#[tokio::test]
async fn reset_a_sample_between_the_epoch_move_and_the_reset_leaves_no_offset() {
    let mut rig = Rig::new("reset-sample-before-reset").await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    let old = rig.0.epoch;
    let moved = old.next();
    rig.0.epoch = moved;
    rig.0.epoch_tx.send_replace(moved);
    rig.0
        .write_time(Some(ControlTimeSample {
            epoch: old,
            control: after(7200),
            local_at_receive: after(0),
        }))
        .await;
    rig.0
        .tracker
        .ask(ControlTimeChanged)
        .await
        .expect("the tracker is alive");
    rig.0
        .env
        .publish(Reset { epoch: moved })
        .await
        .expect("the bus is alive");
    rig.0.write_time(None).await;
    rig.0.projection.reset();
    rig.0.settle().await;
    let o = rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    assert!(row(&o, 2).contains(",x=0,"), "{:?}", o.installed);
}

// ---- Disco: disco -------------------------------------------------------------------------------

/// Disco: a change of only the inactive mapping counts as a change, and a masked control-key
/// restatement is quiet only when the inactive mapping is equal too. A holds TSMP key 0x11 over control's 0x10 (inactive). Control
/// restating 0x10 is quiet (nothing changes); control moving to 0x12 changes only the inactive
/// mapping, which is a change: published, the active key still 0x11.
#[tokio::test]
async fn disco_an_inactive_only_change_is_published_and_a_masked_restatement_is_quiet() {
    let (_rig, o) =
        Rig::script("masked_control_key_changes_and_quiet_refilters_keep_the_inactive_key").await;
    assert!(row(&o[1], 2).contains(",d=11,i=10,"));
    assert!(o[2].states.is_empty(), "control restates 0x10: quiet");
    assert!(row(&o[2], 2).contains(",d=11,i=10,"));
    assert_eq!(up(&o[5]), ["2"], "the inactive mapping changed");
    assert!(row(&o[5], 2).contains(",d=11,i=12,"));
    assert!(o[7].states.is_empty(), "control restates 0x12: quiet");
    // TSMP advertising control's key makes it active and leaves no inactive one.
    assert!(row(&o[8], 2).contains(",d=12,i=-,"));
}

/// Disco: control key C (0x10) with TSMP key X (0x11): quiet refilters (a clock sample that changes
/// nothing, the timer) keep the inactive C.
#[tokio::test]
async fn disco_a_quiet_refilter_keeps_the_inactive_control_key() {
    let (_rig, o) =
        Rig::script("masked_control_key_changes_and_quiet_refilters_keep_the_inactive_key").await;
    for step in [3, 4] {
        assert!(o[step].states.is_empty(), "step {step}");
        assert!(
            row(&o[step], 2).contains(",d=11,i=10,"),
            "step {step}: {:?}",
            o[step].installed
        );
    }
    assert!(row(&o[6], 2).contains(",d=11,i=12,"));
}

/// Disco: A holds TSMP key X; control then gives B the same key X: B keeps it (last writer, as main),
/// and A keeps X too until disco says otherwise.
#[tokio::test]
async fn disco_a_key_control_gives_another_peer_is_kept_by_that_peer() {
    let (_rig, o) = Rig::script("tsmp_key_that_control_gives_to_another_peer").await;
    assert!(row(&o[2], 2).contains(",d=11,i=10,"));
    assert!(
        row(&o[2], 3).contains(",d=11,i=-,"),
        "B keeps the key control gave it"
    );
    assert!(row(&o[3], 3).contains(",d=11,"));
    // Disco observed from A under its inactive control key makes that active.
    assert!(row(&o[4], 2).contains(",d=10,i=-,"));
    assert!(row(&o[4], 3).contains(",d=11,"));
}

/// Disco: control's key is the wire row's, never the installed effective key: a map restating control's
/// key 0x10 after TSMP advertised 0x11 does not make 0x11 control's, and observed disco under 0x10
/// switches back to it.
#[tokio::test]
async fn disco_control_restating_its_key_does_not_displace_the_tsmp_key() {
    let (_rig, o) = Rig::script("tsmp_advert_then_a_restating_map").await;
    assert!(row(&o[1], 2).contains(",d=11,i=10,"));
    assert!(o[2].states.is_empty());
    assert!(row(&o[2], 2).contains(",d=11,i=10,"));
    assert!(
        row(&o[3], 2).contains(",d=10,i=11,"),
        "observed under the inactive key"
    );
    assert!(o[4].states.is_empty());
    assert!(
        row(&o[5], 2).contains(",d=12,i=11,"),
        "control's new key is active again"
    );
    assert!(row(&o[6], 3).contains(",d=12,i=13,"));
}

/// Disco: an expiry that breaks the node key starts the endpoint afresh: the TSMP key is not kept as
/// control's key (A is back to control's 0x10 only). One that leaves the key bytes as they were
/// (B's key is already in the broken shape) keeps the state.
#[tokio::test]
async fn disco_an_expiry_that_breaks_the_key_resets_the_disco_state_and_one_that_does_not_keeps_it()
{
    let (_rig, o) = Rig::script("expiry_breaks_the_key_and_the_disco_state_or_leaves_both").await;
    assert!(row(&o[2], 2).contains(",d=11,i=10,"));
    assert!(row(&o[2], 3).contains(",d=14,i=13,"));
    // Both expire.
    assert!(
        row(&o[3], 2).contains(",x=1,d=10,i=-,"),
        "{:?}",
        o[3].installed
    );
    assert!(
        row(&o[3], 3).contains(",x=1,d=14,i=13,"),
        "{:?}",
        o[3].installed
    );
    // Extended again: A is a live endpoint with control's key only.
    assert!(row(&o[6], 2).contains(",x=0,d=10,i=-,"));
}

// ---- Republish: republish ---------------------------------------------------------------------------

/// Republish: `RepublishState` republishes the installed rows with empty deltas, and changes neither the
/// watch nor the cache.
#[tokio::test]
async fn republish_a_republish_carries_every_row_and_no_delta() {
    let mut rig = Rig::new("republish").await;
    let before = rig.fresh(whole(&[P::new(2, 2), P::new(3, 3)])).await;
    let o = rig.step(Step::Republish).await;
    assert_eq!(o.states.len(), 1);
    assert!(up(&o).is_empty() && del(&o).is_empty());
    assert_eq!(o.states[0].rows, before.installed);
    assert!(!o.watch_changed);
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
}

// ---- Go ports --------------------------------------------------------------------------------

/// Go `TestSetControlClientStatusFullNetmapReportsRemovedPeers` (`ipn/ipnlocal/local_test.go:2960`,
/// v1.106.0): peers missing from a full netmap reach the watchers as removed (Go's
/// `Notify.PeersRemoved`; here the `PeerState` deletions). Peers 10 and 20 arrive in a full netmap
/// and 30 by a delta (`PeersChanged`), so 30 is in the live set but not in the previous full map.
#[tokio::test]
async fn go_full_netmap_reports_removed_peers() {
    let cases: [(&str, Vec<P>, &[&str]); 3] = [
        ("some-peers-dropped", vec![P::new(10, 10)], &["20", "30"]),
        ("last-peer-dropped", vec![], &["10", "20", "30"]),
        (
            "no-peer-dropped",
            vec![P::new(10, 10), P::new(20, 20), P::new(30, 30)],
            &[],
        ),
    ];
    for (name, next, want_removed) in cases {
        let mut rig = Rig::new(&format!("go-removed-{name}")).await;
        rig.fresh(whole(&[P::new(10, 10), P::new(20, 20)])).await;
        let o = rig.cont(changed(&[P::new(30, 30)])).await;
        assert_eq!(up(&o), ["30"], "{name}");
        // The next full netmap: a map that opens a session restates everything, the self node
        // too (Go's `SelfChange`), so the peers it lacks are gone.
        let o = rig.fresh(whole(&next)).await;
        assert_eq!(o.states.len(), 1, "{name}: published once");
        assert_eq!(del(&o), want_removed, "{name}");
        assert_eq!(o.installed.len(), next.len(), "{name}");
    }
}

/// Go `TestTKAFilterNetmap` (`ipn/ipnlocal/tailnet-lock_test.go:587`, v1.106.0), through the host:
/// a lock trusting one key; rows 1 (good signature), 2 (missing), 3 (someone else's), 4 (messed-up
/// signature), 50/51 (a rotation: only the successor is kept), then two rows re-signed from one
/// chain (7 and 8: both filtered, and so the chain's tail), then a chain re-signed a hundred times.
/// Rows 60 and 61 (two nodes under one wrapped auth key) need a credential signer `ts_tka` does not
/// have; `tka_wire_tests` covers them with Go's own signatures.
#[tokio::test]
async fn go_tka_filter_netmap_through_the_host() {
    use ed25519_dalek::SigningKey;
    use ts_tka::{NodeKeySignature, resign_nks};

    let nl = trusted();
    let n5_nl = SigningKey::from_bytes(&[0x25; 32]);
    let signed = |id: i64, key: u8, sig: Vec<u8>| {
        let mut p = P::new(id, key);
        p.sig = Some(sig);
        p
    };
    let n1_sig = NodeKeySignature::sign_direct(&[1; 32], &nl).serialize();
    let mut n4_sig = NodeKeySignature::sign_direct(&[4; 32], &nl);
    n4_sig.signature[3] = 42;
    n4_sig.signature[4] = 42;
    let n4_sig = n4_sig.serialize();
    let n5_initial =
        crate::peer_tracker::tka_tests::sign_with_rotation_pubkey(&[5; 32], &nl, &n5_nl);
    let mut next_key = 0x50u8;
    let mut resign = |sig: &[u8]| {
        next_key += 1;
        (next_key, resign_nks(&n5_nl, &[next_key; 32], sig).unwrap())
    };
    let (n5_rotated, n5_rotated_sig) = resign(&n5_initial);
    let base = vec![
        signed(1, 1, n1_sig.clone()),
        signed(2, 2, vec![]),
        signed(3, 3, n1_sig.clone()),
        signed(4, 4, n4_sig),
        signed(50, 5, n5_initial),
        signed(51, n5_rotated, n5_rotated_sig.clone()),
    ];

    let mut rig = Rig::new("go-tka-filter").await;
    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig.fresh(whole(&base)).await;
    assert_eq!(up(&o), ["1", "51"]);
    assert_eq!(o.cache, "peers=[1, 51] dns=None");

    // Two more nodes re-signed from one chain: both filtered, and so is the one they extend.
    let (node7, n7_sig) = resign(&n5_rotated_sig);
    let (node8, n8_sig) = resign(&n5_rotated_sig);
    let mut rows = base.clone();
    rows.extend([signed(7, node7, n7_sig), signed(8, node8, n8_sig)]);
    let o = rig.fresh(whole(&rows)).await;
    assert_eq!(del(&o), ["51"]);
    assert_eq!(o.watched, ["node1"]);
    assert_eq!(o.cache, "peers=[1] dns=None");

    // A chain re-signed a hundred times still obsoletes the key it rotated away.
    let (mut key, mut sig) = (n5_rotated, n5_rotated_sig);
    for _ in 0..100 {
        (key, sig) = resign(&sig);
    }
    let (node51, n51_sig) = resign(&sig);
    let rows = vec![
        signed(1, 1, n1_sig),
        signed(5, key, sig),
        signed(51, node51, n51_sig),
    ];
    let o = rig.fresh(whole(&rows)).await;
    assert_eq!(up(&o), ["51"]);
    assert_eq!(o.watched, ["node1", "node51"]);
    assert_eq!(o.cache, "peers=[1, 51] dns=None");
}

// ---- the runner's dispatch ----------------------------------------------------------

/// Records, in the order the bus delivers them, what the runner publishes for a map and what the
/// tracker publishes for it.
struct OrderTap(Arc<Mutex<Vec<&'static str>>>);

impl kameo::Actor for OrderTap {
    type Args = Arc<Mutex<Vec<&'static str>>>;
    type Error = crate::Error;
    async fn on_start(seen: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(seen))
    }
}

impl Message<Arc<StateUpdate>> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, _: Arc<StateUpdate>, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push("update");
    }
}

impl Message<Install> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, _: Install, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push("install");
    }
}

impl Message<Reset> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, _: Reset, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push("reset");
    }
}

impl Message<crate::direct::DiscoKeyObserved> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, _: crate::direct::DiscoKeyObserved, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push("observed");
    }
}

impl Message<crate::dataplane::PeerDiscoKeyAdvertisement> for OrderTap {
    type Reply = ();
    async fn handle(
        &mut self,
        _: crate::dataplane::PeerDiscoKeyAdvertisement,
        _: &mut Context<Self, ()>,
    ) {
        self.0.lock().unwrap().push("advert");
    }
}

impl Message<Arc<PeerState>> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, m: Arc<PeerState>, _: &mut Context<Self, ()>) {
        // The harness's own flush marker is not the tracker's.
        if !m.deletions.contains(&PeerId(u32::MAX)) {
            self.0.lock().unwrap().push("peer-state");
        }
    }
}

async fn order_tap(rig: &Rig) -> (ActorRef<OrderTap>, Arc<Mutex<Vec<&'static str>>>) {
    let seen: Arc<Mutex<Vec<&'static str>>> = Default::default();
    let tap = OrderTap::spawn(seen.clone());
    rig.0.env.subscribe::<Arc<StateUpdate>>(&tap).await.unwrap();
    rig.0.env.subscribe::<Install>(&tap).await.unwrap();
    rig.0.env.subscribe::<Reset>(&tap).await.unwrap();
    rig.0.env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
    rig.0
        .env
        .subscribe::<crate::direct::DiscoKeyObserved>(&tap)
        .await
        .unwrap();
    rig.0
        .env
        .subscribe::<crate::dataplane::PeerDiscoKeyAdvertisement>(&tap)
        .await
        .unwrap();
    (tap, seen)
}

/// What the runner hands the bus for an accepted map (`publish_map`): the legacy `StateUpdate`
/// first, then the `Install` the same map projects to, and only then the `PeerState` the tracker
/// publishes for it. A subscriber of both values sees the update before the state it causes.
/// (`Message<Status>` itself needs a live control client; the driver calls the runner's own
/// `map_messages` and `publish_map`, which `Status`, `on_map_frame` and the replay call.)
#[tokio::test]
async fn the_runner_publishes_the_update_then_the_install_then_the_tracker_publishes_the_state() {
    let mut rig = Rig::new("runner-order").await;
    let (_tap, seen) = order_tap(&rig).await;
    rig.0
        .step::<Branch>(&Step::Map {
            open: SessionOpen::Fresh,
            frame: whole(&[P::new(2, 2)]),
            ack: true,
        })
        .await;
    rig.0.settle().await;
    rig.0.drain().await;
    assert_eq!(*seen.lock().unwrap(), ["update", "install", "peer-state"]);
}

/// A map, a logout and a second session's map queued back to back (nothing waits for the
/// tracker between them): the bus carries them in the runner's order. The first map's `Install`
/// is of the epoch the logout left, so the tracker drops it whole (its epoch fence), withdraws
/// the tunnel without a peer at the `Reset`, and installs the second session's map.
#[tokio::test]
async fn a_queued_map_reset_map_sequence_is_installed_in_the_runners_order() {
    let mut rig = Rig::new("runner-queued").await;
    let (_tap, seen) = order_tap(&rig).await;
    let frame = |peer: P| Step::Map {
        open: SessionOpen::Fresh,
        frame: whole(&[peer]),
        ack: true,
    };
    rig.0.step::<Branch>(&frame(P::new(2, 2))).await;
    rig.0.step::<Branch>(&Step::Logout).await;
    rig.0.step::<Branch>(&frame(P::new(3, 3))).await;
    rig.0.settle().await;
    let states = rig.0.drain().await;
    // Each state's ids are read against the snapshots seen so far.
    let mut seen_ids = Vec::new();
    for state in &states {
        rig.0.learn(&state.peers);
        seen_ids.push((
            rig.0.control_ids(&state.upserts),
            rig.0.control_ids(&state.deletions),
        ));
    }
    assert_eq!(
        seen_ids,
        vec![(vec![], vec![]), (vec!["3".to_string()], vec![])],
        "the first session's map never installs: it is of the epoch the logout left"
    );
    assert_eq!(
        states.iter().map(|s| s.withdrawn).collect::<Vec<_>>(),
        [true, false]
    );
    let order = seen.lock().unwrap().clone();
    let bus_only = order
        .iter()
        .copied()
        .filter(|t| *t != "peer-state")
        .collect::<Vec<_>>();
    assert_eq!(
        bus_only,
        ["update", "install", "reset", "update", "install"]
    );
    assert_eq!(order.iter().filter(|t| **t == "peer-state").count(), 2);
    let db = rig.0.snapshot().await;
    assert_eq!(
        db.peers().values().map(|n| n.id).collect::<Vec<_>>(),
        [3],
        "only the second session's peer is installed"
    );
}

/// `map_messages`: the `Install` carries the map's epoch, the open and the legacy projection's own
/// bits (every call here passes no cache acknowledgement: the acknowledgement's path is the
/// quiet-map and held-I/O tests below), which decide what the tracker publishes: a whole map restates
/// peers and self; a peers-only change restates peers but not self; a map with neither restates
/// nothing.
#[test]
fn map_messages_carry_the_projections_bits_the_epoch_and_the_open() {
    let mut legacy = crate::compat::LegacyProjection::default();
    let epoch = Epoch::initial().next();
    let fold = |base: &Arc<FoldedMap>, frame: String| {
        Arc::new(base.with_response(frame.as_bytes()).expect("a frame"))
    };
    let whole_map = fold(&Arc::default(), whole(&[P::new(2, 2)]));
    let (update, install) = map_messages(
        &mut legacy,
        SessionOpen::Fresh,
        whole_map.clone(),
        None,
        epoch,
    );
    assert!(update.peer_update.is_some() && update.node.is_some());
    assert_eq!(
        (install.legacy.peers, install.legacy.node, install.epoch),
        (true, true, epoch)
    );
    assert!(matches!(install.open, SessionOpen::Fresh));
    assert!(Arc::ptr_eq(&install.map, &whole_map));

    let peers_only = fold(&whole_map, ts_script_changed(P::new(3, 3)));
    let (_, install) = map_messages(
        &mut legacy,
        SessionOpen::Continuing,
        peers_only,
        None,
        epoch,
    );
    assert_eq!(
        (install.legacy.peers, install.legacy.node),
        (true, false),
        "a peers-only change restates peers, not self"
    );

    let dns = fold(&whole_map, super::script::dns_only(1));
    let (update, install) = map_messages(&mut legacy, SessionOpen::Continuing, dns, None, epoch);
    assert_eq!(
        (install.legacy.peers, install.legacy.node),
        (true, false),
        "a continuing map is a rebuild of the peers (as it was projected before the cutover), not of self"
    );
    assert!(update.dns_config.is_some());
}

fn ts_script_changed(p: P) -> String {
    changed(&[p])
}

// ---- more host assertions ----------------------------------------------

/// `expiry.go:100-133` (`flagExpiredPeers` judges only the rows it is given; `previouslyExpired`,
/// `:34-36,111-114`, gates a log line and nothing else). With no lock A expires; control then
/// restates A, same ID and stable ID, with the marked form of its old key and a future expiry. The
/// wire row's key is what is installed, as on the base since #765 `850a7141` (the old base's memo
/// put back the remembered original key: a flagged key restored there). Restating it again is quiet.
#[tokio::test]
async fn a_restated_broken_key_is_the_wire_row_not_the_remembered_key() {
    let (_rig, o) =
        Rig::script("a_restated_broken_key_is_the_wire_row_not_the_remembered_key").await;
    assert!(row(&o[1], 2).contains(",x=1,"));
    assert!(
        row(&o[1], 2).contains("key=6da774d5"),
        "the expired row's key is broken"
    );
    // The restatement: the key control sent (marked), live again, published.
    assert_eq!(up(&o[2]), ["2"]);
    assert!(row(&o[2], 2).contains(",x=0,"));
    assert!(
        row(&o[2], 2).contains(",key=6da774d5d774"),
        "not the remembered original key: {:?}",
        o[2].installed
    );
    assert!(o[3].states.is_empty(), "restated unchanged: quiet");
}

/// Map: a quiet continuing map (a DNS config only) is acknowledged to the cache: the cache
/// follows it. A map the runner did not acknowledge leaves the cache as it was.
#[tokio::test]
async fn map_a_quiet_map_is_acknowledged_to_the_cache() {
    let mut rig = Rig::new("map-quiet-ack").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    let o = rig.cont(super::script::dns_only(1)).await;
    assert!(o.states.is_empty());
    assert_eq!(o.cache, "peers=[2] dns=Some([\"dns1.example.ts.net\"])");
    let o = rig
        .map(SessionOpen::Continuing, super::script::dns_only(2), false)
        .await;
    assert!(o.states.is_empty());
    assert_eq!(
        o.cache, "peers=[2] dns=Some([\"dns1.example.ts.net\"])",
        "not acknowledged"
    );
}

/// Disco: the active lookup of a disco key has one owner. A advertises X by TSMP and then control
/// gives B the same X: the lookup resolves to B (the last writer), for both rows, before and after
/// a quiet restatement; observed disco from A under its old key moves A back to it and leaves the
/// lookup of X with B.
#[tokio::test]
async fn disco_the_active_lookup_of_a_shared_key_belongs_to_its_last_writer() {
    let (_rig, o) = Rig::script("tsmp_key_that_control_gives_to_another_peer").await;
    assert!(row(&o[1], 2).ends_with("own=2"), "{:?}", o[1].installed);
    for step in [2, 3] {
        assert!(
            row(&o[step], 2).ends_with("own=3"),
            "step {step}: {:?}",
            o[step].installed
        );
        assert!(
            row(&o[step], 3).ends_with("own=3"),
            "step {step}: {:?}",
            o[step].installed
        );
    }
    assert!(
        up(&o[3]).is_empty() && del(&o[3]).is_empty(),
        "the restatement changes no peer"
    );
    assert!(row(&o[4], 2).ends_with("own=2"));
    assert!(row(&o[4], 3).ends_with("own=3"));
}

/// An older runtime's raw cache lists `[B(3), A(2)]`, both on active disco
/// key X. The cache file holds them in that wire order (written directly, not through the sorting
/// cache writer); the replay installs them by control ID, so B claims X last and owns it. A live map
/// then removes B and restates A unchanged. X resolves to A, as on the base: `PeerDb` keeps every
/// claimant of a key (#765 `43c4af5c`), so B's departure retracts only B's claim.
#[tokio::test]
async fn a_replayed_shared_disco_key_still_resolves_to_the_surviving_peer_after_the_other_leaves() {
    let x: ts_keys::DiscoPublicKey = [0x10u8; 32].into();
    let mut rig = Rig::new("replay-owner-loss").await;
    let raw = whole(&[P::new(3, 3).disco(0x10), P::new(2, 2).disco(0x10)]);
    assert!(
        raw.find("\"ID\": 3").expect("B in the frame")
            < raw.find("\"ID\": 2").expect("A in the frame"),
        "the raw frame lists B before A"
    );
    // As the cache writer leaves it: on Unix a private directory and file, or the replay refuses
    // them.
    let dir = &rig.0.cache_dir;
    std::fs::create_dir_all(dir).expect("the cache dir");
    let file = dir.join(ts_control::NETMAP_CACHE_FILE);
    std::fs::write(&file, &raw).expect("the raw cache");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("dir mode");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("file mode");
    }
    crate::control_runner::test_support::replay(&rig.0.cache_dir, &rig.0.env, &rig.0.tracker).await;
    let o = rig.0.observe().await;
    assert_eq!(up(&o), ["2", "3"]);
    let db = rig.0.snapshot().await;
    let (_, owner, _) = db.peer_by_known_disco_key(&x).expect("X resolves");
    assert_eq!(owner.id, 3, "B, installed last, owns X before it leaves");

    let o = rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
    assert_eq!(del(&o), ["3"]);
    let db = rig.0.snapshot().await;
    let (_, found, matched) = db
        .peer_by_known_disco_key(&x)
        .expect("X still resolves to the surviving peer");
    assert_eq!(found.id, 2);
    assert_eq!(matched, crate::peer_tracker::DiscoKeyMatch::Active);
}

/// Disco: the disco state follows the row across an authority readmission and a retired control ID. A
/// row the lock evicts and a later change of the authority readmits is a new endpoint (control's
/// key only); a control ID removed and restated is a new endpoint too.
#[tokio::test]
async fn disco_disco_state_is_new_after_a_readmission_and_after_a_retired_control_id() {
    let (_rig, o) =
        Rig::script("disco_state_across_an_authority_readmission_and_a_retired_control_id").await;
    // B learned 0x14 over control's 0x13 and then left under the lock.
    assert!(row(&o[2], 3).contains(",d=14,i=13,"));
    assert_eq!(del(&o[3]), ["3"]);
    assert!(
        row(&o[4], 2).contains(",d=12,i=10,"),
        "A keeps its state across B's eviction"
    );
    // Readmitted: control's key only.
    assert_eq!(up(&o[5]), ["3"]);
    assert!(row(&o[5], 3).contains(",d=13,i=-,"), "{:?}", o[5].installed);
    assert!(row(&o[5], 2).contains(",d=12,i=10,"));
    // A's control ID retired and restated: a new endpoint.
    assert_eq!(del(&o[6]), ["2"]);
    assert!(row(&o[7], 2).contains(",d=10,i=-,"), "{:?}", o[7].installed);
    assert_eq!(o[7].peer_ids, ["2=new", "3=same"]);
    assert!(row(&o[8], 2).contains(",d=15,i=10,"));
}

/// Who-is carries the owner's groups, and a profile-only map changes them.
#[tokio::test]
async fn who_is_answers_carry_the_owners_groups() {
    let (_rig, o) = Rig::script("who_is_answers_carry_the_owner_groups").await;
    let whois = |o: &Obs| {
        o.queries
            .iter()
            .filter(|(n, _)| n == "whois")
            .map(|(_, a)| a.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(whois(&o[1]).len(), 1);
    assert!(
        whois(&o[1])[0].contains(r#"("group:eng", "eng@example.com")"#)
            || whois(&o[1])[0].contains(r#"["group:eng", "eng@example.com"]"#),
        "{:?}",
        o[1].queries
    );
    assert!(whois(&o[4])[0].contains("group:ops"), "{:?}", o[4].queries);
    assert!(!whois(&o[4])[0].contains("group:eng"));
    assert!(
        o[3].states.is_empty(),
        "a profile-only map publishes nothing"
    );
}

/// The self node's `silent-disco` attribute rides every snapshot the tracker publishes, whatever
/// caused it, and goes when a map restates a self node without it.
#[tokio::test]
async fn silent_disco_rides_every_published_snapshot() {
    let (_rig, o) = Rig::script("silent_disco_rides_the_published_snapshots").await;
    // Every step that publishes does so with the flag it should; a step that publishes nothing
    // would pass an `all` on its own, so the expected count comes first.
    assert_eq!(o[0].states.len(), 1);
    assert!(o[0].states.iter().all(|s| s.silent));
    assert!(o[1].states.is_empty());
    assert_eq!(o[2].states.len(), 1, "a republish publishes");
    assert!(
        o[2].states.iter().all(|s| s.silent),
        "a republish says so too"
    );
    assert_eq!(o[3].states.len(), 1);
    assert!(o[3].states.iter().all(|s| s.silent));
    assert_eq!(o[4].states.len(), 1);
    assert!(o[4].states.iter().all(|s| !s.silent));
}

// ---- a bus held up on purpose -------------------------------------------

/// A message only the plug takes.
#[derive(Clone)]
struct Plug;

/// A subscriber whose handler waits for a gate, with a one-slot mailbox.
struct Plugged(Arc<tokio::sync::Semaphore>);

impl kameo::Actor for Plugged {
    type Args = Arc<tokio::sync::Semaphore>;
    type Error = crate::Error;
    async fn on_start(gate: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(gate))
    }
}

impl Message<Plug> for Plugged {
    type Reply = ();
    async fn handle(&mut self, _: Plug, _: &mut Context<Self, ()>) {
        self.0.acquire().await.expect("the gate is open").forget();
    }
}

/// The held-up bus: while the gate is shut the bus actor is blocked delivering to the plug, its
/// one-slot mailbox is full, and every sender waits in tokio's first-come-first-served queue.
struct HeldBus {
    gate: Arc<tokio::sync::Semaphore>,
    _plug: ActorRef<Plugged>,
}

impl HeldBus {
    fn open(&self) {
        self.gate.add_permits(1 << 20);
    }
}

/// An environment whose bus has a one-slot mailbox. Build every actor over it before `plug_bus`.
fn plugged_env() -> crate::Env {
    let mut env = crate::peer_tracker::tka_tests::test_env();
    env.bus = kameo_actors::message_bus::MessageBus::spawn_with_mailbox(
        kameo_actors::message_bus::MessageBus::new(kameo_actors::DeliveryStrategy::Guaranteed),
        kameo::mailbox::bounded(1),
    );
    env
}

/// Shut the bus: publish plug messages until the bus mailbox is full. Everything the bus can
/// still deliver is delivered first (the runtime is single-threaded; `yield_now` runs it all), so
/// the state reached is the same every time.
async fn plug_bus(env: &crate::Env) -> HeldBus {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let plug = Plugged::spawn_with_mailbox(gate.clone(), kameo::mailbox::bounded(1));
    env.subscribe::<Plug>(&plug).await.expect("subscribe");
    // Four plugs, each send awaited: the subscriber's handler holds one (waiting on the gate), its
    // one-slot mailbox a second, the bus is stuck handing it a third, and the bus's own one-slot
    // mailbox holds the fourth. Fewer places exist, so once the fourth send is accepted the bus is
    // blocked and a further send waits.
    for _ in 0..4 {
        env.bus
            .tell(kameo_actors::message_bus::Publish(Plug))
            .await
            .expect("the bus is alive");
    }
    until("the bus is plugged", || bus_is_full(env)).await;
    HeldBus { gate, _plug: plug }
}

/// Wait, yielding to the other tasks of this single-threaded runtime, until `ready` holds. The
/// tests wait on what they observe, not on a count of scheduler turns; a condition that never
/// comes fails after ten seconds.
async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let waiting = async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .unwrap_or_else(|_| panic!("never reached: {what}"));
}

/// Whether the bus's one-slot mailbox is full, so a send to it waits. Reads the capacity only;
/// it sends nothing.
fn bus_is_full(env: &crate::Env) -> bool {
    env.bus.mailbox_sender().capacity() == Some(0)
}

/// A channel whose receiver is handed on by a relay that says when it took each item over. The
/// relay sends the item on first and signals after, so on this runtime's FIFO queue the consumer
/// has run up to its first wait when the signal is seen.
fn relayed<T: Send + 'static>(
    peer: impl Fn(&T) -> PeerId + Send + 'static,
) -> (
    tokio::sync::mpsc::UnboundedSender<T>,
    crate::latest::Receiver<PeerId, T>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (feed, mut from) = tokio::sync::mpsc::unbounded_channel::<T>();
    let (to, consumer) = crate::latest::channel();
    let taken = Arc::new(AtomicUsize::new(0));
    let count = taken.clone();
    tokio::spawn(async move {
        while let Some(item) = from.recv().await {
            to.send(peer(&item), item);
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    (feed, consumer, taken)
}

/// The tap's acknowledgement of each delivery: wait until it has recorded `n` messages that are
/// not the tracker's own `PeerState`.
async fn tap_has(seen: &Arc<Mutex<Vec<&'static str>>>, n: usize) {
    until("the tap has the expected deliveries", || {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|t| **t != "peer-state")
            .count()
            >= n
    })
    .await;
}

/// The map's two bus messages are one position in the broker's queue relative to disco
/// keys. The bus is held up; the runner's own `publish_map` blocks sending the update; the real
/// observer forwarder (`run_disco_key_observer`) then has a sighting to publish. Senders waiting on
/// a full mailbox are served in the order they queued, so without `Env::tracker_input_order` the
/// sighting would enter between the update and the `Install`. With it the bus carries update,
/// install, sighting.
#[tokio::test]
async fn a_disco_sighting_waiting_behind_a_map_comes_after_both_of_its_messages() {
    let env = plugged_env();
    let mut rig = Rig(
        Harness::with_env("pair-order-sighting", env.clone()).await,
        None,
    );
    let (_tap, seen) = order_tap(&rig).await;
    let held = plug_bus(&env).await;

    let (feed, observed, taken) = relayed(|seen: &crate::direct::DiscoKeyObserved| seen.peer);
    let (_stop, shutdown) = tokio::sync::watch::channel(false);
    let step = Step::Map {
        open: SessionOpen::Fresh,
        frame: whole(&[P::new(2, 2)]),
        ack: true,
    };
    let sending = std::sync::atomic::AtomicBool::new(false);
    let map = async {
        // The join polls this first: it is at its first wait when `rest` runs.
        sending.store(true, std::sync::atomic::Ordering::SeqCst);
        rig.0.step::<Branch>(&step).await;
    };
    let rest = async {
        // `publish_map` is blocked on its first send: the map is under way, the bus is full and
        // has delivered nothing of it.
        until("the map waits on the full bus", || {
            sending.load(std::sync::atomic::Ordering::SeqCst)
                && bus_is_full(&env)
                && seen.lock().unwrap().is_empty()
        })
        .await;
        tokio::spawn(crate::direct::test_support::run_observer(
            observed,
            env.clone(),
            shutdown,
        ));
        feed.send(crate::direct::DiscoKeyObserved {
            peer: PeerId(77),
            key: [0x31; 32].into(),
        })
        .expect("the forwarder is listening");
        // The forwarder has the sighting: it is blocked behind the map (on the lock, or on the
        // same full mailbox), and nothing reached the bus meanwhile.
        until("the forwarder took the sighting", || {
            taken.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
        assert!(bus_is_full(&env) && seen.lock().unwrap().is_empty());
        held.open();
    };
    tokio::join!(map, rest);
    // Each delivery is acknowledged by the tap.
    tap_has(&seen, 3).await;
    rig.0.settle().await;
    let order = seen
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|t| *t != "peer-state")
        .collect::<Vec<_>>();
    assert_eq!(order, ["update", "install", "observed"]);
}

/// The TSMP side: as for a sighting, a TSMP advertisement the real dataplane forwarder
/// (`forward_disco_key_adverts`) has to publish while a map is held up behind a full bus enters
/// after both of the map's messages, not between them.
#[tokio::test]
async fn a_tsmp_advert_waiting_behind_a_map_comes_after_both_of_its_messages() {
    let env = plugged_env();
    let mut rig = Rig(
        Harness::with_env("pair-order-advert", env.clone()).await,
        None,
    );
    let (_tap, seen) = order_tap(&rig).await;
    let held = plug_bus(&env).await;

    let (feed, observed, taken) = relayed(|advert: &crate::dataplane::PendingAdvert| advert.peer);
    let step = Step::Map {
        open: SessionOpen::Fresh,
        frame: whole(&[P::new(2, 2)]),
        ack: true,
    };
    let sending = std::sync::atomic::AtomicBool::new(false);
    let map = async {
        // The join polls this first: it is at its first wait when `rest` runs.
        sending.store(true, std::sync::atomic::Ordering::SeqCst);
        rig.0.step::<Branch>(&step).await;
    };
    let rest = async {
        // `publish_map` is blocked on its first send: the map is under way, the bus is full and
        // has delivered nothing of it.
        until("the map waits on the full bus", || {
            sending.load(std::sync::atomic::Ordering::SeqCst)
                && bus_is_full(&env)
                && seen.lock().unwrap().is_empty()
        })
        .await;
        tokio::spawn(crate::dataplane::test_support::forward_adverts(
            observed,
            env.clone(),
        ));
        feed.send(crate::dataplane::PendingAdvert::new(
            PeerId(77),
            [0x31; 32].into(),
        ))
        .expect("the forwarder is listening");
        // The forwarder has the advertisement: it is blocked behind the map (on the lock, or on
        // the same full mailbox), and nothing reached the bus meanwhile.
        until("the forwarder took the advertisement", || {
            taken.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
        assert!(bus_is_full(&env) && seen.lock().unwrap().is_empty());
        held.open();
    };
    tokio::join!(map, rest);
    // Each delivery is acknowledged by the tap.
    tap_has(&seen, 3).await;
    rig.0.settle().await;
    let order = seen
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|t| *t != "peer-state")
        .collect::<Vec<_>>();
    assert_eq!(order, ["update", "install", "advert"]);
}

/// A repeated TSMP key leaves control active. A rotation back to that same key reactivates it.
#[tokio::test]
async fn coalesced_adverts_match_ordered_delivery() {
    async fn prepared(name: &str) -> Rig {
        let mut rig = Rig::new(name).await;
        rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
        rig.step(Step::Tsmp { peer: 2, key: 0x11 }).await;
        let o = rig.step(Step::Observed { peer: 2, key: 0x10 }).await;
        assert!(row(&o, 2).contains(",d=10,i=11,"));
        rig
    }

    for keys in [[0x11, 0x11], [0x12, 0x11]] {
        let mut ordered = prepared("ordered-adverts").await;
        let mut queued = prepared("queued-adverts").await;
        let peer = queued.0.peer_id(2).await;
        let (tx, rx) = crate::dataplane::disco_advert_channel();
        for key in keys {
            ordered.0.step::<Branch>(&Step::Tsmp { peer: 2, key }).await;
            let advert = ts_packet::tsmp::DiscoKeyAdvertisement {
                src: "192.0.2.2".parse().unwrap(),
                dst: "192.0.2.1".parse().unwrap(),
                key: [key; 32],
            };
            tx((peer, advert));
        }
        drop(tx);
        crate::dataplane::test_support::forward_adverts(rx, queued.0.env.clone()).await;
        let expected = ordered.0.observe().await;
        let got = queued.0.observe().await;
        assert_eq!(row(&got, 2), row(&expected, 2), "keys {keys:x?}");
        if keys[0] == keys[1] {
            assert!(up(&got).is_empty(), "duplicates must not republish");
        }
    }
}

/// The outcome the order protects (the base's): A holds TSMP key T (0x11) over control's key X
/// (0x10, inactive). Control changes X to Y (0x12) and a sighting under X is published right
/// behind that map, with nothing between. The map is applied first, so X is no longer one of A's
/// keys and the sighting is refused: Y is the inactive key and T stays active. (Had the sighting
/// come first the tracker would have switched to X and then the map would have made Y active.)
#[tokio::test]
async fn a_sighting_under_the_replaced_key_right_behind_the_map_is_refused() {
    let mut rig = Rig::new("pair-outcome").await;
    rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
    rig.step(Step::Tsmp { peer: 2, key: 0x11 }).await;
    let peer = rig.0.peer_id(2).await;
    rig.0
        .step::<Branch>(&Step::Map {
            open: SessionOpen::Continuing,
            frame: changed(&[P::new(2, 2).disco(0x12)]),
            ack: true,
        })
        .await;
    rig.0
        .env
        .publish(crate::direct::DiscoKeyObserved {
            peer,
            key: [0x10; 32].into(),
        })
        .await
        .expect("published");
    let o = rig.0.observe().await;
    assert!(
        row(&o, 2).contains(",d=11,i=12,"),
        "Y inactive, X refused, T active: {:?}",
        o.installed
    );
    assert_eq!(
        up(&o),
        ["2"],
        "the map's own change is the only publication"
    );
}

/// A parked query and the peer watch are released before the publication. The bus is held up
/// so the tracker's `PeerState` publication blocks; the `Install` is told to the tracker directly.
/// While it blocks on the bus the parked queries have been answered and the watch updated.
#[tokio::test]
async fn the_parked_queries_and_the_watch_are_released_before_the_publication() {
    let env = plugged_env();
    let mut rig = Rig(Harness::with_env("release-first", env.clone()).await, None);
    rig.0.step::<Branch>(&Step::Query).await;
    // The tracker has taken the queries (its mailbox is in order) and parked them.
    rig.0.settle().await;
    assert!(rig.0.parked_answered().iter().all(|(_, done)| !done));
    let held = plug_bus(&env).await;

    let folded = Arc::new(
        Arc::<FoldedMap>::default()
            .with_response(whole(&[P::new(2, 2)]).as_bytes())
            .expect("a frame"),
    );
    let (_update, install) = map_messages(
        &mut rig.0.projection,
        SessionOpen::Fresh,
        folded,
        None,
        rig.0.epoch,
    );
    rig.0.tracker.tell(install).await.expect("alive");
    until("the queries are answered and the watch is updated", || {
        rig.0.parked_answered().iter().all(|(_, done)| *done) && rig.0.watch_updated()
    })
    .await;
    assert!(bus_is_full(&env));
    assert_eq!(rig.0.published_so_far(), 0, "the publication is blocked");
    assert_eq!(
        rig.0.watched_now(),
        ["node2"],
        "the watch holds A before the publication"
    );

    held.open();
    until("the PeerState is delivered", || {
        rig.0.published_so_far() == 1
    })
    .await;
    rig.0.settle().await;
    assert_eq!(rig.0.published_so_far(), 1);
}

/// The other end: the publication is sent, and the queries and the watch are done, while the
/// cache acknowledgement is still blocked. A first map whose frame withdraws the cache grant
/// makes the acknowledgement wait for the held cache I/O; the tracker is busy in it (a probe is
/// not answered), and yet the `PeerState` has been received and the queries and watch are done.
#[tokio::test]
async fn the_publication_comes_before_the_cache_acknowledgement_blocks() {
    let mut rig = Rig::new("publish-first").await;
    rig.0.step::<Branch>(&Step::Query).await;
    let withdrawn = format!(
        r#"{{"Node": {}, "Peers": [{}]}}"#,
        self_json().replace(
            r#""CapMap": {"cache-network-maps": null}"#,
            r#""CapMap": {}"#
        ),
        P::new(2, 2).json()
    );
    let held = rig.0.writer.hold_io().await;
    rig.0
        .step::<Branch>(&Step::Map {
            open: SessionOpen::Fresh,
            frame: withdrawn,
            ack: true,
        })
        .await;
    until(
        "the PeerState went out, the queries and the watch are done",
        || {
            rig.0.published_so_far() == 1
                && rig.0.parked_answered().iter().all(|(_, done)| *done)
                && rig.0.watch_updated()
        },
    )
    .await;
    let probe = std::future::IntoFuture::into_future(rig.0.tracker.ask(Probe));
    tokio::pin!(probe);
    tokio::select! {
        _ = &mut probe => panic!("the tracker is not blocked in the acknowledgement"),
        _ = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    assert_eq!(rig.0.published_so_far(), 1, "the PeerState went out");
    let answered = rig.0.parked_answered();
    assert!(answered.iter().all(|(_, done)| *done), "{answered:?}");
    assert!(rig.0.watch_updated());
    drop(held);
    probe.await.expect("alive");
}

// ---- the epoch fence for the timer and the clock -----------------------------------------

/// An authority trusting every one of `signers`.
fn authority_of(signers: &[ed25519_dalek::SigningKey]) -> ts_tka::Authority {
    ts_tka::Authority::from_state(
        ts_tka::AumHash([0; 32]),
        ts_tka::State {
            keys: signers
                .iter()
                .map(|signer| ts_tka::Key {
                    kind: ts_tka::KeyKind::Ed25519,
                    votes: 1,
                    public: signer.verifying_key().to_bytes().to_vec(),
                })
                .collect(),
        },
    )
}

/// A map of A (signed by the first key) and B (signed by the second) is installed with a cache
/// acknowledgement under an authority trusting both. A logout then moves the shared epoch cell, and
/// before its `Reset` reaches the tracker the authority cell holds one the stopped sync committed:
/// it rejects A. `step` is the notification that arrives in that window.
async fn the_old_map_is_not_judged_between_the_epoch_move_and_the_reset(step: Step, name: &str) {
    let mut rig = Rig::new(name).await;
    rig.0
        .write_authority(Some(Arc::new(authority_of(&[trusted(), other_trusted()]))))
        .await;
    let o = rig
        .fresh(whole(&[
            P::new(2, 2).signed(&trusted()),
            P::new(3, 3).signed(&other_trusted()),
        ]))
        .await;
    assert_eq!(up(&o), ["2", "3"]);
    assert_eq!(o.cache, "peers=[2, 3] dns=None");

    let moved = rig.0.epoch.next();
    rig.0.epoch_tx.send_replace(moved);
    rig.0
        .write_authority(Some(Arc::new(authority_of(&[other_trusted()]))))
        .await;
    let o = rig.step(step).await;
    assert!(o.states.is_empty(), "nothing published: {:?}", o.states);
    assert_eq!(o.installed.len(), 2, "nothing evicted: {:?}", o.installed);
    assert_eq!(o.watched, ["node2", "node3"]);
    assert_eq!(o.cache, "peers=[2, 3] dns=None", "no cache write");

    // The Reset the runner publishes behind the epoch move withdraws everything.
    let o = rig.step(Step::Logout).await;
    assert_eq!(del(&o), ["2", "3"]);
    assert!(o.installed.is_empty());
}

/// Timer: the expiry timer's pass does not judge the old map under the new authority.
#[tokio::test]
async fn timer_a_timer_pass_between_the_epoch_move_and_the_reset_judges_nothing() {
    the_old_map_is_not_judged_between_the_epoch_move_and_the_reset(Step::Timer, "timer-fence")
        .await;
}

/// Clock: neither does a change of control's clock (two hours ahead: a sample that leaves the
/// clock as it was is not acted on at all).
#[tokio::test]
async fn clock_a_clock_change_between_the_epoch_move_and_the_reset_judges_nothing() {
    the_old_map_is_not_judged_between_the_epoch_move_and_the_reset(
        Step::Sample { ahead: 7200 },
        "clock-fence",
    )
    .await;
}

// ---- per-signature admission at the installer, with distinct control IDs -----------------

/// The mixed batch of `tka_active_full_admits_only_authorized_in_mixed_batch`
/// (`tka_authority_watch_enables_then_clears_enforcement`,
/// `tka_authority_install_reevaluates_already_admitted_peers`), through the bus with a control ID
/// of its own for each row: a good signature, none, and the good one with its last byte flipped.
/// Under the lock only the good row is installed; with no lock all three; and when the lock comes
/// on the other two leave and when it goes off they return.
#[tokio::test]
async fn the_installer_admits_only_the_authorized_row_of_a_mixed_batch() {
    let mut rig = Rig::new("mixed-batch").await;
    let good = P::new(2, 2).signed(&trusted());
    let mut bad = P::new(4, 4).signed(&trusted());
    let sig = bad.sig.as_mut().unwrap();
    *sig.last_mut().unwrap() ^= 0xff;
    let batch = whole(&[good.clone(), P::new(3, 3), bad]);

    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig.fresh(batch.clone()).await;
    assert_eq!(up(&o), ["2"]);
    assert_eq!(o.watched, ["node2"]);
    assert_eq!(o.cache, "peers=[2] dns=None");

    let o = rig.step(Step::Authority(Lock::Off)).await;
    assert_eq!(up(&o), ["3", "4"], "no lock: every row is admitted");
    let o = rig.step(Step::Authority(Lock::Trusting)).await;
    assert_eq!(del(&o), ["3", "4"], "the lock evicts the other two");
    assert_eq!(o.watched, ["node2"]);
}

/// `tka_full_duplicate_stable_id_judges_each_node_on_its_own_signature`, through the bus: two
/// control IDs share one stable ID, one row signed and one not, the unsigned last. Under the lock
/// the signed row is installed and the unsigned one is not, whatever they share.
#[tokio::test]
async fn the_installer_judges_two_control_ids_of_one_stable_id_each_on_its_own_signature() {
    let mut rig = Rig::new("dup-stable").await;
    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig
        .fresh(whole(&[
            P::new(2, 2).signed(&trusted()).stable_as(9),
            P::new(3, 3).stable_as(9),
        ]))
        .await;
    assert_eq!(up(&o), ["2"]);
    assert!(
        o.installed.iter().all(|r| !r.starts_with("3:")),
        "the unsigned twin is not installed: {:?}",
        o.installed
    );
    assert_eq!(o.cache, "peers=[2] dns=None");
}

/// `tka_empty_keyset_authority_admits_all`, through the bus: a lock whose keyset is empty admits
/// every row (the brick guard), signed or not.
#[tokio::test]
async fn the_installer_admits_every_row_under_an_empty_keyset() {
    let mut rig = Rig::new("empty-keyset").await;
    rig.0
        .write_authority(Some(Arc::new(authority_of(&[]))))
        .await;
    let o = rig
        .fresh(whole(&[P::new(2, 2).signed(&trusted()), P::new(3, 3)]))
        .await;
    assert_eq!(up(&o), ["2", "3"]);
}

/// `a_locally_expired_successor_keeps_its_live_predecessor`, through the bus: B is A's rotation
/// successor and B's key is locally expired when the map is installed, so it does not obsolete A:
/// under the lock A is installed (B's broken key fails the lock).
#[tokio::test]
async fn the_installer_keeps_the_predecessor_of_an_expired_rotation_successor() {
    let mut rig = Rig::new("expired-successor").await;
    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig
        .fresh(whole(&[
            P::pivot(2, &trusted()),
            P::successor(3, &trusted()).expiring(-60),
        ]))
        .await;
    assert_eq!(up(&o), ["2"], "{:?}", o.installed);
    assert_eq!(o.watched, ["node2"]);
}

// ---- the in-place path through the running tracker ----------------------------------------------

/// What a map that only patched peers looks like to the tracker.
fn in_place_bits() -> LegacyBits {
    LegacyBits {
        cached_key_mismatch: false,
        peers: true,
        node: false,
        whole_netmap: false,
        rebuild_without_removal: true,
        control_time: None,
    }
}

/// A continuing patch of control peer `id`'s endpoint, folded on the rig's map, as an `Install` of
/// `epoch` with `ack`.
fn patch_install(
    rig: &Rig,
    id: i64,
    last: u8,
    epoch: Epoch,
    ack: Option<ts_control::NetmapCacheAck>,
) -> Install {
    let map = rig
        .0
        .folded
        .with_response(patched(&[Patch::of(id).endpoint(last)]).as_bytes())
        .expect("a frame");
    Install {
        epoch,
        open: SessionOpen::Continuing,
        blocked: false,
        map: Arc::new(map),
        cache_ack: ack,
        legacy: in_place_bits(),
        update: None,
    }
}

/// A frame of patches installs in place: one row changed, published and acknowledged, no whole set
/// judged.
#[tokio::test]
async fn a_patch_frame_is_installed_in_place_and_publishes_the_changed_row_only() {
    let mut rig = Rig::new("delta-basic").await;
    rig.fresh(whole(&[P::new(2, 2), P::new(3, 3)])).await;
    let judged = rig.probe().await.whole_sets;

    let o = rig.cont(patched(&[Patch::of(2).endpoint(150)])).await;
    assert_eq!(up(&o), ["2"]);
    assert!(del(&o).is_empty());
    assert!(row(&o, 2).contains("eps=[192.0.2.150:41641]"), "{o:?}");
    assert!(o.watch_changed);
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
    assert_eq!(
        rig.probe().await.whole_sets,
        judged,
        "nothing was judged whole"
    );
}

/// Go patchifies a known peer before trying the incremental path
/// (control/controlclient/map.go:210,277-355). The folded difference decides here.
#[tokio::test]
async fn a_liveness_only_replacement_updates_the_watch_in_place() {
    let mut rig = Rig::new("delta-watch").await;
    rig.fresh(whole(&[P::new(2, 2).online(true)])).await;
    let judged = rig.probe().await.whole_sets;
    rig.cont(changed(&[P::new(2, 2).online(false).last_seen(-60)]))
        .await;
    assert_eq!(rig.probe().await.whole_sets, judged);
    let expected = &rig.0.folded.peers[&2];
    let watch = rig.0.watch_rx.borrow();
    assert_eq!(watch.len(), 1);
    assert_eq!(watch[0].online, Some(false));
    assert!(expected.last_seen.is_some());
    assert_eq!(watch[0].last_seen, expected.last_seen);
}

/// A patch that changes no installed row is quiet: no `PeerState`, the watch refreshed and the
/// cache acknowledged, and still in place.
#[tokio::test]
async fn a_patch_that_changes_nothing_is_quiet_acknowledged_and_in_place() {
    let mut rig = Rig::new("delta-quiet").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    rig.cont(dns_only(1)).await;
    let judged = rig.probe().await.whole_sets;
    for (frame, what) in [
        (
            patched(&[Patch::of(99).endpoint(9)]),
            "a peer not installed",
        ),
        (patched(&[Patch::of(2).derp(3)]), "the home DERP it has"),
    ] {
        let o = rig.cont(frame).await;
        assert!(o.states.is_empty(), "{what}: no PeerState");
        assert!(o.watch_changed, "{what}: the watch is refreshed");
        assert_eq!(
            o.cache, "peers=[2] dns=Some([\"dns1.example.ts.net\"])",
            "{what}"
        );
    }
    assert_eq!(rig.probe().await.whole_sets, judged, "in place");
}

/// In place, the order is the whole path's: the watch is updated and then the `PeerState` goes
/// out (the acknowledgement follows, as for the whole path: both end in the one handler). The bus
/// is held up so the publication waits; the watch is already updated while it does.
#[tokio::test]
async fn an_in_place_install_updates_the_watch_before_it_publishes() {
    let env = plugged_env();
    let mut rig = Rig(Harness::with_env("delta-order", env.clone()).await, None);
    rig.fresh(whole(&[P::new(2, 2), P::new(3, 3)])).await;
    let judged = rig.probe().await.whole_sets;
    let published = rig.0.published_so_far();
    let held = plug_bus(&env).await;

    let install = patch_install(&rig, 2, 150, rig.0.epoch, None);
    rig.0.tracker.tell(install).await.expect("alive");
    until("the watch is updated", || rig.0.watch_updated()).await;
    assert!(bus_is_full(&env));
    assert_eq!(
        rig.0.published_so_far(),
        published,
        "the publication is blocked"
    );

    held.open();
    until("the PeerState is delivered", || {
        rig.0.published_so_far() == published + 1
    })
    .await;
    assert_eq!(rig.probe().await.whole_sets, judged, "and it was in place");
}

/// A map of an epoch the runner has left is dropped whole on both install paths, acknowledgement
/// and profile table included, and the `Reset` behind it withdraws what the old session installed.
#[tokio::test]
async fn a_map_of_a_left_epoch_is_dropped_whole_on_both_install_paths() {
    let mut rig = Rig::new("stale-install").await;
    let with_profile = |peers: &[P], name: &str| {
        format!(
            r#"{{"Node": {}, "Peers": [{}], "UserProfiles": [{{"ID": 1, "LoginName": "{name}"}}]}}"#,
            self_json(),
            peers.iter().map(P::json).collect::<Vec<_>>().join(", ")
        )
    };
    let o = rig
        .fresh(with_profile(
            &[P::new(2, 2), P::new(3, 3)],
            "old@example.com",
        ))
        .await;
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
    let (judged, before) = (rig.probe().await.whole_sets, rig.probe().await);
    assert_eq!(before.profiles, [(1, "old@example.com".to_string())]);

    // The runner left the epoch; its `Reset` has not reached the tracker.
    let old = rig.0.epoch;
    rig.0.epoch = old.next();
    rig.0.epoch_tx.send_replace(rig.0.epoch);

    // The in-place path: a patch of the old epoch.
    let ack = rig.0.writer.fold(
        patched(&[Patch::of(2).endpoint(150)]).as_bytes(),
        chrono::DateTime::UNIX_EPOCH,
    );
    let install = patch_install(&rig, 2, 150, old, ack);
    rig.0.tracker.tell(install).await.expect("alive");

    // The whole path: a map of the old epoch with another peer set and another profile.
    let folded = Arc::new(
        Arc::<FoldedMap>::default()
            .with_response(with_profile(&[P::new(4, 4)], "stale@example.com").as_bytes())
            .expect("a frame"),
    );
    let (_update, install) =
        map_messages(&mut rig.0.projection, SessionOpen::Fresh, folded, None, old);
    rig.0.tracker.tell(install).await.expect("alive");

    let o = rig.0.observe().await;
    assert!(o.states.is_empty(), "nothing published: {:?}", o.states);
    assert_eq!(o.installed.len(), 2);
    assert!(row(&o, 2).contains("eps=[192.0.2.102:41641]"), "{o:?}");
    assert_eq!(o.cache, "peers=[2, 3] dns=None", "no acknowledgement");
    let after = rig.probe().await;
    assert_eq!(after.whole_sets, judged, "judged nothing");
    assert_eq!(
        after.profiles, before.profiles,
        "the profile table is the old one"
    );

    let o = rig.step(Step::Logout).await;
    assert_eq!(del(&o), ["2", "3"]);
}

/// The first install after a logout is whole: nothing of the old session is left to patch.
#[tokio::test]
async fn the_first_install_after_a_reset_is_admitted_whole() {
    let mut rig = Rig::new("after-reset").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    rig.step(Step::Logout).await;
    let judged = rig.probe().await.whole_sets;
    // A continuing map of the new epoch (the runner never sends one first, but the tracker must
    // not take it for a patch of a map it no longer holds).
    let o = rig.cont(whole(&[P::new(2, 2), P::new(3, 3)])).await;
    assert_eq!(up(&o), ["2", "3"]);
    assert_eq!(rig.probe().await.whole_sets, judged + 1);
    let o = rig.cont(patched(&[Patch::of(3).endpoint(150)])).await;
    assert_eq!(up(&o), ["3"]);
    assert_eq!(rig.probe().await.whole_sets, judged + 1, "then in place");
}

/// The session's profile table: kept by a continuing map that restates none, extended by one that
/// carries profiles, and replaced by the next session's opening map.
#[tokio::test]
async fn the_profile_table_follows_the_session_not_the_install_path() {
    let mut rig = Rig::new("profiles").await;
    let profile =
        |id: i64, name: &str| format!(r#""UserProfiles": [{{"ID": {id}, "LoginName": "{name}"}}]"#);
    rig.fresh(format!(
        r#"{{"Node": {}, "Peers": [{}], {}}}"#,
        self_json(),
        P::new(2, 2).json(),
        profile(1, "a@example.com")
    ))
    .await;
    assert_eq!(
        rig.probe().await.profiles,
        [(1, "a@example.com".to_string())]
    );

    let table = rig.probe().await.table;
    assert_ne!(table, 0);

    rig.cont(patched(&[Patch::of(2).endpoint(150)])).await;
    let probed = rig.probe().await;
    assert_eq!(
        probed.profiles,
        [(1, "a@example.com".to_string())],
        "an in-place install keeps the table"
    );
    assert_eq!(probed.table, table, "and does not rebuild it");
    rig.cont(dns_only(1)).await;
    let probed = rig.probe().await;
    assert_eq!(
        probed.profiles,
        [(1, "a@example.com".to_string())],
        "so does a whole install of a map that carries none"
    );
    assert_eq!(probed.table, table, "and does not rebuild it either");
    rig.cont(format!("{{{}}}", profile(2, "b@example.com")))
        .await;
    assert_eq!(
        rig.probe().await.profiles,
        [
            (1, "a@example.com".to_string()),
            (2, "b@example.com".to_string())
        ],
        "a frame with profiles changes the table"
    );

    rig.fresh(whole(&[P::new(2, 2)])).await;
    assert!(
        rig.probe().await.profiles.is_empty(),
        "the next session's opening map has the profiles it carries, none"
    );
}

/// What the install path does after each pass that judges the installed rows again: a pass that
/// changed a row ends the record (the next patch is admitted whole, and the one after is in place);
/// a pass that changed none does not.
#[tokio::test]
async fn a_patch_after_a_pass_over_the_installed_rows() {
    let (a, b) = (
        P::new(2, 2).expiring(3600).signed(&trusted()),
        P::new(3, 3).signed(&trusted()),
    );
    let patch = |last| patched(&[Patch::of(3).endpoint(last)]);
    // (the step, whether the next patch is admitted whole, what it is)
    let cases: [(&str, Step, bool); 4] = [
        ("a timer pass that found nothing", Step::Timer, false),
        (
            "a clock sample that expired a row",
            Step::Sample { ahead: 7200 },
            true,
        ),
        (
            "the authority replaced",
            Step::Authority(Lock::Trusting),
            true,
        ),
        ("the lock turned off", Step::Authority(Lock::Off), true),
    ];
    for (i, (what, step, whole_next)) in cases.into_iter().enumerate() {
        let mut rig = Rig::new(&format!("delta-after-{i}")).await;
        rig.step(Step::Authority(Lock::Trusting)).await;
        rig.fresh(whole(&[a.clone(), b.clone()])).await;
        rig.cont(patch(150)).await;
        let judged = rig.probe().await.whole_sets;

        rig.step(step).await;
        let o = rig.cont(patch(151)).await;
        assert_eq!(up(&o), ["3"], "{what}");
        // The pass itself judged the installed rows once.
        let expected = judged + 1 + usize::from(whole_next);
        assert_eq!(rig.probe().await.whole_sets, expected, "{what}");
        let o = rig.cont(patch(152)).await;
        assert!(row(&o, 3).contains("eps=[192.0.2.152:41641]"), "{what}");
        assert_eq!(
            rig.probe().await.whole_sets,
            expected,
            "{what}: then in place"
        );
    }
}

/// Go's `TestNetmapExpiryTimerPreservesPeerDeltas` (`ipn/ipnlocal/local_test.go`): the expiry
/// pass runs over the peers as the deltas left them, so a patch survives it.
#[tokio::test]
async fn the_expiry_passes_keep_what_the_patches_set() {
    let mut rig = Rig::new("timer-keeps-deltas").await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600), P::new(3, 3)]))
        .await;
    rig.cont(patched(&[Patch::of(3).endpoint(150).derp(7)]))
        .await;
    rig.cont(online_change(&[(3, true)])).await;

    // Control's clock jumps: A's key expired, and the pass flags it.
    let o = rig.step(Step::Sample { ahead: 7200 }).await;
    assert_eq!(up(&o), ["2"]);
    assert!(row(&o, 2).contains(",x=1,"));
    for step in [Step::Timer, Step::Timer] {
        let o = rig.step(step).await;
        assert!(o.states.is_empty(), "a repeat pass changes nothing");
        let three = row(&o, 3);
        assert!(three.contains("eps=[192.0.2.150:41641]"), "{three}");
        assert!(
            three.contains("home=7") && three.contains(",on=1,"),
            "{three}"
        );
    }
}

/// A cold-start replay carries control's clock in the cached frame (the runner's cell holds no
/// sample yet): the install applies it before it judges the peers.
#[tokio::test]
async fn a_replayed_maps_own_control_time_is_applied_before_its_peers_are_judged() {
    let mut rig = Rig::new("legacy-control-time").await;
    let now = after(0);
    let folded = Arc::<FoldedMap>::default()
        .with_response(
            resolve(
                &whole(&[P::new(2, 2).expiring(3600), P::new(3, 3)]),
                &mut Default::default(),
            )
            .as_bytes(),
        )
        .expect("a frame");
    let install = Install {
        epoch: rig.0.epoch,
        open: SessionOpen::Fresh,
        blocked: false,
        map: Arc::new(folded),
        cache_ack: None,
        legacy: LegacyBits {
            control_time: Some(now + chrono::TimeDelta::seconds(7200)),
            ..in_place_bits()
        },
        update: None,
    };
    rig.0.tracker.tell(install).await.expect("alive");
    let o = rig.0.observe().await;
    assert!(
        row(&o, 2).contains(",x=1,"),
        "A expired by control's clock: {o:?}"
    );
    assert!(row(&o, 3).contains(",x=0,"));
}

// ---- the runner's merge of held maps, and what it tells the bus ----------------------------------

/// The runner's own pairs for two frames of one session, as `on_map_frame` builds them: each frame
/// folded on the one before, with the cache acknowledgement the writer gives it.
fn session_pairs<const N: usize>(
    rig: &mut Rig,
    frames: [(SessionOpen, String); N],
) -> [(StateUpdate, Install); N] {
    let mut base = Arc::<FoldedMap>::default();
    frames.map(|(open, frame)| {
        let folded = Arc::new(
            match open {
                SessionOpen::Fresh => Arc::<FoldedMap>::default(),
                _ => base.clone(),
            }
            .with_response(frame.as_bytes())
            .expect("a frame"),
        );
        base = folded.clone();
        let ack = rig
            .0
            .writer
            .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH);
        map_messages(&mut rig.0.projection, open, folded, ack, rig.0.epoch)
    })
}

/// A merged install stands for both maps: it opens the session when the earlier one did (so the
/// tracker installs it whole, not as a delta of a map it never held), it restates what either
/// restated, and it acknowledges both frames to the cache.
#[tokio::test]
async fn a_merged_install_opens_the_session_restates_both_and_acknowledges_both_frames() {
    let mut rig = Rig::new("merge-open").await;
    let [(first, earlier), (second, later)] = session_pairs(
        &mut rig,
        [
            (SessionOpen::Fresh, whole(&[P::new(2, 2), P::new(3, 3)])),
            (SessionOpen::Continuing, changed(&[P::new(4, 4)])),
        ],
    );
    let merged = crate::compat::merge(first, second).expect("the updates merge");
    let install = earlier.merged_with(later, &merged);
    assert_eq!(
        install.open,
        SessionOpen::Fresh,
        "the earlier map opened the session"
    );
    assert!(
        install.legacy.node && install.legacy.peers,
        "{:?}",
        install.legacy
    );

    assert!(test_support::publish_map(&rig.0.env, Arc::new(merged), install).await);
    rig.0.settle().await;
    let o = rig.0.observe().await;
    assert_eq!(up(&o), ["2", "3", "4"], "installed whole");
    assert_eq!(
        o.cache, "peers=[2, 3, 4] dns=None",
        "the later acknowledgement stood for the earlier frame: the cache was written"
    );
}

/// The merged map's open is the earlier one's unless the earlier only continued.
#[tokio::test]
async fn a_merged_install_takes_the_later_open_when_the_earlier_only_continued() {
    let mut rig = Rig::new("merge-continuing").await;
    let [(first, earlier), (second, later)] = session_pairs(
        &mut rig,
        [
            (SessionOpen::Continuing, changed(&[P::new(2, 2)])),
            (SessionOpen::Continuing, changed(&[P::new(3, 3)])),
        ],
    );
    let merged = crate::compat::merge(first, second).expect("the updates merge");
    let install = earlier.merged_with(later, &merged);
    assert_eq!(install.open, SessionOpen::Continuing);
    assert!(!install.legacy.node, "neither restated the self node");

    // A continuing map and then one that opens a session: the merged map opens it.
    let mut rig = Rig::new("merge-continuing-then-fresh").await;
    let [(first, earlier), (second, later)] = session_pairs(
        &mut rig,
        [
            (SessionOpen::Continuing, changed(&[P::new(2, 2)])),
            (SessionOpen::Fresh, whole(&[P::new(3, 3)])),
        ],
    );
    let merged = crate::compat::merge(first, second).expect("the updates merge");
    let install = earlier.merged_with(later, &merged);
    assert_eq!(install.open, SessionOpen::Fresh);
}

/// A pair the merge refuses (the later one carries control's time) goes through the hold as two
/// entries, in the order they arrived, each with its own update and its own `Install`; releasing
/// them delivers both, oldest first, and the tracker ends on the later map.
#[tokio::test]
async fn a_refused_merge_holds_and_delivers_both_pairs_in_order() {
    let mut rig = Rig::new("hold-refused").await;
    let [(first, earlier), (mut second, later)] = session_pairs(
        &mut rig,
        [
            (SessionOpen::Fresh, whole(&[P::new(2, 2)])),
            (SessionOpen::Continuing, whole(&[P::new(3, 3)])),
        ],
    );
    second.control_time = Some(chrono::DateTime::UNIX_EPOCH);
    let mut hold = test_support::Hold::new(rig.0.env.clone());
    hold.hold(Arc::new(first), earlier);
    hold.hold(Arc::new(second), later);

    assert_eq!(hold.held_maps(), 2);
    let ids = |peers: &ts_control::PeerMap| peers.keys().copied().collect::<Vec<_>>();
    let held = hold.held();
    assert_eq!(held.len(), 2, "the merge was refused: two entries");
    assert_eq!(held[0].1.open, SessionOpen::Fresh);
    assert_eq!(held[1].1.open, SessionOpen::Continuing);
    assert_eq!(
        ids(&held[0].1.map.peers),
        [2],
        "the earlier install is whole"
    );
    assert_eq!(ids(&held[1].1.map.peers), [3]);
    assert!(held[0].0.control_time.is_none() && held[1].0.control_time.is_some());
    assert!(
        matches!(&held[0].0.peer_update, Some(ts_control::PeerUpdate::Full(rows))
            if rows.iter().map(|r| r.id).eq([2]))
            && matches!(&held[1].0.peer_update, Some(ts_control::PeerUpdate::Rebuild { all, .. })
            if all.keys().copied().eq([3]))
    );

    hold.release().await;
    let o = rig.0.observe().await;
    assert_eq!(o.states.len(), 2, "both installs reached the tracker");
    assert_eq!(up(&o), ["2", "3"]);
    assert_eq!(del(&o), ["2"], "the later map replaced the earlier one");
    assert_eq!(o.installed.len(), 1);
}

/// Two continuing patches held while a sync ran, against a baseline the tracker already holds,
/// merge into one pair: one update, one `Install` that carries both patches and the later
/// acknowledgement, and the tracker applies it in place: no whole set is judged.
#[tokio::test]
async fn two_held_patches_release_as_one_install_applied_in_place() {
    let mut rig = Rig::new("hold-patches").await;
    let [(base, opening), (a, patch_a), (b, patch_b)] = session_pairs(
        &mut rig,
        [
            (SessionOpen::Fresh, whole(&[P::new(2, 2), P::new(3, 3)])),
            (
                SessionOpen::Continuing,
                patched(&[Patch::of(2).endpoint(150)]),
            ),
            (
                SessionOpen::Continuing,
                patched(&[Patch::of(3).endpoint(151)]),
            ),
        ],
    );
    assert!(patch_a.cache_ack.is_some() && patch_b.cache_ack.is_some());
    assert!(test_support::publish_map(&rig.0.env, Arc::new(base), opening).await);
    // A continuing map goes in place against a map the tracker held as the fold's own: one more.
    rig.0.observe().await;
    let judged = rig.probe().await.whole_sets;

    let mut hold = test_support::Hold::new(rig.0.env.clone());
    hold.hold(Arc::new(a), patch_a);
    hold.hold(Arc::new(b), patch_b);
    assert_eq!(hold.held_maps(), 2);
    let held = hold.held();
    assert_eq!(held.len(), 1, "the two patches merged");
    assert_eq!(held[0].1.open, SessionOpen::Continuing);
    assert!(held[0].1.cache_ack.is_some(), "the later acknowledgement");

    hold.release().await;
    let o = rig.0.observe().await;
    assert_eq!(o.states.len(), 1, "one install, one state");
    assert_eq!(up(&o), ["2", "3"], "both patches landed");
    assert!(
        row(&o, 2).contains("eps=[192.0.2.150:41641]"),
        "{:?}",
        o.installed
    );
    assert!(
        row(&o, 3).contains("eps=[192.0.2.151:41641]"),
        "{:?}",
        o.installed
    );
    assert_eq!(
        o.cache, "peers=[2, 3] dns=None",
        "the cache was acknowledged"
    );
    assert_eq!(
        rig.probe().await.whole_sets,
        judged,
        "applied in place: no whole set judged"
    );
}

/// An update the bus refuses is reported: the runner's `publish_map` is true only when both the
/// update and the `Install` were taken. The bus is held up so that the update is taken and the
/// `Install` waits for the broker's mailbox; then the bus dies.
#[tokio::test]
async fn publishing_a_map_reports_an_install_the_bus_did_not_take() {
    let env = plugged_env();
    let mut rig = Rig(
        Harness::with_env("publish-refused", env.clone()).await,
        None,
    );
    let [(update, install), _] = session_pairs(
        &mut rig,
        [
            (SessionOpen::Fresh, whole(&[P::new(2, 2)])),
            (SessionOpen::Continuing, "{}".to_string()),
        ],
    );
    let held = plug_bus(&env).await;
    // Free exactly one mailbox slot. No other publisher runs, so polling the pair
    // until pending with that slot taken proves the update went in and Install waits.
    held.gate.add_permits(1);
    until("one mailbox slot available", || !bus_is_full(&env)).await;
    let publishing = test_support::publish_map(&env, Arc::new(update), install);
    tokio::pin!(publishing);
    assert!(futures::poll!(&mut publishing).is_pending());
    assert!(bus_is_full(&env), "the broker accepted StateUpdate");
    env.bus.kill();
    assert!(!publishing.await, "the Install was refused");
}

/// And a bus that takes both is reported true.
#[tokio::test]
async fn publishing_a_map_the_bus_took_is_reported_true() {
    let mut rig = Rig::new("publish-taken").await;
    let [(update, install), _] = session_pairs(
        &mut rig,
        [
            (SessionOpen::Fresh, whole(&[P::new(2, 2)])),
            (SessionOpen::Continuing, "{}".to_string()),
        ],
    );
    assert!(test_support::publish_map(&rig.0.env, Arc::new(update), install).await);
}

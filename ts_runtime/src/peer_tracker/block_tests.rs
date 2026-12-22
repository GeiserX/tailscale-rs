//! What the peer tracker does with the control runner's verdict that the tunnel is blocked (an
//! expired key, a re-authentication, a removed node): a [`Block`] withdraws at once, a [`Reset`]
//! never lifts it, only an [`Install`] the tracker accepts does, and every snapshot says which it
//! is. The clock offset the dataplane judges new claims by is written here.

use std::sync::Arc;

use kameo::{
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use tokio::sync::watch;
use ts_control::{ControlTimeSample, Epoch, FoldedMap, Node, SessionOpen};

use super::{
    Block, ControlTimeChanged, GetStatus, Install, LegacyBits, PeerState, PeerTracker,
    RepublishState, Reset, local_now, test_clock,
    tka_tests::{peer_node, test_env},
};
use crate::{dataplane::PeerDiscoKeyAdvertisement, env::Env};

/// Records every [`PeerState`] the tracker publishes, and the marks published after them.
struct Tap {
    seen: Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>,
    marks: watch::Sender<u32>,
}

#[derive(Clone)]
struct Mark(u32);

impl kameo::Actor for Tap {
    type Args = (
        Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>,
        watch::Sender<u32>,
    );
    type Error = crate::Error;
    async fn on_start((seen, marks): Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self { seen, marks })
    }
}

impl Message<Arc<PeerState>> for Tap {
    type Reply = ();
    async fn handle(&mut self, state: Arc<PeerState>, _: &mut Context<Self, ()>) {
        self.seen.lock().unwrap().push(state);
    }
}

impl Message<Mark> for Tap {
    type Reply = ();
    async fn handle(&mut self, mark: Mark, _: &mut Context<Self, ()>) {
        self.marks.send_replace(mark.0);
    }
}

fn node(stable: &str, id: i64, key: u8) -> Node {
    Node {
        id,
        ..peer_node(stable, [key; 32], Vec::new())
    }
}

/// A map with self node `own` (key `[1; 32]`) and `peers`, as the control runner publishes it.
fn install(epoch: Epoch, blocked: bool, peers: &[Node]) -> Install {
    Install {
        epoch,
        open: SessionOpen::Fresh,
        blocked,
        map: Arc::new(FoldedMap {
            self_node: Some(Arc::new(node("self", 1, 1))),
            peers: Arc::new(
                peers
                    .iter()
                    .map(|row| (row.id, Arc::new(row.clone())))
                    .collect(),
            ),
            ..FoldedMap::default()
        }),
        cache_ack: None,
        legacy: LegacyBits {
            peers: true,
            node: true,
            whole_netmap: true,
            ..LegacyBits::default()
        },
        update: None,
    }
}

struct Rig {
    tracker: ActorRef<PeerTracker>,
    tap: ActorRef<Tap>,
    env: Env,
    seen: Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>,
    marks: watch::Sender<u32>,
    /// The control runner's epoch cell.
    epoch: watch::Sender<Epoch>,
    time: watch::Sender<Option<ControlTimeSample>>,
}

impl Rig {
    async fn start() -> Self {
        let env = test_env();
        let epoch = watch::Sender::new(Epoch::initial());
        let (time, time_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            watch::channel(None).1,
            time_rx,
            epoch.subscribe(),
        ));
        let seen: Arc<std::sync::Mutex<Vec<Arc<PeerState>>>> = Default::default();
        let marks = watch::Sender::new(0);
        let tap = Tap::spawn((seen.clone(), marks.clone()));
        env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
        env.subscribe::<Mark>(&tap).await.unwrap();
        // The tracker's `on_start` has run once it answers.
        tracker.ask(RepublishState).await.unwrap();
        let rig = Self {
            tracker,
            tap,
            env,
            seen,
            marks,
            epoch,
            time,
        };
        rig.settle().await;
        rig.seen.lock().unwrap().clear();
        rig
    }

    /// Everything the tracker published so far, once the tap has taken all of it.
    async fn settle(&self) -> Vec<Arc<PeerState>> {
        let mark = *self.marks.borrow() + 1;
        self.env.publish(Mark(mark)).await.unwrap();
        self.marks
            .subscribe()
            .wait_for(|seen| *seen >= mark)
            .await
            .unwrap();
        let _ = &self.tap;
        self.seen.lock().unwrap().clone()
    }

    /// The snapshots published since the last call.
    async fn drain(&self) -> Vec<Arc<PeerState>> {
        let all = self.settle().await;
        self.seen.lock().unwrap().clear();
        all
    }

    /// The stamps `RepublishState` puts on the current state.
    async fn stamps(&self) -> (bool, Option<ts_keys::NodePublicKey>) {
        self.tracker.ask(RepublishState).await.unwrap();
        let state = self.drain().await.pop().expect("a snapshot");
        (state.withdrawn, state.self_key)
    }
}

const OWN: [u8; 32] = [1; 32];

fn own_key() -> ts_keys::NodePublicKey {
    OWN.into()
}

/// A block withdraws the tunnel with a snapshot of the peers as they are, once: a second block
/// changes nothing and publishes nothing. (Go blocks the engine once, at `enterStateLocked`.)
#[tokio::test]
async fn a_block_withdraws_at_once_and_a_repeat_publishes_nothing() {
    let rig = Rig::start().await;
    rig.tracker
        .ask(install(Epoch::initial(), false, &[node("a", 2, 2)]))
        .await
        .unwrap();
    let first = rig.drain().await;
    assert!(!first.last().unwrap().withdrawn);

    rig.tracker
        .ask(Block {
            epoch: Epoch::initial(),
        })
        .await
        .unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 1);
    let state = &published[0];
    assert!(state.withdrawn);
    assert!(state.upserts.is_empty() && state.deletions.is_empty());
    assert_eq!(state.peers.peers().len(), 1, "the rows stay for status");
    assert_eq!(state.self_key, Some(own_key()));

    rig.tracker
        .ask(Block {
            epoch: Epoch::initial(),
        })
        .await
        .unwrap();
    assert!(rig.drain().await.is_empty(), "a repeat is not a change");
}

/// A block applies whatever its epoch: it can only withdraw, and the ordered stream puts any older
/// one before the reset that ends its epoch.
#[tokio::test]
async fn a_block_applies_whatever_its_epoch() {
    for epoch in [Epoch::initial(), Epoch::initial().next().next()] {
        let rig = Rig::start().await;
        rig.epoch.send_replace(Epoch::initial().next());
        rig.tracker.ask(Block { epoch }).await.unwrap();
        assert!(rig.stamps().await.0, "a block of {epoch:?} withdraws");
    }
}

/// A map the tracker accepts, stamped blocked, publishes a withdrawn snapshot that still carries
/// the map's peers and self key; so does a later change of the peer set while blocked.
#[tokio::test]
async fn peer_changes_while_blocked_are_installed_and_published_withdrawn() {
    let rig = Rig::start().await;
    rig.tracker
        .ask(install(Epoch::initial(), true, &[node("a", 2, 2)]))
        .await
        .unwrap();
    rig.tracker
        .ask(install(Epoch::initial(), true, &[node("b", 3, 3)]))
        .await
        .unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 2);
    assert!(published.iter().all(|state| state.withdrawn));
    let last = published.last().unwrap();
    assert_eq!(last.upserts.len(), 1, "b is installed");
    assert_eq!(last.deletions.len(), 1, "a is removed");
    assert_eq!(last.self_key, Some(own_key()));
}

/// The way back is an accepted map stamped live: the snapshot says so even when the map changed
/// no peer and restated nothing the publication rule looks at.
#[tokio::test]
async fn an_accepted_install_unblocks_and_publishes_even_with_no_peer_change() {
    let rig = Rig::start().await;
    let peers = [node("a", 2, 2)];
    rig.tracker
        .ask(install(Epoch::initial(), false, &peers))
        .await
        .unwrap();
    rig.tracker
        .ask(Block {
            epoch: Epoch::initial(),
        })
        .await
        .unwrap();
    rig.drain().await;

    let mut live = install(Epoch::initial(), false, &peers);
    live.legacy = LegacyBits::default();
    rig.tracker.ask(live.clone()).await.unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 1);
    assert!(!published[0].withdrawn);
    assert_eq!(published[0].self_key, Some(own_key()));

    // The same stamp again changes nothing.
    rig.tracker.ask(live).await.unwrap();
    assert!(rig.drain().await.is_empty());
}

/// A map that restates the peers and no self node still lifts the block, and its snapshot says so.
#[tokio::test]
async fn an_unblocking_map_with_no_new_self_node_publishes() {
    let rig = Rig::start().await;
    let peers = [node("a", 2, 2)];
    rig.tracker
        .ask(install(Epoch::initial(), false, &peers))
        .await
        .unwrap();
    rig.tracker
        .ask(Block {
            epoch: Epoch::initial(),
        })
        .await
        .unwrap();
    rig.drain().await;

    let mut live = install(Epoch::initial(), false, &peers);
    live.legacy = LegacyBits {
        peers: true,
        ..LegacyBits::default()
    };
    rig.tracker.ask(live).await.unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 1);
    assert!(!published[0].withdrawn);
}

/// A map the tracker refuses cannot unblock: one of an epoch the runner has left, and one with no
/// self node (Go has no netmap without a self node to judge; here it is dropped whole).
#[tokio::test]
async fn a_refused_install_does_not_unblock() {
    let rig = Rig::start().await;
    rig.tracker
        .ask(install(Epoch::initial(), false, &[node("a", 2, 2)]))
        .await
        .unwrap();
    rig.tracker
        .ask(Block {
            epoch: Epoch::initial(),
        })
        .await
        .unwrap();

    let mut selfless = install(Epoch::initial(), false, &[]);
    selfless.map = Arc::new(FoldedMap::default());
    rig.tracker.ask(selfless).await.unwrap();
    assert!(rig.stamps().await.0, "no self node");

    rig.epoch.send_replace(Epoch::initial().next());
    rig.tracker
        .ask(install(Epoch::initial(), false, &[node("a", 2, 2)]))
        .await
        .unwrap();
    assert!(rig.stamps().await.0, "an epoch the runner left");
}

/// A reset ends the session's rows but never the block, and its snapshot (published when a
/// deletion or the silent-disco attribute needs one) says so with no self key.
#[tokio::test]
async fn a_reset_keeps_the_block_and_its_snapshot_is_stamped() {
    let rig = Rig::start().await;
    rig.tracker
        .ask(install(Epoch::initial(), false, &[node("a", 2, 2)]))
        .await
        .unwrap();
    rig.tracker
        .ask(Block {
            epoch: Epoch::initial(),
        })
        .await
        .unwrap();
    rig.drain().await;

    rig.tracker
        .ask(Reset {
            epoch: Epoch::initial().next(),
        })
        .await
        .unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].deletions.len(), 1);
    assert!(published[0].withdrawn, "the reset does not lift the block");
    assert_eq!(published[0].self_key, None);
    assert_eq!(rig.stamps().await, (true, None));
}

/// A reset with nothing to withdraw publishes no snapshot; one that only retires a silent disco key
/// does, stamped.
#[tokio::test]
async fn a_reset_that_retires_only_a_silent_disco_key_is_stamped() {
    let rig = Rig::start().await;
    let mut map = install(Epoch::initial(), false, &[]);
    let mut silent = node("self", 1, 1);
    silent.cap_map.insert("silent-disco".into(), vec![]);
    map.map = Arc::new(FoldedMap {
        self_node: Some(Arc::new(silent)),
        ..FoldedMap::clone(&map.map)
    });
    rig.tracker.ask(map).await.unwrap();
    rig.drain().await;

    rig.tracker
        .ask(Reset {
            epoch: Epoch::initial().next(),
        })
        .await
        .unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 1, "the retiring self node was silent");
    assert!(published[0].deletions.is_empty());
    assert!(published[0].withdrawn);
    assert_eq!(published[0].self_key, None);

    rig.tracker
        .ask(Reset {
            epoch: Epoch::initial().next().next(),
        })
        .await
        .unwrap();
    assert!(rig.drain().await.is_empty(), "nothing left to withdraw");
    assert!(rig.stamps().await.0, "still blocked: only a map lifts it");
}

/// A logout of a healthy node withdraws the tunnel and empties the settings of its map, with and
/// without peers, until a map of the next session (Go v1.106.0 `ipn/ipnlocal/local.go:7194-7204,
/// 7491-7509,8890`).
#[tokio::test]
async fn a_logout_withdraws_until_the_next_live_map() {
    for peers in [vec![], vec![node("a", 2, 2)]] {
        let rig = Rig::start().await;
        rig.tracker
            .ask(install(Epoch::initial(), false, &peers))
            .await
            .unwrap();
        assert_eq!(rig.stamps().await, (false, Some(own_key())));

        let next = Epoch::initial().next();
        rig.epoch.send_replace(next);
        rig.tracker.ask(Reset { epoch: next }).await.unwrap();
        let published = rig.drain().await;
        assert_eq!(published.len(), 1);
        assert!(published[0].withdrawn);
        let map = published[0].map.as_ref().expect("the settings of no map");
        assert_eq!(map.dns_config, Some(ts_control::DnsConfig::default()));

        let late = install(Epoch::initial(), false, &peers);
        rig.tracker.ask(late).await.unwrap();
        assert_eq!(rig.stamps().await, (true, None), "a map of the old session");
        rig.tracker.ask(install(next, false, &peers)).await.unwrap();
        assert_eq!(rig.stamps().await, (false, Some(own_key())));
    }
}

/// A fresh epoch's first accepted map decides: stamped live it unblocks, and the self key is the
/// new map's.
#[tokio::test]
async fn after_a_reset_the_next_accepted_map_decides() {
    let rig = Rig::start().await;
    rig.tracker
        .ask(install(Epoch::initial(), true, &[node("a", 2, 2)]))
        .await
        .unwrap();
    let next = Epoch::initial().next();
    rig.epoch.send_replace(next);
    rig.tracker.ask(Reset { epoch: next }).await.unwrap();
    rig.drain().await;
    rig.tracker.ask(install(next, false, &[])).await.unwrap();
    assert_eq!(rig.stamps().await, (false, Some(own_key())));
}

/// Every snapshot the tracker publishes is stamped: the republish after a preference change, and
/// the one a TSMP disco-key advertisement causes.
#[tokio::test]
async fn every_publication_carries_the_stamps() {
    let rig = Rig::start().await;
    rig.tracker
        .ask(install(Epoch::initial(), true, &[node("a", 2, 2)]))
        .await
        .unwrap();
    let id = *rig
        .drain()
        .await
        .pop()
        .unwrap()
        .upserts
        .iter()
        .next()
        .unwrap();

    rig.tracker.ask(RepublishState).await.unwrap();
    rig.tracker
        .ask(PeerDiscoKeyAdvertisement {
            peer: id,
            key: ts_keys::DiscoKeyPair::new().public,
        })
        .await
        .unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 2);
    for state in published {
        assert_eq!((state.withdrawn, state.self_key), (true, Some(own_key())));
    }
}

/// The expiry timer's snapshot is stamped too (the row flips to expired while blocked).
#[tokio::test(start_paused = true)]
async fn the_expiry_timers_snapshot_carries_the_stamps() {
    let _clock = test_clock::install(local_now());
    let rig = Rig::start().await;
    let mut soon = node("a", 2, 2);
    soon.node_key_expiry = Some(local_now() + chrono::TimeDelta::seconds(30));
    rig.tracker
        .ask(install(Epoch::initial(), true, &[soon]))
        .await
        .unwrap();
    rig.drain().await;
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    rig.tracker.ask(super::ExpiryTimerFired).await.unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 1, "the row expired");
    assert_eq!(
        (published[0].withdrawn, published[0].self_key),
        (true, Some(own_key()))
    );
}

/// The offset the expiry manager holds is written where the dataplane reads it, before any
/// snapshot that depends on it: when a map carries a sample, and when a sample arrives alone.
#[tokio::test]
async fn the_clock_offset_is_shared_with_the_dataplane() {
    let rig = Rig::start().await;
    let offset = rig.env.clock_offset.subscribe();
    assert!(offset.borrow().is_zero());
    let sample = |ahead: i64| {
        let now = local_now();
        Some(ControlTimeSample {
            epoch: Epoch::initial(),
            control: now + chrono::TimeDelta::seconds(ahead),
            local_at_receive: now,
        })
    };

    rig.time.send_replace(sample(120));
    rig.tracker
        .ask(install(Epoch::initial(), false, &[node("a", 2, 2)]))
        .await
        .unwrap();
    assert_eq!(*offset.borrow(), chrono::TimeDelta::seconds(120));

    rig.time.send_replace(sample(-120));
    rig.tracker.ask(ControlTimeChanged).await.unwrap();
    assert_eq!(*offset.borrow(), chrono::TimeDelta::seconds(-120));

    // Within the manager's own tolerance the offset is zero again.
    rig.time.send_replace(sample(1));
    rig.tracker.ask(ControlTimeChanged).await.unwrap();
    assert!(offset.borrow().is_zero());
}

/// A correction of control's clock backwards publishes a snapshot with no change in it, so the
/// dataplane judges the claims it refused again; a correction forwards publishes nothing of its own
/// when no peer changes.
#[tokio::test]
async fn a_backward_correction_publishes_a_snapshot_for_the_refused_claims() {
    let rig = Rig::start().await;
    let sample = |ahead: i64| {
        let now = local_now();
        Some(ControlTimeSample {
            epoch: Epoch::initial(),
            control: now + chrono::TimeDelta::seconds(ahead),
            local_at_receive: now,
        })
    };
    rig.tracker
        .ask(install(Epoch::initial(), false, &[node("a", 2, 2)]))
        .await
        .unwrap();
    rig.drain().await;

    rig.time.send_replace(sample(120));
    rig.tracker.ask(ControlTimeChanged).await.unwrap();
    assert!(rig.drain().await.is_empty(), "forwards: nothing to say");

    rig.time.send_replace(sample(-120));
    rig.tracker.ask(ControlTimeChanged).await.unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 1, "backwards: one snapshot");
    assert!(published[0].upserts.is_empty() && published[0].deletions.is_empty());
}

/// Holds the tracker's mailbox: says when the tracker has taken it, then waits for the release.
struct Park {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

impl Message<Park> for PeerTracker {
    type Reply = ();
    async fn handle(&mut self, park: Park, _: &mut Context<Self, ()>) {
        park.entered.send(()).ok();
        park.release.await.ok();
    }
}

impl Rig {
    /// Queue a [`Park`] on the tracker; the returned pair waits for it to be taken and releases it.
    async fn park(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (entered, taken) = tokio::sync::oneshot::channel();
        let (release, held) = tokio::sync::oneshot::channel();
        self.tracker
            .tell(Park {
                entered,
                release: held,
            })
            .await
            .unwrap();
        (taken, release)
    }
}

/// The install consumes a backward step before `ControlTimeChanged` runs, and the unchanged map it
/// carries publishes nothing of its own: the install publishes the step's one snapshot, and the
/// notification that follows finds it applied. The notification is queued behind the install and
/// held there, so the snapshot seen before it runs is the install's.
#[tokio::test]
async fn a_backward_step_an_install_consumed_publishes_a_snapshot_too() {
    let acks = super::test_acks::install();
    let rig = Rig::start().await;
    let sample = |ahead: i64| {
        let now = local_now();
        Some(ControlTimeSample {
            epoch: Epoch::initial(),
            control: now + chrono::TimeDelta::seconds(ahead),
            local_at_receive: now,
        })
    };
    rig.tracker
        .ask(install(Epoch::initial(), false, &[node("a", 2, 2)]))
        .await
        .unwrap();
    rig.drain().await;
    // A continuing map that restates the peers and nothing else: it has nothing to publish itself.
    let map = || Install {
        open: SessionOpen::Continuing,
        legacy: LegacyBits {
            peers: true,
            ..LegacyBits::default()
        },
        ..install(Epoch::initial(), false, &[node("a", 2, 2)])
    };

    let sent = acks.time.count();
    rig.time.send_replace(sample(120));
    rig.tracker.ask(map()).await.unwrap();
    acks.time.after(sent).await;
    rig.tracker.ask(RepublishState).await.unwrap();
    rig.drain().await;

    // The mailbox: park, the install, park, then the notification of the backward step.
    let (first_taken, first_release) = rig.park().await;
    first_taken.await.unwrap();
    rig.tracker.tell(map()).await.unwrap();
    let (second_taken, second_release) = rig.park().await;
    let sent = acks.time.count();
    rig.time.send_replace(sample(-120));
    acks.time.after(sent).await;
    first_release.send(()).unwrap();
    second_taken.await.unwrap();
    let published = rig.drain().await;
    assert_eq!(published.len(), 1, "backwards: the install's snapshot");
    assert!(published[0].upserts.is_empty() && published[0].deletions.is_empty());

    second_release.send(()).unwrap();
    let (third_taken, third_release) = rig.park().await;
    third_taken.await.unwrap();
    third_release.send(()).unwrap();
    assert!(
        rig.drain().await.is_empty(),
        "the notification finds it applied"
    );
}

#[tokio::test]
async fn republish_state_propagates_bus_publish_failure() {
    let rig = Rig::start().await;
    rig.tracker.ask(RepublishState).await.unwrap();
    rig.env.bus.stop_gracefully().await.unwrap();
    rig.env.bus.wait_for_shutdown().await;
    let err = rig
        .tracker
        .ask(RepublishState)
        .await
        .expect_err("RepublishState must return Err when bus publication fails");
    let runtime_err: crate::Error = err.into();
    assert_eq!(runtime_err.kind, crate::ErrorKind::ReplyErr);
}

/// A status takes its peers, the map's facts and whether the map is usable from one moment: a block
/// leaves the peers listed on a map that no longer works, and a reset leaves neither.
#[tokio::test]
async fn a_status_snapshot_says_whether_its_map_is_usable() {
    let rig = Rig::start().await;
    let mut msg = install(Epoch::initial(), false, &[node("a", 2, 2)]);
    Arc::make_mut(&mut msg.map).domain = Some("example.com".into());
    rig.tracker.ask(msg).await.unwrap();
    let read = async || {
        let snapshot = rig.tracker.ask(GetStatus).await.unwrap();
        (snapshot.usable, snapshot.peers.len(), snapshot.facts.domain)
    };
    let domain = Some("example.com".to_string());
    assert_eq!(read().await, (true, 1, domain.clone()));

    let epoch = Epoch::initial();
    rig.tracker.ask(Block { epoch }).await.unwrap();
    assert_eq!(read().await, (false, 1, domain));

    let epoch = epoch.next();
    rig.tracker.ask(Reset { epoch }).await.unwrap();
    assert_eq!(read().await, (false, 0, None));
}

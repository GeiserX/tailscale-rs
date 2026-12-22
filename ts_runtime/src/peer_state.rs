//! The WireGuard session state of each peer by stable node id, for the
//! [IPN bus](crate::ipn_bus): Go `LocalBackend.peerWGState` and `handlePeerWireGuardState`
//! (`ipn/ipnlocal/local.go:401-414,6186-6250`).

use std::collections::HashMap;

use chrono::{DateTime, DurationRound, TimeDelta, Utc};
use tokio::sync::{mpsc, oneshot};
use ts_control::StableNodeId;
use ts_transport::PeerId;
use ts_tunnel::PeerWireGuardState;

use crate::ipn_bus::{BusSink, Notify};

/// The WireGuard session state of a peer and when it entered it (Go `ipn.PeerState`,
/// `ipn/backend.go:581-594`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerState {
    /// The state (Go `PeerWireGuardState`).
    pub state: PeerWireGuardState,
    /// When the peer entered it, to 10 ms (Go `PeerWireGuardStateAt`). It is recorded with no
    /// watcher too, so a first notification has the time of the change.
    pub at: DateTime<Utc>,
}

impl PeerState {
    /// A state and when the peer entered it. For tests of code that reads a [`Notify`]: the bus
    /// makes its own.
    pub fn new(state: PeerWireGuardState, at: DateTime<Utc>) -> Self {
        Self { state, at }
    }
}

/// The way to the worker that has the current states and who watches them. Clones share the worker.
///
/// The worker owns all of it, so nothing here takes a lock: the tunnel hands a change over and goes
/// on, whatever the watchers do. As in Go (`peerWGStateQueue`, `ipn/ipnlocal/local.go:6190-6214`) the
/// hand-off has no bound, so it is never full and no change is lost to one. It stays short because
/// the worker waits for nothing but the next command, and a peer changes state only at handshakes
/// and timers. If the worker is gone, each change it misses is logged and every watcher that asked
/// for states is closed.
#[derive(Clone)]
pub(crate) struct PeerStates(mpsc::UnboundedSender<Command>);

/// What the worker does, in the order it is asked.
enum Command {
    /// A peer snapshot reached the dataplane, with these stable ids.
    Name {
        upserts: Vec<(PeerId, StableNodeId)>,
        deletions: Vec<PeerId>,
    },
    /// The tunnel reported a change.
    Change(PeerId, PeerState),
    /// Send a watcher its snapshot and the changes after it.
    Follow {
        watcher: BusSink,
        snapshot: Option<Box<Notify>>,
        resume: bool,
        over: oneshot::Sender<bool>,
    },
}

impl PeerStates {
    /// Start the worker. It ends with the last clone of the handle.
    pub(crate) fn spawn() -> Self {
        let (commands, inbox) = mpsc::unbounded_channel();
        tokio::spawn(Worker::default().run(inbox));
        Self(commands)
    }

    /// Learn the stable ids of a peer snapshot, before the tunnel gets its peers.
    pub(crate) fn name(&self, msg: &crate::peer_tracker::PeerState) {
        let name = |id: &PeerId| Some((*id, msg.peers.get(id)?.1.stable_id.clone()));
        let command = Command::Name {
            upserts: msg.upserts.iter().filter_map(name).collect(),
            deletions: msg.deletions.iter().copied().collect(),
        };
        if self.0.send(command).is_err() {
            tracing::error!("the WireGuard session state worker is gone; peer names are lost");
        }
    }

    /// Hand over a change the tunnel reported (Go `handlePeerWireGuardState`). The tunnel calls this
    /// under the dataplane lock, so it only stamps and queues the change.
    pub(crate) fn note(&self, peer: PeerId, state: PeerWireGuardState) {
        let now = Utc::now();
        let at = now
            .duration_round(TimeDelta::milliseconds(10))
            .unwrap_or(now);
        let change = Command::Change(peer, PeerState { state, at });
        if self.0.send(change).is_err() {
            tracing::error!(
                ?peer,
                ?state,
                "the WireGuard session state worker is gone; a change is lost"
            );
        }
    }

    /// Send `watcher` its `snapshot` with the current states in it, and every change after that, as
    /// one step: a change is in the snapshot or follows it. With `resume` the snapshot replaces the
    /// watcher's backlog. Answers whether the watch is over; an error means the worker is gone.
    pub(crate) fn follow(
        &self,
        watcher: BusSink,
        snapshot: Option<Notify>,
        resume: bool,
    ) -> oneshot::Receiver<bool> {
        let (over, answer) = oneshot::channel();
        let command = Command::Follow {
            watcher,
            snapshot: snapshot.map(Box::new),
            resume,
            over,
        };
        if self.0.send(command).is_err() {
            tracing::error!("the WireGuard session state worker is gone; closing a watcher");
        }
        answer
    }
}

/// The states and their watchers.
#[derive(Default)]
struct Worker {
    /// The stable id of every peer the dataplane was given.
    names: HashMap<PeerId, StableNodeId>,
    /// Every state but `None`, with the stable id it was reported under: the last change of a
    /// removed peer comes after its name is gone (Go `peerWGStableIDByKey`).
    states: HashMap<PeerId, (StableNodeId, PeerState)>,
    /// The queue of each watcher, with its bound and its lag rules.
    watchers: Vec<BusSink>,
}

impl Drop for Worker {
    /// A watcher that asked for states must not go on without them.
    fn drop(&mut self) {
        for watcher in &self.watchers {
            watcher.close();
        }
    }
}

impl Worker {
    async fn run(mut self, mut inbox: mpsc::UnboundedReceiver<Command>) {
        while let Some(command) = inbox.recv().await {
            match command {
                Command::Name { upserts, deletions } => {
                    self.names.extend(upserts);
                    for id in deletions {
                        self.names.remove(&id);
                    }
                }
                Command::Change(peer, new) => self.change(peer, new),
                Command::Follow {
                    watcher,
                    snapshot,
                    resume,
                    over,
                } => {
                    // The asking bus task may have ended meanwhile.
                    let _ended = over.send(self.follow(watcher, snapshot.map(|n| *n), resume));
                }
            }
        }
    }

    /// Record a change and send it to each watcher as a notification of its own (Go
    /// `handlePeerWireGuardState`, `ipn/ipnlocal/local.go:6244-6249`).
    fn change(&mut self, peer: PeerId, new: PeerState) {
        let id = if new.state == PeerWireGuardState::None {
            let Some((id, _)) = self.states.remove(&peer) else {
                return;
            };
            id
        } else {
            let known = self.states.get(&peer).map(|(id, _)| id);
            let Some(id) = known.or_else(|| self.names.get(&peer)).cloned() else {
                tracing::debug!(?peer, "a WireGuard session state for an unknown peer");
                return;
            };
            self.states.insert(peer, (id.clone(), new));
            id
        };
        self.watchers.retain(|watcher| {
            !watcher.deliver(Notify {
                peer_state: Some(HashMap::from([(id.clone(), new)])),
                ..Default::default()
            })
        });
    }

    /// [`PeerStates::follow`]. Returns whether the watch is over.
    fn follow(&mut self, watcher: BusSink, snapshot: Option<Notify>, resume: bool) -> bool {
        self.watchers
            .retain(|other| !other.is_over() && !other.same_watcher(&watcher));
        // A resume always has the map, so a watcher that missed the end of a session sees it empty.
        let snapshot = if self.states.is_empty() && !resume {
            snapshot
        } else {
            Some(Notify {
                peer_state: Some(self.states.values().cloned().collect()),
                ..snapshot.unwrap_or_default()
            })
        };
        let over = watcher.send_snapshot(snapshot, resume);
        if !over {
            self.watchers.push(watcher);
        }
        over
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::sync::Arc;

    use PeerWireGuardState::{Established, Expired, Handshake};
    use kameo::actor::Spawn as _;
    use tokio::sync::watch;

    use super::*;
    use crate::{
        DeviceState, IpnBusWatcher, NotifyWatchOpt, WatchError,
        dataplane::{DataplaneActor, EnginePeers, test_support::TunnelSend},
        ipn_bus::{NOTIFY_BUFFER, spawn_watcher},
        peer_tracker::{PeerDb, PeerState as Snapshot, tka_tests},
    };

    const NONE: PeerWireGuardState = PeerWireGuardState::None;

    /// A snapshot that adds the peer `n1`, its id, and the snapshot that deletes it.
    fn peer_comes_and_goes() -> (Arc<Snapshot>, PeerId, Arc<Snapshot>) {
        let mut db = PeerDb::default();
        let id = db.upsert(&tka_tests::peer_node("n1", [7; 32], Vec::new()));
        let snapshot = |db, upserts, deletions| {
            Arc::new(Snapshot {
                upserts,
                deletions,
                withdrawn: false,
                self_key: None,
                map: None,
                peers: Arc::new(db),
                silent_disco: false,
            })
        };
        let comes = snapshot(db, [id].into(), [].into());
        let goes = snapshot(PeerDb::default(), [].into(), [id].into());
        (comes, id, goes)
    }

    /// A bus on `states` alone, and the device state's sender.
    fn bus(
        mask: NotifyWatchOpt,
        states: &PeerStates,
    ) -> (watch::Sender<DeviceState>, IpnBusWatcher) {
        let (state_tx, state_rx) = watch::channel(DeviceState::Connecting);
        // The senders of the other sources live as long as the test's bus task.
        let (peers, urls, selves, down) = (
            Box::leak(Box::new(watch::Sender::new(Vec::new()))),
            Box::leak(Box::new(watch::Sender::new(None))),
            Box::leak(Box::new(watch::Sender::new(None))),
            Box::leak(Box::new(watch::Sender::new(false))),
        );
        let watcher = spawn_watcher(
            mask,
            state_rx,
            peers.subscribe(),
            urls.subscribe(),
            selves.subscribe(),
            down.subscribe(),
            states,
        );
        (state_tx, watcher)
    }

    async fn next(watcher: &mut IpnBusWatcher) -> Notify {
        let next = tokio::time::timeout(Duration::from_secs(5), watcher.next());
        next.await.expect("a notification in time").expect("open")
    }

    async fn end(watcher: &mut IpnBusWatcher) -> WatchError {
        let end = tokio::time::timeout(Duration::from_secs(5), watcher.recv());
        end.await.expect("an end in time").expect_err("no more")
    }

    /// The one session state in `notify`, which must be of `n1`.
    fn state(notify: &Notify) -> PeerWireGuardState {
        let states = notify.peer_state.as_ref().expect("a session state");
        assert_eq!(states.len(), 1);
        states[&StableNodeId("n1".into())].state
    }

    /// Let the other tasks run until `done`.
    async fn until(done: impl Fn() -> bool) {
        let wait = async {
            while !done() {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("in time");
    }

    /// The first notification has the states there are, with the time they began, and every change
    /// follows as one of its own, in order. The last one of a removed peer still has its id.
    #[tokio::test]
    async fn the_bus_sends_the_states_and_then_each_change() {
        let states = PeerStates::spawn();
        let (comes, id, goes) = peer_comes_and_goes();
        states.note(id, Handshake);
        states.name(&comes);
        let before = Utc::now() - TimeDelta::milliseconds(10);
        states.note(id, Handshake);
        let after = Utc::now() + TimeDelta::milliseconds(10);

        let mask = NotifyWatchOpt::PEER_WIREGUARD_STATE | NotifyWatchOpt::INITIAL_STATE;
        let (_state_tx, mut watcher) = bus(mask, &states);
        let first = next(&mut watcher).await;
        assert_eq!(state(&first), Handshake);
        assert_eq!(first.state, Some(DeviceState::Connecting));
        let at = first.peer_state.unwrap()[&StableNodeId("n1".into())].at;
        assert!(before <= at && at <= after);
        assert_eq!(at.timestamp_subsec_nanos() % 10_000_000, 0);

        states.name(&goes);
        for change in [Established, Expired, NONE] {
            states.note(id, change);
        }
        for change in [Established, Expired, NONE] {
            let notify = next(&mut watcher).await;
            assert_eq!(state(&notify), change);
            assert_eq!(notify.state, None);
        }

        // Nothing is left for the next watcher, and a peer that had no session sends nothing.
        states.note(id, NONE);
        let (state_tx, mut late) = bus(NotifyWatchOpt::PEER_WIREGUARD_STATE, &states);
        state_tx.send_replace(DeviceState::Running);
        {
            let notify = next(&mut late).await;
            assert_eq!(
                (notify.state, notify.peer_state),
                (Some(DeviceState::Running), None)
            );
        }
    }

    /// A watcher is registered when it is made: changes before its bus task first runs all reach it
    /// (Go takes the snapshot and registers under one lock, `ipn/ipnlocal/local.go:3980-4009`).
    #[tokio::test]
    async fn a_new_watcher_misses_no_change() {
        let states = PeerStates::spawn();
        let (comes, id, _) = peer_comes_and_goes();
        states.name(&comes);
        let (_state_tx, mut watcher) = bus(NotifyWatchOpt::PEER_WIREGUARD_STATE, &states);
        for change in [Handshake, Established, NONE] {
            states.note(id, change);
        }
        for change in [Handshake, Established, NONE] {
            assert_eq!(state(&next(&mut watcher).await), change);
        }
    }

    /// A watcher that does not read costs its 128 notifications at most, and then lags or is
    /// suspended as for any other source.
    #[tokio::test]
    async fn the_queue_of_a_watcher_is_bounded() {
        let states = PeerStates::spawn();
        let (comes, id, _) = peer_comes_and_goes();
        states.name(&comes);
        let session = NotifyWatchOpt::PEER_WIREGUARD_STATE;
        let (_state_tx, mut closes) = bus(session, &states);
        let mask = session | NotifyWatchOpt::SUSPEND_WHEN_BEHIND;
        let (_state_tx, mut suspends) = bus(mask, &states);
        let note = |changes| {
            for i in 0..changes {
                states.note(id, if i % 2 == 0 { Handshake } else { Established });
            }
        };
        note(NOTIFY_BUFFER);
        until(|| closes.backlog() == (NOTIFY_BUFFER, false)).await;
        until(|| suspends.backlog() == (NOTIFY_BUFFER, false)).await;
        note(4096);
        until(|| closes.backlog() == (0, false)).await;
        until(|| suspends.backlog() == (1, true)).await;
        assert_eq!(end(&mut closes).await, WatchError::Lagged);
        assert_eq!(end(&mut closes).await, WatchError::Closed);
        assert!(next(&mut suspends).await.suspended);
    }

    /// The tunnel reports a change under the dataplane lock, so it must not wait for a watcher.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_watcher_does_not_hold_the_tunnel() {
        let states = PeerStates::spawn();
        let (comes, id, _) = peer_comes_and_goes();
        states.name(&comes);
        let (_state_tx, mut watcher) = bus(NotifyWatchOpt::PEER_WIREGUARD_STATE, &states);
        states.note(id, Handshake);
        assert_eq!(state(&next(&mut watcher).await), Handshake);

        // The worker stops at the held queue. So many changes that it gets there before the last.
        let _held = watcher.hold();
        let (noted_tx, noted) = std::sync::mpsc::channel();
        let hook = states.clone();
        std::thread::spawn(move || {
            for i in 0..50_000 {
                hook.note(id, if i % 2 == 0 { Established } else { Expired });
            }
            noted_tx.send(()).unwrap();
        });
        let noted = noted.recv_timeout(Duration::from_secs(5));
        noted.expect("the changes are handed over while the queue is held");
    }

    /// Without its worker a watcher that asked for states is closed, not left without them, and a
    /// new one is closed at once. A watcher that did not ask goes on.
    #[tokio::test]
    async fn watchers_close_when_the_worker_is_gone() {
        let (commands, mut inbox) = mpsc::unbounded_channel();
        let states = PeerStates(commands);
        let (_state_tx, mut watcher) = bus(NotifyWatchOpt::PEER_WIREGUARD_STATE, &states);
        let (state_tx, mut other) = bus(NotifyWatchOpt::empty(), &states);
        let mut worker = Worker::default();
        let Some(Command::Follow {
            watcher: sink,
            over,
            ..
        }) = inbox.recv().await
        else {
            panic!("the watcher asks for the states");
        };
        over.send(worker.follow(sink, None, false)).unwrap();
        worker.names.insert(PeerId(1), StableNodeId("n1".into()));
        let at = DateTime::UNIX_EPOCH;
        worker.change(
            PeerId(1),
            PeerState {
                state: Handshake,
                at,
            },
        );
        assert_eq!(state(&next(&mut watcher).await), Handshake);
        drop((worker, inbox));
        assert_eq!(end(&mut watcher).await, WatchError::Closed);

        let (_state_tx, mut late) = bus(NotifyWatchOpt::PEER_WIREGUARD_STATE, &states);
        assert_eq!(end(&mut late).await, WatchError::Closed);
        states.note(PeerId(1), Handshake);
        state_tx.send_replace(DeviceState::Running);
        assert_eq!(next(&mut other).await.state, Some(DeviceState::Running));
    }

    /// A watcher that did not ask gets no session state (Go `stripPeerState`,
    /// `ipn/ipnlocal/local.go:4506`).
    #[tokio::test]
    async fn a_watcher_must_ask_for_the_states() {
        let states = PeerStates::spawn();
        let (comes, id, _) = peer_comes_and_goes();
        states.name(&comes);
        states.note(id, Handshake);
        let (state_tx, mut watcher) = bus(NotifyWatchOpt::INITIAL_STATE, &states);
        assert_eq!(next(&mut watcher).await.peer_state, None);
        states.note(id, Established);
        state_tx.send_replace(DeviceState::Running);
        assert_eq!(next(&mut watcher).await.state, Some(DeviceState::Running));
    }

    /// A watcher that fell behind gets the states of the moment it resumes, and then only what
    /// changes after that.
    #[tokio::test]
    async fn a_resume_replays_the_states() {
        let states = PeerStates::spawn();
        let (comes, id, _) = peer_comes_and_goes();
        states.name(&comes);
        let mask = NotifyWatchOpt::PEER_WIREGUARD_STATE | NotifyWatchOpt::SUSPEND_WHEN_BEHIND;
        let (_state_tx, mut watcher) = bus(mask, &states);
        for i in 0..=NOTIFY_BUFFER {
            states.note(id, if i % 2 == 0 { Handshake } else { Established });
        }
        until(|| watcher.backlog() == (1, true)).await;
        assert!(next(&mut watcher).await.suspended);

        states.note(id, Expired);
        watcher.resume().unwrap();
        assert_eq!(state(&next(&mut watcher).await), Expired);
        states.note(id, Established);
        assert_eq!(state(&next(&mut watcher).await), Established);
    }

    /// A session that ends while the watcher is behind is gone from the replay, also when it was the
    /// only one.
    #[tokio::test]
    async fn a_resume_with_no_sessions_says_so() {
        let states = PeerStates::spawn();
        let (comes, id, _) = peer_comes_and_goes();
        states.name(&comes);
        let mask = NotifyWatchOpt::PEER_WIREGUARD_STATE | NotifyWatchOpt::SUSPEND_WHEN_BEHIND;
        let (_state_tx, mut watcher) = bus(mask, &states);
        for i in 0..=NOTIFY_BUFFER {
            states.note(id, if i % 2 == 0 { Handshake } else { Established });
        }
        until(|| watcher.backlog() == (1, true)).await;
        assert!(next(&mut watcher).await.suspended);

        states.note(id, NONE);
        watcher.resume().unwrap();
        assert_eq!(next(&mut watcher).await.peer_state, Some(HashMap::new()));
    }

    /// A change that comes between a resume and its replay does not overflow the full queue that the
    /// replay is about to replace. The replay has the change.
    #[tokio::test]
    async fn a_change_before_a_requested_replay_does_not_end_the_watch() {
        let states = PeerStates::spawn();
        let (comes, id, _) = peer_comes_and_goes();
        states.name(&comes);
        let session = NotifyWatchOpt::PEER_WIREGUARD_STATE;
        for mask in [session, session | NotifyWatchOpt::SUSPEND_WHEN_BEHIND] {
            let (_state_tx, mut watcher) = bus(mask, &states);
            for i in 0..NOTIFY_BUFFER {
                states.note(id, if i % 2 == 0 { Handshake } else { Established });
            }
            until(|| watcher.backlog() == (NOTIFY_BUFFER, false)).await;

            // The worker has this change before the bus task can ask it for the replay.
            watcher.resume().unwrap();
            states.note(id, Expired);
            assert_eq!(state(&next(&mut watcher).await), Expired);
            states.note(id, Established);
            assert_eq!(state(&next(&mut watcher).await), Established);
            states.note(id, NONE);
            assert_eq!(state(&next(&mut watcher).await), NONE);
        }
    }

    /// From the running dataplane: a peer that gets a packet starts a handshake, is counted, and
    /// both end when the netmap drops it.
    #[tokio::test]
    async fn the_dataplane_reports_its_peers() {
        let env = tka_tests::test_env();
        let states = env.peer_states.clone();
        let dataplane = DataplaneActor::spawn(env);
        let (_state_tx, mut watcher) = bus(NotifyWatchOpt::PEER_WIREGUARD_STATE, &states);
        let (comes, id, goes) = peer_comes_and_goes();
        dataplane.tell(comes).await.unwrap();
        assert!(dataplane.ask(EnginePeers).await.unwrap().is_empty());

        dataplane.ask(TunnelSend(id)).await.unwrap();
        assert_eq!(state(&next(&mut watcher).await), Handshake);
        let counted = dataplane.ask(EnginePeers).await.unwrap();
        let (key, peer) = counted[&id];
        assert_eq!(key, [7; 32].into());
        assert!(peer.tx_bytes > 0 && peer.rx_bytes == 0 && peer.last_handshake.is_none());

        dataplane.tell(goes).await.unwrap();
        assert_eq!(state(&next(&mut watcher).await), NONE);
        assert!(dataplane.ask(EnginePeers).await.unwrap().is_empty());
    }
}

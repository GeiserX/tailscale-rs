//! The WireGuard session state of each peer by stable node id, for the
//! [IPN bus](crate::ipn_bus): Go `LocalBackend.peerWGState` and `handlePeerWireGuardState`
//! (`ipn/ipnlocal/local.go:401-414,6186-6250`). It also keeps the protocol of each peer's session, and
//! of the last one after it ended, for the status: Go `nodeBackend.lastProtocols`
//! (`ipn/ipnlocal/node_backend.go`).

use core::fmt;
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, DurationRound, TimeDelta, Utc};
use tokio::sync::{mpsc, oneshot};
use ts_control::StableNodeId;
use ts_keys::NodePublicKey;
use ts_transport::PeerId;
use ts_tunnel::{PeerSessionInfo, PeerWireGuardState};

use crate::ipn_bus::{BusSink, Notify};

/// The protocol of a WireGuard session: which kind of handshake made its keys (Go
/// `ipnstate.ProtocolWireGuardV1` and `ProtocolWireGuardV1TSPQHybridV1`, `ipn/ipnstate/ipnstate.go`).
///
/// [`Display`](fmt::Display) writes the name Go uses in JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionProtocol {
    /// Standard WireGuard, whose key exchange is X25519: `wg-v1`.
    WireGuardV1,
    /// Tailscale's hybrid handshake, with the post-quantum ML-KEM-768 next to X25519:
    /// `wg-v1-ts-pqh-v1`. Traffic recorded today stays secret if X25519 is broken later.
    WireGuardV1PqHybridV1,
}

impl SessionProtocol {
    /// The name Go uses for the protocol.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WireGuardV1 => "wg-v1",
            Self::WireGuardV1PqHybridV1 => "wg-v1-ts-pqh-v1",
        }
    }

    /// The protocol of the session `info` is about, or `None` if there is none (Go
    /// `onPeerWireGuardState`, `ipn/ipnlocal/local.go`).
    fn of(info: &PeerSessionInfo) -> Option<Self> {
        (info.state == PeerWireGuardState::Established).then_some(if info.hybrid {
            Self::WireGuardV1PqHybridV1
        } else {
            Self::WireGuardV1
        })
    }
}

impl fmt::Display for SessionProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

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
    /// The protocol of the session (Go `Protocol`). Only an established one has it. It is the protocol
    /// of the handshake that took place, not the one this node would choose now.
    pub protocol: Option<SessionProtocol>,
}

impl PeerState {
    /// A state and when the peer entered it. For tests of code that reads a [`Notify`]: the bus
    /// makes its own. It has no protocol; see [`with_protocol`](Self::with_protocol).
    pub fn new(state: PeerWireGuardState, at: DateTime<Utc>) -> Self {
        Self {
            state,
            at,
            protocol: None,
        }
    }

    /// The same with `protocol` set.
    pub fn with_protocol(self, protocol: SessionProtocol) -> Self {
        Self {
            protocol: Some(protocol),
            ..self
        }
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
    /// A peer snapshot reached the dataplane, with these peers.
    Name {
        upserts: Vec<(PeerId, Name)>,
        deletions: Vec<PeerId>,
    },
    /// The tunnel reported a change for a peer it has under this key.
    Change(PeerId, NodePublicKey, PeerState),
    /// Tell the protocols of the sessions.
    Protocols(oneshot::Sender<Protocols>),
    /// Send a watcher its snapshot and the changes after it.
    Follow {
        watcher: BusSink,
        snapshot: Option<Box<Notify>>,
        resume: bool,
        over: oneshot::Sender<bool>,
    },
}

/// Who a peer is in the netmap.
struct Name {
    id: StableNodeId,
    key: NodePublicKey,
}

/// The protocols of the sessions with the peers.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Protocols {
    /// Of the current session, with the node key it is under.
    pub(crate) current: HashMap<PeerId, (NodePublicKey, SessionProtocol)>,
    /// Of the last session established with each node key.
    pub(crate) last: HashMap<NodePublicKey, SessionProtocol>,
}

impl Protocols {
    /// The protocol of the current session with a peer, and of the last one (Go
    /// `PeerStatus.Protocol` and `LastProtocol`). As in Go, a current session is also the last one.
    pub(crate) fn of(
        &self,
        peer: PeerId,
        key: &NodePublicKey,
    ) -> (Option<SessionProtocol>, Option<SessionProtocol>) {
        let current = self.current.get(&peer).filter(|(under, _)| under == key);
        let current = current.map(|(_, protocol)| *protocol);
        (current, current.or_else(|| self.last.get(key).copied()))
    }
}

impl PeerStates {
    /// Start the worker. It ends with the last clone of the handle.
    pub(crate) fn spawn() -> Self {
        let (commands, inbox) = mpsc::unbounded_channel();
        tokio::spawn(Worker::default().run(inbox));
        Self(commands)
    }

    /// Learn the stable ids and node keys of a peer snapshot, before the tunnel gets its peers.
    pub(crate) fn name(&self, msg: &crate::peer_tracker::PeerState) {
        let name = |id: &PeerId| {
            let node = msg.peers.get(id)?.1;
            let (id_, key) = (node.stable_id.clone(), node.node_key);
            Some((*id, Name { id: id_, key }))
        };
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
    pub(crate) fn note(&self, peer: PeerId, info: PeerSessionInfo) {
        let now = Utc::now();
        let at = now
            .duration_round(TimeDelta::milliseconds(10))
            .unwrap_or(now);
        let state = PeerState {
            state: info.state,
            at,
            protocol: SessionProtocol::of(&info),
        };
        let change = Command::Change(peer, info.key, state);
        if self.0.send(change).is_err() {
            tracing::error!(
                ?peer,
                state = ?info.state,
                "the WireGuard session state worker is gone; a change is lost"
            );
        }
    }

    /// The protocols of the sessions, with every change handed over before this call.
    pub(crate) async fn protocols(&self) -> Protocols {
        let (answer, protocols) = oneshot::channel();
        // A worker that is gone drops the sender, here or there.
        let _gone = self.0.send(Command::Protocols(answer));
        protocols.await.unwrap_or_else(|_| {
            tracing::error!("the WireGuard session state worker is gone; no protocol is known");
            Protocols::default()
        })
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
    /// Every peer the dataplane was given.
    names: HashMap<PeerId, Name>,
    /// Every state but `None`, with the stable id it was reported under: the last change of a
    /// removed peer comes after its name is gone (Go `peerWGStableIDByKey`).
    states: HashMap<PeerId, (StableNodeId, PeerState)>,
    /// See [`Protocols`]. `current` has the established sessions of `states`. `last` has only keys of
    /// `names`, so it does not grow with the peers that were there once.
    protocols: Protocols,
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
                Command::Name { upserts, deletions } => self.name(upserts, deletions),
                Command::Change(peer, key, new) => {
                    self.note_protocol(peer, key, new.protocol);
                    self.change(peer, new);
                }
                Command::Protocols(answer) => {
                    // The asking status call may have been dropped meanwhile.
                    let _ended = answer.send(Protocols {
                        current: self.protocols.current.clone(),
                        last: self.protocols.last.clone(),
                    });
                }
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

    /// Learn the peers of a snapshot. The last protocol of a node key that no peer has any more is
    /// forgotten, and one whose key went to another peer is kept (Go `nodeBackend`,
    /// `updatePeersLocked` and `UpdateNetmapDelta`).
    fn name(&mut self, upserts: Vec<(PeerId, Name)>, deletions: Vec<PeerId>) {
        let mut dropped = HashSet::new();
        for (peer, name) in upserts {
            let key = name.key;
            let old = self.names.insert(peer, name);
            dropped.extend(old.map(|old| old.key).filter(|old| *old != key));
        }
        let deleted = deletions.iter().filter_map(|peer| self.names.remove(peer));
        dropped.extend(deleted.map(|old| old.key));
        dropped.retain(|key| self.protocols.last.contains_key(key));
        if !dropped.is_empty() {
            for name in self.names.values() {
                dropped.remove(&name.key);
            }
            self.protocols.last.retain(|key, _| !dropped.contains(key));
        }
    }

    /// Record the protocol of a peer's session, `None` if it has none now (Go
    /// `nodeBackend.SetPeerLastProtocol`: only for a key that a peer has).
    fn note_protocol(
        &mut self,
        peer: PeerId,
        key: NodePublicKey,
        protocol: Option<SessionProtocol>,
    ) {
        let Some(protocol) = protocol else {
            self.protocols.current.remove(&peer);
            return;
        };
        self.protocols.current.insert(peer, (key, protocol));
        // The key may have gone to another peer before the tunnel heard of it.
        let has_key = |name: &Name| name.key == key;
        if self.names.get(&peer).is_some_and(has_key) || self.names.values().any(has_key) {
            self.protocols.last.insert(key, protocol);
        }
    }

    /// Record a change and send it to each watcher as a notification of its own (Go
    /// `handlePeerWireGuardState`, `ipn/ipnlocal/local.go:6244-6249`).
    fn change(&mut self, peer: PeerId, mut new: PeerState) {
        let id = if new.state == PeerWireGuardState::None {
            let Some((id, _)) = self.states.remove(&peer) else {
                return;
            };
            id
        } else {
            let old = self.states.get(&peer);
            // A rekey that changed only the protocol: the peer stays in the state it was in.
            if let Some((_, old)) = old.filter(|(_, old)| old.state == new.state) {
                new.at = old.at;
            }
            let known = old.map(|(id, _)| id);
            let Some(id) = known.or_else(|| Some(&self.names.get(&peer)?.id)).cloned() else {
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

    /// What the tunnel says of a peer with the key of `n1` in `state`, without a hybrid session.
    fn info(state: PeerWireGuardState) -> PeerSessionInfo {
        PeerSessionInfo::new([7; 32].into(), state, false)
    }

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
        states.note(id, info(Handshake));
        states.name(&comes);
        let before = Utc::now() - TimeDelta::milliseconds(10);
        states.note(id, info(Handshake));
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
            states.note(id, info(change));
        }
        for change in [Established, Expired, NONE] {
            let notify = next(&mut watcher).await;
            assert_eq!(state(&notify), change);
            assert_eq!(notify.state, None);
        }

        // Nothing is left for the next watcher, and a peer that had no session sends nothing.
        states.note(id, info(NONE));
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

    /// An established session has the protocol of its handshake. A rekey with the other kind sends the
    /// new one and keeps the time (Go `handlePeerWireGuardState`), and it goes with the session.
    #[tokio::test]
    async fn the_protocol_of_the_session_is_sent() {
        let states = PeerStates::spawn();
        let (comes, id, _) = peer_comes_and_goes();
        states.name(&comes);
        let (_state_tx, mut watcher) = bus(NotifyWatchOpt::PEER_WIREGUARD_STATE, &states);
        let mut next_state = async || {
            let notify = next(&mut watcher).await;
            notify.peer_state.unwrap()[&StableNodeId("n1".into())]
        };
        states.note(id, info(Handshake));
        assert_eq!(next_state().await.protocol, None);

        states.note(id, info(Established));
        let classic = next_state().await;
        assert_eq!(classic.protocol, Some(SessionProtocol::WireGuardV1));

        tokio::time::sleep(Duration::from_millis(20)).await;
        states.note(id, PeerSessionInfo::new([7; 32].into(), Established, true));
        let hybrid = classic.with_protocol(SessionProtocol::WireGuardV1PqHybridV1);
        assert_eq!(next_state().await, hybrid, "with the time of the first");

        states.note(id, info(Expired));
        let expired = next_state().await;
        assert_eq!((expired.state, expired.protocol), (Expired, None));
    }

    /// Port of Go `TestPeerLastProtocol` (`ipn/ipnlocal/local_test.go`): what the status shows of the
    /// current session, and of the last one.
    #[tokio::test]
    async fn the_last_protocol_is_kept_while_a_peer_has_the_key() {
        const CLASSIC: Option<SessionProtocol> = Some(SessionProtocol::WireGuardV1);
        const HYBRID: Option<SessionProtocol> = Some(SessionProtocol::WireGuardV1PqHybridV1);
        let states = PeerStates::spawn();
        let (key, new_key) = (NodePublicKey::from([7; 32]), NodePublicKey::from([8; 32]));
        let mut db = PeerDb::default();
        let id = db.upsert(&tka_tests::peer_node("n1", key.to_bytes(), Vec::new()));
        let set = |db: &PeerDb, upserts: &[PeerId], deletions: &[PeerId]| {
            states.name(&Snapshot {
                upserts: upserts.iter().copied().collect(),
                deletions: deletions.iter().copied().collect(),
                withdrawn: false,
                self_key: None,
                map: None,
                peers: Arc::new(db.clone()),
                silent_disco: false,
            });
        };
        let note = |state, hybrid| states.note(id, PeerSessionInfo::new(key, state, hybrid));
        let of = async |peer, key: &NodePublicKey| states.protocols().await.of(peer, key);

        // A session of a key that no peer has is not kept.
        note(Established, true);
        note(NONE, false);
        assert_eq!(states.protocols().await, Protocols::default());

        set(&db, &[id], &[]);
        assert_eq!(of(id, &key).await, (None, None));
        note(Handshake, false);
        assert_eq!(of(id, &key).await, (None, None));
        note(Established, false);
        assert_eq!(of(id, &key).await, (CLASSIC, CLASSIC));
        note(Established, true);
        assert_eq!(of(id, &key).await, (HYBRID, HYBRID));
        // It is kept after the session ends, and while the peer changes otherwise.
        note(Expired, false);
        assert_eq!(of(id, &key).await, (None, HYBRID));
        note(NONE, false);
        set(&db, &[id], &[]);
        assert_eq!(of(id, &key).await, (None, HYBRID));
        note(Established, false);
        note(NONE, false);
        assert_eq!(of(id, &key).await, (None, CLASSIC));

        // Another node takes over the key.
        let mut taker = tka_tests::peer_node("n2", key.to_bytes(), Vec::new());
        taker.id += 1;
        let taker = db.upsert(&taker);
        assert_ne!(taker, id);
        set(&db, &[taker], &[id]);
        assert_eq!(of(taker, &key).await, (None, CLASSIC));
        // A session of the old peer that is reported after that still counts for the key.
        note(Established, true);
        assert_eq!(of(taker, &key).await, (None, HYBRID));
        note(NONE, false);
        assert_eq!(of(taker, &key).await, (None, HYBRID));
        // It is forgotten with the last peer that has the key, and does not come back with it.
        set(&db, &[], &[taker]);
        assert_eq!(states.protocols().await, Protocols::default());
        set(&db, &[id], &[]);
        assert_eq!(of(id, &key).await, (None, None));

        // The peer changes its key. The tunnel may still report the session of the old one: that is
        // not a session of the new key, and it is not kept.
        note(Established, true);
        db.update_view(id, |node| node.node_key = new_key);
        set(&db, &[id], &[]);
        note(Established, false);
        assert_eq!(of(id, &new_key).await, (None, None));
        note(NONE, false);
        assert_eq!(states.protocols().await, Protocols::default());
    }

    /// The names Go has (`ipn/ipnstate/ipnstate.go`).
    #[test]
    fn a_protocol_is_written_as_go_writes_it() {
        let names = [
            SessionProtocol::WireGuardV1,
            SessionProtocol::WireGuardV1PqHybridV1,
        ];
        let names = names.map(|protocol| protocol.to_string());
        assert_eq!(names, ["wg-v1", "wg-v1-ts-pqh-v1"]);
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
            states.note(id, info(change));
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
                states.note(id, info(if i % 2 == 0 { Handshake } else { Established }));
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
        states.note(id, info(Handshake));
        assert_eq!(state(&next(&mut watcher).await), Handshake);

        // The worker stops at the held queue. So many changes that it gets there before the last.
        let _held = watcher.hold();
        let (noted_tx, noted) = std::sync::mpsc::channel();
        let hook = states.clone();
        std::thread::spawn(move || {
            for i in 0..50_000 {
                hook.note(id, info(if i % 2 == 0 { Established } else { Expired }));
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
        let (id, key) = (StableNodeId("n1".into()), [7; 32].into());
        worker.names.insert(PeerId(1), Name { id, key });
        let at = DateTime::UNIX_EPOCH;
        worker.change(PeerId(1), PeerState::new(Handshake, at));
        assert_eq!(state(&next(&mut watcher).await), Handshake);
        drop((worker, inbox));
        assert_eq!(end(&mut watcher).await, WatchError::Closed);

        let (_state_tx, mut late) = bus(NotifyWatchOpt::PEER_WIREGUARD_STATE, &states);
        assert_eq!(end(&mut late).await, WatchError::Closed);
        states.note(PeerId(1), info(Handshake));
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
        states.note(id, info(Handshake));
        let (state_tx, mut watcher) = bus(NotifyWatchOpt::INITIAL_STATE, &states);
        assert_eq!(next(&mut watcher).await.peer_state, None);
        states.note(id, info(Established));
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
            states.note(id, info(if i % 2 == 0 { Handshake } else { Established }));
        }
        until(|| watcher.backlog() == (1, true)).await;
        assert!(next(&mut watcher).await.suspended);

        states.note(id, info(Expired));
        watcher.resume().unwrap();
        assert_eq!(state(&next(&mut watcher).await), Expired);
        states.note(id, info(Established));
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
            states.note(id, info(if i % 2 == 0 { Handshake } else { Established }));
        }
        until(|| watcher.backlog() == (1, true)).await;
        assert!(next(&mut watcher).await.suspended);

        states.note(id, info(NONE));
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
                states.note(id, info(if i % 2 == 0 { Handshake } else { Established }));
            }
            until(|| watcher.backlog() == (NOTIFY_BUFFER, false)).await;

            // The worker has this change before the bus task can ask it for the replay.
            watcher.resume().unwrap();
            states.note(id, info(Expired));
            assert_eq!(state(&next(&mut watcher).await), Expired);
            states.note(id, info(Established));
            assert_eq!(state(&next(&mut watcher).await), Established);
            states.note(id, info(NONE));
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

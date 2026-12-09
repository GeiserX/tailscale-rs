//! The control client's run loop driven end to end against fake control servers: Go's
//! `controlclient.Auto` behaviour (`auto_test.go`), the ordered status stream, and its
//! backpressure.

use core::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use std::sync::Mutex;

use tokio::time::Instant;

use super::{tests::Command, *};
use crate::tokio::fake_control::{ExpireAllNodes, FakeControl, Received, Rejection};

/// One length-prefixed, uncompressed map response frame per body.
pub(super) fn frames(bodies: &[&str]) -> bytes::Bytes {
    let mut out = Vec::new();
    for body in bodies {
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body.as_bytes());
    }
    out.into()
}

/// How long a test waits for the next request or status before it fails (virtual time).
const WAIT: Duration = Duration::from_secs(3600);

/// What the loop starts from.
pub(super) struct Setup {
    pub(super) config: crate::Config,
    pub(super) keys: ts_keys::NodeState,
    pub(super) login_gen: LoginGen,
    pub(super) cache: Option<NetmapCacheWriter>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            config: crate::Config::default(),
            keys: ts_keys::NodeState::generate(),
            login_gen: LoginGen::next(),
            cache: None,
        }
    }
}

/// A run loop whose map attempts each connect to the fake control server `controls` returns for
/// that attempt (counted from 0). Every request any of them receives goes to `received`.
pub(super) struct Loop {
    pub(super) handle: ControlHandle,
    pub(super) statuses: StatusReceiver,
    pub(super) sideband: Sideband,
    pub(super) received: mpsc::UnboundedReceiver<Received>,
    pub(super) attempts: Arc<AtomicUsize>,
    pub(super) task: tokio::task::JoinHandle<()>,
    pub(super) login_gen: LoginGen,
}

pub(super) fn start(controls: impl Fn(usize) -> FakeControl + Send + Sync + 'static) -> Loop {
    start_with(Setup::default(), controls)
}

pub(super) fn start_with(
    setup: Setup,
    controls: impl Fn(usize) -> FakeControl + Send + Sync + 'static,
) -> Loop {
    start_waiting(setup, move |attempt| {
        let control = controls(attempt);
        Box::pin(async move { control })
    })
}

/// [`start_with`], where an attempt may wait for its control server.
pub(super) fn start_waiting(
    setup: Setup,
    controls: impl Fn(usize) -> BoxFuture<'static, FakeControl> + Send + Sync + 'static,
) -> Loop {
    let (tx, received) = mpsc::unbounded_channel();
    let attempts = Arc::new(AtomicUsize::new(0));
    let controls = Arc::new(controls);
    let connector = Connector::Fake(Arc::new({
        let attempts = attempts.clone();
        move || {
            let control = controls(attempts.fetch_add(1, Ordering::SeqCst));
            let tx = tx.clone();
            Box::pin(async move {
                let control = control.await;
                let (conn, mut rx) = crate::tokio::fake_control::connect_with(control).await;
                tokio::spawn(async move {
                    while let Some(request) = rx.recv().await {
                        if tx.send(request).is_err() {
                            break;
                        }
                    }
                });
                Ok(conn)
            })
        }
    }));
    let login_gen = setup.login_gen;
    let (client_loop, handle, statuses, sideband) = ClientLoop::new(LoopParams {
        config: setup.config,
        keys: setup.keys,
        auth_key: None,
        epoch: Epoch::initial(),
        login_gen,
        connector,
        netmap_cache: setup.cache,
    });
    Loop {
        handle,
        statuses,
        sideband,
        received,
        attempts,
        task: tokio::spawn(client_loop.run()),
        login_gen,
    }
}

impl Loop {
    /// The next request with `path` whose body matches `want`, and when it arrived.
    pub(super) async fn next_request(
        &mut self,
        path: &str,
        want: impl Fn(&serde_json::Value) -> bool,
    ) -> (serde_json::Value, Instant) {
        // One deadline for the search, so requests that do not match cannot extend it.
        let deadline = Instant::now() + WAIT;
        loop {
            let (p, json, at) = tokio::time::timeout_at(deadline, self.received.recv())
                .await
                .expect("a request within the wait")
                .expect("control is reachable");
            if p == path && want(&json) {
                return (json, at);
            }
        }
    }

    /// The next non-streaming map request (an update), and when it arrived.
    pub(super) async fn next_update(&mut self) -> (serde_json::Value, Instant) {
        self.next_request("/machine/map", |json| json["Stream"] != true)
            .await
    }

    /// The next status.
    pub(super) async fn next_status(&mut self) -> Status {
        tokio::time::timeout(WAIT, self.statuses.recv())
            .await
            .expect("a status within the wait")
            .expect("the client is running")
    }

    /// The decoded frame of the next status that carries a map.
    pub(super) async fn next_frame(&mut self) -> (MapUpdate, Arc<StateUpdate>) {
        // One deadline for the search, so statuses without a map cannot extend it.
        let deadline = Instant::now() + WAIT;
        loop {
            let st = tokio::time::timeout_at(deadline, self.statuses.recv())
                .await
                .expect("a map status within the wait")
                .expect("the client is running");
            if let Some(map) = st.map {
                let MapChange::Frame(frame) = map.change.clone();
                return (map, frame);
            }
        }
    }

    /// Submit a login goal the way the runtime does: reserve, allocate, send.
    pub(super) fn login(&mut self, flags: LoginFlags) -> LoginGen {
        let permit = self.handle.try_reserve_login().expect("room for a login");
        let login_gen = LoginGen::next();
        permit.send(login_gen, flags);
        login_gen
    }
}

fn rejecting(
    reject: impl Fn(&str, &serde_json::Value) -> Option<Rejection> + Send + Sync + 'static,
) -> FakeControl {
    FakeControl {
        reject: Some(Arc::new(reject)),
        ..FakeControl::with_keep_alives()
    }
}

fn is_update(path: &str, json: &serde_json::Value) -> bool {
    path == "/machine/map" && json["Stream"] != true
}

fn slow_down(status: u16, retry_after: &'static str) -> Option<Rejection> {
    Some(Rejection {
        status,
        retry_after: Some(retry_after),
        body: "slow down",
    })
}

const SELF_AND_PEER: &str = r#"{"MapSessionHandle": "sess-1", "Seq": 1,
    "Node": {"ID": 1, "StableID": "self-1"}, "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#;

// ---- Go `auto_test.go` and the run loop's machines ----

/// Go `TestMapRoutineBackoffCanBePaused`: while the map routine waits to reconnect, the client
/// still takes its next instruction at once. Go pauses it; this client has no pause yet, so the
/// instruction is a login, which ends the wait (Go's `Login` cancels the `mapCtx` the wait is on),
/// while a node-state change during the wait leaves it running and rides on the next poll.
#[tokio::test(start_paused = true)]
async fn reconnect_wait_serves_a_login_at_once() {
    let mut client = start(|attempt| match attempt {
        0 => rejecting(|path, json| {
            (path == "/machine/map" && json["Stream"] == true)
                .then(|| slow_down(429, "300"))
                .flatten()
        }),
        _ => FakeControl::with_keep_alives(),
    });
    let (_, start) = client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    Command::SetHostname {
        hostname: "during-the-wait".to_owned(),
    }
    .send(&client.handle);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 1, "still waiting");

    client.login(LoginFlags { new_node_key: true });
    let (register, at) = client.next_request("/machine/register", |_| true).await;
    assert_eq!(
        at - start,
        Duration::from_secs(20),
        "the login ends the wait"
    );
    assert!(register["OldNodeKey"].is_string(), "{register}");
    assert_eq!(register["Hostinfo"]["Hostname"], "during-the-wait");
}

/// Go `TestWaitRetryAfter`, as the map routine uses it: a rate-limited poll reconnects after the
/// delay control asked for, capped at five minutes, or at once when the wait is cancelled (a
/// login), and the local backoff is not used.
#[tokio::test(start_paused = true)]
async fn wait_retry_after_matches_go() {
    for (name, retry_after, cancel_after, want) in [
        ("returns_on_context_cancellation", "60", Some(1), 1),
        ("returns_on_specified_retry_time", "60", None, 60),
        ("does_not_exceed_max_wait_time", "301", None, 300),
    ] {
        let mut client = start(move |attempt| match attempt {
            0 => rejecting(move |path, json| {
                (path == "/machine/map" && json["Stream"] == true)
                    .then(|| slow_down(429, retry_after))
                    .flatten()
            }),
            _ => FakeControl::with_keep_alives(),
        });
        let (_, rejected_at) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        if let Some(after) = cancel_after {
            tokio::time::sleep(Duration::from_secs(after)).await;
            client.login(LoginFlags::default());
        }
        let (_, at) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        assert_eq!(at - rejected_at, Duration::from_secs(want), "{name}");
    }
}

/// A failed non-streaming update is retried with the state as it is then, and does not end the
/// map poll (Go's `updateRoutine` backs off and tries again).
#[tokio::test(start_paused = true)]
async fn failed_update_is_retried_without_ending_the_poll() {
    let updates = Arc::new(AtomicUsize::new(0));
    let mut client = start({
        let updates = updates.clone();
        move |_| {
            let updates = updates.clone();
            rejecting(move |path, json| {
                (is_update(path, json) && updates.fetch_add(1, Ordering::SeqCst) == 0).then_some(
                    Rejection {
                        status: 500,
                        retry_after: None,
                        body: "oops",
                    },
                )
            })
        }
    });
    let (_, failed_at) = client.next_update().await;
    // Retried on its own, after the backoff, with no new state to send.
    let (_, retried_at) = client.next_update().await;
    assert!(
        retried_at - failed_at < Duration::from_secs(1),
        "{:?}",
        retried_at - failed_at
    );
    assert_eq!(updates.load(Ordering::SeqCst), 2);
    Command::SetHostname {
        hostname: "after".to_owned(),
    }
    .send(&client.handle);
    let (update, _) = client.next_update().await;
    assert_eq!(update["Hostinfo"]["Hostname"], "after", "{update}");
    assert_eq!(
        client.attempts.load(Ordering::SeqCst),
        1,
        "the poll went on"
    );
}

/// Setting the node state to what it already is sends nothing.
#[tokio::test(start_paused = true)]
async fn unchanged_node_state_sends_nothing() {
    let mut client = start(|_| FakeControl::with_keep_alives());
    client.next_update().await;
    client.handle.set_hostname("one".to_owned());
    let (update, _) = client.next_update().await;
    assert_eq!(update["Hostinfo"]["Hostname"], "one");
    client.handle.set_hostname("one".to_owned());
    tokio::time::sleep(Duration::from_secs(60)).await;
    while let Ok((path, json, _)) = client.received.try_recv() {
        assert!(!is_update(&path, &json), "{json}");
    }
}

/// One update at a time: a change while an update is in flight is sent after it, with the latest
/// state, so control never applies an older state last (Go sends them all from one
/// `updateRoutine`).
#[tokio::test(start_paused = true)]
async fn updates_go_one_at_a_time_with_the_latest_state() {
    let mut client = start(|_| FakeControl {
        update_delay: Some(Duration::from_secs(5)),
        ..FakeControl::with_keep_alives()
    });
    let (_, first_at) = client.next_update().await;
    for name in ["one", "two", "three"] {
        client.handle.set_hostname(name.to_owned());
    }
    let (update, at) = client.next_update().await;
    assert_eq!(
        at - first_at,
        Duration::from_secs(5),
        "after the first finished"
    );
    assert_eq!(update["Hostinfo"]["Hostname"], "three", "{update}");
}

/// A busy frame stream does not starve the other work: with a keep-alive every millisecond, a
/// node-state change still goes out at once.
#[tokio::test(start_paused = true)]
async fn other_work_runs_behind_a_ready_frame_stream() {
    let mut client = start(|_| FakeControl {
        keep_alive: Some(Duration::from_millis(1)),
        ..FakeControl::with_keep_alives()
    });
    client.next_update().await;
    let set_at = Instant::now();
    client.handle.set_hostname("busy".to_owned());
    let (update, at) = client.next_update().await;
    assert_eq!(update["Hostinfo"]["Hostname"], "busy");
    assert!(at - set_at < Duration::from_millis(10), "{:?}", at - set_at);
}

/// A frame whose bytes arrive in two reads, with other work handled in between (each loop
/// iteration drops the future that waits for work), is decoded once and whole.
#[tokio::test(start_paused = true)]
async fn a_frame_split_across_reads_survives_other_work() {
    let (chunks_tx, chunks_rx) = mpsc::unbounded_channel();
    let chunks = Arc::new(Mutex::new(Some(chunks_rx)));
    let mut client = start(move |_| FakeControl {
        stream_chunks: Some(chunks.clone()),
        ..FakeControl::with_keep_alives()
    });
    let frame = frames(&[SELF_AND_PEER]);
    let (first, second) = frame.split_at(frame.len() / 2);
    client.next_update().await;
    chunks_tx
        .send(bytes::Bytes::copy_from_slice(first))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    for name in ["a", "b"] {
        client.handle.set_hostname(name.to_owned());
        client.next_update().await;
    }
    chunks_tx
        .send(bytes::Bytes::copy_from_slice(second))
        .unwrap();
    let (map, update) = client.next_frame().await;
    assert_eq!(map.cursor.n, 1);
    assert_eq!(update.node.as_ref().map(|n| n.id), Some(1));
    assert!(
        matches!(&update.peer_update, Some(crate::PeerUpdate::Full(peers)) if peers.len() == 1)
    );
    assert_eq!(client.attempts.load(Ordering::SeqCst), 1);
}

/// The loop ends when every handle is gone, and when the status receiver is dropped, even while
/// it is paused at its bound.
#[tokio::test(start_paused = true)]
async fn the_loop_ends_with_its_handles_or_its_receiver() {
    let client = start(|_| FakeControl::with_keep_alives());
    drop(client.handle);
    tokio::time::timeout(Duration::from_secs(1), client.task)
        .await
        .expect("the loop ended")
        .unwrap();

    let bodies = vec![r#"{"OnlineChange": {"2": true}}"#; 200];
    let mut client = start(move |_| FakeControl {
        stream_prefix: frames(&bodies),
        ..FakeControl::with_keep_alives()
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    drop(client.statuses);
    tokio::time::timeout(Duration::from_secs(1), &mut client.task)
        .await
        .expect("the loop ended")
        .unwrap();
}

/// Take the loop's status receiver, leaving a closed one in its place.
fn take_statuses(client: &mut Loop) -> StatusReceiver {
    core::mem::replace(&mut client.statuses, StatusReceiver(mpsc::channel(1).1))
}

/// `connect`'s stream can be dropped, as `ts_cli_util::set_closest_derp` does once it has the
/// DERP map: the client keeps polling and sends the node state set after the drop, as it did
/// when the stream was a broadcast subscriber.
#[tokio::test(start_paused = true)]
async fn dropping_connects_stream_keeps_the_client_running() {
    let bodies = vec![r#"{"OnlineChange": {"2": true}}"#; 200];
    let mut client = start(move |_| FakeControl {
        stream_prefix: frames(&bodies),
        ..FakeControl::with_keep_alives()
    });
    let mut tasks = JoinSet::new();
    let (auth_url_tx, _auth_url_rx) = watch::channel(None);
    let mut stream = Box::pin(map_frames(
        take_statuses(&mut client),
        auth_url_tx,
        &mut tasks,
    ));
    assert!(stream.next().await.is_some(), "a map response");
    drop(stream);
    client.handle.set_hostname("after-the-drop".to_owned());
    client
        .next_request("/machine/map", |json| {
            json["Stream"] != true && json["Hostinfo"]["Hostname"] == "after-the-drop"
        })
        .await;
    let pauses = client.handle.status_pauses();
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(!client.task.is_finished(), "the loop still runs");
    assert_eq!(
        client.handle.status_pauses(),
        pauses,
        "nothing waits on the dropped stream"
    );
}

/// `connect`'s URL cell: a reconnect registration's URL sets it, and the next status that reports
/// the node logged in with no login pending clears it.
#[tokio::test(start_paused = true)]
async fn connects_url_cell_follows_the_login() {
    const URL_RESPONSE: &str = r#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":false,"AuthURL":"https://login.example/again","Error":""}"#;
    // The second attempt waits for the test, so the URL can be seen before the login succeeds.
    let authorized = Arc::new(tokio::sync::Notify::new());
    let mut client = start_waiting(Setup::default(), {
        let authorized = authorized.clone();
        move |attempt| {
            let authorized = authorized.clone();
            Box::pin(async move {
                if attempt == 0 {
                    return rejecting(|path, _| {
                        (path == "/machine/register").then_some(Rejection {
                            status: 200,
                            retry_after: None,
                            body: URL_RESPONSE,
                        })
                    });
                }
                authorized.notified().await;
                FakeControl {
                    stream_prefix: frames(&[SELF_AND_PEER]),
                    ..FakeControl::with_keep_alives()
                }
            })
        }
    });
    let mut tasks = JoinSet::new();
    let (auth_url_tx, mut auth_url_rx) = watch::channel(None);
    let mut stream = Box::pin(map_frames(
        take_statuses(&mut client),
        auth_url_tx,
        &mut tasks,
    ));
    tokio::time::timeout(WAIT, auth_url_rx.wait_for(Option::is_some))
        .await
        .expect("the URL within the wait")
        .unwrap();
    assert_eq!(
        auth_url_rx.borrow().as_ref().map(Url::as_str),
        Some("https://login.example/again")
    );
    authorized.notify_one();
    tokio::time::timeout(WAIT, stream.next())
        .await
        .expect("a map response within the wait")
        .expect("the client is running");
    tokio::time::timeout(WAIT, auth_url_rx.wait_for(Option::is_none))
        .await
        .expect("the URL cleared within the wait")
        .unwrap();
}

/// `connect`'s URL cell is cleared by a logout: its first status is of a new epoch, with no login
/// result and the node logged out, and the stopped poll sends nothing after it.
#[tokio::test(start_paused = true)]
async fn connects_url_cell_clears_on_logout() {
    const URL_RESPONSE: &str = r#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":false,"AuthURL":"https://login.example/again","Error":""}"#;
    let mut client = start(|_| {
        rejecting(|path, json| {
            let login = json.get("Expiry").is_none_or(serde_json::Value::is_null);
            (path == "/machine/register" && login).then_some(Rejection {
                status: 200,
                retry_after: None,
                body: URL_RESPONSE,
            })
        })
    });
    let mut tasks = JoinSet::new();
    let (auth_url_tx, mut auth_url_rx) = watch::channel(None);
    let _stream = Box::pin(map_frames(
        take_statuses(&mut client),
        auth_url_tx,
        &mut tasks,
    ));
    tokio::time::timeout(WAIT, auth_url_rx.wait_for(Option::is_some))
        .await
        .expect("the URL within the wait")
        .unwrap();

    let done = client
        .handle
        .submit_logout(Epoch::initial().next())
        .unwrap();
    tokio::time::timeout(WAIT, done)
        .await
        .expect("the logout within the wait")
        .unwrap();
    tokio::time::timeout(WAIT, auth_url_rx.wait_for(Option::is_none))
        .await
        .expect("the URL cleared by the logout within the wait")
        .unwrap();
}

/// A silent poll is ended by the watchdog at 120 s and the client reconnects, reporting the poll
/// disconnected in between; a stalled non-streaming update does not hold the poll open.
#[tokio::test(start_paused = true)]
async fn watchdog_reconnects_a_silent_poll_and_recovers_health() {
    for stalled_update in [false, true] {
        let mut client = start(move |attempt| FakeControl {
            stream_prefix: frames(&[r#"{"Seq": 1}"#]),
            update_delay: (stalled_update && attempt == 0).then_some(Duration::from_secs(3600)),
            ..Default::default()
        });
        let start = Instant::now();
        client.next_status().await;
        assert!(client.handle.is_connected());
        let (_, at) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        assert_eq!(at, start, "the first poll");
        let (_, at) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        assert!(at - start >= Duration::from_secs(120), "{:?}", at - start);
        assert!(at - start < Duration::from_secs(121), "{:?}", at - start);
        let ended = client.next_status().await;
        assert!(ended.err.is_some() && !ended.in_map_poll, "{ended:?}");
        client.next_frame().await;
        assert!(
            client.handle.is_connected(),
            "the replacement poll restores health"
        );
    }
}

/// The netmap cache follows the client's map polls: a poll control answers with a fresh session
/// starts the cached netmap afresh, and one it resumes continues it. Each poll asks to resume the
/// session the one before it named. Every map status carries the cache acknowledgement, which
/// reaches the writer when the consumer installs it, for a fresh and for a resumed opening.
#[tokio::test(start_paused = true)]
async fn cache_acks_follow_fresh_and_resumed_openings() {
    use crate::tokio::netmap_cache::NetmapCache;

    const OPENING: &str = r#"{"MapSessionHandle": "sess-1", "Seq": 1,
        "Node": {"ID": 1, "StableID": "self-1", "CapMap": {"cache-network-maps": null}},
        "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#;
    for (name, second, want_open, want_peers) in [
        (
            "fresh session",
            r#"{"MapSessionHandle": "sess-2", "Seq": 1,
                "Node": {"ID": 1, "StableID": "self-1", "CapMap": {"cache-network-maps": null}}}"#,
            SessionOpen::Fresh,
            0,
        ),
        (
            "resumed session",
            r#"{"MapSessionHandle": "sess-1", "Seq": 2,
                "PeersChanged": [{"ID": 3, "StableID": "peer-3"}]}"#,
            SessionOpen::Resumed,
            2,
        ),
    ] {
        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-loop-{}-{}",
            std::process::id(),
            name.replace(' ', "-")
        ));
        std::fs::remove_dir_all(&dir).ok();
        let setup = Setup {
            cache: Some(NetmapCacheWriter::new(NetmapCache::new(&dir))),
            ..Default::default()
        };
        let mut client = start_with(setup, move |attempt| FakeControl {
            stream_prefix: frames(&[[OPENING, second][attempt.min(1)]]),
            stream_ends_after: (attempt == 0).then_some(Duration::from_secs(1)),
            ..Default::default()
        });
        let (first, _) = client.next_frame().await;
        assert_eq!(first.open, SessionOpen::Fresh, "{name}");
        first.cache_ack().expect("an ack").installed().await;
        let (resume, _) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        let (resume, _) = if resume["MapSessionHandle"].is_null() {
            client
                .next_request("/machine/map", |json| json["Stream"] == true)
                .await
        } else {
            (resume, Instant::now())
        };
        assert_eq!(resume["MapSessionHandle"], "sess-1", "{name}: {resume}");
        let (opening, _) = client.next_frame().await;
        assert_eq!(opening.open, want_open, "{name}");
        let session_changed = opening.cursor.session != first.cursor.session;
        assert_eq!(session_changed, want_open == SessionOpen::Fresh, "{name}");
        opening.cache_ack().expect("an ack").installed().await;

        let cached = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .unwrap_or_else(|| panic!("{name}: nothing cached"));
        let peers = match cached.peer_update {
            Some(crate::PeerUpdate::Full(peers)) => peers.len(),
            None => 0,
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(peers, want_peers, "{name}");
        std::fs::remove_dir_all(&dir).ok();
    }
}

// ---- The rate-limited update wait (Go `updateRoutine`'s `waitRetryAfter`) ----

/// A rate-limited update does not end the poll. It is retried once the delay control asked for
/// has passed, capped at five minutes, with the state as it is then: a change during the wait
/// rides on the retry. After a successful retry the next change goes out at once. Control's
/// keep-alives keep the poll up through a wait longer than its 120 s watchdog.
#[tokio::test(start_paused = true)]
async fn rate_limited_update_waits_then_sends_the_latest_state() {
    for (name, rejected, status, retry_after, want_wait) in [
        ("post-connect update, 429", 0, 429, "30", 30),
        ("side update, 503, capped", 1, 503, "600", 300),
    ] {
        let updates = Arc::new(AtomicUsize::new(0));
        let mut client = start({
            let updates = updates.clone();
            move |_| {
                let updates = updates.clone();
                rejecting(move |path, json| {
                    (is_update(path, json) && updates.fetch_add(1, Ordering::SeqCst) == rejected)
                        .then(|| slow_down(status, retry_after))
                        .flatten()
                })
            }
        });
        let (_, mut rejected_at) = client.next_update().await;
        if rejected == 1 {
            client.handle.set_hostname("one".to_owned());
            rejected_at = client.next_update().await.1;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        client.handle.set_hostname("two".to_owned());
        let (retry, retried_at) = client.next_update().await;
        assert_eq!(
            retried_at - rejected_at,
            Duration::from_secs(want_wait),
            "{name}"
        );
        assert_eq!(retry["Hostinfo"]["Hostname"], "two", "{name}: {retry}");
        assert!(client.handle.is_connected(), "{name}");

        client.handle.set_hostname("three".to_owned());
        let (update, sent_at) = client.next_update().await;
        assert_eq!(
            sent_at, retried_at,
            "{name}: no wait after a successful retry"
        );
        assert_eq!(update["Hostinfo"]["Hostname"], "three", "{name}");
        assert_eq!(client.attempts.load(Ordering::SeqCst), 1, "{name}");
    }
}

/// The update wait outlives the map poll, however the poll ends (the watchdog on a silent poll,
/// control closing it, a failed reconnect): the next poll holds its post-connect update back
/// until the wait is over and then sends the latest state. Go's `updateRoutine` waits on a
/// context a failed map poll does not cancel (`auto.go:76,98`).
#[tokio::test(start_paused = true)]
async fn rate_limited_update_wait_outlives_the_poll() {
    for (name, wait) in [("silent", 600), ("closed", 30), ("failed reconnect", 30)] {
        let mut client = start(move |attempt| {
            let rejecting_first = rejecting(move |path, json| {
                is_update(path, json)
                    .then(|| slow_down(503, if wait == 600 { "600" } else { "30" }))
                    .flatten()
            });
            match (name, attempt) {
                (_, 0) => FakeControl {
                    keep_alive: None,
                    stream_ends_after: (name != "silent").then_some(Duration::from_secs(1)),
                    ..rejecting_first
                },
                ("failed reconnect", 1) => rejecting(|path, _| {
                    (path == "/machine/register").then_some(Rejection {
                        status: 500,
                        retry_after: None,
                        body: "down",
                    })
                }),
                _ => FakeControl::with_keep_alives(),
            }
        });
        let (_, rejected_at) = client.next_update().await;
        client.handle.set_hostname("during".to_owned());
        let (update, sent_at) = client.next_update().await;
        assert!(client.attempts.load(Ordering::SeqCst) >= 2, "{name}");
        assert_eq!(
            sent_at - rejected_at,
            Duration::from_secs(wait.min(300)),
            "{name}"
        );
        assert_eq!(update["Hostinfo"]["Hostname"], "during", "{name}: {update}");
    }
}

/// A login ends the update wait, as Go's `Login` cancels the context `updateRoutine` waits on:
/// the re-registered poll sends its post-connect update straight away.
#[tokio::test(start_paused = true)]
async fn login_ends_a_rate_limited_update_wait() {
    let mut client = start(|attempt| match attempt {
        0 => rejecting(|path, json| {
            is_update(path, json)
                .then(|| slow_down(503, "600"))
                .flatten()
        }),
        _ => FakeControl::with_keep_alives(),
    });
    let (_, rejected_at) = client.next_update().await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    client.login(LoginFlags::default());
    let (_, sent_at) = client.next_update().await;
    assert_eq!(sent_at - rejected_at, Duration::from_secs(10));
}

/// Every request carries the whole current node state on the wire: the register, the streaming
/// request and the post-connect update of a poll that starts after the state changed, and each
/// later update. An empty route list withdraws every route instead of falling back to the
/// configured ones.
#[tokio::test(start_paused = true)]
async fn requests_on_the_wire_carry_the_current_node_state() {
    let config = crate::Config {
        advertise_routes: vec!["192.0.2.0/24".parse().unwrap()],
        hostname: Some("start-up".to_owned()),
        ..Default::default()
    };
    let mut client = start_with(
        Setup {
            config,
            ..Default::default()
        },
        move |attempt| FakeControl {
            stream_ends_after: (attempt == 0).then_some(Duration::from_secs(1)),
            ..FakeControl::with_keep_alives()
        },
    );
    client.next_update().await;
    // The state the first connection leaves behind.
    Command::SetEndpoints {
        endpoints: vec![ts_control_serde::Endpoint {
            endpoint: "198.51.100.1:41641".parse().unwrap(),
            ty: ts_control_serde::EndpointType::Local,
        }],
        stun: crate::StunFacts::from_reflexive(&[]),
        port_map: None,
    }
    .send(&client.handle);
    client
        .handle
        .set_routable_ips(vec!["203.0.113.0/24".parse().unwrap()]);
    client.handle.set_hostname("renamed".to_owned());

    // The reconnect's register, streaming request and post-connect update.
    let (register, _) = client.next_request("/machine/register", |_| true).await;
    let (streaming, _) = client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    let mut post_connect = client.next_update().await.0;
    while post_connect["Hostinfo"]["Hostname"] != "renamed"
        || post_connect["Hostinfo"]["RoutableIPs"] != serde_json::json!(["203.0.113.0/24"])
    {
        post_connect = client.next_update().await.0;
    }
    for (what, request) in [
        ("register", &register),
        ("streaming", &streaming),
        ("post-connect update", &post_connect),
    ] {
        assert_eq!(
            request["Hostinfo"]["RoutableIPs"],
            serde_json::json!(["203.0.113.0/24"]),
            "{what}: {request}"
        );
        assert_eq!(
            request["Hostinfo"]["Hostname"], "renamed",
            "{what}: {request}"
        );
    }
    for (what, request) in [
        ("streaming", &streaming),
        ("post-connect update", &post_connect),
    ] {
        assert_eq!(
            request["Endpoints"],
            serde_json::json!(["198.51.100.1:41641"]),
            "{what}: {request}"
        );
    }

    client.handle.set_home_region(
        ts_derp::RegionId(core::num::NonZeroU32::new(4).unwrap()),
        BTreeMap::new(),
    );
    let (update, _) = client.next_update().await;
    assert_eq!(
        update["Hostinfo"]["NetInfo"]["PreferredDERP"], 4,
        "{update}"
    );
    assert_eq!(
        update["Endpoints"],
        serde_json::json!(["198.51.100.1:41641"])
    );
    assert_eq!(update["Hostinfo"]["Hostname"], "renamed");

    client.handle.set_routable_ips(Vec::new());
    let (update, _) = client.next_update().await;
    assert_eq!(update["Hostinfo"]["RoutableIPs"], serde_json::Value::Null);
}

// ---- The ordered status stream ----

/// A consumer that falls behind loses no map response: a peer removal followed by 40 more
/// responses, read by a consumer that starts 10 s late, all arrive, in order. On `main` at
/// `7ef2b8ec` the same traffic through the `broadcast(32)` loses 10 of 42, the removal among them.
#[tokio::test(start_paused = true)]
async fn lagging_consumer_loses_no_removal() {
    let tail: Vec<String> = (0..40)
        .map(|i| format!(r#"{{"OnlineChange": {{"{}": true}}}}"#, 100 + i))
        .collect();
    let mut bodies = vec![SELF_AND_PEER, r#"{"PeersRemoved": [2]}"#];
    bodies.extend(tail.iter().map(String::as_str));
    let n = bodies.len();
    let wire = frames(&bodies);
    let mut client = start(move |_| FakeControl {
        stream_prefix: wire.clone(),
        ..FakeControl::with_keep_alives()
    });
    tokio::time::sleep(Duration::from_secs(10)).await;
    let mut cursors = Vec::new();
    let mut online = Vec::new();
    let mut removed = false;
    while cursors.len() < n {
        let (map, frame) = client.next_frame().await;
        removed |= matches!(
            &frame.peer_update,
            Some(crate::PeerUpdate::Delta { remove, .. }) if !remove.is_empty()
        );
        online.extend(frame.online_change.keys().copied());
        cursors.push(map.cursor.n);
    }
    assert_eq!(online, (100..140).collect::<Vec<_>>(), "the tail, in order");
    assert!(removed, "the peer removal reaches the consumer");
    assert_eq!(
        cursors,
        (1..=n as u64).collect::<Vec<_>>(),
        "every response, in order"
    );
}

/// At the bound the client pauses its map attempt instead of dropping or collapsing anything:
/// it stops reading frames, the watchdog does not fire however long the pause lasts, and
/// node-state updates still go out. Once the consumer reads, every response arrives in order on
/// the same poll.
#[tokio::test(start_paused = true)]
async fn the_bound_pauses_the_poll_and_loses_nothing() {
    let n = 300;
    let bodies = vec![r#"{"OnlineChange": {"3": true}}"#; n];
    let mut client = start(move |_| FakeControl {
        stream_prefix: frames(&bodies),
        ..FakeControl::with_keep_alives()
    });
    client.next_update().await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    client.handle.set_hostname("paused".to_owned());
    let (update, _) = client.next_update().await;
    assert_eq!(
        update["Hostinfo"]["Hostname"], "paused",
        "updates run while paused"
    );
    assert_eq!(
        client.attempts.load(Ordering::SeqCst),
        1,
        "no watchdog reconnect"
    );
    assert_eq!(
        client.handle.status_pauses(),
        1,
        "paused once, at the bound"
    );

    let mut cursors = Vec::new();
    while cursors.len() < n {
        cursors.push(client.next_frame().await.0.cursor.n);
    }
    assert_eq!(cursors, (1..=n as u64).collect::<Vec<_>>());
    assert_eq!(client.attempts.load(Ordering::SeqCst), 1);
}

/// A login is served while the client is paused: it stops the map attempt at once (what was
/// already held is still delivered, then the stopped poll), and the new goal's registration waits
/// for a free slot and then reports success under the goal.
#[tokio::test(start_paused = true)]
async fn a_login_is_served_while_paused() {
    let n = 300;
    let bodies = vec![r#"{"OnlineChange": {"3": true}}"#; n];
    let mut client = start(move |attempt| FakeControl {
        stream_prefix: if attempt == 0 {
            frames(&bodies)
        } else {
            bytes::Bytes::new()
        },
        ..FakeControl::with_keep_alives()
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(client.handle.status_pauses(), 1);
    let goal = client.login(LoginFlags::default());
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        client.attempts.load(Ordering::SeqCst),
        1,
        "the register waits for a slot"
    );

    let mut maps = 0;
    let stopped = loop {
        let st = client.next_status().await;
        if st.map.is_some() {
            maps += 1;
        } else {
            break st;
        }
    };
    assert!(
        maps < n,
        "the attempt stopped: {maps} of {n} maps were read"
    );
    assert!(
        !stopped.in_map_poll && stopped.auth.is_none(),
        "{stopped:?}"
    );
    let st = client.next_status().await;
    let auth = st.auth.expect("the goal's outcome");
    assert_eq!(auth.login_gen, goal);
    assert!(matches!(auth.kind, AuthKind::Succeeded), "{auth:?}");
    assert_eq!(client.attempts.load(Ordering::SeqCst), 2);
}

/// A logout is served while the client is paused: it clears what the client holds, which ends
/// the pause, stamps what follows with its epoch, and stops the map poll.
#[tokio::test(start_paused = true)]
async fn a_logout_is_served_while_paused() {
    let n = 300;
    let bodies = vec![r#"{"OnlineChange": {"3": true}}"#; n];
    let mut client = start(move |_| FakeControl {
        stream_prefix: frames(&bodies),
        ..FakeControl::with_keep_alives()
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(client.handle.status_pauses(), 1);

    let epoch = Epoch::initial().next();
    let logged_out = client
        .handle
        .submit_logout(epoch)
        .expect("room for a logout");
    let mut tail = Vec::new();
    loop {
        let st = client.next_status().await;
        let done = st.epoch == epoch;
        tail.push(st);
        if done {
            break;
        }
    }
    let last = tail.last().unwrap();
    assert!(
        !last.logged_in && !last.in_map_poll && last.map.is_none(),
        "{last:?}"
    );
    assert_eq!(
        tail.len(),
        STATUS_CHANNEL + 1,
        "only what was already in the channel precedes the logout"
    );
    assert!(
        tail[..tail.len() - 1]
            .iter()
            .all(|st| st.epoch == Epoch::initial())
    );
    let (logout, _) = client
        .next_request("/machine/register", |json| !json["Expiry"].is_null())
        .await;
    assert!(logout["Expiry"].is_string(), "{logout}");
    assert_eq!(logged_out.await, Ok(()));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        client.statuses.0.try_recv().is_err(),
        "logged out: nothing more"
    );
    assert_eq!(
        client.attempts.load(Ordering::SeqCst),
        2,
        "the logout's connection, and no map attempt after it"
    );
}

/// A login right after a logout registers only once the logout's expiry request has finished,
/// so the expiry cannot land after the registration of the same key. A second logout waits for
/// the same request.
#[tokio::test(start_paused = true)]
async fn a_login_waits_for_the_logout_request() {
    let mut client = start(|_| FakeControl {
        logout_delay: Some(Duration::from_secs(5)),
        ..FakeControl::with_keep_alives()
    });
    client.next_update().await;
    let first = client
        .handle
        .submit_logout(Epoch::initial().next())
        .unwrap();
    let second = client
        .handle
        .submit_logout(Epoch::initial().next().next())
        .unwrap();
    client.login(LoginFlags::default());
    let (_, expiry_at) = client
        .next_request("/machine/register", |json| !json["Expiry"].is_null())
        .await;
    let (register, register_at) = client.next_request("/machine/register", |_| true).await;
    assert!(
        register["Expiry"].is_null(),
        "one expiry request: {register}"
    );
    assert_eq!(register_at - expiry_at, Duration::from_secs(5));
    assert_eq!(first.await, Ok(()));
    assert_eq!(second.await, Ok(()));
}

/// A poll whose opening frame cannot be decoded ends with a poll error, not as if control had
/// closed it.
#[tokio::test(start_paused = true)]
async fn an_undecodable_frame_is_a_poll_error() {
    let mut client = start(|attempt| FakeControl {
        stream_prefix: if attempt == 0 {
            frames(&["{not json"])
        } else {
            bytes::Bytes::new()
        },
        ..FakeControl::with_keep_alives()
    });
    let st = client.next_status().await;
    assert!(
        matches!(st.err, Some(StatusError::Poll(_))) && !st.in_map_poll,
        "{st:?}"
    );
}

/// A fresh opening drops the old session: after control answers a resume request with a new,
/// handle-less session (an opening map or an opening keep-alive), the next poll asks to resume
/// nothing, rather than the old session's handle and cursor.
#[tokio::test(start_paused = true)]
async fn a_fresh_opening_drops_the_old_session() {
    for (name, opening) in [
        ("map", r#"{"Node": {"ID": 1, "StableID": "self-1"}}"#),
        ("keep-alive", r#"{"KeepAlive": true}"#),
    ] {
        let mut client = start(move |attempt| FakeControl {
            stream_prefix: frames(&[[SELF_AND_PEER, opening][attempt.min(1)]]),
            stream_ends_after: Some(Duration::from_secs(1)),
            ..Default::default()
        });
        let streaming = |json: &serde_json::Value| json["Stream"] == true;
        let (first, _) = client.next_request("/machine/map", streaming).await;
        assert!(first["MapSessionHandle"].is_null(), "{name}: {first}");
        let (resume, _) = client.next_request("/machine/map", streaming).await;
        assert_eq!(resume["MapSessionHandle"], "sess-1", "{name}: {resume}");
        let (after, _) = client.next_request("/machine/map", streaming).await;
        assert!(after["MapSessionHandle"].is_null(), "{name}: {after}");
    }
}

/// A login result of a goal that a newer goal replaced before it was delivered never reaches the
/// consumer, and the newer goal's success is reported under its own generation.
#[tokio::test(start_paused = true)]
async fn a_superseded_goals_result_is_purged() {
    const URL_RESPONSE: &str = r#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":false,"AuthURL":"https://login.example/a","Error":""}"#;
    // More maps than the channel holds, fewer than the bound: the rest wait in the client.
    let bodies = vec![r#"{"OnlineChange": {"3": true}}"#; STATUS_CHANNEL + 8];
    let mut client = start(move |attempt| match attempt {
        0 => FakeControl {
            stream_prefix: frames(&bodies),
            stream_ends_after: Some(Duration::from_secs(1)),
            ..Default::default()
        },
        1 => rejecting(|path, _| {
            (path == "/machine/register").then_some(Rejection {
                status: 200,
                retry_after: None,
                body: URL_RESPONSE,
            })
        }),
        _ => FakeControl::with_keep_alives(),
    });
    let seed = client.login_gen;
    // The reconnect's URL for the seed goal is held behind the maps.
    client.next_request("/machine/register", |_| true).await;
    client.next_request("/machine/register", |_| true).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let goal = client.login(LoginFlags::default());
    let mut results = Vec::new();
    while results.is_empty() {
        let st = client.next_status().await;
        results.extend(
            st.auth
                .map(|auth| (auth.login_gen, auth.kind, st.logged_in)),
        );
    }
    let (login_gen, kind, logged_in) = results.remove(0);
    assert_ne!(login_gen, seed, "the superseded goal's URL was purged");
    assert_eq!(login_gen, goal);
    assert!(matches!(kind, AuthKind::Succeeded), "{kind:?}");
    assert!(logged_in);
}

/// The registration at the start of every poll runs under the goal the caller seeded the client
/// with, so its outcomes pass the caller's check before any explicit login: here a URL on a
/// reconnect, then the success that clears it.
#[tokio::test(start_paused = true)]
async fn reconnect_registration_reports_under_the_seed_goal() {
    const URL_RESPONSE: &str = r#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":false,"AuthURL":"https://login.example/again","Error":""}"#;
    let mut client = start(|attempt| match attempt {
        0 => rejecting(|path, _| {
            (path == "/machine/register").then_some(Rejection {
                status: 200,
                retry_after: None,
                body: URL_RESPONSE,
            })
        }),
        _ => FakeControl::with_keep_alives(),
    });
    let seed = client.login_gen;
    let st = client.next_status().await;
    let auth = st.auth.expect("a login result");
    assert_eq!(auth.login_gen, seed);
    assert!(matches!(&auth.kind, AuthKind::Url(u) if u.as_str() == "https://login.example/again"));
    assert!(!st.logged_in, "a URL is a pending login");
    let st = client.next_status().await;
    let auth = st.auth.expect("a login result");
    assert_eq!(auth.login_gen, seed);
    assert!(matches!(auth.kind, AuthKind::Succeeded));
    assert!(st.logged_in);
}

/// A reserved login slot that is dropped submits nothing, and a full queue answers `Busy`
/// before the caller allocates a generation.
#[tokio::test(start_paused = true)]
async fn a_dropped_login_permit_submits_nothing() {
    let (cmd, mut cmd_rx) = mpsc::channel(1);
    let handle = ControlHandle {
        cmd,
        carried: watch::Sender::new(CarriedNodeState::default()),
        connected: watch::channel(false).1,
        pauses: Arc::default(),
    };
    let permit = handle.try_reserve_login().unwrap();
    assert_eq!(handle.try_reserve_login().unwrap_err(), SubmitError::Busy);
    drop(permit);
    assert!(cmd_rx.try_recv().is_err(), "nothing was sent");
    let login_gen = LoginGen::next();
    handle
        .try_reserve_login()
        .unwrap()
        .send(login_gen, LoginFlags::default());
    assert!(matches!(
        cmd_rx.try_recv(),
        Ok(ControlCommand::Login { login_gen: g, .. }) if g == login_gen
    ));
}

/// A logout that meets a full command queue is refused before anything is sent: the client never
/// sees it, so its map poll keeps running and control is not asked to expire the key. The
/// runtime's and `Device`'s logout docs describe this case.
#[tokio::test(start_paused = true)]
async fn a_logout_on_a_full_queue_is_not_submitted() {
    let (cmd, mut cmd_rx) = mpsc::channel(1);
    let handle = ControlHandle {
        cmd,
        carried: watch::Sender::new(CarriedNodeState::default()),
        connected: watch::channel(false).1,
        pauses: Arc::default(),
    };
    handle
        .try_reserve_login()
        .unwrap()
        .send(LoginGen::next(), LoginFlags::default());
    assert_eq!(
        handle.submit_logout(Epoch::initial().next()).err(),
        Some(SubmitError::Busy)
    );
    assert!(matches!(
        cmd_rx.try_recv(),
        Ok(ControlCommand::Login { .. })
    ));
    assert!(
        cmd_rx.try_recv().is_err(),
        "the logout never reached the client"
    );
}

/// Keep-alives are not statuses, but their consent URL and control time reach the sideband even
/// while nobody reads the status stream.
#[tokio::test(start_paused = true)]
async fn keep_alive_sideband_reaches_its_consumers_with_an_unread_stream() {
    let mut client = start(|_| FakeControl {
        stream_prefix: frames(&[
            SELF_AND_PEER,
            r#"{"KeepAlive": true}"#,
            r#"{"KeepAlive": true, "PopBrowserURL": "https://login.example/pop"}"#,
            r#"{"KeepAlive": true, "PopBrowserURL": "https://login.example/pop"}"#,
            r#"{"KeepAlive": true, "ControlTime": "2026-01-02T03:04:05Z"}"#,
        ]),
        ..FakeControl::with_keep_alives()
    });
    let (epoch, url) = tokio::time::timeout(WAIT, client.sideband.consent_urls.recv())
        .await
        .expect("a consent URL within the wait")
        .unwrap();
    assert_eq!(
        (epoch, url.as_str()),
        (Epoch::initial(), "https://login.example/pop")
    );
    tokio::time::timeout(WAIT, client.sideband.control_time.changed())
        .await
        .expect("a control time within the wait")
        .unwrap();
    let sample = client.sideband.control_time.borrow().unwrap();
    assert_eq!(sample.control.timestamp(), 1_767_323_045);
    assert_eq!(sample.epoch, Epoch::initial());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        client.sideband.consent_urls.try_recv().is_err(),
        "a repeat is not sent again"
    );

    let mut maps = 0;
    while let Ok(st) = client.statuses.0.try_recv() {
        maps += usize::from(st.map.is_some());
    }
    assert_eq!(maps, 1, "keep-alives are not statuses");
}

/// A logout expires the key control accepted, not one a login only proposed: queued right after
/// a login with a new key, or after that key's registration failed, the expiry request names the
/// registered key. Once a new key is registered, a logout expires that one.
#[tokio::test(start_paused = true)]
async fn a_logout_expires_the_accepted_key() {
    for case in [
        "queued after the login",
        "after a failed rotation",
        "after a rotation",
    ] {
        let keys = ts_keys::NodeState::generate();
        let accepted = keys.node_keys.public.to_string();
        let mut client = start_with(
            Setup {
                keys,
                ..Default::default()
            },
            move |attempt| match (case, attempt) {
                ("after a failed rotation", 1..) => rejecting(|path, json| {
                    (path == "/machine/register" && json["Expiry"].is_null()).then_some(Rejection {
                        status: 500,
                        retry_after: None,
                        body: "down",
                    })
                }),
                _ => FakeControl::with_keep_alives(),
            },
        );
        client.next_update().await;
        client.login(LoginFlags { new_node_key: true });
        let mut want = accepted.clone();
        match case {
            "after a failed rotation" => {
                let (register, _) = client.next_request("/machine/register", |_| true).await;
                assert_ne!(register["NodeKey"], accepted.as_str(), "{case}");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            "after a rotation" => {
                let (register, _) = client.next_request("/machine/register", |_| true).await;
                want = register["NodeKey"].as_str().unwrap().to_owned();
                client.next_update().await;
            }
            _ => {}
        }
        let logged_out = client
            .handle
            .submit_logout(Epoch::initial().next())
            .unwrap();
        let (expiry, _) = client
            .next_request("/machine/register", |json| !json["Expiry"].is_null())
            .await;
        assert_eq!(expiry["NodeKey"], want.as_str(), "{case}: {expiry}");
        assert_eq!(logged_out.await, Ok(()), "{case}");
    }
}

/// A logout during a rotation expires only the accepted key, as Go's `TryLogout` does, and drops
/// the proposed key, so the next default login registers the accepted key again with no rotation
/// anchor.
#[tokio::test(start_paused = true)]
async fn a_logout_during_a_rotation_expires_the_accepted_key_and_drops_the_proposal() {
    let keys = ts_keys::NodeState::generate();
    let accepted = keys.node_keys.public.to_string();
    let mut client = start_with(
        Setup {
            keys,
            ..Default::default()
        },
        // Every registration after the first is answered only after a minute.
        |attempt| FakeControl {
            register_delay: (attempt >= 1).then_some(Duration::from_secs(60)),
            ..FakeControl::with_keep_alives()
        },
    );
    client.next_update().await;
    client.login(LoginFlags { new_node_key: true });
    let (register, _) = client.next_request("/machine/register", |_| true).await;
    assert_ne!(register["NodeKey"], accepted.as_str(), "{register}");
    let logged_out = client
        .handle
        .submit_logout(Epoch::initial().next())
        .unwrap();
    let (expiry, _) = client.next_request("/machine/register", |_| true).await;
    assert!(!expiry["Expiry"].is_null(), "{expiry}");
    assert_eq!(expiry["NodeKey"], accepted.as_str(), "{expiry}");
    assert_eq!(logged_out.await, Ok(()));

    // The next register is the login's: there was no second expiry.
    client.login(LoginFlags::default());
    let (register, _) = client.next_request("/machine/register", |_| true).await;
    assert!(register["Expiry"].is_null(), "{register}");
    assert_eq!(register["NodeKey"], accepted.as_str(), "{register}");
    assert!(register["OldNodeKey"].is_null(), "{register}");
}

// ---- FX: Go testcontrol's key expiry and node removal, as this client sees them today ----

/// A control that answers under `expire_all`.
fn expiring(expire_all: &ExpireAllNodes) -> impl Fn(usize) -> FakeControl + Send + Sync + 'static {
    let expire_all = expire_all.clone();
    move |_| FakeControl {
        expire_all: Some(expire_all.clone()),
        ..FakeControl::with_keep_alives()
    }
}

/// The self node of `frame`, after checking it is [`ExpireAllNodes`]'s, with the node key
/// `node_key` (as a request carries it) and its addresses.
fn expiring_self<'a>(frame: &'a StateUpdate, node_key: &serde_json::Value) -> &'a crate::Node {
    let me = frame.node.as_ref().expect("the self node");
    assert_eq!(serde_json::json!(me.node_key.to_string()), *node_key);
    let addresses: Vec<ipnet::IpNet> = vec![
        "192.0.2.1/32".parse().unwrap(),
        "2001:db8::1/128".parse().unwrap(),
    ];
    assert_eq!(me.addresses, addresses);
    me
}

/// The registrations among the requests control received so far.
fn registrations(client: &mut Loop) -> usize {
    let mut n = 0;
    while let Ok((path, _, _)) = client.received.try_recv() {
        n += usize::from(path == "/machine/register");
    }
    n
}

/// Go `TestOneNodeExpiredKey` (`integration_test.go:123-155`), as far as the control client
/// goes: `SetExpireAllNodes(true)` reaches the open poll as a map whose self node expired a minute
/// ago, and `SetExpireAllNodes(false)` as one whose self node does not expire. This pins what the
/// client does today: it hands both maps on and does nothing itself. The same poll stays up and
/// nothing registers again. `NeedsLogin` and the way back to `Running` are the backend's (P13).
#[tokio::test(start_paused = true)]
async fn expire_all_nodes_reaches_the_open_poll() {
    let expire_all = ExpireAllNodes::default();
    let mut client = start(expiring(&expire_all));
    let (register, _) = client.next_request("/machine/register", |_| true).await;
    let (poll, _) = client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    assert_eq!(poll["NodeKey"], register["NodeKey"]);
    let (_, up) = client.next_frame().await;
    let me = expiring_self(&up, &register["NodeKey"]);
    assert_eq!(me.key_expiry(), None, "up: the self node does not expire");

    expire_all.set(true);
    let (_, expired) = client.next_frame().await;
    let me = expiring_self(&expired, &register["NodeKey"]);
    let now = crate::tokio::netmap_cache_writer::now();
    let expiry = me.key_expiry().expect("an expiry");
    assert!(
        now - expiry >= chrono::TimeDelta::minutes(1)
            && now - expiry < chrono::TimeDelta::minutes(2),
        "{expiry} is a minute before {now}"
    );
    assert!(me.key_expired(now));

    expire_all.set(false);
    let (_, back) = client.next_frame().await;
    let me = expiring_self(&back, &register["NodeKey"]);
    assert_eq!(
        me.key_expiry(),
        None,
        "extended: the self node does not expire"
    );

    assert_eq!(client.attempts.load(Ordering::SeqCst), 1, "one poll");
    assert_eq!(registrations(&mut client), 0, "no second registration");
}

/// A register answered with `"NodeKeyExpired": true`, as Go testcontrol answers every register
/// while `SetExpireAllNodes(true)` is on (`testcontrol.go:1152-1177`; the fake's wire test
/// `expire_all_nodes_sets_node_key_expired` pins that answer, which this client never reads).
/// Go's `doLogin` (`direct.go:864-871`) does not log in on it: unless the attempt is already a
/// regeneration, it registers once more with a new node key, the old one as `OldNodeKey` when one
/// is persisted (`doLoginOrRegen`, `direct.go:536-547`), and that attempt fails if control still
/// says expired. This pins what the client does today, the gap S5b closes: it ignores the field,
/// reports the login as a success and polls with the key control called expired. The poll's self
/// node has expired, as testcontrol sends it.
#[tokio::test(start_paused = true)]
async fn node_key_expired_register_is_taken_as_a_login() {
    let expire_all = ExpireAllNodes::default();
    expire_all.set(true);
    let mut client = start(expiring(&expire_all));
    client.next_request("/machine/register", |_| true).await;
    let goal = client.login(LoginFlags::default());
    let (register, _) = client.next_request("/machine/register", |_| true).await;
    let st = loop {
        let st = client.next_status().await;
        if st.auth.is_some() {
            break st;
        }
    };
    let auth = st.auth.expect("a login result");
    assert_eq!(auth.login_gen, goal);
    assert!(matches!(auth.kind, AuthKind::Succeeded), "{auth:?}");
    assert!(st.logged_in);

    let (poll, _) = client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    assert_eq!(
        poll["NodeKey"], register["NodeKey"],
        "the expired key polls"
    );
    let (_, frame) = client.next_frame().await;
    let me = expiring_self(&frame, &register["NodeKey"]);
    assert!(me.key_expired(crate::tokio::netmap_cache_writer::now()));

    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        registrations(&mut client),
        0,
        "no registration with a new key"
    );
    assert_eq!(
        client.attempts.load(Ordering::SeqCst),
        2,
        "the login's poll"
    );
}

/// Go `TestMapRequestNodeRemoved` (`controlclient_test.go:600-633`): control answers every map
/// request with 404 or 500 and "node not found" (the fake's wire test
/// `rejecting_map_requests_rejects_only_map_requests` pins each status, which this client does not
/// tell apart). Go wraps `ErrNodeRemoved` around the 404 error, and not around the 500. This pins what the client does today, the gap P13b closes: both are the
/// same plain poll error (`Error::Internal(Http, MapRequest)`), never `StatusError::NodeRemoved`,
/// and after either the client registers again and polls again.
#[tokio::test(start_paused = true)]
async fn map_request_404_and_500_are_plain_poll_errors() {
    for (name, status, go_node_removed) in [("404", 404, true), ("500", 500, false)] {
        let mut client = start(move |_| FakeControl::rejecting_map_requests(status));
        let streaming = |json: &serde_json::Value| json["Stream"] == true;
        client.next_request("/machine/map", streaming).await;
        let err = loop {
            if let Some(err) = client.next_status().await.err {
                break err;
            }
        };
        assert!(
            matches!(
                &err,
                StatusError::Poll(e) if matches!(
                    **e,
                    Error::Internal(crate::InternalErrorKind::Http, crate::Operation::MapRequest)
                )
            ),
            "{name}: Go node removed: {go_node_removed}; got {err:?}"
        );
        client.next_request("/machine/register", |_| true).await;
        client.next_request("/machine/map", streaming).await;
        assert_eq!(client.attempts.load(Ordering::SeqCst), 2, "{name}");
    }
}

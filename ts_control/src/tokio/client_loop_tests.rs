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
use crate::FoldedMap;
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
    /// The loop does the first registration ([`AsyncControlClient::start`]).
    pub(super) unregistered: bool,
    /// How it logs in then.
    pub(super) flags: LoginFlags,
    pub(super) auth_key: Option<&'static str>,
    /// Whether Tailnet Lock is on, for the guard of the first registration.
    pub(super) locked: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            config: crate::Config::default(),
            keys: ts_keys::NodeState::generate(),
            login_gen: LoginGen::next(),
            cache: None,
            unregistered: false,
            flags: LoginFlags::default(),
            auth_key: None,
            locked: None,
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
    let (mut client_loop, handle, statuses, sideband) = ClientLoop::new(LoopParams {
        config: setup.config,
        keys: setup.keys,
        auth_key: setup.auth_key.map(str::to_owned),
        epoch: Epoch::initial(),
        login_gen,
        connector,
        netmap_cache: setup.cache,
    });
    if setup.unregistered {
        let guard = setup
            .locked
            .map(|locked| RotationGuard(Arc::new(move || locked.load(Ordering::SeqCst))));
        client_loop.register_first(guard, setup.flags);
    }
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

    /// The folded map of the next status that carries a map.
    pub(super) async fn next_frame(&mut self) -> (MapUpdate, Arc<FoldedMap>) {
        // One deadline for the search, so statuses without a map cannot extend it.
        let deadline = Instant::now() + WAIT;
        loop {
            let st = tokio::time::timeout_at(deadline, self.statuses.recv())
                .await
                .expect("a map status within the wait")
                .expect("the client is running");
            if let Some(map) = st.map {
                let MapChange::Rebuild { map: folded, .. } = map.change.clone();
                return (map, folded);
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

/// `n` map responses that the client holds one by one: a session opening whose self node carries
/// `disable-skip-status-queue` (so no map skips another), then online changes.
fn held_maps(n: usize) -> Vec<&'static str> {
    let mut bodies = vec![
        r#"{"Node": {"ID": 1, "StableID": "self-1",
            "CapMap": {"disable-skip-status-queue": null}}}"#,
    ];
    bodies.extend(core::iter::repeat_n(
        r#"{"OnlineChange": {"3": true}}"#,
        n - 1,
    ));
    bodies
}

// ---- Go `auto_test.go` and the run loop's machines ----

/// Go `TestMapRoutineBackoffCanBePaused`: while the map routine waits to reconnect, the client
/// still takes its next instruction at once. Here the instruction is a login, which ends the wait
/// (Go's `Login` cancels the `mapCtx` the wait is on), while a node-state change during the wait
/// leaves it running and rides on the next poll. The pause itself is `pause_in_backoff_resumes_at_once`.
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
    let (map, folded) = client.next_frame().await;
    assert_eq!(map.cursor.n, 1);
    assert_eq!(folded.self_node.as_ref().map(|n| n.id), Some(1));
    assert_eq!(folded.peers.len(), 1);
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

    let bodies = held_maps(200);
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

/// A reserved login slot keeps the loop running after the last handle is gone, as the command
/// queue always did: the link cell closing with the handles does not end it. The loop ends once
/// the slot is used and the queue is drained.
#[tokio::test(start_paused = true)]
async fn a_reserved_login_outlives_the_handles() {
    let mut client = start(|_| FakeControl::with_keep_alives());
    client.next_update().await;
    let permit = client.handle.try_reserve_login().expect("room for a login");
    drop(client.handle);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        !client.task.is_finished(),
        "the reserved slot keeps the loop"
    );
    permit.send(LoginGen::next(), LoginFlags::default());
    tokio::time::timeout(Duration::from_secs(1), client.task)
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
    // A fresh session opens with its self node (the fold refuses one without), then deltas.
    let mut bodies = vec![SELF_AND_PEER];
    bodies.extend([r#"{"OnlineChange": {"2": true}}"#; 199]);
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

/// `connect`'s URL cell: a registration's URL sets it, and the next status that reports
/// the node logged in with no login pending clears it.
#[tokio::test(start_paused = true)]
async fn connects_url_cell_follows_the_login() {
    const URL_RESPONSE: &str = r#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":false,"AuthURL":"https://login.example/again","Error":""}"#;
    // The second attempt waits for the test, so the URL can be seen before the login succeeds.
    let authorized = Arc::new(tokio::sync::Notify::new());
    let mut client = start_waiting(
        Setup {
            unregistered: true,
            ..Default::default()
        },
        {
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
        },
    );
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
    let mut client = start_with(
        Setup {
            unregistered: true,
            ..Default::default()
        },
        |_| {
            rejecting(|path, json| {
                let login = json.get("Expiry").is_none_or(serde_json::Value::is_null);
                (path == "/machine/register" && login).then_some(Rejection {
                    status: 200,
                    retry_after: None,
                    body: URL_RESPONSE,
                })
            })
        },
    );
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
            stream_prefix: frames(&[r#"{"Seq": 1, "Node": {"ID": 1}}"#]),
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

/// Headscale answers each poll of a node with an expired key with one netmap, and then ends the
/// stream. The polls slow down instead of following each other at once. A login starts them afresh.
#[tokio::test(start_paused = true)]
async fn polls_that_end_soon_after_their_netmap_slow_down() {
    let mut client = start(|_| FakeControl {
        stream_prefix: frames(&[SELF_AND_PEER]),
        stream_ends_after: Some(Duration::from_millis(1)),
        ..Default::default()
    });
    let mut at = Vec::new();
    for _ in 0..30 {
        let (_, t) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        client.next_frame().await;
        at.push(t);
    }
    let waits: Vec<_> = at.windows(2).map(|w| w[1] - w[0]).collect();
    // `n²·10ms` with a jitter of half.
    assert!(waits[1] < Duration::from_millis(100), "{waits:?}");
    assert!(waits[20] >= Duration::from_secs(2), "{waits:?}");
    assert!(waits[28] >= Duration::from_millis(3900), "{waits:?}");

    let login = Instant::now();
    client.login(UNFLAGGED);
    let (_, t) = client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    assert!(t - login < Duration::from_millis(100), "{:?}", t - login);
    client.next_frame().await;
    let (_, next) = client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    assert!(next - t < Duration::from_millis(100), "{:?}", next - t);
}

/// A poll that went on after its netmap is followed by the next one at once, also if short ones
/// came before it.
#[tokio::test(start_paused = true)]
async fn a_poll_that_went_on_is_followed_at_once() {
    const LONG: Duration = Duration::from_secs(20);
    let mut client = start(|attempt| FakeControl {
        stream_prefix: frames(&[SELF_AND_PEER]),
        stream_ends_after: Some(if attempt < 15 {
            Duration::from_millis(1)
        } else {
            LONG
        }),
        ..Default::default()
    });
    let mut at = Vec::new();
    for _ in 0..18 {
        let (_, t) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        client.next_frame().await;
        at.push(t);
    }
    let waits: Vec<_> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(waits[14] >= Duration::from_millis(900), "{waits:?}");
    for wait in &waits[15..] {
        assert!(
            *wait >= LONG && *wait < LONG + Duration::from_millis(100),
            "{waits:?}"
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
        assert_eq!(first.open(), SessionOpen::Fresh, "{name}");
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
        assert_eq!(opening.open(), want_open, "{name}");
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

/// The update wait outlives the map poll, however the poll ends on its own (the watchdog on a silent
/// poll, control closing it, a failed reconnect): the next poll holds its post-connect update back
/// until the wait is over and then sends the latest state. A login or a host link going down ends
/// it. Go's `updateRoutine` waits on a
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

/// Every map request carries the whole current node state on the wire: the streaming request and
/// the post-connect update of a poll that starts after the state changed, and each later update. An
/// empty route list withdraws every route instead of falling back to the configured ones.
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

    // The reconnect's streaming request and post-connect update.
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

/// A consumer that falls behind loses no state: a peer removal followed by 40 more responses,
/// read by a consumer that starts 10 s late. The statuses the channel holds arrive in order, and
/// the responses after them become one owed rebuild of the newest fold (Go's skip of a queued map
/// status), so the consumer ends on the last response with the peer removed. On `main` at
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
    let mut peers = Vec::new();
    while cursors.last() != Some(&(n as u64)) {
        let (map, folded) = client.next_frame().await;
        cursors.push(map.cursor.n);
        peers.push(folded.peers.len());
    }
    assert!(cursors.is_sorted(), "in order: {cursors:?}");
    assert!(cursors.len() < n, "the backlog became an owed rebuild");
    assert_eq!(
        (peers.first(), peers.last()),
        (Some(&1), Some(&0)),
        "the peer removal reaches the consumer"
    );
}

/// At the bound (here four held maps, which control's `disable-skip-status-queue` keeps from
/// replacing one another) the client pauses its map attempt instead of dropping anything: it stops
/// reading frames, the watchdog does not fire however long the pause lasts, and node-state updates
/// still go out. Once the consumer reads, every response arrives in order on the same poll.
#[tokio::test(start_paused = true)]
async fn the_bound_pauses_the_poll_and_loses_nothing() {
    let n = 300;
    let bodies = held_maps(n);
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

/// The first frame of a poll decides the session (design §2b.2): a confirmed resume keeps the fold,
/// so a handle-less, self-less delta continues it; anything else opens a fresh fold, including an
/// opening keep-alive under another handle and a resume control answers with no handle; a fresh
/// opening with zero peers clears them; a keep-alive folds nothing, while the edit after it does;
/// and a fresh session that opens without a self node is refused with no map status, so the next
/// poll asks to resume nothing. Every second poll asks to resume the first session (review 88 M7:
/// exact survivors, the second request and the rejection's statuses).
#[tokio::test(start_paused = true)]
async fn the_first_frame_decides_the_session() {
    const OPENING: &str = r#"{"MapSessionHandle": "sess-1", "Seq": 1,
        "Node": {"ID": 1}, "Peers": [{"ID": 2}, {"ID": 3}]}"#;
    type Case = (
        &'static str,
        &'static [&'static str],
        Option<(SessionOpen, &'static [crate::NodeId])>,
    );
    let cases: [Case; 5] = [
        (
            "confirmed resume, then a self-less delta",
            &[
                r#"{"MapSessionHandle": "sess-1", "KeepAlive": true}"#,
                r#"{"PeersRemoved": [3]}"#,
            ],
            Some((SessionOpen::Resumed, &[2])),
        ),
        (
            "opening keep-alive under another handle, then a full map",
            &[
                r#"{"MapSessionHandle": "sess-2", "KeepAlive": true}"#,
                r#"{"Node": {"ID": 1}, "Peers": [{"ID": 4}]}"#,
            ],
            Some((SessionOpen::Fresh, &[4])),
        ),
        (
            "unconfirmed resume into an empty opening map",
            &[r#"{"Node": {"ID": 1}}"#],
            Some((SessionOpen::Fresh, &[])),
        ),
        (
            "keep-alives fold nothing",
            &[
                r#"{"MapSessionHandle": "sess-1", "KeepAlive": true}"#,
                r#"{"KeepAlive": true, "PeersRemoved": [2], "Node": {"ID": 9}}"#,
                r#"{"OnlineChange": {"2": true}}"#,
            ],
            Some((SessionOpen::Resumed, &[2, 3])),
        ),
        (
            "a fresh session without a self node",
            &[r#"{"PeersRemoved": [3]}"#],
            None,
        ),
    ];
    for (name, second, want) in cases {
        let mut client = start(move |attempt| FakeControl {
            stream_prefix: frames(if attempt == 0 { &[OPENING] } else { second }),
            stream_ends_after: (attempt == 0).then_some(Duration::from_secs(1)),
            ..FakeControl::with_keep_alives()
        });
        let (first, _) = client.next_frame().await;
        let (resume, _) = loop {
            let request = client
                .next_request("/machine/map", |json| json["Stream"] == true)
                .await;
            if client.attempts.load(Ordering::SeqCst) == 2 {
                break request;
            }
        };
        assert_eq!(resume["MapSessionHandle"], "sess-1", "{name}: {resume}");
        let Some((open, survivors)) = want else {
            let (requested, _) = client
                .next_request("/machine/map", |json| json["Stream"] == true)
                .await;
            assert_eq!(client.attempts.load(Ordering::SeqCst), 3, "{name}");
            assert!(
                requested["MapSessionHandle"].is_null(),
                "{name}: {requested}"
            );
            let mut statuses = Vec::new();
            while let Ok(st) = client.statuses.0.try_recv() {
                statuses.push(st);
            }
            assert!(
                statuses.iter().all(|st| st.map.is_none()),
                "{name}: the refused frame makes no map status: {statuses:?}"
            );
            assert!(
                statuses.iter().any(|st| st.err.is_some()),
                "{name}: the refused poll ends with its error: {statuses:?}"
            );
            continue;
        };
        let (map, folded) = client.next_frame().await;
        assert_eq!(map.open(), open, "{name}");
        assert_eq!(
            folded.peers.keys().copied().collect::<Vec<_>>(),
            survivors,
            "{name}"
        );
        assert_eq!(folded.self_node.as_ref().map(|n| n.id), Some(1), "{name}");
        assert_eq!(
            map.cursor.session != first.cursor.session,
            open == SessionOpen::Fresh,
            "{name}"
        );
        if name == "keep-alives fold nothing" {
            assert_eq!(
                folded.peers[&2].online,
                Some(true),
                "{name}: the edit folds"
            );
            assert_eq!(folded.peers[&3].online, None, "{name}");
        }
    }
}

/// Design requirement F2a-4: a paused producer resumes, and the maps it then produces while the
/// consumer is still behind become one owed rebuild (Go's skip of a queued map status), which
/// delivers the newest fold with its own facts, persist and cache acknowledgement. Control drops
/// `disable-skip-status-queue` right at the pause point, so the later maps may skip each other.
#[tokio::test(start_paused = true)]
async fn an_owed_rebuild_after_a_pause_delivers_the_newest_fold() {
    use crate::tokio::netmap_cache::NetmapCache;

    let dir = std::env::temp_dir().join(format!("ts-rs-owed-rebuild-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    // 32 in the channel and four held reach the bound; the 37th response drops the attribute.
    let mut bodies: Vec<String> = held_maps(36).into_iter().map(String::from).collect();
    bodies.push(r#"{"Node": {"ID": 1, "StableID": "self-1"}}"#.into());
    bodies.extend((0..20).map(|i| format!(r#"{{"PeersChanged": [{{"ID": {}}}]}}"#, 10 + i)));
    let n = bodies.len() as u64;
    let wire = frames(&bodies.iter().map(String::as_str).collect::<Vec<_>>());
    let setup = Setup {
        cache: Some(NetmapCacheWriter::new(NetmapCache::new(&dir))),
        ..Default::default()
    };
    let keys = setup.keys.node_keys.public;
    let mut client = start_with(setup, move |_| FakeControl {
        stream_prefix: wire.clone(),
        ..FakeControl::with_keep_alives()
    });
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(client.handle.status_pauses(), 1, "paused at the bound");
    assert!(
        client.handle.status_consumer_behind(),
        "the pause is visible to the health surface while it lasts"
    );
    for _ in 0..5 {
        client.next_frame().await;
    }
    tokio::time::sleep(Duration::from_secs(10)).await;

    let mut delivered = 5;
    let last = loop {
        let st = client.next_status().await;
        let Some(map) = st.map.as_ref() else { continue };
        delivered += 1;
        if map.cursor.n == n {
            break st;
        }
    };
    assert!(
        delivered < n,
        "the backlog became an owed rebuild: {delivered} of {n}"
    );
    let map = last.map.as_ref().unwrap();
    let MapChange::Rebuild { map: folded, .. } = &map.change;
    assert_eq!(folded.cursor, map.cursor);
    assert_eq!(folded.peers.len(), 20, "the newest fold");
    assert!(last.logged_in && last.in_map_poll, "its facts: {last:?}");
    assert_eq!(
        last.persist.map(|p| p.node_key()),
        Some(keys),
        "its persist"
    );
    assert_eq!(
        map.cache_ack().map(|a| a.generation()),
        Some(n),
        "its cache ack"
    );
    assert_eq!(client.handle.status_pauses(), 1);
    assert!(
        !client.handle.status_consumer_behind(),
        "and clears on resume"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Review 88 R2-M2: the pause is reported only while the producer is paused. A loop that ends at
/// the bound, because its status receiver closed, and one whose task is cancelled there, leave a
/// retained handle reporting no pause.
#[tokio::test(start_paused = true)]
async fn a_pause_ends_with_the_loop() {
    let wire = frames(&held_maps(40));
    let paused = || {
        let wire = wire.clone();
        start(move |_| FakeControl {
            stream_prefix: wire.clone(),
            ..FakeControl::with_keep_alives()
        })
    };

    let client = paused();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        client.handle.status_consumer_behind(),
        "paused at the bound"
    );
    let (handle, task) = (client.handle.clone(), client.task);
    drop(client.statuses);
    tokio::time::timeout(WAIT, task)
        .await
        .expect("the loop ends once its receiver closes")
        .unwrap();
    assert!(
        !handle.status_consumer_behind(),
        "a closed receiver ends the pause"
    );

    let client = paused();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(client.handle.status_consumer_behind());
    client.task.abort();
    assert!(client.task.await.unwrap_err().is_cancelled());
    assert!(
        !client.handle.status_consumer_behind(),
        "a cancelled loop ends the pause"
    );
}

/// A login is served while the client is paused: it stops the map attempt at once (what was
/// already held is still delivered, then the stopped poll), and the new goal's registration waits
/// for a free slot and then reports success under the goal.
#[tokio::test(start_paused = true)]
async fn a_login_is_served_while_paused() {
    let n = 300;
    let bodies = held_maps(n);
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
    let bodies = held_maps(n);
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

/// GeiserX #716: after a frame that does not decode, the next poll opens a new map session: it
/// offers no handle and no sequence number. Before, it offered the old cursor, and control resumed
/// a session the netmap cache had refused a frame of, so the cache refused that whole poll too and
/// stopped following the netmap.
///
/// A frame the client cannot decode ends the poll and is never installed, as Go ends its poll
/// (`direct.go:1293-1297`): the netmap installed last, and the cache written from it, stay. A frame
/// the client decodes but the cache's netmap does not is installed, as Go installs it; only the
/// cache goes, until the new session's netmap writes it again.
#[tokio::test(start_paused = true)]
async fn a_refused_frame_drops_the_session_cursor() {
    use crate::tokio::netmap_cache::NetmapCache;

    const OPENING: &str = r#"{"MapSessionHandle": "sess-1", "Seq": 1,
        "Node": {"ID": 1, "StableID": "self-1", "CapMap": {"cache-network-maps": null}},
        "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#;
    const FRESH: &str = r#"{"MapSessionHandle": "sess-2", "Seq": 1,
        "Node": {"ID": 1, "StableID": "self-1", "CapMap": {"cache-network-maps": null}},
        "Peers": [{"ID": 3, "StableID": "peer-3"}]}"#;
    let cached_peers = async |dir: &std::path::Path| match NetmapCache::new(dir)
        .load_state_update()
        .await
        .and_then(|update| update.peer_update)
    {
        Some(crate::PeerUpdate::Full(peers)) => peers.into_iter().map(|p| p.id).collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    // (name, the refused frame, whether the client installs it)
    for (name, refused, installed) in [
        ("undecodable", "{not json", false),
        // The client's decoder takes an array as the members of a `MapResponse` in their order: this
        // one has a `Seq` of 2 and a `PeersRemoved` of [2]. The cache takes an object only. Go
        // refuses the frame.
        (
            "undecodable by the cache",
            "[null, 2, null, null, null, null, null, null, null, [2]]",
            true,
        ),
    ] {
        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-refused-{}-{}",
            std::process::id(),
            name.replace(' ', "-")
        ));
        std::fs::remove_dir_all(&dir).ok();
        let setup = Setup {
            cache: Some(NetmapCacheWriter::new(NetmapCache::new(&dir))),
            ..Default::default()
        };
        // The next poll waits for the test: its first frame takes the cache away until it is
        // installed.
        let reconnect = Arc::new(tokio::sync::Notify::new());
        let mut client = start_waiting(setup, {
            let reconnect = reconnect.clone();
            move |attempt| {
                let reconnect = reconnect.clone();
                Box::pin(async move {
                    if attempt > 0 {
                        reconnect.notified().await;
                    }
                    FakeControl {
                        stream_prefix: if attempt == 0 {
                            frames(&[OPENING, refused])
                        } else {
                            frames(&[FRESH])
                        },
                        stream_ends_after: (attempt == 0).then_some(Duration::from_secs(1)),
                        ..FakeControl::with_keep_alives()
                    }
                })
            }
        });
        let streaming = |json: &serde_json::Value| json["Stream"] == true;
        let (first, _) = client.next_request("/machine/map", streaming).await;
        assert!(first["MapSessionHandle"].is_null(), "{name}: {first}");

        let (opening, _) = client.next_frame().await;
        opening.cache_ack().expect("an ack").installed().await;

        if installed {
            // The refused frame was folded before the opening's acknowledgement, so nothing was
            // written for the opening: its netmap was no longer the newest.
            let (frame, folded) = client.next_frame().await;
            assert!(
                folded.peers.is_empty(),
                "{name}: the frame is delivered whole: {:?}",
                folded.peers
            );
            frame.cache_ack().expect("an ack").installed().await;
            assert_eq!(
                cached_peers(&dir).await,
                Vec::<i64>::new(),
                "{name}: the cache goes"
            );
        } else {
            assert_eq!(cached_peers(&dir).await, [2], "{name}");
            // The refused frame ends the poll; it reaches the consumer as nothing but the error.
            loop {
                let st = client.next_status().await;
                assert!(st.map.is_none(), "{name}: the refused frame was delivered");
                if st.err.is_some() {
                    break;
                }
            }
            assert_eq!(
                cached_peers(&dir).await,
                [2],
                "{name}: the installed netmap stays cached"
            );
        }

        reconnect.notify_one();
        let (next, _) = client.next_request("/machine/map", streaming).await;
        assert!(next["MapSessionHandle"].is_null(), "{name}: {next}");
        assert!(next["MapSessionSeq"].is_null(), "{name}: {next}");
        let (fresh, _) = client.next_frame().await;
        assert_eq!(fresh.open(), SessionOpen::Fresh, "{name}");
        fresh.cache_ack().expect("an ack").installed().await;
        assert_eq!(
            cached_peers(&dir).await,
            [3],
            "{name}: the new session writes"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// After a frame that leaves the netmap cache's netmap different from the client's folded map
/// (design §2d.5), the cache is discarded and writes nothing until a poll opens a new session, as
/// after a frame the cache refuses. So the next poll opens one too: it offers no handle and no
/// sequence number. Before, it asked to resume the session; control resumes it, and the cache
/// would stay out of step, and unwritten, for as long as control kept resuming.
///
/// The two folds read the same frames the same way, so the test makes them differ: once the
/// opening is installed, the cache's stored DNS configuration is replaced with a value this client
/// cannot decode, and the next frame makes the check compare the non-peer state.
#[tokio::test(start_paused = true)]
async fn a_disagreement_with_the_fold_opens_a_fresh_session() {
    use crate::tokio::netmap_cache::NetmapCache;

    const OPENING: &str = r#"{"MapSessionHandle": "sess-1", "Seq": 1,
        "Node": {"ID": 1, "StableID": "self-1", "CapMap": {"cache-network-maps": null}},
        "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#;
    const DIVERGING: &str = r#"{"Seq": 2, "Domain": "example.com"}"#;
    const FRESH: &str = r#"{"MapSessionHandle": "sess-2", "Seq": 1,
        "Node": {"ID": 1, "StableID": "self-1", "CapMap": {"cache-network-maps": null}},
        "Peers": [{"ID": 3, "StableID": "peer-3"}]}"#;
    const RESUMED: &str = r#"{"MapSessionHandle": "sess-2", "Seq": 2,
        "PeersChanged": [{"ID": 4, "StableID": "peer-4"}]}"#;
    let dir = std::env::temp_dir().join(format!(
        "ts-rs-netmap-cache-disagreement-{}",
        std::process::id()
    ));
    std::fs::remove_dir_all(&dir).ok();
    let cache = NetmapCache::new(&dir);
    let writer = NetmapCacheWriter::new(cache.clone());
    let (chunks_tx, chunks_rx) = mpsc::unbounded_channel();
    let chunks = Arc::new(Mutex::new(Some(chunks_rx)));
    let setup = Setup {
        cache: Some(writer.clone()),
        ..Default::default()
    };
    let mut client = start_with(setup, move |attempt| FakeControl {
        stream_prefix: frames(&[[OPENING, FRESH, RESUMED][attempt.min(2)]]),
        stream_chunks: (attempt == 0).then(|| chunks.clone()),
        stream_ends_after: (attempt < 2).then_some(Duration::from_secs(10)),
        ..Default::default()
    });
    let streaming = |json: &serde_json::Value| json["Stream"] == true;
    let (first, _) = client.next_request("/machine/map", streaming).await;
    assert!(first["MapSessionHandle"].is_null(), "{first}");

    let (opening, _) = client.next_frame().await;
    opening.cache_ack().expect("an ack").installed().await;
    assert!(cache.path().exists(), "the opening is written");
    writer.corrupt_for_test(None, true);
    chunks_tx.send(frames(&[DIVERGING])).unwrap();
    let (diverging, folded) = client.next_frame().await;
    assert_eq!(folded.domain.as_deref(), Some("example.com"), "installed");
    diverging.cache_ack().expect("an ack").installed().await;
    assert!(!cache.path().exists(), "the cache goes");

    let (next, _) = client.next_request("/machine/map", streaming).await;
    assert!(
        next["MapSessionHandle"].is_null(),
        "the poll after a disagreement resumed the session: {next}"
    );
    assert!(next["MapSessionSeq"].is_null(), "{next}");
    let (fresh, _) = client.next_frame().await;
    assert_eq!(fresh.open(), SessionOpen::Fresh);
    fresh.cache_ack().expect("an ack").installed().await;
    let cached = match cache
        .load_state_update()
        .await
        .and_then(|update| update.peer_update)
    {
        Some(crate::PeerUpdate::Full(peers)) => peers.into_iter().map(|p| p.id).collect(),
        _ => Vec::new(),
    };
    assert_eq!(cached, [3], "the new session writes");

    // The new session agrees with the fold, so the poll after it resumes it again.
    let (resume, _) = client.next_request("/machine/map", streaming).await;
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(resume["MapSessionHandle"], "sess-2", "{resume}");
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
    // More maps than the channel holds: the rest wait in the client as one owed rebuild.
    let mut bodies = vec![r#"{"Node": {"ID": 1}}"#];
    bodies.extend(core::iter::repeat_n(
        r#"{"OnlineChange": {"3": true}}"#,
        STATUS_CHANNEL + 7,
    ));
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
        // Nobody follows the URL.
        _ => FakeControl {
            register_script: Some(Arc::new(|request| {
                let followup = !request["Followup"].is_null();
                Some((ok(), followup.then_some(HOLD)))
            })),
            ..FakeControl::with_keep_alives()
        },
    });
    client.next_update().await;
    // The first goal's URL is held behind the maps.
    let first = client.login(LoginFlags::default());
    client.next_request("/machine/register", |_| true).await;
    let followup = |json: &serde_json::Value| !json["Followup"].is_null();
    client.next_request("/machine/register", followup).await;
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
    assert_ne!(login_gen, first, "the superseded goal's URL was purged");
    assert_eq!(login_gen, goal);
    assert!(matches!(kind, AuthKind::Succeeded), "{kind:?}");
    assert!(logged_in);
}

/// The first registration runs under the goal the caller seeded the client with, so its outcomes
/// pass the caller's check before any explicit login: here a URL, then the success that clears it.
#[tokio::test(start_paused = true)]
async fn the_first_registration_reports_under_the_seed_goal() {
    const URL_RESPONSE: &str = r#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":false,"AuthURL":"https://login.example/again","Error":""}"#;
    let mut client = start_with(
        Setup {
            unregistered: true,
            ..Default::default()
        },
        |attempt| match attempt {
            0 => rejecting(|path, _| {
                (path == "/machine/register").then_some(Rejection {
                    status: 200,
                    retry_after: None,
                    body: URL_RESPONSE,
                })
            }),
            _ => FakeControl::with_keep_alives(),
        },
    );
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
        connected: watch::channel(Default::default()).1,
        pauses: Arc::default(),
        link: watch::Sender::new(LinkLevel::default()),
        ingress_active: Arc::default(),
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
        connected: watch::channel(Default::default()).1,
        pauses: Arc::default(),
        link: watch::Sender::new(LinkLevel::default()),
        ingress_active: Arc::default(),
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

/// A `ControlTime` sample keeps its frame's arrival time even when the same frame asks for a
/// `Debug.SleepSeconds` pause. `PeerSeenChange` is applied after the pause, as in Go, so the two
/// times are the pause apart. Real time: the paused tokio clock does not move the wall clock.
#[tokio::test]
async fn control_time_sample_excludes_the_requested_sleep() {
    let mut client = start(|_| FakeControl {
        stream_prefix: frames(&[
            SELF_AND_PEER,
            r#"{"ControlTime": "2026-01-02T03:04:05Z", "PeerSeenChange": {"2": true},
                "Debug": {"SleepSeconds": 0.5}}"#,
        ]),
        ..FakeControl::with_keep_alives()
    });
    let folded_at = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let (_, map) = client.next_frame().await;
            if let Some(seen) = map.peers.values().find_map(|peer| peer.last_seen) {
                break seen;
            }
        }
    })
    .await
    .expect("the peer's last-seen time within the wait");
    let sample = client.sideband.control_time.borrow().unwrap();
    let pause = folded_at - sample.local_at_receive;
    assert!(
        pause.num_milliseconds() >= 500,
        "the sample was stamped {pause} before the fold"
    );
}

/// `MapResponse.ClientVersion` reaches the sideband from a map and from a keep-alive, a response
/// without one keeps the last (Go `direct.go:1320-1322`), and one with text Go accepts does not
/// cost the node its map.
#[tokio::test(start_paused = true)]
async fn the_client_version_is_kept_until_control_sends_another() {
    let with_version = SELF_AND_PEER.replacen(
        '{',
        r#"{"ClientVersion": {"LatestVersion": "1.110.0\u002b1", "NotifyURL": "no url"}, "#,
        1,
    );
    let mut client = start(move |_| FakeControl {
        stream_prefix: frames(&[&with_version, r#"{"KeepAlive": true}"#]),
        ..FakeControl::with_keep_alives()
    });
    tokio::time::timeout(WAIT, client.sideband.client_version.changed())
        .await
        .expect("a client version within the wait")
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let version = client.sideband.client_version.borrow().clone().unwrap();
    assert_eq!(version.latest_version, "1.110.0+1");
    assert_eq!(version.notify_url, "no url");
    let mut maps = 0;
    while let Ok(st) = client.statuses.0.try_recv() {
        maps += usize::from(st.map.is_some());
    }
    assert_eq!(maps, 1, "the map that carried it is installed");

    let mut client = start(|_| FakeControl {
        stream_prefix: frames(&[
            SELF_AND_PEER,
            r#"{"KeepAlive": true, "ClientVersion": {"RunningLatest": true}}"#,
        ]),
        ..FakeControl::with_keep_alives()
    });
    tokio::time::timeout(WAIT, client.sideband.client_version.changed())
        .await
        .expect("a keep-alive's client version within the wait")
        .unwrap();
    let version = client.sideband.client_version.borrow().clone();
    assert!(version.is_some_and(|v| v.running_latest));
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

/// Review 88 M7 (design §2b.2): after a usable map under `sess-1`, a frame the client rejects
/// before decoding it — a corrupt zstd frame, or a length over the frame bound — invalidates the
/// resume cursor like an undecodable one: the reconnect offers no handle, the rejected frame
/// produces no map status, and the next poll's map opens a fresh session with exactly its own
/// peers. Before the fix the reconnect offered `sess-1`/1 again.
#[tokio::test(start_paused = true)]
async fn a_rejected_frame_format_invalidates_the_resume_cursor() {
    let corrupt_zstd = [4u32.to_le_bytes().as_slice(), &[0x28, 0xb5, 0x2f, 0xfd]].concat();
    let oversized = u32::MAX.to_le_bytes().to_vec();
    for (name, bad) in [("corrupt zstd", corrupt_zstd), ("oversized", oversized)] {
        let mut wire = frames(&[SELF_AND_PEER]).to_vec();
        wire.extend_from_slice(&bad);
        let retry = frames(&[r#"{"Node": {"ID": 1, "StableID": "self-1"},
            "Peers": [{"ID": 3, "StableID": "peer-3"}]}"#]);
        let mut client = start(move |attempt| FakeControl {
            stream_prefix: if attempt == 0 {
                wire.clone().into()
            } else {
                retry.clone()
            },
            ..FakeControl::with_keep_alives()
        });
        client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        let (first, folded) = client.next_frame().await;
        assert_eq!(first.open(), SessionOpen::Fresh, "{name}");
        assert_eq!(
            folded.peers.keys().copied().collect::<Vec<_>>(),
            [2],
            "{name}"
        );

        let (request, _) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        assert!(request["MapSessionHandle"].is_null(), "{name}: {request}");
        assert!(
            request["MapSessionSeq"].is_null() || request["MapSessionSeq"] == 0,
            "{name}"
        );

        let (next, folded) = client.next_frame().await;
        assert_eq!(
            next.open(),
            SessionOpen::Fresh,
            "{name}: no map status for the bad frame"
        );
        assert_ne!(next.cursor.session, first.cursor.session, "{name}");
        assert_eq!(
            folded.peers.keys().copied().collect::<Vec<_>>(),
            [3],
            "{name}"
        );
    }
}

/// Review 88 M8 (Go `map.go:189-194`): `disable-skip-status-queue` sent only in the legacy
/// `Capabilities` list keeps every queued map, as the `CapMap` encoding does: the producer
/// reaches the held-map bound and pauses instead of coalescing.
#[tokio::test(start_paused = true)]
async fn the_legacy_skip_knob_keeps_every_queued_map() {
    let mut bodies = vec![r#"{"Node": {"ID": 1, "Capabilities": ["disable-skip-status-queue"]}}"#];
    bodies.extend(core::iter::repeat_n("{}", 42));
    let wire = frames(&bodies);
    let client = start(move |_| FakeControl {
        stream_prefix: wire.clone(),
        ..FakeControl::with_keep_alives()
    });
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        client.handle.status_pauses(),
        1,
        "the legacy attribute keeps the maps, so the producer pauses at the bound"
    );
}

/// Review 88 M4 (DS1 on the live wire path, design §2d.5): a frame that removes and upserts the
/// same node keeps the upserted row; one that removes a node and upserts its identity under a new
/// node id holds only the new id.
#[tokio::test(start_paused = true)]
async fn the_live_fold_resolves_a_remove_and_upsert_overlap() {
    let wire = frames(&[
        SELF_AND_PEER,
        r#"{"PeersRemoved": [2], "PeersChanged": [{"ID": 2, "StableID": "peer-2b"}]}"#,
        r#"{"PeersRemoved": [2], "PeersChanged": [{"ID": 9, "StableID": "peer-2b"}]}"#,
    ]);
    let mut client = start(move |_| FakeControl {
        stream_prefix: wire.clone(),
        ..FakeControl::with_keep_alives()
    });
    client.next_frame().await;
    let (_, kept) = client.next_frame().await;
    assert_eq!(kept.peers.keys().copied().collect::<Vec<_>>(), [2]);
    assert_eq!(kept.peers[&2].stable_id.0, "peer-2b", "the upsert wins");
    let (_, moved) = client.next_frame().await;
    assert_eq!(moved.peers.keys().copied().collect::<Vec<_>>(), [9]);
}

/// Review 89 R1-H4: control opens `sess-1` with peer 2, then names `sess-2` on a later response
/// of the same poll. The reconnect offers no handle, and control's `sess-2` opening without peers
/// is a fresh map: peer 2 is gone. Before the fix the late handle was adopted, the reconnect
/// offered `sess-2`, and the map folded under `sess-1`, peer 2 included, was resumed as `sess-2`.
#[tokio::test(start_paused = true)]
async fn a_later_handle_cannot_rename_the_folded_session() {
    let mut client = start(|attempt| FakeControl {
        stream_prefix: if attempt == 0 {
            frames(&[
                SELF_AND_PEER,
                r#"{"MapSessionHandle": "sess-2", "Seq": 2, "OnlineChange": {"2": true}}"#,
            ])
        } else {
            frames(&[r#"{"MapSessionHandle": "sess-2", "Seq": 1, "Node": {"ID": 1}}"#])
        },
        stream_ends_after: (attempt == 0).then_some(Duration::from_secs(1)),
        ..FakeControl::with_keep_alives()
    });
    client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    assert!(client.next_frame().await.1.peers.contains_key(&2));
    let (request, _) = client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    assert!(
        request["MapSessionHandle"]
            .as_str()
            .is_none_or(str::is_empty),
        "the reconnect offers no handle: {request}"
    );
    let mut next = client.next_frame().await;
    if next.0.open() == SessionOpen::Continuing {
        next = client.next_frame().await;
    }
    assert_eq!(next.0.open(), SessionOpen::Fresh);
    assert!(next.1.peers.is_empty(), "the old session's peer is gone");
}

// ---- Go testcontrol's key expiry and node removal, as this client sees them today ----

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
fn expiring_self<'a>(frame: &'a FoldedMap, node_key: &serde_json::Value) -> &'a crate::Node {
    let me = frame.self_node.as_deref().expect("the self node");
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
/// nothing registers again. `NeedsLogin` and the way back to `Running` are the backend's.
#[tokio::test(start_paused = true)]
async fn expire_all_nodes_reaches_the_open_poll() {
    let expire_all = ExpireAllNodes::default();
    let mut client = start(expiring(&expire_all));
    let (poll, _) = client
        .next_request("/machine/map", |json| json["Stream"] == true)
        .await;
    let (_, up) = client.next_frame().await;
    let me = expiring_self(&up, &poll["NodeKey"]);
    assert_eq!(me.key_expiry(), None, "up: the self node does not expire");

    expire_all.set(true);
    let (_, expired) = client.next_frame().await;
    let me = expiring_self(&expired, &poll["NodeKey"]);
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
    let me = expiring_self(&back, &poll["NodeKey"]);
    assert_eq!(
        me.key_expiry(),
        None,
        "extended: the self node does not expire"
    );

    assert_eq!(client.attempts.load(Ordering::SeqCst), 1, "one poll");
    assert_eq!(registrations(&mut client), 0, "no registration");
}

// ---- Go's login exchange (`doLogin`, `doLoginOrRegen`) ----

const FLAGGED: LoginFlags = LoginFlags { new_node_key: true };
const UNFLAGGED: LoginFlags = LoginFlags {
    new_node_key: false,
};

/// How long a held registration waits for its answer.
const HOLD: Duration = Duration::from_secs(3600);

/// A register answer, as control writes one.
fn reply(
    authorized: bool,
    url: &str,
    expired: bool,
    signature: Option<&str>,
    error: &str,
) -> String {
    serde_json::json!({
        "User": {"ID": 1},
        "Login": {"ID": 2, "Provider": "", "LoginName": ""},
        "NodeKeyExpired": expired,
        "MachineAuthorized": authorized,
        "AuthURL": url,
        "NodeKeySignature": signature,
        "Error": error,
    })
    .to_string()
}

fn ok() -> String {
    reply(true, "", false, None, "")
}

fn at_url(authorized: bool) -> String {
    reply(authorized, "https://login.example/a", false, None, "")
}

fn unapproved() -> String {
    reply(false, "", false, None, "")
}

fn expired() -> String {
    reply(true, "", true, None, "")
}

fn demand() -> String {
    reply(true, "", false, Some("c2lnbmF0dXJl"), "")
}

/// Controls for the login exchange. From attempt `first`, the registrations that are not a logout
/// are answered in order from `answers` (then accepted), and from the `hold_at`-th on an hour late.
/// Every map poll sends `prefix` first.
fn script(
    first: usize,
    answers: &[String],
    hold_at: usize,
    prefix: &[&str],
) -> impl Fn(usize) -> FakeControl + Send + Sync + 'static {
    let answers = Arc::new(answers.to_vec());
    let next = Arc::new(AtomicUsize::new(0));
    let prefix = frames(prefix);
    move |attempt| {
        let mut control = FakeControl::with_keep_alives();
        if !prefix.is_empty() {
            control.stream_prefix = prefix.clone();
        }
        if attempt >= first {
            let (answers, next) = (answers.clone(), next.clone());
            control.register_script = Some(Arc::new(move |_| {
                let n = next.fetch_add(1, Ordering::SeqCst);
                let answer = answers.get(n).cloned().unwrap_or_else(ok);
                Some((answer, (n >= hold_at).then_some(HOLD)))
            }));
        }
        control
    }
}

/// A client up under a new key A, whose later registrations `script` answers, and A.
async fn up(answers: &[String], hold_at: usize, prefix: &[&str]) -> (Loop, String) {
    let keys = ts_keys::NodeState::generate();
    let a = keys.node_keys.public.to_string();
    let mut client = start_with(
        Setup {
            keys,
            ..Default::default()
        },
        script(1, answers, hold_at, prefix),
    );
    client.next_update().await;
    drain_requests(&mut client);
    (client, a)
}

fn drain_requests(client: &mut Loop) -> Vec<(String, serde_json::Value)> {
    let mut out = Vec::new();
    while let Ok((path, json, _)) = client.received.try_recv() {
        out.push((path, json));
    }
    out
}

/// Everything control received once the client has been left alone for a while.
async fn settled(client: &mut Loop) -> Vec<(String, serde_json::Value)> {
    tokio::time::sleep(Duration::from_secs(10)).await;
    drain_requests(client)
}

/// A registration as control saw it.
#[derive(Debug, PartialEq)]
struct Reg {
    key: String,
    old: Option<String>,
    logout: bool,
}

fn reg(key: &str, old: Option<&str>) -> Reg {
    Reg {
        key: key.to_owned(),
        old: old.map(ToOwned::to_owned),
        logout: false,
    }
}

fn expiry(key: &str) -> Reg {
    Reg {
        logout: true,
        ..reg(key, None)
    }
}

/// A logout of `key` while it is replacing `old` (Go `doLogin` sends `OldNodeKey` then too).
fn expiry_from(key: &str, old: &str) -> Reg {
    Reg {
        logout: true,
        ..reg(key, Some(old))
    }
}

fn as_reg(json: &serde_json::Value) -> Reg {
    Reg {
        key: json["NodeKey"].as_str().expect("a node key").to_owned(),
        old: json["OldNodeKey"].as_str().map(ToOwned::to_owned),
        logout: !json["Expiry"].is_null(),
    }
}

/// The registrations among `requests`.
fn registers(requests: &[(String, serde_json::Value)]) -> Vec<Reg> {
    requests
        .iter()
        .filter(|(path, _)| path == "/machine/register")
        .map(|(_, json)| as_reg(json))
        .collect()
}

/// The node keys of the streaming map requests among `requests`.
fn polls(requests: &[(String, serde_json::Value)]) -> Vec<String> {
    requests
        .iter()
        .filter(|(path, json)| path == "/machine/map" && json["Stream"] == true)
        .map(|(_, json)| json["NodeKey"].as_str().unwrap().to_owned())
        .collect()
}

/// Check every request on the way to a registration. During a URL follow-up the
/// committed key can have a concurrent map poll and lite updates.
async fn registration(client: &mut Loop, pending: Option<&str>) -> Reg {
    let deadline = Instant::now() + WAIT;
    loop {
        let (path, json, _) = tokio::time::timeout_at(deadline, client.received.recv())
            .await
            .expect("a registration within the wait")
            .expect("control is reachable");
        if path == "/machine/map" {
            assert_eq!(
                json["NodeKey"],
                pending.expect("no poll during registration"),
                "{json}"
            );
            continue;
        }
        assert_eq!(path, "/machine/register");
        assert!(json["Expiry"].is_null());
        assert_eq!(
            json["Followup"].as_str(),
            pending.map(|_| "https://login.example/a")
        );
        return as_reg(&json);
    }
}

async fn next_reg(client: &mut Loop) -> Reg {
    registration(client, None).await
}

async fn next_followup(client: &mut Loop, committed: &str) -> Reg {
    registration(client, Some(committed)).await
}

/// The next logout's expiry request. Takes the very next `/machine/register` request and asserts
/// that it carries `Expiry`, so an early login retry before logout fails the test.
async fn next_expiry(client: &mut Loop) -> Reg {
    let (json, _) = client.next_request("/machine/register", |_| true).await;
    assert!(
        !json["Expiry"].is_null(),
        "expected logout expiry request before any other registration, got {json}"
    );
    as_reg(&json)
}

/// The next login result.
async fn next_auth(client: &mut Loop) -> AuthKind {
    let deadline = Instant::now() + WAIT;
    loop {
        let st = tokio::time::timeout_at(deadline, client.next_status())
            .await
            .expect("a login result within the wait");
        if let Some(auth) = st.auth {
            return auth.kind;
        }
    }
}

/// The first status after now that carries a map.
async fn next_map_status(client: &mut Loop) -> Status {
    let deadline = Instant::now() + WAIT;
    loop {
        let st = tokio::time::timeout_at(deadline, client.next_status())
            .await
            .expect("a map within the wait");
        if st.map.is_some() {
            return st;
        }
    }
}

fn is_expired_failure(kind: &AuthKind) -> bool {
    matches!(kind, AuthKind::Failed(failure) if *failure.error
    == Error::Internal(
        crate::InternalErrorKind::NodeKeyExpired,
        crate::Operation::Registration,
    ))
}

/// Log out and return the key the expiry request named.
async fn logged_out_key(client: &mut Loop) -> Reg {
    let done = client
        .handle
        .submit_logout(Epoch::initial().next())
        .unwrap();
    let expiry = next_expiry(client).await;
    assert_eq!(done.await, Ok(()));
    expiry
}

/// A flagged login registers its own new key, anchored on the committed one; control's URL answer,
/// authorized or not, commits nothing, and the retry registers the same key again. A logout while
/// the retry is held expires the committed key. Wire: every registration and poll.
#[tokio::test(start_paused = true)]
async fn url_keeps_the_trial() {
    for logout in [false, true] {
        let (mut client, a) = up(&[at_url(false)], 1, &[]).await;
        client.login(FLAGGED);
        let first = next_reg(&mut client).await;
        let b = first.key.clone();
        assert_ne!(b, a);
        assert_eq!(first, reg(&b, Some(&a)));
        assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
        assert_eq!(
            next_followup(&mut client, &a).await,
            first,
            "the retry sends B"
        );
        if logout {
            assert_eq!(logged_out_key(&mut client).await, expiry(&a), "logout");
        }
        let rest = settled(&mut client).await;
        assert!(
            polls(&rest).iter().all(|k| k == &a),
            "no poll under B: {rest:?}"
        );
        assert!(
            registers(&rest).is_empty(),
            "nothing else registers: {rest:?}"
        );
    }
}

/// An authorized answer that carries a URL is still a URL: nothing is committed, so the logout
/// expires the old key and no poll uses the new one. Main committed it and polled.
#[tokio::test(start_paused = true)]
async fn authorized_url_is_not_committed() {
    let (mut client, a) = up(&[at_url(true)], 1, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    assert_eq!(
        next_followup(&mut client, &a).await,
        first,
        "the retry sends B"
    );
    assert_eq!(logged_out_key(&mut client).await, expiry(&a));
    let rest = settled(&mut client).await;
    assert!(
        polls(&rest).iter().all(|k| k == &a),
        "no poll under B: {rest:?}"
    );
}

/// A pending URL and its long-poll run alongside an independent map poll using the
/// committed key. Even a reconnect and a 404 must reach the consumer (Go `mapRoutine`,
/// `auto.go:584-648`) without replacing the login or registering the committed key again.
#[tokio::test(start_paused = true)]
async fn pending_url_observes_removal_and_recovers_on_the_committed_key() {
    let keys = ts_keys::NodeState::generate();
    let a = keys.node_keys.public.to_string();
    let map_count = Arc::new(AtomicUsize::new(0));
    let login = script(1, &[at_url(true)], 1, &[SELF_AND_PEER]);
    let mut client = start_with(
        Setup {
            keys,
            ..Default::default()
        },
        move |attempt| {
            let map_count = map_count.clone();
            let mut control = login(attempt);
            control.reject = Some(Arc::new(move |path, json| {
                (path == "/machine/map"
                    && json["Stream"] == true
                    && map_count.fetch_add(1, Ordering::SeqCst) == 1)
                    .then_some(Rejection {
                        status: 404,
                        retry_after: None,
                        body: "node not found",
                    })
            }));
            control
        },
    );
    client.next_update().await;
    client.next_frame().await;
    drain_requests(&mut client);
    client.login(FLAGGED);
    let b = next_reg(&mut client).await;
    assert_ne!(b.key, a);
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    let failed = client.next_status().await;
    assert!(
        matches!(failed.err, Some(StatusError::NodeRemoved)),
        "{failed:?}"
    );
    let recovered = next_map_status(&mut client).await;
    assert!(!recovered.logged_in, "the submitted goal is still pending");
    assert_eq!(recovered.persist.unwrap().node_key().to_string(), a);
    assert_eq!(recovered.map.unwrap().open(), SessionOpen::Fresh);
    let requests = settled(&mut client).await;
    assert_eq!(registers(&requests), [b]);
    assert_eq!(polls(&requests), [a.as_str(), a.as_str()]);
    for (path, body) in requests {
        if path == "/machine/register" {
            assert_eq!(body["Followup"], "https://login.example/a");
        } else {
            assert_eq!(body["NodeKey"], a, "poll and updates carry A");
        }
    }
}

/// Superseding a URL follow-up cancels its pending response. A success for B commits
/// only if the caller kept that login. The next map and every later update agree.
#[tokio::test(start_paused = true)]
async fn pending_url_commits_only_for_the_current_goal() {
    for replace in [false, true] {
        let keys = ts_keys::NodeState::generate();
        let a = keys.node_keys.public.to_string();
        let mut client = start_with(
            Setup {
                keys,
                ..Default::default()
            },
            |attempt| {
                let mut control = FakeControl {
                    stream_prefix: frames(&[SELF_AND_PEER]),
                    ..FakeControl::with_keep_alives()
                };
                if attempt != 0 {
                    control.register_script = Some(Arc::new(|request| {
                        if !request["Followup"].is_null() {
                            Some((ok(), Some(Duration::from_secs(30))))
                        } else if request["OldNodeKey"].is_string() {
                            Some((at_url(true), None))
                        } else {
                            None
                        }
                    }));
                }
                control
            },
        );
        client.next_update().await;
        client.next_frame().await;
        drain_requests(&mut client);
        let mut goal = client.login(FLAGGED);
        let b = next_reg(&mut client).await;
        assert_ne!(b.key, a);
        assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
        let old = next_map_status(&mut client).await;
        assert_eq!(old.persist.unwrap().node_key().to_string(), a);
        let waiting = settled(&mut client).await;
        assert_eq!(registers(&waiting), core::slice::from_ref(&b));
        assert_eq!(polls(&waiting), [a.as_str()]);
        assert!(
            waiting
                .iter()
                .any(|(path, j)| is_update(path, j) && j["NodeKey"] == a)
        );
        if replace {
            goal = client.login(UNFLAGGED);
            assert_eq!(next_reg(&mut client).await, reg(&a, None));
        }
        let expected = if replace { &a } else { &b.key };
        let st = client.next_status().await;
        let st = if st.auth.is_none() {
            assert!(replace && !st.in_map_poll);
            client.next_status().await
        } else {
            st
        };
        let auth = st.auth.expect("login result");
        assert_eq!(auth.login_gen, goal);
        assert!(matches!(auth.kind, AuthKind::Succeeded));
        let current = next_map_status(&mut client).await;
        assert_eq!(current.persist.unwrap().node_key().to_string(), *expected);
        if !replace {
            assert_eq!(current.map.unwrap().open(), SessionOpen::Fresh);
        }
        tokio::time::sleep(Duration::from_secs(40)).await;
        client.handle.set_hostname("still-current".to_owned());
        let requests = settled(&mut client).await;
        assert_eq!(polls(&requests), [expected.as_str()]);
        assert!(
            requests
                .iter()
                .all(|(path, j)| path == "/machine/map" && j["NodeKey"] == *expected)
        );
        assert!(
            requests
                .iter()
                .any(|(_, j)| j["Hostinfo"]["Hostname"] == "still-current")
        );
        assert_eq!(logged_out_key(&mut client).await, expiry(expected));
    }
}

/// An unapproved answer with no URL commits the trial and keeps its anchor: the client waits for
/// approval under B, registers B again with the anchor, does not poll, and a logout expires B.
#[tokio::test(start_paused = true)]
async fn unapproved_answer_commits_the_trial() {
    let (mut client, a) = up(&[unapproved()], 1, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    let b = first.key.clone();
    assert_eq!(first, reg(&b, Some(&a)));
    assert!(matches!(
        next_auth(&mut client).await,
        AuthKind::NeedsMachineApproval
    ));
    assert_eq!(next_reg(&mut client).await, reg(&b, Some(&a)), "the retry");
    assert_eq!(logged_out_key(&mut client).await, expiry_from(&b, &a));
    let rest = settled(&mut client).await;
    assert!(polls(&rest).is_empty(), "no poll: {rest:?}");
}

/// A flagged goal that is waiting at a URL makes no second key on `NodeKeyExpired`: it fails at
/// once, and the retry sends B again. A logout expires A.
#[tokio::test(start_paused = true)]
async fn flagged_url_then_expired_makes_no_key() {
    let (mut client, a) = up(&[at_url(false), expired()], 2, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    let b = first.key.clone();
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    assert_eq!(next_followup(&mut client, &a).await, first);
    assert!(is_expired_failure(&next_auth(&mut client).await));
    assert_eq!(
        next_followup(&mut client, &a).await,
        reg(&b, Some(&a)),
        "retry B"
    );
    assert_eq!(logged_out_key(&mut client).await, expiry(&a));
    let rest = settled(&mut client).await;
    assert!(
        polls(&rest).iter().all(|k| k == &a) && registers(&rest).is_empty(),
        "{rest:?}"
    );
}

/// A login with the same key waits for approval. The poll after it opens a new session, so that
/// control tells whether the node is approved. A login that is approved at once resumes the old one.
#[tokio::test(start_paused = true)]
async fn the_poll_after_an_unapproved_login_opens_a_new_session() {
    for waits in [true, false] {
        let answers = if waits {
            vec![unapproved(), ok()]
        } else {
            vec![ok()]
        };
        let (mut client, a) = up(&answers, 9, &[SELF_AND_PEER]).await;
        client.login(UNFLAGGED);
        while !matches!(next_auth(&mut client).await, AuthKind::Succeeded) {}
        let (poll, _) = client
            .next_request("/machine/map", |json| json["Stream"] == true)
            .await;
        assert_eq!(poll["NodeKey"], a, "waits: {waits}");
        assert_eq!(
            poll["MapSessionHandle"].as_str().is_none_or(str::is_empty),
            waits,
            "{poll}"
        );
    }
}

/// After an unapproved commit of B, `NodeKeyExpired` makes no key either: the goal keeps its one
/// key's mark (`made_key`) though the trial is gone. The retry sends the committed B, and a
/// logout expires B.
#[tokio::test(start_paused = true)]
async fn flagged_unapproved_then_expired_makes_no_key() {
    let (mut client, a) = up(&[unapproved(), expired()], 2, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    let b = first.key.clone();
    assert!(matches!(
        next_auth(&mut client).await,
        AuthKind::NeedsMachineApproval
    ));
    assert_eq!(next_reg(&mut client).await, reg(&b, Some(&a)));
    assert!(is_expired_failure(&next_auth(&mut client).await));
    assert_eq!(next_reg(&mut client).await, reg(&b, Some(&a)), "retry B");
    assert_eq!(logged_out_key(&mut client).await, expiry_from(&b, &a));
    let rest = settled(&mut client).await;
    assert!(
        polls(&rest).is_empty() && registers(&rest).is_empty(),
        "{rest:?}"
    );
}

/// A flagged login answered `NodeKeyExpired` fails: one POST, nothing committed, no poll, and the
/// retry sends B again. Main committed B and polled.
#[tokio::test(start_paused = true)]
async fn expired_new_key_is_an_error() {
    let (mut client, a) = up(&[expired()], 1, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    let b = first.key.clone();
    assert_eq!(first, reg(&b, Some(&a)));
    assert!(is_expired_failure(&next_auth(&mut client).await));
    assert_eq!(next_reg(&mut client).await, first, "the retry sends B");
    let rest = settled(&mut client).await;
    assert!(
        polls(&rest).is_empty() && registers(&rest).is_empty(),
        "{rest:?}"
    );
}

/// A signature demand ends the goal as `Rejected` and discards B. The next poll uses A and registers
/// nothing.
#[tokio::test(start_paused = true)]
async fn signature_demand_ends_the_goal() {
    let (mut client, a) = up(&[demand()], 1, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    let b = first.key.clone();
    assert_eq!(first, reg(&b, Some(&a)));
    assert!(matches!(
        next_auth(&mut client).await,
        AuthKind::Rejected(reason) if reason == TAILNET_LOCK_DEMAND
    ));
    let rest = settled(&mut client).await;
    assert!(registers(&rest).is_empty(), "{rest:?}");
    assert_eq!(polls(&rest), [a], "A again");
}

/// After an unapproved commit of B, a signature demand or an `Error` ends the goal, but B stays
/// committed: the next poll uses B and registers nothing, and a logout expires B.
#[tokio::test(start_paused = true)]
async fn end_after_unapproved_commit_keeps_it() {
    for (name, ending) in [
        ("demand", demand()),
        ("error", reply(false, "", false, None, "bad")),
    ] {
        let (mut client, a) = up(&[unapproved(), ending], 2, &[]).await;
        client.login(FLAGGED);
        let first = next_reg(&mut client).await;
        let b = first.key.clone();
        assert!(matches!(
            next_auth(&mut client).await,
            AuthKind::NeedsMachineApproval
        ));
        assert_eq!(next_reg(&mut client).await, reg(&b, Some(&a)), "{name}");
        assert!(
            matches!(next_auth(&mut client).await, AuthKind::Rejected(_)),
            "{name}"
        );
        let rest = settled(&mut client).await;
        assert!(registers(&rest).is_empty(), "{name}: {rest:?}");
        assert_eq!(polls(&rest), [b.as_str()], "{name}");
        assert_eq!(
            logged_out_key(&mut client).await,
            expiry_from(&b, &a),
            "{name}"
        );
    }
}

/// `Error` with any other field set is `Rejected`: B is discarded, and the next poll uses A and
/// registers nothing.
#[tokio::test(start_paused = true)]
async fn rejected_login_drops_the_trial() {
    for (name, answer) in [
        (
            "with a URL",
            reply(false, "https://login.example/a", false, None, "bad"),
        ),
        ("with expiry", reply(true, "", true, None, "bad")),
        ("with a demand", reply(true, "", false, Some("c2ln"), "bad")),
        ("alone", reply(false, "", false, None, "bad")),
    ] {
        let (mut client, a) = up(&[answer], 1, &[]).await;
        client.login(FLAGGED);
        let first = next_reg(&mut client).await;
        assert_eq!(first.old.as_deref(), Some(a.as_str()), "{name}");
        assert!(
            matches!(next_auth(&mut client).await, AuthKind::Rejected(r) if r == "bad"),
            "{name}"
        );
        let rest = settled(&mut client).await;
        assert!(registers(&rest).is_empty(), "{name}: {rest:?}");
        assert_eq!(polls(&rest), [a], "{name}");
    }
}

/// Go control/controlclient/direct.go:536-547,741-751. A login can learn
/// that it must rotate on the first POST. With no live re-signing support,
/// never send that second key under Tailnet Lock.
#[tokio::test(start_paused = true)]
async fn locked_login_cannot_regenerate_an_unsigned_key() {
    let (mut client, a) = up(&[expired(), ok()], 99, &[]).await;
    let permit = client.handle.try_reserve_login().unwrap();
    permit.send_guarded(LoginGen::next(), LoginFlags::default(), || true);
    assert_eq!(next_reg(&mut client).await, reg(&a, None));
    assert!(matches!(
        next_auth(&mut client).await,
        AuthKind::Rejected(_)
    ));
    let rest = settled(&mut client).await;
    assert!(registers(&rest).is_empty(), "{rest:?}");
    assert_eq!(polls(&rest), [a], "the next poll uses the committed key");
}

/// Check again for each follow-up (Go direct.go:717-722,741-751).
#[tokio::test(start_paused = true)]
async fn lock_during_a_pending_login_stops_the_trial() {
    let (mut client, a) = up(&[at_url(false), ok()], 99, &[]).await;
    let permit = client.handle.try_reserve_login().unwrap();
    let checks = AtomicUsize::new(0);
    permit.send_guarded(LoginGen::next(), LoginFlags::INTERACTIVE, move || {
        checks.fetch_add(1, Ordering::SeqCst) != 0
    });
    let trial = next_reg(&mut client).await;
    assert_ne!(trial.key, a);
    assert_eq!(trial.old.as_deref(), Some(a.as_str()));
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    assert!(matches!(
        next_auth(&mut client).await,
        AuthKind::Rejected(_)
    ));
    assert_eq!(logged_out_key(&mut client).await, expiry(&a));
}

/// An unflagged login answered `NodeKeyExpired` makes one new key C, anchored on A, and registers
/// it at once on the same connection. Control accepts it: C is committed, so the stream, the
/// updates and `Persist` carry C, the stream asks for no session (control offers A's handle back)
/// and the fold and the status start afresh.
#[tokio::test(start_paused = true)]
async fn expired_login_regenerates_once() {
    let (mut client, a) = up(&[expired(), ok()], 99, &[SELF_AND_PEER]).await;
    let (first_map, _) = client.next_frame().await;
    client.login(UNFLAGGED);
    assert_eq!(next_reg(&mut client).await, reg(&a, None));
    let second = next_reg(&mut client).await;
    let c = second.key.clone();
    assert_ne!(c, a);
    assert_eq!(second, reg(&c, Some(&a)), "call 2 sends C with A as anchor");
    assert_eq!(client.attempts.load(Ordering::SeqCst), 2, "one connection");
    assert!(matches!(next_auth(&mut client).await, AuthKind::Succeeded));

    let (poll, _) = client
        .next_request("/machine/map", |json| {
            json["Stream"] == true && json["NodeKey"] == c.as_str()
        })
        .await;
    assert!(poll["MapSessionHandle"].is_null(), "no old handle: {poll}");
    assert!(poll["MapSessionSeq"].as_i64().unwrap_or(0) == 0, "{poll}");
    client
        .next_request("/machine/map", |json| {
            json["Stream"] != true && json["NodeKey"] == c.as_str()
        })
        .await;
    let st = next_map_status(&mut client).await;
    let persist = st.persist.expect("a persist");
    assert_eq!(persist.node_key().to_string(), c);
    assert_eq!(persist.old_node_key, None, "control accepted C");
    let map = st.map.expect("a map");
    assert_eq!(map.open(), SessionOpen::Fresh);
    assert_ne!(map.cursor.session, first_map.cursor.session);
    let rest = settled(&mut client).await;
    assert!(registers(&rest).is_empty(), "{rest:?}");
}

/// Go `TestOneNodeExpiredKey`'s register half, for a login: control answers every register with
/// `NodeKeyExpired` (`SetExpireAllNodes`). The unflagged login registers A, then makes C and
/// registers it on the same connection, and fails with `NodeKeyExpired`: two POSTs, one
/// connection, no poll. Main took the first answer as a login.
#[tokio::test(start_paused = true)]
async fn both_calls_expired_fails_the_login() {
    let expire_all = ExpireAllNodes::default();
    expire_all.set(true);
    let keys = ts_keys::NodeState::generate();
    let a = keys.node_keys.public.to_string();
    let mut client = start_with(
        Setup {
            keys,
            ..Default::default()
        },
        {
            let control = expiring(&expire_all);
            move |attempt| FakeControl {
                register_delay: (attempt >= 2).then_some(HOLD),
                ..control(attempt)
            }
        },
    );
    client.next_update().await;
    drain_requests(&mut client);
    let goal = client.login(UNFLAGGED);
    // Inspect the requests first. Regenerating forever under expire-all never returns an
    // auth outcome, but its third request already reveals the extra key.
    assert_eq!(next_reg(&mut client).await, reg(&a, None));
    let second = next_reg(&mut client).await;
    assert_ne!(second.key, a);
    assert_eq!(second, reg(&second.key, Some(&a)));
    assert_eq!(next_reg(&mut client).await, second, "the retry keeps C");
    let deadline = Instant::now() + WAIT;
    loop {
        let st = tokio::time::timeout_at(deadline, client.next_status())
            .await
            .expect("a login result within the wait");
        if let Some(auth) = st.auth {
            assert_eq!(auth.login_gen, goal);
            assert!(is_expired_failure(&auth.kind), "{auth:?}");
            assert!(!st.logged_in);
            break;
        }
    }
    let seen = settled(&mut client).await;
    assert!(seen.is_empty(), "no further requests: {seen:?}");
    assert_eq!(
        client.attempts.load(Ordering::SeqCst),
        3,
        "initial, login, retry"
    );
}

/// The goal keeps its one key: the retry after the failed pair sends C again, answered
/// `NodeKeyExpired` it fails without making a D, and so does the next.
#[tokio::test(start_paused = true)]
async fn a_goal_makes_one_key() {
    let (mut client, a) = up(&[expired(), expired(), expired()], 3, &[]).await;
    client.login(UNFLAGGED);
    assert_eq!(next_reg(&mut client).await, reg(&a, None));
    let second = next_reg(&mut client).await;
    let c = second.key.clone();
    assert!(is_expired_failure(&next_auth(&mut client).await));
    assert_eq!(next_reg(&mut client).await, second, "the retry sends C");
    assert!(is_expired_failure(&next_auth(&mut client).await));
    assert_eq!(next_reg(&mut client).await, reg(&c, Some(&a)), "still C");
    let rest = settled(&mut client).await;
    assert!(
        registers(&rest).is_empty() && polls(&rest).is_empty(),
        "{rest:?}"
    );
}

/// C answered with a URL, or unapproved, and committed later: the poll under C opens a fresh
/// session although the client held A's resumable one and control offers its handle back, and
/// the status, updates and `Persist` carry C.
#[tokio::test(start_paused = true)]
async fn delayed_commit_opens_a_fresh_session() {
    for (name, middle) in [("url", at_url(false)), ("unapproved", unapproved())] {
        let (mut client, a) = up(&[expired(), middle, ok()], 99, &[SELF_AND_PEER]).await;
        let (first_map, _) = client.next_frame().await;
        client.login(UNFLAGGED);
        assert_eq!(next_reg(&mut client).await, reg(&a, None), "{name}");
        let second = next_reg(&mut client).await;
        let c = second.key.clone();
        assert_eq!(second, reg(&c, Some(&a)), "{name}");
        let want = if name == "url" { "url" } else { "approval" };
        assert!(
            matches!(
                (want, next_auth(&mut client).await),
                ("url", AuthKind::Url(_)) | ("approval", AuthKind::NeedsMachineApproval)
            ),
            "{name}"
        );
        let third = registration(&mut client, (name == "url").then_some(a.as_str())).await;
        assert_eq!(third.key, c, "{name}: the retry registers C");
        assert!(matches!(next_auth(&mut client).await, AuthKind::Succeeded));
        let (poll, _) = client
            .next_request("/machine/map", |json| {
                json["Stream"] == true && json["NodeKey"] == c.as_str()
            })
            .await;
        assert!(poll["MapSessionHandle"].is_null(), "{name}: {poll}");
        assert!(
            poll["MapSessionSeq"].as_i64().unwrap_or(0) == 0,
            "{name}: {poll}"
        );
        client
            .next_request("/machine/map", |json| {
                json["Stream"] != true && json["NodeKey"] == c.as_str()
            })
            .await;
        let st = next_map_status(&mut client).await;
        let persist = st.persist.expect("a persist");
        assert_eq!(persist.node_key().to_string(), c, "{name}");
        assert_eq!(persist.old_node_key, None, "{name}");
        let map = st.map.expect("a map");
        assert_eq!(map.open(), SessionOpen::Fresh, "{name}");
        assert_ne!(map.cursor.session, first_map.cursor.session, "{name}");
    }
}

/// Call 2 interrupted: when it stalls until its timeout, or fails, the goal keeps C, and the next
/// attempt sends C with no D. A login that replaces the goal while call 2 is in flight leaves C
/// behind: the new goal registers A.
#[tokio::test(start_paused = true)]
async fn call_two_interrupted() {
    for name in ["stalls", "fails", "is replaced"] {
        let keys = ts_keys::NodeState::generate();
        let a = keys.node_keys.public.to_string();
        let base = script(1, &[expired()], if name == "fails" { 99 } else { 1 }, &[]);
        let failures = Arc::new(AtomicUsize::new(0));
        let mut client = start_with(
            Setup {
                keys,
                ..Default::default()
            },
            move |attempt| {
                let mut control = base(attempt);
                if name == "fails" && attempt >= 1 {
                    let failures = failures.clone();
                    control.reject = Some(Arc::new(move |path, json| {
                        (path == "/machine/register"
                            && json["Expiry"].is_null()
                            && failures.fetch_add(1, Ordering::SeqCst) == 1)
                            .then_some(Rejection {
                                status: 500,
                                retry_after: None,
                                body: "down",
                            })
                    }));
                }
                control
            },
        );
        client.next_update().await;
        drain_requests(&mut client);
        client.login(UNFLAGGED);
        assert_eq!(next_reg(&mut client).await, reg(&a, None), "{name}");
        let second = next_reg(&mut client).await;
        let c = second.key.clone();
        assert_eq!(second, reg(&c, Some(&a)), "{name}");
        if name == "is replaced" {
            client.login(UNFLAGGED);
            assert_eq!(next_reg(&mut client).await, reg(&a, None), "{name}");
            let rest = settled(&mut client).await;
            assert!(
                !registers(&rest).iter().any(|r| r.key == c),
                "{name}: {rest:?}"
            );
            continue;
        }
        if name == "stalls" {
            tokio::time::sleep(Duration::from_secs(150)).await;
        }
        assert_eq!(
            next_reg(&mut client).await,
            reg(&c, Some(&a)),
            "{name}: the next attempt sends C"
        );
        let rest = settled(&mut client).await;
        assert!(
            registers(&rest).iter().all(|r| r.key == c),
            "{name}: no key but C: {rest:?}"
        );
    }
}

/// No regeneration in a URL follow-up: `NodeKeyExpired` after a URL fails at once, with one POST and
/// no key.
#[tokio::test(start_paused = true)]
async fn no_regeneration_in_url_followup() {
    let (mut client, a) = up(&[at_url(false), expired()], 2, &[]).await;
    client.login(UNFLAGGED);
    assert_eq!(next_reg(&mut client).await, reg(&a, None));
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    assert_eq!(next_followup(&mut client, &a).await, reg(&a, None));
    assert!(is_expired_failure(&next_auth(&mut client).await));
    assert_eq!(
        next_followup(&mut client, &a).await,
        reg(&a, None),
        "the retry"
    );
    let rest = settled(&mut client).await;
    assert!(
        registers(&rest).is_empty() && polls(&rest).iter().all(|k| k == &a),
        "{rest:?}"
    );
}

/// An unapproved answer with no URL ends a URL follow-up: the goal's URL is gone, so a later
/// `NodeKeyExpired` regenerates once.
#[tokio::test(start_paused = true)]
async fn unapproved_answer_ends_the_url_followup() {
    let (mut client, a) = up(&[at_url(false), unapproved(), expired(), ok()], 99, &[]).await;
    client.login(UNFLAGGED);
    assert_eq!(next_reg(&mut client).await, reg(&a, None));
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    assert_eq!(next_followup(&mut client, &a).await, reg(&a, None));
    assert!(matches!(
        next_auth(&mut client).await,
        AuthKind::NeedsMachineApproval
    ));
    // Control can read the poll of the URL follow-up after the follow-up itself, so that poll and
    // its update can still be in front of this registration.
    let (json, _) = client.next_request("/machine/register", |_| true).await;
    assert!(json["Followup"].is_null(), "the URL is gone: {json}");
    assert_eq!(as_reg(&json), reg(&a, None));
    let regenerated = next_reg(&mut client).await;
    assert_eq!(regenerated.old.as_deref(), Some(a.as_str()));
    assert_ne!(regenerated.key, a);
    assert!(matches!(next_auth(&mut client).await, AuthKind::Succeeded));
}

/// Go `mapRoutine` (v1.106.8 `auto.go:584-648`): a client that is logged in only polls. However its
/// polls end, with an error of control or with the connection, it waits and polls again. It
/// registers nothing, so no login URL and no login result come up.
#[tokio::test(start_paused = true)]
async fn a_logged_in_client_never_registers_again() {
    for status in [None, Some(401), Some(404), Some(429), Some(500), Some(502)] {
        let mut client = start(move |_| FakeControl {
            stream_ends_after: Some(Duration::from_secs(1)),
            ..match status {
                Some(status) => FakeControl::rejecting_map_requests(status),
                None => FakeControl::with_keep_alives(),
            }
        });
        tokio::time::sleep(Duration::from_secs(180)).await;
        let seen = drain_requests(&mut client);
        assert!(registers(&seen).is_empty(), "{status:?}: {seen:?}");
        let polled = polls(&seen).len();
        assert!(polled > 3, "{status:?}: it polls again: {polled}");
        assert!(polled < 60, "{status:?}: it waits between polls: {polled}");
        while let Ok(st) = client.statuses.0.try_recv() {
            assert!(st.auth.is_none(), "{status:?}: {:?}", st.auth);
            assert!(st.logged_in, "{status:?}");
        }
    }
}

/// A flagged login that the loop reads before its first registration anchors its trial on the
/// committed key, not on the anchor the keys were loaded with.
#[tokio::test(start_paused = true)]
async fn trial_anchors_on_the_committed_key() {
    let mut keys = ts_keys::NodeState::generate();
    let a = keys.node_keys.public.to_string();
    let boot = ts_keys::NodeState::generate().node_keys.public;
    keys.old_node_key = Some(boot);
    let mut client = start_with(
        Setup {
            keys,
            ..Default::default()
        },
        |_| FakeControl::with_keep_alives(),
    );
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    assert_ne!(first.key, a);
    assert_eq!(first.old.as_deref(), Some(a.as_str()), "anchored on A");
}

/// A node that starts with the old key of a rotation control has approved since sends it once more.
/// After that registration a logout names only the current key.
#[tokio::test(start_paused = true)]
async fn logout_after_an_approved_start_names_no_old_key() {
    let mut keys = ts_keys::NodeState::generate();
    let b = keys.node_keys.public.to_string();
    let a = ts_keys::NodeState::generate().node_keys.public;
    keys.old_node_key = Some(a);
    let mut client = start_with(
        Setup {
            keys,
            unregistered: true,
            ..Default::default()
        },
        |_| FakeControl {
            stream_prefix: frames(&[SELF_AND_PEER]),
            ..FakeControl::with_keep_alives()
        },
    );
    assert_eq!(next_reg(&mut client).await, reg(&b, Some(&a.to_string())));
    let current = next_map_status(&mut client).await;
    assert_eq!(current.persist.unwrap().node_key().to_string(), b);
    assert_eq!(logged_out_key(&mut client).await, expiry(&b));
}

/// The same for a client that registers before its loop runs.
#[tokio::test(start_paused = true)]
async fn a_login_after_an_approved_start_names_no_old_key() {
    let mut keys = ts_keys::NodeState::generate();
    let b = keys.node_keys.public.to_string();
    let a = ts_keys::NodeState::generate().node_keys.public;
    keys.old_node_key = Some(a);
    let (tx, mut received) = mpsc::unbounded_channel();
    let connector = Connector::Fake(Arc::new(move || {
        let tx = tx.clone();
        Box::pin(async move {
            let control = FakeControl::with_keep_alives();
            let (conn, mut rx) = crate::tokio::fake_control::connect_with(control).await;
            tokio::spawn(async move {
                while let Some(request) = rx.recv().await {
                    tx.send(request).ok();
                }
            });
            Ok(conn)
        })
    }));
    let mut params = LoopParams {
        config: crate::Config::default(),
        keys,
        auth_key: None,
        epoch: Epoch::initial(),
        login_gen: LoginGen::next(),
        connector,
        netmap_cache: None,
    };
    for old in [Some(a.to_string()), None] {
        params.register().await.unwrap();
        let (path, json, _) = received.recv().await.unwrap();
        assert_eq!(path, "/machine/register");
        assert_eq!(as_reg(&json), reg(&b, old.as_deref()));
    }
}

/// A new goal drops the trial of the one it replaces: the next registration sends A.
#[tokio::test(start_paused = true)]
async fn a_new_goal_drops_the_trial() {
    let (mut client, a) = up(&[], 0, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    assert_eq!(first.old.as_deref(), Some(a.as_str()));
    client.login(UNFLAGGED);
    assert_eq!(next_reg(&mut client).await, reg(&a, None));
    let rest = settled(&mut client).await;
    assert!(registers(&rest).is_empty(), "{rest:?}");
}

/// A logout after a commit expires the new key, even though no status has been read: the key
/// is committed when the loop handles the registration, not when its outcome is delivered.
#[tokio::test(start_paused = true)]
async fn logout_after_held_commit() {
    let (mut client, a) = up(&[ok()], 99, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    let b = first.key.clone();
    assert_ne!(b, a);
    client
        .next_request("/machine/map", |json| {
            json["Stream"] == true && json["NodeKey"] == b.as_str()
        })
        .await;
    assert_eq!(logged_out_key(&mut client).await, expiry(&b));
}

/// A logout while a URL is pending expires the committed key and drops the trial: the next
/// unflagged login registers A with no anchor.
#[tokio::test(start_paused = true)]
async fn url_pending_logout_drops_the_trial() {
    let (mut client, a) = up(&[at_url(false)], 1, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    assert_eq!(next_followup(&mut client, &a).await, first);
    assert_eq!(logged_out_key(&mut client).await, expiry(&a));
    client.login(UNFLAGGED);
    assert_eq!(next_reg(&mut client).await, reg(&a, None));
}

/// A rate-limited registration keeps the trial: the retry after control's delay sends the same B,
/// and a logout while it is held expires A.
#[tokio::test(start_paused = true)]
async fn rate_limited_trial_is_kept() {
    for logout in [false, true] {
        let keys = ts_keys::NodeState::generate();
        let a = keys.node_keys.public.to_string();
        let limited = Arc::new(AtomicUsize::new(0));
        let mut client = start_with(
            Setup {
                keys,
                ..Default::default()
            },
            move |attempt| {
                let limited = limited.clone();
                FakeControl {
                    reject: (attempt >= 1).then(|| -> crate::tokio::fake_control::Reject {
                        Arc::new(move |path, json| {
                            (path == "/machine/register"
                                && json["Expiry"].is_null()
                                && limited.fetch_add(1, Ordering::SeqCst) == 0)
                                .then(|| slow_down(429, "30"))
                                .flatten()
                        })
                    }),
                    ..FakeControl::with_keep_alives()
                }
            },
        );
        client.next_update().await;
        drain_requests(&mut client);
        client.login(FLAGGED);
        let (json, first_at) = client
            .next_request("/machine/register", |json| json["Expiry"].is_null())
            .await;
        let first = as_reg(&json);
        assert_eq!(first.old.as_deref(), Some(a.as_str()));
        assert!(matches!(next_auth(&mut client).await, AuthKind::Failed(_)));
        if logout {
            assert_eq!(logged_out_key(&mut client).await, expiry(&a));
            // Run past Retry-After to catch a login that outlives its logout.
            tokio::time::sleep(Duration::from_secs(31)).await;
            let rest = settled(&mut client).await;
            assert!(registers(&rest).is_empty(), "{rest:?}");
        } else {
            let (json, again) = client
                .next_request("/machine/register", |json| json["Expiry"].is_null())
                .await;
            assert_eq!(as_reg(&json), first, "the same B");
            assert!(
                again - first_at >= Duration::from_secs(30),
                "after control's full 30 s Retry-After"
            );
        }
    }
}

/// When control returns HTTP 410 Gone for a submitted follow-up URL (auth path consumed or
/// expired), clear only the follow-up URL and retry with the same trial key. Ordinary HTTP/
/// transport failures keep the follow-up URL unchanged.
#[tokio::test(start_paused = true)]
async fn followup_410_clears_url_and_keeps_trial_while_500_keeps_url() {
    let keys = ts_keys::NodeState::generate();
    let a = keys.node_keys.public.to_string();
    let step = Arc::new(AtomicUsize::new(0));
    let mut client = start_with(
        Setup {
            keys,
            ..Default::default()
        },
        move |attempt| {
            let step_reject = step.clone();
            let step_script = step.clone();
            FakeControl {
                reject: (attempt >= 1).then(|| -> crate::tokio::fake_control::Reject {
                    Arc::new(move |path, json| {
                        if path != "/machine/register" || !json["Expiry"].is_null() {
                            return None;
                        }
                        if json["Followup"].is_null() {
                            return None;
                        }
                        match step_reject.fetch_add(1, Ordering::SeqCst) {
                            0 => Some(Rejection {
                                status: 500,
                                retry_after: None,
                                body: "transient server error",
                            }),
                            1 => Some(Rejection {
                                status: 410,
                                retry_after: None,
                                body: "auth path not found",
                            }),
                            _ => None,
                        }
                    })
                }),
                register_script: (attempt >= 1).then(
                    || -> crate::tokio::fake_control::RegisterScript {
                        Arc::new(move |json: &serde_json::Value| {
                            let body = if json["Followup"].is_null()
                                && step_script.load(Ordering::SeqCst) == 0
                            {
                                at_url(false)
                            } else {
                                ok()
                            };
                            Some((body, None))
                        })
                    },
                ),
                ..FakeControl::with_keep_alives()
            }
        },
    );
    client.next_update().await;
    drain_requests(&mut client);

    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    assert_eq!(first.old.as_deref(), Some(a.as_str()));
    assert_eq!(
        next_auth(&mut client).await,
        AuthKind::Url("https://login.example/a".parse().unwrap())
    );

    // First follow-up hits HTTP 500: URL is preserved on the next retry.
    let fup1 = next_followup(&mut client, &a).await;
    assert_eq!(fup1, first, "same trial key B");
    assert!(matches!(next_auth(&mut client).await, AuthKind::Failed(_)));

    // Second follow-up still carries the URL and hits HTTP 410 Gone.
    let fup2 = next_followup(&mut client, &a).await;
    assert_eq!(fup2, first, "same trial key B with URL kept after 500");
    assert_eq!(next_auth(&mut client).await, AuthKind::UrlGone);

    // After 410, the next retry clears Followup and keeps the same trial key B.
    let retry = next_reg(&mut client).await;
    assert_eq!(retry, first, "same trial key B without Followup after 410");
    assert_eq!(next_auth(&mut client).await, AuthKind::Succeeded);
}

/// Go control/controlclient/controlclient_test.go:600-633. Both responses
/// say "node not found". Only a 404 signals removal, and both polls retry.
#[tokio::test(start_paused = true)]
async fn only_a_map_404_reports_node_removal_and_the_next_poll_can_recover() {
    for status in [404, 500] {
        let mut client = start(move |attempt| {
            if attempt == 0 {
                FakeControl::rejecting_map_requests(status)
            } else {
                FakeControl {
                    stream_prefix: frames(&[r#"{"Node":{"ID":1,"StableID":"self"}}"#]),
                    ..FakeControl::with_keep_alives()
                }
            }
        });
        let streaming = |json: &serde_json::Value| json["Stream"] == true;
        client.next_request("/machine/map", streaming).await;
        let failure = client.next_status().await;
        assert!(!failure.in_map_poll);
        match (status, failure.err) {
            (404, Some(StatusError::NodeRemoved)) => {}
            (500, Some(StatusError::Poll(e))) => assert_eq!(
                *e,
                Error::Internal(crate::InternalErrorKind::Http, crate::Operation::MapRequest)
            ),
            other => panic!("unexpected map poll outcome: {other:?}"),
        }
        let (path, poll, _) = client.received.recv().await.unwrap();
        assert!(path == "/machine/map" && streaming(&poll), "{path}: {poll}");
        let (_, map) = client.next_frame().await;
        assert_eq!(map.self_node.as_ref().unwrap().id, 1);
        assert_eq!(client.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(registrations(&mut client), 0);
    }
}

/// A removed node must see a fresh self node before returning to Running. A generic
/// failure can still resume the previous session and accept a delta without a self node.
#[tokio::test(start_paused = true)]
async fn only_removal_discards_the_pre_error_map_session() {
    for status in [404, 500] {
        let mut client = start(move |attempt| match attempt {
            0 => FakeControl {
                stream_prefix: frames(&[SELF_AND_PEER]),
                stream_ends_after: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            1 => FakeControl::rejecting_map_requests(status),
            2 => FakeControl {
                stream_prefix: frames(&[
                    r#"{"MapSessionHandle":"sess-1","Seq":2,"PeersRemoved":[2]}"#,
                ]),
                ..FakeControl::with_keep_alives()
            },
            _ => FakeControl {
                stream_prefix: frames(&[r#"{"Node":{"ID":1,"StableID":"self-1"}}"#]),
                ..FakeControl::with_keep_alives()
            },
        });
        let streaming = |json: &serde_json::Value| json["Stream"] == true;
        client.next_request("/machine/map", streaming).await;
        let (initial, _) = client.next_frame().await;
        let (resume, _) = client.next_request("/machine/map", streaming).await;
        assert_eq!(resume["MapSessionHandle"], "sess-1");
        let (next, _) = client.next_request("/machine/map", streaming).await;
        if status == 404 {
            assert!(next["MapSessionHandle"].is_null(), "{next}");
            assert!(next["MapSessionSeq"].is_null(), "{next}");
        } else {
            assert_eq!(next["MapSessionHandle"], "sess-1");
            assert_eq!(next["MapSessionSeq"], 1);
        }
        let (map, folded) = client.next_frame().await;
        assert_eq!(folded.self_node.as_ref().unwrap().id, 1);
        if status == 404 {
            // The self-less delta was rejected. Only the fourth poll can recover.
            assert_eq!(client.attempts.load(Ordering::SeqCst), 4);
            assert_eq!(map.open(), SessionOpen::Fresh);
            assert_ne!(map.cursor.session, initial.cursor.session);
        } else {
            assert_eq!(client.attempts.load(Ordering::SeqCst), 3);
            assert_eq!(map.open(), SessionOpen::Resumed);
            assert_eq!(map.cursor.session, initial.cursor.session);
        }
    }
}

/// After a login with a new node key registers, each map status carries a `Persist` whose
/// private half is the new key (Go `Persist.PrivateNodeKey`), so the runtime can hand it on. Before
/// the registration the statuses carry the old key.
#[tokio::test(start_paused = true)]
async fn map_statuses_carry_the_private_half_of_the_registered_node_key() {
    let keys = ts_keys::NodeState::generate();
    let old = keys.node_keys.public;
    let wire = frames(&[r#"{"Node": {"ID": 1, "StableID": "self-1"}}"#]);
    let mut client = start_with(
        Setup {
            keys,
            ..Default::default()
        },
        move |_| FakeControl {
            stream_prefix: wire.clone(),
            ..FakeControl::with_keep_alives()
        },
    );
    let derived = |p: &Persist| ts_keys::NodePublicKey::from(&p.private().private);
    let first = client.next_status().await;
    let persist = first.persist.expect("a map status carries a persist");
    assert_eq!((persist.node_key(), derived(&persist)), (old, old));

    client.login(LoginFlags { new_node_key: true });
    let (register, _) = client
        .next_request("/machine/register", |json| {
            json["NodeKey"] != old.to_string().as_str()
        })
        .await;
    let new: ts_keys::NodePublicKey = register["NodeKey"].as_str().unwrap().parse().unwrap();
    // The first map status after the register, within one deadline, must already carry the new key,
    // and so does the result of the login before it. Other statuses without a map carry no `Persist`.
    let mut at_login = None;
    let deadline = tokio::time::Instant::now() + WAIT;
    let persist = loop {
        let st = tokio::time::timeout_at(deadline, client.statuses.recv())
            .await
            .expect("a map status within the wait")
            .expect("the client is running");
        if st.map.is_some() {
            break st.persist.expect("a map status carries a persist");
        }
        let accepted = st
            .auth
            .as_ref()
            .is_some_and(|a| a.kind == AuthKind::Succeeded);
        assert_eq!(st.persist.is_some(), accepted, "{:?}", st.auth);
        at_login = at_login.or(st.persist);
    };
    let at_login = at_login.expect("the result of the login carries the key");
    assert_eq!((at_login.node_key(), derived(&at_login)), (new, new));
    assert_eq!(persist.node_key(), new, "the registered key");
    assert_eq!(derived(&persist), new, "its secret derives that key");
    assert_eq!(persist.old_node_key, None, "control accepted it");
    // The poll and the updates are the committed key's, as the registration was.
    let new = new.to_string();
    assert_eq!(
        register["OldNodeKey"],
        old.to_string().as_str(),
        "{register}"
    );
    client
        .next_request("/machine/map", |json| {
            json["Stream"] == true && json["NodeKey"] == new.as_str()
        })
        .await;
    client
        .next_request("/machine/map", |json| {
            json["Stream"] != true && json["NodeKey"] == new.as_str()
        })
        .await;
}

/// Go stores every dial plan a map response carries (`controlclient/direct.go:1332-1336`) and
/// each control dial loads the current one (`direct.go:1728-1730`,
/// `controlhttp/client.go:104-109`). A dial in flight, such as the logout's while the map poll
/// runs, must not make the client drop a plan that arrives meanwhile.
#[tokio::test(start_paused = true)]
async fn dial_plan_from_control_lands_while_a_dial_is_in_flight() {
    use crate::{DialCandidate, DialMode};
    let plan = |last: u8, delay: u64| {
        DialPlan::Plan(vec![DialCandidate {
            mode: DialMode::Ip(std::net::Ipv4Addr::new(192, 0, 2, last).into()),
            priority: 1,
            start_delay_sec: Duration::from_secs(delay),
            timeout: Duration::from_secs(10),
        }])
    };
    let connector = Connector::Dial {
        plan: Arc::default(),
        control_url: "http://control.example".parse().unwrap(),
        machine_keys: ts_keys::NodeState::generate().machine_keys,
        allow_http_key_fetch: false,
        control_key: Arc::default(),
    };
    // The only candidate waits an hour, so the dial stays in flight and opens no socket.
    connector.update_dial_plan(&plan(1, 3600));
    {
        let mut dial = core::pin::pin!(connector.connect());
        assert!(
            futures_util::FutureExt::now_or_never(dial.as_mut()).is_none(),
            "the dial waits"
        );
        connector.update_dial_plan(&plan(2, 0));
    }
    assert_eq!(connector.dial_plan(), plan(2, 0), "the new plan was kept");
}

// ---- The host link: `ControlHandle::set_paused` (Go `Auto.SetPaused`) ----

/// The paths of the requests control received since the last call.
fn drain(client: &mut Loop) -> Vec<String> {
    let mut paths = Vec::new();
    while let Ok((path, json, _)) = client.received.try_recv() {
        let kind = match (path.as_str(), &json["Expiry"], &json["Stream"]) {
            ("/machine/register", expiry, _) if !expiry.is_null() => "expiry",
            ("/machine/map", _, serde_json::Value::Bool(true)) => "map poll",
            ("/machine/map", ..) => "update",
            _ => path.as_str(),
        };
        paths.push(kind.to_owned());
    }
    paths
}

/// A control server whose poll opens with a self node and a peer, then stays up on keep-alives.
fn polling() -> FakeControl {
    FakeControl {
        stream_prefix: frames(&[SELF_AND_PEER]),
        ..FakeControl::with_keep_alives()
    }
}

fn map_poll(json: &serde_json::Value) -> bool {
    json["Stream"] == true
}

/// A control server that answers every map poll of its attempt with `status` and no delay.
fn failing_polls() -> FakeControl {
    rejecting(|path, json| {
        (path == "/machine/map" && map_poll(json)).then_some(Rejection {
            status: 500,
            retry_after: None,
            body: "down",
        })
    })
}

async fn wait_connected(client: &Loop) {
    for _ in 0..3600 {
        if client.handle.is_connected() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("the poll did not connect");
}

/// Go `TestMapRoutineBackoffCanBePaused` (`auto_test.go:17-66`), for the open poll: pausing ends
/// the poll at once, with a stopped status if it was in a map poll, and nothing is requested for
/// as long as the pause lasts, however long the watchdog and keep-alive periods; unpausing opens
/// a new poll, whose watchdog starts fresh.
#[tokio::test(start_paused = true)]
async fn pause_cancels_the_open_poll() {
    for (case, map_in_poll) in [("a map poll", true), ("keep-alives only", false)] {
        let mut client = start(move |_| {
            if map_in_poll {
                polling()
            } else {
                FakeControl::with_keep_alives()
            }
        });
        wait_connected(&client).await;
        drain(&mut client);
        client.handle.set_paused(true);
        assert!(client.handle.link_paused());
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(!client.handle.is_connected(), "{case}");
        if !map_in_poll {
            assert!(
                client.statuses.0.try_recv().is_err(),
                "{case}: no poll to report as stopped"
            );
        }
        if map_in_poll {
            let stopped = loop {
                let st = client.next_status().await;
                if client.statuses.0.is_empty() {
                    break st;
                }
            };
            assert!(
                !stopped.in_map_poll && stopped.map.is_none(),
                "{case}: {stopped:?}"
            );
        }
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(drain(&mut client), Vec::<String>::new(), "{case}");
        assert_eq!(client.attempts.load(Ordering::SeqCst), 1, "{case}");

        client.handle.set_paused(false);
        client.next_request("/machine/map", map_poll).await;
        assert_eq!(client.attempts.load(Ordering::SeqCst), 2, "{case}");
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert_eq!(
            client.attempts.load(Ordering::SeqCst),
            2,
            "{case}: the new poll's watchdog is fresh"
        );
    }
}

/// Whatever ends a live map poll publishes when it ended, a cancelled run loop included.
#[tokio::test(start_paused = true)]
async fn every_end_of_a_live_poll_records_its_time() {
    for case in ["pause", "login", "receiver closed", "loop cancelled"] {
        let mut client = start(|_| polling());
        wait_connected(&client).await;
        let state = client.handle.subscribe_connected();
        assert_eq!(state.borrow().ended, None, "{case}");
        tokio::time::sleep(Duration::from_secs(5)).await;
        let now = Instant::now().into_std();
        // The handle outlives the loop, so only the loop can end the poll.
        let _handle = client.handle.clone();
        match case {
            "pause" => client.handle.set_paused(true),
            "login" => {
                client.login(LoginFlags::default());
            }
            "receiver closed" => drop(client.statuses),
            _ => client.task.abort(),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(state.borrow().ended, Some(now), "{case}");
        if case != "login" {
            assert!(!state.borrow().connected, "{case}");
        }
    }
}

/// The same test, in the reconnect wait: a pause during a `Retry-After` wait ends it, nothing is
/// requested while paused, and the poll restarts when the link returns, not when the wait would
/// have ended.
#[tokio::test(start_paused = true)]
async fn pause_in_backoff_resumes_at_once() {
    let mut client = start(|attempt| match attempt {
        0 => rejecting(|path, json| {
            (path == "/machine/map" && map_poll(json))
                .then(|| slow_down(429, "300"))
                .flatten()
        }),
        _ => FakeControl::with_keep_alives(),
    });
    let (_, rejected_at) = client.next_request("/machine/map", map_poll).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(100)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());
    assert_eq!(client.attempts.load(Ordering::SeqCst), 1);
    client.handle.set_paused(false);
    let (_, at) = client.next_request("/machine/map", map_poll).await;
    assert_eq!(at - rejected_at, Duration::from_secs(110));
}

/// Go resets the map backoff when a poll ends paused (`auto.go:635-637`): after an outage the
/// first failure is retried at once, where an unreset schedule would still be at its tenth step.
#[tokio::test(start_paused = true)]
async fn pause_resets_the_backoff() {
    let mut client = start(|attempt| {
        if attempt < 11 {
            failing_polls()
        } else {
            FakeControl::with_keep_alives()
        }
    });
    for _ in 0..10 {
        client.next_request("/machine/map", map_poll).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());
    client.handle.set_paused(false);
    let (_, first) = client.next_request("/machine/map", map_poll).await;
    let (_, second) = client.next_request("/machine/map", map_poll).await;
    assert_eq!(second - first, Duration::ZERO, "the backoff starts over");
}

/// A pause while a registration is held cancels it: no outcome, no map poll after it, and one new
/// registration when the link returns.
#[tokio::test(start_paused = true)]
async fn pause_in_registration() {
    let mut client = start_with(
        Setup {
            unregistered: true,
            ..Default::default()
        },
        |attempt| FakeControl {
            register_delay: (attempt == 0).then_some(Duration::from_secs(60)),
            ..FakeControl::with_keep_alives()
        },
    );
    client.next_request("/machine/register", |_| true).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());
    assert!(client.statuses.0.try_recv().is_err(), "no outcome");
    client.handle.set_paused(false);
    client.next_request("/machine/register", |_| true).await;
    client.next_update().await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 2);
}

/// A login goal held in its registration survives a pause: the resumed registration proposes the
/// same key and reports one success under the goal (a goal dropped by the pause would report none).
#[tokio::test(start_paused = true)]
async fn a_paused_login_goal_resumes() {
    let mut client = start(|attempt| FakeControl {
        register_delay: (attempt == 1).then_some(Duration::from_secs(60)),
        ..FakeControl::with_keep_alives()
    });
    client.next_update().await;
    let goal = client.login(LoginFlags { new_node_key: true });
    let (first, _) = client.next_request("/machine/register", |_| true).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(300)).await;
    while let Ok(st) = client.statuses.0.try_recv() {
        assert!(st.auth.is_none(), "no outcome while paused: {st:?}");
    }
    client.handle.set_paused(false);
    let (second, _) = client.next_request("/machine/register", |_| true).await;
    assert_eq!(second["NodeKey"], first["NodeKey"], "the proposed key");
    let auth = loop {
        if let Some(auth) = client.next_status().await.auth {
            break auth;
        }
    };
    assert_eq!(auth.login_gen, goal);
    assert!(matches!(auth.kind, AuthKind::Succeeded), "{auth:?}");
    tokio::time::sleep(Duration::from_secs(120)).await;
    while let Ok(st) = client.statuses.0.try_recv() {
        assert!(st.auth.is_none(), "one outcome: {st:?}");
    }
}

/// A pending URL follow-up stops while the link is down and is sent again when it returns (Go
/// cancels the auth context, `auto.go:229-230`, and `authRoutine` waits for the unpause,
/// `auto.go:320`): nothing goes to control while paused, though the held follow-up times out and
/// would otherwise be retried, and the resumed follow-up proposes the same key.
#[tokio::test(start_paused = true)]
async fn a_pending_url_followup_waits_for_the_link() {
    let (mut client, a) = up(&[at_url(false)], 1, &[]).await;
    client.login(FLAGGED);
    let first = next_reg(&mut client).await;
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    assert_eq!(next_followup(&mut client, &a).await, first);
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(1)).await;
    drain(&mut client);
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());
    client.handle.set_paused(false);
    assert_eq!(next_followup(&mut client, &a).await, first);
}

/// Login and logout are served while paused, but only a logout's own request goes out: a login
/// waits for the link, and then for the logout's expiry request as it does unpaused; a logout alone
/// leaves the client idle after the link returns.
#[tokio::test(start_paused = true)]
async fn login_and_logout_while_paused() {
    // A client that starts paused makes no attempt; a login does not start one.
    let mut client = start(|_| FakeControl::with_keep_alives());
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let goal = client.login(LoginFlags::default());
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 0);
    client.handle.set_paused(false);
    client.next_request("/machine/register", |_| true).await;
    let auth = loop {
        if let Some(auth) = client.next_status().await.auth {
            break auth;
        }
    };
    assert_eq!(auth.login_gen, goal);

    for early in [false, true] {
        let mut client = start(|_| FakeControl {
            logout_delay: Some(Duration::from_secs(5)),
            ..FakeControl::with_keep_alives()
        });
        client.next_update().await;
        client.handle.set_paused(true);
        tokio::time::sleep(Duration::from_secs(1)).await;
        drain(&mut client);
        let logged_out = client
            .handle
            .submit_logout(Epoch::initial().next())
            .unwrap();
        client.login(LoginFlags::default());
        let (_, expiry_at) = client
            .next_request("/machine/register", |json| !json["Expiry"].is_null())
            .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        if early {
            client.handle.set_paused(false);
        } else {
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(drain(&mut client), Vec::<String>::new(), "still paused");
            client.handle.set_paused(false);
        }
        let (register, at) = client.next_request("/machine/register", |_| true).await;
        assert!(register["Expiry"].is_null(), "{register}");
        assert!(at - expiry_at >= Duration::from_secs(5), "early {early}");
        assert_eq!(logged_out.await, Ok(()), "early {early}");
    }

    let mut client = start(|_| FakeControl::with_keep_alives());
    client.next_update().await;
    client.handle.set_paused(true);
    let logged_out = client
        .handle
        .submit_logout(Epoch::initial().next())
        .unwrap();
    assert_eq!(logged_out.await, Ok(()));
    client.handle.set_paused(false);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 2, "logged out");
}

/// A pause and an unpause the loop never sees as a level change still cancel what existed, as Go
/// cancels its contexts on the down edge itself: an open poll is replaced, and a reconnect wait
/// ends.
#[tokio::test(start_paused = true)]
async fn an_unseen_outage_still_cancels() {
    let mut client = start(|_| polling());
    client.next_request("/machine/map", map_poll).await;
    wait_connected(&client).await;
    client.handle.set_paused(true);
    client.handle.set_paused(false);
    client.next_request("/machine/map", map_poll).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 2, "the poll");

    let mut client = start(|attempt| match attempt {
        0 => rejecting(|path, json| {
            (path == "/machine/map" && map_poll(json))
                .then(|| slow_down(429, "300"))
                .flatten()
        }),
        _ => FakeControl::with_keep_alives(),
    });
    let (_, rejected_at) = client.next_request("/machine/map", map_poll).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    client.handle.set_paused(true);
    client.handle.set_paused(false);
    let (_, at) = client.next_request("/machine/map", map_poll).await;
    assert_eq!(at - rejected_at, Duration::from_secs(10), "the wait");
}

/// The level cannot be lost behind a full command queue: with every slot reserved, a pause and
/// an unpause still take effect.
#[tokio::test(start_paused = true)]
async fn pause_survives_a_full_command_queue() {
    let mut client = start(|_| polling());
    wait_connected(&client).await;
    let permits: Vec<_> = (0..COMMAND_QUEUE)
        .map(|_| client.handle.try_reserve_login().expect("a free slot"))
        .collect();
    assert_eq!(
        client.handle.try_reserve_login().unwrap_err(),
        SubmitError::Busy
    );
    drain(&mut client);
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(!client.handle.is_connected());
    assert_eq!(drain(&mut client), Vec::<String>::new());
    client.handle.set_paused(false);
    client.next_request("/machine/map", map_poll).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 2);
    drop(permits);
}

/// The non-streaming update goes with the attempt that carries it: a change made while paused is
/// sent by the resumed poll, a stalled update does not outlive the pause, and a rate-limited update
/// wait ends with it (Go's update routine waits on the context a pause cancels, `auto.go:76,91-101`).
#[tokio::test(start_paused = true)]
async fn lite_work_stops_with_the_poll() {
    let mut client = start(|_| polling());
    client.next_update().await;
    drain(&mut client);
    client.handle.set_paused(true);
    client.handle.set_hostname("while-paused".to_owned());
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());
    client.handle.set_paused(false);
    let (update, _) = client.next_update().await;
    assert_eq!(update["Hostinfo"]["Hostname"], "while-paused");

    let mut client = start(|attempt| FakeControl {
        update_delay: (attempt == 0).then_some(Duration::from_secs(600)),
        ..FakeControl::with_keep_alives()
    });
    let (_, sent_at) = client.next_update().await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    client.handle.set_paused(false);
    let (_, at) = client.next_update().await;
    assert_eq!(at - sent_at, Duration::from_secs(15), "the stalled update");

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
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(10)).await;
    client.handle.set_paused(false);
    let (_, at) = client.next_update().await;
    assert_eq!(at - rejected_at, Duration::from_secs(20), "the retry wait");
}

/// The link pause and the status-consumer bound are separate: an attempt starts only when both are
/// clear, whichever clears first.
#[tokio::test(start_paused = true)]
async fn pause_and_status_bound_overlap() {
    let bodies = held_maps(300);
    let mut client = start(move |attempt| FakeControl {
        stream_prefix: if attempt < 2 {
            frames(&bodies)
        } else {
            bytes::Bytes::new()
        },
        ..FakeControl::with_keep_alives()
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(client.handle.status_pauses(), 1);
    // The link goes down at the bound; the consumer catches up while it is down.
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    while let Ok(Some(_)) =
        tokio::time::timeout(Duration::from_secs(1), client.statuses.recv()).await
    {}
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 1, "still paused");
    drain(&mut client);
    client.handle.set_paused(false);
    client.next_request("/machine/map", map_poll).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 2);

    // The link returns while the consumer is still behind.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(client.handle.status_pauses(), 2);
    drain(&mut client);
    client.handle.set_paused(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    client.handle.set_paused(false);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 2, "still behind");
    while let Ok(Some(_)) =
        tokio::time::timeout(Duration::from_secs(1), client.statuses.recv()).await
    {}
    client.next_request("/machine/map", map_poll).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), 3);
}

/// The status a cancelled map poll leaves can itself take the outbox to its bound: a down-and-up
/// the loop never saw as a level change then starts no new attempt until the consumer reads.
#[tokio::test(start_paused = true)]
async fn a_cancelled_poll_that_reaches_the_status_bound_holds_the_next() {
    // One status per failed attempt, then a poll with a map: the channel is full and the outbox
    // holds one less than its bound.
    let failures = STATUS_CHANNEL + crate::tokio::status::OUTBOX_BOUND - 2;
    let mut client = start(move |attempt| {
        if attempt < failures {
            failing_polls()
        } else {
            polling()
        }
    });
    wait_connected(&client).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), failures + 1);
    assert_eq!(client.handle.status_pauses(), 0, "the bound is not reached");
    drain(&mut client);
    client.handle.set_paused(true);
    client.handle.set_paused(false);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        client.handle.status_pauses(),
        1,
        "the stopped status fills it"
    );
    assert_eq!(client.attempts.load(Ordering::SeqCst), failures + 1);
    assert_eq!(drain(&mut client), Vec::<String>::new());
    while let Ok(Some(_)) =
        tokio::time::timeout(Duration::from_secs(1), client.statuses.recv()).await
    {}
    client.next_request("/machine/map", map_poll).await;
    assert_eq!(client.attempts.load(Ordering::SeqCst), failures + 2);
}

/// Registering a live VIP service (and withdrawing it on guard drop) immediately triggers a
/// non-streaming Hostinfo update carrying the new `ServicesHash`, matching Go's
/// `maybeSentHostinfoIfChangedLocked` / `maybeUpdateHostinfoServicesHashLocked`
/// (`ipn/ipnlocal/local.go:8048-8066`, `ipn/ipnlocal/serve.go:1884-1891`). Failed registrations
/// that do not change the set send no update.
#[tokio::test(start_paused = true)]
async fn hosted_service_register_and_drop_send_lite_updates_with_services_hash() {
    let setup = Setup::default();
    let cfg_ref = setup.config.clone();
    let hosted = setup.config.hosted_services.clone();
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());

    // Initial startup lite update carries no services.
    let (initial, _) = client.next_update().await;
    assert_eq!(
        initial["Hostinfo"]["ServicesHash"].as_str().unwrap_or(""),
        "",
        "initial ServicesHash must be empty: {initial}"
    );

    // Registering a hosted service sends a lite update with the new ServicesHash.
    let g445 = hosted.register("svc:samba", 445).expect("register 445");
    let hash_445 = crate::services_hash(&cfg_ref.advertised_vip_services());
    assert!(!hash_445.is_empty());
    let (after_reg, _) = client.next_update().await;
    assert_eq!(
        after_reg["Hostinfo"]["ServicesHash"], hash_445,
        "register must push the new ServicesHash"
    );

    // Failed registrations leave the advertised set unchanged and must not queue an update.
    assert!(hosted.register("svc:samba", 445).is_err());
    assert!(hosted.register("not-a-service", 80).is_err());
    assert!(hosted.register("svc:samba", 0).is_err());
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        drain(&mut client),
        Vec::<String>::new(),
        "no-op registrations must not send a map update"
    );

    // Adding a second port coalesces the range and sends the updated ServicesHash.
    let g446 = hosted.register("svc:samba", 446).expect("register 446");
    let hash_445_446 = crate::services_hash(&cfg_ref.advertised_vip_services());
    assert_ne!(hash_445_446, hash_445);
    let (after_second, _) = client.next_update().await;
    assert_eq!(
        after_second["Hostinfo"]["ServicesHash"], hash_445_446,
        "second port must push the updated ServicesHash"
    );

    // Dropping one port updates ServicesHash to the remaining port.
    drop(g445);
    let hash_446 = crate::services_hash(&cfg_ref.advertised_vip_services());
    assert_ne!(hash_446, hash_445_446);
    assert!(!hash_446.is_empty());
    let (after_drop_one, _) = client.next_update().await;
    assert_eq!(
        after_drop_one["Hostinfo"]["ServicesHash"], hash_446,
        "dropping one port must push the updated ServicesHash"
    );

    // Dropping the last guard withdraws the service and clears ServicesHash.
    drop(g446);
    assert_eq!(crate::services_hash(&cfg_ref.advertised_vip_services()), "");
    let (after_withdraw, _) = client.next_update().await;
    assert_eq!(
        after_withdraw["Hostinfo"]["ServicesHash"]
            .as_str()
            .unwrap_or(""),
        "",
        "dropping the last guard must clear ServicesHash"
    );
}

/// Inspect the JSON on the fake server, including the first non-streaming update.
#[tokio::test(start_paused = true)]
async fn register_and_both_map_requests_declare_the_hybrid_release() {
    let mut client = start_with(
        Setup {
            unregistered: true,
            ..Default::default()
        },
        |_| FakeControl::with_keep_alives(),
    );
    let (register, _) = client.next_request("/machine/register", |_| true).await;
    let (poll, _) = client
        .next_request("/machine/map", |r| r["Stream"] == true)
        .await;
    let (update, _) = client.next_update().await;
    for (name, body) in [("register", register), ("poll", poll), ("update", update)] {
        assert_eq!(body["Version"], 152, "{name}");
        assert_eq!(body["Hostinfo"]["IPNVersion"], "1.106.0", "{name}");
        assert_eq!(body["Hostinfo"]["GoVersion"], "go1.27.4", "{name}");
    }
}

/// A hosted-services change that leaves `ServicesHash` as it was sends no update: Go sends the
/// Hostinfo only when the hash changes (`ipn/ipnlocal/serve.go:1884-1891`). A register and a
/// drop that both land before the loop wakes are one such change.
#[tokio::test(start_paused = true)]
async fn a_hosted_services_change_with_the_same_hash_sends_no_update() {
    let setup = Setup::default();
    let hosted = setup.config.hosted_services.clone();
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());
    drop(client.next_update().await);

    drop(hosted.register("svc:samba", 445).expect("register 445"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        drain(&mut client),
        Vec::<String>::new(),
        "an unchanged ServicesHash must not send a map update"
    );

    // A change that moves the hash still sends it.
    let _guard = hosted.register("svc:samba", 445).expect("register 445");
    let (update, _) = client.next_update().await;
    assert_ne!(
        update["Hostinfo"]["ServicesHash"].as_str().unwrap_or(""),
        ""
    );
}

/// The hosted services go A, then B, then back to A while an update is in flight, then to B
/// again. Every update carries the hash the loop recorded for it, the return to A is not lost,
/// and the final B is sent: the dedup compares with what control was last sent, not with the
/// last change seen (Go `ipn/ipnlocal/serve.go:1884-1891` compares with `hi.ServicesHash`).
#[tokio::test(start_paused = true)]
async fn services_hash_changes_during_an_update_in_flight_all_reach_control() {
    let setup = Setup::default();
    let cfg_ref = setup.config.clone();
    let hosted = setup.config.hosted_services.clone();
    let mut client = start_with(setup, |_| FakeControl {
        update_delay: Some(Duration::from_secs(5)),
        ..FakeControl::with_keep_alives()
    });
    let hash = || crate::services_hash(&cfg_ref.advertised_vip_services());
    let sent = |update: &serde_json::Value| {
        update["Hostinfo"]["ServicesHash"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    };
    let (initial, _) = client.next_update().await;
    assert_eq!(sent(&initial), "");

    let guard = hosted.register("svc:samba", 445).expect("register 445");
    let hash_b = hash();
    let (to_b, _) = client.next_update().await;
    assert_eq!(sent(&to_b), hash_b);
    // B is in flight for 5 s; the services go back to A meanwhile.
    drop(guard);
    let (back_to_a, _) = client.next_update().await;
    assert_eq!(sent(&back_to_a), "", "the return to A reaches control");

    let _guard = hosted
        .register("svc:samba", 445)
        .expect("register 445 again");
    let (b_again, _) = client.next_update().await;
    assert_eq!(sent(&b_again), hash_b, "B again reaches control");
}

/// A subscriber that runs `hook` at the `at`-th warning about an invalid service name since it was
/// armed. Every read of the services to advertise starts with that warning when the config holds
/// such a name, so the hook runs just before that read.
struct BeforeServicesRead {
    reads: Arc<AtomicUsize>,
    at: usize,
    hook: Box<dyn Fn() + Send + Sync>,
}

impl tracing::Subscriber for BeforeServicesRead {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event() && *metadata.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target().ends_with("::config")
            && event.metadata().fields().field("service").is_some()
            && self.reads.fetch_add(1, Ordering::SeqCst) + 1 == self.at
        {
            (self.hook)();
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The hosted services change after the loop read the hash for an update and before it built the
/// request. The update carries the hash the loop recorded, and the change goes out in one update of
/// its own: with a second read the first request would carry the new hash, and the dedup, which
/// recorded the old one, would send it again.
#[tokio::test(start_paused = true)]
async fn a_services_change_between_the_hash_read_and_the_request_is_sent_once() {
    let mut setup = Setup::default();
    setup.config.advertise_services = vec!["not a service".to_owned()];
    let cfg_ref = setup.config.clone();
    let hosted = setup.config.hosted_services.clone();
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());
    drop(client.next_update().await);
    // Let the update finish, so that the next one starts as soon as the services change.
    tokio::time::sleep(Duration::from_secs(1)).await;

    let _first = hosted.register("svc:samba", 445).expect("register 445");
    let hash_first = crate::services_hash(&cfg_ref.advertised_vip_services());
    let second = Arc::new(Mutex::new(None));
    let reads = Arc::new(AtomicUsize::new(0));
    // The loop reads the services to see whether the hash changed, for the hash of the update, and
    // while it builds the request.
    let _subscriber = tracing::subscriber::set_default(BeforeServicesRead {
        reads: reads.clone(),
        at: 3,
        hook: Box::new({
            let (hosted, second) = (hosted.clone(), second.clone());
            move || *second.lock().unwrap() = hosted.register("svc:samba", 446).ok()
        }),
    });

    let (update, _) = client.next_update().await;
    assert!(
        second.lock().unwrap().is_some(),
        "the change landed before the first update was sent"
    );
    assert_eq!(update["Hostinfo"]["ServicesHash"], hash_first);
    let (update, _) = client.next_update().await;
    assert_eq!(
        update["Hostinfo"]["ServicesHash"],
        crate::services_hash(&cfg_ref.advertised_vip_services())
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new(), "sent once");
}

/// The host keys of the running SSH servers go out when a server starts or stops, and on every
/// register and map request while it runs (Go `ipn/ipnlocal/local.go:7087-7100`). A change that
/// leaves the keys as they were sends nothing.
#[tokio::test(start_paused = true)]
async fn ssh_host_keys_follow_the_running_servers() {
    let setup = Setup {
        unregistered: true,
        ..Default::default()
    };
    let servers = setup.config.ssh_servers.clone();
    let mut client = start_with(setup, |attempt| FakeControl {
        stream_ends_after: (attempt == 0).then_some(Duration::from_secs(20)),
        ..FakeControl::with_keep_alives()
    });
    let (register, _) = client.next_request("/machine/register", |_| true).await;
    let (initial, _) = client.next_update().await;
    for body in [register, initial] {
        assert!(body["Hostinfo"].get("sshHostKeys").is_none(), "{body}");
    }

    let key = "ssh-ed25519 AAAAC3Nz".to_owned();
    let guard = servers.register(vec![key.clone()]);
    let (on, _) = client.next_update().await;
    assert_eq!(on["Hostinfo"]["sshHostKeys"], serde_json::json!([key]));

    // A second server with the same key changes nothing for control.
    drop(servers.register(vec![key.clone()]));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());

    // Attempt 0's map stream ends; the reconnect carries the keys too.
    let (poll, _) = client
        .next_request("/machine/map", |r| r["Stream"] == true)
        .await;
    let (update, _) = client.next_update().await;
    for body in [poll, update] {
        assert_eq!(body["Hostinfo"]["sshHostKeys"], serde_json::json!([key]));
    }

    drop(guard);
    let (off, _) = client.next_update().await;
    assert!(off["Hostinfo"].get("sshHostKeys").is_none(), "{off}");
}

/// `ControlHandle::set_ingress_enabled` pushes a non-streaming Hostinfo update when Funnel turns
/// on or off, suppresses `WireIngress` while `IngressEnabled` is true, and sends nothing when the
/// value does not change (Go `ipn/ipnlocal/local.go:8052-8066`, `ipn/ipnlocal/serve.go:1893-1913`).
#[tokio::test(start_paused = true)]
async fn set_ingress_enabled_pushes_hostinfo_updates_and_dedups() {
    let mut setup = Setup::default();
    setup.config.wire_ingress = true;
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());

    let (initial, _) = client.next_update().await;
    assert_eq!(initial["Hostinfo"]["IngressEnabled"].as_bool(), None);
    assert_eq!(initial["Hostinfo"]["WireIngress"].as_bool(), Some(true));

    // Initial set_ingress_enabled(false) when already false must send no update.
    client.handle.set_ingress_enabled(false);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        drain(&mut client),
        Vec::<String>::new(),
        "an initial set_ingress_enabled(false) when already false must not send a map update"
    );

    // Enabling Funnel pushes an update with IngressEnabled=true and omits WireIngress.
    client.handle.set_ingress_enabled(true);
    let (on, _) = client.next_update().await;
    assert_eq!(on["Hostinfo"]["IngressEnabled"].as_bool(), Some(true));
    assert_eq!(on["Hostinfo"]["WireIngress"].as_bool(), None);

    // Setting the same value again sends nothing.
    client.handle.set_ingress_enabled(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        drain(&mut client),
        Vec::<String>::new(),
        "an unchanged IngressEnabled must not send a map update"
    );

    // Turning Funnel off pushes an update right away with IngressEnabled omitted (false) and
    // restores WireIngress=true.
    client.handle.set_ingress_enabled(false);
    let (off, _) = client.next_update().await;
    assert_eq!(off["Hostinfo"]["IngressEnabled"].as_bool(), None);
    assert_eq!(off["Hostinfo"]["WireIngress"].as_bool(), Some(true));
}

/// `ControlHandle::set_peer_relay` pushes a non-streaming Hostinfo update with `PeerRelay: true`
/// when enabled, omits it when disabled, and deduplicates unchanged calls (Go
/// `ipn/ipnlocal/local.go:7102-7103`).
#[tokio::test(start_paused = true)]
async fn set_peer_relay_pushes_hostinfo_updates_and_dedups() {
    let setup = Setup::default();
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());

    let (initial, _) = client.next_update().await;
    assert_eq!(initial["Hostinfo"]["PeerRelay"].as_bool(), None);

    // Unchanged false sends no map update.
    client.handle.set_peer_relay(false);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());

    // Turning on pushes PeerRelay=true.
    client.handle.set_peer_relay(true);
    let (on, _) = client.next_update().await;
    assert_eq!(on["Hostinfo"]["PeerRelay"].as_bool(), Some(true));

    // Unchanged true sends no map update.
    client.handle.set_peer_relay(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());

    // Turning off omits PeerRelay again.
    client.handle.set_peer_relay(false);
    let (off, _) = client.next_update().await;
    assert_eq!(off["Hostinfo"]["PeerRelay"].as_bool(), None);
}

/// Control learns of each change of the exit node (Go `Hostinfo.ExitNodeID`), and only of changes.
/// The one in the configuration is in the first request already.
#[tokio::test(start_paused = true)]
async fn a_change_of_the_exit_node_reaches_control() {
    let id = |id: &str| crate::StableNodeId(id.to_owned());
    let mut setup = Setup::default();
    setup.config.exit_node = Some(crate::ExitNodeSelector::StableId(id("exit-1")));
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());
    let (first, _) = client.next_update().await;
    assert_eq!(first["Hostinfo"]["ExitNodeID"], "exit-1");

    client.handle.set_exit_node_id(Some(id("exit-1")));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());

    client.handle.set_exit_node_id(Some(id("exit-2")));
    let (changed, _) = client.next_update().await;
    assert_eq!(changed["Hostinfo"]["ExitNodeID"], "exit-2");

    client.handle.set_exit_node_id(None);
    let (cleared, _) = client.next_update().await;
    assert!(cleared["Hostinfo"].get("ExitNodeID").is_none());
}

/// A problem with the network settings of the host goes to control with the next request, and causes
/// none by itself, as in Go.
#[tokio::test(start_paused = true)]
async fn an_unhealthy_router_goes_with_the_next_request() {
    let mut client = start_with(Setup::default(), |_| FakeControl::with_keep_alives());
    let unhealthy = |update: &serde_json::Value| {
        let flags = update["DebugFlags"].as_array().expect("flags").clone();
        flags.contains(&"warn-router-unhealthy".into())
    };
    assert!(!unhealthy(&client.next_update().await.0));

    client.handle.set_router_unhealthy(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(drain(&mut client), Vec::<String>::new());
    client.handle.set_hostname("renamed".to_owned());
    assert!(unhealthy(&client.next_update().await.0));

    client.handle.set_router_unhealthy(false);
    client.handle.set_hostname("again".to_owned());
    assert!(!unhealthy(&client.next_update().await.0));
}

/// Configuring `Config::relay_server_port = Some(_)` advertises `Hostinfo.PeerRelay: true` on
/// both registration (`register_hostinfo`) and the initial map request (`with_hostinfo`).
#[tokio::test(start_paused = true)]
async fn relay_server_port_config_advertises_peer_relay_on_register_and_initial_map() {
    let cfg = crate::Config {
        relay_server_port: Some(40000),
        ..Default::default()
    };
    let carried = crate::tokio::client::CarriedNodeState::default();
    let host = crate::hostinfo::HostInfoData::detect();
    let reg_hi = crate::tokio::register::register_hostinfo(&cfg, &carried, "test", &host, "", &[]);
    assert!(reg_hi.peer_relay);

    let cfg_off = crate::Config {
        relay_server_port: None,
        ..Default::default()
    };
    let reg_hi_off =
        crate::tokio::register::register_hostinfo(&cfg_off, &carried, "test", &host, "", &[]);
    assert!(!reg_hi_off.peer_relay);

    let mut setup = Setup::default();
    setup.config.relay_server_port = Some(40000);
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());
    let (initial, _) = client.next_update().await;
    assert_eq!(initial["Hostinfo"]["PeerRelay"].as_bool(), Some(true));
}

/// The Funnel listener stores the shared flag first and then calls `set_ingress_enabled`, so the
/// flag already has the new value. The change still reaches control, both ways.
#[tokio::test(start_paused = true)]
async fn set_ingress_enabled_pushes_a_change_the_flag_already_has() {
    let setup = Setup::default();
    let active = setup.config.ingress_active.clone();
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());
    drop(client.next_update().await);

    for (enabled, sent) in [(true, Some(true)), (false, None)] {
        active.store(enabled, Ordering::Relaxed);
        client.handle.set_ingress_enabled(enabled);
        let (update, _) = client.next_update().await;
        assert_eq!(update["Hostinfo"]["IngressEnabled"].as_bool(), sent);
    }
}

/// An ingress toggle while an update is in flight reaches control, and a reconnect carries the
/// live `IngressEnabled` state on the new streaming `/machine/map`.
#[tokio::test(start_paused = true)]
async fn set_ingress_enabled_survives_inflight_update_and_reconnect() {
    let mut setup = Setup::default();
    setup.config.wire_ingress = true;
    let mut client = start_with(setup, |attempt| FakeControl {
        update_delay: (attempt == 0).then_some(Duration::from_secs(5)),
        stream_ends_after: (attempt == 0).then_some(Duration::from_secs(20)),
        ..FakeControl::with_keep_alives()
    });

    // Wait for the initial post-connect update.
    let (initial, _) = client.next_update().await;
    assert_eq!(initial["Hostinfo"]["IngressEnabled"].as_bool(), None);

    // Start an update with IngressEnabled=true; while it is in flight (5 s delay), flip to false,
    // then back to true so the reconnect sees true.
    client.handle.set_ingress_enabled(true);
    let (on, _) = client.next_update().await;
    assert_eq!(on["Hostinfo"]["IngressEnabled"].as_bool(), Some(true));
    assert_eq!(on["Hostinfo"]["WireIngress"].as_bool(), None);

    client.handle.set_ingress_enabled(false);
    let (off, _) = client.next_update().await;
    assert_eq!(off["Hostinfo"]["IngressEnabled"].as_bool(), None);
    assert_eq!(off["Hostinfo"]["WireIngress"].as_bool(), Some(true));

    client.handle.set_ingress_enabled(true);
    let (on_again, _) = client.next_update().await;
    assert_eq!(on_again["Hostinfo"]["IngressEnabled"].as_bool(), Some(true));

    // Attempt 0's map stream ends at 20 s; the reconnect must stream with
    // IngressEnabled=true and WireIngress omitted.
    let (re_poll, _) = client
        .next_request("/machine/map", |r| r["Stream"] == true)
        .await;
    assert_eq!(re_poll["Hostinfo"]["IngressEnabled"].as_bool(), Some(true));
    assert_eq!(re_poll["Hostinfo"]["WireIngress"].as_bool(), None);
}

/// Flipping `Config::ingress_active` directly (as plain `FunnelManager::advertise` does without a
/// `ControlHandle`) is never hidden by `CarriedNodeState`: both start and withdrawal reach control
/// with the map request of the next reconnect.
#[tokio::test(start_paused = true)]
async fn plain_ingress_active_atomic_changes_reach_control_on_reconnect() {
    let mut setup = Setup::default();
    setup.config.wire_ingress = true;
    let active = setup.config.ingress_active.clone();
    let mut client = start_with(setup, |attempt| FakeControl {
        stream_ends_after: (attempt < 2).then_some(Duration::from_secs(10)),
        ..FakeControl::with_keep_alives()
    });

    // Wait for initial post-connect update (IngressEnabled=false, WireIngress=true).
    let (initial, _) = client.next_update().await;
    assert_eq!(initial["Hostinfo"]["IngressEnabled"].as_bool(), None);
    assert_eq!(initial["Hostinfo"]["WireIngress"].as_bool(), Some(true));

    // Start Funnel via the atomic alone (plain `FunnelManager::advertise`): reconnect 1 sees true.
    active.store(true, Ordering::Relaxed);
    assert!(client.handle.ingress_enabled());
    let (poll1, _) = client
        .next_request("/machine/map", |r| r["Stream"] == true)
        .await;
    assert_eq!(poll1["Hostinfo"]["IngressEnabled"].as_bool(), Some(true));
    assert_eq!(poll1["Hostinfo"]["WireIngress"].as_bool(), None);
    drop(client.next_update().await);

    // Stop Funnel via the atomic alone (plain `FunnelManager::advertise` withdrawal): reconnect 2
    // sees false and restores WireIngress=true.
    active.store(false, Ordering::Relaxed);
    assert!(!client.handle.ingress_enabled());
    let (poll2, _) = client
        .next_request("/machine/map", |r| r["Stream"] == true)
        .await;
    assert_eq!(poll2["Hostinfo"]["IngressEnabled"].as_bool(), None);
    assert_eq!(poll2["Hostinfo"]["WireIngress"].as_bool(), Some(true));
}

// ---- The first registration (`AsyncControlClient::start`) ----

/// A loop that has yet to register, with the given controls, and its node key.
fn unregistered(controls: impl Fn(usize) -> FakeControl + Send + Sync + 'static) -> (Loop, String) {
    let keys = ts_keys::NodeState::generate();
    let a = keys.node_keys.public.to_string();
    let setup = Setup {
        keys,
        unregistered: true,
        ..Default::default()
    };
    (start_with(setup, controls), a)
}

/// Go `authRoutine` (`control/controlclient/auto.go:314-425`): the loop registers until control
/// authorizes the node, a rejection included. It follows the URL control sent last, at once when it
/// is new and with a backoff when it is not. No poll starts before that, and none registers again.
/// A hostname set meanwhile is in the next registration (`auto.go:681-705`).
#[tokio::test(start_paused = true)]
async fn the_first_registration_retries_until_control_authorizes_it() {
    const A: &str = "https://login.example/a";
    const B: &str = "https://login.example/b";
    let answers = [
        reply(false, "", false, None, "bad key"),
        reply(false, A, false, None, ""),
        reply(false, B, false, None, ""),
        reply(false, B, false, None, ""),
        unapproved(),
        ok(),
    ];
    let (mut client, key) = unregistered(script(0, &answers, 99, &[SELF_AND_PEER]));
    let mut kinds = Vec::new();
    for _ in 0..answers.len() {
        kinds.push(next_auth(&mut client).await);
        if matches!(kinds.last(), Some(AuthKind::NeedsMachineApproval)) {
            client.handle.set_hostname("renamed".to_owned());
        }
    }
    assert!(
        matches!(
            &kinds[..],
            [
                AuthKind::Rejected(reason),
                AuthKind::Url(a),
                AuthKind::Url(b),
                AuthKind::Url(b2),
                AuthKind::NeedsMachineApproval,
                AuthKind::Succeeded,
            ] if reason == "bad key" && a.as_str() == A && b.as_str() == B && b2 == b
        ),
        "{kinds:?}"
    );
    next_map_status(&mut client).await;

    let mut requests = Vec::new();
    while let Ok(request) = client.received.try_recv() {
        requests.push(request);
    }
    let (regs, rest) = requests.split_at(answers.len());
    assert!(
        regs.iter()
            .all(|(path, json, _)| path == "/machine/register" && as_reg(json) == reg(&key, None))
    );
    let followups: Vec<_> = regs
        .iter()
        .map(|(_, j, _)| j["Followup"].as_str())
        .collect();
    assert_eq!(followups, [None, None, Some(A), Some(B), Some(B), None]);
    let at: Vec<_> = regs.iter().map(|(_, _, at)| *at).collect();
    assert_eq!(at[3], at[1], "a new URL is followed at once");
    assert_eq!(at[5] - at[4], Duration::from_secs(5), "the approval poll");
    assert_eq!(regs[5].1["Hostinfo"]["Hostname"], "renamed");
    assert!(
        rest.iter().all(|(path, _, _)| path == "/machine/map"),
        "{rest:?}"
    );
}

/// An HTTP error is reported with its status, as a failure and not as a rejection, and the next
/// attempt succeeds (Go `control/controlclient/auto.go:356-375`).
#[tokio::test(start_paused = true)]
async fn the_first_registration_retries_after_an_http_error() {
    let refusals = AtomicUsize::new(0);
    let refuse = Arc::new(move || refusals.fetch_add(1, Ordering::SeqCst) == 0);
    let (mut client, _) = unregistered(move |_| {
        let refuse = refuse.clone();
        rejecting(move |path, _| {
            (path == "/machine/register" && refuse())
                .then(|| slow_down(500, "30"))
                .flatten()
        })
    });
    let failed = next_auth(&mut client).await;
    let AuthKind::Failed(failure) = failed else {
        panic!("{failed:?}");
    };
    assert_eq!(
        *failure.error,
        Error::Internal(
            crate::InternalErrorKind::HttpStatus(500),
            crate::Operation::Registration
        )
    );
    assert!(matches!(next_auth(&mut client).await, AuthKind::Succeeded));
}

/// A rate limit is waited out for as long as control asked.
#[tokio::test(start_paused = true)]
async fn the_first_registration_waits_out_a_rate_limit() {
    let refusals = AtomicUsize::new(0);
    let refuse = Arc::new(move || refusals.fetch_add(1, Ordering::SeqCst) == 0);
    let (mut client, _) = unregistered(move |_| {
        let refuse = refuse.clone();
        rejecting(move |path, _| {
            (path == "/machine/register" && refuse())
                .then(|| slow_down(429, "30"))
                .flatten()
        })
    });
    let (_, first) = client.next_request("/machine/register", |_| true).await;
    assert!(matches!(
        next_auth(&mut client).await,
        AuthKind::Failed(failure) if matches!(*failure.error, Error::RateLimited(_))
    ));
    let (_, second) = client.next_request("/machine/register", |_| true).await;
    assert_eq!(second - first, Duration::from_secs(30));
    assert!(matches!(next_auth(&mut client).await, AuthKind::Succeeded));
}

/// A logout ends the first registration, which can wait at control for a person, and expires the
/// start-up key: control may have accepted it already.
#[tokio::test(start_paused = true)]
async fn a_logout_ends_the_first_registration() {
    let (mut client, key) = unregistered(script(0, &[at_url(false)], 1, &[]));
    assert_eq!(next_reg(&mut client).await, reg(&key, None));
    assert_eq!(next_followup(&mut client, &key).await, reg(&key, None));
    assert_eq!(logged_out_key(&mut client).await, expiry(&key));
    let rest = settled(&mut client).await;
    assert!(rest.is_empty(), "{rest:?}");
}

/// Go tells an expired key and a signature demand from success before it reads the URL or the
/// authorization (`direct.go:539-550`, `:866-876`). After an expired key the first registration makes
/// one new key C, sends it on the same connection, and keeps it for each retry. A signature demand is
/// reported as Tailnet Lock's refusal, and the same key goes again. No map poll starts.
#[tokio::test(start_paused = true)]
async fn the_first_registration_makes_one_key_for_an_expired_one_and_none_for_a_signature_demand() {
    let url = "https://login.example/a";
    for authorized in [false, true] {
        for with_url in ["", url] {
            for signature in [None, Some("c2lnbmF0dXJl")] {
                let answer = reply(authorized, with_url, signature.is_none(), signature, "");
                let (mut client, key) =
                    unregistered(script(0, &vec![answer; 4], 4, &[SELF_AND_PEER]));
                let case = format!("{authorized} {with_url:?} {signature:?}");
                assert_eq!(next_reg(&mut client).await, reg(&key, None), "{case}");
                // The fifth request is held, so nothing follows it.
                if signature.is_none() {
                    let second = next_reg(&mut client).await;
                    assert_ne!(second.key, key, "{case}");
                    assert_eq!(second, reg(&second.key, Some(&key)), "{case}");
                    assert_eq!(client.attempts.load(Ordering::SeqCst), 1, "{case}");
                    for _ in 0..3 {
                        let kind = next_auth(&mut client).await;
                        assert!(is_expired_failure(&kind), "{case}: {kind:?}");
                        assert_eq!(next_reg(&mut client).await, second, "{case}");
                    }
                } else {
                    for _ in 0..4 {
                        let kind = next_auth(&mut client).await;
                        let refused = AuthKind::Rejected(TAILNET_LOCK_DEMAND.into());
                        assert_eq!(kind, refused, "{case}");
                        assert_eq!(next_reg(&mut client).await, reg(&key, None), "{case}");
                    }
                }
                let rest = settled(&mut client).await;
                assert!(rest.is_empty(), "{case}: {rest:?}");
            }
        }
    }
}

/// Go `doLoginOrRegen` (`direct.go:539-550`) at a start: control says that the key expired, and takes
/// the new one, at once or after a visit to its URL. The result of the login already carries the new
/// key, so a crash before the first map does not lose it. A login that is not finished carries none.
#[tokio::test(start_paused = true)]
async fn an_expired_key_is_replaced_at_the_first_registration() {
    for answers in [vec![expired(), ok()], vec![expired(), at_url(false), ok()]] {
        let visits = answers.len() == 3;
        let (mut client, key) = unregistered(script(0, &answers, 99, &[SELF_AND_PEER]));
        assert_eq!(next_reg(&mut client).await, reg(&key, None));
        let second = next_reg(&mut client).await;
        assert_eq!(second, reg(&second.key, Some(&key)));
        let mut urls = 0;
        let accepted = loop {
            let st = client.next_status().await;
            match st.auth.as_ref().map(|auth| &auth.kind) {
                Some(AuthKind::Succeeded) => break st,
                Some(AuthKind::Url(_)) => urls += 1,
                other => assert!(other.is_none(), "{other:?}"),
            }
            assert!(st.persist.is_none(), "control has not taken the key yet");
        };
        assert_eq!(urls, usize::from(visits));
        let shown = format!("{accepted:?}");
        let persist = accepted.persist.expect("the key that control took");
        // The message is fixed: a failure must not print the key either.
        let secret = persist.private().private.to_string();
        let digits = secret.rsplit(':').next().unwrap();
        assert!(!shown.contains(digits), "the status prints the private key");
        assert_eq!(persist.node_key().to_string(), second.key);
        assert_eq!(persist.old_node_key, None);
        let (poll, _) = client.next_request("/machine/map", |_| true).await;
        assert_eq!(poll["NodeKey"], second.key.as_str());
    }
}

/// While Tailnet Lock is on, the new key stays here and the login says why. Once the lock is off, the
/// login goes on by itself with the key it made.
#[tokio::test(start_paused = true)]
async fn tailnet_lock_holds_a_new_key_back_at_the_first_registration() {
    let locked = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let keys = ts_keys::NodeState::generate();
    let key = keys.node_keys.public.to_string();
    let mut client = start_with(
        Setup {
            keys,
            unregistered: true,
            locked: Some(locked.clone()),
            ..Default::default()
        },
        script(0, &[expired(), ok()], 99, &[]),
    );
    assert_eq!(next_reg(&mut client).await, reg(&key, None));
    for _ in 0..3 {
        let kind = next_auth(&mut client).await;
        assert_eq!(kind, AuthKind::Rejected(TAILNET_LOCK_REFUSAL.into()));
    }
    let sent = drain_requests(&mut client);
    assert!(sent.is_empty(), "{sent:?}");
    locked.store(false, Ordering::SeqCst);
    let second = next_reg(&mut client).await;
    assert_ne!(second.key, key);
    assert_eq!(second, reg(&second.key, Some(&key)));
    while next_auth(&mut client).await != AuthKind::Succeeded {}
}

/// A start can ask for a new node key (Go `LoginInteractive`, `direct.go:678-681`). The start-up key
/// then goes out only as the old one, so nothing spends the auth key on it. Every try sends the same
/// new key, and the caller hears of that key only when control has taken it.
#[tokio::test(start_paused = true)]
async fn a_first_registration_with_a_new_key_never_sends_the_start_up_key() {
    let answers = [
        reply(false, "", false, None, "bad key"),
        at_url(false),
        ok(),
    ];
    let keys = ts_keys::NodeState::generate();
    let key = keys.node_keys.public.to_string();
    let mut client = start_with(
        Setup {
            keys,
            unregistered: true,
            flags: LoginFlags::INTERACTIVE,
            ..Default::default()
        },
        script(0, &answers, 99, &[SELF_AND_PEER]),
    );
    let first = next_reg(&mut client).await;
    assert_ne!(first.key, key);
    assert_eq!(first, reg(&first.key, Some(&key)));
    let accepted = loop {
        let st = client.next_status().await;
        if matches!(&st.auth, Some(auth) if auth.kind == AuthKind::Succeeded) {
            break st;
        }
        assert!(st.persist.is_none(), "control has not taken the key yet");
    };
    let persist = accepted.persist.expect("the key that control took");
    assert_eq!(persist.node_key().to_string(), first.key);
    assert_eq!(persist.old_node_key, None);
    for _ in 1..answers.len() {
        let (next, _) = client.next_request("/machine/register", |_| true).await;
        assert_eq!(as_reg(&next), first);
    }
    let (poll, _) = client.next_request("/machine/map", |_| true).await;
    assert_eq!(poll["NodeKey"], first.key.as_str());
}

/// Tailnet Lock holds that new key back too. Nothing goes out, so the auth key is still good when the
/// lock is off, and the login goes on with the key it made.
#[tokio::test(start_paused = true)]
async fn tailnet_lock_holds_back_a_start_with_a_new_key() {
    let locked = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut client = start_with(
        Setup {
            unregistered: true,
            flags: LoginFlags::INTERACTIVE,
            locked: Some(locked.clone()),
            ..Default::default()
        },
        script(0, &[ok()], 99, &[]),
    );
    for _ in 0..3 {
        let kind = next_auth(&mut client).await;
        assert_eq!(kind, AuthKind::Rejected(TAILNET_LOCK_REFUSAL.into()));
    }
    let sent = drain_requests(&mut client);
    assert!(sent.is_empty(), "{sent:?}");
    locked.store(false, Ordering::SeqCst);
    while next_auth(&mut client).await != AuthKind::Succeeded {}
}

/// An auth key that is signed for Tailnet Lock signs the new node key (`direct.go:752-759`). So the
/// lock holds nothing back, and a signature demand is answered with a new key too.
#[tokio::test(start_paused = true)]
async fn a_signed_auth_key_replaces_a_key_under_tailnet_lock() {
    let auth_key = crate::tokio::register::GO_WRAPPED_AUTH_KEY;
    assert!(signs_new_node_key(Some(auth_key)));
    for plain in [
        None,
        Some("tskey-auth-k"),
        Some("tskey-auth-k--TLnot-a-credential"),
    ] {
        assert!(!signs_new_node_key(plain), "{plain:?}");
    }
    for answer in [expired(), demand()] {
        let keys = ts_keys::NodeState::generate();
        let key = keys.node_keys.public.to_string();
        let mut client = start_with(
            Setup {
                keys,
                unregistered: true,
                auth_key: Some(auth_key),
                locked: Some(Arc::new(true.into())),
                ..Default::default()
            },
            script(0, &[answer, ok()], 99, &[]),
        );
        assert_eq!(next_reg(&mut client).await, reg(&key, None));
        let (second, _) = client.next_request("/machine/register", |_| true).await;
        assert_eq!(second["OldNodeKey"], key.as_str());
        assert_ne!(second["NodeKey"], key.as_str());
        assert!(second["NodeKeySignature"].is_string(), "{second}");
        assert_eq!(next_auth(&mut client).await, AuthKind::Succeeded);
    }
}

/// A login URL is of no use once control has refused the key it was for. After an expired key the next
/// request asks anew with a new key C, and after a signature demand with the same key.
#[tokio::test(start_paused = true)]
async fn a_key_refused_during_a_followup_drops_the_login_url() {
    const URL: &str = "https://login.example/a";
    for (refusal, new_key) in [(expired(), true), (demand(), false)] {
        let answers = [at_url(false), refusal.clone(), refusal];
        let (mut client, key) = unregistered(script(0, &answers, 3, &[]));
        assert_eq!(
            next_auth(&mut client).await,
            AuthKind::Url(URL.parse().unwrap())
        );
        let kind = next_auth(&mut client).await;
        if new_key {
            assert!(is_expired_failure(&kind), "{kind:?}");
        } else {
            assert_eq!(kind, AuthKind::Rejected(TAILNET_LOCK_DEMAND.into()));
        }
        let mut seen = Vec::new();
        for _ in 0..4 {
            let (json, _) = client.next_request("/machine/register", |_| true).await;
            let followup = json["Followup"].as_str().unwrap_or_default().to_owned();
            seen.push((as_reg(&json), followup));
        }
        let old = || reg(&key, None);
        assert_eq!(seen[0], (old(), String::new()));
        assert_eq!(seen[1], (old(), URL.to_owned()));
        let next = if new_key {
            assert_ne!(seen[2].0.key, key);
            reg(&seen[2].0.key, Some(&key))
        } else {
            old()
        };
        for later in &seen[2..] {
            assert_eq!(later.0, next);
            assert_eq!(later.1, "");
        }
    }
}

/// Control can quote the login URL of a pending follow-up in a refusal or a rate limit, whole or
/// as its path. Whoever has it can approve the node, so neither the caller nor the log gets it.
#[tokio::test(start_paused = true)]
#[tracing_test::traced_test]
async fn a_login_url_that_control_quotes_is_removed() {
    let quoted = |url| {
        reply(
            false,
            url,
            false,
            None,
            "https://login.example/a/visit-me or /a/visit-me",
        )
    };
    let answers = script(
        0,
        &[
            quoted("https://login.example/a/visit-me"),
            reply(false, "https://login.example/a/visit-me", false, None, ""),
            quoted(""),
        ],
        99,
        &[],
    );
    let mut client = start_with(
        Setup {
            unregistered: true,
            ..Default::default()
        },
        move |attempt| FakeControl {
            reject: Some(Arc::new(move |path, _| {
                (path == "/machine/register" && attempt == 2).then_some(Rejection {
                    status: 429,
                    retry_after: Some("1"),
                    body: "wait for https://login.example/a/visit-me",
                })
            })),
            ..answers(attempt)
        },
    );
    let removed = AuthKind::Rejected("<redacted> or <redacted>".into());
    assert_eq!(next_auth(&mut client).await, removed);
    assert!(matches!(next_auth(&mut client).await, AuthKind::Url(_)));
    let limited = next_auth(&mut client).await;
    let AuthKind::Failed(failure) = &limited else {
        panic!("{limited:?}");
    };
    let Error::RateLimited(rle) = &*failure.error else {
        panic!("{failure:?}");
    };
    assert_eq!(rle.msg, "wait for <redacted>");
    assert_eq!(next_auth(&mut client).await, removed);
    assert!(logs_contain("rate-limited"));
    assert!(!logs_contain("visit-me"));
    assert!(!logs_contain("wait for"), "control's text was logged");
}

/// Go retries a refused key with a growing backoff (`auto.go:356-375`), whose maximum is 30 s
/// (`auto.go:317`), and so does the first registration: every refusal is reported, and the waits
/// grow to that maximum, each with Go's jitter of half to one and a half. The first wait is that of
/// one failure (`util/backoff/backoff.go:82-91`).
#[tokio::test(start_paused = true)]
async fn a_refused_first_registration_backs_off_to_the_maximum() {
    const TRIES: usize = 80;
    let refusal = reply(false, "", false, None, "invalid key");
    let (mut client, key) = unregistered(script(0, &vec![refusal; TRIES], TRIES, &[]));
    let mut at = Vec::new();
    for _ in 0..TRIES {
        assert_eq!(
            next_auth(&mut client).await,
            AuthKind::Rejected("invalid key".into())
        );
        let (json, when) = client.next_request("/machine/register", |_| true).await;
        assert_eq!(as_reg(&json), reg(&key, None));
        at.push(when);
    }
    let max = Duration::from_secs(30);
    for (n, pair) in at.windows(2).enumerate() {
        let wait = pair[1] - pair[0];
        let failures = n as u64 + 1;
        let base = Duration::from_millis(10 * failures * failures).min(max);
        assert!(
            wait >= base / 2 && wait <= base * 3 / 2 + Duration::from_millis(1),
            "wait {n}: {wait:?}"
        );
    }
    assert!(
        10 * (TRIES as u64 - 1).pow(2) > 30_000,
        "reaches the maximum"
    );
}

/// Control can quote the auth key in a refusal or a rate limit. The message goes to the log and to
/// the caller, so the key is taken out, a wrapped one whole and in parts.
#[tokio::test(start_paused = true)]
async fn an_auth_key_that_control_quotes_is_removed() {
    const KEY: &str = "tskey-auth-secret";
    let refusal = reply(
        false,
        "",
        false,
        None,
        "invalid key: tskey-auth-secret expired",
    );
    let answers = script(0, &[refusal], 99, &[]);
    let limits = Arc::new(AtomicUsize::new(0));
    let mut client = start_with(
        Setup {
            unregistered: true,
            auth_key: Some(KEY),
            ..Default::default()
        },
        move |attempt| {
            let limits = limits.clone();
            FakeControl {
                reject: Some(Arc::new(move |path, _| {
                    (path == "/machine/register" && limits.fetch_add(1, Ordering::SeqCst) == 0)
                        .then_some(Rejection {
                            status: 429,
                            retry_after: Some("1"),
                            body: "slow down tskey-auth-secret",
                        })
                })),
                ..answers(attempt)
            }
        },
    );
    let limited = next_auth(&mut client).await;
    let AuthKind::Failed(failure) = &limited else {
        panic!("{limited:?}");
    };
    let Error::RateLimited(rle) = &*failure.error else {
        panic!("{failure:?}");
    };
    assert_eq!(rle.msg, "slow down <redacted>");
    assert_eq!(
        next_auth(&mut client).await,
        AuthKind::Rejected("invalid key: <redacted> expired".into())
    );
    let (json, _) = client.next_request("/machine/register", |_| true).await;
    assert_eq!(json["Auth"]["AuthKey"], KEY, "the key itself is sent");
}

#[tokio::test(start_paused = true)]
async fn initial_auto_exit_node_placeholder_is_not_reported() {
    let mut setup = Setup::default();
    setup.config.exit_node = Some(crate::ExitNodeSelector::StableId(crate::StableNodeId(
        "auto:any".into(),
    )));
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());
    let (first, _) = client.next_update().await;
    assert_eq!(first["Hostinfo"].get("ExitNodeID"), None);
}

#[tokio::test(start_paused = true)]
async fn pending_auto_exit_node_does_not_overwrite_real_id() {
    let mut setup = Setup::default();
    setup.config.exit_node = Some(crate::ExitNodeSelector::StableId(crate::StableNodeId(
        "n-real".into(),
    )));
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());
    assert_eq!(
        client.next_update().await.0["Hostinfo"]["ExitNodeID"],
        "n-real"
    );
    client
        .handle
        .set_exit_node_id(Some(crate::StableNodeId("auto:any".into())));
    client.handle.set_hostname("other".into());
    let (changed, _) = client.next_update().await;
    assert_eq!(changed["Hostinfo"]["ExitNodeID"], "n-real");
    client.handle.set_exit_node_id(None);
    assert_eq!(
        client.next_update().await.0["Hostinfo"].get("ExitNodeID"),
        None
    );
}

#[tokio::test]
async fn auto_exit_node_placeholder_is_absent_at_registration_and_logout() {
    let config = crate::Config {
        exit_node: Some(crate::ExitNodeSelector::StableId(crate::StableNodeId(
            "auto:any".into(),
        ))),
        ..Default::default()
    };
    let keys = ts_keys::NodeState::generate();
    let (conn, mut received) = crate::tokio::fake_control::connect().await;
    let carried = CarriedNodeState::default();
    register_login(
        &config,
        &carried,
        &config.server_url,
        None,
        None,
        &keys,
        &conn,
    )
    .await
    .unwrap();
    crate::tokio::logout::logout_with(&config, &carried, &config.server_url, &keys, &conn)
        .await
        .unwrap();
    let ids = [0, 1].map(|_| {
        received.try_recv().unwrap().1["Hostinfo"]
            .get("ExitNodeID")
            .cloned()
    });
    assert_eq!(ids, [None, None]);
}

#[tokio::test(start_paused = true)]
async fn plaintext_store_reports_explicit_false() {
    let mut setup = Setup::default();
    setup.config.program.state_encrypted = Some(false);
    let mut client = start_with(setup, |_| FakeControl::with_keep_alives());
    let (first, _) = client.next_update().await;
    assert_eq!(first["Hostinfo"]["StateEncrypted"], false);
}

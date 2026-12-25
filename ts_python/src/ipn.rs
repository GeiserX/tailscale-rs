//! IPN bus and client-version watchers for the Python bindings, plus typed-ping helpers.
//!
//! Both [`IpnBusWatcher::next`] and [`ClientVersionWatcher::next`] return an [`Awaitable`] so that
//! cancelling an awaited coroutine never drops a notification or client-version update that already
//! arrived.

use std::{
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
};

use pyo3::{
    IntoPyObjectExt as _,
    prelude::*,
    types::{PyDict, PyList},
};
use tokio::sync::watch;

use crate::{
    awaitable::{Awaitable, Source},
    py_value_err,
    status::{ClientVersion, PeerState, StatusNode},
};

/// `watch_ipn_bus`: front-load the current device state (and login URL if waiting for one).
pub const NOTIFY_INITIAL_STATE: u64 = 1 << 1;
/// `watch_ipn_bus`: front-load the full peer list.
pub const NOTIFY_INITIAL_NETMAP: u64 = 1 << 3;
/// `watch_ipn_bus`: deliver peer additions/updates/removals as deltas instead of full netmaps.
pub const NOTIFY_PEER_CHANGES: u64 = 1 << 12;
/// `watch_ipn_bus`: deliver narrow per-field peer patches (implies `NOTIFY_PEER_CHANGES`).
pub const NOTIFY_PEER_PATCHES: u64 = 1 << 15;
/// `watch_ipn_bus`: deliver WireGuard session states of peers in `peer_state`.
pub const NOTIFY_PEER_WIREGUARD_STATE: u64 = 1 << 18;

pub(crate) fn watch_opts(mask: u64) -> ts::NotifyWatchOpt {
    [
        (NOTIFY_INITIAL_STATE, ts::NotifyWatchOpt::INITIAL_STATE),
        (NOTIFY_INITIAL_NETMAP, ts::NotifyWatchOpt::INITIAL_NETMAP),
        (NOTIFY_PEER_CHANGES, ts::NotifyWatchOpt::PEER_CHANGES),
        (NOTIFY_PEER_PATCHES, ts::NotifyWatchOpt::PEER_PATCHES),
        (
            NOTIFY_PEER_WIREGUARD_STATE,
            ts::NotifyWatchOpt::PEER_WIREGUARD_STATE,
        ),
    ]
    .into_iter()
    .filter(|(bit, _)| mask & bit != 0)
    .fold(ts::NotifyWatchOpt::empty(), |all, (_, opt)| all | opt)
}

pub(crate) fn parse_ping_type(s: &str) -> PyResult<ts::PingType> {
    if s.eq_ignore_ascii_case("disco") {
        Ok(ts::PingType::Disco)
    } else if s.eq_ignore_ascii_case("tsmp") {
        Ok(ts::PingType::Tsmp)
    } else if s.eq_ignore_ascii_case("icmp") {
        Ok(ts::PingType::Icmp)
    } else if s.eq_ignore_ascii_case("peerapi") {
        Ok(ts::PingType::PeerApi)
    } else {
        Err(py_value_err(format!(
            "unknown ping type {s:?}; expected \"disco\", \"TSMP\", \"ICMP\", or \"peerapi\""
        )))
    }
}

fn state_name(state: &ts::DeviceState) -> &'static str {
    match state {
        ts::DeviceState::Connecting => "Connecting",
        ts::DeviceState::Running => "Running",
        ts::DeviceState::NeedsLogin(_) => "NeedsLogin",
        ts::DeviceState::NeedsMachineAuth => "NeedsMachineAuth",
        ts::DeviceState::Reauthenticating => "Reauthenticating",
        ts::DeviceState::Expired => "Expired",
        ts::DeviceState::NodeRemoved => "NodeRemoved",
        ts::DeviceState::Failed(_) => "Failed",
        _ => "Unknown",
    }
}

fn notify_to_py(py: Python<'_>, notify: &ts::Notify) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    if let Some(state) = &notify.state {
        dict.set_item("state", state_name(state))?;
        if let ts::DeviceState::Failed(err) = state {
            dict.set_item("error", err.to_string())?;
        }
    }
    if let Some(url) = &notify.browse_to_url {
        dict.set_item("browse_to_url", url.as_str())?;
    }
    if let Some(peers) = &notify.net_map {
        let items: Vec<StatusNode> = peers.iter().map(StatusNode::from).collect();
        dict.set_item("peers", items)?;
    }
    if let Some(peers) = &notify.peers_changed {
        let items: Vec<StatusNode> = peers.iter().map(StatusNode::from).collect();
        dict.set_item("peers_changed", items)?;
    }
    if let Some(removed) = &notify.peers_removed {
        let ids: Vec<&str> = removed.iter().map(|id| id.0.as_str()).collect();
        dict.set_item("peers_removed", ids)?;
    }
    if let Some(patches) = &notify.peer_changed_patch {
        let list = PyList::empty(py);
        for patch in patches {
            let entry = PyDict::new(py);
            entry.set_item("stable_id", patch.stable_id.0.as_str())?;
            if let Some(online) = patch.online {
                entry.set_item("online", online)?;
            }
            if let Some(last_seen) = patch.last_seen {
                entry.set_item("last_seen", last_seen.map(|at| at.timestamp()))?;
            }
            list.append(entry)?;
        }
        dict.set_item("peers_patched", list)?;
    }
    if let Some(peer_state) = &notify.peer_state {
        let states = PyDict::new(py);
        for (id, st) in peer_state {
            states.set_item(id.0.as_str(), PeerState::from(st))?;
        }
        dict.set_item("peer_state", states)?;
    }
    if let Some(me) = &notify.self_change {
        dict.set_item("self", StatusNode::from(&ts::StatusNode::from_node(me)))?;
    }
    Ok(dict.into_any().unbind())
}

/// Where an [`EventQueue`] gets its events.
trait Events: Send + 'static {
    type Event: Send + 'static;

    /// Wait for the next event. Dropped at any point, it must lose none.
    fn recv(&mut self) -> impl Future<Output = Result<Self::Event, ts::WatchError>> + Send;

    fn to_py(py: Python<'_>, event: &Self::Event) -> PyResult<Py<PyAny>>;
}

impl Events for ts::IpnBusWatcher {
    type Event = ts::Notify;

    fn recv(&mut self) -> impl Future<Output = Result<ts::Notify, ts::WatchError>> + Send {
        ts::IpnBusWatcher::recv(self)
    }

    fn to_py(py: Python<'_>, notify: &ts::Notify) -> PyResult<Py<PyAny>> {
        notify_to_py(py, notify)
    }
}

impl Events for watch::Receiver<Option<ts::ClientVersion>> {
    type Event = ts::ClientVersion;

    async fn recv(&mut self) -> Result<ts::ClientVersion, ts::WatchError> {
        loop {
            self.changed().await.map_err(|_| ts::WatchError::Closed)?;
            if let Some(version) = self.borrow_and_update().clone() {
                return Ok(version);
            }
        }
    }

    fn to_py(py: Python<'_>, version: &ts::ClientVersion) -> PyResult<Py<PyAny>> {
        ClientVersion::from(version).into_py_any(py)
    }
}

/// The events of a watcher for its `next()`. An event stays in `next` until a call takes it, so a
/// cancelled call loses none.
struct EventQueue<E: Events> {
    events: tokio::sync::Mutex<Option<E>>,
    next: Mutex<Option<Result<E::Event, ts::WatchError>>>,
    closed: watch::Sender<bool>,
}

impl<E: Events> EventQueue<E> {
    fn new(events: E) -> Self {
        Self {
            events: tokio::sync::Mutex::new(Some(events)),
            next: Mutex::new(None),
            closed: watch::Sender::new(false),
        }
    }

    fn next_slot(&self) -> MutexGuard<'_, Option<Result<E::Event, ts::WatchError>>> {
        self.next.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn wait(&self) {
        let mut closed = self.closed.subscribe();
        let receive = async {
            let mut events = self.events.lock().await;
            // Another call that waited too may have put one there.
            if self.next_slot().is_some() {
                return;
            }
            let outcome = match events.as_mut() {
                Some(events) => events.recv().await,
                None => Err(ts::WatchError::Closed),
            };
            // No await from here on: a received event always lands in `next`.
            *self.next_slot() = Some(outcome);
        };
        tokio::select! {
            biased;
            _ = closed.wait_for(|c| *c) => {}
            _ = receive => {}
        }
        if *self.closed.borrow() {
            *self.events.lock().await = None;
        }
    }

    fn close(&self) {
        self.closed.send_replace(true);
        *self.next_slot() = None;
        self.drop_events();
    }

    /// Drop the source of a closed queue. A wait that holds the lock does it itself.
    fn drop_events(&self) {
        if let Ok(mut events) = self.events.try_lock() {
            *events = None;
        }
    }
}

impl<E: Events> Source for EventQueue<E> {
    fn take(&self, py: Python<'_>) -> Option<PyResult<Py<PyAny>>> {
        if *self.closed.borrow() {
            // A wait that was cancelled after the close left it.
            self.drop_events();
            return Some(Ok(py.None()));
        }
        let outcome = self.next_slot().take()?;
        if outcome.is_err() {
            self.closed.send_replace(true);
        }
        Some(match outcome {
            Ok(event) => E::to_py(py, &event),
            Err(ts::WatchError::Closed) => Ok(py.None()),
            Err(ts::WatchError::Lagged) => Err(py_value_err("IPN bus watcher lagged behind")),
            Err(e) => Err(py_value_err(e)),
        })
    }

    fn ready(self: Arc<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move { self.wait().await })
    }
}

/// A subscription to a device's IPN bus notifications, created with `Device.watch_ipn_bus`.
///
/// Await `next()` to receive each notification as a dict containing only the fields that changed.
/// Cancelling `await watcher.next()` never drops a notification: the next call returns it.
///
/// A watcher does not keep its device running. When the last reference to the `Device` goes away,
/// `next()` returns `None`, as after `close()`.
#[pyclass(frozen, module = "tailscale")]
pub struct IpnBusWatcher {
    queue: Arc<EventQueue<ts::IpnBusWatcher>>,
}

impl IpnBusWatcher {
    pub(crate) fn new(watcher: ts::IpnBusWatcher) -> Self {
        Self {
            queue: Arc::new(EventQueue::new(watcher)),
        }
    }
}

#[pymethods]
impl IpnBusWatcher {
    /// Wait for the next notification, returning a dict or `None` once closed.
    ///
    /// Raises `ValueError` if the watcher lagged behind and notifications were lost: make a new one
    /// with the `NOTIFY_INITIAL_*` bits. Cancelling the awaited coroutine never loses a
    /// notification.
    ///
    /// The dict has only the keys that changed:
    ///
    /// - `state`: `"Connecting"`, `"Running"`, `"NeedsLogin"`, `"NeedsMachineAuth"`,
    ///   `"Reauthenticating"`, `"Expired"`, `"NodeRemoved"` or `"Failed"`. `"Failed"` comes with
    ///   `error`.
    /// - `browse_to_url`: a page the user has to open.
    /// - `peers`: every peer. With `NOTIFY_PEER_CHANGES`, `peers_changed` (peers) and
    ///   `peers_removed` (stable ids) instead. With `NOTIFY_PEER_PATCHES`, also `peers_patched`:
    ///   dicts with a `stable_id` and the new `online` or `last_seen`.
    /// - `peer_state`: with `NOTIFY_PEER_WIREGUARD_STATE`, a dict from the `stable_id` of a peer to
    ///   `{"state": "none" | "handshake" | "established" | "expired", "at_ms": <Unix ms>,
    ///   "protocol": <str> | None}`. The protocol of an established session is `"wg-v1"`, or
    ///   `"wg-v1-ts-pqh-v1"` if its handshake was a hybrid post-quantum one; else it is `None`.
    /// - `self`: this node, when it changed.
    ///
    /// A node is a dict as in `netmap()`. It has no traffic counters: read them with `status()`.
    pub fn next(&self) -> Awaitable {
        Awaitable::new(self.queue.clone())
    }

    /// Close this watcher. Waiting `next()` calls return `None`. Idempotent.
    pub fn close(&self) {
        self.queue.close();
    }
}

/// A subscription to the Tailscale client version offered by control, created with
/// `Device.watch_client_version`.
///
/// Use `current()` for the latest version immediately (non-blocking), or await `next()` for an
/// update from control. `next()` never gives the version that was there when the watcher was made,
/// so make the watcher first and then read `current()`. Cancelling `await watcher.next()` never
/// drops an update.
///
/// A watcher does not keep its device running. When the last reference to the `Device` goes away,
/// `next()` returns `None`, as after `close()`.
#[pyclass(frozen, module = "tailscale")]
pub struct ClientVersionWatcher {
    snapshot: watch::Receiver<Option<ts::ClientVersion>>,
    queue: Arc<EventQueue<watch::Receiver<Option<ts::ClientVersion>>>>,
}

impl ClientVersionWatcher {
    pub(crate) fn new(rx: watch::Receiver<Option<ts::ClientVersion>>) -> Self {
        let snapshot = rx.clone();
        Self {
            snapshot,
            queue: Arc::new(EventQueue::new(rx)),
        }
    }
}

#[pymethods]
impl ClientVersionWatcher {
    /// The latest client version control has sent so far, or `None` if none has arrived yet.
    pub fn current(&self) -> Option<ClientVersion> {
        self.snapshot.borrow().as_ref().map(ClientVersion::from)
    }

    /// Wait for the next client version update from control, returning a dict or `None` once
    /// closed. When several arrive between two calls, the next call gives the last one. Cancelling
    /// the awaited coroutine never loses it.
    pub fn next(&self) -> Awaitable {
        Awaitable::new(self.queue.clone())
    }

    /// Close this watcher. Waiting `next()` calls return `None`. Idempotent.
    pub fn close(&self) {
        self.queue.close();
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Waker};

    use tokio::sync::mpsc;

    use super::*;
    use crate::status::tests::{assert_py_eq, node};

    #[test]
    fn watch_opts_matches_go_bit_positions() {
        assert_eq!(watch_opts(0), ts::NotifyWatchOpt::empty());
        let all = ts::NotifyWatchOpt::INITIAL_STATE
            | ts::NotifyWatchOpt::INITIAL_NETMAP
            | ts::NotifyWatchOpt::PEER_CHANGES
            | ts::NotifyWatchOpt::PEER_PATCHES
            | ts::NotifyWatchOpt::PEER_WIREGUARD_STATE;
        assert_eq!(watch_opts(0x4900a), all);
        assert_eq!(watch_opts(u64::MAX), all);
    }

    #[test]
    fn parse_ping_type_accepts_go_names_and_rejects_unknown() {
        assert_eq!(parse_ping_type("disco").unwrap(), ts::PingType::Disco);
        assert_eq!(parse_ping_type("TSMP").unwrap(), ts::PingType::Tsmp);
        assert_eq!(parse_ping_type("tsmp").unwrap(), ts::PingType::Tsmp);
        assert_eq!(parse_ping_type("ICMP").unwrap(), ts::PingType::Icmp);
        assert_eq!(parse_ping_type("icmp").unwrap(), ts::PingType::Icmp);
        assert_eq!(parse_ping_type("peerapi").unwrap(), ts::PingType::PeerApi);
        assert!(parse_ping_type("unknown").is_err());
        assert!(parse_ping_type("").is_err());
    }

    /// A notification with every field but the state, as the Python dict.
    #[test]
    fn a_notification_is_a_dict_of_what_changed() {
        let mut notify = ts::Notify::default();
        notify.browse_to_url = Some("https://login.example.com/a/1".parse().unwrap());
        notify.net_map = Some(vec![node()]);
        notify.peers_changed = Some(vec![node()]);
        notify.peers_removed = Some(vec![ts::StableNodeId("gone".into())]);
        let at = "2026-02-03T04:05:06.780Z".parse().unwrap();
        let state = ts::PeerState::new(ts::PeerWireGuardState::Established, at)
            .with_protocol(ts::SessionProtocol::WireGuardV1PqHybridV1);
        notify.peer_state = Some([(ts::StableNodeId("n1".into()), state)].into());

        Python::initialize();
        Python::attach(|py| {
            let empty = notify_to_py(py, &ts::Notify::default()).unwrap();
            assert_py_eq(empty.bind(py), c"{}");
            // A node has no traffic counters here, although this one was given some.
            assert_py_eq(
                notify_to_py(py, &notify).unwrap().bind(py),
                c"(lambda node: {
                    'browse_to_url': 'https://login.example.com/a/1',
                    'peers': [node], 'peers_changed': [node], 'peers_removed': ['gone'],
                    'peer_state': {'n1': {'state': 'established', 'at_ms': 1770091506780,
                                          'protocol': 'wg-v1-ts-pqh-v1'}},
                })({'stable_id': 'n1', 'display_name': 'peer.tail1.ts.net',
                    'ipv4': '100.64.0.2', 'ipv6': 'fd7a:115c:a1e0::2', 'online': True,
                    'last_seen': 1770091506, 'allowed_routes': ['10.0.0.0/24'],
                    'is_exit_node': False})",
            );
            let mut failed = ts::Notify::default();
            failed.state = Some(ts::DeviceState::Failed(
                ts::RegistrationError::AuthRejected("spent key".into()),
            ));
            assert_py_eq(
                notify_to_py(py, &failed).unwrap().bind(py),
                c"{'state': 'Failed',
                   'error': 'authentication rejected by control: spent key'}",
            );
        });
    }

    /// Events sent by the test. The sender going away is the end of the watch.
    impl Events for mpsc::UnboundedReceiver<Result<u32, ts::WatchError>> {
        type Event = u32;

        async fn recv(&mut self) -> Result<u32, ts::WatchError> {
            let event = mpsc::UnboundedReceiver::recv(self).await;
            event.unwrap_or(Err(ts::WatchError::Closed))
        }

        fn to_py(py: Python<'_>, event: &u32) -> PyResult<Py<PyAny>> {
            event.into_py_any(py)
        }
    }

    type Sender = mpsc::UnboundedSender<Result<u32, ts::WatchError>>;
    type Receiver = mpsc::UnboundedReceiver<Result<u32, ts::WatchError>>;

    fn queue() -> (Sender, Arc<EventQueue<Receiver>>) {
        Python::initialize();
        let (tx, rx) = mpsc::unbounded_channel();
        (tx, Arc::new(EventQueue::new(rx)))
    }

    /// What a `next()` that finds `source` ready gives: a number, `None`, or the error's text.
    fn take(source: &impl Source) -> Option<Result<Option<u32>, String>> {
        Python::attach(|py| {
            let taken = source.take(py)?;
            Some(
                taken
                    .map(|value| value.extract(py).unwrap())
                    .map_err(|e| e.to_string()),
            )
        })
    }

    #[tokio::test]
    async fn a_cancelled_wait_loses_no_event() {
        let (tx, queue) = queue();
        // Cancelled before an event came.
        let mut wait = Arc::clone(&queue).ready();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        drop(wait);
        assert_eq!(take(&*queue), None);

        // Cancelled after one came, before the call took it. The next wait must not replace it.
        tx.send(Ok(1)).unwrap();
        tx.send(Ok(2)).unwrap();
        Arc::clone(&queue).ready().await;
        Arc::clone(&queue).ready().await;
        assert_eq!(take(&*queue), Some(Ok(Some(1))));
        Arc::clone(&queue).ready().await;
        assert_eq!(take(&*queue), Some(Ok(Some(2))));
    }

    #[tokio::test]
    async fn lag_is_an_error_and_the_end_is_none() {
        let (tx, lagged) = queue();
        tx.send(Err(ts::WatchError::Lagged)).unwrap();
        Arc::clone(&lagged).ready().await;
        let error = Some(Err("ValueError: IPN bus watcher lagged behind".to_owned()));
        assert_eq!(take(&*lagged), error);
        assert_eq!(take(&*lagged), Some(Ok(None)), "the watch is over");

        let (tx, ended) = queue();
        drop(tx);
        Arc::clone(&ended).ready().await;
        assert_eq!(take(&*ended), Some(Ok(None)));
    }

    #[tokio::test]
    async fn close_ends_a_wait_and_the_subscription() {
        let (tx, queue) = queue();
        let mut wait = Arc::clone(&queue).ready();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        queue.close();
        wait.await;
        assert!(tx.is_closed(), "the wait dropped the source");
        assert_eq!(take(&*queue), Some(Ok(None)));

        // Cancelled before it saw the close.
        let (tx, queue) = self::queue();
        let mut wait = Arc::clone(&queue).ready();
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        queue.close();
        drop(wait);
        assert_eq!(take(&*queue), Some(Ok(None)));
        assert!(tx.is_closed(), "the next call dropped the source");

        let (tx, idle) = self::queue();
        idle.close();
        assert!(tx.is_closed(), "dropped at once when nothing waits");
        assert_eq!(take(&*idle), Some(Ok(None)));
    }

    /// Only the newest version is given, and not one that was there before the watch.
    #[tokio::test]
    async fn the_next_client_version_is_the_newest() {
        let version = |latest: &str| {
            let mut version = ts::ClientVersion::default();
            version.latest_version = latest.to_owned();
            Some(version)
        };
        let (tx, mut rx) = watch::channel(version("1.0.0"));
        assert!(
            std::pin::pin!(Events::recv(&mut rx))
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        tx.send_replace(version("2.0.0"));
        tx.send_replace(version("3.0.0"));
        let next = Events::recv(&mut rx).await.unwrap();
        assert_eq!(next.latest_version, "3.0.0");
        drop(tx);
        assert_eq!(Events::recv(&mut rx).await, Err(ts::WatchError::Closed));
    }
}

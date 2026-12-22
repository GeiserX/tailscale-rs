//! IPN bus and client-version subscriptions for the Elixir bindings, plus typed-ping helpers.
//!
//! A subscription keeps its device running until it is closed or collected. No call here waits: see
//! [`wait`](crate::wait).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use rustler::{Encoder, Env, NifResult, ResourceArc, Term};
use tailscale::WatchError;
use tokio::sync::watch;

use crate::{
    Device, atoms,
    status::{ClientVersion, PeerState, StatusNode},
    wait::{Events, Subscription, Wait, lock},
};

pub(crate) const NOTIFY_INITIAL_STATE: u64 = 1 << 1;
pub(crate) const NOTIFY_INITIAL_NETMAP: u64 = 1 << 3;
pub(crate) const NOTIFY_PEER_CHANGES: u64 = 1 << 12;
pub(crate) const NOTIFY_PEER_PATCHES: u64 = 1 << 15;
pub(crate) const NOTIFY_PEER_WIREGUARD_STATE: u64 = 1 << 18;

pub(crate) fn watch_opts(mask: u64) -> tailscale::NotifyWatchOpt {
    [
        (
            NOTIFY_INITIAL_STATE,
            tailscale::NotifyWatchOpt::INITIAL_STATE,
        ),
        (
            NOTIFY_INITIAL_NETMAP,
            tailscale::NotifyWatchOpt::INITIAL_NETMAP,
        ),
        (NOTIFY_PEER_CHANGES, tailscale::NotifyWatchOpt::PEER_CHANGES),
        (NOTIFY_PEER_PATCHES, tailscale::NotifyWatchOpt::PEER_PATCHES),
        (
            NOTIFY_PEER_WIREGUARD_STATE,
            tailscale::NotifyWatchOpt::PEER_WIREGUARD_STATE,
        ),
    ]
    .into_iter()
    .filter(|(bit, _)| mask & bit != 0)
    .fold(tailscale::NotifyWatchOpt::empty(), |all, (_, opt)| {
        all | opt
    })
}

pub(crate) fn parse_ping_type_str(s: &str) -> Option<tailscale::PingType> {
    if s.eq_ignore_ascii_case("disco") {
        Some(tailscale::PingType::Disco)
    } else if s.eq_ignore_ascii_case("tsmp") {
        Some(tailscale::PingType::Tsmp)
    } else if s.eq_ignore_ascii_case("icmp") {
        Some(tailscale::PingType::Icmp)
    } else if s.eq_ignore_ascii_case("peerapi") {
        Some(tailscale::PingType::PeerApi)
    } else {
        None
    }
}

/// A ping type as an atom or a string, in either case the name Go gives it.
pub(crate) fn parse_ping_type(term: Term<'_>) -> Option<tailscale::PingType> {
    let name = term.atom_to_string().or_else(|_| term.decode::<String>());
    name.ok().and_then(|name| parse_ping_type_str(&name))
}

fn state_name(state: &tailscale::DeviceState) -> &'static str {
    match state {
        tailscale::DeviceState::Connecting => "Connecting",
        tailscale::DeviceState::Running => "Running",
        tailscale::DeviceState::NeedsLogin(_) => "NeedsLogin",
        tailscale::DeviceState::NeedsMachineAuth => "NeedsMachineAuth",
        tailscale::DeviceState::Reauthenticating => "Reauthenticating",
        tailscale::DeviceState::Expired => "Expired",
        tailscale::DeviceState::NodeRemoved => "NodeRemoved",
        tailscale::DeviceState::Failed(_) => "Failed",
        _ => "Unknown",
    }
}

/// A changed peer in `peers_patched`: only what changed.
#[derive(Debug, PartialEq)]
struct Patch {
    stable_id: String,
    online: Option<Option<bool>>,
    last_seen: Option<Option<i64>>,
}

/// The value of one key of a notification.
#[derive(Debug, PartialEq)]
enum Value {
    Text(String),
    Node(StatusNode),
    Nodes(Vec<StatusNode>),
    Ids(Vec<String>),
    Patches(Vec<Patch>),
    PeerStates(HashMap<String, PeerState>),
}

/// The keys of a notification that changed, and their values.
fn notify_fields(notify: tailscale::Notify) -> Vec<(&'static str, Value)> {
    let nodes =
        |nodes: Vec<_>| Value::Nodes(nodes.into_iter().map(StatusNode::from_node).collect());
    let mut fields = vec![];
    if let Some(state) = notify.state {
        fields.push(("state", Value::Text(state_name(&state).to_owned())));
        if let tailscale::DeviceState::Failed(e) = state {
            fields.push(("error", Value::Text(e.to_string())));
        }
    }
    if let Some(url) = notify.browse_to_url {
        fields.push(("browse_to_url", Value::Text(url.into())));
    }
    if let Some(peers) = notify.net_map {
        fields.push(("peers", nodes(peers)));
    }
    if let Some(peers) = notify.peers_changed {
        fields.push(("peers_changed", nodes(peers)));
    }
    if let Some(ids) = notify.peers_removed {
        let ids = ids.into_iter().map(|id| id.0).collect();
        fields.push(("peers_removed", Value::Ids(ids)));
    }
    if let Some(patches) = notify.peer_changed_patch {
        let patches = patches.into_iter().map(|patch| Patch {
            stable_id: patch.stable_id.0,
            online: patch.online,
            last_seen: patch.last_seen.map(|seen| seen.map(|at| at.timestamp())),
        });
        fields.push(("peers_patched", Value::Patches(patches.collect())));
    }
    if let Some(states) = notify.peer_state {
        let states = states.into_iter().map(|(id, state)| (id.0, state.into()));
        fields.push(("peer_state", Value::PeerStates(states.collect())));
    }
    if let Some(me) = notify.self_change {
        let me = StatusNode::from_node(tailscale::StatusNode::from_node(&me));
        fields.push(("self", Value::Node(me)));
    }
    fields
}

/// A map with atom keys. `None` leaves a key out.
fn map<'a, const N: usize>(
    env: Env<'a>,
    fields: [(&'static str, Option<Term<'a>>); N],
) -> NifResult<Term<'a>> {
    map_of(
        env,
        fields.into_iter().filter_map(|(key, v)| Some((key, v?))),
    )
}

fn map_of<'a>(
    env: Env<'a>,
    fields: impl Iterator<Item = (&'static str, Term<'a>)>,
) -> NifResult<Term<'a>> {
    let mut map = Term::map_new(env);
    for (key, value) in fields {
        map = map.map_put(rustler::Atom::from_str(env, key)?, value)?;
    }
    Ok(map)
}

fn value_to_erl<'a>(env: Env<'a>, value: Value) -> NifResult<Term<'a>> {
    Ok(match value {
        Value::Text(text) => text.encode(env),
        Value::Node(node) => node.encode(env),
        Value::Nodes(nodes) => nodes.encode(env),
        Value::Ids(ids) => ids.encode(env),
        Value::PeerStates(states) => states.encode(env),
        Value::Patches(patches) => patches
            .into_iter()
            .map(|patch| {
                map(
                    env,
                    [
                        ("stable_id", Some(patch.stable_id.encode(env))),
                        ("online", patch.online.map(|online| online.encode(env))),
                        ("last_seen", patch.last_seen.map(|seen| seen.encode(env))),
                    ],
                )
            })
            .collect::<NifResult<Vec<_>>>()?
            .encode(env),
    })
}

fn notify_to_erl<'a>(env: Env<'a>, notify: tailscale::Notify) -> NifResult<Term<'a>> {
    let fields = notify_fields(notify)
        .into_iter()
        .map(|(key, value)| Ok((key, value_to_erl(env, value)?)))
        .collect::<NifResult<Vec<_>>>()?;
    map_of(env, fields.into_iter())
}

impl Events for tailscale::IpnBusWatcher {
    type Event = tailscale::Notify;

    fn recv(&mut self) -> impl Future<Output = Result<tailscale::Notify, WatchError>> + Send {
        tailscale::IpnBusWatcher::recv(self)
    }
}

type ClientVersions = watch::Receiver<Option<tailscale::ClientVersion>>;

impl Events for ClientVersions {
    type Event = tailscale::ClientVersion;

    async fn recv(&mut self) -> Result<tailscale::ClientVersion, WatchError> {
        loop {
            self.changed().await.map_err(|_| WatchError::Closed)?;
            if let Some(version) = self.borrow_and_update().clone() {
                return Ok(version);
            }
        }
    }
}

/// What `take` of a subscription gives, for `Tailscale.Wait`.
fn taken_to_erl<'a, T>(
    env: Env<'a>,
    taken: Option<Result<T, WatchError>>,
    to_erl: impl FnOnce(T) -> NifResult<Term<'a>>,
) -> NifResult<Term<'a>> {
    Ok(match taken {
        None => atoms::wait().encode(env),
        Some(Ok(event)) => (atoms::ok(), to_erl(event)?).encode(env),
        Some(Err(WatchError::Closed)) => atoms::closed().encode(env),
        Some(Err(WatchError::Lagged)) => {
            (atoms::error(), "IPN bus watcher lagged behind").encode(env)
        }
        Some(Err(e)) => (atoms::error(), e.to_string()).encode(env),
    })
}

/// An IPN bus subscription. Keeps its [`Device`] running until it is closed or collected.
pub(crate) struct IpnBusWatcherResource(
    Subscription<tailscale::IpnBusWatcher, ResourceArc<Device>>,
);

#[rustler::resource_impl]
impl rustler::Resource for IpnBusWatcherResource {}

/// A subscription to the IPN bus that waits for the device to answer.
pub(crate) struct IpnBusOpening {
    wait: Wait,
    opened: Arc<Mutex<Option<Result<tailscale::IpnBusWatcher, tailscale::Error>>>>,
    device: ResourceArc<Device>,
}

#[rustler::resource_impl]
impl rustler::Resource for IpnBusOpening {}

#[rustler::nif]
fn watch_ipn_bus_start<'a>(
    env: Env<'a>,
    dev: ResourceArc<Device>,
    mask: u64,
    reference: Term<'a>,
) -> Term<'a> {
    let opened = Arc::new(Mutex::new(None));
    let (slot, device) = (Arc::clone(&opened), dev.clone());
    let wait = Wait::start(env, reference, async move {
        let result = device.inner.watch_ipn_bus(watch_opts(mask)).await;
        *lock(&slot) = Some(result);
    });
    let opening = IpnBusOpening {
        wait,
        opened,
        device: dev,
    };
    ResourceArc::new(opening).encode(env)
}

/// End the wait of `watch_ipn_bus_start` and give its subscription, or `:timeout` when there is none.
#[rustler::nif]
fn watch_ipn_bus_finish<'a>(env: Env<'a>, opening: ResourceArc<IpnBusOpening>) -> Term<'a> {
    opening.wait.cancel();
    match lock(&opening.opened).take() {
        None => atoms::timeout().encode(env),
        Some(Ok(watcher)) => {
            let subscription = Subscription::new(watcher, opening.device.clone());
            let watcher = ResourceArc::new(IpnBusWatcherResource(subscription));
            (atoms::ok(), watcher).encode(env)
        }
        Some(Err(e)) => (atoms::error(), e.to_string()).encode(env),
    }
}

// On a CPU thread, since a notification can have every peer of a large tailnet.
#[rustler::nif(schedule = "DirtyCpu")]
fn ipn_bus_take<'a>(
    env: Env<'a>,
    watcher: ResourceArc<IpnBusWatcherResource>,
) -> NifResult<Term<'a>> {
    taken_to_erl(env, watcher.0.take(), |notify| notify_to_erl(env, notify))
}

#[rustler::nif]
fn ipn_bus_wait(
    env: Env<'_>,
    watcher: ResourceArc<IpnBusWatcherResource>,
    reference: Term<'_>,
) -> ResourceArc<Wait> {
    ResourceArc::new(Wait::start(env, reference, watcher.0.ready()))
}

#[rustler::nif]
fn ipn_bus_close(watcher: ResourceArc<IpnBusWatcherResource>) -> rustler::Atom {
    watcher.0.close();
    atoms::ok()
}

/// A client-version subscription. Keeps its [`Device`] running until it is closed or collected.
pub(crate) struct ClientVersionWatcherResource {
    snapshot: ClientVersions,
    subscription: Subscription<ClientVersions, ResourceArc<Device>>,
}

#[rustler::resource_impl]
impl rustler::Resource for ClientVersionWatcherResource {}

#[rustler::nif]
fn watch_client_version(env: Env<'_>, dev: ResourceArc<Device>) -> Term<'_> {
    let versions = dev.inner.watch_client_version();
    let resource = ResourceArc::new(ClientVersionWatcherResource {
        snapshot: versions.clone(),
        subscription: Subscription::new(versions, dev),
    });
    (atoms::ok(), resource).encode(env)
}

#[rustler::nif]
fn client_version_current(
    env: Env<'_>,
    watcher: ResourceArc<ClientVersionWatcherResource>,
) -> Term<'_> {
    let current = watcher.snapshot.borrow().clone();
    (atoms::ok(), current.map(ClientVersion::from)).encode(env)
}

#[rustler::nif]
fn client_version_take<'a>(
    env: Env<'a>,
    watcher: ResourceArc<ClientVersionWatcherResource>,
) -> NifResult<Term<'a>> {
    taken_to_erl(env, watcher.subscription.take(), |version| {
        Ok(ClientVersion::from(version).encode(env))
    })
}

#[rustler::nif]
fn client_version_wait(
    env: Env<'_>,
    watcher: ResourceArc<ClientVersionWatcherResource>,
    reference: Term<'_>,
) -> ResourceArc<Wait> {
    ResourceArc::new(Wait::start(env, reference, watcher.subscription.ready()))
}

#[rustler::nif]
fn client_version_close(watcher: ResourceArc<ClientVersionWatcherResource>) -> rustler::Atom {
    watcher.subscription.close();
    atoms::ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_opts_matches_go_bit_positions() {
        assert_eq!(watch_opts(0), tailscale::NotifyWatchOpt::empty());
        let all = tailscale::NotifyWatchOpt::INITIAL_STATE
            | tailscale::NotifyWatchOpt::INITIAL_NETMAP
            | tailscale::NotifyWatchOpt::PEER_CHANGES
            | tailscale::NotifyWatchOpt::PEER_PATCHES
            | tailscale::NotifyWatchOpt::PEER_WIREGUARD_STATE;
        assert_eq!(watch_opts(0x4900a), all);
        assert_eq!(watch_opts(u64::MAX), all);
    }

    #[test]
    fn parse_ping_type_str_accepts_go_names_and_rejects_unknown() {
        assert_eq!(
            parse_ping_type_str("disco"),
            Some(tailscale::PingType::Disco)
        );
        assert_eq!(parse_ping_type_str("TSMP"), Some(tailscale::PingType::Tsmp));
        assert_eq!(parse_ping_type_str("tsmp"), Some(tailscale::PingType::Tsmp));
        assert_eq!(parse_ping_type_str("ICMP"), Some(tailscale::PingType::Icmp));
        assert_eq!(parse_ping_type_str("icmp"), Some(tailscale::PingType::Icmp));
        assert_eq!(
            parse_ping_type_str("peerapi"),
            Some(tailscale::PingType::PeerApi)
        );
        assert_eq!(parse_ping_type_str("unknown"), None);
        assert_eq!(parse_ping_type_str(""), None);
    }

    #[test]
    fn a_notification_has_the_fields_that_changed() {
        use crate::status::tests::{engine_node, node};

        assert_eq!(notify_fields(tailscale::Notify::default()), []);

        let mut notify = tailscale::Notify::default();
        notify.state = Some(tailscale::DeviceState::Failed(
            tailscale::RegistrationError::AuthRejected("spent key".into()),
        ));
        notify.browse_to_url = Some("https://login.example.com/a/1".parse().unwrap());
        notify.net_map = Some(vec![engine_node()]);
        notify.peers_changed = Some(vec![engine_node()]);
        notify.peers_removed = Some(vec![tailscale::StableNodeId("gone".into())]);
        let at = "2026-02-03T04:05:06.780Z".parse().unwrap();
        let state = tailscale::PeerState::new(tailscale::PeerWireGuardState::Established, at);
        notify.peer_state = Some([(tailscale::StableNodeId("n1".into()), state)].into());

        let text = |text: &str| Value::Text(text.to_owned());
        let state = PeerState {
            state: "established".to_owned(),
            at_ms: 1_770_091_506_780,
        };
        // `node()` has no traffic counters, although `engine_node()` was given some.
        assert_eq!(
            notify_fields(notify),
            [
                ("state", text("Failed")),
                (
                    "error",
                    text("authentication rejected by control: spent key")
                ),
                ("browse_to_url", text("https://login.example.com/a/1")),
                ("peers", Value::Nodes(vec![node()])),
                ("peers_changed", Value::Nodes(vec![node()])),
                ("peers_removed", Value::Ids(vec!["gone".to_owned()])),
                (
                    "peer_state",
                    Value::PeerStates([("n1".to_owned(), state)].into())
                ),
            ]
        );
    }
}

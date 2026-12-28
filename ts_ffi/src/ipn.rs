//! Exit-node selection, logout, Serve config and the IPN bus for the C FFI.
//!
//! Every pointer argument here may be `NULL`, a handle included: the call then fails instead of
//! reading it. The one exception is the `exit_node` of [`ts_set_exit_node`], where `NULL` clears the
//! exit node.

use std::{
    ffi::{self, CString, c_char},
    time::Duration,
};

use serde_json::{Value, json};
use tailscale::{DeviceState, ExitNodeSelector, Notify, NotifyWatchOpt, StatusNode, WatchError};
use tokio::sync::Mutex;

use crate::{TOKIO_RUNTIME, device, ffi_guard, into_c_string, util};

/// Report a `NULL` argument and give up on the call.
macro_rules! non_null {
    ($arg:ident, $func:literal, $fail:expr) => {
        match $arg {
            Some(arg) => arg,
            None => {
                tracing::error!(concat!($func, ": ", stringify!($arg), " is null"));
                return $fail;
            }
        }
    };
}

/// Send internet-bound traffic through an exit node, or stop doing so (like `tailscale set
/// --exit-node`).
///
/// `exit_node` is the peer's tailnet IP or its MagicDNS name. `NULL` clears the exit node. While
/// the selected peer is missing or offers no exit route, internet-bound traffic is dropped: it never
/// falls back to this host's own connection. Only new flows use the changed exit node.
///
/// Returns 0 on success and a negative number on error, an empty `exit_node` included.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle. `exit_node` must be `NULL`, or NUL-terminated and valid
/// for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_set_exit_node(
    dev: Option<&device>,
    exit_node: *const c_char,
) -> ffi::c_int {
    ffi_guard(move || {
        let selector = if exit_node.is_null() {
            None
        } else {
            // SAFETY: non-null, and otherwise ensured by function precondition.
            match unsafe { util::str(exit_node) }.filter(|s| !s.is_empty()) {
                // `ExitNodeSelector::from_str` is infallible.
                Some(s) => s.parse().ok(),
                None => {
                    tracing::error!("set_exit_node: exit_node is empty or invalid utf-8");
                    return -1;
                }
            }
        };
        set_exit_node(dev, selector)
    })
}

/// Like [`ts_set_exit_node`], for a peer named by its stable id, as [`ts_suggest_exit_node`] gives
/// it.
///
/// Returns 0 on success and a negative number on error, a `NULL` or empty `stable_id` included.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle. `stable_id` must be `NULL`, or NUL-terminated and valid
/// for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_set_exit_node_id(
    dev: Option<&device>,
    stable_id: *const c_char,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        let Some(id) = (unsafe { util::str(stable_id) }).filter(|s| !s.is_empty()) else {
            tracing::error!("set_exit_node_id: stable_id is null, empty or invalid utf-8");
            return -1;
        };
        let id = tailscale::StableNodeId(id.to_owned());
        set_exit_node(dev, Some(ExitNodeSelector::StableId(id)))
    })
}

fn set_exit_node(dev: Option<&device>, selector: Option<ExitNodeSelector>) -> ffi::c_int {
    let dev = non_null!(dev, "set_exit_node", -1);
    match TOKIO_RUNTIME.block_on(dev.inner.set_exit_node(selector)) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(err = %e, "set_exit_node");
            -1
        }
    }
}

/// Suggest a good exit node for this device (like `tailscale exit-node suggest`).
///
/// Returns 0 and writes the peer's stable id to `*out_id` and its name to `*out_name`, each a
/// newly-allocated, NUL-terminated string to free with [`ts_string_free`](crate::ts_string_free).
/// Pass the id to [`ts_set_exit_node_id`] to use the peer. Returns 1 when no peer is suitable, and a
/// negative number on error, for example before the first network check has finished: try again
/// later. Both outputs are `NULL` unless the result is 0. They must be two different pointers.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle. `out_id` and `out_name` must each be `NULL` or a valid,
/// writable pointer to a `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_suggest_exit_node(
    dev: Option<&device>,
    out_id: *mut *mut c_char,
    out_name: *mut *mut c_char,
) -> ffi::c_int {
    // Compared before either becomes a `&mut`, since two of those to one slot are unsound.
    let same = !out_id.is_null() && out_id == out_name;
    // SAFETY: null or writable by precondition.
    let out_id = unsafe { out_string(out_id) };
    let out_name = if same {
        None
    } else {
        // SAFETY: null or writable by precondition, and not the slot `out_id` refers to.
        unsafe { out_string(out_name) }
    };
    ffi_guard(move || {
        if same {
            tracing::error!("suggest_exit_node: out_id and out_name are the same pointer");
            return -1;
        }
        let dev = non_null!(dev, "suggest_exit_node", -1);
        let out_id = non_null!(out_id, "suggest_exit_node", -1);
        let out_name = non_null!(out_name, "suggest_exit_node", -1);
        match TOKIO_RUNTIME.block_on(dev.inner.suggest_exit_node()) {
            Ok(Some(peer)) => write_both((out_id, peer.id.0), (out_name, peer.name)),
            Ok(None) => 1,
            Err(e) => {
                tracing::error!(err = %e, "suggest_exit_node");
                -1
            }
        }
    })
}

/// Write each string to its slot and return 0. When either has a NUL inside, write neither and
/// return -1.
fn write_both(a: (&mut *mut c_char, String), b: (&mut *mut c_char, String)) -> ffi::c_int {
    match (CString::new(a.1), CString::new(b.1)) {
        (Ok(a_string), Ok(b_string)) => {
            *a.0 = a_string.into_raw();
            *b.0 = b_string.into_raw();
            0
        }
        _ => {
            tracing::error!("suggest_exit_node: the peer's id or name contains a NUL");
            -1
        }
    }
}

/// Log this device out of its tailnet, by expiring its node key now (like `tailscale logout`).
///
/// Peers stop seeing the device. The handle stays valid, but is of no more use: free it with
/// [`ts_deinit`](crate::ts_deinit). The key file, if any, is left as it is, so a new device made from
/// it has to log in again.
///
/// Blocks while the device is still registering. Returns 0 on success, -2 when the device is logged
/// out but its saved network map could not be removed from disk, and another negative number on any
/// other error. After -2, call this again before [`ts_deinit`](crate::ts_deinit) to retry the
/// removal. After any other error it is not confirmed that the device is logged out.
#[unsafe(no_mangle)]
pub extern "C" fn ts_logout(dev: Option<&device>) -> ffi::c_int {
    ffi_guard(move || {
        let dev = non_null!(dev, "logout", -1);
        logout_code(TOKIO_RUNTIME.block_on(dev.inner.logout()))
    })
}

/// What [`ts_logout`] returns for `result`.
fn logout_code(result: Result<(), tailscale::LogoutError>) -> ffi::c_int {
    let Err(e) = result else {
        return 0;
    };
    tracing::error!(err = %e, "logout");
    match e {
        tailscale::LogoutError::CacheClearFailed => -2,
        _ => -1,
    }
}

/// Replace this device's whole Serve config and bind its ports on the tailnet (like
/// `LocalClient.SetServeConfig`).
///
/// `config_json` is Go's `ipn.ServeConfig` as JSON, for example
/// `{"TCP":{"8080":{"TCPForward":"127.0.0.1:3000"}}}`. `{}` stops everything served. A port that
/// terminates TLS needs a certificate for its name; when there is none, the call fails and never
/// serves plaintext or a self-signed certificate instead.
///
/// Returns 0 on success and a negative number on error. A refused config leaves the previous one in
/// place.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle. `config_json` must be `NULL`, or NUL-terminated and valid
/// for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_set_serve_config(
    dev: Option<&device>,
    config_json: *const c_char,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        let Some(json) = (unsafe { util::str(config_json) }) else {
            tracing::error!("set_serve_config: config_json is null or invalid utf-8");
            return -1;
        };
        let state = match serve_state(json) {
            Ok(state) => state,
            Err(e) => {
                tracing::error!(err = %e, "set_serve_config: not a serve config");
                return -1;
            }
        };
        let dev = non_null!(dev, "set_serve_config", -1);
        match TOKIO_RUNTIME.block_on(dev.inner.set_serve_config(state)) {
            // The receiver is for accepted streams, which no Go-shaped config hands back.
            Ok(_receiver) => 0,
            Err(e) => {
                tracing::error!(err = %e, "set_serve_config");
                -1
            }
        }
    })
}

/// Decode a serve config, which has to be an object, as in Go. Serde alone would also take `[]`, as
/// a struct with no fields set, and that would stop everything served.
fn serve_state(json: &str) -> Result<tailscale::ServeState, serde_json::Error> {
    let object: serde_json::Map<String, Value> = serde_json::from_str(json)?;
    serde_json::from_value(Value::Object(object))
}

/// [`ts_watch_ipn_bus`]: start with the device's state now, and the login URL if it waits for one.
pub const NOTIFY_INITIAL_STATE: u64 = 1 << 1;
/// [`ts_watch_ipn_bus`]: start with every peer.
pub const NOTIFY_INITIAL_NETMAP: u64 = 1 << 3;
/// [`ts_watch_ipn_bus`]: report the peers that changed instead of every peer.
pub const NOTIFY_PEER_CHANGES: u64 = 1 << 12;
/// [`ts_watch_ipn_bus`]: like [`NOTIFY_PEER_CHANGES`], and report a change of only the online state
/// or the last-seen time as a patch.
pub const NOTIFY_PEER_PATCHES: u64 = 1 << 15;
/// [`ts_watch_ipn_bus`]: report each peer's WireGuard session state (`peer_state`): every non-`none`
/// state in the first notification, then each transition in order.
pub const NOTIFY_PEER_WIREGUARD_STATE: u64 = 1 << 18;

/// A subscription to a device's notifications, made with [`ts_watch_ipn_bus`].
pub struct ipn_bus_watcher(Mutex<tailscale::IpnBusWatcher>);

/// Subscribe to what happens to this device: its state, the URL to log in at, and its peers (like
/// `LocalClient.WatchIPNBus`).
///
/// `mask` is a set of `TS_NOTIFY_*` bits, with Go's values; other bits are ignored. Read the
/// notifications with [`ts_ipn_bus_next`], and free the watcher with [`ts_ipn_bus_close`]. The
/// watcher may outlive the device; it then ends.
///
/// This also works while the device registers for the first time: a device that nobody has logged in
/// yet reports its login URL here.
///
/// Returns `NULL` on error.
#[unsafe(no_mangle)]
pub extern "C" fn ts_watch_ipn_bus(
    dev: Option<&device>,
    mask: u64,
) -> Option<Box<ipn_bus_watcher>> {
    ffi_guard(move || {
        let dev = non_null!(dev, "watch_ipn_bus", None);
        match TOKIO_RUNTIME.block_on(dev.inner.watch_ipn_bus(watch_opts(mask))) {
            Ok(watcher) => Some(Box::new(ipn_bus_watcher(Mutex::new(watcher)))),
            Err(e) => {
                tracing::error!(err = %e, "watch_ipn_bus");
                None
            }
        }
    })
}

fn watch_opts(mask: u64) -> NotifyWatchOpt {
    [
        (NOTIFY_INITIAL_STATE, NotifyWatchOpt::INITIAL_STATE),
        (NOTIFY_INITIAL_NETMAP, NotifyWatchOpt::INITIAL_NETMAP),
        (NOTIFY_PEER_CHANGES, NotifyWatchOpt::PEER_CHANGES),
        (NOTIFY_PEER_PATCHES, NotifyWatchOpt::PEER_PATCHES),
        (
            NOTIFY_PEER_WIREGUARD_STATE,
            NotifyWatchOpt::PEER_WIREGUARD_STATE,
        ),
    ]
    .into_iter()
    .filter(|(bit, _)| mask & bit != 0)
    .fold(NotifyWatchOpt::empty(), |all, (_, opt)| all | opt)
}

/// Wait for the next notification, for at most `timeout_ms` milliseconds, or without limit when it
/// is negative.
///
/// Returns 1 and writes a newly-allocated, NUL-terminated JSON object to `*out` (free it with
/// [`ts_string_free`](crate::ts_string_free)), or 0 when the time ran out. Returns -1 on error and
/// once the device has stopped. Returns -2 when the caller read too slowly and notifications were
/// lost: close this watcher and make a new one with the `INITIAL` bits. `*out` is `NULL` unless the
/// result is 1.
///
/// The object has only the fields that changed:
/// - `state`: `"Connecting"`, `"Running"`, `"NeedsLogin"`, `"NeedsMachineAuth"`,
///   `"Reauthenticating"`, `"Expired"`, `"NodeRemoved"` or `"Failed"`. `Failed` comes with `error`.
/// - `browse_to_url`: a page the user has to open.
/// - `peers`: every peer. With `TS_NOTIFY_PEER_CHANGES`, `peers_changed` (peers) and `peers_removed`
///   (stable ids) instead. With `TS_NOTIFY_PEER_PATCHES`, also `peers_patched`: objects with a
///   `stable_id` and the new `online` or `last_seen`.
/// - `peer_state`: with `TS_NOTIFY_PEER_WIREGUARD_STATE`, an object keyed by peer `stable_id`,
///   each entry `{"state": "none"|"handshake"|"established"|"expired", "at_ms": <Unix ms>,
///   "protocol": <string>|null}`. The protocol of an established session is `"wg-v1"`, or
///   `"wg-v1-ts-pqh-v1"` if its handshake was a hybrid post-quantum one; else it is `null`.
/// - `self`: this node, when it changed.
///
/// A node has `stable_id`, `display_name`, `ipv4`, `ipv6`, `online` (`null` for unknown),
/// `last_seen` (Unix seconds or `null`), `allowed_routes` and `is_exit_node`. More fields may be
/// added. The traffic counters of a peer are not part of a notification: read them with
/// [`ts_status_json`](crate::ts_status_json).
///
/// # Safety
///
/// `watcher` must be `NULL` or a live handle. `out` must be `NULL` or a valid, writable pointer to a
/// `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_ipn_bus_next(
    watcher: Option<&ipn_bus_watcher>,
    timeout_ms: ffi::c_int,
    out: *mut *mut c_char,
) -> ffi::c_int {
    // SAFETY: null or writable by precondition.
    let out = unsafe { out_string(out) };
    ffi_guard(move || {
        let watcher = non_null!(watcher, "ipn_bus_next", -1);
        let out = non_null!(out, "ipn_bus_next", -1);
        let next = async { watcher.0.lock().await.recv().await };
        let next = TOKIO_RUNTIME.block_on(async {
            match u64::try_from(timeout_ms) {
                Ok(ms) => tokio::time::timeout(Duration::from_millis(ms), next)
                    .await
                    .ok(),
                Err(_) => Some(next.await),
            }
        });
        write_next(next, out)
    })
}

/// The result of [`ts_ipn_bus_next`] for what the bus gave: `None` when the time ran out.
fn write_next(next: Option<Result<Notify, WatchError>>, out: &mut *mut c_char) -> ffi::c_int {
    match next {
        None => 0,
        Some(Ok(notify)) => {
            *out = into_c_string(notify_json(&notify).to_string());
            if out.is_null() { -1 } else { 1 }
        }
        Some(Err(WatchError::Lagged)) => -2,
        Some(Err(_)) => -1,
    }
}

/// End a subscription and free its handle. `NULL` is ignored.
///
/// Not while another thread is in [`ts_ipn_bus_next`] with the same handle.
#[unsafe(no_mangle)]
pub extern "C" fn ts_ipn_bus_close(watcher: Option<Box<ipn_bus_watcher>>) {
    ffi_guard(move || drop(watcher))
}

/// The slot `out` points at, set to `NULL` so that every way to fail leaves it `NULL`. `None` when
/// `out` is null.
///
/// # Safety
///
/// `out` must be null or valid for writes for as long as the result is used.
pub(crate) unsafe fn out_string<'a>(out: *mut *mut c_char) -> Option<&'a mut *mut c_char> {
    if out.is_null() {
        return None;
    }
    // Written before a reference is made, since the caller may not have initialized it.
    // SAFETY: non-null, and writable by precondition.
    unsafe { out.write(std::ptr::null_mut()) };
    // SAFETY: non-null and initialized above; validity is ensured by the precondition.
    unsafe { out.as_mut() }
}

fn notify_json(notify: &Notify) -> Value {
    let nodes = |nodes: &Vec<StatusNode>| nodes.iter().map(node_json).collect::<Value>();
    let mut object = serde_json::Map::new();
    let mut set = |key: &str, value: Option<Value>| {
        object.extend(value.map(|value| (key.to_owned(), value)));
    };
    set("state", notify.state.as_ref().map(|s| state_name(s).into()));
    if let Some(DeviceState::Failed(e)) = &notify.state {
        set("error", Some(e.to_string().into()));
    }
    let url = notify.browse_to_url.as_ref();
    set("browse_to_url", url.map(|url| url.as_str().into()));
    set("peers", notify.net_map.as_ref().map(nodes));
    set("peers_changed", notify.peers_changed.as_ref().map(nodes));
    let removed = notify.peers_removed.as_ref();
    set(
        "peers_removed",
        removed.map(|ids| ids.iter().map(|id| id.0.as_str()).collect()),
    );
    let patched = notify.peer_changed_patch.as_ref();
    set(
        "peers_patched",
        patched.map(|patches| {
            patches
                .iter()
                .map(|patch| {
                    let mut object = json!({"stable_id": patch.stable_id.0});
                    if let Some(online) = patch.online {
                        object["online"] = online.into();
                    }
                    if let Some(seen) = patch.last_seen {
                        object["last_seen"] = seen.map(|at| at.timestamp()).into();
                    }
                    object
                })
                .collect()
        }),
    );
    let peer_state = notify.peer_state.as_ref();
    set(
        "peer_state",
        peer_state.map(|states| {
            states
                .iter()
                .map(|(id, state)| {
                    let entry = json!({
                        "state": state.state.to_string(),
                        "at_ms": state.at.timestamp_millis(),
                        "protocol": state.protocol.map(tailscale::SessionProtocol::as_str),
                    });
                    (id.0.clone(), entry)
                })
                .collect::<serde_json::Map<String, Value>>()
                .into()
        }),
    );
    let me = notify.self_change.as_ref();
    set("self", me.map(|n| node_json(&StatusNode::from_node(n))));
    Value::Object(object)
}

/// A node as a notification has it. The bus does not fill in the traffic counters, so they are
/// left out instead of shown as zero.
pub(crate) fn node_json(node: &StatusNode) -> Value {
    json!({
        "stable_id": node.stable_id.0,
        "display_name": node.display_name,
        "ipv4": node.ipv4,
        "ipv6": node.ipv6,
        "online": node.online,
        "last_seen": node.last_seen.map(|at| at.timestamp()),
        "allowed_routes": node
            .allowed_routes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "is_exit_node": node.is_exit_node,
    })
}

fn state_name(state: &DeviceState) -> &'static str {
    match state {
        DeviceState::Connecting => "Connecting",
        DeviceState::Running => "Running",
        DeviceState::NeedsLogin(_) => "NeedsLogin",
        DeviceState::NeedsMachineAuth => "NeedsMachineAuth",
        DeviceState::Reauthenticating => "Reauthenticating",
        DeviceState::Expired => "Expired",
        DeviceState::NodeRemoved => "NodeRemoved",
        DeviceState::Failed(_) => "Failed",
        // `DeviceState` is non-exhaustive.
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use super::*;

    /// Take ownership of a string a call wrote.
    fn take(s: *mut c_char) -> Option<String> {
        if s.is_null() {
            return None;
        }
        // SAFETY: a non-null output came from `into_c_string` and is freed exactly once here.
        let owned = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_owned();
        // SAFETY: as above.
        unsafe { crate::ts_string_free(s) };
        Some(owned)
    }

    #[test]
    fn a_null_handle_is_an_error() {
        let name = c"exit".as_ptr();
        let (mut a, mut b) = (std::ptr::dangling_mut(), std::ptr::dangling_mut());
        // SAFETY: the handles are null, which every call allows; the strings are C literals and
        // the outputs are writable.
        unsafe {
            assert_eq!(ts_set_exit_node(None, name), -1);
            assert_eq!(ts_set_exit_node(None, std::ptr::null()), -1);
            assert_eq!(ts_set_exit_node_id(None, name), -1);
            assert_eq!(ts_set_serve_config(None, c"{}".as_ptr()), -1);
            assert_eq!(ts_suggest_exit_node(None, &mut a, &mut b), -1);
        }
        assert!(a.is_null() && b.is_null(), "a failure leaves no output");
        a = std::ptr::dangling_mut();
        // SAFETY: as above.
        assert_eq!(unsafe { ts_ipn_bus_next(None, 0, &mut a) }, -1);
        assert!(a.is_null());
        assert_eq!(ts_logout(None), -1);
        assert!(ts_watch_ipn_bus(None, 0).is_none());
        ts_ipn_bus_close(None);
    }

    /// Only -2 tells the caller that the device is logged out and a second call has work left.
    #[test]
    fn logout_tells_a_leftover_network_map_from_a_failure() {
        use tailscale::LogoutError;

        assert_eq!(logout_code(Ok(())), 0);
        assert_eq!(logout_code(Err(LogoutError::CacheClearFailed)), -2);
        assert_eq!(logout_code(Err(LogoutError::NetworkError)), -1);
    }

    /// The two outputs of [`ts_suggest_exit_node`] are written together or not at all.
    #[test]
    fn a_suggestion_writes_both_outputs_or_neither() {
        let (mut id, mut name) = (std::ptr::null_mut(), std::ptr::null_mut());
        for (bad_id, bad_name) in [("n\0", "exit"), ("n1", "ex\0it")] {
            let wrote = write_both((&mut id, bad_id.into()), (&mut name, bad_name.into()));
            assert_eq!(wrote, -1);
            assert!(id.is_null() && name.is_null());
        }
        assert_eq!(
            write_both((&mut id, "n1".into()), (&mut name, "exit".into())),
            0
        );
        assert_eq!(take(id).as_deref(), Some("n1"));
        assert_eq!(take(name).as_deref(), Some("exit"));
    }

    /// The calls against a real device whose control server never answers. `Device` needs an
    /// environment variable, and setting one here is unsound while other tests run, so the ignored
    /// test below runs in a child process that has it from the start.
    #[test]
    fn calls_on_a_device() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "ipn::tests::calls_on_a_device_child",
            ])
            .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
            .env("TS_DISABLE_PORTMAPPER", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{stderr}"
        );
    }

    #[test]
    #[ignore = "run by calls_on_a_device, in a process with the experiment opt-in"]
    fn calls_on_a_device_child() {
        // The calls block, so a hang has to end the process.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(60));
            eprintln!("the calls ran past 60 s");
            std::process::exit(1);
        });
        let control = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", control.local_addr().unwrap());
        let config = tailscale::Config {
            control_server_url: url.parse().unwrap(),
            ..Default::default()
        };
        let dev = TOKIO_RUNTIME
            .block_on(tailscale::Device::new(&config, None))
            .expect("the device starts offline");
        let dev = Box::new(device::new(dev, None));

        // The exit node: by IP, by name, by stable id, refused, then cleared.
        let exit_node = || dev.inner.exit_node();
        // SAFETY: the handle is live, and each string is null or a C literal.
        unsafe {
            // One slot for both outputs is refused. Asking the device would block, as it is offline.
            let mut slot = std::ptr::dangling_mut();
            let slot_ptr: *mut *mut c_char = &mut slot;
            assert_eq!(ts_suggest_exit_node(Some(&dev), slot_ptr, slot_ptr), -1);
            assert!(slot.is_null());

            assert_eq!(ts_set_exit_node(Some(&dev), c"100.64.0.9".as_ptr()), 0);
            let ip = "100.64.0.9".parse().unwrap();
            assert_eq!(exit_node(), Some(ExitNodeSelector::Ip(ip)));
            assert_eq!(ts_set_exit_node(Some(&dev), c"exit".as_ptr()), 0);
            let by_name = Some(ExitNodeSelector::Name("exit".into()));
            assert_eq!(exit_node(), by_name);
            for refused in [c"", c"\xff"] {
                assert_eq!(ts_set_exit_node(Some(&dev), refused.as_ptr()), -1);
                assert_eq!(ts_set_exit_node_id(Some(&dev), refused.as_ptr()), -1);
            }
            assert_eq!(ts_set_exit_node_id(Some(&dev), std::ptr::null()), -1);
            assert_eq!(exit_node(), by_name, "a refused call changes nothing");
            assert_eq!(ts_set_exit_node_id(Some(&dev), c"nabc".as_ptr()), 0);
            let id = tailscale::StableNodeId("nabc".into());
            assert_eq!(exit_node(), Some(ExitNodeSelector::StableId(id)));
            assert_eq!(ts_set_exit_node(Some(&dev), std::ptr::null()), 0);
            assert_eq!(exit_node(), None);
        }

        // A serve config that is not one is refused before the device is asked.
        for refused in [c"", c"[]", c"\xff"] {
            // SAFETY: the handle is live and the string is a C literal.
            let rc = unsafe { ts_set_serve_config(Some(&dev), refused.as_ptr()) };
            assert_eq!(rc, -1);
        }
        // SAFETY: the handle is live; null is allowed.
        let rc = unsafe { ts_set_serve_config(Some(&dev), std::ptr::null()) };
        assert_eq!(rc, -1);
        let mut out = std::ptr::dangling_mut();
        // SAFETY: the handle is live and `out` is writable; a null output is allowed.
        let rc = unsafe { ts_suggest_exit_node(Some(&dev), &mut out, std::ptr::null_mut()) };
        assert_eq!((rc, take(out)), (-1, None));

        crate::ts_deinit(dev);
    }

    #[test]
    fn a_serve_config_is_gos_json_object() {
        let state = serve_state(r#"{"TCP":{"8080":{"TCPForward":"127.0.0.1:3000"}}}"#).unwrap();
        let handler = &state.tcp[&8080];
        assert_eq!(handler.tcp_forward, "127.0.0.1:3000");
        assert_eq!(serve_state("{}").unwrap(), Default::default());
        for refused in ["", "[]", "null", "1", r#"{"TCP":1}"#] {
            assert!(serve_state(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn the_next_notification_maps_to_its_result() {
        let next = |next| {
            let mut out = std::ptr::null_mut();
            let rc = write_next(next, &mut out);
            (rc, take(out))
        };
        assert_eq!(next(None), (0, None));
        assert_eq!(next(Some(Err(WatchError::Closed))), (-1, None));
        assert_eq!(next(Some(Err(WatchError::Lagged))), (-2, None));
        let mut notify = Notify::default();
        notify.state = Some(DeviceState::Running);
        assert_eq!(
            next(Some(Ok(notify))),
            (1, Some(r#"{"state":"Running"}"#.to_owned()))
        );
    }

    #[test]
    fn the_mask_has_gos_bits() {
        assert_eq!(watch_opts(0), NotifyWatchOpt::empty());
        let all = NotifyWatchOpt::INITIAL_STATE
            | NotifyWatchOpt::INITIAL_NETMAP
            | NotifyWatchOpt::PEER_CHANGES
            | NotifyWatchOpt::PEER_PATCHES
            | NotifyWatchOpt::PEER_WIREGUARD_STATE;
        assert_eq!(
            watch_opts(0x4900a),
            all,
            "(1<<1) | (1<<3) | (1<<12) | (1<<15) | (1<<18)"
        );
        assert_eq!(watch_opts(u64::MAX), all, "unknown bits are ignored");
    }

    #[test]
    fn a_notification_carries_peer_wireguard_state() {
        use tailscale::PeerWireGuardState as State;

        let at = "2026-02-03T04:05:06.780Z".parse().unwrap();
        for (state, name) in [
            (State::None, "none"),
            (State::Handshake, "handshake"),
            (State::Established, "established"),
            (State::Expired, "expired"),
        ] {
            let mut notify = Notify::default();
            let id = tailscale::StableNodeId("n1".into());
            notify.peer_state = Some([(id, tailscale::PeerState::new(state, at))].into());
            assert_eq!(
                notify_json(&notify),
                json!({"peer_state": {"n1": {
                    "state": name, "at_ms": 1_770_091_506_780_i64, "protocol": null
                }}})
            );
        }
        let mut notify = Notify::default();
        let state = tailscale::PeerState::new(State::Established, at)
            .with_protocol(tailscale::SessionProtocol::WireGuardV1PqHybridV1);
        notify.peer_state = Some([(tailscale::StableNodeId("n1".into()), state)].into());
        assert_eq!(
            notify_json(&notify)["peer_state"]["n1"]["protocol"],
            "wg-v1-ts-pqh-v1"
        );
    }

    /// Every list of nodes has the node's fields, and none has traffic counters, whatever the node
    /// says: the bus never measures them.
    #[test]
    fn a_node_in_a_notification_has_no_traffic_counters() {
        let node = crate::status::tests::node();
        let mut notify = Notify::default();
        notify.net_map = Some(vec![node.clone()]);
        notify.peers_changed = Some(vec![node]);
        let expected = json!([{
            "stable_id": "n1",
            "display_name": "peer.tail1.ts.net",
            "ipv4": "100.64.0.2",
            "ipv6": "fd7a:115c:a1e0::2",
            "online": true,
            "last_seen": 1_770_091_506,
            "allowed_routes": ["10.0.0.0/24"],
            "is_exit_node": false,
        }]);
        assert_eq!(
            notify_json(&notify),
            json!({"peers": expected, "peers_changed": expected})
        );
    }

    #[test]
    fn a_notification_has_only_the_fields_that_changed() {
        assert_eq!(notify_json(&Notify::default()), json!({}));

        let mut notify = Notify::default();
        let url: tailscale::Url = "https://login.example.com/a/1".parse().unwrap();
        notify.state = Some(DeviceState::NeedsLogin(url.clone()));
        notify.browse_to_url = Some(url);
        notify.net_map = Some(vec![]);
        notify.peers_removed = Some(vec![tailscale::StableNodeId("gone".into())]);
        assert_eq!(
            notify_json(&notify),
            json!({
                "state": "NeedsLogin",
                "browse_to_url": "https://login.example.com/a/1",
                "peers": [],
                "peers_removed": ["gone"],
            })
        );

        let mut notify = Notify::default();
        let refused = tailscale::RegistrationError::AuthRejected("spent key".into());
        notify.state = Some(DeviceState::Failed(refused));
        assert_eq!(
            notify_json(&notify),
            json!({"state": "Failed", "error": "authentication rejected by control: spent key"})
        );
    }
}

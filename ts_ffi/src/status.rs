//! Status and WhoIs marshaling for the C FFI.
//!
//! These mirror `tailscale::Device::status` and `tailscale::Device::whois`.
//!
//! ## The visitor idiom
//!
//! A [`tailscale::Status`] holds a self node plus a `Vec` of peers, each carrying owned `String`s
//! and a `Vec` of routes. Rather than transfer ownership of that nested, heap-allocated data across
//! the C boundary (which raises thorny free-who/free-when questions), we use a **visitor
//! callback**: the caller passes a function pointer and an opaque `void *user` cookie, and we
//! invoke it once per node with a borrowed [`status_node`].
//!
//! **Lifetime:** every pointer inside the [`status_node`] (the strings and the
//! `allowed_routes` array) is valid **only for the duration of that one callback invocation**. The
//! callback must copy out anything it needs to retain. After the callback returns, the backing
//! buffers are freed.

use std::{
    ffi::{self, CString, c_char, c_void},
    net::SocketAddr,
    time::Duration,
};

use serde_json::{Value, json};
use tokio::sync::{Mutex, watch};

use crate::{
    TOKIO_RUNTIME, device, ffi_guard, into_c_string,
    ipn::{node_json, out_string},
    net_types::sockaddr,
};

/// A single node in a [`ts_status`] / [`ts_whois`] result.
///
/// All pointer fields are valid only for the duration of the callback invocation that received
/// this struct (see the module docs). Copy anything you need to keep.
#[repr(C)]
pub struct status_node {
    /// The node's stable id (stable across re-registration). NUL-terminated.
    pub stable_id: *const c_char,
    /// The node's display name (fqdn if known, else bare hostname). NUL-terminated.
    pub display_name: *const c_char,
    /// The node's tailnet IPv4/IPv6 addresses, with port zeroed.
    pub ipv4: sockaddr,
    /// The node's tailnet IPv6 address, with port zeroed.
    pub ipv6: sockaddr,
    /// Whether the node is online: 1 = online, 0 = offline, -1 = unknown (always -1 in this fork).
    pub online: ffi::c_int,
    /// The routes this node accepts traffic for, as a `NULL`-terminated array of CIDR strings.
    pub allowed_routes: *const *const c_char,
    /// Number of entries in [`allowed_routes`](Self::allowed_routes) (excluding the `NULL`).
    pub allowed_routes_len: usize,
    /// Whether this node advertises a default route (is an exit-node candidate): 1 = yes, 0 = no.
    pub is_exit_node: ffi::c_int,
}

/// A per-node visitor callback. Invoked once per node with a borrowed [`status_node`] and the
/// opaque `user` cookie passed to the enumerating function.
pub type status_visitor = Option<unsafe extern "C" fn(node: *const status_node, user: *mut c_void)>;

/// Build the owned C-string backing buffers for one status node and invoke `visit`.
///
/// The buffers live on this stack frame and are dropped after `visit` returns, enforcing the
/// callback-only lifetime documented at the module level.
fn visit_node(
    stable_id: &str,
    display_name: &str,
    ipv4: std::net::IpAddr,
    ipv6: std::net::IpAddr,
    online: Option<bool>,
    routes: &[String],
    is_exit_node: bool,
    visit: unsafe extern "C" fn(*const status_node, *mut c_void),
    user: *mut c_void,
) {
    let stable_id = CString::new(stable_id).unwrap_or_default();
    let display_name = CString::new(display_name).unwrap_or_default();
    let routes: Vec<CString> = routes
        .iter()
        .filter_map(|r| CString::new(r.as_str()).ok())
        .collect();
    let mut route_ptrs: Vec<*const c_char> = routes.iter().map(|c| c.as_ptr()).collect();
    route_ptrs.push(std::ptr::null());

    let node = status_node {
        stable_id: stable_id.as_ptr(),
        display_name: display_name.as_ptr(),
        ipv4: SocketAddr::from((ipv4, 0)).into(),
        ipv6: SocketAddr::from((ipv6, 0)).into(),
        online: match online {
            Some(true) => 1,
            Some(false) => 0,
            None => -1,
        },
        allowed_routes: route_ptrs.as_ptr(),
        allowed_routes_len: routes.len(),
        is_exit_node: is_exit_node as ffi::c_int,
    };

    // SAFETY: `visit` is a caller-provided C function pointer; `node`'s pointers are valid for this
    // call. `user` is passed back verbatim per the visitor contract.
    unsafe { visit(&node, user) };
}

/// Enumerate this device and its tailnet peers (like `tailscale status`).
///
/// Invokes `visit` once for this node (if a netmap has been received) and once per peer. The
/// per-node [`status_node`] and all pointers inside it are valid **only** for the duration of
/// each callback (see the module docs) — copy out what you need.
///
/// Returns a negative number on error, otherwise the number of nodes visited (>= 0).
///
/// # Safety
///
/// `visit` must be a valid function pointer for the lifetime of this call (or `NULL`, in which case
/// nothing is visited and 0 is returned). `user` is passed back to `visit` unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_status(
    dev: &device,
    visit: status_visitor,
    user: *mut c_void,
) -> ffi::c_int {
    ffi_guard(move || {
        let Some(visit) = visit else {
            return 0;
        };

        let status = match TOKIO_RUNTIME.block_on(dev.inner.status()) {
            Ok(status) => status,
            Err(e) => {
                tracing::error!(err = %e, "status");
                return -1;
            }
        };

        let mut count = 0;

        if let Some(n) = &status.self_node {
            let routes: Vec<String> = n.allowed_routes.iter().map(ToString::to_string).collect();
            visit_node(
                &n.stable_id.0,
                &n.display_name,
                n.ipv4,
                n.ipv6,
                n.online,
                &routes,
                n.is_exit_node,
                visit,
                user,
            );
            count += 1;
        }

        for n in &status.peers {
            let routes: Vec<String> = n.allowed_routes.iter().map(ToString::to_string).collect();
            visit_node(
                &n.stable_id.0,
                &n.display_name,
                n.ipv4,
                n.ipv6,
                n.online,
                &routes,
                n.is_exit_node,
                visit,
                user,
            );
            count += 1;
        }

        count
    })
}

/// Fetch the stable id of the tailnet this device is in (Go `Status.CurrentTailnet.StableID`,
/// from `Node.StableTailnetID` on the self node, capability version 148).
///
/// Returns 0 and writes a newly-allocated, NUL-terminated id to `*out` (the caller frees it with
/// [`ts_string_free`](crate::ts_string_free)). Returns 1 and writes `NULL` when there is no id:
/// no netmap has arrived yet, or control sent none. Returns a negative number on error (and
/// writes `NULL`).
///
/// # Safety
///
/// `out` must be a valid, writable pointer to a `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_current_tailnet_stable_id(
    dev: &device,
    out: *mut *mut c_char,
) -> ffi::c_int {
    // SAFETY: `out` is a valid writable pointer by precondition.
    unsafe { current_tailnet_stable_id_with(out, || TOKIO_RUNTIME.block_on(dev.inner.status())) }
}

/// [`ts_current_tailnet_stable_id`] around a source of the status. `*out` is `NULL` before the
/// panic guard is entered, so every failure, a caught panic included, leaves it `NULL`.
///
/// # Safety
///
/// `out` must be a valid, writable pointer to a `char *`.
unsafe fn current_tailnet_stable_id_with<E: core::fmt::Display>(
    out: *mut *mut c_char,
    status: impl FnOnce() -> Result<tailscale::Status, E>,
) -> ffi::c_int {
    // SAFETY: `out` is a valid writable pointer by precondition.
    unsafe { *out = std::ptr::null_mut() };
    ffi_guard(move || match status() {
        // SAFETY: `out` is a valid writable pointer by precondition.
        Ok(status) => unsafe { write_current_tailnet_stable_id(&status, out) },
        Err(e) => {
            tracing::error!(err = %e, "current_tailnet_stable_id");
            -1
        }
    })
}

/// The body of [`ts_current_tailnet_stable_id`] once the status is in hand.
///
/// # Safety
///
/// `out` must be a valid, writable pointer to a `char *`.
unsafe fn write_current_tailnet_stable_id(
    status: &tailscale::Status,
    out: *mut *mut c_char,
) -> ffi::c_int {
    let id = status
        .current_tailnet
        .as_ref()
        .and_then(|tailnet| tailnet.stable_id.as_ref());
    let Some(id) = id else {
        // SAFETY: `out` is a valid writable pointer by precondition.
        unsafe { *out = std::ptr::null_mut() };
        return 1;
    };
    let ptr = into_c_string(id.0.clone());
    // SAFETY: `out` is a valid writable pointer by precondition.
    unsafe { *out = ptr };
    if ptr.is_null() { -1 } else { 0 }
}

/// Look up the tailnet node that owns the IP of `addr` (like `tsnet`'s `WhoIs`).
///
/// On a match, invokes `visit` exactly once with a borrowed [`status_node`] for the owning node
/// (same callback-only lifetime as [`ts_status`]).
///
/// For a connection that your own tailnet listener accepted, pass port 0. With another port, an address
/// that no node owns is also looked up among the connections that Serve forwards to a local backend. The
/// answer is then the peer behind the forward.
///
/// If that backend is not on a loopback address, the exit node in use or a subnet router can send from
/// the same address and port, and gets the name of the peer behind the forward. Give no rights by this
/// lookup there, or use a loopback address.
///
/// Returns a negative number on error, zero if nobody was found (and `visit` is not called), and a
/// positive number if a node was found and visited.
///
/// # Safety
///
/// `addr` must be a valid [`sockaddr`]. `visit` must be a valid function pointer for the lifetime
/// of this call (or `NULL`, in which case a match is reported but not visited). `user` is passed
/// back to `visit` unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_whois(
    dev: &device,
    addr: &sockaddr,
    visit: status_visitor,
    user: *mut c_void,
) -> ffi::c_int {
    ffi_guard(move || {
        let Ok(addr): Result<SocketAddr, _> = addr.try_into() else {
            tracing::error!("whois: invalid sockaddr");
            return -1;
        };

        match TOKIO_RUNTIME.block_on(dev.inner.whois(addr)) {
            Ok(Some(whois)) => {
                if let Some(visit) = visit {
                    let node = tailscale::StatusNode::from_node(&whois.node);
                    let routes = node
                        .allowed_routes
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>();
                    visit_node(
                        &node.stable_id.0,
                        &node.display_name,
                        node.ipv4,
                        node.ipv6,
                        node.online,
                        &routes,
                        node.is_exit_node,
                        visit,
                        user,
                    );
                }
                1
            }
            Ok(None) => 0,
            Err(e) => {
                tracing::error!(err = %e, "whois");
                -1
            }
        }
    })
}

/// Snapshot this device's full status as a JSON object (like `tailscale status --json`).
///
/// The object has:
/// - `self_node` (`null` before the first netmap) and `peers`. A node has the fields a node of
///   [`ts_ipn_bus_next`](crate::ts_ipn_bus_next) has, and its traffic: `rx_bytes`, `tx_bytes`,
///   `last_handshake` (Unix seconds or `null`) and `in_engine`. It also has `protocol`, the protocol
///   of the current WireGuard session with a peer, and `last_protocol`, which stays after the session
///   ends. Both are `"wg-v1"`, `"wg-v1-ts-pqh-v1"` (a hybrid post-quantum handshake) or `null`.
/// - `magic_dns_suffix`: a string or `null`.
/// - `current_tailnet`: `null` before the first netmap, or an object with `stable_id`.
/// - `client_version`: the object of [`ts_client_version`]. It is `null` unless
///   `auto_update_check` of `ts_config` or [`ts_set_auto_update_check`] turned the check on, which
///   is off by default, and control offered a version.
///
/// More fields may be added.
///
/// Returns 0 and writes a newly-allocated, NUL-terminated JSON string to `*out` (free it with
/// [`ts_string_free`](crate::ts_string_free)). Returns -1 on error, leaving `*out` set to `NULL`.
///
/// This may be called from any thread while `dev` stays live.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle. `out` must be `NULL` or a valid, writable pointer to a
/// `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_status_json(dev: Option<&device>, out: *mut *mut c_char) -> ffi::c_int {
    // SAFETY: null or writable by precondition.
    let out = unsafe { out_string(out) };
    ffi_guard(move || {
        let (Some(dev), Some(out)) = (dev, out) else {
            tracing::error!("status_json: dev or out is null");
            return -1;
        };
        match TOKIO_RUNTIME.block_on(dev.inner.status()) {
            Ok(status) => {
                *out = into_c_string(status_to_json(&status).to_string());
                if out.is_null() { -1 } else { 0 }
            }
            Err(e) => {
                tracing::error!(err = %e, "status_json");
                -1
            }
        }
    })
}

/// Turn the check for a newer client version on or off (like `tailscale set --update-check`). It
/// starts as `auto_update_check` of `ts_config`, which is off by default.
///
/// While it is on, `client_version` of [`ts_status_json`] has the version control offers. Nothing
/// is installed.
///
/// Returns 0 on success and a negative number when `dev` is `NULL`.
#[unsafe(no_mangle)]
pub extern "C" fn ts_set_auto_update_check(dev: Option<&device>, enable: bool) -> ffi::c_int {
    ffi_guard(move || {
        let Some(dev) = dev else {
            tracing::error!("set_auto_update_check: dev is null");
            return -1;
        };
        dev.inner.set_auto_update_check(enable);
        0
    })
}

/// Snapshot the WireGuard engine's traffic and handshake counters as a JSON object (Go
/// `ipn.EngineStatus`).
///
/// The JSON object has `rx_bytes`, `tx_bytes`, `live_derps`, and `live_peers` (an object keyed by
/// peer node public key, each entry carrying `rx_bytes`, `tx_bytes`, and `last_handshake` as Unix
/// seconds or `null`).
///
/// Returns 0 and writes a newly-allocated, NUL-terminated JSON string to `*out` (free it with
/// [`ts_string_free`](crate::ts_string_free)). Returns -1 on error, leaving `*out` set to `NULL`.
///
/// This may be called from any thread while `dev` stays live.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle. `out` must be `NULL` or a valid, writable pointer to a
/// `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_engine_status(
    dev: Option<&device>,
    out: *mut *mut c_char,
) -> ffi::c_int {
    // SAFETY: null or writable by precondition.
    let out = unsafe { out_string(out) };
    ffi_guard(move || {
        let (Some(dev), Some(out)) = (dev, out) else {
            tracing::error!("engine_status: dev or out is null");
            return -1;
        };
        match TOKIO_RUNTIME.block_on(dev.inner.engine_status()) {
            Ok(status) => {
                *out = into_c_string(engine_status_json(&status).to_string());
                if out.is_null() { -1 } else { 0 }
            }
            Err(e) => {
                tracing::error!(err = %e, "engine_status");
                -1
            }
        }
    })
}

/// Fetch the latest Tailscale client version that control offered this node (Go
/// `tailcfg.ClientVersion`).
///
/// Returns 0 and writes a newly-allocated, NUL-terminated JSON object to `*out` (free it with
/// [`ts_string_free`](crate::ts_string_free)) with fields `running_latest`, `latest_version`,
/// `urgent_security_update`, `notify`, `notify_url`, and `notify_text`. Returns 1 and sets `*out`
/// to `NULL` if control has not sent a version yet. Returns -1 and sets `*out` to `NULL` on error.
///
/// It does not depend on `auto_update_check`.
///
/// Non-blocking. May be called from any thread while `dev` stays live.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle. `out` must be `NULL` or a valid, writable pointer to a
/// `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_client_version(
    dev: Option<&device>,
    out: *mut *mut c_char,
) -> ffi::c_int {
    // SAFETY: null or writable by precondition.
    let out = unsafe { out_string(out) };
    ffi_guard(move || {
        let (Some(dev), Some(out)) = (dev, out) else {
            tracing::error!("client_version: dev or out is null");
            return -1;
        };
        let rx = dev.inner.watch_client_version();
        let version = rx.borrow().clone();
        write_client_version(version.as_ref(), out)
    })
}

/// A subscription to the client version control offers, created with [`ts_watch_client_version`].
pub struct client_version_watcher(Mutex<watch::Receiver<Option<tailscale::ClientVersion>>>);

/// Subscribe to updates of the Tailscale client version control offers this node.
///
/// The subscription starts after the version control has already sent, which it never reports. To
/// miss none, subscribe first and then read the current version with [`ts_client_version`].
///
/// Read updates with [`ts_client_version_next`] and free the handle with
/// [`ts_client_version_close`]. The watcher may outlive the device; it then ends.
///
/// Returns `NULL` if `dev` is `NULL`.
#[unsafe(no_mangle)]
pub extern "C" fn ts_watch_client_version(
    dev: Option<&device>,
) -> Option<Box<client_version_watcher>> {
    ffi_guard(move || {
        let Some(dev) = dev else {
            tracing::error!("watch_client_version: dev is null");
            return None;
        };
        Some(Box::new(client_version_watcher(Mutex::new(
            dev.inner.watch_client_version(),
        ))))
    })
}

/// Wait for the next client version offered by control, for at most `timeout_ms` milliseconds, or
/// without limit when `timeout_ms` is negative.
///
/// Only the newest version is kept: when several arrive between two calls, the next call gives the
/// last one. See [`ts_watch_client_version`] for the version that was there before.
///
/// Returns 1 and writes a newly-allocated, NUL-terminated JSON object to `*out` (free it with
/// [`ts_string_free`](crate::ts_string_free)), 0 when the timeout expired, or -1 on error or once
/// the device has stopped. `*out` is `NULL` unless the result is 1.
///
/// # Safety
///
/// `watcher` must be `NULL` or a live handle. `out` must be `NULL` or a valid, writable pointer to
/// a `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_client_version_next(
    watcher: Option<&client_version_watcher>,
    timeout_ms: ffi::c_int,
    out: *mut *mut c_char,
) -> ffi::c_int {
    // SAFETY: null or writable by precondition.
    let out = unsafe { out_string(out) };
    ffi_guard(move || {
        let (Some(watcher), Some(out)) = (watcher, out) else {
            tracing::error!("client_version_next: watcher or out is null");
            return -1;
        };
        let next = async {
            let mut rx = watcher.0.lock().await;
            loop {
                rx.changed().await.ok()?;
                if let Some(version) = rx.borrow_and_update().clone() {
                    return Some(version);
                }
            }
        };
        let result = TOKIO_RUNTIME.block_on(async {
            match u64::try_from(timeout_ms) {
                Ok(ms) => tokio::time::timeout(Duration::from_millis(ms), next)
                    .await
                    .ok(),
                Err(_) => Some(next.await),
            }
        });
        match result {
            None => 0,
            Some(None) => -1,
            Some(Some(version)) => {
                *out = into_c_string(client_version_json(&version).to_string());
                if out.is_null() { -1 } else { 1 }
            }
        }
    })
}

/// End a client-version subscription and free its handle. `NULL` is ignored.
///
/// Must not be called concurrently with [`ts_client_version_next`] on the same handle.
#[unsafe(no_mangle)]
pub extern "C" fn ts_client_version_close(watcher: Option<Box<client_version_watcher>>) {
    ffi_guard(move || drop(watcher))
}

fn write_client_version(
    version: Option<&tailscale::ClientVersion>,
    out: &mut *mut c_char,
) -> ffi::c_int {
    let Some(version) = version else {
        *out = std::ptr::null_mut();
        return 1;
    };
    *out = into_c_string(client_version_json(version).to_string());
    if out.is_null() { -1 } else { 0 }
}

pub(crate) fn client_version_json(v: &tailscale::ClientVersion) -> Value {
    json!({
        "running_latest": v.running_latest,
        "latest_version": v.latest_version,
        "urgent_security_update": v.urgent_security_update,
        "notify": v.notify,
        "notify_url": v.notify_url,
        "notify_text": v.notify_text,
    })
}

/// A node as the status has it: with its traffic counters and session protocols.
fn status_node_json(node: &tailscale::StatusNode) -> Value {
    let mut object = node_json(node);
    object["rx_bytes"] = node.rx_bytes.into();
    object["tx_bytes"] = node.tx_bytes.into();
    object["last_handshake"] = node.last_handshake.map(|at| at.timestamp()).into();
    object["in_engine"] = node.in_engine.into();
    let name = tailscale::SessionProtocol::as_str;
    object["protocol"] = node.protocol.map(name).into();
    object["last_protocol"] = node.last_protocol.map(name).into();
    object
}

pub(crate) fn status_to_json(s: &tailscale::Status) -> Value {
    json!({
        "self_node": s.self_node.as_ref().map(status_node_json),
        "peers": s.peers.iter().map(status_node_json).collect::<Vec<_>>(),
        "magic_dns_suffix": s.magic_dns_suffix,
        "current_tailnet": s.current_tailnet.as_ref().map(|t| json!({
            "stable_id": t.stable_id.as_ref().map(|id| id.0.as_str()),
        })),
        "client_version": s.client_version.as_ref().map(client_version_json),
    })
}

pub(crate) fn engine_status_json(s: &tailscale::EngineStatus) -> Value {
    let live_peers: serde_json::Map<String, Value> = s
        .live_peers
        .iter()
        .map(|(key, peer)| {
            (
                key.to_string(),
                json!({
                    "rx_bytes": peer.rx_bytes,
                    "tx_bytes": peer.tx_bytes,
                    "last_handshake": peer.last_handshake.map(|at| at.timestamp()),
                }),
            )
        })
        .collect();
    json!({
        "rx_bytes": s.rx_bytes,
        "tx_bytes": s.tx_bytes,
        "live_derps": s.live_derps,
        "live_peers": live_peers,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A peer with a different value in each field that a binding could mix up.
    pub(crate) fn node() -> tailscale::StatusNode {
        let wire = ts_control_serde::Node {
            stable_id: ts_control_serde::StableNodeId("n1".into()),
            name: "peer.tail1.ts.net.".into(),
            addresses: vec![
                "100.64.0.2/32".parse().unwrap(),
                "fd7a:115c:a1e0::2/128".parse().unwrap(),
            ],
            allowed_ips: Some(vec!["10.0.0.0/24".parse().unwrap()]),
            online: Some(true),
            last_seen: Some("2026-02-03T04:05:06Z".parse().unwrap()),
            ..Default::default()
        };
        let mut node = tailscale::StatusNode::from_node(&(&wire).into());
        node.rx_bytes = 11;
        node.tx_bytes = 22;
        node.last_handshake = Some("2026-02-03T04:05:07.5Z".parse().unwrap());
        node.in_engine = true;
        node.protocol = Some(tailscale::SessionProtocol::WireGuardV1);
        node.last_protocol = Some(tailscale::SessionProtocol::WireGuardV1PqHybridV1);
        node
    }

    #[test]
    fn a_node_in_the_status_has_its_traffic_counters() {
        let mut s = status(None);
        s.self_node = Some(node());
        s.peers = vec![node()];
        let encoded = status_to_json(&s);
        let expected = json!({
            "stable_id": "n1",
            "display_name": "peer.tail1.ts.net",
            "ipv4": "100.64.0.2",
            "ipv6": "fd7a:115c:a1e0::2",
            "online": true,
            "last_seen": 1_770_091_506,
            "allowed_routes": ["10.0.0.0/24"],
            "is_exit_node": false,
            "rx_bytes": 11,
            "tx_bytes": 22,
            "last_handshake": 1_770_091_507,
            "in_engine": true,
            "protocol": "wg-v1",
            "last_protocol": "wg-v1-ts-pqh-v1",
        });
        assert_eq!(encoded["peers"], json!([expected]));
        assert_eq!(encoded["self_node"], expected);
    }

    fn status(current_tailnet: Option<tailscale::TailnetStatus>) -> tailscale::Status {
        tailscale::Status {
            self_node: None,
            peers: vec![],
            active_exit_node: None,
            magic_dns_suffix: None,
            current_tailnet,
            health: vec![],
            ..Default::default()
        }
    }

    /// Call the body of `ts_current_tailnet_stable_id` and take ownership of what it wrote.
    fn stable_id(status: &tailscale::Status) -> (ffi::c_int, Option<String>) {
        let mut out: *mut c_char = std::ptr::dangling_mut();
        // SAFETY: `out` is a valid writable `char *` slot.
        let rc = unsafe { write_current_tailnet_stable_id(status, &mut out) };
        let id = (!out.is_null()).then(|| {
            // SAFETY: a non-null result came from `into_c_string` and is freed exactly once here.
            unsafe { CString::from_raw(out) }
                .into_string()
                .expect("UTF-8 id")
        });
        (rc, id)
    }

    /// The C mirror of Go `CurrentTailnet.StableID`: 0 and the id when control sent one, 1 and
    /// `NULL` when it sent none or before the first netmap.
    #[test]
    fn current_tailnet_stable_id_mirrors_status() {
        let populated = status(Some(tailscale::TailnetStatus {
            stable_id: Some(tailscale::StableTailnetId("tailnet-abcd".to_string())),
            ..Default::default()
        }));
        assert_eq!(stable_id(&populated), (0, Some("tailnet-abcd".to_string())));

        let missing = status(Some(tailscale::TailnetStatus::default()));
        assert_eq!(stable_id(&missing), (1, None));

        assert_eq!(stable_id(&status(None)), (1, None));
    }

    /// Every failure of `ts_current_tailnet_stable_id` leaves `*out` `NULL`, as documented, even
    /// when the slot held a pointer before the call: a status error, and a panic caught at the C
    /// boundary (e.g. a nested `block_on` from a caller inside a Tokio runtime). The success path
    /// goes through the same wrapper.
    #[test]
    fn current_tailnet_stable_id_writes_null_on_error_and_panic() {
        let call = |source: Box<dyn FnOnce() -> Result<tailscale::Status, String>>| {
            let stale: *mut c_char = std::ptr::dangling_mut();
            let mut out = stale;
            // SAFETY: `out` is a valid writable `char *` slot.
            let rc = unsafe { current_tailnet_stable_id_with(&mut out, source) };
            if out == stale {
                return (rc, Some("<stale pointer left in *out>".to_string()));
            }
            let id = (!out.is_null()).then(|| {
                // SAFETY: a non-null result came from `into_c_string` and is freed once here.
                unsafe { CString::from_raw(out) }
                    .into_string()
                    .expect("UTF-8 id")
            });
            (rc, id)
        };

        assert_eq!(call(Box::new(|| Err("no status".to_string()))), (-1, None));
        assert_eq!(
            call(Box::new(|| panic!("nested block_on"))),
            (-1, None),
            "a caught panic"
        );
        let populated = status(Some(tailscale::TailnetStatus {
            stable_id: Some(tailscale::StableTailnetId("tailnet-abcd".to_string())),
            ..Default::default()
        }));
        assert_eq!(
            call(Box::new(move || Ok(populated))),
            (0, Some("tailnet-abcd".to_string()))
        );
    }

    #[test]
    fn null_handles_fail_and_zero_out_pointers() {
        let mut out: *mut c_char = std::ptr::dangling_mut();
        // SAFETY: null handles are allowed and `out` is writable.
        unsafe {
            assert_eq!(ts_status_json(None, &mut out), -1);
            assert!(out.is_null());

            out = std::ptr::dangling_mut();
            assert_eq!(ts_engine_status(None, &mut out), -1);
            assert!(out.is_null());

            out = std::ptr::dangling_mut();
            assert_eq!(ts_client_version(None, &mut out), -1);
            assert!(out.is_null());

            out = std::ptr::dangling_mut();
            assert_eq!(ts_client_version_next(None, 0, &mut out), -1);
            assert!(out.is_null());
        }
        assert_eq!(ts_set_auto_update_check(None, true), -1);
        assert!(ts_watch_client_version(None).is_none());
        ts_client_version_close(None);
    }

    #[test]
    fn status_and_engine_status_json_carry_counters_and_client_version() {
        let hs = "2026-02-03T04:05:06Z".parse().unwrap();
        let key = ts_keys::NodePrivateKey::random().public_key();
        let mut engine = tailscale::EngineStatus::default();
        engine.rx_bytes = 4096;
        engine.tx_bytes = 8192;
        engine.live_derps = 2;
        let mut traffic = tailscale::PeerTraffic::default();
        traffic.rx_bytes = 4096;
        traffic.tx_bytes = 8192;
        traffic.last_handshake = Some(hs);
        engine.live_peers.insert(key, traffic);
        assert_eq!(
            engine_status_json(&engine),
            json!({
                "rx_bytes": 4096,
                "tx_bytes": 8192,
                "live_derps": 2,
                "live_peers": {
                    key.to_string(): {
                        "rx_bytes": 4096,
                        "tx_bytes": 8192,
                        "last_handshake": hs.timestamp(),
                    }
                }
            })
        );

        let mut cv = tailscale::ClientVersion::default();
        cv.latest_version = "1.110.0".to_owned();
        cv.urgent_security_update = true;
        cv.notify = true;
        cv.notify_url = "https://example.com/update".to_owned();
        cv.notify_text = "Update available".to_owned();

        let mut s = status(None);
        s.client_version = Some(cv.clone());
        let encoded = status_to_json(&s);
        assert_eq!(
            encoded["client_version"],
            json!({
                "running_latest": false,
                "latest_version": "1.110.0",
                "urgent_security_update": true,
                "notify": true,
                "notify_url": "https://example.com/update",
                "notify_text": "Update available",
            })
        );
    }

    #[test]
    fn client_version_watcher_delivers_updates_timeouts_and_close() {
        let (tx, rx) = watch::channel(None);
        let watcher = Box::new(client_version_watcher(Mutex::new(rx)));

        let mut out: *mut c_char = std::ptr::dangling_mut();
        // SAFETY: `watcher` is live and `out` is writable.
        assert_eq!(
            unsafe { ts_client_version_next(Some(&watcher), 5, &mut out) },
            0
        );
        assert!(out.is_null());

        let mut cv = tailscale::ClientVersion::default();
        cv.latest_version = "1.110.0".to_owned();
        tx.send_replace(Some(cv));

        // SAFETY: `watcher` is live and `out` is writable.
        assert_eq!(
            unsafe { ts_client_version_next(Some(&watcher), 1000, &mut out) },
            1
        );
        assert!(!out.is_null());
        // SAFETY: `out` came from `into_c_string`.
        let text = unsafe { CString::from_raw(out) }.into_string().unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["latest_version"], "1.110.0");

        drop(tx);
        out = std::ptr::dangling_mut();
        // SAFETY: `watcher` is live and `out` is writable.
        assert_eq!(
            unsafe { ts_client_version_next(Some(&watcher), 1000, &mut out) },
            -1
        );
        assert!(out.is_null());

        ts_client_version_close(Some(watcher));
    }
}

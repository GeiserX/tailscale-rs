#![allow(non_camel_case_types)]

//! C FFI for tailscale-rs.
//!
//! # Safety
//!
//! All resources created by this library must be treated in accordance with the Rust
//! borrowing and ownership rules. Keep in mind that this _requires_ all memory to be
//! initialized before handing it into Rust-land.
//!
//! Null-checking is the responsibility of the caller, both on function call and return. We
//! don't check for parameter nullity: all params are assumed non-null unless noted
//! otherwise. Null return values are used for error signaling and must be inspected.
//!
//! Handles provided by this library are threadsafe -- operations will be implicitly
//! synchronized and serialized by the runtime. The only caveat is that you cannot `deinit`
//! or `close` a handle concurrently with other operations: this requires external
//! synchronization.

use std::{
    ffi::{self, CStr, CString, c_char},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, LazyLock, Once},
    time::Duration,
};

use tracing::level_filters::LevelFilter;

mod capture;
mod config;
mod ipn;
mod keys;
mod loopback;
mod net_types;
mod panic_guard;
#[cfg(not(windows))]
mod ssh;
mod status;
mod taildrop;
mod tcp;
mod tls;
mod tsnet_server;
mod udp;
mod util;

pub use capture::{ts_capture_pcap, ts_stop_capture};
pub use ipn::{
    NOTIFY_INITIAL_NETMAP, NOTIFY_INITIAL_STATE, NOTIFY_PEER_CHANGES, NOTIFY_PEER_PATCHES,
    NOTIFY_PEER_WIREGUARD_STATE, ipn_bus_watcher, ts_ipn_bus_close, ts_ipn_bus_next, ts_logout,
    ts_set_exit_node, ts_set_exit_node_id, ts_set_serve_config, ts_suggest_exit_node,
    ts_watch_ipn_bus,
};
pub use loopback::{loopback_handle, ts_loopback, ts_loopback_stop};
pub use net_types::{
    AF_INET, AF_INET6, in_addr_t, in6_addr_t, sa_family_t, sockaddr, sockaddr_data, sockaddr_in,
    sockaddr_in6,
};
pub(crate) use panic_guard::ffi_guard;
#[cfg(not(windows))]
pub use ssh::{ssh_server, ts_listen_ssh, ts_ssh_close};
pub use status::{
    client_version_watcher, status_node, status_visitor, ts_client_version,
    ts_client_version_close, ts_client_version_next, ts_current_tailnet_stable_id,
    ts_engine_status, ts_set_auto_update_check, ts_status, ts_status_json, ts_watch_client_version,
    ts_whois,
};
pub use taildrop::{
    ts_taildrop_delete_file, ts_taildrop_file_size, ts_taildrop_save_file,
    ts_taildrop_waiting_files,
};
pub use tcp::{
    tcp_listener, tcp_stream, ts_connect_by_name, ts_tcp_close, ts_tcp_close_listener,
    ts_tcp_connect, ts_tcp_listen, ts_tcp_listener_local_addr, ts_tcp_local_addr, ts_tcp_recv,
    ts_tcp_remote_addr, ts_tcp_send,
};
#[cfg(feature = "acme")]
pub use tls::{
    cert_pair, funnel_listener, funnel_stream, ts_cert_pair_free, ts_funnel_accept,
    ts_funnel_close_listener, ts_funnel_stream_close, ts_funnel_stream_read,
    ts_funnel_stream_write, ts_get_cert_pair, ts_listen_funnel, ts_listen_tls_listener,
};
pub use tls::{
    serve_config, serve_target, service_mode, ts_get_certificate, ts_listen_service, ts_listen_tls,
};
pub use tsnet_server::{
    local_client, server, ts_local_client_address, ts_local_client_credential,
    ts_local_client_free, ts_local_client_get, ts_local_client_status, ts_server_free,
    ts_server_local_client, ts_server_loopback, ts_server_new,
};
pub use udp::{ts_udp_bind, ts_udp_close, ts_udp_recvfrom, ts_udp_sendto, udp_socket};

static TOKIO_RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    tracing::info!("started tokio runtime");

    rt
});

/// A Tailscale device, also variously called a "node" or "peer".
///
/// A device is the unit of identity in a tailnet; it has a tailnet IP and can send and
/// receive IP datagrams to other peers.
pub struct device {
    inner: Arc<tailscale::Device>,
    key_writer: Option<tailscale::config::KeyFileWriter>,
    /// The SSH servers on this device. Each holds `inner`, so [`ts_deinit`] stops them first.
    ssh: std::sync::Mutex<Vec<tokio::task::AbortHandle>>,
}

impl device {
    fn new(dev: tailscale::Device, key_writer: Option<tailscale::config::KeyFileWriter>) -> Self {
        Self {
            inner: Arc::new(dev),
            key_writer,
            ssh: Default::default(),
        }
    }

    /// Have [`ts_deinit`] stop an SSH server that is still running then.
    #[cfg(not(windows))]
    fn track_ssh(&self, server: tokio::task::AbortHandle) {
        let mut servers = self.ssh.lock().unwrap_or_else(|e| e.into_inner());
        servers.retain(|s| !s.is_finished());
        servers.push(server);
    }
}

/// Maximum time [`ts_deinit`] and [`ts_server_free`] wait for device shutdown and key-file writer
/// drain before returning.
pub(crate) const DEINIT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Reserve and resolve `path`, then load the configuration [`ts_init_from_key_file`] boots with:
/// `path`'s full identity, refusing a file it cannot parse, and the same `ts_ffi` client name the
/// [`ts_init`] path reports.
async fn key_file_config(
    path: &std::path::Path,
) -> Result<(tailscale::Config, tailscale::config::KeyFileLease), tailscale::Error> {
    let lease = tailscale::config::KeyFileLease::acquire(path)?;
    let key_state = lease.load(Default::default()).await?;
    let config = tailscale::Config {
        key_state,
        client_name: Some("ts_ffi".to_owned()),
        ..Default::default()
    };
    Ok((config, lease))
}

static TRACING_ONCE: Once = Once::new();

/// Initialize the Rust tailscale tracing subsystem.
///
/// This is automatically called during `ts_init`, but you may want to call this first to log any
/// errors if initialization needs to be done before `ts_init`.
#[unsafe(no_mangle)]
pub extern "C" fn ts_init_tracing() {
    ffi_guard(move || {
        TRACING_ONCE.call_once(|| {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::builder()
                        .with_default_directive(LevelFilter::INFO.into())
                        .from_env_lossy(),
                )
                .init();
        });
    })
}

/// Initialize a new Tailscale device.
///
/// `config` is the configuration with which to initialize the device. You may pass `NULL`, and a
/// default ephemeral configuration will be used.
///
/// `auth_token` is an optional auth token (you may pass `NULL`) that is used to authenticate the
/// device if required. If you pass `NULL`, the credentials in `config_path` must already be
/// authorized to make a successful connection.
///
/// Returns `NULL` on error, including when `auth_token` is not valid UTF-8, when any string field
/// of `config` (`control_server_url`, `hostname`, `client_name`, `exit_node`, or any entry of
/// `tags` or `advertise_routes`) is not valid UTF-8, when `control_server_url` is non-empty and
/// malformed, or when an `advertise_routes` entry is not a valid CIDR prefix.
///
/// # Safety
///
/// `auth_token`  must be able to be read according to [`CStr`] rules, i.e.
/// it must be NUL-terminated and valid for reading up to and including the NUL.
/// The string fields of `config` may be `NULL`, but if they are not, they must
/// obey the same invariants.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_init(
    config: Option<&config::config>,
    auth_token: *const c_char,
) -> Option<Box<device>> {
    ffi_guard(move || {
        ts_init_tracing();

        let config = match config {
            Some(cfg) => match unsafe { cfg.to_ts_config() } {
                Ok(cfg) => cfg,
                Err(_) => return None, // already logged by `to_ts_config`
            },
            None => Default::default(),
        };

        // SAFETY: CStr invariants maintained by function precondition.
        let auth_token = match unsafe { util::opt_str(auth_token) } {
            Ok(tok) => tok.map(ToOwned::to_owned),
            Err(e) => {
                tracing::error!(err = %e, "ts_init: auth_token is not valid UTF-8");
                return None;
            }
        };

        match TOKIO_RUNTIME.block_on(tailscale::Device::new(&config, auth_token)) {
            Ok(dev) => Some(Box::new(device::new(dev, None))),
            Err(e) => {
                tracing::error!(err = %e, "ts_init failed");
                None
            }
        }
    })
}

/// Initialize a new Tailscale device with a default configuration using the given key file for the
/// key state. The file is created with new keys if it doesn't exist, and any subsequent node key
/// rotation accepted by control is persisted back to the same file.
///
/// `auth_token` is an optional auth token (you may pass `NULL`) that is used to authenticate the
/// device if required. If you pass `NULL`, the credentials in `key_file` must already be
/// authorized to make a successful connection.
///
/// Returns `NULL` on error, including when `key_file` is `NULL`, when `key_file` or `auth_token`
/// is not valid UTF-8, or when loading the key file fails.
///
/// # Safety
///
/// `auth_token` and `key_file` must be able to be read according to [`CStr`] rules, i.e.
/// they must be NUL-terminated and valid for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_init_from_key_file(
    key_file: *const c_char,
    auth_token: *const c_char,
) -> Option<Box<device>> {
    ffi_guard(move || {
        ts_init_tracing();

        if key_file.is_null() {
            tracing::error!("ts_init_from_key_file: key_file is null");
            return None;
        }

        // SAFETY: CStr invariants maintained by function precondition.
        let Some(path_str) = (unsafe { util::str(key_file) }) else {
            tracing::error!("ts_init_from_key_file: key_file is not valid UTF-8");
            return None;
        };
        let path = PathBuf::from(path_str);

        // SAFETY: CStr invariants maintained by function precondition.
        let auth_token = match unsafe { util::opt_str(auth_token) } {
            Ok(tok) => tok.map(ToOwned::to_owned),
            Err(e) => {
                tracing::error!(err = %e, "ts_init_from_key_file: auth_token is not valid UTF-8");
                return None;
            }
        };

        TOKIO_RUNTIME.block_on(async move {
            let (config, key_lease) = match key_file_config(&path).await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::error!(err = %e, "ts_init_from_key_file: loading key file failed");
                    return None;
                }
            };

            let dev = match tailscale::Device::new(&config, auth_token).await {
                Ok(dev) => dev,
                Err(e) => {
                    tracing::error!(err = %e, "ts_init_from_key_file failed");
                    return None;
                }
            };

            let writer = key_lease.spawn_writer(dev.watch_key_state());
            Some(Box::new(device::new(dev, Some(writer))))
        })
    })
}

/// Deinitialize and shut down a Tailscale device, draining any pending key-file write. SSH servers
/// on it stop first.
#[unsafe(no_mangle)]
pub extern "C" fn ts_deinit(dev: Box<device>) {
    ffi_guard(move || {
        let device {
            mut inner,
            key_writer,
            ssh,
        } = *dev;
        for server in ssh.into_inner().unwrap_or_else(|e| e.into_inner()) {
            server.abort();
        }
        // An SSH session may hold the device past the limit. The device ends all the same.
        inner.stop();
        let deadline = tokio::time::Instant::now() + DEINIT_SHUTDOWN_TIMEOUT;
        let shutdown = async move {
            // A stopped SSH server lets go of the device once the runtime has dropped its tasks.
            let reclaim = async {
                loop {
                    match Arc::try_unwrap(inner) {
                        Ok(dev) => return dev,
                        Err(shared) => inner = shared,
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            match tokio::time::timeout_at(deadline, reclaim).await {
                Ok(dev) => {
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    dev.shutdown(Some(left)).await
                }
                Err(_) => {
                    tracing::error!("ts_deinit: an SSH session still uses the device");
                    false
                }
            }
        };
        TOKIO_RUNTIME.block_on(tailscale::config::shutdown_and_drain(
            shutdown,
            key_writer,
            Some(DEINIT_SHUTDOWN_TIMEOUT),
        ));
    })
}

/// Get the IPv4 address of the Tailscale node, blocking until it's available.
///
/// Returns a negative number on error.
#[unsafe(no_mangle)]
pub extern "C" fn ts_ipv4_addr(dev: &device, dst: &mut in_addr_t) -> ffi::c_int {
    ffi_guard(move || {
        let addr = match TOKIO_RUNTIME.block_on(dev.inner.ipv4_addr()) {
            Ok(addr) => addr,
            Err(e) => {
                tracing::error!(error = %e, "getting ipv4");
                return -1;
            }
        };

        dst.0 = addr.octets();

        0
    })
}

/// Get the IPv6 address of the Tailscale node, blocking until it's available.
///
/// Returns a negative number on error.
#[unsafe(no_mangle)]
pub extern "C" fn ts_ipv6_addr(dev: &device, dst: &mut in6_addr_t) -> ffi::c_int {
    ffi_guard(move || {
        let addr = match TOKIO_RUNTIME.block_on(dev.inner.ipv6_addr()) {
            Ok(addr) => addr,
            Err(e) => {
                tracing::error!(error = %e, "getting ipv6");
                return -1;
            }
        };

        dst.0 = addr.segments();

        0
    })
}

/// Get the IPv4 address of a specified peer by name.
///
/// `peer_name` can be a fully-qualified name (`$HOST.tail1234.ts.net`) or an unqualified
/// hostname (`$HOST`). The first match is returned: shared-in nodes may cause ambiguity
/// when unqualified hostnames are used.
///
/// Returns a negative number if there was an error, zero if no match was found, and a
/// positive number if `addr` has been populated with the address for the requested peer.
///
/// # Safety
///
/// `peer_name` must be able to be read according to [`CStr`] rules, i.e.
/// it must be NUL-terminated and valid for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_peer_ipv4_addr(
    dev: &device,
    peer_name: *const c_char,
    addr: &mut in_addr_t,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        unsafe {
            _peer_by_addr(dev, peer_name, |n| {
                *addr = n.tailnet_address.ipv4.addr().into();
            })
        }
    })
}

/// Get the IPv6 address of a specified peer by name.
///
/// `peer_name` can be a fully-qualified name (`$HOST.tail1234.ts.net`) or an unqualified
/// hostname (`$HOST`). The first match is returned: shared-in nodes may cause ambiguity
/// when unqualified hostnames are used.
///
/// Returns a negative number if there was an error, zero if no match was found, and a
/// positive number if `addr` has been populated with the address for the requested peer.
///
/// # Safety
///
/// `peer_name` must be able to be read according to [`CStr`] rules, i.e.
/// it must be NUL-terminated and valid for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_peer_ipv6_addr(
    dev: &device,
    peer_name: *const c_char,
    addr: &mut in6_addr_t,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        unsafe {
            _peer_by_addr(dev, peer_name, |n| {
                *addr = n.tailnet_address.ipv6.addr().into();
            })
        }
    })
}

/// # Safety
///
/// `peer_name` must be able to be read according to [`CStr`] rules, i.e.
/// it must be NUL-terminated and valid for reading up to and including the NUL.
unsafe fn _peer_by_addr(
    dev: &device,
    peer_name: *const c_char,
    on_node_info: impl FnOnce(&tailscale::NodeInfo),
) -> ffi::c_int {
    // SAFETY: ensured by function precondition
    let name = unsafe { CStr::from_ptr(peer_name) };

    let Ok(name) = name.to_str() else {
        tracing::error!("peer name: invalid utf-8");
        return -1;
    };

    match TOKIO_RUNTIME.block_on(dev.inner.peer_by_name(name)) {
        Ok(Some(node)) => {
            on_node_info(&node);
            1
        }

        Ok(None) => 0,

        Err(e) => {
            tracing::error!(error = %e, "looking up peer");
            -1
        }
    }
}

/// Resolve a tailnet peer (or this node) by MagicDNS `name` to its tailnet IPv4 address.
///
/// This is an in-process netmap lookup (no DNS server); only MagicDNS names are resolved. IPv6 is
/// never returned.
///
/// Returns a negative number on error, zero if no tailnet node has that name, and a positive
/// number if `addr` has been populated with the resolved IPv4 address.
///
/// # Safety
///
/// `name` must be able to be read according to [`CStr`] rules, i.e. it must be NUL-terminated and
/// valid for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_resolve(
    dev: &device,
    name: *const c_char,
    addr: &mut in_addr_t,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        let Some(name) = (unsafe { util::str(name) }) else {
            tracing::error!("resolve: name is null or invalid utf-8");
            return -1;
        };

        match TOKIO_RUNTIME.block_on(dev.inner.resolve(name)) {
            Ok(Some(ipv4)) => {
                *addr = ipv4.into();
                1
            }
            Ok(None) => 0,
            Err(e) => {
                tracing::error!(error = %e, "resolve");
                -1
            }
        }
    })
}

/// Ping a tailnet peer over the overlay with an ICMPv4 or ICMPv6 echo, returning the round-trip
/// time.
///
/// `dst` is the destination address (only its IP is used; the port is ignored). `timeout_ms` is
/// the timeout in milliseconds. On success the round-trip time in milliseconds is written to `rtt_ms`.
///
/// Returns 0 on success, a negative number on error (timeout, IPv6 destination without IPv6
/// enabled, or a dataplane error). `rtt_ms` is only written on success.
///
/// # Safety
///
/// `dst` must be a valid [`sockaddr`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_ping(
    dev: &device,
    dst: &sockaddr,
    timeout_ms: u64,
    rtt_ms: &mut u64,
) -> ffi::c_int {
    ffi_guard(move || {
        let Ok(dst): Result<SocketAddr, _> = dst.try_into() else {
            tracing::error!("ping: invalid sockaddr");
            return -1;
        };

        match TOKIO_RUNTIME.block_on(dev.inner.ping(dst.ip(), Duration::from_millis(timeout_ms))) {
            Ok(rtt) => {
                *rtt_ms = rtt.as_millis() as u64;
                0
            }
            Err(e) => {
                tracing::error!(err = %e, "ping");
                -1
            }
        }
    })
}

/// Ping `dst` using any Tailscale ping type (`"disco"`, `"TSMP"`, `"ICMP"`, or `"peerapi"`),
/// returning Go's `PingResult` as JSON.
///
/// `dst` is the destination address (only its IP is used; the port is ignored). It may be a direct
/// tailnet peer IP or an address behind a subnet router or active exit node (for `disco`, `TSMP`,
/// and `ICMP`). `ping_type` is matched case-insensitively against `"disco"`, `"TSMP"`, `"ICMP"`,
/// and `"peerapi"`. `timeout_ms` is the timeout in milliseconds.
///
/// Returns 0 and writes a newly-allocated, NUL-terminated JSON object to `*out` (free it with
/// [`ts_string_free`]) with fields `ip`, `node_ip`, `node_name`, `err`, `latency_seconds`,
/// `endpoint`, `peer_relay`, `derp_region_id`, `derp_region_code`, `peer_api_port` (from a TSMP
/// answer), `peer_api_url` (what a `peerapi` ping reached), and `is_local_ip`. Look at `err` first:
/// a ping that could not be done still returns 0 and says why there, as in Go, for example when no
/// peer has the address. For this device's own address, `is_local_ip` is true as well.
///
/// Returns -1 and leaves `*out` set to `NULL` when no answer came within `timeout_ms`, and on
/// invalid arguments or an internal error. The log says which. A `peerapi` ping that got no answer
/// may instead return 0 with `err` set.
///
/// This may be called from any thread while `dev` stays live. `dst` and `ping_type` are only read
/// during the call.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle. `dst` must be `NULL` or a valid [`sockaddr`].
/// `ping_type` must be `NULL`, or NUL-terminated and valid for reading up to and including the NUL.
/// `out` must be `NULL` or a valid, writable pointer to a `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_ping_typed(
    dev: Option<&device>,
    dst: Option<&sockaddr>,
    ping_type: *const c_char,
    timeout_ms: u64,
    out: *mut *mut c_char,
) -> ffi::c_int {
    // SAFETY: null or writable by precondition.
    let out = unsafe { ipn::out_string(out) };
    ffi_guard(move || {
        let (Some(dev), Some(dst), Some(out)) = (dev, dst, out) else {
            tracing::error!("ping_typed: dev, dst or out is null");
            return -1;
        };
        // SAFETY: ensured by function precondition.
        let Some(ping_type_str) = (unsafe { util::str(ping_type) }) else {
            tracing::error!("ping_typed: ping_type is null or invalid utf-8");
            return -1;
        };
        let Some(ping_type) = parse_ping_type(ping_type_str) else {
            tracing::error!("ping_typed: unknown ping type");
            return -1;
        };
        let Ok(dst): Result<SocketAddr, _> = dst.try_into() else {
            tracing::error!("ping_typed: invalid sockaddr");
            return -1;
        };
        match TOKIO_RUNTIME.block_on(dev.inner.ping_typed(
            dst.ip(),
            ping_type,
            Duration::from_millis(timeout_ms),
        )) {
            Ok(result) => {
                *out = into_c_string(ping_result_json(&result).to_string());
                if out.is_null() { -1 } else { 0 }
            }
            Err(e) => {
                tracing::error!(err = %e, "ping_typed");
                -1
            }
        }
    })
}

fn parse_ping_type(s: &str) -> Option<tailscale::PingType> {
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

fn ping_result_json(r: &tailscale::PingResult) -> serde_json::Value {
    serde_json::json!({
        "ip": r.ip,
        "node_ip": r.node_ip,
        "node_name": r.node_name,
        "err": r.err,
        "latency_seconds": r.latency_seconds,
        "endpoint": r.endpoint,
        "peer_relay": r.peer_relay,
        "derp_region_id": r.derp_region_id,
        "derp_region_code": r.derp_region_code,
        "peer_api_port": r.peer_api_port,
        "peer_api_url": r.peer_api_url,
        "is_local_ip": r.is_local_ip,
    })
}

/// Free a C string previously allocated and returned by this library (e.g. by [`ts_metrics`],
/// [`ts_fetch_id_token`], [`ts_tka_status`], or `ts_taildrop_waiting_files`).
///
/// Passing `NULL` is a no-op. Each returned string must be freed at most once, and only with this
/// function — do not call the C library `free` on it.
///
/// # Safety
///
/// `s` must be either `NULL` or a pointer obtained from one of this library's string-returning
/// functions and not yet freed. It must not be used after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_string_free(s: *mut c_char) {
    ffi_guard(move || {
        if s.is_null() {
            return;
        }
        // SAFETY: by precondition, `s` came from `CString::into_raw` in this library and has not been
        // freed, so reconstituting the `CString` (which frees on drop) is sound.
        drop(unsafe { CString::from_raw(s) });
    })
}

/// Helper: allocate a C string from a Rust `String`, returning a pointer that the caller must free
/// with [`ts_string_free`]. Returns null if the string contains an interior NUL.
pub(crate) fn into_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(e) => {
            tracing::error!(err = %e, "string contains interior NUL");
            std::ptr::null_mut()
        }
    }
}

/// Request an OIDC **ID token** from control for this node, scoped to `audience` (like `tailscale`'s
/// `id-token` LocalAPI).
///
/// On success, writes a newly-allocated, NUL-terminated JWT string to `*out` and returns 0; the
/// caller must free it with [`ts_string_free`]. On error, writes `NULL` to `*out` and returns a
/// negative number (the underlying [`IdTokenError`](tailscale::IdTokenError) is logged via
/// `tracing`).
///
/// # Safety
///
/// `audience` must be readable per [`CStr`] rules (NUL-terminated, valid up to and including the
/// NUL). `out` must be a valid, writable pointer to a `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_fetch_id_token(
    dev: &device,
    audience: *const c_char,
    out: *mut *mut c_char,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        let Some(audience) = (unsafe { util::str(audience) }) else {
            tracing::error!("fetch_id_token: audience is null or invalid utf-8");
            return -1;
        };

        match TOKIO_RUNTIME.block_on(dev.inner.fetch_id_token(audience)) {
            Ok(jwt) => {
                let ptr = into_c_string(jwt);
                if ptr.is_null() {
                    return -1;
                }
                // SAFETY: `out` is a valid writable pointer by precondition.
                unsafe { *out = ptr };
                0
            }
            Err(e) => {
                tracing::error!(err = %e, "fetch_id_token");
                // SAFETY: `out` is a valid writable pointer by precondition.
                unsafe { *out = std::ptr::null_mut() };
                -1
            }
        }
    })
}

/// Snapshot this node's client metrics in Prometheus text exposition format (like Go Tailscale's
/// `clientmetric` registry).
///
/// Returns a newly-allocated, NUL-terminated string the caller must free with [`ts_string_free`].
/// Returns `NULL` only if the rendered metrics contain an interior NUL (never expected). The
/// registry is process-global, so the output covers every device in the process.
#[unsafe(no_mangle)]
pub extern "C" fn ts_metrics(dev: &device) -> *mut c_char {
    ffi_guard(move || into_c_string(dev.inner.metrics()))
}

/// This node's key-expiry instant as Unix seconds (`Node.KeyExpiry` in Go).
///
/// On success returns 0 and sets `*out_has` to 1 with `*out_unix` populated if the key has an
/// expiry, or `*out_has` to 0 (and leaves `*out_unix` untouched) if the key never expires. Returns
/// a negative number on error (and writes nothing).
///
/// # Safety
///
/// `out_unix` and `out_has` must be valid, writable pointers.
#[unsafe(no_mangle)]
pub extern "C" fn ts_self_key_expiry_unix(
    dev: &device,
    out_unix: &mut i64,
    out_has: &mut ffi::c_int,
) -> ffi::c_int {
    ffi_guard(
        move || match TOKIO_RUNTIME.block_on(dev.inner.self_key_expiry_unix()) {
            Ok(Some(unix)) => {
                *out_unix = unix;
                *out_has = 1;
                0
            }
            Ok(None) => {
                *out_has = 0;
                0
            }
            Err(e) => {
                tracing::error!(err = %e, "self_key_expiry_unix");
                -1
            }
        },
    )
}

/// Whether this node's key has expired as of now (`!KeyExpiry.IsZero() && KeyExpiry.Before(now)` in
/// Go). A key with no expiry is never expired.
///
/// On success returns 0 and sets `*out` to 1 if expired, 0 otherwise. Returns a negative number on
/// error.
///
/// # Safety
///
/// `out` must be a valid, writable pointer.
#[unsafe(no_mangle)]
pub extern "C" fn ts_self_key_expired(dev: &device, out: &mut ffi::c_int) -> ffi::c_int {
    ffi_guard(
        move || match TOKIO_RUNTIME.block_on(dev.inner.self_key_expired()) {
            Ok(expired) => {
                *out = expired as ffi::c_int;
                0
            }
            Err(e) => {
                tracing::error!(err = %e, "self_key_expired");
                -1
            }
        },
    )
}

/// Fetch the current Tailnet Lock (TKA) status pushed by control, if any.
///
/// On success returns 0 and writes a newly-allocated JSON object to `*out` of the form
/// `{"enabled":<bool>,"disabled":<bool>,"head":"<base32>"}` (the caller frees it with
/// [`ts_string_free`]). When control has sent no TKA status, returns 0 and writes the JSON
/// `null`. Returns a negative number on error (and writes `NULL` to `*out`).
///
/// # Safety
///
/// `out` must be a valid, writable pointer to a `char *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_tka_status(dev: &device, out: *mut *mut c_char) -> ffi::c_int {
    ffi_guard(move || {
        match TOKIO_RUNTIME.block_on(dev.inner.tka_status()) {
            Ok(status) => {
                let json = match status {
                    Some(s) => format!(
                        "{{\"enabled\":{},\"disabled\":{},\"head\":{:?}}}",
                        s.is_enabled(),
                        s.disabled,
                        s.head
                    ),
                    None => "null".to_owned(),
                };
                let ptr = into_c_string(json);
                if ptr.is_null() {
                    return -1;
                }
                // SAFETY: `out` is a valid writable pointer by precondition.
                unsafe { *out = ptr };
                0
            }
            Err(e) => {
                tracing::error!(err = %e, "tka_status");
                // SAFETY: `out` is a valid writable pointer by precondition.
                unsafe { *out = std::ptr::null_mut() };
                -1
            }
        }
    })
}

/// Send a local file to a tailnet peer via Taildrop (Go `PushFile` / `tailscale file cp`).
///
/// Looks up `peer_name` (a MagicDNS name) in the netmap, opens `src_path` as a local file, and
/// streams its full contents to the peer's peerAPI as `file_name` over the encrypted overlay (never
/// a host socket). The destination is derived solely from the resolved peer's own node record.
///
/// Returns 0 on success, a positive number (1) if no peer matched `peer_name`, and a negative
/// number on error (invalid input, file open failure, or transfer failure — logged via `tracing`).
///
/// # Safety
///
/// `peer_name`, `file_name`, and `src_path` must each be readable per [`CStr`] rules (NUL-
/// terminated, valid up to and including the NUL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_send_file(
    dev: &device,
    peer_name: *const c_char,
    file_name: *const c_char,
    src_path: *const c_char,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        let (Some(peer_name), Some(file_name), Some(src_path)) = (unsafe {
            (
                util::str(peer_name),
                util::str(file_name),
                util::str(src_path),
            )
        }) else {
            tracing::error!("send_file: a string argument is null or invalid utf-8");
            return -1;
        };

        let peer = match TOKIO_RUNTIME.block_on(dev.inner.peer_by_name(peer_name)) {
            Ok(Some(peer)) => peer,
            Ok(None) => return 1,
            Err(e) => {
                tracing::error!(err = %e, "send_file: peer lookup");
                return -1;
            }
        };

        TOKIO_RUNTIME.block_on(async {
            let file = match tokio::fs::File::open(src_path).await {
                Ok(f) => f,
                Err(e) => {
                    tracing::error!(err = %e, "send_file: open source");
                    return -1;
                }
            };
            let len = match file.metadata().await {
                Ok(m) => m.len(),
                Err(e) => {
                    tracing::error!(err = %e, "send_file: stat source");
                    return -1;
                }
            };
            match dev.inner.send_file(&peer, file_name, len, file).await {
                Ok(()) => 0,
                Err(e) => {
                    tracing::error!(err = %e, "send_file");
                    -1
                }
            }
        })
    })
}

#[cfg(test)]
mod key_writer_tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ts-ffi-keysave-{label}-{}-{id}",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn key_file_writer_commits_latest_rotation_and_drains() {
        let dir = unique_temp_dir("commits");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let lease = tailscale::config::KeyFileLease::acquire(&path).expect("acquire lease");
        let boot = lease
            .load(Default::default())
            .await
            .expect("create fresh key file");
        let (tx, rx) = tokio::sync::watch::channel(boot.clone());
        let writer = lease.spawn_writer(rx);

        let mut rotated = boot.clone();
        rotated.rotate_node_key();
        assert!(rotated.old_node_key.is_some());
        tx.send_replace(rotated.clone());

        let mut cleared = rotated.clone();
        cleared.old_node_key = None;
        tx.send_replace(cleared.clone());
        drop(tx);

        assert!(
            tailscale::config::shutdown_and_drain(
                async { true },
                Some(writer),
                Some(Duration::from_secs(5))
            )
            .await
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let on_disk =
            tailscale::config::load_key_file(&path, tailscale::config::BadFormatBehavior::Error)
                .await
                .expect("reload rotated key file");
        assert_eq!(on_disk.node_key.public_key(), cleared.node_key.public_key());
        assert_eq!(on_disk.old_node_key, None);
        assert_eq!(
            on_disk.machine_key.public_key(),
            boot.machine_key.public_key()
        );

        drop(std::fs::remove_dir_all(&dir));
    }

    #[tokio::test]
    async fn key_file_writer_retries_after_transient_write_failure() {
        let dir = unique_temp_dir("retry");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let lease = tailscale::config::KeyFileLease::acquire(&path).expect("acquire lease");
        let boot = lease
            .load(Default::default())
            .await
            .expect("create fresh key file");
        let (tx, rx) = tokio::sync::watch::channel(boot.clone());
        let writer = lease.spawn_writer(rx);

        // Remove the parent directory so the first rotation save fails.
        std::fs::remove_dir_all(&dir).unwrap();

        let mut k2 = boot.clone();
        k2.rotate_node_key();
        tx.send_replace(k2);
        writer.wait_for_failure().await;

        // Recreate the directory and publish a third key; the writer must recover and persist it.
        std::fs::create_dir_all(&dir).unwrap();
        let mut k3 = boot.clone();
        k3.rotate_node_key();
        k3.old_node_key = None;
        tx.send_replace(k3.clone());
        drop(tx);

        assert!(
            tailscale::config::shutdown_and_drain(
                async { true },
                Some(writer),
                Some(Duration::from_secs(5))
            )
            .await
        );

        let on_disk =
            tailscale::config::load_key_file(&path, tailscale::config::BadFormatBehavior::Error)
                .await
                .expect("reload key file after retry");
        assert_eq!(on_disk.node_key.public_key(), k3.node_key.public_key());
        assert_eq!(on_disk.old_node_key, None);

        drop(std::fs::remove_dir_all(&dir));
    }

    #[tokio::test]
    async fn shutdown_and_drain_returns_false_without_waiting_when_shutdown_fails() {
        let dir = unique_temp_dir("timeout");
        let path = dir.join("keys.json");
        let lease = tailscale::config::KeyFileLease::acquire(&path).expect("acquire lease");
        let (tx, rx) = tokio::sync::watch::channel(ts_keys::PersistState::default());
        let writer = lease.spawn_writer(rx);

        // `tx` is still alive, so awaiting `writer` would block until the 5s drain deadline and
        // trip the much shorter outer timeout if `shutdown_and_drain` did not short-circuit on
        // `stopped == false`.
        let stopped = tokio::time::timeout(
            Duration::from_millis(250),
            tailscale::config::shutdown_and_drain(
                async { false },
                Some(writer),
                Some(Duration::from_secs(5)),
            ),
        )
        .await
        .expect("failed shutdown must not wait for the writer drain deadline");
        assert!(!stopped);

        drop(tx);
    }

    #[tokio::test]
    async fn key_file_config_keeps_the_ffi_client_name_and_the_whole_identity() {
        let dir = unique_temp_dir("config");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let created = tailscale::config::load_key_file(&path, Default::default())
            .await
            .expect("create fresh key file");
        let (config, lease) = key_file_config(&path).await.expect("load key file config");
        assert!(lease.path().is_absolute());
        // The `ts_init` path names the client `ts_ffi` by default; the key-file path must too.
        assert_eq!(config.client_name.as_deref(), Some("ts_ffi"));
        assert_eq!(
            config.key_state.node_key.public_key(),
            created.node_key.public_key()
        );
        assert_eq!(
            config.key_state.machine_key.public_key(),
            created.machine_key.public_key()
        );

        // A second device cannot acquire the same key-file destination while the first holds it.
        assert_eq!(
            key_file_config(&path).await.err(),
            Some(tailscale::Error::ProfileBusy)
        );
        drop(lease);

        // A file that does not parse is refused, never replaced with fresh keys.
        std::fs::write(&path, b"not json").unwrap();
        assert!(key_file_config(&path).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"not json");

        drop(std::fs::remove_dir_all(&dir));
    }

    #[tokio::test]
    async fn key_file_writer_retries_last_failed_rotation_without_another_update() {
        let dir = unique_temp_dir("retry-last");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let lease = tailscale::config::KeyFileLease::acquire(&path).expect("acquire lease");
        let boot = lease
            .load(Default::default())
            .await
            .expect("create fresh key file");
        let (tx, rx) = tokio::sync::watch::channel(boot.clone());
        let writer = lease.spawn_writer(rx);

        std::fs::remove_dir_all(&dir).unwrap();
        let mut k2 = boot.clone();
        k2.rotate_node_key();
        tx.send_replace(k2.clone());
        writer.wait_for_failure().await;

        std::fs::create_dir_all(&dir).unwrap();
        drop(tx);

        assert!(
            tailscale::config::shutdown_and_drain(
                async { true },
                Some(writer),
                Some(Duration::from_secs(5))
            )
            .await
        );
        let on_disk =
            tailscale::config::load_key_file(&path, tailscale::config::BadFormatBehavior::Error)
                .await
                .expect("reload key file after retry without new update");
        assert_eq!(on_disk.node_key.public_key(), k2.node_key.public_key());

        drop(std::fs::remove_dir_all(&dir));
    }

    #[tokio::test]
    async fn key_file_writer_reports_failure_when_final_save_cannot_commit() {
        let dir = unique_temp_dir("fail-final");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let lease = tailscale::config::KeyFileLease::acquire(&path).expect("acquire lease");
        let boot = lease
            .load(Default::default())
            .await
            .expect("create fresh key file");
        let (tx, rx) = tokio::sync::watch::channel(boot.clone());
        let writer = lease.spawn_writer(rx);

        std::fs::remove_dir_all(&dir).unwrap();
        let mut k2 = boot.clone();
        k2.rotate_node_key();
        tx.send_replace(k2);
        drop(tx);

        assert!(
            !tailscale::config::shutdown_and_drain(
                async { true },
                Some(writer),
                Some(Duration::from_secs(5))
            )
            .await,
            "drain must report failure when the final rotation cannot be saved"
        );
    }

    #[test]
    fn init_from_key_file_rejects_null_path() {
        // SAFETY: passing NULL is explicitly guarded by `ts_init_from_key_file`.
        let dev = unsafe { ts_init_from_key_file(std::ptr::null(), std::ptr::null()) };
        assert!(dev.is_none());
    }

    #[test]
    fn ping_typed_validates_arguments_and_serializes_result() {
        let addr: sockaddr = SocketAddr::from(([100, 64, 0, 2], 0)).into();
        let mut out: *mut c_char = std::ptr::dangling_mut();
        // SAFETY: NULL handles/strings are allowed and `out` is writable.
        unsafe {
            assert_eq!(
                ts_ping_typed(None, Some(&addr), c"disco".as_ptr(), 100, &mut out),
                -1
            );
            assert!(out.is_null());
        }

        assert_eq!(parse_ping_type("disco"), Some(tailscale::PingType::Disco));
        assert_eq!(parse_ping_type("TSMP"), Some(tailscale::PingType::Tsmp));
        assert_eq!(parse_ping_type("tsmp"), Some(tailscale::PingType::Tsmp));
        assert_eq!(parse_ping_type("ICMP"), Some(tailscale::PingType::Icmp));
        assert_eq!(parse_ping_type("icmp"), Some(tailscale::PingType::Icmp));
        assert_eq!(
            parse_ping_type("peerapi"),
            Some(tailscale::PingType::PeerApi)
        );
        assert_eq!(parse_ping_type("unknown"), None);
        assert_eq!(parse_ping_type(""), None);

        let res = tailscale::PingResult {
            ip: "10.0.0.7".to_owned(),
            node_ip: "100.64.0.2".to_owned(),
            node_name: "peer".to_owned(),
            err: "why".to_owned(),
            latency_seconds: 0.0125,
            endpoint: "192.0.2.1:41641".to_owned(),
            peer_relay: "192.0.2.2:7777:vni:3".to_owned(),
            derp_region_id: 1,
            derp_region_code: "nyc".to_owned(),
            peer_api_port: 4242,
            peer_api_url: "http://100.64.0.2:4242".to_owned(),
            is_local_ip: true,
        };
        assert_eq!(
            ping_result_json(&res),
            serde_json::json!({
                "ip": "10.0.0.7",
                "node_ip": "100.64.0.2",
                "node_name": "peer",
                "err": "why",
                "latency_seconds": 0.0125,
                "endpoint": "192.0.2.1:41641",
                "peer_relay": "192.0.2.2:7777:vni:3",
                "derp_region_id": 1,
                "derp_region_code": "nyc",
                "peer_api_port": 4242,
                "peer_api_url": "http://100.64.0.2:4242",
                "is_local_ip": true,
            })
        );
    }

    #[test]
    fn ping_typed_and_status_calls_on_offline_device() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "key_writer_tests::ping_typed_and_status_calls_on_offline_device_child",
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
    #[ignore = "run by its parent, in a process with the experiment opt-in"]
    fn ping_typed_and_status_calls_on_offline_device_child() {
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

        let addr: sockaddr = SocketAddr::from(([100, 64, 0, 2], 0)).into();
        let mut out: *mut c_char = std::ptr::dangling_mut();

        // SAFETY: `dev` and `addr` are live; `out` is writable.
        unsafe {
            // Invalid ping types, NULL, and invalid UTF-8 are refused.
            assert_eq!(
                ts_ping_typed(Some(&dev), Some(&addr), std::ptr::null(), 100, &mut out),
                -1
            );
            assert!(out.is_null());
            assert_eq!(
                ts_ping_typed(Some(&dev), Some(&addr), c"\xff".as_ptr(), 100, &mut out),
                -1
            );
            assert!(out.is_null());
            assert_eq!(
                ts_ping_typed(Some(&dev), Some(&addr), c"bogus".as_ptr(), 100, &mut out),
                -1
            );
            assert!(out.is_null());
            assert_eq!(
                ts_ping_typed(Some(&dev), None, c"disco".as_ptr(), 100, &mut out),
                -1
            );
            assert!(out.is_null());

            // A valid typed ping against an offline device times out cleanly, returning -1 and
            // leaving `*out` NULL.
            out = std::ptr::dangling_mut();
            assert_eq!(
                ts_ping_typed(Some(&dev), Some(&addr), c"disco".as_ptr(), 100, &mut out),
                -1
            );
            assert!(out.is_null());

            // Engine status succeeds on a live offline device (reads dataplane + multiderp).
            out = std::ptr::dangling_mut();
            assert_eq!(ts_engine_status(Some(&dev), &mut out), 0);
            assert!(!out.is_null());
            let body = CString::from_raw(out).into_string().unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["rx_bytes"], 0);
            assert_eq!(parsed["tx_bytes"], 0);
            assert_eq!(parsed["live_derps"], 0);

            // Client version is not yet sent by control (returns 1, out = NULL).
            out = std::ptr::dangling_mut();
            assert_eq!(ts_client_version(Some(&dev), &mut out), 1);
            assert!(out.is_null());
        }

        assert!(!dev.inner.auto_update_check());
        assert_eq!(status::ts_set_auto_update_check(Some(&dev), true), 0);
        assert!(dev.inner.auto_update_check());

        let watcher = ts_watch_client_version(Some(&dev)).expect("watcher");
        out = std::ptr::dangling_mut();
        // SAFETY: `watcher` is live and `out` is writable.
        assert_eq!(
            unsafe { ts_client_version_next(Some(&watcher), 10, &mut out) },
            0
        );
        assert!(out.is_null());
        ts_client_version_close(Some(watcher));

        ts_deinit(dev);
    }
}

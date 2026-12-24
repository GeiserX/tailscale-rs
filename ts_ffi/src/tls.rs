//! TLS / Serve / Funnel marshaling for the C FFI.
//!
//! ## Default build vs `acme` feature
//!
//! Without the `acme` feature, [`ts_get_certificate`] and [`ts_listen_tls`] fail closed with
//! `CertError::Unimplemented` / `NotTailnetName`. They never self-sign and never return a
//! placeholder.
//!
//! With the `acme` feature (`TAILSCALE_ACME` in `tailscale.h`), certificate issuance runs through
//! the engine's ACME DNS-01 client and exposes:
//! - [`ts_get_cert_pair`] + [`ts_cert_pair_free`] for retrieving the node's PEM certificate chain
//!   and private key with explicit C ownership and private-key zeroization on free;
//! - [`ts_listen_tls_listener`] and [`ts_listen_funnel`] + [`ts_funnel_accept`] /
//!   [`ts_funnel_stream_read`] / [`ts_funnel_stream_write`] / [`ts_funnel_stream_close`] /
//!   [`ts_funnel_close_listener`] for accepting TLS-terminated overlay and Funnel connections.
//!
//! Private key material is never logged on any path.

use std::ffi::{self, c_char};

use crate::{TOKIO_RUNTIME, device, ffi_guard, tcp::tcp_listener, util};

/// What a [`serve_config`] does with each decrypted stream.
#[repr(C)]
pub enum serve_target {
    /// Hand the accepted, decrypted stream back to the embedder.
    Accept = 0,
    /// Reverse-proxy the decrypted stream to the local address in [`serve_config::to`].
    Proxy = 1,
}

/// Configuration for terminating TLS on one tailnet port for one MagicDNS name.
///
/// Safe to zero-initialize: a zeroed struct has `kind == Accept`, `port == 0`, and null strings
/// (which fail validation, consistent with the fail-closed posture).
#[repr(C)]
pub struct serve_config {
    /// The MagicDNS name the certificate is for (e.g. `host.tailnet.ts.net`). Must be non-null.
    pub name: *const c_char,
    /// The tailnet (overlay) port to terminate TLS on.
    pub port: u16,
    /// What to do with each decrypted stream.
    pub kind: serve_target,
    /// For [`serve_target::Proxy`], the `host:port` to dial for the proxied backend. Ignored (and
    /// may be `NULL`) for [`serve_target::Accept`].
    pub to: *const c_char,
}

/// Parse a C [`serve_config`] into an owned [`tailscale::ServeConfig`].
///
/// # Safety
///
/// `cfg.name` (and `cfg.to`, when `cfg.kind == Proxy`) must be readable per [`std::ffi::CStr`].
unsafe fn parse_serve_config(cfg: &serve_config, caller: &str) -> Option<tailscale::ServeConfig> {
    // SAFETY: ensured by function precondition.
    let Some(name) = (unsafe { util::str(cfg.name) }) else {
        tracing::error!("{caller}: name is null or invalid utf-8");
        return None;
    };

    let target = match cfg.kind {
        serve_target::Accept => tailscale::ServeTarget::Accept,
        serve_target::Proxy => {
            // SAFETY: ensured by function precondition.
            let Some(to) = (unsafe { util::str(cfg.to) }) else {
                tracing::error!("{caller}: proxy target is null or invalid utf-8");
                return None;
            };
            tailscale::ServeTarget::Proxy { to: to.to_owned() }
        }
    };

    Some(tailscale::ServeConfig {
        name: name.to_owned(),
        port: cfg.port,
        target,
    })
}

/// Obtain a TLS certificate for a node's MagicDNS `name` (like `tsnet`'s `GetCertificate`).
///
/// Without the `acme` feature this always fails closed. With `acme`, this obtains (or reuses from
/// cache) a real certificate for `name`; to retrieve the PEM chain and private key, use
/// `ts_get_cert_pair`.
///
/// Returns 0 on success or a negative number on error. Never logs private key material.
///
/// # Safety
///
/// `name` must be able to be read according to [`std::ffi::CStr`] rules, i.e. it must be
/// NUL-terminated and valid for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_get_certificate(dev: &device, name: *const c_char) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        let Some(name) = (unsafe { util::str(name) }) else {
            tracing::error!("get_certificate: name is null or invalid utf-8");
            return -1;
        };

        match TOKIO_RUNTIME.block_on(dev.inner.get_certificate(name)) {
            Ok(_key) => 0,
            Err(e) => {
                tracing::error!(err = %e, "get_certificate failed");
                -1
            }
        }
    })
}

/// Legacy status-only TLS listen entry point.
///
/// Always returns `-1` because this signature cannot return a listener handle (never reports
/// success without a live listener). When built with the `acme` feature, call
/// `ts_listen_tls_listener` instead to bind and accept TLS connections.
///
/// # Safety
///
/// `cfg.name` (and `cfg.to`, when `cfg.kind == Proxy`) must be able to be read according to
/// [`std::ffi::CStr`] rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_listen_tls(dev: &device, cfg: &serve_config) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition.
        let Some(serve_cfg) = (unsafe { parse_serve_config(cfg, "listen_tls") }) else {
            return -1;
        };

        #[cfg(not(feature = "acme"))]
        {
            match TOKIO_RUNTIME.block_on(dev.inner.listen_tls(&serve_cfg)) {
                Ok(_acceptor) => {
                    tracing::error!(
                        "listen_tls: cannot return a listener handle; refusing to report success"
                    );
                    -1
                }
                Err(e) => {
                    tracing::error!(err = %e, "listen_tls failed");
                    -1
                }
            }
        }

        #[cfg(feature = "acme")]
        {
            drop((dev, serve_cfg));
            tracing::error!(
                "listen_tls cannot return a listener handle; use ts_listen_tls_listener"
            );
            -1
        }
    })
}

/// PEM certificate chain and private key owned by the C caller until freed with
/// [`ts_cert_pair_free`].
///
/// Both pointers are allocated by this library and must be released together via
/// [`ts_cert_pair_free`] — never pass them to `free()` or `ts_string_free()`.
/// `ts_cert_pair_free` overwrites `key_pem` bytes with zeros before deallocating and nulls both
/// pointers.
///
/// Do not change the strings, not even to wipe the key: the library finds the size of a buffer by its
/// NUL. Only one copy of this struct may be freed.
#[cfg(feature = "acme")]
#[repr(C)]
pub struct cert_pair {
    /// NUL-terminated PEM certificate chain (leaf + intermediates).
    pub cert_pem: *mut c_char,
    /// NUL-terminated PKCS#8 PEM private key. Secret — never log it.
    pub key_pem: *mut c_char,
}

/// Overwrite `buf` with zeros using volatile writes so the compiler cannot elide scrubbing a
/// secret key buffer before freeing it.
#[cfg(feature = "acme")]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a byte we own.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Pack `(cert_pem, key_pem)` into a [`cert_pair`], reserving space for the trailing NUL before
/// converting so `CString::new` does not reallocate an unscrubbed copy, and never logging
/// `key_pem` on error.
#[cfg(feature = "acme")]
fn pack_cert_pair(cert_pem: String, mut key_pem: String) -> Result<cert_pair, ()> {
    let Ok(cert_c) = std::ffi::CString::new(cert_pem) else {
        // SAFETY: zeroize secret buffer before dropping.
        zeroize_bytes(unsafe { key_pem.as_bytes_mut() });
        tracing::error!("get_cert_pair: certificate PEM contains interior NUL byte");
        return Err(());
    };
    let mut key_bytes = Vec::with_capacity(key_pem.len().saturating_add(1));
    key_bytes.extend_from_slice(key_pem.as_bytes());
    // SAFETY: zeroize original secret buffer before dropping.
    zeroize_bytes(unsafe { key_pem.as_bytes_mut() });
    drop(key_pem);

    if key_bytes.contains(&0) {
        zeroize_bytes(&mut key_bytes);
        tracing::error!("get_cert_pair: private key PEM contains interior NUL byte");
        return Err(());
    }
    let key_c = match std::ffi::CString::new(key_bytes) {
        Ok(c) => c,
        Err(e) => {
            let mut v = e.into_vec();
            zeroize_bytes(&mut v);
            tracing::error!("get_cert_pair: private key PEM could not be converted to C string");
            return Err(());
        }
    };
    Ok(cert_pair {
        cert_pem: cert_c.into_raw(),
        key_pem: key_c.into_raw(),
    })
}

/// Obtain a TLS certificate chain and private key PEM pair for `name` (Go
/// `LocalClient.CertPairWithValidity`).
///
/// `min_validity_secs` requests synchronous renewal if the cached certificate has fewer than that
/// many seconds remaining; pass `0` to accept any valid cached certificate (triggering background
/// renewal past 2/3 lifetime).
///
/// On success writes newly allocated, NUL-terminated PEM strings into `*out` and returns `0`. The
/// caller owns `*out` and must free it with [`ts_cert_pair_free`]. This call overwrites `*out` without
/// freeing what it holds, so free an earlier pair first. On error `*out` is zeroed to
/// `{ NULL, NULL }` and a negative value is returned. Private key material is never logged.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated UTF-8 C string. `out` must be non-null and valid for
/// writes of [`cert_pair`].
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_get_cert_pair(
    dev: &device,
    name: *const c_char,
    min_validity_secs: u64,
    out: *mut cert_pair,
) -> ffi::c_int {
    ffi_guard(move || {
        if out.is_null() {
            tracing::error!("get_cert_pair: out is null");
            return -1;
        }
        // SAFETY: `out` is non-null and valid for writes per precondition.
        unsafe {
            *out = cert_pair {
                cert_pem: core::ptr::null_mut(),
                key_pem: core::ptr::null_mut(),
            };
        }

        // SAFETY: ensured by function precondition.
        let Some(name) = (unsafe { util::str(name) }) else {
            tracing::error!("get_cert_pair: name is null or invalid utf-8");
            return -1;
        };

        let min_validity =
            (min_validity_secs > 0).then(|| std::time::Duration::from_secs(min_validity_secs));

        match TOKIO_RUNTIME.block_on(dev.inner.cert_pair(name, min_validity)) {
            Ok((cert_pem, key_pem)) => match pack_cert_pair(cert_pem, key_pem) {
                Ok(pair) => {
                    // SAFETY: `out` is non-null and valid for writes per precondition.
                    unsafe { *out = pair };
                    0
                }
                Err(()) => -1,
            },
            Err(e) => {
                tracing::error!(err = %e, "get_cert_pair failed");
                -1
            }
        }
    })
}

/// Free a [`cert_pair`] populated by [`ts_get_cert_pair`].
///
/// Scrubs `key_pem` bytes with zeros before freeing, releases both buffers, and resets both
/// pointers to `NULL` so repeated calls on the same struct are harmless. Passing `NULL` is a
/// no-op.
///
/// # Safety
///
/// If non-null, `pair` must point to a [`cert_pair`] whose non-null fields were returned by
/// [`ts_get_cert_pair`], have not been changed, and have not already been freed.
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_cert_pair_free(pair: *mut cert_pair) {
    ffi_guard(move || {
        if pair.is_null() {
            return;
        }
        // SAFETY: `pair` is non-null and valid per precondition.
        let pair = unsafe { &mut *pair };
        if !pair.cert_pem.is_null() {
            let ptr = core::mem::replace(&mut pair.cert_pem, core::ptr::null_mut());
            // SAFETY: `ptr` came from `CString::into_raw` in `pack_cert_pair`.
            drop(unsafe { std::ffi::CString::from_raw(ptr) });
        }
        if !pair.key_pem.is_null() {
            let ptr = core::mem::replace(&mut pair.key_pem, core::ptr::null_mut());
            // SAFETY: `ptr` came from `CString::into_raw` in `pack_cert_pair`.
            let mut bytes = unsafe { std::ffi::CString::from_raw(ptr) }.into_bytes();
            zeroize_bytes(&mut bytes);
        }
    });
}

/// A Tailscale TLS or Funnel listener handle returned by [`ts_listen_funnel`] or
/// [`ts_listen_tls_listener`].
#[cfg(feature = "acme")]
pub struct funnel_listener(tokio::sync::Mutex<ts_runtime::funnel::FunnelAcceptedReceiver>);

/// An accepted, TLS-terminated stream returned by [`ts_funnel_accept`].
///
/// Read and write halves hold separate mutexes so a write never waits behind a pending read.
#[cfg(feature = "acme")]
pub struct funnel_stream {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<Box<dyn ts_runtime::serve::AsyncReadWrite>>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<Box<dyn ts_runtime::serve::AsyncReadWrite>>>,
}

#[cfg(feature = "acme")]
impl funnel_stream {
    fn new(stream: Box<dyn ts_runtime::serve::AsyncReadWrite>) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(writer),
        }
    }
}

/// Bind an overlay TLS listener on `cfg.port` for `cfg.name` (Go `tsnet.Server.ListenTLS`).
///
/// Only [`serve_target::Accept`] is supported; [`serve_target::Proxy`] is rejected (use
/// `ts_set_serve_config` for reverse-proxying). Obtains a renewing `*.ts.net` certificate via
/// ACME, binds `0.0.0.0:port` on the overlay netstack, and terminates TLS on each accepted
/// connection with bounded concurrency and handshake timeout. Accept streams with
/// [`ts_funnel_accept`] and stop listening with [`ts_funnel_close_listener`]. Returns `NULL` on
/// error.
///
/// # Safety
///
/// `cfg.name` (and `cfg.to`, when `cfg.kind == Proxy`) must be readable per [`std::ffi::CStr`].
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_listen_tls_listener(
    dev: &device,
    cfg: &serve_config,
) -> Option<Box<funnel_listener>> {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition.
        let serve_cfg = unsafe { parse_serve_config(cfg, "listen_tls_listener") }?;
        if !matches!(serve_cfg.target, tailscale::ServeTarget::Accept) {
            tracing::error!(
                "listen_tls_listener: only Accept target is supported; use ts_set_serve_config for Proxy"
            );
            return None;
        }
        TOKIO_RUNTIME.block_on(async {
            let acceptor = match dev.inner.listen_tls(&serve_cfg).await {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(err = %e, "listen_tls_listener: certificate failed");
                    return None;
                }
            };
            let any = std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, serve_cfg.port));
            let listener = match dev.inner.tcp_listen(any).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!(err = %e, port = serve_cfg.port, "listen_tls_listener: bind failed");
                    return None;
                }
            };
            let rx = ts_runtime::funnel::serve_tls_listener(acceptor, listener);
            Some(Box::new(funnel_listener(tokio::sync::Mutex::new(rx))))
        })
    })
}

/// Start a Funnel listener on `cfg.port` for `cfg.name` (Go `tsnet.Server.ListenFunnel`).
///
/// Only [`serve_target::Accept`] is supported; [`serve_target::Proxy`] is rejected (use
/// `ts_set_serve_config` for reverse-proxying). Obtains the node's `*.ts.net` certificate via
/// ACME, advertises Funnel ingress, and returns an opaque [`funnel_listener`] handle. Close it
/// with [`ts_funnel_close_listener`] to stop serving and withdraw Funnel ingress. Returns `NULL`
/// on error (logged via `tracing`).
///
/// Public connections need the PeerAPI: set `peerapi_port` of `ts_config`. Without it only
/// connections from the tailnet arrive, and with `funnel_only` this call fails.
///
/// # Safety
///
/// `cfg.name` (and `cfg.to`, when `cfg.kind == Proxy`) must be readable per [`std::ffi::CStr`].
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_listen_funnel(
    dev: &device,
    cfg: &serve_config,
    funnel_only: bool,
) -> Option<Box<funnel_listener>> {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition.
        let serve_cfg = unsafe { parse_serve_config(cfg, "listen_funnel") }?;
        if !matches!(serve_cfg.target, tailscale::ServeTarget::Accept) {
            tracing::error!(
                "listen_funnel: only Accept target is supported; use ts_set_serve_config for Proxy"
            );
            return None;
        }
        let opts = ts_control::FunnelOptions { funnel_only };
        match TOKIO_RUNTIME.block_on(dev.inner.listen_funnel(&serve_cfg, opts)) {
            Ok(rx) => Some(Box::new(funnel_listener(tokio::sync::Mutex::new(rx)))),
            Err(e) => {
                tracing::error!(err = %e, "listen_funnel failed");
                None
            }
        }
    })
}

/// Accept the next TLS-terminated connection on `listener`.
///
/// Blocks until a connection arrives or the device shuts down, for which it returns `NULL`. Do not
/// call [`ts_funnel_close_listener`] while this call waits on another thread: that frees the handle in
/// use.
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub extern "C" fn ts_funnel_accept(listener: &funnel_listener) -> Option<Box<funnel_stream>> {
    ffi_guard(move || {
        TOKIO_RUNTIME.block_on(async {
            let mut rx = listener.0.lock().await;
            let accepted = rx.recv().await?;
            Some(Box::new(funnel_stream::new(accepted.stream)))
        })
    })
}

/// Read up to `buf_len` bytes from `stream` into `buf`.
///
/// Returns bytes read (`0` on EOF), or `-1` on error. Concurrent writes on another thread do not
/// block behind a pending read.
///
/// Do not call [`ts_funnel_stream_close`] while a read (or write) is still pending on another
/// thread: freeing a stream handle that another thread is using is undefined behavior
/// (use-after-free).
///
/// # Safety
///
/// `buf` must be valid for writes of `buf_len` bytes (or null when `buf_len == 0`).
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_funnel_stream_read(
    stream: &funnel_stream,
    buf: *mut u8,
    buf_len: usize,
) -> ffi::c_int {
    use tokio::io::AsyncReadExt as _;
    ffi_guard(move || {
        // SAFETY: ensured by function precondition.
        let Some(dst) = (unsafe { util::slice_mut(buf, buf_len) }) else {
            tracing::error!("funnel_stream_read: null buffer with non-zero length");
            return -1;
        };
        TOKIO_RUNTIME.block_on(async {
            let mut r = stream.reader.lock().await;
            match r.read(dst).await {
                Ok(n) => ffi::c_int::try_from(n).unwrap_or(ffi::c_int::MAX),
                Err(e) => {
                    tracing::error!(err = %e, "funnel_stream_read failed");
                    -1
                }
            }
        })
    })
}

/// Write up to `buf_len` bytes from `buf` to `stream` and flush the TLS record.
///
/// Returns bytes written, or `-1` on error. Does not wait behind a pending read on another thread.
///
/// # Safety
///
/// `buf` must be valid for reads of `buf_len` bytes (or null when `buf_len == 0`).
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_funnel_stream_write(
    stream: &funnel_stream,
    buf: *const u8,
    buf_len: usize,
) -> ffi::c_int {
    use tokio::io::AsyncWriteExt as _;
    ffi_guard(move || {
        // SAFETY: ensured by function precondition.
        let Some(src) = (unsafe { util::slice(buf, buf_len) }) else {
            tracing::error!("funnel_stream_write: null buffer with non-zero length");
            return -1;
        };
        TOKIO_RUNTIME.block_on(async {
            let mut w = stream.writer.lock().await;
            match w.write(src).await {
                Ok(n) => {
                    if let Err(e) = w.flush().await {
                        tracing::error!(err = %e, "funnel_stream_write flush failed");
                        return -1;
                    }
                    ffi::c_int::try_from(n).unwrap_or(ffi::c_int::MAX)
                }
                Err(e) => {
                    tracing::error!(err = %e, "funnel_stream_write failed");
                    -1
                }
            }
        })
    })
}

/// Maximum time [`ts_funnel_stream_close`] waits for TLS `close_notify` to flush before dropping
/// the stream. Bounds close so a peer that stops reading cannot hang a caller thread indefinitely.
#[cfg(feature = "acme")]
const STREAM_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Gracefully shut down the TLS write half (`close_notify`, bounded by a short timeout so a
/// stalled peer cannot hang the caller indefinitely) and free a [`funnel_stream`]. Passing `NULL`
/// is a no-op.
///
/// Do not call this while a read or write on the same stream is still pending on another thread:
/// freeing a stream handle that another thread is using is undefined behavior (use-after-free).
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub extern "C" fn ts_funnel_stream_close(stream: Option<Box<funnel_stream>>) {
    use tokio::io::AsyncWriteExt as _;
    ffi_guard(move || {
        if let Some(stream) = stream {
            TOKIO_RUNTIME.block_on(async {
                let mut w = stream.writer.lock().await;
                if tokio::time::timeout(STREAM_CLOSE_TIMEOUT, w.shutdown())
                    .await
                    .is_err()
                {
                    tracing::debug!("funnel_stream_close: TLS shutdown timed out; dropping stream");
                }
            });
        }
    });
}

/// Close and free a [`funnel_listener`], withdrawing its Funnel advertisement. Passing `NULL` is
/// a no-op.
#[cfg(feature = "acme")]
#[unsafe(no_mangle)]
pub extern "C" fn ts_funnel_close_listener(listener: Option<Box<funnel_listener>>) {
    ffi_guard(move || drop(listener));
}

/// How a [`ts_listen_service`] binds the service VIP port.
///
/// Both modes bind the same VIP:port at the listen layer (TLS termination / HTTP handling is the
/// embedder's concern); they differ only in the Go `ServiceMode` they map to.
#[repr(C)]
pub enum service_mode {
    /// Raw TCP on the service port (`tsnet`'s `ServiceModeTCP`).
    Tcp = 0,
    /// HTTP(S) on the service port (`tsnet`'s `ServiceModeHTTP`).
    Http = 1,
}

/// Host a Tailscale **VIP service** (`svc:<label>`) by binding an overlay listener on the
/// service's control-assigned virtual IP (like `tsnet`'s `ListenService`).
///
/// **Fail-closed.** Mirrors Go `tsnet.Server.ListenService`'s preconditions, enforced from this
/// node's own netmap state: the `name` must be a valid `svc:<dns-label>`, this node must be tagged,
/// and control must have assigned the service a VIP on this node. Any unmet precondition returns a
/// negative number (the typed [`ServiceError`](tailscale::ServiceError) is logged via `tracing`)
/// rather than binding anything.
///
/// On success returns a [`tcp_listener`] handle bound on the service VIP and `port` over the overlay
/// netstack (never a host socket); accept connections with
/// `ts_tcp_accept` and free it with
/// [`ts_tcp_close_listener`](crate::ts_tcp_close_listener). Returns null on error.
///
/// # Safety
///
/// `name` must be readable per [`std::ffi::CStr`] rules (NUL-terminated, valid up to and including
/// the NUL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_listen_service(
    dev: &device,
    name: *const c_char,
    mode: service_mode,
    port: u16,
) -> Option<Box<tcp_listener>> {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        let Some(name) = (unsafe { util::str(name) }) else {
            tracing::error!("listen_service: name is null or invalid utf-8");
            return None;
        };

        let svc_mode = match mode {
            service_mode::Tcp => tailscale::ServiceMode::Tcp { port },
            service_mode::Http => tailscale::ServiceMode::Http { port },
        };

        match TOKIO_RUNTIME.block_on(dev.inner.listen_service(name, svc_mode)) {
            Ok(listener) => Some(Box::new(tcp_listener::new(listener))),
            Err(e) => {
                tracing::error!(err = %e, "listen_service (fail-closed in this fork)");
                None
            }
        }
    })
}

#[cfg(all(test, feature = "acme"))]
mod acme_tests {
    use std::{
        ffi::CStr,
        pin::Pin,
        sync::{Arc, Mutex},
        task::{Context, Poll},
    };

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;

    #[test]
    fn cert_pair_pack_and_free_is_null_safe_and_idempotent() {
        // SAFETY: null pointer is explicitly permitted.
        unsafe { ts_cert_pair_free(core::ptr::null_mut()) };

        let mut pair = pack_cert_pair(
            "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n".into(),
            "-----BEGIN PRIVATE KEY-----\nSECRET-KEY\n-----END PRIVATE KEY-----\n".into(),
        )
        .expect("pack valid PEMs");

        assert!(!pair.cert_pem.is_null());
        assert!(!pair.key_pem.is_null());
        // SAFETY: `pack_cert_pair` returns NUL-terminated UTF-8 strings.
        let cert = unsafe { CStr::from_ptr(pair.cert_pem) }.to_str().unwrap();
        // SAFETY: `pack_cert_pair` returns NUL-terminated UTF-8 strings.
        let key = unsafe { CStr::from_ptr(pair.key_pem) }.to_str().unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("SECRET-KEY"));

        // SAFETY: `pair` was produced by `pack_cert_pair`.
        unsafe {
            ts_cert_pair_free(&mut pair);
            assert!(pair.cert_pem.is_null());
            assert!(pair.key_pem.is_null());
            ts_cert_pair_free(&mut pair);
        }
    }

    #[test]
    fn pack_cert_pair_rejects_interior_nul_without_panicking() {
        assert!(pack_cert_pair("cert\0bad".into(), "secret-key".into()).is_err());
        assert!(pack_cert_pair("cert".into(), "secret\0key".into()).is_err());
    }

    #[test]
    fn zeroize_bytes_clears_buffer() {
        let mut secret = *b"PRIVATE-KEY-SENTINEL-BYTES";
        zeroize_bytes(&mut secret);
        assert!(secret.iter().all(|&b| b == 0));
    }

    /// A pending `ts_funnel_stream_read` on one thread must not block `ts_funnel_stream_write` on
    /// another thread.
    #[test]
    fn funnel_stream_write_does_not_wait_for_pending_read() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (server, mut client) = tokio::io::duplex(1024);
        let stream = Arc::new(funnel_stream::new(Box::new(server)));

        let reader_stream = Arc::clone(&stream);
        let reader_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 16];
            // SAFETY: `buf` is valid for 16 bytes.
            unsafe { ts_funnel_stream_read(&reader_stream, buf.as_mut_ptr(), buf.len()) }
        });

        // Give the reader thread time to enter `read` and hold the reader lock.
        std::thread::sleep(std::time::Duration::from_millis(50));

        let writer_stream = Arc::clone(&stream);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let writer_thread = std::thread::spawn(move || {
            let payload = b"hello";
            // SAFETY: `payload` is valid for 5 bytes.
            let n =
                unsafe { ts_funnel_stream_write(&writer_stream, payload.as_ptr(), payload.len()) };
            done_tx.send(n).unwrap();
        });

        let written = done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("write must not wait behind pending read");
        assert_eq!(written, 5);

        TOKIO_RUNTIME.block_on(async {
            let mut got = [0u8; 5];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");
            client.write_all(b"pong").await.unwrap();
            client.shutdown().await.unwrap();
        });

        assert_eq!(reader_thread.join().unwrap(), 4);
        writer_thread.join().unwrap();
    }

    /// `ts_funnel_stream_write` must flush, and `ts_funnel_stream_close` must shut down the write
    /// half so TLS peers receive the final record and `close_notify`.
    #[test]
    fn funnel_stream_write_flushes_and_close_shuts_down() {
        struct RecordingStream {
            ops: Arc<Mutex<Vec<&'static str>>>,
        }
        impl AsyncRead for RecordingStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for RecordingStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.ops.lock().unwrap().push("write");
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.ops.lock().unwrap().push("flush");
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.ops.lock().unwrap().push("shutdown");
                Poll::Ready(Ok(()))
            }
        }

        let ops = Arc::new(Mutex::new(Vec::new()));
        let stream = Box::new(funnel_stream::new(Box::new(RecordingStream {
            ops: Arc::clone(&ops),
        })));
        let msg = b"abc";
        // SAFETY: `msg` is valid for 3 bytes.
        assert_eq!(
            unsafe { ts_funnel_stream_write(&stream, msg.as_ptr(), msg.len()) },
            3
        );
        ts_funnel_stream_close(Some(stream));
        assert_eq!(*ops.lock().unwrap(), vec!["write", "flush", "shutdown"]);
    }

    /// `ts_funnel_stream_close` must return within a bounded time even when the peer stops reading
    /// and TLS `close_notify` (`poll_shutdown`) never makes progress.
    #[test]
    fn funnel_stream_close_does_not_hang_on_stalled_peer() {
        struct StalledShutdownStream;
        impl AsyncRead for StalledShutdownStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for StalledShutdownStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                // Simulates a full transport buffer when the peer stops reading during close_notify.
                Poll::Pending
            }
        }

        let stream = Box::new(funnel_stream::new(Box::new(StalledShutdownStream)));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let closer = std::thread::spawn(move || {
            ts_funnel_stream_close(Some(stream));
            done_tx.send(()).unwrap();
        });

        done_rx
            .recv_timeout(STREAM_CLOSE_TIMEOUT + std::time::Duration::from_secs(3))
            .expect("ts_funnel_stream_close must not hang on a stalled peer");
        closer.join().unwrap();
    }
}

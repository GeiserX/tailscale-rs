use std::ffi::{self, c_char};

use crate::{TOKIO_RUNTIME, ffi_guard, util};

/// A Tailscale TCP listener handle.
pub struct tcp_listener(tailscale::netstack::TcpListener);

impl tcp_listener {
    /// Wrap a native [`TcpListener`](tailscale::netstack::TcpListener) in the FFI handle.
    pub(crate) fn new(inner: tailscale::netstack::TcpListener) -> Self {
        tcp_listener(inner)
    }
}

/// A Tailscale TCP stream handle.
pub struct tcp_stream(tailscale::netstack::TcpStream);

/// Start a TCP listener on the given `addr`.
///
/// Returns null if the listener couldn't be created.
#[unsafe(no_mangle)]
pub extern "C" fn ts_tcp_listen(
    dev: &crate::device,
    addr: &crate::sockaddr,
) -> Option<Box<tcp_listener>> {
    ffi_guard(move || {
        let addr = addr.try_into().ok()?;

        match TOKIO_RUNTIME.block_on(dev.inner.tcp_listen(addr)) {
            Ok(sock) => Some(Box::new(tcp_listener(sock))),
            Err(e) => {
                tracing::error!(err = %e, "tcp listen");
                None
            }
        }
    })
}

/// Accept an incoming connection on the given listener.
///
/// Returns null if there was an error.
#[unsafe(no_mangle)]
pub extern "C" fn ts_tcp_accept(listener: &tcp_listener) -> Option<Box<tcp_stream>> {
    ffi_guard(move || match listener.0.accept_blocking() {
        Ok(sock) => Some(Box::new(tcp_stream(sock))),
        Err(e) => {
            tracing::error!(err = %e, "tcp accept");
            None
        }
    })
}

/// Get the local endpoint `listener` is listening on.
#[unsafe(no_mangle)]
pub extern "C" fn ts_tcp_listener_local_addr(listener: &tcp_listener) -> crate::sockaddr {
    ffi_guard(move || listener.0.local_addr().into())
}

/// Close the specified socket.
#[unsafe(no_mangle)]
pub extern "C" fn ts_tcp_close_listener(sock: Box<tcp_listener>) {
    ffi_guard(move || drop(sock))
}

/// Open a TCP connection to the specified `remote`.
#[unsafe(no_mangle)]
pub extern "C" fn ts_tcp_connect(
    dev: &crate::device,
    remote: &crate::sockaddr,
) -> Option<Box<tcp_stream>> {
    ffi_guard(move || {
        let addr = remote.try_into().ok()?;

        match TOKIO_RUNTIME.block_on(dev.inner.tcp_connect(addr)) {
            Ok(sock) => Some(Box::new(tcp_stream(sock))),
            Err(e) => {
                tracing::error!(err = %e, "binding sock");
                None
            }
        }
    })
}

/// Connect to a tailnet peer by MagicDNS `name` and `port` over TCP.
///
/// Resolves `name` via an in-process netmap lookup (no DNS server), then dials the resulting
/// tailnet IPv4 address. Returns null if the name does not resolve or the connection fails.
///
/// # Safety
///
/// `name` must be able to be read according to [`std::ffi::CStr`] rules, i.e. it must be
/// NUL-terminated and valid for reading up to and including the NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_connect_by_name(
    dev: &crate::device,
    name: *const c_char,
    port: u16,
) -> Option<Box<tcp_stream>> {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition
        let name = unsafe { util::str(name) }?;

        match TOKIO_RUNTIME.block_on(dev.inner.connect_by_name(name, port)) {
            Ok(sock) => Some(Box::new(tcp_stream(sock))),
            Err(e) => {
                tracing::error!(err = %e, "connect by name");
                None
            }
        }
    })
}

/// Send bytes to the specified socket, blocking until at least one byte is sent.
///
/// Returns the number of bytes written, or a negative number if an error occurred. This is
/// guaranteed to be less than or equal to `len`.
///
/// # Safety
///
/// `buf` must be safe to convert into a Rust slice of length `len` (see
/// [`core::slice::from_raw_parts`]).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_tcp_send(
    stream: &tcp_stream,
    buf: *const u8,
    len: usize,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition. `util::slice` rejects a null buffer with a
        // non-zero length (a caller error) and maps null+len0 to an empty slice, avoiding the
        // `from_raw_parts(null, ..)` UB the guard cannot catch.
        let Some(b) = (unsafe { crate::util::slice(buf, len) }) else {
            tracing::error!("null buffer with non-zero len");
            return -1;
        };

        match stream.0.send_blocking(b) {
            Err(e) => {
                tracing::error!(err = %e, "tcp accept");
                -1
            }
            Ok(n) => n as _,
        }
    })
}

/// Receive bytes from the specified socket, blocking until at least one byte is received.
///
/// Returns the number of bytes read, or a negative number if an error occurred. This is
/// guaranteed to be less than or equal to `len`.
///
/// # Safety
///
/// `buf` must be safe to convert into a mutable Rust slice of length `len` (see
/// [`core::slice::from_raw_parts_mut`]).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_tcp_recv(stream: &tcp_stream, buf: *mut u8, len: usize) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: ensured by function precondition. See `ts_tcp_send` — `util::slice_mut` is the
        // null-safe counterpart, rejecting null+len>0 and mapping null+len0 to an empty slice.
        let Some(b) = (unsafe { crate::util::slice_mut(buf, len) }) else {
            tracing::error!("null buffer with non-zero len");
            return -1;
        };

        match stream.0.recv_blocking(b) {
            Err(e) => {
                tracing::error!(err = %e, "tcp accept");
                -1
            }
            Ok(read) => read as _,
        }
    })
}

/// Get the local endpoint for this TCP stream.
#[unsafe(no_mangle)]
pub extern "C" fn ts_tcp_local_addr(stream: &tcp_stream) -> crate::sockaddr {
    ffi_guard(move || stream.0.local_addr().into())
}

/// Get the remote endpoint this TCP stream is connected to.
#[unsafe(no_mangle)]
pub extern "C" fn ts_tcp_remote_addr(stream: &tcp_stream) -> crate::sockaddr {
    ffi_guard(move || stream.0.remote_addr().into())
}

/// Close the specified socket.
#[unsafe(no_mangle)]
pub extern "C" fn ts_tcp_close(sock: Box<tcp_stream>) {
    ffi_guard(move || {
        drop(sock);
    })
}

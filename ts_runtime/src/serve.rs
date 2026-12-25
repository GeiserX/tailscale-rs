//! Stored Serve config + accept-loop runtime (`tsnet`'s `Get/SetServeConfig` + serving runtime).
//!
//! Go `tsnet` stores an `ipn.ServeConfig` on the node and runs one accept loop per configured
//! tailnet port, dispatching each accepted connection per its handler (proxy / text / raw TCP
//! forward / hand-back). This module is the faithful equivalent on the **application** netstack: a
//! [`ServeManager`](crate::serve::ServeManager) owns the current [`ServeState`](ts_control::ServeState) (Go's `ipn.ServeConfig`,
//! in its wire shape), one accept-loop task per bound port, and tears every loop down on drop / on
//! the next `set`. The ports and what each one does come from
//! [`ServeState::serve_plan`](ts_control::ServeState::serve_plan), which lowers the stored config
//! onto per-port [`ServeTarget`](ts_control::ServeTarget)s; the manager stores the config and dispatches the plan.
//!
//! ## Storage + reconcile (full-replace)
//!
//! The manager holds the current [`ServeState`](ts_control::ServeState) plus the task that owns the listeners of that config
//! behind a single `Arc<Mutex<Inner>>` (mirroring [`crate::fallback_tcp::FallbackTcpManager`]).
//! [`ServeManager::set`](crate::serve::ServeManager::set) uses **full-replace** semantics: it stops *every* existing accept loop and
//! respawns from the new config. The new config binds its ports only after the listeners of the
//! previous one are closed, because the netstack refuses a second listener on a port. Go reconciles incrementally (leaving unchanged ports running); we
//! do full-replace because it is simpler and correct, and a `SetServeConfig` is a rare control-plane
//! operation, not a hot path. The passed [`ServeState`](ts_control::ServeState) becomes the whole config (REPLACE, matching
//! Go). `pure_reconcile` computes the add/remove port deltas for testing and documentation, even
//! though the live path replaces wholesale.
//!
//! ## TLS termination
//!
//! TLS-terminating ports (`ServeTarget::terminates_tls`) need a `TlsAcceptor`; the caller
//! (`Device::set_serve_config`) obtains it **once** via the cert path and hands it in per port. The
//! manager never builds an acceptor and never touches the cert/ACME machinery — that keeps
//! `ts_runtime` off the cert path and lets the device fail the whole `set` closed if a cert cannot
//! be issued (no plaintext downgrade).
//!
//! ## Anti-leak
//!
//! Every accept loop binds the **overlay** netstack only (via `Channel::tcp_listen` on the
//! device's own tailnet IPv4) — never a host socket. The `ServeTarget::Proxy` /
//! `ServeTarget::TcpForward` backend dial is a **local host socket** to the embedder's own backend
//! (exactly like Go's reverse-proxy to `127.0.0.1` and like [`crate::Runtime`]'s loopback proxy) —
//! it is intentionally NOT routed through the `ts_forwarder` exit-egress path, so the exit-node
//! anti-leak chokepoint is untouched. A failed dial returns 502 for HTTP or drops the raw TCP
//! connection. Neither path falls back to a different backend.
//!
//! HTTP proxies handle one HTTP/1 request per connection, with a fixed-length or chunked body. A
//! protocol upgrade (WebSocket) is spliced only after the backend answers 101. Raw TCP forwards
//! splice the entire connection.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};

use netstack::{
    CreateSocket,
    netcore::Channel,
    netsock::{TcpListener, TcpStream as OverlayStream},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
};
use ts_control::{ServeState, ServeTarget, tls::TlsAcceptor};

mod proxy;

use crate::proxymap::{ProxyMapper, WhoIsProto};

type Tracker = kameo::actor::WeakActorRef<crate::peer_tracker::PeerTracker>;

/// How a serve port identifies the peer that opened a connection.
#[derive(Clone)]
struct Callers {
    /// WhoIs, for the identity headers of an HTTP proxy.
    tracker: Option<Tracker>,
    /// Where a raw forward is registered, so its backend can ask WhoIs.
    proxy_map: ProxyMapper,
}

/// Max concurrent in-flight connections served per bound port. Bounds the per-port spawn fan-out so
/// a flood of accepts on one serve port cannot grow tasks (and overlay sockets) without limit;
/// saturated => the accept loop back-pressures (stops accepting) until an in-flight conn finishes.
/// Mirrors the loopback proxy's `MAX_CONCURRENT_CONNS` rationale (each accepted conn pins an overlay
/// TCP socket, ~512 KiB of rx+tx buffers — see `tcp_buffer_size` in AGENTS.md).
const MAX_SERVE_CONNS_PER_PORT: usize = 256;

/// Time limit for the TLS handshake on an accepted Serve connection, matching Funnel's
/// `HANDSHAKE_TIMEOUT`. This is a deliberate difference from Go, which sets no handshake timeout
/// here because it also has no cap on concurrent connections.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Time limit for reading the HTTP request head on a Serve connection. Like [`HANDSHAKE_TIMEOUT`],
/// this is a deliberate difference from Go, which has no per-port connection cap.
const HTTP_HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A connection handed back to the embedder for a [`ServeTarget::Accept`] port (the in-process
/// stand-in for Go `tsnet`'s `ListenTLS`-returned `net.Listener`).
///
/// `stream` is already TLS-terminated (the overlay stream wrapped in `tokio_rustls`'s server
/// `TlsStream`), boxed so the channel is target-agnostic. `port` is the serve port it arrived on so
/// an embedder serving `Accept` on several ports can demultiplex.
pub struct ServeAccepted {
    /// The tailnet (overlay) port this connection was accepted on.
    pub port: u16,
    /// The accepted, TLS-terminated stream, ready to read/write.
    pub stream: Box<dyn AsyncReadWrite>,
}

/// Object-safe alias for the boxed accepted stream: an `AsyncRead + AsyncWrite` the embedder drives.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

/// Receiver side of the [`ServeTarget::Accept`] hand-back channel (mirrors a `net.Listener`'s accept
/// queue). [`ServeManager::set`] returns one; await [`recv`](mpsc::Receiver::recv) to take the next
/// accepted, TLS-terminated connection. Dropped/replaced when the next `set` runs.
pub type ServeAcceptedReceiver = mpsc::Receiver<ServeAccepted>;

/// A fully-resolved per-port serve plan: the target plus, for TLS-terminating targets, the acceptor
/// the device built up-front from the cert path. The caller guarantees `acceptor.is_some()` exactly
/// when `target.terminates_tls()` — the manager asserts this is never violated by failing the bind.
pub struct ResolvedPort {
    /// What to serve on this port.
    pub target: ServeTarget,
    /// The TLS acceptor for this port, present iff `target.terminates_tls()`.
    pub acceptor: Option<TlsAcceptor>,
}

/// Shared manager state behind a single lock.
struct Inner {
    /// The currently-stored config (what [`get`](ServeManager::get) returns). Empty default until
    /// the first `set`.
    state: ServeState,
    /// The accept loops of `state`, once there was a `set`.
    running: Option<Running>,
}

/// The accept loops of one config.
struct Running {
    /// Dropping it ends them and closes their listeners.
    _stop: oneshot::Sender<()>,
    /// Ends when the listeners are closed.
    task: tokio::task::JoinHandle<()>,
    /// Its sender is dropped when the listeners of all earlier configs are closed.
    earlier_closed: watch::Receiver<()>,
}

/// Owns the stored Serve config and the live per-port accept loops (`tsnet` serving runtime).
///
/// Built once from the application netstack [`Channel`] and the device's overlay IPv4, held by the
/// [`crate::Runtime`]. [`set`](Self::set) replaces the whole config (full-replace reconcile);
/// dropping the manager (with the runtime / device) stops every accept loop.
pub struct ServeManager {
    inner: Arc<Mutex<Inner>>,
    channel: Channel,
    self_ipv4: Ipv4Addr,
    tracker: Option<Tracker>,
    proxy_map: ProxyMapper,
}

impl ServeManager {
    /// Build a manager bound to the application netstack `channel` and the device's own tailnet
    /// `self_ipv4` (the overlay address every serve listener binds on). No accept loop runs until the
    /// first [`set`](Self::set).
    pub fn new(channel: Channel, self_ipv4: Ipv4Addr) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                state: ServeState::default(),
                running: None,
            })),
            channel,
            self_ipv4,
            tracker: None,
            proxy_map: ProxyMapper::default(),
        }
    }

    /// Resolve HTTP proxy callers using this device's WhoIs peer tracker. Without a tracker,
    /// the proxy still strips all incoming identity headers and leaves user identity unset.
    ///
    /// Also lets [`Runtime::whois`](crate::Runtime::whois) name the peer behind a connection a
    /// [`ServeTarget::TcpForward`] port forwards, given the source address its backend sees.
    pub fn with_whois(mut self, runtime: &crate::Runtime) -> Self {
        self.tracker = Some(runtime.peer_tracker.clone());
        self.proxy_map = runtime.proxy_map.clone();
        self
    }

    /// The currently-stored config (Go `GetServeConfig`); empty default if none was ever set.
    pub fn get(&self) -> ServeState {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .clone()
    }

    /// Replace the whole Serve config (Go `SetServeConfig`, REPLACE semantics), full-replace
    /// reconcile.
    ///
    /// `state` is the new config; `resolved` carries the per-port target + (for TLS ports) the
    /// pre-built acceptor, one entry per port of `state.serve_plan()`. Stops every existing accept
    /// loop and, once their listeners are closed, spawns one per port in `resolved`. Returns a fresh [`ServeAcceptedReceiver`] delivering
    /// connections for every [`ServeTarget::Accept`] port (empty if there are none).
    ///
    /// The caller is responsible for validating and planning `state` and for obtaining the acceptors
    /// (failing the whole call closed if a cert can't be issued) before calling this; the manager only
    /// binds and dispatches.
    pub fn set(
        &self,
        state: ServeState,
        resolved: BTreeMap<u16, ResolvedPort>,
    ) -> ServeAcceptedReceiver {
        // A bounded channel back-pressures a slow embedder rather than buffering unboundedly.
        let (accept_tx, accept_rx) = mpsc::channel::<ServeAccepted>(MAX_SERVE_CONNS_PER_PORT);

        let channel = self.channel.clone();
        let self_ipv4 = self.self_ipv4;
        let callers = Callers {
            tracker: self.tracker.clone(),
            proxy_map: self.proxy_map.clone(),
        };
        let (stop, stopped) = oneshot::channel();
        let (earlier_open, earlier_closed) = watch::channel(());

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.state = state;
        // Dropping `_stop` here tells the loops to end before this returns.
        let old = inner.running.take().map(|old| old.task);
        let task = tokio::spawn(async move {
            if let Some(old) = old {
                // An error means that the task is gone, and its listeners with it.
                let _ended = old.await;
            }
            drop(earlier_open);
            // Bind here, where nothing cancels it: a cancelled bind can leave its port taken.
            let mut loops = JoinSet::new();
            for (port, rp) in resolved {
                // Anti-leak: bind the OVERLAY netstack on this node's own tailnet IPv4, never a
                // host socket.
                let listener = match channel.tcp_listen((self_ipv4, port).into()).await {
                    Ok(listener) => listener,
                    Err(e) => {
                        tracing::warn!(%port, error = %e, "serve port not bound");
                        continue;
                    }
                };
                tracing::debug!(%port, "serve listener accepting");
                let (accept_tx, callers) = (accept_tx.clone(), callers.clone());
                loops.spawn(async move {
                    if let Err(e) = run_port(listener, port, rp, accept_tx, callers).await {
                        tracing::warn!(%port, error = %e, "serve listener exited");
                    }
                });
            }
            drop(accept_tx);
            // The sender is only ever dropped.
            let _stopped = stopped.await;
            loops.shutdown().await;
        });
        inner.running = Some(Running {
            _stop: stop,
            task,
            earlier_closed,
        });
        drop(inner);

        accept_rx
    }

    /// Wait until the listeners of every config before the stored one are closed. Await this before
    /// you bind a port that the stored config does not have.
    pub fn earlier_closed(&self) -> impl Future<Output = ()> + Send + use<> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let earlier = inner.running.as_ref().map(|r| r.earlier_closed.clone());
        async move {
            if let Some(mut earlier) = earlier {
                // The sender is only ever dropped.
                earlier.changed().await.ok();
            }
        }
    }
}

/// Compute which ports must be added and removed to go from `current` to `next` (pure; the diff Go
/// reconciles incrementally). The live [`ServeManager::set`] uses full-replace, but this captures
/// the delta for tests/documentation: a port is *changed* iff its target differs, which counts as
/// both a remove and an add.
#[cfg_attr(not(test), allow(dead_code))]
fn pure_reconcile(
    current: &BTreeMap<u16, ServeTarget>,
    next: &BTreeMap<u16, ServeTarget>,
) -> (BTreeSet<u16>, BTreeSet<u16>) {
    let mut to_add = BTreeSet::new();
    let mut to_remove = BTreeSet::new();
    for (port, target) in next {
        match current.get(port) {
            Some(cur) if cur == target => {}
            _ => {
                to_add.insert(*port);
            }
        }
    }
    for port in current.keys() {
        match next.get(port) {
            Some(target) if current.get(port) == Some(target) => {}
            _ => {
                to_remove.insert(*port);
            }
        }
    }
    (to_add, to_remove)
}

/// Accept loop for one serve port: dispatch each connection that `listener` accepts per
/// `rp.target`, capped at [`MAX_SERVE_CONNS_PER_PORT`] in flight.
async fn run_port(
    listener: TcpListener,
    port: u16,
    rp: ResolvedPort,
    accept_tx: mpsc::Sender<ServeAccepted>,
    callers: Callers,
) -> Result<(), netstack::netcore::Error> {
    run_port_with_cap(
        listener,
        port,
        rp,
        accept_tx,
        callers,
        MAX_SERVE_CONNS_PER_PORT,
    )
    .await
}

async fn run_port_with_cap(
    listener: TcpListener,
    port: u16,
    rp: ResolvedPort,
    accept_tx: mpsc::Sender<ServeAccepted>,
    callers: Callers,
    max_conns: usize,
) -> Result<(), netstack::netcore::Error> {
    let rp = Arc::new(rp);
    let inflight = Arc::new(Semaphore::new(max_conns));

    loop {
        // Acquire a permit BEFORE accepting so the loop back-pressures at the cap.
        let Ok(permit) = inflight.clone().acquire_owned().await else {
            return Ok(());
        };
        let overlay = listener.accept().await?;

        let rp = rp.clone();
        let callers = callers.clone();
        let accept_tx = accept_tx.clone();
        tokio::spawn(async move {
            let _permit = permit; // released when this connection finishes
            dispatch_conn(port, overlay, rp, accept_tx, callers).await;
        });
    }
}

/// Dispatch one accepted overlay connection per the port's target. TLS is terminated here (once per
/// connection) for TLS-terminating targets; failures drop the connection (fail-closed, logged).
async fn dispatch_conn(
    port: u16,
    overlay: OverlayStream,
    rp: Arc<ResolvedPort>,
    accept_tx: mpsc::Sender<ServeAccepted>,
    callers: Callers,
) {
    match &rp.target {
        // Raw passthrough: NO TLS. Splice the raw overlay stream to the local backend.
        ServeTarget::TcpForward { to } => {
            forward_to_backend(port, overlay, to, &callers.proxy_map).await;
        }
        // TLS-terminating targets: terminate TLS once, then act on the decrypted stream.
        _ => {
            let Some(acceptor) = rp.acceptor.as_ref() else {
                // The caller's contract guarantees a TLS acceptor for every TLS-terminating port;
                // a missing one means we must never serve plaintext — drop, fail-closed.
                tracing::warn!(%port, "serve: missing TLS acceptor for TLS port; dropping conn");
                return;
            };
            let src = overlay.remote_addr();
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(overlay)).await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%port, error = %e, "serve: TLS handshake failed; dropping conn");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%port, "serve: TLS handshake timed out; dropping conn");
                    return;
                }
            };
            match &rp.target {
                ServeTarget::Accept => {
                    // Hand the TLS-terminated stream back to the embedder over the channel.
                    let accepted = ServeAccepted {
                        port,
                        stream: Box::new(tls),
                    };
                    if accept_tx.send(accepted).await.is_err() {
                        tracing::debug!(%port, "serve: accept receiver dropped; closing conn");
                    }
                }
                ServeTarget::Proxy { .. } | ServeTarget::Path { .. } => {
                    let caller = proxy::Caller::lookup(src, callers.tracker.as_ref());
                    serve_http(port, tls, &rp.target, caller).await;
                }
                ServeTarget::Text { body } => {
                    write_text(port, tls, body).await;
                }
                ServeTarget::Redirect { to, status } => {
                    serve_redirect(port, tls, to, *status).await;
                }
                // `TcpForward` is handled in the non-TLS arm above; nothing else terminates TLS.
                // The wildcard covers `#[non_exhaustive]` future raw (non-TLS) variants: if one is
                // added it must NOT silently terminate TLS here — drop it fail-closed until this
                // dispatch is taught how to serve it.
                other => {
                    debug_assert!(
                        !other.terminates_tls(),
                        "TLS-terminating ServeTarget reached fall-through arm"
                    );
                    tracing::warn!(%port, "serve: unhandled ServeTarget on TLS port; dropping conn");
                }
            }
        }
    }
}

/// Forward a RAW (non-TLS) overlay stream to a local host backend (Go `TCPForward` handler). The
/// backend dial is a LOCAL host socket — never the forwarder egress path.
///
/// The local address the backend sees is registered in `proxy_map` for as long as the splice runs,
/// so the backend can ask WhoIs who is calling. Go registers the connections its netstack forwards
/// to localhost (`wgengine/netstack/netstack.go:1868-1879`) and leaves the same for Serve as a
/// TODO (`ipn/ipnlocal/serve.go:734`). As there, a connection that cannot be registered is dropped.
async fn forward_to_backend(
    port: u16,
    mut overlay: OverlayStream,
    to: &str,
    proxy_map: &ProxyMapper,
) {
    let mut backend = match tokio::net::TcpStream::connect(to).await {
        Ok(b) => b,
        Err(e) => {
            tracing::debug!(%port, %to, error = %e, "serve forward: backend dial failed; dropping conn");
            return;
        }
    };
    // The backend can accept, and ask who is calling, before the lines below run. Go has the same
    // race (`wgengine/netstack/netstack.go:1858-1861`, tailscale/tailscale#1616), and WhoIs retries
    // to cover it. Binding first would not do: the source address is known only once connected.
    let registered = backend
        .local_addr()
        .map_err(|e| e.to_string())
        .and_then(|local| {
            proxy_map
                .register(WhoIsProto::Tcp, local, overlay.remote_addr().ip())
                .map_err(|e| e.to_string())
        });
    // Held until the splice ends, and removed before the backend socket closes.
    let _registration = match registered {
        Ok(registration) => registration,
        Err(error) => {
            tracing::warn!(%port, %to, %error, "serve forward: could not register the caller; dropping conn");
            return;
        }
    };
    if let Err(e) = tokio::io::copy_bidirectional(&mut overlay, &mut backend).await {
        tracing::debug!(%port, %to, error = %e, "serve forward: splice ended");
    }
}

/// Write a fixed body to the TLS-terminated stream, flush, and close (Go `Text` handler).
async fn write_text<S>(port: u16, mut tls: S, body: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(e) = tls.write_all(body.as_bytes()).await {
        tracing::debug!(%port, error = %e, "serve text: write failed");
        return;
    }
    if let Err(e) = tls.flush().await {
        tracing::debug!(%port, error = %e, "serve text: flush failed");
    }
    drop(tls.shutdown().await);
}

/// Max bytes of an HTTP request head (request line + headers) we will buffer before giving up. A
/// peer that never sends `\r\n\r\n` within this exact bound is dropped fail-closed (no unbounded
/// read). Each read is limited to the remaining space. Direct proxies used to splice without any
/// bound, so this leaves room for large cookies (Go's server allows 1 MiB, net/http
/// DefaultMaxHeaderBytes).
const MAX_HTTP_HEAD: usize = 64 * 1024;

/// Max header lines in a request head. A request with more is answered 400.
const MAX_HTTP_HEADERS: usize = 128;

/// Read the HTTP request head (up to and including `\r\n\r\n`) from a TLS-terminated stream into a
/// buffer within [`HTTP_HEAD_TIMEOUT`]. Returns `(buf, header_end)` where `header_end` is the
/// offset just past the terminator, or `None` if the peer closed early, timed out, or the head
/// exceeded [`MAX_HTTP_HEAD`]. Hand-rolled (no axum/hyper); mirrors the peerAPI router's head-read
/// style.
async fn read_http_head<S>(stream: &mut S) -> Option<(Vec<u8>, usize)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(HTTP_HEAD_TIMEOUT, read_http_head_inner(stream))
        .await
        .ok()
        .flatten()
}

async fn read_http_head_inner<S>(stream: &mut S) -> Option<(Vec<u8>, usize)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let mut scan_from = 0;
    loop {
        if let Some(rel) = crate::peerapi_doh::find_header_end(&buf[scan_from..]) {
            return Some((buf, scan_from + rel));
        }
        scan_from = buf.len().saturating_sub(3);
        let limit = tmp.len().min(MAX_HTTP_HEAD - buf.len());
        if limit == 0 {
            return None;
        }
        let n = stream.read(&mut tmp[..limit]).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Parse an HTTP head into the URL path the serve mux routes on: the request-line target, run
/// through [`request_target_path`]. Returns `None` if the head is malformed, or if the target is
/// one Go's HTTP server refuses outright — dispatch answers 400 for both, which is Go's answer
/// too. Hand-rolled; no HTTP library framing assumptions beyond the request line.
///
/// The path that comes back is **not** the bytes off the wire: it is percent-decoded and stripped
/// of scheme, authority and query, exactly as Go's `r.URL.Path` is, because that is what
/// `getServeHandler` looks up and cleans. Normalizing it further — the cleaning, and the refusal
/// of a path that is not absolute — is [`match_path_handler`]'s job.
fn request_path(buf: &[u8]) -> Option<String> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(buf) {
        Ok(_) => {}
        Err(_) => return None,
    }
    request_target_path(req.method.unwrap_or(""), req.path?)
}

/// The URL path Go's `net/http` hands `getServeHandler` as `r.URL.Path`, for a request with this
/// `method` and this request-line `target`. `None` means Go's server never reaches a handler at
/// all and answers `400 Bad Request`.
///
/// ## Go behaviour this mirrors
///
/// Go does not route on the bytes off the request line. `net/http`'s `readRequest` (Go stdlib
/// `net/http/request.go`, go1.25.1) runs the target through `url.ParseRequestURI` — `net/url`'s
/// `parse(rawURL, viaRequest: true)` plus `setPath`'s `unescape` (Go stdlib `net/url/url.go`) —
/// and `getServeHandler` (`ipn/ipnlocal/serve.go` @
/// `9ea7cba44591e0cd840c6c94d23274dd222059bf`) then looks up, cleans and walks `r.URL.Path`. That
/// path differs from the raw target in three ways that decide where a request goes:
///
/// * It is **percent-decoded**. `/api/%2e%2e/secret` is the path `/api/../secret`, which
///   [`clean_path`] resolves to `/secret` — served by `/`, never by `/api`. Route on the still
///   encoded bytes and the cleaning sees no dot-dot segment to resolve, so the `/api` mount claims
///   a request it was never mounted for: the exact outcome the cleaning exists to prevent, spelled
///   with two escapes. `%2f` likewise decodes to a real `/` and becomes a segment boundary, as it
///   does in Go.
/// * It has **no scheme, authority or query**. For the absolute-form target every server must
///   accept (RFC 7230 §5.3.2) — `GET http://host/api HTTP/1.1` — the path is `/api`, and the
///   `/api` mount serves it. Cleaning the raw target instead gives `http:/host/api`, which is not
///   absolute and would 404 a request Go serves.
/// * It is **empty** for a target that carries no path: an authority-form `CONNECT host:443`, or a
///   rootless opaque target like `host:443`. `path.Clean("")` is `"."`, so those still reach no
///   mount.
///
/// The `None` cases are Go's own parse errors, each of which makes `readRequest` fail before any
/// handler runs: an empty target, a control byte in it, a `%` not followed by two hex digits
/// (`/api/%zz`), and a target that is neither rooted nor scheme-prefixed (`api/v2`).
///
/// **Not ported:** `parseAuthority`'s validation of the authority, which this function (like Go)
/// then throws away. A malformed authority in an absolute-form target (`http://ho%zzst/api`) is a
/// 400 in Go and routes on its path here. The authority reaches neither the mux nor a backend, so
/// this can only accept a request Go rejects, never route one somewhere Go would not.
fn request_target_path(method: &str, target: &str) -> Option<String> {
    // `readRequest`: a CONNECT target is authority-form, so Go re-parses it as `http://<target>`
    // and then drops the scheme it added. What comes out has an empty path unless the authority
    // itself carries one.
    let connect_form;
    let raw = if method == "CONNECT" && !target.starts_with('/') {
        connect_form = format!("http://{target}");
        connect_form.as_str()
    } else {
        target
    };

    // `parse(raw, viaRequest: true)`, in its order.
    if raw.is_empty() {
        return None;
    }
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return None;
    }
    if raw == "*" {
        // Go's own special case, ahead of everything else: `GET *` has the path `*`, which is not
        // absolute and so matches no mount.
        return Some("*".to_string());
    }
    let (scheme, rest) = split_scheme(raw)?;
    // The query is cut off before the path is ever looked at.
    let rest = rest.split_once('?').map(|(p, _)| p).unwrap_or(rest);
    let rest = if !rest.starts_with('/') {
        // Rootless. With a scheme this is an opaque URI, which has no path at all; without one,
        // Go's server refuses the request.
        if scheme.is_empty() {
            return None;
        }
        ""
    } else if !scheme.is_empty() {
        // Absolute-form: `//authority` is consumed, and the path is whatever follows it. Go only
        // splits an authority off a *request* target when a scheme is present, so a schemeless
        // `//foo/bar` stays a path (and cleans to `/foo/bar`).
        match rest.strip_prefix("//") {
            Some(authority_and_path) => match authority_and_path.find('/') {
                Some(i) => &authority_and_path[i..],
                None => "",
            },
            None => rest,
        }
    } else {
        rest
    };
    unescape_path(rest)
}

/// Go's `getScheme` (Go stdlib `net/url/url.go`): split a leading `scheme:` off a URL. Returns
/// `("", raw)` when there is no scheme — an origin-form target starts with `/`, which is not a
/// legal scheme byte — and `None` for Go's "missing protocol scheme" error, a target starting
/// with `:`.
fn split_scheme(raw: &str) -> Option<(&str, &str)> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            // Legal inside a scheme but not as its first byte; leading one ⇒ there is no scheme.
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if i == 0 {
                    return Some(("", raw));
                }
            }
            b':' => {
                if i == 0 {
                    return None;
                }
                // `i` indexes an ASCII byte, so both halves split on a char boundary.
                return Some((&raw[..i], &raw[i + 1..]));
            }
            _ => return Some(("", raw)),
        }
    }
    Some(("", raw))
}

/// Go's `unescape(s, encodePath)` (Go stdlib `net/url/url.go`), the decoding `setPath` applies
/// before `r.URL.Path` is ever routed on: `%XX` becomes the byte it names, `+` stays a `+` (only a
/// query *component* decodes it as a space), and a `%` not followed by two hex digits is Go's
/// `EscapeError` — `None` here, a 400 there.
///
/// Go's decoded path is a Go string, which need not be UTF-8; a Rust `String` must be, so any
/// undecodable byte becomes U+FFFD. Routing compares a mount only against runs of bytes delimited
/// by `/`, and the substitution replaces no ASCII byte and introduces no `/`, so the segment
/// structure — and with it every mount decision — is the one Go reaches on the raw bytes. (The
/// single case it could differ in is a mount point spelled with a literal U+FFFD in it, which the
/// decoded bytes could then equal without being it.)
fn unescape_path(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = unhex(*b.get(i + 1)?)?;
            let lo = unhex(*b.get(i + 2)?)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    // A decoded byte sequence that is not UTF-8 is kept lossily rather than refused: Go routes it,
    // and see above for why the replacement cannot move the request to another mount.
    Some(
        String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
    )
}

/// Go's `unhex` (Go stdlib `net/url/url.go`): the value of one hex digit, or `None` if it is not one.
fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Reason phrase for a redirect status (best-effort; falls back to "Redirect").
fn redirect_reason(status: u16) -> &'static str {
    match status {
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        _ => "Redirect",
    }
}

/// Write a bodyless HTTP redirect (Go `HTTPHandler` redirect) on a TLS-terminated stream, then close.
/// Fail-closed: any write error drops the conn. No request parsing is needed — every request on a
/// `Redirect` target gets the same response.
async fn serve_redirect<S>(port: u16, mut tls: S, to: &str, status: u16)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        reason = redirect_reason(status),
    );
    if let Err(e) = tls.write_all(head.as_bytes()).await {
        tracing::debug!(%port, error = %e, "serve redirect: write failed");
        return;
    }
    if let Err(e) = tls.flush().await {
        tracing::debug!(%port, error = %e, "serve redirect: flush failed");
    }
    drop(tls.shutdown().await);
}

/// Write a bodyless HTTP status response (e.g. `404 Not Found`) on a TLS-terminated stream, then
/// close. Local mirror of `peerapi_doh::write_status` (which takes the concrete peerAPI stream type).
async fn write_http_status<S>(port: u16, mut tls: S, status: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    if let Err(e) = tls.write_all(head.as_bytes()).await {
        tracing::debug!(%port, error = %e, "serve path: status write failed");
        return;
    }
    drop(tls.flush().await);
    drop(tls.shutdown().await);
}

/// Go's `path.Clean` (Go stdlib `path/path.go`), transliterated. This is the lexical cleaning
/// `getServeHandler` (`ipn/ipnlocal/serve.go` @ `49e148c4a30b4f8098f69468fd27a7021d85ea02`) applies
/// to the request path *before* it walks the mounts, so it must be the same cleaning here: dot and
/// dot-dot segments are resolved, repeated and trailing separators collapse, and a leading dot-dot
/// on a rooted path is dropped (`/api/../secret` ⇒ `/secret`, `/../x` ⇒ `/x`, `//a//b/` ⇒ `/a/b`).
///
/// Purely lexical, exactly like Go's: it never touches a filesystem and never decodes percent
/// escapes. Non-rooted inputs keep Go's answers too — `""` and `"."` clean to `"."`, and `"*"`
/// cleans to `"*"` — which is what makes the "not absolute" refusal in [`match_path_handler`]
/// catch the malformed request targets.
fn clean_path(path: &str) -> String {
    let s = path.as_bytes();
    if s.is_empty() {
        return ".".to_string();
    }
    let n = s.len();
    let rooted = s[0] == b'/';

    // `out` is Go's `lazybuf`: the cleaned bytes written so far. `dotdot` is the index past which
    // a `..` may still eat an element (1 on a rooted path, so `..` can never eat the leading `/`).
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut r = 0usize;
    let mut dotdot = 0usize;
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }

    while r < n {
        if s[r] == b'/' {
            // Empty path element: drop it (this is what collapses `//` and a trailing `/`).
            r += 1;
        } else if s[r] == b'.' && (r + 1 == n || s[r + 1] == b'/') {
            // `.` element: drop it.
            r += 1;
        } else if s[r] == b'.' && r + 1 < n && s[r + 1] == b'.' && (r + 2 == n || s[r + 2] == b'/')
        {
            // `..` element: back up over the previously written element, if there is one.
            r += 2;
            if out.len() > dotdot {
                let mut w = out.len() - 1;
                while w > dotdot && out[w] != b'/' {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                // Nothing to back up over and no leading `/` to anchor to: the `..` is kept, as
                // Go keeps it (`../..` cleans to itself). A rooted path drops it instead, which is
                // why `/../secret` is `/secret` and can never escape above the root.
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            // A real path element: add the separator if one is needed, then copy the element.
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && s[r] != b'/' {
                out.push(s[r]);
                r += 1;
            }
        }
    }

    if out.is_empty() {
        return ".".to_string();
    }
    // Every byte written is copied verbatim from `path` (valid UTF-8) and the buffer is only ever
    // truncated at an ASCII `/`, so this cannot split a multi-byte character.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Whether a mount point in a [`ServeTarget::Path`] map claims `path`.
///
/// A mount at `P` claims exactly `P` itself and the paths **below** it — i.e. `path == P`, or `path`
/// begins with `P` followed by `/`. It does **not** claim arbitrary strings that merely start with
/// the same bytes: a `/api` mount does not claim `/apifoo`, `/apibar` or `/api-internal`, which fall
/// through to whatever shorter mount (typically `/`) does claim them.
///
/// A mount written with a trailing slash means the same thing as one without: `/api/` is normalized
/// to `/api`, so it claims `/api/v2` without needing the request to be `/api//v2`, and it also
/// claims the bare `/api`. The root mount `/` normalizes to the empty prefix and therefore claims
/// every path.
///
/// ## Go behaviour this mirrors
///
/// Go's `getServeHandler` (`ipn/ipnlocal/serve.go`) never does a raw byte-prefix test. It first
/// looks the cleaned request path up in the handler map exactly, and only then walks *backwards*
/// over the path's `/` separators, retrying the lookup on each successively shorter truncation of
/// the path. Because every candidate it ever tries is the path cut at a `/`, a handler can only ever
/// be reached at a path-segment boundary — `/apifoo` never reaches the `/api` handler there, and it
/// must not here either.
fn mount_claims_path(mount: &str, path: &str) -> bool {
    // "/api/" and "/api" are the same mount; "/" becomes the empty prefix, which claims everything.
    let base = mount.strip_suffix('/').unwrap_or(mount);
    if base.is_empty() {
        return true;
    }
    match path.strip_prefix(base) {
        // Exactly the mount itself, or a path below it. Anything else (`/apifoo` for `/api`) is a
        // different path that merely shares a byte prefix.
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// Pick the [`ServeTarget`] a request `path` dispatches to in a [`ServeTarget::Path`] mux, given
/// the request's URL path — what [`request_path`] returns, i.e. Go's `r.URL.Path`: percent-decoded,
/// with any scheme, authority and query already stripped, and not yet cleaned.
///
/// Pure and total over `(handlers, path)` — the whole routing decision, with no I/O — so it is
/// testable directly instead of only through a TLS-terminated socket. [`serve_http`] calls this; it
/// is the single definition of the rule, and a test that re-implemented it would be testing its own
/// copy rather than what dispatch does.
///
/// ## Go behaviour this mirrors
///
/// `getServeHandler` (`ipn/ipnlocal/serve.go` @ `49e148c4a30b4f8098f69468fd27a7021d85ea02`) resolves
/// a request in three steps, and so does this:
///
/// 1. **Exact lookup of the path.** A mount spelled exactly as the request's path wins verbatim,
///    before any cleaning (Go: `wsc.Handlers().GetOk(r.URL.Path)`).
/// 2. **Clean, then match.** Otherwise the path is [`clean_path`]ed — Go's `path.Clean` — and only
///    the *cleaned* path is offered to the mounts. Dot-dot is therefore resolved **before** any
///    mount is consulted: with mounts at `/` and `/api`, `/api/../secret` is `/secret` and is served
///    by `/`; it must never reach the `/api` backend, which was never mounted for it. Because the
///    path arrives percent-decoded, `/api/%2e%2e/secret` is that same request and gets that same
///    answer.
/// 3. **Refuse a path that is not absolute.** A cleaned path not starting with `/` matches nothing.
///    Go needs this guard because the malformed request targets — `*` (`GET *`) and the empty path
///    of an authority-form target — clean to `*` and `.`, which are `path.Dir` fixed points that
///    would spin its backwards walk forever. Here the walk cannot spin, but the guard still carries
///    Go's *routing* answer: those targets match no mount. Without it a root mount claims them,
///    because `/` normalizes to the empty prefix that claims every string. It fires on exactly what
///    it fires on in Go — a parsed path, which can no longer carry a scheme — so an absolute-form
///    `GET http://host/api` is routed on `/api` here as it is there, not refused.
///
/// Longest match wins among the mounts that claim the cleaned path (see [`mount_claims_path`]): the
/// one with the most path bytes is chosen, so `/api/v2` beats `/api` beats `/`. This is the same
/// answer as Go's backwards walk, which tries the path cut at each `/` from longest to shortest.
/// Ties (only reachable between the same mount spelled with and without a trailing slash, e.g.
/// `/api` and `/api/`) resolve to the last in `BTreeMap` order, deterministically. `None` means no
/// mount claims the path, which dispatch turns into a fail-closed 404.
fn match_path_handler<'h>(
    handlers: &'h BTreeMap<String, ServeTarget>,
    path: &str,
) -> Option<&'h ServeTarget> {
    // (1) The path, looked up exactly.
    if let Some(target) = handlers.get(path) {
        return Some(target);
    }
    // (2) Everything else routes on the cleaned path, never the uncleaned one.
    let cleaned = clean_path(path);
    // (3) Not an absolute path => no mount claims it.
    if !cleaned.starts_with('/') {
        return None;
    }
    handlers
        .iter()
        .filter(|(mount, _)| mount_claims_path(mount, &cleaned))
        .max_by_key(|(mount, _)| mount.strip_suffix('/').unwrap_or(mount).len())
        .map(|(_, target)| target)
}

/// Both direct proxies and path muxes must parse the request before dialing any backend.
/// Only resolve the overlay caller if the selected handler needs an identity.
async fn serve_http<S>(
    port: u16,
    mut tls: S,
    target: &ServeTarget,
    caller: impl Future<Output = proxy::Caller>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some((buf, end)) = read_http_head(&mut tls).await else {
        tracing::debug!(%port, "serve: incomplete/oversized request head; dropping conn");
        return;
    };
    let (head, buffered) = buf.split_at(end);
    let target = if let ServeTarget::Path { handlers } = target {
        let Some(path) = request_path(head) else {
            write_http_status(port, tls, "400 Bad Request").await;
            return;
        };
        let Some(target) = match_path_handler(handlers, &path) else {
            write_http_status(port, tls, "404 Not Found").await;
            return;
        };
        target
    } else {
        target
    };
    match target {
        ServeTarget::Proxy { to } => {
            proxy::forward(port, tls, to, head, buffered, caller.await).await
        }
        ServeTarget::Text { body } => write_text(port, tls, body).await,
        ServeTarget::Redirect { to, status } => serve_redirect(port, tls, to, *status).await,
        // Accept (no hand-back channel here), TcpForward (raw, not on a TLS path), nested Path
        // (rejected by validate), and any future `#[non_exhaustive]` variant are not servable as a
        // Path leaf: drop fail-closed rather than guess.
        _ => {
            tracing::warn!(%port, "serve path: unsupported nested target; dropping conn");
            write_http_status(port, tls, "404 Not Found").await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anonymous() -> proxy::Caller {
        proxy::Caller::Tailnet("192.0.2.1:7777".parse().unwrap(), None)
    }

    async fn serve_path(
        port: u16,
        tls: tokio::io::DuplexStream,
        handlers: &BTreeMap<String, ServeTarget>,
    ) {
        let target = ServeTarget::Path {
            handlers: handlers.clone(),
        };
        serve_http(port, tls, &target, async { anonymous() }).await;
    }

    fn proxy(to: &str) -> ServeTarget {
        ServeTarget::Proxy { to: to.into() }
    }

    #[test]
    fn cap_is_bounded() {
        assert_eq!(MAX_SERVE_CONNS_PER_PORT, 256);
    }

    #[test]
    fn reconcile_adds_new_ports() {
        let current = BTreeMap::new();
        let mut next = BTreeMap::new();
        next.insert(443u16, ServeTarget::Accept);
        next.insert(8443u16, proxy("127.0.0.1:8080"));
        let (add, remove) = pure_reconcile(&current, &next);
        assert_eq!(add, BTreeSet::from([443, 8443]));
        assert!(remove.is_empty());
    }

    #[test]
    fn reconcile_removes_dropped_ports() {
        let mut current = BTreeMap::new();
        current.insert(443u16, ServeTarget::Accept);
        current.insert(8443u16, proxy("127.0.0.1:8080"));
        let mut next = BTreeMap::new();
        next.insert(443u16, ServeTarget::Accept);
        let (add, remove) = pure_reconcile(&current, &next);
        assert!(add.is_empty());
        assert_eq!(remove, BTreeSet::from([8443]));
    }

    #[test]
    fn reconcile_changed_port_is_remove_and_add() {
        // Same port, different target => counts as both (full-replace would respawn it anyway).
        let mut current = BTreeMap::new();
        current.insert(443u16, proxy("127.0.0.1:8080"));
        let mut next = BTreeMap::new();
        next.insert(443u16, proxy("127.0.0.1:9090"));
        let (add, remove) = pure_reconcile(&current, &next);
        assert_eq!(add, BTreeSet::from([443]));
        assert_eq!(remove, BTreeSet::from([443]));
    }

    #[test]
    fn reconcile_unchanged_port_is_noop() {
        let mut current = BTreeMap::new();
        current.insert(443u16, ServeTarget::Accept);
        let next = current.clone();
        let (add, remove) = pure_reconcile(&current, &next);
        assert!(add.is_empty());
        assert!(remove.is_empty());
    }

    #[test]
    fn terminates_tls_matches_dispatch_arm() {
        // The dispatch decision (TLS vs raw) must agree with the type's own `terminates_tls`: only
        // TcpForward is raw; Accept/Proxy/Text/Path/Redirect all terminate TLS.
        assert!(ServeTarget::Accept.terminates_tls());
        assert!(proxy("127.0.0.1:8080").terminates_tls());
        assert!(ServeTarget::Text { body: "ok".into() }.terminates_tls());
        assert!(
            ServeTarget::Redirect {
                to: "/elsewhere".into(),
                status: 302,
            }
            .terminates_tls()
        );
        let mut handlers = BTreeMap::new();
        handlers.insert("/".to_string(), proxy("127.0.0.1:8080"));
        assert!(ServeTarget::Path { handlers }.terminates_tls());
        assert!(
            !ServeTarget::TcpForward {
                to: "127.0.0.1:5000".into()
            }
            .terminates_tls()
        );
    }

    #[test]
    fn find_header_end_shared_with_peerapi_doh() {
        // The local mirror was removed; serve dispatch now uses the shared peerAPI helper. Keep one
        // assertion that the shared fn behaves as serve dispatch relies on (peerapi_doh owns the
        // exhaustive coverage).
        assert_eq!(
            crate::peerapi_doh::find_header_end(b"GET / HTTP/1.1\r\n\r\n"),
            Some(18)
        );
        assert_eq!(
            crate::peerapi_doh::find_header_end(b"GET / HTTP/1.1\r\n"),
            None
        );
    }

    #[test]
    fn request_path_strips_query() {
        assert_eq!(
            request_path(b"GET /api/v1?x=1 HTTP/1.1\r\nHost: h\r\n\r\n").as_deref(),
            Some("/api/v1")
        );
        assert_eq!(
            request_path(b"GET / HTTP/1.1\r\n\r\n").as_deref(),
            Some("/")
        );
        assert_eq!(request_path(b"not a request").as_deref(), None);
    }

    #[test]
    fn request_path_none_on_malformed_request_line() {
        // No method/version framing at all => httparse rejects => None.
        assert_eq!(request_path(b"GARBAGE\r\n\r\n").as_deref(), None);
        // Empty buffer => incomplete => None.
        assert_eq!(request_path(b"").as_deref(), None);
    }

    #[test]
    fn request_target_path_matches_go_url_path() {
        // Each row is Go's `r.URL.Path` for that request line — the string `getServeHandler` looks
        // up, cleans and walks. `None` is Go's parse error, which its server answers with a 400
        // without ever reaching a handler.
        for (method, target, want) in [
            // Origin-form: the ordinary case, query cut off.
            ("GET", "/", Some("/")),
            ("GET", "/api/v1", Some("/api/v1")),
            ("GET", "/api/v1?x=1", Some("/api/v1")),
            ("GET", "/api?", Some("/api")),
            // Percent-decoded, which is the whole point: an encoded dot-dot is a dot-dot, so
            // `clean_path` can resolve it before any mount is consulted.
            ("GET", "/api/%2e%2e/secret", Some("/api/../secret")),
            ("GET", "/api/%2E%2E/secret", Some("/api/../secret")),
            ("GET", "/api/..%2fsecret", Some("/api/../secret")),
            // `%2f` is a real separator once decoded, exactly as it is in Go.
            ("GET", "/api%2Fv2", Some("/api/v2")),
            ("GET", "/%41", Some("/A")),
            // `+` is only a space in a query *component*; in a path it stays a `+`.
            ("GET", "/a+b", Some("/a+b")),
            // Absolute-form (RFC 7230 §5.3.2): scheme and authority are stripped, leaving the path.
            ("GET", "http://host/api", Some("/api")),
            ("GET", "https://host/api/v2?x=1", Some("/api/v2")),
            ("GET", "http://user@host/api", Some("/api")),
            ("GET", "http://host", Some("")),
            ("GET", "http://host/", Some("/")),
            // No scheme means no authority to split: `//foo/bar` is a path (it cleans to /foo/bar).
            ("GET", "//foo/bar", Some("//foo/bar")),
            // Targets with no path at all. All of these clean to "." or "*", so no mount claims them.
            ("GET", "*", Some("*")),
            ("GET", "host:443", Some("")),
            ("CONNECT", "host:443", Some("")),
            ("CONNECT", "192.0.2.1:443", Some("")),
            ("CONNECT", "*", Some("")),
            // Go's parse errors => 400 before any handler.
            ("GET", "", None),
            ("GET", "api/v2", None),
            ("GET", ":80/x", None),
            ("GET", "/api/%zz", None),
            ("GET", "/api/%2", None),
            ("GET", "/api/%", None),
            ("GET", "/api/\u{1}", None),
        ] {
            assert_eq!(
                request_target_path(method, target).as_deref(),
                want,
                "request_target_path({method:?}, {target:?})"
            );
        }
    }

    #[test]
    fn request_path_returns_the_decoded_url_path() {
        // Straight off the wire through the production parse: what dispatch routes on is Go's
        // `r.URL.Path`, not the bytes of the request target.
        assert_eq!(
            request_path(b"GET /api/%2e%2e/secret HTTP/1.1\r\nHost: h\r\n\r\n").as_deref(),
            Some("/api/../secret")
        );
        assert_eq!(
            request_path(b"GET http://host/api?x=1 HTTP/1.1\r\nHost: host\r\n\r\n").as_deref(),
            Some("/api")
        );
        // A bad escape is not a path: Go's server answers 400, and so does dispatch.
        assert_eq!(
            request_path(b"GET /api/%zz HTTP/1.1\r\nHost: h\r\n\r\n").as_deref(),
            None
        );
    }

    /// Route one request head the way dispatch does: the production parse ([`request_path`])
    /// feeding the production selection ([`match_path_handler`]). Nothing here re-implements
    /// either.
    fn route<'h>(
        head: &[u8],
        handlers: &'h BTreeMap<String, ServeTarget>,
    ) -> Option<&'h ServeTarget> {
        match_path_handler(handlers, &request_path(head)?)
    }

    #[test]
    fn percent_encoded_dot_dot_does_not_reach_the_mount_it_climbed_out_of() {
        // The bug: routing on the raw target leaves `%2e%2e` an ordinary path segment, so the
        // cleaning finds no dot-dot to resolve and the `/api` mount claims a request for
        // `/secret`. Go decodes first, cleans `/api/../secret` to `/secret`, and serves it from `/`.
        let handlers = mux();
        let root = proxy("127.0.0.1:1");
        let api = proxy("127.0.0.1:2");
        let api_v2 = proxy("127.0.0.1:3");
        for target in [
            "/api/%2e%2e/secret",
            "/api/%2E%2E/secret",
            "/api/..%2fsecret",
            "/api%2f..%2fsecret",
            "/api/v2/%2e%2e/%2e%2e/secret",
        ] {
            let head = format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
            let picked = route(head.as_bytes(), &handlers);
            assert_ne!(
                picked,
                Some(&api),
                "{target} must not reach the /api backend"
            );
            assert_ne!(
                picked,
                Some(&api_v2),
                "{target} must not reach the /api/v2 backend"
            );
            assert_eq!(
                picked,
                Some(&root),
                "{target} decodes and cleans to /secret, which only / claims"
            );
        }
        // Decoding cuts both ways: an encoded separator that lands inside a mount routes there.
        let head = b"GET /api%2fv2/x HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(
            route(head, &handlers),
            Some(&api_v2),
            "/api%2fv2/x decodes to /api/v2/x"
        );
    }

    #[test]
    fn absolute_form_request_target_routes_on_its_path() {
        // RFC 7230 §5.3.2 requires every server to accept absolute-form. Go's `r.URL.Path` is
        // `/api`, so the `/api` mount serves it; cleaning the raw target gives `http:/host/api`,
        // which is not absolute and would 404.
        let handlers = mux();
        let api = proxy("127.0.0.1:2");
        for target in [
            "http://host/api",
            "https://host/api",
            "http://host/api?x=1",
            "http://user@host/api/v1",
        ] {
            let head = format!("GET {target} HTTP/1.1\r\nHost: host\r\n\r\n");
            assert_eq!(
                route(head.as_bytes(), &handlers),
                Some(&api),
                "{target} is a request for /api"
            );
        }
        // ...and the cleaning still applies to the path it carries.
        let head = b"GET http://host/api/../secret HTTP/1.1\r\nHost: host\r\n\r\n";
        assert_eq!(route(head, &handlers), Some(&proxy("127.0.0.1:1")));
    }

    /// The mux `serve_path` dispatch tests below route against: root, `/api`, `/api/v2`, each with a
    /// distinguishable backend so a test can assert which one a path did *not* reach.
    fn mux() -> BTreeMap<String, ServeTarget> {
        let mut handlers: BTreeMap<String, ServeTarget> = BTreeMap::new();
        handlers.insert("/".to_string(), proxy("127.0.0.1:1"));
        handlers.insert("/api".to_string(), proxy("127.0.0.1:2"));
        handlers.insert("/api/v2".to_string(), proxy("127.0.0.1:3"));
        handlers
    }

    #[test]
    fn longest_matching_mount_wins() {
        // Calls the production selection (`serve_path` calls the same fn) — not a copy of it.
        let handlers = mux();
        assert_eq!(
            match_path_handler(&handlers, "/api/v2/x"),
            Some(&proxy("127.0.0.1:3")),
            "the longest mount claiming the path must win"
        );
        assert_eq!(
            match_path_handler(&handlers, "/api/v1"),
            Some(&proxy("127.0.0.1:2"))
        );
        assert_eq!(
            match_path_handler(&handlers, "/api"),
            Some(&proxy("127.0.0.1:2"))
        );
        assert_eq!(
            match_path_handler(&handlers, "/other"),
            Some(&proxy("127.0.0.1:1"))
        );
    }

    #[test]
    fn mount_does_not_claim_a_longer_first_segment() {
        // The negative case, and the whole point: a `/api` mount must NOT swallow `/apifoo`. A raw
        // byte-prefix test routes these to the `/api` backend; Go's segment-boundary lookup does
        // not, and neither may we. Assert where they must *not* go, not only where they must.
        let handlers = mux();
        let api = proxy("127.0.0.1:2");
        let root = proxy("127.0.0.1:1");
        for path in ["/apifoo", "/apibar", "/api-internal", "/api_v2", "/apis/x"] {
            let picked = match_path_handler(&handlers, path);
            assert_ne!(picked, Some(&api), "{path} must not reach the /api backend");
            assert_eq!(
                picked,
                Some(&root),
                "{path} must fall through to the / mount"
            );
        }
        // Same shape one level down: `/api/v2` must not claim `/api/v20`.
        let picked = match_path_handler(&handlers, "/api/v20");
        assert_ne!(
            picked,
            Some(&proxy("127.0.0.1:3")),
            "/api/v20 must not reach the /api/v2 backend"
        );
        assert_eq!(picked, Some(&api));
    }

    #[test]
    fn mount_claims_itself_and_paths_below_it() {
        assert!(mount_claims_path("/api", "/api"));
        assert!(mount_claims_path("/api", "/api/"));
        assert!(mount_claims_path("/api", "/api/v2/x"));
        assert!(!mount_claims_path("/api", "/apifoo"));
        assert!(!mount_claims_path("/api", "/ap"));
        assert!(!mount_claims_path("/api", "/"));
        // The root mount claims everything.
        assert!(mount_claims_path("/", "/"));
        assert!(mount_claims_path("/", "/anything/at/all"));
    }

    #[test]
    fn trailing_slash_mount_needs_no_doubled_slash() {
        // `/api/` is the same mount as `/api`: it claims `/api/v2`, not only `/api//v2`.
        assert!(mount_claims_path("/api/", "/api/v2"));
        assert!(mount_claims_path("/api/", "/api/"));
        assert!(mount_claims_path("/api/", "/api"));
        assert!(!mount_claims_path("/api/", "/apifoo"));

        let mut handlers: BTreeMap<String, ServeTarget> = BTreeMap::new();
        handlers.insert("/".to_string(), proxy("127.0.0.1:1"));
        handlers.insert("/api/".to_string(), proxy("127.0.0.1:2"));
        assert_eq!(
            match_path_handler(&handlers, "/api/v2"),
            Some(&proxy("127.0.0.1:2"))
        );
        assert_eq!(
            match_path_handler(&handlers, "/apifoo"),
            Some(&proxy("127.0.0.1:1")),
            "/apifoo must fall through to / even when the mount is spelled /api/"
        );
    }

    #[test]
    fn clean_path_matches_go_path_clean() {
        // The table is Go's own `path.Clean` test table (Go stdlib `path/path_test.go`), which is
        // the cleaning `getServeHandler` applies before it consults the mounts.
        for (input, want) in [
            ("", "."),
            ("abc", "abc"),
            ("abc/def", "abc/def"),
            ("a/b/c", "a/b/c"),
            (".", "."),
            ("..", ".."),
            ("../..", "../.."),
            ("/abc", "/abc"),
            ("/", "/"),
            ("abc/", "abc"),
            ("abc/def/", "abc/def"),
            ("a/b/c/", "a/b/c"),
            ("./", "."),
            ("../", ".."),
            ("../../", "../.."),
            ("/abc/", "/abc"),
            ("abc//def//ghi", "abc/def/ghi"),
            ("//abc", "/abc"),
            ("///abc", "/abc"),
            ("//abc//", "/abc"),
            ("abc//", "abc"),
            ("abc/./def", "abc/def"),
            ("/./abc/def", "/abc/def"),
            ("abc/..", "."),
            ("abc/def/..", "abc"),
            ("abc/def/../ghi", "abc/ghi"),
            ("abc/def/../../ghi", "ghi"),
            ("abc/def/../../..", ".."),
            ("/abc/def/../../..", "/"),
            ("abc/./../def", "def"),
            ("abc//./../def", "def"),
            ("abc/../../././../def", "../../def"),
            // A rooted path can never climb above the root: the leading `..` is dropped.
            ("/../abc", "/abc"),
            ("/api/../secret", "/secret"),
            // The malformed request targets. Neither becomes absolute, which is what the
            // "not absolute" refusal keys off.
            ("*", "*"),
            ("host:443", "host:443"),
        ] {
            assert_eq!(clean_path(input), want, "clean_path({input:?})");
        }
    }

    #[test]
    fn dot_dot_segment_is_cleaned_before_the_mounts_are_consulted() {
        // The bug: matching the RAW target means `/api/../secret` starts with `/api/`, so the `/api`
        // mount claims it and the request reaches a backend it was never mounted for. Go cleans
        // first — the path is `/secret`, which only the `/` mount claims.
        let handlers = mux();
        let root = proxy("127.0.0.1:1");
        let api = proxy("127.0.0.1:2");
        let api_v2 = proxy("127.0.0.1:3");

        for path in [
            "/api/../secret",
            "/api/v2/../../secret",
            "/api/./../secret",
            "/api/..//secret",
            // Climbing above the root is dropped, not an escape: still `/secret`.
            "/../api/../secret",
        ] {
            let picked = match_path_handler(&handlers, path);
            assert_ne!(picked, Some(&api), "{path} must not reach the /api backend");
            assert_ne!(
                picked,
                Some(&api_v2),
                "{path} must not reach the /api/v2 backend"
            );
            assert_eq!(
                picked,
                Some(&root),
                "{path} cleans to /secret, which only / claims"
            );
        }

        // Cleaning cuts both ways: a dot-dot that lands back inside a mount still routes there.
        assert_eq!(
            match_path_handler(&handlers, "/api/v2/../v2/x"),
            Some(&api_v2),
            "/api/v2/../v2/x cleans to /api/v2/x"
        );
        assert_eq!(
            match_path_handler(&handlers, "/api/v2/.."),
            Some(&api),
            "/api/v2/.. cleans to /api"
        );
        // Redundant separators and dot segments normalize away too.
        assert_eq!(match_path_handler(&handlers, "//api//v2//x"), Some(&api_v2));
        assert_eq!(match_path_handler(&handlers, "/api/./v2"), Some(&api_v2));
    }

    #[test]
    fn malformed_request_target_matches_no_mount() {
        // `GET * HTTP/1.1` yields the target `*`, and an authority-form target has no path at all.
        // Go refuses both (they do not clean to an absolute path). A root mount normalizes to the
        // empty prefix that claims every string, so without the refusal `*` would be served by `/`.
        let handlers = mux();
        for target in ["*", "host:443", "example.com:443", "", ".", "..", "api/v2"] {
            assert_eq!(
                match_path_handler(&handlers, target),
                None,
                "{target:?} is not an absolute path and must match no mount, not even /"
            );
        }
        // A mount spelled exactly as the raw target still wins: that is Go's first lookup, which
        // happens before the cleaning and the absolute-path refusal.
        let mut odd: BTreeMap<String, ServeTarget> = BTreeMap::new();
        odd.insert("*".to_string(), proxy("127.0.0.1:9"));
        assert_eq!(match_path_handler(&odd, "*"), Some(&proxy("127.0.0.1:9")));
    }

    #[test]
    fn unmatched_path_selects_nothing() {
        // No root mount => a path no mount claims is `None`, which dispatch turns into a 404.
        let mut handlers: BTreeMap<String, ServeTarget> = BTreeMap::new();
        handlers.insert("/api".to_string(), proxy("127.0.0.1:2"));
        assert_eq!(match_path_handler(&handlers, "/apifoo"), None);
        assert_eq!(match_path_handler(&handlers, "/other"), None);
        assert_eq!(
            match_path_handler(&handlers, "/api/v2"),
            Some(&proxy("127.0.0.1:2"))
        );
    }

    #[test]
    fn redirect_reason_known_statuses() {
        assert_eq!(redirect_reason(301), "Moved Permanently");
        assert_eq!(redirect_reason(308), "Permanent Redirect");
        assert_eq!(redirect_reason(399), "Redirect");
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Read everything the server side wrote to the `client` half of a duplex until the server task
    /// closes its end (drop/shutdown), returning it as a `String`.
    async fn drain_to_string(mut client: tokio::io::DuplexStream) -> String {
        let mut out = Vec::new();
        drop(client.read_to_end(&mut out).await);
        String::from_utf8(out).expect("server emitted valid utf8")
    }

    #[tokio::test]
    async fn serve_redirect_emits_exact_response() {
        let (client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move {
            serve_redirect(443, server, "/elsewhere", 302).await;
        });
        let got = drain_to_string(client).await;
        t.await.unwrap();
        assert_eq!(
            got,
            "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn write_http_status_emits_status_line() {
        let (client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move {
            write_http_status(443, server, "404 Not Found").await;
        });
        let got = drain_to_string(client).await;
        t.await.unwrap();
        assert_eq!(
            got,
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );

        let (client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move {
            write_http_status(443, server, "400 Bad Request").await;
        });
        let got = drain_to_string(client).await;
        t.await.unwrap();
        assert_eq!(
            got,
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn read_http_head_reads_terminated_head() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"GET /api HTTP/1.1\r\nHost: h\r\n\r\nBODY")
            .await
            .unwrap();
        drop(client);
        let (buf, end) = read_http_head(&mut server).await.expect("complete head");
        // `end` points just past the terminator; the head + trailing body are both buffered.
        assert_eq!(&buf[..end], b"GET /api HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(&buf[end..], b"BODY");
    }

    #[tokio::test]
    async fn read_http_head_none_on_early_eof() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        drop(client); // EOF before the terminator
        assert!(read_http_head(&mut server).await.is_none());
    }

    #[tokio::test]
    async fn read_http_head_none_on_oversized_head() {
        let (mut client, mut server) = tokio::io::duplex(MAX_HTTP_HEAD + 1024);
        // A head that never terminates and exceeds MAX_HTTP_HEAD must be dropped fail-closed.
        let oversized = vec![b'a'; MAX_HTTP_HEAD + 1024];
        client.write_all(&oversized).await.unwrap();
        drop(client);
        assert!(read_http_head(&mut server).await.is_none());
    }

    #[tokio::test]
    async fn read_http_head_never_exceeds_max_head() {
        // A terminator landing exactly at the bound still succeeds (the buffer never overshoots).
        let (mut client, mut server) = tokio::io::duplex(MAX_HTTP_HEAD + 16);
        let mut head = vec![b'a'; MAX_HTTP_HEAD - 4];
        head.extend_from_slice(b"\r\n\r\n");
        assert_eq!(head.len(), MAX_HTTP_HEAD);
        client.write_all(&head).await.unwrap();
        drop(client);
        let (buf, end) = read_http_head(&mut server).await.expect("head at bound");
        assert_eq!(end, MAX_HTTP_HEAD);
        assert!(buf.len() <= MAX_HTTP_HEAD);
    }

    const PROXY_REQUEST: &[u8] = b"POST / HTTP/1.1\r\nHost: h\r\n\
        Tailscale-User-Login: forged\r\ntailscale_USER-login: forged\r\n\
        Tailscale-User-Name: forged\r\nTailscale-User-Profile-Pic: forged\r\n\
        Tailscale-Headers-Info: forged\r\nTailscale-Funnel-Request: forged\r\n\
        Tailscale-App-Capabilities: forged\r\nTailscale_App-Capabilities: forged\r\n\
        X-Forwarded-For: forged\r\nX_Forwarded_Host: forged\r\nX-Forwarded-Proto: forged\r\n\
        X-Other: keep\r\nContent-Length: 4\r\n\r\nbody";

    fn proxy_target(to: &str, nested: bool) -> ServeTarget {
        if nested {
            ServeTarget::Path {
                handlers: BTreeMap::from([("/".into(), proxy(to))]),
            }
        } else {
            proxy(to)
        }
    }

    const RESPONSE: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";

    // Complete the four-byte upload, answer as a Connection: close backend, then check
    // everything else the proxy sent, including any bytes already read with the head.
    async fn finish_upload(mut backend: tokio::net::TcpStream, buffered: &[u8]) {
        let mut body = buffered.to_vec();
        let have = body.len();
        assert!(have <= 4);
        body.resize(4, 0);
        backend.read_exact(&mut body[have..]).await.unwrap();
        backend.write_all(RESPONSE).await.unwrap();
        backend.shutdown().await.unwrap();
        backend.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"body");
    }

    async fn capture_request(
        nested: bool,
        caller: proxy::Caller,
        server: impl AsyncReadWrite + 'static,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = proxy_target(&listener.local_addr().unwrap().to_string(), nested);
        let mut task = tokio::spawn(async move {
            serve_http(443, server, &target, std::future::ready(caller)).await;
        });
        let (mut backend, _) = tokio::select! {
            result = listener.accept() => result.unwrap(),
            result = &mut task => panic!("proxy exited before dialing: {result:?}"),
        };
        let (buf, end) = read_http_head(&mut backend).await.unwrap();
        finish_upload(backend, &buf[end..]).await;
        task.await.unwrap();
        let sent = String::from_utf8(buf[..end].to_vec()).unwrap();
        assert!(!sent.contains("forged"), "{sent}");
        assert!(sent.contains("X-Other: keep\r\n"));
        assert!(sent.contains("X-Forwarded-Host: h\r\n"));
        assert!(sent.contains("X-Forwarded-Proto: https\r\n"));
        assert!(sent.contains("Connection: close\r\n"));
        sent
    }

    // Go v1.106.0 ipn/ipnlocal/serve.go:1010-1012,1159-1209,1226-1233.
    #[tokio::test]
    async fn proxy_strips_caller_identity() {
        for nested in [false, true] {
            let (mut client, server) = tokio::io::duplex(4096);
            client.write_all(PROXY_REQUEST).await.unwrap();
            // The second head is already in the same read as the first.
            client.write_all(PROXY_REQUEST).await.unwrap();
            let sent = capture_request(nested, anonymous(), server).await;
            assert!(!sent.to_ascii_lowercase().contains("tailscale"));
            assert!(sent.contains("X-Forwarded-For: 192.0.2.1\r\n"));
        }
    }

    #[tokio::test]
    async fn proxy_uses_only_the_untagged_overlay_callers_whois_profile() {
        use crate::peer_tracker::{
            PeerTracker,
            tka_tests::{no_logout, peer_node, test_env},
        };
        use kameo::actor::Spawn;
        use tokio::sync::watch;

        let tracker = PeerTracker::spawn((
            test_env(),
            watch::channel(None).1,
            watch::channel(None).1,
            no_logout(),
        ));
        let mut peer = peer_node("peer", [7; 32], vec![]);
        peer.user_id = 42;
        let user = ts_control::UserProfile {
            id: 42,
            login_name: "alice@example.com".into(),
            display_name: Some("Zoë A".into()),
            profile_pic_url: Some(
                "https://pics.example.com/a?s=1&v=2\r\nX-Forged: 1\u{a0}\r\n".into(),
            ),
            groups: vec![],
        };
        for tagged in [false, true] {
            if tagged {
                peer.tags.push("tag:server".into());
            }
            let map = ts_control::FoldedMap {
                peers: Arc::new([(peer.id, Arc::new(peer.clone()))].into_iter().collect()),
                user_profiles: Arc::new([(user.id, Arc::new(user.clone()))].into_iter().collect()),
                ..Default::default()
            };
            let opening = crate::compat::LegacyProjection::default()
                .project(ts_control::SessionOpen::Fresh, &map);
            tracker.ask(Arc::new(opening)).await.unwrap();
            let addr = "192.0.2.1:7777".parse().unwrap();
            let caller = proxy::Caller::lookup(addr, Some(&tracker.downgrade())).await;
            let (mut client, server) = tokio::io::duplex(4096);
            client.write_all(PROXY_REQUEST).await.unwrap();
            let sent = capture_request(true, caller, server).await;
            if tagged {
                assert!(!sent.to_ascii_lowercase().contains("tailscale"));
            } else {
                assert!(sent.contains("Tailscale-User-Login: alice@example.com\r\n"));
                assert!(sent.contains("Tailscale-User-Name: =?utf-8?q?Zo=C3=AB_A?=\r\n"));
                assert!(sent.contains(
                    "Tailscale-User-Profile-Pic: https://pics.example.com/a?s=1&v=2  X-Forged: 1\u{a0}\r\n"
                ));
                assert!(
                    sent.contains(
                        "Tailscale-Headers-Info: https://tailscale.com/s/serve-headers\r\n"
                    )
                );
                assert!(!sent.contains("Tailscale-Funnel-Request"));
                assert!(!sent.contains("Tailscale-App-Capabilities"));
            }
        }
    }

    /// The backend of a raw forward sees a connection from this host. WhoIs on that address names
    /// the peer that opened it, for as long as it is open (Go `LocalBackend.WhoIs`,
    /// `ipn/ipnlocal/local.go:1816-1843`).
    #[tokio::test]
    async fn whois_names_the_peer_behind_a_forwarded_connection() {
        use crate::peer_tracker::{
            PeerTracker,
            tka_tests::{no_logout, peer_node, test_env},
        };
        use kameo::actor::Spawn;
        use netstack::{HasChannel, netcore::NetstackControl};
        use tokio::sync::watch;

        const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

        let tracker = PeerTracker::spawn((
            test_env(),
            watch::channel(None).1,
            watch::channel(None).1,
            no_logout(),
        ));
        // `peer_node` lives at 192.0.2.1, the address the client stack dials from.
        let peer = peer_node("peer", [7; 32], vec![]);
        let map = ts_control::FoldedMap {
            peers: Arc::new([(peer.id, Arc::new(peer.clone()))].into_iter().collect()),
            ..Default::default()
        };
        let opening = crate::compat::LegacyProjection::default()
            .project(ts_control::SessionOpen::Fresh, &map);
        tracker.ask(Arc::new(opening)).await.unwrap();

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut stacks = tokio::task::JoinSet::new();
        stacks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        stacks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        let (me, caller) = (Ipv4Addr::new(192, 0, 2, 9), Ipv4Addr::new(192, 0, 2, 1));
        srv.set_ips([me.into()]).await.unwrap();
        cli.set_ips([caller.into()]).await.unwrap();

        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let manager = ServeManager::new(srv, me);
        let _accepted = manager.set(
            ServeState::default(),
            BTreeMap::from([(
                5432,
                ResolvedPort {
                    target: ServeTarget::TcpForward {
                        to: backend.local_addr().unwrap().to_string(),
                    },
                    acceptor: None,
                },
            )]),
        );

        // The port binds in its own task, so the first dials may be refused.
        let conn = tokio::time::timeout(WAIT, async {
            for port in 40000.. {
                if let Ok(conn) = cli
                    .tcp_connect((caller, port).into(), (me, 5432).into())
                    .await
                {
                    return conn;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            unreachable!()
        })
        .await
        .expect("the serve port accepts");
        let (mut inbound, seen) = tokio::time::timeout(WAIT, backend.accept())
            .await
            .expect("the forward dials its backend")
            .unwrap();

        let lookup = async |whois| Ok(tracker.ask(whois).await?);
        let who = manager.proxy_map.whois(&lookup, None, seen).await.unwrap();
        assert_eq!(who.expect("a known caller").node.stable_id, peer.stable_id);
        let no_port = std::net::SocketAddr::new(seen.ip(), 0);
        assert!(
            manager
                .proxy_map
                .whois(&lookup, None, no_port)
                .await
                .unwrap()
                .is_none(),
            "an address without a port names no connection"
        );

        drop(conn);
        inbound.shutdown().await.unwrap();
        tokio::time::timeout(WAIT, async {
            while manager
                .proxy_map
                .whois(&lookup, None, seen)
                .await
                .unwrap()
                .is_some()
            {}
        })
        .await
        .expect("the closed connection is forgotten");
    }

    /// A port that stays, or that comes back at once, belongs to the last config.
    #[tokio::test]
    async fn every_config_gets_its_ports() {
        use netstack::{HasChannel, netcore::NetstackControl};
        use tokio::net::TcpListener;

        const PORT: u16 = 5432;

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut stacks = JoinSet::new();
        stacks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        stacks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        let (me, caller) = (Ipv4Addr::new(192, 0, 2, 9), Ipv4Addr::new(192, 0, 2, 1));
        srv.set_ips([me.into()]).await.unwrap();
        cli.set_ips([caller.into()]).await.unwrap();

        let manager = ServeManager::new(srv.clone(), me);
        let forward = |to: &TcpListener| {
            let to = to.local_addr().unwrap().to_string();
            let target = ServeTarget::TcpForward { to };
            let acceptor = None;
            BTreeMap::from([(PORT, ResolvedPort { target, acceptor })])
        };
        let mut local = 40000;
        for between in 0..4 {
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            // Other configs come and go before this one has bound anything.
            for i in 0..between {
                let ports = if i % 2 == 0 {
                    BTreeMap::new()
                } else {
                    forward(&backend)
                };
                drop(manager.set(ServeState::default(), ports));
            }
            let _accepted = manager.set(ServeState::default(), forward(&backend));

            // The first dials can still find the previous config, or no listener.
            let dials = async {
                let mut open = Vec::new();
                loop {
                    local += 1;
                    let dial = cli.tcp_connect((caller, local).into(), (me, PORT).into());
                    open.extend(dial.await);
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                conn = backend.accept() => drop(conn.unwrap()),
                () = dials => {}
                () = tokio::time::sleep(std::time::Duration::from_secs(10)) => {
                    panic!("no listener for the config after {between} others");
                }
            }
        }

        // Without a manager there is no listener.
        drop(manager);
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !srv.bound_tcp_ports().await.unwrap().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the port is free again");
    }

    #[tokio::test]
    async fn proxy_marks_funnel_without_user_identity() {
        for nested in [false, true] {
            let (mut client, server) = tokio::io::duplex(4096);
            client.write_all(PROXY_REQUEST).await.unwrap();
            let conn = crate::funnel::FunnelAccepted {
                src: "192.0.2.1:7777".into(),
                target: "host:443".into(),
                stream: Box::new(server),
            };
            let sent = capture_request(nested, (&conn).into(), conn.stream).await;
            assert!(sent.contains("Tailscale-Funnel-Request: ?1\r\n"));
            assert_eq!(sent.to_ascii_lowercase().matches("tailscale").count(), 1);
        }
    }

    #[tokio::test]
    async fn proxy_refuses_unframed_or_unsupported_requests_before_dialing() {
        // The Serve TLS acceptor advertises no h2. Never splice a prior-knowledge preface or an
        // h2c upgrade: later requests on that stream would carry their own identity headers.
        for request in [
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
            "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: h2c/1\r\n\r\n",
            "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: h2\r\n\r\n",
            "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: HTTP/2.0\r\n\r\n",
            "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket, HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            "GET / HTTP/1.1\r\nConnection: upgrade\r\nUpgrade: websocket\r\nContent-Length: 1\r\n\r\n",
            "GET / HTTP/1.1\r\nTailscale-User-Login : forged\r\n\r\n",
            // obs-fold continuation line
            "GET / HTTP/1.1\r\nX-A: a\r\n Tailscale-User-Login: forged\r\n\r\n",
            "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer_Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
        ] {
            for nested in [false, true] {
                let (mut client, server) = tokio::io::duplex(4096);
                client.write_all(request.as_bytes()).await.unwrap();
                let target = proxy_target("invalid", nested);
                serve_http(443, server, &target, async { anonymous() }).await;
                let response = drain_to_string(client).await;
                assert!(
                    response.starts_with("HTTP/1.1 400 "),
                    "{request:?}: {response:?}"
                );
            }
        }
    }

    async fn spawn_proxy(
        request: &'static [u8],
        nested: bool,
    ) -> (
        tokio::io::DuplexStream,
        tokio::net::TcpStream,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = proxy_target(&listener.local_addr().unwrap().to_string(), nested);
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(request).await.unwrap();
        let task = tokio::spawn(async move {
            serve_http(443, server, &target, async { anonymous() }).await;
        });
        let (backend, _) = listener.accept().await.unwrap();
        (client, backend, task)
    }

    // Go's server decodes the chunks and its transport encodes them again (net/http/internal/chunked.go).
    #[tokio::test]
    async fn proxy_reframes_a_chunked_upload_and_stops_at_its_last_chunk() {
        const REQUEST: &[u8] = b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\
            Tailscale-User-Login: forged\r\n\r\n4;ext=1\r\nbody\r\n0\r\n\
            Tailscale-User-Login: forged\r\n\r\nGET / HTTP/1.1\r\nTailscale-User-Login: forged\r\n\r\n";
        for nested in [false, true] {
            let (client, mut backend, task) = spawn_proxy(REQUEST, nested).await;
            let (buf, end) = read_http_head(&mut backend).await.unwrap();
            let head = String::from_utf8(buf[..end].to_vec()).unwrap();
            assert!(!head.contains("forged"), "{head}");
            assert!(head.contains("Transfer-Encoding: chunked\r\nConnection: close\r\n"));
            let expected = b"4\r\nbody\r\n0\r\n\r\n";
            let mut body = buf[end..].to_vec();
            assert!(body.len() <= expected.len());
            let have = body.len();
            body.resize(expected.len(), 0);
            backend.read_exact(&mut body[have..]).await.unwrap();
            backend.write_all(RESPONSE).await.unwrap();
            backend.shutdown().await.unwrap();
            backend.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, expected);
            assert_eq!(drain_to_string(client).await.as_bytes(), RESPONSE);
            task.await.unwrap();
        }
    }

    const UPGRADE: &[u8] = b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, Upgrade\r\n\
        Upgrade: websocket\r\nTailscale-User-Login: forged\r\n\r\nearly";

    // Go v1.106.0 serves WebSockets through httputil.ReverseProxy, which splices only after 101.
    #[tokio::test]
    async fn proxy_splices_a_websocket_upgrade_after_101() {
        const SWITCHED: &[u8] =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        for nested in [false, true] {
            let (mut client, mut backend, task) = spawn_proxy(UPGRADE, nested).await;
            let (buf, end) = read_http_head(&mut backend).await.unwrap();
            let head = String::from_utf8(buf[..end].to_vec()).unwrap();
            assert!(!head.contains("forged"), "{head}");
            assert!(head.ends_with("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"));
            assert_eq!(buf.len(), end, "client bytes arrived before 101");
            backend.write_all(SWITCHED).await.unwrap();
            let mut early = [0; 5];
            backend.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"early");
            backend.write_all(b"pong").await.unwrap();
            backend.shutdown().await.unwrap();
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
            let got = drain_to_string(client).await;
            assert_eq!(got.as_bytes(), [SWITCHED, b"pong"].concat());
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn proxy_forwards_no_client_bytes_after_a_refused_upgrade() {
        const REFUSED: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        for nested in [false, true] {
            let (mut client, mut backend, task) = spawn_proxy(UPGRADE, nested).await;
            let (buf, end) = read_http_head(&mut backend).await.unwrap();
            assert_eq!(buf.len(), end);
            // A keep-alive backend that waits for a second request on the same connection.
            backend.write_all(REFUSED).await.unwrap();
            let mut got = vec![0; REFUSED.len()];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, REFUSED);
            client
                .write_all(b"GET / HTTP/1.1\r\nTailscale-User-Login: forged\r\n\r\n")
                .await
                .unwrap();
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty(), "{:?}", String::from_utf8_lossy(&rest));
            task.await.unwrap();
        }
    }

    // Go's httputil.ReverseProxy (handleUpgradeResponse) splices only when the 101 response
    // carries Connection: upgrade and an Upgrade header matching the requested protocol.
    #[tokio::test]
    async fn proxy_refuses_101_with_mismatched_or_missing_upgrade_header() {
        for bad_101 in [
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".as_slice(),
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n".as_slice(),
        ] {
            for nested in [false, true] {
                let (client, mut backend, task) = spawn_proxy(UPGRADE, nested).await;
                let (buf, end) = read_http_head(&mut backend).await.unwrap();
                assert_eq!(buf.len(), end);
                backend.write_all(bad_101).await.unwrap();
                backend.shutdown().await.unwrap();
                let got = drain_to_string(client).await;
                assert!(
                    got.starts_with("HTTP/1.1 502 "),
                    "{:?}: {got:?}",
                    String::from_utf8_lossy(bad_101)
                );
                let mut rest = Vec::new();
                backend.read_to_end(&mut rest).await.unwrap();
                assert!(
                    rest.is_empty(),
                    "client bytes spliced on bad 101: {:?}",
                    String::from_utf8_lossy(&rest)
                );
                task.await.unwrap();
            }
        }
    }

    // Go's transport treats every 1xx but 101 as interim and the reverse proxy relays it
    // (net/http transport.go:2711-2729, httputil/reverseproxy.go:546-560); the 101 that follows
    // still switches protocols.
    #[tokio::test]
    async fn proxy_relays_interim_heads_before_a_websocket_101() {
        const HINTS: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n";
        const SWITCHED: &[u8] =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        for nested in [false, true] {
            let (mut client, mut backend, task) = spawn_proxy(UPGRADE, nested).await;
            let (buf, end) = read_http_head(&mut backend).await.unwrap();
            assert_eq!(buf.len(), end, "client bytes arrived before 101");
            backend
                .write_all(&[HINTS, SWITCHED].concat())
                .await
                .unwrap();
            let mut early = [0; 5];
            backend.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"early");
            backend.write_all(b"pong").await.unwrap();
            backend.shutdown().await.unwrap();
            client.shutdown().await.unwrap();
            let got = drain_to_string(client).await;
            assert_eq!(got.as_bytes(), [HINTS, SWITCHED, b"pong"].concat());
            task.await.unwrap();
        }
    }

    // A 101 head that fits the byte limit but not the header parser is a bad gateway, never a
    // forwarded 101 (Go's transport fails ReadResponse and the proxy answers 502).
    #[tokio::test]
    async fn proxy_answers_502_to_an_unparseable_upgrade_response() {
        let mut bad_101 =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                .to_vec();
        for i in 0..MAX_HTTP_HEADERS {
            bad_101.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        }
        bad_101.extend_from_slice(b"\r\n");
        for nested in [false, true] {
            let (client, mut backend, task) = spawn_proxy(UPGRADE, nested).await;
            let (buf, end) = read_http_head(&mut backend).await.unwrap();
            assert_eq!(buf.len(), end);
            backend.write_all(&bad_101).await.unwrap();
            backend.shutdown().await.unwrap();
            let got = drain_to_string(client).await;
            assert!(got.starts_with("HTTP/1.1 502 "), "{got:?}");
            assert!(!got.contains("101"), "{got:?}");
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty(), "{:?}", String::from_utf8_lossy(&rest));
            task.await.unwrap();
        }
    }

    // Go's server cancels the request when the client closes while the handler waits
    // (net/http server.go:741-776, 809-817), so a silent backend cannot hold the exchange.
    #[tokio::test]
    async fn proxy_upgrade_wait_ends_when_the_client_closes() {
        const BARE: &[u8] = b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\n\
            Upgrade: websocket\r\n\r\n";
        for nested in [false, true] {
            let (client, mut backend, task) = spawn_proxy(BARE, nested).await;
            read_http_head(&mut backend).await.unwrap();
            drop(client);
            // Bounded only so a regression fails instead of hanging the suite.
            tokio::time::timeout(std::time::Duration::from_secs(10), task)
                .await
                .expect("upgrade wait outlived the client")
                .unwrap();
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        }
    }

    // Go's server stops watching the client after one byte read ahead (net/http
    // server.go:747-770). Here the wait holds the port's connection permit, so a client that
    // sends a byte and then closes must still end a wait on a silent backend.
    #[tokio::test]
    async fn proxy_upgrade_wait_ends_when_the_client_closes_after_a_byte() {
        const BARE: &[u8] = b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\n\
            Upgrade: websocket\r\n\r\n";
        for nested in [false, true] {
            let (mut client, mut backend, task) = spawn_proxy(BARE, nested).await;
            read_http_head(&mut backend).await.unwrap();
            // The byte is buffered ahead of the close, so the proxy always reads it first.
            client.write_all(b"x").await.unwrap();
            drop(client);
            // Bounded only so a regression fails instead of hanging the suite.
            tokio::time::timeout(std::time::Duration::from_secs(10), task)
                .await
                .expect("upgrade wait outlived the client")
                .unwrap();
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(
                rest.is_empty(),
                "client bytes reached the backend before 101"
            );
        }
    }

    // The bytes a client sends before the upgrade answer are bounded: one byte past the limit
    // ends the request, and none of them reach the backend.
    #[tokio::test]
    async fn proxy_upgrade_read_ahead_is_bounded() {
        const BARE: &[u8] = b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\n\
            Upgrade: websocket\r\n\r\n";
        for nested in [false, true] {
            let (mut client, mut backend, task) = spawn_proxy(BARE, nested).await;
            read_http_head(&mut backend).await.unwrap();
            let flood = vec![b'x'; MAX_HTTP_HEAD + 1];
            // The proxy may end the request before it reads every byte.
            let writer = tokio::spawn(async move {
                drop(client.write_all(&flood).await);
                client
            });
            tokio::time::timeout(std::time::Duration::from_secs(10), task)
                .await
                .expect("read-ahead past the limit did not end the request")
                .unwrap();
            drop(writer.await.unwrap());
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(
                rest.is_empty(),
                "client bytes reached the backend before 101"
            );
        }
    }

    // Exactly MAX_EARLY_BYTES before the answer is within the limit: the request keeps waiting,
    // and after 101 every one of those bytes reaches the backend.
    #[tokio::test]
    async fn proxy_upgrade_read_ahead_allows_exactly_the_limit() {
        const BARE: &[u8] = b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\n\
            Upgrade: websocket\r\n\r\n";
        const SWITCHED: &[u8] =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        for nested in [false, true] {
            let (mut client, mut backend, task) = spawn_proxy(BARE, nested).await;
            let (buf, end) = read_http_head(&mut backend).await.unwrap();
            assert_eq!(buf.len(), end, "client bytes arrived before 101");
            client.write_all(&vec![b'x'; MAX_HTTP_HEAD]).await.unwrap();
            // Let the proxy drain the last buffered bytes before the backend answers.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert!(!task.is_finished(), "exactly the limit ended the request");
            backend.write_all(SWITCHED).await.unwrap();
            let mut early = vec![0; MAX_HTTP_HEAD];
            backend.read_exact(&mut early).await.unwrap();
            assert!(early.iter().all(|&b| b == b'x'));
            backend.shutdown().await.unwrap();
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
            let got = drain_to_string(client).await;
            assert_eq!(got.as_bytes(), SWITCHED);
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn proxy_rejects_malformed_chunked_bodies() {
        let oversized = format!("1;{}\r\na\r\n0\r\n\r\n", "x".repeat(4096));
        for bad_body in [
            // Bare LF on chunk-size line
            "4\nbody\r\n0\r\n\r\n",
            // Bare LF after chunk data
            "4\r\nbody\n0\r\n\r\n",
            // Chunk size > 16 hex digits (overflow)
            "10000000000000000\r\na\r\n0\r\n\r\n",
            // Leading whitespace on chunk size
            " 4\r\nbody\r\n0\r\n\r\n",
            // Oversized chunk-size line (> MAX_CHUNK_LINE)
            oversized.as_str(),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = proxy_target(&listener.local_addr().unwrap().to_string(), false);
            let (mut client, server) = tokio::io::duplex(8192);
            let req = format!(
                "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n{bad_body}"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let task = tokio::spawn(async move {
                serve_http(443, server, &target, async { anonymous() }).await;
            });
            let (mut backend, _) = listener.accept().await.unwrap();
            let (buf, end) = read_http_head(&mut backend).await.unwrap();
            let mut body = buf[end..].to_vec();
            backend.read_to_end(&mut body).await.unwrap();
            assert!(
                !body.ends_with(b"0\r\n\r\n"),
                "malformed chunked body reached final chunk: {bad_body:?} -> {body:?}"
            );
            task.await.unwrap();
        }
    }

    // MAX_TRAILER_LINES counts trailer fields; the blank line that ends the body is extra.
    #[tokio::test]
    async fn proxy_accepts_the_full_trailer_count_and_refuses_one_more() {
        for (fields, complete) in [(64, true), (65, false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = proxy_target(&listener.local_addr().unwrap().to_string(), false);
            let (mut client, server) = tokio::io::duplex(8192);
            let trailers = "T: v\r\n".repeat(fields);
            let req = format!(
                "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n\
                4\r\nbody\r\n0\r\n{trailers}\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let task = tokio::spawn(async move {
                serve_http(443, server, &target, async { anonymous() }).await;
            });
            let (mut backend, _) = listener.accept().await.unwrap();
            let (buf, end) = read_http_head(&mut backend).await.unwrap();
            let mut body = buf[end..].to_vec();
            if complete {
                let expected = b"4\r\nbody\r\n0\r\n\r\n";
                let have = body.len();
                body.resize(expected.len(), 0);
                backend.read_exact(&mut body[have..]).await.unwrap();
                assert_eq!(body, expected, "{fields} trailer fields");
                backend.write_all(RESPONSE).await.unwrap();
                backend.shutdown().await.unwrap();
                assert_eq!(drain_to_string(client).await.as_bytes(), RESPONSE);
            } else {
                backend.read_to_end(&mut body).await.unwrap();
                assert!(
                    !body.ends_with(b"0\r\n\r\n"),
                    "{fields} trailer fields: {body:?}"
                );
            }
            task.await.unwrap();
        }
    }

    // A backend that ignores Connection: close must not hold the connection and its permit
    // after the client goes away.
    #[tokio::test]
    async fn proxy_exchange_ends_when_the_client_closes() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        for nested in [false, true] {
            let (mut client, mut backend, task) = spawn_proxy(REQUEST, nested).await;
            read_http_head(&mut backend).await.unwrap();
            backend.write_all(RESPONSE).await.unwrap();
            let mut got = vec![0; RESPONSE.len()];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, RESPONSE);
            drop(client);
            // Bounded only so a regression fails instead of hanging the suite.
            tokio::time::timeout(std::time::Duration::from_secs(10), task)
                .await
                .expect("exchange outlived the client")
                .unwrap();
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        }
    }

    #[tokio::test]
    async fn serve_path_proxy_routes_the_complete_request_to_the_longest_match() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap().to_string();
        let handlers = BTreeMap::from([
            ("/".into(), proxy("127.0.0.1:1")),
            ("/api/v2".into(), proxy(&to)),
        ]);
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { serve_path(443, server, &handlers).await });
        client
            .write_all(b"POST /api/v2/x HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nb")
            .await
            .unwrap();
        // The backend gets the head and buffered byte before the rest of the upload arrives.
        let (mut backend, _) = listener.accept().await.unwrap();
        let (buf, end) = read_http_head(&mut backend).await.unwrap();
        assert!(buf.starts_with(b"POST /api/v2/x HTTP/1.1\r\nHost: h\r\n"));
        client
            .write_all(b"odyGET / HTTP/1.1\r\nTailscale-User-Login: forged\r\n\r\n")
            .await
            .unwrap();
        finish_upload(backend, &buf[end..]).await;
        assert_eq!(drain_to_string(client).await.as_bytes(), RESPONSE);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn serve_path_text_target_emits_body() {
        // Longest-prefix selection routing to a nested Text target: the body is emitted verbatim.
        let mut handlers: BTreeMap<String, ServeTarget> = BTreeMap::new();
        handlers.insert(
            "/".to_string(),
            ServeTarget::Text {
                body: "root".into(),
            },
        );
        handlers.insert(
            "/hello".to_string(),
            ServeTarget::Text {
                body: "hello-body".into(),
            },
        );

        let (mut client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move {
            serve_path(443, server, &handlers).await;
        });
        client
            .write_all(b"GET /hello/world HTTP/1.1\r\nHost: h\r\n\r\n")
            .await
            .unwrap();
        // Keep the client half open: `read_http_head` already saw the full head, and the Text target
        // neither reads further nor needs EOF. Drain the body the server writes + shuts down.
        let got = drain_to_string(client).await;
        t.await.unwrap();
        assert_eq!(got, "hello-body");
    }

    #[tokio::test]
    async fn serve_path_does_not_route_a_longer_first_segment_to_the_shorter_mount() {
        // End to end through the real dispatch: with `/` and `/hello` mounted, `/hellofoo` is a
        // different path, not a path below `/hello`, so it must be served by the `/` mount.
        let mut handlers: BTreeMap<String, ServeTarget> = BTreeMap::new();
        handlers.insert(
            "/".to_string(),
            ServeTarget::Text {
                body: "root".into(),
            },
        );
        handlers.insert(
            "/hello".to_string(),
            ServeTarget::Text {
                body: "hello-body".into(),
            },
        );

        let (mut client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move {
            serve_path(443, server, &handlers).await;
        });
        client
            .write_all(b"GET /hellofoo HTTP/1.1\r\nHost: h\r\n\r\n")
            .await
            .unwrap();
        let got = drain_to_string(client).await;
        t.await.unwrap();
        assert_ne!(
            got, "hello-body",
            "/hellofoo must not reach the /hello mount"
        );
        assert_eq!(got, "root");
    }

    /// Text mux used by the dispatch tests below: `/` and `/api` with distinguishable bodies, so a
    /// test can assert which backend a request did *not* reach.
    fn text_mux() -> BTreeMap<String, ServeTarget> {
        let mut handlers: BTreeMap<String, ServeTarget> = BTreeMap::new();
        handlers.insert(
            "/".to_string(),
            ServeTarget::Text {
                body: "root".into(),
            },
        );
        handlers.insert(
            "/api".to_string(),
            ServeTarget::Text {
                body: "api-body".into(),
            },
        );
        handlers
    }

    /// Run one raw request line through the real dispatch and return everything the server wrote.
    async fn serve_path_response(
        request: &[u8],
        handlers: BTreeMap<String, ServeTarget>,
    ) -> String {
        let (mut client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move {
            serve_path(443, server, &handlers).await;
        });
        client.write_all(request).await.unwrap();
        let got = drain_to_string(client).await;
        t.await.unwrap();
        got
    }

    #[tokio::test]
    async fn serve_path_does_not_route_a_dot_dot_target_to_the_mount_it_climbed_out_of() {
        // End to end through the real dispatch: the request target names `/api`, but it climbs out
        // of it. Go cleans to `/secret` and serves it from `/`; the `/api` backend must never see
        // it — it was never mounted for `/secret`.
        let got = serve_path_response(
            b"GET /api/../secret HTTP/1.1\r\nHost: h\r\n\r\n",
            text_mux(),
        )
        .await;
        assert_ne!(
            got, "api-body",
            "/api/../secret must not reach the /api mount"
        );
        assert_eq!(got, "root", "/api/../secret cleans to /secret, served by /");

        // The query string is stripped before cleaning, exactly as Go cleans `r.URL.Path`.
        let got = serve_path_response(
            b"GET /api/../secret?x=1 HTTP/1.1\r\nHost: h\r\n\r\n",
            text_mux(),
        )
        .await;
        assert_eq!(got, "root");

        // And a target that stays inside the mount after cleaning still reaches it.
        let got =
            serve_path_response(b"GET /api/v2/../v2 HTTP/1.1\r\nHost: h\r\n\r\n", text_mux()).await;
        assert_eq!(got, "api-body");
    }

    #[tokio::test]
    async fn serve_path_404s_a_malformed_request_target() {
        // `GET *` parses fine as a request line but is not an absolute path. Go matches no handler
        // for it; here the root mount would otherwise claim it, since `/` normalizes to the empty
        // prefix. Fail closed with a 404 instead of serving the root backend.
        let got = serve_path_response(b"GET * HTTP/1.1\r\nHost: h\r\n\r\n", text_mux()).await;
        assert_ne!(got, "root", "`GET *` must not be served by the / mount");
        assert!(
            got.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "expected a 404, got {got:?}"
        );

        // Authority-form (`CONNECT host:443`) likewise has no path to route on.
        let got =
            serve_path_response(b"CONNECT host:443 HTTP/1.1\r\nHost: h\r\n\r\n", text_mux()).await;
        assert!(
            got.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "expected a 404, got {got:?}"
        );
    }

    #[tokio::test]
    async fn serve_path_does_not_route_a_percent_encoded_dot_dot_to_the_mount_it_climbed_out_of() {
        // End to end through the real dispatch, with the two dots spelled as escapes: the request
        // target names `/api` but climbs out of it, and the `/api` backend must never see it.
        for target in [
            "/api/%2e%2e/secret",
            "/api/..%2fsecret",
            "/api%2f..%2fsecret",
        ] {
            let head = format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
            let got = serve_path_response(head.as_bytes(), text_mux()).await;
            assert_ne!(got, "api-body", "{target} must not reach the /api mount");
            assert_eq!(
                got, "root",
                "{target} decodes and cleans to /secret, served by /"
            );
        }
    }

    #[tokio::test]
    async fn serve_path_serves_an_absolute_form_request_target() {
        // `GET http://host/api HTTP/1.1` is a request for `/api` — absolute-form, which RFC 7230
        // §5.3.2 requires every server to accept. Routing on the raw target 404s it.
        let got = serve_path_response(
            b"GET http://host/api HTTP/1.1\r\nHost: host\r\n\r\n",
            text_mux(),
        )
        .await;
        assert_eq!(
            got, "api-body",
            "absolute-form /api must reach the /api mount"
        );

        let got = serve_path_response(
            b"GET https://host/other?x=1 HTTP/1.1\r\nHost: host\r\n\r\n",
            text_mux(),
        )
        .await;
        assert_eq!(got, "root");

        // The path it carries is cleaned like any other.
        let got = serve_path_response(
            b"GET http://host/api/../secret HTTP/1.1\r\nHost: host\r\n\r\n",
            text_mux(),
        )
        .await;
        assert_eq!(got, "root");
    }

    #[tokio::test]
    async fn serve_path_400s_a_target_go_refuses_to_parse() {
        // Go's server fails these in `readRequest`, before any handler runs, and answers 400.
        for target in ["/api/%zz", "api/v2"] {
            let head = format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
            let got = serve_path_response(head.as_bytes(), text_mux()).await;
            assert_ne!(got, "api-body", "{target} must reach no mount");
            assert_ne!(got, "root", "{target} must reach no mount");
            assert!(
                got.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "expected a 400 for {target}, got {got:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_tls_handshakes_time_out_and_free_slots() {
        use netstack::{CreateSocket as _, HasChannel as _, netcore::NetstackControl as _};
        use tokio::io::AsyncReadExt as _;

        let cert_pem = b"-----BEGIN CERTIFICATE-----
MIIBDzCBwqADAgECAgEBMAUGAytlcDAZMRcwFQYDVQQDDA5mdW5uZWwuaW52YWxp
ZDAeFw0yNjEyMTIxMjI2MDBaFw0zNjEyMDkxMjI2MDBaMBkxFzAVBgNVBAMMDmZ1
bm5lbC5pbnZhbGlkMCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOm
OsBIoYtZ2imjLzAtMB0GA1UdDgQWBBSMMMl+f9VGDOO5YttM11h57s2KvTAMBgNV
HRMBAf8EAjAAMAUGAytlcANBAMp6zCpJFN8H5xfmIToOD4R+LqwbbF4ghqYMCLSS
KDxrmyqjS2QfUAu03dnCd3DyjyEaupwVhbaKgnSU+oIjNAk=
-----END CERTIFICATE-----";
        let key_pem = b"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-----END PRIVATE KEY-----";
        let acceptor = ts_control::tls_acceptor(
            ts_control::certified_key_from_pem(cert_pem, key_pem).unwrap(),
        )
        .unwrap();

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut stacks = tokio::task::JoinSet::new();
        stacks.spawn(async move {
            server.run_tokio().await;
        });
        stacks.spawn(async move {
            client.run_tokio().await;
        });
        let local: std::net::SocketAddr = "192.0.2.1:443".parse().unwrap();
        srv.set_ips([local.ip()]).await.unwrap();
        cli.set_ips(["192.0.2.2".parse().unwrap()]).await.unwrap();

        let listener = srv
            .tcp_listen(std::net::SocketAddr::from(([0, 0, 0, 0], local.port())))
            .await
            .unwrap();
        let (accept_tx, _accept_rx) = mpsc::channel(4);
        let rp = ResolvedPort {
            target: ServeTarget::Text {
                body: "hello".into(),
            },
            acceptor: Some(acceptor),
        };
        let port_task = tokio::spawn(run_port_with_cap(
            listener,
            443,
            rp,
            accept_tx,
            Callers {
                tracker: None,
                proxy_map: ProxyMapper::default(),
            },
            2,
        ));

        // Fill all 2 slots with silent connections that never send a TLS ClientHello.
        let mut silent1 = cli
            .tcp_connect("192.0.2.2:40001".parse().unwrap(), local)
            .await
            .unwrap();
        let mut silent2 = cli
            .tcp_connect("192.0.2.2:40002".parse().unwrap(), local)
            .await
            .unwrap();

        // Both silent connections must be dropped once HANDSHAKE_TIMEOUT elapses.
        let mut b = [0u8; 1];
        let eof1 = tokio::time::timeout(
            HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(5),
            silent1.read(&mut b),
        )
        .await
        .expect("silent TLS handshake 1 must time out");
        assert!(matches!(eof1, Ok(0) | Err(_)));

        let eof2 = tokio::time::timeout(
            HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(5),
            silent2.read(&mut b),
        )
        .await
        .expect("silent TLS handshake 2 must time out");
        assert!(matches!(eof2, Ok(0) | Err(_)));

        // Now that the slots are free, a 3rd connection must be accepted and reach the TLS
        // acceptor promptly (sending a bogus record triggers a TLS alert and close instead of
        // waiting on a full semaphore).
        let mut tcp3 = cli
            .tcp_connect("192.0.2.2:40003".parse().unwrap(), local)
            .await
            .unwrap();
        tcp3.write_all(b"not-tls\r\n").await.unwrap();
        let mut resp = Vec::new();
        let drained = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tcp3.read_to_end(&mut resp),
        )
        .await
        .expect("3rd connection must be accepted once silent handshakes time out");
        assert!(
            matches!(drained, Ok(_) | Err(_)),
            "3rd connection closed after TLS alert"
        );

        port_task.abort();
        drop(stacks);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_http_head_times_out_and_frees_slot() {
        let inflight = Arc::new(Semaphore::new(2));
        let target = Arc::new(ServeTarget::Path {
            handlers: text_mux(),
        });

        // Fill all 2 slots with silent post-TLS streams that never send an HTTP request head.
        let mut held_clients = Vec::new();
        for _ in 0..2 {
            let permit = inflight.clone().acquire_owned().await.unwrap();
            let (client, server) = tokio::io::duplex(4096);
            held_clients.push(client);
            let target = target.clone();
            tokio::spawn(async move {
                let _permit = permit;
                serve_http(443, server, &target, std::future::ready(anonymous())).await;
            });
        }

        // All permits are held; acquiring a 3rd must wait until HTTP_HEAD_TIMEOUT fires.
        let permit3 = tokio::time::timeout(
            HTTP_HEAD_TIMEOUT + std::time::Duration::from_secs(5),
            inflight.clone().acquire_owned(),
        )
        .await
        .expect("silent HTTP head reads must time out and release slots")
        .unwrap();

        let (mut client3, server3) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move {
            let _permit = permit3;
            serve_http(443, server3, &target, std::future::ready(anonymous())).await;
        });
        client3
            .write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")
            .await
            .unwrap();
        let got = drain_to_string(client3).await;
        t.await.unwrap();
        assert_eq!(got, "root");
        drop(held_clients);
    }

    // NOTE: a live bind+accept test needs a running netstack channel + overlay; the existing
    // netstack-backed managers (fallback_tcp) likewise unit-test only the pure pieces (port diff,
    // dispatch decision) and leave the bind/accept path to integration coverage. The byte-emission
    // helpers above are exercised directly over `tokio::io::duplex` + loopback `TcpStream` backends;
    // the bind/accept/splice path is exercised via `Device::set_serve_config` against a real device.
}

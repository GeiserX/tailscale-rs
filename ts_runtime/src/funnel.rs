//! Client-side Funnel **ingress** termination (`tsnet`'s `ListenFunnel` data path).
//!
//! ## The model (Go `ipn/ipnlocal/serve.go`'s `handleIngress` / `TCPHandlerForFunnelFlow`)
//!
//! Public Funnel traffic does not reach this node directly. Tailscale operates a public **ingress
//! relay** (a tailnet peer, provisioned by control when a node advertises `HostInfo.IngressEnabled`)
//! plus the public DNS `<node>.<tailnet>.ts.net:443` → relay mapping. A public client's TLS bytes
//! arrive at the relay, which opens a connection to this node's **peerAPI** and `POST`s
//! `/v0/ingress` with the headers `Tailscale-Ingress-Src` (the public client `host:port`,
//! informational) and `Tailscale-Ingress-Target` (the `host:port` the client hit). The node replies
//! `HTTP/1.1 101 Switching Protocols\r\n\r\n` to **hijack** the connection into a raw bidirectional
//! stream that now carries the public client's TLS handshake + records. The node then TLS-terminates
//! that stream with its own `*.ts.net` certificate (the Funnel hostname *is* the node's MagicDNS
//! name) and serves the decrypted stream.
//!
//! This module is the node-side half: the [`FunnelManager`](crate::funnel::FunnelManager) holds the node's `TlsAcceptor` and an
//! `mpsc::Sender` sink ([`FunnelIngressSink`](crate::funnel::FunnelIngressSink)) the peerAPI `/v0/ingress` handler pushes hijacked
//! raw streams to. A spawned pump task TLS-terminates each raw stream and yields the decrypted
//! [`FunnelAccepted`](crate::funnel::FunnelAccepted) over a [`FunnelAcceptedReceiver`](crate::funnel::FunnelAcceptedReceiver) the embedder holds (the in-process stand-in
//! for Go `tsnet`'s `ListenFunnel`-returned `net.Listener`).
//!
//! The relay + DNS legs are **Tailscale infrastructure** — present against real Tailscale SaaS (with
//! a Funnel-enabled ACL), absent against a self-hosted control plane. So this code is
//! correct and fully wired, but only ever fed when the node talks to real Tailscale.
//!
//! ## Anti-leak
//!
//! The hijacked ingress stream arrives on the **overlay** peerAPI listener (the netstack
//! `OverlayStream`, never a host socket). TLS is terminated on that overlay stream and the
//! decrypted stream is handed to the embedder. Nothing here ever dials a host socket and nothing
//! routes through the `ts_forwarder` exit-egress path — Funnel ingress is purely inbound overlay
//! traffic, structurally separate from the exit-node anti-leak chokepoint. There is no plaintext
//! downgrade: if TLS termination fails, the connection is dropped (logged).

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use netstack::netsock::TcpStream as OverlayStream;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Semaphore, mpsc},
};
use ts_control::tls::TlsAcceptor;

use crate::serve::AsyncReadWrite;

/// Bound on hijacked-but-not-yet-TLS-terminated ingress connections queued to the pump task, and on
/// TLS-terminated connections queued to the embedder. A relay flood back-pressures the peerAPI
/// `/v0/ingress` handler (which then drops, fail-closed) rather than buffering without limit. Each
/// queued conn pins an overlay TCP socket (~512 KiB rx+tx buffers — see `tcp_buffer_size` in
/// AGENTS.md), so the cap is deliberately modest.
const MAX_INGRESS_INFLIGHT: usize = 256;

/// How long a client may take for its TLS handshake. Without it, clients that connect and send
/// nothing would hold every in-flight place of the listener.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A raw (not-yet-TLS-terminated) Funnel ingress connection the peerAPI `/v0/ingress` handler
/// hijacked off the relay's POST and handed to the [`FunnelManager`]'s sink.
///
/// `stream` is the overlay peerAPI connection *after* the `HTTP/1.1 101 Switching Protocols` reply —
/// raw bytes from here on are the public client's TLS handshake + records. `target` is the
/// `Tailscale-Ingress-Target` (`host:port` the public client hit) and `src` the
/// `Tailscale-Ingress-Src` (the public client's `host:port`, informational), both parsed from the
/// POST headers.
pub struct IngressConn {
    /// The `Tailscale-Ingress-Target` header — the `host:port` the public client connected to.
    pub target: String,
    /// The `Tailscale-Ingress-Src` header — the public client's `host:port` (informational).
    pub src: String,
    /// The hijacked raw overlay stream carrying the public client's TLS, post-101.
    pub stream: OverlayStream,
}

/// The sink the peerAPI `/v0/ingress` handler pushes hijacked [`IngressConn`]s to. Cloneable; an
/// `mpsc::Sender` so the handler back-pressures (and then drops, fail-closed) when the pump can't
/// keep up. Installed into the peerAPI server via the shared slot (see [`FunnelIngressSlot`]) when
/// the embedder calls `Device::listen_funnel`.
pub type FunnelIngressSink = mpsc::Sender<IngressConn>;

/// The shared, runtime-lifetime slot the peerAPI server reads per connection to find the active
/// [`FunnelIngressSink`], and that `Device::listen_funnel` writes when it stands up a
/// [`FunnelManager`]. `None` (the default) means no funnel listener is active, so the peerAPI
/// `/v0/ingress` route fails closed (`404`) without hijacking. The peerAPI server (spawned at
/// runtime start, before any `listen_funnel`) holds a clone of this `Arc`; installing a sink at
/// `listen_funnel` time makes the route live without restarting the server.
pub type FunnelIngressSlot = Arc<std::sync::Mutex<Option<FunnelIngressSink>>>;

/// A fully TLS-terminated Funnel ingress connection handed back to the embedder (the in-process
/// stand-in for Go `tsnet`'s `ListenFunnel`-returned `net.Listener`).
///
/// `stream` is the decrypted stream (the overlay stream wrapped in `tokio_rustls`'s server
/// `TlsStream`, boxed so the type is target-agnostic). `target`/`src` carry the ingress headers
/// through so an embedder can route on the hit `host:port` and log the public client.
pub struct FunnelAccepted {
    /// The `Tailscale-Ingress-Target` (`host:port` the public client hit).
    pub target: String,
    /// The `Tailscale-Ingress-Src` (the public client's `host:port`, informational).
    pub src: String,
    /// The accepted, TLS-terminated stream, ready to read/write.
    pub stream: Box<dyn AsyncReadWrite>,
}

/// Receiver side of the Funnel ingress hand-back channel (mirrors a `net.Listener`'s accept queue).
/// `Device::listen_funnel` returns one; await [`recv`](mpsc::Receiver::recv) to take the next
/// TLS-terminated public connection. Dropping it (or dropping the [`FunnelManager`]) tears the
/// listener down.
pub type FunnelAcceptedReceiver = mpsc::Receiver<FunnelAccepted>;

/// Owns the node's Funnel ingress data path: the `TlsAcceptor` built from the node's `*.ts.net`
/// cert and the pump task that TLS-terminates each hijacked [`IngressConn`].
///
/// Built by `Device::listen_funnel` after the [`funnel_access`](ts_control::funnel_access) gate and
/// cert path pass. Holds the sink end so the manager keeps the channel (and thus the route) alive;
/// dropping the manager closes the sink and stops the pump. Registered on the device (mirroring
/// `serve: Mutex<Option<ServeManager>>`) so its lifetime is tied to the `Device`.
pub struct FunnelManager {
    /// Kept so the [`FunnelIngressSink`] installed in the shared slot stays valid for the manager's
    /// life; dropping the manager drops this, closing the channel and ending the pump task.
    ingress_tx: FunnelIngressSink,
    /// Aborts the TLS-termination pump task when the manager drops.
    pump: tokio::task::AbortHandle,
    /// The task accepting tailnet connections for the same listener, when set by
    /// [`serve_tailnet`](FunnelManager::serve_tailnet). It owns the overlay listener.
    tailnet: Option<tokio::task::JoinHandle<()>>,
    /// The tailnet port that task listens on.
    tailnet_port: Option<u16>,
    /// The ingress advertisement this manager owns, when built with
    /// [`advertise`](FunnelManager::advertise). Dropping it withdraws the advertisement.
    advertisement: Option<AdvertisementGuard>,
}

impl Drop for FunnelManager {
    fn drop(&mut self) {
        // Remove the route before stopping the pump, even if the runtime is no longer polling.
        drop(self.advertisement.take());
        self.pump.abort();
        if let Some(tailnet) = &self.tailnet {
            tailnet.abort();
        }
    }
}

impl FunnelManager {
    /// Build a manager from the node's `acceptor` (made from its `*.ts.net` cert), returning the
    /// manager, the [`FunnelIngressSink`] to install into the peerAPI [`FunnelIngressSlot`], and the
    /// [`FunnelAcceptedReceiver`] handed back to the embedder.
    ///
    /// Spawns the pump task: for each hijacked [`IngressConn`] it TLS-terminates the raw overlay
    /// stream with `acceptor` and forwards a [`FunnelAccepted`] to the embedder. A TLS handshake
    /// failure drops that connection (fail-closed, logged) and the pump continues. The pump ends when
    /// the sink is dropped (manager dropped) or the embedder drops the receiver.
    pub fn new(acceptor: TlsAcceptor) -> (Self, FunnelIngressSink, FunnelAcceptedReceiver) {
        Self::start(acceptor, None)
    }

    /// Like [`new`](Self::new), and also advertise the listener for as long as it lives: install
    /// the sink into the peerAPI `slot` (the `/v0/ingress` route goes live) and set `active`, the
    /// flag the control session reads into `HostInfo.IngressEnabled`.
    ///
    /// The advertisement is withdrawn (the slot cleared, so `/v0/ingress` fails closed with `404`,
    /// and `active` set `false` for the next Hostinfo update) when the pump observes that the
    /// returned [`FunnelAcceptedReceiver`] closed, or synchronously on manager drop. The receiver
    /// drop is the equivalent of closing the listener Go `tsnet.ListenFunnel` returns, whose
    /// cleanup removes the `AllowFunnel` entry (`tsnet/tsnet.go:1659-1670`); Go then derives
    /// `Hostinfo.IngressEnabled = ServeConfig.IsFunnelOn()` and sends the change to control
    /// (`ipn/ipnlocal/serve.go:1893-1899`, `ipn/ipnlocal/local.go:8052-8066`).
    ///
    /// A newer advertisement replaces this one: a withdrawal only clears the slot and the flag
    /// while the slot still holds this manager's own sink, so dropping a replaced manager never
    /// withdraws its successor. Use the same `active` flag for all listeners sharing a slot.
    /// Both installation and manager drop lock the slot, so release any slot guard first.
    pub fn advertise(
        acceptor: TlsAcceptor,
        slot: FunnelIngressSlot,
        active: Arc<AtomicBool>,
    ) -> (Self, FunnelAcceptedReceiver) {
        Self::advertise_with_control(acceptor, slot, active, None)
    }

    /// Like [`advertise`](Self::advertise), and when `control` is `Some`, also pushes each
    /// `HostInfo.IngressEnabled` transition to the live control session via
    /// [`ts_control::ControlHandle::set_ingress_enabled`] so control stops routing public traffic
    /// as soon as Funnel turns off (Go `ipn/ipnlocal/local.go:8052-8066`,
    /// `ipn/ipnlocal/serve.go:1893-1913`).
    pub fn advertise_with_control(
        acceptor: TlsAcceptor,
        slot: FunnelIngressSlot,
        active: Arc<AtomicBool>,
        control: Option<ts_control::ControlHandle>,
    ) -> (Self, FunnelAcceptedReceiver) {
        let (manager, _, receiver) = Self::start(acceptor, Some((slot, active, control)));
        (manager, receiver)
    }

    fn start(
        acceptor: TlsAcceptor,
        advertise: Option<(
            FunnelIngressSlot,
            Arc<AtomicBool>,
            Option<ts_control::ControlHandle>,
        )>,
    ) -> (Self, FunnelIngressSink, FunnelAcceptedReceiver) {
        let (ingress_tx, ingress_rx) = mpsc::channel::<IngressConn>(MAX_INGRESS_INFLIGHT);
        let (accept_tx, accept_rx) = mpsc::channel::<FunnelAccepted>(MAX_INGRESS_INFLIGHT);
        let advertisement = advertise.map(|(slot, active, control)| {
            AdvertisementGuard::install(slot, active, control, ingress_tx.clone())
        });
        let pump = tokio::spawn(run_pump(
            acceptor,
            ingress_rx,
            accept_tx,
            advertisement.clone(),
            MAX_INGRESS_INFLIGHT,
        ))
        .abort_handle();

        (
            Self {
                ingress_tx: ingress_tx.clone(),
                pump,
                tailnet: None,
                tailnet_port: None,
                advertisement,
            },
            ingress_tx,
            accept_rx,
        )
    }
}

impl FunnelManager {
    /// Also accept tailnet connections on `listener` and TLS-terminate them like public ingress,
    /// so one receiver yields both (Go `ListenFunnel` without `FunnelOnly` listens with
    /// `listenOnBoth`, `tsnet/tsnet.go:1605-1615,2234-2236`).
    ///
    /// A tailnet connection arrives as a [`FunnelAccepted`] whose `target` is the local overlay
    /// address it hit and whose `src` is the peer's address. The listener closes when the manager
    /// drops or the embedder drops the receiver. Use [`shutdown`](FunnelManager::shutdown) to know
    /// the port is free again.
    pub fn serve_tailnet(&mut self, listener: netstack::netsock::TcpListener) {
        self.tailnet_port = Some(listener.local_addr().port());
        let task = tokio::spawn(forward_tailnet(listener, self.ingress_tx.clone()));
        if let Some(old) = self.tailnet.replace(task) {
            old.abort();
        }
    }

    /// Close only the tailnet listener, and return once its port is free. Public ingress and the
    /// advertisement stay up.
    async fn close_tailnet(&mut self) {
        if let Some(tailnet) = self.tailnet.take() {
            tailnet.abort();
            tailnet.await.ok();
        }
    }

    /// Tear the listener down like a drop, and return once its tailnet listener is closed, so
    /// the same port can be bound again at once.
    pub async fn shutdown(mut self) {
        let tailnet = self.tailnet.take();
        drop(self);
        if let Some(tailnet) = tailnet {
            tailnet.abort();
            tailnet.await.ok();
        }
    }
}

/// The one Funnel listener a `Device` runs, which a new `listen_funnel` replaces.
#[derive(Default)]
pub struct FunnelSlot {
    held: std::sync::Mutex<Option<FunnelManager>>,
}

impl FunnelSlot {
    /// Replace the held listener with the one `start` builds. With `tailnet = Some((port, bind))`
    /// the new listener also serves the tailnet on the listener `bind` returns.
    ///
    /// Only a held listener on that same port is in the way of the bind, so only that one closes
    /// first, and the bind waits until its socket is gone. It stays advertised until the new one
    /// takes over, so control is never told that Funnel went off in between; a failed bind
    /// withdraws it. A held listener on another port keeps
    /// serving until the bind succeeds, so a failed bind returns its error and leaves it live, as
    /// Go checks for a conflict before it touches any listener (`tsnet/tsnet.go:2239-2243`). A
    /// replaced listener is shut down before this returns, so its port is free again at once.
    pub async fn listen<B, F, E>(
        &self,
        tailnet: Option<(u16, B)>,
        start: impl FnOnce() -> (FunnelManager, FunnelAcceptedReceiver),
    ) -> Result<FunnelAcceptedReceiver, E>
    where
        B: FnOnce() -> F,
        F: Future<Output = Result<netstack::netsock::TcpListener, E>>,
    {
        // Dropped, and so withdrawn, on a failed bind or a cancelled call.
        let mut in_the_way = None;
        let listener = match tailnet {
            None => None,
            Some((port, bind)) => {
                in_the_way = {
                    let mut held = self.lock();
                    if held.as_ref().and_then(|m| m.tailnet_port) == Some(port) {
                        held.take()
                    } else {
                        None
                    }
                };
                if let Some(old) = &mut in_the_way {
                    old.close_tailnet().await;
                }
                Some(bind().await?)
            }
        };
        // Serialize publication and replacement. Otherwise concurrent listens could publish A
        // then B, store B then A, and drop B while its sink is the current one. Take this lock
        // before the ingress slot, and shut the old manager down outside both.
        let (old, receiver) = {
            let mut held = self.lock();
            let (mut manager, receiver) = start();
            if let Some(listener) = listener {
                manager.serve_tailnet(listener);
            }
            (held.replace(manager), receiver)
        };
        for old in [in_the_way, old].into_iter().flatten() {
            old.shutdown().await;
        }
        Ok(receiver)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<FunnelManager>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Hand each tailnet connection accepted on `listener` to the TLS pump through `sink`. Ends, and
/// closes the listener, when the pump's receiving end closes or accepting fails.
async fn forward_tailnet(listener: netstack::netsock::TcpListener, sink: FunnelIngressSink) {
    loop {
        let stream = tokio::select! {
            biased;
            _ = sink.closed() => break,
            stream = listener.accept() => match stream {
                Ok(stream) => stream,
                Err(e) => {
                    tracing::warn!(error = %e, "funnel tailnet listener: accept failed; closing");
                    break;
                }
            },
        };
        let conn = IngressConn {
            target: stream.local_addr().to_string(),
            src: stream.remote_addr().to_string(),
            stream,
        };
        if sink.send(conn).await.is_err() {
            break;
        }
    }
}

/// The manager and pump each hold one guard. Dropping either withdraws the advertisement.
/// The slot lock serializes both writes with replacement, and the channel identity makes
/// late cleanup harmless even if the old pump runs after a new listener starts.
#[derive(Clone)]
struct AdvertisementGuard {
    slot: FunnelIngressSlot,
    active: Arc<AtomicBool>,
    control: Option<ts_control::ControlHandle>,
    sink: FunnelIngressSink,
}

impl AdvertisementGuard {
    fn install(
        slot: FunnelIngressSlot,
        active: Arc<AtomicBool>,
        control: Option<ts_control::ControlHandle>,
        sink: FunnelIngressSink,
    ) -> Self {
        {
            let mut held = slot.lock().unwrap_or_else(|e| e.into_inner());
            *held = Some(sink.clone());
            // First, because the handle compares with the flag's previous value.
            if let Some(control) = &control {
                control.set_ingress_enabled(true);
            }
            active.store(true, Ordering::Relaxed);
        }
        Self {
            slot,
            active,
            control,
            sink,
        }
    }
}

impl Drop for AdvertisementGuard {
    fn drop(&mut self) {
        let mut held = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if held.as_ref().is_some_and(|s| s.same_channel(&self.sink)) {
            *held = None;
            if let Some(control) = &self.control {
                control.set_ingress_enabled(false);
            }
            self.active.store(false, Ordering::Relaxed);
        }
    }
}

/// TLS-terminate each hijacked ingress stream and hand the decrypted stream to the embedder.
///
/// One handshake per connection, spawned so a slow handshake on one public client can't head-of-line
/// block another. A handshake failure drops the connection (fail-closed, logged). Ends when
/// `ingress_rx` closes (sink dropped) or `accept_tx` closes (embedder dropped the receiver).
///
/// At most `inflight` connections are in a handshake or wait for room in `accept_tx`. The rest stay
/// queued in `ingress_rx`, so an embedder that stops accepting back-pressures both legs.
async fn run_pump(
    acceptor: TlsAcceptor,
    mut ingress_rx: mpsc::Receiver<IngressConn>,
    accept_tx: mpsc::Sender<FunnelAccepted>,
    advertisement: Option<AdvertisementGuard>,
    inflight: usize,
) {
    let places = Arc::new(Semaphore::new(inflight));
    loop {
        let next = async {
            let place = Arc::clone(&places).acquire_owned().await.ok()?;
            Some((place, ingress_rx.recv().await?))
        };
        // Prefer closure over queued ingress, including sends through a peerAPI snapshot
        // taken before withdrawal. No separate task is needed to watch the receiver.
        let (place, conn) = tokio::select! {
            biased;
            _ = accept_tx.closed() => break,
            next = next => match next {
                Some(next) => next,
                None => break,
            },
        };
        let acceptor = acceptor.clone();
        let accept_tx = accept_tx.clone();
        tokio::spawn(async move {
            terminate_and_forward(&acceptor, conn, &accept_tx).await;
            drop(place);
        });
    }
    drop(advertisement);
}

/// Terminate TLS on one hijacked ingress stream and forward the decrypted stream. Anti-leak: TLS is
/// terminated on the overlay stream (never a host socket); no plaintext downgrade — a handshake
/// failure drops the connection, and so does a closed receiver or [`HANDSHAKE_TIMEOUT`].
async fn terminate_and_forward(
    acceptor: &TlsAcceptor,
    conn: IngressConn,
    accept_tx: &mpsc::Sender<FunnelAccepted>,
) {
    let IngressConn {
        target,
        src,
        stream,
    } = conn;
    let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream));
    let tls = tokio::select! {
        biased;
        () = accept_tx.closed() => return,
        tls = handshake => match tls {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                tracing::debug!(%target, %src, error = %e, "funnel ingress: TLS handshake failed; dropping conn");
                return;
            }
            Err(_) => {
                tracing::debug!(%target, %src, "funnel ingress: TLS handshake timed out; dropping conn");
                return;
            }
        },
    };
    let accepted = FunnelAccepted {
        target,
        src,
        stream: Box::new(tls),
    };
    if accept_tx.send(accepted).await.is_err() {
        tracing::debug!("funnel ingress: accept receiver dropped; closing conn");
    }
}

/// Assert that `S` is an `AsyncRead + AsyncWrite` so callers know the decrypted stream is drivable.
#[allow(dead_code)]
fn _assert_accepted_is_io<S: AsyncRead + AsyncWrite>() {}

#[cfg(test)]
mod tests {
    use netstack::{CreateSocket, netcore::NetstackControl};

    use super::*;

    #[test]
    fn inflight_cap_is_bounded() {
        assert_eq!(MAX_INGRESS_INFLIGHT, 256);
    }

    // Test-only, self-signed funnel.invalid certificate and PKCS#8 Ed25519 key with an
    // all-zero seed. Only the key match is checked. No TLS handshake, socket or ACME request.
    fn test_acceptor() -> TlsAcceptor {
        let cert = b"-----BEGIN CERTIFICATE-----
MIIBDzCBwqADAgECAgEBMAUGAytlcDAZMRcwFQYDVQQDDA5mdW5uZWwuaW52YWxp
ZDAeFw0yNjEyMTIxMjI2MDBaFw0zNjEyMDkxMjI2MDBaMBkxFzAVBgNVBAMMDmZ1
bm5lbC5pbnZhbGlkMCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOm
OsBIoYtZ2imjLzAtMB0GA1UdDgQWBBSMMMl+f9VGDOO5YttM11h57s2KvTAMBgNV
HRMBAf8EAjAAMAUGAytlcANBAMp6zCpJFN8H5xfmIToOD4R+LqwbbF4ghqYMCLSS
KDxrmyqjS2QfUAu03dnCd3DyjyEaupwVhbaKgnSU+oIjNAk=
-----END CERTIFICATE-----";
        let key = b"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-----END PRIVATE KEY-----";
        ts_control::tls_acceptor(ts_control::certified_key_from_pem(cert, key).unwrap()).unwrap()
    }

    #[derive(Default)]
    struct Parts {
        slot: FunnelIngressSlot,
        active: Arc<AtomicBool>,
    }

    impl Parts {
        fn advertise(&self) -> (FunnelManager, FunnelIngressSink, FunnelAcceptedReceiver) {
            let (manager, receiver) =
                FunnelManager::advertise(test_acceptor(), self.slot.clone(), self.active.clone());
            let sink = self.slot.lock().unwrap().clone().expect("installed sink");
            assert!(!sink.is_closed());
            assert!(self.active.load(Ordering::Relaxed));
            (manager, sink, receiver)
        }

        fn assert_withdrawn(&self) {
            assert!(
                !self.active.load(Ordering::Relaxed),
                "IngressEnabled still set"
            );
            assert!(
                self.slot.lock().unwrap().is_none(),
                "/v0/ingress still live"
            );
        }

        fn assert_current(&self, sink: &FunnelIngressSink) {
            assert!(self.active.load(Ordering::Relaxed));
            let held = self.slot.lock().unwrap();
            assert!(held.as_ref().unwrap().same_channel(sink));
            assert!(!sink.is_closed());
        }
    }

    // Wait for the pump to exit even with a peerAPI snapshot of the old sink still held.
    async fn wait_for_close(sink: &FunnelIngressSink) {
        tokio::time::timeout(std::time::Duration::from_secs(1), sink.closed())
            .await
            .expect("pump still accepting ingress after close");
    }

    /// Go removes the listener's AllowFunnel entry (tsnet/tsnet.go:1659-1670) and derives
    /// IngressEnabled from IsFunnelOn (ipn/ipnlocal/serve.go:1757-1759,1893-1899).
    #[tokio::test(start_paused = true)]
    async fn dropping_the_receiver_withdraws_the_advertisement() {
        let parts = Parts::default();
        let (_manager, sink, receiver) = parts.advertise();
        drop(receiver);
        wait_for_close(&sink).await;
        parts.assert_withdrawn();
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_manager_withdraws_the_advertisement() {
        let parts = Parts::default();
        let (manager, sink, _receiver) = parts.advertise();
        drop(manager);
        parts.assert_withdrawn();
        wait_for_close(&sink).await;
    }

    #[tokio::test(start_paused = true)]
    async fn advertising_again_after_a_withdrawal_readvertises() {
        let parts = Parts::default();
        let (first, sink, mut receiver) = parts.advertise();
        receiver.close();
        wait_for_close(&sink).await;
        parts.assert_withdrawn();
        let (_second, new_sink, _receiver) = parts.advertise();
        drop(first);
        parts.assert_current(&new_sink);
    }

    // Device::listen_funnel replaces the manager while the old receiver can still be live.
    #[tokio::test(start_paused = true)]
    async fn replacing_a_manager_leaves_the_new_pump_running() {
        let parts = Parts::default();
        let (old, sink, _old_receiver) = parts.advertise();
        let (_new, new_sink, _receiver) = parts.advertise();
        drop(old);
        parts.assert_current(&new_sink);
        wait_for_close(&sink).await;
        parts.assert_current(&new_sink);
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_listener_does_not_withdraw_its_successor() {
        let parts = Parts::default();
        let (old, sink, receiver) = parts.advertise();
        // Don't yield until the successor is installed. The old pump sees the close late.
        drop(receiver);
        let (_new, new_sink, _receiver) = parts.advertise();
        wait_for_close(&sink).await;
        parts.assert_current(&new_sink);
        drop(old);
        parts.assert_current(&new_sink);
    }

    /// Two in-memory stacks: a listener on the server's tailnet address and a client to dial it.
    struct Tailnet {
        srv: netstack::netcore::Channel,
        cli: netstack::netcore::Channel,
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
        _stacks: tokio::task::JoinSet<()>,
    }

    impl Tailnet {
        async fn new() -> Self {
            use netstack::HasChannel;

            let (mut server, mut client) = netstack::piped_pair(Default::default());
            let (srv, cli) = (server.command_channel(), client.command_channel());
            let mut stacks = tokio::task::JoinSet::new();
            stacks.spawn(async move {
                let _ = server.run_tokio().await;
            });
            stacks.spawn(async move {
                let _ = client.run_tokio().await;
            });
            let local = "192.0.2.1:443".parse::<std::net::SocketAddr>().unwrap();
            let remote = "192.0.2.2:40000".parse::<std::net::SocketAddr>().unwrap();
            srv.set_ips([local.ip()]).await.unwrap();
            cli.set_ips([remote.ip()]).await.unwrap();
            Self {
                srv,
                cli,
                local,
                remote,
                _stacks: stacks,
            }
        }

        async fn listen(&self) -> netstack::netsock::TcpListener {
            let wildcard = std::net::SocketAddr::from(([0, 0, 0, 0], self.local.port()));
            self.srv.tcp_listen(wildcard).await.unwrap()
        }

        async fn port_free(&self) -> bool {
            let wildcard = std::net::SocketAddr::from(([0, 0, 0, 0], self.local.port()));
            self.srv.tcp_listen(wildcard).await.is_ok()
        }
    }

    #[tokio::test]
    async fn a_tailnet_connection_reaches_the_pump_with_its_addresses() {
        let net = Tailnet::new().await;
        let (sink, mut ingress) = mpsc::channel(1);
        tokio::spawn(forward_tailnet(net.listen().await, sink));
        let _client = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            net.cli.tcp_connect(net.remote, net.local),
        )
        .await
        .expect("in-memory handshake")
        .unwrap();
        let conn = tokio::time::timeout(std::time::Duration::from_secs(5), ingress.recv())
            .await
            .expect("the tailnet connection was forwarded")
            .unwrap();
        assert_eq!(conn.target, net.local.to_string());
        assert_eq!(conn.src, net.remote.to_string());
    }

    /// A pump with one place, two silent clients, and the sink and receiver around it. The first
    /// client has the place, the second waits in the queue.
    async fn full_pump(
        net: &Tailnet,
    ) -> (
        [netstack::netsock::TcpStream; 2],
        FunnelIngressSink,
        FunnelAcceptedReceiver,
    ) {
        let (sink, ingress) = mpsc::channel(1);
        let (accept_tx, receiver) = mpsc::channel(1);
        tokio::spawn(run_pump(test_acceptor(), ingress, accept_tx, None, 1));
        tokio::spawn(forward_tailnet(net.listen().await, sink.clone()));
        let mut clients = Vec::new();
        for port in [40000, 40001] {
            let from = std::net::SocketAddr::new(net.remote.ip(), port);
            clients.push(net.cli.tcp_connect(from, net.local).await.unwrap());
        }
        let queued = async {
            while sink.capacity() != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), queued)
            .await
            .expect("the second client waits in the queue");
        (clients.try_into().ok().unwrap(), sink, receiver)
    }

    /// A connection waits in the queue while every in-flight place is taken, and moves up when one
    /// becomes free.
    #[tokio::test]
    async fn inflight_connections_are_bounded() {
        let net = Tailnet::new().await;
        let ([first, _second], sink, _receiver) = full_pump(&net).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(sink.capacity(), 0, "the first client still has the place");
        drop(first);
        let moved_up = async {
            while sink.capacity() == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), moved_up)
            .await
            .expect("the second client got the place");
    }

    /// A client that never starts its handshake is cut off after the limit, or at once when the
    /// embedder drops the receiver.
    #[tokio::test]
    async fn a_silent_client_is_cut_off() {
        use tokio::io::AsyncReadExt as _;

        for close in [false, true] {
            let net = Tailnet::new().await;
            let ([mut first, _second], _sink, receiver) = full_pump(&net).await;
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let receiver = (!close).then_some(receiver);
            let end = tokio::time::timeout(HANDSHAKE_TIMEOUT * 2, first.read(&mut [0; 1])).await;
            assert!(matches!(end, Ok(Ok(0) | Err(_))), "closed: {end:?}");
            let waited = start.elapsed();
            assert_eq!(waited < HANDSHAKE_TIMEOUT / 2, close, "after {waited:?}");
            drop(receiver);
            tokio::time::resume();
        }
    }

    #[tokio::test]
    async fn shutdown_returns_with_the_tailnet_port_free() {
        let net = Tailnet::new().await;
        let (mut manager, _sink, _receiver) = FunnelManager::new(test_acceptor());
        manager.serve_tailnet(net.listen().await);
        // The control: a second bind on the same port is refused while the leg is live.
        assert!(!net.port_free().await);
        manager.shutdown().await;
        assert!(net.port_free().await);
    }

    /// A bind that fails on a new port leaves the held listener on its own port serving.
    #[tokio::test]
    async fn a_failed_bind_on_another_port_keeps_the_live_listener() {
        let net = Tailnet::new().await;
        let slot = FunnelSlot::default();
        let first = slot
            .listen(
                Some((net.local.port(), async || Ok::<_, ()>(net.listen().await))),
                || FunnelManager::new(test_acceptor()).tap_receiver(),
            )
            .await
            .unwrap();
        let other = std::net::SocketAddr::from(([0, 0, 0, 0], 8443));
        let _foreign = net.srv.tcp_listen(other).await.unwrap();

        let refused = slot
            .listen(
                Some((8443, async || {
                    net.srv.tcp_listen(other).await.map_err(|_| ())
                })),
                || FunnelManager::new(test_acceptor()).tap_receiver(),
            )
            .await;
        assert!(refused.is_err());
        assert!(
            !net.port_free().await,
            "the first listener still holds its port"
        );
        assert!(slot.lock().is_some(), "and is still the held listener");
        drop(first);
    }

    /// Replacing a tailnet-serving listener, even with a public-only one, frees its port before
    /// `listen` returns.
    #[tokio::test]
    async fn a_replaced_listener_frees_its_port_before_listen_returns() {
        let net = Tailnet::new().await;
        let slot = FunnelSlot::default();
        let _first = slot
            .listen(
                Some((net.local.port(), async || Ok::<_, ()>(net.listen().await))),
                || FunnelManager::new(test_acceptor()).tap_receiver(),
            )
            .await
            .unwrap();
        type Bind = fn() -> std::future::Ready<Result<netstack::netsock::TcpListener, ()>>;
        let no_bind: Option<(u16, Bind)> = None;
        let _public_only = slot
            .listen(no_bind, || {
                FunnelManager::new(test_acceptor()).tap_receiver()
            })
            .await
            .unwrap();
        assert!(net.port_free().await);

        // The same port again: the held listener closes first, so the bind succeeds.
        let _again = slot
            .listen(
                Some((net.local.port(), async || Ok::<_, ()>(net.listen().await))),
                || FunnelManager::new(test_acceptor()).tap_receiver(),
            )
            .await
            .unwrap();
        let _same = slot
            .listen(
                Some((net.local.port(), async || Ok::<_, ()>(net.listen().await))),
                || FunnelManager::new(test_acceptor()).tap_receiver(),
            )
            .await
            .unwrap();
    }

    /// Listening again on the same port keeps the advertisement up all along, so control sees no
    /// off and on. A failed bind withdraws it.
    #[tokio::test]
    async fn a_same_port_replacement_stays_advertised_unless_its_bind_fails() {
        let net = Tailnet::new().await;
        let parts = Parts::default();
        let slot = FunnelSlot::default();
        let start =
            || FunnelManager::advertise(test_acceptor(), parts.slot.clone(), parts.active.clone());
        let port = net.local.port();
        let _first = slot
            .listen(
                Some((port, async || Ok::<_, ()>(net.listen().await))),
                start,
            )
            .await
            .unwrap();
        let bind_while_advertised = async || {
            assert!(parts.active.load(Ordering::Relaxed));
            assert!(net.port_free().await);
            Ok::<_, ()>(net.listen().await)
        };
        let _second = slot
            .listen(Some((port, bind_while_advertised)), start)
            .await
            .unwrap();
        assert!(parts.active.load(Ordering::Relaxed));
        assert!(parts.slot.lock().unwrap().is_some());

        let failed = slot.listen(Some((port, async || Err(()))), start).await;
        assert!(failed.is_err());
        assert!(!parts.active.load(Ordering::Relaxed));
        assert!(parts.slot.lock().unwrap().is_none());
    }

    trait TapReceiver {
        fn tap_receiver(self) -> (FunnelManager, FunnelAcceptedReceiver);
    }

    impl TapReceiver for (FunnelManager, FunnelIngressSink, FunnelAcceptedReceiver) {
        fn tap_receiver(self) -> (FunnelManager, FunnelAcceptedReceiver) {
            (self.0, self.2)
        }
    }

    #[tokio::test]
    async fn dropping_the_receiver_closes_the_tailnet_listener() {
        let net = Tailnet::new().await;
        let (mut manager, _sink, receiver) = FunnelManager::new(test_acceptor());
        manager.serve_tailnet(net.listen().await);
        drop(receiver);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !net.port_free().await {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the tailnet listener closed with the receiver");
        drop(manager);
    }

    fn test_control_handle(active: Arc<AtomicBool>) -> ts_control::ControlHandle {
        let config = ts_control::Config {
            ingress_active: active,
            ..Default::default()
        };
        let keys = ts_keys::NodeState::generate();
        let (client, _statuses, _sideband) = ts_control::AsyncControlClient::unstarted_for_test(
            &config,
            &keys,
            ts_control::Epoch::initial(),
            ts_control::LoginGen::next(),
        );
        client.handle().clone()
    }

    /// `FunnelManager::advertise_with_control` drives `ControlHandle::set_ingress_enabled` on
    /// start, receiver-drop withdrawal, manager drop/shutdown, and replacement without withdrawing
    /// its successor. Plain `FunnelManager::advertise` (without a handle) also remains visible to
    /// `ControlHandle::ingress_enabled()` through the shared atomic.
    #[tokio::test(start_paused = true)]
    async fn advertise_with_control_notifies_control_handle_on_lifecycle() {
        let parts = Parts::default();
        let handle = test_control_handle(parts.active.clone());
        assert!(!handle.ingress_enabled());

        // Plain advertise (no control handle) still flips the shared atomic read by ControlHandle.
        let (plain, plain_rx) =
            FunnelManager::advertise(test_acceptor(), parts.slot.clone(), parts.active.clone());
        let plain_sink = parts.slot.lock().unwrap().clone().unwrap();
        assert!(handle.ingress_enabled());
        drop(plain_rx);
        wait_for_close(&plain_sink).await;
        assert!(!handle.ingress_enabled());
        drop(plain);

        // Start -> true; dropping receiver -> false.
        let (first, receiver) = FunnelManager::advertise_with_control(
            test_acceptor(),
            parts.slot.clone(),
            parts.active.clone(),
            Some(handle.clone()),
        );
        let sink = parts.slot.lock().unwrap().clone().unwrap();
        assert!(handle.ingress_enabled());
        drop(receiver);
        wait_for_close(&sink).await;
        assert!(!handle.ingress_enabled());
        drop(first);

        // Start -> true; replacing with second keeps true when old drops/shuts down; shutting down
        // second -> false.
        let (old, old_rx) = FunnelManager::advertise_with_control(
            test_acceptor(),
            parts.slot.clone(),
            parts.active.clone(),
            Some(handle.clone()),
        );
        let old_sink = parts.slot.lock().unwrap().clone().unwrap();
        assert!(handle.ingress_enabled());
        let (new, _new_rx) = FunnelManager::advertise_with_control(
            test_acceptor(),
            parts.slot.clone(),
            parts.active.clone(),
            Some(handle.clone()),
        );
        drop(old_rx);
        old.shutdown().await;
        wait_for_close(&old_sink).await;
        assert!(
            handle.ingress_enabled(),
            "old listener teardown must not withdraw successor"
        );
        new.shutdown().await;
        assert!(
            !handle.ingress_enabled(),
            "shutting down the active listener must withdraw ingress"
        );
    }
}

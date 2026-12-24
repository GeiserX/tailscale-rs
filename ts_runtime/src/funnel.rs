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

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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

/// The shared, runtime-lifetime slot the peerAPI server reads per connection to find the
/// [`FunnelIngressSink`] of the public `host:port` a client hit, and that `Device::listen_funnel`
/// writes when it stands up a [`FunnelManager`] for it. The key is the complete target, as in Go's
/// `ServeConfig.AllowFunnel` (`ipn/ipnlocal/serve.go:481`). A target without an entry has no funnel
/// listener, so the peerAPI `/v0/ingress` route fails closed for it (`404`) without hijacking. The peerAPI server (spawned at
/// runtime start, before any `listen_funnel`) holds a clone of this `Arc`; installing a sink at
/// `listen_funnel` time makes the route live without restarting the server.
pub type FunnelIngressSlot = Arc<std::sync::Mutex<BTreeMap<String, FunnelIngressSink>>>;

/// Whether an ingress target has the form `host:port` (Go `net.SplitHostPort`): an IPv6 host needs
/// brackets.
pub(crate) fn is_host_port(target: &str) -> bool {
    let Some((host, port)) = target.rsplit_once(':') else {
        return false;
    };
    let in_brackets = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let brackets = ['[', ']'];
    !port.contains(brackets)
        && !in_brackets.unwrap_or(host).contains(brackets)
        && (in_brackets.is_some() || !host.contains(':'))
}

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
    /// Tells when the overlay listener of `tailnet` is closed.
    closing: Option<Closing>,
    /// The sending side of the embedder's receiver, to see when that is closed. Only the pump and its
    /// handshakes keep the receiver open.
    accept_tx: mpsc::WeakSender<FunnelAccepted>,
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
    /// the sink into the peerAPI `slot` for the public `target`, a `host:port` (the `/v0/ingress`
    /// route goes live for exactly that target) and set `active`, the flag the control session reads
    /// into `HostInfo.IngressEnabled`.
    ///
    /// The advertisement is withdrawn (the target's entry removed, so `/v0/ingress` fails closed with
    /// `404` for it, and with the last entry `active` set `false` for the next Hostinfo update) when the pump observes that the
    /// returned [`FunnelAcceptedReceiver`] closed, or synchronously on manager drop. The receiver
    /// drop is the equivalent of closing the listener Go `tsnet.ListenFunnel` returns, whose
    /// cleanup removes the `AllowFunnel` entry (`tsnet/tsnet.go:1659-1670`); Go then derives
    /// `Hostinfo.IngressEnabled = ServeConfig.IsFunnelOn()` and sends the change to control
    /// (`ipn/ipnlocal/serve.go:1893-1899`, `ipn/ipnlocal/local.go:8052-8066`).
    ///
    /// Listeners on different targets live side by side. A newer advertisement of the same target
    /// replaces this one: a withdrawal only removes the entry while it still holds this manager's
    /// own sink, so dropping a replaced manager never withdraws its successor. [`FunnelSlot`] refuses a
    /// second listener on a port instead. Use the same `active` flag for all listeners sharing a slot.
    /// Both installation and manager drop lock the slot, so release any slot guard first.
    pub fn advertise(
        target: String,
        acceptor: TlsAcceptor,
        slot: FunnelIngressSlot,
        active: Arc<AtomicBool>,
    ) -> (Self, FunnelAcceptedReceiver) {
        Self::advertise_with_control(target, acceptor, slot, active, None)
    }

    /// Like [`advertise`](Self::advertise), and when `control` is `Some`, also pushes each
    /// `HostInfo.IngressEnabled` transition to the live control session via
    /// [`ts_control::ControlHandle::set_ingress_enabled`] so control stops routing public traffic
    /// as soon as Funnel turns off (Go `ipn/ipnlocal/local.go:8052-8066`,
    /// `ipn/ipnlocal/serve.go:1893-1913`).
    pub fn advertise_with_control(
        target: String,
        acceptor: TlsAcceptor,
        slot: FunnelIngressSlot,
        active: Arc<AtomicBool>,
        control: Option<ts_control::ControlHandle>,
    ) -> (Self, FunnelAcceptedReceiver) {
        let (manager, _, receiver) = Self::start(acceptor, Some((target, slot, active, control)));
        (manager, receiver)
    }

    fn start(
        acceptor: TlsAcceptor,
        advertise: Option<(
            String,
            FunnelIngressSlot,
            Arc<AtomicBool>,
            Option<ts_control::ControlHandle>,
        )>,
    ) -> (Self, FunnelIngressSink, FunnelAcceptedReceiver) {
        let (ingress_tx, ingress_rx) = mpsc::channel::<IngressConn>(MAX_INGRESS_INFLIGHT);
        let (accept_tx, accept_rx) = mpsc::channel::<FunnelAccepted>(MAX_INGRESS_INFLIGHT);
        let advertisement = advertise.map(|(target, slot, active, control)| {
            AdvertisementGuard::install(target, slot, active, control, ingress_tx.clone())
        });
        let weak_accept_tx = accept_tx.downgrade();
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
                closing: None,
                accept_tx: weak_accept_tx,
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
        let (socket, closing) = TailnetSocket::new(listener);
        let task = tokio::spawn(forward_tailnet(socket, self.ingress_tx.clone()));
        self.closing = Some(closing);
        if let Some(old) = self.tailnet.replace(task) {
            old.abort();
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

/// Serve TLS on an overlay `TcpListener` using [`FunnelManager`]'s bounded in-flight handshake cap
/// and per-handshake timeout.
///
/// Dropping the returned [`FunnelAcceptedReceiver`] aborts pending handshakes and closes the
/// overlay listener. Dropping the [`Held`], or an overlay listener that ends by itself, ends the
/// receiver, after the connections it still holds.
fn start_tls(
    acceptor: TlsAcceptor,
    listener: netstack::netsock::TcpListener,
) -> (FunnelAcceptedReceiver, Held) {
    let (mut manager, _sink, receiver) = FunnelManager::new(acceptor);
    manager.serve_tailnet(listener);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let held = Held::Tls {
        accept_tx: manager.accept_tx.clone(),
        closing: manager.closing.clone(),
        _stop: stop,
    };
    tokio::spawn(async move {
        let receiver_closed = async {
            if let Some(accept_tx) = manager.accept_tx.upgrade() {
                accept_tx.closed().await;
            }
        };
        let listener_ended = async {
            if let Some(tailnet) = manager.tailnet.as_mut() {
                tailnet.await.ok();
            }
        };
        let listener_ended = tokio::select! {
            () = receiver_closed => false,
            // The device can be gone while the listener still waits for its answer.
            _ = stopped => false,
            () = listener_ended => true,
        };
        if listener_ended {
            manager.tailnet = None;
        }
        manager.shutdown().await;
    });
    (receiver, held)
}

/// The Funnel listeners a `Device` runs, one per public port, or its TLS listeners. A port with a
/// listener is refused until that one is closed (Go `tsnet/tsnet.go:2228-2243`).
#[derive(Default)]
pub struct FunnelSlot {
    held: std::sync::Mutex<BTreeMap<u16, Held>>,
    /// Set by [`close_all`](Self::close_all), for good. Read and written with `held` locked.
    stopped: AtomicBool,
}

/// What a port of a [`FunnelSlot`] is taken by.
enum Held {
    /// A [`FunnelReservation`]: a listener that is being set up.
    Pending {
        tailnet: bool,
        /// The listener before it, if that one is not closed yet.
        closing: Option<Closing>,
    },
    Live(FunnelManager),
    /// A listener of [`FunnelReservation::listen_tls`], which a task of its own runs.
    Tls {
        accept_tx: mpsc::WeakSender<FunnelAccepted>,
        closing: Option<Closing>,
        /// Its end stops that task.
        _stop: tokio::sync::oneshot::Sender<()>,
    },
    /// The receiver is closed, the tailnet socket not yet.
    Closing(Closing),
}

impl Held {
    /// Whether this is a listener that ended: its receiver is closed, or nothing feeds it any more.
    fn is_ended(&self) -> bool {
        match self {
            Self::Live(FunnelManager { accept_tx, .. }) | Self::Tls { accept_tx, .. } => {
                accept_tx.upgrade().is_none_or(|tx| tx.is_closed())
            }
            Self::Pending { .. } | Self::Closing(_) => false,
        }
    }

    /// What to wait for while a tailnet socket of this one, or of the one before it, is open.
    fn socket(&self) -> Option<Closing> {
        let closing = match self {
            Self::Live(FunnelManager { closing, .. })
            | Self::Tls { closing, .. }
            | Self::Pending { closing, .. } => closing.as_ref(),
            Self::Closing(closing) => Some(closing),
        };
        closing.filter(|closing| !is_closed(closing)).cloned()
    }
}

/// End what holds `port`, and keep `closing` for the next one. Dropping a manager stops the task that
/// has the socket.
fn end(held: &mut BTreeMap<u16, Held>, port: u16, closing: Option<Closing>) {
    match closing {
        Some(closing) => held.insert(port, Held::Closing(closing)),
        None => held.remove(&port),
    };
}

/// Has no sender any more once the overlay socket of a listener is closed.
type Closing = tokio::sync::watch::Receiver<()>;

/// An overlay listener with the sender of its [`Closing`]. The task that accepts on it owns both, so
/// the sender goes right after the socket, also when the runtime of that task ends.
struct TailnetSocket {
    // Dropped in this order.
    listener: netstack::netsock::TcpListener,
    _open: tokio::sync::watch::Sender<()>,
}

impl TailnetSocket {
    fn new(listener: netstack::netsock::TcpListener) -> (Self, Closing) {
        let (open, closing) = tokio::sync::watch::channel(());
        let socket = Self {
            listener,
            _open: open,
        };
        (socket, closing)
    }
}

fn is_closed(closing: &Closing) -> bool {
    closing.has_changed().is_err()
}

/// A port of a [`FunnelSlot`] held for one new listener. Dropping it frees the port.
pub struct FunnelReservation<'a> {
    slot: &'a FunnelSlot,
    port: u16,
}

impl FunnelSlot {
    /// Reserve `port` for a new listener. `None` when a listener is open on it or being set up. One
    /// whose receiver is closed no longer counts.
    pub fn reserve(&self, port: u16) -> Option<FunnelReservation<'_>> {
        self.reserve_tailnet(port, false)
    }

    /// Like [`reserve`](Self::reserve), recording whether the listener will also bind `port` on
    /// the tailnet (`!funnel_only`) so `set_serve_config` can refuse conflicting ports before
    /// ordering certificates or binding.
    pub fn reserve_tailnet(&self, port: u16, tailnet: bool) -> Option<FunnelReservation<'_>> {
        let mut held = self.lock();
        let closing = self.close_ended(&mut held, port);
        match held.get(&port) {
            None | Some(Held::Closing(_)) => {}
            Some(_) => return None,
        }
        held.insert(port, Held::Pending { tailnet, closing });
        Some(FunnelReservation { slot: self, port })
    }

    /// Whether a live or pending listener holds `port` on the tailnet (`!funnel_only`).
    pub fn has_tailnet_port(&self, port: u16) -> bool {
        let held = self.lock();
        match held.get(&port) {
            Some(Held::Pending { tailnet, .. }) => *tailnet,
            Some(open @ (Held::Live(_) | Held::Tls { .. })) => {
                !open.is_ended() && open.socket().is_some()
            }
            Some(Held::Closing(_)) | None => false,
        }
    }

    /// End every listener, for a device that stops. Their receivers end too, after the connections
    /// they still hold. A listener that is still being set up, or a later one, ends at once.
    pub fn close_all(&self) {
        let mut held = self.lock();
        self.stopped.store(true, Ordering::Relaxed);
        let ports: Vec<_> = held.keys().copied().collect();
        for port in ports {
            if let Some(open) = held
                .get(&port)
                .filter(|h| !matches!(h, Held::Pending { .. }))
            {
                let closing = open.socket();
                end(&mut held, port, closing);
            }
        }
    }

    /// Whether the tailnet socket of a closed listener can still be open on one of `ports`. Wait with
    /// [`closed`](Self::closed) before you bind them.
    pub fn is_closing(&self, ports: &[u16]) -> bool {
        !self.closing(ports).is_empty()
    }

    /// Return once the closed listeners on `ports` have closed their tailnet sockets. That also
    /// happens if this call is dropped.
    pub async fn closed(&self, ports: &[u16]) {
        let closing = self.closing(ports);
        for mut closing in closing {
            closing.changed().await.ok();
        }
    }

    fn closing(&self, ports: &[u16]) -> Vec<Closing> {
        let mut held = self.lock();
        let ports = ports.iter();
        ports
            .filter_map(|&port| self.close_ended(&mut held, port))
            .collect()
    }

    /// Close the listener on `port` if it ended. Returns what to wait for while the socket of a closed
    /// one is open.
    fn close_ended(&self, held: &mut BTreeMap<u16, Held>, port: u16) -> Option<Closing> {
        let holder = held.get(&port)?;
        let closing = holder.socket();
        match holder {
            Held::Pending { .. } => return closing,
            Held::Live(_) | Held::Tls { .. } if !holder.is_ended() => return None,
            Held::Live(_) | Held::Tls { .. } | Held::Closing(_) => {}
        }
        end(held, port, closing.clone());
        closing
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u16, Held>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl FunnelReservation<'_> {
    /// Hold `listener`, which is ready, on the reserved port. Ends it if the device stopped.
    fn publish(self, listener: Held) {
        let (slot, port) = (self.slot, self.port);
        // Its drop would free the port, which can already belong to the next reservation.
        std::mem::forget(self);
        let mut held = slot.lock();
        if slot.stopped.load(Ordering::Relaxed) {
            end(&mut held, port, listener.socket());
        } else {
            held.insert(port, listener);
        }
    }

    /// Hold the listener `start` builds. With `tailnet = Some(bind)` it also serves the tailnet on
    /// the listener `bind` returns. A failed bind or a cancelled call frees the port.
    pub async fn listen<B, F, E>(
        self,
        tailnet: Option<B>,
        start: impl FnOnce() -> (FunnelManager, FunnelAcceptedReceiver),
    ) -> Result<FunnelAcceptedReceiver, E>
    where
        B: FnOnce() -> F,
        F: Future<Output = Result<netstack::netsock::TcpListener, E>>,
    {
        self.slot.closed(&[self.port]).await;
        let listener = match tailnet {
            Some(bind) => Some(bind().await?),
            None => None,
        };
        let (mut manager, receiver) = start();
        if let Some(listener) = listener {
            manager.serve_tailnet(listener);
        }
        self.publish(Held::Live(manager));
        Ok(receiver)
    }

    /// Hold a TLS listener for the tailnet only, on the listener `bind` returns. A failed bind or a
    /// cancelled call frees the port.
    pub async fn listen_tls<E>(
        self,
        bind: impl Future<Output = Result<netstack::netsock::TcpListener, E>>,
        acceptor: TlsAcceptor,
    ) -> Result<FunnelAcceptedReceiver, E> {
        self.slot.closed(&[self.port]).await;
        let (receiver, held) = start_tls(acceptor, bind.await?);
        self.publish(held);
        Ok(receiver)
    }
}

impl Drop for FunnelReservation<'_> {
    fn drop(&mut self) {
        let mut held = self.slot.lock();
        if let Some(pending @ Held::Pending { .. }) = held.get(&self.port) {
            let closing = pending.socket();
            end(&mut held, self.port, closing);
        }
    }
}

/// Hand each tailnet connection accepted on `listener` to the TLS pump through `sink`. Ends, and
/// closes the listener, when the pump's receiving end closes or accepting fails.
async fn forward_tailnet(socket: TailnetSocket, sink: FunnelIngressSink) {
    loop {
        let stream = tokio::select! {
            biased;
            _ = sink.closed() => break,
            stream = socket.listener.accept() => match stream {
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
    target: String,
    slot: FunnelIngressSlot,
    active: Arc<AtomicBool>,
    control: Option<ts_control::ControlHandle>,
    sink: FunnelIngressSink,
}

impl AdvertisementGuard {
    fn install(
        target: String,
        slot: FunnelIngressSlot,
        active: Arc<AtomicBool>,
        control: Option<ts_control::ControlHandle>,
        sink: FunnelIngressSink,
    ) -> Self {
        {
            let mut held = slot.lock().unwrap_or_else(|e| e.into_inner());
            held.insert(target.clone(), sink.clone());
            // First, because the handle compares with the flag's previous value.
            if let Some(control) = &control {
                control.set_ingress_enabled(true);
            }
            active.store(true, Ordering::Relaxed);
        }
        Self {
            target,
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
        if held
            .get(&self.target)
            .is_some_and(|s| s.same_channel(&self.sink))
        {
            held.remove(&self.target);
            // `IngressEnabled` stays while any target is left (Go `ServeConfig.IsFunnelOn`).
            if !held.is_empty() {
                return;
            }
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

    const TARGET: &str = "node.example:443";

    /// Listen on `port` of `slot`, `None` when it is taken or the bind fails.
    async fn listen<F>(
        slot: &FunnelSlot,
        port: u16,
        bind: Option<impl FnOnce() -> F>,
        start: impl FnOnce() -> (FunnelManager, FunnelAcceptedReceiver),
    ) -> Option<FunnelAcceptedReceiver>
    where
        F: Future<Output = Result<netstack::netsock::TcpListener, ()>>,
    {
        slot.reserve(port)?.listen(bind, start).await.ok()
    }

    fn unadvertised() -> (FunnelManager, FunnelAcceptedReceiver) {
        let (manager, _, receiver) = FunnelManager::new(test_acceptor());
        (manager, receiver)
    }

    type NoBind = fn() -> std::future::Ready<Result<netstack::netsock::TcpListener, ()>>;

    #[derive(Default)]
    struct Parts {
        slot: FunnelIngressSlot,
        active: Arc<AtomicBool>,
    }

    impl Parts {
        fn advertise(&self) -> (FunnelManager, FunnelIngressSink, FunnelAcceptedReceiver) {
            let (manager, receiver) = FunnelManager::advertise(
                TARGET.into(),
                test_acceptor(),
                self.slot.clone(),
                self.active.clone(),
            );
            let sink = self.slot.lock().unwrap()[TARGET].clone();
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
                self.slot.lock().unwrap().is_empty(),
                "/v0/ingress still live"
            );
        }

        fn assert_current(&self, sink: &FunnelIngressSink) {
            assert!(self.active.load(Ordering::Relaxed));
            let held = self.slot.lock().unwrap();
            assert!(held[TARGET].same_channel(sink));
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
        tokio::spawn(forward_tailnet(
            TailnetSocket::new(net.listen().await).0,
            sink,
        ));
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
        tokio::spawn(forward_tailnet(
            TailnetSocket::new(net.listen().await).0,
            sink.clone(),
        ));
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

    /// A port with an open listener is refused, and that listener keeps serving. A bind that fails
    /// on another port leaves it alone too, and frees the other port.
    #[tokio::test]
    async fn a_second_listener_on_a_port_is_refused() {
        let net = Tailnet::new().await;
        let parts = Parts::default();
        let slot = FunnelSlot::default();
        let start = || {
            let (manager, _, receiver) = parts.advertise();
            (manager, receiver)
        };
        let port = net.local.port();
        let first = listen(&slot, port, Some(async || Ok(net.listen().await)), start).await;
        let sink = parts.slot.lock().unwrap()[TARGET].clone();

        let again = listen(&slot, port, Some(async || unreachable!("no bind")), start).await;
        assert!(again.is_none());
        let public_only = listen(&slot, port, None::<NoBind>, start).await;
        assert!(public_only.is_none());
        assert!(
            listen(&slot, 8443, Some(async || Err(())), start)
                .await
                .is_none()
        );
        parts.assert_current(&sink);
        assert!(!net.port_free().await, "the first listener is still bound");
        assert!(first.is_some_and(|receiver| !receiver.is_closed()));

        let bound = Some(async || Ok(net.listen().await));
        assert!(
            listen(&slot, port, bound, start).await.is_some(),
            "it closed"
        );
        assert!(
            listen(&slot, 8443, None::<NoBind>, unadvertised)
                .await
                .is_some()
        );
    }

    /// A setup that gives up before the bind leaves the closed listener for the next one, which waits
    /// until the socket of it is closed.
    #[tokio::test]
    async fn giving_up_leaves_the_closed_listener_to_the_next_one() {
        let net = Tailnet::new().await;
        let slot = FunnelSlot::default();
        let port = net.local.port();
        let bind = || Some(async || Ok(net.listen().await));
        let first = listen(&slot, port, bind(), unadvertised).await;
        drop(first.expect("the port is free"));

        drop(slot.reserve(port).expect("the first listener is closed"));
        let kept = slot.reserve(port).expect("the port is free");
        assert!(slot.is_closing(&[port]));
        drop(kept);
        assert!(listen(&slot, port, bind(), unadvertised).await.is_some());
    }

    /// While a listener is being set up its port is taken. Giving up frees it.
    #[tokio::test]
    async fn a_pending_listener_holds_its_port_until_it_is_cancelled() {
        let slot = FunnelSlot::default();
        {
            let stuck = Some(std::future::pending);
            let pending = listen(&slot, 443, stuck, unadvertised);
            tokio::pin!(pending);
            let polled = tokio::time::timeout(std::time::Duration::ZERO, &mut pending).await;
            assert!(polled.is_err());
            assert!(slot.reserve(443).is_none());
            assert!(slot.reserve(8443).is_some());
        }
        let reserved = slot.reserve(443);
        assert!(reserved.is_some() && slot.reserve(443).is_none());
        drop(reserved);
        let _live = listen(&slot, 443, None::<NoBind>, unadvertised)
            .await
            .unwrap();
        assert!(slot.reserve(443).is_none());
    }

    /// Listeners on two ports serve side by side, each fed through its own sink, and Funnel stays
    /// on until the last one closes (Go keys its listeners by port, `tsnet/tsnet.go:2228-2250`).
    #[tokio::test]
    async fn listeners_on_different_ports_live_together() {
        const OTHER: &str = "node.example:8443";
        let parts = Parts::default();
        let slot = FunnelSlot::default();
        let serve = async |port, target: &str| {
            listen(&slot, port, None::<NoBind>, || {
                FunnelManager::advertise(
                    target.to_owned(),
                    test_acceptor(),
                    parts.slot.clone(),
                    parts.active.clone(),
                )
            })
            .await
            .unwrap()
        };
        let first = serve(443, TARGET).await;
        let second = serve(8443, OTHER).await;
        let sinks = parts.slot.lock().unwrap().clone();
        assert_eq!(sinks.keys().collect::<Vec<_>>(), [TARGET, OTHER]);
        assert!(!sinks[TARGET].same_channel(&sinks[OTHER]));
        assert!(!sinks[TARGET].is_closed() && !sinks[OTHER].is_closed());

        drop(first);
        wait_for_close(&sinks[TARGET]).await;
        assert!(parts.active.load(Ordering::Relaxed));
        assert!(!parts.slot.lock().unwrap().contains_key(TARGET));
        assert!(!sinks[OTHER].is_closed());
        drop(second);
        wait_for_close(&sinks[OTHER]).await;
        parts.assert_withdrawn();
    }

    #[test]
    fn an_ingress_target_is_a_host_and_a_port() {
        for good in ["node.example:443", "[2001:db8::1]:443", ":443"] {
            assert!(is_host_port(good), "{good}");
        }
        for bad in [
            "node.example",
            "a:b:443",
            "2001:db8::1:443",
            "[a:443",
            "a]:443",
            "",
        ] {
            assert!(!is_host_port(bad), "{bad}");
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
        let (plain, plain_rx) = FunnelManager::advertise(
            TARGET.into(),
            test_acceptor(),
            parts.slot.clone(),
            parts.active.clone(),
        );
        let plain_sink = parts.slot.lock().unwrap()[TARGET].clone();
        assert!(handle.ingress_enabled());
        drop(plain_rx);
        wait_for_close(&plain_sink).await;
        assert!(!handle.ingress_enabled());
        drop(plain);

        // Start -> true; dropping receiver -> false.
        let (first, receiver) = FunnelManager::advertise_with_control(
            TARGET.into(),
            test_acceptor(),
            parts.slot.clone(),
            parts.active.clone(),
            Some(handle.clone()),
        );
        let sink = parts.slot.lock().unwrap()[TARGET].clone();
        assert!(handle.ingress_enabled());
        drop(receiver);
        wait_for_close(&sink).await;
        assert!(!handle.ingress_enabled());
        drop(first);

        // Start -> true; replacing with second keeps true when old drops/shuts down; shutting down
        // second -> false.
        let (old, old_rx) = FunnelManager::advertise_with_control(
            TARGET.into(),
            test_acceptor(),
            parts.slot.clone(),
            parts.active.clone(),
            Some(handle.clone()),
        );
        let old_sink = parts.slot.lock().unwrap()[TARGET].clone();
        assert!(handle.ingress_enabled());
        let (new, _new_rx) = FunnelManager::advertise_with_control(
            TARGET.into(),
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

    /// `start_tls` terminates TLS on an overlay `TcpListener`, bounds idle handshakes
    /// with `HANDSHAKE_TIMEOUT`, and frees the overlay port when the receiver drops.
    #[tokio::test(start_paused = true)]
    async fn a_tls_listener_bounds_idle_handshakes_and_closes_its_port_on_drop() {
        let net = Tailnet::new().await;
        let (receiver, _held) = start_tls(test_acceptor(), net.listen().await);

        // An idle client that never sends a ClientHello must be dropped after HANDSHAKE_TIMEOUT.
        let mut idle = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            net.cli.tcp_connect(net.remote, net.local),
        )
        .await
        .expect("in-memory connect")
        .unwrap();
        // The paused time goes on by itself, only when nothing else can run.
        let mut buf = [0u8; 1];
        let eof = tokio::time::timeout(
            HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(5),
            tokio::io::AsyncReadExt::read(&mut idle, &mut buf),
        )
        .await
        .expect("idle handshake timed out and closed");
        assert!(matches!(eof, Ok(0) | Err(_)));

        // Dropping the receiver shuts down the manager and frees the overlay port.
        drop(receiver);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !net.port_free().await {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("overlay port freed after receiver drop");
    }

    /// The accept side must hear of it when the device shuts down, or it waits for ever.
    #[tokio::test]
    async fn a_tls_listener_ends_with_its_overlay_listener() {
        let mut net = Tailnet::new().await;
        let (mut receiver, _held) = start_tls(test_acceptor(), net.listen().await);
        let waiting = tokio::time::timeout(std::time::Duration::from_millis(50), receiver.recv());
        assert!(waiting.await.is_err(), "open while the netstack runs");

        net._stacks.shutdown().await;
        let end = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv());
        assert!(end.await.expect("the receiver ended").is_none());
    }

    /// The port of a closed listener counts as closing until its socket is closed, whoever waits for
    /// that and whoever gives up. Then it is free at once.
    #[tokio::test]
    async fn a_closed_listener_holds_its_port_until_the_socket_is_closed() {
        let net = Tailnet::new().await;
        let slot = FunnelSlot::default();
        let port = net.local.port();
        let ports = [port];
        for i in 0..100 {
            let bind = Some(async || Ok::<_, ()>(net.listen().await));
            let reserved = slot.reserve_tailnet(port, true).expect("the port is free");
            drop(reserved.listen(bind, unadvertised).await.unwrap());
            assert!(!slot.has_tailnet_port(port));

            // Nothing has run since, so the socket is still open. One caller gives up.
            assert!(slot.is_closing(&ports), "{i}");
            tokio::select! {
                biased;
                () = slot.closed(&ports) => panic!("{i}: closed without the task that does it"),
                () = std::future::ready(()) => {}
            }
            assert!(slot.is_closing(&ports), "{i}: a second caller waits too");
            // Neither does a listener for public connections only hide it.
            let public = slot.reserve_tailnet(port, false).unwrap();
            assert!(!slot.has_tailnet_port(port) && slot.is_closing(&ports));
            if i % 2 == 0 {
                drop(public);
                assert!(slot.is_closing(&ports), "{i}: the reservation gave up");
                slot.closed(&ports).await;
            } else {
                slot.closed(&ports).await;
                assert!(!slot.is_closing(&ports));
                drop(public);
            }
            assert!(!slot.is_closing(&ports));
            assert!(net.port_free().await, "{i}");
        }
        assert!(slot.lock().is_empty());
    }

    /// The slot also works outside a runtime, and does not depend on the runtime of its caller. When
    /// the runtime of the listener ends, the socket is closed too.
    #[test]
    fn a_closed_listener_does_not_depend_on_the_runtime_of_the_caller() {
        for tls in [false, true] {
            let main = runtime();
            let slot = FunnelSlot::default();
            let listen = async |net: &Tailnet, slot: &FunnelSlot| {
                let port = net.local.port();
                let reserved = slot.reserve_tailnet(port, true).expect("the port is free");
                let bind = async || Ok::<_, ()>(net.listen().await);
                if tls {
                    reserved.listen_tls(bind(), test_acceptor()).await.unwrap()
                } else {
                    reserved.listen(Some(bind), unadvertised).await.unwrap()
                }
            };
            let net = main.block_on(Tailnet::new());
            let ports = [net.local.port()];
            let receiver = main.block_on(listen(&net, &slot));
            assert!(slot.has_tailnet_port(ports[0]) && slot.reserve(ports[0]).is_none());
            drop(receiver);

            drop(slot.reserve(ports[0]).expect("the listener ended"));
            let short = runtime();
            short.block_on(async { drop(slot.reserve(ports[0]).unwrap()) });
            drop(short);
            assert!(slot.is_closing(&ports), "the socket is still open");
            main.block_on(slot.closed(&ports));
            assert!(!slot.is_closing(&ports));
            assert!(main.block_on(net.port_free()));

            let receiver = main.block_on(listen(&net, &slot));
            drop(receiver);
            assert!(slot.is_closing(&ports));
            drop(main);
            assert!(!slot.is_closing(&ports), "its runtime ended");
        }
    }

    /// A listener ends with its runtime, also when nobody dropped its receiver.
    #[test]
    fn a_listener_whose_runtime_ended_frees_its_port() {
        for tls in [false, true] {
            let (stacks, main) = (runtime(), runtime());
            let net = stacks.block_on(Tailnet::new());
            let port = net.local.port();
            let listener = stacks.block_on(net.listen());
            let slot = FunnelSlot::default();
            let reserved = slot.reserve_tailnet(port, true).unwrap();
            let bound = std::future::ready(Ok::<_, ()>(listener));
            let mut receiver = main
                .block_on(async {
                    if tls {
                        reserved.listen_tls(bound, test_acceptor()).await
                    } else {
                        reserved.listen(Some(|| bound), unadvertised).await
                    }
                })
                .unwrap();
            assert!(slot.has_tailnet_port(port));
            drop(main);
            assert!(!slot.has_tailnet_port(port) && !slot.is_closing(&[port]));
            assert!(stacks.block_on(receiver.recv()).is_none());
            assert!(stacks.block_on(net.port_free()));
            assert!(slot.reserve(port).is_some());
        }
    }

    /// The device stops while a listener is being set up: that one ends too, and withdraws its
    /// advertisement. Until the socket is closed, the slot says so.
    #[tokio::test]
    async fn a_listener_that_is_ready_after_the_stop_ends() {
        for (tailnet, tls) in [(false, false), (true, false), (true, true)] {
            for pending in [true, false] {
                let net = Tailnet::new().await;
                let parts = Parts::default();
                let slot = FunnelSlot::default();
                let port = net.local.port();
                let bound = net.listen().await;
                let reserved = slot.reserve_tailnet(port, tailnet).unwrap();
                if pending {
                    slot.close_all();
                }
                let bound = std::future::ready(Ok::<_, ()>(bound));
                let mut receiver = if tls {
                    reserved.listen_tls(bound, test_acceptor()).await
                } else {
                    let start = || {
                        let (manager, _, receiver) = parts.advertise();
                        (manager, receiver)
                    };
                    let bind = tailnet.then_some(|| bound);
                    reserved.listen(bind, start).await
                }
                .unwrap();
                if !pending {
                    slot.close_all();
                }
                assert!(parts.slot.lock().unwrap().is_empty());
                assert_eq!(slot.is_closing(&[port]), tailnet, "nothing has run since");
                assert!(!slot.has_tailnet_port(port));
                let end = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv());
                assert!(end.await.expect("the receiver ended").is_none());
                slot.closed(&[port]).await;
                assert!(!slot.is_closing(&[port]));
                assert!(!tailnet || net.port_free().await);
            }
        }
    }

    /// The device stops while the netstack no longer answers: every accept ends all the same.
    #[test]
    fn a_stopped_device_ends_every_accept() {
        for (tailnet, tls, stop) in [
            (true, true, true),
            (true, true, false),
            (true, false, true),
            (false, false, true),
        ] {
            // Nothing drives `stacks` once the listener is bound.
            let (stacks, main) = (runtime(), runtime());
            let net = stacks.block_on(Tailnet::new());
            let port = net.local.port();
            let listener = stacks.block_on(net.listen());
            let slot = FunnelSlot::default();
            main.block_on(async {
                let reserved = slot.reserve_tailnet(port, tailnet).unwrap();
                let bound = std::future::ready(Ok::<_, ()>(listener));
                let mut receiver = if tls {
                    reserved.listen_tls(bound, test_acceptor()).await
                } else {
                    reserved
                        .listen(tailnet.then_some(|| bound), unadvertised)
                        .await
                }
                .unwrap();
                let short = std::time::Duration::from_millis(20);
                let waiting = tokio::time::timeout(short, receiver.recv());
                assert!(waiting.await.is_err(), "open while the device runs");
                if stop {
                    slot.close_all();
                } else {
                    drop(slot);
                }
                let end = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv());
                assert!(end.await.expect("the receiver ended").is_none());
            });
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
}

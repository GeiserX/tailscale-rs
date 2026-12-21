//! Fallback TCP handler registry (`tsnet.Server.RegisterFallbackTCPHandler` parity).
//!
//! Go `tsnet` lets an embedder register a callback consulted for every inbound TCP flow that
//! matches **no** explicit `Listener`. The callback inspects the `(src, dst)` tuple and either
//! declines (`intercept = false`, try the next handler) or claims the flow (`intercept = true`),
//! optionally returning a per-connection handler. This module is the faithful equivalent on the
//! **application** netstack.
//!
//! ## How an unmatched flow is observed
//!
//! smoltcp RSTs an inbound SYN to a port with no matching listener *inside* its ingress loop,
//! before any of our code runs. The single lever it gives us is the same one
//! `ts_forwarder::all_port` uses: a `raw` `(Ipv4, Tcp)` socket whose `accepts()` sets
//! `handled_by_raw_socket = true`, which **suppresses that RST** and hands us a copy of every
//! inbound TCP packet. We read each SYN's destination port and lazily materialize a per-port
//! any-IP listener; the peer's SYN retransmit is then accepted by that listener and dispatched to
//! the registered handlers.
//!
//! ## The observer runs **only** while a handler is registered
//!
//! Because the raw observer suppresses the unmatched-SYN RST for the whole netstack, it must not
//! be running when there are no fallback handlers — otherwise a node with zero handlers would stop
//! RSTing unrouted SYNs (silently swallowing them) instead of cleanly refusing. So the observer is
//! started on the *first* registration and torn down on the *last* deregistration, leaving the
//! default fail-closed RST behavior pristine whenever no handler is installed.
//!
//! ## Anti-leak
//!
//! The raw observer never creates a host socket and never dials anything; it only learns ports.
//! Every accepted flow is handed to the embedder's own handler over the overlay netstack — never a
//! host socket. Ports already owned by an explicit `tcp_listen`er are skipped (queried read-only
//! via `CreateSocket::bound_tcp_ports`) so a fallback listener never competes with a real one. A
//! flow no handler claims is closed (fail-closed), never direct-dialed. IPv4-only.

use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use netstack::{
    CreateSocket,
    netcore::{
        Channel,
        smoltcp::{
            phy::ChecksumCapabilities,
            wire::{
                IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
            },
        },
    },
    netsock::TcpStream,
};
use tokio::{sync::Semaphore, time::Instant};

/// Maximum number of distinct ports that may have a live on-demand fallback listener at once.
///
/// Mirrors `ts_forwarder::all_port`'s cap: without it a remote could scan all 65,535 ports and
/// permanently materialize that many tasks + netstack sockets (remote FD/memory-exhaustion DoS).
/// Over the cap, SYNs to *new* ports are dropped (no listener spawned) until a port is evicted.
const MAX_PORTS: usize = 1024;

/// Max pre-dispatched flows waiting for their on-demand listener to accept the retransmitted SYN.
const MAX_PENDING: usize = 1024;

/// How long a pre-dispatched flow stays pending before it is expired if the peer never completes
/// the handshake.
const PENDING_TTL: Duration = Duration::from_secs(30);

/// How long an on-demand per-port listener may go without any observed inbound packet before it is
/// reaped (its task aborted and the port freed so a later packet can re-trigger it).
const PORT_IDLE: Duration = Duration::from_secs(120);

/// How often the idle-port reaper runs (half [`PORT_IDLE`] to keep worst-case dormant lifetime
/// near `PORT_IDLE` rather than double it).
const PORT_REAP_INTERVAL: Duration = Duration::from_secs(60);

/// Max concurrent in-flight handled flows per fallback port listener. Bounds the per-flow spawn
/// fan-out so a flood of accepts cannot grow tasks without limit; saturated => drop (fail-closed).
const MAX_INFLIGHT: usize = 512;

/// The future returned by a [`FallbackConnHandler`]; spawned to service one accepted flow.
pub type FallbackConnFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Per-connection handler returned by a fallback callback that claims a flow. Consumes the
/// accepted overlay [`TcpStream`] and returns a future the manager spawns. Mirrors the
/// `func(net.Conn)` Go `tsnet` returns from its fallback callback.
pub type FallbackConnHandler = Box<dyn FnOnce(TcpStream) -> FallbackConnFuture + Send>;

/// A fallback callback's decision for one `(src, dst)` flow: an optional per-connection handler
/// and whether this callback intercepts the flow. Matches Go's `(handler func(net.Conn), intercept
/// bool)`:
/// - `(_, false)` — decline; the manager tries the next registered callback.
/// - `(Some(h), true)` — claim the flow; `h` services the connection.
/// - `(None, true)` — claim the flow and reject it (the connection is closed).
pub type FallbackDecision = (Option<FallbackConnHandler>, bool);

/// A registered fallback callback. Invoked per unmatched inbound TCP flow with `(src, dst)`.
type Handler = Arc<dyn Fn(SocketAddr, SocketAddr) -> FallbackDecision + Send + Sync>;

/// Bookkeeping for one on-demand per-port fallback listener.
struct PortEntry {
    /// Aborts the listener task on eviction / observer drop.
    handle: tokio::task::AbortHandle,
    /// Last time an inbound packet for this port was observed (for idle eviction).
    last: Instant,
}

impl Drop for PortEntry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Shared manager state behind a single lock.
struct Inner {
    /// Registered callbacks keyed by monotonic id. Iteration order (ascending id ≈ registration
    /// order) is the dispatch order; the first callback to intercept wins.
    handlers: BTreeMap<u64, Handler>,
    /// Next callback id to hand out.
    next_id: u64,
    /// The running raw-SYN observer task, present iff `handlers` is non-empty.
    observer: Option<tokio::task::AbortHandle>,
    /// Application-netstack channel the observer and per-port listeners run on.
    channel: Channel,
}

/// Manages the fallback-TCP handler registry and the lifecycle of the raw-SYN observer.
///
/// Built once from the application netstack channel and held by the runtime. Registering the first
/// handler starts the observer; dropping the last [`FallbackTcpHandle`] stops it.
pub struct FallbackTcpManager {
    inner: Arc<Mutex<Inner>>,
}

impl FallbackTcpManager {
    /// Build a manager bound to the application netstack `channel`. The observer is not started
    /// until the first handler is registered.
    pub fn new(channel: Channel) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                handlers: BTreeMap::new(),
                next_id: 0,
                observer: None,
                channel,
            })),
        }
    }

    /// Register a fallback callback, returning a RAII handle that deregisters it on drop.
    ///
    /// The first registration starts the raw-SYN observer; the last deregistration stops it.
    pub fn register(&self, cb: Handler) -> FallbackTcpHandle {
        // Recover from a poisoned lock rather than cascading a panic across flows (matches the
        // reliability posture of the rest of the dataplane).
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = inner.next_id;
        inner.next_id += 1;
        inner.handlers.insert(id, cb);

        if inner.observer.is_none() {
            let channel = inner.channel.clone();
            let weak = Arc::downgrade(&self.inner);
            let task = tokio::spawn(async move {
                if let Err(e) = run_observer(channel, weak).await {
                    tracing::warn!(error = %e, "fallback-tcp observer exited");
                }
            });
            inner.observer = Some(task.abort_handle());
            tracing::debug!("fallback-tcp: started raw SYN observer (first handler registered)");
        }

        FallbackTcpHandle {
            id,
            inner: Arc::downgrade(&self.inner),
        }
    }
}

/// RAII deregistration handle for a fallback callback (mirrors the `unregister func()` Go returns).
///
/// Dropping it removes the callback; dropping the last handle also tears down the raw observer, so
/// the netstack's default fail-closed RST behavior returns when no handler is installed.
#[must_use = "dropping the handle immediately deregisters the fallback handler"]
pub struct FallbackTcpHandle {
    id: u64,
    inner: Weak<Mutex<Inner>>,
}

impl FallbackTcpHandle {
    /// Explicitly deregister the handler now. Equivalent to dropping the handle.
    pub fn unregister(self) {
        // Drop runs the deregistration.
    }
}

impl Drop for FallbackTcpHandle {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
        g.handlers.remove(&self.id);
        if g.handlers.is_empty()
            && let Some(observer) = g.observer.take()
        {
            // Last handler gone: stop suppressing the unmatched-SYN RST. Aborting the observer
            // drops its per-port `PortEntry`s, which abort the per-port listener tasks.
            observer.abort();
            tracing::debug!("fallback-tcp: stopped raw SYN observer (last handler deregistered)");
        }
    }
}

/// One pre-dispatched connection handler awaiting accept on a newly started on-demand port.
struct PendingEntry {
    handler: FallbackConnHandler,
    /// Initial sequence number (ISN) of the SYN that created this entry. Retransmissions of the
    /// same SYN carry the same ISN; a replacement connection attempt on the same 4-tuple carries
    /// a different ISN and invalidates this entry.
    syn_seq: u32,
    created: Instant,
}

/// Pre-dispatched connection handlers awaiting accept on a newly started on-demand port listener.
type PendingHandlers = Arc<Mutex<HashMap<(SocketAddr, SocketAddr), PendingEntry>>>;

/// Take a still-fresh pre-dispatched handler for `(src, dst)`, discarding any entry older than
/// [`PENDING_TTL`].
fn take_pending(
    pending: &PendingHandlers,
    src: SocketAddr,
    dst: SocketAddr,
) -> Option<FallbackConnHandler> {
    pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(src, dst))
        .filter(|entry| entry.created.elapsed() < PENDING_TTL)
        .map(|entry| entry.handler)
}

/// A SYN with a different ISN on the same 4-tuple is a replacement connection attempt, not a
/// retransmission of the stashed SYN: drop the stale decision so accept re-dispatches against the
/// current handlers. A retransmission (same ISN) keeps it. This does not depend on the peer having
/// reset the earlier attempt first.
fn forget_replaced_syn(pending: &PendingHandlers, syn: &SynInfo) {
    let key = (SocketAddr::V4(syn.src), SocketAddr::V4(syn.dst));
    let mut p = pending.lock().unwrap_or_else(|e| e.into_inner());
    if p.get(&key).is_some_and(|e| e.syn_seq != syn.seq) {
        p.remove(&key);
    }
}

/// Observe inbound SYNs via a raw socket, consult registered fallback handlers before opening a
/// listener, and either RST rejected/declined SYNs immediately (matching Go
/// `wgengine/netstack/netstack.go:1765-1772`) or lazily start a per-port any-IP listener for
/// accepted flows.
///
/// Only a SYN to a port with no live listener is answered before the handshake. A listener, once
/// started, completes the handshake for every later flow to its port before [`run_port`] asks the
/// callbacks, so a flow they refuse there is closed after the handshake. smoltcp has no hook to
/// refuse a SYN that a listening socket matches.
async fn run_observer(
    channel: Channel,
    inner: Weak<Mutex<Inner>>,
) -> Result<(), netstack::netcore::Error> {
    // The raw observer both suppresses the unmatched-SYN RST and reveals each SYN's 4-tuple.
    let raw = channel.raw_open(true, IpProtocol::Tcp).await?;

    // A per-port listener task sends its port back when it exits so the observer removes it from
    // the active set (so a retransmit re-triggers it).
    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::unbounded_channel::<u16>();
    let mut ports: HashMap<u16, PortEntry> = HashMap::new();
    let pending: PendingHandlers = Arc::new(Mutex::new(HashMap::new()));
    let mut reap = tokio::time::interval(PORT_REAP_INTERVAL);
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            packet = raw.recv_bytes() => {
                let packet = packet?;
                if let Some((src, dst)) = parse_rst(&packet) {
                    // Peer reset an in-flight attempt: drop any stashed decision so a replacement
                    // connection on the same 4-tuple dispatches fresh handlers.
                    pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&(SocketAddr::V4(src), SocketAddr::V4(dst)));
                    continue;
                }
                let Some(syn) = parse_syn(&packet) else {
                    continue;
                };
                let port = syn.dst.port();
                if let Some(entry) = ports.get_mut(&port) {
                    entry.last = Instant::now();
                    forget_replaced_syn(&pending, &syn);
                    continue;
                }
                // Cold path only: skip ports an explicit listener already owns so a fallback
                // listener never competes with a real one. Read-only registry query.
                match channel.bound_tcp_ports().await {
                    Ok(bound) if bound.contains(&port) => continue,
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(%port, error = %e, "fallback-tcp: bound-ports query failed; skipping port");
                        continue;
                    }
                }
                let Some(inner) = inner.upgrade() else {
                    // Manager dropped; nothing left to serve.
                    return Ok(());
                };
                // Consult registered handlers before opening a listener or completing the TCP
                // handshake (Go wgengine/netstack/netstack.go:1765-1772 calls r.Complete(true)
                // to RST rejected/unclaimed SYNs).
                let handlers: Vec<Handler> = {
                    let g = inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.handlers.values().cloned().collect()
                };
                let src = SocketAddr::V4(syn.src);
                let dst = SocketAddr::V4(syn.dst);
                let Some(conn_handler) = dispatch(&handlers, src, dst) else {
                    let rst = reset_syn(syn.src, syn.dst, syn.ack);
                    if let Err(e) = raw.send(&rst).await {
                        tracing::debug!(%src, %dst, error = %e, "fallback-tcp: failed to send RST for rejected SYN");
                    }
                    continue;
                };
                if ports.len() >= MAX_PORTS {
                    tracing::warn!(%port, "fallback-tcp: at max active ports ({MAX_PORTS}); resetting new port");
                    let rst = reset_syn(syn.src, syn.dst, syn.ack);
                    let _ = raw.send(&rst).await;
                    continue;
                }
                let stashed = {
                    let mut p = pending.lock().unwrap_or_else(|e| e.into_inner());
                    p.retain(|_, e| e.created.elapsed() < PENDING_TTL);
                    if p.len() >= MAX_PENDING {
                        false
                    } else {
                        p.insert(
                            (src, dst),
                            PendingEntry {
                                handler: conn_handler,
                                syn_seq: syn.seq,
                                created: Instant::now(),
                            },
                        );
                        true
                    }
                };
                if !stashed {
                    tracing::warn!(%port, "fallback-tcp: at max pending flows ({MAX_PENDING}); resetting");
                    let rst = reset_syn(syn.src, syn.dst, syn.ack);
                    let _ = raw.send(&rst).await;
                    continue;
                }
                tracing::debug!(%port, "fallback-tcp: starting listener on demand");
                let channel = channel.clone();
                let exit_tx = exit_tx.clone();
                let pending = pending.clone();
                let handle = tokio::spawn(async move {
                    if let Err(e) = run_port(channel, port, inner, pending).await {
                        tracing::warn!(%port, error = %e, "fallback-tcp listener exited");
                    }
                    let _ = exit_tx.send(port);
                })
                .abort_handle();
                ports.insert(port, PortEntry { handle, last: Instant::now() });
            }
            Some(port) = exit_rx.recv() => {
                ports.remove(&port);
            }
            _ = reap.tick() => {
                let before = ports.len();
                ports.retain(|_, e| e.last.elapsed() < PORT_IDLE);
                let reaped = before - ports.len();
                if reaped > 0 {
                    tracing::debug!(reaped, "fallback-tcp: reaped idle listeners");
                }
                pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|_, e| e.created.elapsed() < PENDING_TTL);
            }
        }
    }
}

/// Accept flows on `0.0.0.0:port` of the application netstack and dispatch each to the registered
/// fallback callbacks in order; the first to intercept wins.
async fn run_port(
    channel: Channel,
    port: u16,
    inner: Arc<Mutex<Inner>>,
    pending: PendingHandlers,
) -> Result<(), netstack::netcore::Error> {
    let listen_addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
    let listener = channel.tcp_listen(listen_addr).await?;
    tracing::debug!(%port, "fallback-tcp listener accepting");

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));

    loop {
        let overlay = listener.accept().await?;
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            tracing::warn!(
                %port,
                peer = %overlay.remote_addr(),
                "fallback-tcp drop: at max in-flight flows ({MAX_INFLIGHT})"
            );
            // Dropping `overlay` closes the flow; fail-closed, never direct-dialed.
            continue;
        };

        let src = overlay.remote_addr();
        let dst = overlay.local_addr();

        // Reuse the handler already chosen when the initial SYN opened this port so callbacks are
        // not consulted twice for the same flow.
        let pre_dispatched = take_pending(&pending, src, dst);

        let chosen = match pre_dispatched {
            Some(h) => Some(h),
            None => {
                // Snapshot the callbacks under the lock, then release it before invoking them.
                let handlers: Vec<Handler> = {
                    let g = inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.handlers.values().cloned().collect()
                };
                dispatch(&handlers, src, dst)
            }
        };

        match chosen {
            Some(conn_handler) => {
                tokio::spawn(async move {
                    let _permit = permit; // released when the handler future completes
                    conn_handler(overlay).await;
                });
            }
            // No handler claimed with a connection handler: either every handler declined, or one
            // intercepted to reject (intercept=true, handler=None). Either way the flow is closed
            // by dropping `overlay`. Fail-closed.
            None => {
                drop(overlay);
            }
        }
    }
}

/// Consult `handlers` in order for the flow `(src, dst)` and return the per-connection handler of
/// the first callback that intercepts, if any.
///
/// Mirrors Go `tsnet`: the first callback returning `intercept = true` wins; a `true` with no
/// connection handler (reject) and an exhausted handler list (decline) both yield `None`, which the
/// caller treats as "close the flow".
fn dispatch(handlers: &[Handler], src: SocketAddr, dst: SocketAddr) -> Option<FallbackConnHandler> {
    for handler in handlers {
        let (conn_handler, intercept) = handler(src, dst);
        if intercept {
            return conn_handler;
        }
    }
    None
}

/// Parsed connection-initiating IPv4 TCP SYN.
struct SynInfo {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
}

/// Parse a raw IPv4 packet and return its `(src, dst)` 4-tuple iff it is a valid, unfragmented
/// TCP RST segment (`RST` set, `SYN` clear) with valid checksums and unicast endpoints.
fn parse_rst(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.version() != 4
        || ip.next_header() != IpProtocol::Tcp
        || ip.frag_offset() != 0
        || ip.more_frags()
        || !ip.verify_checksum()
    {
        return None;
    }
    let src_ip = ip.src_addr();
    let dst_ip = ip.dst_addr();
    if src_ip.is_unspecified()
        || src_ip.is_multicast()
        || src_ip.is_broadcast()
        || dst_ip.is_unspecified()
        || dst_ip.is_multicast()
        || dst_ip.is_broadcast()
    {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    if !tcp.rst() || tcp.syn() {
        return None;
    }
    TcpRepr::parse(
        &tcp,
        &src_ip.into(),
        &dst_ip.into(),
        &ChecksumCapabilities::default(),
    )
    .ok()?;
    Some((
        SocketAddrV4::new(src_ip, tcp.src_port()),
        SocketAddrV4::new(dst_ip, tcp.dst_port()),
    ))
}

/// Parse a raw IPv4 packet and return its 4-tuple, ISN, and RFC 9293 §3.10.7.1 reset ACK iff it is
/// a valid, unfragmented connection-initiating SYN (SYN set, ACK/FIN/RST clear) with valid
/// checksums and unicast endpoints.
fn parse_syn(packet: &[u8]) -> Option<SynInfo> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.version() != 4
        || ip.next_header() != IpProtocol::Tcp
        || ip.frag_offset() != 0
        || ip.more_frags()
        || !ip.verify_checksum()
    {
        return None;
    }
    let src_ip = ip.src_addr();
    let dst_ip = ip.dst_addr();
    if src_ip.is_unspecified()
        || src_ip.is_multicast()
        || src_ip.is_broadcast()
        || dst_ip.is_unspecified()
        || dst_ip.is_multicast()
        || dst_ip.is_broadcast()
    {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    if !tcp.syn() || tcp.ack() || tcp.fin() || tcp.rst() {
        return None;
    }
    TcpRepr::parse(
        &tcp,
        &src_ip.into(),
        &dst_ip.into(),
        &ChecksumCapabilities::default(),
    )
    .ok()?;
    let seq = tcp.seq_number().0 as u32;
    let ack = seq.wrapping_add(1).wrapping_add(tcp.payload().len() as u32);
    Some(SynInfo {
        src: SocketAddrV4::new(src_ip, tcp.src_port()),
        dst: SocketAddrV4::new(dst_ip, tcp.dst_port()),
        seq,
        ack,
    })
}

/// Build an IPv4 TCP `RST|ACK` segment answering an incoming SYN (RFC 9293 §3.10.7.1).
fn reset_syn(peer: SocketAddrV4, dst: SocketAddrV4, ack: u32) -> Vec<u8> {
    let tcp_repr = TcpRepr {
        src_port: dst.port(),
        dst_port: peer.port(),
        control: TcpControl::Rst,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(ack as i32)),
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let ip_repr = Ipv4Repr {
        src_addr: *dst.ip(),
        dst_addr: *peer.ip(),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
    ip_repr.emit(&mut ip_pkt, &ChecksumCapabilities::default());
    let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
    tcp_repr.emit(
        &mut tcp_pkt,
        &(*dst.ip()).into(),
        &(*peer.ip()).into(),
        &ChecksumCapabilities::default(),
    );
    buf
}

#[cfg(test)]
mod tests {
    use netstack::netcore::smoltcp::wire::Ipv4Address;

    use super::*;

    const SRC: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
    const DST: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);

    /// An IPv4 packet from `SRC` to `DST` with a valid header checksum.
    fn ipv4(proto: IpProtocol, payload: &[u8]) -> Vec<u8> {
        const IHL: usize = 20;
        let total = IHL + payload.len();
        let mut buf = vec![0u8; total];
        let mut ip = Ipv4Packet::new_unchecked(&mut buf);
        ip.set_version(4);
        ip.set_header_len(IHL as u8);
        ip.set_total_len(total as u16);
        ip.set_hop_limit(64);
        ip.set_next_header(proto);
        ip.set_src_addr(SRC);
        ip.set_dst_addr(DST);
        ip.payload_mut().copy_from_slice(payload);
        ip.fill_checksum();
        buf
    }

    /// A TCP segment from `SRC:12345` to `DST:dst_port` with a valid checksum.
    fn tcp_segment(dst_port: u16, flags: &str, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut seg = vec![0u8; 20 + payload.len()];
        let mut tcp = TcpPacket::new_unchecked(&mut seg);
        tcp.set_src_port(12345);
        tcp.set_dst_port(dst_port);
        tcp.set_seq_number(TcpSeqNumber(seq as i32));
        tcp.set_header_len(20);
        tcp.set_syn(flags.contains('S'));
        tcp.set_ack(flags.contains('A'));
        tcp.set_fin(flags.contains('F'));
        tcp.set_rst(flags.contains('R'));
        tcp.set_window_len(64240);
        tcp.payload_mut().copy_from_slice(payload);
        tcp.fill_checksum(&SRC.into(), &DST.into());
        seg
    }

    #[test]
    fn parse_syn_reads_connection_initiating_syn() {
        let pkt = ipv4(IpProtocol::Tcp, &tcp_segment(8443, "S", 1000, b""));
        let syn = parse_syn(&pkt).expect("a valid SYN");
        assert_eq!(syn.src, SocketAddrV4::new(SRC, 12345));
        assert_eq!(syn.dst, SocketAddrV4::new(DST, 8443));
        // RFC 9293 3.10.7.1: ACK = SEG.SEQ + SEG.LEN, and the SYN flag counts as one.
        assert_eq!(syn.ack, 1001);
        // SYN data (TCP Fast Open) counts too, and the sequence number wraps.
        let tfo = ipv4(IpProtocol::Tcp, &tcp_segment(8443, "S", u32::MAX, b"abc"));
        assert_eq!(parse_syn(&tfo).unwrap().ack, 3);
    }

    #[test]
    fn parse_syn_ignores_everything_but_a_valid_initiating_syn() {
        for flags in ["SA", "A", "SR", "SF", "R", ""] {
            let pkt = ipv4(IpProtocol::Tcp, &tcp_segment(8443, flags, 1, b""));
            assert!(parse_syn(&pkt).is_none(), "flags {flags:?} parsed as a SYN");
        }
        let mut bad_tcp_sum = ipv4(IpProtocol::Tcp, &tcp_segment(8443, "S", 1, b""));
        *bad_tcp_sum.last_mut().unwrap() ^= 0xff;
        assert!(parse_syn(&bad_tcp_sum).is_none());
        let mut fragment = ipv4(IpProtocol::Tcp, &tcp_segment(8443, "S", 1, b""));
        let mut ip = Ipv4Packet::new_unchecked(&mut fragment);
        ip.set_more_frags(true);
        ip.fill_checksum();
        assert!(parse_syn(&fragment).is_none());
        let udp = ipv4(IpProtocol::Udp, &[0u8; 8]);
        assert!(parse_syn(&udp).is_none());
        assert!(parse_syn(&[0u8; 4]).is_none());
    }

    /// RFC 9293 3.10.7.1, a segment without ACK in CLOSED: `<SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>`.
    #[test]
    fn reset_syn_is_an_rfc_9293_reset_for_the_syn() {
        let pkt = ipv4(IpProtocol::Tcp, &tcp_segment(8443, "S", 4242, b"hi"));
        let syn = parse_syn(&pkt).unwrap();
        let rst = reset_syn(syn.src, syn.dst, syn.ack);
        let ip = Ipv4Packet::new_checked(&rst[..]).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!((ip.src_addr(), ip.dst_addr()), (DST, SRC));
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(&DST.into(), &SRC.into()));
        assert!(tcp.rst() && tcp.ack() && !tcp.syn() && !tcp.fin());
        assert_eq!((tcp.src_port(), tcp.dst_port()), (8443, 12345));
        assert_eq!(tcp.seq_number(), TcpSeqNumber(0));
        assert_eq!(tcp.ack_number(), TcpSeqNumber(4242 + 1 + 2));
        assert!(tcp.payload().is_empty());
    }

    #[test]
    fn caps_are_bounded() {
        assert_eq!(MAX_PORTS, 1024);
        assert!(PORT_REAP_INTERVAL <= PORT_IDLE / 2);
        assert_eq!(MAX_INFLIGHT, 512);
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::new(100, 64, 0, 1).into(), port)
    }

    /// A handler that returns the given decision and records that it was consulted.
    fn handler(decision: impl Fn() -> FallbackDecision + Send + Sync + 'static) -> Handler {
        Arc::new(move |_src, _dst| decision())
    }

    #[test]
    fn dispatch_declines_when_no_handler_intercepts() {
        let handlers = vec![handler(|| (None, false)), handler(|| (None, false))];
        assert!(dispatch(&handlers, addr(1), addr(8443)).is_none());
    }

    #[test]
    fn dispatch_empty_handler_list_yields_none() {
        assert!(dispatch(&[], addr(1), addr(8443)).is_none());
    }

    #[test]
    fn dispatch_intercept_with_handler_is_returned() {
        let handlers = vec![handler(|| {
            let h: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
            (Some(h), true)
        })];
        assert!(dispatch(&handlers, addr(1), addr(8443)).is_some());
    }

    #[test]
    fn dispatch_intercept_reject_yields_none_and_stops() {
        // First handler intercepts to reject (handler=None, intercept=true). The second handler
        // would intercept-with-handler, but must NOT be consulted — first intercept wins.
        let second_consulted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = second_consulted.clone();
        let handlers = vec![
            handler(|| (None, true)),
            Arc::new(move |_s: SocketAddr, _d: SocketAddr| {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                let h: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
                (Some(h), true)
            }) as Handler,
        ];
        assert!(
            dispatch(&handlers, addr(1), addr(8443)).is_none(),
            "intercept=true with no handler must reject (None)"
        );
        assert!(
            !second_consulted.load(std::sync::atomic::Ordering::SeqCst),
            "first intercept must win; later handlers must not be consulted"
        );
    }

    #[test]
    fn dispatch_first_interceptor_wins_over_later() {
        // A declining handler is skipped; the first that intercepts (here the second) wins.
        let handlers = vec![
            handler(|| (None, false)),
            handler(|| {
                let h: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
                (Some(h), true)
            }),
        ];
        assert!(dispatch(&handlers, addr(1), addr(8443)).is_some());
    }

    /// A peer netstack wired to an application netstack. Returns both IPs and channels.
    async fn linked_app_stacks() -> (Ipv4Addr, Ipv4Addr, Channel, Channel) {
        use netstack::{
            Netstack, WakingPipe, WakingPipeDev,
            netcore::{HasChannel, NetstackControl, smoltcp},
        };

        let peer_ip = Ipv4Addr::new(100, 64, 0, 1);
        let app_ip = Ipv4Addr::new(100, 64, 0, 2);
        let (peer_pipe, mut from_peer) = WakingPipe::unbounded();
        let (app_pipe, mut to_app) = WakingPipe::unbounded();
        let stack = |pipe| {
            Netstack::new(
                WakingPipeDev {
                    pipe,
                    mtu: 1500,
                    medium: smoltcp::phy::Medium::Ip,
                },
                Default::default(),
            )
        };
        let mut peer = stack(peer_pipe);
        let mut app = stack(app_pipe);
        let peer_ch = peer.command_channel();
        let app_ch = app.command_channel();
        tokio::spawn(async move { peer.run_tokio().await });
        tokio::spawn(async move { app.run_tokio().await });
        peer_ch.set_ips([peer_ip.into()]).await.unwrap();
        app_ch.set_ips([app_ip.into()]).await.unwrap();

        tokio::spawn(async move {
            while let Some(p) = from_peer.rx.recv_async().await {
                assert!(to_app.tx.try_send(&p));
            }
        });
        tokio::spawn(async move {
            while let Some(p) = to_app.rx.recv_async().await {
                assert!(from_peer.tx.try_send(&p));
            }
        });
        (peer_ip, app_ip, peer_ch, app_ch)
    }

    #[tokio::test]
    async fn fallback_reject_resets_syn_without_completing_handshake() {
        let (peer_ip, app_ip, peer_ch, app_ch) = linked_app_stacks().await;

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cb = calls.clone();
        let mgr = FallbackTcpManager::new(app_ch);
        let _handle = mgr.register(Arc::new(move |_src, _dst| {
            calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (None, true)
        }));
        // Let the raw SYN observer register on the app netstack.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let res = tokio::time::timeout(
            Duration::from_secs(5),
            peer_ch.tcp_connect(
                SocketAddr::new(peer_ip.into(), 23456),
                SocketAddr::new(app_ip.into(), 9443),
            ),
        )
        .await
        .expect("connect must not hang");
        assert!(
            res.is_err(),
            "rejected fallback flow must RST the SYN instead of completing the handshake"
        );
        // The reset came from the callback's answer, not from a stack with no observer yet.
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fallback_decline_resets_syn_without_completing_handshake() {
        let (peer_ip, app_ip, peer_ch, app_ch) = linked_app_stacks().await;

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cb = calls.clone();
        let mgr = FallbackTcpManager::new(app_ch);
        let _handle = mgr.register(Arc::new(move |_src, _dst| {
            calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (None, false)
        }));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let res = tokio::time::timeout(
            Duration::from_secs(5),
            peer_ch.tcp_connect(
                SocketAddr::new(peer_ip.into(), 23457),
                SocketAddr::new(app_ip.into(), 9444),
            ),
        )
        .await
        .expect("connect must not hang");
        assert!(
            res.is_err(),
            "declined fallback flow must RST the SYN instead of completing the handshake"
        );
        // The reset came from the callback's answer, not from a stack with no observer yet.
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fallback_accept_invokes_handler_once_and_echoes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (peer_ip, app_ip, peer_ch, app_ch) = linked_app_stacks().await;

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = calls.clone();
        let mgr = FallbackTcpManager::new(app_ch);
        let _handle = mgr.register(Arc::new(move |_src, _dst| {
            calls_cb.fetch_add(1, Ordering::SeqCst);
            let h: FallbackConnHandler = Box::new(|mut stream| {
                Box::pin(async move {
                    let mut buf = [0u8; 32];
                    if let Ok(n) = stream.read(&mut buf).await {
                        drop(stream.write_all(&buf[..n]).await);
                    }
                })
            });
            (Some(h), true)
        }));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut client = tokio::time::timeout(
            Duration::from_secs(10),
            peer_ch.tcp_connect(
                SocketAddr::new(peer_ip.into(), 23458),
                SocketAddr::new(app_ip.into(), 9445),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("accepted fallback flow must connect");
        client.write_all(b"hi-fallback").await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hi-fallback");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "fallback callback must be invoked once per flow, not on both SYN and accept"
        );
    }

    #[tokio::test]
    async fn replacement_connection_after_half_open_reset_redispatches() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use netstack::{
            Netstack, WakingPipe, WakingPipeDev,
            netcore::{HasChannel, NetstackControl, smoltcp},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let peer_ip = Ipv4Addr::new(100, 64, 0, 1);
        let app_ip = Ipv4Addr::new(100, 64, 0, 2);
        let (peer_pipe, mut from_peer) = WakingPipe::unbounded();
        let (app_pipe, mut to_app) = WakingPipe::unbounded();
        let stack = |pipe| {
            Netstack::new(
                WakingPipeDev {
                    pipe,
                    mtu: 1500,
                    medium: smoltcp::phy::Medium::Ip,
                },
                Default::default(),
            )
        };
        let mut peer = stack(peer_pipe);
        let mut app = stack(app_pipe);
        let peer_ch = peer.command_channel();
        let app_ch = app.command_channel();
        tokio::spawn(async move { peer.run_tokio().await });
        tokio::spawn(async move { app.run_tokio().await });
        peer_ch.set_ips([peer_ip.into()]).await.unwrap();
        app_ch.set_ips([app_ip.into()]).await.unwrap();

        let inject_tx = to_app.tx.clone();
        tokio::spawn(async move {
            while let Some(p) = from_peer.rx.recv_async().await {
                assert!(to_app.tx.try_send(&p));
            }
        });
        tokio::spawn(async move {
            while let Some(p) = to_app.rx.recv_async().await {
                assert!(from_peer.tx.try_send(&p));
            }
        });

        let a_calls = Arc::new(AtomicUsize::new(0));
        let a_calls_cb = a_calls.clone();
        let b_calls = Arc::new(AtomicUsize::new(0));
        let b_calls_cb = b_calls.clone();

        let mgr = FallbackTcpManager::new(app_ch.clone());
        let handle_a = mgr.register(Arc::new(move |_src, _dst| {
            a_calls_cb.fetch_add(1, Ordering::SeqCst);
            let h: FallbackConnHandler = Box::new(|mut stream| {
                Box::pin(async move {
                    drop(stream.write_all(b"from-A").await);
                })
            });
            (Some(h), true)
        }));
        let _handle_b = mgr.register(Arc::new(move |_src, _dst| {
            b_calls_cb.fetch_add(1, Ordering::SeqCst);
            let h: FallbackConnHandler = Box::new(|mut stream| {
                Box::pin(async move {
                    drop(stream.write_all(b"from-B").await);
                })
            });
            (Some(h), true)
        }));
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Build a raw SYN for (peer_ip:40001 -> app_ip:9446) with ISN = 1000.
        let make_pkt = |src_port: u16, dst_port: u16, flags: &str, seq: u32| -> Vec<u8> {
            let mut seg = vec![0u8; 20];
            let mut tcp = TcpPacket::new_unchecked(&mut seg);
            tcp.set_src_port(src_port);
            tcp.set_dst_port(dst_port);
            tcp.set_seq_number(TcpSeqNumber(seq as i32));
            tcp.set_header_len(20);
            tcp.set_syn(flags.contains('S'));
            tcp.set_ack(flags.contains('A'));
            tcp.set_fin(flags.contains('F'));
            tcp.set_rst(flags.contains('R'));
            tcp.set_window_len(64240);
            tcp.fill_checksum(&peer_ip.into(), &app_ip.into());
            let mut pkt = vec![0u8; 40];
            let mut ip = Ipv4Packet::new_unchecked(&mut pkt);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(40);
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Tcp);
            ip.set_src_addr(peer_ip);
            ip.set_dst_addr(app_ip);
            ip.payload_mut().copy_from_slice(&seg);
            ip.fill_checksum();
            pkt
        };

        // 1. Cold SYN selects handler A and starts the listener on port 9446.
        assert!(inject_tx.try_send(&make_pkt(40001, 9446, "S", 1000)));
        // Wait for handler A to be dispatched and listener to bind.
        for _ in 0..50 {
            if a_calls.load(Ordering::SeqCst) == 1
                && app_ch.bound_tcp_ports().await.unwrap().contains(&9446)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(a_calls.load(Ordering::SeqCst), 1);

        // 2. Peer resets the half-open attempt and handler A is deregistered.
        assert!(inject_tx.try_send(&make_pkt(40001, 9446, "R", 1001)));
        drop(handle_a);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 3. Peer reconnects with the exact same (src, dst) tuple and a new ISN.
        let mut client = tokio::time::timeout(
            Duration::from_secs(5),
            peer_ch.tcp_connect(
                SocketAddr::new(peer_ip.into(), 40001),
                SocketAddr::new(app_ip.into(), 9446),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("replacement connection must succeed");
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &buf[..n],
            b"from-B",
            "replacement connection must redispatch to current handler B, not stale handler A"
        );
        assert_eq!(b_calls.load(Ordering::SeqCst), 1);
    }

    /// A SYN with a new ISN on the same 4-tuple invalidates the stashed decision on its own, with
    /// no RST before it; a retransmission of the original SYN keeps it.
    /// `replacement_connection_after_half_open_reset_redispatches` covers the RST path.
    #[tokio::test]
    async fn new_isn_without_reset_forgets_the_stashed_decision() {
        let pending: PendingHandlers = Arc::new(Mutex::new(HashMap::new()));
        let (src, dst) = (
            SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), 40003),
            SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 2), 9448),
        );
        let key = (SocketAddr::V4(src), SocketAddr::V4(dst));
        let h: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
        pending.lock().unwrap().insert(
            key,
            PendingEntry {
                handler: h,
                syn_seq: 1000,
                created: Instant::now(),
            },
        );
        let syn = |seq| SynInfo {
            src,
            dst,
            seq,
            ack: seq.wrapping_add(1),
        };

        forget_replaced_syn(&pending, &syn(1000));
        assert!(
            pending.lock().unwrap().contains_key(&key),
            "a retransmitted SYN keeps the decision"
        );

        forget_replaced_syn(&pending, &syn(2000));
        assert!(
            !pending.lock().unwrap().contains_key(&key),
            "a SYN with a new ISN drops the decision without an RST"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn expired_pending_entry_is_not_reused_at_accept() {
        let pending: PendingHandlers = Arc::new(Mutex::new(HashMap::new()));
        let key = (addr(40002), addr(9447));

        // Unexpired entry is reused before PENDING_TTL.
        let h: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
        pending.lock().unwrap().insert(
            key,
            PendingEntry {
                handler: h,
                syn_seq: 1000,
                created: Instant::now(),
            },
        );
        tokio::time::advance(PENDING_TTL - Duration::from_secs(1)).await;
        assert!(
            take_pending(&pending, key.0, key.1).is_some(),
            "unexpired pending entry must be reused"
        );

        // Expired entry is discarded at accept even before the 60s reaper runs.
        let h2: FallbackConnHandler = Box::new(|_stream| Box::pin(async {}));
        pending.lock().unwrap().insert(
            key,
            PendingEntry {
                handler: h2,
                syn_seq: 2000,
                created: Instant::now(),
            },
        );
        tokio::time::advance(PENDING_TTL + Duration::from_secs(1)).await;
        assert!(
            take_pending(&pending, key.0, key.1).is_none(),
            "expired pending entry must not be reused at accept"
        );
    }
}

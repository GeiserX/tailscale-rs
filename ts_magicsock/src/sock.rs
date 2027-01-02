//! The UDP socket engine: one socket carrying disco + WireGuard, demuxed by magic prefix.

use core::{
    hash::Hash,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use rand::Rng;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
};
use ts_capabilityversion::CapabilityVersion;
use ts_keys::{DiscoPrivateKey, DiscoPublicKey, NodePublicKey};
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, BatchSendIter, Path, UnderlayTransport};

use crate::{
    connected::ConnectedSockets,
    disco::{self, GeneveKind, Inbound, RelayHandshakeCommon},
    endpoint::{SelfEndpoint, SelfEndpointType},
    error::Error,
    path::PeerPaths,
    reflexive::{ReflexiveSet, ReflexiveSource},
    relay::{HandshakeState, PathKey, RelayPaths, RelayServerEndpoint},
    relay_manager::{PeerPathState, RelayManager, RelayServer},
    relay_server::unmap_socket_addr,
};

/// Maximum UDP datagram we will read while peer path MTU discovery is off. Tailscale uses 1280-byte
/// WireGuard MTU; round up for disco and headers.
const RECV_BUF: usize = crate::receive_batch::BUFFER_LEN;

/// A WireGuard datagram received from a peer over a confirmed direct path, tagged with the
/// disco key of the peer it came from (resolved to a [`NodePublicKey`] by the caller).
#[derive(Debug)]
pub struct ReceivedData {
    /// The disco key of the sender (the magicsock identity; the route layer maps this to a
    /// node/peer id).
    pub from_disco: DiscoPublicKey,
    /// The source address the datagram arrived from. For a peer relay it is the relay's address.
    pub from_addr: SocketAddr,
    /// The virtual network identifier, if the datagram came through a peer relay.
    pub relay_vni: Option<u32>,
    /// The WireGuard datagram payload.
    pub data: PacketMut,
}

impl ReceivedData {
    /// The way the datagram came. The peer was looked up by it, and nothing authenticated it yet.
    pub fn path(&self) -> Path {
        match self.relay_vni {
            None => Path::Direct(self.from_addr),
            Some(vni) => Path::PeerRelay {
                relay: self.from_addr,
                vni,
            },
        }
    }
}

struct ReceiveState {
    connected: mpsc::Receiver<crate::connected::Received>,
    // fill_receive adds a batch only when pending is empty. Its tail
    // keeps the same generation even if the receive future is cancelled.
    pending_generation: u64,
    pending: VecDeque<crate::receive_batch::Datagram>,
    ready: VecDeque<ReceivedData>,
    pending_error: Option<Error>,
    receiver: Option<crate::receive_batch::Receiver>,
    ordinary_buffer: Vec<u8>,
}

async fn demux_receive_batch<
    F: core::future::Future<Output = Result<Option<ReceivedData>, Error>> + Send,
>(
    state: &mut ReceiveState,
    mut demux: impl FnMut(crate::receive_batch::Datagram) -> F + Send,
) -> Result<Vec<ReceivedData>, Error> {
    for _ in 0..crate::receive_batch::MAX_BATCH {
        let Some(datagram) = state.pending.pop_front() else {
            break;
        };
        match demux(datagram).await {
            Ok(Some(data)) => state.ready.push_back(data),
            Ok(None) => {}
            Err(error) if !state.ready.is_empty() => {
                // Deliver data preceding a failing control frame before reporting its error.
                state.pending_error = Some(error);
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(state.ready.drain(..).collect())
}

/// Shared, per-peer path state keyed by the peer's disco key.
type Paths = Arc<Mutex<HashMap<DiscoPublicKey, PeerPaths>>>;

/// Cap on the number of outstanding (unanswered) STUN Binding Requests we track at once.
///
/// Each in-flight request holds a transaction id we will accept a response for; bounding the set
/// stops an attacker who can make us probe (or a misbehaving prober loop) from growing the map
/// without limit. When the cap is reached after pruning expired entries, a new request is dropped
/// fail-safe (we keep the ones already in flight) rather than evicting a live one.
///
/// Sharing the value 16 with [`MAX_REFLEXIVE_ADDRS`](crate::reflexive::MAX_REFLEXIVE_ADDRS) is a coincidence, not a relation — they bound
/// independent sets (outstanding requests vs. learned reflexive addresses); do not unify them.
const MAX_STUN_IN_FLIGHT: usize = 16;

/// Re-ping a confirmed peer-relay path once it is within this much of its trust expiring.
///
/// Same lead, and the same reasoning, as the direct path's `REFRESH_BEFORE_EXPIRY`: the relay path
/// is trusted for [`TRUST_DURATION`][crate::TRUST_DURATION] (6.5s) after a relayed pong, and the
/// prober runs on `ts_runtime::direct::PING_INTERVAL` (2s), so a 3.5s lead leaves room for a ping
/// *and* its pong to land before trust lapses. Without it the path would flap peer-relay↔DERP every
/// trust window.
const RELAY_REFRESH_LEAD: Duration = Duration::from_millis(3500);

/// How long an outstanding STUN transaction id stays valid. A response arriving after this is
/// treated as stale/spoofed (its txid is pruned before lookup) and learns nothing. Bounds how
/// long a transaction id is a usable injection target.
const STUN_TX_TTL: Duration = Duration::from_secs(5);

/// At most one warning per this window for disco pongs that failed to send; the rest go to debug
/// and are counted in the next warning. A peer pings an unreachable candidate every few seconds,
/// so a line per failure would flood the log. This throttle is ours, not Go's: Go logs every
/// failure (`sendDiscoMessage`, `wgengine/magicsock/magicsock.go:2076-2078`) and tailscaled's
/// `RateLimitedFn` (`cmd/tailscaled/tailscaled.go:509`) exempts every `"magicsock: disco: "`
/// line (`types/logger/logger.go:142`); tsnet applies no limiter at all. Go also skips the log
/// while `networkDown()`; the engine has no link-monitor signal, so it does not.
const PONG_SEND_FAILURE_LOG_WINDOW: Duration = Duration::from_secs(60);

/// Time-based budget for one repeated warning: the first failure warns, later ones inside
/// [`PONG_SEND_FAILURE_LOG_WINDOW`] are only counted.
#[derive(Debug, Default)]
struct WarnBudget {
    last_warned: Option<Instant>,
    suppressed: u64,
}

impl WarnBudget {
    /// Record one failure at `now`. Returns `Some(suppressed)` (failures since the last warning)
    /// when this one should be logged as a warning, `None` when it is inside the window.
    fn admit(&mut self, now: Instant, window: Duration) -> Option<u64> {
        if self
            .last_warned
            .is_some_and(|t| now.saturating_duration_since(t) < window)
        {
            self.suppressed += 1;
            return None;
        }
        self.last_warned = Some(now);
        Some(core::mem::take(&mut self.suppressed))
    }
}

/// Acquire a [`Mutex`] guard, recovering from poisoning instead of propagating the panic.
///
/// These locks guard plain maps/sets with no cross-field invariant that a mid-update panic could
/// leave half-applied, so recovering the inner data is safe. Recovering (rather than `.unwrap()`)
/// is the anti-leak-safe choice: a single panic while a guard is held must not poison the lock and
/// cascade-kill every other task that touches it (the pinger, the DERP relay demux, the route
/// query) — that would take the whole dataplane down instead of failing closed to DERP.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// Go wgengine/magicsock/endpoint_default.go:20-22 and endpoint.go:1153-1158.
// Other send errors say nothing about the usability of this particular path.
fn is_bad_endpoint_error(error: &Error) -> bool {
    matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::HostUnreachable)
}

/// A peer's packets a send found no trusted path for, handed on to go over DERP
/// ([`MagicSock::subscribe_derp_handoff`]).
pub type DerpHandoff = (DiscoPublicKey, Vec<PacketMut>);

/// An error-driven rebind request raised by [`MagicSock`] when a UDP write or read returns an OS
/// error known to be healed by rebinding the socket (Go v1.106.0 `maybeRebindOnWriteError` /
/// `maybeRebindOnReadError`, wgengine/magicsock/magicsock.go:1666-1682).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebindRequest {
    /// Monotonic sequence number so distinct requests on the same socket generation wake a `watch`
    /// receiver.
    pub seq: u64,
    /// Socket generation that experienced the error; consumers ignore requests whose generation no
    /// longer matches [`MagicSock::socket_generation`].
    pub generation: u64,
    /// Short diagnostic reason matching Go's reason strings (`"broken-pipe"`,
    /// `"operation-not-permitted"`, `"bad-socket"`).
    pub reason: &'static str,
}

/// Classify a UDP write error for error-driven rebind (Go v1.106.0 `shouldRebind`,
/// wgengine/magicsock/magicsock_notplan9.go:17-33; `neterror.IsClosedPipeError`,
/// net/neterror/neterror_unix.go:22-32).
fn should_rebind_on_write_error(err: &std::io::Error) -> Option<&'static str> {
    use std::io::ErrorKind;
    match err.raw_os_error() {
        // An OS error: match the exact codes Go matches, never a whole `ErrorKind`. On Windows
        // `PermissionDenied` is WSAEACCES (a refused broadcast or a firewall), and Go never
        // rebinds there: its `syscall.EPERM` and `ENOTCONN` are invented values no Winsock call
        // returns. Its Windows closed-pipe code is ERROR_NO_DATA (net/neterror/neterror_windows.go:22-28).
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        Some(code) if code == libc::EPIPE || code == libc::ENOTCONN => Some("broken-pipe"),
        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        Some(code) if code == libc::EPERM => Some("operation-not-permitted"),
        #[cfg(target_os = "windows")]
        Some(232) => Some("broken-pipe"),
        Some(_) => None,
        // A library error with no OS code: Go's `fs.ErrClosed` / `io.ErrClosedPipe` arm, plus the
        // kinds the offline tests inject.
        None => match err.kind() {
            ErrorKind::BrokenPipe | ErrorKind::NotConnected => Some("broken-pipe"),
            ErrorKind::PermissionDenied => Some("operation-not-permitted"),
            _ => None,
        },
    }
}

/// Classify a UDP read error for error-driven rebind (Go v1.106.0 `maybeRebindOnReadError`,
/// wgengine/magicsock/magicsock.go:1676-1682; `neterror.IsBadSocketError`,
/// net/neterror/neterror_unix.go:15-19).
fn should_rebind_on_read_error(err: &std::io::Error) -> Option<&'static str> {
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    {
        if matches!(
            err.raw_os_error(),
            Some(code) if code == libc::EBADF || code == libc::ENOTSOCK
        ) {
            return Some("bad-socket");
        }
    }
    #[cfg(target_os = "windows")]
    {
        // WSAEBADF (10009) / WSAENOTSOCK (10038).
        if matches!(err.raw_os_error(), Some(10009 | 10038)) {
            return Some("bad-socket");
        }
    }
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "windows")))]
    let _ = err;
    None
}

/// A disco ping to send: to whom, where, its transaction, and the wire MTU to pad it to, if any.
type DuePing = (DiscoPublicKey, SocketAddr, disco::TxId, Option<u16>);

/// The currently bound UDP socket paired with its monotonic generation number.
#[derive(Clone)]
struct BoundSocket {
    udp: Arc<UdpSocket>,
    generation: u64,
    /// Whether this is an IPv6 socket, which also carries IPv4.
    ipv6: bool,
}

impl BoundSocket {
    /// Send one datagram to `to`. Every datagram of the underlay socket leaves here, except those
    /// of a socket [connected](crate::connected) to its peer.
    async fn send_to(&self, datagram: &[u8], to: SocketAddr) -> std::io::Result<()> {
        let to = socket_destination(self.ipv6, to);
        self.udp.send_to(datagram, to).await.map(drop)
    }
}

/// `to` in the form that a socket takes: an IPv6 socket on macOS or Windows refuses a plain IPv4
/// address with `EINVAL`, and Linux takes both forms. Go's `net` package maps it the same way for
/// an IPv6 socket (`addrPortToSockaddrInet6`, `net/ipsock_posix.go`).
pub(crate) fn socket_destination(ipv6_socket: bool, to: SocketAddr) -> SocketAddr {
    match to {
        SocketAddr::V4(v4) if ipv6_socket => {
            SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port()))
        }
        _ => to,
    }
}

/// Bind a fresh underlay UDP socket for [`MagicSock::rebind`], preferring `ports` in their order (so
/// the advertised endpoint stays stable across a link change; `0` is none) and falling back to an
/// ephemeral port if they are taken. Honors the same family rule as the original bind: IPv4-only
/// `0.0.0.0` by default (the sacred privacy-proxy invariant), or dual-stack `[::]` with an inert
/// IPv4 fallback when `want_v6`. Never widens past what the original bind would have chosen.
async fn rebind_socket(
    ports: [u16; 2],
    want_v6: bool,
    reuse_port: bool,
) -> std::io::Result<UdpSocket> {
    let mut last = std::io::ErrorKind::AddrNotAvailable.into();
    for addr in rebind_addrs(ports, want_v6) {
        match bind_underlay(addr, reuse_port).await {
            Ok(socket) => return Ok(socket),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// What [`rebind_socket`] tries, in order. IPv4 comes after IPv6 for a host with IPv6 disabled in the
/// kernel, with the same ports, as at the start.
fn rebind_addrs(ports: [u16; 2], want_v6: bool) -> impl Iterator<Item = SocketAddr> {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let v6 = want_v6.then_some(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    let families = v6.into_iter().chain([Ipv4Addr::UNSPECIFIED.into()]);
    families.flat_map(move |ip| {
        let wanted = ports.into_iter().filter(|port| *port != 0);
        wanted.chain([0]).map(move |port| (ip, port).into())
    })
}

/// Bind an underlay socket; with `reuse_port` (connected sockets enabled) it is created
/// `SO_REUSEPORT` so connected per-path sockets can share its port.
async fn bind_underlay(addr: SocketAddr, reuse_port: bool) -> std::io::Result<UdpSocket> {
    if reuse_port {
        UdpSocket::from_std(crate::connected::reuse_port_socket(addr)?.into())
    } else {
        ts_netns::bind_udp(addr)
    }
}

/// Underlay socket buffer size, both directions (Go magicsock's `socketBufferSize`).
const SOCKET_BUFFER_SIZE: usize = 7 << 20;

/// Whether [`MagicSock::rebind`] may bind another socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rebinding {
    Allowed,
    /// [`MagicSock::close`] ran.
    Closed,
}

/// How long a default-mode [`MagicSock::rebind`] waits for the old socket's last clone to be
/// released before it gives up on keeping the port (see [`MagicSock::wait_for_release`]).
const REBIND_RELEASE_WAIT: Duration = Duration::from_millis(500);

/// Raise the underlay socket's send and receive buffers to [`SOCKET_BUFFER_SIZE`], as Go's magicsock
/// does. The defaults are small (macOS: a 9216-byte UDP send buffer, about seven WireGuard packets),
/// so a burst overflows them and the excess is dropped (`ENOBUFS` on send), which TCP inside the
/// tunnel then has to recover from. Best effort: the kernel may clamp the size, and a failure only
/// costs throughput.
///
/// On Linux the portable options are capped at `net.core.{w,r}mem_max`, so like Go
/// (`net/sockopts/sockopts_linux.go`) this first tries `SO_SNDBUFFORCE` / `SO_RCVBUFFORCE`, which
/// need `CAP_NET_ADMIN`, and falls back to the portable options when that fails.
pub(crate) fn tune_socket_buffers(sock: &UdpSocket) {
    let s = socket2::SockRef::from(sock);
    #[cfg(target_os = "linux")]
    let (send_forced, recv_forced) = (
        force_buffer_size(sock, libc::SO_SNDBUFFORCE),
        force_buffer_size(sock, libc::SO_RCVBUFFORCE),
    );
    #[cfg(not(target_os = "linux"))]
    let (send_forced, recv_forced) = (false, false);
    if !send_forced && let Err(e) = s.set_send_buffer_size(SOCKET_BUFFER_SIZE) {
        tracing::debug!(error = %e, "magicsock: could not raise UDP send buffer");
    }
    if !recv_forced && let Err(e) = s.set_recv_buffer_size(SOCKET_BUFFER_SIZE) {
        tracing::debug!(error = %e, "magicsock: could not raise UDP receive buffer");
    }
}

/// Set a socket buffer with a Linux `*BUFFORCE` option; `false` if the kernel refused it.
#[cfg(target_os = "linux")]
fn force_buffer_size(sock: &UdpSocket, option: libc::c_int) -> bool {
    use std::os::fd::AsRawFd;
    let size = SOCKET_BUFFER_SIZE as libc::c_int;
    // SAFETY: `sock` is an open socket for the duration of the call; the option value points at a
    // live `c_int` and its exact size is passed.
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw const size).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    r == 0
}

/// Verifies a disco key's identity against the control netmap before we act on a disco frame.
///
/// Called with the sender's disco key and:
/// - `Some(claimed_node_key)` for a disco **Ping** — returns `true` only when the netmap currently
///   binds exactly that node key to the sender's disco key (a peer must not open a direct path
///   under a node key that isn't its own);
/// - `Some(derp_node_src)` for anything relayed over DERP — a **CallMeMaybe**/**CallMeMaybeVia**,
///   or a **Ping** that arrived on a DERP connection. The node key is the one whose DERP
///   connection delivered the frame (the call-me-maybes carry none of their own, and for a Ping
///   the authenticated relay source outranks the key the frame claims), and the same binding is
///   required: the sealing disco key must be one the netmap gives that node. An unknown/spoofed
///   disco key — or a member's key replayed down somebody else's connection — cannot make us learn
///   (and then host-probe) attacker-chosen candidate endpoints, nor draw a pong out of us;
/// - `None` for a **Pong**, which carries no node key and arrives with no DERP sender to bind to —
///   returns `true` only when the sender's disco key is a member of the current netmap, which is
///   the most that can be asked of it. It gates only the reflexive-address harvest.
///
/// A live read of the netmap-owning layer, so revocations take effect immediately. Used by
/// `MagicSock::handle_disco` / [`MagicSock::handle_relayed_disco`] to fail closed. See
/// [`MagicSock::with_binding_verifier`].
pub type BindingVerifier =
    Arc<dyn Fn(&DiscoPublicKey, Option<&NodePublicKey>) -> bool + Send + Sync>;

/// Resolves a peer's advertised capability version (Go `tailcfg.Node.Cap`) from its node key.
///
/// `MagicSock` holds no netmap, so this closure is the only route by which a peer's `Node.Cap`
/// reaches the disco layer. Returns `None` when the node key is not a peer in the current netmap.
/// A live read of the netmap-owning layer, so a peer that leaves (or whose capability version
/// changes) takes effect immediately.
///
/// Used by [`MagicSock::handle_relayed_disco`] to apply Go's `capVerIsRelayCapable` gate on an
/// inbound `CallMeMaybeVia`. Install with [`MagicSock::with_peer_cap_version`].
pub type PeerCapVersionLookup =
    Arc<dyn Fn(&NodePublicKey) -> Option<CapabilityVersion> + Send + Sync>;

/// The address upstream uses to stand for "a DERP region" wherever an `ip:port` is expected
/// (`tailcfg.DerpMagicIPAddr`); the port is the region id.
const DERP_MAGIC_IP: Ipv4Addr = Ipv4Addr::new(127, 3, 3, 40);

/// Where a disco frame relayed over DERP came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerpSource {
    /// The node key the DERP server delivered the frame from.
    pub node_key: NodePublicKey,
    /// The DERP region the frame arrived on.
    pub region_id: u32,
}

/// Async callback invoked when a peer sends an `AllocateUDPRelayEndpointRequest` over DERP
/// (`MagicSock::handle_relayed_disco`). Returns `Some(endpoint)` to send an
/// `AllocateUDPRelayEndpointResponse` back over DERP, or `None` to drop the request.
///
/// The runtime installs this callback to enforce `tailscale.com/cap/relay` and
/// `disable-relay-server`, retry starting a failed relay server bind if needed, and allocate on
/// its [`crate::UdpRelayServer`].
pub type RelayAllocHandler = Arc<
    dyn Fn(
            NodePublicKey,
            DiscoPublicKey,
            [DiscoPublicKey; 2],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Option<RelayServerEndpoint>> + Send>,
        > + Send
        + Sync,
>;

/// The outcome of [`MagicSock::handle_relayed_disco`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayedDisco {
    /// The frame was consumed and nothing is to be sent back.
    Consumed,
    /// The frame was consumed and `frame` must be sent to `to` over the DERP region it arrived on.
    Reply {
        /// The node key to send the reply to.
        to: NodePublicKey,
        /// The sealed disco frame to send.
        frame: Vec<u8>,
    },
}

/// The UDP answer to an on-demand disco ping ([`MagicSock::ping_udp_now`]): either a direct
/// endpoint or a confirmed peer relay (`ip:port` + VNI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoUdpPong {
    /// Answered on a direct UDP path.
    Direct {
        /// The peer UDP endpoint that answered.
        endpoint: SocketAddr,
        /// Measured round-trip time.
        latency: Duration,
    },
    /// Answered through a confirmed peer relay (Geneve-encapsulated).
    PeerRelay {
        /// The relay server UDP endpoint that answered.
        endpoint: SocketAddr,
        /// The relay VNI.
        vni: u32,
        /// Measured round-trip time.
        latency: Duration,
    },
}

/// One in-flight on-demand disco ping sent over DERP ([`MagicSock::start_derp_ping`]).
struct PendingDerpPing {
    token: u64,
    peer: DiscoPublicKey,
    region_id: u32,
    sent_at: Instant,
    tx: oneshot::Sender<Duration>,
}

type DerpWaiterMap = Mutex<HashMap<disco::TxId, PendingDerpPing>>;
type UdpWaiterEntry = (
    u64,
    SocketAddr,
    tokio::sync::mpsc::UnboundedSender<DiscoUdpPong>,
);
type UdpWaiterMap = Mutex<HashMap<disco::TxId, UdpWaiterEntry>>;

/// Waiter for an on-demand disco ping sent over DERP ([`MagicSock::start_derp_ping`]).
///
/// Holds a [`std::sync::Weak`] reference to the socket's waiter table so dropping [`MagicSock`]
/// immediately drops all pending senders and wakes every waiter. Dropping this handle removes
/// only its own registration token, so a later registration under the same key is never evicted.
pub struct DerpPingWaiter {
    waiters: std::sync::Weak<DerpWaiterMap>,
    count: std::sync::Weak<std::sync::atomic::AtomicUsize>,
    tx_id: disco::TxId,
    token: u64,
    rx: oneshot::Receiver<Duration>,
}

impl DerpPingWaiter {
    /// Await the matching DERP pong, bounded by `timeout`. Returns `Some(rtt)` if the pong
    /// arrived, or `None` on timeout or if the socket was dropped.
    pub async fn wait(mut self, timeout: Duration) -> Option<Duration> {
        match tokio::time::timeout(timeout, &mut self.rx).await {
            Ok(Ok(rtt)) => Some(rtt),
            _ => None,
        }
    }
}

impl Drop for DerpPingWaiter {
    fn drop(&mut self) {
        if let Some(waiters) = self.waiters.upgrade() {
            let mut map = lock(&waiters);
            let removed = matches!(map.get(&self.tx_id), Some(p) if p.token == self.token)
                && map.remove(&self.tx_id).is_some();
            drop(map);
            if removed && let Some(count) = self.count.upgrade() {
                count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// Removes all waiters of one [`MagicSock::ping_udp_now`] call when that call ends.
struct UdpPingWaiterGuard<'a> {
    waiters: &'a UdpWaiterMap,
    count: &'a std::sync::atomic::AtomicUsize,
    entries: Vec<(disco::TxId, u64)>,
}

impl Drop for UdpPingWaiterGuard<'_> {
    fn drop(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        let mut map = lock(self.waiters);
        let mut removed = 0usize;
        for (tx_id, token) in &self.entries {
            if matches!(map.get(tx_id), Some((t, _, _)) if t == token)
                && map.remove(tx_id).is_some()
            {
                removed += 1;
            }
        }
        drop(map);
        if removed > 0 {
            self.count.fetch_sub(removed, Ordering::Relaxed);
        }
    }
}

/// Removes the waiter of one [`MagicSock::ping_now`] when that call ends, however it ends.
struct PingWaiter<'a> {
    waiters: &'a Mutex<HashMap<disco::TxId, oneshot::Sender<Duration>>>,
    tx_id: disco::TxId,
}

impl Drop for PingWaiter<'_> {
    fn drop(&mut self) {
        lock(self.waiters).remove(&self.tx_id);
    }
}

/// A direct UDP transport over a single shared socket.
///
/// Construct with [`MagicSock::bind`], then:
/// - register peers with [`MagicSock::set_netmap_endpoints`] as the netmap provides them,
/// - drive discovery with [`MagicSock::send_pings`] (periodically),
/// - pump inbound traffic by calling [`MagicSock::recv_data`] in a loop (it handles disco
///   internally and only yields WireGuard data),
/// - send WireGuard data with [`MagicSock::send_wireguard`].
pub struct MagicSock {
    /// The underlay UDP socket, published through a watch channel so [`MagicSock::rebind`] can
    /// swap in a freshly-bound socket on a network/link change (Wi-Fi switch, sleep/wake) without
    /// recreating the `MagicSock` or disturbing peer/disco/path state. Readers take a cheap
    /// clone via [`MagicSock::sock`] for the duration of a single send/recv.
    ///
    /// `None` only while a rebind is between closing the old socket and binding the new one, so
    /// the old port can be bound again (`SO_REUSEPORT` aside, a port is free only once its socket
    /// is closed). Go's `RebindingUDPConn` has the same gap under its lock: `bindSocket` closes
    /// the old conn and then listens on the same port, a parked read errors out and re-reads the
    /// current conn, a write during the gap waits on the lock and goes out of the new conn
    /// (`rebinding_conn.go`). A `tokio::net::UdpSocket` cannot be closed while a clone is parked
    /// on it, so instead the channel's change wakes the parked receive, which lets its clone go,
    /// and [`sock_with_gen`](Self::sock_with_gen) waits for the new socket to be published. Datagrams that arrive in
    /// the gap are lost, as in Go.
    sock: tokio::sync::watch::Sender<Option<BoundSocket>>,
    /// Monotonic generation of the current bound socket (starts at 1; incremented on each
    /// successful [`rebind`](Self::rebind)). Used to ignore error-driven rebind requests raised by
    /// an already-replaced socket.
    sock_gen: std::sync::atomic::AtomicU64,
    /// Coalescing signal raised after a write or read fails with an error known to be healed by
    /// rebinding the socket (Go `maybeRebindOnWriteError` / `maybeRebindOnReadError`).
    rebind_wanted: tokio::sync::watch::Sender<Option<RebindRequest>>,
    /// The address `sock` is bound to, kept beside it so [`local_addr`](Self::local_addr) and
    /// [`sends_ipv6`](Self::sends_ipv6) answer without waiting out a rebind's gap (Go caches the
    /// port the same way, `RebindingUDPConn.port`). Updated by every publish of `sock`.
    bound_addr: Mutex<SocketAddr>,
    /// The ports that the next [`rebind`](Self::rebind) tries, in this order, before one that the OS
    /// picks; `0` is none. First the port that was asked for, then the one in use (Go `bindSocket`,
    /// `wgengine/magicsock/magicsock.go:3989-4003`).
    rebind_ports: Mutex<[u16; 2]>,
    /// Serialises [`rebind`](Self::rebind): two link changes close together must not interleave
    /// their close-then-bind phases on the same port.
    rebinding: tokio::sync::Mutex<Rebinding>,
    /// Connected per-path sockets sharing `sock`'s port (opt-in; see `connected.rs`). Locked
    /// disjointly from every other lock, never across an `.await`.
    connected: Mutex<ConnectedSockets>,
    /// Whether connected sockets are on: `connected`'s fixed setting, readable without its lock,
    /// so the default mode takes no extra lock per send or receive.
    connected_sockets: bool,
    /// Datagrams the connected sockets' receive pumps hand to [`MagicSock::recv_data`].
    connected_rx: tokio::sync::Mutex<ReceiveState>,
    our_disco: DiscoPrivateKey,
    /// Our node key, which every disco and relay ping carries. A runtime key rotation replaces it
    /// through [`set_node_key`](Self::set_node_key). Locked alone: it is read and released in one
    /// expression at the seal sites and never held with another lock or across an `.await`.
    our_node_key: RwLock<NodePublicKey>,
    paths: Paths,
    /// Maps an observed source address back to the disco key that owns it, so inbound
    /// WireGuard data (which has no disco header) can be attributed to a peer.
    ///
    /// Locking discipline: `paths`, `addr_to_disco`, and `reflexive` are always locked
    /// *disjointly* — every method releases one before taking another, never nesting them. Keep
    /// it that way; do not hold two at once, or the inconsistent acquisition order across methods
    /// becomes a deadlock.
    addr_to_disco: Arc<Mutex<HashMap<SocketAddr, DiscoPublicKey>>>,
    /// Where WireGuard transport data from a source no peer owns goes, if anyone listens
    /// ([`subscribe_unattributed`](Self::subscribe_unattributed)). `None`: it is dropped.
    unattributed_tx: Mutex<Option<mpsc::Sender<(SocketAddr, PacketMut)>>>,
    /// Where a send that found no trusted path hands its packets for DERP
    /// ([`subscribe_derp_handoff`](Self::subscribe_derp_handoff)). `None`: they are not handed on.
    derp_handoff_tx: Mutex<Option<mpsc::Sender<DerpHandoff>>>,
    /// Serializes every change to which peer owns an address: the candidate set in `paths`, the
    /// `addr_to_disco` attribution, and the connected socket an eviction closes. Those locks are
    /// taken one at a time, so without this two updates could interleave between them: an
    /// eviction could release an address another update had just restored to the same peer, or
    /// close a connected socket that now belongs to another peer, or attribute an address that a
    /// concurrent eviction had already removed from the candidate set.
    ///
    /// Held for the whole of [`add_peer_endpoints`](MagicSock::add_peer_endpoints),
    /// [`set_netmap_endpoints`](MagicSock::set_netmap_endpoints),
    /// [`changed_active_disco`](MagicSock::changed_active_disco) and
    /// [`retain_peers`](MagicSock::retain_peers), all synchronous, so never across an await. It is
    /// always taken first, before any of the locks above, and never while holding one.
    endpoint_owners: Mutex<()>,
    /// The source each peer was last attributed by its authenticated data
    /// ([`learn_authenticated_source`](MagicSock::learn_authenticated_source)), so a newer one
    /// can release it. Taken only under `endpoint_owners`.
    lazy_sources: Mutex<HashMap<DiscoPublicKey, SocketAddr>>,
    /// Reflexive addresses: where STUN servers and peers' pongs saw this socket's traffic come
    /// from, each with its provenance and last observation (see [`ReflexiveSet`]). Live entries are
    /// advertised to control and offered in `CallMeMaybe` so peers behind NAT can reach us.
    /// Learned only on this one socket — never a second egress.
    reflexive: Arc<Mutex<ReflexiveSet>>,
    /// The NAT port mapping for this socket's port (Go `EndpointPortmapped`), with the instant its
    /// local trust ends. Set by the runtime's port-mapper driver; dropped from
    /// [`self_endpoints`](Self::self_endpoints) once expired, and cleared by
    /// [`rebind`](Self::rebind) because the mapping targets the old socket's port.
    portmapped: Mutex<Option<(SocketAddr, Instant)>>,
    /// Outstanding STUN Binding Requests, keyed by the transaction id we sent. The value is the
    /// [`Instant`] we sent at, so stale transactions can be pruned (see [`STUN_TX_TTL`]), and the
    /// generation of the socket that sends, so a [`rebind`](Self::rebind) drops only those of
    /// other sockets.
    ///
    /// The transaction id alone is the anti-spoof match: a response is attributed solely by its
    /// 96-bit txid being present here. We deliberately do **not** store or match the server address
    /// — a STUN reply can legitimately arrive from a different source under NAT/hairpin, and the
    /// txid is the authoritative check (see [`MagicSock::handle_stun_response`]).
    ///
    /// Fail-closed is the whole point: a STUN Binding Response whose transaction id is absent from
    /// this map (never sent, or already expired/consumed) inserts **nothing** into `reflexive`.
    /// Locked disjointly from `paths`/`addr_to_disco`/`reflexive` — never nested with them.
    stun_in_flight: Arc<Mutex<HashMap<crate::stun::StunTxId, (Instant, u64)>>>,

    /// Netcheck's STUN probes from this socket ([`send_netcheck_probe`](Self::send_netcheck_probe)).
    netcheck: crate::netcheck::NetcheckProbes,
    /// Optional disco<->node-key binding verifier, wired by the netmap-owning route layer.
    ///
    /// When present, every inbound disco frame that would cause us to learn a candidate endpoint
    /// (a Ping's source, or a CallMeMaybe's advertised endpoints) is first checked against the
    /// control netmap: a Ping must present the node key control bound to its disco key, and a
    /// DERP-relayed CallMeMaybe's sealing disco key must be one the netmap gives the node whose
    /// DERP connection delivered it. Frames that fail are dropped (fail closed) — a peer not bound
    /// in our netmap must not be able to open a direct path or steer host-sourced probes at
    /// attacker-chosen addresses.
    ///
    /// When **absent** (`None`) we **fail closed**: disco frames that would learn an endpoint or
    /// pong are dropped, because answering them without the binding check is the spoofing surface
    /// this verifier exists to close. The production route layer always installs one via
    /// [`MagicSock::with_binding_verifier`]; the `None` default exists only so a misconfigured or
    /// netmap-less construction degrades safely (DERP-only) rather than insecurely. Tests that need
    /// the pre-binding ping/pong behavior install an explicit allow-all verifier.
    binding_verifier: Option<BindingVerifier>,
    /// Raised when a peer that had no trusted path gets one. See
    /// [`with_path_gained`](Self::with_path_gained).
    path_gained: Arc<tokio::sync::Notify>,
    /// Optional netmap capability-version lookup (see [`PeerCapVersionLookup`]), wired by the
    /// netmap-owning route layer.
    ///
    /// Only Go's inbound `CallMeMaybeVia` gate reads it: the sending node must be peer-relay
    /// capable (`capVerIsRelayCapable(n.Cap())`). When **absent** (`None`) we **fail closed** —
    /// every `CallMeMaybeVia` is dropped, which costs a relay path and nothing else (the peer stays
    /// on DERP or on a direct path). The production route layer always installs one via
    /// [`MagicSock::with_peer_cap_version`].
    peer_cap_version: Option<PeerCapVersionLookup>,
    /// One-shot guard so the "no binding verifier installed" warning is emitted at most once
    /// instead of on every dropped ping.
    warned_no_verifier: AtomicBool,
    /// One-shot guard so the "no peer capability lookup installed" warning is emitted at most once
    /// instead of on every dropped `CallMeMaybeVia`.
    warned_no_cap_lookup: AtomicBool,
    /// One-shot guard so the "every advertised relay address was refused" warning is emitted at
    /// most once per socket instead of once per `CallMeMaybeVia`.
    ///
    /// That refusal is the interop cost of [`relay_addr_allowed`](Self::relay_addr_allowed) — a
    /// self-hosted relay server on a private LAN address is turned away and the peer stays on DERP
    /// — and it is triggered by a *peer-supplied* message, so it is announced loudly exactly once
    /// and then left to the counters. See
    /// [`warn_relay_addrs_all_refused_once`](Self::warn_relay_addrs_all_refused_once).
    warned_relay_addrs_all_refused: AtomicBool,
    /// Log budget for disco pongs that failed to send (see
    /// [`note_pong_send_failure`](Self::note_pong_send_failure)).
    pong_send_failures: Mutex<WarnBudget>,
    /// Gate for accepting IPv6 disco candidates on the tailnet overlay (default `false`).
    ///
    /// The primary deployment is an IPv4-only privacy proxy / cloud exit node, so this defaults
    /// to `false` and the disco-candidate filters ([`is_pingable_candidate`] and
    /// [`is_learnable_candidate`](MagicSock::is_learnable_candidate)) then keep their exact
    /// historical IPv4-only behavior: every IPv6 candidate is rejected, byte-for-byte as before.
    /// When wired `true` from `ts_runtime::Env::enable_ipv6` (via
    /// [`MagicSock::with_enable_ipv6`]), the filters additionally accept IPv6 candidates that are
    /// valid global unicast addresses (rejecting loopback, link-local, multicast and unspecified;
    /// only `is_learnable_candidate` also accepts unique-local), provided the socket itself is
    /// dual-stack ([`MagicSock::sends_ipv6`]). This governs *only* which disco candidates are
    /// considered pingable — never the underlay bind or the exit egress path, both of which stay
    /// IPv4-only by their own gates.
    enable_ipv6: bool,
    /// Where [`self_endpoints`](Self::self_endpoints) reads the host's interface addresses: to
    /// expand a wildcard bind into the addresses peers can dial, and for the gated local IPv6
    /// candidates. `getifaddrs` in production; tests inject a fixed list.
    interface_addrs: crate::local_addrs::InterfaceAddrSource,
    /// Whether this node sits behind a symmetric (endpoint-dependent-mapping) NAT, per netcheck's
    /// `MappingVariesByDestIP`. When `true`, [`self_endpoints`](Self::self_endpoints) additionally
    /// advertises a hard-NAT [`SelfEndpointType::Stun4LocalPort`] guess pairing a reflexive IPv4
    /// with the local bound port. Set via [`set_symmetric_nat`](Self::set_symmetric_nat); defaults
    /// `false` (no extra candidate — byte-for-byte the prior behavior).
    symmetric_nat: AtomicBool,
    /// Whether control has switched this node's disco heartbeat off (the `silent-disco` node
    /// attribute on the **self** node, Go magicsock's `Conn.silentDiscoOn`).
    ///
    /// This is the socket-wide copy: [`set_silent_disco`](Self::set_silent_disco) pushes it onto
    /// every [`PeerPaths`] entry (Go `Conn.SetSilentDisco` → `forEachEndpoint(setHeartbeatDisabled)`),
    /// and it is stamped onto entries created later so a peer that joins the netmap afterwards is
    /// silent too. It is read directly on the data receive path, where it gates the compensating
    /// trust extension: with the flag clear — the default, and the overwhelmingly common case — that
    /// path does not take the `paths` lock at all and is byte-for-byte what it was.
    silent_disco: AtomicBool,
    /// Control asked this node to probe UDP path lifetime: the socket-wide copy, handled like
    /// `silent_disco` ([`set_probe_udp_lifetime`](Self::set_probe_udp_lifetime)).
    probe_udp_lifetime: AtomicBool,
    /// Whether peer path MTU discovery is on ([`set_peer_mtu`](Self::set_peer_mtu)).
    peer_mtu: AtomicBool,
    /// `TS_DEBUG_ENABLE_PMTUD`, read once at bind. It overrides control.
    peer_mtu_env: Option<bool>,
    /// Whether control has told this node that its network tolerates nothing but TCP on port 443
    /// (the `only-tcp-443` node attribute on the **self** node, Go magicsock's `Conn.onlyTCP443`).
    ///
    /// While set, **no datagram leaves this socket**: the send chokepoint
    /// [`send_udp`](Self::send_udp) refuses silently and [`send_stun_request`](Self::send_stun_request)
    /// refuses with [`Error::OnlyTcp443`]. Everything the tailnet still needs then rides DERP, which
    /// is TCP/443 and untouched by this flag — upstream's own summary of the attribute is that it
    /// "thus implies all traffic is over DERP".
    ///
    /// Written by [`set_only_tcp_443`](Self::set_only_tcp_443) off every netmap, so control
    /// withdrawing the attribute restores UDP with no restart (Go's `Conn.SetOnlyTCP443` is live
    /// too). `Relaxed` throughout: it is a single independent bool that orders nothing else, read
    /// on the send path and written on netmap application.
    only_tcp_443: AtomicBool,
    /// Waiters for an **on-demand** disco ping ([`ping_now`](Self::ping_now)): a `tx_id -> oneshot`
    /// registry the inbound-pong handler notifies with the measured RTT. Each on-demand ping uses a
    /// FRESH random `tx_id` distinct from any the periodic prober ([`send_pings`](Self::send_pings))
    /// generates, so the prober can never consume an on-demand pong (and vice-versa). Notified only
    /// inside the `solicited` branch (a genuine `(tx_id, from)` match), and pruned on timeout by the
    /// waiter dropping its end — a stale entry is harmlessly overwritten/ignored. Locked disjointly
    /// from `paths`/`addr_to_disco`/`reflexive`/`stun_in_flight` — never nested with them.
    ping_waiters: Arc<Mutex<HashMap<disco::TxId, oneshot::Sender<Duration>>>>,
    /// Multi-path UDP waiters for [`ping_udp_now`](Self::ping_udp_now) (direct candidates +
    /// trusted peer relay). Guarded by `udp_ping_waiter_count` so normal pongs take no lock.
    udp_ping_waiters: Arc<UdpWaiterMap>,
    udp_ping_waiter_count: Arc<std::sync::atomic::AtomicUsize>,
    /// Waiters for on-demand disco pings relayed over DERP ([`start_derp_ping`](Self::start_derp_ping)),
    /// woken by [`handle_relayed_disco`](Self::handle_relayed_disco) when the matching pong returns
    /// on the same DERP region. Guarded by `derp_ping_waiter_count` so unsolicited pongs take no
    /// lock. Locked disjointly from `paths`/`ping_waiters`.
    derp_ping_waiters: Arc<DerpWaiterMap>,
    derp_ping_waiter_count: Arc<std::sync::atomic::AtomicUsize>,
    next_waiter_token: std::sync::atomic::AtomicU64,
    /// Per-peer **peer-relay** paths: a relay `addr:port` + VNI that a `CallMeMaybeVia` advertised
    /// and the bind handshake confirmed. See [`crate::relay`].
    ///
    /// Deliberately separate from `paths`: a relay address belongs to the *relay server*, not to
    /// the peer, and every frame on it is Geneve-encapsulated. Folding it into `PeerPaths` would
    /// make it a naked disco-ping target and a naked WireGuard destination — wrong on the wire and
    /// a candidate-set poisoning vector besides. Locked disjointly from
    /// `paths`/`addr_to_disco`/`reflexive`/`stun_in_flight`/`ping_waiters` — never nested with
    /// them.
    relay_paths: Arc<Mutex<RelayPaths>>,
    /// Monotonic source for the bind handshake's `generation` field. Upstream requires a new,
    /// non-zero value per handshake; [`next_handshake_generation`](Self::next_handshake_generation)
    /// skips zero on wrap.
    handshake_generation: std::sync::atomic::AtomicU32,
    /// The peer-relay allocation client: which relay servers we may ask for endpoints, and the
    /// requests in flight. See [`crate::relay_manager`].
    relay_manager: Mutex<RelayManager>,
    /// Sealed `CallMeMaybeVia` frames for peers, waiting for the runtime to send them over DERP;
    /// see [`take_relay_outbox`](Self::take_relay_outbox).
    relay_outbox: Mutex<Vec<(NodePublicKey, Vec<u8>)>>,
    /// Wakes the runtime when [`relay_outbox`](Self::relay_outbox) gains a frame.
    relay_outbox_ready: tokio::sync::Notify,
    /// Whether this node acts as a peer-relay client at all (Go `Conn.relayClientEnabled`). Off,
    /// it neither allocates nor accepts a peer's `CallMeMaybeVia`. See
    /// [`set_relay_client_enabled`](Self::set_relay_client_enabled).
    relay_client_enabled: AtomicBool,
    /// Optional handler for inbound `AllocateUDPRelayEndpointRequest` frames arriving over DERP.
    relay_alloc_handler: Mutex<Option<RelayAllocHandler>>,
    /// Test-only: accept a **loopback** relay `addr:port`, which
    /// [`is_pingable_candidate`](Self::is_pingable_candidate) would reject.
    ///
    /// Same seam, and the same reasoning, as [`add_peer_endpoints_unfiltered`](Self::add_peer_endpoints_unfiltered):
    /// the end-to-end peer-relay test uses a loopback address for its stand-in relay server, which
    /// the production filter correctly refuses. Loopback only: every other class stays refused, so a
    /// test running under the waiver still gets the production verdict on a private, link-local or
    /// unspecified address. The stand-in must be loopback rather than a documentation address
    /// because a socket bound to `127.0.0.1` cannot send off-host on Linux (`EINVAL`), which ends a
    /// handshake at its first send. Never compiled into a release build.
    #[cfg(test)]
    allow_loopback_relay: AtomicBool,
    /// Test-only: a copy of every datagram the peer-relay leg puts on the wire, as
    /// `(destination, bytes)`.
    ///
    /// The end-to-end peer-relay test asserts on the *exact bytes* this node emits — the Geneve
    /// header's control bit and VNI, which disco message is inside, and which key it is sealed to
    /// — none of which is observable from the outside without a second host receiving them.
    /// Tapping the one send point is how that test reads them. Never compiled into a release
    /// build, and it only ever copies; the real send still happens.
    #[cfg(test)]
    relay_send_tap: Mutex<Option<RelaySendTap>>,
    /// Test-only: destinations [`send_udp`](Self::send_udp) fails with `EHOSTUNREACH` instead of
    /// sending to, standing in for a host the kernel refuses to reach. Never compiled into a
    /// release build.
    #[cfg(test)]
    unreachable: Mutex<std::collections::HashSet<SocketAddr>>,
    /// Test-only: the largest IPv4 packet [`send_udp`](Self::send_udp) sends. It fails with
    /// `EMSGSIZE` for a larger one, as a socket that may not fragment does.
    #[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
    link_mtu: Mutex<Option<usize>>,
    /// Test-only: injected write error returned by [`send_udp`](Self::send_udp) before touching
    /// the OS socket, so offline tests can exercise error-driven rebind classification and
    /// throttling deterministically.
    #[cfg(any(test, feature = "test-util"))]
    injected_write_error: Mutex<Option<std::io::ErrorKind>>,
    /// Test-only: make a [`rebind`](Self::rebind) in the default mode find nothing to bind.
    #[cfg(test)]
    bind_fails: AtomicBool,
}

/// Test-only: the sending half of [`MagicSock::relay_send_tap`], as `(destination, bytes)`.
#[cfg(test)]
type RelaySendTap = mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>;

/// Test-only: the receiving half handed to a test by [`MagicSock::tap_relay_sends`].
#[cfg(test)]
type RelaySendTapRx = mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>;

/// Process-wide reference count for [`LoopbackRelayGuard`]. Only compiled under the dev-only
/// `test-util` feature (enforced by `checks::dev_only_features`).
#[cfg(feature = "test-util")]
static ALLOW_LOOPBACK_RELAY_FOR_TEST: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// RAII guard that waives the loopback (`127.0.0.0/8`, `::1`) rejection in
/// `MagicSock::relay_addr_allowed` for offline downstream integration tests.
///
/// Only compiled under the dev-only `test-util` feature; never present in shipped builds.
/// Every other address class (private RFC 1918, link-local, multicast, broadcast) keeps the
/// exact production refusal.
#[cfg(feature = "test-util")]
#[derive(Debug)]
pub struct LoopbackRelayGuard(());

#[cfg(feature = "test-util")]
impl LoopbackRelayGuard {
    /// Enable loopback relay candidates until the returned guard is dropped.
    pub fn enable() -> Self {
        ALLOW_LOOPBACK_RELAY_FOR_TEST.fetch_add(1, Ordering::Relaxed);
        Self(())
    }
}

#[cfg(feature = "test-util")]
impl Drop for LoopbackRelayGuard {
    fn drop(&mut self) {
        ALLOW_LOOPBACK_RELAY_FOR_TEST.fetch_sub(1, Ordering::Relaxed);
    }
}

impl MagicSock {
    /// Bind the underlay UDP socket.
    ///
    /// Per the anti-leak rules this socket is the only egress path; bind it to the address
    /// the deployment wants traffic to originate from. IPv4 only in our deployment (IPv6 is
    /// disabled), but any bindable [`SocketAddr`] is accepted.
    pub async fn bind(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        our_node_key: NodePublicKey,
    ) -> Result<Self, Error> {
        Self::bind_with(
            bind_addr,
            our_disco,
            our_node_key,
            crate::connected::Settings::from_env(),
        )
        .await
    }

    /// [`bind`](Self::bind) with explicit connected-socket settings instead of the environment.
    pub(crate) async fn bind_with(
        bind_addr: SocketAddr,
        our_disco: DiscoPrivateKey,
        our_node_key: NodePublicKey,
        settings: crate::connected::Settings,
    ) -> Result<Self, Error> {
        let sock = bind_underlay(bind_addr, settings.connected_sockets).await?;
        tune_socket_buffers(&sock);
        if settings != Default::default() {
            tracing::info!(?settings, "magicsock: connected sockets / DF enabled");
        }
        let (connected, connected_rx) = ConnectedSockets::new(settings);
        let bound_addr = sock.local_addr()?;
        Ok(Self {
            sock: tokio::sync::watch::Sender::new(Some(BoundSocket {
                udp: Arc::new(sock),
                generation: 1,
                ipv6: bound_addr.is_ipv6(),
            })),
            sock_gen: std::sync::atomic::AtomicU64::new(1),
            rebind_wanted: tokio::sync::watch::Sender::new(None),
            bound_addr: Mutex::new(bound_addr),
            rebind_ports: Mutex::new([bind_addr.port(), bound_addr.port()]),
            rebinding: tokio::sync::Mutex::new(Rebinding::Allowed),
            connected: Mutex::new(connected),
            connected_sockets: settings.connected_sockets,
            connected_rx: tokio::sync::Mutex::new(ReceiveState {
                connected: connected_rx,
                pending_generation: 1,
                pending: VecDeque::new(),
                ready: VecDeque::new(),
                pending_error: None,
                ordinary_buffer: vec![0; RECV_BUF],
                receiver: crate::receive_batch::enabled()
                    .then(|| crate::receive_batch::Receiver::new(RECV_BUF)),
            }),
            our_disco,
            our_node_key: RwLock::new(our_node_key),
            paths: Default::default(),
            addr_to_disco: Default::default(),
            unattributed_tx: Mutex::new(None),
            derp_handoff_tx: Mutex::new(None),
            endpoint_owners: Mutex::new(()),
            lazy_sources: Default::default(),
            reflexive: Default::default(),
            portmapped: Mutex::new(None),
            stun_in_flight: Default::default(),
            netcheck: Default::default(),
            binding_verifier: None,
            path_gained: Arc::default(),
            peer_cap_version: None,
            warned_no_verifier: AtomicBool::new(false),
            warned_no_cap_lookup: AtomicBool::new(false),
            warned_relay_addrs_all_refused: AtomicBool::new(false),
            pong_send_failures: Mutex::default(),
            enable_ipv6: false,
            interface_addrs: Arc::new(crate::local_addrs::system_interface_addrs),
            symmetric_nat: AtomicBool::new(false),
            silent_disco: AtomicBool::new(false),
            probe_udp_lifetime: AtomicBool::new(false),
            peer_mtu: AtomicBool::new(false),
            peer_mtu_env: crate::peer_mtu::from_env(),
            only_tcp_443: AtomicBool::new(false),
            ping_waiters: Default::default(),
            udp_ping_waiters: Default::default(),
            udp_ping_waiter_count: Default::default(),
            derp_ping_waiters: Default::default(),
            derp_ping_waiter_count: Default::default(),
            next_waiter_token: std::sync::atomic::AtomicU64::new(1),
            relay_paths: Default::default(),
            handshake_generation: std::sync::atomic::AtomicU32::new(0),
            relay_manager: Default::default(),
            relay_outbox: Default::default(),
            relay_outbox_ready: tokio::sync::Notify::new(),
            relay_client_enabled: AtomicBool::new(true),
            relay_alloc_handler: Mutex::new(None),
            #[cfg(test)]
            allow_loopback_relay: AtomicBool::new(false),
            #[cfg(test)]
            relay_send_tap: Mutex::new(None),
            #[cfg(test)]
            unreachable: Mutex::default(),
            #[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
            link_mtu: Mutex::default(),
            #[cfg(any(test, feature = "test-util"))]
            injected_write_error: Mutex::new(None),
            #[cfg(test)]
            bind_fails: AtomicBool::new(false),
        })
    }

    /// The current underlay socket and its generation. Clones the `Arc` out of the watch channel, so a concurrent
    /// [`rebind`](Self::rebind) swaps the socket for *subsequent* calls while an in-progress send
    /// keeps using the socket it already cloned. A parked receive does not keep it:
    /// [`fill_receive`](Self::fill_receive) also watches the channel and lets go when it changes.
    ///
    /// Waits while a rebind is between closing the old socket and publishing the new one, so a
    /// send that lands in the gap goes out of the new socket, as a write does in Go
    /// (`writeToUDPAddrPortWithInitPconn` retries on the current conn once `bindSocket` releases
    /// the lock). After a rebind that could bind nothing at all this waits for the next rebind to
    /// publish a socket, as Go parks its receive funcs on a conn that blocks forever "for a future
    /// in which we get a link change and we can try binding again".
    async fn sock_with_gen(&self) -> BoundSocket {
        let mut rx = self.sock.subscribe();
        Self::bound_socket(&mut rx).await
    }

    /// The current underlay socket alone. Test-only: production sends need the generation too.
    #[cfg(test)]
    async fn sock(&self) -> Arc<UdpSocket> {
        self.sock_with_gen().await.udp
    }

    /// [`sock_with_gen`](Self::sock_with_gen) through a receiver the caller keeps, so the receiver has seen the
    /// socket it returns and `changed()` on it fires only for the next swap.
    async fn bound_socket(
        rx: &mut tokio::sync::watch::Receiver<Option<BoundSocket>>,
    ) -> BoundSocket {
        let bound = rx
            .wait_for(Option::is_some)
            .await
            .expect("the sender lives in MagicSock, which outlives every receiver");
        bound
            .clone()
            .expect("wait_for returns only once a socket is published")
    }

    /// Monotonic generation of the currently bound underlay socket (starts at 1 and increments on
    /// every successful [`rebind`](Self::rebind)), or 0 while no socket is bound: during a rebind,
    /// and after one that could bind nothing.
    pub fn socket_generation(&self) -> u64 {
        self.sock.borrow().as_ref().map_or(0, |s| s.generation)
    }

    /// Whether another socket has taken the place of the one with `generation`. While none is
    /// bound nothing has, so an error of the closed socket can still ask for a rebind.
    pub fn socket_replaced(&self, generation: u64) -> bool {
        let current = self.socket_generation();
        current != 0 && current != generation
    }

    /// Subscribe to coalesced error-driven rebind requests raised when a UDP write or read
    /// encounters an error known to be healed by rebinding the socket (Go v1.106.0
    /// `maybeRebindOnWriteError` / `maybeRebindOnReadError`,
    /// wgengine/magicsock/magicsock.go:1666-1682).
    pub fn subscribe_rebind_wanted(&self) -> tokio::sync::watch::Receiver<Option<RebindRequest>> {
        self.rebind_wanted.subscribe()
    }

    /// Test-only: inject a synthetic write error on the private `send_udp` so offline tests
    /// can drive error-driven rebind classification and throttling without real OS faults.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_injected_write_error_for_test(&self, err: Option<std::io::ErrorKind>) {
        *lock(&self.injected_write_error) = err;
    }

    /// Publish a rebind request for an error on socket `generation`. The generation is checked
    /// again under the channel's lock, so a notifier that passed the first check and then paused
    /// cannot overwrite a newer socket's request with its stale one.
    fn raise_rebind_wanted(&self, reason: &'static str, generation: u64) {
        if self.socket_replaced(generation) {
            return;
        }
        self.rebind_wanted.send_if_modified(|slot| {
            if self.socket_replaced(generation) || slot.is_some_and(|r| r.generation > generation) {
                return false;
            }
            let seq = slot.map_or(1, |r| r.seq.wrapping_add(1));
            *slot = Some(RebindRequest {
                seq,
                generation,
                reason,
            });
            true
        });
    }

    fn note_write_error(&self, err: &std::io::Error, generation: u64) {
        if let Some(reason) = should_rebind_on_write_error(err) {
            self.raise_rebind_wanted(reason, generation);
        }
    }

    fn note_read_error(&self, err: &std::io::Error, generation: u64) {
        if let Some(reason) = should_rebind_on_read_error(err) {
            self.raise_rebind_wanted(reason, generation);
        }
    }

    /// Write one datagram to the bound underlay socket — the chokepoint every *data-path* UDP send
    /// in this transport passes through, disco and WireGuard alike, and the one place control's
    /// `only-tcp-443` attribute has to be honoured for them.
    ///
    /// Mirrors Go magicsock's `sendUDPStd`, including the shape of its return: `Ok(true)` when the
    /// datagram was written, `Ok(false)` when it was **refused** because this node is in
    /// TCP-443-only mode. The refusal is deliberately not an error, and that is load-bearing —
    /// upstream returns `(false, nil)` precisely so the caller treats the path as *unused* rather
    /// than *broken*: no send-error counter moves, no path is marked bad, and nothing is logged at
    /// a level an operator would read as a fault. With every disco ping refused too, each peer's
    /// trust window lapses within [`TRUST_DURATION`](crate::TRUST_DURATION) and the route
    /// layer relays it over DERP, which is TCP/443 and untouched.
    ///
    /// The netcheck-shaped send ([`send_stun_request`](Self::send_stun_request)) does **not** come
    /// through here: it carries Go's *other* refusal kind, an explicit [`Error::OnlyTcp443`], for
    /// the same reason Go splits `sendUDPStd` from `sendUDPNetcheck`. Collapsing the two would
    /// either mark every peer unreachable or fabricate a netcheck result.
    async fn send_udp(&self, buf: &[u8], addr: SocketAddr) -> Result<bool, Error> {
        if self.only_tcp_443() {
            return Ok(false);
        }
        #[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
        if lock(&self.link_mtu).is_some_and(|mtu| buf.len() + 28 > mtu) {
            return Err(std::io::Error::from_raw_os_error(libc::EMSGSIZE).into());
        }
        #[cfg(any(test, feature = "test-util"))]
        if let Some(kind) = *lock(&self.injected_write_error) {
            let err = std::io::Error::from(kind);
            let generation = self.socket_generation();
            self.note_write_error(&err, generation);
            return Err(Error::Io(err));
        }
        let sock = self.sock_with_gen().await;
        #[cfg(test)]
        if lock(&self.unreachable).contains(&addr) {
            return Err(Error::Io(std::io::ErrorKind::HostUnreachable.into()));
        }
        let connected = {
            let mut c = lock(&self.connected);
            if c.enabled() {
                c.socket_for(addr)
            } else {
                None
            }
        };
        if let Some(c) = connected {
            let sent = c.send(buf).await;
            lock(&self.connected).note_send_result(addr, &c, sent.is_ok());
            match sent {
                Ok(_) => return Ok(true),
                // E.g. a pending ICMP error reported on the connected socket; this datagram
                // still goes out of the shared socket.
                Err(e) => {
                    tracing::trace!(%addr, error = %e, "connected send failed; using shared socket")
                }
            }
        }
        if let Err(e) = sock.send_to(buf, addr).await {
            let generation = sock.generation;
            // Release our Arc clone of the failed socket before signaling a rebind so
            // `rebind`'s `wait_for_release` never blocks on this send.
            drop(sock);
            self.note_write_error(&e, generation);
            return Err(e.into());
        }
        self.note_shared_sent(addr, buf.len(), &sock.udp);
        Ok(true)
    }

    /// Count `len` bytes the kernel accepted for `addr` on `sock` toward a connected socket.
    /// Skipped when a [`rebind`](Self::rebind) has published another socket since: a connected
    /// socket opened now would share the old socket's port. The check is made under the
    /// `connected` lock, which a rebind takes to clear the table after publishing, so a socket
    /// opened here is never left behind by one.
    fn note_shared_sent(&self, addr: SocketAddr, len: usize, sock: &Arc<UdpSocket>) {
        if !self.connected_sockets {
            return;
        }
        let mut c = lock(&self.connected);
        if let Some(current) = self.sock.borrow().as_ref()
            && Arc::ptr_eq(&current.udp, sock)
        {
            c.note_sent_on(addr, len, sock, current.generation);
        }
    }

    /// Whether the underlay socket can send to an IPv6 address at all: only a dual-stack `[::]`
    /// bind can (`enable_ipv6`, and the host let it). The IPv4-only default, and the inert IPv4
    /// fallback a dual-stack bind takes on a host with IPv6 off, cannot. Read from the bound
    /// address rather than from `enable_ipv6` so the fallback case answers truthfully.
    fn sends_ipv6(&self) -> bool {
        lock(&self.bound_addr).is_ipv6()
    }

    /// Whether control has put this node in TCP-443-only mode — see
    /// [`set_only_tcp_443`](Self::set_only_tcp_443).
    pub fn only_tcp_443(&self) -> bool {
        self.only_tcp_443.load(Ordering::Relaxed)
    }

    /// Tell this socket whether control has put the node in TCP-443-only mode (the `only-tcp-443`
    /// attribute on the **self** node). Go magicsock's `Conn.SetOnlyTCP443`.
    ///
    /// Live, not start-time: the netmap handler calls this on every netmap, so control granting the
    /// attribute silences UDP immediately and control withdrawing it restores UDP with no restart.
    /// Idempotent; a real change is logged once at `info` because it takes the whole node off the
    /// direct datapath and onto DERP, which an operator reading latency numbers needs to see.
    pub fn set_only_tcp_443(&self, on: bool) {
        if self.only_tcp_443.swap(on, Ordering::Relaxed) != on {
            tracing::info!(
                only_tcp_443 = on,
                "control changed TCP-443-only mode; UDP sends from the underlay socket are \
                 refused while it is on and every peer rides DERP",
            );
        }
    }

    /// Re-bind the underlay UDP socket after a network/link change (Wi-Fi switch, sleep/wake), and
    /// invalidate the now-stale local NAT mapping. The daemon calls this from its own link-change
    /// monitor (it owns OS netmon; the engine owns the socket). Mirrors Go magicsock's
    /// `Conn.Rebind()` + `resetEndpointStates`.
    ///
    /// What it does, and deliberately does NOT do:
    /// - **Re-binds the UDP socket on the same port** (the new mapping keeps our advertised port)
    ///   with an ephemeral fallback if the port can't be re-bound. In the default mode this is
    ///   two-phase, as Go's `bindSocket`: the parked receive loop is told to let go of the old
    ///   socket, the socket is dropped (closed) so its port is free, the same port is bound again,
    ///   and the new socket is published. Sends and receives that land in the gap wait for the new
    ///   socket; datagrams that arrive in the gap are lost, as in Go. With connected sockets on,
    ///   `SO_REUSEPORT` lets the same port bind beside the old socket, so there is no gap and the
    ///   old socket serves until the new one is published. IPv4-only unless `enable_ipv6` (then
    ///   dual-stack `[::]:0` with an inert IPv4 fallback) — byte-for-byte the `bind` family rule,
    ///   so the sacred IPv4-only invariant is preserved.
    /// - **Clears the reflexive (STUN-learned) set and every peer's confirmed best path** (keeping
    ///   candidate endpoints): the old reflexive addresses and direct paths were valid only for the
    ///   old NAT mapping. Peers fail closed back to DERP until a candidate re-confirms over the new
    ///   socket (the disco pinger + STUN prober loops re-derive on their next tick; the caller may
    ///   nudge them). Anti-leak holds throughout: a peer with no confirmed path relays over DERP,
    ///   never a host dial, so the re-derivation window cannot leak.
    /// - Does **NOT** touch peers, disco keys, the netmap, or DERP — only the socket + the
    ///   mapping-derived state. WireGuard sessions survive (they ride whatever underlay carries them).
    ///
    /// On a bind error with connected sockets on, the existing socket is kept (we do not tear down
    /// connectivity to chase a rebind that failed). In the default mode the old socket is already
    /// closed by then, and `rebind_socket` has tried the same port and an ephemeral one; if both
    /// failed nothing is bound, sends and receives wait, and the next link change tries again, as
    /// in Go. Either way the error is returned so the caller can log/retry.
    pub async fn rebind(&self) -> Result<(), Error> {
        self.rebind_on(None).await
    }

    /// [`rebind`](Self::rebind) on `port`, not on the current one; `0` is a port that the OS picks
    /// (Go `SetPreferredPort`, `wgengine/magicsock/magicsock.go:2862-2873`). A later `rebind` tries
    /// `port` first, also when it could not be bound now. For `0` it keeps the port that the OS
    /// picked.
    pub async fn rebind_to_port(&self, port: u16) -> Result<(), Error> {
        self.rebind_on(Some(port)).await
    }

    async fn rebind_on(&self, port: Option<u16>) -> Result<(), Error> {
        let one_at_a_time = self.rebinding.lock().await;
        if *one_at_a_time == Rebinding::Closed {
            return Err(std::io::Error::from(std::io::ErrorKind::NotConnected).into());
        }
        // Re-bind the same local port, unless another is asked for, so our advertised endpoint stays
        // stable; fall back to an ephemeral port if it can't be. Honor the IPv4-only-by-default
        // invariant via the same family choice `bind` uses. A port that is asked for is remembered
        // before the bind, and the one in use forgotten, so that a failure does not bring it back.
        let ports = {
            let mut ports = lock(&self.rebind_ports);
            if let Some(port) = port {
                *ports = [port, 0];
            }
            *ports
        };
        let want_v6 = self.enable_ipv6;
        let reuse_port = lock(&self.connected).enabled();
        let new_sock = if reuse_port {
            // `SO_REUSEPORT`: the same port binds beside the old socket, so the swap needs no gap
            // and the old socket keeps serving until the new one is published.
            match rebind_socket(ports, want_v6, true).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "rebind: re-bind failed, keeping existing socket");
                    return Err(e.into());
                }
            }
        } else {
            // Two-phase, as Go's `bindSocket`: close the old socket, then listen on the same port.
            // Taking it out of the channel wakes the receive parked on it (`fill_receive`), which
            // lets its clone go; a send in flight finishes on its clone. The socket closes, and
            // its port is free, when the last clone is dropped, so wait for that before binding.
            if let Some(old) = self.sock.send_replace(None) {
                // No reply can come to the closed socket, also if nothing can be bound below.
                lock(&self.stun_in_flight).clear();
                self.netcheck.keep_generation(0);
                self.wait_for_release(old.udp).await;
            }
            #[cfg(test)]
            if self.bind_fails.load(Ordering::Relaxed) {
                return Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable).into());
            }
            match rebind_socket(ports, want_v6, false).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "rebind: re-bind failed; nothing is bound until the next rebind succeeds"
                    );
                    return Err(e.into());
                }
            }
        };

        tune_socket_buffers(&new_sock);

        // Publish the new socket: every later `sock()` call, and a receive waiting out the gap,
        // picks it up. With connected sockets on, this is also what wakes the receive parked on
        // the old socket, which closes once its last clone is released.
        if let Ok(addr) = new_sock.local_addr() {
            *lock(&self.bound_addr) = addr;
            lock(&self.rebind_ports)[1] = addr.port();
        }
        let ipv6 = self.sends_ipv6();
        let next_gen = self.sock_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.sock.send_replace(Some(BoundSocket {
            udp: Arc::new(new_sock),
            generation: next_gen,
            ipv6,
        }));
        // Connected sockets were bound to the old socket's address; start over.
        lock(&self.connected).clear();
        // The new socket starts without the don't-fragment bit (Go `Rebind` calls `UpdatePMTUD`,
        // `wgengine/magicsock/magicsock.go:4066`). After publishing it, so that a concurrent
        // `set_peer_mtu` and this cannot both miss it.
        if self.peer_mtu_enabled() {
            self.apply_peer_mtu();
        }

        // The local NAT mapping changed: drop stale reflexive addresses and every confirmed best
        // path (keep candidates — see `PeerPaths::invalidate_best`). Locked disjointly, never nested.
        lock(&self.reflexive).clear();
        // The port mapping targeted the old socket's port. The port mapper re-installs it when the
        // network and port are unchanged.
        *lock(&self.portmapped) = None;
        self.reset_endpoint_states();
        // Replies to STUN transactions of the old socket can't arrive on the new one, so drop them
        // rather than leave them pinned until TTL. The new socket may already have sent some.
        lock(&self.stun_in_flight).retain(|_, (_, generation)| *generation == next_gen);
        self.netcheck.keep_generation(next_gen);

        tracing::info!("magicsock rebound underlay socket (link change)");
        Ok(())
    }

    /// Close the underlay socket for good, with every connected per-path socket. The port is free
    /// when this returns: it waits for a send in progress to let go of its clone. Receives stay
    /// parked, sends wait, and a later [`rebind`](Self::rebind) fails.
    pub async fn close(&self) {
        // Held until the port is free, so that a second caller waits for that too.
        let mut rebinding = self.rebinding.lock().await;
        *rebinding = Rebinding::Closed;
        let shared = self.sock.send_replace(None);
        // After the shared socket is out of the channel, so that no send opens another one.
        let mut open = lock(&self.connected).clear();
        open.extend(shared.map(|shared| shared.udp.clone()));
        // The last owner closes a socket, and that must be this function: a count of zero is seen
        // before another owner has finished the close.
        while open.iter().any(|sock| Arc::strong_count(sock) > 1) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Drop every confirmed path, direct and relayed, and keep the candidates (Go
    /// `resetEndpointStates`).
    fn reset_endpoint_states(&self) {
        for peer in lock(&self.paths).values_mut() {
            peer.invalidate_best();
        }
        // The peer-relay leg too: the relay server bound the old socket's source. Go's
        // `resetEndpointStates` clears `bestAddr` whether it is direct or a relay address
        // (`magicsock.go:4090`, `endpoint.go:1878-1882`, `:1903-1907`), so a relay-only peer goes
        // back to DERP until a relayed pong comes back over the new socket. A pong to a relayed
        // ping sent before the rebind still counts, as Go keeps `sentPing` (`endpoint.go:1903-1912`).
        lock(&self.relay_paths).invalidate_trust();
    }

    /// Wait until `old`, just taken out of the channel by [`rebind`](Self::rebind), is the last
    /// clone of the old socket, then drop it so the socket closes and its port is free. The parked
    /// receive lets go on its next poll and a send in flight on its own clone finishes at once, so
    /// this normally returns within a scheduler tick. If a clone is still held after
    /// [`REBIND_RELEASE_WAIT`] the port is not free; the same-port bind then fails and
    /// `rebind_socket` falls back to an ephemeral port, as every rebind did before the two phases.
    async fn wait_for_release(&self, old: Arc<UdpSocket>) {
        let deadline = Instant::now() + REBIND_RELEASE_WAIT;
        while Arc::strong_count(&old) > 1 {
            if Instant::now() >= deadline {
                tracing::warn!(
                    "rebind: the old socket is still in use after {REBIND_RELEASE_WAIT:?}; its \
                     port cannot be kept"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(old);
    }

    /// Enable accepting IPv6 disco candidates on the tailnet overlay (default `false`).
    ///
    /// Wired from `ts_runtime::Env::enable_ipv6`. With the default `false` the disco-candidate
    /// filter keeps its exact historical IPv4-only behavior; with `true` it additionally accepts
    /// IPv6 candidates that are valid global unicast addresses (see `is_pingable_candidate`).
    /// Builder-style so the `bind` call site stays a single expression. Governs *only* the disco
    /// candidate filter — never the underlay bind or the exit egress path.
    pub fn with_enable_ipv6(mut self, enable_ipv6: bool) -> Self {
        self.enable_ipv6 = enable_ipv6;
        self
    }

    /// Test-only: read interface addresses from `source` instead of `getifaddrs`, so wildcard
    /// expansion is deterministic.
    #[cfg(test)]
    pub(crate) fn with_interface_addrs(
        mut self,
        source: impl Fn() -> std::io::Result<Vec<crate::local_addrs::InterfaceAddr>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.interface_addrs = Arc::new(source);
        self
    }

    /// Whether a peer-relay address is safe to send a host-sourced disco frame to. Also the filter
    /// for the IPv6 interface addresses [`self_endpoints`](Self::self_endpoints) advertises.
    ///
    /// Disco datagrams are emitted from the node's single real host socket, so a relay address
    /// named by a peer (in a `CallMeMaybeVia`, or as the source of a relay message we reply to) is
    /// an attacker-controllable target: an authenticated-but-malicious tailnet peer could otherwise
    /// make this node spray host-sourced UDP probes at arbitrary hosts (an SSRF-style internal
    /// scan, or a reachability oracle via pong timing). This filter is the choke point that drops
    /// addresses that must never be probed, fail-closed (drop on any doubt).
    ///
    /// A peer's own *direct* candidates (an authenticated disco ping's source, or a `CallMeMaybe`
    /// endpoint) use the looser [`is_learnable_candidate`](Self::is_learnable_candidate) instead,
    /// which admits private addresses as Go does, so LAN and hairpin paths can form.
    ///
    /// Rejected (IPv4):
    /// - unspecified (`0.0.0.0`);
    /// - loopback (`127.0.0.0/8`) — would let a peer probe this host's own services;
    /// - link-local (`169.254.0.0/16`);
    /// - multicast and broadcast (`255.255.255.255`);
    /// - RFC1918 private ranges (`10/8`, `172.16/12`, `192.168/16`). On a cloud VPS exit node the
    ///   private network is the provider's, so a relay address there is refused (see
    ///   [`relay_addr_allowed`](Self::relay_addr_allowed)).
    ///
    /// Accepted (IPv4): any other (public, routable) IPv4 address.
    ///
    /// IPv6 is gated by [`MagicSock::with_enable_ipv6`] (default `false`) **and** by the socket's
    /// family ([`sends_ipv6`](Self::sends_ipv6)), the same source of truth
    /// [`set_netmap_endpoints`](Self::set_netmap_endpoints) uses for netmap endpoints:
    /// - when the gate is `false` — every IPv6 candidate is rejected, byte-for-byte the historical
    ///   IPv4-only behavior. The primary deployment is an IPv4-only privacy proxy / exit node, so
    ///   an IPv6 candidate can only be noise or an attempt to reach a forbidden surface.
    /// - when the gate is `true` but the socket is IPv4-only (a dual-stack bind that fell back to
    ///   IPv4 on a host with IPv6 off at the kernel) — every IPv6 candidate is rejected too: the
    ///   socket cannot send to it, so accepting it only made every discovery sweep try and fail.
    /// - when the gate is `true` and the socket is dual-stack — an IPv6 candidate is accepted
    ///   **only** if it is a valid global unicast
    ///   address. Rejected: unspecified (`::`), loopback (`::1`), unique-local (`fc00::/7`,
    ///   `is_unique_local()`), link-local (`fe80::/10`, `is_unicast_link_local()`) and multicast.
    ///   These mirror the IPv4 rejections (a peer must not steer host-sourced probes at loopback,
    ///   private/ULA or link-local surfaces); only routable global unicast is probed.
    ///
    /// An IPv4-mapped IPv6 address (`::ffff:0:0/96`) has to pass both: the IPv6 gate
    /// ([`target_ip`](Self::target_ip)), and then the rules for the IPv4 address in it.
    fn is_pingable_candidate(&self, addr: &SocketAddr) -> bool {
        let Some(ip) = self.target_ip(addr) else {
            return false;
        };
        match ip {
            IpAddr::V4(ip) => {
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.is_private())
            }
            IpAddr::V6(ip) => {
                // Accept only a routable global unicast address. `is_unique_local`
                // (`fc00::/7`) and `is_unicast_link_local` (`fe80::/10`) are stable; `is_global`
                // is not, so the global-unicast predicate is composed from stable rejections.
                // Consequently this is intentionally permissive: it also admits documentation
                // (`2001:db8::/32`) and Teredo/6to4 ranges that a stable `is_global` would reject.
                // These are unlikely on a real interface and at worst yield a dead candidate that
                // falls back to DERP.
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local())
            }
        }
    }

    /// The address that a datagram to `addr` goes to, for the filters above and below: an IPv4-mapped
    /// IPv6 address is the IPv4 address in it. `None` if this socket sends nothing to `addr`.
    ///
    /// That is so for every address in IPv6 form when IPv6 is gated off (the default, an IPv4-only
    /// deployment) or when the socket is IPv4-only, whatever the gate says. It includes the mapped form
    /// of a public IPv4 address: an IPv4 socket cannot send to that form, and only a dual-stack socket
    /// sees sources in it. The IPv4 form of the same address needs no gate.
    fn target_ip(&self, addr: &SocketAddr) -> Option<IpAddr> {
        let sends = addr.is_ipv4() || (self.enable_ipv6 && self.sends_ipv6());
        sends.then(|| addr.ip().to_canonical())
    }

    /// Whether a pong-observed reflexive address may be advertised: a global address by
    /// [`is_pingable_candidate`](Self::is_pingable_candidate) (no private, loopback,
    /// link-local, multicast, broadcast or unspecified address), and not RFC 6598 shared address
    /// space (`100.64.0.0/10`), which only an observer inside the same carrier NAT can see.
    /// An IPv4-mapped IPv6 address is judged as the IPv4 address it carries.
    fn is_global_peer_observation(&self, addr: &SocketAddr) -> bool {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let shared_space = match addr.ip() {
            IpAddr::V4(v4) => v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64,
            IpAddr::V6(_) => false,
        };
        !shared_space && self.is_pingable_candidate(&addr)
    }

    /// Whether an address a peer offered as one of its own direct endpoints may be learned as a
    /// candidate path: the source of a disco ping that passed the binding check, or an endpoint
    /// in a `CallMeMaybe` that arrived over DERP from the node bound to its sealing disco key.
    ///
    /// Go learns both with no address-class filter: `handlePingLocked` hands the ping's source to
    /// `endpoint.addCandidateEndpoint`, and `endpoint.handleCallMeMaybe` drops only IPv6
    /// link-local endpoints (`wgengine/magicsock/magicsock.go`, `endpoint.go`). A router's
    /// hairpin address, a LAN address and a carrier-grade NAT address (`100.64.0.0/10`) are
    /// therefore all paths a Go client can use, and so are they here. This is what
    /// [`is_pingable_candidate`](Self::is_pingable_candidate) used to refuse: an authenticated
    /// ping from `192.168.x.y` was answered but never learned, and the peer stayed on DERP.
    ///
    /// Rejected. Only IPv6 link-local in a `CallMeMaybe` is rejected by Go too; the rest is this
    /// fork's:
    /// - unspecified, multicast and broadcast: never a real peer's source or endpoint;
    /// - loopback: a peer must not steer probes at this host's own services;
    /// - link-local (`169.254.0.0/16`, `fe80::/10`): on a cloud host this includes the metadata
    ///   service, and an IPv6 link-local endpoint needs an interface scope that a `CallMeMaybe`
    ///   cannot carry (why Go's `handleCallMeMaybe` skips it).
    ///
    /// IPv6 is gated exactly as in `is_pingable_candidate` (the `enable_ipv6` gate and a socket
    /// that can send IPv6); past the gate a unique-local address is accepted like RFC 1918. An
    /// IPv4-mapped address is judged as there, by the gate and then by the IPv4 rules here.
    ///
    /// Learning a candidate only makes it a ping target: it becomes the path data is sent on only
    /// after a pong answers one of *our* pings to it (see [`PeerPaths::note_pong`]). The number a
    /// peer can add is bounded by `MAX_INBOUND_CALLMEMAYBE_ENDPOINTS` per message and
    /// `MAX_LEARNED_CANDIDATES_PER_PEER` in total.
    fn is_learnable_candidate(&self, addr: &SocketAddr) -> bool {
        let Some(ip) = self.target_ip(addr) else {
            return false;
        };
        match ip {
            IpAddr::V4(ip) => {
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast())
            }
            IpAddr::V6(ip) => {
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local())
            }
        }
    }

    /// Replace the node key that disco and relay pings carry (Go `Conn.SetPrivateKey`). Peers check
    /// it against the disco binding control gave them, so it must follow the key control holds.
    pub fn set_node_key(&self, key: NodePublicKey) {
        *self
            .our_node_key
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = key;
    }

    /// The node key a ping seals now: one copy, read once per ping.
    pub fn node_key(&self) -> NodePublicKey {
        *self
            .our_node_key
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Install the disco<->node-key binding verifier (see [`BindingVerifier`]).
    ///
    /// Called once at startup by the netmap-owning route layer. With a verifier installed, an
    /// inbound disco ping must present the node key control bound to its disco key, and a relayed
    /// CallMeMaybe's sealing disco key must be one of the DERP sender's known disco keys, or the
    /// frame is dropped (fail closed). Without one the socket fails closed entirely (drops such
    /// frames). Builder-style so the `bind` call site stays a single expression.
    pub fn with_binding_verifier(mut self, verifier: BindingVerifier) -> Self {
        self.binding_verifier = Some(verifier);
        self
    }

    /// Raise `notify` whenever [`has_send_path`](Self::has_send_path) becomes true for a peer, so
    /// the route layer can move the peer's traffic off DERP at once.
    pub fn with_path_gained(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
        self.path_gained = notify;
        self
    }

    /// Install the netmap capability-version lookup (see [`PeerCapVersionLookup`]).
    ///
    /// Called once at startup by the netmap-owning route layer, alongside
    /// [`with_binding_verifier`](Self::with_binding_verifier). It supplies the one netmap fact the
    /// inbound `CallMeMaybeVia` gate needs — the sending peer's `Node.Cap` — so this crate can
    /// apply Go's `capVerIsRelayCapable` without holding a netmap. Without one, every inbound
    /// `CallMeMaybeVia` is dropped (fail closed).
    pub fn with_peer_cap_version(mut self, lookup: PeerCapVersionLookup) -> Self {
        self.peer_cap_version = Some(lookup);
        self
    }

    /// The local address the underlay socket is bound to. Answers during a rebind's gap too, with
    /// the address of the socket being replaced (whose port the rebind keeps).
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(*lock(&self.bound_addr))
    }

    /// Whether an underlay socket is bound right now. `false` while a rebind is between closing
    /// the old socket and binding the new one, and after a rebind that failed to bind (then
    /// [`local_addr`](Self::local_addr) still reports the old address, which nothing listens on).
    pub fn is_bound(&self) -> bool {
        self.sock.borrow().is_some()
    }

    /// Our candidate self-endpoints: the bound local address plus every reflexive address peers
    /// have observed our traffic arriving from.
    ///
    /// Returned for advertisement to control and for `CallMeMaybe`. Local candidates are the bind
    /// address, or on a wildcard bind the host's interface addresses on the bound port; reflexive
    /// addresses were observed on the single bound underlay socket — there is no second egress.
    /// Reflexive addresses accrue as pongs arrive, so before any direct path is confirmed this
    /// returns just the local candidates.
    ///
    /// A socket bound to a concrete address offers that address. A socket bound to the IPv4
    /// unspecified address (`0.0.0.0:port`, the runtime's default) offers the host's interface
    /// addresses on its port instead, selected as Go's `netmon.LocalAddresses` does (see
    /// `local_addresses`), because `0.0.0.0` names no host
    /// a peer can send to. A dual-stack `[::]:port` bind drops its unspecified address and relies on
    /// the IPv6 enumeration below. It also receives IPv4, because the bind clears `IPV6_V6ONLY`.
    ///
    /// When `enable_ipv6` is set, the host's real global-unicast IPv6 interface addresses are also
    /// enumerated and advertised as [`SelfEndpointType::Local`] candidates (each paired with the
    /// bound socket's port), filtered through `is_pingable_candidate`. With the default
    /// `enable_ipv6 == false` no IPv6 local candidate is emitted.
    ///
    /// No endpoint of any type carries an unspecified, multicast or broadcast address, or a
    /// loopback address unless the socket itself is bound to loopback
    /// (`is_advertisable`).
    pub fn self_endpoints(&self) -> Vec<SelfEndpoint> {
        self.self_endpoints_with_stun().0
    }

    /// [`self_endpoints`](Self::self_endpoints), plus the reflexive (STUN) addresses it was built
    /// from **before** de-duplication. A reflexive address equal to the port-mapped one is listed
    /// once, as [`SelfEndpointType::PortMapped`], but it is still evidence that UDP works and still
    /// counts towards "mapping varies by destination"; callers that derive those facts use the
    /// second element.
    pub fn self_endpoints_with_stun(&self) -> (Vec<SelfEndpoint>, Vec<SocketAddr>) {
        // Candidates are gathered per kind, then emitted in Go's priority order (portmapped,
        // STUN, STUN4LocalPort, local; `magicsock.determineEndpoints`) and de-duplicated by
        // address, the first (highest-priority) kind winning.
        let mut locals = Vec::new();

        let local = self.local_addr().ok();
        let wildcard = local.is_some_and(|l| l.ip().is_unspecified());

        // Read the interfaces once, and only when something below needs them. On error, offer no
        // interface-derived candidate: never the wildcard in its place. This diverges from Go,
        // which aborts the whole endpoint update and keeps its previous set
        // (magicsock.go:1412-1415, updateEndpoints 945-951); self_endpoints keeps no previous set,
        // so the reflexive endpoints are still published and only the interface-derived
        // candidates are missing until the next tick.
        let ifaces = if wildcard || self.enable_ipv6 {
            match (self.interface_addrs)() {
                Ok(ifaces) => ifaces,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "self_endpoints: interface enumeration failed; advertising no interface \
                         addresses"
                    );
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        if let Some(local) = local {
            if !wildcard {
                // Bound to one address: offer it, not the addresses of other interfaces (Go: "Do
                // not offer addresses on other local interfaces"). The gated IPv6 enumeration
                // below is separate and unchanged.
                locals.push(local);
            } else if local.is_ipv4() {
                // Go `determineEndpoints` (`magicsock.go`, "localAddr.IP.IsUnspecified()"): one
                // Local endpoint per interface address on the bound port. IPv4 only, because this
                // socket cannot send IPv6.
                for ip in crate::local_addrs::local_addresses(&ifaces) {
                    if ip.is_ipv4() {
                        locals.push(SocketAddr::new(ip, local.port()));
                    }
                }
            }
        }

        // Local IPv6 candidate enumeration (gated on `enable_ipv6`; default `false` ⇒ this whole
        // block is skipped and the candidate set is byte-for-byte the prior IPv4-only behavior).
        //
        // A dual-stack `[::]:0` underlay bind has no dialable address of its own, so without this
        // no usable local v6 candidate would ever be advertised and a direct v6 path could never
        // form. STUN is v4-only here, so v6 reflexive addresses only ever arrive via peer pongs;
        // this fills the local-candidate gap by advertising the host's real global-unicast IPv6
        // interface addresses paired with the bound socket's port.
        //
        // Each enumerated v6 address is filtered through `is_pingable_candidate` (built into a
        // `SocketAddr` on the local port), so only global unicast is advertised (rejects `::`,
        // `::1`, ULA `fc00::/7`, link-local `fe80::/10`, multicast). A peer applying
        // `is_learnable_candidate` accepts all of these.
        //
        // Fail-safe, not fail-closed: if interface enumeration errors we simply add no v6 locals
        // (a missing v6 candidate only means v6 falls back to DERP relay, which is safe) — it must
        // never block the v4 candidates already pushed above.
        if self.enable_ipv6
            && let Some(local) = local
        {
            let local_port = local.port();
            for iface in &ifaces {
                let IpAddr::V6(v6) = iface.ip else {
                    continue;
                };
                let cand = SocketAddr::new(IpAddr::V6(v6), local_port);
                if !self.is_pingable_candidate(&cand) {
                    continue;
                }
                locals.push(cand);
            }
        }

        // Collect the reflexive set into owned `Vec`s and drop the guard before the O(n²) dedup/
        // guess loop below: the critical section is the cheap copy, not the candidate assembly.
        // Every stored entry, unfiltered: expiry happens only at a STUN sweep
        // ([`expire_reflexive`](Self::expire_reflexive)), so an idle node keeps advertising its
        // last-known addresses as Go does (`wgengine/magicsock/magicsock.go:995`).
        let (all_reflexive, v4_reflexive): (Vec<SocketAddr>, Vec<SocketAddr>) = {
            // `addrs()` is sorted: a deterministic order for the STUN group, so the advertiser's
            // ordered comparison does not see a change when a re-filled set iterates differently
            // (Go compares endpoint sets order-insensitively, `endpointSetsEqual`).
            let all = lock(&self.reflexive).addrs();
            let v4: Vec<SocketAddr> = all.iter().filter(|a| a.is_ipv4()).copied().collect();
            (all, v4)
        };

        // Hard-NAT guess (Go `EndpointSTUN4LocalPort`): behind a symmetric NAT the reflexive port a
        // peer learns varies per-destination and is useless to a third peer, but the router may have
        // a static mapping to our fixed *local* port. So advertise `(reflexive_ipv4, local_port)` as
        // an extra best-effort candidate. Only when symmetric NAT is detected, only for IPv4
        // reflexive addresses, and only when it differs from an already-listed reflexive endpoint.
        let mut guesses = Vec::new();
        if self.is_symmetric_nat(&v4_reflexive)
            && let Some(local) = local
        {
            let local_port = local.port();
            for refl in &v4_reflexive {
                let guess = SocketAddr::new(refl.ip(), local_port);
                // Skip if the reflexive endpoint already uses the local port (not a symmetric remap).
                if guess.port() == refl.port() {
                    continue;
                }
                guesses.push(guess);
            }
        }

        let portmapped = self.portmapped();

        let mut eps: Vec<SelfEndpoint> = Vec::new();
        let ordered = portmapped
            .into_iter()
            .map(|a| (a, SelfEndpointType::PortMapped))
            .chain(all_reflexive.iter().map(|a| (*a, SelfEndpointType::Stun)))
            .chain(
                guesses
                    .into_iter()
                    .map(|a| (a, SelfEndpointType::Stun4LocalPort)),
            )
            .chain(locals.into_iter().map(|a| (a, SelfEndpointType::Local)));
        for (addr, ty) in ordered {
            if !eps.iter().any(|e| e.addr == addr) {
                eps.push(SelfEndpoint { addr, ty });
            }
        }

        // The one filter in front of both consumers: control's endpoint list and every
        // `CallMeMaybe` are built from this result. A reflexive or port-mapped address is
        // externally reported, so it passes through here too. (`all_reflexive` stays unfiltered: it
        // is evidence for the STUN facts, not an advertised endpoint.)
        let bound_to_loopback = local.is_some_and(|l| l.ip().is_loopback());
        eps.retain(|e| crate::local_addrs::is_advertisable(e.addr.ip(), bound_to_loopback));

        (eps, all_reflexive)
    }

    /// Install (or with `None`, clear) the port-mapped endpoint and the instant its local trust
    /// ends. The runtime's port-mapper driver calls this on every mapping change.
    pub fn set_portmapped(&self, mapping: Option<(SocketAddr, Instant)>) {
        *lock(&self.portmapped) = mapping;
    }

    /// The port-mapped endpoint, if one is installed and its trust has not ended.
    pub fn portmapped(&self) -> Option<SocketAddr> {
        let mut pm = lock(&self.portmapped);
        match *pm {
            Some((addr, expires)) if Instant::now() < expires => Some(addr),
            Some(_) => {
                *pm = None;
                None
            }
            None => None,
        }
    }

    /// A STUN sweep is starting: expire reflexive addresses no sweep has re-observed within
    /// `REFLEXIVE_LIFETIME` (see
    /// `ReflexiveSet::sweep` for why the cut is taken
    /// at the previous sweep's start).
    ///
    /// Go evaluates `endpointTracker` expiry only inside `determineEndpoints`
    /// (`wgengine/magicsock/magicsock.go:1405`), i.e. once per STUN sweep, so an idle node keeps
    /// advertising its last endpoints (`magicsock.go:995`). Called by the STUN prober before each
    /// periodic and on-demand sweep.
    pub fn expire_reflexive(&self) {
        self.expire_reflexive_at(Instant::now());
    }

    /// [`expire_reflexive`](Self::expire_reflexive) for a sweep starting at `now`.
    fn expire_reflexive_at(&self, now: Instant) {
        lock(&self.reflexive).sweep(now);
    }

    /// Test-only: learn `addr` from STUN, such that the next sweep expires it.
    #[cfg(any(test, feature = "test-util"))]
    pub fn note_expiring_reflexive_for_test(&self, addr: SocketAddr) {
        let now = Instant::now();
        self.note_reflexive_at(addr, ReflexiveSource::Stun, now);
        self.expire_reflexive_at(now + 2 * crate::reflexive::REFLEXIVE_LIFETIME);
    }

    /// Whether to treat this node as behind a symmetric (endpoint-dependent-mapping) NAT, which is
    /// the condition under which [`self_endpoints`](Self::self_endpoints) emits the hard-NAT
    /// [`SelfEndpointType::Stun4LocalPort`] guess.
    ///
    /// True when EITHER the `symmetric_nat` flag was set explicitly (e.g. from control's NetInfo
    /// via [`set_symmetric_nat`](Self::set_symmetric_nat)) OR the one bound socket has been observed
    /// at two or more DISTINCT IPv4 reflexive `addr:port`s — endpoint-dependent mapping, exactly
    /// Go's `MappingVariesByDestIP` determination from multi-STUN-server observations.
    ///
    /// Caveat: the `>= 2 distinct SocketAddr` heuristic also fires for two reflexives that differ
    /// only by IP at the same port (e.g. multi-WAN), which is not truly symmetric NAT. This is
    /// harmless — it only adds a dead `Stun4LocalPort` candidate (the guess reuses the local port,
    /// so a same-port reflexive is skipped) — and is accepted rather than refined.
    fn is_symmetric_nat(&self, v4_reflexive: &[SocketAddr]) -> bool {
        self.symmetric_nat.load(Ordering::Relaxed) || v4_reflexive.len() >= 2
    }

    /// Record whether this node is behind a symmetric (endpoint-dependent-mapping) NAT, per
    /// netcheck's `MappingVariesByDestIP`. When set, [`self_endpoints`](Self::self_endpoints) emits
    /// the hard-NAT [`SelfEndpointType::Stun4LocalPort`] candidate. Idempotent; cheap atomic store.
    pub fn set_symmetric_nat(&self, symmetric: bool) {
        self.symmetric_nat.store(symmetric, Ordering::Relaxed);
    }

    /// Record whether control has asked this node to stop heartbeating its peers — the
    /// `silent-disco` node attribute on the **self** node, read by `ts_control::Node::silent_disco`
    /// (not linkable from here: this crate sits below `ts_control` and does not depend on it) and
    /// pushed here on every netmap update.
    ///
    /// Mirrors Go magicsock `Conn.SetSilentDisco`: swap the socket-wide value, and on a real change
    /// stamp it onto every endpoint (`peerMap.forEachEndpoint(ep.setHeartbeatDisabled)`). Live, not
    /// start-time — control granting or withdrawing the attribute takes effect on the next netmap
    /// without a restart, which is the whole point of it being an attribute.
    ///
    /// What the flag does to a path is [`PeerPaths::set_heartbeat_disabled`]'s business: no
    /// best-path heartbeat ping, and inbound data on the best address extends its trust instead.
    /// Nothing is torn down here — an existing confirmed path keeps its best address, its trust and
    /// its candidates either way.
    pub fn set_silent_disco(&self, silent: bool) {
        if self.silent_disco.swap(silent, Ordering::Relaxed) == silent {
            return;
        }
        let mut paths = lock(&self.paths);
        for pp in paths.values_mut() {
            pp.set_heartbeat_disabled(silent);
        }
    }

    /// Record whether control has asked this node to probe how long idle UDP paths live, the
    /// `probe-udp-lifetime` node attribute on the **self** node (Go `Conn.SetProbeUDPLifetime`,
    /// `wgengine/magicsock/magicsock.go:2989`). Live, like
    /// [`set_silent_disco`](Self::set_silent_disco); off by default.
    ///
    /// While on, call [`send_lifetime_pings`](Self::send_lifetime_pings) with the periodic pings.
    pub fn set_probe_udp_lifetime(&self, on: bool) {
        if self.probe_udp_lifetime.swap(on, Ordering::Relaxed) == on {
            return;
        }
        for pp in lock(&self.paths).values_mut() {
            pp.set_probe_udp_lifetime(on);
        }
    }

    /// Whether UDP path lifetime probing is on
    /// ([`set_probe_udp_lifetime`](Self::set_probe_udp_lifetime)).
    pub fn probe_udp_lifetime(&self) -> bool {
        self.probe_udp_lifetime.load(Ordering::Relaxed)
    }

    /// Whether peer path MTU discovery is on ([`set_peer_mtu`](Self::set_peer_mtu)).
    pub fn peer_mtu_enabled(&self) -> bool {
        self.peer_mtu.load(Ordering::SeqCst)
    }

    /// Record whether control has asked for peer path MTU discovery, the `peer-mtu-enable` node
    /// attribute on the **self** node, and apply it (Go `Conn.UpdatePMTUD`,
    /// `wgengine/magicsock/peermtu.go:88-139`). Live, off by default, and overridden either way by
    /// `TS_DEBUG_ENABLE_PMTUD`. Linux and macOS only, as in Go.
    ///
    /// While on, the underlay socket sets the don't-fragment bit and discovery pings go out in
    /// several sizes. A change drops every confirmed path, so that the paths are probed again.
    pub fn set_peer_mtu(&self, control: bool) {
        let on = crate::peer_mtu::SUPPORTED && self.peer_mtu_env.unwrap_or(control);
        if self.peer_mtu.swap(on, Ordering::SeqCst) == on {
            return;
        }
        // If it could not be turned on nothing changed, and control repeats the attribute on every
        // netmap, so the paths are left alone (Go resets them here too).
        if self.apply_peer_mtu() == on {
            tracing::info!(on, "magicsock: peer path MTU discovery changed");
            // Wake a parked receive, whose buffer has the old size (`fill_receive`).
            self.sock.send_modify(|_| {});
            self.reset_endpoint_states();
        }
    }

    /// Make the sockets' don't-fragment bit follow `peer_mtu`, and turn `peer_mtu` off if the
    /// system refuses the bit. Returns whether it is on.
    fn apply_peer_mtu(&self) -> bool {
        let on = self.peer_mtu_enabled();
        let set = |on| match &*self.sock.borrow() {
            Some(bound) => crate::peer_mtu::set_dont_fragment(
                bound.udp.as_ref().into(),
                bound.udp.local_addr()?.is_ipv6(),
                on,
            ),
            // Between two sockets: `rebind` applies it to the next one.
            None => Ok(()),
        };
        let mut now_on = on;
        if let Err(error) = set(on) {
            tracing::warn!(%error, on, "magicsock: peer path MTU discovery failed; it is off");
            // Best effort: it is what just failed.
            set(false).ok();
            self.peer_mtu.store(false, Ordering::SeqCst);
            now_on = false;
        }
        lock(&self.connected).set_peer_mtu(now_on);
        now_on
    }

    /// The largest datagram to accept now.
    fn recv_len(&self) -> usize {
        crate::receive_batch::buffer_len(self.peer_mtu_enabled())
    }

    /// Data moved between us and `peer` over UDP. One atomic read unless lifetime probing is on.
    fn note_udp_activity(&self, peer: &DiscoPublicKey) {
        if self.probe_udp_lifetime.load(Ordering::Relaxed)
            && let Some(pp) = lock(&self.paths).get_mut(peer)
        {
            pp.note_udp(Instant::now());
        }
    }

    /// Send the UDP lifetime probes due at `now`, and return when the next one is due.
    ///
    /// A probe measures an exact silence (250 ms either way), so call this again at the returned
    /// time as well as on each pinger tick, which is what notices that a session went idle.
    /// `None`, at the cost of one atomic read, while probing is off.
    pub async fn send_lifetime_pings(&self, now: Instant) -> Result<Option<Instant>, Error> {
        if !self.probe_udp_lifetime.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let ours = self.our_disco.public_key();
        let mut to_ping = Vec::new();
        let mut next = None;
        for (peer, pp) in lock(&self.paths).iter_mut() {
            // Only the node with the lower key probes (Go `maybeProbeUDPLifetimeLocked`).
            if let Some(addr) = pp.poll_lifetime(now, ours < *peer) {
                let tx_id = disco::random_tx_id();
                pp.note_ping_sent(tx_id, addr, now);
                pp.note_lifetime_ping(tx_id);
                to_ping.push((*peer, addr, tx_id));
            }
            next = match (next, pp.lifetime_due()) {
                (Some(a), Some(b)) => Some(std::cmp::min::<Instant>(a, b)),
                (a, b) => a.or(b),
            };
        }
        for (peer, addr, tx_id) in to_ping {
            let wire = disco::seal_ping(&self.our_disco, self.node_key(), &peer, tx_id)?;
            if matches!(self.send_udp(&wire, addr).await, Ok(true)) {
                crate::metrics::metrics().disco_ping_sent.inc();
            } else if let Some(pp) = lock(&self.paths).get_mut(&peer) {
                pp.lifetime_ping_failed(tx_id, now);
            }
        }
        Ok(next)
    }

    /// Note that an authenticated WireGuard datagram for `peer` arrived from `from` — Go magicsock
    /// `endpoint.noteRecvActivity`, called from `Conn.receiveIP` at the same point: where an inbound
    /// data packet has just been attributed to a peer and a source address.
    ///
    /// The whole of its effect is silent disco's compensating arm (see
    /// [`PeerPaths::note_recv_activity`]): under the `silent-disco` attribute a datagram from the
    /// peer's best address extends that path's trust, because the heartbeat that would otherwise
    /// re-confirm it is suppressed. Without the flag it does nothing at all.
    ///
    /// The `silent_disco` load short-circuits before the `paths` lock so the default receive path —
    /// no attribute, which is nearly every node — is exactly what it was: one atomic read per
    /// datagram, no lock. `note_recv_activity` re-checks the flag under the lock anyway (it is the
    /// per-peer copy that decides, as in Go), so this is an optimisation, not the gate.
    fn note_data_recv_activity(&self, peer: &DiscoPublicKey, from: SocketAddr) {
        if !self.silent_disco.load(Ordering::Relaxed) {
            return;
        }
        let mut paths = lock(&self.paths);
        if let Some(pp) = paths.get_mut(peer) {
            let now = Instant::now();
            let had_path = pp.best_addr(now).is_some();
            pp.note_recv_activity(from, now);
            if !had_path && pp.best_addr(now).is_some() {
                self.path_gained.notify_one();
            }
        }
    }

    /// Receive WireGuard transport data from sources no peer owns, so the caller can try to
    /// decrypt it and teach the source back with
    /// [`learn_authenticated_source`](Self::learn_authenticated_source). At most `capacity`
    /// datagrams wait; more are dropped. A second call replaces the first receiver.
    ///
    /// This is Go's `lazyEndpoint`: a peer whose NAT mapping changed sends from a source we have
    /// not seen, and Go hands that packet to WireGuard instead of dropping it
    /// (`wgengine/magicsock/magicsock.go:1998-2003`). Only transport data is passed on, not
    /// handshakes: it is what Go learns from (`FromPeer`, wireguard-go `device/receive.go:500-501`),
    /// an unknown receiver index is rejected by a map lookup, and a handshake initiation from
    /// anyone would cost an X25519 operation with no cookie to answer it with. A roamed peer's
    /// handshakes still arrive over DERP.
    pub fn subscribe_unattributed(
        &self,
        capacity: usize,
    ) -> mpsc::Receiver<(SocketAddr, PacketMut)> {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        *lock(&self.unattributed_tx) = Some(tx);
        rx
    }

    fn hand_off_unattributed(&self, from: SocketAddr, data: PacketMut) {
        const MESSAGE_TRANSPORT: u8 = 4;
        /// Header (16 bytes) plus the AEAD tag of an empty keepalive.
        const MIN_TRANSPORT_LEN: usize = 32;
        let bytes = data.as_ref();
        let is_transport = bytes.len() >= MIN_TRANSPORT_LEN
            && bytes[0] == MESSAGE_TRANSPORT
            && bytes[1..4] == [0, 0, 0];
        let sent = is_transport
            && lock(&self.unattributed_tx)
                .as_ref()
                .is_some_and(|tx| tx.try_send((from, data)).is_ok());
        if !sent {
            tracing::trace!(%from, "dropping data from unknown source address");
        }
    }

    /// Attribute `from` to `peer` after WireGuard data from it decrypted as that peer: the end of
    /// Go's `lazyEndpoint.FromPeer`, which maps the source to the peer
    /// (`peerMap.setNodeKeyForEpAddr`, `wgengine/magicsock/magicsock.go:4736-4756`). Returns
    /// whether the source was attributed.
    ///
    /// Attribution only, as in Go: later data from `from` is attributed to `peer` without another
    /// decryption, but the address does not become a ping candidate. WireGuard authenticates the
    /// peer, not the outer source, so a copied datagram could carry any source. A roamed peer's own
    /// disco ping makes the address a candidate, as in Go (`magicsock.go:2730-2732`).
    ///
    /// Refused, all under the ownership lock so a netmap update cannot interleave:
    /// - when `peer` has no path state, so a peer the netmap removed is not brought back (Go
    ///   returns when `endpointForNodeKey` finds nothing);
    /// - when the address, judged as the IPv4 address an IPv4-mapped source carries, is one
    ///   `is_learnable_candidate` refuses;
    /// - when another peer owns the address in either form. Go's map is last writer wins; here
    ///   only the netmap moves an address between peers, as for learned candidates.
    ///
    /// Each peer keeps one source learned this way: a newer one releases the older, unless the
    /// older is also one of the peer's candidates. Go keeps every such source until the peer goes.
    pub fn learn_authenticated_source(&self, peer: DiscoPublicKey, from: SocketAddr) -> bool {
        let canonical = SocketAddr::new(from.ip().to_canonical(), from.port());
        if !self.is_learnable_candidate(&canonical) {
            tracing::debug!(%peer, %from, "not attributing an unlearnable source address");
            return false;
        }
        let _owners = lock(&self.endpoint_owners);
        let candidates = match lock(&self.paths).get(&peer) {
            Some(pp) => pp.candidate_addrs(),
            None => return false,
        };
        let mut a2d = lock(&self.addr_to_disco);
        if [from, canonical]
            .iter()
            .any(|addr| a2d.get(addr).is_some_and(|owner| *owner != peer))
        {
            tracing::debug!(%peer, %from, "not attributing a source another peer owns");
            return false;
        }
        // Kept under the IPv4 form, the key the netmap uses, so a later netmap entry for the same
        // address replaces it whatever order they come in; receive looks this form up first.
        a2d.insert(canonical, peer);
        let previous = lock(&self.lazy_sources).insert(peer, canonical);
        if let Some(old) = previous
            && old != canonical
            && a2d.get(&old) == Some(&peer)
            && !candidates.contains(&old)
        {
            a2d.remove(&old);
        }
        tracing::debug!(%peer, %from, "magicsock: learned a peer's source from authenticated data");
        true
    }

    /// The [`PeerPaths`] entry for `peer` in an already-locked `paths` map, creating it if absent
    /// with the socket-wide silent-disco setting stamped on.
    ///
    /// Every path entry is created through here so a peer first seen *after* control set the
    /// attribute is as silent as the ones [`set_silent_disco`](Self::set_silent_disco) walked. Go
    /// gets this from `endpoint.updateFromNode`, which is handed `heartbeatDisabled` both when an
    /// endpoint is created and on every later netmap.
    fn peer_paths_entry<'a>(
        &self,
        paths: &'a mut HashMap<DiscoPublicKey, PeerPaths>,
        peer: DiscoPublicKey,
    ) -> &'a mut PeerPaths {
        let pp = paths.entry(peer).or_default();
        pp.set_heartbeat_disabled(self.silent_disco.load(Ordering::Relaxed));
        pp.set_probe_udp_lifetime(self.probe_udp_lifetime.load(Ordering::Relaxed));
        pp
    }

    /// Seal a disco `CallMeMaybe` addressed to `receiver`, carrying our candidate endpoints so the
    /// peer will disco-ping us and open a direct path. Sent over DERP by the caller.
    ///
    /// The endpoint set is exactly [`MagicSock::self_endpoints`] — the same addresses already
    /// advertised to control (Go builds its CallMeMaybe from the same `lastEndpoints`,
    /// magicsock.go:2683-2687). No address beyond what control already receives is disclosed.
    pub fn seal_call_me_maybe(&self, receiver: &DiscoPublicKey) -> Result<Vec<u8>, Error> {
        let endpoints: Vec<SocketAddr> =
            self.self_endpoints().into_iter().map(|e| e.addr).collect();
        let frame = disco::seal_call_me_maybe(&self.our_disco, receiver, &endpoints)?;
        // We only seal here; the DERP send happens in ts_runtime (multiderp). Count the seal as the
        // closest magicsock-owned signal (see the field doc).
        crate::metrics::metrics().disco_call_me_maybe_sealed.inc();
        Ok(frame)
    }

    /// Register (or extend) the candidate endpoints for a peer learned from authenticated disco
    /// traffic (an inbound ping's source address, or a CallMeMaybe). These are preserved across
    /// netmap reconciliation; only [`MagicSock::set_netmap_endpoints`] prunes control-advertised
    /// paths.
    ///
    /// The caller must have authenticated the message: a ping that passed the binding verifier,
    /// or a `CallMeMaybe` relayed over DERP by the node bound to its sealing disco key. Private
    /// addresses are accepted (see `is_learnable_candidate`), so
    /// an unauthenticated address must never reach this function.
    pub fn add_peer_endpoints(
        &self,
        peer: DiscoPublicKey,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) {
        // These addresses are peer-supplied (a CallMeMaybe's endpoint list, or an inbound
        // ping's source). Sanitize them before they can become disco-ping targets emitted from
        // the real host socket: drop anything that must never be probed (loopback, link-local,
        // multicast, unspecified, gated IPv6). Private and hairpin addresses pass, as in Go.
        // Fail-closed — a dropped candidate just means the peer stays on DERP. See
        // [`is_learnable_candidate`].
        let eps: Vec<SocketAddr> = endpoints
            .into_iter()
            .filter(|ep| {
                let ok = self.is_learnable_candidate(ep);
                if !ok {
                    tracing::debug!(%ep, "dropping non-pingable peer candidate endpoint");
                }
                ok
            })
            .collect();

        if eps.is_empty() {
            return;
        }

        let _owners = lock(&self.endpoint_owners);
        // Add to the path set FIRST: `add_learned_candidates_at` enforces the per-peer learned cap
        // ([`MAX_LEARNED_CANDIDATES_PER_PEER`]) by evicting the stalest learned candidate, and
        // reports what it accepted and evicted. We attribute ONLY the accepted addresses in
        // `addr_to_disco` and release the evicted ones (attribution and connected socket).
        // Inserting every filtered `ep` into the reverse map unconditionally (the old behavior) let an authenticated peer flood fresh
        // over-cap addresses that the path set dropped yet the reverse map retained forever — an
        // unbounded per-peer attribution-map leak. Keeping the two in lockstep bounds both.
        let crate::path::LearnedCandidates { accepted, evicted } = {
            let mut paths = lock(&self.paths);
            self.peer_paths_entry(&mut paths, peer)
                .add_learned_candidates_at(eps, Instant::now())
        };

        tracing::trace!(%peer, ?accepted, ?evicted, "magicsock: learned peer candidates");
        let mut a2d = lock(&self.addr_to_disco);
        // An evicted address is no longer this peer's: drop its attribution and, below, its
        // connected socket, unless another peer owns the address.
        let mut released = Vec::with_capacity(evicted.len());
        for ep in &evicted {
            match a2d.get(ep) {
                Some(owner) if *owner != peer => {}
                _ => {
                    a2d.remove(ep);
                    released.push(*ep);
                }
            }
        }
        for ep in &accepted {
            // Don't let a learned (disco-supplied) candidate steal an address already attributed to
            // a *different* peer: an authenticated-but-malicious peer could otherwise claim a victim
            // peer's known endpoint and hijack inbound-data attribution. First writer wins for
            // learned candidates; only the authoritative netmap path ([`set_netmap_endpoints`]) may
            // reassign an address across peers.
            //
            // This is a divergence from Go, whose `peerMap.setNodeKeyForEpAddr`
            // (wgengine/magicsock/peermap.go:187) is last-writer-wins and is written only from a
            // ping (magicsock.go:2582) and a solicited pong (endpoint.go:1759); Go never
            // stores a `CallMeMaybe` endpoint in that map. Attributing data to a `CallMeMaybe`
            // endpoint here is this tree's own choice. A misattribution costs only the under-load
            // cookie reply (ts_tunnel `Endpoint::recv_from`) and the silent-disco trust stamp,
            // because the tunnel routes data by WireGuard session id.
            match a2d.get(ep) {
                Some(existing) if *existing != peer => {
                    tracing::debug!(
                        %ep,
                        "ignoring learned candidate for already-attributed address"
                    );
                }
                _ => {
                    a2d.insert(*ep, peer);
                }
            }
        }
        drop(a2d);

        if !released.is_empty() {
            let mut connected = lock(&self.connected);
            for ep in released {
                connected.remove(ep);
            }
        }
    }

    /// Test-only: register candidate endpoints *without* the [`is_learnable_candidate`] filter.
    ///
    /// The end-to-end tests run two magicsocks over loopback, but loopback is (correctly)
    /// rejected by the production filter. This seam lets those tests exercise the real
    /// ping/pong/data path over loopback without weakening the filter that guards the live
    /// entry point [`MagicSock::add_peer_endpoints`].
    #[cfg(any(test, feature = "test-util"))]
    fn add_peer_endpoints_unfiltered(
        &self,
        peer: DiscoPublicKey,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) {
        let eps: Vec<SocketAddr> = endpoints.into_iter().collect();
        let _owners = lock(&self.endpoint_owners);
        {
            let mut a2d = self.addr_to_disco.lock().unwrap();
            for ep in &eps {
                a2d.insert(*ep, peer);
            }
        }
        let mut paths = self.paths.lock().unwrap();
        self.peer_paths_entry(&mut paths, peer)
            .add_learned_candidates(eps);
    }

    /// Reconcile a peer's control-advertised endpoints to exactly `endpoints`.
    ///
    /// This is the authoritative netmap path: endpoints control no longer advertises are pruned
    /// (and their `addr -> disco` attribution dropped), so a revoked or reassigned address can no
    /// longer be re-confirmed as a direct path. If pruning removes the peer's current best path,
    /// the path is cleared and the peer fails closed to DERP until a surviving endpoint
    /// re-confirms. Learned (disco) candidates are left intact.
    ///
    /// An IPv6 endpoint is dropped here when the underlay socket is IPv4-only (`sends_ipv6`):
    /// the socket can never send to it, so letting it through
    /// only made every discovery sweep attempt and fail that send. Go keeps such an endpoint and
    /// has `sendUDPStd` report its failed send as "not sent, no error" while `noV6` is set
    /// (`magicsock.go`); this tree knows the socket family up front and drops the endpoint
    /// instead, the way `is_learnable_candidate` already drops a disco-learned one.
    pub fn set_netmap_endpoints(
        &self,
        peer: DiscoPublicKey,
        endpoints: impl IntoIterator<Item = SocketAddr>,
    ) {
        let sends_ipv6 = self.sends_ipv6();
        let eps: Vec<SocketAddr> = endpoints
            .into_iter()
            .filter(|ep| {
                let ok = sends_ipv6 || !ep.is_ipv6();
                if !ok {
                    tracing::debug!(
                        %ep,
                        "dropping an IPv6 netmap endpoint: the underlay socket is IPv4-only"
                    );
                }
                ok
            })
            .collect();

        let _owners = lock(&self.endpoint_owners);
        let removed = {
            let mut paths = lock(&self.paths);
            self.peer_paths_entry(&mut paths, peer)
                .reconcile_netmap_candidates(eps.iter().copied())
        };

        let mut a2d = lock(&self.addr_to_disco);
        for ep in &eps {
            a2d.insert(*ep, peer);
        }
        // Only drop a reverse mapping if it still points at this peer (a learned candidate or a
        // later netmap update may have re-claimed the address).
        for addr in removed {
            if a2d.get(&addr) == Some(&peer) {
                a2d.remove(&addr);
            }
        }
    }

    /// Move a peer's path state onto its new disco key and invalidate the trusted direct path —
    /// Go magicsock `endpoint.changedActiveDiscoLocked` (`wgengine/magicsock/endpoint.go`), reached
    /// from every disco-key transition upstream funnels through it.
    ///
    /// Go keys its peer map by *node* key and hangs the two disco keys off the endpoint, so a
    /// rotation leaves the endpoint — and its path state — in place. Here the path map is keyed by
    /// the peer's active disco key, so the same rotation would otherwise strand the state under the
    /// old key for [`retain_peers`](Self::retain_peers) to delete, losing the candidate set (the
    /// learned, `CallMeMaybe`-derived addresses among them, which may be the only way to reach a
    /// NATed peer) and forcing re-discovery from whatever control happens to advertise. Moving it
    /// gives the rotation Go's shape: the endpoints stay, the trust and discovery state reset (see
    /// [`PeerPaths::invalidate_disco_path`]), and every candidate is re-probed.
    ///
    /// The `addr -> disco` attribution map moves with it, so inbound data on those addresses is
    /// still attributed to this peer under its new key.
    ///
    /// A peer-relay path moves too, whether or not there was direct path state. Go's `bestAddr` may
    /// be a relay address, and it stays, untrusted, while the relay work under the old key stops
    /// (`invalidateDiscoPathLocked`, `endpoint.go:2322-2338`). Until a relayed pong confirms it
    /// again, packets go to it and over DERP.
    ///
    /// No-ops when the key did not really change, or when the peer had no path state under the old
    /// key. If path state already exists under `current` the old entry is dropped instead of moved:
    /// that only happens when the peer already reached us under its new key (an inbound ping or
    /// `CallMeMaybe` built the entry), which is fresher, new-key state that must not be overwritten
    /// by the pre-rotation one.
    ///
    /// Returns whether this peer needs a re-probe **now**: whether it is left holding no direct
    /// address it is allowed to send to, so its traffic rides DERP until a fresh pong lands. The
    /// caller uses that to ping the peer immediately
    /// ([`send_pings_to_peer_now`](Self::send_pings_to_peer_now)) instead of waiting out the
    /// periodic pinger, which is how this tree keeps the DERP detour across a rotation to the one
    /// round trip the port promises.
    ///
    /// That is `true` for the carried-over case (the trust window was just dropped), and also for a
    /// current-key entry that exists but has no confirmed [`PeerPaths::best_addr`] — the common
    /// shape, because the entry the peer built under its new key is usually candidates-only: an
    /// inbound ping is learned as a candidate by `add_peer_endpoints` and answered with a pong, but
    /// nothing there confirms a path *we* may send on, which takes our own ping and its pong. Such a
    /// peer is exactly the one the immediate probe exists for; leaving it out delayed it to the next
    /// periodic tick for no reason. The remaining cases return `false` and want no probe: an
    /// unchanged key, no old-key state to begin with, and a current-key entry that is already
    /// confirmed under the key the peer is using (there is nothing to re-confirm).
    pub fn changed_active_disco(
        &self,
        previous: &DiscoPublicKey,
        current: &DiscoPublicKey,
    ) -> bool {
        if previous == current {
            return false;
        }

        let _owners = lock(&self.endpoint_owners);
        // Locked disjointly, never nested (as in `rebind`). The relay path loses its trust before
        // the direct one, so where both were trusted the direct one, which sends used, is the one
        // trusted last: `untrusted_addr` keeps it, as Go keeps `bestAddr`.
        lock(&self.relay_manager).stop_work(previous);
        lock(&self.relay_paths).rekey(previous, current, Instant::now());
        let (moved, needs_probe) = {
            let mut paths = lock(&self.paths);
            match paths.remove(previous) {
                Some(mut state) if !paths.contains_key(current) => {
                    state.invalidate_disco_path();
                    paths.insert(*current, state);
                    (true, true)
                }
                Some(_) => {
                    // The peer got here under its new key first, so its own entry wins — but it is
                    // only worth skipping the probe for if it actually confirms a path we may send
                    // on. An inbound ping builds this entry out of candidates alone, which leaves
                    // the peer on DERP just as surely as the invalidated case above.
                    let unconfirmed = paths
                        .get(current)
                        .is_some_and(|pp| pp.best_addr(Instant::now()).is_none());
                    tracing::debug!(
                        unconfirmed,
                        "disco key changed but path state already exists under the new key; \
                         keeping the state the peer built under the key it is using"
                    );
                    (false, unconfirmed)
                }
                None => (false, false),
            }
        };
        if !moved {
            // Nothing was carried over, so leave attribution alone: any entry still pointing at the
            // old key is dropped by the `retain_peers` that follows a netmap update.
            return needs_probe;
        }

        let mut a2d = lock(&self.addr_to_disco);
        for peer in a2d.values_mut() {
            if peer == previous {
                *peer = *current;
            }
        }
        // The source learned from authenticated data moves with the attributions, or the next one
        // learned under the new key could not release it (Go keeps both indexes on one endpoint,
        // `peermap.go:209-228,262-264`).
        let mut lazy = lock(&self.lazy_sources);
        if let Some(addr) = lazy.remove(previous) {
            lazy.insert(*current, addr);
        }
        true
    }

    /// Drop all path state for peers absent from `live`.
    ///
    /// Called after a netmap update so peers removed from the tailnet stop being ping targets and
    /// release their `addr -> disco` attributions, bounding the growth of both maps. Their
    /// peer-relay paths and `(relay addr, VNI)` attributions go too, so a peer readmitted under the
    /// same disco key needs a new relay confirmation before [`has_send_path`](Self::has_send_path)
    /// is true again.
    pub fn retain_peers(&self, live: &std::collections::HashSet<DiscoPublicKey>) {
        let _owners = lock(&self.endpoint_owners);
        let mut paths = lock(&self.paths);
        paths.retain(|peer, _| live.contains(peer));
        drop(paths);

        let mut a2d = lock(&self.addr_to_disco);
        a2d.retain(|_, peer| live.contains(peer));
        drop(a2d);
        lock(&self.lazy_sources).retain(|peer, _| live.contains(peer));

        lock(&self.relay_paths).retain(live);
        lock(&self.relay_manager).retain_peers(live);
    }

    /// Send a disco ping to every candidate endpoint of every known peer whose path needs
    /// (re)confirmation. Returns the number of pings sent.
    ///
    /// Call this periodically and on path-trust expiry to keep direct paths alive.
    pub async fn send_pings(&self) -> Result<usize, Error> {
        self.send_pings_at(Instant::now()).await
    }

    /// [`send_pings`](Self::send_pings) as of `now`, for a caller that drives the pinger from its
    /// own clock.
    ///
    /// Only peers with recent traffic are pinged ([`PeerPaths::pings_due`]): this is Go magicsock's
    /// `endpoint.heartbeat`, which runs only while the session is active. An idle peer gets no
    /// heartbeat and no discovery until [`note_peer_activity`](Self::note_peer_activity) reports
    /// traffic again, or it sends us a `CallMeMaybe`.
    pub async fn send_pings_at(&self, now: Instant) -> Result<usize, Error> {
        Ok(self.send_pings_and_report(now).await?.0)
    }

    /// [`send_pings_at`](Self::send_pings_at), returning the number of pings sent and the peers
    /// for which they started a discovery round. Each of those is due a `CallMeMaybe` now, so that
    /// it pings back through the firewall these pings just opened: Go sends it from the same place
    /// (`sendDiscoPingsLocked`, `wgengine/magicsock/endpoint.go:1428-1464`).
    ///
    /// A peer none of whose pings could be sent is not among them.
    pub async fn send_pings_and_report(
        &self,
        now: Instant,
    ) -> Result<(usize, Vec<DiscoPublicKey>), Error> {
        let mut discovering = Vec::new();
        // Snapshot the work to do without holding the lock across awaits.
        let mut to_ping: Vec<DuePing> = Vec::new();
        let probe_mtu = self.peer_mtu_enabled();
        {
            let mut paths = lock(&self.paths);
            for (peer, pp) in paths.iter_mut() {
                // Apply Go's cadence gates (heartbeat only while active, 5s discovery floor on
                // non-best candidates, good-enough quiet-down, 60s upgrade re-probe) so the on-wire
                // ping rate matches a stock client rather than pinging every candidate every 2s
                // tick. The confirmed best of an active peer is always included so its trust still
                // refreshes on the `REFRESH_BEFORE_EXPIRY` schedule.
                let (due, discovery) = pp.due_and_discovery(now);
                if discovery {
                    discovering.push(*peer);
                }
                // The trusted best is only being heartbeated, which probes no MTU.
                let heartbeat = pp.best_addr(now);
                for addr in due {
                    let probe_mtu = probe_mtu && Some(addr) != heartbeat;
                    for (tx_id, mtu) in pp.start_discovery_ping(addr, now, probe_mtu) {
                        to_ping.push((*peer, addr, tx_id, mtu));
                    }
                }
            }
        }

        let (direct, pinged) = self.emit_disco_pings(to_ping).await?;
        // Peer-relay paths refresh on the same cadence; a relay path that is not re-pinged lapses
        // back to DERP exactly like a direct one.
        let relayed = self.send_relay_pings().await?;
        discovering.retain(|peer| pinged.contains(peer));
        Ok((direct + relayed, discovering))
    }

    /// Record traffic with `peer` at `now` — data sent to it or received from it, over any path —
    /// so its paths are discovered and kept alive for the next
    /// [`SESSION_ACTIVE_TIMEOUT`](crate::SESSION_ACTIVE_TIMEOUT). Go magicsock
    /// `endpoint.noteTxActivityExtTriggerLocked`, which `endpoint.send` calls for every WireGuard
    /// packet.
    ///
    /// Returns `true` when the peer was idle until now. The caller should then start discovery at
    /// once with [`send_discovery_pings`](Self::send_discovery_pings) (and a `CallMeMaybe`), as
    /// Go's `endpoint.send` does, instead of leaving the first packets on DERP until the next
    /// pinger tick.
    pub fn note_peer_activity(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        let mut paths = lock(&self.paths);
        self.peer_paths_entry(&mut paths, *peer).note_active(now)
    }

    /// Whether `peer` has had traffic within
    /// [`SESSION_ACTIVE_TIMEOUT`](crate::SESSION_ACTIVE_TIMEOUT) of `now`. Proactive discovery —
    /// the periodic pings and `CallMeMaybe` — is only for active peers.
    pub fn is_peer_active(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        let paths = lock(&self.paths);
        paths.get(peer).is_some_and(|pp| pp.is_active(now))
    }

    /// Start discovery for one peer that has just become active — the
    /// `sendDiscoPingsLocked(now, true)` Go's `endpoint.send` runs when it has no trusted direct
    /// path. Pings every candidate not pinged within the 5s discovery floor and returns the number
    /// sent; sends nothing when the peer already has a trusted direct path or is unknown.
    pub async fn send_discovery_pings(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
    ) -> Result<usize, Error> {
        let probe_mtu = self.peer_mtu_enabled();
        let to_ping: Vec<DuePing> = {
            let mut paths = lock(&self.paths);
            let Some(pp) = paths.get_mut(peer) else {
                return Ok(0);
            };
            if pp.best_addr(now).is_some() {
                return Ok(0);
            }
            pp.candidates_to_ping(now)
                .into_iter()
                .flat_map(|addr| {
                    pp.start_discovery_ping(addr, now, probe_mtu)
                        .into_iter()
                        .map(move |(tx_id, mtu)| (*peer, addr, tx_id, mtu))
                })
                .collect()
        };

        Ok(self.emit_disco_pings(to_ping).await?.0)
    }

    /// Force an immediate disco ping to **every** candidate endpoint of one peer, bypassing the
    /// per-candidate `DISCO_PING_INTERVAL` discovery floor. Returns the number of pings sent.
    ///
    /// This is the event-driven hole-punch trigger: it is called on receipt of a `CallMeMaybe`
    /// relayed over DERP from `peer` (the only way upstream accepts one), mirroring Go magicsock
    /// `endpoint.handleCallMeMaybe`, which zeroes every endpoint's `lastPing` and immediately calls
    /// `sendDiscoPingsLocked`. A `CallMeMaybe` means the peer just opened its firewall and wants us
    /// to ping *now*, so waiting up to the next periodic 2s tick — or being silenced by the 5s
    /// per-candidate floor — would needlessly delay (or stall) the direct path coming up. The 5s
    /// floor exists only to rate-limit the *unsolicited* periodic prober; an explicit solicitation
    /// is exactly the case it must yield to.
    ///
    /// The candidate set has already been updated from the `CallMeMaybe`'s endpoints (via
    /// [`add_peer_endpoints`](Self::add_peer_endpoints)) before this is called, so this pings the
    /// freshly-learned addresses too. Each ping is stamped via [`PeerPaths::note_ping_sent`] under
    /// the same lock, so a periodic [`send_pings`](Self::send_pings) in the same window will floor
    /// them rather than double-probe. Pinging an unknown peer (no path entry) is a no-op.
    pub async fn send_pings_to_peer_now(&self, peer: &DiscoPublicKey) -> Result<usize, Error> {
        let now = Instant::now();

        let probe_mtu = self.peer_mtu_enabled();
        let to_ping: Vec<DuePing> = {
            let mut paths = lock(&self.paths);
            let Some(pp) = paths.get_mut(peer) else {
                return Ok(0);
            };
            pp.force_ping_sweep(now)
                .into_iter()
                .flat_map(|addr| {
                    pp.start_discovery_ping(addr, now, probe_mtu)
                        .into_iter()
                        .map(move |(tx_id, mtu)| (*peer, addr, tx_id, mtu))
                })
                .collect()
        };

        Ok(self.emit_disco_pings(to_ping).await?.0)
    }

    /// Seal and send one disco ping per entry from the bound underlay socket, returning the count
    /// sent and the peers they went to. Shared by the periodic [`send_pings`](Self::send_pings) and the
    /// event-driven [`send_pings_to_peer_now`](Self::send_pings_to_peer_now): both snapshot the work
    /// to do under the `paths` lock (stamping each via [`PeerPaths::note_ping_sent`]), then release
    /// the lock and emit here so no lock is held across the socket `await`.
    ///
    /// A send that fails does not abort the sweep (Go starts each discovery ping independently,
    /// `startDiscoPingLocked`): the remaining candidates and peers are still probed, and the failure
    /// is logged at debug. If *every* send in a sweep fails, the socket itself is the problem (a
    /// link that went down, a bind that died), and that is logged once per sweep at warn, with the
    /// count and the last error, so a dead socket is visible without a line per ping.
    async fn emit_disco_pings(
        &self,
        to_ping: Vec<DuePing>,
    ) -> Result<(usize, HashSet<DiscoPublicKey>), Error> {
        let mut sent = 0;
        let mut pinged = HashSet::new();
        let mut failed = 0;
        let mut last_error = None;
        let m = crate::metrics::metrics();
        for (peer, addr, tx_id, mtu) in to_ping {
            let len = mtu.map_or(0, |mtu| crate::peer_mtu::ping_len(mtu, addr));
            let wire =
                disco::seal_padded_ping(&self.our_disco, self.node_key(), &peer, tx_id, len)?;
            let outcome = self.send_udp(&wire, addr).await;
            // A ping that never left must not time out later as if the path had dropped it: Go
            // records it before it is sent, and forgets it if it is not (`sendDiscoPing`,
            // `wgengine/magicsock/endpoint.go:1323-1325`).
            if !matches!(outcome, Ok(true)) {
                self.forget_ping(&peer, &tx_id);
            }
            match outcome {
                Ok(true) => {
                    tracing::trace!(%peer, %addr, ?tx_id, "magicsock: disco ping sent");
                    m.disco_ping_sent.inc();
                    if let Some(mtu) = mtu {
                        m.peer_mtu_probes_sent.inc();
                        m.peer_mtu_probe_bytes_sent.add(mtu.into());
                    }
                    sent += 1;
                    pinged.insert(peer);
                }
                // A refusal by the TCP-443-only gate is not a send: it must not move
                // `disco_ping_sent` and must not be reported to the caller as one.
                Ok(false) => {}
                // An MTU probe too large for this host's own link is an answer, not a failure.
                Err(Error::Io(e)) if mtu.is_some() && crate::peer_mtu::is_too_big(&e) => {}
                Err(e) => {
                    // The candidate's `last_ping` was already stamped by the caller; aborting here
                    // would starve the rest of the sweep again on every subsequent round.
                    tracing::debug!(error = %e, %peer, %addr, "sending disco ping; continuing discovery");
                    failed += 1;
                    last_error = Some(e);
                }
            }
        }

        if let Some(error) = last_error
            && sent == 0
        {
            tracing::warn!(
                failed,
                error = %error,
                "every disco ping in this sweep failed to send; the underlay socket is not \
                 carrying UDP (peers stay on DERP until it does)"
            );
        }

        Ok((sent, pinged))
    }

    /// Forget a disco ping to `peer` that could not be sent.
    fn forget_ping(&self, peer: &DiscoPublicKey, tx_id: &crate::disco::TxId) {
        if let Some(pp) = lock(&self.paths).get_mut(peer) {
            pp.forget_ping(tx_id);
        }
    }

    /// Send a disco ping to `peer` **now** and await the matching pong, returning the fresh
    /// round-trip latency and the address that answered — a true on-demand `PingType::Disco` (Go
    /// `tailscale ping`), as opposed to [`best_addr_and_latency`](Self::best_addr_and_latency) which
    /// reports the last periodic probe's RTT.
    ///
    /// Returns `None` if the peer has no candidate endpoint to ping, or `Ok(None)` semantics fold
    /// into the timeout: if no pong arrives within `timeout`, returns `None`. The ping targets the
    /// confirmed best path if there is one, else the first known candidate (disco ping confirms a
    /// candidate regardless of prior trust). A FRESH random `tx_id` is used, registered in both the
    /// path's in-flight set (so the inbound pong is recognized as solicited) and the `ping_waiters`
    /// oneshot registry (so the pong handler hands us the RTT) — distinct from any prober `tx_id`, so
    /// the periodic prober never races for this pong. The waiter entry is removed on every exit, also
    /// when the caller drops this future.
    pub async fn ping_now(
        &self,
        peer: &DiscoPublicKey,
        timeout: Duration,
    ) -> Result<Option<(SocketAddr, Duration)>, Error> {
        let now = Instant::now();

        // Choose the target: the confirmed best path, else the first candidate. Register the fresh
        // tx_id in the path's in-flight set under the same lock so a racing pong is recognized.
        let tx_id = disco::random_tx_id();
        let addr = {
            let mut paths = lock(&self.paths);
            let Some(pp) = paths.get_mut(peer) else {
                return Ok(None);
            };
            // An explicit ping counts as activity, so the peer's paths are discovered and kept
            // alive for the next `SESSION_ACTIVE_TIMEOUT` (Go `startDiscoPingLocked` calls
            // `noteTxActivityExtTriggerLocked` for a `pingCLI`).
            pp.note_active(now);
            let Some(addr) = pp
                .best_addr(now)
                .or_else(|| pp.candidate_addrs().first().copied())
            else {
                return Ok(None);
            };
            pp.note_ping_sent(tx_id, addr, now);
            addr
        };

        // Register the oneshot BEFORE sending, so a fast pong can't arrive before the waiter exists.
        let (tx, rx) = oneshot::channel();
        lock(&self.ping_waiters).insert(tx_id, tx);
        let _waiter = PingWaiter {
            waiters: &self.ping_waiters,
            tx_id,
        };

        let wire = disco::seal_ping(&self.our_disco, self.node_key(), peer, tx_id)?;
        let outcome = self.send_udp(&wire, addr).await;
        if !matches!(outcome, Ok(true)) {
            self.forget_ping(peer, &tx_id);
        }
        if !outcome? {
            // TCP-443-only mode: the ping never left, so no pong can ever arrive. Report "no
            // answer" now rather than parking the caller for the full timeout — the outcome
            // (`None`) is the one it would have reached anyway.
            return Ok(None);
        }
        crate::metrics::metrics().disco_ping_sent.inc();

        // Await the pong-handler's notification, bounded by `timeout`.
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(latency)) => Ok(Some((addr, latency))),
            _ => Ok(None),
        }
    }

    /// The candidate endpoint addresses currently known for a peer (learned and/or
    /// control-advertised), regardless of whether any is confirmed.
    ///
    /// Unlike [`MagicSock::best_addr`] this does not require a pong; it reports what
    /// [`MagicSock::add_peer_endpoints`]/[`MagicSock::set_netmap_endpoints`] have recorded.
    ///
    /// Test-observability only: this exists so cross-crate tests (e.g. the multiderp relayed
    /// `CallMeMaybe` demux test) can assert an endpoint was learned before any direct path is
    /// confirmed. It is not used on any production path. It cannot be `#[cfg(test)]` because the
    /// asserting test lives in another crate, where this crate's test cfg is not active.
    #[doc(hidden)]
    pub fn candidate_addrs(&self, peer: &DiscoPublicKey) -> Vec<SocketAddr> {
        let paths = lock(&self.paths);
        paths
            .get(peer)
            .map(|pp| pp.candidate_addrs())
            .unwrap_or_default()
    }

    /// Whether the on-demand-ping waiter registry is empty. Test-observability only: pins that
    /// [`ping_now`](Self::ping_now) consumes its waiter on both the pong and the timeout path (no
    /// registry leak).
    #[doc(hidden)]
    pub fn ping_waiters_is_empty(&self) -> bool {
        lock(&self.ping_waiters).is_empty()
    }

    /// Whether `peer` currently has a trusted confirmed peer-relay path.
    pub fn has_trusted_peer_relay(&self, peer: &DiscoPublicKey) -> bool {
        lock(&self.relay_paths)
            .get(peer)
            .and_then(|p| p.usable(Instant::now()))
            .is_some()
    }

    /// On-demand UDP disco ping matching Go `endpoint.discoPing` (`endpoint.go:1073-1102`):
    ///
    /// - If `peer` has a trusted direct path, pings that path only.
    /// - Otherwise, pings `peer`'s trusted peer relay (if any) AND every known direct candidate,
    ///   returning whichever answers first.
    ///
    /// Returns `Ok(None)` if no UDP path exists or no pong arrives within `timeout`. All waiter
    /// entries are removed on exit, timeout, or cancellation.
    pub async fn ping_udp_now(
        &self,
        peer: &DiscoPublicKey,
        timeout: Duration,
    ) -> Result<Option<DiscoUdpPong>, Error> {
        let now = Instant::now();
        let mut direct_targets: Vec<(disco::TxId, SocketAddr)> = Vec::new();
        let mut relay_target: Option<(disco::TxId, SocketAddr, PathKey)> = None;

        // 1. Check trusted direct path vs all direct candidates.
        let trusted_direct = {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(peer) {
                pp.note_active(now);
                if let Some(best) = pp.best_addr(now) {
                    let tx_id = disco::random_tx_id();
                    pp.note_ping_sent(tx_id, best, now);
                    direct_targets.push((tx_id, best));
                    true
                } else {
                    for addr in pp.candidate_addrs() {
                        let tx_id = disco::random_tx_id();
                        pp.note_ping_sent(tx_id, addr, now);
                        direct_targets.push((tx_id, addr));
                    }
                    false
                }
            } else {
                false
            }
        };

        // 2. When there is no trusted direct path, also ping a trusted confirmed peer relay
        //    (Go `endpoint.go:1076-1096`).
        if !trusted_direct {
            let mut relay = lock(&self.relay_paths);
            if let Some(path) = relay.get_mut(peer)
                && let Some((addr, _)) = path.usable(now)
            {
                let tx_id = disco::random_tx_id();
                if path.note_ping_sent(tx_id, addr, now) {
                    relay_target = Some((tx_id, addr, path.key()));
                }
            }
        }

        if direct_targets.is_empty() && relay_target.is_none() {
            return Ok(None);
        }

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut guard = UdpPingWaiterGuard {
            waiters: &self.udp_ping_waiters,
            count: &self.udp_ping_waiter_count,
            entries: Vec::with_capacity(direct_targets.len() + usize::from(relay_target.is_some())),
        };
        {
            let mut map = lock(&self.udp_ping_waiters);
            for &(tx_id, addr) in &direct_targets {
                let token = self.next_waiter_token.fetch_add(1, Ordering::Relaxed);
                if map.insert(tx_id, (token, addr, tx.clone())).is_none() {
                    self.udp_ping_waiter_count.fetch_add(1, Ordering::Relaxed);
                }
                guard.entries.push((tx_id, token));
            }
            if let Some((tx_id, addr, _)) = relay_target {
                let token = self.next_waiter_token.fetch_add(1, Ordering::Relaxed);
                if map.insert(tx_id, (token, addr, tx.clone())).is_none() {
                    self.udp_ping_waiter_count.fetch_add(1, Ordering::Relaxed);
                }
                guard.entries.push((tx_id, token));
            }
        }
        drop(tx);

        // A send waits while no socket is bound, so the deadline covers the sends too.
        let deadline = tokio::time::Instant::now() + timeout;
        let mut unsent: Vec<disco::TxId> = direct_targets.iter().map(|&(id, _)| id).collect();
        let mut unsent_relay = relay_target.map(|(id, _, key)| (id, key));
        let send = async {
            let mut sent_any = false;
            for (tx_id, addr) in direct_targets {
                let wire = disco::seal_ping(&self.our_disco, self.node_key(), peer, tx_id)?;
                match self.send_udp(&wire, addr).await {
                    Ok(true) => {
                        crate::metrics::metrics().disco_ping_sent.inc();
                        sent_any = true;
                        unsent.retain(|id| *id != tx_id);
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::debug!(%addr, error = %e, "ping_udp_now direct candidate send failed");
                    }
                }
            }
            if let Some((tx_id, addr, key)) = relay_target {
                let vni = key.1;
                let ping = disco::seal_ping(&self.our_disco, self.node_key(), peer, tx_id)?;
                let wire = disco::geneve_encap_disco(vni, false, &ping);
                let outcome = self.send_relay_datagram(&wire, addr).await;
                self.finish_relay_ping_send(peer, key, &tx_id, &outcome);
                unsent_relay = None;
                match outcome {
                    Ok(true) => {
                        crate::metrics::metrics().disco_ping_sent.inc();
                        sent_any = true;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::debug!(%addr, vni, error = %e, "ping_udp_now peer-relay send failed");
                    }
                }
            }
            Ok::<bool, Error>(sent_any)
        };
        let sent = tokio::time::timeout_at(deadline, send).await;
        for tx_id in &unsent {
            self.forget_ping(peer, tx_id);
        }
        if let Some((tx_id, key)) = unsent_relay {
            // The deadline cut the send off, which says nothing about the relay.
            self.finish_relay_ping_send(peer, key, &tx_id, &Ok(false));
        }
        if let Ok(sent_any) = sent
            && !sent_any?
        {
            return Ok(None);
        }

        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(pong)) => Ok(Some(pong)),
            _ => Ok(None),
        }
    }

    /// Seal an on-demand disco ping to `peer` for delivery over DERP region `region_id`, and
    /// register its waiter before the caller sends it (Go `endpoint.startDiscoPingLocked` for a
    /// DERP address, `wgengine/magicsock/endpoint.go:1069-1071, 1361-1425`).
    ///
    /// The returned [`DerpPingWaiter`] removes the entry on drop, whether answered, timed out, or
    /// cancelled, and wakes immediately if this [`MagicSock`] is dropped.
    pub fn start_derp_ping(
        &self,
        peer: &DiscoPublicKey,
        region_id: u32,
    ) -> Result<(Vec<u8>, DerpPingWaiter), Error> {
        let now = Instant::now();
        {
            let mut paths = lock(&self.paths);
            if let Some(pp) = paths.get_mut(peer) {
                pp.note_active(now);
            }
        }
        let tx_id = disco::random_tx_id();
        let token = self.next_waiter_token.fetch_add(1, Ordering::Relaxed);
        let wire = disco::seal_ping(&self.our_disco, self.node_key(), peer, tx_id)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut map = lock(&self.derp_ping_waiters);
            if map
                .insert(
                    tx_id,
                    PendingDerpPing {
                        token,
                        peer: *peer,
                        region_id,
                        sent_at: now,
                        tx,
                    },
                )
                .is_none()
            {
                self.derp_ping_waiter_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        let waiter = DerpPingWaiter {
            waiters: Arc::downgrade(&self.derp_ping_waiters),
            count: Arc::downgrade(&self.derp_ping_waiter_count),
            tx_id,
            token,
            rx,
        };
        Ok((wire, waiter))
    }

    /// Whether the DERP on-demand-ping waiter registry is empty. Test-observability only.
    #[doc(hidden)]
    pub fn derp_ping_waiters_is_empty(&self) -> bool {
        lock(&self.derp_ping_waiters).is_empty()
    }

    /// The current best confirmed direct address for a peer, or `None` if there is no
    /// trusted direct path (caller must use DERP — never the host network).
    pub fn best_addr(&self, peer: &DiscoPublicKey) -> Option<SocketAddr> {
        let paths = lock(&self.paths);
        paths.get(peer)?.best_addr(Instant::now())
    }

    /// Whether `peer` has a trusted path [`send_wireguard`](Self::send_wireguard) would send on:
    /// a trusted direct address or, only when there is none, a trusted confirmed peer-relay path.
    /// This is the same two reads in the same order, so it is true exactly when a send does not
    /// fail with [`Error::NoPath`]. Go: `endpoint.addrForSendLocked`, `endpoint.go:635-651`.
    pub fn has_send_path(&self, peer: &DiscoPublicKey) -> bool {
        self.best_addr(peer).is_some() || self.relay_path(peer).is_some()
    }

    /// The current best confirmed direct address for a peer **and its last-measured RTT**, or `None`
    /// if there is no trusted direct path. The latency is from the most recent confirming pong (up
    /// to one probe interval stale). Used to report per-peer direct-path latency.
    pub fn best_addr_and_latency(
        &self,
        peer: &DiscoPublicKey,
    ) -> Option<(SocketAddr, core::time::Duration)> {
        let paths = lock(&self.paths);
        paths.get(peer)?.best_addr_and_latency(Instant::now())
    }

    /// Send one WireGuard datagram to `peer`'s direct address `addr`, trusted or not.
    async fn send_direct(
        &self,
        peer: &DiscoPublicKey,
        addr: SocketAddr,
        data: &[u8],
    ) -> Result<(), Error> {
        let m = crate::metrics::metrics();
        self.note_udp_activity(peer);
        match self.send_udp(data, addr).await {
            Ok(true) => {
                m.send_udp.inc();
                m.send_udp_bytes.add(data.len() as i64);
                Ok(())
            }
            // Refused by the TCP-443-only gate. Report success-with-nothing-sent, exactly as Go
            // does (`sendUDPStd` returns `(false, nil)` and `endpoint.send` returns nil with
            // it): the path is not marked bad, `send_udp_error` does not move, and the caller
            // does not log a send failure. The peer moves to DERP as soon as its trust window
            // lapses — within `TRUST_DURATION`, because the disco pings that would refresh it
            // are refused by the same gate — and the datagrams in that window are the ones
            // upstream drops too.
            Ok(false) => Ok(()),
            Err(e) => {
                if is_bad_endpoint_error(&e)
                    && let Some(path) = lock(&self.paths).get_mut(peer)
                {
                    path.note_bad_endpoint(addr);
                }
                if self.peer_mtu_enabled()
                    && let Error::Io(io) = &e
                    && crate::peer_mtu::is_too_big(io)
                    && let Some(path) = lock(&self.paths).get_mut(peer)
                {
                    path.note_too_big(addr, crate::peer_mtu::wire_len(data.len(), addr));
                }
                m.send_udp_error.inc();
                Err(e)
            }
        }
    }

    /// Receive the packets a send found no trusted path for, so the caller can send them over the
    /// peer's DERP route. At most `capacity` batches wait; more are dropped. A second call replaces
    /// the first receiver.
    ///
    /// The route layer sends a peer here only while it had a trusted path, so these are the
    /// packets sent between the moment that trust lapsed and the route change that follows. Go
    /// picks the DERP address for that very send (`endpoint.addrForSendLocked`,
    /// `endpoint.go:635-652`), so they must not wait for the route change.
    pub fn subscribe_derp_handoff(&self, capacity: usize) -> mpsc::Receiver<DerpHandoff> {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        *lock(&self.derp_handoff_tx) = Some(tx);
        rx
    }

    fn hand_to_derp<P: AsRef<[u8]>>(&self, peer: &DiscoPublicKey, pkts: &[P]) {
        let tx = lock(&self.derp_handoff_tx).clone();
        let Some(tx) = tx else {
            return;
        };
        let pkts = pkts.iter().map(|p| PacketMut::from(p.as_ref())).collect();
        if tx.try_send((*peer, pkts)).is_err() {
            tracing::debug!(%peer, "DERP hand-off queue full, dropping a batch");
        }
    }

    /// The last confirmed address of `peer` while it has no trusted path at all: a direct address
    /// (no VNI) or a peer-relay address with the VNI to stamp on it. Else `None`.
    ///
    /// This is Go's untrusted `bestAddr`: `endpoint.addrForSendLocked` returns it together with
    /// the DERP address once `trustBestAddrUntil` has passed, and `endpoint.send` writes each
    /// packet to both (`endpoint.go:635-652,1150-1200`). The route layer copies such a peer's
    /// packets to [`send_wireguard_untrusted`](Self::send_wireguard_untrusted) while they also go
    /// over DERP.
    ///
    /// Go has one `bestAddr` for both kinds. This node keeps a direct and a relay address side by
    /// side, so when both have lapsed, the one trusted last is the one sends last used, and it
    /// alone gets the copy.
    pub fn untrusted_addr(&self, peer: &DiscoPublicKey) -> Option<(SocketAddr, Option<u32>)> {
        if self.has_send_path(peer) {
            return None;
        }
        let now = Instant::now();
        // Compare deadlines even after a send error or a ping timeout clears
        // the winning address. Go has no older bestAddr to fall back to
        // (wgengine/magicsock/endpoint.go:1249-1264,1887-1898).
        let (direct, until) = lock(&self.paths)
            .get_mut(peer)
            .map(|p| (p.untrusted_best_addr(now), p.last_trusted()))
            .unwrap_or_default();
        let mut relay = lock(&self.relay_paths);
        if relay.get(peer).and_then(|p| p.last_trusted()) > until {
            relay.last_addr(peer, now).map(|r| (r.addr, Some(r.vni)))
        } else {
            direct.map(|addr| (addr, None))
        }
    }

    /// Send WireGuard datagrams to `peer` on the UDP half of Go's untrusted send: over its trusted
    /// path if it has regained one, else to its last confirmed address, direct or peer relay
    /// ([`untrusted_addr`](Self::untrusted_addr)), else nowhere.
    ///
    /// This is the copy of a packet that also goes over DERP, so it never reports
    /// [`Error::NoPath`]: the DERP copy is the one that must arrive, and a lost copy here asks for
    /// no route change. Go `endpoint.send` likewise returns nil when the DERP send succeeds,
    /// whatever the UDP send did (`endpoint.go:1189-1200`). A send error still marks a bad
    /// endpoint, which clears the address as Go's `noteBadEndpoint` does.
    ///
    /// Being optional, the copy never waits for an underlay socket: with none published (a failed
    /// rebind) or once the socket goes away mid-send, the rest is skipped, so the caller's DERP
    /// hand-off and the receives that share its task are not held up until a rebind succeeds.
    pub async fn send_wireguard_untrusted<P: AsRef<[u8]>>(
        &self,
        peer: &DiscoPublicKey,
        pkts: &[P],
    ) -> Result<(), Error> {
        let mut sock = self.sock.subscribe();
        tokio::select! {
            biased;
            _ = sock.wait_for(Option::is_none) => Ok(()),
            r = self.send_untrusted_copies(peer, pkts) => r,
        }
    }

    async fn send_untrusted_copies<P: AsRef<[u8]>>(
        &self,
        peer: &DiscoPublicKey,
        pkts: &[P],
    ) -> Result<(), Error> {
        let mut first_err = None;
        for p in pkts {
            let r = if self.has_send_path(peer) {
                self.send_wireguard(peer, p.as_ref()).await
            } else if let Some((addr, vni)) = self.untrusted_addr(peer) {
                match vni {
                    None => self.send_direct(peer, addr, p.as_ref()).await,
                    Some(vni) => self.send_via_relay(peer, addr, vni, p.as_ref()).await,
                }
            } else if self.has_send_path(peer) {
                // Trust came back between the two lookups: the trusted path takes the packet.
                self.send_wireguard(peer, p.as_ref()).await
            } else {
                return first_err.map_or(Ok(()), Err);
            };
            if let Err(e) = r
                && !matches!(e, Error::NoPath)
            {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Send a WireGuard datagram to a peer over its confirmed direct path, else over a confirmed
    /// **peer-relay** path.
    ///
    /// The order is upstream's: "Direct connections, e.g. `CallMeMaybe`-signaled, take priority
    /// over `CallMeMaybeVia` paths" (`disco.CallMeMaybeVia`). A relay leg still beats DERP — it is
    /// one UDP hop through a relay a peer named and we handshook with, rather than a round trip
    /// through a DERP region — so it is tried before giving up.
    ///
    /// Fails with [`Error::NoPath`] when neither exists ([`has_send_path`](Self::has_send_path) is
    /// that same predicate). This is deliberately a hard error: the caller keeps the peer on DERP
    /// rather than leaking via a host dial. Both legs go out of the one bound socket, so neither is
    /// a second egress.
    pub async fn send_wireguard(&self, peer: &DiscoPublicKey, data: &[u8]) -> Result<(), Error> {
        if let Some(addr) = self.best_addr(peer) {
            return self.send_direct(peer, addr, data).await;
        }
        let (addr, vni) = self.relay_path(peer).ok_or(Error::NoPath)?;
        self.send_via_relay(peer, addr, vni, data).await
    }

    /// Send one WireGuard datagram back on the UDP path that another one came on.
    ///
    /// This is for a cookie reply, which must reach the sender at the address that it claims, so the
    /// peer's best path does not count. Nothing about the peer's paths changes, whatever the send
    /// does. Fails with [`Error::NoPath`] if the path is gone: this node knows no peer there any more,
    /// or the path is not a UDP one.
    ///
    /// Go hands the reply of an unknown source to that source (`case *lazyEndpoint` in `Conn.Send`,
    /// `wgengine/magicsock/magicsock.go`), and so also the reply to an initiation through a peer relay,
    /// from a known source or not (`receiveIP`). For a direct source that it knows, and for DERP, it
    /// uses the peer's best path.
    pub async fn send_on_path(&self, path: Path, data: &[u8]) -> Result<(), Error> {
        let mut sock = self.sock.subscribe();
        tokio::select! {
            biased;
            // As in `send_wireguard_untrusted`: with no socket, drop it.
            _ = sock.wait_for(Option::is_none) => Ok(()),
            r = self.send_to_source(path, data) => r,
        }
    }

    async fn send_to_source(&self, path: Path, data: &[u8]) -> Result<(), Error> {
        let m = crate::metrics::metrics();
        let sent = match path {
            Path::Direct(addr) => {
                self.peer_for_source(addr).ok_or(Error::NoPath)?;
                let sent = self.send_udp(data, addr).await;
                if matches!(sent, Ok(true)) {
                    crate::metrics::record_udp_batch(m.send_udp, m.send_udp_bytes, &[data]);
                }
                sent
            }
            Path::PeerRelay { relay, vni } => {
                lock(&self.relay_paths)
                    .peer_for_addr(relay, vni, Instant::now())
                    .ok_or(Error::NoPath)?;
                if !self.relay_reply_target_allowed(&relay) {
                    return Err(Error::NoPath);
                }
                let wire = disco::geneve_encap_wireguard(vni, data);
                let sent = self.send_relay_datagram(&wire, relay).await;
                if matches!(sent, Ok(true)) {
                    m.send_peer_relay.inc();
                    m.send_peer_relay_bytes.add(data.len() as i64);
                }
                sent
            }
            Path::Authenticated(_) => return Err(Error::NoPath),
        };
        // A refusal in TCP-443-only mode is not an error, as for every other UDP send.
        sent.map(drop).inspect_err(|_| m.send_udp_error.inc())
    }

    /// The peer that owns a UDP source address. The IPv4 form of an IPv4-mapped address is looked up
    /// first: it is the key that the netmap and the attribution by authenticated data use.
    fn peer_for_source(&self, from: SocketAddr) -> Option<DiscoPublicKey> {
        let a2d = lock(&self.addr_to_disco);
        let canonical = SocketAddr::new(from.ip().to_canonical(), from.port());
        a2d.get(&canonical).or_else(|| a2d.get(&from)).copied()
    }

    /// Send one WireGuard datagram to `peer` through the peer relay at `addr` on `vni`, trusted or
    /// not.
    async fn send_via_relay(
        &self,
        peer: &DiscoPublicKey,
        addr: SocketAddr,
        vni: u32,
        data: &[u8],
    ) -> Result<(), Error> {
        let m = crate::metrics::metrics();
        // Relayed data carries the Geneve WireGuard protocol and never the control bit: the relay
        // server forwards it to the peer rather than terminating it.
        let wire = disco::geneve_encap_wireguard(vni, data);
        let sent = Instant::now();
        match self.send_relay_datagram(&wire, addr).await {
            Ok(true) => {
                m.send_peer_relay.inc();
                m.send_peer_relay_bytes.add(data.len() as i64);
                Ok(())
            }
            // Refused by the same gate — a relay leg is UDP too, and in Go it goes through the very
            // same `sendUDP` chokepoint (its `isGeneveEncap` argument changes the framing, not the
            // refusal). Same silent shape as the direct leg above.
            Ok(false) => Ok(()),
            Err(e) => {
                if is_bad_endpoint_error(&e) {
                    lock(&self.relay_paths).note_bad_endpoint(
                        peer,
                        addr,
                        vni,
                        sent,
                        Instant::now(),
                    );
                }
                m.send_udp_error.inc();
                Err(e)
            }
        }
    }

    /// Send a batch of WireGuard datagrams to `peer`: [`send_wireguard`](Self::send_wireguard) for
    /// each, except that on a direct path with a connected socket and batched I/O enabled they go
    /// out in as few `sendmsg_x` calls as possible. A packet the batch path couldn't send falls back
    /// to the per-packet path. Errors are as for `send_wireguard`: with [`Error::NoPath`] the rest
    /// of the batch goes to the peer's last address if it has one, else is dropped
    /// (fail-closed), and the caller asks the route layer to move the peer to DERP. A packet too large
    /// for the path goes over DERP alone ([`subscribe_derp_handoff`](Self::subscribe_derp_handoff)),
    /// and the rest of the batch stays on the path.
    pub async fn send_wireguard_batch<P: AsRef<[u8]>>(
        &self,
        peer: &DiscoPublicKey,
        pkts: &[P],
    ) -> Result<(), Error> {
        let mut rest = pkts;
        if pkts.len() > 1
            && !self.only_tcp_443()
            && let Some(addr) = self.best_addr(peer)
        {
            // Only an open connected socket batches; the bytes that open one are counted per
            // packet by `send_udp`, once each is sent.
            let connected = {
                let mut c = lock(&self.connected);
                if c.batched_io() {
                    c.socket_for(addr)
                } else {
                    None
                }
            };
            if let Some(c) = connected {
                let sent = crate::batch::send(&c, pkts).await;
                if sent > 0 {
                    self.note_udp_activity(peer);
                    lock(&self.connected).note_send_result(addr, &c, true);
                    let m = crate::metrics::metrics();
                    crate::metrics::record_udp_batch(m.send_udp, m.send_udp_bytes, &pkts[..sent]);
                }
                rest = &pkts[sent..];
            }
        }
        for (i, p) in rest.iter().enumerate() {
            match self.send_wireguard(peer, p.as_ref()).await {
                Ok(()) => {}
                // No trusted path, direct or peer relay: report it so the caller moves the peer to
                // DERP. Until that route change lands, the rest of the batch goes over DERP
                // ([`subscribe_derp_handoff`](Self::subscribe_derp_handoff)) and to the peer's last
                // address, direct or peer relay, if it still has one, as Go sends one packet to both
                // (`endpoint.go:635-652,1150-1158,1189-1200`).
                Err(Error::NoPath) => {
                    self.hand_to_derp(peer, &rest[i..]);
                    if self.untrusted_addr(peer).is_some() {
                        tracing::trace!(%peer, "trusted path lapsed, sending to the last address");
                        if let Err(e) = self.send_wireguard_untrusted(peer, &rest[i..]).await {
                            tracing::trace!(%peer, error = %e, "sending to the last address");
                        }
                    } else {
                        tracing::trace!(%peer, "no trusted direct or peer-relay path, dropping");
                    }
                    return Err(Error::NoPath);
                }
                // Larger than the path carries unfragmented, which peer path MTU discovery asked
                // for. The path stays, and smaller packets still use it, but this one can only
                // arrive over DERP. Go drops it.
                Err(Error::Io(e)) if self.peer_mtu_enabled() && crate::peer_mtu::is_too_big(&e) => {
                    tracing::trace!(%peer, len = p.as_ref().len(), "too large for the path, using DERP");
                    self.hand_to_derp(peer, &rest[i..=i]);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Receive the next WireGuard datagram, handling any disco traffic inline.
    ///
    /// This loops internally: disco pings are answered with pongs, disco pongs update path
    /// state, and the first non-disco (WireGuard) datagram is returned. Returns `Ok(None)`
    /// only if the socket is closed.
    pub async fn recv_data(&self) -> Result<Option<ReceivedData>, Error> {
        let mut state = self.connected_rx.lock().await;
        loop {
            if let Some(data) = state.ready.pop_front() {
                return Ok(Some(data));
            }
            if let Some(error) = state.pending_error.take() {
                return Err(error);
            }
            self.fill_receive(&mut state).await?;
            if let Some(datagram) = state.pending.pop_front()
                && let Some(data) = self
                    .demux_received(datagram, state.pending_generation)
                    .await?
            {
                return Ok(Some(data));
            }
        }
    }

    /// Receive at most one kernel/pump batch. Empty results mean control traffic was consumed.
    /// Unprocessed datagrams live in the socket, so cancelling this future retains the tail.
    pub async fn recv_data_batch(&self) -> Result<Vec<ReceivedData>, Error> {
        let mut state = self.connected_rx.lock().await;
        if state.ready.is_empty() {
            if let Some(error) = state.pending_error.take() {
                return Err(error);
            }
            self.fill_receive(&mut state).await?;
        }
        let generation = state.pending_generation;
        demux_receive_batch(&mut state, |datagram| {
            self.demux_received(datagram, generation)
        })
        .await
    }

    /// Wait for the next kernel batch (or connected-socket batch) and queue it in `pending`.
    /// Returns with nothing queued when [`set_peer_mtu`](Self::set_peer_mtu) changes the buffer size,
    /// or when a [`rebind`](Self::rebind) takes the socket away, while this is parked on it: the clone is dropped on the way out (so the socket can close and its
    /// port be bound again), the caller loops, and the next call waits for the new socket to be
    /// published and then on it. The socket is read through the same receiver the select watches,
    /// so a rebind that lands between the read and the select is a wake-up, never missed.
    ///
    /// The source of an IPv4 datagram on an IPv6 socket is IPv4-mapped. It becomes a plain address
    /// here, at the read, because paths, relays and trust are keyed by plain addresses (Go
    /// `RebindingUDPConn.ReadBatch`, `wgengine/magicsock/rebinding_conn.go:175`).
    async fn fill_receive(&self, state: &mut ReceiveState) -> Result<(), Error> {
        if !state.pending.is_empty() {
            return Ok(());
        }
        let mut rebound = self.sock.subscribe();
        let BoundSocket {
            udp: sock,
            generation,
            ..
        } = Self::bound_socket(&mut rebound).await;
        // Read after the subscription: a later change of the size wakes the select below.
        let recv_len = self.recv_len();
        if let Some(receiver) = &mut state.receiver {
            receiver.resize(recv_len);
            let (batch, shared, received_on) = tokio::select! {
                r = receiver.recv(&sock, None) => match r {
                    Ok(mut batch) => {
                        for (_, from) in &mut batch {
                            *from = unmap_socket_addr(*from);
                        }
                        (crate::receive_batch::Received::Batch(batch), true, generation)
                    }
                    Err(e) => {
                        drop(sock);
                        self.note_read_error(&e, generation);
                        return Err(e.into());
                    }
                },
                Some((batch, gen_id)) = state.connected.recv() => (batch, false, gen_id),
                _ = rebound.changed() => return Ok(()),
            };
            if shared {
                self.note_shared_recv(&batch);
            }
            // No await between consuming the kernel/channel batch and saving its tail.
            state.pending_generation = received_on;
            state.pending.extend(batch);
        } else {
            let buf = &mut state.ordinary_buffer;
            crate::receive_batch::resize(buf, recv_len);
            let (batch, shared, received_on) = tokio::select! {
                r = sock.recv_from(buf) => match r {
                    Ok((n, from)) => {
                        let datagram = (PacketMut::from(&buf[..n]), unmap_socket_addr(from));
                        (crate::receive_batch::Received::One(datagram), true, generation)
                    }
                    Err(e) => {
                        drop(sock);
                        self.note_read_error(&e, generation);
                        return Err(e.into());
                    }
                },
                Some((batch, gen_id)) = state.connected.recv() => (batch, false, gen_id),
                _ = rebound.changed() => return Ok(()),
            };
            if shared {
                self.note_shared_recv(&batch);
            }
            state.pending_generation = received_on;
            state.pending.extend(batch);
        }
        Ok(())
    }

    /// Tell the connected sockets which addresses the shared socket heard from, so one that
    /// receives nothing while its peer is heard here goes back to the shared socket.
    fn note_shared_recv(
        &self,
        batch: &crate::receive_batch::Received<crate::receive_batch::Datagram>,
    ) {
        if !self.connected_sockets {
            return;
        }
        let mut c = lock(&self.connected);
        if !c.any_ready() {
            return;
        }
        let now = Instant::now();
        match batch {
            crate::receive_batch::Received::One((_, from)) => c.note_shared_recv(*from, now),
            crate::receive_batch::Received::Batch(datagrams) => {
                for (_, from) in datagrams {
                    c.note_shared_recv(*from, now);
                }
            }
        }
    }

    #[cfg(test)]
    async fn demux_datagram(
        &self,
        datagram: crate::receive_batch::Datagram,
    ) -> Result<Option<ReceivedData>, Error> {
        self.demux_received(datagram, self.socket_generation())
            .await
    }

    async fn demux_received(
        &self,
        (mut buf, from): crate::receive_batch::Datagram,
        generation: u64,
    ) -> Result<Option<ReceivedData>, Error> {
        buf.truncate(self.recv_len());
        let datagram = &mut buf[..];
        // Active-STUN demux: a Binding Success Response to a request we sent on this same
        // socket. Checked before the disco demux because STUN and disco share this one socket;
        // only a response matching an in-flight transaction id is consumed here (fail-closed),
        // anything else falls through to the disco/data demux below.
        if crate::stun::looks_like_stun_success(datagram)
            && (self.netcheck.deliver(datagram, Instant::now())
                || self.handle_stun_response(from, datagram))
        {
            return Ok(None);
        }

        // Peer-relay demux, before the naked-disco check: a Geneve header means this
        // datagram arrived over a UDP relay leg. Mirrors Go's `packetLooksLike` ordering
        // (STUN, then Geneve, then naked disco, then naked WireGuard) — `geneve_prefix`
        // returns `None` for anything that could still be a naked frame, so a naked
        // datagram falls through to the checks below exactly as before.
        if let Some((vni, kind, offset)) = disco::geneve_prefix(datagram) {
            match kind {
                GeneveKind::Disco { control } => {
                    self.handle_relay_disco_on(
                        &mut datagram[offset..],
                        from,
                        vni,
                        control,
                        generation,
                    )
                    .await;
                    return Ok(None);
                }
                GeneveKind::WireGuard => {
                    // Attribute by (relay address, VNI): a relay endpoint is only ever
                    // confirmed for one peer, and an unrecognized pair is dropped rather than
                    // guessed at.
                    let from_disco =
                        lock(&self.relay_paths).peer_for_addr(from, vni, Instant::now());
                    let Some(from_disco) = from_disco else {
                        tracing::trace!(
                            %from,
                            vni,
                            "dropping relayed data from an unknown relay endpoint"
                        );
                        return Ok(None);
                    };
                    let m = crate::metrics::metrics();
                    m.recv_data_peer_relay.inc();
                    let payload = &datagram[offset..];
                    m.recv_data_peer_relay_bytes.add(payload.len() as i64);
                    return Ok(Some(ReceivedData {
                        from_disco,
                        from_addr: from,
                        relay_vni: Some(vni),
                        data: {
                            buf.truncate_front(offset);
                            buf
                        },
                    }));
                }
            }
        }

        if !disco::looks_like_disco(datagram) {
            // WireGuard data: attribute it to the peer that owns this source address.
            let Some(from_disco) = self.peer_for_source(from) else {
                self.hand_off_unattributed(from, buf);
                return Ok(None);
            };

            // Silent disco's compensating half: this datagram is evidence the best path is
            // alive, and with the heartbeat suppressed it is the only such evidence there is.
            self.note_data_recv_activity(&from_disco, from);
            self.note_udp_activity(&from_disco);

            let m = crate::metrics::metrics();
            m.recv_data_udp.inc();
            m.recv_data_bytes_udp.add(datagram.len() as i64);

            return Ok(Some(ReceivedData {
                from_disco,
                from_addr: from,
                relay_vni: None,
                data: buf,
            }));
        }

        // Disco control traffic: handle it and keep looping for data.
        match disco::open(&self.our_disco, datagram) {
            Ok(msg) => self.handle_disco(msg, from).await?,
            Err(e) => tracing::trace!(error = %e, %from, "ignoring undecodable disco datagram"),
        }
        Ok(None)
    }

    /// Handle a disco frame relayed to us over DERP (not received on the UDP socket).
    ///
    /// A DERP-relayed frame has **no real UDP source address**, so it must never reach the parts
    /// of `MagicSock::handle_disco` that learn a source address from `from` or send to it — doing
    /// so would emit a host-sourced probe to a bogus/unsanitized address. It does have an
    /// authenticated source *node key* (the DERP server only delivers frames from a client that
    /// proved it holds that key) and the region it arrived on, carried in `src`. We act on three
    /// messages — two of which, upstream, may arrive *no other* way (which is why `handle_disco`
    /// drops both call-me-maybes on the UDP socket):
    ///
    /// - [`Inbound::CallMeMaybe`] is handled by [`add_peer_endpoints`](Self::add_peer_endpoints)
    ///   (peer-supplied candidate endpoints, each sanitized by `is_learnable_candidate` before it
    ///   can become a ping target) followed by an immediate
    ///   [`send_pings_to_peer_now`](Self::send_pings_to_peer_now) — those pings go to the sanitized
    ///   candidate set over the real UDP socket (the proper hole-punch target), never to the
    ///   nonexistent relay source.
    /// - [`Inbound::CallMeMaybeVia`] starts a peer-relay bind handshake against the relay server
    ///   the peer named, whose relay addresses go through the same sanitizer.
    /// - [`Inbound::AllocateUdpRelayEndpointsResponse`] answers an allocation request we sent to a
    ///   relay server; see `MagicSock::handle_allocate_response`.
    /// - [`Inbound::Ping`] is answered with a pong addressed to `src.node_key` over DERP (upstream
    ///   `Conn.handlePingLocked` with a non-zero `derpNodeSrc`); see
    ///   `MagicSock::answer_derp_ping`. Nothing is learned from it.
    ///
    /// Everything else is dropped: a Pong has no meaning without a matching ping we sent on this
    /// path, and the bind-handshake messages are only meaningful inside the Geneve framing of a
    /// real relay leg.
    ///
    /// `frame` is decrypted in place. The frame is always consumed (a frame carrying the disco
    /// magic is never WireGuard data), so the caller must not forward it to the dataplane; a
    /// [`RelayedDisco::Reply`] additionally asks the caller to send a frame back over DERP.
    ///
    /// `src.node_key` is the **node key of the DERP connection the frame was delivered on** — Go's
    /// `derpNodeSrc`, taken from the relay server's `recvPacket` source, not from anything inside
    /// the frame. Go's zero `derpNodeSrc` — a sender we cannot name, e.g. one absent from the
    /// current netmap — has no representation here: the caller cannot build a [`DerpSource`]
    /// without a node key, so such a batch never reaches this function at all (see
    /// `ts_runtime::multiderp::run_derp_once`). Three upstream admission checks are built on it:
    ///
    /// - **Sender binding.** The disco key that sealed the message must be one of the *sending
    ///   node's* known disco keys, which is what the binding verifier answers when it is given a
    ///   node key (Go `endpoint.checkAndUpdateDiscoKey`, reached after `endpointForNodeKey`;
    ///   "from peer via DERP whose netmap discokey != disco source"). Membership alone is not
    ///   enough: without the binding, anyone holding a peer's DERP connection could replay a
    ///   CallMeMaybe sealed by *another* member and steer this node's host socket at endpoints that
    ///   member never advertised. The Ping arm requires the same binding before it pongs; see
    ///   `MagicSock::answer_derp_ping`.
    /// - **Relay capability**, for `CallMeMaybeVia` only: the sending node's netmap capability
    ///   version must clear Go's peer-relay floor
    ///   ([`CapabilityVersion::is_relay_capable`], `magicsock.capVerIsRelayCapable`), else the
    ///   message is ignored ("is not known to be relay capable"). See
    ///   `MagicSock::derp_sender_is_relay_capable`.
    ///
    /// Together these close an amplification/poisoning vector: without them, anyone who learns a
    /// victim disco key could relay a CallMeMaybe over DERP and steer the victim's host socket to
    /// disco-ping attacker-chosen public addresses every cadence. With no verifier (or no
    /// capability lookup) installed we fail closed (drop), mirroring `MagicSock::handle_disco`.
    pub async fn handle_relayed_disco(&self, frame: &mut [u8], src: DerpSource) -> RelayedDisco {
        // Go's `derpNodeSrc`, the one identity a CallMeMaybe{Via} can be bound to.
        let derp_node_src = &src.node_key;
        match disco::open(&self.our_disco, frame) {
            Ok(Inbound::Ping { sender, tx_id, .. }) => self.answer_derp_ping(sender, tx_id, src),
            Ok(Inbound::CallMeMaybe { sender, endpoints }) => {
                let m = crate::metrics::metrics();
                if self.call_me_maybe_sender_allowed(&sender, derp_node_src) {
                    m.disco_call_me_maybe_recv.inc();
                    self.add_peer_endpoints(sender, endpoints);
                    // Force an immediate ping of every candidate, bypassing the 5s discovery floor.
                    // The relayed CallMeMaybe is the canonical hard-NAT hole-punch: both peers are
                    // behind NAT, so this "ping me now" signal arriving over DERP is precisely when
                    // a prompt simultaneous-open matters most. Non-fatal on send error (the periodic
                    // prober retries while the peer is active); the frame is still consumed either
                    // way.
                    //
                    // Not gated on activity, and it does not make the peer active: Go's
                    // `handleCallMeMaybe` pings an idle endpoint too, but leaves `lastSendExt` (and
                    // so the heartbeat) alone.
                    if let Err(e) = self.send_pings_to_peer_now(&sender).await {
                        tracing::debug!(error = %e, "relayed call-me-maybe immediate ping failed");
                    }
                } else {
                    m.disco_call_me_maybe_recv_rejected.inc();
                }
                RelayedDisco::Consumed
            }
            Ok(Inbound::CallMeMaybeVia { sender, endpoint }) => {
                // An offer is dropped when this node is not a relay client
                // (`magicsock.go:2473-2479`). Then Go's order within the Via arm: the sending node
                // must be relay capable before its disco binding is even looked at.
                if self.relay_client_enabled()
                    && self.derp_sender_is_relay_capable(derp_node_src)
                    && self.call_me_maybe_sender_allowed(&sender, derp_node_src)
                {
                    self.start_relay_handshake(sender, endpoint).await;
                } else {
                    crate::metrics::metrics()
                        .disco_call_me_maybe_via_recv_rejected
                        .inc();
                }
                RelayedDisco::Consumed
            }
            Ok(Inbound::AllocateUdpRelayEndpointsResponse {
                sender,
                generation,
                endpoint,
            }) => {
                self.handle_allocate_response(sender, generation, endpoint, derp_node_src)
                    .await;
                RelayedDisco::Consumed
            }
            Ok(Inbound::Pong { sender, tx_id, .. }) => {
                crate::metrics::metrics().disco_pong_recv.inc();
                // Fast path: skip verifier and lock when no on-demand DERP ping is waiting.
                if self.derp_ping_waiter_count.load(Ordering::Relaxed) == 0 {
                    return RelayedDisco::Consumed;
                }
                // Match against an in-flight on-demand DERP ping we sent (Go
                // `endpoint.handlePongConnLocked` when `isDerp`, `endpoint.go:1956-2018`).
                // Never touches `self.paths` (no path promotion or reflexive harvesting).
                // Fail closed when no binding verifier is installed (matching `answer_derp_ping`).
                let bound = match self.binding_verifier.as_ref() {
                    Some(verify) => verify(&sender, Some(&src.node_key)),
                    None => {
                        self.warn_no_verifier_once();
                        false
                    }
                };
                if bound {
                    let matched = {
                        let mut waiters = lock(&self.derp_ping_waiters);
                        match waiters.get(&tx_id) {
                            Some(p) if p.peer == sender && p.region_id == src.region_id => {
                                let removed = waiters.remove(&tx_id);
                                if removed.is_some() {
                                    self.derp_ping_waiter_count.fetch_sub(1, Ordering::Relaxed);
                                }
                                removed
                            }
                            _ => None,
                        }
                    };
                    if let Some(pending) = matched {
                        let rtt = Instant::now().saturating_duration_since(pending.sent_at);
                        let _ = pending.tx.send(rtt);
                    }
                }
                RelayedDisco::Consumed
            }
            Ok(Inbound::AllocateUdpRelayEndpointsRequest {
                sender,
                client_disco,
                generation,
            }) => {
                // Go `wgengine/magicsock/magicsock.go:2559-2619`:
                // 1. Sender must be a known peer whose netmap disco key binds to `derpNodeSrc`.
                // 2. Sender's disco key must be one of the two requested `client_disco` keys.
                // 3. The runtime's handler checks `tailscale.com/cap/relay` and allocates on the
                //    local `UdpRelayServer`.
                if !self.call_me_maybe_sender_allowed(&sender, derp_node_src) {
                    return RelayedDisco::Consumed;
                }
                if sender != client_disco[0] && sender != client_disco[1] {
                    tracing::debug!(
                        %sender,
                        node = %derp_node_src,
                        "dropping AllocateUDPRelayEndpointRequest: client_disco does not contain sender"
                    );
                    return RelayedDisco::Consumed;
                }
                let handler = lock(&self.relay_alloc_handler).clone();
                let Some(handler) = handler else {
                    return RelayedDisco::Consumed;
                };
                let Some(endpoint) = handler(*derp_node_src, sender, client_disco).await else {
                    return RelayedDisco::Consumed;
                };
                match disco::seal_allocate_response(&self.our_disco, &sender, generation, &endpoint)
                {
                    Ok(frame) => RelayedDisco::Reply {
                        to: src.node_key,
                        frame,
                    },
                    Err(e) => {
                        tracing::debug!(error = %e, "failed to seal AllocateUDPRelayEndpointResponse");
                        RelayedDisco::Consumed
                    }
                }
            }
            Ok(other) => {
                // A relayed Pong or a bind-handshake message: deliberately dropped (see the method
                // docs). It was still a valid disco frame, so report it consumed and keep it off
                // the dataplane.
                tracing::trace!(
                    ?other,
                    "dropping disco frame relayed over DERP that is not a ping or call-me-maybe"
                );
                RelayedDisco::Consumed
            }
            Err(e) => {
                tracing::trace!(error = %e, "ignoring undecodable relayed disco frame");
                // Looked like disco but did not open: drop it (do not forward as data). A frame
                // carrying the disco magic prefix is not WireGuard data.
                RelayedDisco::Consumed
            }
        }
    }

    /// Install or clear the handler that answers inbound `AllocateUDPRelayEndpointRequest` frames
    /// arriving over DERP (Go `Conn.allocRelayEndpointPub` -> `relayserver.extension.onAllocReq`).
    pub fn set_relay_alloc_handler(&self, handler: Option<RelayAllocHandler>) {
        *lock(&self.relay_alloc_handler) = handler;
    }

    /// Answer a disco ping that arrived over DERP (upstream `Conn.handlePingLocked`,
    /// `wgengine/magicsock/magicsock.go`, reached from `processDERPReadResult` with `derpNodeSrc`
    /// set to the frame's source node key).
    ///
    /// This is how a peer's `tailscale ping` gets its "pong from … via DERP(region)" while the two
    /// nodes have no direct path. Upstream sends `Pong{TxID, Src: 127.3.3.40:<region>}` to
    /// `derpNodeSrc` over that DERP region, and so do we: the reply is returned to the region
    /// runner that delivered the ping, which sends it on the same connection.
    ///
    /// Admission is the same disco<->node-key binding the direct arm requires, checked against the
    /// **DERP source node key** rather than the key the ping claims. That source key is
    /// authenticated by the DERP server and is the one upstream's `unambiguousNodeKeyOfPingLocked`
    /// trusts first; upstream then pongs only when `derpNodeSrc` is a known peer. Asking the
    /// verifier whether the netmap binds the sender's disco key to that node key covers both: a
    /// node key that is not a current peer, or a peer relaying a ping sealed under another peer's
    /// disco key, gets no pong. The ping's own `claimed_node_key` is not consulted — the DERP
    /// source is stronger evidence of the same fact. With no verifier installed we fail closed.
    ///
    /// No candidate path is learned: a DERP frame has no UDP source, and the pong goes to a node
    /// key, never to an address. A Geneve-encapsulated ping over DERP (which upstream refuses)
    /// never gets here, because the DERP demux only hands over frames that start with the disco
    /// magic; see `ts_runtime::multiderp::demux_relayed_disco`.
    fn answer_derp_ping(
        &self,
        sender: DiscoPublicKey,
        tx_id: disco::TxId,
        src: DerpSource,
    ) -> RelayedDisco {
        let m = crate::metrics::metrics();
        let bound = match self.binding_verifier.as_ref() {
            Some(verify) => verify(&sender, Some(&src.node_key)),
            None => {
                self.warn_no_verifier_once();
                false
            }
        };
        if !bound {
            tracing::debug!(
                node_key = %src.node_key,
                region_id = src.region_id,
                "dropping disco ping over DERP: source node key not bound to sender disco key"
            );
            m.disco_ping_recv_rejected.inc();
            return RelayedDisco::Consumed;
        }

        m.disco_ping_recv.inc();
        // Upstream builds the DERP source as `netip.AddrPortFrom(DerpMagicIPAddr,
        // uint16(regionID))`, truncating the region id to the port width; so do we.
        let pong_src = SocketAddr::from((DERP_MAGIC_IP, src.region_id as u16));
        match disco::seal_pong(&self.our_disco, &sender, tx_id, pong_src) {
            Ok(frame) => RelayedDisco::Reply {
                to: src.node_key,
                frame,
            },
            Err(e) => {
                tracing::debug!(error = %e, "sealing pong for disco ping over DERP failed");
                RelayedDisco::Consumed
            }
        }
    }

    // -------------------------------------------------------------------------------------
    // Peer relay (upstream `net/udprelay` + `wgengine/magicsock/relaymanager.go`).
    // -------------------------------------------------------------------------------------

    /// Act on a `CallMeMaybeVia`: validate the relay endpoint the peer named, then open the bind
    /// handshake by sending a [`BindUdpRelayEndpoint`][ts_disco_protocol::BindUdpRelayEndpoint] to
    /// every acceptable relay address.
    ///
    /// The message is authenticated (sealed with the peer's disco key) but its *contents* are
    /// entirely peer-chosen, so three gates run before a single packet leaves the host socket:
    ///
    /// 1. **The endpoint must be for this pair.** `client_disco` must be exactly {our disco key,
    ///    the sender's}. A relay server only carries traffic for the two keys it was told about,
    ///    so any other pair is a peer trying to make us handshake against an endpoint that is not
    ///    ours.
    /// 2. **Every relay address must pass [`is_pingable_candidate`](Self::is_pingable_candidate)**
    ///    — stricter than the filter a `CallMeMaybe` endpoint goes through. Without it a peer
    ///    could name `127.0.0.1:*` or an RFC 1918 address and have us emit host-sourced probes into
    ///    the local network. If nothing survives, we do nothing and the peer stays on DERP. This
    ///    gate is **deliberately stricter than upstream**, which sends a bind message to every
    ///    advertised `AddrPort` that is merely non-zero; see
    ///    [`relay_addr_allowed`](Self::relay_addr_allowed) for why it is kept, and for what it
    ///    costs in interop. Because it is a divergence with a real interop cost, it is counted
    ///    (`magicsock_peer_relay_addr_refused`, and
    ///    `magicsock_peer_relay_endpoint_all_addrs_refused` when nothing survived) and warned about
    ///    once per socket, rather than dropping the endpoint silently.
    /// 3. **The allocation must supersede what we have.** Upstream orders competing allocations for
    ///    a peer pair by the relay server's Lamport id; an older or equal id is stale.
    ///
    /// A failure at any gate is silent to the peer and costs only a relay path we would have had.
    async fn start_relay_handshake(&self, peer: DiscoPublicKey, endpoint: RelayServerEndpoint) {
        let m = crate::metrics::metrics();
        // A relay server always has a nonzero disco key, so this endpoint is malformed or
        // hostile (Go drops it on the shared path, `relaymanager.go:748-757`).
        if endpoint.server_disco == DiscoPublicKey::default() {
            tracing::debug!(%peer, "dropping relay endpoint with a zero server disco key");
            m.disco_call_me_maybe_via_recv_rejected.inc();
            return;
        }
        if !endpoint.is_for_pair(&self.our_disco.public_key(), &peer) {
            tracing::debug!(
                %peer,
                "dropping call-me-maybe-via: relay endpoint was not allocated for this pair"
            );
            m.disco_call_me_maybe_via_recv_rejected.inc();
            return;
        }

        let mut refused: Vec<SocketAddr> = Vec::new();
        let addrs: Vec<SocketAddr> = endpoint
            .addr_ports
            .iter()
            .copied()
            .filter(|addr| {
                let ok = self.relay_addr_allowed(addr);
                if !ok {
                    tracing::debug!(%addr, "dropping non-pingable relay candidate address");
                    refused.push(*addr);
                }
                ok
            })
            .collect();
        if !refused.is_empty() {
            m.peer_relay_addr_refused.add(refused.len() as i64);
        }
        if addrs.is_empty() {
            // Distinguish the two ways of arriving here. An endpoint that advertised nothing
            // usable *to us* because the class filter took it all is this fork's divergence from
            // upstream, and it is the one an operator running a self-hosted relay server needs to
            // be told about; an endpoint that advertised no addresses at all is refused by
            // upstream too (its `sentBindAny` stays false) and needs no special signal.
            if !refused.is_empty() {
                m.peer_relay_endpoint_all_addrs_refused.inc();
                self.warn_relay_addrs_all_refused_once(&peer, &refused);
            }
            m.disco_call_me_maybe_via_recv_rejected.inc();
            return;
        }

        let vni = endpoint.vni;
        let server = endpoint.server_disco;
        let generation = self.next_handshake_generation();
        let endpoint = RelayServerEndpoint {
            addr_ports: addrs.clone(),
            ..endpoint
        };
        {
            let mut relay = lock(&self.relay_paths);
            if !relay.insert(peer, endpoint, generation) {
                tracing::trace!(%peer, "ignoring superseded relay endpoint allocation");
                m.disco_call_me_maybe_via_recv_rejected.inc();
                return;
            }
        }
        m.disco_call_me_maybe_via_recv.inc();

        // The bind message is sealed to the RELAY SERVER's disco key, not the peer's: this leg of
        // the handshake is between us and the server. `challenge` is meaningless here and upstream
        // sends it zeroed, purely so all three handshake messages are the same length.
        let common = RelayHandshakeCommon {
            vni,
            generation,
            remote_key: peer,
            challenge: [0u8; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
        };
        for addr in addrs {
            // Sealed per address rather than once: a fresh nonce per datagram, matching upstream,
            // which calls `sendDiscoMessage` once per candidate.
            let frame = match disco::seal_relay_bind(&self.our_disco, &server, common) {
                Ok(frame) => frame,
                Err(e) => {
                    tracing::debug!(error = %e, "sealing relay bind message");
                    continue;
                }
            };
            // Control bit set: this message terminates *on* the relay server rather than being
            // forwarded through it.
            let wire = disco::geneve_encap_disco(vni, true, &frame);
            if let Err(e) = self.send_relay_datagram(&wire, addr).await {
                tracing::debug!(error = %e, %addr, "sending relay bind message");
            }
        }
    }

    #[cfg(test)]
    async fn handle_relay_disco(
        &self,
        frame: &mut [u8],
        from: SocketAddr,
        vni: u32,
        control: bool,
    ) {
        self.handle_relay_disco_on(frame, from, vni, control, self.socket_generation())
            .await;
    }

    /// Handle a Geneve-encapsulated disco frame arriving on the underlay socket — the peer-relay
    /// leg.
    ///
    /// `control` is the Geneve control bit and is load-bearing, not advisory: upstream sets it
    /// only on the bind-handshake messages, so it is what tells a relayed ping/pong apart from a
    /// message the relay server itself terminated. A challenge without it, or a ping with it, is
    /// framing that no upstream sender produces, and is dropped rather than guessed at.
    ///
    /// `frame` is the inner disco frame (the Geneve header already stripped) and is decrypted in
    /// place. `from` is taken as given, exactly as upstream's `relayManager.handleRxDiscoMsg`
    /// takes `src.ap`; the one restriction this fork adds is on the *reply*, not on the datagram
    /// — see [`relay_reply_target_allowed`](Self::relay_reply_target_allowed).
    ///
    /// Errors are logged and swallowed rather than returned: the reply this handler emits goes to
    /// a *peer-supplied* relay address, so a transient send failure there must not propagate out of
    /// `recv_data` and take the whole receive pump — and with it every peer's direct path — down.
    async fn handle_relay_disco_on(
        &self,
        frame: &mut [u8],
        from: SocketAddr,
        vni: u32,
        control: bool,
        generation: u64,
    ) {
        let msg = match disco::open(&self.our_disco, frame) {
            Ok(msg) => msg,
            Err(e) => {
                tracing::trace!(error = %e, %from, "ignoring undecodable relayed disco datagram");
                return;
            }
        };
        // The restriction is on the branches that put a datagram back on the wire at `from`, and
        // only those. Message class decides: a challenge is answered and then pinged at `from`, a
        // relayed ping is ponged at `from`, so for those two `from` is a host-sourced send target
        // chosen by whoever wrote the source field. A pong sends nothing and is taken as given.
        let handled = match msg {
            Inbound::BindUdpRelayEndpointChallenge { sender, common } if control => {
                if !self.relay_reply_target_allowed(&from) {
                    return;
                }
                self.handle_relay_challenge(sender, common, from, vni).await
            }
            Inbound::Ping {
                sender,
                claimed_node_key,
                tx_id,
            } if !control => {
                if !self.relay_reply_target_allowed(&from) {
                    return;
                }
                self.handle_relay_ping(sender, claimed_node_key, tx_id, from, vni)
                    .await
            }
            Inbound::Pong { sender, tx_id, .. } if !control => {
                self.handle_relay_pong(sender, tx_id, from, vni, generation);
                Ok(())
            }
            other => {
                tracing::trace!(
                    ?other,
                    %from,
                    control,
                    "dropping unexpected message on the peer-relay leg"
                );
                Ok(())
            }
        };
        if let Err(e) = handled {
            tracing::debug!(error = %e, %from, "handling a peer-relay disco message");
        }
    }

    /// Answer a relay server's [`BindUdpRelayEndpointChallenge`][ts_disco_protocol::BindUdpRelayEndpointChallenge]
    /// and immediately ping the peer through the endpoint.
    ///
    /// Three checks before we answer, all upstream's (`relayManager`'s `handleRxDiscoMsgRunLoop` and
    /// `validateVNIAndRemoteKey`): the VNI sealed inside the challenge must equal the one in the
    /// cleartext Geneve header — they can only differ if that header was tampered with or mangled —
    /// the challenge's generation must be this handshake's, and its `remote_key` must name the peer
    /// whose handshake this is. A rejected challenge leaves the handshake open for the current one.
    /// A repeat challenge after we have already answered is ignored, so a server that retransmits
    /// cannot make us re-ping.
    ///
    /// The answer echoes the server's challenge but otherwise carries **our** handshake fields
    /// (our generation, our VNI, the peer's key), exactly as upstream builds it. The ping that
    /// follows is sealed to the *peer*, not the server — the server cannot open it; it forwards it.
    async fn handle_relay_challenge(
        &self,
        server: DiscoPublicKey,
        challenge: RelayHandshakeCommon,
        from: SocketAddr,
        vni: u32,
    ) -> Result<(), Error> {
        if challenge.vni != vni {
            tracing::debug!(
                %from,
                "dropping relay challenge: sealed VNI does not match the Geneve header"
            );
            return Ok(());
        }

        let answer = {
            let mut relay = lock(&self.relay_paths);
            let Some((peer, key)) = relay.handshake_for_server(&server, vni) else {
                tracing::trace!(%from, "dropping relay challenge for an unknown handshake");
                return Ok(());
            };
            let (_, _, generation) = key;
            if challenge.generation != generation {
                tracing::debug!(%from, vni, "dropping relay challenge: stale generation");
                return Ok(());
            }
            // Another handshake already owns `(from, vni)`: Go leaves both alone and discards the
            // challenge (`relaymanager.go:625-631`), since a ping or pong from there could then
            // belong to either.
            if relay.bound_elsewhere(from, vni, key, Instant::now()) {
                tracing::debug!(%from, vni, "dropping relay challenge: source bound to another handshake");
                return Ok(());
            }
            let Some(path) = relay.path_mut(&peer, key) else {
                return Ok(());
            };
            if challenge.remote_key != peer {
                tracing::debug!(%from, "dropping relay challenge: mismatching remote key");
                return Ok(());
            }
            if path.state >= HandshakeState::AnswerSent {
                return Ok(());
            }
            path.note_answered(from);
            (
                (peer, key),
                RelayHandshakeCommon {
                    vni,
                    generation: path.generation,
                    remote_key: peer,
                    challenge: challenge.challenge,
                },
            )
        };
        let ((peer, key), common) = answer;

        let frame = disco::seal_relay_bind_answer(&self.our_disco, &server, common)?;
        let wire = disco::geneve_encap_disco(vni, true, &frame);
        self.send_relay_datagram(&wire, from).await?;

        // The binding is now established as far as the server is concerned; a ping/pong with the
        // peer through it is what proves the whole path actually carries traffic.
        self.send_relay_ping(peer, key, from).await?;
        Ok(())
    }

    /// Handle a disco ping that arrived through a relay endpoint.
    ///
    /// Same disco<->node-key binding check as a direct ping — a peer must not open a path under a
    /// node key that is not its own — plus one extra gate: the sender must be a peer we already
    /// have a relay handshake with on this VNI. Without that, anyone able to reach our socket could
    /// make us emit a Geneve-framed pong to an address of their choosing.
    ///
    /// Unlike the direct path this deliberately does **not** learn `from` as a candidate endpoint:
    /// `from` is the *relay server's* address, and adding it to [`PeerPaths`] would make us send
    /// naked disco and naked WireGuard to a relay that only understands the Geneve framing.
    ///
    /// The pong goes back to `from` whatever state the endpoint is in — upstream's
    /// `relayManager.handleRxDiscoMsgRunLoop` pongs a relayed ping at its own source
    /// unconditionally (`relaymanager.go:648`) — subject only to
    /// [`relay_reply_target_allowed`](Self::relay_reply_target_allowed), this fork's own
    /// restriction on reply targets, applied by the caller. The **ping back** is the outstanding
    /// handshake's, which upstream reaches only under its `addrPortVNI` key (`:653-657`), and so
    /// goes out only when `from` is the address that handshake is bound to. See [`RelayBinding`](crate::relay::RelayBinding)
    /// for the rule and [`handle_relay_pong`](Self::handle_relay_pong) for its other half.
    async fn handle_relay_ping(
        &self,
        sender: DiscoPublicKey,
        claimed_node_key: Option<NodePublicKey>,
        tx_id: disco::TxId,
        from: SocketAddr,
        vni: u32,
    ) -> Result<(), Error> {
        let m = crate::metrics::metrics();
        let (known, ping_back) = {
            let relay = lock(&self.relay_paths);
            (
                relay.knows(&sender, from, vni, Instant::now()),
                relay.handshake_bound_to(&sender, from, vni),
            )
        };
        if !known {
            tracing::trace!(%from, "dropping relayed ping: no handshake with this peer on this VNI");
            m.disco_ping_recv_rejected.inc();
            return Ok(());
        };
        let Some(claimed_node_key) = claimed_node_key else {
            m.disco_ping_recv_rejected.inc();
            return Ok(());
        };
        let bound = match self.binding_verifier.as_ref() {
            Some(verify) => verify(&sender, Some(&claimed_node_key)),
            None => {
                self.warn_no_verifier_once();
                false
            }
        };
        if !bound {
            tracing::debug!(%from, "dropping relayed ping: node key not bound to sender disco key");
            m.disco_ping_recv_rejected.inc();
            return Ok(());
        }

        m.disco_ping_recv.inc();
        // A ping the peer sealed, from a node key bound to it, is verified activity on this relay
        // path: it keeps a receive-only path alive, as the relay server keeps the binding alive
        // on the disco traffic it forwards (`net/udprelay/server.go:785-798`).
        lock(&self.relay_paths).renew(&sender, from, vni, Instant::now());
        let pong = disco::seal_pong(&self.our_disco, &sender, tx_id, from)?;
        let wire = disco::geneve_encap_disco(vni, false, &pong);
        // Refused under only-tcp-443 like every other UDP send, and then `disco_pong_sent` — which
        // means "a datagram left the socket" — must not move.
        if self.send_relay_datagram(&wire, from).await? {
            m.disco_pong_sent.inc();
        }

        // An inbound relayed ping on the address our outstanding handshake is bound to means our
        // answer reached the server and the peer is live on the endpoint; ours may have been
        // dropped while the peer's side was still handshaking. Ping back so we can measure the
        // round trip and confirm the path from our side too (upstream's handshake does the same,
        // and the in-flight cap is what keeps this from becoming a ping storm).
        //
        // Anywhere else, no ping goes out. Upstream reaches its handshake only under the
        // `addrPortVNI` key the challenge it answered was recorded under: before that key exists
        // the handshake ignores a relayed ping outright, and once the handshake is done there is
        // no outstanding work for a relayed ping to reach at all — a confirmed path is kept alive
        // by this node's own refresh pings, not by the peer's. Pinging an address that never
        // challenged us would put an in-flight ping on it, and the pong answering that ping would
        // then confirm a path there.
        if let Some(key) = ping_back {
            self.send_relay_ping(sender, key, from).await?;
        } else {
            tracing::trace!(
                %from,
                vni,
                "relayed ping ponged but not pinged back: no handshake bound to this source"
            );
        }
        Ok(())
    }

    /// Consume a disco pong that arrived through a relay endpoint, confirming the relay path.
    ///
    /// The pong's `src` field — the address the peer saw our ping arrive from — is deliberately
    /// **not** harvested as a reflexive address here, unlike the direct path: what the peer
    /// observed is the *relay server's* view, not ours, so learning it would advertise an address
    /// that is not ours to control and to every other peer.
    ///
    /// While the bind handshake is still outstanding, `from` must be the address whose challenge
    /// this node answered: that is the `addrPortVNI` key upstream records the handshake under, and
    /// a pong arriving under any other key is discarded there with "No outstanding work tied to
    /// this addrPortVNI". Upstream's usable path is that challenge's own source by construction,
    /// so nothing else may complete the handshake here either — a pong that merely carried a valid
    /// transaction id would otherwise confirm a path at an address that never challenged us.
    ///
    /// Once a path is confirmed the handshake is over and `from` is taken as given, upstream's
    /// behaviour for its refresh pongs — `endpoint.handlePongConnLocked` matches those by
    /// transaction id alone — and for upstream's reason: nothing is ever sent to it. It is recorded
    /// only in the `(addr, VNI) → peer` map that attributes inbound relayed WireGuard, and only
    /// once `note_pong` has matched a transaction id from a ping this node sent to an address that
    /// already passed the relay-address filter. See
    /// [`relay_reply_target_allowed`](Self::relay_reply_target_allowed) for why the address-class
    /// filter stops short of this branch, and `set_confirmed_addrs` for why a differing source is
    /// attributed at all.
    fn handle_relay_pong(
        &self,
        sender: DiscoPublicKey,
        tx_id: disco::TxId,
        from: SocketAddr,
        vni: u32,
        generation: u64,
    ) {
        let m = crate::metrics::metrics();
        m.disco_pong_recv.inc();
        let now = Instant::now();
        let mut relay = lock(&self.relay_paths);
        // Serialize with reset_endpoint_states. A pre-rebind ping still
        // counts if its reply arrived on the new socket (endpoint.go:1903-1912).
        if self.socket_generation() != generation {
            return;
        }
        // Under the same lock as the update: a path that a rebind ends in between is a gained one.
        let had_path = relay
            .get(&sender)
            .is_some_and(|path| path.usable(now).is_some());
        // The path that sent this ping and accepts its answer from `from`. Gate on the source
        // before consuming the transaction id, not after: a pong that is not this handshake's must
        // not consume the in-flight record of a ping that is still waiting for its real answer.
        let Some(key) = relay.pong_owner(&sender, &tx_id, from, vni) else {
            tracing::debug!(
                %from,
                vni,
                "dropping relayed pong: no ping of ours awaits it from this source"
            );
            return;
        };
        let Some(path) = relay.path_mut(&sender, key) else {
            return;
        };
        let Some((to, latency)) = path.note_pong(tx_id, now) else {
            return;
        };
        // Wake any on-demand `ping_udp_now` waiter waiting on this peer-relay ping.
        if self.udp_ping_waiter_count.load(Ordering::Relaxed) > 0
            && let Some((_, _, tx)) = lock(&self.udp_ping_waiters).remove(&tx_id)
        {
            self.udp_ping_waiter_count.fetch_sub(1, Ordering::Relaxed);
            let _ = tx.send(DiscoUdpPong::PeerRelay {
                endpoint: to,
                vni,
                latency,
            });
        }
        // Solicited: we sent this ping and this is its answer. Counted before anything is asked
        // about the endpoint's state, exactly like the direct path counts it — the counter feeds
        // the direct-vs-relay-vs-DERP ratio, so a pong that arrives and matches must appear in it
        // whether or not it changes which address is in use.
        m.disco_pong_recv_solicited.inc();
        // A candidate handshake just proved itself: it takes over the path in use only if Go would
        // install it (`endpoint.udpRelayEndpointReady`). If not, the peer may still send through
        // it, so it keeps attributing inbound data.
        if !relay.is_current(&sender, key) {
            match relay.promote(&sender, key, [to, from], now) {
                crate::relay::Promotion::Installed => {}
                crate::relay::Promotion::ReceiveOnly => {
                    drop(relay);
                    m.peer_relay_bound.inc();
                    tracing::debug!(%to, vni, "relay candidate confirmed; kept for receiving only");
                    return;
                }
                crate::relay::Promotion::Gone => return,
            }
        }
        let Some(path) = relay.get_mut(&sender) else {
            return;
        };
        let Some((addr, _)) = path.usable(now) else {
            return;
        };
        if to != addr {
            // A rival address of the same endpoint answered, and lost: `addr` is still the
            // incumbent this pong says nothing about, and `from` is the rival's source, which
            // carries no data. Rewriting the attribution here would evict the *incumbent's* own
            // observed source, so relayed WireGuard arriving on the path actually in use would go
            // unattributed until its next refresh pong restored the mapping.
            tracing::trace!(
                rival = %to,
                confirmed = %addr,
                vni,
                "relayed pong from a rival relay address that did not win; attribution unchanged"
            );
            return;
        }
        // Attribute both the address we send to and the source we actually observed: a relay may
        // legitimately answer from a different port than it listens on, and inbound relayed
        // WireGuard data is attributed by observed source. Set, not add — this runs on every
        // refresh pong for as long as the path lives, so accumulating would let one peer's relay
        // grow the attribution map without bound by varying its source port.
        relay.set_confirmed_addrs(sender, key.0, [addr, from], vni);
        drop(relay);
        if !had_path {
            self.path_gained.notify_one();
        }
        m.peer_relay_bound.inc();
        tracing::debug!(
            %addr,
            vni,
            latency_ms = latency.as_millis(),
            "peer-relay path confirmed"
        );
    }

    /// Seal and send one disco ping to `peer` through the relay endpoint at `addr`/`vni`.
    ///
    /// Returns `false` without sending when the endpoint already has the maximum number of pings
    /// outstanding — the anti-amplification bound, since an inbound relayed ping makes us send one.
    async fn send_relay_ping(
        &self,
        peer: DiscoPublicKey,
        key: PathKey,
        addr: SocketAddr,
    ) -> Result<bool, Error> {
        let vni = key.1;
        let tx_id = disco::random_tx_id();
        // Recorded on the path of this relay server, never just any path on the VNI: two servers
        // may use the same VNI, and the pong must come back to the handshake that sent the ping.
        let recorded = match lock(&self.relay_paths).path_mut(&peer, key) {
            Some(path) => path.note_ping_sent(tx_id, addr, Instant::now()),
            None => false,
        };
        if !recorded {
            return Ok(false);
        }
        let ping = disco::seal_ping(&self.our_disco, self.node_key(), &peer, tx_id)?;
        let wire = disco::geneve_encap_disco(vni, false, &ping);
        let outcome = self.send_relay_datagram(&wire, addr).await;
        self.finish_relay_ping_send(&peer, key, &tx_id, &outcome);
        if !outcome? {
            // Refused by the TCP-443-only gate: nothing went out, so this is "not sent" — the same
            // answer the anti-amplification bound above gives — and `disco_ping_sent` must not move.
            return Ok(false);
        }
        crate::metrics::metrics().disco_ping_sent.inc();
        Ok(true)
    }

    /// Forget a disco ping to `peer` through the relay path `key` that could not be sent.
    fn finish_relay_ping_send(
        &self,
        peer: &DiscoPublicKey,
        key: PathKey,
        tx_id: &disco::TxId,
        outcome: &Result<bool, Error>,
    ) {
        if !matches!(outcome, Ok(true))
            && let Some(path) = lock(&self.relay_paths).path_mut(peer, key)
        {
            path.forget_ping(tx_id, outcome.as_ref().is_err_and(is_bad_endpoint_error));
        }
    }

    /// Re-ping every relay path that is due, keeping a confirmed one's trust from lapsing and
    /// retrying one whose handshake completed but whose ping or pong was lost.
    ///
    /// Called from [`send_pings`](Self::send_pings) on the same cadence as the direct prober, and
    /// on the same schedule: a confirmed relay path is refreshed once it is within
    /// [`RELAY_REFRESH_LEAD`] of expiry, comfortably inside [`TRUST_DURATION`][crate::TRUST_DURATION].
    async fn send_relay_pings(&self) -> Result<usize, Error> {
        let due = lock(&self.relay_paths).wanting_ping(Instant::now(), RELAY_REFRESH_LEAD);
        let mut sent = 0;
        for (peer, key, addr) in due {
            match self.send_relay_ping(peer, key, addr).await {
                Ok(true) => sent += 1,
                Ok(false) => {}
                Err(e) => tracing::debug!(error = %e, %addr, "relay refresh ping failed"),
            }
        }
        Ok(sent)
    }

    /// The confirmed peer-relay path for `peer` — the relay `addr:port` to send through and the
    /// Geneve VNI to stamp on it — or `None` if there is no confirmed relay path or its trust has
    /// lapsed.
    ///
    /// A direct path always wins over this (upstream: "Direct connections, e.g.
    /// CallMeMaybe-signaled, take priority over CallMeMaybeVia paths"), so
    /// [`send_wireguard`](Self::send_wireguard) consults [`best_addr`](Self::best_addr) first.
    pub fn relay_path(&self, peer: &DiscoPublicKey) -> Option<(SocketAddr, u32)> {
        lock(&self.relay_paths).get(peer)?.usable(Instant::now())
    }

    /// The last measured round-trip latency over `peer`\'s confirmed relay path, if any.
    pub fn relay_latency(&self, peer: &DiscoPublicKey) -> Option<Duration> {
        let relay = lock(&self.relay_paths);
        let path = relay.get(peer)?;
        path.usable(Instant::now())?;
        path.latency()
    }

    /// Forget `peer`\'s relay path (it left the netmap, or the caller is tearing it down).
    pub fn forget_relay_path(&self, peer: &DiscoPublicKey) {
        lock(&self.relay_paths).remove(peer);
    }

    /// Test-util: give `peer` a trusted direct path to `addr`, through the same state changes a
    /// real ping and its pong make (candidate added, ping recorded, pong consumed), with no packet
    /// sent. Skips the candidate filter, so a loopback address works.
    ///
    /// Exists so another crate's tests can read the real [`best_addr`](Self::best_addr) and
    /// [`has_send_path`](Self::has_send_path) without a second node. Compiled only under this
    /// crate's tests or the non-default `test-util` feature, which only dev-dependencies may
    /// enable (the `dev_only_features` check).
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn confirm_direct_path_for_test(&self, peer: DiscoPublicKey, addr: SocketAddr) {
        self.add_peer_endpoints_unfiltered(peer, [addr]);
        let tx_id: crate::disco::TxId = rand::random();
        let now = Instant::now();
        let mut paths = lock(&self.paths);
        let path = self.peer_paths_entry(&mut paths, peer);
        path.note_ping_sent(tx_id, addr, now);
        path.note_pong(tx_id, addr, now);
        self.path_gained.notify_one();
    }

    /// Test-util: let `peer`'s trusted direct path lapse now, keeping its address, as
    /// `TRUST_DURATION` passing with no pong does. Compiled only under this crate's tests or the
    /// non-default `test-util` feature.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn lapse_direct_trust_for_test(&self, peer: &DiscoPublicKey) {
        if let Some(path) = lock(&self.paths).get_mut(peer) {
            path.lapse_trust_for_test();
        }
    }

    /// Test-util: let `peer`'s trusted peer-relay path lapse now, keeping its address, as
    /// `TRUST_DURATION` passing with no pong does. Compiled only under this crate's tests or the
    /// non-default `test-util` feature.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn lapse_relay_trust_for_test(&self, peer: &DiscoPublicKey) {
        if let Some(path) = lock(&self.relay_paths).get_mut(peer) {
            path.lapse_trust_for_test();
        }
    }

    /// Test-util: give `peer` a trusted confirmed peer-relay path through `relay` on `vni`, through
    /// the same state changes the bind handshake and a relayed pong make (endpoint installed,
    /// challenge answered, relayed ping recorded, pong consumed, inbound attribution set), with no
    /// packet sent. Replaces any relay path `peer` had.
    ///
    /// Exists so another crate's tests can read the real [`relay_path`](Self::relay_path) and
    /// [`has_send_path`](Self::has_send_path) without a relay server. Compiled only under this
    /// crate's tests or the non-default `test-util` feature, which only dev-dependencies may
    /// enable (the `dev_only_features` check).
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn confirm_relay_path_for_test(&self, peer: DiscoPublicKey, relay: SocketAddr, vni: u32) {
        let server = DiscoPrivateKey::random().public_key();
        let endpoint = RelayServerEndpoint {
            server_disco: server,
            client_disco: [self.our_disco.public_key(), peer],
            lamport_id: 1,
            vni,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![relay],
        };
        let tx_id: crate::disco::TxId = rand::random();
        let now = Instant::now();
        let mut relay_paths = lock(&self.relay_paths);
        relay_paths.remove(&peer);
        relay_paths.insert(peer, endpoint, 1);
        let path = relay_paths
            .get_mut(&peer)
            .expect("the relay path was just installed");
        path.note_answered(relay);
        path.note_ping_sent(tx_id, relay, now);
        path.note_pong(tx_id, now);
        relay_paths.set_confirmed_addrs(peer, server, [relay], vni);
        self.path_gained.notify_one();
    }

    /// The one place the peer-relay leg writes to the socket.
    ///
    /// Funnelling all four relay sends (bind, answer, relayed ping, relayed pong) plus the relayed
    /// data send through here keeps the Geneve framing decision in one place — and gives the
    /// end-to-end test a point at which to observe the exact bytes this node emits, which is
    /// otherwise invisible without a second host to receive them.
    ///
    /// Returns whether the datagram was actually written: it goes out through
    /// [`send_udp`](Self::send_udp), so a node control has put in TCP-443-only mode refuses it
    /// silently like every other UDP send.
    async fn send_relay_datagram(&self, wire: &[u8], addr: SocketAddr) -> Result<bool, Error> {
        #[cfg(test)]
        // Not tapped when the TCP-443-only gate will refuse it: the tap exists to show what this
        // node puts on the wire, and a refused datagram is not on it.
        if !self.only_tcp_443() {
            let tap = lock(&self.relay_send_tap).clone();
            if let Some(tap) = tap {
                // A closed receiver just means the test stopped looking; the send still happens.
                drop(tap.send((addr, wire.to_vec())));
            }
        }
        self.send_udp(wire, addr).await
    }

    /// Test-only: start copying every peer-relay datagram this socket emits to the returned
    /// channel. See [`relay_send_tap`](Self::relay_send_tap).
    #[cfg(test)]
    fn tap_relay_sends(&self) -> RelaySendTapRx {
        let (tx, rx) = mpsc::unbounded_channel();
        *lock(&self.relay_send_tap) = Some(tx);
        rx
    }

    /// Test-only: accept loopback relay addresses, which the production filter rejects (see
    /// [`allow_loopback_relay`](Self::allow_loopback_relay)).
    #[cfg(test)]
    pub(crate) fn allow_loopback_relay(&self) {
        self.allow_loopback_relay.store(true, Ordering::Relaxed);
    }

    /// Whether a relay `addr:port` may be handshaked with.
    ///
    /// The production rule is exactly [`is_pingable_candidate`](Self::is_pingable_candidate) — a
    /// relay address is peer-supplied and becomes a host-sourced send target. It is stricter than
    /// [`is_learnable_candidate`](Self::is_learnable_candidate), which a `CallMeMaybe` endpoint
    /// goes through: that one admits private addresses so a peer on the same LAN or behind the
    /// same router can be reached directly, as in Go.
    ///
    /// # Deliberately stricter than upstream
    ///
    /// Upstream [`relayManager.handshakeServerEndpoint`] walks the `UDPRelayEndpoint`'s
    /// `AddrPorts` and fires a bind message at each one that satisfies `addrPort.IsValid()` —
    /// netip's "this is not the zero value" test, which a Rust [`SocketAddr`] cannot fail, and
    /// nothing further. No address *class* is refused there: a Go client handshakes with a peer
    /// relay on `10.0.0.0/8`, on a ULA, or on a link-local address exactly as it does with one on
    /// a public IP. Every clause below is therefore this fork's own.
    ///
    /// It is kept because of the threat model, not because the upstream loop was missed. The disco
    /// datagram this gate authorizes leaves the node's single real host socket, and the "relay
    /// server" is named by a peer in a `CallMeMaybeVia` whose contents are wholly peer-chosen. On
    /// the deployment this fork targets — a cloud VPS exit node — "the LAN" is the provider's
    /// network: the metadata service on `169.254.169.254`, this host's own loopback services, and
    /// neighbouring tenants. Handshaking with whatever the endpoint advertises would let any
    /// authenticated tailnet peer aim host-sourced UDP at all of it, one bind message per
    /// advertised address, which is the scanner the anti-leak rules exist to prevent.
    /// [`relay_reply_target_allowed`](Self::relay_reply_target_allowed) applies this same rule to
    /// the *source* address of an inbound relay message that would be replied to, for the same
    /// reason.
    ///
    /// # What it costs, and the one relaxation there is
    ///
    /// A self-hosted `net/udprelay` server reachable only on an RFC 1918 address — an ordinary
    /// deployment of the upstream feature on a home or office LAN — advertises addresses that all
    /// fail this gate, so no bind message is sent, no relay path forms, and the peer falls back to
    /// DERP: the very outcome the peer-relay client exists to avoid. That interop cost is accepted
    /// here, not overlooked, and
    /// `a_relay_server_on_a_private_lan_address_is_refused_and_the_peer_stays_on_derp` pins it so
    /// it reads as the invariant it is rather than as a bug to be rediscovered.
    ///
    /// It is also *observable*, which is the difference between an accepted cost and a silent one.
    /// Each refused address increments `magicsock_peer_relay_addr_refused`; an endpoint whose
    /// whole advertised set was refused increments `magicsock_peer_relay_endpoint_all_addrs_refused`
    /// — separately from the shared `CallMeMaybeVia` reject counter, so "my relay server is being
    /// turned away" is distinguishable from "that endpoint was not for this pair" — and emits a
    /// one-shot warning naming the cause and the addresses
    /// ([`warn_relay_addrs_all_refused_once`](Self::warn_relay_addrs_all_refused_once)). An
    /// operator meeting this in the field is told what happened rather than left to infer it from
    /// peers that never leave DERP.
    ///
    /// The one relaxation available is IPv6: with [`with_enable_ipv6`](Self::with_enable_ipv6)
    /// set, a relay server on a global-unicast IPv6 address is handshaked with normally (ULA and
    /// link-local stay refused, mirroring the IPv4 clauses). There is deliberately no knob that
    /// admits a *private IPv4* relay address. A peer on the same LAN is reached directly, through
    /// a learned private candidate, and needs no relay.
    ///
    /// [`relayManager.handshakeServerEndpoint`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/relaymanager.go
    fn relay_addr_allowed(&self, addr: &SocketAddr) -> bool {
        #[cfg(test)]
        if self.allow_loopback_relay.load(Ordering::Relaxed)
            && addr.ip().to_canonical().is_loopback()
        {
            return true;
        }
        #[cfg(feature = "test-util")]
        if ALLOW_LOOPBACK_RELAY_FOR_TEST.load(Ordering::Relaxed) > 0
            && addr.ip().to_canonical().is_loopback()
        {
            return true;
        }
        self.is_pingable_candidate(addr)
    }

    /// Whether an inbound peer-relay message sourced from `from` may be **replied to**.
    ///
    /// Upstream takes the source of a peer-relay datagram as given:
    /// [`relayManager.handleRxDiscoMsg`] hands `src.ap` straight to the run loop, which keys
    /// handshake work by `(server disco, VNI)` and tests the address against no class at all. This
    /// fork does the same — with one exception, which is this function.
    ///
    /// A `BindUdpRelayEndpointChallenge` is answered and then pinged at its own source address, and
    /// a relayed `Ping` is ponged at its own source address. On those two branches the source field
    /// of an inbound datagram *is* a host-sourced send target, chosen by whoever wrote it, and a UDP
    /// source address is forgeable. Without this gate the sanitizer
    /// [`relay_addr_allowed`](Self::relay_addr_allowed) applies to the addresses a `CallMeMaybeVia`
    /// advertises is bypassed outright: put a challenge on this node's socket with the source set to
    /// loopback, to `169.254.169.254`, or to a LAN host, and the node emits a bind answer and a disco
    /// ping at it. That is the scanner the anti-leak rules exist to prevent, so the same class filter
    /// runs here.
    ///
    /// A cookie reply that goes back to the source of a relayed WireGuard message
    /// ([`send_on_path`](Self::send_on_path)) passes the same filter.
    ///
    /// It is scoped to those branches and no further. A relayed `Pong` replies to nothing: it
    /// only records the source in the `(addr, VNI) → peer` map that attributes *inbound* relayed
    /// WireGuard, and only after `note_pong` matched a transaction id from a ping this node itself
    /// sent to an already-sanitized address. Nothing this node emits is aimed at a pong's source —
    /// [`relay_path`](Self::relay_path) returns the confirmed address the ping went *to* — so
    /// filtering a pong by *address class* would cost upstream parity and buy nothing. A relay
    /// server that answers a refresh ping from an address in a refused class therefore still
    /// confirms the path, exactly as it does against a Go client.
    ///
    /// That is the class filter, and it is a separate question from *which handshake* an inbound
    /// relay message belongs to. While a bind handshake is still outstanding, both the pong branch
    /// and the ping-back half of the ping branch are keyed on the address whose challenge this node
    /// answered, which is upstream's own rule rather than this fork's — see
    /// [`RelayBinding`](crate::relay::RelayBinding) and [`handle_relay_pong`](Self::handle_relay_pong).
    ///
    /// The interop cost of what is kept is nil in practice: the handshake only exists because a bind
    /// message already went to a routable address that passed `relay_addr_allowed`, so a real relay
    /// server answers from a routable address too. This does not require it to be one the server
    /// advertised — a relay may answer from another port, or another address of the same host.
    ///
    /// [`relayManager.handleRxDiscoMsg`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/relaymanager.go
    fn relay_reply_target_allowed(&self, from: &SocketAddr) -> bool {
        if self.relay_addr_allowed(from) {
            return true;
        }
        tracing::debug!(%from, "dropping a peer-relay message whose reply would go to a forbidden source");
        false
    }

    /// The next bind-handshake generation: monotonic and never zero, as upstream requires
    /// ("clients must set a new, nonzero value at the start of every handshake").
    fn next_handshake_generation(&self) -> u32 {
        loop {
            let g = self
                .handshake_generation
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            if g != 0 {
                return g;
            }
        }
    }

    /// Whether a `CallMeMaybe`/`CallMeMaybeVia` sealed by `sender` and delivered on
    /// `derp_node_src`'s DERP connection may be acted on.
    ///
    /// Neither message carries a node key of its own, so upstream takes the sender's identity from
    /// the *transport*: `derpNodeSrc` names the node whose DERP connection delivered the frame, and
    /// Go then requires the sealing disco key to be one of that node's known disco keys
    /// (`endpointForNodeKey` followed by `endpoint.checkAndUpdateDiscoKey`). That conjunction is
    /// exactly what the binding verifier answers when it is handed a node key, so this is the same
    /// call the Ping path makes — the claimed node key just comes from the relay rather than from
    /// the frame.
    ///
    /// Go's zero `derpNodeSrc` — no nameable sender — cannot reach here: [`DerpSource`] has no way
    /// to spell it, and `ts_runtime::multiderp` skips the magicsock for such a batch. With no
    /// verifier installed we fail closed (`false`) — see the
    /// [`binding_verifier`](Self::binding_verifier) field doc — and emit the one-shot no-verifier
    /// warning so a misconfiguration is observable.
    fn call_me_maybe_sender_allowed(&self, sender: &DiscoPublicKey, node: &NodePublicKey) -> bool {
        match self.binding_verifier.as_ref() {
            Some(verify) => {
                let bound = verify(sender, Some(node));
                if !bound {
                    tracing::debug!(
                        %sender,
                        %node,
                        "[unexpected] call-me-maybe from peer via DERP whose netmap discokey != \
                         disco source"
                    );
                }
                bound
            }
            None => {
                self.warn_no_verifier_once();
                false
            }
        }
    }

    /// Whether the node whose DERP connection delivered a `CallMeMaybeVia` is known to be
    /// peer-relay capable — Go's `endpoint.relayCapable`, i.e.
    /// `capVerIsRelayCapable(n.Cap())` over the peer's netmap
    /// [`Node.Cap`][ts_capabilityversion::CapabilityVersion].
    ///
    /// Upstream refuses the message outright from a peer below the floor ("is not known to be relay
    /// capable"), because a peer that does not implement peer relay cannot have legitimately
    /// allocated the endpoint it is naming — so the endpoint is somebody else's, and handshaking
    /// against it puts host-sourced packets on the wire for an allocation this node was never part
    /// of.
    ///
    /// Fails closed: an unknown node key, or no
    /// [`peer_cap_version`](Self::peer_cap_version) lookup installed, is not relay capable. The
    /// lookup is the only way a peer's capability version reaches this crate — `MagicSock` holds no
    /// netmap — so its absence is a misconfiguration and is warned about once per socket.
    fn derp_sender_is_relay_capable(&self, node: &NodePublicKey) -> bool {
        let Some(lookup) = self.peer_cap_version.as_ref() else {
            self.warn_no_cap_lookup_once();
            return false;
        };
        let capable = lookup(node).is_some_and(CapabilityVersion::is_relay_capable);
        if !capable {
            tracing::debug!(
                %node,
                "ignoring call-me-maybe-via: sender is not known to be relay capable"
            );
        }
        capable
    }

    /// Whether `sender`'s disco key is a current netmap member.
    ///
    /// A disco frame carrying no node key and no DERP sender to bind it to (a Pong) cannot be
    /// checked for the exact disco<->node-key binding, so the verifier is queried with `None`: it
    /// returns `true` only if the sender's disco key is a current netmap member. With no verifier
    /// installed we fail closed (`false`) — see the [`binding_verifier`](Self::binding_verifier)
    /// field doc. Emits the one-shot no-verifier warning so a misconfiguration is observable.
    ///
    /// Backs the Pong reflexive-harvest gate in [`handle_disco`](Self::handle_disco): a non-member
    /// must not be able to make us learn (and then advertise) a reflexive `src`.
    fn disco_sender_is_member(&self, sender: &DiscoPublicKey) -> bool {
        match self.binding_verifier.as_ref() {
            Some(verify) => verify(sender, None),
            None => {
                self.warn_no_verifier_once();
                false
            }
        }
    }

    /// Emit the "every advertised relay address was refused" warning at most once per socket.
    ///
    /// This is the field-facing half of the divergence documented on
    /// [`relay_addr_allowed`](Self::relay_addr_allowed). Without it the refusal is invisible at the
    /// default log level: the per-address drops are `debug!`, and the endpoint-level drop shares
    /// one counter with four unrelated `CallMeMaybeVia` rejections, so an operator whose
    /// self-hosted relay server sits on an RFC 1918 address sees only that peers keep using DERP
    /// and has nothing to search for. The message names the cause and the fix, and lists the
    /// addresses that were turned away (at most [`MAX_RELAY_ADDR_PORTS`][crate::relay::MAX_RELAY_ADDR_PORTS]
    /// of them) so the operator can recognise their own server.
    ///
    /// Warn-level is safe here despite the trigger being a peer-supplied message: the one-shot flag
    /// bounds it to a single line for the socket's lifetime, and the counters carry the rest. Same
    /// shape, and the same reason, as [`warn_no_verifier_once`](Self::warn_no_verifier_once).
    fn warn_relay_addrs_all_refused_once(&self, peer: &DiscoPublicKey, refused: &[SocketAddr]) {
        if !self
            .warned_relay_addrs_all_refused
            .swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                %peer,
                ?refused,
                "no peer-relay path: every relay address advertised for this peer was refused by \
                 the relay-address filter, so the peer stays on DERP. A relay server is only \
                 handshaked with on a routable address — loopback, RFC 1918, link-local and \
                 multicast are refused, as is every IPv6 address unless IPv6 is enabled. Give the \
                 relay server a routable address. Logged once per socket; see the \
                 magicsock_peer_relay_addr_refused and \
                 magicsock_peer_relay_endpoint_all_addrs_refused counters for the rest."
            );
        }
    }

    /// Log a disco pong that failed to send (e.g. `EHOSTUNREACH` to an on-link host the OS will
    /// not let us reach): a warning at most once per [`PONG_SEND_FAILURE_LOG_WINDOW`], carrying
    /// how many were suppressed since the last one, and debug otherwise.
    fn note_pong_send_failure(&self, sender: &DiscoPublicKey, to: SocketAddr, error: &Error) {
        let admitted =
            lock(&self.pong_send_failures).admit(Instant::now(), PONG_SEND_FAILURE_LOG_WINDOW);
        match admitted {
            Some(suppressed) => tracing::warn!(
                %sender,
                %to,
                %error,
                suppressed,
                "magicsock: disco pong failed to send; still receiving"
            ),
            None => tracing::debug!(%sender, %to, %error, "magicsock: disco pong failed to send"),
        }
    }

    /// Emit the "no binding verifier installed" warning at most once.
    fn warn_no_verifier_once(&self) {
        if !self.warned_no_verifier.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "disco frames dropped: no binding verifier installed; the route layer must call \
                 with_binding_verifier or the socket fails closed (DERP-only)"
            );
        }
    }

    /// Emit the "no peer capability lookup installed" warning at most once.
    fn warn_no_cap_lookup_once(&self) {
        if !self.warned_no_cap_lookup.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "call-me-maybe-via dropped: no peer capability-version lookup installed; the route \
                 layer must call with_peer_cap_version or no peer-relay path is ever accepted"
            );
        }
    }

    /// Record that `source` observed this socket's traffic arriving from `addr`, a reflexive
    /// endpoint we may advertise, bounded by
    /// [`MAX_REFLEXIVE_ADDRS`](crate::reflexive::MAX_REFLEXIVE_ADDRS) and aged per [`ReflexiveSet`].
    ///
    /// This is the single insertion point shared by the disco pong-harvest path (the peer echoes
    /// the `src` it saw our ping arrive from) and the active-STUN path
    /// ([`MagicSock::handle_stun_response`]). Locked disjointly from every other map.
    ///
    /// A pong's `src` is recorded only when it is an address a remote peer would accept as a
    /// candidate ([`is_pingable_candidate`](Self::is_pingable_candidate)) and not in the shared
    /// `100.64.0.0/10` space. A pong that hairpinned through our own router (the peer is on our
    /// LAN, or reached us at our public address from behind the same NAT) reports a LAN-side
    /// address such as `192.168.1.1:1024`; advertising it to every peer is wrong, and it is no
    /// evidence of how the NAT maps traffic to the internet. Go advertises no pong `src` at all
    /// (see [`crate::reflexive`]).
    fn note_reflexive(&self, addr: SocketAddr, source: ReflexiveSource) {
        self.note_reflexive_at(addr, source, Instant::now());
    }

    /// [`note_reflexive`](Self::note_reflexive) at `now`.
    fn note_reflexive_at(&self, addr: SocketAddr, source: ReflexiveSource, now: Instant) {
        if source == ReflexiveSource::PeerPong && !self.is_global_peer_observation(&addr) {
            tracing::debug!(%addr, "not advertising a pong-observed address that is not global");
            return;
        }
        let inserted = lock(&self.reflexive).note(addr, source, now);
        // Count only an admission (off the lock), not a refresh of a stored address or a rejected
        // one. An address admitted again after a sweep expired it or it was replaced counts again.
        if inserted {
            crate::metrics::metrics().reflexive_learned.inc();
        }
    }

    /// Send a STUN Binding Request to `server` from the one bound underlay socket, recording its
    /// transaction id so the matching response (demuxed on the same socket) can be attributed.
    ///
    /// Leak-safe by construction: the request is emitted from the single bound socket — never a
    /// second socket and never IPv6 — so the reflexive address the response reports is the mapping
    /// of the only egress path. A non-IPv4 `server` is refused (debug log + `Ok` no-op), mirroring
    /// the IPv4-only check in `MagicSock::is_pingable_candidate`; the underlay is IPv4-only in
    /// this deployment, so an IPv6 STUN server can only be noise or a leak attempt.
    ///
    /// STUN stays IPv4-only even when the IPv6 candidate gate is enabled: IPv6 reflexive discovery
    /// is out of scope. Globally-routable IPv6 GUA candidates need no STUN — they arrive from
    /// local-address enumeration and peer `CallMeMaybe` advertisements, not from a STUN exchange.
    ///
    /// Before recording the transaction we prune transactions older than `STUN_TX_TTL`; if the
    /// in-flight set is still at `MAX_STUN_IN_FLIGHT` we drop this request fail-safe (return
    /// `Ok`) rather than evict a live transaction. A caller with a *list* of servers to sweep
    /// should size its round with [`MagicSock::stun_in_flight_remaining`] first — the drop here is
    /// silent, so a blind fan-out longer than the cap probes only its head.
    ///
    /// This is the fork's netcheck-shaped UDP send, so it carries Go `sendUDPNetcheck`'s refusal
    /// rather than `sendUDPStd`'s: with control's `only-tcp-443` attribute set it returns
    /// [`Error::OnlyTcp443`] — an **explicit** error, so the sweep records the probe as *skipped*
    /// rather than as one it attempted and lost. Nothing is mutated on that path: no transaction id
    /// is minted and none is entered in the in-flight set, so the refusal cannot consume a slot of
    /// the budget [`stun_in_flight_remaining`](Self::stun_in_flight_remaining) hands out, and a
    /// later netmap that withdraws the attribute resumes STUN with a clean in-flight set.
    pub async fn send_stun_request(&self, server: SocketAddr) -> Result<(), Error> {
        if self.only_tcp_443() {
            return Err(Error::OnlyTcp443);
        }

        if !matches!(server.ip(), IpAddr::V4(_)) {
            // IPv6 underlay is disabled; never open a STUN exchange over IPv6.
            tracing::debug!(%server, "refusing STUN request to non-IPv4 server");
            return Ok(());
        }

        // Random 12-byte transaction id, matching disco's `random_tx_id` pattern.
        let mut tx_id: crate::stun::StunTxId = [0u8; 12];
        rand::rng().fill_bytes(&mut tx_id);

        // Before the transaction is recorded: while a rebind has the socket this waits, and the
        // rebind drops what was recorded for the old one.
        let sock = self.sock_with_gen().await;
        if !self.expect_stun_reply(tx_id, sock.generation)? {
            tracing::debug!(
                %server,
                "STUN in-flight set full, dropping new request (fail-safe)"
            );
            return Ok(());
        }

        let req = crate::stun::encode_binding_request(tx_id);
        #[cfg(any(test, feature = "test-util"))]
        let injected = lock(&self.injected_write_error).map(std::io::Error::from);
        #[cfg(not(any(test, feature = "test-util")))]
        let injected: Option<std::io::Error> = None;
        let sent = match injected {
            Some(err) => Err(err),
            None => sock.send_to(&req, server).await,
        };
        if let Err(e) = sent {
            // A write error that a rebind heals takes the same recovery path as the disco and
            // WireGuard writes (`send_udp`; Go `maybeRebindOnWriteError`,
            // `wgengine/magicsock/magicsock.go:1621,1640,1668-1674`). Go's netcheck write
            // (`sendUDPNetcheck`, `:1706-1718`) skips it, but on an idle node a STUN probe can be
            // the only write that sees the dead socket, so recovering here loses nothing and the
            // rebind stays throttled. Drop our socket clone first so the rebind never waits on it.
            let generation = sock.generation;
            drop(sock);
            lock(&self.stun_in_flight).remove(&tx_id);
            self.note_write_error(&e, generation);
            return Err(e.into());
        }
        Ok(())
    }

    /// Expect the reply to a STUN request about to leave from the socket with `generation`.
    /// Returns `false` when too many are in flight.
    ///
    /// Fails when a rebind has taken that socket away, as
    /// [`expect_netcheck_reply`](Self::expect_netcheck_reply) does. No write failed then, so this
    /// asks for no rebind.
    fn expect_stun_reply(
        &self,
        tx_id: crate::stun::StunTxId,
        generation: u64,
    ) -> Result<bool, Error> {
        {
            let now = Instant::now();
            let mut in_flight = lock(&self.stun_in_flight);
            // Drop transactions whose responses can no longer be trusted. Note the count cap below
            // — not this TTL — is the hard memory bound: we only insert on our own sends, so a
            // bursty caller can fill the map within one TTL window and the cap is what stops it.
            in_flight.retain(|_, (sent, _)| now.duration_since(*sent) < STUN_TX_TTL);
            if in_flight.len() >= MAX_STUN_IN_FLIGHT {
                return Ok(false);
            }
            in_flight.insert(tx_id, (now, generation));
        }
        if self.socket_generation() != generation {
            lock(&self.stun_in_flight).remove(&tx_id);
            return Err(std::io::Error::other("the socket was replaced").into());
        }
        Ok(true)
    }

    /// Send netcheck's STUN `request` to `server` from this socket. `on_reply` gets the
    /// response, or is dropped when none can come.
    ///
    /// Go v1.106.0 `sendUDPNetcheck` (`wgengine/magicsock/magicsock.go:1703-1718`): refused with
    /// [`Error::OnlyTcp443`] in TCP-443-only mode, and a write error starts no rebind. While no
    /// socket is bound this waits for one, so the caller must bound the wait. A
    /// [`rebind`](Self::rebind) drops the probes of the old socket, whose replies cannot arrive.
    pub async fn send_netcheck_probe(
        &self,
        tx_id: [u8; 12],
        request: &[u8],
        server: SocketAddr,
        on_reply: impl FnOnce(crate::NetcheckReply) + Send + 'static,
    ) -> Result<(), Error> {
        if self.only_tcp_443() {
            return Err(Error::OnlyTcp443);
        }
        if server.is_ipv6() && !self.sends_ipv6() {
            return Err(Error::Io(std::io::ErrorKind::Unsupported.into()));
        }
        let sock = self.sock_with_gen().await;
        self.expect_netcheck_reply(tx_id, sock.generation, Box::new(on_reply))?;
        if let Err(e) = sock.send_to(request, server).await {
            self.netcheck.forget(&tx_id);
            return Err(e.into());
        }
        Ok(())
    }

    /// Expect the reply to a probe about to leave from the socket with `generation`.
    ///
    /// A rebind takes the socket away first and then drops its probes. So a probe recorded before
    /// that is dropped there, and one recorded after it finds the socket gone here.
    fn expect_netcheck_reply(
        &self,
        tx_id: [u8; 12],
        generation: u64,
        on_reply: crate::netcheck::OnReply,
    ) -> Result<(), Error> {
        if !self
            .netcheck
            .expect(tx_id, generation, on_reply, Instant::now())
        {
            return Err(std::io::Error::other("too many netcheck probes in flight").into());
        }
        if self.socket_generation() != generation {
            self.netcheck.forget(&tx_id);
            return Err(std::io::Error::other("the socket was replaced").into());
        }
        Ok(())
    }

    /// How many further STUN Binding Requests [`send_stun_request`][Self::send_stun_request] will
    /// admit right now, i.e. `MAX_STUN_IN_FLIGHT` minus the live in-flight transactions.
    ///
    /// Exists so a caller sweeping a *list* of STUN servers can size the round to what the socket
    /// will actually accept. `send_stun_request` drops silently once the set is full, so a sweep
    /// that fans out blindly over a server list longer than the cap emits nothing for every entry
    /// past the cap — and, because the list order is stable, starves the same tail every round. The
    /// budget lets the caller stop at the cap and resume there next round instead.
    ///
    /// Prunes expired transactions first (same `STUN_TX_TTL` sweep `send_stun_request` does), so the
    /// answer counts only transactions whose responses we would still trust. It is a *lower bound*
    /// for a caller that keeps its own rounds serialized: with one round in flight nothing else
    /// inserts, so between this call and the sends the budget can only grow (a response arriving
    /// frees a slot), and sizing a round by it never trips the fail-safe drop. Two rounds running
    /// concurrently break that premise — they read the same budget and then both spend it, so the
    /// later sends hit the silent drop. A caller with more than one sweep path must serialize them
    /// across the query *and* the sends it sizes.
    pub fn stun_in_flight_remaining(&self) -> usize {
        let now = Instant::now();
        let mut in_flight = lock(&self.stun_in_flight);
        in_flight.retain(|_, (sent, _)| now.duration_since(*sent) < STUN_TX_TTL);
        MAX_STUN_IN_FLIGHT.saturating_sub(in_flight.len())
    }

    /// Expect no more replies to the STUN requests sent so far. Requests that went out as the
    /// network failed get none, and until `STUN_TX_TTL` they leave no room for new ones.
    pub fn forget_stun_requests(&self) {
        lock(&self.stun_in_flight).clear();
    }

    /// Demux a datagram that [`crate::stun::looks_like_stun_success`] flagged as a STUN Binding
    /// Success Response.
    ///
    /// Returns `true` if the datagram was a response to a request we actually sent (so the caller
    /// must not forward it onward), and `false` if its transaction id is unknown — a stale or
    /// spoofed response — in which case it falls through to the normal demux (and is dropped there
    /// as undecodable). Fail-closed: an unknown transaction id inserts **nothing** into the
    /// reflexive set; only a known transaction whose response parses into a valid IPv4 reflexive
    /// address is recorded via [`MagicSock::note_reflexive`].
    ///
    /// `_src` (the datagram's source address) is intentionally not matched against the request
    /// target: the 96-bit transaction id is the authoritative anti-spoof check, and a STUN reply
    /// can legitimately arrive from a different source under some NAT/hairpin configurations, so
    /// pinning to the server address would reject valid responses without adding real security.
    fn handle_stun_response(&self, _src: SocketAddr, buf: &[u8]) -> bool {
        // The transaction id occupies bytes[8..20] of every STUN message.
        if buf.len() < 20 {
            return false;
        }
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&buf[8..20]);

        // Remove the transaction: a response is single-use, and an unknown txid means we never
        // sent this request (spoof/stale) — let it fall through, learning nothing.
        let known = {
            let mut in_flight = lock(&self.stun_in_flight);
            in_flight.remove(&tx_id).is_some()
        };
        if !known {
            return false;
        }

        // A response matched to a transaction we sent (the txid was in flight). Count it as a
        // processed STUN binding response regardless of whether its mapped address is usable —
        // `stun_recv` measures matched responses we consumed, mirroring the `true` return.
        crate::metrics::metrics().stun_recv.inc();
        match crate::stun::parse_binding_response(buf, tx_id) {
            Some(v4) => {
                // A valid IPv4 reflexive mapping observed on the one bound socket.
                self.note_reflexive(SocketAddr::V4(v4), ReflexiveSource::Stun);
                true
            }
            None => {
                // It *was* a response to our request, but unusable (e.g. v6 family, malformed
                // attribute). Consume it (we sent the request) but learn nothing.
                true
            }
        }
    }

    async fn handle_disco(&self, msg: Inbound, from: SocketAddr) -> Result<(), Error> {
        match msg {
            Inbound::Ping {
                sender,
                tx_id,
                claimed_node_key,
            } => {
                // The ping carries a `claimed_node_key` to be cross-checked against the control
                // netmap (does this disco key really belong to this node key?). We fail closed: if
                // the claimed node key is not the one control advertised for the sender's disco key
                // — or the disco key is unknown to the netmap, or no verifier is installed at all —
                // we drop the ping without ponging and without learning the source as a candidate
                // path. A peer not bound in our netmap must not be able to open a direct path.
                let m = crate::metrics::metrics();
                // A pre-1.16 peer can send a node-key-less Ping (`claimed_node_key == None`). Drop it
                // fail-closed: with no claimed node key there is nothing to bind to the sender's disco
                // key, so it cannot satisfy the exact disco<->node-key check below. Real (>=1.16) peers
                // — the only ones the fork dials — always embed the key, so this never drops a
                // legitimate ping; it keeps the fork at least as strict as Go (which would pong on
                // disco membership alone). See the `claimed_node_key` doc on `disco::Inbound::Ping`.
                let Some(claimed_node_key) = claimed_node_key else {
                    tracing::debug!(
                        %from,
                        "dropping disco ping: no claimed node key (pre-1.16 peer); nothing to bind"
                    );
                    m.disco_ping_recv_rejected.inc();
                    return Ok(());
                };
                match self.binding_verifier.as_ref() {
                    Some(verify) => {
                        if !verify(&sender, Some(&claimed_node_key)) {
                            tracing::debug!(
                                %from,
                                "dropping disco ping: claimed node key not bound to sender disco key in netmap"
                            );
                            m.disco_ping_recv_rejected.inc();
                            return Ok(());
                        }
                    }
                    None => {
                        // Fail closed: with no verifier we cannot confirm the disco<->node-key
                        // binding, so we drop the ping rather than answer a potentially spoofed
                        // peer. Warn once so a deployment that forgot `with_binding_verifier` sees
                        // why direct paths never open (it stays DERP-only, which is leak-safe).
                        self.warn_no_verifier_once();
                        m.disco_ping_recv_rejected.inc();
                        return Ok(());
                    }
                }

                // The ping passed the binding check; we will learn its source and pong it.
                m.disco_ping_recv.inc();
                self.note_udp_activity(&sender);
                // Learn this source as a candidate path for the sender and answer the ping.
                self.add_peer_endpoints(sender, [from]);
                let pong = disco::seal_pong(&self.our_disco, &sender, tx_id, from)?;
                // A pong is UDP like any other disco frame, so the TCP-443-only gate refuses it —
                // silently, and without moving `disco_pong_sent`. The peer that pinged us falls
                // back to DERP for us exactly as it would for a node it cannot reach directly.
                // A failed send is the reply's failure, not the receive's: it is logged and the receive
                // goes on. Go isolates it by sending the pong on its own goroutine (`handlePingLocked`,
                // `wgengine/magicsock/magicsock.go:2640`) and only logging `sendDiscoMessage`'s error
                // (`magicsock.go:2076-2078`). Here the send still runs inline, so only the error is
                // detached from the receive, not the send's latency.
                match self.send_udp(&pong, from).await {
                    Ok(true) => {
                        tracing::trace!(%sender, %from, ?tx_id, "magicsock: disco pong sent");
                        m.disco_pong_sent.inc();
                    }
                    Ok(false) => {}
                    Err(e) => self.note_pong_send_failure(&sender, from, &e),
                }
            }
            Inbound::Pong { sender, tx_id, src } => {
                // Count every inbound pong, solicited or not, before classifying it.
                crate::metrics::metrics().disco_pong_recv.inc();
                // `stale` marks a pong to a ping sent before the last rebind: it still confirms
                // the path, but its `src` was observed for the old socket (see below).
                let (latency, stale) = {
                    let mut paths = lock(&self.paths);
                    match paths.get_mut(&sender) {
                        // A pong confirms the address we PINGED for this `tx_id`, regardless of the
                        // UDP source it arrived from (matching Go magicsock — see `note_pong`). The
                        // anti-spoof binding is the disco-key seal (already opened above with the
                        // authenticated sender's key) + the single-use `tx_id`; the source is not
                        // load-bearing, and requiring `from == to` would drop legitimate
                        // cross-mapping pongs (our hard-NAT `Stun4LocalPort` guess, asymmetric reply
                        // routing). `note_pong` returns `Some(rtt)` exactly when `tx_id` matched an
                        // outstanding ping we sent. `from` is passed for the recv contract but not
                        // used for selection.
                        Some(pp) => {
                            let stale = pp.probe_predates_rebind(&tx_id);
                            let now = Instant::now();
                            let had_path = pp.best_addr(now).is_some();
                            let latency = pp.note_pong(tx_id, from, now);
                            if !had_path && pp.best_addr(now).is_some() {
                                self.path_gained.notify_one();
                            }
                            (latency, stale)
                        }
                        None => (None, false),
                    }
                };
                let solicited = latency.is_some();
                tracing::trace!(%sender, %from, ?tx_id, ?latency, solicited,
                    "magicsock: disco pong received");
                // Wake any on-demand `ping_now` waiter for this tx_id with the fresh RTT. Gated on
                // `solicited` (a genuine match) and locked disjointly from `paths` above. The send
                // can fail only if the waiter already timed out and dropped its receiver — harmless.
                if let Some(rtt) = latency {
                    if let Some(waiter) = lock(&self.ping_waiters).remove(&tx_id) {
                        let _ = waiter.send(rtt);
                    }
                    if self.udp_ping_waiter_count.load(Ordering::Relaxed) > 0
                        && let Some((_, endpoint, tx)) = lock(&self.udp_ping_waiters).remove(&tx_id)
                    {
                        self.udp_ping_waiter_count.fetch_sub(1, Ordering::Relaxed);
                        let _ = tx.send(DiscoUdpPong::Direct {
                            endpoint,
                            latency: rtt,
                        });
                    }
                }
                // The peer echoed the address it saw our ping arrive from: that is our reflexive
                // (STUN-equivalent) endpoint on this path. Harvesting it advertises it to control
                // and offers it in every `CallMeMaybe`, so an attacker who knows our disco pubkey
                // could otherwise seal a pong with an arbitrary `src` and pollute the reflexive
                // set (now also amplified into a `Stun4LocalPort` guess). Gate the harvest on BOTH:
                //   1. netmap membership — the pong's sender disco key must be a current netmap
                //      member (a Pong carries no node key, so the verifier is queried with `None`,
                //      exactly like CallMeMaybe). A non-member's `src` is never learned.
                //   2. solicited — the pong matched an outstanding ping we actually sent for this
                //      `tx_id` (`note_pong` returned `Some(_)`). An unsolicited pong (unknown/replayed
                //      tx_id) learns nothing even from a member. (Source is not part of this gate:
                //      `src` is the peer-claimed reflexive field and is independent of the pong's UDP
                //      source, so a `from == to` check never protected it — the member gate does.)
                // A real peer's solicited pong from a netmap member still harvests its reflexive
                // `src` — this is how the fork learns its public address when STUN cannot — but
                // `note_reflexive` keeps only a global address, recorded as a peer observation
                // that ages out. Locked disjointly from `paths` above (never nested).
                if solicited {
                    // A solicited pong matched an outstanding ping we sent — this confirms a direct
                    // path and feeds the direct-vs-DERP ratio.
                    crate::metrics::metrics().disco_pong_recv_solicited.inc();
                    // A pong to a ping sent before the last rebind reports the mapping of the old
                    // socket, which the rebind cleared from the reflexive set; learning it would
                    // advertise that address again until it ages out.
                    if !stale && self.disco_sender_is_member(&sender) {
                        self.note_reflexive(src, ReflexiveSource::PeerPong);
                    }
                }
            }
            Inbound::CallMeMaybe { sender, .. } => {
                // A CallMeMaybe that arrived on the UDP socket is dropped, unread. Upstream's
                // `Conn.handleDiscoMessage` takes `derpNodeSrc` as the sender's identity for this
                // message, and the UDP receive path calls it with a zero one, so the very first
                // check in the CallMeMaybe arm — "CallMeMaybe{Via} packets should only come via
                // DERP" — refuses every UDP-borne one before a single endpoint is read.
                //
                // The refusal has teeth here, not just parity: the message carries no node key, so
                // off the DERP path there is nothing to bind the sealing disco key to. Acting on it
                // would mean learning peer-chosen candidate endpoints — and host-probing them —
                // on the say-so of a disco key alone, from any source address that can reach this
                // socket. A real Tailscale peer only ever sends CallMeMaybe over DERP, so nothing
                // legitimate is lost.
                crate::metrics::metrics()
                    .disco_call_me_maybe_recv_rejected
                    .inc();
                tracing::debug!(
                    %sender,
                    %from,
                    "[unexpected] call-me-maybe packets should only come via DERP"
                );
            }
            // Every peer-relay message is Geneve-encapsulated on the wire (upstream
            // `sendDiscoMessage` sets a Geneve header whenever the destination carries a VNI), so
            // one arriving *naked* on this socket did not come from the relay leg it claims. Drop
            // it: acting on an unframed relay message would let a peer drive our handshake state
            // without a relay endpoint ever having existed. The Geneve-framed ones are handled by
            // `handle_relay_disco`, and `CallMeMaybeVia` arrives over DERP.
            other @ (Inbound::CallMeMaybeVia { .. }
            | Inbound::BindUdpRelayEndpoint { .. }
            | Inbound::BindUdpRelayEndpointChallenge { .. }
            | Inbound::BindUdpRelayEndpointAnswer { .. }
            | Inbound::AllocateUdpRelayEndpointsRequest { .. }
            | Inbound::AllocateUdpRelayEndpointsResponse { .. }) => {
                tracing::trace!(?other, %from, "dropping un-encapsulated peer-relay disco message");
            }
        }
        Ok(())
    }
}

impl AsRef<MagicSock> for MagicSock {
    fn as_ref(&self) -> &MagicSock {
        self
    }
}

/// One receive-pump turn: a datagram or kernel batch, or `None` once the socket is closed.
type PumpReceived = Result<Option<crate::receive_batch::Received<ReceivedData>>, Error>;

/// Most datagrams that wait between the receive pump and the reader of [`DirectTransport`]. The receive
/// buffer limits the size of each one, so this limits the memory too. The number is ours: Go v1.106.8
/// has no such queue, and its receive function gives each batch to the queues of wireguard-go
/// (`device/receive.go:215-218`).
const INBOX_DATAGRAMS: usize = 1024;

/// The entries of the inbox: a kernel batch is one entry, and it can be full.
const fn inbox_entries(kernel_receive_batching: bool) -> usize {
    if kernel_receive_batching {
        INBOX_DATAGRAMS / crate::receive_batch::MAX_BATCH
    } else {
        INBOX_DATAGRAMS
    }
}

/// Longest wait between receive attempts while the underlay keeps returning errors.
const RECV_PUMP_MAX_BACKOFF: Duration = Duration::from_secs(1);

/// The wait before the next receive attempt after `consecutive` errors in a row: none after the
/// first, then 1 ms doubling up to [`RECV_PUMP_MAX_BACKOFF`].
fn recv_pump_backoff(consecutive: u32) -> Option<Duration> {
    let doublings = consecutive.checked_sub(2)?.min(10);
    Some(Duration::from_millis(1 << doublings).min(RECV_PUMP_MAX_BACKOFF))
}

/// Forward everything `recv` yields to `tx`, the loop behind [`DirectTransport`]'s receive pump.
///
/// A receive error is not fatal. An ICMP-induced `EHOSTUNREACH`, a failed disco pong send or any
/// other error from the receive path is logged and retried, backing off per
/// [`recv_pump_backoff`] while errors repeat, so one error cannot stop direct receive for the
/// life of the socket and a persistently failing socket cannot spin. The loop ends only when the
/// receiving side of `tx` is gone or `recv` reports the socket closed (`Ok(None)`).
///
/// While `tx` is full, the pump waits and does not receive. The excess stays in the socket's buffer
/// and the kernel drops what does not fit there, as when Go's receive function waits for room in the
/// queues of wireguard-go. It holds no lock of the socket while it waits.
///
/// `yield_between_batches` yields to the scheduler after every four forwarded batches, so a
/// kernel batch receive that is always ready cannot starve other tasks on the worker.
async fn receive_pump(
    mut recv: impl AsyncFnMut() -> PumpReceived,
    tx: mpsc::Sender<crate::receive_batch::Received<ReceivedData>>,
    yield_between_batches: bool,
) {
    let mut turns = 0;
    let mut errors: u32 = 0;
    loop {
        match recv().await {
            Ok(Some(data)) => {
                if errors > 0 {
                    tracing::debug!(errors, "magicsock recv pump recovered");
                    errors = 0;
                }
                if !data.is_empty() {
                    // `send` uses up the task's turn, as each receive does, also when there is room.
                    // The pump would yield twice as often, so it calls `send` only to wait.
                    let open = match tx.try_send(data) {
                        Ok(()) => true,
                        Err(mpsc::error::TrySendError::Full(data)) => tx.send(data).await.is_ok(),
                        Err(mpsc::error::TrySendError::Closed(_)) => false,
                    };
                    if !open {
                        break;
                    }
                }
                turns += 1;
                if yield_between_batches && turns == 4 {
                    tokio::task::yield_now().await;
                    turns = 0;
                }
            }
            Ok(None) => break,
            Err(e) => {
                errors = errors.saturating_add(1);
                if errors.is_power_of_two() {
                    tracing::warn!(error = %e, consecutive = errors, "magicsock recv pump error");
                }
                if let Some(wait) = recv_pump_backoff(errors) {
                    tokio::select! {
                        () = tokio::time::sleep(wait) => {}
                        () = tx.closed() => break,
                    }
                } else if tx.is_closed() {
                    break;
                }
            }
        }
    }
}

/// A [`MagicSock`]-backed [`UnderlayTransport`] whose peer key is the peer's disco key.
///
/// `send` dispatches each datagram over the peer's confirmed direct path (or drops it with a
/// trace if there is no path — the data plane will retransmit, and the route layer keeps the
/// peer on DERP). `recv` yields one batch of WireGuard datagrams.
pub struct DirectTransport {
    receive_batching: bool,
    kernel_receive_batching: bool,
    inner: Arc<MagicSock>,
    /// Buffers data received via the background pump so `recv` can hand it to the runtime.
    inbox: tokio::sync::Mutex<mpsc::Receiver<crate::receive_batch::Received<ReceivedData>>>,
    _pump: tokio::task::JoinHandle<()>,
}

impl DirectTransport {
    /// Wrap a [`MagicSock`] and spawn the receive pump that feeds [`UnderlayTransport::recv`].
    pub fn new(inner: Arc<MagicSock>) -> Self {
        let kernel_receive_batching = crate::receive_batch::enabled();
        let (tx, rx) = mpsc::channel(inbox_entries(kernel_receive_batching));
        let pump_sock = inner.clone();
        let pump = tokio::spawn(receive_pump(
            async move || {
                if kernel_receive_batching {
                    pump_sock
                        .recv_data_batch()
                        .await
                        .map(|batch| Some(crate::receive_batch::Received::Batch(batch)))
                } else {
                    pump_sock
                        .recv_data()
                        .await
                        .map(|data| data.map(crate::receive_batch::Received::One))
                }
            },
            tx,
            kernel_receive_batching,
        ));

        Self {
            receive_batching: kernel_receive_batching,
            kernel_receive_batching,
            inner,
            inbox: tokio::sync::Mutex::new(rx),
            _pump: pump,
        }
    }

    /// Drain already queued packets as peer batches, without waiting to fill a batch.
    pub fn with_receive_batching(mut self, enabled: bool) -> Self {
        self.receive_batching = enabled || self.kernel_receive_batching;
        self
    }

    /// Access the underlying socket (to register endpoints, send pings, etc).
    pub fn sock(&self) -> &Arc<MagicSock> {
        &self.inner
    }

    /// One batch of received packets, grouped by `key`. Packets with the same key stay in order.
    async fn recv_grouped<K: Eq + Hash>(
        &self,
        key: impl Fn(&ReceivedData) -> K,
    ) -> Vec<Result<(K, ReceivedPackets), Error>> {
        let mut inbox = self.inbox.lock().await;
        let Some(first) = inbox.recv().await else {
            return Vec::new();
        };
        if !self.receive_batching {
            return first
                .into_iter()
                .map(|data| Ok((key(&data), ReceivedPackets::One([data.data].into_iter()))))
                .collect::<Vec<_>>();
        }
        let mut groups = HashMap::new();
        for data in first {
            groups
                .entry(key(&data))
                .or_insert_with(Vec::new)
                .push(data.data);
        }
        if !self.kernel_receive_batching {
            for _ in 1..64 {
                let Ok(batch) = inbox.try_recv() else {
                    break;
                };
                for data in batch {
                    groups
                        .entry(key(&data))
                        .or_insert_with(Vec::new)
                        .push(data.data);
                }
            }
        }
        groups
            .into_iter()
            .map(|(key, packets)| Ok((key, ReceivedPackets::Many(packets.into_iter()))))
            .collect::<Vec<_>>()
    }
}

impl Drop for DirectTransport {
    fn drop(&mut self) {
        self._pump.abort();
    }
}

enum ReceivedPackets {
    One(core::array::IntoIter<ts_packet::PacketMut, 1>),
    Many(std::vec::IntoIter<ts_packet::PacketMut>),
}
impl Iterator for ReceivedPackets {
    type Item = ts_packet::PacketMut;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::One(i) => i.next(),
            Self::Many(i) => i.next(),
        }
    }
}

impl UnderlayTransport for DirectTransport {
    type PeerKey = DiscoPublicKey;
    type Error = Error;

    async fn send(
        &self,
        packet_batch: impl BatchSendIter<Self::PeerKey>,
    ) -> Result<(), Self::Error> {
        // No trusted path drops that peer's packets (fail-closed; we never dial the host network
        // directly) and is reported after the other peers' packets are sent, so the caller can
        // move the peer to DERP. Any other error ends the batch at once and wins over an earlier
        // peer's `NoPath`; the runtime sends one peer per batch, so the two never meet there.
        let mut no_path = false;
        for (peer, pkts) in packet_batch.batch_iter() {
            let pkts: Vec<_> = pkts.into_iter().collect();
            match self.inner.send_wireguard_batch(&peer, &pkts).await {
                Ok(()) => {}
                Err(Error::NoPath) => no_path = true,
                Err(e) => return Err(e),
            }
        }
        if no_path {
            return Err(Error::NoPath);
        }
        Ok(())
    }

    async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
        self.recv_grouped(|data| data.from_disco).await
    }

    async fn recv_with_path(
        &self,
    ) -> impl BatchRecvIter<(Self::PeerKey, Option<Path>), Error = Self::Error> {
        self.recv_grouped(|data| (data.from_disco, Some(data.path())))
            .await
    }
}

/// Maximum `CallMeMaybeVia` frames waiting in [`MagicSock::relay_outbox`]. Each one answers an
/// allocation response, and at most one request per relay server and peer is in flight, so a full
/// outbox means the runtime is not draining it; dropping a frame costs a relay path, nothing else.
const MAX_RELAY_OUTBOX: usize = 64;

// -----------------------------------------------------------------------------------------
// Peer-relay allocation client (upstream `wgengine/magicsock/relaymanager.go`). The state machine
// is `crate::relay_manager`; these are its hooks into the socket.
// -----------------------------------------------------------------------------------------
impl MagicSock {
    /// Replace the set of peer relay servers this node may ask for endpoints (Go
    /// `Conn.updateRelayServersSet`). An empty set turns the allocation client off, which is also
    /// how the caller applies Go's `relayClientEnabled` (`disable-relay-client`, `only-tcp-443`).
    pub fn set_relay_servers(&self, servers: impl IntoIterator<Item = RelayServer>) {
        lock(&self.relay_manager).set_servers(servers);
    }

    /// Turn the peer-relay client on or off (Go `Conn.relayClientEnabled`,
    /// `wgengine/magicsock/magicsock.go:3164-3166`: off when the self node carries
    /// `disable-relay-client` or `only-tcp-443`). Off, no allocation request is sent and a peer's
    /// `CallMeMaybeVia` is ignored (`magicsock.go:2473-2479`). On by default; the runtime sets it
    /// from every self node. This is separate from the relay server set: a node with no relay
    /// server of its own still accepts the endpoints its peers allocate.
    ///
    /// Turning it off also forgets the relay servers, as Go hands its relay manager an empty set
    /// (`magicsock.go:3213-3216`); the runtime supplies them again once it is back on. Offers still
    /// waiting to be sent are dropped too: a peer that got one would start a bind we never join.
    pub fn set_relay_client_enabled(&self, enabled: bool) {
        self.relay_client_enabled.store(enabled, Ordering::Relaxed);
        if !enabled {
            lock(&self.relay_manager).set_servers([]);
            lock(&self.relay_outbox).clear();
        }
    }

    /// Whether the peer-relay client is on; see
    /// [`set_relay_client_enabled`](Self::set_relay_client_enabled).
    pub fn relay_client_enabled(&self) -> bool {
        self.relay_client_enabled.load(Ordering::Relaxed)
    }

    /// Whether any peer relay server is known.
    pub fn has_relay_servers(&self) -> bool {
        lock(&self.relay_manager).has_servers()
    }

    /// Run one round of the allocation client for `peers`, each a `(node key, disco key)` of a
    /// peer the caller has already found relay capable and active.
    ///
    /// Starts relay path discovery for each peer that wants it (Go
    /// `endpoint.wantUDPRelayPathDiscoveryLocked`), resends requests due a retry, and returns the
    /// sealed allocation requests the caller must send over DERP to each relay server's node key.
    /// Sends nothing in TCP-443-only mode (Go's `relayClientEnabled` is false under
    /// `only-tcp-443`).
    pub fn relay_discovery(
        &self,
        now: Instant,
        peers: &[(NodePublicKey, DiscoPublicKey)],
    ) -> Vec<(NodePublicKey, Vec<u8>)> {
        // Requests time out whether or not anything may be sent (Go's timer runs on its own).
        let retries = lock(&self.relay_manager).poll(now);
        if self.only_tcp_443() || !self.relay_client_enabled() {
            return Vec::new();
        }
        // Read path state before taking the manager lock, so the two locks are never held together.
        let states: Vec<_> = {
            let relay = lock(&self.relay_paths);
            let at = Instant::now();
            peers
                .iter()
                .map(|(node, disco)| {
                    let paths = PeerPathState {
                        trusted_direct: false,
                        trusted_relay: relay.get(disco).and_then(|p| p.usable(at)).is_some(),
                    };
                    (*node, *disco, paths, relay.bind_running(disco, at))
                })
                .collect()
        };
        let states: Vec<_> = states
            .into_iter()
            .map(|(node, disco, mut paths, bind_running)| {
                paths.trusted_direct = self.best_addr(&disco).is_some();
                (node, disco, paths, bind_running)
            })
            .collect();
        let us = self.our_disco.public_key();
        let requests = {
            let mut m = lock(&self.relay_manager);
            let mut requests = retries;
            for (node, disco, paths, bind_running) in states {
                if m.want_discovery(&disco, now, paths) {
                    requests.extend(m.start_discovery(disco, node, us, now, bind_running));
                }
            }
            requests
        };
        requests
            .into_iter()
            .filter_map(|r| {
                match disco::seal_allocate_request(
                    &self.our_disco,
                    &r.server.disco_key,
                    r.client_disco,
                    r.generation,
                ) {
                    Ok(frame) => Some((r.server.node_key, frame)),
                    Err(e) => {
                        tracing::debug!(error = %e, "sealing relay allocation request");
                        None
                    }
                }
            })
            .collect()
    }

    /// Take the sealed `CallMeMaybeVia` frames waiting to go to peers over DERP, as
    /// `(peer node key, frame)`.
    pub fn take_relay_outbox(&self) -> Vec<(NodePublicKey, Vec<u8>)> {
        core::mem::take(&mut *lock(&self.relay_outbox))
    }

    /// Wait until [`take_relay_outbox`](Self::take_relay_outbox) may have something to return.
    pub async fn relay_outbox_ready(&self) {
        self.relay_outbox_ready.notified().await;
    }

    /// Act on a relay server's answer to our allocation request (Go `Conn.handleDiscoMessage` for
    /// `AllocateUDPRelayEndpointResponse`, `wgengine/magicsock/magicsock.go:2531-2586`, then
    /// `relayManager.handleNewServerEndpointRunLoop`, `wgengine/magicsock/relaymanager.go:767-872`).
    ///
    /// `derp_node_src` is the node key of the DERP connection the response arrived on. As in Go,
    /// the disco key that sealed the response must be the one the netmap gives that node ("from
    /// peer via DERP whose netmap discokey != disco source"), and the response must answer a
    /// request in flight to that node. Then, as Go does, we tell the peer with a `CallMeMaybeVia`
    /// and start our own bind handshake with the relay server.
    async fn handle_allocate_response(
        &self,
        sender: DiscoPublicKey,
        generation: u32,
        endpoint: RelayServerEndpoint,
        derp_node_src: &NodePublicKey,
    ) {
        if !self.call_me_maybe_sender_allowed(&sender, derp_node_src) {
            return;
        }
        // A reply that lands after the relay client was turned off starts nothing: the client
        // neither allocates nor binds while off (`magicsock.go:3164-3166`).
        if !self.relay_client_enabled() {
            return;
        }
        let allocated = lock(&self.relay_manager).on_response(
            derp_node_src,
            &sender,
            generation,
            endpoint,
            Instant::now(),
        );
        let Some(allocated) = allocated else {
            tracing::trace!(
                server = %derp_node_src,
                generation,
                "ignoring relay allocation response that answers no request in flight"
            );
            return;
        };
        tracing::debug!(
            server = %allocated.server.node_key,
            peer = %allocated.peer_disco,
            vni = allocated.endpoint.vni,
            "relay server allocated an endpoint"
        );
        // Go sends the `CallMeMaybeVia` whether or not it starts a handshake itself.
        match disco::seal_call_me_maybe_via(
            &self.our_disco,
            &allocated.peer_disco,
            &allocated.endpoint,
        ) {
            Ok(frame) => {
                let mut outbox = lock(&self.relay_outbox);
                // Checked under the lock `set_relay_client_enabled` clears the outbox under, so
                // no offer is queued behind that clear.
                if !self.relay_client_enabled() {
                    return;
                }
                if outbox.len() < MAX_RELAY_OUTBOX {
                    outbox.push((allocated.peer_node, frame));
                    drop(outbox);
                    self.relay_outbox_ready.notify_one();
                } else {
                    tracing::debug!("relay outbox full, dropping call-me-maybe-via");
                }
            }
            Err(e) => tracing::debug!(error = %e, "sealing call-me-maybe-via"),
        }
        self.start_relay_handshake(allocated.peer_disco, allocated.endpoint)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use core::net::SocketAddrV4;

    use super::*;
    use crate::reflexive::MAX_REFLEXIVE_ADDRS;

    #[tokio::test]
    async fn receive_bridge_coalesces_ready_packets_with_a_bound_and_peer_fifo() {
        let (tx, rx) = mpsc::channel(INBOX_DATAGRAMS);
        let key = ts_keys::DiscoPrivateKey::random().public_key();
        let other = ts_keys::DiscoPrivateKey::random().public_key();
        let sock = Arc::new(plain_sock().await);
        let transport = DirectTransport {
            inner: sock,
            receive_batching: true,
            kernel_receive_batching: false,
            inbox: tokio::sync::Mutex::new(rx),
            _pump: tokio::spawn(std::future::pending()),
        };
        for n in 0..65u8 {
            tx.send(crate::receive_batch::Received::One(ReceivedData {
                from_disco: if n % 2 == 0 { key } else { other },
                from_addr: localhost(),
                relay_vni: None,
                data: PacketMut::from(&[n][..]),
            }))
            .await
            .unwrap();
        }
        let batches = transport.recv().await;
        let mut count = 0;
        for result in batches.batch_iter() {
            let (peer, packets) = result.unwrap();
            let expected: Vec<_> = (0..64u8)
                .filter(|n| (*n % 2 == 0) == (peer == key))
                .collect();
            assert_eq!(
                packets
                    .into_iter()
                    .map(|p| p.as_ref()[0])
                    .collect::<Vec<_>>(),
                expected
            );
            count += expected.len();
        }
        assert_eq!(count, 64);
        let batches = tokio::time::timeout(std::time::Duration::from_millis(100), transport.recv())
            .await
            .unwrap();
        let (_, packets) = batches.batch_iter().next().unwrap().unwrap();
        assert_eq!(
            packets
                .into_iter()
                .map(|p| p.as_ref()[0])
                .collect::<Vec<_>>(),
            [64]
        );
    }

    /// A receive with the paths gives the source address of direct data, and the relay and its VNI of
    /// relayed data. Packets of one peer that came different ways stay apart, and each way in order.
    #[tokio::test]
    async fn received_data_carries_its_path() {
        use ts_transport::{BatchRecvIter, UnderlayTransport};

        let sock = Arc::new(plain_sock().await);
        let peer = DiscoPrivateKey::random().public_key();
        let direct: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        let relay: SocketAddr = "192.0.2.2:7777".parse().unwrap();
        lock(&sock.addr_to_disco).insert(direct, peer);
        sock.confirm_relay_path_for_test(peer, relay, 3);
        for receive_batching in [false, true] {
            let (tx, rx) = mpsc::channel(INBOX_DATAGRAMS);
            for n in 0..6u8 {
                let (wire, from) = if n % 2 == 0 {
                    (vec![n], direct)
                } else {
                    (disco::geneve_encap_wireguard(3, &[n]).to_vec(), relay)
                };
                let data = sock.demux_datagram((PacketMut::from(wire), from)).await;
                let data = data.unwrap().expect("data of a known peer");
                tx.send(crate::receive_batch::Received::One(data))
                    .await
                    .unwrap();
            }
            let transport = DirectTransport {
                inner: sock.clone(),
                receive_batching,
                kernel_receive_batching: false,
                inbox: tokio::sync::Mutex::new(rx),
                _pump: tokio::spawn(std::future::pending()),
            };
            let mut got = HashMap::<_, Vec<u8>>::new();
            let mut groups = 0;
            while got.values().map(Vec::len).sum::<usize>() < 6 {
                for group in transport.recv_with_path().await.batch_iter() {
                    let (from, packets) = group.unwrap();
                    let packets = packets.into_iter().map(|packet| packet[0]);
                    got.entry(from).or_default().extend(packets);
                    groups += 1;
                }
            }
            let relayed = Path::PeerRelay { relay, vni: 3 };
            let want = HashMap::from([
                ((peer, Some(Path::Direct(direct))), vec![0, 2, 4]),
                ((peer, Some(relayed)), vec![1, 3, 5]),
            ]);
            assert_eq!(got, want);
            assert_eq!(groups, if receive_batching { 2 } else { 6 });
        }
    }

    fn host_unreachable() -> Error {
        Error::Io(std::io::ErrorKind::HostUnreachable.into())
    }

    fn pump_data(payload: &[u8]) -> crate::receive_batch::Received<ReceivedData> {
        crate::receive_batch::Received::One(ReceivedData {
            from_disco: DiscoPrivateKey::random().public_key(),
            from_addr: localhost(),
            relay_vni: None,
            data: PacketMut::from(payload),
        })
    }

    /// Spawn [`receive_pump`] over a scripted receive source. Each call to the source takes the
    /// next scripted result; once the script runs out the call never completes. Returns the call
    /// count, the receiving end of the pump's channel and the pump task.
    fn spawn_scripted_pump(
        script: impl IntoIterator<Item = PumpReceived, IntoIter: Send + 'static>,
    ) -> (
        Arc<std::sync::atomic::AtomicUsize>,
        mpsc::Receiver<crate::receive_batch::Received<ReceivedData>>,
        tokio::task::JoinHandle<()>,
    ) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let mut script = script.into_iter();
        let (tx, rx) = mpsc::channel(INBOX_DATAGRAMS);
        let pump = tokio::spawn(receive_pump(
            async move || {
                counter.fetch_add(1, Ordering::Relaxed);
                match script.next() {
                    Some(result) => result,
                    None => core::future::pending().await,
                }
            },
            tx,
            false,
        ));
        (calls, rx, pump)
    }

    /// One receive error (an ICMP-induced `EHOSTUNREACH`, a failed pong send) must not end the
    /// pump: data received after it still reaches the transport.
    #[tokio::test(start_paused = true)]
    async fn receive_pump_keeps_delivering_after_an_error() {
        let (_, mut rx, _pump) = spawn_scripted_pump([
            Err(host_unreachable()),
            Ok(Some(pump_data(b"after-one-error"))),
            Err(host_unreachable()),
            Err(Error::NoPath),
            Ok(Some(pump_data(b"after-two-errors"))),
        ]);
        for expected in [&b"after-one-error"[..], b"after-two-errors"] {
            let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("pump stalled after an error")
                .expect("pump ended after an error");
            let got: Vec<_> = got.into_iter().collect();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].data.as_ref(), expected);
        }
    }

    /// A source that fails on every call is retried, but not in a tight loop: the first error is
    /// retried at once, then the wait doubles from 1 ms to a 1 s cap.
    #[tokio::test(start_paused = true)]
    async fn receive_pump_backs_off_while_errors_persist() {
        // Bounded so a pump that spins without waiting ends the script (and the test) quickly
        // instead of hanging the paused clock.
        let (calls, _rx, _pump) =
            spawn_scripted_pump(std::iter::repeat_with(|| Err(host_unreachable())).take(1000));
        let calls_now = || calls.load(Ordering::Relaxed);

        // t = 0 and the immediate retry, then waits of 1, 2, 4, ... 512 ms (1.023 s in all),
        // then one call a second.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(
            calls_now(),
            12,
            "two immediate calls and ten doubling waits"
        );

        let before = calls_now();
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(calls_now() - before, 10, "capped at one retry a second");
    }

    /// The pump ends once nothing can read what it forwards: promptly while it is backing off
    /// from errors, and on the next delivery otherwise. It also ends when the source reports the
    /// socket closed.
    #[tokio::test(start_paused = true)]
    async fn receive_pump_exits_when_the_receiver_is_dropped() {
        // Backing off between errors: well into the 1 s waits when the receiver goes.
        let (_, rx, pump) =
            spawn_scripted_pump(std::iter::repeat_with(|| Err(host_unreachable())).take(1000));
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(rx);
        tokio::time::timeout(Duration::from_millis(1), pump)
            .await
            .expect("pump kept backing off after the receiver was dropped")
            .unwrap();

        // Delivering data.
        let (_, rx, pump) =
            spawn_scripted_pump(std::iter::repeat_with(|| Ok(Some(pump_data(b"x")))).take(1000));
        drop(rx);
        tokio::time::timeout(Duration::from_millis(1), pump)
            .await
            .expect("pump kept receiving after the receiver was dropped")
            .unwrap();

        // The source reports the socket closed.
        let (calls, _rx, pump) = spawn_scripted_pump([Ok(None)]);
        tokio::time::timeout(Duration::from_millis(1), pump)
            .await
            .expect("pump kept receiving from a closed socket")
            .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    /// Without a reader the pump fills the inbox and does not receive any more. It goes on, in order
    /// and without a loss, when the reader takes the datagrams, and it ends when the reader goes away
    /// while it waits.
    #[tokio::test(start_paused = true)]
    async fn receive_pump_waits_for_a_stalled_reader() {
        const SENT: usize = 5 * INBOX_DATAGRAMS;
        let script = |n: usize| Ok(Some(pump_data(&n.to_be_bytes())));
        let (calls, mut rx, _pump) = spawn_scripted_pump((0..SENT).map(script));
        let settle = async || tokio::time::sleep(Duration::from_secs(1)).await;
        settle().await;
        // One more than fits: the pump holds it while it waits.
        assert_eq!(calls.load(Ordering::Relaxed), INBOX_DATAGRAMS + 1);
        assert_eq!(rx.len(), INBOX_DATAGRAMS);
        for expected in 0..SENT {
            let got: Vec<_> = rx.recv().await.unwrap().into_iter().collect();
            assert_eq!(got[0].data.as_ref(), expected.to_be_bytes());
        }

        let (_, rx, pump) = spawn_scripted_pump((0..SENT).map(script));
        settle().await;
        assert!(!pump.is_finished());
        drop(rx);
        tokio::time::timeout(Duration::from_millis(1), pump)
            .await
            .expect("the pump waited for a reader that is gone")
            .unwrap();
    }

    /// The inbox of a socket that receives in kernel batches holds as many datagrams.
    #[test]
    fn the_inbox_counts_datagrams_not_batches() {
        assert_eq!(inbox_entries(false), INBOX_DATAGRAMS);
        assert_eq!(
            inbox_entries(true) * crate::receive_batch::MAX_BATCH,
            INBOX_DATAGRAMS
        );
    }

    /// While nothing reads the transport, its pump stops and the kernel's buffer takes the rest. The
    /// socket stays usable: it sends, and nothing that wants its locks waits. What the inbox holds
    /// arrives when the reader is back, and new datagrams after that.
    #[tokio::test]
    async fn a_stalled_direct_transport_leaves_the_socket_usable() {
        use ts_transport::{BatchRecvIter, UnderlayTransport};

        let sock = Arc::new(plain_sock().await);
        let peer = DiscoPrivateKey::random().public_key();
        let peer_sock = UdpSocket::bind(localhost()).await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        lock(&sock.addr_to_disco).insert(peer_addr, peer);
        let transport = DirectTransport::new(sock.clone());
        let to = sock.local_addr().unwrap();
        // Send in small groups and let the pump take each, so that the kernel loses none before the
        // inbox is full.
        let mut sent = 0u32;
        let entries = inbox_entries(crate::receive_batch::enabled());
        let is_full = |sock: &DirectTransport| {
            let inbox = sock.inbox.try_lock().unwrap();
            inbox.len() == entries
        };
        while !is_full(&transport) {
            peer_sock.send_to(&sent.to_be_bytes(), to).await.unwrap();
            sent += 1;
            tokio::task::yield_now().await;
            assert!(sent < 100 * INBOX_DATAGRAMS as u32, "the inbox has a limit");
        }
        for _ in 0..100 {
            peer_sock
                .send_to(&u32::MAX.to_be_bytes(), to)
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
        assert!(is_full(&transport));

        sock.sock().await.send_to(b"out", peer_addr).await.unwrap();
        let mut buf = [0; 8];
        let got = tokio::time::timeout(Duration::from_secs(5), peer_sock.recv_from(&mut buf));
        assert_eq!(got.await.unwrap().unwrap().0, 3);

        let mut got = vec![];
        tokio::time::timeout(Duration::from_secs(20), async {
            while got.last() != Some(&u32::MAX) {
                for group in transport.recv().await.batch_iter() {
                    let (_, packets) = group.unwrap();
                    got.extend(
                        packets
                            .into_iter()
                            .map(|p| u32::from_be_bytes(p.as_ref().try_into().unwrap())),
                    );
                }
            }
        })
        .await
        .expect("the pump goes on");
        assert!(got.is_sorted());
        assert!(got.len() >= entries);
    }

    /// End to end through [`DirectTransport::new`] and a real socket: the pump's first receive
    /// fails, and a WireGuard datagram a known peer sends afterwards still comes out of `recv`.
    #[tokio::test]
    async fn direct_transport_receives_after_a_receive_error() {
        use ts_transport::{BatchRecvIter, UnderlayTransport};

        let sock = Arc::new(plain_sock().await);
        let peer = DiscoPrivateKey::random().public_key();
        let peer_sock = UdpSocket::bind(localhost()).await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        sock.addr_to_disco.lock().unwrap().insert(peer_addr, peer);
        // The receive path reports this before reading the socket, as it does an error from a
        // control frame demuxed in an earlier batch.
        sock.connected_rx.lock().await.pending_error = Some(host_unreachable());
        let transport = DirectTransport::new(sock.clone());

        peer_sock
            .send_to(b"after-error", sock.local_addr().unwrap())
            .await
            .unwrap();
        let batch = tokio::time::timeout(Duration::from_secs(2), transport.recv())
            .await
            .expect("timed out waiting for transport recv");
        let mut got = batch.batch_iter();
        let (from, packets) = got
            .next()
            .expect("the pump ended after the receive error")
            .unwrap();
        assert_eq!(from, peer);
        let packets: Vec<_> = packets.into_iter().collect();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].as_ref(), b"after-error");
    }

    /// A pong that fails to send (`EHOSTUNREACH`, as to an on-link host the OS will not let us
    /// reach) is the reply's failure, not the receive's: the WireGuard datagram the peer sends
    /// next still comes out of both receive calls, and no error does.
    #[tokio::test]
    async fn pong_send_failure_does_not_fail_receive() {
        let sender_disco = DiscoPrivateKey::random();
        let sender_node = ts_keys::NodePrivateKey::random().public_key();
        let our_disco = DiscoPrivateKey::random();
        let sock = MagicSock::bind(
            localhost(),
            our_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(verifier_for(sender_disco.public_key(), sender_node));
        let to = sock.local_addr().unwrap();
        let peer = UdpSocket::bind(localhost()).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        sock.addr_to_disco
            .lock()
            .unwrap()
            .insert(peer_addr, sender_disco.public_key());
        lock(&sock.unreachable).insert(peer_addr);

        for batched in [false, true] {
            let ping = disco::seal_ping(
                &sender_disco,
                sender_node,
                &our_disco.public_key(),
                disco::random_tx_id(),
            )
            .unwrap();
            peer.send_to(&ping, to).await.unwrap();
            peer.send_to(b"after-ping", to).await.unwrap();
            let received = tokio::time::timeout(Duration::from_secs(2), async {
                if !batched {
                    return sock.recv_data().await.map(Option::unwrap);
                }
                loop {
                    // The ping's batch is consumed as control traffic and yields nothing.
                    if let Some(data) = sock.recv_data_batch().await?.into_iter().next() {
                        return Ok(data);
                    }
                }
            })
            .await
            .expect("timed out waiting for the datagram after the ping");
            let data = received.expect("a failed pong send must not fail the receive");
            assert_eq!(data.data.as_ref(), b"after-ping", "batched: {batched}");
            assert_eq!(data.from_disco, sender_disco.public_key());
        }
    }

    /// A peer pinging an unreachable candidate every 5 s for five minutes gets one warning a
    /// minute, each counting the failures suppressed since the last.
    #[test]
    fn pong_send_failure_log_is_rate_limited() {
        let start = Instant::now();
        let mut budget = WarnBudget::default();
        let warnings: Vec<_> = (0..300)
            .step_by(5)
            .filter_map(|secs| {
                budget
                    .admit(
                        start + Duration::from_secs(secs),
                        PONG_SEND_FAILURE_LOG_WINDOW,
                    )
                    .map(|suppressed| (secs, suppressed))
            })
            .collect();
        assert_eq!(
            warnings,
            [(0, 0), (60, 11), (120, 11), (180, 11), (240, 11)]
        );
        assert_eq!(
            budget.suppressed, 11,
            "the last minute waits for the next warning"
        );
    }

    #[tokio::test]
    async fn direct_demux_transfers_owned_buffer_and_preserves_truncation() {
        let sock = plain_sock().await;
        let peer = ts_keys::DiscoPrivateKey::random().public_key();
        let source: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        sock.addr_to_disco.lock().unwrap().insert(source, peer);
        let packet = PacketMut::from(vec![7; RECV_BUF + 100]);
        let address = packet.as_ref().as_ptr();
        let data = sock
            .demux_datagram((packet, source))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            data.data.as_ref().as_ptr(),
            address,
            "demux transfers ownership"
        );
        assert_eq!(data.data.len(), RECV_BUF);
        assert!(data.data.as_ref().iter().all(|v| *v == 7));
        assert_eq!(data.from_disco, peer);
        assert_eq!(data.from_addr, source);
    }

    #[tokio::test]
    async fn batch_demux_preserves_sources_and_unknown_frames_are_dropped() {
        let sock = plain_sock().await;
        let a = ts_keys::DiscoPrivateKey::random().public_key();
        let b = ts_keys::DiscoPrivateKey::random().public_key();
        let source_a: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let source_b: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        sock.addr_to_disco.lock().unwrap().insert(source_a, a);
        sock.addr_to_disco.lock().unwrap().insert(source_b, b);
        {
            let mut state = sock.connected_rx.lock().await;
            for i in 0..20u8 {
                state.pending.push_back((
                    PacketMut::from(&[i]),
                    if i % 2 == 0 { source_a } else { source_b },
                ));
            }
        }
        let first = sock.recv_data_batch().await.unwrap();
        assert_eq!(first.len(), 16);
        let second = sock.recv_data_batch().await.unwrap();
        assert_eq!(second.len(), 4);
        for (i, data) in first.into_iter().chain(second).enumerate() {
            assert_eq!(data.from_disco, if i % 2 == 0 { a } else { b });
            assert_eq!(data.from_addr, if i % 2 == 0 { source_a } else { source_b });
            assert_eq!(data.data.as_ref(), &[i as u8]);
        }
        assert!(
            sock.demux_datagram((PacketMut::from(&[1]), "127.0.0.1:9999".parse().unwrap()))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn cancelled_control_handler_retains_raw_tail_and_ready_data() {
        let sock = plain_sock().await;
        let peer = ts_keys::DiscoPrivateKey::random().public_key();
        let source: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        sock.addr_to_disco.lock().unwrap().insert(source, peer);
        {
            let mut state = sock.connected_rx.lock().await;
            state.pending.extend([
                (PacketMut::from(&b"ready"[..]), source),
                (PacketMut::from(&b"control"[..]), source),
                (PacketMut::from(&b"tail"[..]), source),
            ]);
            async fn suspended_control(
                sock: &MagicSock,
                datagram: crate::receive_batch::Datagram,
            ) -> Result<Option<ReceivedData>, Error> {
                if datagram.0.as_ref() == b"control" {
                    core::future::pending().await
                } else {
                    sock.demux_datagram(datagram).await
                }
            }
            let demux = |datagram| suspended_control(&sock, datagram);
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(10),
                    demux_receive_batch(&mut state, demux)
                )
                .await
                .is_err()
            );
            assert_eq!(state.ready.len(), 1);
            assert_eq!(state.pending.len(), 1);
        }
        let result = sock.recv_data_batch().await.unwrap();
        assert_eq!(
            result.iter().map(|d| d.data.as_ref()).collect::<Vec<_>>(),
            vec![&b"ready"[..], &b"tail"[..]]
        );
    }

    #[tokio::test]
    async fn batch_control_error_delivers_preceding_data_before_error() {
        let sock = plain_sock().await;
        let peer = ts_keys::DiscoPrivateKey::random().public_key();
        let source: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        sock.addr_to_disco.lock().unwrap().insert(source, peer);
        {
            let mut state = sock.connected_rx.lock().await;
            state.pending.extend([
                (PacketMut::from(&b"data"[..]), source),
                (PacketMut::from(&b"error"[..]), source),
            ]);
            async fn fail_control(
                sock: &MagicSock,
                datagram: crate::receive_batch::Datagram,
            ) -> Result<Option<ReceivedData>, Error> {
                if datagram.0.as_ref() == b"error" {
                    Err(Error::NoPath)
                } else {
                    sock.demux_datagram(datagram).await
                }
            }
            let result = demux_receive_batch(&mut state, |datagram| fail_control(&sock, datagram))
                .await
                .unwrap();
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].data.as_ref(), b"data");
        }
        assert!(matches!(sock.recv_data_batch().await, Err(Error::NoPath)));
    }

    fn localhost() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    /// The cadence gates retry unanswered candidates throughout a 15-minute session;
    /// neither quiet-down nor upgrade probing applies without a trusted best address.
    #[test]
    fn unanswered_candidates_keep_retrying_without_a_netmap_change() {
        let addr: SocketAddr = "203.0.113.25:41641".parse().unwrap();
        let mut pp = PeerPaths::default();
        pp.add_netmap_candidates([addr]);
        let start = Instant::now();
        let mut sent = 0;
        for secs in (0..=900).step_by(2) {
            let now = start + Duration::from_secs(secs);
            assert!(pp.needs_refresh(now));
            let candidates = pp.candidates_to_ping(now);
            if secs % 6 == 0 {
                assert_eq!(candidates, vec![addr]);
                pp.note_ping_sent(disco::random_tx_id(), addr, now);
                sent += 1;
            } else {
                assert!(candidates.is_empty(), "only the 5s discovery floor applies");
            }
        }
        assert_eq!(sent, 151);
    }

    /// Keep the laptop alive across a node restart, including its stale-key window. An
    /// unsupported candidate must not starve the working endpoint on subsequent discovery rounds.
    #[tokio::test]
    async fn restart_direct_recovers_despite_a_failed_candidate() {
        async fn receive_one(sock: &MagicSock) -> Inbound {
            let mut buf = [0; 2048];
            let (n, _) = tokio::time::timeout(
                Duration::from_secs(2),
                sock.sock().await.recv_from(&mut buf),
            )
            .await
            .expect("a disco frame must arrive")
            .unwrap();
            disco::open(&sock.our_disco, &mut buf[..n]).unwrap()
        }

        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let old_disco = DiscoPrivateKey::random();
        let laptop_key = ts_keys::NodePrivateKey::random().public_key();
        let laptop_disco = DiscoPrivateKey::random();
        let laptop_pub = laptop_disco.public_key();
        let known_node_disco = Arc::new(std::sync::RwLock::new(old_disco.public_key()));
        let known = known_node_disco.clone();
        let laptop = MagicSock::bind(localhost(), laptop_disco, laptop_key)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(move |disco, claimed| {
                *disco == *known.read().unwrap() && claimed.is_none_or(|key| *key == node_key)
            }));
        let laptop_addr = laptop.local_addr().unwrap();
        let old = MagicSock::bind(localhost(), old_disco.clone(), node_key)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());
        let node_addr = old.local_addr().unwrap();
        old.set_netmap_endpoints(laptop_pub, [laptop_addr]);
        laptop.set_netmap_endpoints(old_disco.public_key(), [node_addr]);
        old.note_peer_activity(&laptop_pub, Instant::now());
        assert_eq!(old.send_pings().await.unwrap(), 1);
        laptop
            .handle_disco(receive_one(&laptop).await, node_addr)
            .await
            .unwrap();
        old.handle_disco(receive_one(&old).await, laptop_addr)
            .await
            .unwrap();
        assert_eq!(old.best_addr(&laptop_pub), Some(laptop_addr));
        laptop.note_peer_activity(&old_disco.public_key(), Instant::now());
        assert_eq!(laptop.send_pings().await.unwrap(), 1);
        old.handle_disco(receive_one(&old).await, laptop_addr)
            .await
            .unwrap();
        laptop
            .handle_disco(receive_one(&laptop).await, node_addr)
            .await
            .unwrap();
        assert_eq!(laptop.best_addr(&old_disco.public_key()), Some(node_addr));

        // Same node key and UDP port, new disco key; the laptop's socket and path state survive.
        drop(old);
        let new_disco = DiscoPrivateKey::random();
        let new_pub = new_disco.public_key();
        let restarted = MagicSock::bind(node_addr, new_disco, node_key)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());
        restarted.set_netmap_endpoints(laptop_pub, [laptop_addr]);
        restarted.note_peer_activity(&laptop_pub, Instant::now());
        assert_eq!(restarted.send_pings().await.unwrap(), 1);
        let early = receive_one(&laptop).await;
        assert!(matches!(early, Inbound::Ping { sender, .. } if sender == new_pub));
        // Go also drops a sender disco key not yet known through netmap/TSMP.
        laptop.handle_disco(early, node_addr).await.unwrap();
        assert_eq!(restarted.best_addr(&laptop_pub), None);

        // Control catches up without changing the laptop's key or endpoints.
        *known_node_disco.write().unwrap() = new_pub;
        laptop.changed_active_disco(&old_disco.public_key(), &new_pub);
        assert_eq!(laptop.send_pings_to_peer_now(&new_pub).await.unwrap(), 1);
        restarted
            .handle_disco(receive_one(&restarted).await, laptop_addr)
            .await
            .unwrap();
        laptop
            .handle_disco(receive_one(&laptop).await, node_addr)
            .await
            .unwrap();
        assert_eq!(laptop.best_addr(&new_pub), Some(node_addr));
        assert_eq!(
            restarted.best_addr(&laptop_pub),
            None,
            "an inbound ping is not a solicited pong"
        );

        // A candidate the IPv4-only socket cannot send to, injected through the unfiltered test
        // seam (the netmap path now drops an IPv6 endpoint before it can reach a sweep; any
        // address whose send fails models the case). Fix the sweep order at the emitter seam to
        // model a stable HashMap order with the bad address first.
        let bad: SocketAddr = "[::1]:41641".parse().unwrap();
        restarted.add_peer_endpoints_unfiltered(laptop_pub, [bad]);
        let now = Instant::now() + Duration::from_secs(6);
        let work = {
            let mut paths = lock(&restarted.paths);
            let pp = paths.get_mut(&laptop_pub).unwrap();
            assert!(pp.needs_refresh(now));
            let mut addrs = pp.candidates_to_ping(now);
            assert_eq!(
                addrs.len(),
                2,
                "failed early discovery is retried after the 5s floor"
            );
            addrs.sort_by_key(|addr| !addr.is_ipv6());
            addrs
                .into_iter()
                .map(|addr| {
                    let tx = disco::random_tx_id();
                    pp.note_ping_sent(tx, addr, now);
                    (laptop_pub, addr, tx, None)
                })
                .collect()
        };
        assert_eq!(
            restarted.emit_disco_pings(work).await.unwrap().0,
            1,
            "one failed candidate must not abort discovery of the working endpoint"
        );
        laptop
            .handle_disco(receive_one(&laptop).await, node_addr)
            .await
            .unwrap();
        restarted
            .handle_disco(receive_one(&restarted).await, laptop_addr)
            .await
            .unwrap();
        assert_eq!(restarted.best_addr(&laptop_pub), Some(laptop_addr));
    }

    /// A DERP source (Go `derpNodeSrc`) carrying a node key nothing is bound to. For relayed-disco
    /// tests that install [`allow_all`]: the sender's identity cannot change their outcome, only
    /// its presence matters.
    fn derp_src() -> DerpSource {
        derp_src_of(ts_keys::NodePrivateKey::random().public_key())
    }

    /// A DERP source for a frame delivered on `node_key`'s own connection — what a real peer's
    /// frames look like, and what the sender-binding gate is checked against.
    fn derp_src_of(node_key: NodePublicKey) -> DerpSource {
        DerpSource {
            node_key,
            region_id: 1,
        }
    }

    /// A verifier that accepts every disco frame. The loopback ping/pong/data tests are not
    /// exercising the binding check (they have no netmap), so they install this to keep the
    /// now-fail-closed Ping/CallMeMaybe handlers answering. Tests that *do* exercise the binding
    /// check build a discriminating closure instead.
    fn allow_all() -> BindingVerifier {
        Arc::new(|_: &DiscoPublicKey, _: Option<&NodePublicKey>| true)
    }

    /// A capability lookup that reports every node key at [`CapabilityVersion::CURRENT`], which is
    /// above Go's relay floor. The peer-relay tests are not exercising the relay-capability gate
    /// (it has its own tests), so they install this to get past it.
    fn all_relay_capable() -> PeerCapVersionLookup {
        Arc::new(|_: &NodePublicKey| Some(CapabilityVersion::CURRENT))
    }

    /// Bind a magicsock with the IPv6 candidate gate `enable`d (or not) for filter tests. With the
    /// gate on, the underlay is bound dual-stack (`[::]:0`), so the socket can send IPv6 and the
    /// gate is the only thing under test; with it off, the IPv4-only default.
    async fn sock_with_ipv6(enable: bool) -> MagicSock {
        MagicSock::bind(
            if enable {
                "[::]:0".parse().unwrap()
            } else {
                localhost()
            },
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_enable_ipv6(enable)
    }

    /// Bind a plain magicsock for self-endpoint tests.
    async fn plain_sock() -> MagicSock {
        MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn no_stun4localport_without_symmetric_nat() {
        let sock = plain_sock().await;
        // One reflexive address: not symmetric, no flag → no Stun4LocalPort candidate.
        sock.reflexive
            .lock()
            .unwrap()
            .insert("203.0.113.5:51000".parse().unwrap());
        let eps = sock.self_endpoints();
        assert!(
            !eps.iter().any(|e| e.ty == SelfEndpointType::Stun4LocalPort),
            "no hard-NAT guess when not symmetric: {eps:?}"
        );
    }

    #[tokio::test]
    async fn detects_symmetric_nat_from_two_reflexive_and_emits_guess() {
        let sock = plain_sock().await;
        let local_port = sock.local_addr().unwrap().port();
        // Two DISTINCT reflexive v4 addr:ports observed on the one socket ⇒ endpoint-dependent
        // mapping ⇒ symmetric NAT detected.
        {
            let mut r = sock.reflexive.lock().unwrap();
            r.insert("203.0.113.5:51000".parse().unwrap());
            r.insert("203.0.113.5:52000".parse().unwrap());
        }
        let eps = sock.self_endpoints();
        // The guess pairs the reflexive IP with our LOCAL port.
        let guesses: Vec<_> = eps
            .iter()
            .filter(|e| e.ty == SelfEndpointType::Stun4LocalPort)
            .collect();
        assert!(
            !guesses.is_empty(),
            "expected a Stun4LocalPort guess: {eps:?}"
        );
        assert!(
            guesses.iter().all(|e| e.addr.port() == local_port),
            "guess must use the local bound port"
        );
        assert!(
            guesses
                .iter()
                .all(|e| e.addr.ip() == "203.0.113.5".parse::<core::net::IpAddr>().unwrap()),
            "guess must use the reflexive IP"
        );
    }

    #[tokio::test]
    async fn explicit_symmetric_flag_emits_guess_with_one_reflexive() {
        let sock = plain_sock().await;
        let local_port = sock.local_addr().unwrap().port();
        // A single reflexive whose port differs from our local port; flag set explicitly.
        sock.reflexive
            .lock()
            .unwrap()
            .insert("198.51.100.9:60000".parse().unwrap());
        sock.set_symmetric_nat(true);
        let eps = sock.self_endpoints();
        let guess = eps
            .iter()
            .find(|e| e.ty == SelfEndpointType::Stun4LocalPort)
            .expect("explicit symmetric flag must emit a guess");
        assert_eq!(guess.addr.port(), local_port);
        assert_eq!(
            guess.addr.ip(),
            "198.51.100.9".parse::<core::net::IpAddr>().unwrap()
        );
    }

    /// A reflexive whose port already equals our local bound port produces NO Stun4LocalPort guess:
    /// the guess `(reflexive_ip, local_port)` would be byte-identical to the reflexive endpoint
    /// already listed as a `Stun` candidate, so the `guess.port() == refl.port()` skip suppresses it.
    #[tokio::test]
    async fn stun4localport_skips_reflexive_already_on_local_port() {
        let sock = plain_sock().await;
        let local_port = sock.local_addr().unwrap().port();
        // The reflexive's port IS our local port (not a symmetric remap).
        let refl = SocketAddr::new("203.0.113.5".parse().unwrap(), local_port);
        sock.reflexive.lock().unwrap().insert(refl);
        sock.set_symmetric_nat(true);

        let eps = sock.self_endpoints();
        assert!(
            !eps.iter().any(|e| e.ty == SelfEndpointType::Stun4LocalPort),
            "no degenerate guess when the reflexive already uses the local port: {eps:?}"
        );
        // The reflexive is still present as a plain Stun candidate (and not duplicated).
        assert_eq!(
            eps.iter()
                .filter(|e| e.ty == SelfEndpointType::Stun && e.addr == refl)
                .count(),
            1,
            "the reflexive remains exactly once as a Stun candidate"
        );
    }

    /// Two reflexives that share an IP but differ only in port both map to the same guess
    /// `(ip, local_port)`; the dedup must emit that Stun4LocalPort candidate exactly once.
    #[tokio::test]
    async fn stun4localport_dedups_identical_guesses() {
        let sock = plain_sock().await;
        let local_port = sock.local_addr().unwrap().port();
        // Two distinct reflexive ports (neither equal to local_port) ⇒ symmetric detected, and both
        // collapse to the single guess (203.0.113.5, local_port).
        let other_port = local_port.wrapping_add(1).max(1);
        let yet_another = local_port.wrapping_add(2).max(2);
        {
            let mut r = sock.reflexive.lock().unwrap();
            r.insert(SocketAddr::new("203.0.113.5".parse().unwrap(), other_port));
            r.insert(SocketAddr::new("203.0.113.5".parse().unwrap(), yet_another));
        }

        let eps = sock.self_endpoints();
        let guesses: Vec<_> = eps
            .iter()
            .filter(|e| e.ty == SelfEndpointType::Stun4LocalPort)
            .collect();
        assert_eq!(
            guesses.len(),
            1,
            "identical guesses must be de-duplicated to one: {eps:?}"
        );
        assert_eq!(guesses[0].addr.port(), local_port);
        assert_eq!(
            guesses[0].addr.ip(),
            "203.0.113.5".parse::<core::net::IpAddr>().unwrap()
        );
    }

    /// An IPv6 reflexive address is excluded from BOTH the symmetric-NAT detection count AND the
    /// hard-NAT guess (the guess is IPv4-only). Two v6 reflexives must not trip detection, and even
    /// with the flag forced on no v6-derived Stun4LocalPort is emitted.
    #[tokio::test]
    async fn stun4localport_ignores_ipv6_reflexive() {
        // Two v6 reflexives alone must NOT be counted as symmetric NAT (the count is v4-only).
        let sock = plain_sock().await;
        {
            let mut r = sock.reflexive.lock().unwrap();
            r.insert("[2001:db8::1]:51000".parse().unwrap());
            r.insert("[2001:db8::2]:52000".parse().unwrap());
        }
        let eps = sock.self_endpoints();
        assert!(
            !eps.iter().any(|e| e.ty == SelfEndpointType::Stun4LocalPort),
            "two IPv6 reflexives must not trip symmetric-NAT detection: {eps:?}"
        );

        // Even with the symmetric flag forced on, a v6 reflexive yields no guess (guess is v4-only),
        // while a co-present v4 reflexive still does.
        let sock = plain_sock().await;
        let local_port = sock.local_addr().unwrap().port();
        let v4_refl = SocketAddr::new(
            "203.0.113.5".parse().unwrap(),
            local_port.wrapping_add(1).max(1),
        );
        {
            let mut r = sock.reflexive.lock().unwrap();
            r.insert("[2001:db8::1]:60000".parse().unwrap());
            r.insert(v4_refl);
        }
        sock.set_symmetric_nat(true);
        let eps = sock.self_endpoints();
        let guesses: Vec<_> = eps
            .iter()
            .filter(|e| e.ty == SelfEndpointType::Stun4LocalPort)
            .collect();
        assert_eq!(
            guesses.len(),
            1,
            "only the v4 reflexive yields a guess: {eps:?}"
        );
        assert!(
            guesses[0].addr.is_ipv4(),
            "the guess must be IPv4-only, got {:?}",
            guesses[0].addr
        );
        assert_eq!(
            guesses[0].addr.ip(),
            "203.0.113.5".parse::<core::net::IpAddr>().unwrap(),
            "the guess pairs the v4 reflexive IP with the local port"
        );
    }

    #[tokio::test]
    async fn is_pingable_candidate_rejects_forbidden_classes() {
        let sock = sock_with_ipv6(false).await;
        // Each must be dropped before it can become a host-sourced ping target.
        let forbidden: &[&str] = &[
            "0.0.0.0:41641",         // unspecified
            "127.0.0.1:41641",       // loopback
            "127.5.6.7:41641",       // loopback (whole /8)
            "169.254.1.1:41641",     // link-local
            "224.0.0.1:41641",       // multicast
            "255.255.255.255:41641", // broadcast
            "10.0.0.5:41641",        // RFC1918 (10/8)
            "172.16.3.4:41641",      // RFC1918 (172.16/12)
            "192.168.1.1:41641",     // RFC1918 (192.168/16)
            "[::1]:41641",           // IPv6 loopback (gate off: dropped)
            "[2001:db8::1]:41641",   // IPv6 GUA (gate off: still dropped)
        ];
        for s in forbidden {
            let addr: SocketAddr = s.parse().unwrap();
            assert!(
                !sock.is_pingable_candidate(&addr),
                "{s} must be rejected as a ping candidate"
            );
        }
    }

    #[tokio::test]
    async fn is_pingable_candidate_accepts_public_ipv4() {
        let sock = sock_with_ipv6(false).await;
        // Documentation/test ranges (RFC5737) are public/routable from the filter's view.
        for s in ["203.0.113.7:41641", "198.51.100.2:3478"] {
            let addr: SocketAddr = s.parse().unwrap();
            assert!(
                sock.is_pingable_candidate(&addr),
                "{s} should be accepted as a ping candidate"
            );
        }
    }

    /// With the IPv6 gate **off** (the default, primary IPv4-only deployment), every IPv6
    /// candidate is rejected and IPv4 behavior is unchanged — the historical byte-for-byte path.
    #[tokio::test]
    async fn is_pingable_candidate_gate_off_rejects_all_ipv6() {
        let sock = sock_with_ipv6(false).await;
        for s in ["[2001:db8::1]:41641", "[::1]:41641", "[fe80::1]:41641"] {
            let addr: SocketAddr = s.parse().unwrap();
            assert!(
                !sock.is_pingable_candidate(&addr),
                "{s} must be rejected when the IPv6 gate is off"
            );
        }
        // IPv4 unchanged regardless of the gate.
        assert!(sock.is_pingable_candidate(&"203.0.113.7:41641".parse().unwrap()));
        assert!(!sock.is_pingable_candidate(&"127.0.0.1:41641".parse().unwrap()));
    }

    /// With the IPv6 gate **on** and a dual-stack socket, only a routable global unicast IPv6
    /// address is accepted; every loopback / unique-local / link-local / multicast / unspecified
    /// form is still rejected.
    #[tokio::test]
    async fn is_pingable_candidate_gate_on_accepts_only_global_unicast_ipv6() {
        let sock = sock_with_ipv6(true).await;
        assert!(
            sock.sends_ipv6(),
            "precondition: the socket is dual-stack, so the gate alone decides"
        );

        // Global unicast — accepted.
        assert!(
            sock.is_pingable_candidate(&"[2001:db8::1]:41641".parse().unwrap()),
            "global unicast IPv6 must be accepted when the gate is on"
        );

        // Non-global forms — still rejected.
        let rejected: &[&str] = &[
            "[::1]:41641",     // loopback
            "[fe80::1]:41641", // link-local (fe80::/10)
            "[fc00::1]:41641", // unique-local (fc00::/7)
            "[::]:41641",      // unspecified
            "[ff02::1]:41641", // multicast
        ];
        for s in rejected {
            let addr: SocketAddr = s.parse().unwrap();
            assert!(
                !sock.is_pingable_candidate(&addr),
                "{s} must be rejected even with the IPv6 gate on"
            );
        }

        // IPv4 behavior is identical whether the gate is on or off.
        assert!(sock.is_pingable_candidate(&"203.0.113.7:41641".parse().unwrap()));
        assert!(!sock.is_pingable_candidate(&"10.0.0.5:41641".parse().unwrap()));
    }

    /// An IPv4-mapped IPv6 address has to pass the rules of the IPv4 address in it: a datagram to it
    /// goes to that IPv4 host. The mapped form itself needs what every IPv6 address needs, the gate and
    /// a dual-stack socket, because no other socket can send to it.
    #[tokio::test]
    async fn an_ipv4_mapped_address_is_judged_as_its_ipv4_address() {
        type Filter = fn(&MagicSock, &SocketAddr) -> bool;
        let filters: [(&str, Filter); 3] = [
            ("pingable", MagicSock::is_pingable_candidate),
            ("relay", MagicSock::relay_addr_allowed),
            ("learnable", MagicSock::is_learnable_candidate),
        ];
        let addr = |ip: &str| -> SocketAddr { format!("[::ffff:{ip}]:41641").parse().unwrap() };
        let sock = sock_with_ipv6(true).await;
        assert!(sock.sends_ipv6());
        let mut wrong = Vec::new();
        for (name, allowed) in filters {
            for ip in [
                "0.0.0.0",
                "127.0.0.1",
                "127.5.6.7",
                "169.254.1.1",
                "169.254.169.254",
                "224.0.0.1",
                "255.255.255.255",
            ] {
                if allowed(&sock, &addr(ip)) {
                    wrong.push((name, ip));
                }
            }
            // A peer on the same network is reached directly, but no relay is there.
            for ip in ["10.0.0.1", "172.16.3.4", "192.168.1.1"] {
                if allowed(&sock, &addr(ip)) != (name == "learnable") {
                    wrong.push((name, ip));
                }
            }
            if !allowed(&sock, &addr("203.0.113.7")) {
                wrong.push((name, "203.0.113.7"));
            }
        }
        assert_eq!(wrong, []);

        for sock in [
            sock_with_ipv6(false).await,
            plain_sock().await.with_enable_ipv6(true),
        ] {
            for (name, allowed) in filters {
                let public = addr("203.0.113.7");
                assert!(!allowed(&sock, &public), "{name}: the mapped form");
                let plain = "203.0.113.7:41641".parse().unwrap();
                assert!(allowed(&sock, &plain), "{name}: the IPv4 form");
            }
        }
    }

    /// `enable_ipv6` alone does not make an IPv6 candidate pingable: the socket has to be able to
    /// send to it. A dual-stack bind that fell back to IPv4 (a host with IPv6 off at the kernel)
    /// runs with `enable_ipv6` set and an IPv4-only socket, and before this a disco-learned IPv6
    /// candidate was accepted there and then failed at send on every discovery round, the same
    /// gap `set_netmap_endpoints` closes for netmap endpoints with `sends_ipv6`. The filter now
    /// reads the same source of truth: the family of the bound socket, and the gate.
    #[tokio::test]
    async fn is_pingable_candidate_rejects_ipv6_on_an_ipv4_only_socket_even_with_the_gate_on() {
        let sock = plain_sock().await.with_enable_ipv6(true);
        assert!(
            sock.local_addr().unwrap().is_ipv4() && !sock.sends_ipv6(),
            "precondition: an IPv4-only underlay with the gate on"
        );
        assert!(
            !sock.is_pingable_candidate(&"[2001:db8::1]:41641".parse().unwrap()),
            "an IPv4-only socket cannot send to an IPv6 candidate, so it must not be pingable \
             whatever the gate says"
        );
        // IPv4 is unaffected by the gate or the family.
        assert!(sock.is_pingable_candidate(&"203.0.113.7:41641".parse().unwrap()));
    }

    /// With the IPv6 gate **off** (the default IPv4-only deployment) `self_endpoints` must emit NO
    /// IPv6 `Local` candidate regardless of what interface addresses the host actually has — the
    /// entire local-v6 enumeration block is gated behind `enable_ipv6`, so the candidate set is the
    /// historical IPv4-only one. We can't control `get_if_addrs`, but we CAN assert the result
    /// contains zero IPv6 `Local` entries.
    #[tokio::test]
    async fn self_endpoints_no_v6_local_when_disabled() {
        let sock = sock_with_ipv6(false).await;
        let eps = sock.self_endpoints();
        assert!(
            !eps.iter()
                .any(|e| e.ty == SelfEndpointType::Local && e.addr.is_ipv6()),
            "gate off must emit no IPv6 Local candidate: {eps:?}"
        );
    }

    /// With the IPv6 gate **on**, local IPv6 candidate enumeration runs. This is host-dependent
    /// (CI may have no global-unicast v6 address), so the assertion is conditional:
    /// - if the host exposes a GUA v6 interface address, at least one IPv6 `Local` candidate must
    ///   appear and every emitted IPv6 `Local` must itself pass `is_pingable_candidate` (i.e. be a
    ///   global unicast on the bound port);
    /// - otherwise (no GUA v6 available) we only assert the call did not panic and the v4 `Local`
    ///   candidate(s) are unchanged.
    ///
    /// Either way the v4 candidate set is identical to the gate-off path. Bound to `[::]:0` so the
    /// underlay is dual-stack and the port advertised on v6 candidates is the real listen port.
    #[tokio::test]
    async fn self_endpoints_emits_v6_local_when_enabled() {
        let sock = MagicSock::bind(
            "[::]:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_enable_ipv6(true);
        let local_port = sock.local_addr().unwrap().port();

        let eps = sock.self_endpoints();

        // The ENUMERATED v6 local candidates are the IPv6 `Local` entries other than the bound
        // address itself (a `[::]:0` bind contributes the undialable unspecified `[::]:port` as the
        // plain local address — that is the exact gap this enumeration fills, so it is excluded).
        let enumerated_v6: Vec<&SelfEndpoint> = eps
            .iter()
            .filter(|e| {
                e.ty == SelfEndpointType::Local && e.addr.is_ipv6() && !e.addr.ip().is_unspecified()
            })
            .collect();

        // Every enumerated IPv6 Local candidate must pass the same pingability filter (global
        // unicast) and use the bound port — the local set never advertises a v6 a peer would reject.
        for e in &enumerated_v6 {
            assert_eq!(
                e.addr.port(),
                local_port,
                "v6 local must use the bound port"
            );
            assert!(
                sock.is_pingable_candidate(&e.addr),
                "emitted v6 local {:?} must pass the same pingability filter",
                e.addr
            );
        }

        // If the host actually has a routable global-unicast v6 interface address, we must have
        // advertised at least one; otherwise (common on CI) just confirm no panic + v4 intact.
        let host_has_gua_v6 = if_addrs::get_if_addrs()
            .map(|ifaces| {
                ifaces.into_iter().any(|i| {
                    matches!(i.ip(), IpAddr::V6(_))
                        && sock.is_pingable_candidate(&SocketAddr::new(i.ip(), local_port))
                })
            })
            .unwrap_or(false);
        if host_has_gua_v6 {
            assert!(
                !enumerated_v6.is_empty(),
                "host has a GUA v6 address, so a v6 Local candidate must be advertised: {eps:?}"
            );
        }
    }

    /// The local-v6 candidate filter is exactly `is_pingable_candidate` (single source of truth):
    /// given a synthetic interface-address set of `::1`, `fe80::1`, a GUA, and `fc00::1`, only the
    /// global unicast survives the filter that gates which addresses become `Local` candidates.
    #[tokio::test]
    async fn local_v6_filter_keeps_only_global_unicast() {
        let sock = sock_with_ipv6(true).await;
        let port = 41641u16;
        let enumerated: &[(&str, bool)] = &[
            ("::1", false),        // loopback
            ("fe80::1", false),    // link-local
            ("2001:db8::1", true), // global unicast — the only survivor
            ("fc00::1", false),    // unique-local
        ];
        let survivors: Vec<core::net::Ipv6Addr> = enumerated
            .iter()
            .map(|(s, _)| s.parse().unwrap())
            .filter(|v6: &core::net::Ipv6Addr| {
                sock.is_pingable_candidate(&SocketAddr::new(IpAddr::V6(*v6), port))
            })
            .collect();
        assert_eq!(
            survivors,
            vec!["2001:db8::1".parse::<core::net::Ipv6Addr>().unwrap()],
            "only the global unicast v6 address may become a local candidate"
        );
    }

    /// A peer-supplied candidate that is a forbidden target (a loopback or link-local address)
    /// must never be learned as a path, so `send_pings` cannot emit a host-sourced probe to it.
    /// Private and public candidates offered alongside it are accepted, as Go accepts them.
    #[tokio::test]
    async fn add_peer_endpoints_drops_forbidden_candidates() {
        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let peer = DiscoPrivateKey::random().public_key();
        let loopback: SocketAddr = "127.0.0.1:41641".parse().unwrap();
        let link_local: SocketAddr = "169.254.169.254:80".parse().unwrap();
        let private: SocketAddr = "192.168.1.50:41641".parse().unwrap();
        let public: SocketAddr = "203.0.113.9:41641".parse().unwrap();

        a.add_peer_endpoints(peer, [loopback, link_local, private, public]);

        let mut candidates = {
            let paths = a.paths.lock().unwrap();
            paths.get(&peer).unwrap().candidate_addrs()
        };
        candidates.sort();
        assert_eq!(
            candidates,
            vec![private, public],
            "only the private and public candidates should be retained: {candidates:?}"
        );

        // And the reverse attribution map must not have learned the forbidden addresses.
        let a2d = a.addr_to_disco.lock().unwrap();
        assert!(a2d.contains_key(&public), "public addr is attributed");
        assert!(a2d.contains_key(&private), "private addr is attributed");
        assert!(!a2d.contains_key(&loopback), "loopback must not be learned");
        assert!(
            !a2d.contains_key(&link_local),
            "link-local must not be learned"
        );
    }

    /// End-to-end through the live ingress (`add_peer_endpoints`): the per-peer learned cap holds
    /// across the `is_learnable_candidate` filter, and the filter runs FIRST so forbidden
    /// candidates don't consume cap budget. This is the composition the per-message (disco) and
    /// per-peer (path) caps only exercise in isolation — and the same sink the inbound-ping-source
    /// path feeds, so it also covers that ingress's bound. Cap value mirrors
    /// `path::MAX_LEARNED_CANDIDATES_PER_PEER` (private to `path`; hardcoded here as the sibling
    /// tests hardcode their fixtures).
    #[tokio::test]
    async fn add_peer_endpoints_caps_learned_after_filtering() {
        const MAX_LEARNED_PER_PEER: usize = 32;

        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let peer = DiscoPrivateKey::random().public_key();

        // A flood of loopback and link-local addresses — all dropped by `is_learnable_candidate` —
        // must NOT consume cap budget (the filter runs before the per-peer cap).
        let junk: Vec<SocketAddr> = (0..40)
            .map(|i| format!("127.0.0.{}:41641", i).parse().unwrap())
            .chain((0..40).map(|i| format!("169.254.1.{}:41641", i).parse().unwrap()))
            .collect();
        a.add_peer_endpoints(peer, junk);

        // Then more candidates than the cap, across two batches (mimicking repeated
        // CallMeMaybes): the learned set clamps to exactly the per-peer cap. The first batch is
        // private, so a private address counts against the same cap a public one does.
        a.add_peer_endpoints(
            peer,
            (0..30).map(|i| format!("192.168.1.{}:41641", i).parse().unwrap()),
        );
        a.add_peer_endpoints(
            peer,
            (0..30).map(|i| format!("203.0.113.2:{}", 40000 + i as u16).parse().unwrap()),
        );

        let n = {
            let paths = a.paths.lock().unwrap();
            paths.get(&peer).unwrap().candidate_addrs().len()
        };
        assert_eq!(
            n, MAX_LEARNED_PER_PEER,
            "public candidates clamp to the per-peer learned cap; filtered junk consumed no budget"
        );

        // The reverse `addr -> disco` attribution map must stay in LOCKSTEP with the capped
        // candidate set: only addresses the path set actually accepted are attributed. Before the
        // fix, `add_peer_endpoints` inserted every filtered endpoint into `addr_to_disco` *before*
        // the per-peer cap dropped the over-cap ones, so the reverse map grew without bound across a
        // flood of fresh addresses (a pre-existing per-peer attribution-map leak). It must now match
        // the candidate count exactly.
        let attributed = a.addr_to_disco.lock().unwrap().len();
        assert_eq!(
            attributed, MAX_LEARNED_PER_PEER,
            "addr_to_disco must be bounded in lockstep with the learned candidate cap, \
             not grow with over-cap addresses the path set dropped"
        );

        // Re-sending an ALREADY-accepted address must keep it attributed and must NOT grow the map
        // (the `accepted` set includes already-present addresses, so the re-add re-attributes
        // idempotently). Guards against a future "only attribute fresh inserts" regression that
        // would silently drop an established peer's address from attribution.
        let already: SocketAddr = "192.168.1.0:41641".parse().unwrap();
        a.add_peer_endpoints(peer, [already]);
        {
            let a2d = a.addr_to_disco.lock().unwrap();
            assert_eq!(
                a2d.len(),
                MAX_LEARNED_PER_PEER,
                "re-adding an already-accepted address must not grow the attribution map"
            );
            assert_eq!(
                a2d.get(&already),
                Some(&peer),
                "a re-added already-accepted address must stay attributed to its peer"
            );
        }
    }

    /// The netmap (control-authoritative) attribution path is deliberately NOT subject to the
    /// learned cap and NOT filtered: `set_netmap_endpoints` attributes every advertised endpoint in
    /// `addr_to_disco`, and reconciling to a smaller set prunes the dropped ones. This pins the
    /// learned-vs-netmap contrast the lockstep fix relies on — a future change that capped the netmap
    /// insert (by symmetry with the learned path) would silently break authoritative attribution,
    /// and this test would catch it.
    #[tokio::test]
    async fn set_netmap_endpoints_attributes_uncapped_and_prunes_on_reconcile() {
        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let peer = DiscoPrivateKey::random().public_key();

        // Advertise more public endpoints than the LEARNED cap (32): netmap is authoritative, so all
        // of them must be attributed (the learned cap must not apply here).
        let eps: Vec<SocketAddr> = (0..40)
            .map(|i| format!("203.0.113.9:{}", 40000 + i as u16).parse().unwrap())
            .collect();
        a.set_netmap_endpoints(peer, eps.clone());
        {
            let a2d = a.addr_to_disco.lock().unwrap();
            assert_eq!(
                a2d.len(),
                eps.len(),
                "netmap attribution is uncapped: every advertised endpoint is attributed"
            );
            assert_eq!(a2d.get(&eps[0]), Some(&peer));
        }

        // Reconcile to a strict subset: the dropped endpoints lose their attribution.
        let kept = vec![eps[0], eps[1]];
        a.set_netmap_endpoints(peer, kept.clone());
        {
            let a2d = a.addr_to_disco.lock().unwrap();
            assert_eq!(
                a2d.len(),
                kept.len(),
                "revoked netmap endpoints are pruned from attribution"
            );
            assert_eq!(
                a2d.get(&eps[0]),
                Some(&peer),
                "kept endpoint stays attributed"
            );
            assert_eq!(
                a2d.get(&eps[39]),
                None,
                "revoked endpoint is no longer attributed"
            );
        }
    }

    /// If every offered candidate is forbidden, the peer is not even created as a paths entry
    /// (nothing to ping), and no attribution is learned.
    #[tokio::test]
    async fn add_peer_endpoints_all_forbidden_is_noop() {
        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let peer = DiscoPrivateKey::random().public_key();
        a.add_peer_endpoints(
            peer,
            [
                "127.0.0.1:1".parse().unwrap(),
                "169.254.0.1:2".parse().unwrap(),
            ],
        );

        assert!(
            a.paths.lock().unwrap().get(&peer).is_none(),
            "no path entry should be created for an all-forbidden candidate set"
        );
        assert!(
            a.addr_to_disco.lock().unwrap().is_empty(),
            "no attribution should be learned"
        );
    }

    /// The address classes a peer's own direct candidate may come from. Go filters none of them
    /// on a ping source and only IPv6 link-local in a `CallMeMaybe`; the remaining rejections are
    /// this fork's. The relay filter, `is_pingable_candidate`, still refuses every private class
    /// (see `is_pingable_candidate_rejects_forbidden_classes`).
    #[tokio::test]
    async fn is_learnable_candidate_admits_private_and_hairpin_addresses() {
        let v4 = sock_with_ipv6(false).await;
        for s in [
            "192.168.50.1:41392", // a router's hairpin source
            "192.168.50.118:41392",
            "10.0.0.5:41641",
            "172.16.3.4:41641",
            "100.100.7.8:41641", // carrier-grade NAT
            "203.0.113.7:41641",
        ] {
            let addr: SocketAddr = s.parse().unwrap();
            assert!(v4.is_learnable_candidate(&addr), "{s} must be learnable");
        }
        for s in [
            "0.0.0.0:41641",
            "127.0.0.1:41641",
            "169.254.169.254:80",
            "224.0.0.251:5353",
            "255.255.255.255:41641",
            "[fd00::1]:41641", // IPv6 gate off
            "[2001:db8::1]:41641",
        ] {
            let addr: SocketAddr = s.parse().unwrap();
            assert!(
                !v4.is_learnable_candidate(&addr),
                "{s} must not be learnable"
            );
        }

        let v6 = sock_with_ipv6(true).await;
        for s in ["[2001:db8::1]:41641", "[fd00::1]:41641"] {
            let addr: SocketAddr = s.parse().unwrap();
            assert!(v6.is_learnable_candidate(&addr), "{s} must be learnable");
        }
        for s in [
            "[::]:41641",
            "[::1]:41641",
            "[fe80::1]:41641",
            "[ff02::1]:41641",
        ] {
            let addr: SocketAddr = s.parse().unwrap();
            assert!(
                !v6.is_learnable_candidate(&addr),
                "{s} must not be learnable"
            );
        }
    }

    /// A loopback-bound node whose binding verifier knows exactly one peer, and that peer's keys.
    ///
    /// The node's replies to a private address fail to send, because its socket is bound to
    /// loopback, so nothing leaves the host. The tests look only at what the node learns.
    struct LanFixture {
        node: MagicSock,
        node_disco: DiscoPublicKey,
        peer_disco: DiscoPrivateKey,
        peer_node: NodePublicKey,
    }

    impl LanFixture {
        async fn new() -> Self {
            let node_disco = DiscoPrivateKey::random();
            let peer_disco = DiscoPrivateKey::random();
            let peer_node = ts_keys::NodePrivateKey::random().public_key();
            let node = MagicSock::bind(
                localhost(),
                node_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(verifier_for(peer_disco.public_key(), peer_node));
            Self {
                node,
                node_disco: node_disco.public_key(),
                peer_disco,
                peer_node,
            }
        }

        /// Demux `bytes` as a datagram from `from`. A ping's pong to a private address fails to
        /// send and returns an error here, after the ping has been handled.
        async fn receive(&self, bytes: &[u8], from: SocketAddr) -> Option<ReceivedData> {
            self.node
                .demux_datagram((PacketMut::from(bytes), from))
                .await
                .ok()
                .flatten()
        }

        /// Record a ping of ours to `to` and deliver the peer's pong to it from `from`.
        async fn pong(&self, to: SocketAddr, from: SocketAddr) {
            let tx_id = disco::random_tx_id();
            lock(&self.node.paths)
                .get_mut(&self.peer_disco.public_key())
                .unwrap()
                .note_ping_sent(tx_id, to, Instant::now());
            let our_src = "203.0.113.10:41642".parse().unwrap();
            let pong =
                disco::seal_pong(&self.peer_disco, &self.node_disco, tx_id, our_src).unwrap();
            assert!(self.receive(&pong, from).await.is_none());
        }
    }

    #[tokio::test]
    async fn expired_disco_pong_cannot_restore_a_direct_path_or_teach_a_mapping() {
        let fx = LanFixture::new().await;
        let peer = fx.peer_disco.public_key();
        let addr = "203.0.113.50:41641".parse().unwrap();
        fx.node.set_netmap_endpoints(peer, [addr]);

        // No later probe prunes the last ping before its delayed reply arrives.
        let tx_id = disco::random_tx_id();
        lock(&fx.node.paths).get_mut(&peer).unwrap().note_ping_sent(
            tx_id,
            addr,
            Instant::now() - Duration::from_secs(6),
        );
        let src = "198.51.100.88:52000".parse().unwrap();
        let pong = disco::seal_pong(&fx.peer_disco, &fx.node_disco, tx_id, src).unwrap();
        fx.receive(&pong, addr).await;
        assert_eq!(fx.node.best_addr(&peer), None);
        assert!(lock(&fx.node.reflexive).is_empty());

        fx.pong(addr, addr).await;
        assert_eq!(fx.node.best_addr(&peer), Some(addr));
        assert!(!lock(&fx.node.reflexive).is_empty());
    }

    /// A peer on the same LAN reached this node only through the router's hairpin NAT, so its
    /// authenticated pings arrived from the router's LAN address. A Go client learns that source
    /// and goes direct. This node answered the pings without learning the source, so it stayed on
    /// DERP. The source must become a candidate, our own ping and its pong must confirm it, and
    /// WireGuard data from it must be accepted.
    #[tokio::test]
    async fn private_ping_source_becomes_candidate() {
        let fx = LanFixture::new().await;
        let peer = fx.peer_disco.public_key();
        let hairpin: SocketAddr = "192.168.50.1:41392".parse().unwrap();

        assert!(
            fx.receive(b"wireguard", hairpin).await.is_none(),
            "data from an unknown source is dropped"
        );

        let ping = disco::seal_ping(
            &fx.peer_disco,
            fx.peer_node,
            &fx.node_disco,
            disco::random_tx_id(),
        )
        .unwrap();
        fx.receive(&ping, hairpin).await;
        assert_eq!(
            fx.node.candidate_addrs(&peer),
            vec![hairpin],
            "an authenticated ping's private source is learned"
        );

        let data = fx
            .receive(b"wireguard", hairpin)
            .await
            .expect("data from a learned candidate is accepted");
        assert_eq!((data.from_disco, data.from_addr), (peer, hairpin));

        assert_eq!(
            fx.node.best_addr(&peer),
            None,
            "an inbound ping alone confirms nothing"
        );
        fx.pong(hairpin, hairpin).await;
        assert_eq!(fx.node.best_addr(&peer), Some(hairpin));
    }

    /// Go's `lazyEndpoint` (`magicsock.go:1998-2003`): WireGuard transport data from an unknown
    /// source goes to the subscriber instead of being dropped. A handshake, a short datagram, or a
    /// full queue is still dropped. Once the caller has authenticated it, the source is attributed
    /// to the peer, and data from it is accepted as that peer's.
    #[tokio::test]
    async fn unknown_source_transport_data_is_handed_off_and_then_learned() {
        let fx = LanFixture::new().await;
        let peer = fx.peer_disco.public_key();
        let roamed: SocketAddr = "198.51.100.7:41000".parse().unwrap();
        let mut transport = vec![4u8, 0, 0, 0];
        transport.extend([0x55; 44]);
        let mut initiation = vec![1u8, 0, 0, 0];
        initiation.extend([0x55; 144]);

        assert!(
            fx.receive(&transport, roamed).await.is_none(),
            "no subscriber: dropped"
        );
        let mut rx = fx.node.subscribe_unattributed(1);
        assert!(fx.receive(&initiation, roamed).await.is_none());
        assert!(fx.receive(&transport[..20], roamed).await.is_none());
        assert!(fx.receive(&transport, roamed).await.is_none());
        assert!(fx.receive(&transport, roamed).await.is_none(), "queue full");
        let (from, data) = rx.try_recv().expect("the transport datagram is handed off");
        assert_eq!((from, data.as_ref()), (roamed, &transport[..]));
        assert!(
            rx.try_recv().is_err(),
            "only the one transport datagram fit"
        );

        assert!(
            !fx.node.learn_authenticated_source(peer, roamed),
            "a peer with no path state is not learned"
        );
        fx.node.set_netmap_endpoints(peer, []);
        assert!(fx.node.learn_authenticated_source(peer, roamed));
        let data = fx
            .receive(&transport, roamed)
            .await
            .expect("a learned source is attributed");
        assert_eq!((data.from_disco, data.from_addr), (peer, roamed));
        assert!(
            !fx.node.candidate_addrs(&peer).contains(&roamed),
            "attribution only: the source is not a ping candidate"
        );
        assert!(rx.try_recv().is_err());
    }

    /// The source learned from authenticated data is judged as the IPv4 address an IPv4-mapped
    /// source carries, so a dual-stack socket gets the same exclusions and ownership as an IPv4
    /// one. A peer keeps one such source, and a netmap that removes the peer leaves nothing to
    /// learn into (Go `lazyEndpoint.FromPeer`, `magicsock.go:4736-4755`).
    #[tokio::test]
    async fn a_learned_source_is_judged_as_ipv4_bounded_and_needs_a_live_peer() {
        let fx = LanFixture::new().await;
        let peer = fx.peer_disco.public_key();
        let other = DiscoPrivateKey::random().public_key();
        let owned: SocketAddr = "198.51.100.9:41000".parse().unwrap();
        fx.node.set_netmap_endpoints(peer, []);
        fx.node.set_netmap_endpoints(other, [owned]);
        let a2d = |addr: &str| {
            lock(&fx.node.addr_to_disco)
                .get(&addr.parse().unwrap())
                .copied()
        };

        for refused in [
            "[::ffff:127.0.0.1]:41000",
            "[::ffff:169.254.169.254]:80",
            "[::ffff:198.51.100.9]:41000",
        ] {
            assert!(
                !fx.node
                    .learn_authenticated_source(peer, refused.parse().unwrap()),
                "{refused} must not be attributed"
            );
            assert_eq!(a2d(refused), None);
        }
        assert_eq!(a2d("198.51.100.9:41000"), Some(other));

        let mut transport = vec![4u8, 0, 0, 0];
        transport.extend([0x55; 44]);
        let first = "[::ffff:198.51.100.7]:41000";
        assert!(
            fx.node
                .learn_authenticated_source(peer, first.parse().unwrap())
        );
        assert_eq!(
            a2d("198.51.100.7:41000"),
            Some(peer),
            "kept under the IPv4 form"
        );
        let data = fx.receive(&transport, first.parse().unwrap()).await;
        assert_eq!(data.map(|d| d.from_disco), Some(peer));
        let second = "[::ffff:198.51.100.8]:41000";
        assert!(
            fx.node
                .learn_authenticated_source(peer, second.parse().unwrap())
        );
        assert_eq!(a2d("198.51.100.8:41000"), Some(peer));
        assert_eq!(
            a2d("198.51.100.7:41000"),
            None,
            "a newer learned source releases the older"
        );

        // The netmap later gives the same address, in its IPv4 form, to another peer: it wins.
        fx.node
            .set_netmap_endpoints(other, [owned, "198.51.100.8:41000".parse().unwrap()]);
        let data = fx.receive(&transport, second.parse().unwrap()).await;
        assert_eq!(data.map(|d| d.from_disco), Some(other));

        fx.node.retain_peers(&[other].into_iter().collect());
        assert!(
            !fx.node
                .learn_authenticated_source(peer, first.parse().unwrap())
        );
        assert_eq!(a2d(first), None, "a removed peer is not brought back");
        assert!(lock(&fx.node.paths).get(&peer).is_none());
    }

    /// The source learned from authenticated data moves with the peer's attributions when its disco
    /// key rotates, so the next source learned under the new key releases it: rotating and roaming
    /// again and again leaves one such source, not one per rotation (Go keeps both indexes on the
    /// endpoint, `peermap.go:209-228,262-264`).
    #[tokio::test]
    async fn a_learned_source_follows_a_disco_key_rotation() {
        let fx = LanFixture::new().await;
        let mut key = fx.peer_disco.public_key();
        fx.node.set_netmap_endpoints(key, []);
        for round in 1..=3u8 {
            let source: SocketAddr = format!("198.51.100.{round}:41000").parse().unwrap();
            assert!(fx.node.learn_authenticated_source(key, source));
            let next = DiscoPrivateKey::random().public_key();
            assert!(fx.node.changed_active_disco(&key, &next));
            fx.node.retain_peers(&[next].into_iter().collect());
            key = next;
        }
        let owned: Vec<_> = lock(&fx.node.addr_to_disco)
            .iter()
            .filter(|(_, owner)| **owner == key)
            .map(|(addr, _)| *addr)
            .collect();
        assert_eq!(owned, vec!["198.51.100.3:41000".parse().unwrap()]);
    }

    /// A peer that held a full learned set of stale sources moves to a new address and changes its
    /// disco key. Its first authenticated ping from the new address must still be learned and
    /// attributed to it, so its WireGuard is accepted and our own ping to it confirms a path.
    ///
    /// Before the fix, the peer had MAX_LEARNED_CANDIDATES_PER_PEER learned candidates (one per
    /// symmetric-NAT mapping it had pinged from), none of which ever expired, and the disco-key
    /// change carried them over. The full set refused the new source. Its pings were still answered,
    /// so the peer went direct, but its WireGuard came from an address with no attribution and was
    /// dropped as "unknown source". No handshake response was sent and nothing timed out, so the
    /// peer never recovered.
    #[tokio::test]
    async fn moved_peer_is_learned_past_a_full_set_of_stale_sources() {
        async fn demux(node: &MagicSock, bytes: &[u8], from: SocketAddr) -> Option<ReceivedData> {
            node.demux_datagram((PacketMut::from(bytes), from))
                .await
                .ok()
                .flatten()
        }

        let node_disco = DiscoPrivateKey::random();
        let old = DiscoPrivateKey::random();
        let new = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let (old_pub, new_pub) = (old.public_key(), new.public_key());
        let verifier: BindingVerifier = Arc::new(move |d, claimed| {
            (*d == old_pub || *d == new_pub) && claimed.is_none_or(|c| *c == peer_node)
        });
        let node = MagicSock::bind_with(
            localhost(),
            node_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
            crate::connected::Settings {
                connected_sockets: true,
                dont_fragment: false,
                batched_io: false,
            },
        )
        .await
        .unwrap()
        .with_binding_verifier(verifier);
        let ping = |from: &DiscoPrivateKey| {
            disco::seal_ping(
                from,
                peer_node,
                &node_disco.public_key(),
                disco::random_tx_id(),
            )
            .unwrap()
        };

        // Each wake on the old network pinged us from a new symmetric-NAT port.
        for i in 0..crate::path::MAX_LEARNED_CANDIDATES_PER_PEER {
            let src = SocketAddr::from(([203, 0, 113, 1], 20000 + i as u16));
            demux(&node, &ping(&old), src).await;
        }
        assert_eq!(
            node.candidate_addrs(&old_pub).len(),
            crate::path::MAX_LEARNED_CANDIDATES_PER_PEER
        );
        // The oldest source has had a connected socket opened toward it (or tried to).
        let oldest = SocketAddr::from(([203, 0, 113, 1], 20000));
        let shared = node.sock().await;
        lock(&node.connected).note_sent(
            oldest,
            crate::connected::CONNECT_AFTER_BYTES as usize,
            &shared,
        );
        #[cfg(unix)]
        assert_eq!(lock(&node.connected).counted(oldest), None);

        // The peer restarts on another network: control reports the new disco key.
        assert!(node.changed_active_disco(&old_pub, &new_pub));
        node.retain_peers(&std::collections::HashSet::from([new_pub]));

        let moved: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        demux(&node, &ping(&new), moved).await;
        let cands = node.candidate_addrs(&new_pub);
        assert!(
            cands.contains(&moved),
            "an authenticated ping's new source is learned even with the learned set full"
        );
        assert_eq!(
            cands.len(),
            crate::path::MAX_LEARNED_CANDIDATES_PER_PEER,
            "the learned set stays bounded"
        );

        // The least recently named source made room, and it is released: no attribution, so its
        // data is dropped, and no connected socket.
        assert!(!cands.contains(&oldest));
        assert!(
            demux(&node, b"wireguard initiation", oldest)
                .await
                .is_none()
        );
        #[cfg(unix)]
        assert_eq!(lock(&node.connected).counted(oldest), Some(0));

        let data = demux(&node, b"wireguard initiation", moved)
            .await
            .expect("WireGuard from the peer's new address is attributed, not dropped");
        assert_eq!((data.from_disco, data.from_addr), (new_pub, moved));

        // Our own ping to the new address and its pong confirm the path data is sent on.
        let tx_id = disco::random_tx_id();
        lock(&node.paths)
            .get_mut(&new_pub)
            .unwrap()
            .note_ping_sent(tx_id, moved, Instant::now());
        let our_src = "203.0.113.10:41642".parse().unwrap();
        let pong = disco::seal_pong(&new, &node_disco.public_key(), tx_id, our_src).unwrap();
        assert!(demux(&node, &pong, moved).await.is_none());
        assert_eq!(node.best_addr(&new_pub), Some(moved));
    }

    /// Each update to who owns an address runs as one transaction under `endpoint_owners`, taken
    /// before it touches the candidate set, the attribution map or a connected socket. Otherwise
    /// an eviction could interleave with another update between those locks: release an address
    /// a netmap update had just restored and confirmed as the peer's best, attribute addresses a
    /// concurrent eviction had already dropped (growing the map past the cap), or close another
    /// peer's connected socket. Each method must wait for the guard and change nothing meanwhile.
    #[tokio::test]
    async fn address_ownership_updates_are_serialized() {
        let node = Arc::new(plain_sock().await);
        let peer = DiscoPrivateKey::random().public_key();
        let rotated = DiscoPrivateKey::random().public_key();
        let addr = |i: u16| SocketAddr::from(([203, 0, 113, 2], 20000 + i));
        for i in 0..crate::path::MAX_LEARNED_CANDIDATES_PER_PEER as u16 {
            node.add_peer_endpoints(peer, [addr(i)]);
        }
        let snapshot = |node: &MagicSock| {
            let mut c = node.candidate_addrs(&peer);
            c.extend(node.candidate_addrs(&rotated));
            c.sort();
            let mut a: Vec<_> = lock(&node.addr_to_disco)
                .iter()
                .map(|(a, d)| (*a, *d))
                .collect();
            a.sort_by_key(|(a, _)| *a);
            (c, a)
        };
        type Update = Box<dyn Fn(&MagicSock) + Send>;
        let updates: [Update; 4] = [
            Box::new(move |n| n.add_peer_endpoints(peer, [addr(100)])),
            Box::new(move |n| n.set_netmap_endpoints(peer, [addr(200)])),
            Box::new(move |n| {
                n.changed_active_disco(&peer, &rotated);
            }),
            Box::new(|n| n.retain_peers(&std::collections::HashSet::new())),
        ];
        for update in updates {
            let before = snapshot(&node);
            let owners = lock(&node.endpoint_owners);
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let other = node.clone();
            let worker = std::thread::spawn(move || {
                update(&other);
                done_tx.send(()).unwrap();
            });
            assert!(
                done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
                "the update waits for the ownership guard"
            );
            assert_eq!(
                snapshot(&node),
                before,
                "and changes nothing until it has it"
            );
            drop(owners);
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            worker.join().unwrap();
            assert_ne!(snapshot(&node), before);
        }
    }

    /// Only disco that authenticates as the peer can add a candidate. None of these teach the node
    /// a private source, and data from it stays dropped:
    /// - a ping sealed by a disco key the netmap does not know;
    /// - a ping from the peer's disco key claiming another node's key;
    /// - a stranger's ping with the peer's disco key written into its header, which then fails to
    ///   open;
    /// - the peer's genuine `CallMeMaybe`, but on the UDP socket instead of over DERP;
    /// - the same `CallMeMaybe` relayed over DERP on another node's connection.
    #[tokio::test]
    async fn unauthenticated_ping_source_is_not_learned() {
        let fx = LanFixture::new().await;
        let peer = fx.peer_disco.public_key();
        let stranger = DiscoPrivateKey::random();
        let lan: SocketAddr = "192.168.50.118:41392".parse().unwrap();
        let ping = |sender: &DiscoPrivateKey, node: NodePublicKey| {
            disco::seal_ping(sender, node, &fx.node_disco, disco::random_tx_id()).unwrap()
        };

        let unbound = ping(&stranger, fx.peer_node);
        let wrong_node = ping(
            &fx.peer_disco,
            ts_keys::NodePrivateKey::random().public_key(),
        );
        let mut forged = ping(&stranger, fx.peer_node);
        let key = stranger.public_key().to_bytes();
        let at = forged
            .windows(key.len())
            .position(|w| w == key)
            .expect("the sender key is in the header");
        forged[at..at + key.len()].copy_from_slice(&peer.to_bytes());
        let cmm = disco::seal_call_me_maybe(&fx.peer_disco, &fx.node_disco, &[lan]).unwrap();

        for frame in [&unbound, &wrong_node, &forged, &cmm] {
            fx.receive(frame, lan).await;
        }
        let out = fx
            .node
            .handle_relayed_disco(&mut cmm.clone(), derp_src())
            .await;
        assert_eq!(out, RelayedDisco::Consumed);

        assert!(fx.node.candidate_addrs(&peer).is_empty());
        assert!(fx.node.candidate_addrs(&stranger.public_key()).is_empty());
        assert!(lock(&fx.node.addr_to_disco).is_empty());
        assert!(fx.receive(b"wireguard", lan).await.is_none());
    }

    /// The `CallMeMaybe` half: a peer behind the same router advertises its LAN address over DERP.
    /// Its private and carrier-grade NAT endpoints are learned and the forbidden ones dropped.
    /// Our ping of the LAN address is answered through the router's hairpin, so the pong comes
    /// from another address than the one pinged. As in Go, it confirms the pinged address. Go also
    /// attributes the pong's own source to the peer (`handlePongConnLocked`); this tree does not
    /// yet, so that source is neither a candidate nor attributed. An unsolicited pong changes
    /// nothing.
    #[tokio::test]
    async fn private_cmm_and_asymmetric_pong() {
        let fx = LanFixture::new().await;
        let peer = fx.peer_disco.public_key();
        let lan: SocketAddr = "192.168.50.118:41392".parse().unwrap();
        let ten: SocketAddr = "10.20.30.40:41392".parse().unwrap();
        let cgnat: SocketAddr = "100.100.7.8:41392".parse().unwrap();
        let hairpin: SocketAddr = "192.168.50.1:41392".parse().unwrap();
        let mut endpoints = vec![lan, ten, cgnat];
        endpoints.extend(
            [
                "0.0.0.0:41392",
                "127.0.0.1:41392",
                "169.254.169.254:80",
                "224.0.0.251:5353",
                "255.255.255.255:41392",
            ]
            .map(|s| s.parse::<SocketAddr>().unwrap()),
        );

        let mut cmm =
            disco::seal_call_me_maybe(&fx.peer_disco, &fx.node_disco, &endpoints).unwrap();
        let out = fx
            .node
            .handle_relayed_disco(&mut cmm, derp_src_of(fx.peer_node))
            .await;
        assert_eq!(out, RelayedDisco::Consumed);
        let mut learned = fx.node.candidate_addrs(&peer);
        learned.sort();
        let mut want = vec![lan, ten, cgnat];
        want.sort();
        assert_eq!(learned, want);
        let data = fx
            .receive(b"wireguard", lan)
            .await
            .expect("data from a CallMeMaybe endpoint is accepted");
        assert_eq!(data.from_disco, peer);

        fx.pong(lan, hairpin).await;
        assert_eq!(fx.node.best_addr(&peer), Some(lan));
        assert!(!fx.node.candidate_addrs(&peer).contains(&hairpin));
        assert!(!lock(&fx.node.addr_to_disco).contains_key(&hairpin));

        let stray: SocketAddr = "192.168.50.77:41392".parse().unwrap();
        let unsolicited = disco::seal_pong(
            &fx.peer_disco,
            &fx.node_disco,
            disco::random_tx_id(),
            "203.0.113.10:41642".parse().unwrap(),
        )
        .unwrap();
        assert!(fx.receive(&unsolicited, stray).await.is_none());
        let mut after = fx.node.candidate_addrs(&peer);
        after.sort();
        assert_eq!(after, want);
        assert!(!lock(&fx.node.addr_to_disco).contains_key(&stray));
        assert_eq!(fx.node.best_addr(&peer), Some(lan));
    }

    // ---------------------------------------------------------------------------------------
    // Peer relay (disco 0x04-0x09).
    // ---------------------------------------------------------------------------------------

    /// A stand-in for the relay server and the far peer in the peer-relay tests.
    ///
    /// The disco leg of a peer relay involves three keys: ours, the relay server's (which seals
    /// the bind handshake) and the peer's (which seals the ping/pong the relay merely forwards).
    /// This bundles the two we are not.
    struct RelayFixture {
        server: DiscoPrivateKey,
        peer: DiscoPrivateKey,
        peer_node: NodePublicKey,
        addr: SocketAddr,
        vni: u32,
    }

    impl RelayFixture {
        fn new(vni: u32) -> Self {
            Self {
                server: DiscoPrivateKey::random(),
                peer: DiscoPrivateKey::random(),
                peer_node: ts_keys::NodePrivateKey::random().public_key(),
                // Loopback so the socket send itself succeeds; the production address filter is
                // waived for the test via `allow_loopback_relay`, exactly as the direct-path tests
                // waive it via `add_peer_endpoints_unfiltered`.
                addr: "127.0.0.1:41641".parse().unwrap(),
                vni,
            }
        }

        /// The endpoint the peer would advertise to `us` in a `CallMeMaybeVia`.
        fn endpoint(&self, us: DiscoPublicKey) -> RelayServerEndpoint {
            RelayServerEndpoint {
                server_disco: self.server.public_key(),
                client_disco: [us, self.peer.public_key()],
                lamport_id: 7,
                vni: self.vni,
                bind_lifetime: Duration::from_secs(30),
                steady_state_lifetime: Duration::from_secs(300),
                addr_ports: vec![self.addr],
            }
        }

        /// A sealed `CallMeMaybeVia` from the peer, as it would arrive over DERP.
        fn call_me_maybe_via(&self, us: DiscoPublicKey) -> Vec<u8> {
            disco::seal_call_me_maybe_via(&self.peer, &us, &self.endpoint(us)).unwrap()
        }

        /// A sealed challenge from the relay server, as the second bind-handshake message.
        fn challenge(&self, us: DiscoPublicKey, vni: u32, generation: u32, body: u8) -> Vec<u8> {
            disco::seal_relay_bind_challenge(
                &self.server,
                &us,
                RelayHandshakeCommon {
                    vni,
                    generation,
                    remote_key: self.peer.public_key(),
                    challenge: [body; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
                },
            )
            .unwrap()
        }
    }

    /// Bind a magicsock ready to act as a peer-relay client: an allow-all binding verifier and an
    /// all-relay-capable lookup (the sender-binding and relay-capability gates have their own
    /// tests), the loopback relay-address waiver, and a tap on everything it puts on the
    /// peer-relay wire.
    async fn relay_client(our_disco: &DiscoPrivateKey) -> (Arc<MagicSock>, RelaySendTapRx) {
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_peer_cap_version(all_relay_capable()),
        );
        a.allow_loopback_relay();
        let rx = a.tap_relay_sends();
        (a, rx)
    }

    /// Split a captured datagram into its Geneve header and the disco frame inside it, asserting
    /// the header is the peer-relay framing with the expected VNI and control bit.
    fn expect_relay_frame(wire: &[u8], vni: u32, control: bool) -> Vec<u8> {
        let (got_vni, kind, offset) =
            disco::geneve_prefix(wire).expect("datagram must be Geneve-encapsulated disco");
        assert_eq!(got_vni, vni, "wrong VNI on the relay leg");
        assert_eq!(
            kind,
            GeneveKind::Disco { control },
            "wrong Geneve control bit: it is what a relay server dispatches on"
        );
        wire[offset..].to_vec()
    }

    /// Feed the peer's `CallMeMaybeVia` and return the handshake generation out of the bind
    /// message that goes back to the relay server.
    async fn begin_handshake(
        a: &MagicSock,
        fx: &RelayFixture,
        us: &DiscoPrivateKey,
        sends: &mut RelaySendTapRx,
    ) -> u32 {
        let mut frame = fx.call_me_maybe_via(us.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );
        let (_, wire) = sends.try_recv().expect("a bind message must be sent");
        let mut bind = expect_relay_frame(&wire, fx.vni, true);
        match disco::open(&fx.server, &mut bind).unwrap() {
            Inbound::BindUdpRelayEndpoint { common, .. } => common.generation,
            other => panic!("expected a bind message, got {other:?}"),
        }
    }

    /// Drive a full handshake to a confirmed relay path: `CallMeMaybeVia`, challenge, answer,
    /// relayed ping, relayed pong.
    async fn confirm_relay_path(
        a: &MagicSock,
        fx: &RelayFixture,
        us: &DiscoPrivateKey,
        sends: &mut RelaySendTapRx,
    ) {
        let generation = begin_handshake(a, fx, us, sends).await;
        let mut challenge = fx.challenge(us.public_key(), fx.vni, generation, 0);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        drop(sends.try_recv().expect("an answer must be sent"));
        let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected a ping, got {other:?}"),
        };
        let mut pong = disco::seal_pong(&fx.peer, &us.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
            .await;
    }

    /// A `CallMeMaybeVia` from `fx.peer` offering `ep` (the fixture's endpoint with a chosen
    /// server, address, VNI and Lamport ID).
    fn via_offer(fx: &RelayFixture, us: DiscoPublicKey, ep: &RelayServerEndpoint) -> Vec<u8> {
        disco::seal_call_me_maybe_via(&fx.peer, &us, ep).unwrap()
    }

    /// Codex review Major 1: after a network change the confirmed relay path is no longer
    /// trusted, and the peer offers the *same* allocation again (same server, VNI and Lamport
    /// ID). Go installs it whenever the last best path is untrusted
    /// (`relaymanager.go:804-819` only skips a same-allocation offer while it is trusted), so a
    /// new bind handshake must start. The old code compared Lamport IDs alone and dropped it,
    /// leaving the peer on DERP until the peer allocated afresh.
    #[tokio::test]
    async fn the_same_allocation_rebinds_once_the_relay_path_is_no_longer_trusted() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x51);
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert_eq!(a.relay_path(&peer), Some((fx.addr, fx.vni)));
        while sends.try_recv().is_ok() {}

        // While trusted, the same allocation is a duplicate (Go: lastBest same server+VNI and
        // trusted).
        let mut offer = fx.call_me_maybe_via(our_disco.public_key());
        a.handle_relayed_disco(&mut offer, derp_src()).await;
        assert!(
            sends.try_recv().is_err(),
            "no bind while the path is trusted"
        );

        a.rebind().await.expect("rebind must succeed");
        assert_eq!(a.relay_path(&peer), None, "the rebind drops relay trust");

        let mut offer = fx.call_me_maybe_via(our_disco.public_key());
        a.handle_relayed_disco(&mut offer, derp_src()).await;
        let (to, wire) = sends
            .try_recv()
            .expect("the same allocation must start a new bind handshake after a rebind");
        assert_eq!(to, fx.addr);
        let mut bind = expect_relay_frame(&wire, fx.vni, true);
        assert!(matches!(
            disco::open(&fx.server, &mut bind).unwrap(),
            Inbound::BindUdpRelayEndpoint { .. }
        ));
    }

    /// Codex review Major 2: a trusted relay path must stay in use while an offer through another
    /// relay server is only handshaking. Go runs the new handshake on the side and installs its
    /// path only once a pong confirms it and it beats the current best
    /// (`endpoint.go:113-137` `udpRelayEndpointReady`). The old code replaced the confirmed path
    /// the moment the newer offer arrived, so the peer fell back to DERP.
    #[tokio::test]
    async fn an_unconfirmed_relay_offer_does_not_displace_a_trusted_relay_path() {
        let our_disco = DiscoPrivateKey::random();
        let us = our_disco.public_key();
        let fx = RelayFixture::new(0x52);
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert_eq!(a.relay_path(&peer), Some((fx.addr, fx.vni)));
        while sends.try_recv().is_ok() {}

        let other = DiscoPrivateKey::random();
        let other_addr: SocketAddr = "127.0.0.1:41642".parse().unwrap();
        let mut ep = fx.endpoint(us);
        ep.server_disco = other.public_key();
        ep.lamport_id = 9;
        ep.vni = 0x53;
        ep.addr_ports = vec![other_addr];
        let mut offer = via_offer(&fx, us, &ep);
        a.handle_relayed_disco(&mut offer, derp_src()).await;

        let (to, wire) = sends
            .try_recv()
            .expect("the other server's handshake still starts");
        assert_eq!(to, other_addr);
        let mut bind = expect_relay_frame(&wire, 0x53, true);
        assert!(matches!(
            disco::open(&other, &mut bind).unwrap(),
            Inbound::BindUdpRelayEndpoint { .. }
        ));
        assert_eq!(
            a.relay_path(&peer),
            Some((fx.addr, fx.vni)),
            "the confirmed path stays until the new one is confirmed and better"
        );
        assert!(a.has_send_path(&peer));
    }

    /// Codex review Major 3: `disable-relay-client` stops incoming offers too, live
    /// (`magicsock.go:2473-2479`), and a relay client with no relay server of its own still
    /// accepts the endpoints its peers allocate.
    #[tokio::test]
    async fn a_disabled_relay_client_ignores_offers_until_enabled_again() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x54);
        let (a, mut sends) = relay_client(&our_disco).await;
        assert!(!a.has_relay_servers());

        a.set_relay_client_enabled(false);
        let mut offer = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut offer, derp_src()).await,
            RelayedDisco::Consumed
        );
        assert!(sends.try_recv().is_err(), "a disabled client binds nothing");

        a.set_relay_client_enabled(true);
        let mut offer = fx.call_me_maybe_via(our_disco.public_key());
        a.handle_relayed_disco(&mut offer, derp_src()).await;
        let (to, _) = sends
            .try_recv()
            .expect("re-enabled, the offer starts a handshake with no relay server of our own");
        assert_eq!(to, fx.addr);
    }

    /// The same peer behind another relay server, at `port` on loopback with `vni`.
    fn other_server(fx: &RelayFixture, vni: u32, port: u16) -> RelayFixture {
        RelayFixture {
            server: DiscoPrivateKey::random(),
            peer: fx.peer.clone(),
            peer_node: fx.peer_node,
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            vni,
        }
    }

    /// Offer `fx`'s endpoint with `lamport` and return the generation of the bind it starts.
    async fn offer_endpoint(
        a: &MagicSock,
        fx: &RelayFixture,
        us: &DiscoPrivateKey,
        sends: &mut RelaySendTapRx,
        lamport: u64,
    ) -> u32 {
        let mut ep = fx.endpoint(us.public_key());
        ep.lamport_id = lamport;
        let mut offer = disco::seal_call_me_maybe_via(&fx.peer, &us.public_key(), &ep).unwrap();
        a.handle_relayed_disco(&mut offer, derp_src()).await;
        let (to, wire) = sends.try_recv().expect("a bind message must be sent");
        assert_eq!(to, fx.addr);
        let mut bind = expect_relay_frame(&wire, fx.vni, true);
        match disco::open(&fx.server, &mut bind).unwrap() {
            Inbound::BindUdpRelayEndpoint { common, .. } => common.generation,
            other => panic!("expected a bind message, got {other:?}"),
        }
    }

    /// The rest of `fx`'s handshake: challenge, answer, relayed ping and its pong.
    async fn finish_handshake(
        a: &MagicSock,
        fx: &RelayFixture,
        us: &DiscoPrivateKey,
        sends: &mut RelaySendTapRx,
        generation: u32,
    ) {
        let mut challenge = fx.challenge(us.public_key(), fx.vni, generation, 0);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        drop(sends.try_recv().expect("an answer must be sent"));
        let (to, wire) = sends.try_recv().expect("a relayed ping must be sent");
        assert_eq!(to, fx.addr);
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected a ping, got {other:?}"),
        };
        let mut pong = disco::seal_pong(&fx.peer, &us.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
            .await;
    }

    // A bind is only a candidate until its first pong (endpoint.go:113-137).
    #[tokio::test]
    async fn a_new_bind_keeps_the_lapsed_relays_refresh_ping() {
        let old = RelayFixture::new(7);
        let other = other_server(&old, 7, 41642);
        for next in [&other, &old] {
            let us = DiscoPrivateKey::random();
            let (sock, mut sends) = relay_client(&us).await;
            confirm_relay_path(&sock, &old, &us, &mut sends).await;
            let peer = old.peer.public_key();
            sock.lapse_relay_trust_for_test(&peer);
            let tx = [42; 12];
            assert!(
                lock(&sock.relay_paths)
                    .get_mut(&peer)
                    .unwrap()
                    .note_ping_sent(tx, old.addr, Instant::now(),)
            );
            let generation = offer_endpoint(&sock, next, &us, &mut sends, 8).await;
            assert_eq!(sock.untrusted_addr(&peer), Some((old.addr, Some(old.vni))));
            let mut pong = disco::seal_pong(&old.peer, &us.public_key(), tx, old.addr).unwrap();
            sock.handle_relay_disco(&mut pong, old.addr, old.vni, false)
                .await;
            assert_eq!(sock.relay_path(&peer), Some((old.addr, old.vni)));

            sock.lapse_relay_trust_for_test(&peer);
            finish_handshake(&sock, next, &us, &mut sends, generation).await;
            assert_eq!(sock.relay_path(&peer), Some((next.addr, next.vni)));
            assert_eq!(
                lock(&sock.relay_paths).get(&peer).unwrap().generation,
                generation
            );
        }
    }

    /// Re-measure the path in use (`fx`'s) at `latency`.
    fn measure_relay(a: &MagicSock, fx: &RelayFixture, tx: u8, latency: Duration) {
        let now = Instant::now();
        let mut relay = lock(&a.relay_paths);
        let path = relay.get_mut(&fx.peer.public_key()).expect("a relay path");
        assert!(path.note_ping_sent([tx; 12], fx.addr, now - latency));
        assert!(path.note_pong([tx; 12], now).is_some());
    }

    /// The relay server of `peer`'s path in use.
    fn relay_server_in_use(a: &MagicSock, peer: &DiscoPublicKey) -> Option<DiscoPublicKey> {
        lock(&a.relay_paths)
            .get(peer)
            .map(|p| p.endpoint.server_disco)
    }

    /// Which peer relayed WireGuard data from `addr` on `vni` is handed up as.
    async fn relayed_data_from(
        a: &MagicSock,
        addr: SocketAddr,
        vni: u32,
    ) -> Option<DiscoPublicKey> {
        let wire = disco::geneve_encap_wireguard(vni, b"wireguard");
        a.demux_datagram((PacketMut::from(&wire[..]), addr))
            .await
            .unwrap()
            .map(|d| d.from_disco)
    }

    /// Codex review Major (round 2): two relay servers that hand out the same VNI. Go keys
    /// handshake work by server and VNI and matches pongs by transaction id
    /// (`relaymanager.go:759-775,658-663`, `magicsock.go:2425-2437`), so B's ping and pong belong
    /// to B's handshake even while A, on the same VNI, is the path in use. B is faster, so it is
    /// installed with its own server key and address; A keeps receiving. Before the fix B's
    /// probes were recorded on A, so A's server key ended up paired with B's address.
    #[tokio::test]
    async fn two_relay_servers_on_the_same_vni_keep_their_own_handshakes() {
        let us = DiscoPrivateKey::random();
        let fx_a = RelayFixture::new(0x60);
        let peer = fx_a.peer.public_key();
        let (a, mut sends) = relay_client(&us).await;
        confirm_relay_path(&a, &fx_a, &us, &mut sends).await;
        measure_relay(&a, &fx_a, 0xA1, Duration::from_millis(200));
        while sends.try_recv().is_ok() {}

        let fx_b = other_server(&fx_a, fx_a.vni, 41643);
        let generation = offer_endpoint(&a, &fx_b, &us, &mut sends, 9).await;
        finish_handshake(&a, &fx_b, &us, &mut sends, generation).await;

        assert_eq!(
            relay_server_in_use(&a, &peer),
            Some(fx_b.server.public_key())
        );
        assert_eq!(a.relay_path(&peer), Some((fx_b.addr, fx_b.vni)));
        assert_eq!(relayed_data_from(&a, fx_b.addr, fx_b.vni).await, Some(peer));
        assert_eq!(
            relayed_data_from(&a, fx_a.addr, fx_a.vni).await,
            Some(peer),
            "the peer may still send through A"
        );
    }

    /// Codex review Major (round 2): each side picks its outbound relay on its own, so the peer
    /// may send through a relay this node does not. Go hands such data to WireGuard to identify
    /// (`magicsock.go:1984-2004`); here the relay path stays attributed instead. Both orders:
    /// this node keeps A while the peer uses B, and this node moves to B while the peer stays on
    /// A. Before the fix the path this node did not pick lost its attribution and the peer's
    /// data through it was dropped.
    #[tokio::test]
    async fn peers_on_opposite_relays_still_receive_each_others_data() {
        // This node keeps A (it measured A faster); the peer sends through B.
        let us = DiscoPrivateKey::random();
        let fx_a = RelayFixture::new(0x61);
        let peer = fx_a.peer.public_key();
        let (a, mut sends) = relay_client(&us).await;
        confirm_relay_path(&a, &fx_a, &us, &mut sends).await;
        measure_relay(&a, &fx_a, 0xA1, Duration::ZERO);
        while sends.try_recv().is_ok() {}
        let fx_b = other_server(&fx_a, 0x62, 41644);
        let generation = offer_endpoint(&a, &fx_b, &us, &mut sends, 9).await;
        finish_handshake(&a, &fx_b, &us, &mut sends, generation).await;
        assert_eq!(
            a.relay_path(&peer),
            Some((fx_a.addr, fx_a.vni)),
            "we send through A"
        );
        assert_eq!(relayed_data_from(&a, fx_a.addr, fx_a.vni).await, Some(peer));
        assert_eq!(
            relayed_data_from(&a, fx_b.addr, fx_b.vni).await,
            Some(peer),
            "the peer's data through B is still delivered"
        );
        // The peer keeps B alive with its own pings; they are answered through B.
        while sends.try_recv().is_ok() {}
        let mut ping =
            disco::seal_ping(&fx_b.peer, fx_b.peer_node, &us.public_key(), [0x77; 12]).unwrap();
        a.handle_relay_disco(&mut ping, fx_b.addr, fx_b.vni, false)
            .await;
        let (to, _) = sends
            .try_recv()
            .expect("the peer's ping through B is ponged");
        assert_eq!(to, fx_b.addr);

        // This node moves to B (A measured slow); the peer stays on A.
        let us = DiscoPrivateKey::random();
        let fx_a = RelayFixture::new(0x63);
        let peer = fx_a.peer.public_key();
        let (a, mut sends) = relay_client(&us).await;
        confirm_relay_path(&a, &fx_a, &us, &mut sends).await;
        measure_relay(&a, &fx_a, 0xA1, Duration::from_millis(200));
        while sends.try_recv().is_ok() {}
        let fx_b = other_server(&fx_a, 0x64, 41645);
        let generation = offer_endpoint(&a, &fx_b, &us, &mut sends, 9).await;
        finish_handshake(&a, &fx_b, &us, &mut sends, generation).await;
        assert_eq!(
            a.relay_path(&peer),
            Some((fx_b.addr, fx_b.vni)),
            "we send through B"
        );
        assert_eq!(relayed_data_from(&a, fx_b.addr, fx_b.vni).await, Some(peer));
        assert_eq!(
            relayed_data_from(&a, fx_a.addr, fx_a.vni).await,
            Some(peer),
            "the peer's data through A is still delivered"
        );
    }

    /// Offer `ep` from `fx`'s peer and return the generation of the bind it starts.
    async fn offer_custom(
        a: &MagicSock,
        fx: &RelayFixture,
        us: &DiscoPrivateKey,
        sends: &mut RelaySendTapRx,
        ep: RelayServerEndpoint,
    ) -> u32 {
        let mut offer = disco::seal_call_me_maybe_via(&fx.peer, &us.public_key(), &ep).unwrap();
        a.handle_relayed_disco(&mut offer, derp_src()).await;
        let (to, wire) = sends.try_recv().expect("a bind message must be sent");
        assert_eq!(to, fx.addr);
        let mut bind = expect_relay_frame(&wire, fx.vni, true);
        match disco::open(&fx.server, &mut bind).unwrap() {
            Inbound::BindUdpRelayEndpoint { common, .. } => common.generation,
            other => panic!("expected a bind message, got {other:?}"),
        }
    }

    /// Codex review Major (round 3): a relay path kept only for receiving stays alive while the
    /// peer's relayed pings through it keep arriving, as the relay server keeps a binding alive on
    /// the disco traffic it forwards (`net/udprelay/server.go:785-798`). Data lookups do not
    /// extend it, so after a stretch of pings only the next data datagram still gets through, and
    /// a path left truly idle goes. Before the fix only a data lookup extended it, so a peer that
    /// only pinged for longer than the idle lifetime lost its data path.
    #[tokio::test]
    async fn a_receive_only_relay_path_lives_on_the_peers_pings() {
        let us = DiscoPrivateKey::random();
        let fx_a = RelayFixture::new(0x71);
        let peer = fx_a.peer.public_key();
        let (a, mut sends) = relay_client(&us).await;
        confirm_relay_path(&a, &fx_a, &us, &mut sends).await;
        measure_relay(&a, &fx_a, 0xA1, Duration::ZERO);
        while sends.try_recv().is_ok() {}

        let fx_b = other_server(&fx_a, 0x72, 41646);
        let idle = Duration::from_millis(400);
        let mut ep = fx_b.endpoint(us.public_key());
        ep.lamport_id = 9;
        ep.steady_state_lifetime = idle;
        let generation = offer_custom(&a, &fx_b, &us, &mut sends, ep).await;
        finish_handshake(&a, &fx_b, &us, &mut sends, generation).await;
        assert_eq!(
            a.relay_path(&peer),
            Some((fx_a.addr, fx_a.vni)),
            "we send through A"
        );
        assert_eq!(relayed_data_from(&a, fx_b.addr, fx_b.vni).await, Some(peer));

        // Twice the idle lifetime of pings only, through B.
        for i in 0..8u8 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut ping =
                disco::seal_ping(&fx_b.peer, fx_b.peer_node, &us.public_key(), [i; 12]).unwrap();
            a.handle_relay_disco(&mut ping, fx_b.addr, fx_b.vni, false)
                .await;
        }
        assert_eq!(
            relayed_data_from(&a, fx_b.addr, fx_b.vni).await,
            Some(peer),
            "the peer's pings kept B alive"
        );

        // Truly idle: no pings, and data lookups do not count.
        tokio::time::sleep(idle + Duration::from_millis(100)).await;
        assert_eq!(relayed_data_from(&a, fx_b.addr, fx_b.vni).await, None);
    }

    /// Codex review Major (round 3): a bind that timed out no longer owns its relay address and
    /// VNI. Go frees that slot at the handshake deadline (`relaymanager.go:722-730,1028-1031`), so
    /// a relay server restarted at the same address with a new key, handing the same VNI to
    /// another peer, can complete that peer's handshake. Before the deadline the slot stays the
    /// first bind's, and the first peer's endpoint is not removed either way. Before the fix the
    /// expired bind kept the slot for good.
    #[tokio::test]
    async fn an_expired_bind_frees_its_source_and_vni_for_another_peer() {
        let us = DiscoPrivateKey::random();
        let (a, mut sends) = relay_client(&us).await;
        let fx_x = RelayFixture::new(0x73);
        let mut ep = fx_x.endpoint(us.public_key());
        ep.bind_lifetime = Duration::from_millis(200);
        let generation = offer_custom(&a, &fx_x, &us, &mut sends, ep).await;
        let mut challenge = fx_x.challenge(us.public_key(), fx_x.vni, generation, 0);
        a.handle_relay_disco(&mut challenge, fx_x.addr, fx_x.vni, true)
            .await;
        assert!(sends.try_recv().is_ok(), "X's challenge is answered");
        while sends.try_recv().is_ok() {}

        // The relay restarts at the same address with a new key and gives the VNI to peer Y.
        let fx_y = RelayFixture {
            server: DiscoPrivateKey::random(),
            peer: DiscoPrivateKey::random(),
            peer_node: ts_keys::NodePrivateKey::random().public_key(),
            addr: fx_x.addr,
            vni: fx_x.vni,
        };
        let generation = offer_endpoint(&a, &fx_y, &us, &mut sends, 1).await;
        let mut challenge = fx_y.challenge(us.public_key(), fx_y.vni, generation, 1);
        a.handle_relay_disco(&mut challenge, fx_y.addr, fx_y.vni, true)
            .await;
        assert!(
            sends.try_recv().is_err(),
            "while X's bind runs, its source and VNI are X's"
        );

        tokio::time::sleep(Duration::from_millis(250)).await;
        let mut challenge = fx_y.challenge(us.public_key(), fx_y.vni, generation, 2);
        a.handle_relay_disco(&mut challenge, fx_y.addr, fx_y.vni, true)
            .await;
        let (to, wire) = sends
            .try_recv()
            .expect("after X's deadline, Y's challenge is answered");
        assert_eq!(to, fx_y.addr);
        expect_relay_frame(&wire, fx_y.vni, true);
        assert!(
            lock(&a.relay_paths).get(&fx_x.peer.public_key()).is_some(),
            "X's endpoint is not removed"
        );
    }

    /// A steady-state lifetime of `u64::MAX` nanoseconds (how a Go negative `time.Duration`
    /// arrives) is clamped when the endpoint is read off the wire, and the receive-only deadline
    /// built from it, and renewed on the peer's ping, stays in range.
    #[tokio::test]
    async fn a_huge_steady_state_lifetime_from_the_wire_is_clamped() {
        let us = DiscoPrivateKey::random();
        let fx_a = RelayFixture::new(0x74);
        let peer = fx_a.peer.public_key();

        // `Duration::MAX` goes out as `u64::MAX` nanoseconds.
        let mut ep = fx_a.endpoint(us.public_key());
        ep.steady_state_lifetime = Duration::MAX;
        let mut frame = disco::seal_call_me_maybe_via(&fx_a.peer, &us.public_key(), &ep).unwrap();
        match disco::open(&us, &mut frame).unwrap() {
            Inbound::CallMeMaybeVia { endpoint, .. } => assert_eq!(
                endpoint.steady_state_lifetime,
                crate::relay::MAX_STEADY_STATE_LIFETIME
            ),
            other => panic!("expected a call-me-maybe-via, got {other:?}"),
        }

        // Through a receive-only path: built from it, then renewed on a ping.
        let (a, mut sends) = relay_client(&us).await;
        confirm_relay_path(&a, &fx_a, &us, &mut sends).await;
        measure_relay(&a, &fx_a, 0xA1, Duration::ZERO);
        while sends.try_recv().is_ok() {}
        let fx_b = other_server(&fx_a, 0x75, 41647);
        let mut ep = fx_b.endpoint(us.public_key());
        ep.lamport_id = 9;
        ep.steady_state_lifetime = Duration::MAX;
        let generation = offer_custom(&a, &fx_b, &us, &mut sends, ep).await;
        finish_handshake(&a, &fx_b, &us, &mut sends, generation).await;
        assert_eq!(relayed_data_from(&a, fx_b.addr, fx_b.vni).await, Some(peer));
        let mut ping =
            disco::seal_ping(&fx_b.peer, fx_b.peer_node, &us.public_key(), [7; 12]).unwrap();
        a.handle_relay_disco(&mut ping, fx_b.addr, fx_b.vni, false)
            .await;
        assert_eq!(relayed_data_from(&a, fx_b.addr, fx_b.vni).await, Some(peer));
    }

    /// A relay endpoint naming a zero server disco key is dropped before any handshake starts,
    /// on the `CallMeMaybeVia` path as on the allocation path (Go `relaymanager.go:748-757`).
    #[tokio::test]
    async fn a_relay_endpoint_with_a_zero_server_key_is_dropped() {
        let us = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x76);
        let (a, mut sends) = relay_client(&us).await;
        let mut ep = fx.endpoint(us.public_key());
        ep.server_disco = DiscoPublicKey::default();
        let mut offer = disco::seal_call_me_maybe_via(&fx.peer, &us.public_key(), &ep).unwrap();
        assert_eq!(
            a.handle_relayed_disco(&mut offer, derp_src()).await,
            RelayedDisco::Consumed
        );
        assert!(sends.try_recv().is_err(), "no bind is sent");
        assert!(
            lock(&a.relay_paths).get(&fx.peer.public_key()).is_none(),
            "no handshake is tracked"
        );
    }

    /// End-to-end peer relay: a `CallMeMaybeVia` over DERP, the 3-way bind handshake with the
    /// relay server, a relayed ping/pong with the peer, and then WireGuard data taking the relay
    /// path — asserted on the exact bytes this node puts on the wire at every step.
    ///
    /// The load-bearing assertion is the last one. Before the handshake, `send_wireguard` fails
    /// with [`Error::NoPath`], which is what makes `DirectTransport::send` drop the packet and
    /// leave the peer on DERP. After it, the same call succeeds and the datagram goes to the
    /// *relay server*, Geneve-framed with the endpoint's VNI — a peer-relay path taken instead of
    /// the DERP fallback. No direct path is ever confirmed here, so nothing else could have
    /// carried it.
    #[tokio::test]
    async fn peer_relay_path_is_taken_instead_of_the_derp_fallback() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x0A_BC_DE);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;

        // Nothing is known yet: the peer is on DERP.
        assert!(matches!(
            a.send_wireguard(&peer_pub, b"before").await.unwrap_err(),
            Error::NoPath
        ));

        // 1. The peer's CallMeMaybeVia arrives over DERP.
        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed,
            "a CallMeMaybeVia must be consumed as disco, not passed to the dataplane"
        );

        // 2. We send BindUDPRelayEndpoint to the relay server: Geneve control bit SET, sealed to
        //    the SERVER's disco key (not the peer's), naming the peer as the remote key.
        let (to, wire) = sends.try_recv().expect("a bind message must be sent");
        assert_eq!(to, fx.addr, "the bind message goes to the relay server");
        let mut bind = expect_relay_frame(&wire, fx.vni, true);
        let generation = match disco::open(&fx.server, &mut bind).unwrap() {
            Inbound::BindUdpRelayEndpoint { sender, common } => {
                assert_eq!(sender, our_disco.public_key());
                assert_eq!(common.vni, fx.vni);
                assert_eq!(common.remote_key, peer_pub, "the bind names the peer");
                assert_ne!(common.generation, 0, "the generation must be non-zero");
                common.generation
            }
            other => panic!("expected a bind message, got {other:?}"),
        };
        assert!(sends.try_recv().is_err(), "exactly one bind, one address");

        // 3. The relay server challenges us.
        let challenge_body = 0x5a;
        let mut challenge =
            fx.challenge(our_disco.public_key(), fx.vni, generation, challenge_body);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;

        // 4a. We answer, echoing the challenge, still sealed to the server and still control.
        let (to, wire) = sends.try_recv().expect("an answer must be sent");
        assert_eq!(to, fx.addr);
        let mut answer = expect_relay_frame(&wire, fx.vni, true);
        match disco::open(&fx.server, &mut answer).unwrap() {
            Inbound::BindUdpRelayEndpointAnswer { common, .. } => {
                assert_eq!(
                    common.challenge,
                    [challenge_body; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
                    "the answer must echo the server's challenge verbatim"
                );
                assert_eq!(common.generation, generation, "our generation, not theirs");
                assert_eq!(common.remote_key, peer_pub);
            }
            other => panic!("expected an answer, got {other:?}"),
        }

        // 4b. ...and immediately ping the PEER through the endpoint: control bit CLEAR (the relay
        //     forwards this rather than terminating it) and sealed to the peer's key, which the
        //     relay server cannot open.
        let (to, wire) = sends.try_recv().expect("a relayed ping must be sent");
        assert_eq!(to, fx.addr);
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        assert!(
            disco::open(&fx.server, &mut ping.clone()).is_err(),
            "the relayed ping must not be openable by the relay server"
        );
        let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
            Inbound::Ping { sender, tx_id, .. } => {
                assert_eq!(sender, our_disco.public_key());
                tx_id
            }
            other => panic!("expected a ping, got {other:?}"),
        };

        // Still no path: the ping has not been answered.
        assert_eq!(a.relay_path(&peer_pub), None);
        assert!(matches!(
            a.send_wireguard(&peer_pub, b"midway").await.unwrap_err(),
            Error::NoPath
        ));

        // 5. The peer pongs back through the relay, which confirms the path.
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
            .await;

        assert_eq!(
            a.relay_path(&peer_pub),
            Some((fx.addr, fx.vni)),
            "the relayed pong must confirm the relay endpoint"
        );
        assert!(a.relay_latency(&peer_pub).is_some());
        assert_eq!(
            a.best_addr(&peer_pub),
            None,
            "no DIRECT path exists — the relay is the only thing that can carry this"
        );

        // 6. The assertion this test exists for: WireGuard data now takes the peer-relay path
        //    instead of falling back to DERP, framed the way a relay server expects.
        a.send_wireguard(&peer_pub, b"hello-over-the-relay")
            .await
            .unwrap();
        let (to, wire) = sends.try_recv().expect("data must be sent over the relay");
        assert_eq!(to, fx.addr, "the data goes to the relay server");
        let (vni, kind, offset) = disco::geneve_prefix(&wire).expect("data must be Geneve-framed");
        assert_eq!(vni, fx.vni);
        assert_eq!(
            kind,
            GeneveKind::WireGuard,
            "relayed data carries the Geneve WireGuard protocol, never disco"
        );
        assert_eq!(&wire[offset..], b"hello-over-the-relay");
    }

    /// The hybrid handshake messages cross a confirmed peer-relay leg intact in both directions:
    /// a retry-marked 1348-byte initiation and 1196-byte response are sent to the relay
    /// Geneve-framed as WireGuard with the endpoint's VNI, fit the receive buffer, and, received
    /// back from the relay, are attributed to the peer with the same bytes.
    ///
    /// Transport coverage only: the runtime routes a peer direct from `best_addr` alone, so a
    /// relay-only peer is not routed over the relay yet, and the DERP copy of a retry is made above
    /// the transport, by the dataplane.
    #[tokio::test]
    async fn hybrid_handshake_sizes_cross_a_confirmed_relay_path() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x0B_CD_EF);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert_eq!(a.best_addr(&peer_pub), None, "the relay is the only path");

        for (ty, len) in [(1u8, 1348usize), (2, 1196)] {
            let mut frame = vec![0xa5u8; len];
            frame[..4].copy_from_slice(&[ty, 0, 0, 0x80]);

            a.send_wireguard(&peer_pub, &frame).await.unwrap();
            let (to, wire) = sends.try_recv().expect("sent over the relay");
            assert_eq!(to, fx.addr);
            assert!(
                wire.len() <= RECV_BUF,
                "{len}: {} bytes on the wire",
                wire.len()
            );
            let (vni, kind, offset) = disco::geneve_prefix(&wire).expect("Geneve-framed");
            assert_eq!((vni, kind), (fx.vni, GeneveKind::WireGuard));
            assert_eq!(&wire[offset..], &frame[..]);

            let received = a
                .demux_datagram((PacketMut::from(&wire[..]), fx.addr))
                .await
                .unwrap()
                .expect("relayed data from the confirmed endpoint");
            assert_eq!(received.from_disco, peer_pub);
            assert_eq!(received.data.as_ref(), &frame[..]);
        }
    }

    /// A direct path always wins over a relay one, which is upstream's rule: "Direct connections,
    /// e.g. CallMeMaybe-signaled, take priority over CallMeMaybeVia paths".
    #[tokio::test]
    async fn a_direct_path_wins_over_a_confirmed_relay_path() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(29);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;

        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert_eq!(a.relay_path(&peer_pub), Some((fx.addr, fx.vni)));

        // Confirm a direct path to the peer as well.
        let direct: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        a.add_peer_endpoints_unfiltered(peer_pub, [direct]);
        let tx_id = disco::random_tx_id();
        {
            let mut paths = lock(&a.paths);
            paths
                .get_mut(&peer_pub)
                .unwrap()
                .note_ping_sent(tx_id, direct, Instant::now());
        }
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, direct).unwrap();
        let msg = disco::open(&our_disco, &mut pong).unwrap();
        a.handle_disco(msg, direct).await.unwrap();
        assert_eq!(a.best_addr(&peer_pub), Some(direct));

        // The data now goes direct: naked, to the peer, and nothing more reaches the relay tap.
        a.send_wireguard(&peer_pub, b"direct-wins").await.unwrap();
        assert!(
            sends.try_recv().is_err(),
            "with a direct path confirmed, nothing may go through the relay"
        );
    }

    /// The inbound half: a Geneve-framed WireGuard datagram from a confirmed relay endpoint is
    /// attributed to the peer, and one from an endpoint we have not confirmed is not.
    #[tokio::test]
    async fn relayed_data_is_attributed_to_the_peer_and_unwrapped() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(42);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;

        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(fx.addr, fx.vni, Instant::now()),
            None,
            "an unconfirmed endpoint attributes nothing"
        );

        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(fx.addr, fx.vni, Instant::now()),
            Some(peer_pub)
        );
        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(fx.addr, fx.vni + 1, Instant::now()),
            None,
            "the VNI is part of the attribution key"
        );

        // The header the receive path strips, and the payload it hands to the dataplane.
        let framed = disco::geneve_encap_wireguard(fx.vni, b"payload");
        let (vni, kind, offset) = disco::geneve_prefix(&framed).unwrap();
        assert_eq!((vni, kind), (fx.vni, GeneveKind::WireGuard));
        assert_eq!(&framed[offset..], b"payload");
    }

    /// A disco ping arriving through a confirmed relay endpoint is ponged back through the same
    /// framing — never naked, and never to the peer's own address, which we do not have.
    ///
    /// It also does not make the relay server's address a direct candidate: doing so would have us
    /// send naked disco and naked WireGuard to a relay that only speaks the Geneve framing.
    ///
    /// And it is ponged and nothing more. Upstream's handshake work is gone once the handshake is
    /// done, so a relayed ping on a confirmed path reaches nothing that would ping back; this
    /// node's own refresh pings are what keep the path's trust from lapsing.
    #[tokio::test]
    async fn a_relayed_ping_is_ponged_through_the_relay_and_learns_no_candidate() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(31);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;

        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

        let tx_id = [7u8; 12];
        let mut ping =
            disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), tx_id).unwrap();
        a.handle_relay_disco(&mut ping, fx.addr, fx.vni, false)
            .await;

        let (to, wire) = sends.try_recv().expect("a relayed pong must be sent");
        assert_eq!(to, fx.addr);
        let mut pong = expect_relay_frame(&wire, fx.vni, false);
        match disco::open(&fx.peer, &mut pong).unwrap() {
            Inbound::Pong {
                sender, tx_id: got, ..
            } => {
                assert_eq!(sender, our_disco.public_key());
                assert_eq!(got, tx_id, "the pong must echo the ping's transaction id");
            }
            other => panic!("expected a pong, got {other:?}"),
        }

        assert!(
            sends.try_recv().is_err(),
            "a confirmed path has no outstanding handshake for a relayed ping to ping back from"
        );
        assert!(
            !a.candidate_addrs(&peer_pub).contains(&fx.addr),
            "a relay server address must never become a direct candidate"
        );
        assert!(
            lock(&a.addr_to_disco).get(&fx.addr).is_none(),
            "a relay server address must not be attributed as the peer's direct source"
        );
    }

    /// A relayed ping from a peer we have no relay handshake with is dropped: without that gate,
    /// anyone able to reach this socket could make it emit a Geneve-framed pong to an address of
    /// their choosing.
    #[tokio::test]
    async fn a_relayed_ping_without_a_handshake_is_dropped() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(37);
        let (a, mut sends) = relay_client(&our_disco).await;

        let mut ping =
            disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [1u8; 12]).unwrap();
        a.handle_relay_disco(&mut ping, fx.addr, fx.vni, false)
            .await;
        assert!(
            sends.try_recv().is_err(),
            "no pong may be emitted for a peer we have no relay endpoint with"
        );
    }

    /// A `CallMeMaybeVia` for an endpoint allocated to some *other* pair of clients is refused:
    /// the relay server would not carry our traffic on it, and acting on it would have us
    /// handshake against an endpoint that is not ours.
    #[tokio::test]
    async fn call_me_maybe_via_for_another_pair_is_refused() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(3);
        let (a, mut sends) = relay_client(&our_disco).await;

        let stranger = DiscoPrivateKey::random().public_key();
        let mut frame = disco::seal_call_me_maybe_via(
            &fx.peer,
            &our_disco.public_key(),
            &fx.endpoint(stranger),
        )
        .unwrap();
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );
        assert!(
            sends.try_recv().is_err(),
            "no bind message may be sent for an endpoint allocated to another pair"
        );
        assert_eq!(a.relay_path(&fx.peer.public_key()), None);
    }

    /// Relay addresses are peer-supplied and become host-sourced send targets, so they go through
    /// the same sanitizer a `CallMeMaybe` endpoint does. A `CallMeMaybeVia` naming only forbidden
    /// addresses starts no handshake at all.
    #[tokio::test]
    async fn relay_addresses_are_sanitized_before_any_packet_leaves() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(5);
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_peer_cap_version(all_relay_capable()),
        );
        // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
        let mut sends = a.tap_relay_sends();

        let mut endpoint = fx.endpoint(our_disco.public_key());
        endpoint.addr_ports = vec![
            "127.0.0.1:41641".parse().unwrap(),
            "10.0.0.5:41641".parse().unwrap(),
            "169.254.1.1:41641".parse().unwrap(),
            "0.0.0.0:41641".parse().unwrap(),
        ];
        let mut frame =
            disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &endpoint).unwrap();
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );
        assert!(
            sends.try_recv().is_err(),
            "a forbidden relay address must never be probed from the host socket"
        );
        assert_eq!(a.relay_path(&fx.peer.public_key()), None);
    }

    /// A relay server reachable only on a private LAN address is refused, and the peer stays on
    /// DERP. This is the interop cost of the relay-address sanitizer, pinned so that a reader who
    /// meets it in the field finds a named invariant rather than an unexplained fallback.
    ///
    /// Upstream `relayManager.handshakeServerEndpoint` binds to every advertised `AddrPort` that
    /// is merely non-zero, so a Go client handshakes with a self-hosted `net/udprelay` on
    /// `10.0.0.0/8` normally. This node will not: the relay address is peer-supplied and becomes a
    /// host-sourced send target, and on the cloud exit node this fork targets the "LAN" it would
    /// be aimed at is the provider's. Nothing leaves the socket, no allocation is recorded, and
    /// `send_wireguard` still has no path — so the peer keeps using DERP.
    ///
    /// See [`MagicSock::relay_addr_allowed`] for the full reasoning and the upstream citation.
    #[tokio::test]
    async fn a_relay_server_on_a_private_lan_address_is_refused_and_the_peer_stays_on_derp() {
        let our_disco = DiscoPrivateKey::random();
        let mut fx = RelayFixture::new(11);
        // The whole advertised set is one RFC 1918 address, as a relay self-hosted on an office
        // network would advertise it.
        fx.addr = "10.0.0.5:41641".parse().unwrap();
        let peer_pub = fx.peer.public_key();
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_peer_cap_version(all_relay_capable()),
        );
        // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
        let mut sends = a.tap_relay_sends();

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed,
            "the frame is still consumed as disco, never handed to the dataplane"
        );
        assert!(
            sends.try_recv().is_err(),
            "no bind message may be sent to a relay server on a private LAN address"
        );
        assert!(
            lock(&a.relay_paths).get(&peer_pub).is_none(),
            "a fully refused endpoint must not be recorded as an allocation either"
        );
        assert_eq!(a.relay_path(&peer_pub), None);
        assert!(
            matches!(
                a.send_wireguard(&peer_pub, b"stays-on-derp")
                    .await
                    .unwrap_err(),
                Error::NoPath
            ),
            "with no relay path and no direct path, the peer falls back to DERP"
        );
    }

    /// The refusal the test above pins is *announced*, not silent: every address the class filter
    /// turns away is counted, an endpoint that loses its whole advertised set is counted again on
    /// its own counter, and the first such endpoint logs one warning naming the cause.
    ///
    /// Without this an operator running a self-hosted `net/udprelay` server on an RFC 1918 address
    /// has nothing to go on — the per-address drops are `debug!`, and the endpoint-level drop is
    /// indistinguishable in `magicsock_disco_call_me_maybe_via_recv_rejected` from a sender that is
    /// not bound to the DERP connection it arrived on, a sender below the relay-capability floor,
    /// an endpoint allocated for another pair, or a stale Lamport id. The divergence from
    /// upstream (`relayManager.handshakeServerEndpoint` binds to every non-zero `AddrPort`) is
    /// deliberate; being unable to tell it happened is not.
    ///
    /// The warning is one-shot per socket because a `CallMeMaybeVia` is peer-supplied: a peer that
    /// keeps advertising refused addresses must not be able to drive the log. The counters, which
    /// are cheap, keep counting after it.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_fully_refused_relay_endpoint_is_counted_and_warned_once() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(23);
        let peer_pub = fx.peer.public_key();
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_peer_cap_version(all_relay_capable()),
        );
        // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
        let mut sends = a.tap_relay_sends();

        // One address per refused class, as a relay server on a LAN would advertise them.
        let refused: Vec<SocketAddr> = ["10.0.0.5:41641", "127.0.0.1:41641", "169.254.1.1:41641"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();

        let m = crate::metrics::metrics();
        // Deltas, not absolutes: these counters are process-global and other relay tests move
        // them in parallel, so every assertion below is `>=` this test's own contribution.
        let addrs_before = m.peer_relay_addr_refused.value();
        let endpoints_before = m.peer_relay_endpoint_all_addrs_refused.value();
        assert!(
            !a.warned_relay_addrs_all_refused.load(Ordering::Relaxed),
            "a fresh socket has not warned yet"
        );

        // Two endpoints, the second superseding the first, so the one-shot warning has a second
        // chance to fire that it must not take.
        for lamport_id in [7u64, 8] {
            let mut endpoint = fx.endpoint(our_disco.public_key());
            endpoint.lamport_id = lamport_id;
            endpoint.addr_ports = refused.clone();
            let mut frame =
                disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &endpoint)
                    .unwrap();
            assert_eq!(
                a.handle_relayed_disco(&mut frame, derp_src()).await,
                RelayedDisco::Consumed
            );
        }

        assert!(
            sends.try_recv().is_err(),
            "no bind message may be sent to any refused address"
        );
        assert!(
            lock(&a.relay_paths).get(&peer_pub).is_none(),
            "and no allocation is recorded"
        );
        assert!(
            m.peer_relay_addr_refused.value() - addrs_before >= 6,
            "each refused address is counted, on both endpoints"
        );
        assert!(
            m.peer_relay_endpoint_all_addrs_refused.value() - endpoints_before >= 2,
            "and each endpoint that lost its whole set is counted on its own counter"
        );
        assert!(
            a.warned_relay_addrs_all_refused.load(Ordering::Relaxed),
            "the one-shot warning flag is set by the first fully refused endpoint"
        );
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|line| line.contains("no peer-relay path"))
                .count()
            {
                1 => Ok(()),
                n => Err(format!(
                    "the refusal warning must be logged exactly once per socket, got {n}"
                )),
            }
        });
    }

    /// A *partly* refused endpoint is not the interop failure: the surviving addresses are
    /// handshaked with as normal, so the per-address counter moves while the endpoint-level
    /// counter and the one-shot warning stay untouched. That is what makes the two counters worth
    /// reading separately — one says "some addresses were dropped", the other says "this peer is
    /// stuck on DERP because of the filter".
    #[tokio::test]
    async fn a_partly_refused_relay_endpoint_still_handshakes_and_does_not_warn() {
        let admitted: SocketAddr = "[2001:db8::1]:41641".parse().unwrap();
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(29);
        let peer_pub = fx.peer.public_key();
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_peer_cap_version(all_relay_capable())
            // The admitted address is a global-unicast IPv6 one purely so this test never puts a
            // datagram on the network: the socket is IPv4-bound, so the send itself fails and is
            // swallowed, while the tap still records that the bind message was addressed at all —
            // the same device `a_global_unicast_ipv6_relay_server_is_refused_by_default_and_allowed_by_the_gate`
            // uses. The gate under test is the filter, not the write.
            .with_enable_ipv6(true),
        );
        // The filter also asks whether the socket sends IPv6 (`sends_ipv6`, read from the bound
        // address); tell it yes, so the gate is what decides, while the real socket stays
        // IPv4-bound and the write still fails.
        *lock(&a.bound_addr) = "[::]:0".parse().unwrap();
        // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
        let mut sends = a.tap_relay_sends();

        let m = crate::metrics::metrics();
        let addrs_before = m.peer_relay_addr_refused.value();

        let mut endpoint = fx.endpoint(our_disco.public_key());
        endpoint.addr_ports = vec!["10.0.0.5:41641".parse().unwrap(), admitted];
        let mut frame =
            disco::seal_call_me_maybe_via(&fx.peer, &our_disco.public_key(), &endpoint).unwrap();
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );

        let (to, _wire) = sends
            .try_recv()
            .expect("the surviving address must still be handshaked with");
        assert_eq!(to, admitted, "and only that address");
        assert!(
            sends.try_recv().is_err(),
            "the refused address gets no bind message"
        );
        assert!(
            lock(&a.relay_paths).get(&peer_pub).is_some(),
            "the allocation is recorded — this peer is not stuck on DERP"
        );
        assert!(
            m.peer_relay_addr_refused.value() - addrs_before >= 1,
            "the dropped address is still counted"
        );
        assert!(
            !a.warned_relay_addrs_all_refused.load(Ordering::Relaxed),
            "but a usable endpoint must not raise the stuck-on-DERP warning"
        );
    }

    /// The IPv6 half of the sanitizer is a gate, not a wall: a relay server on a global-unicast
    /// IPv6 address is refused with the default IPv4-only posture and handshaked with normally
    /// once [`MagicSock::with_enable_ipv6`] is set.
    ///
    /// This is the one relaxation of the upstream divergence that is actually available to a
    /// deployer, so it is worth holding in place — the private-IPv4 clause has no counterpart knob.
    #[tokio::test]
    async fn a_global_unicast_ipv6_relay_server_is_refused_by_default_and_allowed_by_the_gate() {
        let ipv6_relay: SocketAddr = "[2001:db8::1]:41641".parse().unwrap();

        for enable_ipv6 in [false, true] {
            let our_disco = DiscoPrivateKey::random();
            let mut fx = RelayFixture::new(13);
            fx.addr = ipv6_relay;
            let peer_pub = fx.peer.public_key();
            let a = Arc::new(
                MagicSock::bind(
                    localhost(),
                    our_disco.clone(),
                    ts_keys::NodePrivateKey::random().public_key(),
                )
                .await
                .unwrap()
                .with_binding_verifier(allow_all())
                .with_peer_cap_version(all_relay_capable())
                .with_enable_ipv6(enable_ipv6),
            );
            // The filter also asks whether the socket sends IPv6 (`sends_ipv6`, read from the
            // bound address); tell it yes, so the gate is what decides, while the real socket
            // stays IPv4-bound and the write still fails and is swallowed.
            *lock(&a.bound_addr) = "[::]:0".parse().unwrap();
            // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
            let mut sends = a.tap_relay_sends();

            let mut frame = fx.call_me_maybe_via(our_disco.public_key());
            assert_eq!(
                a.handle_relayed_disco(&mut frame, derp_src()).await,
                RelayedDisco::Consumed
            );

            if enable_ipv6 {
                // The socket here is IPv4-bound, so the write itself fails and is swallowed; the
                // assertion is that the sanitizer let the bind message be addressed at all, which
                // is the gate under test.
                let (to, wire) = sends
                    .try_recv()
                    .expect("the IPv6 gate must admit a global-unicast relay server");
                assert_eq!(to, ipv6_relay, "the bind message goes to the relay server");
                let mut bind = expect_relay_frame(&wire, fx.vni, true);
                assert!(
                    matches!(
                        disco::open(&fx.server, &mut bind).unwrap(),
                        Inbound::BindUdpRelayEndpoint { .. }
                    ),
                    "and it is a bind message, sealed to the relay server"
                );
            } else {
                assert!(
                    sends.try_recv().is_err(),
                    "with the gate off every IPv6 relay address is refused"
                );
                assert!(lock(&a.relay_paths).get(&peer_pub).is_none());
                assert_eq!(a.relay_path(&peer_pub), None);
            }
        }
    }

    /// The source of a peer-relay message this node would *reply to* is a host-sourced send target,
    /// and gets the same sanitizer an advertised relay address does.
    ///
    /// A challenge is answered and then pinged at its own source address. The relay server is named
    /// by a peer and a UDP source address is forgeable, so without this check the sanitizer that
    /// `relay_addresses_are_sanitized_before_any_packet_leaves` pins is bypassed by simply putting
    /// the challenge on the wire with the source set to loopback, the cloud metadata address, or a
    /// LAN host — and this node emits a bind answer and a disco ping at it.
    ///
    /// The companion of `a_refresh_pong_from_any_source_still_confirms_the_path`, which pins the
    /// other half: the branch that replies to nothing keeps upstream's take-the-source-as-given
    /// behaviour once the handshake is over.
    #[tokio::test]
    async fn a_relay_message_from_a_forbidden_source_is_dropped() {
        let our_disco = DiscoPrivateKey::random();
        let mut fx = RelayFixture::new(29);
        // A routable relay address, so the handshake itself starts under the production filter.
        fx.addr = "192.0.2.10:41641".parse().unwrap();
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all())
            .with_peer_cap_version(all_relay_capable()),
        );
        // Note: `allow_loopback_relay` deliberately NOT set — this is the production filter.
        let mut sends = a.tap_relay_sends();
        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;

        for forbidden in ["127.0.0.1:8080", "169.254.169.254:80", "10.0.0.5:41641"] {
            let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 6);
            a.handle_relay_disco(&mut challenge, forbidden.parse().unwrap(), fx.vni, true)
                .await;
            assert!(
                sends.try_recv().is_err(),
                "a challenge sourced from {forbidden} must not be answered"
            );
        }
        assert_eq!(
            lock(&a.relay_paths)
                .get(&fx.peer.public_key())
                .expect("the handshake is still outstanding")
                .state,
            HandshakeState::BindSent,
            "a forbidden source must not advance the handshake either"
        );

        // A routable source is answered even when it is not one of the advertised addresses: a
        // relay server may answer from a port other than the one we sent to, so this is a
        // sanitizer, not a membership test. Requiring membership would cost interop.
        let elsewhere: SocketAddr = "203.0.113.9:52000".parse().unwrap();
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 7);
        a.handle_relay_disco(&mut challenge, elsewhere, fx.vni, true)
            .await;
        let (to, _) = sends
            .try_recv()
            .expect("a challenge from a routable source must be answered");
        assert_eq!(to, elsewhere, "the answer goes back to the challenger");
    }

    /// Once the handshake is over, a refresh pong confirms the path whatever address it arrives
    /// from — upstream's behaviour, kept because the reason the other branches are filtered does
    /// not reach this one.
    ///
    /// Upstream matches a refresh pong in `endpoint.handlePongConnLocked`, by transaction id alone;
    /// the relay leg's source is never tested against an address class. This node does filter that
    /// source on the branches that reply to it (see
    /// `a_relay_message_from_a_forbidden_source_is_dropped`), because there it is a host-sourced
    /// send target. A pong is replied to with nothing: its source is recorded only in the map that
    /// attributes inbound relayed WireGuard, and only after the transaction id matched a ping this
    /// node sent to `fx.addr` — an address that already passed the relay-address filter. Dropping
    /// it would strand a live path and push the peer back to DERP for no gain, so it is not
    /// dropped.
    ///
    /// The pong here arrives from an RFC 1918 address, a class this socket's `relay_addr_allowed`
    /// refuses — asserted below, so a source-class filter re-added on the pong branch fails this
    /// test — while every byte this node emits still goes to `fx.addr`.
    ///
    /// This is the *refresh* half only. The handshake's own pong is bound to the address that
    /// challenged this node, which `a_handshake_pong_from_another_address_does_not_confirm` pins.
    ///
    /// The stand-in relay is on loopback under the loopback-only test waiver, not on a documentation
    /// address: a socket bound to `127.0.0.1` cannot send off-host on Linux, so the challenge answer
    /// would fail with `EINVAL` and the relayed ping this test answers would never be sent.
    #[tokio::test]
    async fn a_refresh_pong_from_any_source_still_confirms_the_path() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(37);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;

        // The handshake completes normally: challenge from `fx.addr`, ping to it, pong from it.
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert_eq!(a.relay_path(&peer_pub), Some((fx.addr, fx.vni)));

        // A refresh ping through the confirmed address...
        assert!(
            a.send_relay_ping(peer_pub, (fx.server.public_key(), fx.vni, 1), fx.addr)
                .await
                .unwrap(),
            "the refresh ping must go out"
        );
        let (ping_to, wire) = sends.try_recv().expect("a relayed ping must be sent");
        assert_eq!(
            ping_to, fx.addr,
            "the refresh ping goes to the confirmed address"
        );
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected a ping, got {other:?}"),
        };

        // ...answered by the relay from a source in a class `relay_addr_allowed` refuses.
        let observed: SocketAddr = "10.0.0.5:52000".parse().unwrap();
        assert!(
            !a.relay_addr_allowed(&observed),
            "the test waiver admits loopback only, so this source is refused as in production"
        );
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, observed, fx.vni, false)
            .await;

        assert_eq!(
            a.relay_path(&peer_pub),
            Some((fx.addr, fx.vni)),
            "the refresh pong confirms the path it answers, whatever address it arrived from"
        );
        {
            let relay = lock(&a.relay_paths);
            assert_eq!(
                relay.peer_for_addr(observed, fx.vni, Instant::now()),
                Some(peer_pub),
                "the observed source attributes inbound relayed data"
            );
            assert_eq!(
                relay.peer_for_addr(fx.addr, fx.vni, Instant::now()),
                Some(peer_pub),
                "so does the address we send through"
            );
        }
        assert!(
            sends.try_recv().is_err(),
            "a pong is answered with nothing, so its source is never a send target"
        );
    }

    /// While the bind handshake is outstanding, only the address whose challenge this node answered
    /// may complete it. A pong from anywhere else is discarded even when it carries a transaction
    /// id of a ping we really sent.
    ///
    /// Upstream records `addrPortVNI{from, vni}` against a handshake when it accepts that
    /// handshake's challenge, and a relayed pong reaches the handshake only under that key —
    /// otherwise it is dropped as "No outstanding work tied to this addrPortVNI". The path upstream
    /// then makes usable is `done.pongReceivedFrom`, the challenge's own source by construction.
    /// Without the key, a pong from an address that never challenged this node confirms a path,
    /// and the address it confirms becomes a WireGuard destination.
    ///
    /// The second half is why the gate runs *before* the transaction id is consumed: the real pong,
    /// arriving late from the challenger, must still complete the handshake.
    #[tokio::test]
    async fn a_handshake_pong_from_another_address_does_not_confirm() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(53);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;

        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 3);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        drop(sends.try_recv().expect("an answer must be sent"));
        let (ping_to, wire) = sends.try_recv().expect("a relayed ping must be sent");
        assert_eq!(
            ping_to, fx.addr,
            "the handshake pings the address that challenged it"
        );
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected a ping, got {other:?}"),
        };

        // A pong with that very transaction id, from an address that never challenged us. It is on
        // loopback, so the test waiver admits it: the address class is not what refuses it here.
        let stranger: SocketAddr = "127.0.0.1:41999".parse().unwrap();
        assert!(a.relay_addr_allowed(&stranger));
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, stranger, fx.vni, false)
            .await;
        assert_eq!(
            a.relay_path(&peer_pub),
            None,
            "a pong from an address that did not challenge us must not complete the handshake"
        );
        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(stranger, fx.vni, Instant::now()),
            None,
            "and must attribute no inbound data to itself"
        );

        // And from a *routable* address, one `relay_addr_allowed` admits outside the test waiver
        // too, so it is the handshake key that refuses it and not the address-class filter.
        let imposter: SocketAddr = "203.0.113.7:41641".parse().unwrap();
        assert!(
            a.relay_addr_allowed(&imposter),
            "the imposter must pass the address-class filter, or this proves the wrong thing"
        );
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, imposter, fx.vni, false)
            .await;
        assert_eq!(a.relay_path(&peer_pub), None, "it confirms nothing either");
        {
            let relay = lock(&a.relay_paths);
            assert_eq!(relay.peer_for_addr(imposter, fx.vni, Instant::now()), None);
            assert_eq!(relay.peer_for_addr(fx.addr, fx.vni, Instant::now()), None);
        }

        // The challenger's own pong, with the same transaction id, still completes it: the stray
        // pong above did not consume the in-flight record.
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
            .await;
        assert_eq!(
            a.relay_path(&peer_pub),
            Some((fx.addr, fx.vni)),
            "the challenger's pong is the one that confirms"
        );
    }

    /// A relayed ping is ponged at its own source whatever the handshake's state — upstream pongs
    /// it unconditionally — but the ping *back* belongs to the outstanding handshake, so it goes out
    /// only for the address that handshake is bound to.
    ///
    /// The ping back is what makes an unbound source dangerous: it puts an in-flight ping at an
    /// address that never challenged this node, and the pong answering that ping would then confirm
    /// a path there. Upstream reaches its handshake only under the `addrPortVNI` key of the
    /// challenge it answered, so a ping from anywhere else triggers nothing.
    #[tokio::test]
    async fn a_relayed_ping_from_an_unbound_address_is_ponged_but_pings_nothing_back() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(59);
        let (a, mut sends) = relay_client(&our_disco).await;

        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 4);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        drop(sends.try_recv().expect("an answer must be sent"));
        drop(sends.try_recv().expect("the handshake's ping must be sent"));

        // A relayed ping from an address that never challenged us. Loopback, so the reply-target
        // class filter admits it and the handshake binding is the only thing that can refuse.
        let stranger: SocketAddr = "127.0.0.1:41999".parse().unwrap();
        assert!(a.relay_addr_allowed(&stranger));
        let mut ping =
            disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [5u8; 12]).unwrap();
        a.handle_relay_disco(&mut ping, stranger, fx.vni, false)
            .await;

        let (to, wire) = sends.try_recv().expect("the ping must still be ponged");
        assert_eq!(to, stranger, "the pong goes back to the ping's own source");
        let mut pong = expect_relay_frame(&wire, fx.vni, false);
        assert!(
            matches!(
                disco::open(&fx.peer, &mut pong).unwrap(),
                Inbound::Pong { tx_id, .. } if tx_id == [5u8; 12]
            ),
            "the pong must echo the ping's transaction id"
        );
        assert!(
            sends.try_recv().is_err(),
            "but no ping may go on the wire toward an address that never challenged us"
        );

        // The same ping from the bound address does ping back, so it is the key that differs and
        // not some unrelated refusal.
        let mut ping =
            disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [6u8; 12]).unwrap();
        a.handle_relay_disco(&mut ping, fx.addr, fx.vni, false)
            .await;
        let (to, _) = sends.try_recv().expect("a pong");
        assert_eq!(to, fx.addr);
        let (to, wire) = sends
            .try_recv()
            .expect("the bound address must get a ping back");
        assert_eq!(to, fx.addr);
        let mut ping_back = expect_relay_frame(&wire, fx.vni, false);
        assert!(matches!(
            disco::open(&fx.peer, &mut ping_back).unwrap(),
            Inbound::Ping { .. }
        ));
    }

    /// A relayed ping that arrives before any challenge has been answered is ponged and nothing
    /// else: upstream's handshake ignores a relayed ping until its own answer has been sent.
    ///
    /// There is no address bound to the handshake yet, so there is nothing for the ping to match —
    /// and pinging back here would aim a probe at whatever wrote the source field before the relay
    /// server had proved it was even listening.
    #[tokio::test]
    async fn a_relayed_ping_before_the_answer_pings_nothing_back() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(61);
        let (a, mut sends) = relay_client(&our_disco).await;

        // The bind message has gone out; no challenge has been answered.
        begin_handshake(&a, &fx, &our_disco, &mut sends).await;
        assert_eq!(
            lock(&a.relay_paths)
                .get(&fx.peer.public_key())
                .unwrap()
                .state,
            HandshakeState::BindSent
        );

        let mut ping =
            disco::seal_ping(&fx.peer, fx.peer_node, &our_disco.public_key(), [7u8; 12]).unwrap();
        a.handle_relay_disco(&mut ping, fx.addr, fx.vni, false)
            .await;

        let (to, wire) = sends.try_recv().expect("the ping must still be ponged");
        assert_eq!(to, fx.addr);
        assert!(
            matches!(
                disco::open(&fx.peer, &mut expect_relay_frame(&wire, fx.vni, false)).unwrap(),
                Inbound::Pong { tx_id, .. } if tx_id == [7u8; 12]
            ),
            "the pong must echo the ping's transaction id"
        );
        assert!(
            sends.try_recv().is_err(),
            "an unanswered handshake must put no ping on the wire"
        );
    }

    /// A relay that answers from a fresh source port on every refresh pong must not leave an entry
    /// behind for each one.
    ///
    /// `handle_relay_pong` attributes both the address it sends through and the source it observed,
    /// and it runs on every refresh for as long as the path lives. Adding rather than replacing
    /// would let one peer's relay grow the attribution map for the lifetime of the path, with
    /// nothing to prune it.
    #[tokio::test]
    async fn a_varying_relay_source_port_does_not_grow_the_attribution_map() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(31);
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

        let peer = fx.peer.public_key();
        let mut previous: Option<SocketAddr> = None;
        for port in 50_000u16..50_016 {
            // A refresh ping through the confirmed address, answered from a fresh source port.
            let observed: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            assert!(
                a.send_relay_ping(peer, (fx.server.public_key(), fx.vni, 1), fx.addr)
                    .await
                    .unwrap(),
                "the refresh ping must go out"
            );
            let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
            let mut ping = expect_relay_frame(&wire, fx.vni, false);
            let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected a ping, got {other:?}"),
            };
            let mut pong =
                disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
            a.handle_relay_disco(&mut pong, observed, fx.vni, false)
                .await;

            let relay = lock(&a.relay_paths);
            assert_eq!(
                relay.peer_for_addr(observed, fx.vni, Instant::now()),
                Some(peer),
                "the source we just observed must attribute"
            );
            assert_eq!(
                relay.peer_for_addr(fx.addr, fx.vni, Instant::now()),
                Some(peer),
                "so must the address we send through"
            );
            if let Some(stale) = previous.replace(observed) {
                assert_eq!(
                    relay.peer_for_addr(stale, fx.vni, Instant::now()),
                    None,
                    "a source port the relay has stopped using must stop attributing"
                );
            }
        }
    }

    /// A `CallMeMaybeVia` from a disco key that is not a current netmap member is dropped, exactly
    /// like a `CallMeMaybe` from one: otherwise anyone who learns a victim's disco key could steer
    /// its host socket at a relay address of their choosing.
    #[tokio::test]
    async fn call_me_maybe_via_from_a_non_member_is_dropped() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(11);
        let member = DiscoPrivateKey::random().public_key();

        // A verifier that knows one member, and it is not the sender.
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(
                move |disco: &DiscoPublicKey, _: Option<&NodePublicKey>| *disco == member,
            ))
            // Relay-capable, so the refusal under test is the membership one and not the
            // capability gate (which has its own test).
            .with_peer_cap_version(all_relay_capable()),
        );
        a.allow_loopback_relay();
        let mut sends = a.tap_relay_sends();

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );
        assert!(sends.try_recv().is_err(), "no handshake for a non-member");
        assert_eq!(a.relay_path(&fx.peer.public_key()), None);
    }

    /// A `CallMeMaybeVia` is acted on only when the **sending node** is peer-relay capable — Go's
    /// `endpoint.relayCapable = capVerIsRelayCapable(n.Cap())`, i.e. `Cap >= 121`. A peer one
    /// version below the floor starts no bind handshake; the same peer at the floor does.
    ///
    /// The two runs differ in exactly one input, the capability version the lookup reports, so the
    /// floor itself is what the assertion is pinned to. A peer that does not implement peer relay
    /// cannot have allocated the endpoint it is naming, and handshaking against it would put
    /// host-sourced packets on the wire for an allocation this node was never part of.
    #[tokio::test]
    async fn call_me_maybe_via_requires_a_relay_capable_sender() {
        /// Feed one `CallMeMaybeVia` to a socket whose capability lookup reports `cap` for every
        /// node, and report whether a bind message reached the wire.
        async fn handshake_started(cap: CapabilityVersion) -> bool {
            let our_disco = DiscoPrivateKey::random();
            let fx = RelayFixture::new(17);
            let a = Arc::new(
                MagicSock::bind(
                    localhost(),
                    our_disco.clone(),
                    ts_keys::NodePrivateKey::random().public_key(),
                )
                .await
                .unwrap()
                // Allow-all binding: the only gate left to vary is the capability one.
                .with_binding_verifier(allow_all())
                .with_peer_cap_version(Arc::new(move |_: &NodePublicKey| Some(cap))),
            );
            a.allow_loopback_relay();
            let mut sends = a.tap_relay_sends();

            let mut frame = fx.call_me_maybe_via(our_disco.public_key());
            assert_eq!(
                a.handle_relayed_disco(&mut frame, derp_src()).await,
                RelayedDisco::Consumed,
                "a CallMeMaybeVia is consumed as disco either way"
            );
            let started = sends.try_recv().is_ok();
            assert_eq!(
                a.relay_path(&fx.peer.public_key()),
                None,
                "either way no relay path is confirmed by the CallMeMaybeVia alone"
            );
            started
        }

        assert!(
            !handshake_started(CapabilityVersion::ZERO).await,
            "a peer that reported no capability version (Go reads it as 0) is not relay capable"
        );
        assert!(
            !handshake_started(CapabilityVersion::V120).await,
            "a peer at capability version 120 is below Go's relay floor: no bind handshake"
        );
        assert!(
            handshake_started(CapabilityVersion::V121).await,
            "a peer at capability version 121 is relay capable: the bind handshake starts"
        );
    }

    /// With no capability lookup installed the `CallMeMaybeVia` arm fails closed: nothing can
    /// establish that the sender is relay capable, so no handshake starts. This is the posture a
    /// netmap-less or misconfigured construction degrades to — the peer stays on DERP, which costs
    /// a relay path and nothing else.
    #[tokio::test]
    async fn call_me_maybe_via_without_a_capability_lookup_fails_closed() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(19);
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all()),
        );
        a.allow_loopback_relay();
        let mut sends = a.tap_relay_sends();

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );
        assert!(
            sends.try_recv().is_err(),
            "no capability lookup means no relay-capable sender, so no handshake"
        );
        assert_eq!(a.relay_path(&fx.peer.public_key()), None);
    }

    /// Upstream's order inside the `CallMeMaybeVia` arm: the relay-capability refusal runs before
    /// the disco-key binding check, so a refused frame never reaches the verifier (or, through it,
    /// the active-disco-key observer). A relaying node key the lookup does not know has no
    /// capability version, so it is not relay capable either.
    #[tokio::test]
    async fn call_me_maybe_via_capability_refusal_precedes_the_binding_check() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(21);
        let peer_node = fx.peer_node;
        let verified = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier({
                let verified = verified.clone();
                Arc::new(move |_: &DiscoPublicKey, _: Option<&NodePublicKey>| {
                    verified.fetch_add(1, Ordering::Relaxed);
                    true
                })
            })
            .with_peer_cap_version(Arc::new(move |node: &NodePublicKey| {
                (*node == peer_node).then_some(CapabilityVersion::V120)
            })),
        );
        a.allow_loopback_relay();
        let mut sends = a.tap_relay_sends();

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src_of(fx.peer_node))
                .await,
            RelayedDisco::Consumed
        );
        assert!(
            sends.try_recv().is_err(),
            "capability version 120: no handshake"
        );

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );
        assert!(
            sends.try_recv().is_err(),
            "an unknown relaying node is not known to be relay capable"
        );

        assert_eq!(
            verified.load(Ordering::Relaxed),
            0,
            "a capability refusal must never reach the binding verifier"
        );
        assert_eq!(a.relay_path(&fx.peer.public_key()), None);
    }

    /// A `CallMeMaybeVia` sealed by the peer's disco key but relayed over DERP from a different,
    /// relay-capable node starts no handshake; the same frame from the peer's own node key does.
    /// Go: "from peer via DERP whose netmap discokey != disco source".
    /// A relay server node: its node key (the DERP destination) and its node disco key (what the
    /// allocation request is sealed to). The endpoint it allocates names a *different* disco key,
    /// the relay server's own, which [`RelayFixture::server`] holds.
    struct RelayNode {
        node_key: NodePublicKey,
        disco: DiscoPrivateKey,
    }

    impl RelayNode {
        fn new() -> Self {
            Self {
                node_key: ts_keys::NodePrivateKey::random().public_key(),
                disco: DiscoPrivateKey::random(),
            }
        }

        fn server(&self) -> RelayServer {
            RelayServer {
                node_key: self.node_key,
                disco_key: self.disco.public_key(),
            }
        }

        /// Open an allocation request this node received, returning its pair and generation.
        fn open_request(&self, mut frame: Vec<u8>) -> ([DiscoPublicKey; 2], u32) {
            match disco::open(&self.disco, &mut frame).unwrap() {
                Inbound::AllocateUdpRelayEndpointsRequest {
                    client_disco,
                    generation,
                    ..
                } => (client_disco, generation),
                other => panic!("expected an allocation request, got {other:?}"),
            }
        }
    }

    /// The whole allocation client against a stand-in relay server: the request goes over DERP to
    /// the relay node, sealed to its disco key with the sorted pair (Go
    /// `allocateServerEndpoint`); the response produces a `CallMeMaybeVia` to the peer carrying the
    /// allocated endpoint and our own bind message to the relay server (Go
    /// `handleNewServerEndpointRunLoop`, `relaymanager.go:835-872`).
    #[tokio::test]
    async fn an_allocated_endpoint_is_sent_to_the_peer_and_handshaken() {
        let us = DiscoPrivateKey::random();
        let fx = RelayFixture::new(41);
        let relay = RelayNode::new();
        let (a, mut sends) = relay_client(&us).await;
        a.set_relay_servers([relay.server()]);
        assert!(a.has_relay_servers());

        let now = Instant::now();
        let peers = [(fx.peer_node, fx.peer.public_key())];
        let mut out = a.relay_discovery(now, &peers);
        assert_eq!(out.len(), 1, "one request per relay server");
        let (to, frame) = out.pop().unwrap();
        assert_eq!(
            to, relay.node_key,
            "the request goes to the relay node over DERP"
        );
        let (pair, generation) = relay.open_request(frame);
        assert_eq!(
            pair,
            crate::relay_manager::sorted_pair(us.public_key(), fx.peer.public_key())
        );
        assert!(
            a.relay_discovery(now, &peers).is_empty(),
            "no second discovery within Go's 30s floor"
        );
        assert!(sends.try_recv().is_err(), "nothing on the relay leg yet");

        let mut response = disco::seal_allocate_response(
            &relay.disco,
            &us.public_key(),
            generation,
            &fx.endpoint(us.public_key()),
        )
        .unwrap();
        assert_eq!(
            a.handle_relayed_disco(&mut response, derp_src_of(relay.node_key))
                .await,
            RelayedDisco::Consumed
        );

        let mut outbox = a.take_relay_outbox();
        assert_eq!(outbox.len(), 1);
        let (to, mut via) = outbox.pop().unwrap();
        assert_eq!(to, fx.peer_node, "the call-me-maybe-via goes to the peer");
        match disco::open(&fx.peer, &mut via).unwrap() {
            Inbound::CallMeMaybeVia { sender, endpoint } => {
                assert_eq!(sender, us.public_key());
                assert_eq!(endpoint, fx.endpoint(us.public_key()));
            }
            other => panic!("expected a call-me-maybe-via, got {other:?}"),
        }

        let (dst, wire) = sends.try_recv().expect("our bind message must be sent");
        assert_eq!(dst, fx.addr);
        let mut bind = expect_relay_frame(&wire, fx.vni, true);
        assert!(matches!(
            disco::open(&fx.server, &mut bind).unwrap(),
            Inbound::BindUdpRelayEndpoint { .. }
        ));
    }

    /// The response must come over the relay node's own DERP connection, sealed by its netmap disco
    /// key, and answer the request in flight (Go `magicsock.go:2555-2585` and
    /// `relaymanager.go:1084-1087`). Anything else is ignored without a trace on the wire.
    #[tokio::test]
    async fn an_allocation_response_that_answers_no_request_is_ignored() {
        let us = DiscoPrivateKey::random();
        let fx = RelayFixture::new(42);
        let relay = RelayNode::new();
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                us.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(verifier_for(relay.disco.public_key(), relay.node_key))
            .with_peer_cap_version(all_relay_capable()),
        );
        a.allow_loopback_relay();
        let mut sends = a.tap_relay_sends();
        a.set_relay_servers([relay.server()]);
        let (_, frame) = a
            .relay_discovery(Instant::now(), &[(fx.peer_node, fx.peer.public_key())])
            .pop()
            .unwrap();
        let (_, generation) = relay.open_request(frame);
        let respond = |generation| {
            disco::seal_allocate_response(
                &relay.disco,
                &us.public_key(),
                generation,
                &fx.endpoint(us.public_key()),
            )
            .unwrap()
        };

        // Relayed by another node.
        let other = ts_keys::NodePrivateKey::random().public_key();
        a.handle_relayed_disco(&mut respond(generation), derp_src_of(other))
            .await;
        // A stale generation.
        a.handle_relayed_disco(&mut respond(generation + 1), derp_src_of(relay.node_key))
            .await;
        assert!(a.take_relay_outbox().is_empty());
        assert!(sends.try_recv().is_err());

        // The real answer still works afterwards: the request stayed in flight.
        a.handle_relayed_disco(&mut respond(generation), derp_src_of(relay.node_key))
            .await;
        assert_eq!(lock(&a.relay_outbox).len(), 1);
        assert!(sends.try_recv().is_ok());

        // Turning the relay client off drops an offer that is still waiting to be sent.
        a.set_relay_client_enabled(false);
        assert!(a.take_relay_outbox().is_empty());
    }

    /// An unanswered request is sent once more after three seconds, even for a peer that is no
    /// longer passed in, and nothing at all goes out in TCP-443-only mode.
    #[tokio::test]
    async fn an_unanswered_request_is_retried_once_and_tcp_443_only_sends_none() {
        let us = DiscoPrivateKey::random();
        let fx = RelayFixture::new(43);
        let relay = RelayNode::new();
        let (a, _sends) = relay_client(&us).await;
        a.set_relay_servers([relay.server()]);
        let t0 = Instant::now();
        let first = a.relay_discovery(t0, &[(fx.peer_node, fx.peer.public_key())]);
        let (_, first_gen) = relay.open_request(first[0].1.clone());

        let retry = a.relay_discovery(t0 + Duration::from_secs(3), &[]);
        assert_eq!(retry.len(), 1);
        assert_eq!(relay.open_request(retry[0].1.clone()).1, first_gen);
        assert!(
            a.relay_discovery(t0 + Duration::from_secs(4), &[])
                .is_empty()
        );

        let b = relay_client(&DiscoPrivateKey::random()).await.0;
        b.set_relay_servers([relay.server()]);
        b.set_only_tcp_443(true);
        assert!(
            b.relay_discovery(t0, &[(fx.peer_node, fx.peer.public_key())])
                .is_empty()
        );
    }

    #[tokio::test]
    async fn call_me_maybe_via_is_bound_to_the_derp_sender() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(23);
        let other_node = ts_keys::NodePrivateKey::random().public_key();
        let a = Arc::new(
            MagicSock::bind(
                localhost(),
                our_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(verifier_for(fx.peer.public_key(), fx.peer_node))
            .with_peer_cap_version(all_relay_capable()),
        );
        a.allow_loopback_relay();
        let mut sends = a.tap_relay_sends();

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src_of(other_node))
                .await,
            RelayedDisco::Consumed
        );
        assert!(
            sends.try_recv().is_err(),
            "a frame the peer sealed must not be acted on when another node relays it"
        );
        assert_eq!(a.relay_path(&fx.peer.public_key()), None);

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            a.handle_relayed_disco(&mut frame, derp_src_of(fx.peer_node))
                .await,
            RelayedDisco::Consumed
        );
        assert!(
            sends.try_recv().is_ok(),
            "the same frame from the peer's own node key starts the handshake"
        );
    }

    /// The Geneve control bit is load-bearing, not decorative: a challenge that arrives without it
    /// is not the framing a relay server produces, and is dropped rather than acted on.
    #[tokio::test]
    async fn a_challenge_without_the_control_bit_is_dropped() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(13);
        let (a, mut sends) = relay_client(&our_disco).await;

        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 1);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, false)
            .await;
        assert!(
            sends.try_recv().is_err(),
            "a challenge without the Geneve control bit must not be answered"
        );
    }

    /// The VNI sealed inside a challenge must match the one in the cleartext Geneve header — they
    /// can only differ if that header was tampered with or mangled in transit — and its remote key
    /// must name the peer whose handshake it is. Both are upstream's `validateVNIAndRemoteKey`.
    #[tokio::test]
    async fn a_challenge_that_fails_validation_is_dropped() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(17);
        let (a, mut sends) = relay_client(&our_disco).await;

        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;

        // Sealed VNI says one thing, the cleartext Geneve header says another.
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni + 1, generation, 2);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        assert!(
            sends.try_recv().is_err(),
            "a mangled VNI must not be answered"
        );

        // ...and a challenge naming a remote key that is not the peer whose handshake this is.
        let mut challenge = disco::seal_relay_bind_challenge(
            &fx.server,
            &our_disco.public_key(),
            RelayHandshakeCommon {
                vni: fx.vni,
                generation,
                remote_key: DiscoPrivateKey::random().public_key(),
                challenge: [3u8; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN],
            },
        )
        .unwrap();
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        assert!(
            sends.try_recv().is_err(),
            "a challenge naming another peer must not be answered"
        );
    }

    /// A challenge of another generation or VNI that arrives first must not claim the handshake: the current
    /// one is still answered (Go `TestRelayManagerStaleHandshakeChallenge`).
    #[tokio::test]
    async fn a_rejected_challenge_does_not_claim_the_handshake() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(29);
        let (a, mut sends) = relay_client(&our_disco).await;

        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
        for (vni, challenge_gen, why) in [
            (fx.vni, generation + 1, "another generation"),
            (fx.vni + 1, generation, "a mismatched VNI"),
        ] {
            let mut challenge = fx.challenge(our_disco.public_key(), vni, challenge_gen, 6);
            a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
                .await;
            assert!(sends.try_recv().is_err(), "{why} must not be answered");
        }

        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 7);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        let (_, wire) = sends
            .try_recv()
            .expect("the current challenge must be answered");
        let mut answer = expect_relay_frame(&wire, fx.vni, true);
        match disco::open(&fx.server, &mut answer).unwrap() {
            Inbound::BindUdpRelayEndpointAnswer { common, .. } => {
                assert_eq!(common.generation, generation);
                assert_eq!(
                    common.challenge,
                    [7; ts_disco_protocol::BIND_UDP_RELAY_CHALLENGE_LEN]
                );
            }
            other => panic!("expected an answer, got {other:?}"),
        }
    }

    /// A repeated challenge after we have already answered is ignored, so a relay server that
    /// retransmits cannot make us re-ping (upstream: `if handshakeState >= AnswerSent { continue }`).
    #[tokio::test]
    async fn a_repeated_challenge_does_not_re_answer() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(23);
        let (a, mut sends) = relay_client(&our_disco).await;

        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 4);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        drop(sends.try_recv().expect("an answer"));
        drop(sends.try_recv().expect("a relayed ping"));

        let mut again = fx.challenge(our_disco.public_key(), fx.vni, generation, 4);
        a.handle_relay_disco(&mut again, fx.addr, fx.vni, true)
            .await;
        assert!(
            sends.try_recv().is_err(),
            "a retransmitted challenge must not restart the handshake"
        );
    }

    /// A peer-relay disco message that arrives *naked* (no Geneve framing) is dropped: upstream
    /// never sends one that way, so acting on it would let a peer drive our handshake state
    /// without a relay endpoint ever having existed.
    #[tokio::test]
    async fn an_unencapsulated_relay_message_is_dropped() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(19);
        let (a, mut sends) = relay_client(&our_disco).await;

        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;

        // The same challenge, delivered as a naked disco datagram on the UDP socket.
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 5);
        let msg = disco::open(&our_disco, &mut challenge).unwrap();
        a.handle_disco(msg, fx.addr).await.unwrap();
        assert!(
            sends.try_recv().is_err(),
            "an un-encapsulated relay message must not advance the handshake"
        );
    }

    /// A relayed pong from a *rival* address of the same endpoint that loses the race must leave
    /// the confirmed path's attribution exactly as it was.
    ///
    /// An endpoint advertises several addresses and every one of them can end up with a ping
    /// outstanding, so a pong for an address that is not the confirmed one is ordinary. Such a
    /// pong still reports a latency, and the source it arrived from belongs to the *rival* leg —
    /// which carries no data. Attributing it as if it were the confirmed path's source evicted the
    /// incumbent's own observed source, and relayed WireGuard on the path actually in use then
    /// went unattributed until the next refresh pong put the mapping back.
    #[tokio::test]
    async fn a_losing_rival_pong_leaves_the_confirmed_attribution_alone() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(47);
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

        // Give the confirmed path a source port distinct from the address we send through — a
        // relay may answer from a port other than the one it listens on, which is the whole reason
        // the observed source is attributed separately.
        let incumbent_src: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        assert!(
            a.send_relay_ping(peer, (fx.server.public_key(), fx.vni, 1), fx.addr)
                .await
                .unwrap(),
            "the refresh ping must go out"
        );
        let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        let tx_id = match disco::open(&fx.peer, &mut ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected a ping, got {other:?}"),
        };
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, incumbent_src, fx.vni, false)
            .await;
        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(incumbent_src, fx.vni, Instant::now()),
            Some(peer),
            "the confirmed path's observed source attributes"
        );

        // A second address of the same endpoint answers, half a second slower, from its own
        // source port. Backdating the ping is what makes it deterministically the loser.
        let rival: SocketAddr = "127.0.0.1:41642".parse().unwrap();
        let rival_src: SocketAddr = "127.0.0.1:50002".parse().unwrap();
        let rival_tx = [77u8; 12];
        assert!(
            lock(&a.relay_paths).get_mut(&peer).unwrap().note_ping_sent(
                rival_tx,
                rival,
                Instant::now() - Duration::from_millis(500)
            ),
            "the rival ping must be recorded as in flight"
        );
        let mut pong =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), rival_tx, rival).unwrap();
        a.handle_relay_disco(&mut pong, rival_src, fx.vni, false)
            .await;

        assert_eq!(
            a.relay_path(&peer),
            Some((fx.addr, fx.vni)),
            "a slower rival must not take over the path"
        );
        let relay = lock(&a.relay_paths);
        assert_eq!(
            relay.peer_for_addr(incumbent_src, fx.vni, Instant::now()),
            Some(peer),
            "the confirmed path's observed source must survive a rival's pong: it is where the \
             relayed WireGuard actually arrives"
        );
        assert_eq!(
            relay.peer_for_addr(fx.addr, fx.vni, Instant::now()),
            Some(peer),
            "so must the address we send through"
        );
        assert_eq!(
            relay.peer_for_addr(rival_src, fx.vni, Instant::now()),
            None,
            "the source of a pong for an address we do not send through carries no data"
        );
    }

    /// A slower, solicited reply replaces an expired path and moves inbound attribution.
    #[tokio::test]
    async fn a_slower_relay_pong_is_counted_and_replaces_an_expired_path() {
        // The counter is process-global, so serialize with the other counter tests and read it
        // tightly around the single operation under test. A concurrent bump could only ADD to the
        // delta, and the regression this pins is a delta of zero.
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(53);
        let peer = fx.peer.public_key();
        let (a, _sends) = relay_client(&our_disco).await;
        a.confirm_relay_path_for_test(peer, fx.addr, fx.vni);
        lapse_relay(&a, &fx, 82);

        let rival: SocketAddr = "127.0.0.1:41643".parse().unwrap();
        let rival_src: SocketAddr = "127.0.0.1:50004".parse().unwrap();
        let rival_tx = [83u8; 12];
        // The incumbent had zero latency. The rival's 500ms probe is still live.
        assert!(lock(&a.relay_paths).get_mut(&peer).unwrap().note_ping_sent(
            rival_tx,
            rival,
            Instant::now() - Duration::from_millis(500)
        ));
        assert_eq!(
            a.relay_path(&peer),
            None,
            "the incumbent's trust must have lapsed for this to be the case under test"
        );

        let mut pong =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), rival_tx, rival).unwrap();
        let before = CounterSnapshot::take();
        a.handle_relay_disco(&mut pong, rival_src, fx.vni, false)
            .await;
        let after = CounterSnapshot::take();

        assert!(
            after.pong_recv - before.pong_recv >= 1,
            "every inbound relayed pong is counted as received"
        );
        assert!(
            after.pong_recv_solicited - before.pong_recv_solicited >= 1,
            "a relayed pong that matched an outstanding ping is solicited"
        );
        assert_eq!(a.relay_path(&peer), Some((rival, fx.vni)));
        let relay = lock(&a.relay_paths);
        assert_eq!(
            relay.peer_for_addr(rival, fx.vni, Instant::now()),
            Some(peer)
        );
        assert_eq!(
            relay.peer_for_addr(rival_src, fx.vni, Instant::now()),
            Some(peer)
        );
        assert_eq!(relay.peer_for_addr(fx.addr, fx.vni, Instant::now()), None);
    }

    /// Re-date the relay path's confirmation to `at`, so its trust runs `TRUST_DURATION` from there
    /// (std `Instant`; tokio's paused clock does not age it).
    fn set_relay_confirmed_at(a: &MagicSock, fx: &RelayFixture, tx: u8, at: Instant) {
        let mut relay = lock(&a.relay_paths);
        let path = relay.get_mut(&fx.peer.public_key()).expect("a relay path");
        assert!(path.note_ping_sent([tx; 12], fx.addr, at));
        assert!(path.note_pong([tx; 12], at).is_some());
    }

    fn lapse_relay(a: &MagicSock, fx: &RelayFixture, tx: u8) {
        let stale = Instant::now() - crate::TRUST_DURATION - Duration::from_millis(500);
        set_relay_confirmed_at(a, fx, tx, stale);
    }

    fn lapse_direct(a: &MagicSock, peer: &DiscoPublicKey, addr: SocketAddr, tx: u8) {
        let stale = Instant::now() - crate::TRUST_DURATION - Duration::from_millis(500);
        let mut paths = lock(&a.paths);
        let path = paths.get_mut(peer).expect("a direct path");
        path.note_ping_sent([tx; 12], addr, stale);
        assert!(path.note_pong([tx; 12], addr, stale).is_some());
    }

    /// `has_send_path` is exactly what `send_wireguard` acts on: a trusted direct address, else a
    /// trusted confirmed relay path.
    #[tokio::test]
    async fn has_send_path_is_the_predicate_send_wireguard_acts_on() {
        // These bump process-global disco counters other tests read tightly.
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(61);
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        let direct: SocketAddr = "127.0.0.1:51821".parse().unwrap();

        assert!(!a.has_send_path(&peer), "no path at all");

        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert_eq!(a.best_addr(&peer), None);
        assert!(a.has_send_path(&peer), "a confirmed relay path alone");
        a.send_wireguard(&peer, b"relay").await.unwrap();

        lapse_relay(&a, &fx, 90);
        assert!(!a.has_send_path(&peer), "a lapsed relay path is not a path");
        assert!(matches!(
            a.send_wireguard(&peer, b"none").await.unwrap_err(),
            Error::NoPath
        ));

        confirm_direct_path(&a, &our_disco, &fx.peer, direct).await;
        assert!(a.has_send_path(&peer), "a trusted direct address alone");

        set_relay_confirmed_at(&a, &fx, 91, Instant::now());
        lapse_direct(&a, &peer, direct, 92);
        assert_eq!(a.best_addr(&peer), None, "the direct trust lapsed");
        assert!(a.has_send_path(&peer), "direct lapsed, relay trusted");
        a.send_wireguard(&peer, b"relay-again").await.unwrap();

        lapse_relay(&a, &fx, 93);
        assert!(!a.has_send_path(&peer), "both lapsed");
    }

    // Go wgengine/magicsock/endpoint.go:1153-1158,1887-1898 and endpoint_default.go:20-22.
    #[tokio::test]
    async fn path_recovery_host_unreachable_reprobes_only_the_failed_direct_path() {
        let (sock, _sends) = relay_client(&DiscoPrivateKey::random()).await;
        let peer = DiscoPrivateKey::random().public_key();
        let addr = "127.0.0.1:51822".parse().unwrap();
        let other = "127.0.0.1:51823".parse().unwrap();
        sock.confirm_direct_path_for_test(peer, addr);
        let now = Instant::now();
        lock(&sock.paths)
            .get_mut(&peer)
            .unwrap()
            .note_ping_sent([1; 12], other, now);
        lock(&sock.unreachable).insert(addr);

        assert!(matches!(
            sock.send_wireguard(&peer, b"data").await,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::HostUnreachable
        ));
        assert_eq!(sock.best_addr(&peer), None);
        assert_eq!(
            lock(&sock.paths)
                .get_mut(&peer)
                .unwrap()
                .candidates_to_ping(now),
            [addr]
        );
    }

    // Go wgengine/magicsock/endpoint_default.go:20-22 checks EHOSTUNREACH only.
    #[test]
    fn only_host_unreachable_marks_an_endpoint_bad() {
        assert!(is_bad_endpoint_error(&host_unreachable()));
        for kind in [
            std::io::ErrorKind::NetworkUnreachable,
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::BrokenPipe,
        ] {
            assert!(!is_bad_endpoint_error(&Error::Io(kind.into())), "{kind:?}");
        }
        assert!(!is_bad_endpoint_error(&Error::NoPath));
    }

    // Go endpoint.go:1887-1898 clears bestAddr even for a relay (VNI set).
    #[tokio::test]
    async fn path_recovery_host_unreachable_drops_relay_trust() {
        let (sock, _sends) = relay_client(&DiscoPrivateKey::random()).await;
        let peer = DiscoPrivateKey::random().public_key();
        let addr = "127.0.0.1:41641".parse().unwrap();
        sock.confirm_relay_path_for_test(peer, addr, 7);
        lock(&sock.unreachable).insert(addr);

        assert!(matches!(
            sock.send_wireguard(&peer, b"data").await,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::HostUnreachable
        ));
        assert!(!sock.has_send_path(&peer));
    }

    /// A send waits for the socket of a rebind and then fails. The relay answered in between, so the
    /// error does not end its trust. The next failed send does.
    #[tokio::test]
    async fn a_relay_that_answers_during_a_failing_send_keeps_its_trust() {
        let (sock, _sends) = relay_client(&DiscoPrivateKey::random()).await;
        let peer = DiscoPrivateKey::random().public_key();
        let addr = "127.0.0.1:41641".parse().unwrap();
        sock.confirm_relay_path_for_test(peer, addr, 7);
        lock(&sock.unreachable).insert(addr);

        let bound = sock.sock.send_replace(None);
        // The send is polled first, so it has started when the relay answers.
        let (failed, ()) = tokio::join!(sock.send_wireguard(&peer, b"data"), async {
            sock.confirm_relay_path_for_test(peer, addr, 7);
            sock.sock.send_replace(bound);
        });
        assert!(failed.is_err_and(|e| is_bad_endpoint_error(&e)));
        assert_eq!(sock.relay_path(&peer), Some((addr, 7)));

        assert!(sock.send_wireguard(&peer, b"data").await.is_err());
        assert_eq!(sock.relay_path(&peer), None);
    }

    /// The test-util seeds leave the state the real reads act on: a seeded relay path is what
    /// `relay_path` and `has_send_path` see (and attributes inbound datagrams), and a seeded direct
    /// path is what `best_addr` sees and wins over the relay path.
    #[tokio::test]
    async fn test_util_seeds_are_what_the_real_reads_see() {
        let our_disco = DiscoPrivateKey::random();
        let (a, _sends) = relay_client(&our_disco).await;
        let peer = DiscoPrivateKey::random().public_key();
        let relay: SocketAddr = "127.0.0.1:41641".parse().unwrap();
        let direct: SocketAddr = "127.0.0.1:51822".parse().unwrap();

        a.confirm_relay_path_for_test(peer, relay, 7);
        assert_eq!(a.relay_path(&peer), Some((relay, 7)));
        assert_eq!(a.best_addr(&peer), None);
        assert!(a.has_send_path(&peer));
        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(relay, 7, Instant::now()),
            Some(peer)
        );

        a.confirm_relay_path_for_test(peer, relay, 8);
        assert_eq!(a.relay_path(&peer), Some((relay, 8)), "a reseed replaces");
        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(relay, 7, Instant::now()),
            None
        );

        a.confirm_direct_path_for_test(peer, direct);
        assert_eq!(a.best_addr(&peer), Some(direct));

        a.forget_relay_path(&peer);
        assert_eq!(a.relay_path(&peer), None);
        assert!(a.has_send_path(&peer), "the direct path alone");
    }

    /// `retain_peers` retires a departed peer's relay path and attribution, and keeps a live one's.
    #[tokio::test]
    async fn retain_peers_retires_relay_state_of_departed_peers_only() {
        // These bump process-global disco counters other tests read tightly.
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(62);
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert!(a.has_send_path(&peer));

        a.retain_peers(&std::collections::HashSet::from([peer]));
        assert!(a.has_send_path(&peer), "a live key keeps its relay entry");
        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(fx.addr, fx.vni, Instant::now()),
            Some(peer)
        );

        a.retain_peers(&std::collections::HashSet::new());
        assert_eq!(a.relay_path(&peer), None);
        assert!(!a.has_send_path(&peer));
        assert!(lock(&a.relay_paths).get(&peer).is_none());
        assert_eq!(
            lock(&a.relay_paths).peer_for_addr(fx.addr, fx.vni, Instant::now()),
            None,
            "the (addr, VNI) attribution is retired with the path"
        );
    }

    /// A peer removed and readmitted under the same disco key gets no relay path from a relayed
    /// pong that was outstanding when it left: it is eligible only after a new confirmation.
    #[tokio::test]
    async fn a_readmitted_peer_needs_a_new_relay_confirmation() {
        // These bump process-global disco counters other tests read tightly.
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(63);
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;

        // Handshake up to the relayed ping, whose pong is still outstanding.
        let generation = begin_handshake(&a, &fx, &our_disco, &mut sends).await;
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 0);
        a.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        drop(sends.try_recv().expect("an answer must be sent"));
        let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
        let mut ping = expect_relay_frame(&wire, fx.vni, false);
        let Inbound::Ping { tx_id, .. } = disco::open(&fx.peer, &mut ping).unwrap() else {
            panic!("expected a ping");
        };

        // The peer leaves and is readmitted under the same disco key; only then does the old
        // pong arrive.
        a.retain_peers(&std::collections::HashSet::new());
        a.retain_peers(&std::collections::HashSet::from([peer]));
        let mut pong = disco::seal_pong(&fx.peer, &our_disco.public_key(), tx_id, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
            .await;
        assert!(!a.has_send_path(&peer), "the old pong confirms nothing");
        assert_eq!(a.relay_path(&peer), None);

        // A new confirmation under the new installation makes it eligible.
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert!(a.has_send_path(&peer));
    }

    /// A rebind drops the relay leg's trust as it drops the direct path's, since the relay server
    /// bound the old socket's source. Go clears `bestAddr`, relay or not, on a rebind
    /// (`resetEndpointStates`, `endpoint.go:1903-1907`), but keeps `sentPing`, so a pong to a
    /// relayed ping sent before the rebind still arrives over the relay and makes the path
    /// trusted again (`handlePongConnLocked`, `endpoint.go:1962-1968,2020-2047`). A fresh ping
    /// and its pong do the same.
    #[tokio::test]
    async fn a_rebind_drops_relay_trust_until_a_new_pong() {
        // These bump process-global disco counters other tests read tightly.
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(64);
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

        // Make the path due for a refresh while still trusted, and send that refresh ping.
        let due = Instant::now() - crate::TRUST_DURATION + Duration::from_secs(1);
        set_relay_confirmed_at(&a, &fx, 95, due);
        assert!(a.has_send_path(&peer), "trusted before the rebind");
        let relayed_ping = |sends: &mut RelaySendTapRx| {
            let (to, wire) = sends.try_recv().expect("a relayed ping must be sent");
            assert_eq!(to, fx.addr);
            let mut ping = expect_relay_frame(&wire, fx.vni, false);
            match disco::open(&fx.peer, &mut ping).unwrap() {
                Inbound::Ping { tx_id, .. } => tx_id,
                other => panic!("expected a ping, got {other:?}"),
            }
        };
        assert_eq!(a.send_pings().await.unwrap(), 1);
        let old_tx = relayed_ping(&mut sends);

        a.rebind().await.expect("rebind must succeed");
        assert_eq!(a.relay_path(&peer), None, "the rebind drops relay trust");
        assert!(!a.has_send_path(&peer));

        let mut pong =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), old_tx, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
            .await;
        assert_eq!(
            a.relay_path(&peer),
            Some((fx.addr, fx.vni)),
            "a pong to a ping sent before the rebind confirms the path again"
        );

        a.rebind().await.expect("rebind must succeed");
        assert_eq!(a.relay_path(&peer), None);
        assert_eq!(a.send_pings().await.unwrap(), 1);
        let new_tx = relayed_ping(&mut sends);
        let mut pong =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), new_tx, fx.addr).unwrap();
        a.handle_relay_disco(&mut pong, fx.addr, fx.vni, false)
            .await;
        assert_eq!(a.relay_path(&peer), Some((fx.addr, fx.vni)));
        assert!(a.has_send_path(&peer));
    }

    // Go keeps sentPing across a rebind (endpoint.go:1903-1912). Only a reply
    // received on the replacement socket proves that the new binding works.
    #[tokio::test]
    async fn a_queued_relay_pong_cannot_restore_trust_after_rebind() {
        let us = DiscoPrivateKey::random();
        let (sock, _sends) = relay_client(&us).await;
        let relay = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
        let addr = relay.local_addr().unwrap();
        let peer = DiscoPrivateKey::random();
        let key = peer.public_key();
        sock.confirm_relay_path_for_test(key, addr, 7);
        let tx = [42; 12];
        assert!(
            lock(&sock.relay_paths)
                .get_mut(&key)
                .unwrap()
                .note_ping_sent(tx, addr, Instant::now(),)
        );
        let pong = disco::seal_pong(&peer, &us.public_key(), tx, addr).unwrap();
        let wire = disco::geneve_encap_disco(7, false, &pong);
        relay
            .send_to(&wire, sock.local_addr().unwrap())
            .await
            .unwrap();
        {
            let mut state = sock.connected_rx.lock().await;
            sock.fill_receive(&mut state).await.unwrap();
            assert_eq!(state.pending.len(), 1);
        }
        sock.rebind().await.unwrap();
        assert!(sock.recv_data_batch().await.unwrap().is_empty());
        assert_eq!(sock.relay_path(&key), None, "queued on the old socket");

        // The stale reply did not use up the transaction.
        relay
            .send_to(&wire, ("127.0.0.1", sock.local_addr().unwrap().port()))
            .await
            .unwrap();
        assert!(sock.recv_data_batch().await.unwrap().is_empty());
        assert_eq!(sock.relay_path(&key), Some((addr, 7)));
    }

    // The connected pump can still have data queued after the socket is closed.
    // A marker behind the pong makes recv_data process it before returning.
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn recv_data_checks_the_connected_pumps_generation() {
        for batched in [false, true] {
            let sock = connected_sock().await;
            sock.connected_rx.lock().await.receiver =
                batched.then(|| crate::receive_batch::Receiver::new(RECV_BUF));
            let relay = UdpSocket::bind(localhost()).await.unwrap();
            let addr = relay.local_addr().unwrap();
            let peer = DiscoPrivateKey::random();
            let key = peer.public_key();
            // Open the pump on a non-initial generation.
            sock.rebind().await.unwrap();
            let shared = sock.sock().await;
            sock.note_shared_sent(
                addr,
                crate::connected::CONNECT_AFTER_BYTES as usize,
                &shared,
            );
            assert_eq!(lock(&sock.connected).ready_count(), 1);
            lock(&sock.addr_to_disco).insert(addr, key);
            sock.confirm_relay_path_for_test(key, addr, 7);
            let dest = shared_v4(&sock);

            for stale in [false, true] {
                let tx = [u8::from(stale); 12];
                sock.lapse_relay_trust_for_test(&key);
                assert!(
                    lock(&sock.relay_paths)
                        .get_mut(&key)
                        .unwrap()
                        .note_ping_sent(tx, addr, Instant::now())
                );
                let pong = disco::seal_pong(&peer, &sock.our_disco.public_key(), tx, addr).unwrap();
                let wire = disco::geneve_encap_disco(7, false, &pong);
                for (i, packet) in [wire.as_slice(), b"marker"].into_iter().enumerate() {
                    relay.send_to(packet, dest).await.unwrap();
                    tokio::time::timeout(Duration::from_secs(2), async {
                        while sock.connected_rx.lock().await.connected.len() <= i {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .expect("pump queued the datagram");
                }
                if stale {
                    sock.rebind().await.unwrap();
                }
                let data = tokio::time::timeout(Duration::from_secs(2), sock.recv_data())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(data.data.as_ref(), b"marker");
                assert_eq!(sock.relay_path(&key), (!stale).then_some((addr, 7)));
            }
        }
    }

    /// A relay path that is not refreshed lapses back to DERP, and `send_pings` is what refreshes
    /// it: the direct prober's cadence carries the relay leg too.
    #[tokio::test]
    async fn relay_paths_are_refreshed_by_the_periodic_prober() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(43);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;

        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        assert_eq!(a.relay_path(&peer_pub), Some((fx.addr, fx.vni)));

        // Freshly confirmed: nothing is due yet, so the prober sends nothing for it.
        assert_eq!(a.send_pings().await.unwrap(), 0);
        assert!(sends.try_recv().is_err());

        // Wind the confirmation back to just inside the refresh lead and it becomes due.
        {
            let mut relay = lock(&a.relay_paths);
            let path = relay.get_mut(&peer_pub).unwrap();
            assert!(!path.wants_ping(Instant::now(), RELAY_REFRESH_LEAD));
            assert!(
                path.wants_ping(Instant::now() + crate::TRUST_DURATION, RELAY_REFRESH_LEAD),
                "a relay path must become due before its trust lapses, not after"
            );
        }
    }

    /// Two magicsocks on loopback: A pings B's endpoint, B pongs, A confirms a direct path,
    /// then A sends WireGuard data that B receives. This is the npts.4 MVP end-to-end with
    /// no control server or DERP.
    #[tokio::test]
    async fn direct_path_confirms_and_carries_data() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_node = ts_keys::NodePrivateKey::random().public_key();

        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap(),
        );
        // B receives A's pings, so it needs a verifier or it now fails closed. The binding check
        // itself is covered by the dedicated binding_verifier_* tests; here we only want the path
        // to confirm, so an allow-all verifier is correct.
        let b = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );

        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();

        // The production candidate filter (correctly) rejects loopback, so seed both directions
        // through the test-only unfiltered seam to exercise the real ping/pong/data path here.
        b.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);

        // Run B's receive loop in the background; it answers pings and yields data.
        let b_for_pump = b.clone();
        let (data_tx, mut data_rx) = mpsc::unbounded_channel();
        let pump = tokio::spawn(async move {
            while let Ok(Some(d)) = b_for_pump.recv_data().await {
                drop(data_tx.send(d));
            }
        });

        // Run A's receive loop too: it never yields here (only pongs arrive), but it must
        // run so the pong is processed and the path confirmed as a side effect of looping.
        let a_for_pump = a.clone();
        let a_pump =
            tokio::spawn(async move { while let Ok(Some(_)) = a_for_pump.recv_data().await {} });

        // A learns B's endpoint and pings it.
        a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
        a.note_peer_activity(&b_disco.public_key(), Instant::now());
        let sent = a.send_pings().await.unwrap();
        assert_eq!(sent, 1, "should ping B's one endpoint");

        // Wait for A to confirm a direct path to B (driven by the background pong handling).
        let confirm = async {
            loop {
                if a.best_addr(&b_disco.public_key()).is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), confirm)
            .await
            .expect("timed out waiting for path confirmation");

        let best = a.best_addr(&b_disco.public_key());
        assert_eq!(
            best,
            Some(b_addr),
            "A should have confirmed a direct path to B"
        );

        // Now A sends WireGuard data to B over the direct path.
        a.send_wireguard(&b_disco.public_key(), b"hello-wireguard")
            .await
            .unwrap();

        let got = tokio::time::timeout(std::time::Duration::from_secs(2), data_rx.recv())
            .await
            .expect("timed out waiting for data")
            .expect("data channel closed");

        assert_eq!(got.data.as_ref(), b"hello-wireguard");
        assert_eq!(got.from_disco, a_disco.public_key());

        pump.abort();
        a_pump.abort();
    }

    /// Exercise a changed peer mapping with the Apple connected and batched send paths on/off.
    /// Loopback candidacy uses the existing test seam; production source filtering is tested
    /// separately. The old socket stays open and connected, but never answers again.
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn network_move_with_stale_connected_socket_recovers_on_and_off() {
        async fn receive(sock: &UdpSocket) -> (Vec<u8>, SocketAddr) {
            let mut buf = vec![0; 2048];
            let (n, from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("datagram must arrive at the current mapping")
                .unwrap();
            buf.truncate(n);
            (buf, from)
        }
        for enabled in [false, true] {
            let settings = crate::connected::Settings {
                connected_sockets: enabled,
                dont_fragment: enabled,
                batched_io: enabled,
            };
            let node_disco = DiscoPrivateKey::random();
            let peer_disco = DiscoPrivateKey::random();
            let peer = peer_disco.public_key();
            let peer_node = ts_keys::NodePrivateKey::random().public_key();
            let node = MagicSock::bind_with(
                localhost(),
                node_disco.clone(),
                ts_keys::NodePrivateKey::random().public_key(),
                settings,
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all());
            let local = node.local_addr().unwrap();
            let old = UdpSocket::bind(localhost()).await.unwrap();
            let moved = UdpSocket::bind(localhost()).await.unwrap();
            let advertised = UdpSocket::bind(localhost()).await.unwrap();
            let old_addr = old.local_addr().unwrap();
            let source = moved.local_addr().unwrap();
            node.set_netmap_endpoints(peer, [old_addr, advertised.local_addr().unwrap()]);
            {
                let mut paths = lock(&node.paths);
                let pp = paths.get_mut(&peer).unwrap();
                let past = Instant::now() - Duration::from_secs(10);
                pp.note_ping_sent([1; 12], old_addr, past);
                pp.note_pong([1; 12], old_addr, past + Duration::from_nanos(1));
            }
            // Open the old connected socket without a megabyte of irrelevant test traffic.
            let shared = node.sock().await;
            let connected = {
                let mut c = lock(&node.connected);
                c.note_sent(
                    old_addr,
                    crate::connected::CONNECT_AFTER_BYTES as usize,
                    &shared,
                );
                c.socket_for(old_addr)
            };
            assert_eq!(connected.is_some(), enabled);
            assert!(node.best_addr(&peer).is_none());

            let ping = disco::seal_ping(&peer_disco, peer_node, &node_disco.public_key(), [2; 12])
                .unwrap();
            moved.send_to(&ping, local).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), node.recv_data_batch())
                .await
                .unwrap()
                .unwrap();
            let (mut pong, from) = receive(&moved).await;
            assert_eq!(
                from, local,
                "reply must use the node's original address and port"
            );
            assert!(
                matches!(disco::open(&peer_disco, &mut pong).unwrap(), Inbound::Pong { tx_id, .. } if tx_id == [2; 12])
            );
            node.add_peer_endpoints_unfiltered(peer, [source]);
            node.set_netmap_endpoints(peer, [old_addr, advertised.local_addr().unwrap()]);
            node.note_peer_activity(&peer, Instant::now());
            assert_eq!(node.send_pings().await.unwrap(), 3);
            let (mut ping, from) = receive(&moved).await;
            assert_eq!(from, local);
            let Inbound::Ping { tx_id, .. } = disco::open(&peer_disco, &mut ping).unwrap() else {
                panic!("expected probe");
            };
            let pong =
                disco::seal_pong(&peer_disco, &node_disco.public_key(), tx_id, from).unwrap();
            moved.send_to(&pong, from).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), node.recv_data_batch())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(node.best_addr(&peer), Some(source));
            // A stale ready entry remains, yet cannot override the freshly-confirmed address.
            assert_eq!(lock(&node.connected).ready_count(), usize::from(enabled));
            let shared = node.sock().await;
            let current = {
                let mut c = lock(&node.connected);
                c.note_sent(
                    source,
                    crate::connected::CONNECT_AFTER_BYTES as usize,
                    &shared,
                );
                c.socket_for(source)
            };
            assert_eq!(current.is_some(), enabled);
            node.send_wireguard_batch(&peer, &[b"one", b"two"])
                .await
                .unwrap();
            assert_eq!(receive(&moved).await, (b"one".to_vec(), local));
            assert_eq!(receive(&moved).await, (b"two".to_vec(), local));
            moved.send_to(b"reply", local).await.unwrap();
            let data = tokio::time::timeout(Duration::from_secs(2), node.recv_data())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(data.from_addr, source);
            assert_eq!(data.data.as_ref(), b"reply");
        }
    }

    /// With connected sockets on, a busy direct path moves to a socket connected to the peer on
    /// the same port, and data keeps flowing both ways (replies now arrive on the connected
    /// socket and reach `recv_data` through its pump).
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn connected_sockets_carry_data_after_threshold() {
        let settings = crate::connected::Settings {
            connected_sockets: true,
            dont_fragment: true,
            batched_io: true,
        };
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let node = || ts_keys::NodePrivateKey::random().public_key();
        let a = Arc::new(
            MagicSock::bind_with(localhost(), a_disco.clone(), node(), settings)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );
        let b = Arc::new(
            MagicSock::bind_with(localhost(), b_disco.clone(), node(), settings)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        b.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);
        a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);

        let pump = |s: Arc<MagicSock>| {
            let (tx, rx) = mpsc::unbounded_channel();
            let h = tokio::spawn(async move {
                while let Ok(Some(d)) = s.recv_data().await {
                    drop(tx.send(d));
                }
            });
            (h, rx)
        };
        let (a_pump, mut a_rx) = pump(a.clone());
        let (b_pump, mut b_rx) = pump(b.clone());

        a.note_peer_activity(&b_disco.public_key(), Instant::now());
        a.send_pings().await.unwrap();
        b.note_peer_activity(&a_disco.public_key(), Instant::now());
        b.send_pings().await.unwrap();
        let confirmed = async {
            while a.best_addr(&b_disco.public_key()).is_none()
                || b.best_addr(&a_disco.public_key()).is_none()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(2), confirmed)
            .await
            .unwrap();

        // Push both directions past the threshold, consuming as we go.
        let chunk = [7u8; 1200];
        let n = (crate::connected::CONNECT_AFTER_BYTES as usize / chunk.len()) + 8;
        for _ in 0..n {
            a.send_wireguard(&b_disco.public_key(), &chunk)
                .await
                .unwrap();
            b.send_wireguard(&a_disco.public_key(), &chunk)
                .await
                .unwrap();
        }
        assert_eq!(lock(&a.connected).ready_count(), 1);
        assert_eq!(lock(&b.connected).ready_count(), 1);

        a.send_wireguard(&b_disco.public_key(), b"a-after")
            .await
            .unwrap();
        b.send_wireguard(&a_disco.public_key(), b"b-after")
            .await
            .unwrap();
        async fn until(
            rx: &mut mpsc::UnboundedReceiver<ReceivedData>,
            want: &[u8],
        ) -> ReceivedData {
            loop {
                let d = rx.recv().await.expect("pump ended");
                if d.data.as_ref() == want {
                    return d;
                }
            }
        }
        let got = tokio::time::timeout(Duration::from_secs(5), until(&mut b_rx, b"a-after"))
            .await
            .expect("B never got data over the connected path");
        assert_eq!(
            (got.from_disco, got.from_addr),
            (a_disco.public_key(), a_addr)
        );
        let got = tokio::time::timeout(Duration::from_secs(5), until(&mut a_rx, b"b-after"))
            .await
            .expect("A never got data over the connected path");
        assert_eq!(
            (got.from_disco, got.from_addr),
            (b_disco.public_key(), b_addr)
        );

        // A rebind drops the connected sockets.
        a.rebind().await.unwrap();
        assert_eq!(lock(&a.connected).ready_count(), 0);

        a_pump.abort();
        b_pump.abort();
    }

    /// A loopback magicsock with connected sockets on, DF and batching off.
    #[cfg(unix)]
    async fn connected_sock() -> MagicSock {
        MagicSock::bind_with(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
            crate::connected::Settings {
                connected_sockets: true,
                dont_fragment: false,
                batched_io: false,
            },
        )
        .await
        .unwrap()
    }

    /// Only bytes the kernel accepted count toward a connected socket. A megabyte of sends that
    /// all fail (a loopback socket cannot reach a documentation address) counts nothing and opens
    /// nothing; a megabyte that goes out opens one, and not a datagram earlier.
    #[cfg(unix)]
    #[tokio::test]
    async fn connected_counts_completed_sends() {
        let node = connected_sock().await;
        let chunk = [7u8; 1200];
        let sends = crate::connected::CONNECT_AFTER_BYTES as usize / chunk.len() + 1;

        let unreachable: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        for _ in 0..sends {
            assert!(node.send_udp(&chunk, unreachable).await.is_err());
        }
        assert_eq!(lock(&node.connected).ready_count(), 0);
        assert_eq!(
            lock(&node.connected).counted(unreachable),
            Some(0),
            "failed sends must not count"
        );

        let peer = UdpSocket::bind(localhost()).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let drain = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while peer.recv_from(&mut buf).await.is_ok() {}
        });
        for _ in 0..sends - 1 {
            assert!(node.send_udp(&chunk, peer_addr).await.unwrap());
        }
        assert_eq!(
            lock(&node.connected).ready_count(),
            0,
            "one datagram short of the threshold"
        );
        assert!(node.send_udp(&chunk, peer_addr).await.unwrap());
        assert_eq!(lock(&node.connected).ready_count(), 1);
        drain.abort();
    }

    /// A connected socket that stops working goes back to the shared socket: when its sends keep
    /// failing, and when the shared socket hears its peer while it has heard nothing for
    /// `SILENT_REVERT`. Either way the address counts from zero again.
    #[cfg(unix)]
    #[tokio::test]
    async fn connected_failed_flow_reverts_to_shared() {
        use crate::connected::{
            CONNECT_AFTER_BYTES, MAX_SEND_FAILURES, SILENT_REVERT, reuse_port_socket,
        };
        async fn receive(node: &MagicSock, peer: &UdpSocket, to: SocketAddr, payload: &[u8]) {
            peer.send_to(payload, to).await.unwrap();
            let data = tokio::time::timeout(Duration::from_secs(2), node.recv_data())
                .await
                .expect("the shared socket must deliver the peer's datagram")
                .unwrap()
                .unwrap();
            assert_eq!(data.data.as_ref(), payload);
        }
        let node = connected_sock().await;
        let peer = UdpSocket::bind(localhost()).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let ready = || lock(&node.connected).ready_count();

        // Sends that keep failing: a datagram too large for UDP fails on every socket.
        let shared = node.sock().await;
        lock(&node.connected).note_sent(peer_addr, CONNECT_AFTER_BYTES as usize, &shared);
        assert_eq!(ready(), 1);
        let oversize = vec![0u8; 65_536];
        for _ in 1..MAX_SEND_FAILURES {
            assert!(node.send_udp(&oversize, peer_addr).await.is_err());
        }
        assert_eq!(ready(), 1, "a few failures keep the connected socket");
        assert!(node.send_udp(&oversize, peer_addr).await.is_err());
        assert_eq!(ready(), 0, "sends that keep failing close it");
        assert_eq!(lock(&node.connected).counted(peer_addr), Some(0));
        assert!(node.send_udp(b"shared", peer_addr).await.unwrap());
        let mut buf = [0u8; 64];
        let (n, from) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(
            (&buf[..n], from),
            (&b"shared"[..], node.local_addr().unwrap())
        );

        // A silent flow: the connected socket is on a local address the peer no longer reaches
        // (here another port; after an address change, the old address), so the peer's datagrams
        // arrive on the shared socket instead.
        let stale = UdpSocket::from_std(reuse_port_socket(localhost()).unwrap().into()).unwrap();
        lock(&node.connected).note_sent(peer_addr, CONNECT_AFTER_BYTES as usize, &stale);
        assert_eq!(ready(), 1);
        let peer_disco = DiscoPrivateKey::random().public_key();
        node.addr_to_disco
            .lock()
            .unwrap()
            .insert(peer_addr, peer_disco);
        // The connected socket hears its peer (its local address is stale's port): it is kept
        // however long it had been quiet before.
        receive(&node, &peer, stale.local_addr().unwrap(), b"heard").await;
        lock(&node.connected).age_quiet(peer_addr, SILENT_REVERT);
        receive(&node, &peer, node.local_addr().unwrap(), b"early").await;
        assert_eq!(ready(), 1, "a connected socket that hears its peer is kept");
        assert_eq!(lock(&node.connected).counted(peer_addr), None);
        lock(&node.connected).age_quiet(peer_addr, SILENT_REVERT);
        receive(&node, &peer, node.local_addr().unwrap(), b"late").await;
        assert_eq!(
            ready(),
            0,
            "a silent connected socket whose peer is heard closes"
        );
        assert_eq!(lock(&node.connected).counted(peer_addr), Some(0));
    }

    /// A send that completes on a socket a rebind has since replaced counts nothing, so it cannot
    /// open a connected socket on the old socket's port; sends on the new socket still count.
    #[cfg(unix)]
    #[tokio::test]
    async fn connected_send_racing_a_rebind_counts_nothing() {
        let node = connected_sock().await;
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let old = node.sock().await;
        node.rebind().await.unwrap();
        let new = node.sock().await;
        assert!(!Arc::ptr_eq(&old, &new));

        let threshold = crate::connected::CONNECT_AFTER_BYTES as usize;
        node.note_shared_sent(peer, threshold, &old);
        assert_eq!(lock(&node.connected).counted(peer), Some(0));
        assert_eq!(lock(&node.connected).ready_count(), 0);
        node.note_shared_sent(peer, threshold, &new);
        assert_eq!(lock(&node.connected).ready_count(), 1);
    }

    /// `ping_now` sends a disco ping on demand and returns the FRESH round-trip latency + the
    /// endpoint that answered. B's receive loop pongs; A's loop processes the pong, which wakes the
    /// `ping_now` waiter. Distinct from `send_pings` (the periodic prober) — this is the on-demand
    /// `PingType::Disco` path.
    #[tokio::test]
    async fn ping_now_returns_fresh_rtt() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_node = ts_keys::NodePrivateKey::random().public_key();

        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap(),
        );
        let b = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );

        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();

        // Seed both directions (loopback is filtered by the production candidate gate).
        b.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);
        a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);

        // B answers pings; A processes the pong (which wakes the ping_now waiter).
        let b_for_pump = b.clone();
        let b_pump =
            tokio::spawn(async move { while let Ok(Some(_)) = b_for_pump.recv_data().await {} });
        let a_for_pump = a.clone();
        let a_pump =
            tokio::spawn(async move { while let Ok(Some(_)) = a_for_pump.recv_data().await {} });

        // On-demand ping: sends now, awaits the pong, returns the fresh RTT + answering endpoint.
        let result = a
            .ping_now(&b_disco.public_key(), std::time::Duration::from_secs(2))
            .await
            .expect("ping_now must not error on a healthy send");

        let (addr, _rtt) = result.expect("a healthy peer must pong within the timeout");
        assert_eq!(addr, b_addr, "the answering endpoint is B's address");

        // The waiter registry must be empty afterward (consumed by the pong, not leaked).
        assert!(
            a.ping_waiters_is_empty(),
            "the ping_now waiter must be consumed, not leaked"
        );

        b_pump.abort();
        a_pump.abort();
    }

    /// `ping_now` to a peer that never answers times out cleanly (returns `None`) and removes its
    /// waiter — no registry leak. We ping B's seeded endpoint but run NO pump on B, so no pong ever
    /// comes back.
    #[tokio::test]
    async fn ping_now_times_out_without_leaking_waiter() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();

        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap(),
        );
        // A dead endpoint that will never pong.
        a.add_peer_endpoints_unfiltered(b_disco.public_key(), ["127.0.0.1:9".parse().unwrap()]);

        let got = a
            .ping_now(&b_disco.public_key(), std::time::Duration::from_millis(150))
            .await
            .expect("a send to a dead local addr still succeeds at the socket layer");
        assert!(got.is_none(), "an unanswered ping must time out to None");
        assert!(
            a.ping_waiters_is_empty(),
            "a timed-out ping must remove its waiter (no leak)"
        );
    }

    /// A caller that drops `ping_now` before the pong or the timeout leaves no waiter behind.
    #[tokio::test]
    async fn cancelled_ping_now_removes_its_waiter() {
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let a = MagicSock::bind(localhost(), DiscoPrivateKey::random(), a_node)
            .await
            .unwrap();
        a.add_peer_endpoints_unfiltered(b_disco.public_key(), ["127.0.0.1:9".parse().unwrap()]);

        let key = b_disco.public_key();
        let mut ping = Box::pin(a.ping_now(&key, std::time::Duration::from_secs(60)));
        tokio::select! {
            _ = &mut ping => panic!("nothing answers this ping"),
            () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
        }
        assert!(!a.ping_waiters_is_empty(), "the ping is waiting");
        drop(ping);
        assert!(a.ping_waiters_is_empty(), "a cancelled ping leaks nothing");
    }

    /// `ping_now` to a peer with no known candidate endpoint returns `None` immediately (nothing to
    /// ping) without registering a waiter.
    #[tokio::test]
    async fn ping_now_no_candidate_is_none() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let a = Arc::new(MagicSock::bind(localhost(), a_disco, a_node).await.unwrap());

        let got = a
            .ping_now(&b_disco.public_key(), std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert!(got.is_none(), "no candidate endpoint => None");
        assert!(
            a.ping_waiters_is_empty(),
            "no waiter registered when there's nothing to ping"
        );
    }

    /// A disco ping whose `claimed_node_key` is not the one bound to the sender's disco key in the
    /// netmap must be dropped fail-closed: no pong is emitted and no candidate path is learned. A
    /// correctly-bound ping still confirms the path and pongs (exercised by
    /// `binding_verifier_allows_bound_ping`).
    #[tokio::test]
    async fn binding_verifier_drops_unbound_ping() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();

        // B's netmap binds A's disco key to A's *real* node key. A pinger that claims a different
        // node key for A's disco key must be rejected.
        let bound_node = a_node;
        let bound_disco = a_disco.public_key();
        let verifier: BindingVerifier = Arc::new(
            move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
                // Ping, or anything relayed over DERP: require the exact disco<->node-key
                // binding. Pong (None): membership is satisfied by the same disco key being
                // known.
                match claimed {
                    Some(claimed) => *disco == bound_disco && *claimed == bound_node,
                    None => *disco == bound_disco,
                }
            },
        );

        let b_node = ts_keys::NodePrivateKey::random().public_key();
        let b = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(verifier),
        );
        let b_addr = b.local_addr().unwrap();

        // A sends a ping to B claiming the WRONG node key for its disco key.
        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap(),
        );
        let wrong_node = ts_keys::NodePrivateKey::random().public_key();
        let tx = disco::random_tx_id();
        let ping = disco::seal_ping(&a_disco, wrong_node, &b_disco.public_key(), tx).unwrap();

        // Run B's receive loop so it processes (and must drop) the ping.
        let b_pump = b.clone();
        let pump = tokio::spawn(async move { while let Ok(Some(_)) = b_pump.recv_data().await {} });

        a.sock().await.send_to(&ping, b_addr).await.unwrap();

        // A listens for any pong B might (incorrectly) send back. None should arrive.
        let a_addr = a.local_addr().unwrap();
        let mut buf = vec![0u8; RECV_BUF];
        let got = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            a.sock().await.recv_from(&mut buf),
        )
        .await;
        assert!(
            got.is_err(),
            "B must not pong an unbound ping (got {got:?})"
        );

        // And B must not have learned A's address as a candidate path.
        assert!(
            b.paths.lock().unwrap().get(&a_disco.public_key()).is_none(),
            "no candidate path should be learned from an unbound ping"
        );
        assert!(
            !b.addr_to_disco.lock().unwrap().contains_key(&a_addr),
            "no attribution should be learned from an unbound ping"
        );

        pump.abort();
    }

    /// A node-key-less Ping (`claimed_node_key == None`, from a pre-1.16 peer) is dropped fail-closed
    /// by `handle_disco` BEFORE the verifier is consulted: with no claimed node key there is nothing
    /// to bind, so no pong is emitted and no path is learned. This keeps the fork at least as strict
    /// as Go (which would pong on disco membership alone) and is the handler half of the parse-layer
    /// `pre_116_node_keyless_ping_parses_with_none_node_key` test in `disco.rs`. Uses an allow-all
    /// verifier to prove the drop is the `None` short-circuit, not a binding rejection.
    #[tokio::test]
    async fn node_keyless_ping_dropped_before_verifier() {
        let sender_disco = DiscoPrivateKey::random();
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();

        // allow_all() would accept ANY ping that reaches it — so if the None-keyed ping were ponged,
        // it'd be because the handler failed to short-circuit, not because the verifier rejected it.
        let sock = MagicSock::bind(localhost(), our_disco, our_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());

        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let from = sink.local_addr().unwrap();

        let before = CounterSnapshot::take();
        sock.handle_disco(
            Inbound::Ping {
                sender: sender_disco.public_key(),
                tx_id: disco::random_tx_id(),
                claimed_node_key: None,
            },
            from,
        )
        .await
        .unwrap();
        let after = CounterSnapshot::take();

        assert!(
            after.ping_recv_rejected - before.ping_recv_rejected >= 1,
            "a node-key-less ping increments disco_ping_recv_rejected"
        );
        // No pong side effect: the `sink` is private to this test, so a delivered datagram could only
        // come from this handler running the accepted path on the None-keyed ping.
        let mut buf = [0u8; 1500];
        let stray = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            sink.recv_from(&mut buf),
        )
        .await;
        assert!(
            stray.is_err(),
            "a node-key-less ping must NOT emit a pong (got {stray:?})"
        );
    }

    /// A correctly-bound disco ping (the `claimed_node_key` matches the netmap binding) confirms
    /// the path and is ponged, exactly as without a verifier. Mirrors
    /// `direct_path_confirms_and_carries_data` but with a verifier installed on B.
    #[tokio::test]
    async fn binding_verifier_allows_bound_ping() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_node = ts_keys::NodePrivateKey::random().public_key();

        // B's netmap correctly binds A's disco key to A's node key.
        let bound_disco = a_disco.public_key();
        let bound_node = a_node;
        let verifier: BindingVerifier = Arc::new(
            move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| match claimed {
                Some(claimed) => *disco == bound_disco && *claimed == bound_node,
                None => *disco == bound_disco,
            },
        );

        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap(),
        );
        let b = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(verifier),
        );
        let b_addr = b.local_addr().unwrap();

        // Run both receive loops: B answers the (bound) ping, A processes the pong.
        let b_pump = b.clone();
        let b_task =
            tokio::spawn(async move { while let Ok(Some(_)) = b_pump.recv_data().await {} });
        let a_pump = a.clone();
        let a_task =
            tokio::spawn(async move { while let Ok(Some(_)) = a_pump.recv_data().await {} });

        // A learns B's endpoint and pings it (carrying A's real node key, matching the binding).
        a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
        a.note_peer_activity(&b_disco.public_key(), Instant::now());
        let sent = a.send_pings().await.unwrap();
        assert_eq!(sent, 1, "should ping B's one endpoint");

        let confirm = async {
            loop {
                if a.best_addr(&b_disco.public_key()).is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), confirm)
            .await
            .expect("a bound ping should confirm the path");

        assert_eq!(
            a.best_addr(&b_disco.public_key()),
            Some(b_addr),
            "A confirmed a direct path to B after a correctly-bound ping"
        );

        a_task.abort();
        b_task.abort();
    }

    /// A real ping/pong exchange over loopback: A's ping is ponged and confirms the path, but the
    /// `src` B echoes is A's loopback address, which is not a global address, so A does not
    /// advertise it. (A global `src` from a member's solicited pong is learned: see
    /// `pong_from_non_member_does_not_harvest_reflexive`.)
    #[tokio::test]
    async fn self_endpoints_does_not_learn_loopback_pong_src() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_node = ts_keys::NodePrivateKey::random().public_key();

        // A harvests the reflexive `src` from B's pong, which is now gated on B's disco key being a
        // netmap member (and on the pong being solicited). A therefore needs a verifier too, or it
        // fails closed and learns no reflexive address. Allow-all: the membership gate is exercised
        // by the dedicated `pong_*` tests; here we confirm the legitimate harvest path still works.
        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );
        // B answers A's pings, so it needs a verifier (fail-closed otherwise). Allow-all: the
        // binding check is covered elsewhere; here we exercise reflexive-address learning.
        let b = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();

        // Before any disco exchange: only the local endpoint, no reflexive.
        let before = a.self_endpoints();
        assert_eq!(before.len(), 1, "only local before any pong: {before:?}");
        assert_eq!(before[0].ty, SelfEndpointType::Local);
        assert_eq!(before[0].addr, a_addr);

        // Run both receive loops so pings get ponged and pongs get processed.
        let b_for_pump = b.clone();
        let b_pump =
            tokio::spawn(async move { while let Ok(Some(_)) = b_for_pump.recv_data().await {} });
        let a_for_pump = a.clone();
        let a_pump =
            tokio::spawn(async move { while let Ok(Some(_)) = a_for_pump.recv_data().await {} });

        // Loopback is rejected by the production filter; use the test-only unfiltered seam.
        a.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
        a.note_peer_activity(&b_disco.public_key(), Instant::now());
        a.send_pings().await.unwrap();

        // Wait until B's pong has confirmed the path, so it has been through the harvest.
        let confirmed = async {
            while a.best_addr(&b_disco.public_key()).is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), confirmed)
            .await
            .expect("timed out waiting for B's pong");

        let eps = a.self_endpoints();
        assert_eq!(eps.len(), 1, "only the local endpoint: {eps:?}");
        assert_eq!(eps[0].ty, SelfEndpointType::Local);
        assert!(a.reflexive.lock().unwrap().is_empty());

        a_pump.abort();
        b_pump.abort();
    }

    /// Reflexive addresses carry their provenance, age out, and a full set makes room for new
    /// ones. Router-side addresses a hairpinned pong reports are never recorded, so they are
    /// neither advertised nor counted as symmetric-NAT evidence. Before the fix every pong `src`
    /// went into an immortal first-16 set: hairpin addresses were advertised, and once the set
    /// filled a new public mapping was ignored until a rebind.
    #[tokio::test]
    async fn reflexive_provenance_expiry_and_capacity() {
        use crate::reflexive::REFLEXIVE_LIFETIME;

        let sock = plain_sock().await;
        let stun = |eps: &[SelfEndpoint]| -> Vec<SocketAddr> {
            eps.iter()
                .filter(|e| e.ty == SelfEndpointType::Stun)
                .map(|e| e.addr)
                .collect()
        };
        let t0 = Instant::now();

        // Hairpin and other non-global pong sources: nothing recorded, nothing advertised, no
        // hard-NAT guess derived from them.
        for hairpin in [
            "192.168.50.1:1024",
            "192.168.50.1:1038",
            "192.168.50.1:1041",
            "192.168.50.1:41642",
            "10.1.2.3:41642",
            "100.64.1.2:41642",
            "127.0.0.1:41642",
        ] {
            sock.note_reflexive_at(hairpin.parse().unwrap(), ReflexiveSource::PeerPong, t0);
        }
        assert!(sock.reflexive.lock().unwrap().is_empty());
        let eps = sock.self_endpoints();
        assert!(
            eps.iter().all(|e| e.ty == SelfEndpointType::Local),
            "{eps:?}"
        );

        // A global pong source is recorded as a peer observation.
        let pong_src: SocketAddr = "198.51.100.200:40000".parse().unwrap();
        sock.note_reflexive_at(pong_src, ReflexiveSource::PeerPong, t0);
        assert_eq!(
            sock.reflexive.lock().unwrap().source(&pong_src, t0),
            Some(ReflexiveSource::PeerPong)
        );

        // Fill the set with peer observations at t0.
        let stale: Vec<SocketAddr> = (1..MAX_REFLEXIVE_ADDRS as u16)
            .map(|i| SocketAddr::new("198.51.100.7".parse().unwrap(), 40000 + i))
            .collect();
        for addr in &stale {
            sock.note_reflexive_at(*addr, ReflexiveSource::PeerPong, t0);
        }
        assert_eq!(sock.reflexive.lock().unwrap().len(), MAX_REFLEXIVE_ADDRS);

        // Full set, still fresh: a STUN result replaces the stalest peer observation.
        let stun_a: SocketAddr = "203.0.113.5:51000".parse().unwrap();
        let t1 = t0 + Duration::from_secs(1);
        sock.note_reflexive_at(stun_a, ReflexiveSource::Stun, t1);
        assert_eq!(sock.reflexive.lock().unwrap().len(), MAX_REFLEXIVE_ADDRS);
        assert!(stun(&sock.self_endpoints()).contains(&stun_a));

        // Past the lifetime with no sweep in between (an idle node), everything is still
        // advertised: Go reads its last determination unfiltered (`magicsock.go:995`).
        let t2 = t0 + REFLEXIVE_LIFETIME + Duration::from_nanos(1);
        let eps = sock.self_endpoints();
        assert_eq!(stun(&eps).len(), MAX_REFLEXIVE_ADDRS, "{eps:?}");

        // An expiry at the lifetime keeps everything: an entry is live up to and including
        // `REFLEXIVE_LIFETIME` after its last observation.
        sock.reflexive
            .lock()
            .unwrap()
            .prune(t0 + REFLEXIVE_LIFETIME);
        assert_eq!(stun(&sock.self_endpoints()).len(), MAX_REFLEXIVE_ADDRS);

        // One past it, the peer observations are no longer advertised, nor a reason to emit
        // hard-NAT guesses.
        sock.reflexive.lock().unwrap().prune(t2);
        let eps = sock.self_endpoints();
        assert_eq!(stun(&eps), [stun_a], "{eps:?}");
        assert!(
            !eps.iter().any(|e| e.ty == SelfEndpointType::Stun4LocalPort),
            "{eps:?}"
        );
        assert_eq!(
            sock.reflexive.lock().unwrap().source(&stun_a, t2),
            Some(ReflexiveSource::Stun)
        );
        assert_eq!(sock.reflexive.lock().unwrap().source(&pong_src, t2), None);
        sock.note_reflexive_at(stun_a, ReflexiveSource::Stun, t2);

        // A new mapping after the stale entries expired is learned (it used to be ignored once
        // 16 addresses had ever been seen).
        let stun_b: SocketAddr = "203.0.113.6:52000".parse().unwrap();
        sock.note_reflexive_at(stun_b, ReflexiveSource::Stun, t2);
        assert_eq!(stun(&sock.self_endpoints()), [stun_a, stun_b]);

        // A set full of STUN results: a peer observation cannot displace any of them.
        let t3 = t2 + Duration::from_secs(1);
        let stun_full: Vec<SocketAddr> = (0..MAX_REFLEXIVE_ADDRS as u16)
            .map(|i| SocketAddr::new("203.0.113.9".parse().unwrap(), 50000 + i))
            .collect();
        for addr in &stun_full {
            sock.note_reflexive_at(*addr, ReflexiveSource::Stun, t3);
        }
        let before = sock.reflexive.lock().unwrap().addrs();
        sock.note_reflexive_at(pong_src, ReflexiveSource::PeerPong, t3);
        assert_eq!(sock.reflexive.lock().unwrap().addrs(), before);

        // An address both sources report keeps STUN's protection only while its STUN observation
        // is live. Later, kept alive by pongs alone, it is a peer observation that a new peer
        // observation may replace.
        let both = stun_full[0];
        let t4 = t3 + REFLEXIVE_LIFETIME / 2;
        sock.note_reflexive_at(both, ReflexiveSource::PeerPong, t4);
        assert_eq!(
            sock.reflexive.lock().unwrap().source(&both, t4),
            Some(ReflexiveSource::Stun)
        );
        let t5 = t3 + REFLEXIVE_LIFETIME + Duration::from_secs(1);
        sock.reflexive.lock().unwrap().prune(t5);
        assert_eq!(stun(&sock.self_endpoints()), [both]);
        assert_eq!(
            sock.reflexive.lock().unwrap().source(&both, t5),
            Some(ReflexiveSource::PeerPong)
        );
        // Refill with STUN results so the set is full again at t5, then a new peer observation
        // replaces `both`, the only peer observation.
        for i in 0..MAX_REFLEXIVE_ADDRS as u16 - 1 {
            let addr = SocketAddr::new("203.0.113.10".parse().unwrap(), 50000 + i);
            sock.note_reflexive_at(addr, ReflexiveSource::Stun, t5);
        }
        sock.note_reflexive_at(pong_src, ReflexiveSource::PeerPong, t5);
        let live = sock.reflexive.lock().unwrap().addrs();
        assert!(
            live.contains(&pong_src) && !live.contains(&both),
            "{live:?}"
        );
    }

    /// Reflexive expiry runs only at a STUN sweep, never on read, so an idle node (whose sweeps
    /// have stopped) keeps advertising its last addresses, as Go does: Go expires cached
    /// endpoints only inside `determineEndpoints` (`wgengine/magicsock/magicsock.go:1405`) and
    /// advertises its last determination until the next (`magicsock.go:995`). Before the fix the
    /// read filtered on the clock, so 5 min 10 s into idleness every STUN endpoint was withdrawn
    /// from control.
    #[tokio::test]
    async fn reflexive_addresses_expire_only_at_a_stun_sweep() {
        use crate::reflexive::REFLEXIVE_LIFETIME;

        let sock = plain_sock().await;
        let stun = |sock: &MagicSock| -> Vec<SocketAddr> {
            sock.self_endpoints()
                .into_iter()
                .filter(|e| e.ty == SelfEndpointType::Stun)
                .map(|e| e.addr)
                .collect()
        };
        let stale: SocketAddr = "203.0.113.5:51000".parse().unwrap();
        let kept: SocketAddr = "203.0.113.5:51001".parse().unwrap();
        let t0 = Instant::now();
        sock.expire_reflexive_at(t0);
        sock.note_reflexive_at(stale, ReflexiveSource::Stun, t0);
        sock.note_reflexive_at(kept, ReflexiveSource::Stun, t0);

        // Idle for twice the lifetime, no sweep, and a pong as traffic resumes: still advertised.
        let t1 = t0 + 2 * REFLEXIVE_LIFETIME;
        let pong: SocketAddr = "198.51.100.200:40000".parse().unwrap();
        sock.note_reflexive_at(pong, ReflexiveSource::PeerPong, t1);
        assert_eq!(stun(&sock), [pong, stale, kept]);

        // The first sweep after the idle applies the previous sweep's decision, when both were
        // fresh, so nothing is withdrawn while its STUN responses are in flight.
        sock.expire_reflexive_at(t1);
        assert_eq!(stun(&sock), [pong, stale, kept]);
        // That sweep re-observes `kept` only.
        sock.note_reflexive_at(kept, ReflexiveSource::Stun, t1 + Duration::from_millis(50));

        // The next sweep drops what the previous one did not re-observe.
        sock.expire_reflexive_at(t1 + Duration::from_secs(23));
        assert_eq!(stun(&sock), [pong, kept]);
    }

    /// The disco-pong reflexive harvest is gated on netmap membership: a pong sealed by a disco key
    /// the binding verifier rejects must NOT add to the reflexive set, even if it carries a valid
    /// `src` and matches an in-flight ping. Otherwise an attacker who learns our disco pubkey could
    /// seal pongs with arbitrary `src` values and pollute the addresses we advertise to control.
    #[tokio::test]
    async fn pong_from_non_member_does_not_harvest_reflexive() {
        let member_disco = DiscoPrivateKey::random();
        let stranger_disco = DiscoPrivateKey::random();
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();

        // Only `member_disco` is a netmap member; a Pong carries no node key (claimed = None).
        let member_pub = member_disco.public_key();
        let verifier: BindingVerifier = Arc::new(
            move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
                claimed.is_none() && *disco == member_pub
            },
        );

        let sock = MagicSock::bind(localhost(), our_disco, our_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier);

        let from: SocketAddr = "203.0.113.50:41641".parse().unwrap();
        let spoofed_src: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let tx = disco::random_tx_id();

        // Make the pong SOLICITED for the stranger's path so only the membership gate can reject it:
        // register an in-flight ping for `(tx, from)` under the stranger's disco key.
        {
            let mut paths = sock.paths.lock().unwrap();
            paths
                .entry(stranger_disco.public_key())
                .or_default()
                .note_ping_sent(tx, from, Instant::now());
        }

        sock.handle_disco(
            Inbound::Pong {
                sender: stranger_disco.public_key(),
                tx_id: tx,
                src: spoofed_src,
            },
            from,
        )
        .await
        .unwrap();

        assert!(
            sock.reflexive.lock().unwrap().is_empty(),
            "a non-member pong must not harvest its reflexive src"
        );
        assert!(
            !sock.self_endpoints().iter().any(|e| e.addr == spoofed_src),
            "the spoofed reflexive must not appear in self_endpoints"
        );

        // A SOLICITED pong from the netmap MEMBER still harvests its reflexive src (the legitimate
        // NAT-traversal path must keep working).
        let member_src: SocketAddr = "192.0.2.123:60000".parse().unwrap();
        let member_tx = disco::random_tx_id();
        {
            let mut paths = sock.paths.lock().unwrap();
            paths
                .entry(member_disco.public_key())
                .or_default()
                .note_ping_sent(member_tx, from, Instant::now());
        }
        sock.handle_disco(
            Inbound::Pong {
                sender: member_disco.public_key(),
                tx_id: member_tx,
                src: member_src,
            },
            from,
        )
        .await
        .unwrap();

        let reflexive: Vec<SocketAddr> = sock.reflexive.lock().unwrap().iter().copied().collect();
        assert_eq!(
            reflexive,
            vec![member_src],
            "a member's solicited pong must harvest exactly its reflexive src"
        );
    }

    /// The harvest is also gated on the pong being SOLICITED: a pong from a netmap member that does
    /// NOT match an in-flight ping (`note_pong` returns `None`) must not harvest a reflexive `src`,
    /// so a member cannot inject arbitrary `src` values via unsolicited pongs either.
    #[tokio::test]
    async fn unsolicited_member_pong_does_not_harvest_reflexive() {
        let member_disco = DiscoPrivateKey::random();
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();

        let member_pub = member_disco.public_key();
        let verifier: BindingVerifier = Arc::new(
            move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
                claimed.is_none() && *disco == member_pub
            },
        );

        let sock = MagicSock::bind(localhost(), our_disco, our_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier);

        let from: SocketAddr = "203.0.113.50:41641".parse().unwrap();
        let spoofed_src: SocketAddr = "198.51.100.88:52000".parse().unwrap();
        // No in-flight ping is registered for this tx/peer: the pong is unsolicited.
        sock.handle_disco(
            Inbound::Pong {
                sender: member_disco.public_key(),
                tx_id: disco::random_tx_id(),
                src: spoofed_src,
            },
            from,
        )
        .await
        .unwrap();

        assert!(
            sock.reflexive.lock().unwrap().is_empty(),
            "an unsolicited pong (no matching in-flight ping) must not harvest its src"
        );
    }

    /// A pong to a ping sent before a rebind still confirms the path (the transaction survives the
    /// rebind, Go endpoint.go:1903-1912), but the `src` it reports was observed for the old socket,
    /// which the rebind just dropped from the reflexive set: it must not be learned again. A pong
    /// to a ping sent after the rebind is harvested as usual.
    #[tokio::test]
    async fn pre_rebind_pong_confirms_path_without_relearning_reflexive() {
        let member_disco = DiscoPrivateKey::random();
        let member_pub = member_disco.public_key();
        let verifier: BindingVerifier = Arc::new(
            move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
                claimed.is_none() && *disco == member_pub
            },
        );
        let sock = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(verifier);

        let cand: SocketAddr = "203.0.113.50:41641".parse().unwrap();
        sock.set_netmap_endpoints(member_pub, [cand]);
        let old_src: SocketAddr = "192.0.2.10:60000".parse().unwrap();
        let new_src: SocketAddr = "192.0.2.20:60001".parse().unwrap();

        let old_tx = disco::random_tx_id();
        lock(&sock.paths)
            .entry(member_pub)
            .or_default()
            .note_ping_sent(old_tx, cand, Instant::now());
        sock.rebind().await.expect("rebind must succeed");

        sock.handle_disco(
            Inbound::Pong {
                sender: member_pub,
                tx_id: old_tx,
                src: old_src,
            },
            cand,
        )
        .await
        .unwrap();
        assert_eq!(
            sock.best_addr(&member_pub),
            Some(cand),
            "the delayed pong still confirms the path"
        );
        assert!(
            lock(&sock.reflexive).is_empty(),
            "a pre-rebind pong must not re-learn the old mapping"
        );

        let new_tx = disco::random_tx_id();
        lock(&sock.paths)
            .entry(member_pub)
            .or_default()
            .note_ping_sent(new_tx, cand, Instant::now());
        sock.handle_disco(
            Inbound::Pong {
                sender: member_pub,
                tx_id: new_tx,
                src: new_src,
            },
            cand,
        )
        .await
        .unwrap();
        let reflexive: Vec<SocketAddr> = lock(&sock.reflexive).iter().copied().collect();
        assert_eq!(
            reflexive,
            vec![new_src],
            "a post-rebind pong is learned as before"
        );
    }

    /// A socket bound to `0.0.0.0` must advertise the host's interface addresses, never the
    /// wildcard itself: control and every `CallMeMaybe` are built from `self_endpoints`, and a peer
    /// handed `0.0.0.0:port` pings its own unspecified address (Go logs `sendto: no route to host`
    /// on every discovery cycle). Interfaces are injected so the expansion is deterministic.
    #[tokio::test]
    async fn wildcard_expands_before_advertisement() {
        use crate::local_addrs::InterfaceAddr;
        use std::sync::atomic::AtomicUsize;

        fn iface(name: &str, ip: &str, up: bool) -> InterfaceAddr {
            InterfaceAddr {
                name: name.into(),
                ip: ip.parse().unwrap(),
                prefix_len: 24,
                up,
                loopback_iface: name.starts_with("lo"),
            }
        }
        fn unusable(addr: &SocketAddr) -> bool {
            let ip = addr.ip();
            ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()
        }
        async fn bind_with_ifaces(
            bind: &str,
            ifaces: std::io::Result<Vec<InterfaceAddr>>,
            calls: Arc<AtomicUsize>,
        ) -> MagicSock {
            let ifaces = ifaces.map_err(|e| e.kind());
            MagicSock::bind(
                bind.parse().unwrap(),
                DiscoPrivateKey::random(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_interface_addrs(move || {
                calls.fetch_add(1, Ordering::Relaxed);
                ifaces.clone().map_err(std::io::Error::from)
            })
        }
        let host = || {
            vec![
                iface("lo0", "127.0.0.1", true),
                iface("lo0", "::1", true),
                iface("en0", "fe80::1", true),
                iface("en0", "192.168.50.76", true),
                iface("en0", "2001:db8:1::1", true),
                iface("en5", "169.254.10.20", true),
                iface("en7", "192.168.60.5", false),
                iface("utun4", "100.101.102.103", true),
                iface("zt0", "10.147.17.5", true),
            ]
        };

        // Wildcard bind: the usable LAN address on the bound port, nothing else local. A bogus
        // peer-reported reflexive (`0.0.0.0`) is dropped too; a real one is kept.
        let calls = Arc::new(AtomicUsize::new(0));
        let sock = bind_with_ifaces("0.0.0.0:0", Ok(host()), calls.clone()).await;
        let port = sock.local_addr().unwrap().port();
        {
            let mut r = sock.reflexive.lock().unwrap();
            r.insert("0.0.0.0:41642".parse().unwrap());
            r.insert("203.0.113.5:51000".parse().unwrap());
        }
        let eps = sock.self_endpoints();
        let locals: Vec<SocketAddr> = eps
            .iter()
            .filter(|e| e.ty == SelfEndpointType::Local)
            .map(|e| e.addr)
            .collect();
        assert_eq!(
            locals,
            [SocketAddr::new("192.168.50.76".parse().unwrap(), port)],
            "{eps:?}"
        );
        assert!(!eps.iter().any(|e| unusable(&e.addr)), "{eps:?}");
        assert!(
            eps.iter().any(|e| e.ty == SelfEndpointType::Stun
                && e.addr == "203.0.113.5:51000".parse().unwrap()),
            "{eps:?}"
        );

        // The CallMeMaybe a peer decrypts carries exactly that set.
        let peer = DiscoPrivateKey::random();
        let mut frame = sock.seal_call_me_maybe(&peer.public_key()).unwrap();
        match disco::open(&peer, &mut frame).unwrap() {
            Inbound::CallMeMaybe { endpoints, .. } => {
                let want: Vec<SocketAddr> = eps.iter().map(|e| e.addr).collect();
                assert_eq!(endpoints, want);
                assert!(!endpoints.iter().any(unusable), "{endpoints:?}");
            }
            other => panic!("expected CallMeMaybe, got {other:?}"),
        }

        // Only loopback and IPv4 link-local: Go's fallback offers the link-local address.
        let only_link_local = vec![
            iface("lo0", "127.0.0.1", true),
            iface("en0", "169.254.10.20", true),
        ];
        let sock = bind_with_ifaces("0.0.0.0:0", Ok(only_link_local), calls.clone()).await;
        let port = sock.local_addr().unwrap().port();
        let addrs: Vec<SocketAddr> = sock.self_endpoints().iter().map(|e| e.addr).collect();
        assert_eq!(
            addrs,
            [SocketAddr::new("169.254.10.20".parse().unwrap(), port)]
        );

        // Enumeration failure: no local candidate, and still never the wildcard.
        let failed = Err(std::io::Error::other("getifaddrs failed"));
        let sock = bind_with_ifaces("0.0.0.0:0", failed, calls.clone()).await;
        let eps = sock.self_endpoints();
        assert!(eps.is_empty(), "{eps:?}");

        // A concrete bind offers only its own address and never reads the interfaces.
        let calls = Arc::new(AtomicUsize::new(0));
        let sock = bind_with_ifaces("127.0.0.1:0", Ok(host()), calls.clone()).await;
        let addrs: Vec<SocketAddr> = sock.self_endpoints().iter().map(|e| e.addr).collect();
        assert_eq!(addrs, [sock.local_addr().unwrap()]);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn seal_call_me_maybe_carries_self_endpoints() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();

        let a = MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap();
        let a_addr = a.local_addr().unwrap();

        // Seal a CallMeMaybe addressed to B and confirm B can open it and sees A's local endpoint.
        let mut frame = a.seal_call_me_maybe(&b_disco.public_key()).unwrap();
        assert!(
            disco::looks_like_disco(&frame),
            "sealed call-me-maybe must demux as disco"
        );

        match disco::open(&b_disco, &mut frame).unwrap() {
            Inbound::CallMeMaybe { sender, endpoints } => {
                assert_eq!(sender, a_disco.public_key(), "sender is A's disco key");
                assert!(
                    endpoints.contains(&a_addr),
                    "call-me-maybe carries A's local endpoint: {endpoints:?}"
                );
            }
            other => panic!("expected CallMeMaybe, got {other:?}"),
        }
    }

    /// `self_endpoints` lists the port mapping first, then STUN, STUN4LocalPort and
    /// local, de-duplicated by address with the higher-priority kind winning; the STUN facts keep
    /// a reflexive address that equals the port mapping.
    #[tokio::test]
    async fn self_endpoints_priority_and_dedup() {
        let sock = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let local = sock.local_addr().unwrap();
        let pm: SocketAddr = "203.0.113.7:41641".parse().unwrap();
        let other: SocketAddr = "203.0.113.7:50000".parse().unwrap();
        lock(&sock.reflexive).insert(pm);
        lock(&sock.reflexive).insert(other);
        sock.set_portmapped(Some((pm, Instant::now() + Duration::from_secs(60))));
        let (eps, stun) = sock.self_endpoints_with_stun();
        let types: Vec<SelfEndpointType> = eps.iter().map(|e| e.ty).collect();
        assert_eq!(eps[0].addr, pm);
        assert_eq!(eps[0].ty, SelfEndpointType::PortMapped);
        assert_eq!(eps.iter().filter(|e| e.addr == pm).count(), 1, "{eps:?}");
        assert!(
            eps.iter()
                .any(|e| e.addr == other && e.ty == SelfEndpointType::Stun)
        );
        assert_eq!(*types.last().unwrap(), SelfEndpointType::Local);
        assert_eq!(eps.last().unwrap().addr, local);
        // Priority: no lower kind before a higher one.
        let rank = |t: &SelfEndpointType| match t {
            SelfEndpointType::PortMapped => 0,
            SelfEndpointType::Stun => 1,
            SelfEndpointType::Stun4LocalPort => 2,
            SelfEndpointType::Local => 3,
        };
        assert!(
            types.windows(2).all(|w| rank(&w[0]) <= rank(&w[1])),
            "{types:?}"
        );
        // Both reflexive addresses are still STUN evidence.
        assert_eq!(stun.len(), 2);
        assert!(stun.contains(&pm));
        // The CallMeMaybe gate's candidate list carries the port mapping too.
        let b = DiscoPrivateKey::random();
        let mut frame = sock.seal_call_me_maybe(&b.public_key()).unwrap();
        match disco::open(&b, &mut frame).unwrap() {
            Inbound::CallMeMaybe { endpoints, .. } => assert_eq!(endpoints[0], pm),
            other => panic!("expected CallMeMaybe, got {other:?}"),
        }
    }

    /// The port mapping drops out once its trust ends, and a rebind clears it at once.
    #[tokio::test]
    async fn portmapped_endpoint_expires_and_rebind_clears_it() {
        let sock = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let pm: SocketAddr = "203.0.113.7:41641".parse().unwrap();
        sock.set_portmapped(Some((pm, Instant::now())));
        assert!(sock.portmapped().is_none(), "expired");
        assert!(sock.self_endpoints().iter().all(|e| e.addr != pm));
        sock.set_portmapped(Some((pm, Instant::now() + Duration::from_secs(60))));
        assert_eq!(sock.portmapped(), Some(pm));
        sock.rebind().await.unwrap();
        assert!(sock.portmapped().is_none(), "rebind clears it");
        sock.set_portmapped(Some((pm, Instant::now() + Duration::from_secs(60))));
        sock.set_portmapped(None);
        assert!(
            sock.self_endpoints()
                .iter()
                .all(|e| e.ty != SelfEndpointType::PortMapped)
        );
    }

    #[tokio::test]
    async fn send_without_path_is_no_path_error() {
        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let unknown = DiscoPrivateKey::random().public_key();
        let err = a.send_wireguard(&unknown, b"x").await.unwrap_err();
        assert!(matches!(err, Error::NoPath), "got {err:?}");

        // The batch path and the transport report it too, not a silent success: the runtime
        // moves the peer to DERP at once on it instead of at its next route rebuild.
        let err = a
            .send_wireguard_batch(&unknown, &[b"x", b"y"])
            .await
            .unwrap_err();
        assert!(matches!(err, Error::NoPath), "got {err:?}");
        let transport = DirectTransport::new(Arc::new(a));
        let err = transport
            .send([(unknown, vec![PacketMut::from(&b"x"[..])])])
            .await
            .unwrap_err();
        assert!(matches!(err, Error::NoPath), "got {err:?}");
    }

    /// Go keeps sending to a peer's last direct address once its trust lapses, with a copy over
    /// DERP (`endpoint.go:635-652,1150-1200`). The strict send still reports `NoPath`, so the
    /// runtime moves the peer, but the batch that found the lapse still reaches the old address.
    /// The untrusted send carries the UDP half and never reports `NoPath`; with no address left it
    /// sends nothing.
    #[tokio::test]
    async fn a_lapsed_direct_path_still_carries_the_udp_half() {
        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let b = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
        let b_addr = b.local_addr().unwrap();
        let peer = DiscoPrivateKey::random().public_key();
        let recv = |n: usize| {
            let b = &b;
            async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 64];
                for _ in 0..n {
                    let (len, _) =
                        tokio::time::timeout(Duration::from_secs(2), b.recv_from(&mut buf))
                            .await
                            .expect("datagram arrives")
                            .unwrap();
                    got.push(buf[..len].to_vec());
                }
                got
            }
        };

        a.confirm_direct_path_for_test(peer, b_addr);
        assert_eq!(a.untrusted_addr(&peer), None, "trusted");
        a.lapse_direct_trust_for_test(&peer);
        assert!(!a.has_send_path(&peer));
        assert_eq!(a.untrusted_addr(&peer), Some((b_addr, None)));

        let err = a.send_wireguard(&peer, b"strict").await.unwrap_err();
        assert!(matches!(err, Error::NoPath), "got {err:?}");

        let mut derp = a.subscribe_derp_handoff(4);
        let err = a
            .send_wireguard_batch(&peer, &[b"x", b"y"])
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::NoPath),
            "the route layer is still told"
        );
        assert_eq!(recv(2).await, vec![b"x".to_vec(), b"y".to_vec()]);
        let (to, pkts) = derp.try_recv().expect("the same send goes over DERP");
        assert_eq!(to, peer);
        assert_eq!(
            pkts.iter().map(|p| p.as_ref().to_vec()).collect::<Vec<_>>(),
            vec![b"x".to_vec(), b"y".to_vec()]
        );

        a.send_wireguard_untrusted(&peer, &[b"z"]).await.unwrap();
        assert_eq!(recv(1).await, vec![b"z".to_vec()]);

        // Trust regained: the copy follows the trusted path.
        a.confirm_direct_path_for_test(peer, b_addr);
        a.send_wireguard_untrusted(&peer, &[b"t"]).await.unwrap();
        assert_eq!(recv(1).await, vec![b"t".to_vec()]);

        // No address at all: the untrusted copy sends nothing and reports nothing, and a routed
        // send still reaches DERP.
        let unknown = DiscoPrivateKey::random().public_key();
        assert_eq!(a.untrusted_addr(&unknown), None);
        a.send_wireguard_untrusted(&unknown, &[b"u"]).await.unwrap();
        assert!(a.send_wireguard_batch(&unknown, &[b"d"]).await.is_err());
        let (to, pkts) = derp.try_recv().expect("DERP still gets it");
        assert_eq!((to, pkts[0].as_ref()), (unknown, &b"d"[..]));
        let mut buf = [0u8; 8];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), b.recv_from(&mut buf))
                .await
                .is_err(),
            "nothing was sent"
        );
    }

    /// The UDP copy is optional, so it never waits for an underlay socket: with none published
    /// (a failed rebind) both the copy and the lapsed batch return at once, and the batch still
    /// goes to the DERP hand-off.
    #[tokio::test]
    async fn the_udp_copy_does_not_wait_for_a_missing_socket() {
        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let b = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
        let peer = DiscoPrivateKey::random().public_key();
        a.confirm_direct_path_for_test(peer, b.local_addr().unwrap());
        a.lapse_direct_trust_for_test(&peer);
        assert!(a.untrusted_addr(&peer).is_some());
        let mut derp = a.subscribe_derp_handoff(4);
        a.sock.send_replace(None);

        tokio::time::timeout(
            Duration::from_secs(2),
            a.send_wireguard_untrusted(&peer, &[b"z"]),
        )
        .await
        .expect("the copy does not wait for a socket")
        .unwrap();
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            a.send_wireguard_batch(&peer, &[b"x"]),
        )
        .await
        .expect("the lapsed batch does not wait for a socket")
        .unwrap_err();
        assert!(matches!(err, Error::NoPath), "got {err:?}");
        let (to, pkts) = derp.try_recv().expect("the batch goes over DERP");
        assert_eq!((to, pkts[0].as_ref()), (peer, &b"x"[..]));
    }

    /// The same for a lapsed peer-relay path: Go's `bestAddr` can be a relay address, and an
    /// untrusted one still gets each packet next to DERP (`endpoint.go:635-652`), framed for the
    /// relay. It stops with a rebind.
    #[tokio::test]
    async fn a_lapsed_relay_path_still_carries_the_udp_half() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x71);
        let peer = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;
        while sends.try_recv().is_ok() {}
        assert_eq!(a.untrusted_addr(&peer), None, "trusted");

        a.lapse_relay_trust_for_test(&peer);
        assert!(!a.has_send_path(&peer));
        assert_eq!(a.untrusted_addr(&peer), Some((fx.addr, Some(fx.vni))));

        let mut derp = a.subscribe_derp_handoff(4);
        let err = a.send_wireguard_batch(&peer, &[b"x"]).await.unwrap_err();
        assert!(matches!(err, Error::NoPath), "got {err:?}");
        let framed = |data: &[u8]| {
            (
                fx.addr,
                disco::geneve_encap_wireguard(fx.vni, data).to_vec(),
            )
        };
        let (to, wire) = sends.try_recv().expect("the relay gets the lapsed batch");
        assert_eq!((to, wire.to_vec()), framed(b"x"));
        let (to, pkts) = derp.try_recv().expect("the same send goes over DERP");
        assert_eq!((to, pkts[0].as_ref()), (peer, &b"x"[..]));

        a.send_wireguard_untrusted(&peer, &[b"z"]).await.unwrap();
        let (to, wire) = sends.try_recv().expect("the relay gets the copy");
        assert_eq!((to, wire.to_vec()), framed(b"z"));

        a.rebind().await.unwrap();
        while sends.try_recv().is_ok() {}
        assert_eq!(a.untrusted_addr(&peer), None);
        a.send_wireguard_untrusted(&peer, &[b"n"]).await.unwrap();
        assert!(sends.try_recv().is_err(), "nothing after a rebind");
    }

    /// A reply on a UDP path goes to the address in the path, framed for the relay if it is one, and
    /// not to the best path. That one stays as it is, also when the send fails. A path that is gone, a
    /// VNI that is not the peer's and a path that is not UDP get nothing.
    #[tokio::test]
    async fn a_reply_goes_to_the_path_and_not_to_the_best_one() {
        let our_disco = DiscoPrivateKey::random();
        let (a, mut sends) = relay_client(&our_disco).await;
        let peer = DiscoPrivateKey::random().public_key();
        let bind = || tokio::net::UdpSocket::bind(localhost());
        let (best, other, relay) = (
            bind().await.unwrap(),
            bind().await.unwrap(),
            bind().await.unwrap(),
        );
        let addr = |s: &tokio::net::UdpSocket| s.local_addr().unwrap();
        a.confirm_relay_path_for_test(peer, addr(&relay), 7);
        a.confirm_direct_path_for_test(peer, addr(&best));
        lock(&a.addr_to_disco).insert(addr(&other), peer);
        let recv = async |s: &tokio::net::UdpSocket| {
            let mut buf = [0u8; 64];
            let got = tokio::time::timeout(Duration::from_secs(5), s.recv_from(&mut buf)).await;
            buf[..got.expect("a datagram").unwrap().0].to_vec()
        };
        let silent = async |s: &tokio::net::UdpSocket| {
            let mut buf = [0u8; 64];
            let got = tokio::time::timeout(Duration::from_millis(50), s.recv_from(&mut buf)).await;
            assert!(got.is_err(), "nothing more");
        };
        let relayed = |relay, vni| Path::PeerRelay { relay, vni };

        a.send_on_path(Path::Direct(addr(&other)), b"d")
            .await
            .unwrap();
        assert_eq!(recv(&other).await, b"d");
        a.send_on_path(relayed(addr(&relay), 7), b"r")
            .await
            .unwrap();
        assert_eq!(
            recv(&relay).await,
            disco::geneve_encap_wireguard(7, b"r").to_vec()
        );
        assert_eq!(sends.try_recv().unwrap().0, addr(&relay));

        let gone = bind().await.unwrap();
        for path in [
            Path::Direct(addr(&gone)),
            Path::Direct(addr(&relay)),
            relayed(addr(&relay), 8),
            relayed(addr(&other), 7),
            Path::Authenticated(ts_transport::UnderlayTransportId(1)),
        ] {
            let err = a.send_on_path(path, b"x").await.unwrap_err();
            assert!(matches!(err, Error::NoPath), "{path:?}: {err:?}");
        }

        // An error on the best address does not count against it.
        lock(&a.unreachable).insert(addr(&best));
        let err = a
            .send_on_path(Path::Direct(addr(&best)), b"x")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        assert_eq!(a.best_addr(&peer), Some(addr(&best)));
        assert_eq!(a.relay_path(&peer), Some((addr(&relay), 7)));

        // With no socket the reply is dropped at once.
        a.sock.send_replace(None);
        let sent = a.send_on_path(Path::Direct(addr(&other)), b"x");
        tokio::time::timeout(Duration::from_secs(2), sent)
            .await
            .expect("no wait for a socket")
            .unwrap();
        for s in [&best, &other, &relay, &gone] {
            silent(s).await;
        }
    }

    /// A relay may send from an address that this node must not send to, also in its IPv4-mapped form.
    /// Its data counts, but it gets no reply there.
    #[tokio::test]
    async fn no_reply_goes_to_a_forbidden_relay_source() {
        let sock = sock_with_ipv6(true).await;
        assert!(sock.sends_ipv6());
        let mut sends = sock.tap_relay_sends();
        for relay in [
            "127.0.0.1:40013",
            "[::ffff:127.0.0.1]:40013",
            "169.254.1.1:40013",
            "[::ffff:169.254.1.1]:40013",
        ] {
            let relay = relay.parse().unwrap();
            let peer = DiscoPrivateKey::random().public_key();
            sock.confirm_relay_path_for_test(peer, relay, 3);
            let path = Path::PeerRelay { relay, vni: 3 };
            let sent = sock.send_on_path(path, b"x").await;
            assert!(matches!(sent, Err(Error::NoPath)), "{relay}: {sent:?}");
            assert!(sends.try_recv().is_err(), "{relay}");
        }
    }

    /// A cookie reply comes back from the address that the initiation went to. It is accepted from each
    /// address that this node sends a peer's packets to, trusted or not.
    #[tokio::test]
    async fn a_cookie_reply_is_accepted_from_every_address_that_is_sent_to() {
        let (sock, _sends) = relay_client(&DiscoPrivateKey::random()).await;
        let peer = DiscoPrivateKey::random().public_key();
        let direct: SocketAddr = "127.0.0.1:40012".parse().unwrap();
        let relay: SocketAddr = "127.0.0.1:40013".parse().unwrap();
        let mut reply = [0u8; 64];
        reply[0] = 3;
        let accepted = async |wire: Vec<u8>, from| {
            let got = sock.demux_datagram((PacketMut::from(wire), from)).await;
            let got = got.unwrap().expect("the reply is accepted");
            assert_eq!((got.from_disco, got.data.as_ref()), (peer, &reply[..]));
        };

        sock.confirm_direct_path_for_test(peer, direct);
        assert_eq!(sock.best_addr(&peer), Some(direct));
        accepted(reply.to_vec(), direct).await;
        sock.lapse_direct_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((direct, None)));
        accepted(reply.to_vec(), direct).await;

        let framed = disco::geneve_encap_wireguard(3, &reply);
        sock.confirm_relay_path_for_test(peer, relay, 3);
        assert_eq!(sock.relay_path(&peer), Some((relay, 3)));
        accepted(framed.to_vec(), relay).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        sock.lapse_relay_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((relay, Some(3))));
        accepted(framed.to_vec(), relay).await;
    }

    /// With both a direct and a relay path lapsed, only the one trusted last gets the copy: Go has
    /// a single `bestAddr`.
    #[tokio::test]
    async fn the_path_trusted_last_gets_the_untrusted_copy() {
        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let peer = DiscoPrivateKey::random().public_key();
        let direct: SocketAddr = "127.0.0.1:40012".parse().unwrap();
        let relay: SocketAddr = "127.0.0.1:40013".parse().unwrap();
        a.confirm_direct_path_for_test(peer, direct);
        a.confirm_relay_path_for_test(peer, relay, 3);

        a.lapse_direct_trust_for_test(&peer);
        tokio::time::sleep(Duration::from_millis(5)).await;
        a.lapse_relay_trust_for_test(&peer);
        assert_eq!(a.untrusted_addr(&peer), Some((relay, Some(3))));

        a.confirm_direct_path_for_test(peer, direct);
        tokio::time::sleep(Duration::from_millis(5)).await;
        a.lapse_direct_trust_for_test(&peer);
        assert_eq!(a.untrusted_addr(&peer), Some((direct, None)));
    }

    #[tokio::test]
    async fn removing_the_last_direct_address_does_not_revive_an_older_relay() {
        let (sock, _) = relay_client(&DiscoPrivateKey::random()).await;
        let fx = RelayFixture::new(3);
        let peer = fx.peer.public_key();
        let direct = "127.0.0.1:40012".parse().unwrap();
        sock.confirm_relay_path_for_test(peer, fx.addr, fx.vni);
        lapse_relay(&sock, &fx, 9);
        sock.set_netmap_endpoints(peer, [direct]);
        sock.confirm_direct_path_for_test(peer, direct);
        sock.lapse_direct_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((direct, None)));

        sock.set_netmap_endpoints(peer, []);
        assert_eq!(sock.untrusted_addr(&peer), None);
        sock.confirm_relay_path_for_test(peer, fx.addr, fx.vni);
        sock.lapse_relay_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((fx.addr, Some(fx.vni))));
    }

    #[tokio::test]
    async fn a_late_direct_error_keeps_a_more_recent_lapsed_relay() {
        let (sock, _) = relay_client(&DiscoPrivateKey::random()).await;
        let fx = RelayFixture::new(3);
        let peer = fx.peer.public_key();
        let direct = "127.0.0.1:40012".parse().unwrap();
        sock.confirm_direct_path_for_test(peer, direct);
        lapse_direct(&sock, &peer, direct, 9);
        sock.confirm_relay_path_for_test(peer, fx.addr, fx.vni);
        sock.lapse_relay_trust_for_test(&peer);
        lock(&sock.unreachable).insert(direct);
        assert!(sock.send_direct(&peer, direct, b"x").await.is_err());
        assert_eq!(sock.untrusted_addr(&peer), Some((fx.addr, Some(fx.vni))));
    }

    #[tokio::test]
    async fn a_bad_relay_does_not_revive_an_older_direct_address() {
        let (sock, _) = relay_client(&DiscoPrivateKey::random()).await;
        let fx = RelayFixture::new(3);
        let peer = fx.peer.public_key();
        let direct = "127.0.0.1:40012".parse().unwrap();
        sock.confirm_direct_path_for_test(peer, direct);
        lapse_direct(&sock, &peer, direct, 9);
        sock.confirm_relay_path_for_test(peer, fx.addr, fx.vni);
        sock.lapse_relay_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((fx.addr, Some(fx.vni))));
        lock(&sock.unreachable).insert(fx.addr);
        assert!(
            sock.send_via_relay(&peer, fx.addr, fx.vni, b"x")
                .await
                .is_err()
        );
        assert_eq!(sock.untrusted_addr(&peer), None);

        // A late error cannot displace a more recent direct address.
        sock.confirm_direct_path_for_test(peer, direct);
        sock.lapse_direct_trust_for_test(&peer);
        lapse_relay(&sock, &fx, 10);
        assert!(
            sock.send_via_relay(&peer, fx.addr, fx.vni, b"y")
                .await
                .is_err()
        );
        assert_eq!(sock.untrusted_addr(&peer), Some((direct, None)));
    }

    #[tokio::test]
    async fn a_relay_ping_timeout_does_not_revive_an_older_direct_address() {
        let (sock, _) = relay_client(&DiscoPrivateKey::random()).await;
        let fx = RelayFixture::new(3);
        let peer = fx.peer.public_key();
        let direct = "127.0.0.1:40012".parse().unwrap();
        sock.confirm_direct_path_for_test(peer, direct);
        lapse_direct(&sock, &peer, direct, 9);
        sock.confirm_relay_path_for_test(peer, fx.addr, fx.vni);
        sock.lapse_relay_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((fx.addr, Some(fx.vni))));
        {
            let mut paths = lock(&sock.relay_paths);
            let path = paths.get_mut(&peer).unwrap();
            let now = Instant::now();
            assert!(path.note_ping_sent([10; 12], fx.addr, now));
            assert_eq!(paths.last_addr(&peer, now + Duration::from_secs(5)), None);
        }
        assert_eq!(sock.untrusted_addr(&peer), None);
    }

    #[tokio::test]
    async fn a_direct_ping_timeout_does_not_revive_an_older_relay() {
        let (sock, _) = relay_client(&DiscoPrivateKey::random()).await;
        let fx = RelayFixture::new(3);
        let peer = fx.peer.public_key();
        let direct = "127.0.0.1:40012".parse().unwrap();
        sock.confirm_relay_path_for_test(peer, fx.addr, fx.vni);
        lapse_relay(&sock, &fx, 9);
        sock.confirm_direct_path_for_test(peer, direct);
        sock.lapse_direct_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((direct, None)));
        {
            let mut paths = lock(&sock.paths);
            let path = paths.get_mut(&peer).unwrap();
            let now = Instant::now();
            path.note_ping_sent([10; 12], direct, now);
            assert_eq!(path.untrusted_best_addr(now + Duration::from_secs(5)), None);
        }
        assert_eq!(sock.untrusted_addr(&peer), None);
        sock.confirm_relay_path_for_test(peer, fx.addr, fx.vni);
        sock.lapse_relay_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((fx.addr, Some(fx.vni))));
    }

    // Go clears the single bestAddr on EHOSTUNREACH (endpoint.go:1887-1898).
    #[tokio::test]
    async fn a_bad_direct_address_does_not_revive_an_older_relay() {
        let (sock, mut sends) = relay_client(&DiscoPrivateKey::random()).await;
        let fx = RelayFixture::new(3);
        let peer = fx.peer.public_key();
        let direct = "127.0.0.1:40012".parse().unwrap();
        let relay = fx.addr;
        sock.confirm_relay_path_for_test(peer, relay, 3);
        lapse_relay(&sock, &fx, 9);
        sock.confirm_direct_path_for_test(peer, direct);
        sock.lapse_direct_trust_for_test(&peer);
        assert_eq!(sock.untrusted_addr(&peer), Some((direct, None)));
        lock(&sock.unreachable).insert(direct);
        let mut derp = sock.subscribe_derp_handoff(1);
        assert!(matches!(
            sock.send_wireguard_batch(&peer, &[b"x", b"y"]).await,
            Err(Error::NoPath)
        ));
        assert_eq!(derp.try_recv().unwrap().1.len(), 2);
        assert!(
            sends.try_recv().is_err(),
            "no second packet on the older relay"
        );
        assert_eq!(sock.untrusted_addr(&peer), None);

        // A direct send that fails after a relay was confirmed leaves it alone.
        sock.confirm_direct_path_for_test(peer, direct);
        sock.confirm_relay_path_for_test(peer, relay, 3);
        assert!(sock.send_direct(&peer, direct, b"z").await.is_err());
        assert_eq!(sock.relay_path(&peer), Some((relay, 3)));
    }

    /// A trusted peer-relay path wins over a lapsed direct address, as it does for a send.
    #[tokio::test]
    async fn a_trusted_relay_path_hides_the_lapsed_direct_address() {
        let a = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let peer = DiscoPrivateKey::random().public_key();
        let direct: SocketAddr = "127.0.0.1:40010".parse().unwrap();
        a.confirm_direct_path_for_test(peer, direct);
        a.lapse_direct_trust_for_test(&peer);
        assert_eq!(a.untrusted_addr(&peer), Some((direct, None)));
        a.confirm_relay_path_for_test(peer, "127.0.0.1:40011".parse().unwrap(), 3);
        assert!(a.has_send_path(&peer));
        assert_eq!(a.untrusted_addr(&peer), None);
    }

    /// Drive the full `UnderlayTransport` surface: A confirms a direct path to B (via the
    /// `DirectTransport` recv pump answering pings), then `send` carries WireGuard data that
    /// B's `recv` yields, keyed by A's disco key.
    #[tokio::test]
    async fn direct_transport_send_recv_roundtrip() {
        use ts_transport::{BatchRecvIter, UnderlayTransport};

        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_node = ts_keys::NodePrivateKey::random().public_key();

        let a_sock = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap(),
        );
        // b_sock receives A's pings via its DirectTransport pump; it needs a verifier or it now
        // fails closed. Allow-all keeps the path opening (binding check covered separately).
        let b_sock = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );
        let a_addr = a_sock.local_addr().unwrap();
        let b_addr = b_sock.local_addr().unwrap();

        // Loopback is rejected by the production filter; seed both directions via the test-only
        // unfiltered seam so the real ping/pong/data path is exercised over loopback.
        b_sock.add_peer_endpoints_unfiltered(a_disco.public_key(), [a_addr]);

        // Wrap both in DirectTransport: each spawns a recv pump that answers pings/pongs.
        let a_xport = DirectTransport::new(a_sock.clone());
        let b_xport = DirectTransport::new(b_sock);

        // A learns B's endpoint and pings it; the pumps confirm the path.
        a_sock.add_peer_endpoints_unfiltered(b_disco.public_key(), [b_addr]);
        a_sock.note_peer_activity(&b_disco.public_key(), Instant::now());
        a_sock.send_pings().await.unwrap();

        let confirm = async {
            loop {
                if a_sock.best_addr(&b_disco.public_key()).is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), confirm)
            .await
            .expect("timed out waiting for path confirmation");

        // Send WireGuard data through the transport, keyed by B's disco key.
        let pkt = PacketMut::from(&b"hello-transport"[..]);
        a_xport
            .send([(b_disco.public_key(), vec![pkt])])
            .await
            .unwrap();

        // B's transport recv yields the datagram, attributed to A's disco key.
        let batch = tokio::time::timeout(std::time::Duration::from_secs(2), b_xport.recv())
            .await
            .expect("timed out waiting for transport recv");

        let mut got = batch.batch_iter();
        let (from, pkts) = got.next().expect("expected one batch entry").unwrap();
        assert_eq!(from, a_disco.public_key());
        let data: Vec<_> = pkts.into_iter().collect();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0].as_ref(), b"hello-transport");

        // A peer with no trusted path does not stop the batch: B still gets its packet, and the
        // send reports `NoPath` for the other peer.
        let unknown = DiscoPrivateKey::random().public_key();
        let err = a_xport
            .send([
                (unknown, vec![PacketMut::from(&b"lost"[..])]),
                (b_disco.public_key(), vec![PacketMut::from(&b"after"[..])]),
            ])
            .await
            .unwrap_err();
        assert!(matches!(err, Error::NoPath), "got {err:?}");
        let batch = tokio::time::timeout(std::time::Duration::from_secs(2), b_xport.recv())
            .await
            .expect("B's packet after the no-path peer was not sent");
        let (_, pkts) = batch.batch_iter().next().unwrap().unwrap();
        let data: Vec<_> = pkts.into_iter().collect();
        assert_eq!(data[0].as_ref(), b"after");
    }

    /// With NO binding verifier installed the socket fails closed: an inbound disco ping is
    /// dropped (no pong, no learned candidate). This is the safe default for a misconfigured or
    /// netmap-less construction — a peer must not open a direct path we can't authenticate.
    #[tokio::test]
    async fn no_verifier_fails_closed_on_ping() {
        let a_disco = DiscoPrivateKey::random();
        let b_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_node = ts_keys::NodePrivateKey::random().public_key();

        // B has no verifier -> must fail closed.
        let b = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap(),
        );
        let b_addr = b.local_addr().unwrap();

        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap(),
        );
        let tx = disco::random_tx_id();
        let ping = disco::seal_ping(&a_disco, a_node, &b_disco.public_key(), tx).unwrap();

        let b_pump = b.clone();
        let pump = tokio::spawn(async move { while let Ok(Some(_)) = b_pump.recv_data().await {} });

        a.sock().await.send_to(&ping, b_addr).await.unwrap();

        // A must not receive a pong: B fails closed without a verifier.
        let mut buf = vec![0u8; RECV_BUF];
        let got = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            a.sock().await.recv_from(&mut buf),
        )
        .await;
        assert!(
            got.is_err(),
            "no-verifier socket must not pong (got {got:?})"
        );

        let a_addr = a.local_addr().unwrap();
        assert!(
            b.paths.lock().unwrap().get(&a_disco.public_key()).is_none(),
            "no candidate path should be learned without a verifier"
        );
        assert!(
            !b.addr_to_disco.lock().unwrap().contains_key(&a_addr),
            "no attribution should be learned without a verifier"
        );

        pump.abort();
    }

    /// Go `endpoint.handleCallMeMaybe`: a `CallMeMaybe` relayed over DERP pings the sender's
    /// candidates at once even when there has been no traffic with it. It does not count as
    /// traffic, though, so it starts no heartbeat and the idle peer is not pinged again afterwards.
    #[tokio::test]
    async fn an_inbound_call_me_maybe_pings_an_idle_peer_without_starting_its_heartbeat() {
        let peer_disco = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let peer = peer_disco.public_key();
        let recv_disco = DiscoPrivateKey::random();
        let recv = MagicSock::bind(
            localhost(),
            recv_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .with_binding_verifier(allow_all());

        // A netmap endpoint on loopback, where a sink sees the pings. The CallMeMaybe itself
        // advertises nothing, so every probe stays on loopback.
        let sink = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
        recv.set_netmap_endpoints(peer, [sink.local_addr().unwrap()]);
        let start = Instant::now();
        assert!(
            !recv.is_peer_active(&peer, start),
            "precondition: no traffic with the peer"
        );

        let mut cmm =
            disco::seal_call_me_maybe(&peer_disco, &recv_disco.public_key(), &[]).unwrap();
        assert_eq!(
            recv.handle_relayed_disco(&mut cmm, derp_src_of(peer_node))
                .await,
            RelayedDisco::Consumed
        );

        let mut buf = [0u8; 1500];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
            .await
            .expect("an inbound CallMeMaybe must ping an idle peer at once")
            .unwrap();
        assert!(
            matches!(
                disco::open(&peer_disco, &mut buf[..n]).unwrap(),
                Inbound::Ping { .. }
            ),
            "the sink must receive a disco ping"
        );

        // Two minutes of pinger ticks after the CallMeMaybe send nothing more.
        for secs in (2..=120).step_by(2) {
            let now = start + Duration::from_secs(secs);
            assert_eq!(
                recv.send_pings_at(now).await.unwrap(),
                0,
                "a CallMeMaybe must not start a heartbeat for an idle peer ({secs}s later)"
            );
        }
        assert!(
            !recv.is_peer_active(&peer, start),
            "a CallMeMaybe is not traffic with the peer"
        );
    }

    /// A DERP-borne CallMeMaybe is bound to the node whose DERP connection delivered it, not merely
    /// to netmap membership.
    ///
    /// Peer A's sealed frame is replayed down peer B's connection — both are members, so a
    /// membership-only gate would accept it — and nothing is learned. The *same bytes* delivered
    /// under A's own node key are accepted and A's endpoint is learned, so the refusal is the
    /// binding and not some unrelated rejection. This is Go's "from peer via DERP whose netmap
    /// discokey != disco source" (`Conn.handleDiscoMessage`), reached via `endpointForNodeKey` +
    /// `endpoint.checkAndUpdateDiscoKey`.
    ///
    /// A stranger disco key — one bound to no node at all — is refused by the same call.
    #[tokio::test]
    async fn relayed_call_me_maybe_is_bound_to_the_derp_sender() {
        let a_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_node = ts_keys::NodePrivateKey::random().public_key();
        let stranger_disco = DiscoPrivateKey::random();
        let recv_disco = DiscoPrivateKey::random();
        let recv_node = ts_keys::NodePrivateKey::random().public_key();

        // The netmap binds A's disco key to A's node key, and nothing else. B is a member too (it
        // has a node key the DERP server knows), but no disco key of B's appears here — which is
        // precisely why a frame sealed by A must not be honoured on B's connection.
        let a_pub = a_disco.public_key();
        let verifier: BindingVerifier = Arc::new(
            move |disco: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
                *disco == a_pub && claimed == Some(&a_node)
            },
        );

        let recv = Arc::new(
            MagicSock::bind(localhost(), recv_disco.clone(), recv_node)
                .await
                .unwrap()
                .with_binding_verifier(verifier),
        );

        let public_ep: SocketAddr = "203.0.113.40:41641".parse().unwrap();
        let sealed_by_a =
            disco::seal_call_me_maybe(&a_disco, &recv_disco.public_key(), &[public_ep]).unwrap();

        // Delivered on B's DERP connection: the sealing disco key is not one of B's, so nothing is
        // learned even though the frame itself is perfectly valid.
        let mut wrong_sender = sealed_by_a.clone();
        assert_eq!(
            recv.handle_relayed_disco(&mut wrong_sender, derp_src_of(b_node))
                .await,
            RelayedDisco::Consumed,
            "frame is disco, must be consumed"
        );
        assert!(
            recv.candidate_addrs(&a_pub).is_empty(),
            "a CallMeMaybe sealed by A but delivered from B's node key must learn nothing"
        );

        // A stranger disco key bound to no node is refused the same way.
        let mut stranger_frame =
            disco::seal_call_me_maybe(&stranger_disco, &recv_disco.public_key(), &[public_ep])
                .unwrap();
        assert_eq!(
            recv.handle_relayed_disco(&mut stranger_frame, derp_src_of(a_node))
                .await,
            RelayedDisco::Consumed,
            "frame is disco, must be consumed"
        );
        assert!(
            recv.candidate_addrs(&stranger_disco.public_key())
                .is_empty(),
            "stranger CallMeMaybe must not be learned"
        );

        // The same bytes from A's own node key: accepted, endpoint learned.
        let mut right_sender = sealed_by_a;
        assert_eq!(
            recv.handle_relayed_disco(&mut right_sender, derp_src_of(a_node))
                .await,
            RelayedDisco::Consumed,
            "frame is disco, must be consumed"
        );
        assert_eq!(
            recv.candidate_addrs(&a_pub),
            vec![public_ep],
            "the same frame from A's own node key must still be learned"
        );
    }

    /// A relayed disco Ping from a bound peer is answered with a pong to its DERP source node key,
    /// echoing `127.3.3.40:<region>` as the source (upstream `handlePingLocked` over DERP) — and,
    /// because a DERP frame has no UDP source, it still learns no candidate path.
    #[tokio::test]
    async fn relayed_ping_is_ponged_without_learning_a_path() {
        let sender_disco = DiscoPrivateKey::random();
        let sender_node = ts_keys::NodePrivateKey::random().public_key();
        let recv_disco = DiscoPrivateKey::random();
        let recv_node = ts_keys::NodePrivateKey::random().public_key();

        let recv = Arc::new(
            MagicSock::bind(localhost(), recv_disco.clone(), recv_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );

        let tx = disco::random_tx_id();
        let mut ping =
            disco::seal_ping(&sender_disco, sender_node, &recv_disco.public_key(), tx).unwrap();

        let src = DerpSource {
            node_key: sender_node,
            region_id: 7,
        };
        let RelayedDisco::Reply { to, mut frame } = recv.handle_relayed_disco(&mut ping, src).await
        else {
            panic!("a relayed Ping from a bound peer must be answered");
        };
        assert_eq!(to, sender_node, "the pong goes to the DERP source node key");
        match disco::open(&sender_disco, &mut frame).unwrap() {
            Inbound::Pong {
                sender,
                tx_id,
                src: pong_src,
            } => {
                assert_eq!(sender, recv_disco.public_key());
                assert_eq!(tx_id, tx);
                assert_eq!(pong_src, "127.3.3.40:7".parse::<SocketAddr>().unwrap());
            }
            other => panic!("expected a pong, got {other:?}"),
        }
        assert!(
            recv.candidate_addrs(&sender_disco.public_key()).is_empty(),
            "a relayed Ping must not learn a candidate path"
        );
    }

    /// With no binding verifier installed a relayed Ping fails closed exactly like a direct one.
    #[tokio::test]
    async fn relayed_ping_without_verifier_is_not_ponged() {
        let sender_disco = DiscoPrivateKey::random();
        let sender_node = ts_keys::NodePrivateKey::random().public_key();
        let recv_disco = DiscoPrivateKey::random();
        let recv = MagicSock::bind(
            localhost(),
            recv_disco.clone(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let mut ping = disco::seal_ping(
            &sender_disco,
            sender_node,
            &recv_disco.public_key(),
            disco::random_tx_id(),
        )
        .unwrap();
        let src = DerpSource {
            node_key: sender_node,
            region_id: 1,
        };
        assert_eq!(
            recv.handle_relayed_disco(&mut ping, src).await,
            RelayedDisco::Consumed
        );
    }

    /// On-demand disco ping over DERP (`start_derp_ping` + `handle_relayed_disco` Pong) measures
    /// the round trip, rejects pongs from the wrong peer/region/node_key without consuming the
    /// waiter, never promotes a direct path, and frees the waiter on answer, timeout, and cancel
    /// (Go `endpoint.discoPing` / `handlePongConnLocked`, `endpoint.go:1069-1071, 1956-2018`).
    #[tokio::test]
    async fn derp_disco_ping_round_trip_rejects_mismatches_and_frees_waiters() {
        let a_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_disco = DiscoPrivateKey::random();
        let b_node = ts_keys::NodePrivateKey::random().public_key();
        let c_disco = DiscoPrivateKey::random();
        let c_node = ts_keys::NodePrivateKey::random().public_key();

        let b_pub = b_disco.public_key();
        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(move |d, n| *d == b_pub && n == Some(&b_node))),
        );
        let b = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );

        let (mut wire, waiter) = a.start_derp_ping(&b_pub, 7).unwrap();
        assert!(!a.derp_ping_waiters_is_empty());

        // B answers the DERP ping with a DERP pong.
        let RelayedDisco::Reply {
            to,
            frame: pong_wire,
        } = b
            .handle_relayed_disco(
                &mut wire,
                DerpSource {
                    node_key: a_node,
                    region_id: 7,
                },
            )
            .await
        else {
            panic!("B must answer A's relayed ping");
        };
        assert_eq!(to, a_node);

        // Wrong region does not consume the waiter.
        let mut wrong_region = pong_wire.clone();
        assert_eq!(
            a.handle_relayed_disco(
                &mut wrong_region,
                DerpSource {
                    node_key: b_node,
                    region_id: 9,
                },
            )
            .await,
            RelayedDisco::Consumed
        );
        assert!(!a.derp_ping_waiters_is_empty());

        // Wrong DERP node_key fails the binding verifier without consuming the waiter.
        let mut wrong_node = pong_wire.clone();
        assert_eq!(
            a.handle_relayed_disco(
                &mut wrong_node,
                DerpSource {
                    node_key: c_node,
                    region_id: 7,
                },
            )
            .await,
            RelayedDisco::Consumed
        );
        assert!(!a.derp_ping_waiters_is_empty());

        // Matching pong wakes the waiter and frees it, without learning a direct path.
        let mut matching = pong_wire;
        assert_eq!(
            a.handle_relayed_disco(
                &mut matching,
                DerpSource {
                    node_key: b_node,
                    region_id: 7,
                },
            )
            .await,
            RelayedDisco::Consumed
        );
        assert!(waiter.wait(Duration::from_secs(1)).await.is_some());
        assert!(a.derp_ping_waiters_is_empty());
        assert!(a.best_addr(&b_pub).is_none());

        // Timeout frees the waiter.
        let (_wire2, waiter2) = a.start_derp_ping(&c_disco.public_key(), 3).unwrap();
        assert!(!a.derp_ping_waiters_is_empty());
        assert!(waiter2.wait(Duration::from_millis(20)).await.is_none());
        assert!(a.derp_ping_waiters_is_empty());

        // Drop / cancellation frees the waiter.
        let (_wire3, waiter3) = a.start_derp_ping(&c_disco.public_key(), 3).unwrap();
        assert!(!a.derp_ping_waiters_is_empty());
        drop(waiter3);
        assert!(a.derp_ping_waiters_is_empty());
    }

    /// Dropping `MagicSock` must immediately wake pending `DerpPingWaiter`s (with `None`)
    /// rather than leaving them parked until their timeout because the waiter kept its own sender
    /// alive via `Arc`.
    #[tokio::test]
    async fn derp_ping_waiter_wakes_immediately_when_sock_dropped() {
        let a_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_disco = DiscoPrivateKey::random();
        let a = MagicSock::bind(localhost(), a_disco, a_node).await.unwrap();
        let (_wire, waiter) = a.start_derp_ping(&b_disco.public_key(), 1).unwrap();
        drop(a);
        let res = tokio::time::timeout(
            Duration::from_millis(200),
            waiter.wait(Duration::from_secs(60)),
        )
        .await
        .expect("waiter must wake promptly when MagicSock is dropped");
        assert!(res.is_none());
    }

    /// Minor: with no binding verifier installed, an inbound DERP pong must fail closed (never
    /// wake a waiter).
    #[tokio::test]
    async fn derp_pong_without_verifier_fails_closed() {
        let a_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_disco = DiscoPrivateKey::random();
        let b_node = ts_keys::NodePrivateKey::random().public_key();

        let a = MagicSock::bind(localhost(), a_disco.clone(), a_node)
            .await
            .unwrap();
        let b = MagicSock::bind(localhost(), b_disco.clone(), b_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());

        let (mut wire, waiter) = a.start_derp_ping(&b_disco.public_key(), 7).unwrap();
        let RelayedDisco::Reply { mut frame, .. } = b
            .handle_relayed_disco(
                &mut wire,
                DerpSource {
                    node_key: a_node,
                    region_id: 7,
                },
            )
            .await
        else {
            panic!("B must answer A's ping");
        };
        assert_eq!(
            a.handle_relayed_disco(
                &mut frame,
                DerpSource {
                    node_key: b_node,
                    region_id: 7,
                },
            )
            .await,
            RelayedDisco::Consumed
        );
        assert!(
            waiter.wait(Duration::from_millis(30)).await.is_none(),
            "DERP pong without binding verifier must fail closed"
        );
    }

    /// With no socket bound (a failed rebind) a send waits, and the ping still ends at its deadline.
    #[tokio::test]
    async fn ping_udp_now_ends_at_its_deadline_without_a_socket() {
        let node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), node)
            .await
            .unwrap();
        let peer = DiscoPrivateKey::random().public_key();
        sock.add_peer_endpoints_unfiltered(peer, ["127.0.0.1:9".parse().unwrap()]);
        sock.sock.send_replace(None);

        let ping = sock.ping_udp_now(&peer, Duration::from_millis(50));
        let got = tokio::time::timeout(Duration::from_secs(2), ping)
            .await
            .expect("the ping ends by itself")
            .unwrap();
        assert!(got.is_none());
        assert_eq!(sock.udp_ping_waiter_count.load(Ordering::Relaxed), 0);
    }

    /// `ping_udp_now` pings ALL direct candidates when no path is trusted (so a dead first
    /// candidate does not hide a live second candidate), and pings a trusted peer relay too
    /// (Go `endpoint.discoPing`, `endpoint.go:1073-1102`).
    #[tokio::test]
    async fn ping_udp_now_pings_all_candidates_and_trusted_peer_relay() {
        let a_disco = DiscoPrivateKey::random();
        let a_node = ts_keys::NodePrivateKey::random().public_key();
        let b_disco = DiscoPrivateKey::random();
        let b_node = ts_keys::NodePrivateKey::random().public_key();

        let a = Arc::new(
            MagicSock::bind(localhost(), a_disco.clone(), a_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );
        let b = Arc::new(
            MagicSock::bind(localhost(), b_disco.clone(), b_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );

        let dead = tokio::net::UdpSocket::bind(localhost()).await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        // Put the dead address first, B's live address second.
        a.add_peer_endpoints_unfiltered(b_disco.public_key(), [dead_addr, b_addr]);

        let a_recv = Arc::clone(&a);
        let b_recv = Arc::clone(&b);
        let pump_b = tokio::spawn(async move {
            drop(b_recv.recv_data().await);
        });
        let pump_a = tokio::spawn(async move {
            drop(a_recv.recv_data().await);
        });

        let got = a
            .ping_udp_now(&b_disco.public_key(), Duration::from_secs(2))
            .await
            .unwrap();
        assert!(
            matches!(got, Some(DiscoUdpPong::Direct { endpoint, .. }) if endpoint == b_addr),
            "second live candidate must answer even when first candidate is dead: got {got:?}"
        );
        assert_eq!(a.udp_ping_waiter_count.load(Ordering::Relaxed), 0);
        pump_b.abort();
        pump_a.abort();

        // Part 2: trusted peer relay is also probed when no direct path is trusted.
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x0A_BC_DE);
        let peer_pub = fx.peer.public_key();
        let (rc, mut sends) = relay_client(&our_disco).await;

        let mut frame = fx.call_me_maybe_via(our_disco.public_key());
        assert_eq!(
            rc.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed
        );
        let (_, wire) = sends.try_recv().expect("bind");
        let mut bind = expect_relay_frame(&wire, fx.vni, true);
        let generation = match disco::open(&fx.server, &mut bind).unwrap() {
            Inbound::BindUdpRelayEndpoint { common, .. } => common.generation,
            other => panic!("expected bind, got {other:?}"),
        };
        let mut challenge = fx.challenge(our_disco.public_key(), fx.vni, generation, 0x33);
        rc.handle_relay_disco(&mut challenge, fx.addr, fx.vni, true)
            .await;
        drop(sends.try_recv().expect("bind answer"));
        let (_, ping_wire) = sends.try_recv().expect("initial relayed ping");
        let mut init_ping = expect_relay_frame(&ping_wire, fx.vni, false);
        let init_tx = match disco::open(&fx.peer, &mut init_ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected ping, got {other:?}"),
        };
        let mut init_pong =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), init_tx, fx.addr).unwrap();
        rc.handle_relay_disco(&mut init_pong, fx.addr, fx.vni, false)
            .await;
        assert_eq!(rc.relay_path(&peer_pub), Some((fx.addr, fx.vni)));

        let rc_ping = Arc::clone(&rc);
        let ping_task = tokio::spawn(async move {
            rc_ping
                .ping_udp_now(&peer_pub, Duration::from_secs(2))
                .await
        });

        let (to, ping_wire) = tokio::time::timeout(Duration::from_secs(1), sends.recv())
            .await
            .expect("relay ping sent")
            .expect("channel open");
        assert_eq!(to, fx.addr);
        let mut rel_ping = expect_relay_frame(&ping_wire, fx.vni, false);
        let rel_tx = match disco::open(&fx.peer, &mut rel_ping).unwrap() {
            Inbound::Ping { tx_id, .. } => tx_id,
            other => panic!("expected relayed ping, got {other:?}"),
        };
        let mut rel_pong =
            disco::seal_pong(&fx.peer, &our_disco.public_key(), rel_tx, fx.addr).unwrap();
        rc.handle_relay_disco(&mut rel_pong, fx.addr, fx.vni, false)
            .await;

        let got_relay = ping_task.await.unwrap().unwrap();
        assert!(
            matches!(
                got_relay,
                Some(DiscoUdpPong::PeerRelay { endpoint, vni, .. })
                    if endpoint == fx.addr && vni == fx.vni
            ),
            "trusted peer relay must answer ping_udp_now: got {got_relay:?}"
        );
        assert_eq!(rc.udp_ping_waiter_count.load(Ordering::Relaxed), 0);
    }

    // The STUN Binding-Success wire encoders are shared from `crate::stun::test_support` so there
    // is one canonical encoder across the codec tests and these socket-level tests.
    use crate::stun::test_support::{
        encode_success_ipv4 as stun_success_v4, encode_success_ipv6 as stun_success_v6,
    };

    /// What a socket has received within a short time, without the sources.
    async fn arrived(sink: &UdpSocket) -> Option<Vec<u8>> {
        let mut buf = vec![0; 2048];
        let received = tokio::time::timeout(Duration::from_millis(500), sink.recv(&mut buf));
        let len = received.await.ok()?.unwrap();
        buf.truncate(len);
        Some(buf)
    }

    async fn dual_stack_sock(
        disco: &DiscoPrivateKey,
        settings: crate::connected::Settings,
    ) -> MagicSock {
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let bind = "[::]:0".parse().unwrap();
        MagicSock::bind_with(bind, disco.clone(), node_key, settings)
            .await
            .expect("this test needs a host with IPv6")
            .with_enable_ipv6(true)
            .with_binding_verifier(allow_all())
    }

    /// An IPv6 socket refuses a plain IPv4 destination on macOS and Windows. Every kind of send
    /// must reach an IPv4 peer from the dual-stack socket.
    #[tokio::test]
    async fn a_dual_stack_socket_reaches_an_ipv4_peer_with_every_kind_of_send() {
        let sock = dual_stack_sock(&DiscoPrivateKey::random(), Default::default()).await;
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let addr = sink.local_addr().unwrap();
        let (direct, relayed) = (
            DiscoPrivateKey::random().public_key(),
            DiscoPrivateKey::random().public_key(),
        );
        let mut failed = Vec::new();
        let mut check = async |what: &str, sent: Result<(), Error>, datagrams: usize| {
            let mut got = 0;
            while got < datagrams && arrived(&sink).await.is_some() {
                got += 1;
            }
            if sent.is_err() || got != datagrams {
                failed.push(format!("{what}: {sent:?}, {got} of {datagrams} arrived"));
            }
        };

        sock.add_peer_endpoints_unfiltered(direct, [addr]);
        let sent = sock.send_pings_to_peer_now(&direct).await.map(drop);
        check("discovery ping", sent, 1).await;
        sock.confirm_direct_path_for_test(direct, addr);
        let sent = sock.send_wireguard(&direct, b"one").await;
        check("WireGuard packet", sent, 1).await;
        let sent = sock.send_wireguard_batch(&direct, &[b"one", b"two"]).await;
        check("WireGuard batch", sent, 2).await;
        sock.confirm_relay_path_for_test(relayed, addr, 7);
        let sent = sock.send_wireguard_batch(&relayed, &[b"one", b"two"]).await;
        check("peer relay batch", sent, 2).await;
        check("STUN", sock.send_stun_request(addr).await, 1).await;
        let sent = sock.send_netcheck_probe([1; 12], b"probe", addr, |_| {});
        check("netcheck probe", sent.await, 1).await;
        sock.rebind().await.unwrap();
        let sent = sock.send_stun_request(addr).await;
        check("STUN after a rebind", sent, 1).await;
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// The same for a socket connected to the peer, one packet at a time and in one kernel batch.
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn a_dual_stack_socket_connects_to_an_ipv4_peer() {
        for batched_io in [false, true] {
            let settings = crate::connected::Settings {
                connected_sockets: true,
                dont_fragment: true,
                batched_io,
            };
            let sock = dual_stack_sock(&DiscoPrivateKey::random(), settings).await;
            let sink = UdpSocket::bind(localhost()).await.unwrap();
            let addr = sink.local_addr().unwrap();
            let peer = DiscoPrivateKey::random().public_key();
            sock.confirm_direct_path_for_test(peer, addr);
            let shared = sock.sock().await;
            let connected = {
                let mut c = lock(&sock.connected);
                let enough = crate::connected::CONNECT_AFTER_BYTES as usize;
                c.note_sent(addr, enough, &shared);
                c.socket_for(addr).expect("a socket connected to the peer")
            };
            assert!(connected.peer_addr().unwrap().ip().to_canonical().is_ipv4());
            sock.send_wireguard_batch(&peer, &[b"one", b"two"])
                .await
                .unwrap();
            assert_eq!(arrived(&sink).await.as_deref(), Some(&b"one"[..]));
            assert_eq!(arrived(&sink).await.as_deref(), Some(&b"two"[..]));

            // The answer comes through the connected socket, from the plain address.
            sink.send_to(b"reply", shared_v4(&sock)).await.unwrap();
            let data = tokio::time::timeout(Duration::from_secs(2), sock.recv_data())
                .await
                .expect("the reply arrives")
                .unwrap()
                .unwrap();
            assert_eq!((data.from_disco, data.from_addr), (peer, addr));
        }
    }

    /// The loopback IPv4 address of a dual-stack socket.
    fn shared_v4(sock: &MagicSock) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, sock.local_addr().unwrap().port()))
    }

    /// The kernel gives the source of an IPv4 datagram on a dual-stack socket in IPv4-mapped form.
    /// Paths, relay endpoints and trust are keyed by the plain address.
    #[tokio::test]
    async fn a_dual_stack_socket_reports_ipv4_sources_as_plain() {
        let mut failed = Vec::new();
        for batched in [false, true] {
            let disco = DiscoPrivateKey::random();
            let sock = dual_stack_sock(&disco, Default::default()).await;
            sock.connected_rx.lock().await.receiver =
                batched.then(|| crate::receive_batch::Receiver::new(RECV_BUF));
            let peer = UdpSocket::bind(localhost()).await.unwrap();
            let addr = peer.local_addr().unwrap();
            let to = shared_v4(&sock);
            let receive = async || {
                let data = tokio::time::timeout(Duration::from_millis(500), sock.recv_data());
                let data = data.await.ok()?.unwrap().unwrap();
                Some((data.from_disco, data.from_addr))
            };

            let direct = DiscoPrivateKey::random().public_key();
            sock.confirm_direct_path_for_test(direct, addr);
            peer.send_to(b"data", to).await.unwrap();
            let got = receive().await;
            if got != Some((direct, addr)) {
                failed.push(format!("batched {batched}, direct data: {got:?}"));
            }

            // A relay sends what it forwards with a Geneve header.
            let relayed = DiscoPrivateKey::random().public_key();
            sock.confirm_relay_path_for_test(relayed, addr, 7);
            sock.send_wireguard(&relayed, b"data").await.ok();
            let frame = disco::geneve_encap_wireguard(7, b"data");
            peer.send_to(&frame, to).await.unwrap();
            let got = receive().await;
            if got != Some((relayed, addr)) {
                failed.push(format!("batched {batched}, relayed data: {got:?}"));
            }

            // The source of a ping becomes a candidate unless the address filter refuses it. The
            // filter refuses loopback, and must recognize it.
            let pinger = DiscoPrivateKey::random();
            let node_key = ts_keys::NodePrivateKey::random().public_key();
            let ping = disco::seal_ping(&pinger, node_key, &disco.public_key(), [2; 12]).unwrap();
            peer.send_to(&ping, to).await.unwrap();
            peer.send_to(b"data", to).await.unwrap();
            receive().await.expect("the data after the ping");
            let learned = lock(&sock.paths)
                .get(&pinger.public_key())
                .map(|path| path.candidate_addrs())
                .unwrap_or_default();
            if !learned.is_empty() {
                failed.push(format!(
                    "batched {batched}, candidates from a ping: {learned:?}"
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A netcheck probe leaves from the socket that carries WireGuard, also to an IPv4 server from
    /// a dual-stack socket. Its reply goes to netcheck alone, and the sweep's reply to the sweep.
    #[tokio::test]
    async fn netcheck_probe_uses_this_socket_and_keeps_out_of_the_sweep() {
        let stun_server = UdpSocket::bind(localhost()).await.unwrap();
        let server = stun_server.local_addr().unwrap();
        for bind in ["127.0.0.1:0", "[::]:0"] {
            let Ok(sock) = MagicSock::bind(
                bind.parse().unwrap(),
                DiscoPrivateKey::random(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            else {
                assert_eq!(bind, "[::]:0", "only a host without IPv6 may refuse");
                continue;
            };
            let mapped: SocketAddrV4 = "198.51.100.7:51820".parse().unwrap();
            let (tx, mut replies) = tokio::sync::mpsc::unbounded_channel();
            let request = crate::stun::encode_binding_request([7; 12]);
            sock.send_netcheck_probe([7; 12], &request, server, move |r| drop(tx.send(r)))
                .await
                .unwrap();
            assert!(sock.stun_in_flight.lock().unwrap().is_empty());

            let mut buf = [0; 64];
            let (n, from) = stun_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &request[..]);
            assert_eq!(from.port(), sock.local_addr().unwrap().port());

            let reply = stun_success_v4([7; 12], mapped);
            assert!(
                sock.demux_datagram((PacketMut::from(&reply[..]), server))
                    .await
                    .unwrap()
                    .is_none()
            );
            let got = replies.try_recv().expect("the reply reached netcheck");
            assert_eq!((got.packet, got.generation), (reply, 1));
            assert!(sock.reflexive.lock().unwrap().is_empty());

            sock.stun_in_flight
                .lock()
                .unwrap()
                .insert([8; 12], (Instant::now(), 1));
            let reply = stun_success_v4([8; 12], mapped);
            assert!(
                sock.demux_datagram((PacketMut::from(&reply[..]), server))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(sock.reflexive.lock().unwrap().len(), 1);
            assert!(replies.try_recv().is_err());
        }
    }

    /// A rebind ends the probes of the old socket, and the next ones carry the new generation.
    /// TCP-443-only mode sends none.
    #[tokio::test]
    async fn netcheck_probes_end_with_their_socket() {
        let stun_server = UdpSocket::bind(localhost()).await.unwrap();
        let server = stun_server.local_addr().unwrap();
        let sock = plain_sock().await;
        let (tx, mut replies) = tokio::sync::mpsc::unbounded_channel();
        let probe = |id: u8| {
            let tx = tx.clone();
            sock.send_netcheck_probe([id; 12], b"probe", server, move |r| drop(tx.send(r)))
        };
        probe(1).await.unwrap();
        sock.rebind().await.unwrap();
        probe(2).await.unwrap();
        assert!(!sock.netcheck.deliver(
            &stun_success_v4([1; 12], "198.51.100.7:1".parse().unwrap()),
            Instant::now()
        ));
        assert!(sock.netcheck.deliver(
            &stun_success_v4([2; 12], "198.51.100.7:1".parse().unwrap()),
            Instant::now()
        ));
        assert_eq!(replies.try_recv().unwrap().generation, 2);

        sock.set_only_tcp_443(true);
        assert!(matches!(probe(3).await, Err(Error::OnlyTcp443)));
        assert!(!sock.netcheck.deliver(
            &stun_success_v4([3; 12], "198.51.100.7:1".parse().unwrap()),
            Instant::now()
        ));
    }

    /// A rebind that closes the socket and can bind no other leaves nothing of the old one: its
    /// generation is over, and its probes and STUN requests are dropped.
    #[tokio::test]
    async fn a_failed_rebind_ends_the_old_socket() {
        let stun_server = UdpSocket::bind(localhost()).await.unwrap();
        let server = stun_server.local_addr().unwrap();
        let sock = plain_sock().await;
        let (tx, mut reply) = tokio::sync::oneshot::channel();
        let on_reply = move |r| drop(tx.send(r));
        sock.send_netcheck_probe([1; 12], b"probe", server, on_reply)
            .await
            .unwrap();
        sock.send_stun_request(server).await.unwrap();

        sock.bind_fails.store(true, Ordering::Relaxed);
        assert!(sock.rebind().await.is_err());
        assert_eq!(sock.socket_generation(), 0);
        assert_eq!(
            reply.try_recv().unwrap_err(),
            tokio::sync::oneshot::error::TryRecvError::Closed
        );
        assert!(lock(&sock.stun_in_flight).is_empty());

        // An error of the closed socket still asks for the rebind that is needed now.
        let mut wanted = sock.subscribe_rebind_wanted();
        sock.raise_rebind_wanted("bad-socket", 1);
        assert_eq!(wanted.borrow_and_update().unwrap().generation, 1);

        sock.bind_fails.store(false, Ordering::Relaxed);
        sock.rebind().await.unwrap();
        assert_eq!(sock.socket_generation(), 2);
        sock.raise_rebind_wanted("bad-socket", 1);
        assert!(!wanted.has_changed().unwrap(), "replaced");
    }

    /// A STUN request made while no socket is bound leaves from the socket of the next rebind, and
    /// that rebind does not drop it: the reply gives the reflexive address.
    #[tokio::test]
    async fn a_stun_request_that_waits_for_a_rebind_takes_its_reply() {
        let stun_server = UdpSocket::bind(localhost()).await.unwrap();
        let server = stun_server.local_addr().unwrap();
        let sock = plain_sock().await;
        sock.bind_fails.store(true, Ordering::Relaxed);
        assert!(sock.rebind().await.is_err());
        sock.bind_fails.store(false, Ordering::Relaxed);

        // The request is polled first, so it waits when the rebind starts.
        let (sent, rebound) = tokio::join!(sock.send_stun_request(server), sock.rebind());
        sent.unwrap();
        rebound.unwrap();

        let mut buf = [0; 64];
        let (n, _) = stun_server.recv_from(&mut buf).await.unwrap();
        let tx_id = buf[..n][8..20].try_into().unwrap();
        let mapped = "198.51.100.7:51820".parse().unwrap();
        assert!(sock.handle_stun_response(server, &stun_success_v4(tx_id, mapped)));
        assert_eq!(sock.reflexive.lock().unwrap().len(), 1);
    }

    /// A send can take the new socket before the rebind has finished. The end of the rebind drops
    /// the STUN requests of the old socket and keeps those of the new one.
    #[tokio::test]
    async fn a_rebind_keeps_the_stun_requests_of_its_new_socket() {
        let sock = plain_sock().await;
        let old = sock.sock.send_replace(None).unwrap();
        for (id, generation) in [(1, old.generation), (2, old.generation + 1)] {
            lock(&sock.stun_in_flight).insert([id; 12], (Instant::now(), generation));
        }
        drop(old);
        sock.rebind().await.unwrap();
        let kept: Vec<_> = lock(&sock.stun_in_flight).keys().copied().collect();
        assert_eq!(kept, [[2; 12]]);
    }

    /// A STUN request that read the socket before a rebind and is recorded after it does not stay
    /// behind, also when the rebind could bind no other socket. It asks for no other rebind.
    #[tokio::test]
    async fn a_stun_request_that_a_rebind_overtakes_is_dropped() {
        for bind_fails in [false, true] {
            let sock = plain_sock().await;
            let wanted = sock.subscribe_rebind_wanted();
            let generation = sock.sock_with_gen().await.generation;
            sock.bind_fails.store(bind_fails, Ordering::Relaxed);
            assert_eq!(sock.rebind().await.is_err(), bind_fails);
            assert!(sock.expect_stun_reply([1; 12], generation).is_err());
            assert!(lock(&sock.stun_in_flight).is_empty());
            assert!(!wanted.has_changed().unwrap());
        }
    }

    /// A netcheck probe made while no socket is bound waits for the next one. Its time starts then.
    #[tokio::test]
    async fn a_netcheck_probe_that_waits_for_a_rebind_starts_its_time_after_it() {
        let stun_server = UdpSocket::bind(localhost()).await.unwrap();
        let server = stun_server.local_addr().unwrap();
        let sock = plain_sock().await;
        let (tx, mut replies) = tokio::sync::mpsc::unbounded_channel();
        let bound = sock.sock.send_replace(None);
        // The probe is polled first, so it waits before the socket is back.
        let probe = sock.send_netcheck_probe([1; 12], b"probe", server, move |r| drop(tx.send(r)));
        let (sent, back) = tokio::join!(probe, async {
            let back = Instant::now();
            sock.sock.send_replace(bound);
            back
        });
        sent.unwrap();
        let reply = stun_success_v4([1; 12], "198.51.100.7:1".parse().unwrap());
        assert!(sock.netcheck.deliver(&reply, Instant::now()));
        assert!(replies.try_recv().unwrap().sent >= back);
    }

    /// A probe that read the socket before a rebind and is recorded after it does not stay behind.
    #[tokio::test]
    async fn a_netcheck_probe_that_a_rebind_overtakes_is_dropped() {
        let sock = plain_sock().await;
        let generation = sock.sock_with_gen().await.generation;
        sock.rebind().await.unwrap();
        let expected = sock.expect_netcheck_reply([1; 12], generation, Box::new(|_| {}));
        assert!(expected.is_err());
        let reply = stun_success_v4([1; 12], "198.51.100.7:1".parse().unwrap());
        assert!(!sock.netcheck.deliver(&reply, Instant::now()));
    }

    /// A STUN response whose transaction id we never sent must insert nothing into the reflexive
    /// set and report itself unconsumed (so it falls through the demux).
    #[tokio::test]
    async fn stun_unknown_txid_inserts_nothing() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let unknown_tx: crate::stun::StunTxId = [42u8; 12];
        let mapped = SocketAddrV4::new(core::net::Ipv4Addr::new(203, 0, 113, 9), 41641);
        let buf = stun_success_v4(unknown_tx, mapped);

        let src: SocketAddr = "203.0.113.9:3478".parse().unwrap();
        let consumed = s.handle_stun_response(src, &buf);
        assert!(!consumed, "an unknown txid response must not be consumed");
        assert!(
            s.reflexive.lock().unwrap().is_empty(),
            "an unsolicited STUN response must learn no reflexive address"
        );
    }

    /// A STUN response matching an in-flight transaction id with a valid IPv4 mapped address must
    /// record exactly that reflexive address (and only that one).
    #[tokio::test]
    async fn stun_known_txid_inserts_reflexive() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let tx: crate::stun::StunTxId = [1u8; 12];
        let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();
        s.stun_in_flight
            .lock()
            .unwrap()
            .insert(tx, (Instant::now(), 1));

        let mapped = SocketAddrV4::new(core::net::Ipv4Addr::new(198, 51, 100, 7), 51820);
        let buf = stun_success_v4(tx, mapped);
        let consumed = s.handle_stun_response(server, &buf);
        assert!(consumed, "a known-txid response must be consumed");

        let reflexive: Vec<SocketAddr> = s.reflexive.lock().unwrap().iter().copied().collect();
        assert_eq!(
            reflexive,
            vec![SocketAddr::V4(mapped)],
            "exactly the mapped reflexive address must be recorded"
        );

        // The transaction is single-use: a replay of the same response now finds no in-flight
        // entry and learns nothing further.
        assert!(
            !s.handle_stun_response(server, &buf),
            "a replayed STUN response must not be consumed again"
        );
        assert_eq!(
            s.reflexive.lock().unwrap().len(),
            1,
            "a replay must not add a second reflexive entry"
        );
    }

    /// Driving more than `MAX_REFLEXIVE_ADDRS` distinct valid STUN responses must not grow the
    /// reflexive set past the cap (shared with the pong-harvest path).
    #[tokio::test]
    async fn stun_respects_reflexive_cap() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        // Feed more distinct mapped addresses than the cap allows.
        for i in 0..(MAX_REFLEXIVE_ADDRS as u32 + 8) {
            let tx: crate::stun::StunTxId = {
                let mut t = [0u8; 12];
                t[0..4].copy_from_slice(&i.to_be_bytes());
                t
            };
            let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();
            s.stun_in_flight
                .lock()
                .unwrap()
                .insert(tx, (Instant::now(), 1));

            // Each response maps to a distinct public address.
            let octets = (i + 1).to_be_bytes();
            let mapped = SocketAddrV4::new(
                core::net::Ipv4Addr::new(198, 51, octets[2], octets[3]),
                41641,
            );
            let buf = stun_success_v4(tx, mapped);
            assert!(s.handle_stun_response(server, &buf));
        }

        assert_eq!(
            s.reflexive.lock().unwrap().len(),
            MAX_REFLEXIVE_ADDRS,
            "the reflexive set must be capped at MAX_REFLEXIVE_ADDRS"
        );
    }

    /// A STUN response to an in-flight transaction whose mapped address is IPv6 is consumed (it was
    /// our request) but must never enter the reflexive set.
    #[tokio::test]
    async fn stun_v6_mapped_never_enters_reflexive() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let tx: crate::stun::StunTxId = [9u8; 12];
        let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();
        s.stun_in_flight
            .lock()
            .unwrap()
            .insert(tx, (Instant::now(), 1));

        let buf = stun_success_v6(tx);
        let consumed = s.handle_stun_response(server, &buf);
        assert!(consumed, "a v6 response to our request is still consumed");
        assert!(
            s.reflexive.lock().unwrap().is_empty(),
            "a v6-mapped STUN response must never enter the reflexive set"
        );
    }

    /// `send_stun_request` refuses a non-IPv4 server (no-op Ok) and records nothing in-flight, so
    /// no IPv6 STUN exchange is ever opened.
    #[tokio::test]
    async fn send_stun_request_refuses_ipv6_server() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let v6: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
        s.send_stun_request(v6).await.unwrap();
        assert!(
            s.stun_in_flight.lock().unwrap().is_empty(),
            "a non-IPv4 STUN server must not create an in-flight transaction"
        );
    }

    /// A datagram too short to carry a STUN transaction id (< 20 bytes) must report itself
    /// unconsumed, so the recv loop falls through to the disco/data demux rather than swallowing
    /// a non-STUN packet that happened to clear the cheap `looks_like_stun_success` prefix check.
    #[tokio::test]
    async fn stun_short_datagram_falls_through() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        // Header-ish bytes but shorter than the 20-byte minimum (no full txid present).
        let mut short = Vec::new();
        short.extend_from_slice(&crate::stun::BINDING_SUCCESS.to_be_bytes());
        short.extend_from_slice(&0u16.to_be_bytes());
        short.extend_from_slice(&crate::stun::MAGIC_COOKIE.to_be_bytes());
        // Only 4 of the 12 txid bytes => total len 12 < 20.
        short.extend_from_slice(&[0u8; 4]);

        let src: SocketAddr = "203.0.113.9:3478".parse().unwrap();
        assert!(
            !s.handle_stun_response(src, &short),
            "a sub-20-byte datagram must not be consumed (must fall through the demux)"
        );
        assert!(
            s.reflexive.lock().unwrap().is_empty(),
            "a short datagram must learn no reflexive address"
        );
    }

    /// Flooding `send_stun_request` (each call records a fresh, unexpired transaction) must never
    /// grow the in-flight map past `MAX_STUN_IN_FLIGHT`: the cap is enforced fail-safe by dropping
    /// the new request rather than evicting a live transaction or growing without bound.
    #[tokio::test]
    async fn send_stun_request_caps_in_flight() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        // A real local sink so each `send_to` succeeds and the transaction is actually recorded.
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let server = sink.local_addr().unwrap();

        // Drive far more requests than the cap; each is freshly inserted (none expire within the
        // test) so only the cap can bound the set.
        for _ in 0..(MAX_STUN_IN_FLIGHT * 4) {
            s.send_stun_request(server).await.unwrap();
        }

        assert_eq!(
            s.stun_in_flight.lock().unwrap().len(),
            MAX_STUN_IN_FLIGHT,
            "the in-flight set must be capped at MAX_STUN_IN_FLIGHT under a request flood"
        );
    }

    /// `stun_in_flight_remaining` must report what `send_stun_request` will actually admit: the
    /// full cap on a fresh socket, one less per recorded request, and zero once the set is full.
    /// A sweep over a list of STUN servers sizes its round by this, so an answer that overshot the
    /// cap would put the sweep straight back into the silent-drop path it exists to avoid.
    #[tokio::test]
    async fn stun_in_flight_remaining_reports_the_admittable_budget() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let server = sink.local_addr().unwrap();

        assert_eq!(
            s.stun_in_flight_remaining(),
            MAX_STUN_IN_FLIGHT,
            "a fresh socket admits a full cap's worth of requests"
        );

        // Every recorded request costs exactly one slot of the budget.
        for sent in 1..=3 {
            s.send_stun_request(server).await.unwrap();
            assert_eq!(
                s.stun_in_flight_remaining(),
                MAX_STUN_IN_FLIGHT - sent,
                "each in-flight transaction consumes one slot of the budget"
            );
        }

        // Fill the rest: the budget bottoms out at zero and never goes negative under a flood.
        for _ in 0..(MAX_STUN_IN_FLIGHT * 2) {
            s.send_stun_request(server).await.unwrap();
        }
        assert_eq!(
            s.stun_in_flight_remaining(),
            0,
            "a full in-flight set admits nothing more"
        );

        // Expired transactions are pruned by the same TTL sweep `send_stun_request` runs, so the
        // budget recovers rather than pinning a sweep at zero forever.
        {
            let mut in_flight = s.stun_in_flight.lock().unwrap();
            let stale_when = Instant::now() - (STUN_TX_TTL + Duration::from_secs(1));
            for (sent, _) in in_flight.values_mut() {
                *sent = stale_when;
            }
        }
        assert_eq!(
            s.stun_in_flight_remaining(),
            MAX_STUN_IN_FLIGHT,
            "expired transactions must be pruned out of the budget"
        );
    }

    /// An expired in-flight transaction must be pruned by the TTL sweep on the next
    /// `send_stun_request`, so a stale txid stops being a usable injection target and the new
    /// (live) transaction takes its place rather than being dropped against the cap.
    #[tokio::test]
    async fn send_stun_request_prunes_expired_in_flight() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let server = sink.local_addr().unwrap();

        // Pre-load the map to the cap with transactions sent well past STUN_TX_TTL ago.
        let stale_when = Instant::now() - (STUN_TX_TTL + Duration::from_secs(1));
        {
            let mut in_flight = s.stun_in_flight.lock().unwrap();
            for i in 0..MAX_STUN_IN_FLIGHT {
                let mut tx = [0u8; 12];
                tx[0] = i as u8;
                in_flight.insert(tx, (stale_when, 1));
            }
            assert_eq!(in_flight.len(), MAX_STUN_IN_FLIGHT);
        }

        // The map is at the cap, but every entry is expired: the TTL sweep must clear them and the
        // fresh request must be admitted (not dropped against the cap).
        s.send_stun_request(server).await.unwrap();

        let in_flight = s.stun_in_flight.lock().unwrap();
        assert_eq!(
            in_flight.len(),
            1,
            "expired transactions must be pruned, leaving only the freshly sent one"
        );
        for (sent, _) in in_flight.values() {
            assert!(
                Instant::now().duration_since(*sent) < STUN_TX_TTL,
                "the surviving transaction must be the live one, not a stale entry"
            );
        }
    }

    /// A datagram whose 12-byte transaction id matches an in-flight request but whose body is
    /// otherwise hostile — wrong message type, wrong magic cookie, or a lying XOR-MAPPED-ADDRESS
    /// attribute length — must be *consumed* (we did send that txid, so it stops here) yet learn no
    /// reflexive address. Pins the receive-path contract: matching is txid-only, but a matched
    /// frame that fails to parse can never inject a forged endpoint.
    #[tokio::test]
    async fn stun_malformed_response_to_known_txid_learns_nothing() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let tx: crate::stun::StunTxId = [7u8; 12];
        let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();

        // A 20-byte header carrying the in-flight txid, parameterized by message type and cookie.
        let header = |msg_type: u16, cookie: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&msg_type.to_be_bytes());
            b.extend_from_slice(&0u16.to_be_bytes()); // attrs length 0
            b.extend_from_slice(&cookie.to_be_bytes());
            b.extend_from_slice(&tx);
            b
        };

        // A success header that *claims* 12 attribute bytes but provides only the 4-byte attribute
        // header (value length 8 with no value): the bounds-checked TLV walk fails closed.
        let lying_attr_len = {
            let mut b = Vec::new();
            b.extend_from_slice(&crate::stun::BINDING_SUCCESS.to_be_bytes());
            b.extend_from_slice(&12u16.to_be_bytes());
            b.extend_from_slice(&crate::stun::MAGIC_COOKIE.to_be_bytes());
            b.extend_from_slice(&tx);
            b.extend_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
            b.extend_from_slice(&8u16.to_be_bytes()); // declares 8 value bytes, supplies none
            b
        };

        let variants: Vec<(&str, Vec<u8>)> = vec![
            (
                "wrong message type",
                header(crate::stun::BINDING_REQUEST, crate::stun::MAGIC_COOKIE),
            ),
            (
                "wrong magic cookie",
                header(crate::stun::BINDING_SUCCESS, 0xDEAD_BEEF),
            ),
            ("lying attribute length", lying_attr_len),
        ];

        for (label, buf) in &variants {
            s.stun_in_flight
                .lock()
                .unwrap()
                .insert(tx, (Instant::now(), 1));
            assert!(
                s.handle_stun_response(server, buf),
                "{label}: a matched-txid response is consumed even when malformed"
            );
            assert!(
                s.reflexive.lock().unwrap().is_empty(),
                "{label}: a malformed STUN response must learn no reflexive address"
            );
            assert!(
                s.stun_in_flight.lock().unwrap().is_empty(),
                "{label}: the matched transaction must be removed (single-use)"
            );
        }
    }

    /// The transaction id is the *sole* anti-spoof match: a valid Binding Success for an in-flight
    /// txid must be accepted even when its UDP source address differs from the server we probed —
    /// legitimate under NAT/hairpin. Pins the v0.5.4 contract that the server address is
    /// deliberately neither stored nor matched.
    #[tokio::test]
    async fn stun_known_txid_from_different_source_is_consumed() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let tx: crate::stun::StunTxId = [3u8; 12];
        s.stun_in_flight
            .lock()
            .unwrap()
            .insert(tx, (Instant::now(), 1));

        // The reply arrives from a different source than the server we (notionally) probed.
        let other_source: SocketAddr = "198.51.100.250:3478".parse().unwrap();
        let mapped = SocketAddrV4::new(core::net::Ipv4Addr::new(192, 0, 2, 33), 51820);
        let buf = stun_success_v4(tx, mapped);

        assert!(
            s.handle_stun_response(other_source, &buf),
            "a matched-txid response from a different source must still be consumed"
        );
        let reflexive: Vec<SocketAddr> = s.reflexive.lock().unwrap().iter().copied().collect();
        assert_eq!(
            reflexive,
            vec![SocketAddr::V4(mapped)],
            "the reflexive address must be learned regardless of the response's source address"
        );
    }

    // ---- disco/STUN observability counter tests --------------------------------------------
    //
    // In tests every thread has its own counter set (see `metrics::metrics`), so no other test
    // moves these counters. We assert on the DELTA of each counter across a single operation (read
    // before, read after), never the absolute value.

    /// Snapshot of the disco/STUN counter values at one instant, for delta assertions.
    struct CounterSnapshot {
        ping_recv: i64,
        ping_recv_rejected: i64,
        pong_sent: i64,
        pong_recv: i64,
        pong_recv_solicited: i64,
        cmm_recv: i64,
        cmm_recv_rejected: i64,
        ping_sent: i64,
        cmm_sealed: i64,
        stun_recv: i64,
        reflexive_learned: i64,
    }

    impl CounterSnapshot {
        fn take() -> Self {
            let m = crate::metrics::metrics();
            Self {
                ping_recv: m.disco_ping_recv.value(),
                ping_recv_rejected: m.disco_ping_recv_rejected.value(),
                pong_sent: m.disco_pong_sent.value(),
                pong_recv: m.disco_pong_recv.value(),
                pong_recv_solicited: m.disco_pong_recv_solicited.value(),
                cmm_recv: m.disco_call_me_maybe_recv.value(),
                cmm_recv_rejected: m.disco_call_me_maybe_recv_rejected.value(),
                ping_sent: m.disco_ping_sent.value(),
                cmm_sealed: m.disco_call_me_maybe_sealed.value(),
                stun_recv: m.stun_recv.value(),
                reflexive_learned: m.reflexive_learned.value(),
            }
        }
    }

    /// A verifier that accepts a single named disco key for both Ping (with the given node key) and
    /// no-node-key frames (Pong/CallMeMaybe), and rejects everything else.
    fn verifier_for(disco: DiscoPublicKey, node: NodePublicKey) -> BindingVerifier {
        Arc::new(
            move |d: &DiscoPublicKey, claimed: Option<&NodePublicKey>| match claimed {
                Some(claimed) => *d == disco && *claimed == node,
                None => *d == disco,
            },
        )
    }

    /// A GOOD-binding inbound ping increments `disco_ping_recv` + `disco_pong_sent` (and pongs),
    /// while a BAD-binding ping increments `disco_ping_recv_rejected` and NOT `disco_ping_recv`.
    /// Asserted on counter deltas.
    #[tokio::test]
    async fn counters_ping_good_and_bad_binding() {
        let sender_disco = DiscoPrivateKey::random();
        let sender_node = ts_keys::NodePrivateKey::random().public_key();
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();

        // Verifier binds the sender's disco key to its real node key.
        let sock = MagicSock::bind(localhost(), our_disco, our_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier_for(sender_disco.public_key(), sender_node));

        // A real sink so the pong `send_to` succeeds (a failed send would skip `disco_pong_sent`).
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let from = sink.local_addr().unwrap();

        // GOOD binding: claimed node key matches.
        let before = CounterSnapshot::take();
        sock.handle_disco(
            Inbound::Ping {
                sender: sender_disco.public_key(),
                tx_id: disco::random_tx_id(),
                claimed_node_key: Some(sender_node),
            },
            from,
        )
        .await
        .unwrap();
        let after = CounterSnapshot::take();
        assert!(
            after.ping_recv - before.ping_recv >= 1,
            "a good-binding ping increments disco_ping_recv (>= because loopback tests also bump it)"
        );
        assert!(
            after.pong_sent - before.pong_sent >= 1,
            "a good-binding ping sends (and counts) a pong"
        );
        // Drain the good-binding pong from the sink so the post-reject read below sees ONLY traffic
        // (if any) caused by the rejected ping. This pong is the accepted-path side effect we expect.
        let mut buf = [0u8; 1500];
        let good_pong =
            tokio::time::timeout(std::time::Duration::from_secs(1), sink.recv_from(&mut buf))
                .await
                .expect("good-binding pong should arrive at the sink");
        good_pong.expect("recv good-binding pong");

        // BAD binding: claimed node key is wrong → fail closed. `disco_ping_recv_rejected` is also
        // bumped by `no_verifier_fails_closed_on_ping` (its ping hits the no-verifier reject arm),
        // so assert `>=` the one rejection THIS op causes.
        let before = CounterSnapshot::take();
        sock.handle_disco(
            Inbound::Ping {
                sender: sender_disco.public_key(),
                tx_id: disco::random_tx_id(),
                claimed_node_key: Some(ts_keys::NodePrivateKey::random().public_key()),
            },
            from,
        )
        .await
        .unwrap();
        let after = CounterSnapshot::take();
        assert!(
            after.ping_recv_rejected - before.ping_recv_rejected >= 1,
            "a bad-binding ping increments disco_ping_recv_rejected"
        );
        // Symmetric isolation guard: the reject branch must do NO accepted-path work. The
        // process-global `disco_ping_recv` counter can't carry an exact `==0` here (the un-gated
        // loopback integration tests bump it concurrently — that is why the good-binding check above
        // is `>=`). Instead we pin the accepted-path SIDE EFFECT on this sock's own `sink`: an
        // accepted ping sends a pong to `from` (proven above via `pong_sent`), whereas a rejected
        // ping must send nothing. `sink` is private to this test, so loopback tests can't write to
        // it — this delta IS deterministic. A double-count regression that ran the accepted path
        // (emitting a pong) on the reject branch would deliver a datagram here and fail.
        let stray = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            sink.recv_from(&mut buf),
        )
        .await;
        assert!(
            stray.is_err(),
            "a bad-binding ping must NOT emit a pong (accepted-path side effect) — got {stray:?}"
        );
    }

    /// A solicited pong increments BOTH `disco_pong_recv` and `disco_pong_recv_solicited`; an
    /// unsolicited pong increments ONLY `disco_pong_recv`. Asserted on deltas.
    #[tokio::test]
    async fn counters_pong_solicited_vs_unsolicited() {
        let member_disco = DiscoPrivateKey::random();
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();

        let member_pub = member_disco.public_key();
        let verifier: BindingVerifier =
            Arc::new(move |d: &DiscoPublicKey, claimed: Option<&NodePublicKey>| {
                claimed.is_none() && *d == member_pub
            });
        let sock = MagicSock::bind(localhost(), our_disco, our_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier);

        let from: SocketAddr = "203.0.113.50:41641".parse().unwrap();
        let tx = disco::random_tx_id();

        // Register an outstanding ping so the pong is SOLICITED.
        {
            let mut paths = sock.paths.lock().unwrap();
            paths
                .entry(member_disco.public_key())
                .or_default()
                .note_ping_sent(tx, from, Instant::now());
        }

        let before = CounterSnapshot::take();
        sock.handle_disco(
            Inbound::Pong {
                sender: member_disco.public_key(),
                tx_id: tx,
                src: "192.0.2.10:60000".parse().unwrap(),
            },
            from,
        )
        .await
        .unwrap();
        let after = CounterSnapshot::take();
        assert!(
            after.pong_recv - before.pong_recv >= 1,
            "a solicited pong is counted as received"
        );
        assert!(
            after.pong_recv_solicited - before.pong_recv_solicited >= 1,
            "a solicited pong increments the solicited counter"
        );

        // An UNSOLICITED pong (no matching in-flight ping) moves only `disco_pong_recv`.
        let lone = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let before = CounterSnapshot::take();
        lone.handle_disco(
            Inbound::Pong {
                sender: DiscoPrivateKey::random().public_key(),
                tx_id: disco::random_tx_id(),
                src: "192.0.2.11:60001".parse().unwrap(),
            },
            from,
        )
        .await
        .unwrap();
        let after = CounterSnapshot::take();
        assert!(
            after.pong_recv - before.pong_recv >= 1,
            "an unsolicited pong is still counted as received"
        );
        assert_eq!(
            after.pong_recv_solicited, before.pong_recv_solicited,
            "an unsolicited pong is not counted as solicited"
        );
    }

    /// An accepted CallMeMaybe — over DERP, from the node key its sealing disco key is bound to —
    /// increments `disco_call_me_maybe_recv`. Each of the two refusals this arm now applies
    /// increments `disco_call_me_maybe_recv_rejected` instead: one that arrived on the UDP socket,
    /// and one delivered under the wrong DERP node key. Asserted on deltas.
    #[tokio::test]
    async fn counters_call_me_maybe_accept_vs_reject() {
        let peer_disco = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let other_node = ts_keys::NodePrivateKey::random().public_key();
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();

        let peer_pub = peer_disco.public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier_for(peer_pub, peer_node));

        let ep: SocketAddr = "203.0.113.40:41641".parse().unwrap();
        let sealed =
            disco::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[ep]).unwrap();

        // Accepted: over DERP, from the node key the netmap binds this disco key to.
        let before = CounterSnapshot::take();
        let mut frame = sealed.clone();
        sock.handle_relayed_disco(&mut frame, derp_src_of(peer_node))
            .await;
        let after = CounterSnapshot::take();
        assert_eq!(
            after.cmm_recv - before.cmm_recv,
            1,
            "a bound DERP-borne CallMeMaybe is counted accepted"
        );
        assert_eq!(
            after.cmm_recv_rejected - before.cmm_recv_rejected,
            0,
            "an accepted CallMeMaybe must NOT increment the rejected counter"
        );

        // Rejected: the same frame, but delivered under somebody else's DERP node key.
        let before = CounterSnapshot::take();
        let mut frame = sealed.clone();
        sock.handle_relayed_disco(&mut frame, derp_src_of(other_node))
            .await;
        let after = CounterSnapshot::take();
        assert_eq!(
            after.cmm_recv_rejected - before.cmm_recv_rejected,
            1,
            "a CallMeMaybe from the wrong DERP sender is counted rejected"
        );
        assert_eq!(
            after.cmm_recv - before.cmm_recv,
            0,
            "and must NOT increment the accepted counter"
        );

        // Rejected: arrived on the UDP socket, where upstream never acts on one.
        let before = CounterSnapshot::take();
        sock.handle_disco(
            Inbound::CallMeMaybe {
                sender: peer_pub,
                endpoints: vec![ep],
            },
            ep,
        )
        .await
        .unwrap();
        let after = CounterSnapshot::take();
        assert_eq!(
            after.cmm_recv_rejected - before.cmm_recv_rejected,
            1,
            "a UDP-borne CallMeMaybe is counted rejected"
        );
        assert_eq!(
            after.cmm_recv - before.cmm_recv,
            0,
            "and must NOT increment the accepted counter"
        );
    }

    /// `seal_call_me_maybe` increments `disco_call_me_maybe_sealed` once per seal, and `send_pings`
    /// increments `disco_ping_sent` once per ping actually emitted. Asserted on deltas.
    #[tokio::test]
    async fn counters_ping_sent_and_call_me_maybe_sealed() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco, our_node)
            .await
            .unwrap();

        // Seal one CallMeMaybe → at least one sealed increment.
        let before = CounterSnapshot::take();
        let peer = DiscoPrivateKey::random().public_key();
        sock.seal_call_me_maybe(&peer).unwrap();
        let after = CounterSnapshot::take();
        assert!(
            after.cmm_sealed - before.cmm_sealed >= 1,
            "seal_call_me_maybe increments disco_call_me_maybe_sealed"
        );

        // Seed two pingable candidates for one peer; a real sink receives the pings.
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let target = sink.local_addr().unwrap();
        let other = SocketAddr::new(target.ip(), target.port().wrapping_add(1).max(1));
        sock.add_peer_endpoints_unfiltered(peer, [target, other]);

        let before = CounterSnapshot::take();
        sock.note_peer_activity(&peer, Instant::now());
        let sent = sock.send_pings().await.unwrap();
        let after = CounterSnapshot::take();
        assert!(
            after.ping_sent - before.ping_sent >= sent as i64,
            "disco_ping_sent rises by at least the number of pings this call sent"
        );
        assert!(sent >= 1, "at least one ping should have been sent");
    }

    /// A matched STUN response increments `stun_recv` and learns a NEW reflexive address
    /// (`reflexive_learned` rises), while re-noting the SAME address does not learn it again. The
    /// dedup property is also pinned at the per-socket set level.
    #[tokio::test]
    async fn counters_stun_recv_and_reflexive_learned() {
        let s = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let tx: crate::stun::StunTxId = [21u8; 12];
        let server: SocketAddr = "203.0.113.1:3478".parse().unwrap();
        s.stun_in_flight
            .lock()
            .unwrap()
            .insert(tx, (Instant::now(), 1));
        let mapped = SocketAddrV4::new(core::net::Ipv4Addr::new(198, 51, 100, 7), 51820);
        let buf = stun_success_v4(tx, mapped);

        let before = CounterSnapshot::take();
        assert!(s.handle_stun_response(server, &buf));
        let after = CounterSnapshot::take();
        assert!(
            after.stun_recv - before.stun_recv >= 1,
            "a matched STUN response increments stun_recv"
        );
        assert!(
            after.reflexive_learned - before.reflexive_learned >= 1,
            "a brand-new reflexive address increments reflexive_learned"
        );

        // Dedup is pinned deterministically on the per-socket set (no global-counter race): the set
        // already holds `mapped`, and re-noting it leaves the size unchanged.
        let size_before = s.reflexive.lock().unwrap().len();
        s.note_reflexive(SocketAddr::V4(mapped), ReflexiveSource::Stun);
        let size_after = s.reflexive.lock().unwrap().len();
        assert_eq!(
            size_before, size_after,
            "re-noting an existing reflexive address must not grow the set (dedup)"
        );
    }

    /// A peer that rotates its disco key carries its path state onto the new key with the trusted
    /// direct path invalidated — the `ts_runtime` side of Go `changedActiveDiscoLocked`.
    ///
    /// Both halves are pinned here: the confirmed best is no longer trusted under either key (so the
    /// peer relays over DERP until a fresh pong lands), and the candidate endpoints — control's and
    /// the peer's own learned ones — plus their `addr -> disco` attribution follow the peer to the
    /// new key instead of being deleted with the old one.
    #[tokio::test]
    async fn changed_active_disco_moves_path_state_and_drops_trust() {
        let sock = plain_sock().await;
        let old = DiscoPrivateKey::random().public_key();
        let new = DiscoPrivateKey::random().public_key();

        let advertised: SocketAddr = "203.0.113.9:41641".parse().unwrap();
        let learned: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        sock.set_netmap_endpoints(old, [advertised]);
        sock.add_peer_endpoints(old, [learned]);

        // Confirm `advertised` as the trusted best path, as a pong under the OLD disco key would.
        let now = Instant::now();
        let tx_id = disco::random_tx_id();
        {
            let mut paths = lock(&sock.paths);
            let pp = paths.get_mut(&old).expect("the peer has path state");
            pp.note_ping_sent(tx_id, advertised, now);
            pp.note_pong(tx_id, advertised, now + Duration::from_millis(5));
        }
        assert_eq!(
            sock.best_addr(&old),
            Some(advertised),
            "precondition: a trusted direct path under the old key"
        );

        assert!(
            sock.changed_active_disco(&old, &new),
            "a rotation that carried path state over reports it, so the caller re-probes now"
        );

        assert!(
            sock.best_addr(&new).is_none(),
            "a path confirmed under the peer's old disco key must not stay trusted under the new one"
        );
        assert!(
            sock.candidate_addrs(&old).is_empty(),
            "no path state is left behind under the old key"
        );
        let mut moved = sock.candidate_addrs(&new);
        moved.sort();
        let mut want = vec![advertised, learned];
        want.sort();
        assert_eq!(
            moved, want,
            "control-advertised and learned candidates both follow the peer to its new key"
        );
        {
            let a2d = lock(&sock.addr_to_disco);
            assert_eq!(a2d.get(&advertised), Some(&new));
            assert_eq!(
                a2d.get(&learned),
                Some(&new),
                "attribution follows the peer, so inbound data is still recognized as its own"
            );
        }
    }

    /// Path state already confirmed under the NEW key wins: that state was established by disco the
    /// peer sealed with the key it is using now (it pinged us before the netmap caught up), so the
    /// pre-rotation entry is dropped rather than overwriting it — and because that entry does hold a
    /// trusted direct path, there is nothing to re-probe.
    #[tokio::test]
    async fn changed_active_disco_keeps_state_already_confirmed_under_the_new_key() {
        let sock = plain_sock().await;
        let old = DiscoPrivateKey::random().public_key();
        let new = DiscoPrivateKey::random().public_key();

        let stale: SocketAddr = "203.0.113.9:41641".parse().unwrap();
        let fresh: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        sock.set_netmap_endpoints(old, [stale]);
        sock.add_peer_endpoints(new, [fresh]);

        // Confirm `fresh` under the NEW key, as our own ping and its pong would.
        let now = Instant::now();
        let tx_id = disco::random_tx_id();
        {
            let mut paths = lock(&sock.paths);
            let pp = paths.get_mut(&new).expect("the peer has path state");
            pp.note_ping_sent(tx_id, fresh, now);
            pp.note_pong(tx_id, fresh, now + Duration::from_millis(5));
        }
        assert_eq!(
            sock.best_addr(&new),
            Some(fresh),
            "precondition: a trusted direct path under the new key"
        );

        assert!(
            !sock.changed_active_disco(&old, &new),
            "the peer already has a path it can be sent on under the key it is using, so there \
             is nothing to re-probe"
        );

        assert_eq!(
            sock.candidate_addrs(&new),
            vec![fresh],
            "the entry the peer built under its current key is left untouched"
        );
        assert_eq!(
            sock.best_addr(&new),
            Some(fresh),
            "and its confirmed path keeps its trust window: the rotation is news the peer itself \
             already acted on"
        );
        assert!(
            sock.candidate_addrs(&old).is_empty(),
            "the pre-rotation entry is dropped, not merged"
        );
    }

    /// An entry under the new key that is *candidates only* still needs the immediate re-probe.
    ///
    /// This is what an inbound ping under the rotated key leaves behind: `add_peer_endpoints` learns
    /// the source as a candidate and we pong it, which confirms the path for the *peer* — our own
    /// side has nothing it may send on until our ping is answered. Treating that entry as
    /// "confirmed" dropped the peer out of the rotation's re-probe set and left it on DERP until the
    /// next periodic pinger tick, which is the delay the immediate probe exists to remove.
    #[tokio::test]
    async fn changed_active_disco_reprobes_an_unconfirmed_entry_under_the_new_key() {
        let sock = plain_sock().await;
        let old = DiscoPrivateKey::random().public_key();
        let new = DiscoPrivateKey::random().public_key();

        let stale: SocketAddr = "203.0.113.9:41641".parse().unwrap();
        let pinged_from: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        sock.set_netmap_endpoints(old, [stale]);
        // Exactly what `handle_disco` does with an accepted inbound ping: learn the source, no pong
        // of ours confirms anything.
        sock.add_peer_endpoints(new, [pinged_from]);
        assert!(
            sock.best_addr(&new).is_none(),
            "precondition: the new key's entry has candidates but no confirmed path"
        );

        assert!(
            sock.changed_active_disco(&old, &new),
            "a peer left with no path it may send on must be re-probed now, not on the next \
             periodic tick"
        );

        assert_eq!(
            sock.candidate_addrs(&new),
            vec![pinged_from],
            "the entry the peer built under its current key is still the one kept"
        );
        assert!(
            sock.candidate_addrs(&old).is_empty(),
            "the pre-rotation entry is dropped, not merged"
        );
        {
            let a2d = lock(&sock.addr_to_disco);
            assert_eq!(
                a2d.get(&stale),
                Some(&old),
                "nothing was carried over, so the old key's attribution is not rewritten onto the \
                 new key; `retain_peers` drops it with the netmap update"
            );
        }
    }

    /// A peer reached through a relay keeps that address across a disco key change, even with no
    /// direct candidate and after the netmap update that forgets the old key.
    #[tokio::test]
    async fn changed_active_disco_keeps_the_relay_path_untrusted() {
        let sock = plain_sock().await;
        let old = DiscoPrivateKey::random().public_key();
        let new = DiscoPrivateKey::random().public_key();
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        sock.confirm_relay_path_for_test(old, relay, 7);
        assert_eq!(sock.relay_path(&old), Some((relay, 7)));

        sock.changed_active_disco(&old, &new);
        sock.retain_peers(&std::collections::HashSet::from([new]));

        assert_eq!(sock.relay_path(&new), None, "trust ends with the old key");
        assert_eq!(
            sock.untrusted_addr(&new),
            Some((relay, Some(7))),
            "but packets are still copied to the relay until a pong confirms it"
        );
        assert_eq!(
            lock(&sock.relay_paths).peer_for_addr(relay, 7, Instant::now()),
            Some(new),
            "and data from the relay is still the peer's"
        );
    }

    /// With both a relay and a direct path confirmed, the one that carried the packets before the
    /// disco key change gets the copies after it: Go keeps its single `bestAddr`, and never prefers
    /// a relay address to a direct one it trusts (`endpoint.go:1717-1724,2106-2113`).
    #[tokio::test]
    async fn changed_active_disco_keeps_the_path_that_was_selected() {
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let direct: SocketAddr = "192.0.2.20:41641".parse().unwrap();
        for direct_lapsed in [false, true] {
            for relay_first in [false, true] {
                let sock = plain_sock().await;
                let key = || DiscoPrivateKey::random().public_key();
                let (old, new, newer) = (key(), key(), key());
                if relay_first {
                    sock.confirm_relay_path_for_test(old, relay, 7);
                }
                sock.confirm_direct_path_for_test(old, direct);
                if !relay_first {
                    sock.confirm_relay_path_for_test(old, relay, 7);
                }
                if direct_lapsed {
                    sock.lapse_direct_trust_for_test(&old);
                }

                let selected = if direct_lapsed {
                    (relay, Some(7))
                } else {
                    (direct, None)
                };
                sock.changed_active_disco(&old, &new);
                assert!(!sock.has_send_path(&new));
                assert_eq!(sock.untrusted_addr(&new), Some(selected));
                sock.changed_active_disco(&new, &newer);
                assert_eq!(sock.untrusted_addr(&newer), Some(selected), "once more");
            }
        }
    }

    /// Only a peer that was really pinged is reported as being discovered, whatever another peer's
    /// pings did.
    #[tokio::test]
    async fn a_peer_whose_pings_all_failed_is_not_reported() {
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), node_key)
            .await
            .unwrap();
        let key = || DiscoPrivateKey::random().public_key();
        let (reached, failed) = (key(), key());
        let now = Instant::now();
        for (peer, addrs) in [
            (reached, ["127.0.0.1:9", "127.0.0.1:10"]),
            (failed, ["127.0.0.1:11", "127.0.0.1:12"]),
        ] {
            sock.add_peer_endpoints_unfiltered(peer, addrs.map(|a| a.parse().unwrap()));
            sock.note_peer_activity(&peer, now);
        }
        for dead in ["127.0.0.1:10", "127.0.0.1:11", "127.0.0.1:12"] {
            lock(&sock.unreachable).insert(dead.parse().unwrap());
        }
        let (sent, discovering) = sock.send_pings_and_report(now).await.unwrap();
        assert_eq!((sent, discovering), (1, vec![reached]));
    }

    /// The no-op cases: an unchanged key, and a key with no path state behind it.
    #[tokio::test]
    async fn changed_active_disco_is_a_noop_without_a_real_rotation() {
        let sock = plain_sock().await;
        let peer = DiscoPrivateKey::random().public_key();
        let addr: SocketAddr = "203.0.113.9:41641".parse().unwrap();
        sock.set_netmap_endpoints(peer, [addr]);

        assert!(
            !sock.changed_active_disco(&peer, &peer),
            "a key that did not change invalidated nothing"
        );
        assert_eq!(
            sock.candidate_addrs(&peer),
            vec![addr],
            "a key that did not change leaves the peer's path state alone"
        );

        let unknown = DiscoPrivateKey::random().public_key();
        let other = DiscoPrivateKey::random().public_key();
        assert!(
            !sock.changed_active_disco(&unknown, &other),
            "a rotation with no path state behind the old key invalidated nothing"
        );
        assert!(
            sock.candidate_addrs(&other).is_empty(),
            "a rotation with no path state behind the old key creates none"
        );
        assert_eq!(
            lock(&sock.addr_to_disco).get(&addr),
            Some(&peer),
            "and an unrelated peer's attribution is untouched"
        );
    }

    /// `rebind` swaps in a fresh, usable underlay socket and invalidates the stale local mapping:
    /// the reflexive set is cleared and every peer's confirmed best path is dropped, but the
    /// candidate endpoints survive (so the peer is re-probed, not forgotten). The new socket can
    /// still send.
    #[tokio::test]
    async fn rebind_swaps_socket_and_resets_mapping_state_keeping_candidates() {
        let sock = plain_sock().await;

        // Seed mapping-derived state: a reflexive address, and a peer with a candidate endpoint.
        sock.note_reflexive("203.0.113.9:41641".parse().unwrap(), ReflexiveSource::Stun);
        assert!(
            !lock(&sock.reflexive).is_empty(),
            "precondition: a reflexive addr is learned"
        );
        let peer = DiscoPrivateKey::random().public_key();
        let cand: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        sock.set_netmap_endpoints(peer, [cand]);
        assert_eq!(
            sock.candidate_addrs(&peer),
            vec![cand],
            "precondition: the peer has a candidate endpoint"
        );

        let port_before = sock.local_addr().unwrap().port();

        // Rebind: must succeed and yield a usable, still-IPv4 socket.
        sock.rebind().await.expect("rebind must succeed");
        let after = sock.local_addr().unwrap();
        assert!(
            after.is_ipv4(),
            "rebind must keep the IPv4-only underlay (got {after})"
        );

        // Mapping-derived state is reset...
        assert!(
            lock(&sock.reflexive).is_empty(),
            "rebind must clear the reflexive set (old NAT mapping is stale)"
        );
        assert!(
            sock.best_addr(&peer).is_none(),
            "rebind must drop any confirmed best path (must be re-confirmed over the new socket)"
        );
        // ...but candidates survive, so the peer is re-probed rather than forgotten.
        assert_eq!(
            sock.candidate_addrs(&peer),
            vec![cand],
            "rebind must KEEP candidate endpoints (only the confirmed best path is invalidated)"
        );

        // The new socket is live and can send (prove it isn't a closed/dangling fd).
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.sock()
            .await
            .send_to(b"post-rebind", sink.local_addr().unwrap())
            .await
            .expect("the rebound socket must be usable for sending");
        let mut buf = [0u8; 32];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), sink.recv_from(&mut buf))
            .await
            .expect("a datagram must arrive on the rebound socket")
            .unwrap();
        assert_eq!(&buf[..n], b"post-rebind");

        // Same port: the old socket is closed before the port is bound again, so the advertised
        // endpoint survives the rebind.
        assert_eq!(after.port(), port_before, "a rebind keeps its port");
    }

    /// Go `SetPreferredPort`: the socket moves to the port asked for, `0` drops the current port,
    /// and a later rebind keeps what it finds. Also with connected sockets, where the old socket is
    /// still open while the new one binds.
    /// A host without IPv6 gets the wanted port too, and IPv6 is never tried unless it is asked for.
    #[test]
    fn a_rebind_tries_the_ports_in_each_family() {
        let addrs = |ports, v6| -> Vec<String> {
            let addrs = super::rebind_addrs(ports, v6);
            addrs.map(|addr| addr.to_string()).collect()
        };
        assert_eq!(addrs([7, 0], false), ["0.0.0.0:7", "0.0.0.0:0"]);
        let both = [
            "[::]:7",
            "[::]:8",
            "[::]:0",
            "0.0.0.0:7",
            "0.0.0.0:8",
            "0.0.0.0:0",
        ];
        assert_eq!(addrs([7, 8], true), both);
    }

    #[tokio::test]
    async fn rebind_to_port_moves_the_socket() {
        for connected_sockets in [false, cfg!(unix)] {
            let settings = crate::connected::Settings {
                connected_sockets,
                ..Default::default()
            };
            let sock = MagicSock::bind_with(
                (Ipv4Addr::LOCALHOST, ts_test_util::quiet_udp_port()).into(),
                DiscoPrivateKey::random(),
                ts_keys::NodePrivateKey::random().public_key(),
                settings,
            )
            .await
            .unwrap();
            let port = || sock.local_addr().unwrap().port();
            let first = port();

            sock.rebind_to_port(0).await.unwrap();
            let random = port();
            assert!(random != first && random != 0);
            sock.rebind().await.unwrap();
            assert_eq!(port(), random);
            sock.rebind_to_port(first).await.unwrap();
            assert_eq!(port(), first);
        }
    }

    /// A move to another port that fails is not forgotten: the next rebind goes to the port that was
    /// asked for, and not back to the old one (Go keeps it in `Conn.port`,
    /// `wgengine/magicsock/magicsock.go:2866,3989-4003`).
    #[tokio::test]
    async fn a_rebind_after_a_failed_move_goes_to_the_port_asked_for() {
        let sock = plain_sock().await;
        let port = || sock.local_addr().unwrap().port();
        let first = ts_test_util::quiet_udp_port();
        sock.rebind_to_port(first).await.unwrap();
        let failed_move = async |to| {
            sock.bind_fails.store(true, Ordering::Relaxed);
            assert!(sock.rebind_to_port(to).await.is_err());
            sock.bind_fails.store(false, Ordering::Relaxed);
        };

        failed_move(0).await;
        sock.rebind().await.unwrap();
        assert_ne!(port(), first);
        failed_move(first).await;
        sock.rebind().await.unwrap();
        assert_eq!(port(), first);
    }

    /// While another program has the port that was asked for, the node keeps the one it got instead.
    /// It takes the right one at the first rebind that can have it.
    #[tokio::test]
    async fn a_rebind_takes_the_port_asked_for_once_it_is_free() {
        let sock = plain_sock().await;
        let port = || sock.local_addr().unwrap().port();
        let wanted = ts_test_util::quiet_udp_port();
        let other = UdpSocket::bind(("0.0.0.0", wanted)).await.unwrap();

        sock.rebind_to_port(wanted).await.unwrap();
        let instead = port();
        assert_ne!(instead, wanted);
        sock.rebind().await.unwrap();
        assert_eq!(port(), instead);
        drop(other);
        sock.rebind().await.unwrap();
        assert_eq!(port(), wanted);
    }

    /// The port of the start counts as asked for, also when the first rebind cannot have it.
    #[tokio::test]
    async fn a_rebind_goes_back_to_the_port_of_the_start() {
        let wanted = ts_test_util::quiet_udp_port();
        let sock = MagicSock::bind(
            SocketAddr::from(([127, 0, 0, 1], wanted)),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let port = || sock.local_addr().unwrap().port();
        assert_eq!(port(), wanted);

        // Nothing is bound after the failure, so another program can take the port.
        sock.bind_fails.store(true, Ordering::Relaxed);
        assert!(sock.rebind().await.is_err());
        sock.bind_fails.store(false, Ordering::Relaxed);
        let other = UdpSocket::bind(("0.0.0.0", wanted)).await.unwrap();
        sock.rebind().await.unwrap();
        assert_ne!(port(), wanted);
        drop(other);
        sock.rebind().await.unwrap();
        assert_eq!(port(), wanted);
    }

    /// A close frees the port while a receive is parked and other callers hold the socket, and
    /// nothing binds the port again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_close_frees_the_port_for_good() {
        // Many rounds: a port that is freed a moment late shows in few of them.
        for connected_sockets in [false, cfg!(unix)].repeat(200) {
            let settings = crate::connected::Settings {
                connected_sockets,
                ..Default::default()
            };
            let sock = MagicSock::bind_with(
                localhost(),
                DiscoPrivateKey::random(),
                ts_keys::NodePrivateKey::random().public_key(),
                settings,
            )
            .await
            .unwrap();
            let sock = Arc::new(sock);
            let addr = sock.local_addr().unwrap();
            let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer = sink.local_addr().unwrap();
            if connected_sockets {
                let shared = sock.sock().await;
                lock(&sock.connected).note_sent(peer, 1 << 30, &shared);
                assert_eq!(lock(&sock.connected).ready_count(), 1);
            }
            let receiver = tokio::spawn({
                let sock = sock.clone();
                async move { sock.recv_data().await.map(drop) }
            });

            sock.close().await;
            let port_is_free = std::net::UdpSocket::bind(addr).map(drop);
            let rebind = sock.rebind().await;
            receiver.abort();

            assert!(
                port_is_free.is_ok(),
                "{connected_sockets}: {port_is_free:?}"
            );
            assert!(rebind.is_err());
            assert!(!sock.is_bound());
        }
    }

    /// A second close waits, as the first does, until the last clone of the socket is gone.
    #[tokio::test(start_paused = true)]
    async fn every_close_waits_until_the_port_is_free() {
        let sock = plain_sock().await;
        let addr = sock.local_addr().unwrap();
        let in_use = sock.sock().await;
        let mut first = std::pin::pin!(sock.close());
        let mut second = std::pin::pin!(sock.close());
        for close in [&mut first, &mut second] {
            let early = tokio::time::timeout(Duration::from_millis(50), close).await;
            assert!(early.is_err(), "the socket is still in use");
        }
        drop(in_use);
        tokio::join!(first, second);
        std::net::UdpSocket::bind(addr).expect("the port is free");
    }

    /// A receive loop already parked in `recv_data` when `rebind` swaps the socket must carry on
    /// from the NEW socket: a datagram a peer sends to the rebound port has to reach it. The loop
    /// used to keep its own clone of the old socket, which the rebind could neither close nor wake
    /// (the clone kept it open, and its port taken), so nothing sent to the new port ever reached
    /// a loop that was already waiting; only a loop that happened to start after the rebind saw
    /// the new socket. Go's `RebindingUDPConn` closes the old conn under its lock and `ReadBatch`
    /// re-reads the current one, so a parked read there resumes on the new socket.
    #[tokio::test]
    async fn a_parked_receive_loop_follows_the_socket_across_a_rebind() {
        let sock = Arc::new(plain_sock().await);
        let peer = DiscoPrivateKey::random().public_key();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Attribute the sender's address to `peer`, so its (non-disco) datagram is yielded as
        // WireGuard data rather than dropped as an unknown source.
        sock.add_peer_endpoints_unfiltered(peer, [sender.local_addr().unwrap()]);

        // Park a receive loop on the pre-rebind socket.
        let pump_sock = sock.clone();
        let pump = tokio::spawn(async move { pump_sock.recv_data().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !pump.is_finished(),
            "precondition: the receive loop is parked waiting for a datagram"
        );

        sock.rebind().await.expect("rebind must succeed");
        let after = sock.local_addr().unwrap();

        // The rebound socket is bound to `0.0.0.0`; reach it over loopback.
        let target = SocketAddr::from((core::net::Ipv4Addr::LOCALHOST, after.port()));
        sender
            .send_to(b"wireguard-looking data", target)
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("the parked receive loop must see a datagram sent to the rebound port")
            .unwrap()
            .unwrap()
            .expect("the datagram must be yielded as data, not a closed socket");
        assert_eq!(got.from_disco, peer);
        assert_eq!(got.from_addr, sender.local_addr().unwrap());
        assert_eq!(got.data.as_ref(), b"wireguard-looking data");
    }

    /// In the default mode (no connected sockets, so no `SO_REUSEPORT`) a rebind keeps its port.
    /// The port is the node's advertised endpoint: a peer's netmap, the NAT mapping and every
    /// disco candidate carry it, so a rebind that lands on a new port throws all of that away on
    /// every link change. Go keeps it by closing the old conn before it listens on the same port
    /// (`bindSocket` in `magicsock.go`); here the old socket is released by the parked receive
    /// loop and dropped before the same port is bound again. The receive loop is parked, as it
    /// always is in production, because its clone of the old socket is what kept the port taken.
    #[tokio::test]
    async fn a_rebind_keeps_its_port_in_the_default_mode() {
        let sock = Arc::new(plain_sock().await);
        assert!(
            !lock(&sock.connected).enabled(),
            "precondition: the default mode has no connected sockets, so no SO_REUSEPORT"
        );
        let peer = DiscoPrivateKey::random().public_key();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.add_peer_endpoints_unfiltered(peer, [sender.local_addr().unwrap()]);

        let pump_sock = sock.clone();
        let pump = tokio::spawn(async move { pump_sock.recv_data().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !pump.is_finished(),
            "precondition: the receive loop is parked on the pre-rebind socket"
        );

        let before = sock.local_addr().unwrap();
        sock.rebind().await.expect("rebind must succeed");
        let after = sock.local_addr().unwrap();
        assert_eq!(
            after.port(),
            before.port(),
            "a rebind in the default mode must keep its port (before {before}, after {after})"
        );

        // And the kept port is live: the parked loop receives what a peer sends to it.
        let target = SocketAddr::from((core::net::Ipv4Addr::LOCALHOST, after.port()));
        sender.send_to(b"after the rebind", target).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("the parked receive loop must see a datagram sent to the kept port")
            .unwrap()
            .unwrap()
            .expect("the datagram must be yielded as data");
        assert_eq!(got.from_disco, peer);
        assert_eq!(got.data.as_ref(), b"after the rebind");
    }

    /// A netmap can carry a peer's IPv6 endpoint while this node's underlay socket is IPv4-only
    /// (the default, and the inert fallback a dual-stack bind takes on a host with IPv6 off). Such
    /// an endpoint can never be sent to from this socket, so it is dropped where the netmap is
    /// applied, exactly as the disco-learned candidates are dropped by `is_pingable_candidate`;
    /// before, it reached the ping sweep and failed there on every discovery round.
    #[tokio::test]
    async fn ipv4_only_socket_drops_ipv6_netmap_endpoints() {
        let sock = plain_sock().await;
        assert!(
            sock.local_addr().unwrap().is_ipv4(),
            "precondition: IPv4-only underlay"
        );
        let peer = DiscoPrivateKey::random().public_key();
        let v6: SocketAddr = "[2001:db8::7]:41641".parse().unwrap();
        let v4: SocketAddr = "198.51.100.7:41641".parse().unwrap();

        sock.set_netmap_endpoints(peer, [v6, v4]);

        assert_eq!(
            sock.candidate_addrs(&peer),
            vec![v4],
            "an IPv6 netmap endpoint must not become a candidate on an IPv4-only socket"
        );
        assert!(
            !lock(&sock.addr_to_disco).contains_key(&v6),
            "a dropped endpoint must not be attributed either"
        );
    }

    /// When every ping in a sweep fails to send, the socket itself is in trouble (a link that went
    /// down, a bind that died), and that is worth one warning per sweep: not silence, and not one
    /// line per ping. A sweep where some pings went out stays quiet (`#606`: a single failing
    /// candidate must neither abort nor alarm).
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_sweep_where_every_ping_fails_to_send_warns_once() {
        let sock = plain_sock().await;
        let peer = DiscoPrivateKey::random().public_key();
        // Two addresses the IPv4-only socket cannot send to, injected through the unfiltered seam
        // (the production entry points drop them before any send).
        let dead: [SocketAddr; 2] = [
            "[::1]:41641".parse().unwrap(),
            "[::1]:41642".parse().unwrap(),
        ];
        sock.add_peer_endpoints_unfiltered(peer, dead);

        let sent = sock.send_pings_to_peer_now(&peer).await.unwrap();
        assert_eq!(sent, 0, "precondition: nothing could be sent");
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|line| line.contains("every disco ping in this sweep failed to send"))
                .count()
            {
                1 => Ok(()),
                n => Err(format!(
                    "a sweep that sends nothing must warn exactly once (two pings failed), got {n}"
                )),
            }
        });
    }

    /// `send_pings_to_peer_now` pings **every** candidate immediately, bypassing the per-candidate
    /// `DISCO_PING_INTERVAL` (5s) discovery floor that the periodic `send_pings` honors. This is the
    /// event-driven `CallMeMaybe` hole-punch trigger (Go `endpoint.handleCallMeMaybe` zeroes
    /// `lastPing` then `sendDiscoPingsLocked`). The floor is proven first (a second `send_pings`
    /// right after the first sends nothing), then the forced sweep is shown to ignore it.
    #[tokio::test]
    async fn send_pings_to_peer_now_bypasses_discovery_floor() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco, our_node)
            .await
            .unwrap();

        // Two pingable candidates for one peer; a real sink absorbs the pings.
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let target = sink.local_addr().unwrap();
        let other = SocketAddr::new(target.ip(), target.port().wrapping_add(1).max(1));
        let peer = DiscoPrivateKey::random().public_key();
        sock.add_peer_endpoints_unfiltered(peer, [target, other]);

        // First periodic sweep pings both candidates and stamps their `last_ping`.
        sock.note_peer_activity(&peer, Instant::now());
        let first = sock.send_pings().await.unwrap();
        assert_eq!(first, 2, "the first periodic sweep pings both candidates");

        // A second periodic sweep immediately after is fully floored — both were pinged < 5s ago,
        // and neither is a confirmed best (no pong arrived), so nothing is re-sent. The `0` here is
        // specifically the per-candidate `DISCO_PING_INTERVAL` floor, NOT a `needs_refresh`
        // short-circuit: no pong arrived, so `trust_until` is None, so `needs_refresh` is `true`
        // (the `None => true` arm) and `send_pings` *does* reach `candidates_to_ping` — where the
        // floor (not the heartbeat gate) returns the empty set. If a future refactor made
        // `needs_refresh` false for an unconfirmed peer, this `0` would be vacuous, so that
        // reachability is the load-bearing precondition of this assertion.
        let floored = sock.send_pings().await.unwrap();
        assert_eq!(
            floored, 0,
            "the periodic sweep honors the 5s per-candidate floor"
        );

        // The forced sweep ignores that floor: a CallMeMaybe just told us to ping NOW, so both
        // candidates are re-pinged despite having been pinged moments ago.
        let forced = sock.send_pings_to_peer_now(&peer).await.unwrap();
        assert_eq!(
            forced, 2,
            "send_pings_to_peer_now re-pings every candidate, bypassing the discovery floor"
        );
    }

    /// `send_pings_to_peer_now` for a peer with no path entry is a harmless no-op (zero pings, no
    /// panic) — a CallMeMaybe whose endpoints were all filtered out leaves no candidates to ping.
    #[tokio::test]
    async fn send_pings_to_peer_now_unknown_peer_is_noop() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco, our_node)
            .await
            .unwrap();

        let unknown = DiscoPrivateKey::random().public_key();
        let sent = sock.send_pings_to_peer_now(&unknown).await.unwrap();
        assert_eq!(sent, 0, "pinging an unknown peer sends nothing");
    }

    /// Confirm a direct path from `sock` to `peer` at `addr` without any real UDP round trip:
    /// register a ping we "sent" under a known tx id, then feed the peer's sealed pong through the
    /// production `handle_disco`. This is the same seam
    /// `a_direct_path_wins_over_a_confirmed_relay_path` uses; the socket is loopback-bound and
    /// nothing is put on the wire.
    async fn confirm_direct_path(
        sock: &MagicSock,
        our_disco: &DiscoPrivateKey,
        peer: &DiscoPrivateKey,
        addr: SocketAddr,
    ) {
        let peer_pub = peer.public_key();
        sock.add_peer_endpoints_unfiltered(peer_pub, [addr]);
        let tx_id = disco::random_tx_id();
        {
            let mut paths = lock(&sock.paths);
            paths
                .get_mut(&peer_pub)
                .unwrap()
                .note_ping_sent(tx_id, addr, Instant::now());
        }
        let mut pong = disco::seal_pong(peer, &our_disco.public_key(), tx_id, addr).unwrap();
        let msg = disco::open(our_disco, &mut pong).unwrap();
        sock.handle_disco(msg, addr).await.unwrap();
        assert_eq!(
            sock.best_addr(&peer_pub),
            Some(addr),
            "precondition: the pong must have confirmed the direct path"
        );
    }

    /// Whether a path was reported as gained since the last call.
    async fn gained(sock: &MagicSock) -> bool {
        tokio::time::timeout(Duration::ZERO, sock.path_gained.notified())
            .await
            .is_ok()
    }

    /// A direct path is reported once when it becomes trusted, not at each refresh, and again
    /// when it comes back after its trust ended: by a pong, or by data under `silent-disco`.
    #[tokio::test]
    async fn a_gained_direct_path_is_reported_once() {
        let (us, peer) = (DiscoPrivateKey::random(), DiscoPrivateKey::random());
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), us.clone(), node_key)
            .await
            .unwrap();
        let addr = "127.0.0.1:41641".parse().unwrap();
        assert!(!gained(&sock).await);
        confirm_direct_path(&sock, &us, &peer, addr).await;
        assert!(gained(&sock).await, "the first pong");
        confirm_direct_path(&sock, &us, &peer, addr).await;
        assert!(!gained(&sock).await, "a refresh");
        sock.lapse_direct_trust_for_test(&peer.public_key());
        confirm_direct_path(&sock, &us, &peer, addr).await;
        assert!(gained(&sock).await, "a pong after the trust ended");

        sock.set_silent_disco(true);
        sock.note_data_recv_activity(&peer.public_key(), addr);
        assert!(!gained(&sock).await, "data on a trusted path");
        sock.lapse_direct_trust_for_test(&peer.public_key());
        sock.note_data_recv_activity(&peer.public_key(), addr);
        assert!(gained(&sock).await, "data after the trust ended");
    }

    /// The same for a peer-relay path.
    #[tokio::test]
    async fn a_gained_relay_path_is_reported_once() {
        let us = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x52);
        let (sock, mut sends) = relay_client(&us).await;
        confirm_relay_path(&sock, &fx, &us, &mut sends).await;
        assert!(gained(&sock).await, "the first pong");
        assert!(!gained(&sock).await);
    }

    /// The tick at which the periodic prober's refresh gate first opens for a path confirmed now:
    /// just inside `TRUST_DURATION`, which is well inside the `REFRESH_BEFORE_EXPIRY` lead (that
    /// constant is private to `path`, so this picks an instant that is unambiguously past it).
    fn heartbeat_tick() -> Instant {
        Instant::now() + crate::path::TRUST_DURATION - Duration::from_millis(100)
    }

    /// The attribute reaches peers known before and after it is set, a session's idle end schedules
    /// a probe that really leaves the socket, and data on the path puts it off.
    #[tokio::test]
    async fn lifetime_probes_follow_the_attribute_and_leave_the_socket() {
        let (low, high) = {
            let (a, b) = (DiscoPrivateKey::random(), DiscoPrivateKey::random());
            if a.public_key() < b.public_key() {
                (a, b)
            } else {
                (b, a)
            }
        };
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sink.local_addr().unwrap();
        let idle = Instant::now() + crate::SESSION_ACTIVE_TIMEOUT + Duration::from_secs(1);
        for before in [true, false] {
            let node_key = ts_keys::NodePrivateKey::random().public_key();
            let sock = MagicSock::bind(localhost(), low.clone(), node_key)
                .await
                .unwrap();
            let peer = high.public_key();
            if !before {
                sock.set_probe_udp_lifetime(true);
            }
            sock.confirm_direct_path_for_test(peer, addr);
            sock.note_peer_activity(&peer, Instant::now());
            assert_eq!(
                sock.send_lifetime_pings(Instant::now()).await.unwrap(),
                None,
                "active, or off"
            );
            sock.set_probe_udp_lifetime(true);
            // The last heartbeat, just before the session is found idle.
            lock(&sock.paths).get_mut(&peer).unwrap().note_udp(idle);

            let due = sock.send_lifetime_pings(idle).await.unwrap();
            assert_eq!(due, Some(idle + Duration::from_secs(8)));
            assert_eq!(sock.send_lifetime_pings(due.unwrap()).await.unwrap(), None);
            let mut buf = [0u8; 256];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
                .await
                .expect("the probe leaves the socket")
                .unwrap();
            assert!(matches!(
                disco::open(&high, &mut buf[..n]).unwrap(),
                Inbound::Ping { .. }
            ));

            // Both directions of data count as activity.
            let last_udp = || {
                let mut paths = lock(&sock.paths);
                paths.get_mut(&peer).unwrap().take_last_udp_for_test()
            };
            last_udp();
            sock.send_direct(&peer, addr, b"data").await.unwrap();
            assert!(last_udp().is_some(), "sent data");
            sink.recv_from(&mut buf).await.unwrap();
            lock(&sock.addr_to_disco).insert(addr, peer);
            sink.send_to(&[4, 0, 0, 0], sock.local_addr().unwrap())
                .await
                .unwrap();
            sock.recv_data().await.unwrap().unwrap();
            assert!(last_udp().is_some(), "received data");
        }
    }

    /// With peer path MTU discovery on, every discovery ping goes out once per size, the pongs
    /// record the largest, and heartbeats stay small. Turning it on or off resets the paths, and a
    /// rebind carries the don't-fragment bit over to the new socket.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn peer_mtu_discovery_probes_every_size_and_records_the_largest() {
        async fn lens(sink: &tokio::net::UdpSocket, n: usize) -> Vec<(usize, Vec<u8>)> {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 10_000];
            for _ in 0..n {
                let (len, _) =
                    tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
                        .await
                        .expect("a ping arrives")
                        .unwrap();
                got.push((len, buf[..len].to_vec()));
            }
            assert!(
                sink.try_recv_from(&mut buf).is_err(),
                "and no more than {n}"
            );
            got
        }
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sink.local_addr().unwrap();
        let (us, peer) = (DiscoPrivateKey::random(), DiscoPrivateKey::random());
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), us.clone(), node_key)
            .await
            .unwrap();
        let peer_pub = peer.public_key();
        sock.add_peer_endpoints_unfiltered(peer_pub, [addr]);

        assert_eq!(sock.send_pings_to_peer_now(&peer_pub).await.unwrap(), 1);
        let small = lens(&sink, 1).await[0].0;
        sock.confirm_direct_path_for_test(peer_pub, addr);
        sock.set_peer_mtu(false);
        assert!(sock.best_addr(&peer_pub).is_some(), "no change, no reset");

        sock.set_peer_mtu(true);
        assert!(sock.peer_mtu_enabled());
        assert_eq!(
            sock.best_addr(&peer_pub),
            None,
            "the paths are probed again"
        );
        assert_eq!(sock.send_pings_to_peer_now(&peer_pub).await.unwrap(), 6);
        let pings = lens(&sink, 6).await;
        let sizes: Vec<_> = pings.iter().map(|(len, _)| len + 28).collect();
        assert_eq!(sizes, [1280, 1360, 1400, 1500, 8000, 9000]);

        // All but the jumbo sizes come back.
        let best_mtu = || lock(&sock.paths)[&peer_pub].best_mtu();
        for (_, mut ping) in pings.into_iter().take(4) {
            let Inbound::Ping { tx_id, .. } = disco::open(&peer, &mut ping).unwrap() else {
                panic!("a padded ping is still a ping");
            };
            let mut pong = disco::seal_pong(&peer, &us.public_key(), tx_id, addr).unwrap();
            let pong = disco::open(&us, &mut pong).unwrap();
            sock.handle_disco(pong, addr).await.unwrap();
        }
        assert_eq!(sock.best_addr(&peer_pub), Some(addr));
        assert_eq!(best_mtu(), 1500);

        // Only the heartbeat is due now, and it is not padded.
        let now = Instant::now();
        sock.note_peer_activity(&peer_pub, now);
        let refresh = now + Duration::from_secs(4);
        assert_eq!(sock.send_pings_at(refresh).await.unwrap(), 1);
        assert_eq!(lens(&sink, 1).await[0].0, small);

        // The new socket refuses to fragment as well.
        sock.rebind().await.unwrap();
        #[cfg(target_os = "macos")]
        {
            let udp = sock.sock().await;
            let refused = udp.send_to(&vec![0u8; 20_000], addr).await.unwrap_err();
            assert!(crate::peer_mtu::is_too_big(&refused));
        }
        assert_eq!(sock.send_pings_to_peer_now(&peer_pub).await.unwrap(), 6);
        lens(&sink, 6).await;

        sock.set_peer_mtu(false);
        assert_eq!(sock.send_pings_to_peer_now(&peer_pub).await.unwrap(), 1);
        lens(&sink, 1).await;
    }

    /// Two engines with peer path MTU discovery on answer each other's largest probes, on every
    /// receive path: the shared socket read one datagram or one kernel batch at a time, and a
    /// socket connected to the peer. Both turn it on while a receive already waits. With it off the
    /// buffers are the small ones.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn two_engines_confirm_the_largest_probed_mtu() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Path {
            Ordinary,
            Batched,
            Connected,
        }
        async fn engine(disco: &DiscoPrivateKey, path: Path) -> Arc<MagicSock> {
            let settings = crate::connected::Settings {
                connected_sockets: path == Path::Connected,
                ..Default::default()
            };
            let node_key = ts_keys::NodePrivateKey::random().public_key();
            let sock = MagicSock::bind_with(localhost(), disco.clone(), node_key, settings)
                .await
                .unwrap()
                .with_binding_verifier(allow_all());
            sock.connected_rx.lock().await.receiver =
                (path == Path::Batched).then(|| crate::receive_batch::Receiver::new(RECV_BUF));
            Arc::new(sock)
        }
        for path in [Path::Ordinary, Path::Batched, Path::Connected] {
            if path == Path::Connected && !cfg!(target_vendor = "apple") {
                continue;
            }
            let (a_disco, b_disco) = (DiscoPrivateKey::random(), DiscoPrivateKey::random());
            let (a, b) = (engine(&a_disco, path).await, engine(&b_disco, path).await);
            let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
            let b_pub = b_disco.public_key();
            let mut receives = tokio::task::JoinSet::new();
            for sock in [&a, &b] {
                let sock = sock.clone();
                receives.spawn(async move { while sock.recv_data().await.is_ok() {} });
            }
            // Until both receives are parked on their socket.
            while a.connected_rx.try_lock().is_ok() || b.connected_rx.try_lock().is_ok() {
                tokio::task::yield_now().await;
            }

            a.set_peer_mtu(true);
            b.set_peer_mtu(true);
            a.add_peer_endpoints_unfiltered(b_pub, [b_addr]);
            if path == Path::Connected {
                let shared = b.sock().await;
                let enough = crate::connected::CONNECT_AFTER_BYTES as usize;
                let mut connected = lock(&b.connected);
                connected.note_sent(a_addr, enough, &shared);
                assert!(connected.socket_for(a_addr).is_some());
            }
            assert_eq!(a.send_pings_to_peer_now(&b_pub).await.unwrap(), 6);
            tokio::time::timeout(Duration::from_secs(5), async {
                while lock(&a.paths)[&b_pub].best_mtu() != 9000 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{path:?}: the largest answered probe is {}",
                    lock(&a.paths)[&b_pub].best_mtu()
                )
            });

            b.set_peer_mtu(false);
            assert_eq!(b.recv_len(), RECV_BUF);
            receives.shutdown().await;
            for sock in [&a, &b] {
                let state = sock.connected_rx.lock().await;
                assert_eq!(
                    state.receiver.as_ref().map(|r| r.uses_kernel_batches()),
                    (path == Path::Batched).then_some(true)
                );
            }
        }
    }

    /// A data packet larger than the path carries unfragmented goes over DERP. The path stays
    /// trusted, takes the rest of the batch, and is known to carry less from then on.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn a_packet_too_large_for_the_path_goes_over_derp() {
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), node_key)
            .await
            .unwrap();
        let peer = DiscoPrivateKey::random().public_key();
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let addr = sink.local_addr().unwrap();
        let mut derp = sock.subscribe_derp_handoff(4);
        sock.set_peer_mtu(true);
        sock.confirm_direct_path_for_test(peer, addr);
        *lock(&sock.link_mtu) = Some(1300);

        let (small, large, last) = (vec![1; 100], vec![2; 1300], vec![3; 1272]);
        sock.send_wireguard_batch(&peer, &[&small, &large, &last])
            .await
            .unwrap();
        let mut buf = [0u8; 2048];
        for sent in [&small, &last] {
            let n = tokio::time::timeout(Duration::from_secs(2), sink.recv(&mut buf))
                .await
                .expect("what fits goes direct")
                .unwrap();
            assert_eq!(&buf[..n], &sent[..]);
        }
        let (to, pkts) = derp.try_recv().expect("the large packet goes over DERP");
        assert_eq!((to, pkts.len()), (peer, 1));
        assert_eq!(pkts[0].as_ref(), &large[..]);
        assert!(derp.try_recv().is_err(), "and nothing else does");
        assert_eq!(sock.best_addr(&peer), Some(addr));
        assert_eq!(lock(&sock.paths)[&peer].best_mtu(), 1327);

        // The same over a peer relay, whose header adds 8 bytes.
        let relayed = DiscoPrivateKey::random().public_key();
        sock.confirm_relay_path_for_test(relayed, addr, 7);
        sock.send_wireguard_batch(&relayed, &[&last, &small])
            .await
            .unwrap();
        let (to, pkts) = derp.try_recv().expect("too large for the relay");
        assert_eq!((to, pkts[0].as_ref()), (relayed, &last[..]));
        let n = tokio::time::timeout(Duration::from_secs(2), sink.recv(&mut buf))
            .await
            .expect("the relay gets the small one")
            .unwrap();
        assert_eq!(n, small.len() + 8);
        assert!(sock.has_send_path(&relayed));
    }

    /// With peer path MTU discovery off, a refused packet is the error it always was: nothing goes
    /// over DERP and nothing is learned about the path, direct or peer relay.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn without_mtu_discovery_a_refused_packet_is_an_error() {
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), node_key)
            .await
            .unwrap();
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let addr = sink.local_addr().unwrap();
        let mut derp = sock.subscribe_derp_handoff(4);
        let direct = DiscoPrivateKey::random().public_key();
        let relayed = DiscoPrivateKey::random().public_key();
        // On and off again changes nothing either.
        for switched in [false, true] {
            sock.set_peer_mtu(switched);
            sock.set_peer_mtu(false);
            sock.confirm_direct_path_for_test(direct, addr);
            sock.confirm_relay_path_for_test(relayed, addr, 7);
            *lock(&sock.link_mtu) = Some(1300);
            let best_mtu = |peer| lock(&sock.paths).get(peer).map(|path| path.best_mtu());
            for peer in [&direct, &relayed] {
                let before = best_mtu(peer);
                let sent = sock.send_wireguard_batch(peer, &[&[2; 1300]]).await;
                let Err(Error::Io(refused)) = sent else {
                    panic!("switched = {switched}: {sent:?}");
                };
                assert!(crate::peer_mtu::is_too_big(&refused));
                assert_eq!(best_mtu(peer), before, "switched = {switched}");
                assert!(derp.try_recv().is_err(), "switched = {switched}");
            }
            *lock(&sock.link_mtu) = None;
        }
    }

    /// The don't-fragment option of the underlay socket follows the feature, for every address
    /// family the socket sends to, and a new socket gets it as well.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_dont_fragment_option_follows_mtu_discovery() {
        use crate::peer_mtu::tests::{OFF, ON, dont_fragment};
        for bind in ["127.0.0.1:0", "[::1]:0", "[::]:0"] {
            let bind: SocketAddr = bind.parse().unwrap();
            let node_key = ts_keys::NodePrivateKey::random().public_key();
            let sock = MagicSock::bind(bind, DiscoPrivateKey::random(), node_key)
                .await
                .unwrap()
                .with_enable_ipv6(bind.is_ipv6());
            assert_eq!(sock.local_addr().unwrap().is_ipv6(), bind.is_ipv6());
            let option = async || dont_fragment(&*sock.sock().await, bind.is_ipv6());
            let initial = option().await;
            assert!(initial.iter().all(|value| *value != ON), "{bind}");

            sock.set_peer_mtu(true);
            assert!(sock.peer_mtu_enabled(), "{bind}");
            assert!(option().await.iter().all(|value| *value == ON), "{bind}");
            sock.rebind().await.unwrap();
            assert!(
                option().await.iter().all(|value| *value == ON),
                "{bind}: rebind"
            );
            sock.set_peer_mtu(false);
            assert!(option().await.iter().all(|value| *value == OFF), "{bind}");
            sock.rebind().await.unwrap();
            assert_eq!(option().await, initial, "{bind}: a new socket, as before");
        }
    }

    /// A ping that never left is forgotten, whatever stopped it: `only-tcp-443`, or a send error.
    /// Its silence says nothing about the path.
    #[tokio::test]
    async fn unsent_pings_are_forgotten() {
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), node_key)
            .await
            .unwrap();
        let peer = DiscoPrivateKey::random().public_key();
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        sock.add_peer_endpoints_unfiltered(peer, [addr]);
        let in_flight = || lock(&sock.paths)[&peer].in_flight_len();
        for probe_mtu in [false, true] {
            sock.set_peer_mtu(probe_mtu);
            for tcp_only in [true, false] {
                sock.set_only_tcp_443(tcp_only);
                if !tcp_only {
                    lock(&sock.unreachable).insert(addr);
                }
                let what = format!("probe_mtu = {probe_mtu}, tcp_only = {tcp_only}");
                assert_eq!(sock.send_pings_to_peer_now(&peer).await.unwrap(), 0);
                assert_eq!(in_flight(), 0, "{what}");
                let answer = sock.ping_now(&peer, Duration::from_secs(1)).await;
                assert!(!matches!(answer, Ok(Some(_))));
                assert_eq!(in_flight(), 0, "{what}: ping_now");
                let answer = sock.ping_udp_now(&peer, Duration::from_secs(1)).await;
                assert!(matches!(answer, Ok(None)));
                assert_eq!(in_flight(), 0, "{what}: ping_udp_now");
            }
        }
    }

    #[tokio::test]
    async fn unreachable_refreshes_stop_even_without_a_data_send() {
        let (sock, mut sends) = relay_client(&DiscoPrivateKey::random()).await;
        let peer = DiscoPrivateKey::random().public_key();
        let relay = "127.0.0.1:41641".parse().unwrap();
        sock.confirm_relay_path_for_test(peer, relay, 7);
        sock.lapse_relay_trust_for_test(&peer);
        lock(&sock.unreachable).insert(relay);
        assert_eq!(sock.send_relay_pings().await.unwrap(), 0);
        assert_eq!(sends.try_recv().unwrap().0, relay);

        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        let mut paths = lock(&sock.relay_paths);
        assert!(paths.last_addr(&peer, now).is_some());
        assert!(paths.wanting_ping(later, Duration::ZERO).is_empty());
        assert_eq!(paths.last_addr(&peer, later), None);
        assert_eq!(
            paths.last_addr(&peer, later + Duration::from_secs(3600)),
            None
        );
    }

    /// Only host-unreachable starts a retry window for a ping that never left.
    /// Other local errors and the TCP-only gate leave the path eligible for refresh.
    #[tokio::test]
    async fn only_host_unreachable_limits_retries_of_unsent_relay_pings() {
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), DiscoPrivateKey::random(), node_key)
            .await
            .unwrap();
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let relay = sink.local_addr().unwrap();
        let peer = DiscoPrivateKey::random().public_key();
        for stopped_by in ["only-tcp-443", "refused", "unreachable", "nothing"] {
            sock.set_only_tcp_443(stopped_by == "only-tcp-443");
            sock.set_injected_write_error_for_test(match stopped_by {
                "refused" => Some(std::io::ErrorKind::ConnectionRefused),
                "unreachable" => Some(std::io::ErrorKind::HostUnreachable),
                _ => None,
            });
            for on_demand in [true, false] {
                sock.confirm_relay_path_for_test(peer, relay, 7);
                if on_demand {
                    let answer = sock.ping_udp_now(&peer, Duration::from_millis(10)).await;
                    assert!(matches!(answer, Ok(None)));
                    sock.lapse_relay_trust_for_test(&peer);
                } else {
                    sock.lapse_relay_trust_for_test(&peer);
                    let sent = sock.send_relay_pings().await.unwrap();
                    assert_eq!(sent, usize::from(stopped_by == "nothing"));
                }
                let timed_out = Instant::now() + Duration::from_secs(60);
                let mut paths = lock(&sock.relay_paths);
                let keep = matches!(stopped_by, "only-tcp-443" | "refused");
                assert_eq!(
                    paths.wanting_ping(timed_out, Duration::ZERO).len(),
                    usize::from(keep),
                    "stopped by {stopped_by}, on demand: {on_demand}"
                );
                assert_eq!(
                    paths.last_addr(&peer, timed_out).is_some(),
                    keep,
                    "stopped by {stopped_by}, on demand: {on_demand}"
                );
            }
        }
    }

    /// `set_silent_disco` reaches the path state of a peer that already exists — Go
    /// `Conn.SetSilentDisco`'s `forEachEndpoint(setHeartbeatDisabled)`. The detector is the ping set
    /// the periodic prober would emit on the heartbeat tick: the best path with the attribute
    /// clear, nothing at all with it set. Without the push this test still sees the best.
    #[tokio::test]
    async fn set_silent_disco_suppresses_an_existing_peers_heartbeat() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap();

        let peer = DiscoPrivateKey::random();
        let peer_pub = peer.public_key();
        let addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        confirm_direct_path(&sock, &our_disco, &peer, addr).await;

        let tick = heartbeat_tick();
        {
            let mut paths = lock(&sock.paths);
            let pp = paths.get_mut(&peer_pub).unwrap();
            assert!(
                pp.needs_refresh(tick),
                "precondition: the prober's gate is open on this tick"
            );
            assert_eq!(
                pp.candidates_to_ping(tick),
                vec![addr],
                "with no attribute set, the best path is re-pinged — the 2s cadence is unchanged"
            );
        }

        sock.set_silent_disco(true);
        {
            let mut paths = lock(&sock.paths);
            let pp = paths.get_mut(&peer_pub).unwrap();
            assert!(
                !pp.needs_refresh(tick),
                "control set silent-disco: the prober's gate is shut on the very tick it was open \
                 on a moment ago"
            );
            assert!(
                pp.candidates_to_ping(tick).is_empty(),
                "and nothing is pinged to this peer"
            );
        }

        sock.set_silent_disco(false);
        {
            let mut paths = lock(&sock.paths);
            let pp = paths.get_mut(&peer_pub).unwrap();
            assert_eq!(
                pp.candidates_to_ping(tick),
                vec![addr],
                "withdrawing the attribute restores the heartbeat without a restart"
            );
        }
    }

    /// A peer whose path state is created *after* control set the attribute is silent too — the
    /// half `set_silent_disco`'s walk of the existing peers cannot cover, and the common case for a
    /// node that has had the attribute since before it learned its netmap. Go gets this from
    /// `updateFromNode`, which is handed the flag when it creates an endpoint as well as when it
    /// refreshes one.
    #[tokio::test]
    async fn silent_disco_is_stamped_on_a_peer_first_seen_after_the_attribute() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap();

        // The attribute arrives with no peers known at all.
        sock.set_silent_disco(true);

        let peer = DiscoPrivateKey::random();
        let peer_pub = peer.public_key();
        let addr: SocketAddr = "127.0.0.1:51821".parse().unwrap();
        confirm_direct_path(&sock, &our_disco, &peer, addr).await;

        let tick = heartbeat_tick();
        let mut paths = lock(&sock.paths);
        let pp = paths.get_mut(&peer_pub).unwrap();
        assert!(
            !pp.needs_refresh(tick),
            "a peer learned after the attribute must not heartbeat either: on the tick where an \
             un-silenced peer's gate is open (asserted in the test above), this peer's is shut"
        );
    }

    /// The compensating arm at its production call site's doorstep: an inbound data packet from the
    /// peer's best address re-trusts that path under the attribute, so a peer carrying traffic is
    /// never demoted to DERP by the suppressed heartbeat. The "trust lapsed" starting state is
    /// produced by `invalidate_disco_path`, which is exactly the documented best-kept-but-untrusted
    /// state, so the assertion needs no wall-clock wait.
    #[tokio::test]
    async fn inbound_data_re_trusts_the_best_path_under_silent_disco() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap();

        let peer = DiscoPrivateKey::random();
        let peer_pub = peer.public_key();
        let addr: SocketAddr = "127.0.0.1:51822".parse().unwrap();
        confirm_direct_path(&sock, &our_disco, &peer, addr).await;
        sock.set_silent_disco(true);

        // Drop the trust window, keeping the best address: the peer is on DERP right now.
        lock(&sock.paths)
            .get_mut(&peer_pub)
            .unwrap()
            .invalidate_disco_path();
        assert!(
            sock.best_addr(&peer_pub).is_none(),
            "precondition: no trusted direct path, so data would ride DERP"
        );

        sock.note_data_recv_activity(&peer_pub, addr);
        assert_eq!(
            sock.best_addr(&peer_pub),
            Some(addr),
            "a datagram on the best address re-trusts the direct path under silent-disco"
        );
    }

    /// The same arm is inert without the attribute: with the heartbeat running it is the pong that
    /// re-confirms a path, and data must not stand in for one — otherwise a silently-dead path
    /// would stay trusted on the strength of packets already in flight.
    #[tokio::test]
    async fn inbound_data_does_not_re_trust_a_path_without_silent_disco() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap();

        let peer = DiscoPrivateKey::random();
        let peer_pub = peer.public_key();
        let addr: SocketAddr = "127.0.0.1:51823".parse().unwrap();
        confirm_direct_path(&sock, &our_disco, &peer, addr).await;

        lock(&sock.paths)
            .get_mut(&peer_pub)
            .unwrap()
            .invalidate_disco_path();

        sock.note_data_recv_activity(&peer_pub, addr);
        assert!(
            sock.best_addr(&peer_pub).is_none(),
            "with no attribute set, inbound data leaves the trust window alone"
        );
    }

    /// Control's `only-tcp-443` silences the disco prober, and — because Go's setter is live rather
    /// than start-time — withdrawing it restores the pings with no rebind and no restart.
    ///
    /// `send_pings_to_peer_now` is the prober under test rather than `send_pings` because it is the
    /// one whose ping set does not depend on where in the trust window the path happens to be: it
    /// sweeps every candidate. The count it returns is how many datagrams actually left the socket,
    /// which is the whole assertion.
    #[tokio::test]
    async fn only_tcp_443_refuses_every_disco_ping_and_is_live() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap();

        let peer = DiscoPrivateKey::random();
        let peer_pub = peer.public_key();
        let addr: SocketAddr = "127.0.0.1:51830".parse().unwrap();
        confirm_direct_path(&sock, &our_disco, &peer, addr).await;

        assert_eq!(
            sock.send_pings_to_peer_now(&peer_pub).await.unwrap(),
            1,
            "precondition: with no attribute set the candidate is pinged"
        );

        sock.set_only_tcp_443(true);
        assert_eq!(
            sock.send_pings_to_peer_now(&peer_pub).await.unwrap(),
            0,
            "under only-tcp-443 no disco ping may leave the socket — and the refusal is not an \
             error, it is a zero count"
        );

        sock.set_only_tcp_443(false);
        assert_eq!(
            sock.send_pings_to_peer_now(&peer_pub).await.unwrap(),
            1,
            "control withdrawing the attribute must restore UDP without a restart"
        );
    }

    /// The DERP fallback the attribute exists to produce, at the mechanism that produces it: with
    /// every disco ping refused, nothing re-confirms the peer's best path, so its trust window
    /// lapses and `best_addr` goes `None` — which is exactly how the route layer decides to relay a
    /// peer over DERP. Upstream reaches the same end the same way ("this thus implies all traffic is
    /// over DERP"); the flag never touches DERP itself.
    ///
    /// The lapse is read at a synthetic instant past `TRUST_DURATION` rather than slept through.
    #[tokio::test]
    async fn only_tcp_443_lets_a_confirmed_direct_path_lapse_onto_derp() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap();

        let peer = DiscoPrivateKey::random();
        let peer_pub = peer.public_key();
        let addr: SocketAddr = "127.0.0.1:51831".parse().unwrap();
        confirm_direct_path(&sock, &our_disco, &peer, addr).await;
        sock.set_only_tcp_443(true);

        // Unlike `silent-disco`, the path table still *wants* to heartbeat: this attribute is a
        // send-side refusal, not a scheduling change. The prober asks for the ping and gets nothing
        // on the wire.
        let tick = heartbeat_tick();
        assert!(
            lock(&sock.paths)
                .get_mut(&peer_pub)
                .unwrap()
                .needs_refresh(tick),
            "precondition: the prober's gate is open — the refusal is at the socket, not here"
        );
        // The peer has traffic, so the heartbeat is due rather than skipped as idle.
        sock.note_peer_activity(&peer_pub, tick);
        assert_eq!(
            sock.send_pings_at(tick).await.unwrap(),
            0,
            "the periodic prober puts nothing on the wire under the attribute"
        );

        // With no pong to refresh it, the trust window runs out and the peer rides DERP.
        let lapsed = Instant::now() + crate::path::TRUST_DURATION + Duration::from_millis(1);
        assert!(
            lock(&sock.paths)
                .get(&peer_pub)
                .unwrap()
                .best_addr(lapsed)
                .is_none(),
            "an unrefreshed path must lapse, which is what puts this peer on DERP"
        );

        sock.set_only_tcp_443(false);
        assert_eq!(
            sock.send_pings_at(tick).await.unwrap(),
            1,
            "control withdrawing the attribute restores the heartbeat"
        );
    }

    /// A refused WireGuard send is not a send *error*: it must not move `send_udp_error`, must not
    /// move `send_udp` either (nothing was sent), and must not be reported to the caller as a
    /// failure. This is Go's `sendUDPStd` returning `(false, nil)` — the shape that makes the caller
    /// leave the path alone instead of marking it broken.
    #[tokio::test]
    async fn only_tcp_443_refuses_wireguard_data_without_recording_a_send_error() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap();

        let peer = DiscoPrivateKey::random();
        let peer_pub = peer.public_key();
        let addr: SocketAddr = "127.0.0.1:51832".parse().unwrap();
        confirm_direct_path(&sock, &our_disco, &peer, addr).await;
        sock.set_only_tcp_443(true);

        let m = crate::metrics::metrics();
        let (sent_before, err_before, bytes_before) = (
            m.send_udp.value(),
            m.send_udp_error.value(),
            m.send_udp_bytes.value(),
        );

        sock.send_wireguard(&peer_pub, b"wireguard payload")
            .await
            .expect("a refused send is not an error to the caller");

        assert_eq!(
            m.send_udp_error.value(),
            err_before,
            "a refusal must never be counted as a failed send"
        );
        assert_eq!(
            m.send_udp.value(),
            sent_before,
            "and must not be counted as a successful one either — nothing left the socket"
        );
        assert_eq!(
            m.send_udp_bytes.value(),
            bytes_before,
            "no bytes went on the wire, so none may be accounted for"
        );
    }

    /// An inbound disco ping is still authenticated and still learns the sender's address, but the
    /// pong that would answer it is refused: a pong is UDP like anything else. `disco_pong_sent`
    /// must not move — that counter means "a datagram left the socket".
    #[tokio::test]
    async fn only_tcp_443_sends_no_pong_for_an_inbound_ping() {
        let sender_disco = DiscoPrivateKey::random();
        let sender_node = ts_keys::NodePrivateKey::random().public_key();
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();

        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier_for(sender_disco.public_key(), sender_node));
        sock.set_only_tcp_443(true);

        // A real bound sink so the only reason no pong is emitted is the gate, not a dead peer.
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let from = sink.local_addr().unwrap();

        let m = crate::metrics::metrics();
        let (pong_sent_before, ping_recv_before) =
            (m.disco_pong_sent.value(), m.disco_ping_recv.value());

        let mut ping = disco::seal_ping(
            &sender_disco,
            sender_node,
            &our_disco.public_key(),
            disco::random_tx_id(),
        )
        .unwrap();
        let msg = disco::open(&our_disco, &mut ping).unwrap();
        sock.handle_disco(msg, from)
            .await
            .expect("a refused pong is not an error");

        assert_eq!(
            m.disco_ping_recv.value(),
            ping_recv_before + 1,
            "the inbound ping is still authenticated and accounted for — this is a send-side gate"
        );
        assert_eq!(
            m.disco_pong_sent.value(),
            pong_sent_before,
            "no pong may leave the socket under only-tcp-443"
        );
    }

    /// `ping_now` under the attribute answers "no reply" straight away instead of parking the caller
    /// for the whole timeout on a pong that cannot exist, and leaves no waiter behind. The timeout
    /// is deliberately long: if the gate were missing, this test would take that long to finish.
    #[tokio::test]
    async fn only_tcp_443_makes_ping_now_answer_none_without_leaking_a_waiter() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap();

        let peer = DiscoPrivateKey::random();
        let peer_pub = peer.public_key();
        let addr: SocketAddr = "127.0.0.1:51833".parse().unwrap();
        confirm_direct_path(&sock, &our_disco, &peer, addr).await;
        sock.set_only_tcp_443(true);

        let started = Instant::now();
        let answer = sock
            .ping_now(&peer_pub, Duration::from_secs(30))
            .await
            .expect("a refused ping is not an error");
        assert!(answer.is_none(), "no ping went out, so there is no RTT");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the refusal must be immediate, not a wait for the full timeout"
        );
        assert!(
            sock.ping_waiters_is_empty(),
            "the waiter registered before the send must be reaped when the send is refused"
        );
    }

    /// The netcheck-shaped send carries Go's *other* refusal kind: `send_stun_request` returns an
    /// explicit [`Error::OnlyTcp443`] (Go `sendUDPNetcheck`'s `errors.ErrUnsupported`), so a sweep
    /// records the probe as skipped rather than attempted-and-lost. It also mints no transaction id
    /// and consumes none of the in-flight budget, so nothing is left behind for the netmap that
    /// withdraws the attribute.
    #[tokio::test]
    async fn only_tcp_443_refuses_stun_explicitly_and_mints_no_transaction() {
        let sock = MagicSock::bind(
            localhost(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();

        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let server = sink.local_addr().unwrap();

        sock.set_only_tcp_443(true);
        let err = sock
            .send_stun_request(server)
            .await
            .expect_err("a netcheck probe under only-tcp-443 must refuse explicitly");
        assert!(
            matches!(err, Error::OnlyTcp443),
            "the refusal kind is what tells the sweep 'skipped', not 'failed'; got {err:?}"
        );
        assert!(
            sock.stun_in_flight.lock().unwrap().is_empty(),
            "a refused probe must record no transaction"
        );
        assert_eq!(
            sock.stun_in_flight_remaining(),
            MAX_STUN_IN_FLIGHT,
            "and must consume none of the in-flight budget"
        );

        // Withdrawn on the next netmap: STUN resumes at once, on the same socket.
        sock.set_only_tcp_443(false);
        sock.send_stun_request(server)
            .await
            .expect("withdrawing the attribute restores STUN with no restart");
        assert_eq!(
            sock.stun_in_flight.lock().unwrap().len(),
            1,
            "the resumed request is recorded like any other"
        );
    }

    /// The peer-relay leg is UDP too, so it is refused by the same gate — upstream routes it
    /// through the very same `sendUDP` chokepoint (`isGeneveEncap` changes the framing, not the
    /// refusal). Asserted on the relay send tap, which is the exact bytes this node puts on the
    /// wire: after the attribute, a confirmed relay path emits nothing, for data or for its refresh
    /// ping, and neither refusal is an error.
    ///
    /// This is the *datagram* half only. Switching the relay **client** off — declining a
    /// `CallMeMaybeVia` and the allocations behind it, Go's `relayClientEnabled` — is the other half
    /// of Go's predicate and is not in this change.
    #[tokio::test]
    async fn only_tcp_443_refuses_the_peer_relay_leg() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(0x0B_CD_EF);
        let peer_pub = fx.peer.public_key();
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

        // Precondition: the relay path carries data and answers a refresh ping, and it is the only
        // path this peer has.
        a.send_wireguard(&peer_pub, b"before").await.unwrap();
        let (to, _) = sends.try_recv().expect("the relay path must carry data");
        assert_eq!(to, fx.addr, "data goes through the relay server");
        assert!(
            a.send_relay_ping(peer_pub, (fx.server.public_key(), fx.vni, 1), fx.addr)
                .await
                .unwrap(),
            "precondition: the relay refresh ping goes out with no attribute set"
        );
        drop(sends.try_recv().expect("that refresh ping is on the wire"));

        a.set_only_tcp_443(true);

        a.send_wireguard(&peer_pub, b"after")
            .await
            .expect("a refused relay send is not an error to the caller");
        assert!(
            sends.try_recv().is_err(),
            "under only-tcp-443 nothing may leave on the relay leg either"
        );

        assert!(
            !a.send_relay_ping(peer_pub, (fx.server.public_key(), fx.vni, 1), fx.addr)
                .await
                .unwrap(),
            "and the relay refresh ping reports 'not sent' rather than erroring or counting itself"
        );
        assert!(
            sends.try_recv().is_err(),
            "no relay refresh datagram may reach the wire"
        );
    }

    /// A CallMeMaybe that arrives on the **UDP socket** is dropped unread: no endpoint is learned
    /// and no ping is sent, even from a sender an allow-all verifier would happily admit.
    ///
    /// Upstream's `Conn.handleDiscoMessage` identifies a CallMeMaybe's sender by `derpNodeSrc`, and
    /// the UDP receive path passes a zero one, so the arm's first check — "CallMeMaybe{Via} packets
    /// should only come via DERP" — refuses every UDP-borne one. The allow-all verifier is the
    /// point of the test: it proves the drop is the arrival-path refusal and not the binding gate.
    ///
    /// Both halves are asserted through the production entry point. `candidate_addrs` shows nothing
    /// was learned; `send_pings` returning 0 shows nothing was pinged — a learned-and-force-pinged
    /// candidate would have been stamped by `note_ping_sent`, and an unstamped-but-learned one
    /// would make the sweep return 1, so 0 with an empty candidate set is the only outcome
    /// consistent with a full drop.
    #[tokio::test]
    async fn direct_call_me_maybe_is_dropped_as_derp_only() {
        let sender_disco = DiscoPrivateKey::random();
        let recv_disco = DiscoPrivateKey::random();
        let recv_node = ts_keys::NodePrivateKey::random().public_key();

        let recv = MagicSock::bind(localhost(), recv_disco, recv_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());

        // A public (pingable) candidate — loopback would be dropped by `is_pingable_candidate`
        // anyway, so it could not tell a refusal apart from the sanitizer.
        let public_ep: SocketAddr = "203.0.113.40:41641".parse().unwrap();
        let from: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        let sender_pub = sender_disco.public_key();

        recv.handle_disco(
            Inbound::CallMeMaybe {
                sender: sender_pub,
                endpoints: vec![public_ep],
            },
            from,
        )
        .await
        .unwrap();

        assert!(
            recv.candidate_addrs(&sender_pub).is_empty(),
            "a CallMeMaybe on the UDP socket must learn no endpoint"
        );
        recv.note_peer_activity(&sender_pub, Instant::now());
        assert_eq!(
            recv.send_pings().await.unwrap(),
            0,
            "and there is nothing for the periodic sweep to ping either"
        );
    }

    /// The other half of the UDP-socket refusal: a CallMeMaybe on the UDP socket must not kick a
    /// ping at a peer's *existing* candidate either. A kick stamps the candidate's discovery floor
    /// (`send_pings_to_peer_now` calls `note_ping_sent` before the send), so the candidate must
    /// still be due for a ping afterwards.
    #[tokio::test]
    async fn direct_call_me_maybe_kicks_no_ping_at_a_known_candidate() {
        let peer_disco = DiscoPrivateKey::random();
        let recv_disco = DiscoPrivateKey::random();
        let recv_node = ts_keys::NodePrivateKey::random().public_key();
        let recv = MagicSock::bind(localhost(), recv_disco, recv_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());

        let peer_pub = peer_disco.public_key();
        let known_ep: SocketAddr = "203.0.113.40:41641".parse().unwrap();
        recv.add_peer_endpoints(peer_pub, [known_ep]);

        let advertised: SocketAddr = "203.0.113.41:41641".parse().unwrap();
        let from: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        recv.handle_disco(
            Inbound::CallMeMaybe {
                sender: peer_pub,
                endpoints: vec![known_ep, advertised],
            },
            from,
        )
        .await
        .unwrap();

        assert_eq!(
            recv.candidate_addrs(&peer_pub),
            vec![known_ep],
            "a CallMeMaybe on the UDP socket must learn no endpoint"
        );
        assert_eq!(
            lock(&recv.paths)
                .get_mut(&peer_pub)
                .unwrap()
                .candidates_to_ping(Instant::now()),
            vec![known_ep],
            "a CallMeMaybe on the UDP socket must send no immediate ping"
        );
    }

    /// End-to-end wiring guard for the **relayed-over-DERP** CallMeMaybe path
    /// (`handle_relayed_disco`): the canonical hard-NAT hole-punch must kick the immediate
    /// force-ping. Same deterministic floor-based detector as the direct test. Locks the
    /// `send_pings_to_peer_now` call site in `handle_relayed_disco` against silent deletion.
    #[tokio::test]
    async fn relayed_call_me_maybe_kicks_immediate_ping() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let recv = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());

        let peer_disco = DiscoPrivateKey::random();
        let public_ep: SocketAddr = "203.0.113.60:41641".parse().unwrap();
        let mut frame =
            disco::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[public_ep]).unwrap();

        assert_eq!(
            recv.handle_relayed_disco(&mut frame, derp_src()).await,
            RelayedDisco::Consumed,
            "the relayed CallMeMaybe is consumed"
        );
        assert_eq!(
            recv.candidate_addrs(&peer_disco.public_key()),
            vec![public_ep],
            "the relayed CallMeMaybe's endpoint must be learned"
        );
        recv.note_peer_activity(&peer_disco.public_key(), Instant::now());
        assert_eq!(
            recv.send_pings().await.unwrap(),
            0,
            "the relayed CallMeMaybe already force-pinged the candidate, so the sweep floors it"
        );
    }

    /// The node key a sealed ping carries, opened as the peer holding `peer`.
    fn ping_node_key(mut wire: Vec<u8>, peer: &DiscoPrivateKey) -> Option<NodePublicKey> {
        match disco::open(peer, &mut wire).expect("a sealed ping") {
            Inbound::Ping {
                claimed_node_key, ..
            } => claimed_node_key,
            other => panic!("expected a ping, got {other:?}"),
        }
    }

    /// Go `Conn.SetPrivateKey`: pings carry the node key in force when they are sealed. The
    /// periodic sweep and the on-demand `ping_now` seal the key `set_node_key` last installed.
    #[tokio::test]
    async fn disco_pings_seal_the_current_node_key() {
        let old = ts_keys::NodePrivateKey::random().public_key();
        let new = ts_keys::NodePrivateKey::random().public_key();
        let sock = Arc::new(
            MagicSock::bind(localhost(), DiscoPrivateKey::random(), old)
                .await
                .unwrap(),
        );
        let sink = UdpSocket::bind(localhost()).await.unwrap();
        let peer = DiscoPrivateKey::random();
        sock.add_peer_endpoints_unfiltered(peer.public_key(), [sink.local_addr().unwrap()]);
        let mut buf = vec![0u8; 2048];

        sock.note_peer_activity(&peer.public_key(), Instant::now());
        assert_eq!(sock.send_pings().await.unwrap(), 1);
        let n = tokio::time::timeout(Duration::from_secs(5), sink.recv(&mut buf))
            .await
            .expect("a ping reaches the sink")
            .unwrap();
        assert_eq!(ping_node_key(buf[..n].to_vec(), &peer), Some(old));

        sock.set_node_key(new);
        assert_eq!(
            sock.send_pings_to_peer_now(&peer.public_key())
                .await
                .unwrap(),
            1
        );
        let n = tokio::time::timeout(Duration::from_secs(5), sink.recv(&mut buf))
            .await
            .expect("a ping reaches the sink")
            .unwrap();
        assert_eq!(
            ping_node_key(buf[..n].to_vec(), &peer),
            Some(new),
            "the sweep's ping"
        );

        let pinger = sock.clone();
        let target = peer.public_key();
        let ping =
            tokio::spawn(async move { pinger.ping_now(&target, Duration::from_millis(300)).await });
        let n = tokio::time::timeout(Duration::from_secs(5), sink.recv(&mut buf))
            .await
            .expect("a ping reaches the sink")
            .unwrap();
        assert_eq!(
            ping_node_key(buf[..n].to_vec(), &peer),
            Some(new),
            "the on-demand ping"
        );
        assert_eq!(ping.await.unwrap().unwrap(), None, "nobody answers");
    }

    /// The relay-path ping seals the current node key too.
    #[tokio::test]
    async fn a_relay_ping_seals_the_current_node_key() {
        let our_disco = DiscoPrivateKey::random();
        let fx = RelayFixture::new(41);
        let (a, mut sends) = relay_client(&our_disco).await;
        confirm_relay_path(&a, &fx, &our_disco, &mut sends).await;

        let new = ts_keys::NodePrivateKey::random().public_key();
        a.set_node_key(new);
        assert!(
            a.send_relay_ping(
                fx.peer.public_key(),
                (fx.server.public_key(), fx.vni, 1),
                fx.addr
            )
            .await
            .unwrap()
        );
        let (_, wire) = sends.try_recv().expect("a relayed ping must be sent");
        let ping = expect_relay_frame(&wire, fx.vni, false);
        assert_eq!(ping_node_key(ping, &fx.peer), Some(new));
    }

    /// Go v1.106.0 `shouldRebind` (wgengine/magicsock/magicsock_notplan9.go:17-33) and
    /// `neterror.IsBadSocketError` (net/neterror/neterror_unix.go:15-32): only EPIPE, ENOTCONN,
    /// and EPERM trigger write-error rebind, and only EBADF/ENOTSOCK trigger read-error rebind.
    #[test]
    fn socket_error_classification_matches_go() {
        assert_eq!(
            should_rebind_on_write_error(&std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
            Some("broken-pipe")
        );
        assert_eq!(
            should_rebind_on_write_error(&std::io::Error::from(std::io::ErrorKind::NotConnected)),
            Some("broken-pipe")
        );
        assert_eq!(
            should_rebind_on_write_error(&std::io::Error::from(
                std::io::ErrorKind::PermissionDenied
            )),
            Some("operation-not-permitted")
        );
        for kind in [
            std::io::ErrorKind::HostUnreachable,
            std::io::ErrorKind::NetworkUnreachable,
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::WouldBlock,
        ] {
            assert_eq!(
                should_rebind_on_write_error(&std::io::Error::from(kind)),
                None,
                "{kind:?} must not trigger a write-error rebind"
            );
        }

        #[cfg(any(target_vendor = "apple", target_os = "linux"))]
        {
            assert_eq!(
                should_rebind_on_write_error(&std::io::Error::from_raw_os_error(libc::EPERM)),
                Some("operation-not-permitted")
            );
            for code in [libc::EPIPE, libc::ENOTCONN] {
                assert_eq!(
                    should_rebind_on_write_error(&std::io::Error::from_raw_os_error(code)),
                    Some("broken-pipe")
                );
            }
            assert_eq!(
                should_rebind_on_write_error(&std::io::Error::from_raw_os_error(libc::EACCES)),
                None,
                "EACCES is distinct from EPERM and must not trigger a rebind"
            );
            assert_eq!(
                should_rebind_on_read_error(&std::io::Error::from_raw_os_error(libc::EBADF)),
                Some("bad-socket")
            );
            assert_eq!(
                should_rebind_on_read_error(&std::io::Error::from_raw_os_error(libc::ENOTSOCK)),
                Some("bad-socket")
            );
            assert_eq!(
                should_rebind_on_read_error(&std::io::Error::from_raw_os_error(libc::EHOSTUNREACH)),
                None
            );
        }
    }

    /// A STUN write that fails with an error a rebind heals asks for the rebind like any other
    /// write, for the current socket generation, and leaves no transaction in flight. The
    /// TCP-443-only refusal stays its own error and asks for nothing.
    #[tokio::test]
    async fn a_failed_stun_write_asks_for_a_rebind() {
        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let mut rx = sock.subscribe_rebind_wanted();
        let server: SocketAddr = "127.0.0.1:3478".parse().unwrap();

        sock.set_injected_write_error_for_test(Some(std::io::ErrorKind::HostUnreachable));
        assert!(sock.send_stun_request(server).await.is_err());
        assert!(
            !rx.has_changed().unwrap(),
            "EHOSTUNREACH is not healed by a rebind"
        );

        sock.set_injected_write_error_for_test(Some(std::io::ErrorKind::BrokenPipe));
        assert!(sock.send_stun_request(server).await.is_err());
        let req = rx.borrow_and_update().expect("a rebind is requested");
        assert_eq!((req.generation, req.reason), (1, "broken-pipe"));
        assert!(sock.stun_in_flight.lock().unwrap().is_empty());

        sock.set_injected_write_error_for_test(None);
        sock.set_only_tcp_443(true);
        assert!(matches!(
            sock.send_stun_request(server).await,
            Err(Error::OnlyTcp443)
        ));
        assert!(!rx.has_changed().unwrap());
    }

    /// A rebind request for an older socket never replaces a newer one, even from a notifier that
    /// passed the first generation check before the socket was replaced: the check runs again
    /// under the channel's lock, and receivers are not woken.
    #[tokio::test]
    async fn a_stale_rebind_request_never_overwrites_a_newer_one() {
        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let mut rx = sock.subscribe_rebind_wanted();
        sock.rebind().await.unwrap();
        assert_eq!(sock.socket_generation(), 2);
        sock.raise_rebind_wanted("bad-socket", 2);
        let newer = rx.borrow_and_update().expect("requested");

        sock.raise_rebind_wanted("broken-pipe", 1);
        assert!(!rx.has_changed().unwrap(), "stale generation");

        // As if the notifier for generation 1 had checked before the rebind and resumed now.
        sock.sock
            .send_modify(|bound| bound.as_mut().unwrap().generation = 1);
        sock.raise_rebind_wanted("broken-pipe", 1);
        assert!(!rx.has_changed().unwrap(), "the newer request is kept");
        assert_eq!(*rx.borrow(), Some(newer));
    }

    /// An injected EPERM/EPIPE/ENOTCONN write error raises a `RebindRequest` for the current
    /// socket generation; `HostUnreachable` never raises one; and stale socket generations are
    /// ignored after `rebind()`.
    #[tokio::test]
    async fn write_errors_signal_rebind_wanted_and_ignore_stale_generations() {
        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            ts_keys::NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let mut rx = sock.subscribe_rebind_wanted();
        let dest: SocketAddr = "127.0.0.1:9".parse().unwrap();

        // EHOSTUNREACH must never trigger a global socket rebind.
        sock.set_injected_write_error_for_test(Some(std::io::ErrorKind::HostUnreachable));
        assert!(sock.send_udp(b"pkt", dest).await.is_err());
        assert_eq!(*rx.borrow(), None);

        // EPERM raises a rebind request for generation 1.
        sock.set_injected_write_error_for_test(Some(std::io::ErrorKind::PermissionDenied));
        assert!(sock.send_udp(b"pkt", dest).await.is_err());
        let req = rx.borrow_and_update().expect("rebind wanted on EPERM");
        assert_eq!(req.generation, 1);
        assert_eq!(req.reason, "operation-not-permitted");

        // After a rebind bumps the generation to 2, a late error on generation 1 is ignored.
        sock.rebind().await.unwrap();
        assert_eq!(sock.socket_generation(), 2);
        sock.note_write_error(&std::io::Error::from(std::io::ErrorKind::BrokenPipe), 1);
        assert_eq!(rx.borrow().unwrap().seq, req.seq);

        // An error on the live generation 2 raises a fresh request.
        sock.set_injected_write_error_for_test(Some(std::io::ErrorKind::BrokenPipe));
        assert!(sock.send_udp(b"pkt", dest).await.is_err());
        let req2 = rx.borrow_and_update().expect("rebind wanted on EPIPE");
        assert_eq!(req2.generation, 2);
        assert_eq!(req2.reason, "broken-pipe");
        assert!(req2.seq > req.seq);
    }

    /// `handle_relayed_disco` must reject `AllocateUDPRelayEndpointRequest` when the sealing disco
    /// key does not bind to `derpNodeSrc`, and invoke the handler when it does
    /// (Go `wgengine/magicsock/magicsock.go:2559-2572`).
    #[tokio::test]
    async fn allocate_request_requires_disco_to_node_key_binding() {
        let server_disco = DiscoPrivateKey::random();
        let server_node = ts_keys::NodePrivateKey::random().public_key();
        let peer_disco = DiscoPrivateKey::random();
        let peer_disco_pub = peer_disco.public_key();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let other_node = ts_keys::NodePrivateKey::random().public_key();
        let remote_disco = DiscoPrivateKey::random().public_key();

        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_disco.clone(),
            server_node,
        )
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(move |dk, nk| {
            *dk == peer_disco_pub && nk == Some(&peer_node)
        }));

        let ep = RelayServerEndpoint {
            server_disco: server_disco.public_key(),
            client_disco: [peer_disco_pub, remote_disco],
            lamport_id: 1,
            vni: 7,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec!["198.51.100.1:40000".parse().unwrap()],
        };
        let ep_clone = ep.clone();
        sock.set_relay_alloc_handler(Some(Arc::new(move |_nk, _dk, _pair| {
            let ep = ep_clone.clone();
            Box::pin(async move { Some(ep) })
        })));

        // Wrong DERP source node key -> dropped before handler runs.
        let mut wrong_node_req = disco::seal_allocate_request(
            &peer_disco,
            &server_disco.public_key(),
            [peer_disco_pub, remote_disco],
            1,
        )
        .unwrap();
        assert_eq!(
            sock.handle_relayed_disco(&mut wrong_node_req, derp_src_of(other_node))
                .await,
            RelayedDisco::Consumed
        );

        // Matching DERP source node key -> handler runs and Reply is returned.
        let mut ok_req = disco::seal_allocate_request(
            &peer_disco,
            &server_disco.public_key(),
            [peer_disco_pub, remote_disco],
            2,
        )
        .unwrap();
        let RelayedDisco::Reply { to, mut frame } = sock
            .handle_relayed_disco(&mut ok_req, derp_src_of(peer_node))
            .await
        else {
            panic!("expected AllocateUDPRelayEndpointResponse reply");
        };
        assert_eq!(to, peer_node);
        match disco::open(&peer_disco, &mut frame).unwrap() {
            Inbound::AllocateUdpRelayEndpointsResponse {
                generation,
                endpoint,
                ..
            } => {
                assert_eq!(generation, 2);
                assert_eq!(endpoint.vni, 7);
            }
            other => panic!("unexpected reply: {other:?}"),
        }
    }
}

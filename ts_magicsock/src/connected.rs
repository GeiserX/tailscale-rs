//! Connected UDP sockets per busy direct path (Apple platforms, opt-in).
//!
//! The underlay normally sends every datagram with `send_to` on one shared, unconnected socket.
//! On macOS that costs a route/PCB lookup per packet and, for IPv4, a random IP ID; under load
//! it is also where Macs get stuck at a low packet rate (tailscale/tailscale#21602). Once the
//! kernel has accepted [`CONNECT_AFTER_BYTES`] for one remote address, this opens a second socket
//! on the **same local port** (`SO_REUSEPORT` on both), `connect`s it to that address and sends
//! through it. Failed sends do not count: a flow the host cannot send on never gets a socket.
//! The kernel then delivers that remote's datagrams to the connected socket (the most specific
//! match), so each one gets a receive pump feeding the same demux as the shared socket. Nothing
//! the peer sees changes: same source address and port.
//!
//! Optionally sets `IP_DONTFRAG` (DF) on the connected sockets: macOS then skips the per-packet
//! random IP ID. WireGuard datagrams for the 1280-byte overlay are ~1360 bytes, under any
//! ordinary path MTU.
//!
//! Off by default; `TS_DEBUG_MAGICSOCK_CONNECTED_SOCKETS=1` / `TS_DEBUG_DONT_FRAGMENT=1` turn it
//! on. Go v1.102.4 has none of this: the knob names, the 1 MiB threshold and the 256-socket cap
//! follow an open upstream proposal (<https://github.com/tailscale/tailscale/issues/21602>,
//! tailscale PR 21603 and wireguard-go PR 107). Any failure to open a connected socket leaves that
//! address on the shared socket until the address is pruned or the socket rebinds.
//!
//! A connected socket that stops working goes back to the shared socket, and counting starts
//! over: after [`MAX_SEND_FAILURES`] sends in a row fail on it, or when the shared socket hears
//! from its address although the connected socket has received nothing for [`SILENT_REVERT`]
//! (it was opened on a local address the peer no longer reaches).

use core::net::SocketAddr;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{net::UdpSocket, sync::mpsc};

/// Bytes sent to one address before it gets a connected socket (the upstream proposal's 1 MiB).
pub(crate) const CONNECT_AFTER_BYTES: u64 = 1 << 20;

/// Max connected sockets at once (the upstream proposal's 256).
pub(crate) const MAX_CONNECTED: usize = 256;

/// Most addresses tracked at once. Past this, a new address first drops every address that has
/// no connected socket (byte counts and failed opens), so the table cannot grow with every
/// remote ever sent to.
const MAX_TRACKED: usize = 4 * MAX_CONNECTED;

/// Received batches queued from the connected sockets' pumps to the shared demux. A full queue
/// stops the pumps, so the excess waits in (and past that is dropped by) the kernel's socket
/// buffers rather than growing in memory.
const DEMUX_QUEUE: usize = 256;

/// A connected socket unused for this long may be replaced when the table is full.
const IDLE_EVICT: Duration = Duration::from_secs(120);

/// Consecutive failed sends after which a connected socket goes back to the shared socket. One
/// failure can be a stale ICMP error the kernel reports on the next send, so it takes several.
/// Every error counts, transient ones such as ENOBUFS included: closing a working socket costs only
/// its receive queue and another [`CONNECT_AFTER_BYTES`] before it reopens, which is cheaper than
/// keeping a dead one.
pub(crate) const MAX_SEND_FAILURES: u32 = 5;

/// A connected socket that has received nothing for this long while the shared socket hears from
/// its address goes back to the shared socket. Longer than WireGuard's 10 s keepalive.
pub(crate) const SILENT_REVERT: Duration = Duration::from_secs(30);

/// Largest datagram a receive pump reads.
const PUMP_BUF: usize = 65_535;

/// A batch and the shared socket generation the pump was opened under.
pub(crate) type Received = (
    crate::receive_batch::Received<crate::receive_batch::Datagram>,
    u64,
);

/// Settings read from the environment once, at bind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) connected_sockets: bool,
    pub(crate) dont_fragment: bool,
    /// Send batches on connected sockets with `sendmsg_x` (`batch.rs`).
    pub(crate) batched_io: bool,
}

impl Settings {
    pub(crate) fn from_env() -> Self {
        let on = |k: &str| std::env::var(k).is_ok_and(|v| v == "1" || v == "true");
        let wanted = Self {
            connected_sockets: on("TS_DEBUG_MAGICSOCK_CONNECTED_SOCKETS"),
            dont_fragment: on("TS_DEBUG_DONT_FRAGMENT"),
            batched_io: on("TS_DEBUG_MAGICSOCK_BATCHED_IO"),
        };
        if cfg!(target_vendor = "apple") {
            wanted
        } else {
            if wanted != Self::default() {
                // Delivery to the connected socket first isn't guaranteed on every kernel (Linux
                // before 5.4 delivers to the first bound socket), so this stays Apple-only.
                tracing::warn!("magicsock connected sockets / DF are Apple-only; ignoring");
            }
            Self::default()
        }
    }
}

enum Entry {
    /// Still on the shared socket; bytes the kernel accepted so far.
    Counting(u64),
    Ready {
        sock: Arc<UdpSocket>,
        pump: tokio::task::AbortHandle,
        last_used: Instant,
        /// Consecutive failed sends on `sock`.
        failures: u32,
        /// Set by the pump on every receive; cleared when the shared socket hears from this
        /// address (see [`ConnectedSockets::note_shared_recv`]).
        received: Arc<AtomicBool>,
        /// Since when `sock` is known to have received nothing.
        quiet_since: Instant,
    },
    /// Opening failed; stay on the shared socket.
    Failed,
}

/// The connected sockets of one [`MagicSock`](crate::MagicSock).
pub(crate) struct ConnectedSockets {
    settings: Settings,
    /// Peer path MTU discovery is on, so every socket must set the don't-fragment bit.
    peer_mtu: bool,
    entries: HashMap<SocketAddr, Entry>,
    ready: usize,
    to_demux: mpsc::Sender<Received>,
}

impl ConnectedSockets {
    pub(crate) fn new(settings: Settings) -> (Self, mpsc::Receiver<Received>) {
        let (tx, rx) = mpsc::channel(DEMUX_QUEUE);
        (
            Self {
                settings,
                peer_mtu: false,
                entries: HashMap::new(),
                ready: 0,
                to_demux: tx,
            },
            rx,
        )
    }

    pub(crate) fn enabled(&self) -> bool {
        self.settings.connected_sockets
    }

    /// Peer path MTU discovery was turned on or off: start over, so that the sockets opened from now
    /// on have the matching don't-fragment bit.
    pub(crate) fn set_peer_mtu(&mut self, on: bool) {
        self.peer_mtu = on;
        self.clear();
    }

    /// Whether sends on connected sockets may be batched (`sendmsg_x`).
    pub(crate) fn batched_io(&self) -> bool {
        self.settings.connected_sockets && self.settings.batched_io && crate::batch::usable()
    }

    /// The connected socket to send to `addr` on, or `None` for the shared socket. Report the
    /// outcome of a send on it to [`note_send_result`](Self::note_send_result).
    pub(crate) fn socket_for(&mut self, addr: SocketAddr) -> Option<Arc<UdpSocket>> {
        match self.entries.get_mut(&addr)? {
            Entry::Ready {
                sock, last_used, ..
            } => {
                *last_used = Instant::now();
                Some(sock.clone())
            }
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn note_sent(&mut self, addr: SocketAddr, len: usize, shared: &UdpSocket) {
        self.note_sent_on(addr, len, shared, 1);
    }

    /// The kernel accepted `len` bytes for `addr` on the `shared` socket. Counts them, and opens a
    /// connected socket on `shared`'s local address once `addr` has crossed the threshold. Call it
    /// only after a send succeeded, and only while `shared` is the published socket. Must be
    /// called from within a Tokio runtime.
    pub(crate) fn note_sent_on(
        &mut self,
        addr: SocketAddr,
        len: usize,
        shared: &UdpSocket,
        generation: u64,
    ) {
        if !self.settings.connected_sockets {
            return;
        }
        if self.entries.len() >= MAX_TRACKED && !self.entries.contains_key(&addr) {
            self.entries.retain(|_, e| matches!(e, Entry::Ready { .. }));
        }
        let entry = self.entries.entry(addr).or_insert(Entry::Counting(0));
        let Entry::Counting(sent) = entry else {
            return;
        };
        *sent += len as u64;
        if *sent < CONNECT_AFTER_BYTES || !self.make_room() {
            return;
        }
        let dont_fragment = self.peer_mtu || (self.settings.dont_fragment && addr.is_ipv4());
        let opened = shared
            .local_addr()
            .and_then(|local| open(local, addr, dont_fragment).map(|s| (s, local)));
        match opened {
            Ok((sock, local)) => {
                let sock = Arc::new(sock);
                let received = Arc::new(AtomicBool::new(false));
                let pump = spawn_pump(
                    sock.clone(),
                    addr,
                    self.to_demux.clone(),
                    generation,
                    received.clone(),
                    // `set_peer_mtu` closes this socket when it changes.
                    crate::receive_batch::buffer_len(self.peer_mtu),
                );
                let now = Instant::now();
                self.entries.insert(
                    addr,
                    Entry::Ready {
                        sock,
                        pump,
                        last_used: now,
                        failures: 0,
                        received,
                        quiet_since: now,
                    },
                );
                self.ready += 1;
                tracing::debug!(%addr, %local, connected = self.ready, "magicsock: connected socket opened");
            }
            Err(e) => {
                tracing::debug!(%addr, error = %e, "magicsock: connected socket failed; staying on shared socket");
                self.entries.insert(addr, Entry::Failed);
            }
        }
    }

    /// A send to `addr` on its connected socket `sock` succeeded (`ok`) or failed. After
    /// [`MAX_SEND_FAILURES`] failures in a row, `addr` goes back to the shared socket.
    pub(crate) fn note_send_result(&mut self, addr: SocketAddr, sock: &Arc<UdpSocket>, ok: bool) {
        let Some(Entry::Ready {
            sock: current,
            failures,
            ..
        }) = self.entries.get_mut(&addr)
        else {
            return;
        };
        // A socket since replaced (removed and reopened) says nothing about the current one.
        if !Arc::ptr_eq(current, sock) {
            return;
        }
        if ok {
            *failures = 0;
            return;
        }
        *failures += 1;
        if *failures >= MAX_SEND_FAILURES {
            self.revert(addr, "its sends keep failing");
        }
    }

    /// The shared socket received from `addr` at `now`. If `addr` has a connected socket, the
    /// kernel should have delivered there; when that socket has received nothing for
    /// [`SILENT_REVERT`], `addr` goes back to the shared socket.
    pub(crate) fn note_shared_recv(&mut self, addr: SocketAddr, now: Instant) {
        let Some(Entry::Ready {
            received,
            quiet_since,
            ..
        }) = self.entries.get_mut(&addr)
        else {
            return;
        };
        if received.swap(false, Ordering::Relaxed) {
            *quiet_since = now;
        } else if now.saturating_duration_since(*quiet_since) >= SILENT_REVERT {
            self.revert(
                addr,
                "it receives nothing while the shared socket hears its peer",
            );
        }
    }

    /// Close `addr`'s connected socket and count it from zero on the shared socket.
    fn revert(&mut self, addr: SocketAddr, why: &str) {
        self.remove(addr);
        tracing::info!(%addr, why, connected = self.ready, "magicsock: connected socket closed; back on the shared socket");
    }

    /// Whether any connected socket is open.
    pub(crate) fn any_ready(&self) -> bool {
        self.ready > 0
    }

    /// Whether another connected socket fits, evicting the longest-idle one past
    /// [`IDLE_EVICT`] if the table is full.
    fn make_room(&mut self) -> bool {
        if self.ready < MAX_CONNECTED {
            return true;
        }
        let victim = self
            .entries
            .iter()
            .filter_map(|(a, e)| match e {
                Entry::Ready { last_used, .. } if last_used.elapsed() >= IDLE_EVICT => {
                    Some((*a, *last_used))
                }
                _ => None,
            })
            .min_by_key(|(_, t)| *t);
        match victim {
            Some((a, _)) => {
                self.remove(a);
                true
            }
            None => false,
        }
    }

    /// Drop the connected socket for `addr` (if any) and start counting it again.
    pub(crate) fn remove(&mut self, addr: SocketAddr) {
        if let Some(Entry::Ready { pump, .. }) = self.entries.remove(&addr) {
            pump.abort();
            self.ready -= 1;
        }
    }

    /// Drop every connected socket (the shared socket was rebound; they're on the old port).
    /// Returns them: each closes when its pump, a send in progress and the caller have let go of it.
    pub(crate) fn clear(&mut self) -> Vec<Arc<UdpSocket>> {
        self.ready = 0;
        self.entries
            .drain()
            .filter_map(|(_, entry)| match entry {
                Entry::Ready { sock, pump, .. } => {
                    pump.abort();
                    Some(sock)
                }
                _ => None,
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn ready_count(&self) -> usize {
        self.ready
    }

    /// Test-only: the bytes counted for `addr` on the shared socket (`None` once it has a
    /// connected socket, or a failed one).
    #[cfg(all(test, unix))]
    pub(crate) fn counted(&self, addr: SocketAddr) -> Option<u64> {
        match self.entries.get(&addr) {
            None => Some(0),
            Some(Entry::Counting(n)) => Some(*n),
            Some(_) => None,
        }
    }

    /// Test-only: pretend `addr`'s connected socket has been quiet for `by` longer.
    #[cfg(all(test, unix))]
    pub(crate) fn age_quiet(&mut self, addr: SocketAddr, by: Duration) {
        if let Some(Entry::Ready { quiet_since, .. }) = self.entries.get_mut(&addr) {
            *quiet_since = quiet_since.checked_sub(by).unwrap();
        }
    }
}

impl Drop for ConnectedSockets {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Bind a reuse-port socket to the shared socket's `local` address and connect it to `remote`.
fn open(local: SocketAddr, remote: SocketAddr, dont_fragment: bool) -> std::io::Result<UdpSocket> {
    let s = reuse_port_socket(local)?;
    s.connect(&crate::sock::socket_destination(local.is_ipv6(), remote).into())?;
    if dont_fragment {
        crate::peer_mtu::set_dont_fragment((&s).into(), local.is_ipv6(), true)?;
    }
    let sock = UdpSocket::from_std(s.into())?;
    crate::sock::tune_socket_buffers(&sock);
    Ok(sock)
}

/// A nonblocking UDP socket with `SO_REUSEADDR` + `SO_REUSEPORT`, bound to `addr`. The shared
/// socket must be created this way too, or the connected sockets can't share its port.
///
/// Unix only: `SO_REUSEPORT` is what lets several sockets share one UDP port and steers each
/// datagram to the connected socket that matches it, and Windows has nothing equivalent (its
/// `SO_REUSEADDR` lets a second bind succeed but delivers every datagram to one socket). Go's
/// magicsock sets no reuse option on any platform; on Windows it listens on a plain UDP socket
/// (`listenPacket`). So on a non-Unix target this refuses with `Unsupported` rather than bind a
/// socket that could never share the port; [`Settings::from_env`] already keeps the mode off
/// outside Apple, so only an explicit `bind_with` can reach this.
pub(crate) fn reuse_port_socket(addr: SocketAddr) -> std::io::Result<socket2::Socket> {
    #[cfg(not(unix))]
    {
        let _ = addr;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "connected sockets need SO_REUSEPORT, which this platform does not have",
        ))
    }
    #[cfg(unix)]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            // Match `UdpSocket::bind`'s dual-stack default on `[::]`.
            s.set_only_v6(false)?;
        }
        s.set_reuse_address(true)?;
        s.set_reuse_port(true)?;
        s.set_nonblocking(true)?;
        ts_netns::apply_underlay_bypass(&socket2::SockRef::from(&s), addr)?;
        s.bind(&addr.into())?;
        Ok(s)
    }
}

/// Receive on a connected socket and forward each datagram to the shared demux. Errors such as
/// `ECONNREFUSED` (an ICMP port-unreachable reported on a connected socket) are per-datagram,
/// not fatal, so the pump keeps going; it ends when the demux side goes away or it is aborted.
fn spawn_pump(
    sock: Arc<UdpSocket>,
    remote: SocketAddr,
    to_demux: mpsc::Sender<Received>,
    generation: u64,
    heard: Arc<AtomicBool>,
    buffer_len: usize,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let batching = crate::receive_batch::enabled();
        let mut receiver = batching.then(|| crate::receive_batch::Receiver::new(buffer_len));
        let mut buf = if batching {
            Vec::new()
        } else {
            vec![0u8; PUMP_BUF]
        };
        let mut turns = 0;
        loop {
            let received = if batching {
                receiver
                    .as_mut()
                    .unwrap()
                    .recv(&sock, Some(remote))
                    .await
                    .map(crate::receive_batch::Received::Batch)
            } else {
                sock.recv(&mut buf).await.map(|n| {
                    crate::receive_batch::Received::One((
                        ts_packet::PacketMut::from(&buf[..n.min(buffer_len)]),
                        remote,
                    ))
                })
            };
            match received {
                Ok(batch) => {
                    heard.store(true, Ordering::Relaxed);
                    if to_demux.send((batch, generation)).await.is_err() {
                        return;
                    }
                    turns += 1;
                    if batching && turns == 4 {
                        tokio::task::yield_now().await;
                        turns = 0;
                    }
                }
                Err(e) => {
                    tracing::trace!(%remote, error = %e, "magicsock: connected socket recv error");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    })
    .abort_handle()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Settings {
        Settings {
            connected_sockets: true,
            dont_fragment: true,
            batched_io: true,
        }
    }

    /// After the byte threshold, sends to `remote` go out of a socket connected to it that shares
    /// the shared socket's port, and replies from `remote` arrive through the demux channel, not
    /// the shared socket.
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn connects_after_threshold_and_delivers_replies_to_demux() {
        let shared: UdpSocket = UdpSocket::from_std(
            reuse_port_socket("127.0.0.1:0".parse().unwrap())
                .unwrap()
                .into(),
        )
        .unwrap();
        let local = shared.local_addr().unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = remote.local_addr().unwrap();
        let (mut c, mut demux) = ConnectedSockets::new(on());

        let chunk = 1200;
        let mut sends = 0;
        let sock = loop {
            if let Some(s) = c.socket_for(remote_addr) {
                break s;
            }
            sends += 1;
            c.note_sent(remote_addr, chunk, &shared);
            assert!(sends as u64 * (chunk as u64) <= CONNECT_AFTER_BYTES + chunk as u64);
        };
        assert_eq!(c.ready_count(), 1);

        sock.send(b"via connected").await.unwrap();
        let mut b = [0u8; 64];
        let (n, from) = remote.recv_from(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"via connected");
        assert_eq!(
            from, local,
            "connected socket must send from the shared port"
        );

        remote.send_to(b"reply", local).await.unwrap();
        let (batch, generation) = tokio::time::timeout(Duration::from_secs(5), demux.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(generation, 1);
        let (data, from) = batch.into_iter().next().unwrap();
        assert_eq!((data.as_ref(), from), (&b"reply"[..], remote_addr));

        // Subsequent sends reuse it; clearing drops it.
        assert!(c.socket_for(remote_addr).is_some());
        c.clear();
        assert_eq!(c.ready_count(), 0);
    }

    /// Byte counts for addresses that never got a connected socket are dropped once the table
    /// is full, so it stays bounded however many remotes are sent to.
    #[tokio::test]
    async fn tracked_addresses_stay_bounded() {
        let (mut c, _rx) = ConnectedSockets::new(on());
        let shared = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for port in 1..=(3 * MAX_TRACKED as u16) {
            let remote = SocketAddr::from(([127, 0, 0, 1], port));
            c.note_sent(remote, 1, &shared);
            assert!(c.socket_for(remote).is_none());
            assert!(c.entries.len() <= MAX_TRACKED);
        }
    }

    #[tokio::test]
    async fn disabled_never_connects() {
        let (mut c, _rx) = ConnectedSockets::new(Settings::default());
        let shared = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = "127.0.0.1:2".parse().unwrap();
        for _ in 0..2000 {
            c.note_sent(remote, 1500, &shared);
            assert!(c.socket_for(remote).is_none());
        }
    }

    /// Opening fails (the shared port isn't a reuse-port socket bound here), so the address
    /// stays on the shared socket for good instead of retrying every send.
    #[tokio::test]
    async fn failed_open_stays_on_shared_socket() {
        let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = "127.0.0.1:9".parse().unwrap();
        let (mut c, _rx) = ConnectedSockets::new(on());
        for _ in 0..1000 {
            c.note_sent(remote, 1500, &plain);
            assert!(c.socket_for(remote).is_none());
        }
        assert_eq!(c.ready_count(), 0);
        assert!(matches!(c.entries.get(&remote), Some(Entry::Failed)));
    }
}

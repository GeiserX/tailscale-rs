use alloc::vec;
use core::net::SocketAddr;

use smoltcp::socket::tcp;

use crate::{Endpoint, EndpointChange, Netstack, TcpBinding};

mod listener;
mod stream;

pub use listener::{ListenerHandle, TcpListenerState};

pub(crate) const FIRST_DIAL_PORT: u16 = 49152;

impl Netstack {
    /// Record which local (and, for accepted sockets, remote) endpoint a TCP socket holds.
    ///
    /// Precondition: `handle` names a live socket in `socket_registry`. Both callers satisfy it
    /// within the same command: the dial path passes the handle `Netstack::add_socket` just
    /// returned, and the accept path passes a socket it has just read from the listener's queue
    /// and found `Established` or `CloseWait`. A registry entry is only removed when a socket is
    /// reclaimed, which never happens between those checks and this call.
    fn register_tcp_binding(&mut self, handle: smoltcp::iface::SocketHandle, binding: TcpBinding) {
        self.socket_registry
            .get_mut(&handle)
            .expect("register_tcp_binding called with a handle that is not registered")
            .tcp_binding = Some(binding);
        self.tcp_bindings.insert(binding, handle);
    }

    /// Report the connection of `handle`, a live socket, and remember it for `remove_socket`:
    /// smoltcp can clear the tuple before that.
    fn open_tcp_flow(
        &mut self,
        handle: smoltcp::iface::SocketHandle,
        local: SocketAddr,
        remote: SocketAddr,
    ) {
        let flow = Endpoint::flow(local, remote);
        if let Some(entry) = self.socket_registry.get_mut(&handle) {
            entry.tcp_flow = Some(flow);
            self.report_endpoint(flow, EndpointChange::Opened);
        }
    }

    /// Build a TCP socket with the configured rx/tx buffers and the idle/dead-connection reaping
    /// policy applied. This is the single chokepoint for socket creation so the keep-alive +
    /// timeout (which together let smoltcp abort a silently-dead or idle connection instead of
    /// pinning it forever) can never be forgotten on a code path: every listener, accepted, and
    /// dialed socket goes through here.
    ///
    /// Scope of the timeout: it tears down the *wire* connection (smoltcp moves the socket to
    /// `Closed` and emits a RST) and the state change wakes any blocked reader, so an
    /// actively-polling consumer learns the socket died and drops its [`TcpStream`], whose `Drop`
    /// routes through `drain_tcp_closes` to free the `socket_set` slot. For a netstack-owned socket
    /// (a listener / half-open / accept-queue entry) the backlog path frees it directly. The one
    /// case the timeout does *not* immediately reclaim is an accepted socket whose consumer is idle
    /// (not polling) — the wire is torn down but the in-memory socket lingers until the consumer
    /// next touches it; reclaiming that without the consumer is unsafe (the handle is consumer-owned)
    /// and is tracked separately.
    ///
    /// [`TcpStream`]: ::ts_netstack_smoltcp_socket::tcp::stream::TcpStream
    fn new_tcp_socket(&self) -> tcp::Socket<'static> {
        // Go v1.106.0 wgengine/netstack/netstack.go:319-328 and
        // netstack_tcpbuf_default.go:13-16 cap receive growth at 8 MiB. smoltcp 0.14
        // has no post-read resize API. Only an explicit override reserves a larger ring.
        const MAX_RX: usize = 8 << 20;
        let tx = self.config.tcp_buffer_size;
        let rx = self
            .config
            .tcp_receive_buffer_size
            .filter(|&size| size != 0)
            .map_or(tx, |size| size.min(MAX_RX));
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; rx]),
            tcp::SocketBuffer::new(vec![0; tx]),
        );
        // Forwarded flows carry the endpoints' own write patterns (TLS records, request/response);
        // the endpoints already coalesce, so Nagle here only delays small writes by a round trip.
        sock.set_nagle_enabled(false);
        // Reno, matching gVisor in Go. smoltcp already defaults to Reno with only `socket-tcp-reno`
        // on, but picks Cubic instead if anything else in the build enables `socket-tcp-cubic`, so
        // pin the controller rather than inherit it from feature unification.
        sock.set_congestion_control(tcp::CongestionControl::Reno);
        // `core::time::Duration` → smoltcp's own `Duration` (millisecond granularity is plenty for
        // a 60s/120s policy). Skip either knob when `None` (smoltcp's no-reaping default).
        if let Some(interval) = self.config.tcp_keep_alive_interval {
            sock.set_keep_alive(Some(smoltcp::time::Duration::from_millis(
                interval.as_millis() as u64,
            )));
        }
        if let Some(timeout) = self.config.tcp_timeout {
            sock.set_timeout(Some(smoltcp::time::Duration::from_millis(
                timeout.as_millis() as u64,
            )));
        }
        sock
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use smoltcp::time::Instant;

    use crate::{Config, Netstack};

    #[test]
    fn receive_override_is_bounded_and_leaves_send_capacity_alone() {
        for (requested, expected) in [
            (None, 65536),
            (Some(0), 65536),
            (Some(32768), 32768),
            (Some(1 << 20), 1 << 20),
            (Some(usize::MAX), 8 << 20),
        ] {
            let stack = Netstack::new(
                Config {
                    tcp_buffer_size: 65536,
                    tcp_receive_buffer_size: requested,
                    ..Default::default()
                },
                Instant::ZERO,
            );
            let socket = stack.new_tcp_socket();
            assert_eq!(socket.recv_capacity(), expected);
            assert_eq!(socket.send_capacity(), 65536);
        }
    }

    /// Every socket `new_tcp_socket` builds carries the configured keep-alive interval and timeout,
    /// so smoltcp's `timed_out()` can actually fire and reap a silently-dead/idle connection. Before
    /// this, `set_keep_alive`/`set_timeout` were never called and a socket lingered forever.
    #[test]
    fn new_tcp_socket_applies_keepalive_and_timeout_from_config() {
        let stack = Netstack::new(
            Config {
                tcp_keep_alive_interval: Some(Duration::from_secs(60)),
                tcp_timeout: Some(Duration::from_secs(120)),
                ..Default::default()
            },
            Instant::ZERO,
        );

        let sock = stack.new_tcp_socket();
        assert_eq!(
            sock.keep_alive(),
            Some(smoltcp::time::Duration::from_secs(60)),
            "keep-alive interval must be applied"
        );
        assert_eq!(
            sock.timeout(),
            Some(smoltcp::time::Duration::from_secs(120)),
            "timeout must be applied"
        );
    }

    /// Every socket runs Reno congestion control, as gVisor does in Go. Without it smoltcp applies
    /// no congestion window at all and a sender fills the whole receive window into a lossy path.
    #[test]
    fn new_tcp_socket_runs_reno_congestion_control() {
        let stack = Netstack::new(Config::default(), Instant::ZERO);

        let sock = stack.new_tcp_socket();
        assert_eq!(
            sock.congestion_control(),
            smoltcp::socket::tcp::CongestionControl::Reno
        );
    }

    /// `None` knobs leave smoltcp at its no-reaping default — preserved so a deployment can opt out
    /// explicitly (and so the test pins that `None` really means "don't set it", not "set to 0").
    #[test]
    fn new_tcp_socket_honors_disabled_reaping() {
        let stack = Netstack::new(
            Config {
                tcp_keep_alive_interval: None,
                tcp_timeout: None,
                ..Default::default()
            },
            Instant::ZERO,
        );

        let sock = stack.new_tcp_socket();
        assert_eq!(sock.keep_alive(), None);
        assert_eq!(sock.timeout(), None);
    }
}

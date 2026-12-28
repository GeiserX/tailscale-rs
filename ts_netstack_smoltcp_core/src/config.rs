use core::time::Duration;

/// Netstack configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Config {
    /// Capacity of the command channel.
    ///
    /// If `None` (the default), the channel is unbounded. That does not let commands pile up
    /// without limit: every `request` waits for its own response, so the commands in flight are
    /// bounded by the number of outstanding socket operations (about two per socket). A bound only
    /// matters for the fire-and-forget teardown commands (`Close` on drop, TCP `ShutdownWrite`),
    /// which cannot wait for space, so a full bounded channel drops them: a peer then never gets
    /// its FIN, and the socket lingers until the idle timeout reaps it. A socket that
    /// [`AbortTcp`](crate::stack_control::Command::AbortTcp) ended has no such timeout: if its
    /// `Close` is dropped, it stays until the stack stops.
    pub command_channel_capacity: Option<usize>,

    /// Maximum transmission unit of the underlying net device.
    pub mtu: usize,

    /// Assign the IPv4 and IPv6 loopback addresses to the interface.
    pub loopback: bool,

    /// The default size of buffer allocated for each UDP socket created.
    pub udp_buffer_size: usize,
    /// The default number of pending messages supported for each UDP socket created.
    pub udp_message_count: usize,

    /// Default size in bytes for each TCP ring. Each socket, including a half-open
    /// connection, allocates a send ring and a receive ring. At the default of 256 KiB
    /// each, 1,000 concurrent forwarded flows use about 500 MiB in buffers alone.
    pub tcp_buffer_size: usize,

    /// Receive-only override in bytes. Zero or `None` inherits [`Self::tcp_buffer_size`].
    /// Positive overrides are capped at 8 MiB. smoltcp fixes the window scale and ring
    /// capacity at socket creation, so the full receive size is allocated up front.
    pub tcp_receive_buffer_size: Option<usize>,

    /// TCP keep-alive probe interval applied to every TCP socket. When set, smoltcp sends a
    /// keep-alive probe after this much idle time, which (together with [`tcp_timeout`]) lets an
    /// idle or silently-dead connection be reaped instead of pinned forever.
    ///
    /// `None` disables keep-alive (smoltcp's default), which — combined with no timeout — means a
    /// peer that goes silent holds its socket and both TCP rings indefinitely.
    /// Defaults to 60s, comparable to Go's TCP keep-alive.
    ///
    /// [`tcp_timeout`]: Self::tcp_timeout
    pub tcp_keep_alive_interval: Option<Duration>,

    /// TCP timeout applied to every TCP socket — the socket aborts the connection if the remote
    /// fails to respond within this duration to a connect, to in-flight transmit data, or to a
    /// keep-alive probe (see smoltcp `Socket::set_timeout`). This is the backstop that actually
    /// reclaims a half-open or idle-but-dead connection: without it, smoltcp's `timed_out()` is
    /// always false and the socket lingers until the peer happens to send something.
    ///
    /// `None` disables the timeout (smoltcp's default — the leak described above). Defaults to
    /// 120s, comparable to a TCP user-timeout. Should be larger than [`tcp_keep_alive_interval`] so
    /// a probe has time to be answered before the timeout fires.
    ///
    /// [`tcp_keep_alive_interval`]: Self::tcp_keep_alive_interval
    pub tcp_timeout: Option<Duration>,

    /// Maximum number of not-yet-accepted connections per TCP listener — the sum of half-open
    /// (`SYN-RECEIVED`) and established-but-unaccepted sockets. When a listener is at this bound and
    /// a new connection arrives, the oldest **half-open** socket is aborted (RST) to make room;
    /// once no half-open remain, the oldest **established-but-unaccepted** socket is shed instead.
    /// This stops a SYN/handshake flood growing the per-listener queues (and the global socket set)
    /// without limit. Mirrors the accept-backlog bound a kernel / gVisor `tcpip` enforces.
    ///
    /// Defaults to 128. A value of `0` is treated as `1` (the backlog cannot be disabled — an
    /// unbounded accept queue is the exhaustion this knob exists to prevent); raise it for a
    /// high-fan-in listener. Each queued half-open still holds both TCP rings. Budget for the
    /// backlog multiplied by the sum of the two ring sizes.
    pub tcp_listen_backlog: usize,

    /// The default size of buffer allocated for each raw socket.
    pub raw_buffer_size: usize,
    /// The default number of pending messages supported for each raw socket.
    pub raw_message_count: usize,
}

impl Config {
    /// The receive and the send buffer of a TCP socket, in bytes.
    pub(crate) fn tcp_rings(&self) -> (usize, usize) {
        // Go v1.106.0 wgengine/netstack/netstack.go:319-328 and
        // netstack_tcpbuf_default.go:13-16 cap receive growth at 8 MiB. smoltcp 0.14
        // has no post-read resize API. Only an explicit override reserves a larger ring.
        const MAX_RX: usize = 8 << 20;
        let tx = self.tcp_buffer_size;
        let rx = self
            .tcp_receive_buffer_size
            .filter(|&size| size != 0)
            .map_or(tx, |size| size.min(MAX_RX));
        (rx, tx)
    }

    /// The bytes that the buffers of one TCP socket take together.
    pub fn tcp_socket_memory(&self) -> usize {
        let (rx, tx) = self.tcp_rings();
        rx.saturating_add(tx)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            command_channel_capacity: None,

            mtu: 1500,

            loopback: false,

            udp_buffer_size: 1024 * 4,
            udp_message_count: 32,

            tcp_buffer_size: 1024 * 256,
            tcp_receive_buffer_size: None,

            tcp_keep_alive_interval: Some(Duration::from_secs(60)),
            tcp_timeout: Some(Duration::from_secs(120)),
            tcp_listen_backlog: 128,

            raw_buffer_size: 1024 * 4,
            raw_message_count: 32,
        }
    }
}

//! Subnet-route IPv4 ICMP Echo relay (Go `wgengine/netstack/netstack.go:1417-1602`,
//! `netstack_userping.go:26-73`).
//!
//! When a peer pings an IPv4 address behind an advertised subnet route, the forwarder intercepts
//! the ICMP Echo Request before smoltcp's `any_ip` stack can synthesize a fake local reply, runs a
//! bounded system ping to the target, and injects the pre-built ICMP Echo Reply back to the peer
//! only if the real host responds.
//!
//! Anti-leak: only [`FlowClass::Subnet`] destinations are ever pinged. Exit-node (`0.0.0.0/0`) and
//! unadvertised destinations are consumed and silently dropped without invoking the host ping
//! binary, and Tailscale CGNAT (`100.64.0.0/10`) destinations are not intercepted (Go
//! `netstack.go:1595`).

use std::{
    future::Future,
    net::Ipv4Addr,
    pin::Pin,
    process::Stdio,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use ts_netstack_smoltcp::netcore::smoltcp::{
    phy::ChecksumCapabilities,
    wire::{Icmpv4Packet, Icmpv4Repr, IpProtocol, Ipv4Packet, Ipv4Repr},
};

use crate::{FlowClass, RouteTable};

/// Maximum concurrent system ping commands (Go `wgengine/netstack/netstack.go:1417`).
pub(crate) const MAX_CONCURRENT_PINGS: usize = 20;

/// Per-ping timeout (Go `wgengine/netstack/netstack.go:1455`).
pub(crate) const PING_TIMEOUT: Duration = Duration::from_secs(3);

/// Failure faster than this suggests a problem running the ping command itself rather than an
/// unreachable host (Go `wgengine/netstack/netstack.go:1458-1466`).
const FAST_FAIL_LOG_THRESHOLD: Duration = Duration::from_millis(500);

pub(crate) type Reply = Arc<dyn Fn(Vec<u8>) + Send + Sync>;
pub(crate) type PingFn =
    Arc<dyn Fn(Ipv4Addr, Duration) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Validated IPv4 ICMP Echo Request and its pre-built Echo Reply packet.
pub(crate) struct ParsedEcho {
    pub(crate) dst: Ipv4Addr,
    pub(crate) pong: Vec<u8>,
}

/// Returns true for Tailscale CGNAT addresses (`100.64.0.0/10`), matching Go `tsaddr.IsTailscaleIP`
/// (`wgengine/netstack/netstack.go:1595`).
pub(crate) fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (b & 0xc0) == 64
}

/// Parse an IPv4 ICMP Echo Request and build the corresponding Echo Reply (Go
/// `wgengine/netstack/netstack.go:1505-1509`). Returns `None` for non-echo ICMP, malformed or
/// fragmented packets, invalid checksums, or non-unicast endpoints.
pub(crate) fn parse_echo_request(packet: &[u8]) -> Option<ParsedEcho> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.version() != 4
        || ip.next_header() != IpProtocol::Icmp
        || ip.frag_offset() != 0
        || ip.more_frags()
        || !ip.verify_checksum()
    {
        return None;
    }
    let src = ip.src_addr();
    let dst = ip.dst_addr();
    if src.is_unspecified()
        || src.is_multicast()
        || src.is_broadcast()
        || dst.is_unspecified()
        || dst.is_multicast()
        || dst.is_broadcast()
    {
        return None;
    }
    let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
    let Icmpv4Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).ok()?
    else {
        return None;
    };

    let reply_icmp = Icmpv4Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    let reply_ip = Ipv4Repr {
        src_addr: dst,
        dst_addr: src,
        next_header: IpProtocol::Icmp,
        payload_len: reply_icmp.buffer_len(),
        hop_limit: 64,
    };
    let mut pong = vec![0u8; reply_ip.buffer_len() + reply_icmp.buffer_len()];
    let mut out_ip = Ipv4Packet::new_unchecked(&mut pong);
    reply_ip.emit(&mut out_ip, &ChecksumCapabilities::default());
    let mut out_icmp = Icmpv4Packet::new_unchecked(out_ip.payload_mut());
    reply_icmp.emit(&mut out_icmp, &ChecksumCapabilities::default());

    Some(ParsedEcho { dst, pong })
}

/// Build the platform-appropriate `ping` command and arguments (Go
/// `wgengine/netstack/netstack_userping.go:29-71`).
fn system_ping_command(dst: Ipv4Addr, timeout_dur: Duration) -> (&'static str, Vec<String>) {
    let dst_str = dst.to_string();
    let secs = timeout_dur.as_secs().max(1);
    let ms = u64::try_from(timeout_dur.as_millis())
        .unwrap_or(3000)
        .max(1);

    if cfg!(target_os = "windows") {
        (
            "ping",
            vec!["-n".into(), "1".into(), "-w".into(), ms.to_string(), dst_str],
        )
    } else if cfg!(any(target_os = "macos", target_os = "freebsd")) {
        (
            "ping",
            vec!["-c".into(), "1".into(), "-W".into(), ms.to_string(), dst_str],
        )
    } else if cfg!(target_os = "openbsd") {
        (
            "ping",
            vec![
                "-c".into(),
                "1".into(),
                "-w".into(),
                secs.to_string(),
                dst_str,
            ],
        )
    } else if cfg!(target_os = "android") {
        (
            "/system/bin/ping",
            vec![
                "-c".into(),
                "1".into(),
                "-w".into(),
                secs.to_string(),
                dst_str,
            ],
        )
    } else {
        (
            "ping",
            vec![
                "-c".into(),
                "1".into(),
                "-W".into(),
                secs.to_string(),
                dst_str,
            ],
        )
    }
}

/// Run one bounded non-privileged system ping against `dst`.
pub(crate) fn system_ping_fn() -> PingFn {
    Arc::new(|dst, limit| {
        Box::pin(async move {
            let (program, args) = system_ping_command(dst, limit);
            let started = Instant::now();
            let mut cmd = tokio::process::Command::new(program);
            cmd.args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            match timeout(limit, cmd.status()).await {
                Ok(Ok(status)) if status.success() => true,
                Ok(Ok(status)) => {
                    let elapsed = started.elapsed();
                    if elapsed < FAST_FAIL_LOG_THRESHOLD {
                        tracing::debug!(%dst, %status, ?elapsed, "subnet system ping failed quickly");
                    }
                    false
                }
                Ok(Err(e)) => {
                    let elapsed = started.elapsed();
                    if elapsed < FAST_FAIL_LOG_THRESHOLD {
                        tracing::debug!(%dst, error = %e, ?elapsed, "subnet system ping exec failed");
                    }
                    false
                }
                Err(_) => false,
            }
        })
    })
}

/// Relays IPv4 ICMP Echo Requests for advertised subnet routes via bounded system pings.
pub(crate) struct PingRelay {
    routes: watch::Receiver<RouteTable>,
    tasks: Weak<Mutex<JoinSet<()>>>,
    reply: Reply,
    sem: Arc<Semaphore>,
    ping: PingFn,
}

impl PingRelay {
    pub(crate) fn new(
        routes: watch::Receiver<RouteTable>,
        tasks: Weak<Mutex<JoinSet<()>>>,
        reply: Reply,
        ping: PingFn,
    ) -> Self {
        Self::with_capacity(routes, tasks, reply, ping, MAX_CONCURRENT_PINGS)
    }

    fn with_capacity(
        routes: watch::Receiver<RouteTable>,
        tasks: Weak<Mutex<JoinSet<()>>>,
        reply: Reply,
        ping: PingFn,
        max_concurrent: usize,
    ) -> Self {
        Self {
            routes,
            tasks,
            reply,
            sem: Arc::new(Semaphore::new(max_concurrent)),
            ping,
        }
    }

    /// Inspect an inbound IPv4 packet. Returns `true` if the packet was consumed by the ping
    /// relay (relayed, rate-limited, or dropped because it targeted an unadvertised or exit-node
    /// destination); returns `false` for non-echo packets and Tailscale CGNAT destinations.
    pub(crate) fn consume(&self, packet: &[u8]) -> bool {
        let Some(parsed) = parse_echo_request(packet) else {
            return false;
        };
        // Go wgengine/netstack/netstack.go:1595: do not handle pings to Tailscale IPs here.
        if is_tailscale_ipv4(parsed.dst) {
            return false;
        }
        // Anti-leak: only relay advertised subnet routes, never exit-node (0.0.0.0/0) or
        // unadvertised destinations. Still consume the packet so smoltcp's `any_ip` stack does
        // not synthesize a fake echo reply.
        if self.routes.borrow().classify(parsed.dst.into()) != Some(FlowClass::Subnet) {
            return true;
        }
        let Ok(permit) = self.sem.clone().try_acquire_owned() else {
            return true;
        };
        let Some(tasks) = self.tasks.upgrade() else {
            return true;
        };
        let mut set = tasks.lock().unwrap_or_else(|e| e.into_inner());
        while set.try_join_next().is_some() {}
        let ping = self.ping.clone();
        let reply = self.reply.clone();
        let dst = parsed.dst;
        let pong = parsed.pong;
        set.spawn(async move {
            let _permit = permit;
            if (ping)(dst, PING_TIMEOUT).await {
                (reply)(pong);
            }
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::{mpsc, oneshot};

    use super::*;

    fn echo_request(src: [u8; 4], dst: [u8; 4], ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        etherparse::PacketBuilder::ipv4(src, dst, 64)
            .icmpv4_echo_request(ident, seq)
            .write(&mut buf, payload)
            .unwrap();
        buf
    }

    struct TestRelay {
        _tasks: Arc<Mutex<JoinSet<()>>>,
        relay: PingRelay,
        replies: mpsc::UnboundedReceiver<Vec<u8>>,
    }

    fn test_relay(routes: RouteTable, max_concurrent: usize, ping: PingFn) -> TestRelay {
        let tasks = Arc::new(Mutex::new(JoinSet::new()));
        let (_, routes_rx) = watch::channel(routes);
        let (reply_tx, replies) = mpsc::unbounded_channel();
        let relay = PingRelay::with_capacity(
            routes_rx,
            Arc::downgrade(&tasks),
            Arc::new(move |pkt| {
                drop(reply_tx.send(pkt));
            }),
            ping,
            max_concurrent,
        );
        TestRelay {
            _tasks: tasks,
            relay,
            replies,
        }
    }

    #[tokio::test]
    async fn subnet_echo_relayed_when_ping_succeeds() {
        let routes = RouteTable::new(["192.0.2.0/24".parse().unwrap()]);
        let TestRelay {
            _tasks,
            relay,
            mut replies,
        } = test_relay(
            routes,
            MAX_CONCURRENT_PINGS,
            Arc::new(|dst, _| Box::pin(async move { dst == Ipv4Addr::new(192, 0, 2, 42) })),
        );

        let req = echo_request([100, 64, 0, 1], [192, 0, 2, 42], 0xabcd, 9, b"hello-icmp");
        assert!(relay.consume(&req));

        let pong = timeout(Duration::from_secs(2), replies.recv())
            .await
            .expect("timed out waiting for pong")
            .expect("reply channel closed");
        let ip = Ipv4Packet::new_checked(&pong).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr(), Ipv4Addr::new(192, 0, 2, 42));
        assert_eq!(ip.dst_addr(), Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(ip.next_header(), IpProtocol::Icmp);
        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        let repr = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).unwrap();
        assert_eq!(
            repr,
            Icmpv4Repr::EchoReply {
                ident: 0xabcd,
                seq_no: 9,
                data: b"hello-icmp",
            }
        );
    }

    #[tokio::test]
    async fn subnet_echo_silent_when_ping_fails() {
        let routes = RouteTable::new(["192.0.2.0/24".parse().unwrap()]);
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let TestRelay {
            _tasks,
            relay,
            mut replies,
        } = test_relay(
            routes,
            MAX_CONCURRENT_PINGS,
            Arc::new(move |_, _| {
                let done_tx = done_tx.clone();
                Box::pin(async move {
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    false
                })
            }),
        );

        let req = echo_request([100, 64, 0, 1], [192, 0, 2, 99], 1, 1, b"down");
        assert!(relay.consume(&req));
        done_rx.await.unwrap();
        tokio::task::yield_now().await;
        assert!(
            replies.try_recv().is_err(),
            "failed ping must not inject a reply"
        );
    }

    #[tokio::test]
    async fn exit_node_and_unadvertised_echo_dropped_without_ping() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = calls.clone();
        // Advertise only 0.0.0.0/0 (exit node), no subnet route.
        let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
        let TestRelay {
            _tasks,
            relay,
            mut replies,
        } = test_relay(
            routes,
            MAX_CONCURRENT_PINGS,
            Arc::new(move |_, _| {
                calls_cb.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { true })
            }),
        );

        let exit_req = echo_request([100, 64, 0, 1], [8, 8, 8, 8], 1, 1, b"exit");
        assert!(
            relay.consume(&exit_req),
            "exit-node echo must be consumed so smoltcp does not forge a reply"
        );
        tokio::task::yield_now().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "exit-node echo must never invoke host system ping"
        );
        assert!(replies.try_recv().is_err());

        // Empty route table: unadvertised destination must also be consumed without pinging.
        let TestRelay {
            _tasks: _tasks2,
            relay: relay2,
            replies: mut replies2,
        } = test_relay(
            RouteTable::default(),
            MAX_CONCURRENT_PINGS,
            Arc::new(move |_, _| {
                Box::pin(async {
                    panic!("unadvertised echo must not invoke system ping");
                })
            }),
        );
        assert!(relay2.consume(&exit_req));
        tokio::task::yield_now().await;
        assert!(replies2.try_recv().is_err());
    }

    #[tokio::test]
    async fn tailscale_cgnat_echo_not_intercepted() {
        let routes = RouteTable::new(["100.64.0.0/10".parse().unwrap()]);
        let TestRelay {
            _tasks,
            relay,
            replies: _,
        } = test_relay(
            routes,
            MAX_CONCURRENT_PINGS,
            Arc::new(|_, _| Box::pin(async { panic!("CGNAT IP must not be pinged") })),
        );
        let req = echo_request([100, 64, 0, 1], [100, 64, 0, 2], 1, 1, b"ts");
        assert!(!relay.consume(&req));
    }

    #[tokio::test]
    async fn concurrent_ping_cap_drops_excess_requests() {
        let routes = RouteTable::new(["192.0.2.0/24".parse().unwrap()]);
        let (tx, mut rx) = mpsc::unbounded_channel::<oneshot::Sender<bool>>();
        let TestRelay {
            _tasks,
            relay,
            mut replies,
        } = test_relay(
            routes,
            1,
            Arc::new(move |_, _| {
                let tx = tx.clone();
                Box::pin(async move {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    drop(tx.send(reply_tx));
                    reply_rx.await.unwrap_or(false)
                })
            }),
        );

        let first = echo_request([100, 64, 0, 1], [192, 0, 2, 1], 1, 1, b"1");
        let second = echo_request([100, 64, 0, 1], [192, 0, 2, 2], 1, 2, b"2");
        assert!(relay.consume(&first));
        let first_ping = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        // Second request hits the cap of 1 and is silently dropped without starting a ping.
        assert!(relay.consume(&second));
        assert!(rx.try_recv().is_err());

        first_ping.send(true).unwrap();
        let _pong = timeout(Duration::from_secs(2), replies.recv())
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn non_echo_and_corrupt_icmp_not_consumed() {
        let routes = RouteTable::new(["192.0.2.0/24".parse().unwrap()]);
        let TestRelay {
            _tasks,
            relay,
            replies: _,
        } = test_relay(
            routes,
            MAX_CONCURRENT_PINGS,
            Arc::new(|_, _| Box::pin(async { panic!("must not ping") })),
        );
        let mut reply_pkt = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [192, 0, 2, 1], 64)
            .icmpv4_echo_reply(1, 1)
            .write(&mut reply_pkt, b"reply")
            .unwrap();
        assert!(!relay.consume(&reply_pkt));

        let mut bad_csum = echo_request([100, 64, 0, 1], [192, 0, 2, 1], 1, 1, b"corrupt");
        *bad_csum.last_mut().unwrap() ^= 0xff;
        assert!(!relay.consume(&bad_csum));
    }
}

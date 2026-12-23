//! Subnet-route ICMP Echo relay (Go `wgengine/netstack/netstack.go:1417-1602`,
//! `netstack_userping.go:26-73`).
//!
//! When a peer pings an address behind an advertised subnet route, the forwarder intercepts
//! the ICMP or ICMPv6 Echo Request before smoltcp's `any_ip` stack can synthesize a fake local reply, runs a
//! bounded system ping to the target, and injects the pre-built ICMP Echo Reply back to the peer
//! only if the real host responds.
//!
//! Anti-leak: only [`FlowClass::Subnet`] destinations are ever pinged, and only when the forwarder's
//! dialer sends subnet flows from this host ([`crate::RealDialer::relays_subnet_ping`]); a proxy
//! dialer never pings. Exit-node (`0.0.0.0/0`, `::/0`) and unadvertised destinations are consumed and
//! silently dropped without invoking the host ping binary, and Tailscale addresses
//! ([`is_tailscale_v4`]) are not intercepted (Go `netstack.go:1595`). Go also relays exit-node pings
//! (`netstack.go:1372`); this port refuses them as it refuses direct exit dials.
//!
//! IPv6 follows the same rules. A ping to a 4via6 address goes to the IPv4 address that it stands
//! for (`netstack.go:1535-1583`), and the answer is an ICMPv6 one from the 4via6 address.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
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
    wire::{
        Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv4Packet, Ipv4Repr,
        Ipv6Packet, Ipv6Repr,
    },
};

use crate::{
    FlowClass, RouteTable,
    dialer::{dial_target, is_tailscale_v4},
};

/// Maximum concurrent system ping commands (Go `wgengine/netstack/netstack.go:1417`).
pub(crate) const MAX_CONCURRENT_PINGS: usize = 20;

/// Per-ping timeout (Go `wgengine/netstack/netstack.go:1455`).
pub(crate) const PING_TIMEOUT: Duration = Duration::from_secs(3);

/// Extra time the ping process gets past its own timeout before it is killed. The timeout flags
/// already bound it (Go runs it with no outer limit); this only reaps a ping that ignores them.
const PING_KILL_GRACE: Duration = Duration::from_secs(2);

/// Failure faster than this suggests a problem running the ping command itself rather than an
/// unreachable host (Go `wgengine/netstack/netstack.go:1458-1466`).
const FAST_FAIL_LOG_THRESHOLD: Duration = Duration::from_millis(500);

pub(crate) type Reply = Arc<dyn Fn(Vec<u8>) + Send + Sync>;
pub(crate) type PingFn =
    Arc<dyn Fn(IpAddr, Duration) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Validated ICMP or ICMPv6 Echo Request and its pre-built Echo Reply packet.
pub(crate) struct ParsedEcho {
    pub(crate) dst: IpAddr,
    pub(crate) pong: Vec<u8>,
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
    let ident = ip.ident();
    let mut pong = vec![0u8; reply_ip.buffer_len() + reply_icmp.buffer_len()];
    let mut out_ip = Ipv4Packet::new_unchecked(&mut pong);
    reply_ip.emit(&mut out_ip, &ChecksumCapabilities::default());
    // Go `net/packet/ip4.go:66-69` flips the request's IP ID, so distinct requests get distinct
    // reply IDs.
    out_ip.set_ident(!ident);
    out_ip.fill_checksum();
    let mut out_icmp = Icmpv4Packet::new_unchecked(out_ip.payload_mut());
    reply_icmp.emit(&mut out_icmp, &ChecksumCapabilities::default());

    Some(ParsedEcho {
        dst: dst.into(),
        pong,
    })
}

/// [`parse_echo_request`] for ICMPv6. Its checksum covers the addresses, and the IP header has
/// none.
fn parse_echo_request_v6(packet: &[u8]) -> Option<ParsedEcho> {
    let ip = Ipv6Packet::new_checked(packet).ok()?;
    let (src, dst) = (ip.src_addr(), ip.dst_addr());
    if ip.next_header() != IpProtocol::Icmpv6
        || src.is_unspecified()
        || src.is_multicast()
        || dst.is_unspecified()
        || dst.is_multicast()
    {
        return None;
    }
    let caps = ChecksumCapabilities::default();
    let icmp = Icmpv6Packet::new_checked(ip.payload()).ok()?;
    let Icmpv6Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = Icmpv6Repr::parse(&src, &dst, &icmp, &caps).ok()?
    else {
        return None;
    };
    let reply_icmp = Icmpv6Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    let reply_ip = Ipv6Repr {
        src_addr: dst,
        dst_addr: src,
        next_header: IpProtocol::Icmpv6,
        payload_len: reply_icmp.buffer_len(),
        hop_limit: 64,
    };
    let mut pong = vec![0u8; reply_ip.buffer_len() + reply_icmp.buffer_len()];
    let mut out_ip = Ipv6Packet::new_unchecked(&mut pong);
    reply_ip.emit(&mut out_ip);
    let mut out_icmp = Icmpv6Packet::new_unchecked(out_ip.payload_mut());
    reply_icmp.emit(&dst, &src, &mut out_icmp, &caps);
    Some(ParsedEcho {
        dst: dst.into(),
        pong,
    })
}

/// One system ping invocation.
#[derive(Debug, PartialEq, Eq)]
struct PingCommand {
    program: &'static str,
    args: Vec<String>,
    /// Windows `ping` exits 0 for a "Destination host unreachable" reply from a router, so its
    /// output must name `dst` as the replier (Go `netstack_userping.go:33-37`).
    check_output: bool,
}

/// The `ping` command Go runs on `os` (Go `wgengine/netstack/netstack_userping.go:29-71`; the
/// flags are Go's, fixed for its 3 s budget). Go pings from an unprivileged ICMP socket on Apple
/// platforms (`netstack_userping_apple.go`); there this runs the system `ping`, which needs no
/// privilege on macOS. The BSDs, Android and Apple have a `ping6` for IPv6. Apple's has no option for
/// a timeout, so [`PING_KILL_GRACE`] ends it.
fn ping_command(os: &str, dst: IpAddr) -> PingCommand {
    let v6 = dst.is_ipv6();
    let (program, args): (&'static str, &[&str]) = match os {
        "windows" => ("ping", &["-n", "1", "-w", "3000"]),
        // Go: "2000 ms is actually 1 second + 2,000 milliseconds extra for 3 seconds total".
        "freebsd" => (
            if v6 { "ping6" } else { "ping" },
            &["-c", "1", "-W", "2000"],
        ),
        "openbsd" => (if v6 { "ping6" } else { "ping" }, &["-c", "1", "-w", "3"]),
        "android" if v6 => ("/system/bin/ping6", &["-c", "1", "-w", "3"]),
        "android" => ("/system/bin/ping", &["-c", "1", "-w", "3"]),
        "macos" | "ios" if v6 => ("ping6", &["-c", "1"]),
        // macOS `-W` is in milliseconds.
        "macos" | "ios" => ("ping", &["-c", "1", "-W", "3000"]),
        _ => ("ping", &["-c", "1", "-W", "3"]),
    };
    let mut args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    // The only peer-controlled argument: a parsed IP address, last, and never an option or a
    // shell word.
    args.push(dst.to_string());
    PingCommand {
        program,
        args,
        check_output: os == "windows",
    }
}

/// Whether Windows `ping` output shows a reply from `ip` (Go
/// `wgengine/netstack/netstack.go:2489-2513`): a line with ` <ip>: ` followed by three `=` signs,
/// the second of which may be `<` for a sub-millisecond time. Works for any output language.
///
/// For IPv6 the line has the time only (`Reply from 2001:db8::1: time=7ms`), so one sign is enough.
/// Go wants three there too, and so gives no answer to an IPv6 ping on Windows.
fn windows_ping_output_is_success(ip: IpAddr, out: &[u8]) -> bool {
    let (time_sign, signs) = if ip.is_ipv6() { (0, 1) } else { (1, 3) };
    let sub = format!(" {ip}: ");
    let sub = sub.as_bytes();
    let eq_signs = |rest: &[u8]| {
        rest.iter().fold(0usize, |n, &b| {
            if b == b'=' || (b == b'<' && n == time_sign) {
                n + 1
            } else {
                n
            }
        })
    };
    out.split(|&b| b == b'\n').any(|line| {
        line.windows(sub.len())
            .position(|w| w == sub)
            .is_some_and(|i| eq_signs(&line[i + sub.len()..]) == signs)
    })
}

/// Run one bounded non-privileged system ping against `dst`.
pub(crate) fn system_ping_fn() -> PingFn {
    Arc::new(|dst, limit| {
        Box::pin(async move {
            let ping = ping_command(std::env::consts::OS, dst);
            let started = Instant::now();
            let mut cmd = tokio::process::Command::new(ping.program);
            cmd.args(&ping.args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            // Killed (and reaped by tokio) on timeout, or when the forwarder drops this task.
            let result = match timeout(limit + PING_KILL_GRACE, cmd.output()).await {
                Ok(Ok(out)) if !out.status.success() => Err(format!("{}", out.status)),
                Ok(Ok(out))
                    if ping.check_output && !windows_ping_output_is_success(dst, &out.stdout) =>
                {
                    Err("unsuccessful ICMP reply received".to_owned())
                }
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("timed out".to_owned()),
            };
            match result {
                Ok(()) => true,
                Err(error) => {
                    let elapsed = started.elapsed();
                    // Go logs only fast failures: a slow one is just a host that is down.
                    if elapsed < FAST_FAIL_LOG_THRESHOLD {
                        tracing::debug!(%dst, %error, ?elapsed, "subnet system ping failed quickly");
                    }
                    false
                }
            }
        })
    })
}

/// Relays ICMP and ICMPv6 Echo Requests for advertised subnet routes via bounded system pings.
pub(crate) struct PingRelay {
    routes: watch::Receiver<RouteTable>,
    tasks: Weak<Mutex<JoinSet<()>>>,
    reply: Reply,
    sem: Arc<Semaphore>,
    /// `None` when the dialer does not allow a host ping: subnet echoes are consumed unanswered.
    ping: Option<PingFn>,
}

/// Returns `true` if `packet` is a fragmented IPv4 ICMP packet targeting a non-Tailscale address
/// that could be (or continue) an ICMP Echo Request.
///
/// Consuming these prevents smoltcp's `any_ip` reassembler from reconstructing a fragmented echo
/// request and synthesizing a fake reply for an unreachable subnet host.
///
/// Dropping them is our choice, not Go's. Go parses a first fragment that holds a whole 8-byte
/// ICMP header as an echo request (`net/packet/packet.go:180-193, 518-521`), and `injectInbound`
/// then relays it as a real ping and answers with a pong built from that fragment's payload alone
/// (`wgengine/netstack/netstack.go:1503-1516`); later fragments go to gVisor. We do not relay a
/// fragment: the reply would carry a truncated payload, and later ICMP fragments carry
/// no ICMP header, so they cannot be told apart statelessly. A fragmented ping to a subnet host
/// therefore gets no answer here.
///
/// Preserves pass-through for Tailscale destinations and for initial
/// fragments that visibly carry a non-echo ICMP type/code.
fn is_fragmented_foreign_echo(packet: &[u8]) -> bool {
    let Ok(ip) = Ipv4Packet::new_checked(packet) else {
        return false;
    };
    if ip.version() != 4 || ip.next_header() != IpProtocol::Icmp {
        return false;
    }
    if ip.frag_offset() == 0 && !ip.more_frags() {
        return false;
    }
    if is_tailscale_v4(ip.dst_addr()) {
        return false;
    }
    if ip.frag_offset() == 0 {
        let payload = ip.payload();
        return payload.len() < 2 || (payload[0] == 8 && payload[1] == 0);
    }
    true
}

impl PingRelay {
    pub(crate) fn new(
        routes: watch::Receiver<RouteTable>,
        tasks: Weak<Mutex<JoinSet<()>>>,
        reply: Reply,
        ping: Option<PingFn>,
    ) -> Self {
        Self::with_capacity(routes, tasks, reply, ping, MAX_CONCURRENT_PINGS)
    }

    fn with_capacity(
        routes: watch::Receiver<RouteTable>,
        tasks: Weak<Mutex<JoinSet<()>>>,
        reply: Reply,
        ping: Option<PingFn>,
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
    /// destination); returns `false` for non-echo packets and Tailscale destinations.
    pub(crate) fn consume(&self, packet: &[u8]) -> bool {
        if is_fragmented_foreign_echo(packet) {
            return true;
        }
        let Some(parsed) = parse_echo_request(packet) else {
            return false;
        };
        // Go wgengine/netstack/netstack.go:1595: do not handle pings to Tailscale IPs here.
        if matches!(parsed.dst, IpAddr::V4(dst) if is_tailscale_v4(dst)) {
            return false;
        }
        // Consumed even when it is not relayed, so smoltcp's `any_ip` stack does not synthesize a
        // fake echo reply.
        self.relay(parsed);
        true
    }

    /// Relay an ICMPv6 Echo Request. The caller consumes every ICMPv6 packet, whatever it is.
    pub(crate) fn offer_ipv6(&self, packet: &[u8]) {
        if let Some(parsed) = parse_echo_request_v6(packet) {
            self.relay(parsed);
        }
    }

    fn relay(&self, parsed: ParsedEcho) {
        // Anti-leak: only relay advertised subnet routes, never exit-node or unadvertised
        // destinations.
        if self.routes.borrow().classify(parsed.dst) != Some(FlowClass::Subnet) {
            return;
        }
        // What must not be dialed must not be pinged: the answer would show that the host exists.
        let Ok(target) = dial_target(SocketAddr::new(parsed.dst, 0)) else {
            return;
        };
        let Some(ping) = &self.ping else {
            return;
        };
        let Ok(permit) = self.sem.clone().try_acquire_owned() else {
            return;
        };
        let Some(tasks) = self.tasks.upgrade() else {
            return;
        };
        let mut set = tasks.lock().unwrap_or_else(|e| e.into_inner());
        while set.try_join_next().is_some() {}
        let ping = ping.clone();
        let reply = self.reply.clone();
        let dst = target.ip();
        let pong = parsed.pong;
        set.spawn(async move {
            let _permit = permit;
            if (ping)(dst, PING_TIMEOUT).await {
                (reply)(pong);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        sync::atomic::{AtomicUsize, Ordering},
    };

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
            Some(ping),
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

        let mut req = echo_request([100, 64, 0, 1], [192, 0, 2, 42], 0xabcd, 9, b"hello-icmp");
        let mut req_ip = Ipv4Packet::new_unchecked(&mut req);
        req_ip.set_ident(0x1234);
        req_ip.fill_checksum();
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
        assert_eq!(ip.hop_limit(), 64, "Go net/packet/ip4.go:49");
        assert_eq!(
            ip.ident(),
            !0x1234,
            "Go net/packet/ip4.go:66-69 flips the request IP ID"
        );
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

    /// A subnet can lie in the CGNAT range that ChromeOS uses for its VMs.
    #[tokio::test]
    async fn chromeos_vm_echo_is_relayed() {
        let TestRelay {
            _tasks,
            relay,
            mut replies,
        } = test_relay(
            RouteTable::new(["100.115.92.0/23".parse().unwrap()]),
            MAX_CONCURRENT_PINGS,
            Arc::new(|dst, _| Box::pin(async move { dst == Ipv4Addr::new(100, 115, 93, 7) })),
        );
        let req = echo_request([100, 64, 0, 1], [100, 115, 93, 7], 1, 1, b"vm");
        assert!(relay.consume(&req));
        let pong = timeout(Duration::from_secs(2), replies.recv()).await;
        assert!(pong.unwrap().is_some());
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

    #[tokio::test]
    async fn subnet_echo_consumed_without_ping_when_dialer_forbids_it() {
        let tasks = Arc::new(Mutex::new(JoinSet::new()));
        let (_routes_tx, routes) =
            watch::channel(RouteTable::new(["192.0.2.0/24".parse().unwrap()]));
        let (reply_tx, mut replies) = mpsc::unbounded_channel();
        let relay = PingRelay::new(
            routes,
            Arc::downgrade(&tasks),
            Arc::new(move |pkt| drop(reply_tx.send(pkt))),
            None,
        );
        let req = echo_request([100, 64, 0, 1], [192, 0, 2, 42], 1, 1, b"proxy");
        assert!(
            relay.consume(&req),
            "a subnet echo must still be consumed so the stack cannot answer it"
        );
        assert!(tasks.lock().unwrap().is_empty(), "no ping task may start");
        tokio::task::yield_now().await;
        assert!(replies.try_recv().is_err());
    }

    /// Go `wgengine/netstack/netstack_userping.go:29-71`.
    #[test]
    fn ping_command_matches_go_per_platform() {
        let dst = Ipv4Addr::new(192, 0, 2, 7).into();
        let cmd = |os| {
            let c = ping_command(os, dst);
            (c.program, c.args.join(" "), c.check_output)
        };
        assert_eq!(
            cmd("windows"),
            ("ping", "-n 1 -w 3000 192.0.2.7".into(), true)
        );
        assert_eq!(
            cmd("freebsd"),
            ("ping", "-c 1 -W 2000 192.0.2.7".into(), false)
        );
        assert_eq!(
            cmd("openbsd"),
            ("ping", "-c 1 -w 3 192.0.2.7".into(), false)
        );
        assert_eq!(
            cmd("android"),
            ("/system/bin/ping", "-c 1 -w 3 192.0.2.7".into(), false)
        );
        assert_eq!(cmd("linux"), ("ping", "-c 1 -W 3 192.0.2.7".into(), false));
        assert_eq!(cmd("netbsd"), ("ping", "-c 1 -W 3 192.0.2.7".into(), false));
        assert_eq!(
            cmd("macos"),
            ("ping", "-c 1 -W 3000 192.0.2.7".into(), false)
        );

        let dst = "2001:db8::7".parse().unwrap();
        for (os, line) in [
            ("windows", "ping -n 1 -w 3000 2001:db8::7"),
            ("freebsd", "ping6 -c 1 -W 2000 2001:db8::7"),
            ("openbsd", "ping6 -c 1 -w 3 2001:db8::7"),
            ("android", "/system/bin/ping6 -c 1 -w 3 2001:db8::7"),
            ("linux", "ping -c 1 -W 3 2001:db8::7"),
            ("macos", "ping6 -c 1 2001:db8::7"),
        ] {
            let c = ping_command(os, dst);
            assert_eq!(format!("{} {}", c.program, c.args.join(" ")), line);
        }
    }

    fn echo_request_v6(dst: Ipv6Addr) -> Vec<u8> {
        let mut buf = Vec::new();
        etherparse::PacketBuilder::ipv6(PEER6.octets(), dst.octets(), 64)
            .icmpv6_echo_request(0xabcd, 9)
            .write(&mut buf, b"hello")
            .unwrap();
        buf
    }

    const PEER6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);

    /// The answer comes from the address that the peer pinged. For a 4via6 address the host pings
    /// the IPv4 address inside it.
    #[tokio::test]
    async fn ipv6_subnet_echo_is_relayed() {
        for (dst, pinged) in [
            ("2001:db8::42", "2001:db8::42"),
            ("fd7a:115c:a1e0:b1a:0:7:c000:22a", "192.0.2.42"),
        ] {
            let pinged: IpAddr = pinged.parse().unwrap();
            let mut t = test_relay(
                RouteTable::new([
                    "2001:db8::/64".parse().unwrap(),
                    "fd7a:115c:a1e0:b1a:0:7:c000:200/120".parse().unwrap(),
                ]),
                MAX_CONCURRENT_PINGS,
                Arc::new(move |dst, _| Box::pin(async move { dst == pinged })),
            );
            let dst: Ipv6Addr = dst.parse().unwrap();
            t.relay.offer_ipv6(&echo_request_v6(dst));
            let pong = timeout(Duration::from_secs(2), t.replies.recv())
                .await
                .expect("no answer to the ping")
                .unwrap();
            let ip = Ipv6Packet::new_checked(&pong[..]).unwrap();
            assert_eq!((ip.src_addr(), ip.dst_addr()), (dst, PEER6));
            assert_eq!(ip.hop_limit(), 64);
            let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
            assert_eq!(
                Icmpv6Repr::parse(&dst, &PEER6, &icmp, &ChecksumCapabilities::default()).unwrap(),
                Icmpv6Repr::EchoReply {
                    ident: 0xabcd,
                    seq_no: 9,
                    data: b"hello",
                }
            );
        }
    }

    /// The host pings nothing for an exit flow, for an address without a route, or for an address
    /// that must not be dialed. A broken checksum is no request.
    #[tokio::test]
    async fn other_ipv6_echoes_are_not_relayed() {
        let mut t = test_relay(
            RouteTable::new([
                "::/0".parse().unwrap(),
                "fd00::/8".parse().unwrap(),
                "fd7a:115c:a1e0:b1a:0:7::/96".parse().unwrap(),
                "2001:db8::/64".parse().unwrap(),
            ]),
            MAX_CONCURRENT_PINGS,
            Arc::new(|dst, _| Box::pin(async move { panic!("pinged {dst}") })),
        );
        for dst in [
            "2606:4700::1111",
            "fd7a:115c:a1e0::2",
            "fd7a:115c:a1e0:b1a:0:7:7f00:1",
            "fd7a:115c:a1e0:b1a:0:7:a9fe:a9fe",
        ] {
            t.relay.offer_ipv6(&echo_request_v6(dst.parse().unwrap()));
        }
        let mut broken = echo_request_v6("2001:db8::42".parse().unwrap());
        *broken.last_mut().unwrap() ^= 0xff;
        t.relay.offer_ipv6(&broken);
        assert!(t._tasks.lock().unwrap().is_empty(), "a ping was started");
        assert!(t.replies.try_recv().is_err());
    }

    /// A wide IPv6 route must not make this host ping the IPv4 address inside a 4via6 address.
    #[tokio::test]
    async fn an_echo_to_a_4via6_address_needs_a_4via6_route() {
        let echo = echo_request_v6("fd7a:115c:a1e0:b1a:0:7:c000:22a".parse().unwrap());
        for (routes, pings) in [
            (&["fd00::/8"][..], 0),
            (&["fc00::/7"], 0),
            (&["::/0"], 0),
            (&["fd00::/8", "fd7a:115c:a1e0:b1a:0:8::/96"], 0),
            (&["fd00::/8", "fd7a:115c:a1e0:b1a:0:7::/96"], 1),
        ] {
            let t = test_relay(
                RouteTable::new(routes.iter().map(|r| r.parse().unwrap())),
                MAX_CONCURRENT_PINGS,
                Arc::new(|_, _| Box::pin(std::future::pending())),
            );
            t.relay.offer_ipv6(&echo);
            assert_eq!(t._tasks.lock().unwrap().len(), pings, "{routes:?}");
        }
    }

    #[test]
    fn windows_ipv6_ping_output_needs_a_reply_from_the_target() {
        let ip = "2001:db8::1".parse().unwrap();
        let line =
            |reply: &str| format!("Pinging 2001:db8::1 with 32 bytes of data:\r\n{reply}\r\n");
        for (reply, ok) in [
            ("Reply from 2001:db8::1: time=7ms ", true),
            ("Reply from 2001:db8::1: time<1ms ", true),
            (
                "Reply from 2001:db8::ff: Destination host unreachable. ",
                false,
            ),
            (
                "Reply from 2001:db8::1: Destination port unreachable. ",
                false,
            ),
            ("Request timed out. ", false),
        ] {
            assert_eq!(
                windows_ping_output_is_success(ip, line(reply).as_bytes()),
                ok,
                "{reply}"
            );
        }
    }

    /// Go `wgengine/netstack/netstack_userping_test.go`.
    #[test]
    fn windows_ping_output_needs_a_reply_from_the_target() {
        let ip = Ipv4Addr::new(10, 0, 0, 1).into();
        let success = "Pinging 10.0.0.1 with 32 bytes of data:\r\n\
            Reply from 10.0.0.1: bytes=32 time=7ms TTL=64\r\n\r\n\
            Ping statistics for 10.0.0.1:\r\n\
            \tPackets: Sent = 1, Received = 1, Lost = 0 (0% loss),\r\n";
        assert!(windows_ping_output_is_success(ip, success.as_bytes()));
        let sub_ms = "Pinging 10.0.0.1 with 32 bytes of data:\n\
            Reply from 10.0.0.1: bytes=32 time<1ms TTL=64\n";
        assert!(windows_ping_output_is_success(ip, sub_ms.as_bytes()));
        let german = "Ping wird ausgef\u{fc}hrt f\u{fc}r 10.0.0.1 mit 32 Bytes Daten:\n\
            Antwort von from 10.0.0.1: Bytes=32 Zeit=7ms TTL=64\n\n\
            Ping-Statistik f\u{fc}r 10.0.0.1:\n\
            \tPakete: Gesendet = 4, Empfangen = 4, Verloren = 0 (0% Verlust),\n";
        assert!(windows_ping_output_is_success(ip, german.as_bytes()));
        let unreachable = "Pinging 10.0.0.6 with 32 bytes of data:\n\
            Reply from 10.0.108.189: Destination host unreachable\n\n\
            Ping statistics for 10.0.0.6:\n\
            \tPackets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n";
        assert!(!windows_ping_output_is_success(
            Ipv4Addr::new(10, 0, 0, 6).into(),
            unreachable.as_bytes()
        ));
    }

    fn fragmented_ipv4(
        src: [u8; 4],
        dst: [u8; 4],
        ident: u16,
        frag_offset_bytes: u16,
        more_frags: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = 20 + payload.len();
        let mut buf = vec![0u8; total_len];
        let mut ip = Ipv4Packet::new_unchecked(&mut buf);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(total_len as u16);
        ip.set_ident(ident);
        ip.set_more_frags(more_frags);
        ip.set_frag_offset(frag_offset_bytes);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Icmp);
        ip.set_src_addr(Ipv4Addr::from(src));
        ip.set_dst_addr(Ipv4Addr::from(dst));
        ip.payload_mut().copy_from_slice(payload);
        ip.fill_checksum();
        buf
    }

    #[tokio::test]
    async fn fragmented_non_cgnat_echo_consumed_while_cgnat_and_non_echo_pass() {
        let routes = RouteTable::new(["192.0.2.0/24".parse().unwrap()]);
        let TestRelay {
            _tasks,
            relay,
            replies: _,
        } = test_relay(
            routes,
            MAX_CONCURRENT_PINGS,
            Arc::new(|_, _| Box::pin(async { panic!("fragmented echo must not invoke ping") })),
        );

        // Build an 88-byte ICMP echo request and split it into 80-byte + 8-byte fragments.
        let full = echo_request([100, 64, 0, 1], [192, 0, 2, 42], 7, 1, &[0xab; 80]);
        let icmp_bytes = &full[20..];
        let frag1 = fragmented_ipv4(
            [100, 64, 0, 1],
            [192, 0, 2, 42],
            0x2222,
            0,
            true,
            &icmp_bytes[..80],
        );
        let frag2 = fragmented_ipv4(
            [100, 64, 0, 1],
            [192, 0, 2, 42],
            0x2222,
            80,
            false,
            &icmp_bytes[80..],
        );
        assert!(
            relay.consume(&frag1),
            "first fragment of a subnet echo must be consumed"
        );
        assert!(
            relay.consume(&frag2),
            "later fragment of a subnet echo must be consumed"
        );

        // Fragmented echoes to a Tailscale address must still pass through.
        let cgnat_full = echo_request([100, 64, 0, 1], [100, 64, 0, 2], 7, 1, &[0xab; 80]);
        let cgnat_icmp = &cgnat_full[20..];
        let cgnat_f1 = fragmented_ipv4(
            [100, 64, 0, 1],
            [100, 64, 0, 2],
            0x2223,
            0,
            true,
            &cgnat_icmp[..80],
        );
        let cgnat_f2 = fragmented_ipv4(
            [100, 64, 0, 1],
            [100, 64, 0, 2],
            0x2223,
            80,
            false,
            &cgnat_icmp[80..],
        );
        assert!(!relay.consume(&cgnat_f1));
        assert!(!relay.consume(&cgnat_f2));

        // Fragmented non-echo ICMP (first fragment carries Echo Reply type 0) must pass through.
        let mut reply_full = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [192, 0, 2, 42], 64)
            .icmpv4_echo_reply(7, 1)
            .write(&mut reply_full, &[0xcd; 80])
            .unwrap();
        let non_echo_f1 = fragmented_ipv4(
            [100, 64, 0, 1],
            [192, 0, 2, 42],
            0x2224,
            0,
            true,
            &reply_full[20..100],
        );
        assert!(!relay.consume(&non_echo_f1));
    }
}

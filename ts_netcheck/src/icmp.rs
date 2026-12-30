//! Latency of DERP regions over ICMP, for a network that blocks UDP
//! (Go v1.106.8 `net/netcheck/netcheck.go:1230-1310`, `net/ping/ping.go`).

use core::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    time::Duration,
};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::time::{Instant, timeout_at};
use ts_control::DerpRegion;
use ts_derp::{IpUsage, RegionId, ServerConnInfo};

/// Time for all pings of one report together (`net/netcheck/netcheck.go:69`).
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Sends echo requests and receives every ICMP packet that comes to the host.
pub(crate) trait EchoSocket: Send + Sync {
    fn send<'a>(&'a self, message: &'a [u8], to: Ipv4Addr) -> BoxFuture<'a, io::Result<()>>;
    /// Receive one packet, with its IPv4 header.
    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;
}

/// Opens the socket for the pings of a report.
pub(crate) type OpenEcho = fn() -> io::Result<Arc<dyn EchoSocket>>;

/// A raw socket that sends outside the tunnel, as Go's `netns.Listener` gives for `ip4:icmp`.
///
/// Most systems give one only to a privileged process. Go's netcheck does not use the ICMP datagram
/// socket that some systems give to every process, and neither does this.
struct RawEcho(tokio::net::UdpSocket);

/// Open a raw ICMP socket that goes around the tunnel, or none if that gives an error.
///
/// The bypass can be missing without an error. On Linux that is so if the process may not set the
/// mark. Go then binds the socket to the interface of the default route
/// (`net/netns/netns_linux.go`), and this crate does not yet. On macOS and Windows it is so without a
/// default route, as in Go (`net/netns/netns_darwin.go`, `net/netns/netns_windows.go`).
pub(crate) fn open_raw() -> io::Result<Arc<dyn EchoSocket>> {
    Ok(Arc::new(RawEcho(raw_socket()?)))
}

fn raw_socket() -> io::Result<tokio::net::UdpSocket> {
    let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    socket.set_nonblocking(true)?;
    ts_netns::apply_underlay_bypass(&SockRef::from(&socket), any)?;
    socket.bind(&any.into())?;
    // Only the calls to send and receive a datagram are used, and they are the same for a raw socket.
    tokio::net::UdpSocket::from_std(socket.into())
}

impl EchoSocket for RawEcho {
    fn send<'a>(&'a self, message: &'a [u8], to: Ipv4Addr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.0.send_to(message, (to, 0)).await.map(drop) })
    }

    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.0.recv_from(buf).await.map(|(len, _)| len) })
    }
}

/// Ping the first server of each region and return the round trips that ended before `deadline`.
///
/// As in Go, a region gets one ping over IPv4, a server without STUN gets none, and a process without
/// the right to open the socket measures nothing. That is no error.
pub(crate) async fn measure(
    regions: &[(RegionId, &DerpRegion)],
    open: OpenEcho,
    deadline: Instant,
) -> Vec<(RegionId, Duration)> {
    let servers: Vec<_> = regions
        .iter()
        .filter_map(|(id, region)| Some((*id, region.servers.first()?)))
        .filter(|(_, server)| server.stun_port.is_some() && server.ipv4 != IpUsage::Disable)
        .collect();
    if servers.is_empty() {
        return Vec::new();
    }
    let socket = match open() {
        Ok(socket) => socket,
        Err(error) => {
            tracing::debug!(%error, "no ICMP latency: could not open the socket");
            return Vec::new();
        }
    };
    let id: u16 = rand::random();
    let sent = Arc::new(Mutex::new(HashMap::new()));
    // Side by side: a slow name lookup must not hold up the other regions.
    let mut pings = tokio::task::JoinSet::new();
    for (seq, (region, server)) in (1..).zip(servers) {
        pings.spawn(ping(
            socket.clone(),
            sent.clone(),
            id,
            seq,
            region,
            server.clone(),
        ));
    }
    let mut found = Vec::new();
    let receive = async {
        let mut buf = [0; 1500];
        while !pings.is_empty() || !lock(&sent).is_empty() {
            tokio::select! {
                Some(_) = pings.join_next() => {}
                received = socket.recv(&mut buf) => {
                    let now = Instant::now();
                    let len = match received {
                        Ok(len) => len,
                        Err(error) => {
                            tracing::debug!(%error, "stopped waiting for ICMP answers");
                            return;
                        }
                    };
                    let Some((seq, payload)) = echo_reply(&buf[..len], id) else {
                        continue;
                    };
                    let mut sent = lock(&sent);
                    if sent.get(&seq).is_some_and(|ping| ping.payload == payload)
                        && let Some(ping) = sent.remove(&seq)
                    {
                        found.push((ping.region, now.duration_since(ping.at)));
                    }
                }
            }
        }
    };
    // Those that came in time count.
    drop(timeout_at(deadline, receive).await);
    found
}

/// A ping that has no answer yet.
struct Sent {
    region: RegionId,
    payload: Vec<u8>,
    at: Instant,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Send one ping and put it in `sent`.
async fn ping(
    socket: Arc<dyn EchoSocket>,
    sent: Arc<Mutex<HashMap<u16, Sent>>>,
    id: u16,
    seq: u16,
    region: RegionId,
    server: ServerConnInfo,
) {
    let result = async {
        let to = address(&server).await?;
        // Go sends the name of the node, to tell its answers from others.
        let payload = server.hostname.into_bytes();
        let message = echo_request(id, seq, &payload);
        // In the list first: the answer can be faster than this task.
        let at = Instant::now();
        let ping = Sent {
            region,
            payload,
            at,
        };
        lock(&sent).insert(seq, ping);
        socket.send(&message, to).await
    };
    if let Err(error) = result.await {
        lock(&sent).remove(&seq);
        tracing::debug!(%region, %error, "no ICMP latency for a region");
    }
}

/// The IPv4 address of `server`, from DNS if the DERP map has none.
async fn address(server: &ServerConnInfo) -> io::Result<Ipv4Addr> {
    let none = || io::Error::new(io::ErrorKind::NotFound, "the server has no IPv4 address");
    match server.ipv4 {
        IpUsage::FixedAddr(ip) => Ok(ip),
        IpUsage::Disable => Err(none()),
        IpUsage::UseDns => tokio::net::lookup_host((&*server.hostname, 0))
            .await?
            .find_map(|addr| match addr {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                SocketAddr::V6(_) => None,
            })
            .ok_or_else(none),
    }
}

/// An ICMP echo request (RFC 792).
fn echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![ECHO_REQUEST, 0, 0, 0];
    message.extend(id.to_be_bytes());
    message.extend(seq.to_be_bytes());
    message.extend(payload);
    let sum = checksum(&message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    message
}

/// The sequence number and the payload of an IPv4 packet if it is an echo reply for `id`.
fn echo_reply(packet: &[u8], id: u16) -> Option<(u16, &[u8])> {
    let first = *packet.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let message = packet.get(usize::from(first & 0xf) * 4..)?;
    let (header, payload) = message.split_first_chunk::<8>()?;
    let [ECHO_REPLY, 0, _, _, id0, id1, seq0, seq1] = *header else {
        return None;
    };
    (u16::from_be_bytes([id0, id1]) == id && checksum(message) == 0)
        .then(|| (u16::from_be_bytes([seq0, seq1]), payload))
}

/// The internet checksum (RFC 1071). It is 0 for a message that holds its right checksum.
fn checksum(message: &[u8]) -> u16 {
    let words = message.chunks(2).map(|pair| {
        let low = pair.get(1).copied().unwrap_or_default();
        u32::from(u16::from_be_bytes([pair[0], low]))
    });
    let mut sum: u32 = words.sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// How [`fake`] answers a ping: the time until then, and what it changes in the reply. By the last
    /// byte of the address of the server.
    #[derive(Clone, Copy)]
    pub(crate) enum Answer {
        After(u64),
        /// Only an echo request comes back, as on the loopback interface.
        Request,
        OtherId,
        OtherSeq,
        OtherPayload,
        BadChecksum,
        SendFails,
    }

    static SCRIPT: Mutex<Vec<(u8, Answer)>> = Mutex::new(Vec::new());
    static PINGED: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// What the pings of one test get. Only one test at a time has it.
    pub(crate) struct Script(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

    impl Script {
        pub(crate) async fn new(script: &[(u8, Answer)]) -> Self {
            let guard = SERIAL.lock().await;
            *SCRIPT.lock().unwrap() = script.to_vec();
            PINGED.lock().unwrap().clear();
            Self(guard)
        }

        /// The servers that were pinged, and forget them.
        pub(crate) fn pinged(&self) -> Vec<Ipv4Addr> {
            let mut pinged = core::mem::take(&mut *PINGED.lock().unwrap());
            pinged.sort();
            pinged
        }
    }

    struct FakeEcho {
        tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    }

    pub(crate) fn fake() -> io::Result<Arc<dyn EchoSocket>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let rx = rx.into();
        Ok(Arc::new(FakeEcho { tx, rx }))
    }

    pub(crate) fn no_permission() -> io::Result<Arc<dyn EchoSocket>> {
        Err(io::ErrorKind::PermissionDenied.into())
    }

    fn with_header(message: &[u8]) -> Vec<u8> {
        // With one option, so that the length of the header counts.
        let mut packet = vec![0x46];
        packet.resize(24, 0);
        packet.extend(message);
        packet
    }

    fn sealed(mut message: Vec<u8>) -> Vec<u8> {
        message[2..4].fill(0);
        let sum = checksum(&message);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        message
    }

    impl EchoSocket for FakeEcho {
        fn send<'a>(&'a self, message: &'a [u8], to: Ipv4Addr) -> BoxFuture<'a, io::Result<()>> {
            PINGED.lock().unwrap().push(to);
            assert_eq!(checksum(message), 0);
            assert_eq!(message[..2], [ECHO_REQUEST, 0]);
            let script = SCRIPT.lock().unwrap().clone();
            let answer = script.iter().find(|(host, _)| *host == to.octets()[3]);
            let mut reply = message.to_vec();
            reply[0] = ECHO_REPLY;
            let mut after = 0;
            match answer.map(|(_, answer)| *answer) {
                None => return Box::pin(async { Ok(()) }),
                Some(Answer::SendFails) => {
                    return Box::pin(async { Err(io::ErrorKind::NetworkUnreachable.into()) });
                }
                Some(Answer::After(ms)) => after = ms,
                Some(Answer::Request) => reply[0] = ECHO_REQUEST,
                Some(Answer::OtherId) => reply[4] ^= 1,
                Some(Answer::OtherSeq) => reply[6] ^= 1,
                Some(Answer::OtherPayload) => reply[8] ^= 1,
                Some(Answer::BadChecksum) => {}
            }
            let mut reply = sealed(reply);
            if let Some((_, Answer::BadChecksum)) = answer {
                reply[2] ^= 1;
            }
            let tx = self.tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(after)).await;
                drop(tx.send(with_header(&reply)));
            });
            Box::pin(async { Ok(()) })
        }

        fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                let packet = self
                    .rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .expect("the sender is open");
                buf[..packet.len()].copy_from_slice(&packet);
                Ok(packet.len())
            })
        }
    }

    #[test]
    fn packets_that_are_no_reply_are_left_out() {
        // From `ping -c 1 -p 00` with a payload of 4 bytes: type 8, id 0x1234, sequence number 1.
        assert_eq!(
            echo_request(0x1234, 1, &[0; 4]),
            [8, 0, 0xe5, 0xca, 0x12, 0x34, 0, 1, 0, 0, 0, 0]
        );
        let reply = sealed(vec![
            ECHO_REPLY, 0, 0, 0, 0x12, 0x34, 0, 7, b'n', b'1', b'!',
        ]);
        let packet = with_header(&reply);
        assert_eq!(echo_reply(&packet, 0x1234), Some((7, &b"n1!"[..])));
        assert_eq!(echo_reply(&packet, 0x1235), None);
        for len in 0..packet.len() {
            assert_eq!(echo_reply(&packet[..len], 0x1234), None, "{len}");
        }
        let mut v6 = packet;
        v6[0] = 0x66;
        assert_eq!(echo_reply(&v6, 0x1234), None);
    }

    /// A region with one server, which is this machine.
    #[cfg(any(target_os = "linux", windows))]
    fn own_region(address: Ipv4Addr) -> DerpRegion {
        let mut server =
            ServerConnInfo::default_from_url(&"https://derp.test".parse().unwrap()).unwrap();
        server.ipv4 = IpUsage::FixedAddr(address);
        DerpRegion {
            info: ts_derp::RegionInfo {
                name: "R".to_owned(),
                code: "r".to_owned(),
                no_measure_no_home: false,
                avoid: false,
            },
            servers: vec![server],
        }
    }

    /// A Windows service has the right to open the raw socket, so the ping runs there for real.
    #[cfg(windows)]
    #[tokio::test]
    #[tracing_test::traced_test]
    #[ignore = "needs administrator rights"]
    async fn windows_pings_itself() {
        // The bypass sends over the interface of the default route, so ping the address of this machine
        // there and not 127.0.0.1. To connect a UDP socket sends nothing.
        let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        probe.connect(("192.0.2.1", 9)).unwrap();
        let SocketAddr::V4(own) = probe.local_addr().unwrap() else {
            panic!("an IPv4 socket has an IPv4 address");
        };
        let region = own_region(*own.ip());
        let id = RegionId(core::num::NonZeroU32::MIN);
        let found = measure(&[(id, &region)], open_raw, Instant::now() + PROBE_TIMEOUT).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, id);
        assert!(found[0].1 < PROBE_TIMEOUT);
    }

    /// The real socket pings outside the tunnel. If it cannot be kept out of there, no ping goes out.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs root"]
    async fn root_pings_go_around_the_tunnel_or_not_at_all() {
        if !ts_test_util::in_new_netns("icmp::tests::root_pings_go_around_the_tunnel_or_not_at_all")
        {
            return;
        }
        ts_test_util::sh("ip link set lo up");
        let region = own_region(Ipv4Addr::LOCALHOST);
        let id = RegionId(core::num::NonZeroU32::MIN);
        let regions = [(id, &region)];
        let in_time = || Instant::now() + PROBE_TIMEOUT;

        let socket = raw_socket().unwrap();
        assert_eq!(SockRef::from(&socket).mark().unwrap(), 0x80000);
        let found = measure(&regions, open_raw, in_time()).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, id);
        assert!(found[0].1 < PROBE_TIMEOUT);

        let _guard = ts_netns::test_hooks::install_bypass_hook(|_| {
            Err(io::Error::other("no way around the tunnel"))
        })
        .await;
        let error = open_raw().err().unwrap();
        assert_eq!(error.to_string(), "no way around the tunnel");
        assert!(measure(&regions, open_raw, in_time()).await.is_empty());
    }
}

//! DNS over TCP for the MagicDNS service IP (`100.100.100.100:53`).
//!
//! A stub resolver that receives a UDP answer with the `TC` (truncated) bit set is required to
//! retry the query over TCP (RFC 1035 §4.2.1, RFC 7766 §5). Upstream Go serves that retry: in
//! `wgengine/netstack`'s `acceptTCP`, `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53`
//! selects the DNS handler for a quad-100 TCP connection, and only a quad-100 port with **no**
//! handler falls through to `r.Complete(true)` — the RST (wgengine/netstack/netstack.go @
//! `9ea7cba44591e0cd840c6c94d23274dd222059bf`). Without this module the retry is answered with a
//! RST, so a query whose answer does not fit a datagram has no path at all.
//!
//! What is served: the same [`decide`](crate::magic_dns::decide) responder the UDP path uses,
//! reached through [`overlay_resolver`], so an authoritative answer, a split-DNS forward and a
//! recursive forward all behave identically on both transports. The one deliberate difference is
//! the `TC` bit — see [`ClientTransport`].
//!
//! A retry that arrives here is only worth serving if the hop *this* node makes to the upstream
//! resolver can also escape the datagram: otherwise the forward goes back out over UDP, the same
//! truncated answer comes back, and the client is no better off than before it retried. That is
//! [`forward_query`]'s TCP fallback (`magic_dns::ask_upstream`), and an answer it fetched over TCP
//! for a TCP client is the one case the forwarder's relay cap leaves whole.
//!
//! Framing is RFC 1035 §4.2.2: each message, in both directions, is preceded by a two-byte
//! big-endian length; a query longer than [`MAX_REQ_SIZE_TCP`] closes the connection, as in Go.
//!
//! Queries on one connection are **pipelined**, as in Go v1.106.0 net/dns/manager.go:715-821: the
//! reader keeps taking queries while earlier ones wait on an upstream, and one writer sends each
//! answer as soon as it is ready, so later queries can overtake a slow forward. RFC 7766
//! §6.2.1.1 allows the answers to go out in a different order from the queries. An authoritative
//! answer is written as soon as it is decided; a forward runs on its own task, and at most
//! [`MAX_PENDING_QUERIES_PER_CONN`] of them wait at once before the reader stops reading
//! (backpressure). The connection is reused until the client closes it or [`IDLE_TIMEOUT`] elapses
//! with no query and no answer pending. A stalled reply closes it after [`WRITE_TIMEOUT`].
//!
//! Anti-leak: forwarding rides the overlay netstack channel handed to [`serve`], never a host
//! socket — the same channel, and so the same property, as the UDP responder.

use std::{future::Future, pin::Pin, sync::Arc};

use netstack::netsock::TcpListener;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    task::JoinSet,
    time::{Duration, Instant, sleep_until, timeout},
};

use crate::{
    magic_dns::{
        ClientTransport, Decision, DnsView, RecursivePlan, check_response_size_and_set_tc, decide,
        forward_plan_with_encrypted,
    },
    overlay_dialer::OverlayDialer,
};

/// How a query is answered: at once, or by a forward that has to wait on an upstream.
enum Answer {
    /// The wire response, ready to write.
    Ready(Vec<u8>),
    /// A forward still in progress. It runs on its own task so it never blocks the connection.
    Pending(Pin<Box<dyn Future<Output = Vec<u8>> + Send + 'static>>),
}

/// The resolver the shipped server uses: [`decide`] plus, for a [`Decision::Forward`], the overlay
/// round trip that [`forward_plan`] selected. It returns `None` when the query yields no reply
/// (dropped without closing the connection, matching Go `net/dns/manager.go:747-752`).
///
/// Anti-leak: every forward rides `channel`, which reaches only the tailnet ([`OverlayDialer`]).
fn overlay_resolver(
    view_rx: watch::Receiver<Arc<DnsView>>,
    channel: OverlayDialer,
) -> impl FnMut(Vec<u8>) -> Option<Answer> {
    move |query| {
        // Read the view fresh per query, exactly as the UDP responder does. The forward owns its
        // `Arc` clone, so no borrow guard on the watch outlives this call.
        let view = view_rx.borrow().clone();
        Some(match decide(&view, &query)? {
            // A TCP client has no datagram budget, so the size check is a no-op here — it is called
            // anyway because upstream calls it on every answered path and lets the family guard
            // decide (Go `Resolver.Query`), and because that keeps the guard in one place.
            Decision::Reply(response) => Answer::Ready(check_response_size_and_set_tc(
                &query,
                response,
                ClientTransport::Tcp,
            )),
            Decision::Forward {
                upstreams,
                scheduled,
                query,
                servfail,
                recursive,
            } => {
                let channel = channel.clone();
                let live = crate::dns_forward_encrypted::LivePlan::new(
                    view.clone(),
                    view_rx.clone(),
                    query.clone(),
                );
                Answer::Pending(Box::pin(async move {
                    let (plan, scheduled) =
                        forward_plan_with_encrypted(&view, upstreams, scheduled, recursive);
                    match plan {
                        RecursivePlan::Udp(upstreams) => {
                            let (resp, _) = crate::dns_forward_encrypted::forward_scheduled(
                                &channel,
                                &scheduled,
                                &upstreams,
                                &query,
                                servfail,
                                ClientTransport::Tcp,
                                &live,
                            )
                            .await;
                            resp
                        }
                        RecursivePlan::Doh(doh_addr) => {
                            crate::peerapi_doh::forward_doh(
                                &channel,
                                doh_addr,
                                &query,
                                servfail,
                                ClientTransport::Tcp,
                                &live,
                            )
                            .await
                        }
                    }
                }))
            }
        })
    }
}

/// The largest query accepted on a connection, in bytes. Go `net/dns`'s `maxReqSizeTCP`: a length
/// prefix above it closes the connection before the body is read or allocated.
const MAX_REQ_SIZE_TCP: usize = 4096;

/// How long a connection may sit with no new query and no answer pending before we close it.
///
/// Matches Go v1.106.0 `net/dns/manager.go:682-686,771` (`idleTimeoutTCP = 45 * time.Second`).
/// RFC 7766 §6.2.3 leaves the value to the implementation but requires *some* bound: a stub
/// resolver that opens a connection, asks one question and then goes quiet otherwise pins a task
/// and a netstack socket (with its eagerly-allocated send/receive buffers) indefinitely. It does
/// not run while a forward is pending: the client is then waiting on us, not idle.
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);

/// How long to wait for the rest of a message once its length prefix has arrived.
///
/// Separate from [`IDLE_TIMEOUT`] because the two failures are different: idling between queries is
/// normal client behaviour, whereas announcing a length and then stalling mid-message is either a
/// broken client or a cheap way to hold a connection open forever, and deserves the shorter leash.
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Go v1.106.0 net/dns/manager.go:682-686,715-717,733-742 sets one 45-second
/// deadline for the response length and body, then closes on any write failure.
const WRITE_TIMEOUT: Duration = Duration::from_secs(45);

/// Cap on concurrently served DNS-over-TCP connections.
///
/// Each accepted connection holds a task plus a netstack TCP socket. Bound them the same way
/// [`crate::peerapi`] bounds its request handlers: check capacity before spawning and drop the
/// connection fail-closed when saturated. Dropping a DNS connection is benign — the stub resolver
/// retries — and the alternative is letting a local client open sockets without limit.
const MAX_INFLIGHT_CONNS: usize = 64;

/// Cap on forwards waiting on an upstream for one connection.
///
/// Go v1.106.0 starts a goroutine per query (net/dns/manager.go:795-800) and bounds them only by
/// the manager-wide `maxActiveQueries = 256` (manager.go:60,663-667), which drops the query when
/// full. Here 64 connections × 4 bounds TCP forwards separately from UDP. A full connection
/// stops reading, so the next query waits in the socket buffer and TCP flow control slows the
/// client.
const MAX_PENDING_QUERIES_PER_CONN: usize = 4;

/// Accept and serve DNS-over-TCP connections on `listener` until it goes away.
///
/// `listener` belongs to the netstack that owns the service IP (the service netstack, in TUN mode),
/// while `forward_channel` is the **overlay** netstack a forwarded query egresses over. They are
/// different stacks on purpose: the client reaches us over the host's TUN, but an off-tailnet name
/// must be resolved through the tunnel, never from a host socket.
///
/// The caller binds the listener so that it exists before any packet is pumped in; if binding fails
/// this server is simply never started, and quad-100 TCP/53 then behaves exactly as every other
/// unserved quad-100 port does — the netstack resets it.
pub(crate) async fn serve(
    listener: TcpListener,
    view_rx: watch::Receiver<Arc<DnsView>>,
    forward_channel: OverlayDialer,
) {
    tracing::debug!(addr = %listener.local_addr(), "magic dns tcp accepting");

    // Like Go's session context (manager.go:816), each connection lives at most as long as
    // the server. Dropping the set aborts the connections and in turn their pending forwards.
    let mut connections = JoinSet::new();

    loop {
        let stream = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "magic dns tcp accept failed, stopping server");
                return;
            }
        };

        // Reap on accept so we never have to cancel an outstanding netstack accept request.
        while connections.try_join_next().is_some() {}
        if connections.len() >= MAX_INFLIGHT_CONNS {
            tracing::warn!(
                client = %stream.remote_addr(),
                "magic dns tcp drop: at max in-flight connections ({MAX_INFLIGHT_CONNS})"
            );
            // Dropping `stream` closes the connection; the stub resolver retries.
            continue;
        }

        connections.spawn(serve_conn(stream, view_rx.clone(), forward_channel.clone()));
    }
}

/// Serve length-prefixed DNS queries on one connection with the shipped [`overlay_resolver`].
///
/// Generic over the stream so the loop that actually ships — framing, pipelining, the
/// unanswered-query disposition — is the one exercised by tests, without standing up a netstack.
async fn serve_conn<S>(stream: S, view_rx: watch::Receiver<Arc<DnsView>>, channel: OverlayDialer)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_conn_with(stream, overlay_resolver(view_rx, channel)).await;
}

/// One step of [`FrameReader::read_step`].
enum ReadStep {
    /// Some bytes arrived; the message is not complete yet.
    Progress,
    /// The length prefix is complete and the body has started: [`MESSAGE_TIMEOUT`] now applies.
    BodyStarted,
    /// A whole message.
    Frame(Vec<u8>),
    /// The client half-closed between messages.
    Eof,
    /// The stream cannot be framed any more (bad length, error, or EOF inside a message).
    Close,
}

/// Reads one length-prefixed message in pieces that survive cancellation.
///
/// The serve loop races this read against finished forwards, so the read future is dropped and
/// rebuilt often. Each `AsyncReadExt::read` is cancel-safe and we record its result before the
/// next await, so a dropped step never loses a byte of the frame.
#[derive(Default)]
struct FrameReader {
    len_buf: [u8; 2],
    len_filled: usize,
    body: Vec<u8>,
    body_filled: usize,
}

impl FrameReader {
    async fn read_step<R: AsyncRead + Unpin>(&mut self, rd: &mut R) -> ReadStep {
        if self.len_filled < 2 {
            // The two-byte big-endian message length (RFC 1035 §4.2.2). EOF before its first byte
            // is the ordinary end of a connection: the client sent its FIN.
            let n = match rd.read(&mut self.len_buf[self.len_filled..]).await {
                Ok(0) if self.len_filled == 0 => return ReadStep::Eof,
                Ok(0) | Err(_) => return ReadStep::Close,
                Ok(n) => n,
            };
            self.len_filled += n;
            if self.len_filled < 2 {
                return ReadStep::Progress;
            }
            let len = usize::from(u16::from_be_bytes(self.len_buf));
            if len == 0 {
                // A zero-length message cannot hold even a DNS header. Nothing to answer, and the
                // stream is no longer trustworthy: close.
                tracing::debug!("magic dns tcp: zero-length message; closing");
                return ReadStep::Close;
            }
            if len > MAX_REQ_SIZE_TCP {
                // Go `dnsTCPSession.handleReads`: "tcp request too large", and the connection
                // closes.
                tracing::debug!(len, "magic dns tcp: request too large; closing");
                return ReadStep::Close;
            }
            self.body = vec![0u8; len];
            self.body_filled = 0;
            return ReadStep::BodyStarted;
        }
        if !self.fill_body(rd).await {
            return ReadStep::Close;
        }
        self.len_filled = 0;
        self.body_filled = 0;
        ReadStep::Frame(std::mem::take(&mut self.body))
    }

    // Unlike read_exact, this can be interrupted by a completed forward or write. Keep the
    // offset here and leave a completed body in place until read_step takes it.
    async fn fill_body<R: AsyncRead + Unpin>(&mut self, rd: &mut R) -> bool {
        while self.body_filled < self.body.len() {
            match rd.read(&mut self.body[self.body_filled..]).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => self.body_filled += n,
            }
        }
        true
    }
}

/// Serve length-prefixed DNS queries on one connection until the client closes it, a timeout
/// fires, or the framing goes wrong, answering each with `resolve`.
///
/// This is Go's `dnsTCPSession` (net/dns/manager.go:715-821) in one task: the read branch is
/// `handleReads`, each [`Answer::Pending`] runs on its own task like `go s.handleQuery(buf)`, and
/// the single writer is `handleWrites`, so a framed answer is never interleaved with another.
///
/// Framing errors close the connection; an individual query that yields no reply is ignored
/// without tearing down the session, matching Go `net/dns/manager.go:747-752,761-804`.
/// Returning drops `pending`, and dropping a `JoinSet` aborts its tasks, so a closed connection or a
/// cancelled server (the caller drops this future) cancels every forward it started.
///
/// A client that half-closes after its last query still gets the answers already pending; nothing
/// more is read. Go closes on that EOF (manager.go:730-731,761-775). TCP cannot distinguish
/// a FIN from a client that has also stopped reading. A write error ends the drain.
async fn serve_conn_with<S, R>(mut stream: S, mut resolve: R)
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: FnMut(Vec<u8>) -> Option<Answer>,
{
    let mut reader = FrameReader::default();
    let mut pending: JoinSet<Vec<u8>> = JoinSet::new();
    let mut read_open = true;
    let mut idle_deadline = Instant::now() + IDLE_TIMEOUT;
    let mut body_deadline: Option<Instant> = None;

    loop {
        if !read_open && pending.is_empty() {
            return;
        }
        // A message in progress is on the message clock. Between messages the idle clock runs,
        // but only while nothing is pending: a client waiting on a slow forward is not idle.
        let deadline = body_deadline.or((read_open && pending.is_empty()).then_some(idle_deadline));
        let can_read = read_open && pending.len() < MAX_PENDING_QUERIES_PER_CONN;

        tokio::select! {
            biased;

            Some(joined) = pending.join_next(), if !pending.is_empty() => {
                // An `Err` is a forward task that panicked: close rather than guess an answer.
                let Ok(response) = joined else { return };
                if let Some(end) = body_deadline {
                    // A blocked write must neither extend the body deadline nor make us miss a
                    // body that arrived on time. Only finish this frame, never read ahead.
                    let (mut rd, mut wr) = tokio::io::split(&mut stream);
                    let write = write_framed(&mut wr, &response);
                    tokio::pin!(write);
                    tokio::select! {
                        result = tokio::time::timeout_at(end, reader.fill_body(&mut rd)) => {
                            if !matches!(result, Ok(true)) || !write.await {
                                return;
                            }
                            body_deadline = None;
                        }
                        written = &mut write => if !written { return },
                    }
                } else if !write_framed(&mut stream, &response).await {
                    return;
                }
                if pending.is_empty() {
                    idle_deadline = Instant::now() + IDLE_TIMEOUT;
                }
            }

            step = reader.read_step(&mut stream), if can_read => match step {
                ReadStep::Progress => {}
                ReadStep::BodyStarted => body_deadline = Some(Instant::now() + MESSAGE_TIMEOUT),
                ReadStep::Eof => read_open = false,
                ReadStep::Close => return,
                ReadStep::Frame(query) => {
                    body_deadline = None;
                    match resolve(query) {
                        None => {
                            // Go v1.106.0 net/dns/manager.go:747-752,795-801: a query that fails
                            // or yields no reply logs and returns without closing the TCP session,
                            // so in-flight and later queries on the connection continue.
                            tracing::debug!(
                                "magic dns tcp: unanswered query; keeping connection open"
                            );
                            if pending.is_empty() {
                                idle_deadline = Instant::now() + IDLE_TIMEOUT;
                            }
                        }
                        Some(Answer::Ready(response)) => {
                            if !write_framed(&mut stream, &response).await {
                                return;
                            }
                            if pending.is_empty() {
                                idle_deadline = Instant::now() + IDLE_TIMEOUT;
                            }
                        }
                        Some(Answer::Pending(forward)) => {
                            pending.spawn(forward);
                        }
                    }
                }
            },

            () = sleep_until(deadline.unwrap_or(idle_deadline)), if deadline.is_some() => {
                if body_deadline.is_some() {
                    tracing::debug!("magic dns tcp: message body stalled; closing");
                } else {
                    tracing::debug!("magic dns tcp: idle connection closed");
                }
                return;
            }
        }
    }
}

/// Write one framed answer, or return `false` when the connection must close.
async fn write_framed<W: AsyncWrite + Unpin>(stream: &mut W, response: &[u8]) -> bool {
    // A response that cannot carry a length prefix cannot be sent at all. `decide` builds
    // authoritative answers well under this; a forwarded one is capped at `MAX_UPSTREAM_RESPONSE`
    // unless it came over the upstream TCP hop, in which case it arrived under a `u16` prefix of its
    // own and so still fits one; and a DoH-delegated one is capped at exactly 65,535
    // (`peerapi_doh::MAX_CLIENT_RESPONSE`). So this is unreachable — but truncating the *prefix*
    // would frame the stream wrong for every later query, so close instead.
    let Ok(response_len) = u16::try_from(response.len()) else {
        tracing::warn!(
            len = response.len(),
            "magic dns tcp: response too long to frame"
        );
        return false;
    };
    // One write for the prefix and the message together, not two: RFC 7766 §8 asks for exactly
    // this, so the length does not go out as its own two-byte segment ahead of the body.
    let mut framed = Vec::with_capacity(2 + response.len());
    framed.extend_from_slice(&response_len.to_be_bytes());
    framed.extend_from_slice(response);
    // A client that stops reading can hold a connection slot here. If the deadline
    // expires, drop the stream since part of the frame may already have been sent.
    let write = async {
        stream.write_all(&framed).await?;
        stream.flush().await
    };
    match timeout(WRITE_TIMEOUT, write).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => false,
        Err(_) => {
            tracing::debug!("magic dns tcp: response write stalled; closing");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use netstack::HasChannel;
    use tokio::sync::{Semaphore, oneshot};
    use ts_control::{DnsConfig, Node, StableNodeId, TailnetAddress};

    use super::*;
    use crate::peer_tracker::PeerDb;

    /// A peer named `host.user.ts.net` at `100.64.0.1`, so an `A` query for that name resolves
    /// authoritatively — no upstream, no forward.
    fn peer_node() -> Node {
        Node {
            id: 1,
            user_id: 0,
            stable_id: StableNodeId("n1".to_string()),
            hostname: "host".to_string(),
            tailnet: Some("user.ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                "100.64.0.1/32".parse().unwrap(),
                "fd7a::1/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: "100.64.0.1/32".parse().unwrap(),
                ipv6: "fd7a::1/128".parse().unwrap(),
            },
            node_key: [1u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            online: None,
            last_seen: None,
            extra: Default::default(),
        }
    }

    /// A MagicDNS view that answers `host.user.ts.net` authoritatively and has **no** upstream
    /// resolvers, so nothing these tests ask can reach a forward.
    fn forwardless_view() -> DnsView {
        let mut db = PeerDb::default();
        db.upsert(&peer_node());

        DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_string()],
                ..Default::default()
            },
            peers: Some(Arc::new(db)),
            self_node: None,
            exit_doh: None,
            exit_node_id: None,
            accept_routes: false,
            enable_ipv6: false,
            tailnet_ipv6: false,
            accept_dns: true,
            ..Default::default()
        }
    }

    /// A raw `IN A` query for `name` with the given transaction id.
    fn a_query(id: u16, name: &str) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes()); // flags: QR=0 (query)
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for label in name.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0); // root label
        buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE: A
        buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS: IN
        buf
    }

    /// The RCODE of a response (the low nibble of the second flags byte).
    fn response_rcode(resp: &[u8]) -> u8 {
        resp[3] & 0x0F
    }

    /// Frame a DNS message the way a stub resolver does: two-byte big-endian length, then the
    /// message (RFC 1035 §4.2.2).
    fn framed(msg: &[u8]) -> Vec<u8> {
        let len = u16::try_from(msg.len()).expect("test message fits a length prefix");
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(msg);
        out
    }

    /// Drive [`serve_conn`] over an in-memory duplex, feeding it `queries` (already framed by the
    /// caller) and returning the framed messages it wrote back.
    ///
    /// The netstack `Channel` comes from a piped netstack that is never run: [`forwardless_view`]
    /// configures no upstreams, so every query these tests send resolves authoritatively and the
    /// channel is never touched.
    async fn framed_exchange(view: DnsView, queries: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let (netstack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = netstack.command_channel().into();
        let (_view_tx, view_rx) = watch::channel(Arc::new(view));

        let (client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(serve_conn(server, view_rx, channel));

        let (mut read_half, mut write_half) = tokio::io::split(client);
        for q in queries {
            write_half.write_all(q).await.expect("write query");
        }
        write_half.shutdown().await.expect("half-close");

        // Read framed responses until the server closes its side.
        let mut out = Vec::new();
        loop {
            let mut len = [0u8; 2];
            if read_half.read_exact(&mut len).await.is_err() {
                break;
            }
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
            if read_half.read_exact(&mut body).await.is_err() {
                break;
            }
            out.push(body);
        }
        served.await.expect("serve_conn must not panic");
        out
    }

    /// The retry a truncated UDP answer demands must be *answered*, not reset: a length-prefixed
    /// query for a tailnet name gets a length-prefixed NOERROR answer carrying the peer's address.
    #[tokio::test]
    async fn length_prefixed_query_is_answered() {
        let query = a_query(0x1234, "host.user.ts.net");
        let replies = framed_exchange(forwardless_view(), &[framed(&query)]).await;

        assert_eq!(replies.len(), 1, "exactly one framed answer");
        let reply = &replies[0];
        assert_eq!(
            reply[0..2],
            query[0..2],
            "the answer echoes the query's transaction id"
        );
        assert_eq!(
            response_rcode(reply),
            0,
            "an in-tailnet name resolves NOERROR over TCP just as it does over UDP"
        );
        assert_eq!(
            reply[2] & 0x02,
            0,
            "a TCP answer is never marked truncated: the client already did the TCP retry"
        );
        assert_eq!(
            u16::from_be_bytes([reply[6], reply[7]]),
            1,
            "the answer section carries the peer's address"
        );
        assert_eq!(
            &reply[reply.len() - 4..],
            &[100, 64, 0, 1],
            "and it is the peer's tailnet IPv4"
        );
    }

    // A duplex that fits the query but only part of the larger answer stalls until the
    // client reads. A small writer bypasses buffering and stalls in write_all, while a
    // large one accepts the entire frame and stalls in flush.
    async fn check_stalled_response(write_capacity: usize) {
        let (netstack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let (_view_tx, view_rx) = watch::channel(Arc::new(forwardless_view()));
        let query = framed(&a_query(0x1234, "host.user.ts.net"));
        let (mut client, server) = tokio::io::duplex(query.len());
        let server = tokio::io::BufStream::with_capacity(1024, write_capacity, server);
        client.write_all(&query).await.unwrap();

        let started = tokio::time::Instant::now();
        let served = serve_conn(server, view_rx, netstack.command_channel().into());
        timeout(Duration::from_secs(46), served)
            .await
            .expect("a stalled response must close the connection");
        assert!(started.elapsed() >= Duration::from_secs(45));

        let mut partial = Vec::new();
        client.read_to_end(&mut partial).await.unwrap();
        assert_eq!(partial.len(), query.len(), "the reply filled the duplex");
        let declared = u16::from_be_bytes([partial[0], partial[1]]);
        assert!(usize::from(declared) > partial.len() - 2);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_response_write_closes_the_connection() {
        check_stalled_response(1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_response_flush_closes_the_connection() {
        check_stalled_response(1024).await;
    }

    /// The connection is reused: two queries pipelined into one stream get two answers, in order.
    #[tokio::test]
    async fn connection_serves_more_than_one_query() {
        let first = a_query(0x0001, "host.user.ts.net");
        let second = a_query(0x0002, "host.user.ts.net");
        let replies = framed_exchange(forwardless_view(), &[framed(&first), framed(&second)]).await;

        assert_eq!(replies.len(), 2, "both queries answered on one connection");
        assert_eq!(replies[0][0..2], first[0..2], "first answer, first");
        assert_eq!(replies[1][0..2], second[0..2], "second answer, second");
    }

    #[tokio::test]
    async fn onion_nxdomain_keeps_the_connection_open() {
        let onion = framed(&a_query(1, "footest.onion"));
        let peer = framed(&a_query(2, "host.user.ts.net"));
        let replies = framed_exchange(forwardless_view(), &[onion, peer]).await;

        assert_eq!(replies.len(), 2);
        assert_eq!(response_rcode(&replies[0]), 3, "NXDOMAIN");
        assert_eq!(response_rcode(&replies[1]), 0, "NOERROR");
    }

    /// A message too short to carry a DNS header gets no reply, the same disposition the UDP
    /// responder gives it. The connection stays open for later queries
    /// (`c22_failed_query_keeps_connection_open_for_later_queries`); here the client's half-close
    /// ends it.
    #[tokio::test]
    async fn headerless_query_gets_no_reply() {
        let replies = framed_exchange(forwardless_view(), &[framed(&[0u8; 3])]).await;
        assert!(
            replies.is_empty(),
            "a malformed query is answered with nothing at all"
        );
    }

    /// A zero-length message is not a DNS message; it closes the connection instead of being
    /// treated as an empty query, and nothing after it on that stream is served.
    #[tokio::test]
    async fn zero_length_message_closes_the_connection() {
        let good = a_query(0x0003, "host.user.ts.net");
        let replies = framed_exchange(forwardless_view(), &[vec![0, 0], framed(&good)]).await;
        assert!(
            replies.is_empty(),
            "the zero-length prefix ends the connection before the following query is read"
        );
    }

    /// `--accept-dns` off is a refusal, not a hole: the TCP path runs the same `decide` gate the
    /// UDP path does, so the client gets a REFUSED answer rather than an unanswered connection.
    #[tokio::test]
    async fn accept_dns_off_refuses_over_tcp_too() {
        let mut view = forwardless_view();
        view.accept_dns = false;
        let replies = framed_exchange(view, &[framed(&a_query(0x0004, "host.user.ts.net"))]).await;

        assert_eq!(replies.len(), 1, "the refusal is still an answer");
        assert_eq!(response_rcode(&replies[0]), 5, "REFUSED");
    }

    /// `query` with an EDNS OPT record appended whose one option carries `pad` bytes, so the
    /// message is `query.len() + 15 + pad` bytes long (Go's `mkLargeDNSRequest` builds the same
    /// shape: an OPT with a 4096-byte option).
    fn with_edns_padding(query: &[u8], pad: usize) -> Vec<u8> {
        let mut out = query.to_vec();
        out[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT
        out.push(0); // root owner name
        out.extend_from_slice(&41u16.to_be_bytes()); // TYPE: OPT
        out.extend_from_slice(&4095u16.to_be_bytes()); // CLASS: UDP payload size
        out.extend_from_slice(&0u32.to_be_bytes()); // TTL: extended RCODE and flags
        let pad16 = u16::try_from(pad).unwrap();
        out.extend_from_slice(&(pad16 + 4).to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&1234u16.to_be_bytes()); // option code (Go's test uses 1234)
        out.extend_from_slice(&pad16.to_be_bytes()); // option length
        out.extend(std::iter::repeat_n(b'A', pad));
        out
    }

    /// Go `net/dns/manager_tcp_test.go:TestDNSOverTCP_TooLarge`: a valid EDNS request, then one
    /// larger than 4096 bytes on the same connection. The second closes the connection unanswered.
    /// Go's test checks only that close. Here the first request is also answered before the close,
    /// because an authoritative answer is written as soon as it is decided, before the next read;
    /// Go answers each query on its own goroutine.
    #[tokio::test]
    async fn a_request_over_4096_bytes_closes_the_connection() {
        let ok = with_edns_padding(&a_query(0x0005, "host.user.ts.net"), 0);
        let large = with_edns_padding(&a_query(0x0006, "host.user.ts.net"), MAX_REQ_SIZE_TCP);
        assert!(large.len() > MAX_REQ_SIZE_TCP);
        let replies = framed_exchange(forwardless_view(), &[framed(&ok), framed(&large)]).await;
        assert_eq!(replies.len(), 1, "only the first request is answered");
        assert_eq!(replies[0][0..2], ok[0..2]);
    }

    /// The limit is inclusive, as Go's `reqLen > maxReqSizeTCP`: a request of exactly 4096 bytes
    /// (a literal) is read and answered. This test catches a cap moved below 4096; a cap moved
    /// above it still answers here and is caught by the literal 4097-byte prefix in
    /// [`an_oversized_length_prefix_closes_before_any_body_is_read`]. Together the two pin both
    /// sides of the limit.
    #[tokio::test]
    async fn a_request_of_exactly_4096_bytes_is_answered() {
        let base = a_query(0x0007, "host.user.ts.net");
        let exact = with_edns_padding(&base, 4096 - base.len() - 15);
        assert_eq!(exact.len(), 4096);
        let replies = framed_exchange(forwardless_view(), &[framed(&exact)]).await;
        assert_eq!(replies.len(), 1, "a 4096-byte request is within the limit");
        assert_eq!(replies[0][0..2], exact[0..2]);
    }

    /// The limit is checked on the length prefix alone: a 4097-byte prefix (a literal) closes the
    /// connection at once, with the client's write side still open and no body sent. A server that
    /// read the body first, or whose cap were a byte higher, would sit in the body read until
    /// [`MESSAGE_TIMEOUT`] instead.
    #[tokio::test]
    async fn an_oversized_length_prefix_closes_before_any_body_is_read() {
        let (netstack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = netstack.command_channel().into();
        let (_view_tx, view_rx) = watch::channel(Arc::new(forwardless_view()));

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(serve_conn(server, view_rx, channel));
        client
            .write_all(&4097u16.to_be_bytes())
            .await
            .expect("write the length prefix");

        // Well under `MESSAGE_TIMEOUT` (5 s): the close must come from the size check, not the
        // stalled-body timeout.
        let deadline = Duration::from_secs(1);
        assert!(deadline < MESSAGE_TIMEOUT);
        timeout(deadline, served)
            .await
            .expect("an oversized prefix closes the connection without waiting for a body")
            .expect("serve_conn must not panic");
        let mut rest = Vec::new();
        client
            .read_to_end(&mut rest)
            .await
            .expect("the server's side is closed");
        assert!(rest.is_empty(), "no reply to an oversized request");
    }

    /// A stand-in answer for the injected resolvers below: the query with QR set, so it carries the
    /// query's transaction id.
    fn fake_answer(query: &[u8]) -> Vec<u8> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        answer
    }

    /// The transaction id of a DNS message.
    fn txid(msg: &[u8]) -> u16 {
        u16::from_be_bytes([msg[0], msg[1]])
    }

    /// Read one framed message, or `None` once the server has closed its side.
    async fn read_frame<R: AsyncRead + Unpin>(rd: &mut R) -> Option<Vec<u8>> {
        timeout(Duration::from_secs(60), async {
            let mut len = [0u8; 2];
            if rd.read(&mut len[..1]).await.unwrap() == 0 {
                return None;
            }
            rd.read_exact(&mut len[1..]).await.expect("whole prefix");
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
            rd.read_exact(&mut body).await.expect("whole response");
            Some(body)
        })
        .await
        .expect("response or EOF")
    }

    /// Hold the first query until released. Later queries are ready immediately.
    fn gate_first() -> (oneshot::Sender<()>, impl FnMut(Vec<u8>) -> Option<Answer>) {
        let (release, wait) = oneshot::channel::<()>();
        let mut wait = Some(wait);
        let resolve = move |query: Vec<u8>| {
            Some(match wait.take() {
                Some(wait) => Answer::Pending(Box::pin(async move {
                    wait.await.unwrap();
                    fake_answer(&query)
                })),
                None => Answer::Ready(fake_answer(&query)),
            })
        };
        (release, resolve)
    }

    /// The gap this module closes: Go v1.106.0 net/dns/manager.go:795-800 starts each query on its
    /// own goroutine, so a query that waits on a slow upstream does not hold back the queries
    /// behind it (RFC 7766 §6.2.1.1). The first query here waits until the test releases it; the
    /// second is answered at once and must arrive first.
    #[tokio::test(start_paused = true)]
    async fn a_slow_forward_does_not_hold_back_a_later_query() {
        let (release_tx, resolve) = gate_first();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(serve_conn_with(server, resolve));
        let (mut rd, mut wr) = tokio::io::split(client);
        wr.write_all(&framed(&a_query(1, "slow.example")))
            .await
            .unwrap();
        wr.write_all(&framed(&a_query(2, "host.user.ts.net")))
            .await
            .unwrap();

        let first = timeout(Duration::from_secs(1), read_frame(&mut rd))
            .await
            .expect("the second query is answered while the first still waits on its upstream")
            .expect("an answer");
        assert_eq!(txid(&first), 2, "the ready answer goes out first");

        release_tx.send(()).unwrap();
        let second = read_frame(&mut rd).await.expect("the slow answer follows");
        assert_eq!(txid(&second), 1);

        wr.shutdown().await.unwrap();
        assert!(read_frame(&mut rd).await.is_none());
        served.await.expect("serve_conn must not panic");
    }

    /// Backpressure: at most [`MAX_PENDING_QUERIES_PER_CONN`] forwards wait at once on one
    /// connection. Go bounds its query goroutines only manager-wide and drops the overflow
    /// (manager.go:60,663-667); here a full connection stops reading, so the next query waits in
    /// the socket and is answered once a slot frees, never dropped.
    #[tokio::test(start_paused = true)]
    async fn a_full_connection_stops_reading_until_a_forward_finishes() {
        let gate = Arc::new(Semaphore::new(0));
        let resolve = {
            let gate = gate.clone();
            move |query: Vec<u8>| {
                let gate = gate.clone();
                Some(Answer::Pending(Box::pin(async move {
                    gate.acquire().await.expect("gate stays open").forget();
                    fake_answer(&query)
                })))
            }
        };
        // Exactly one frame fits in the socket. A read of even one prefix byte while
        // saturated would let the next write through.
        let query = |id| framed(&a_query(id, "slow.example"));
        let (mut client, server) = tokio::io::duplex(query(1).len());
        let mut served = Box::pin(serve_conn_with(server, resolve));
        for id in 1..=5 {
            timeout(Duration::from_secs(1), client.write_all(&query(id)))
                .await
                .expect("four forwards and one buffered query fit")
                .unwrap();
            assert!(futures::poll!(&mut served).is_pending());
        }
        assert!(futures::poll!(std::pin::pin!(client.write(&[0]))).is_pending());

        gate.add_permits(1);
        let served = tokio::spawn(served);
        let freed = read_frame(&mut client).await.expect("one answer");
        timeout(Duration::from_secs(1), client.write_all(&query(6)))
            .await
            .expect("one slot freed")
            .unwrap();
        // The sixth query must stay buffered until another forward finishes.
        assert!(
            timeout(Duration::from_secs(1), client.write(&[0]))
                .await
                .is_err()
        );

        let (mut rd, mut wr) = tokio::io::split(client);
        let total = 6;
        gate.add_permits(total - 1);
        let mut ids = vec![txid(&freed)];
        for _ in 1..total {
            ids.push(txid(
                &read_frame(&mut rd).await.expect("every query is answered"),
            ));
        }
        ids.sort_unstable();
        let expected: Vec<u16> = (1..=u16::try_from(total).unwrap()).collect();
        assert_eq!(ids, expected, "every query is answered exactly once");

        wr.shutdown().await.unwrap();
        assert!(read_frame(&mut rd).await.is_none());
        served.await.expect("serve_conn must not panic");
    }

    /// The idle clock stops while a forward is pending, because the client is then waiting on us.
    /// A forward slower than [`IDLE_TIMEOUT`] still reaches the client, and the idle clock starts
    /// again once nothing is pending.
    #[tokio::test(start_paused = true)]
    async fn a_pending_forward_keeps_the_connection_past_the_idle_timeout() {
        let (release, resolve) = gate_first();
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let mut served = Box::pin(serve_conn_with(server, resolve));
        client
            .write_all(&framed(&a_query(1, "slow.example")))
            .await
            .unwrap();

        assert!(futures::poll!(&mut served).is_pending());
        tokio::time::advance(Duration::from_secs(50)).await;
        assert!(futures::poll!(&mut served).is_pending());
        release.send(()).unwrap();
        let served = tokio::spawn(served);
        let answer = read_frame(&mut client)
            .await
            .expect("the slow answer arrives");
        assert_eq!(txid(&answer), 1);

        let answered = Instant::now();
        assert!(
            read_frame(&mut client).await.is_none(),
            "then the idle close"
        );
        assert_eq!(answered.elapsed().as_secs(), IDLE_TIMEOUT.as_secs());
        served.await.expect("serve_conn must not panic");
    }

    /// A client that half-closes after its last query still gets the answers already pending, as
    /// before pipelining. Go closes on that EOF instead (manager.go:730-731,761-775).
    #[tokio::test(start_paused = true)]
    async fn a_half_closed_client_still_gets_its_pending_answer() {
        let (release, resolve) = gate_first();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut served = Box::pin(serve_conn_with(server, resolve));
        let (mut rd, mut wr) = tokio::io::split(client);
        wr.write_all(&framed(&a_query(1, "slow.example")))
            .await
            .unwrap();
        wr.shutdown().await.unwrap();
        assert!(futures::poll!(&mut served).is_pending());
        release.send(()).unwrap();
        let served = tokio::spawn(served);

        let answer = read_frame(&mut rd).await.expect("the pending answer");
        assert_eq!(txid(&answer), 1);
        assert!(read_frame(&mut rd).await.is_none(), "then the close");
        served.await.expect("serve_conn must not panic");
    }

    /// Signal the first poll, then hold the sender until the forward is cancelled.
    fn stuck_forward(started: oneshot::Sender<()>, alive: oneshot::Sender<()>) -> Answer {
        Answer::Pending(Box::pin(async move {
            let _alive = alive;
            started.send(()).unwrap();
            std::future::pending::<Vec<u8>>().await
        }))
    }

    /// A failed write cancels pending forwards, as Go's writer cancels the session context
    /// the query goroutines select on (manager.go:715-742,754-758).
    #[tokio::test(start_paused = true)]
    async fn a_failed_write_cancels_the_pending_forwards() {
        let (started, running) = oneshot::channel();
        let (alive_tx, mut alive_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let mut stuck = Some((started, alive_tx));
        let mut release_rx = Some(release_rx);
        let resolve = move |query: Vec<u8>| {
            if txid(&query) == 1 {
                let (started, alive) = stuck.take().expect("one stuck query");
                return Some(stuck_forward(started, alive));
            }
            let release = release_rx.take().expect("one released query");
            Some(Answer::Pending(Box::pin(async move {
                let _ = release.await;
                fake_answer(&query)
            })))
        };
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(serve_conn_with(server, resolve));
        client
            .write_all(&framed(&a_query(1, "stuck.example")))
            .await
            .unwrap();
        client
            .write_all(&framed(&a_query(2, "slow.example")))
            .await
            .unwrap();
        timeout(Duration::from_secs(1), running)
            .await
            .expect("the stuck forward is running")
            .unwrap();

        drop(client);
        release_tx.send(()).unwrap();
        timeout(Duration::from_secs(1), served)
            .await
            .expect("the failed write closes the connection")
            .expect("serve_conn must not panic");
        let cancelled = timeout(Duration::from_secs(1), &mut alive_rx)
            .await
            .expect("the stuck forward is dropped promptly");
        assert!(cancelled.is_err(), "it was cancelled, it did not finish");
    }

    /// Shutdown: the server is stopped by dropping its future, and the forwards a connection
    /// started run on tasks of their own, so they must be cancelled with it. Go derives each
    /// session's context from the manager's (manager.go:812-818), so `Down` cancels them too.
    #[tokio::test(start_paused = true)]
    async fn cancelling_the_connection_cancels_its_pending_forwards() {
        let (started, running) = oneshot::channel();
        let (alive_tx, mut alive_rx) = oneshot::channel::<()>();
        let mut stuck = Some((started, alive_tx));
        let resolve = move |_query: Vec<u8>| {
            let (started, alive) = stuck.take().expect("one query");
            Some(stuck_forward(started, alive))
        };
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(serve_conn_with(server, resolve));
        client
            .write_all(&framed(&a_query(1, "stuck.example")))
            .await
            .unwrap();
        timeout(Duration::from_secs(1), running)
            .await
            .expect("the stuck forward is running")
            .unwrap();

        served.abort();
        assert!(served.await.unwrap_err().is_cancelled());
        let cancelled = timeout(Duration::from_secs(1), &mut alive_rx)
            .await
            .expect("the stuck forward is dropped promptly");
        assert!(cancelled.is_err(), "it was cancelled, it did not finish");
        drop(client);
    }

    /// Aborting the listener must also stop accepted connections. The client and both
    /// in-memory stacks stay alive so an unrelated socket close cannot pass this test.
    #[tokio::test(start_paused = true)]
    async fn stopping_the_listener_cancels_live_connections() {
        use netstack::{CreateSocket, netcore::NetstackControl};

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut stacks = JoinSet::new();
        stacks.spawn(async move { server.run_tokio().await });
        stacks.spawn(async move { client.run_tokio().await });
        let local = "192.0.2.1:53".parse::<std::net::SocketAddr>().unwrap();
        let remote = "192.0.2.2:12345".parse::<std::net::SocketAddr>().unwrap();
        srv.set_ips([local.ip()]).await.unwrap();
        cli.set_ips([remote.ip()]).await.unwrap();
        let listener = srv.tcp_listen(local).await.unwrap();
        let (view_tx, view_rx) = watch::channel(Arc::new(forwardless_view()));
        let served = tokio::spawn(serve(listener, view_rx, srv.into()));
        let mut stream = timeout(Duration::from_secs(5), cli.tcp_connect(remote, local))
            .await
            .expect("in-memory handshake")
            .unwrap();
        stream
            .write_all(&framed(&a_query(1, "host.user.ts.net")))
            .await
            .unwrap();
        assert_eq!(txid(&read_frame(&mut stream).await.unwrap()), 1);
        assert_eq!(view_tx.receiver_count(), 2);

        served.abort();
        assert!(served.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(1), view_tx.closed())
            .await
            .expect("the accepted connection dropped its DNS view on shutdown");
    }

    /// A stalled response cannot suspend the five-second deadline on the next query.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_write_does_not_extend_a_partial_body_deadline() {
        let (release, wait) = oneshot::channel::<()>();
        let mut wait = Some(wait);
        let resolve = move |_: Vec<u8>| {
            let wait = wait.take().unwrap();
            Some(Answer::Pending(Box::pin(async move {
                wait.await.unwrap();
                vec![0; 256]
            })))
        };
        let (mut client, server) = tokio::io::duplex(64);
        client
            .write_all(&framed(&a_query(1, "slow.example")))
            .await
            .unwrap();
        client.write_all(&[0, 10, 1]).await.unwrap();
        let served = serve_conn_with(server, resolve);
        tokio::pin!(served);
        assert!(futures::poll!(&mut served).is_pending());
        release.send(()).unwrap();
        let started = Instant::now();
        timeout(Duration::from_secs(6), &mut served)
            .await
            .expect("a partial body times out even with a blocked writer");
        assert!(started.elapsed() >= Duration::from_secs(5));
        let mut prefix = [0; 2];
        client.read_exact(&mut prefix).await.unwrap();
        assert_eq!(u16::from_be_bytes(prefix), 256);
    }

    /// The second body arrives on time, but the client takes longer than MESSAGE_TIMEOUT
    /// to read the first answer. The writer still has its own 45-second deadline.
    #[tokio::test(start_paused = true)]
    async fn a_complete_body_survives_a_stalled_write() {
        let (release, resolve) = gate_first();
        let first = with_edns_padding(&a_query(1, "slow.example"), 128);
        let second = a_query(2, "host.user.ts.net");
        let frame = framed(&second);
        let (mut client, server) = tokio::io::duplex(64);
        let mut served = Box::pin(serve_conn_with(server, resolve));
        for chunk in framed(&first).chunks(64) {
            client.write_all(chunk).await.unwrap();
            assert!(futures::poll!(&mut served).is_pending());
        }
        client.write_all(&frame[..3]).await.unwrap();
        assert!(futures::poll!(&mut served).is_pending());
        release.send(()).unwrap();
        let mut served = tokio::spawn(served);
        let mut prefix = [0; 2];
        timeout(Duration::from_secs(1), client.read_exact(&mut prefix))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(usize::from(u16::from_be_bytes(prefix)), first.len());
        client.write_all(&frame[3..]).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(timeout(Duration::from_secs(6), &mut served).await.is_err());
        let mut body = vec![0; first.len()];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(body, fake_answer(&first));
        assert_eq!(read_frame(&mut client).await, Some(fake_answer(&second)));
        assert!(read_frame(&mut client).await.is_none());
        served.await.unwrap();
    }

    /// Interrupt a read after just one length byte and again inside the body. The
    /// completed forward must not consume or duplicate any part of the next message.
    #[tokio::test(start_paused = true)]
    async fn a_forward_can_finish_mid_prefix_or_mid_body() {
        for split in [1, 7] {
            let (release, resolve) = gate_first();
            let (mut client, server) = tokio::io::duplex(256);
            let first = a_query(1, "slow.example");
            let second = a_query(2, "host.user.ts.net");
            let frame = framed(&second);
            client.write_all(&framed(&first)).await.unwrap();
            client.write_all(&frame[..split]).await.unwrap();
            let mut served = Box::pin(serve_conn_with(server, resolve));
            assert!(futures::poll!(&mut served).is_pending());
            release.send(()).unwrap();
            let served = tokio::spawn(served);
            assert_eq!(read_frame(&mut client).await, Some(fake_answer(&first)));
            client.write_all(&frame[split..]).await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(read_frame(&mut client).await, Some(fake_answer(&second)));
            assert!(read_frame(&mut client).await.is_none());
            served.await.unwrap();
        }
    }

    /// EOF inside a prefix or body is a framing error, not a clean half-close.
    #[tokio::test(start_paused = true)]
    async fn truncated_frames_cancel_pending_forwards() {
        for partial in [&[0][..], &[0, 10, 1]] {
            let (started, running) = oneshot::channel();
            let (alive, cancelled) = oneshot::channel();
            let mut stuck = Some(stuck_forward(started, alive));
            let (mut client, server) = tokio::io::duplex(256);
            let served = tokio::spawn(serve_conn_with(server, move |_| stuck.take()));
            client
                .write_all(&framed(&a_query(1, "stuck.example")))
                .await
                .unwrap();
            timeout(Duration::from_secs(1), running)
                .await
                .unwrap()
                .unwrap();
            client.write_all(partial).await.unwrap();
            client.shutdown().await.unwrap();
            timeout(Duration::from_secs(1), served)
                .await
                .expect("truncated frame closes immediately")
                .unwrap();
            assert!(
                timeout(Duration::from_secs(1), cancelled)
                    .await
                    .expect("pending forward dropped")
                    .is_err()
            );
        }
    }

    /// Go v1.106.0 net/dns/manager.go:747-752,795-801: a query that yields no reply (e.g. a
    /// dropped/failed query) logs and returns from `handleQuery` without closing the TCP session,
    /// so later queries on the same connection are still served.
    #[tokio::test]
    async fn c22_failed_query_keeps_connection_open_for_later_queries() {
        let first = a_query(0x0011, "host.user.ts.net");
        let second = a_query(0x0012, "host.user.ts.net");
        let replies = framed_exchange(
            forwardless_view(),
            &[framed(&first), framed(&[0u8; 3]), framed(&second)],
        )
        .await;

        assert_eq!(
            replies.len(),
            2,
            "a failed/dropped query must not close the connection before later queries"
        );
        assert_eq!(u16::from_be_bytes([replies[0][0], replies[0][1]]), 0x0011);
        assert_eq!(u16::from_be_bytes([replies[1][0], replies[1][1]]), 0x0012);
    }

    /// Go v1.106.0 net/dns/manager.go:686,771 uses a 45-second idle timeout (`idleTimeoutTCP`).
    /// A connection idle for 40 seconds stays open and serves a query; after 45 seconds it closes.
    #[tokio::test(start_paused = true)]
    async fn c22_idle_timeout_matches_go_45_seconds() {
        let (mut client, server) = tokio::io::duplex(256);
        let served = tokio::spawn(serve_conn_with(server, |q| {
            Some(Answer::Ready(fake_answer(&q)))
        }));
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(40)).await;
        tokio::task::yield_now().await;
        let query = a_query(0x0021, "host.user.ts.net");
        client.write_all(&framed(&query)).await.unwrap();
        assert_eq!(
            read_frame(&mut client).await,
            Some(fake_answer(&query)),
            "connection must still be open after 40s idle (Go idleTimeoutTCP = 45s)"
        );

        tokio::time::advance(Duration::from_secs(46)).await;
        assert!(
            read_frame(&mut client).await.is_none(),
            "connection must close after 45s idle"
        );
        served.await.unwrap();
    }
}

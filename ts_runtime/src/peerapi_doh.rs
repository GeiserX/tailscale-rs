//! peerAPI DoH server (`/dns-query`) — the exit-node DNS-proxy half of Go tsnet's peerAPI.
//!
//! When this node is selected as another peer's exit node, that peer routes its non-MagicDNS
//! lookups to us over the overlay as RFC 8484 DNS-over-HTTPS (here plain HTTP/1.1 over the
//! encrypted WireGuard overlay — exactly what Go does: `http://<peer-ip>:<peerapi>/dns-query`). We
//! bind a TCP listener on this node's overlay IPv4 at [`Config::peerapi_port`][ts_control::Config::peerapi_port]
//! and answer those queries.
//!
//! ## What we answer
//!
//! The request DNS bytes are fed through the **same** rules ([`decide_for_peer`]) as used by the local MagicDNS
//! responder, so authoritative MagicDNS records (peer names, control-pushed `ExtraRecords`, PTR)
//! are answered locally here.
//!
//! ### Deliberate divergence from Go (and why blanket forward-only would be unsafe)
//!
//! Go's exit-node DNS proxy (`HandlePeerDNSQuery` in `net/dns/resolver/tsdns.go`) is a **pure
//! recursive forwarder**: after the filtered-set check it forwards every allowed name to the OS
//! stub resolver and never answers a name authoritatively from MagicDNS. This fork instead reuses
//! the shared `decide`, so for a routed peer it *does* answer the exit node's own peer
//! names / `ExtraRecords` / PTR locally. The only observable consequence is that a routed client
//! asking this exit node's DoH for one of the **exit node's own** tailnet peer names gets a positive
//! answer where Go would forward it to upstream — a narrow MagicDNS-namespace bleed across the exit
//! boundary (no leak: the answer comes from local netmap data and never touches a host socket).
//! A peer control has marked with the `dns-subdomain-resolve` node attribute widens that same bleed
//! by the names *under* its own name and nothing else, from the same netmap data (the walk in
//! `DnsView::subdomain_host_for`).
//!
//! Matching Go by making this path blanket forward-only would be a **regression in the unsafe
//! direction**: `decide`'s authoritative replies include this fork's anti-leak guards — a PTR for a
//! tailnet IP (`100.64.0.0/10` or `fd7a:115c:a1e0::/48`) that misses the peer set is
//! answered `NXDOMAIN` precisely so a probed tailnet address is never relayed to an upstream
//! resolver. A forward-only rewrite that simply dropped the authoritative step would forward those
//! tailnet-reverse queries upstream and leak the probed IP. A faithful narrowing must therefore
//! forward only the *peer-name / ExtraRecord* authoritative cases while keeping the tailnet-reverse
//! NXDOMAIN guards — tracked as a follow-up, not the blanket change. The forward *target* does follow
//! Go: every name we forward goes to the resolver of this host ([`PeerDnsResolver`]), split-DNS names
//! included. Without one, this path forwards to the tailnet's configured resolvers over the overlay.
//!
//! ## Which peers we answer at all
//!
//! Before any of that: a node that is neither an exit node nor an App Connector refuses every peerAPI
//! DNS query with `403`. Any other node refuses one unless the querying peer would be
//! accepted by the live packet filter for TCP port 53 to an off-tailnet destination — Go's
//! `isPeerAPIDNSAllowed` (`ipn/ipnlocal/peerapi.go`), evaluated once per connection in
//! [`dns_source_allowed`]. It is a gate on *which peers*, orthogonal to the divergence above about
//! *which names*: control's ACL has to actually grant that peer internet access through this node
//! before we resolve anything for it, recursive or authoritative.
//!
//! Two more server-side rules, on the *names* rather than the peer, layer on top:
//!
//! - **Exit-node filtered set** ([`DnsConfig::exit_node_filters`]): a name in control's
//!   `ExitNodeFilteredSet` is `REFUSED` before anything else (Go `dnsConfigForNetmap`'s filter).
//! - **Recursive egress is gated** ([`Env::exit_node_offer`]): a query that `decide` would
//!   forward to a real upstream resolver only proceeds while this node offers to be an exit node and
//!   has explicitly opted into exit egress, or while it is an App Connector. Any other node has answered
//!   `403` by then — **fail-closed**. This is the
//!   same anti-leak opt-in that governs the TCP exit path: a cloud exit node (default
//!   `forward_exit_egress == false`)
//!   never resolves a peer's public name through its real host resolver, so the cloud host's real
//!   IP can't leak. A residential node that sets `forward_exit_egress = true` opts into serving
//!   recursion. That recursion goes to the exit host's own resolver over a host socket when it has one
//!   and no exit proxy is set (the same egress the node's exit traffic takes), and otherwise
//!   to the tailnet's resolvers (same as MagicDNS). With an exit proxy, those that are asked over HTTPS
//!   and have no route in the tailnet are reached through it ([`DnsView::for_peers`]).
//!
//! ## Two paths for a forwarded client's DNS (tsr-c39)
//!
//! Exit-node DNS for a routed client is **client-side** in Go, and there are exactly two paths — we
//! implement both, neither requiring exit-side DNS interception:
//! 1. **DoH delegation (this server).** A modern client redirects its catch-all resolver to this
//!    node's `/dns-query` (Go `dnsConfigForNetmap`/`exitNodeCanProxyDNS`); we answer here.
//! 2. **Raw UDP:53 forwarding.** If the client instead emits a plain DNS datagram to a public
//!    resolver, it is just part of the `0.0.0.0/0` traffic the [`crate::forwarder`] forwards — the
//!    forwarder does **not** special-case port 53, so it egresses via the same dialer (host IP, or a
//!    residential proxy) as all other forwarded traffic, fail-closed under `DirectDialer`. So a
//!    forwarded client's DNS always shares the forwarded-traffic egress; there is no separate DNS
//!    egress that could leak the origin IP (asserted by `ts_forwarder`'s antileak_runtime tests).
//!
//! ## Anti-leak / IPv6-off
//!
//! The listener binds the overlay IPv4 only. Without a host resolver, recursive forwarding reuses
//! [`forward_query`], which goes through the [`OverlayDialer`] for both of its hops — the UDP query and
//! the TCP hop raced against it. That is the overlay netstack, or in TUN mode a socket that is bound
//! to the TUN interface, and never another way out of the host. With a host resolver, the only host socket this
//! path opens is to that resolver. A saturated server drops the flow (fail-closed).
//! Requests are size-capped; one request is answered per connection then it is closed.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use base64::Engine;
use netstack::netsock::TcpStream;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::timeout,
};
use ts_dns_wire::{Rcode, decode_query, encode_response_with_query_flags};
use ts_packetfilter::FilterExt;

use crate::{
    dns_forward_encrypted::{
        Attempt, DialTarget, DialTransport, LivePlan, QuestionPlan, ScheduledUpstream, Server,
        UpstreamTarget, plan_scheduled_upstreams,
    },
    magic_dns::{
        ClientTransport, Decision, DnsView, RecursivePlan, cap_doh_response, decide_for_peer,
        default_resolvers, encode_formerr_header,
    },
    overlay_dialer::OverlayDialer,
    packetfilter::LiveFilterRx,
};

/// Largest HTTP request (headers + body) we will read for one DoH query. A DNS message is at most
/// 65,535 bytes, but a peerAPI DoH query is a single small question; cap well below that to bound
/// memory and reject abuse. Anything larger is answered `413` and the connection closed.
const MAX_REQUEST: usize = 8 * 1024;

/// How long the DoH *client* waits for the exit node to answer a delegated query before giving up
/// and returning the fallback NXDOMAIN. Matches the local UDP upstream timeout.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The transport family this node answers a peer's DoH query as — Go's `family` argument, threaded
/// into `checkResponseSizeAndSetTC`. `Resolver.HandlePeerDNSQuery` forwards a peer's query with
/// `packet{q, "tcp", from}`, so the size check is a no-op for everything the DoH *server* returns.
///
/// It is not a claim that HTTP is TCP. It is a claim about *whose* datagram budget is at stake: the
/// peer that POSTed the query holds it, and runs its own `checkResponseSizeAndSetTC` over our answer
/// against its own client's family before relaying it onward. Marking the answer here as well would
/// set `TC` on a reply the peer's client can receive perfectly well, sending it off to a TCP retry
/// it has no reason to make.
const PEER_CLIENT_TRANSPORT: ClientTransport = ClientTransport::Tcp;

/// Cap on a DoH response body we read into memory from the exit node. A delegated answer is one DNS
/// message, and a DNS message is at most 65,535 bytes — that is all a DNS-over-TCP two-byte length
/// prefix (RFC 1035 §4.2.2) can frame. Capping here bounds the allocation a misbehaving/hostile exit
/// node can force *and* keeps every delegated answer relayable: a 65,536-byte body is not a DNS
/// message we could ever put back on the wire to a TCP stub resolver, so it is rejected at the read
/// rather than carried to [`crate::dns_over_tcp`] where the framing would fail and take the client's
/// connection down with it. Anything past this is treated as a failure (the caller's `fallback`).
const MAX_CLIENT_RESPONSE: usize = u16::MAX as usize;

/// Delegate a recursive DNS `query` to an exit node's peerAPI DoH endpoint at `doh_addr`, over the
/// overlay netstack `channel`. Returns the exit node's DNS answer bytes, or the caller-supplied
/// `fallback` buffer on any failure (connect, write, malformed HTTP, timeout) — **fail-closed,
/// never a fallback to a local resolver**: when an exit node is selected, recursive DNS must egress
/// from the exit node, so a failure here resolves to the `fallback` rather than silently leaking the
/// query (and this host's real IP) to a local upstream. The caller supplies the rcode: the client
/// recursive path passes a SERVFAIL (a forward failure is soft, not a cacheable non-existence).
///
/// Anti-leak: the connection is made over the overlay (`channel.tcp_connect(doh_addr)`), so it rides
/// the encrypted WireGuard tunnel to the peer ([`OverlayDialer`]), and only while `plan` still names
/// this exit node.
///
/// When the delegated answer is relayed back to a **UDP** stub resolver it is truncated if it
/// exceeds the buffer size `query` advertised (see [`check_response_size_and_set_tc`]), exactly
/// as on the plain UDP forward. The DoH transport itself has no such limit; the limit belongs to the
/// client we answer, not to the hop we fetched over — which is why `client` selects it, and why a
/// [`ClientTransport::Tcp`] client (RFC 7766 §8: no message-size bound) is never marked. Upstream
/// does the same: Go's `forwarder.send` calls `checkResponseSizeAndSetTC(res, fq.packet, fq.family)`
/// on the `http://` (peerAPI DoH) branch, and `fq.family` is the *requesting client's* transport,
/// not HTTP.
pub(crate) async fn forward_doh(
    channel: &OverlayDialer,
    doh_addr: SocketAddr,
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
    plan: &LivePlan,
) -> Vec<u8> {
    let attempt = Attempt {
        server: Server::Proxy,
        to: DialTarget {
            addr: doh_addr,
            transport: DialTransport::Overlay,
        },
    };
    let ask = timeout(CLIENT_TIMEOUT, doh_round_trip(channel, doh_addr, query));
    let Some(asked) = plan.run(attempt, ask).await else {
        return fallback;
    };
    match asked {
        Ok(Ok(resp)) if !resp.is_empty() => cap_doh_response(query, resp, client),
        Ok(Ok(_)) => {
            // A broken exit-node recursive resolver silently fails every delegated query, so
            // surface delegation failures at warn (default level) — the operator needs the signal.
            tracing::warn!(%doh_addr, "peerapi doh client: empty response from exit node");
            fallback
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, %doh_addr, "peerapi doh client: delegation failed");
            fallback
        }
        Err(_) => {
            tracing::warn!(%doh_addr, "peerapi doh client: delegation timed out");
            fallback
        }
    }
}

/// Perform one DoH `POST /dns-query` round trip to `doh_addr` over the overlay and return the
/// response body (the DNS answer). Errors on connect/write/read failure or a malformed HTTP reply.
async fn doh_round_trip(
    channel: &OverlayDialer,
    doh_addr: SocketAddr,
    query: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut stream = channel.tcp_connect(doh_addr).await?;

    let request = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {doh_addr}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    read_doh_response(&mut stream).await
}

/// Read an HTTP/1.1 DoH response from `stream` and return its body (the DNS answer). Requires a
/// `200` status; any other status, a missing/oversized body, or a malformed response is an error
/// (the caller maps that to NXDOMAIN — fail-closed). Reads the body by `Content-Length`.
async fn read_doh_response(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_CLIENT_RESPONSE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "doh response headers too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before doh response headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let content_length = parse_response_head(&buf)?;

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before doh response body complete",
            ));
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_CLIENT_RESPONSE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "doh response body too large",
            ));
        }
    }
    body.truncate(content_length);
    Ok(body)
}

/// Parse an HTTP/1.1 DoH response head from `buf` (which must contain the full headers) and return
/// its declared `Content-Length`. Requires a `200` status and a parseable `Content-Length` within
/// [`MAX_CLIENT_RESPONSE`]; any other status, a missing/unparseable length, or an oversized body is
/// an error (the caller maps that to NXDOMAIN — fail-closed). Pure so it is unit-testable without a
/// live `TcpStream`.
fn parse_response_head(buf: &[u8]) -> std::io::Result<usize> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(buf) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) | Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed doh response headers",
            ));
        }
    }

    if resp.code != Some(200) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("doh response status {:?}", resp.code),
        ));
    }

    let content_length = resp
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-length"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .and_then(|v| v.trim().parse::<usize>().ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "doh response missing length",
            )
        })?;

    if content_length > MAX_CLIENT_RESPONSE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "doh response body too large",
        ));
    }

    Ok(content_length)
}

/// Service one DoH connection: read the HTTP request, resolve the DNS query, write the response.
/// Closes the connection afterward (one request per connection).
///
/// `seed` carries the header bytes the shared peerAPI router ([`crate::peerapi`]) already read off
/// the stream while it determined the route, and `header_end` is the offset just past the
/// `\r\n\r\n` header terminator within `seed`. The DoH parser resumes from there, so no bytes are
/// lost when the router hands the connection over.
///
/// The querying peer is gated once, here, before any resolution: see [`dns_source_allowed`], which
/// answers `403` for a peer control's ACL does not grant internet access through this node. That goes by
/// the view that `judged` gives when the whole request is here. In it, the address belongs to the peer
/// that sent the request. It is `None` if the address went to another node.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_conn(
    mut stream: crate::peerapi::InsideLock<'_, TcpStream>,
    seed: Vec<u8>,
    header_end: usize,
    extra_headers: &str,
    dialer: &OverlayDialer,
    judged: impl Fn() -> Option<Arc<DnsView>>,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    exit_node_offer: impl Fn() -> bool,
    host_resolver: &PeerDnsResolver,
    app_connector: Option<&crate::app_connector::AppConnector>,
) -> std::io::Result<()> {
    let request = match read_request(&mut stream, seed, header_end).await? {
        Some(r) => r,
        None => return Ok(()),
    };

    let query = match request {
        DohRequest::TooLarge => {
            return write_status_with_headers(&mut stream, "413 Payload Too Large", extra_headers)
                .await;
        }
        DohRequest::BadRequest => {
            return write_status_with_headers(&mut stream, "400 Bad Request", extra_headers).await;
        }
        DohRequest::NotFound => {
            return write_status_with_headers(&mut stream, "404 Not Found", extra_headers).await;
        }
        DohRequest::Query(bytes) => bytes,
    };

    let learns = app_connector.map(|connector| (connector, connector.generation()));
    let view = view_rx.borrow().clone();
    // Both `borrow()` guards are dropped at the end of their own `let` — a `watch::Ref` is not
    // `Send`, and this task is spawned.
    let filter = filter_rx.borrow().clone();

    // Go `ipn/ipnlocal/peerapi.go:826-832`: only an exit node and an App Connector answer peers. Any
    // other node refuses the question, also one for a name of the tailnet.
    let allow_recursive = app_connector.is_some() || exit_node_offer();
    if !allow_recursive {
        tracing::debug!(src = %stream.peer, "peerapi doh: 403, neither an exit node nor an App Connector");
        return write_status_with_headers(&mut stream, "403 Forbidden", extra_headers).await;
    }

    // The source gate, run once for this connection *before* anything is resolved — Go's
    // `handleDNSQuery` answering `403` when `isPeerAPIDNSAllowed` says no.
    let src = stream.peer;
    let filter = filter.as_ref().map(|f| &*f.0);
    if !judged().is_some_and(|judged| dns_source_allowed(&judged, filter, src)) {
        tracing::debug!(
            %src,
            "peerapi doh: 403, the ACL does not grant this peer internet access through us"
        );
        return write_status_with_headers(&mut stream, "403 Forbidden", extra_headers).await;
    }

    // Sample the host resolver per request (after headers/body arrive and right before resolving),
    // so that a change takes effect for requests sent on already-accepted connections.
    let exit_proxy = host_resolver.exit_proxy.as_ref();
    let host_resolver = host_resolver.current(view.hidden_host_resolver);
    let asked = query.clone();
    let view = view.for_peers(exit_proxy);
    let plan = LivePlan::replanned_by(view, view_rx.clone(), move |now| {
        server_plan(now, &asked, allow_recursive, host_resolver)
    });
    let response = resolve(&plan, &query, dialer, allow_recursive, host_resolver).await;
    // Go `ipn/ipnlocal/peerapi.go:914-920`: the peer gets the answer also when we cannot read it.
    if let Some((connector, asked)) = learns
        && let Err(e) = connector.observe_dns_response(asked, &response)
    {
        tracing::debug!(error = %e, "app connector could not read a DNS answer");
    }
    write_dns_response(&mut stream, &response, extra_headers).await
}

/// Where Go's `stubResolverForOS` reads the resolver of the host. No unit test asks the one of the
/// machine it runs on.
pub(crate) const RESOLV_CONF: &str = if cfg!(test) {
    "/nonexistent/resolv.conf"
} else {
    "/etc/resolv.conf"
};

/// The `resolv.conf` of the host. It is read again only when its time or its size changed, as in Go
/// (v1.106.8 `net/dns/resolver/tsdns.go:722-754`, `stubResolverForOS`).
struct SystemFile {
    path: std::path::PathBuf,
    /// Only a server is kept: a file that names none can be one that is being written just now.
    last: std::sync::Mutex<Option<(std::time::SystemTime, u64, SocketAddr)>>,
}

impl SystemFile {
    /// No such file needs more. The rest of a longer one does not count.
    const MAX_LEN: u64 = 64 * 1024;

    /// The first server that it names.
    fn nameserver(&self) -> Option<SocketAddr> {
        use std::io::Read;
        let version = |m: std::fs::Metadata| Some((m.modified().ok()?, m.len()));
        let meta = std::fs::metadata(&self.path).ok().filter(|m| m.is_file())?;
        let now = version(meta)?;
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, size, server)) = *last
            && (at, size) == now
        {
            return Some(server);
        }
        let mut contents = Vec::new();
        let file = std::fs::File::open(&self.path).ok()?;
        // Another file can have taken its place since.
        let (time, len) = version(file.metadata().ok()?)?;
        file.take(Self::MAX_LEN).read_to_end(&mut contents).ok()?;
        let server = parse_resolv_conf_nameserver(&String::from_utf8_lossy(&contents));
        *last = server.map(|server| (time, len, server));
        server
    }
}

/// The host resolver for peerAPI DoH, looked up for each query.
#[derive(Clone)]
pub(crate) struct PeerDnsResolver {
    /// The live [`Config::exit_node_dns`](ts_control::Config::exit_node_dns).
    explicit: watch::Receiver<Option<SocketAddr>>,
    /// The `resolv.conf` to use while `explicit` is unset.
    system: Option<Arc<SystemFile>>,
    /// The way out for the questions of peers, in place of the sockets of the host.
    exit_proxy: Option<Arc<ts_forwarder::ProxyExitDialer>>,
}

impl From<watch::Receiver<Option<SocketAddr>>> for PeerDnsResolver {
    fn from(explicit: watch::Receiver<Option<SocketAddr>>) -> Self {
        Self {
            explicit,
            system: None,
            exit_proxy: None,
        }
    }
}

impl PeerDnsResolver {
    pub(crate) fn with_system(
        explicit: watch::Receiver<Option<SocketAddr>>,
        resolv_conf: std::path::PathBuf,
    ) -> Self {
        Self {
            explicit,
            system: Some(Arc::new(SystemFile {
                path: resolv_conf,
                last: Default::default(),
            })),
            exit_proxy: None,
        }
    }

    /// Send the questions of peers through `proxy`, and none to a resolver of the host.
    pub(crate) fn behind(self, proxy: Option<ts_forwarder::ProxyConfig>) -> Self {
        let exit_proxy = proxy.map(ts_forwarder::ProxyExitDialer::new).map(Arc::new);
        Self { exit_proxy, ..self }
    }

    #[cfg(test)]
    pub(crate) fn system_file(&self) -> Option<&std::path::Path> {
        self.system.as_deref().map(|file| file.path.as_path())
    }

    /// The resolver to use now. `None` leaves the query to the tailnet's resolvers. `hidden` is the
    /// resolver that the file of the host named before this node changed it. It counts only while the file
    /// names this node: the question would come back.
    pub(crate) fn current(&self, hidden: Option<SocketAddr>) -> Option<SocketAddr> {
        if self.exit_proxy.is_some() {
            return None;
        }
        let explicit = *self.explicit.borrow();
        explicit.or_else(|| {
            let server = self.system.as_deref()?.nameserver()?;
            if is_this_node(server.ip()) {
                hidden
            } else {
                Some(server)
            }
        })
    }
}

/// The first nameserver in the contents of a `resolv.conf`, as Go picks it (v1.106.0
/// `net/dns/resolver/tsdns.go:533-553`, `723-755`).
fn parse_resolv_conf_nameserver(contents: &str) -> Option<SocketAddr> {
    contents.lines().find_map(|line| {
        let line = line.split(['#', ';']).next()?;
        let mut words = line.split_whitespace();
        (words.next() == Some("nameserver")).then_some(())?;
        let ip = words.next()?.parse().ok()?;
        Some(SocketAddr::new(ip, 53))
    })
}

/// Whether `ip` is the address of MagicDNS, where this node itself answers.
fn is_this_node(ip: std::net::IpAddr) -> bool {
    let magic_dns = ["100.100.100.100", "fd7a:115c:a1e0::53"];
    magic_dns.iter().any(|m| m.parse() == Ok(ip))
}

/// Go `packet.TCPSyn`: the SYN bit of a TCP flags byte. `CheckTCP` builds its probe packet with
/// exactly this flag set, so the probe is a connection *opening* — the one segment an inbound ACL
/// has any say over.
const TCP_SYN_FLAG: u8 = 0x02;

/// The destination a `CheckTCP` probe for a `src` of this family names — Go's
/// `isPeerAPIDNSAllowed`: `0.0.0.0` for an IPv4 peer, `2000::` for an IPv6 one. Both are
/// off-tailnet (outside `100.64.0.0/10` / `fd7a:115c:a1e0::/48`) and outside any private range, so
/// a rule matches them only if it grants this peer the *internet* through us — which is exactly the
/// question being asked. `2000::` is the base of the IANA global-unicast block, chosen upstream for
/// that reason.
fn internet_probe_dst(src: std::net::IpAddr) -> std::net::IpAddr {
    match src {
        std::net::IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        std::net::IpAddr::V6(_) => std::net::Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0).into(),
    }
}

/// Whether the peer at `src` may have its DNS queries answered by this node's peerAPI DoH server at
/// all — the port of Go's `isPeerAPIDNSAllowed` (`ipn/ipnlocal/peerapi.go`), which `handleDNSQuery`
/// runs ahead of any resolution and answers `403 DNS access denied` when it refuses.
///
/// Upstream needs this check *inside* the handler because peerAPI deliberately bypasses the packet
/// filter: `net/tstun/wrap.go` flips an ACL-refused inbound SYN back to `Accept` when its
/// destination is the peerAPI port ("Let peerapi through the filter; its ACLs are handled at L7, not
/// at the packet level"). This fork has that packet-level carve-out only for a peer outside tailnet
/// lock, which is refused before this check — any other peer only reaches this port if the ACL
/// already admits it there — but the common tailnet policy is permissive about
/// *ports* and specific about *internet access*, and it is internet access that a DNS proxy hands
/// out. So the L7 check is still the only thing that asks the right question, and without it any
/// peer that can open a TCP connection to the peerAPI port gets recursive resolution through this
/// node's resolvers (on an exit-egress node) and authoritative MagicDNS answers for this node's
/// tailnet names (on any node).
///
/// Two conditions, both fail-closed, for a peer that is not `UnsignedPeerAPIOnly`:
///
/// 1. `src` must resolve to a node in the current netmap — Go's peerAPI listener resolves the
///    connection's source to a peer (`WhoIs`) before a handler ever runs and drops the connection
///    when it cannot. Same lookup the Taildrop and ingress gates use
///    ([`PeerDb::get`][crate::peer_tracker::PeerDb::get] by tailnet IP, i.e.
///    `PeerTracker::peer_by_tailnet_ip`), so an unknown source is refused before the ACL is asked.
///    This node's *own* address is not special-cased the way the Taildrop and ingress gates do it:
///    nothing dials our own peerAPI DoH (the MagicDNS client delegates to the active exit node,
///    which is a peer), so admitting it would only widen the surface.
/// 2. The live packet filter must accept a TCP SYN from `src` to
///    [`internet_probe_dst`]`:53` — Go's `filter.CheckTCP(remoteIP, 0.0.0.0-or-2000::, 53) ==
///    Accept`. No filter yet (no netmap since start) is a refusal, as it is upstream (`f == nil`).
///
/// **Go's self arm is deliberately not ported.** Upstream short-circuits to allow when the peer is
/// untagged and owned by the same user as this node (`IsSelfUntagged`, tightened from a plain
/// `isSelf` by commit `a4c790224` so a *tagged* node no longer gets the shortcut). This fork carries
/// no self/owner notion on the peerAPI path — `Node::user_id` is present but nothing here
/// establishes "the same user" the way Go's profile state does — so a same-user peer is admitted by
/// the ACL like any other. That is the strictly safer reading of the two: the arm we skip only ever
/// *widens* upstream's answer.
///
/// Pure (no I/O) so both directions are unit-testable.
pub(crate) fn dns_source_allowed(
    view: &DnsView,
    filter: Option<&(dyn ts_packetfilter::Filter + Send + Sync)>,
    src: std::net::IpAddr,
) -> bool {
    let src = src.to_canonical();
    let Some(peer) = crate::peerapi::resolve_source_peer(view, src) else {
        tracing::debug!(%src, "peerapi doh: source is not a known tailnet peer");
        return false;
    };
    // The rules of a right filter do not name such a peer. The filter here can be older than it.
    if peer.unsigned_peer_api_only {
        return false;
    }

    // Go: `f := b.filterAtomic.Load(); if f == nil { return false }`.
    let Some(filter) = filter else {
        tracing::debug!(%src, "peerapi doh: no packet filter compiled yet; refusing");
        return false;
    };

    let info = ts_packetfilter::PacketInfo {
        src,
        dst: internet_probe_dst(src),
        ip_proto: ts_packetfilter::IpProto::TCP,
        port: 53,
        l4: ts_packetfilter::L4Header::Tcp {
            flags: TCP_SYN_FLAG,
        },
    };

    // No capabilities from here: the published filter resolves the source's node capabilities
    // itself (`ts_packetfilter::NodeCapsFilter`, Go `LocalBackend.srcIPHasCapForFilter`), so a
    // policy that grants internet access by capability is honoured exactly as in the dataplane.
    let caps = [];
    filter.can_access(&info, caps)
}

/// Resolve a DoH DNS query against `view`, applying the exit-node filtered set and the recursive
/// egress gate. Returns the DNS wire response bytes.
///
/// - Malformed query => `FORMERR` (we still answer something parseable to the peer, never hang).
/// - Filtered name => `REFUSED` (Go `ExitNodeFilteredSet`).
/// - Authoritative answer => returned as-is from [`decide_for_peer`].
/// - Any query to a node that is neither an exit node nor an App Connector => `403`, before all of these
///   (fail-closed, no leak).
/// - Recursive forward => asked at the `host_resolver` over a socket of the host, if there is one.
///   Otherwise forwarded over the overlay via [`forward_query`].
///
/// A forwarded answer is **never** marked `TC` for size on this path. We are the DoH *server*, and
/// the peer that POSTed the query is the one holding the datagram budget: it runs its own
/// `checkResponseSizeAndSetTC` over our answer, against its own client's family, before relaying it
/// onward. Upstream draws the line the same way — `Resolver.HandlePeerDNSQuery` forwards with
/// `packet{q, "tcp", from}`, and the family guard at the top of `checkResponseSizeAndSetTC` makes
/// the check a no-op for it. Marking it here would set `TC` on an answer the peer's own client can
/// receive, telling it to retry over a transport it has no reason to reach for.
async fn resolve(
    plan: &LivePlan,
    query: &[u8],
    dialer: &OverlayDialer,
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
) -> Vec<u8> {
    match server_decide(plan.view(), query, forward_exit_egress, host_resolver) {
        ServerDecision::Reply(resp) => resp,
        // Go's exit-node DNS forwards to the exit host's own (OS) resolver; when there is one,
        // `server_decide` made it the only upstream, and we ask it over an ordinary host socket. The
        // egress gate there already applied.
        ServerDecision::Forward {
            upstreams,
            scheduled: _,
            query,
            servfail,
        } if host_resolver.is_some() => {
            for upstream in upstreams {
                let attempt = Attempt {
                    server: Server::HostResolver,
                    to: DialTarget {
                        addr: upstream,
                        // Also with an exit node: the host reaches its own resolver by its own routes.
                        transport: DialTransport::Host,
                    },
                };
                let ask = host_forward(upstream, &query);
                if let Some(resp) = plan.run(attempt, ask).await.flatten() {
                    return resp;
                }
            }
            servfail
        }
        ServerDecision::Forward {
            upstreams,
            scheduled,
            query,
            servfail,
        } => {
            let (resp, _) = crate::dns_forward_encrypted::forward_scheduled(
                dialer,
                &scheduled,
                &upstreams,
                &query,
                servfail,
                PEER_CLIENT_TRANSPORT,
                plan,
            )
            .await;
            resp
        }
    }
}

/// Ask `resolver` (this host's resolver) for `query` over UDP, retrying over TCP if the answer is
/// truncated. `None` on timeout or error (the caller answers SERVFAIL).
async fn host_forward(resolver: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // One budget for the UDP ask and its TCP retry together: Go's peerAPI DNS handler gives the
    // whole query 5 s (`arbitraryTimeout`, ipn/ipnlocal/peerapi.go), which is also how long the
    // asking peer waits for us ([`CLIENT_TIMEOUT`]).
    const HOST_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(5);
    let deadline = tokio::time::Instant::now() + HOST_TIMEOUT;
    let udp = async {
        let bind: SocketAddr = if resolver.is_ipv4() {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let sock = tokio::net::UdpSocket::bind(bind).await.ok()?;
        sock.connect(resolver).await.ok()?;
        sock.send(query).await.ok()?;
        let mut buf = vec![0u8; 65_535];
        loop {
            let n = sock.recv(&mut buf).await.ok()?;
            // Only an answer to this query (same id).
            if n >= 12 && buf[..2] == query[..2] {
                return Some(buf[..n].to_vec());
            }
        }
    };
    let resp = tokio::time::timeout_at(deadline, udp).await.ok()??;
    let truncated = resp.get(2).is_some_and(|flags| flags & 0x02 != 0);
    if !truncated {
        return Some(resp);
    }
    let tcp = async {
        let mut s = tokio::net::TcpStream::connect(resolver).await.ok()?;
        let len = u16::try_from(query.len()).ok()?;
        s.write_all(&len.to_be_bytes()).await.ok()?;
        s.write_all(query).await.ok()?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.ok()?;
        let mut out = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut out).await.ok()?;
        Some(out)
    };
    // A truncated UDP answer is still a valid answer if TCP fails.
    Some(
        tokio::time::timeout_at(deadline, tcp)
            .await
            .ok()
            .flatten()
            .unwrap_or(resp),
    )
}

/// The server-side decision for a DoH query: either a complete response (authoritative answer,
/// `REFUSED`, or `FORMERR`) or a request to forward over the overlay.
///
/// Unlike [`decide_for_peer`], this also applies the two exit-node-server rules: the
/// [`ExitNodeFilteredSet`][DnsConfig::exit_node_filters] (`REFUSED`) and the recursive-egress gate
/// (`REFUSED` unless `forward_exit_egress`; the handler has answered `403` before). With a
/// `host_resolver`, it is the one upstream for every name forwarded (Go's resolver order). Pure (no
/// I/O) so all three are unit-testable.
enum ServerDecision {
    Reply(Vec<u8>),
    Forward {
        upstreams: Vec<SocketAddr>,
        scheduled: Vec<ScheduledUpstream>,
        query: Vec<u8>,
        /// Fallback response if every upstream fails — a SERVFAIL, carried over from the shared
        /// [`Decision::Forward`]: an off-tailnet name the exit-node DoH server couldn't forward is a
        /// soft failure, not a cacheable non-existence.
        servfail: Vec<u8>,
    },
}

/// What this node does now with a peer's question: the resolvers it asks. A withdrawn tunnel has
/// none. The exit node that this node uses itself does not count for its host's resolver.
fn server_plan(
    view: &DnsView,
    query: &[u8],
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
) -> QuestionPlan {
    let scheduled = match server_decide(view, query, forward_exit_egress, host_resolver) {
        ServerDecision::Forward { scheduled, .. }
            if !view.withdrawn && (host_resolver.is_some() || view.exit_node_is_current()) =>
        {
            scheduled
        }
        _ => Vec::new(),
    };
    (RecursivePlan::Udp(Vec::new()), scheduled)
}

/// `resolver` of this host, as the plan of a question names it.
fn on_host(resolver: SocketAddr) -> ScheduledUpstream {
    ScheduledUpstream {
        target: UpstreamTarget::Udp(resolver),
        start_delay: Duration::ZERO,
    }
}

/// RCODE 2. [`decide_for_peer`] answers it only for an off-tailnet name it has no upstream for.
const RCODE_SERVFAIL: u8 = 2;

fn server_decide(
    view: &DnsView,
    query: &[u8],
    forward_exit_egress: bool,
    host_resolver: Option<SocketAddr>,
) -> ServerDecision {
    let Ok(decoded) = decode_query(query) else {
        // We can't parse it. Go's `HandlePeerDNSQuery` returns an error here and peerAPI answers
        // HTTP 500 (ipn/ipnlocal/peerapi.go:901-908, net/dns/resolver/tsdns.go:511-514); we answer
        // a parseable FORMERR instead so the peer gets a definite DNS answer. With a whole header
        // it echoes the query's id and flags exactly as the MagicDNS responder does for the same
        // bytes (Go `marshalResponse`, net/dns/resolver/tsdns.go:1233-1275,1488-1510).
        return ServerDecision::Reply(match query.get(..12) {
            Some(header) => encode_formerr_header(
                u16::from_be_bytes([header[2], header[3]]),
                u16::from_be_bytes([header[0], header[1]]),
            ),
            None => encode_formerr(
                query
                    .get(..2)
                    .map_or(0, |id| u16::from_be_bytes([id[0], id[1]])),
            ),
        });
    };

    let canon = decoded.question.name.to_canon();
    // Go answers a REFUSED through `marshalResponse` over the query's parsed header
    // (net/dns/resolver/tsdns.go:516-520), so OPCODE, TC, RD, AD and CD come back as sent, with
    // QR and AA set and RA mirroring RD. `decode_query` succeeded, so the header is there.
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let refused = || {
        encode_response_with_query_flags(
            query_flags,
            decoded.id,
            &decoded.question,
            Rcode::Refused,
            &[],
            // No SOA: REFUSED asserts nothing about the name, so there is nothing to bound the
            // caching of, and we are not authoritative for a name we are declining to answer.
            None,
        )
    };

    // Server-side: a name in control's ExitNodeFilteredSet must never be answered by an exit-node
    // DNS proxy.
    if view.cfg.exit_node_filters(&canon) {
        return ServerDecision::Reply(refused());
    }

    match decide_for_peer(view, query) {
        // `decide` drops only a message shorter than a DNS header, and `decode_query` has already
        // accepted this one, so this arm is unreachable. Answer FORMERR rather than hang the peer.
        None => ServerDecision::Reply(encode_formerr_header(query_flags, decoded.id)),
        // `decide` answers SERVFAIL only for an off-tailnet name it has nowhere to forward: the
        // tailnet configures no resolver for it, or only IPv6 ones. The host resolver is somewhere,
        // so forward it there like any other off-tailnet name. Go's `HandlePeerDNSQuery` does the
        // same: the tailnet's resolvers are its fallback, not a precondition.
        Some(Decision::Reply(resp))
            if forward_exit_egress
                && host_resolver.is_some()
                && resp.get(3).is_some_and(|b| b & 0x0F == RCODE_SERVFAIL) =>
        {
            ServerDecision::Forward {
                upstreams: host_resolver.into_iter().collect(),
                scheduled: host_resolver.map(on_host).into_iter().collect(),
                query: query.to_vec(),
                servfail: resp,
            }
        }
        Some(Decision::Reply(resp)) => ServerDecision::Reply(resp),
        Some(Decision::Forward {
            upstreams,
            scheduled,
            query,
            servfail,
            recursive,
        }) => {
            // Recursive resolution to a real upstream. Gated behind the same anti-leak opt-in as
            // the TCP exit path: a node that hasn't opted into exit egress must NOT resolve a
            // peer's public name through its own resolver (would expose its real IP). Fail-closed.
            if !forward_exit_egress {
                return ServerDecision::Reply(refused());
            }
            // Go's `HandlePeerDNSQuery` sends every allowed name to the exit host's own resolver,
            // split-DNS names included, and uses the tailnet's resolvers only when the host has
            // none. A split-DNS resolver such as `10.0.0.53` is an address on the tailnet's side:
            // dialled from a host socket it would reach whatever holds `10.0.0.53` on the exit
            // host's LAN.
            let (upstreams, scheduled) = match host_resolver {
                Some(resolver) => (vec![resolver], vec![on_host(resolver)]),
                // This node's own names go to the DNS proxy of its exit node, so there is no
                // upstream. This server resolves by itself: it takes the tailnet's resolvers.
                None if recursive && scheduled.is_empty() => {
                    let resolvers = default_resolvers(
                        &view.cfg,
                        false,
                        view.exit_node_is_selected(),
                        &view.exit_node_dns_resolvers,
                    );
                    let (scheduled, upstreams) =
                        plan_scheduled_upstreams(Some(view), resolvers.unwrap_or_default());
                    (upstreams, scheduled)
                }
                None => (upstreams, scheduled),
            };
            ServerDecision::Forward {
                upstreams,
                scheduled,
                query,
                servfail,
            }
        }
    }
}

/// A `FORMERR` (format error, RCODE 1) response carrying only the transaction id. Used when the
/// request body is shorter than a DNS header, so there are no flags to echo, and the peer still
/// gets a definite (non-hanging) answer.
fn encode_formerr(id: u16) -> Vec<u8> {
    // 12-byte header: id, flags (QR=1, RCODE=1=FORMERR), zeroed counts.
    let mut msg = vec![0u8; 12];
    msg[0..2].copy_from_slice(&id.to_be_bytes());
    msg[2] = 0x80; // QR=1 (response)
    msg[3] = 0x01; // RCODE = FORMERR
    msg
}

/// The parsed outcome of reading one DoH HTTP request.
enum DohRequest {
    /// A valid DNS query body to resolve.
    Query(Vec<u8>),
    /// The request exceeded [`MAX_REQUEST`].
    TooLarge,
    /// The request was malformed, used an unsupported method, or had a bad `dns` parameter.
    BadRequest,
    /// The path was not `/dns-query`.
    NotFound,
}

/// Parse one DoH HTTP/1.1 request, given the header bytes already read by the shared peerAPI router
/// in `buf` (with `header_end` the offset just past `\r\n\r\n`). Supports `POST /dns-query` (body is
/// the raw DNS message, `Content-Type: application/dns-message`) and `GET /dns-query?dns=<base64url>`
/// (RFC 8484). Reads any remaining body bytes from `stream`. Returns `Ok(None)` if the peer closed
/// before sending a full request.
async fn read_request(
    stream: &mut (impl AsyncRead + Unpin),
    buf: Vec<u8>,
    header_end: usize,
) -> std::io::Result<Option<DohRequest>> {
    let mut tmp = [0u8; 1024];

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let parsed = match req.parse(&buf) {
        Ok(httparse::Status::Complete(n)) => n,
        // We already located \r\n\r\n, so a Partial here means malformed headers.
        Ok(httparse::Status::Partial) => return Ok(Some(DohRequest::BadRequest)),
        Err(_) => return Ok(Some(DohRequest::BadRequest)),
    };
    debug_assert_eq!(parsed, header_end);

    let method = req.method.unwrap_or("");
    let path = req.path.unwrap_or("");

    // Split path and query string.
    let (raw_path, query_str) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    if raw_path != "/dns-query" {
        return Ok(Some(DohRequest::NotFound));
    }

    match method {
        "GET" => Ok(Some(parse_get(query_str))),
        "POST" => {
            let content_length =
                header_value(&req, "content-length").and_then(|v| v.trim().parse::<usize>().ok());
            let Some(len) = content_length else {
                return Ok(Some(DohRequest::BadRequest));
            };
            if len > MAX_REQUEST {
                return Ok(Some(DohRequest::TooLarge));
            }
            // The body must be application/dns-message.
            if !header_value(&req, "content-type")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/dns-message"))
            {
                return Ok(Some(DohRequest::BadRequest));
            }

            let mut body = buf[header_end..].to_vec();
            while body.len() < len {
                if buf.len() + tmp.len() > MAX_REQUEST + 1024 {
                    return Ok(Some(DohRequest::TooLarge));
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(Some(DohRequest::BadRequest));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(len);
            Ok(Some(DohRequest::Query(body)))
        }
        _ => Ok(Some(DohRequest::BadRequest)),
    }
}

/// Parse the `dns` query parameter of a `GET /dns-query` request (RFC 8484: base64url, no padding).
fn parse_get(query_str: Option<&str>) -> DohRequest {
    let Some(qs) = query_str else {
        return DohRequest::BadRequest;
    };
    let Some(dns_param) = qs.split('&').find_map(|kv| kv.strip_prefix("dns=")) else {
        return DohRequest::BadRequest;
    };
    match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(dns_param) {
        Ok(bytes) if bytes.len() <= MAX_REQUEST => DohRequest::Query(bytes),
        Ok(_) => DohRequest::TooLarge,
        Err(_) => DohRequest::BadRequest,
    }
}

/// Look up a request header value case-insensitively.
fn header_value<'a>(req: &'a httparse::Request<'_, '_>, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
}

/// Find the byte offset just past the `\r\n\r\n` header terminator, if present. Shared with the
/// peerAPI router ([`crate::peerapi`]).
pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// Write a `200 OK` DoH response carrying `dns_msg` as `application/dns-message`.
async fn write_dns_response(
    stream: &mut (impl AsyncWrite + Unpin),
    dns_msg: &[u8],
    extra_headers: &str,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\n{extra_headers}Content-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        dns_msg.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(dns_msg).await?;
    stream.flush().await
}

/// Write a bodyless HTTP error response with the given status line and optional pre-formatted
/// response headers (each ending in `\r\n`).
pub(crate) async fn write_status_with_headers(
    stream: &mut (impl AsyncWrite + Unpin),
    status: &str,
    extra_headers: &str,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use netstack::CreateSocket as _;

    use super::*;
    use crate::peerapi::tests::reachable;

    #[test]
    fn find_header_end_locates_terminator() {
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\n\r\n"), Some(18));
        assert_eq!(
            find_header_end(b"GET / HTTP/1.1\r\nX: 1\r\n\r\nBODY"),
            Some(24)
        );
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn parse_get_decodes_base64url_dns_param() {
        // base64url of a 4-byte placeholder query.
        let raw = [0xab, 0xcd, 0x01, 0x00];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        match parse_get(Some(&format!("dns={encoded}"))) {
            DohRequest::Query(b) => assert_eq!(b, raw),
            _ => panic!("expected Query"),
        }
    }

    #[test]
    fn parse_get_rejects_missing_or_bad_param() {
        assert!(matches!(parse_get(None), DohRequest::BadRequest));
        assert!(matches!(parse_get(Some("foo=bar")), DohRequest::BadRequest));
        assert!(matches!(
            parse_get(Some("dns=!!!notbase64!!!")),
            DohRequest::BadRequest
        ));
    }

    #[test]
    fn parse_response_head_returns_content_length_on_200() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 42\r\nConnection: close\r\n\r\n";
        assert_eq!(parse_response_head(head).unwrap(), 42);
    }

    #[test]
    fn parse_response_head_rejects_non_200() {
        let head = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_response_head(head).is_err());
    }

    #[test]
    fn parse_response_head_rejects_missing_length() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n";
        assert!(parse_response_head(head).is_err());
    }

    #[test]
    fn parse_response_head_rejects_oversized_body() {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_CLIENT_RESPONSE + 1
        );
        assert!(parse_response_head(head.as_bytes()).is_err());
    }

    /// A DNS message is at most 65,535 bytes, because that is all a DNS-over-TCP length prefix can
    /// frame. A 65,536-byte delegated body is therefore not a DNS message at all: accept it and
    /// `dns_over_tcp::serve_conn` cannot put a `u16` prefix on it and drops the client's connection
    /// instead of answering. Reject it here, where the failure is a `fallback` the client still
    /// gets.
    #[test]
    fn parse_response_head_rejects_body_too_large_to_frame_over_tcp() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n";
        assert!(
            parse_response_head(head).is_err(),
            "a 65,536-byte body exceeds the DNS-over-TCP framing limit"
        );

        // ...and one byte less is the largest DNS message there is: still accepted, and it frames.
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 65535\r\n\r\n";
        let len = parse_response_head(head).expect("65,535 bytes is a legal DNS message");
        assert_eq!(len, 65_535);
        assert!(
            u16::try_from(len).is_ok(),
            "every accepted body must fit a two-byte length prefix"
        );
    }

    #[test]
    fn encode_formerr_sets_response_and_rcode() {
        let msg = encode_formerr(0x1234);
        assert_eq!(&msg[0..2], &[0x12, 0x34]);
        assert_eq!(msg[2] & 0x80, 0x80, "QR response bit set");
        assert_eq!(msg[3] & 0x0F, 0x01, "FORMERR rcode");
    }

    /// A peer [`Node`][ts_control::Node] named `<hostname>.user.ts.net` at the given tailnet
    /// prefixes, for the peer db the view resolves sources and names against.
    fn peer_node(hostname: &str, v4: &str, v6: &str) -> ts_control::Node {
        use ts_control::{Node, NodeCapMap, StableNodeId, TailnetAddress};
        Node {
            id: 1,
            stable_id: StableNodeId("n1".to_string()),
            hostname: hostname.to_string(),
            user_id: 0,
            tailnet: Some("user.ts.net".to_string()),
            tags: vec![],
            addresses: vec![v4.parse().unwrap(), v6.parse().unwrap()],
            tailnet_address: TailnetAddress {
                ipv4: v4.parse().unwrap(),
                ipv6: v6.parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: NodeCapMap::new(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            extra: Default::default(),
        }
    }

    use ts_control::DnsConfig;

    /// Build a raw DNS query buffer for `labels` (A/IN).
    fn query_for(id: u16, labels: &[&str]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes()); // flags: QR=0 (query)
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for label in labels {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0); // root
        buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        buf
    }

    fn rcode(resp: &[u8]) -> u8 {
        resp[3] & 0x0F
    }

    /// A view with MagicDNS on, one upstream resolver, and the given filtered set.
    fn view(filtered: &[&str]) -> DnsView {
        DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_string()],
                resolvers: vec![ts_control::DnsResolver {
                    transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
                    use_with_exit_node: false,
                }],
                exit_node_filtered_set: filtered.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
            self_node: Some(peer_node(
                "self-host",
                "100.64.254.254/32",
                "fd7a:115c:a1e0::fe/128",
            )),
            // The accept-dns gate defaults to `false` (Default); set it true so these DoH tests
            // exercise the serving/forwarding path, not the gated-off REFUSED path.
            accept_dns: true,
            ..Default::default()
        }
    }

    #[test]
    fn filtered_name_is_refused() {
        let v = view(&["blocked.example.com"]);
        let q = query_for(0x1, &["blocked", "example", "com"]);
        match server_decide(&v, &q, true, None) {
            ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 5, "REFUSED"),
            ServerDecision::Forward { .. } => panic!("filtered name must not forward"),
        }
    }

    /// Go builds both REFUSED replies from the query's header (net/dns/resolver/tsdns.go:516-520
    /// `marshalResponse`): OPCODE, RD, AD and CD as sent, QR and AA set, RA from RD, Z dropped.
    #[test]
    fn refused_replies_echo_the_query_header_flags() {
        let filtered = view(&["blocked.example.com"]);
        let open = view(&[]);
        for (v, labels, egress) in [
            (&filtered, &["blocked", "example", "com"][..], true),
            (&open, &["example", "com"][..], false),
        ] {
            let mut q = query_for(0x7, labels);
            q[2] = 0x11; // OPCODE=2, RD=1
            q[3] = 0x70; // Z, AD, CD
            match server_decide(v, &q, egress, None) {
                ServerDecision::Reply(resp) => {
                    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x7);
                    assert_eq!(
                        u16::from_be_bytes([resp[2], resp[3]]),
                        0x95B5,
                        "QR|OPCODE=2|AA|RD|RA|AD|CD|REFUSED for {labels:?}, Z clear"
                    );
                    assert_eq!(resp[12..], q[12..], "question echoed for {labels:?}");
                }
                ServerDecision::Forward { .. } => panic!("{labels:?} must be refused"),
            }
        }
    }

    #[test]
    fn recursive_query_refused_when_egress_disabled() {
        // A public name that would otherwise forward must be REFUSED when this node hasn't opted
        // into exit egress — fail-closed, no leak of the real host IP.
        let v = view(&[]);
        let q = query_for(0x2, &["example", "com"]);
        match server_decide(&v, &q, false, None) {
            ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 5, "REFUSED"),
            ServerDecision::Forward { .. } => panic!("must not forward when egress disabled"),
        }
    }

    #[test]
    fn recursive_query_forwards_when_egress_enabled() {
        let v = view(&[]);
        let q = query_for(0x3, &["example", "com"]);
        match server_decide(&v, &q, true, None) {
            ServerDecision::Forward { upstreams, .. } => {
                assert_eq!(upstreams, vec!["9.9.9.9:53".parse().unwrap()]);
            }
            ServerDecision::Reply(_) => panic!("expected forward when egress enabled"),
        }
    }

    #[test]
    fn authoritative_answer_is_not_gated() {
        // A tailnet name under a search domain is authoritative (NXDOMAIN here since no peer), and
        // is answered regardless of the egress gate — it never forwards.
        let v = view(&[]);
        let q = query_for(0x4, &["host", "user", "ts", "net"]);
        match server_decide(&v, &q, false, None) {
            ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 3, "NXDOMAIN, not REFUSED"),
            ServerDecision::Forward { .. } => panic!("tailnet name must not forward"),
        }
    }

    /// With a host resolver, every name the server would forward goes to it, as in Go's
    /// `HandlePeerDNSQuery`: a split-DNS name (its resolver is an address on the tailnet's side, not
    /// the exit host's LAN), a public name, and a name the tailnet has no resolver for. Tailnet names
    /// stay authoritative, and with egress off nothing is forwarded.
    #[test]
    fn a_host_resolver_takes_every_forwarded_name() {
        let host: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let mut split = view(&[]);
        split.cfg.routes.insert(
            "corp.example".to_string(),
            vec![ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Udp("10.0.0.53:53".parse().unwrap()),
                use_with_exit_node: false,
            }],
        );
        let mut bare = view(&[]);
        bare.cfg.resolvers.clear();

        for (what, v, labels) in [
            ("split-DNS name", &split, &["db", "corp", "example"][..]),
            ("public name", &split, &["example", "com"][..]),
            (
                "name with no tailnet resolver",
                &bare,
                &["example", "com"][..],
            ),
        ] {
            let q = query_for(0x7, labels);
            match server_decide(v, &q, true, Some(host)) {
                ServerDecision::Forward { upstreams, .. } => {
                    assert_eq!(upstreams, vec![host], "{what}");
                }
                ServerDecision::Reply(resp) => {
                    panic!(
                        "{what}: answered rcode {} instead of forwarded",
                        rcode(&resp)
                    )
                }
            }
            assert!(
                matches!(
                    server_decide(v, &q, false, Some(host)),
                    ServerDecision::Reply(_)
                ),
                "{what}: forwarded with exit egress off"
            );
        }

        let q = query_for(0x8, &["host", "user", "ts", "net"]);
        match server_decide(&split, &q, true, Some(host)) {
            ServerDecision::Reply(resp) => assert_eq!(rcode(&resp), 3, "tailnet name: NXDOMAIN"),
            ServerDecision::Forward { .. } => panic!("tailnet name must not forward"),
        }
    }

    /// A selected exit node that proxies DNS takes this node's own names. A peer that asks this node
    /// still gets an answer from the tailnet's resolvers.
    #[test]
    fn an_exit_node_of_this_node_leaves_a_peer_the_tailnets_resolvers() {
        let mut v = view(&[]);
        v.exit_proxies_dns = true;
        v.exit_doh = Some("100.64.0.9:8080".parse().unwrap());
        let q = query_for(0x9, &["example", "com"]);
        match server_decide(&v, &q, true, None) {
            ServerDecision::Forward {
                upstreams,
                scheduled,
                ..
            } => {
                assert_eq!(upstreams, ["9.9.9.9:53".parse().unwrap()]);
                assert!(!scheduled.is_empty());
            }
            ServerDecision::Reply(resp) => panic!("answered rcode {}", rcode(&resp)),
        }
        assert!(matches!(
            server_decide(&v, &q, false, None),
            ServerDecision::Reply(resp) if rcode(&resp) == 5
        ));
    }

    /// The host resolver's reply to `query`: the query with QR set, and TC when `truncated`.
    fn host_answer(query: &[u8], truncated: bool) -> Vec<u8> {
        let mut resp = query.to_vec();
        resp[2] |= 0x80;
        if truncated {
            resp[2] |= 0x02;
        }
        resp
    }

    /// A view whose only tailnet resolver is a loopback port nothing answers on, so a query that
    /// went there instead of to the host resolver comes back SERVFAIL rather than leaving the box.
    fn view_with_dead_tailnet_resolver() -> DnsView {
        let mut v = view(&[]);
        v.cfg.resolvers = vec![ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp("127.0.0.1:9".parse().unwrap()),
            use_with_exit_node: false,
        }];
        v
    }

    /// Run the production `resolve` with `host` as the host resolver. The netstack channel comes
    /// from a piped netstack that is never run: the host path never touches it.
    async fn resolve_on_host(query: &[u8], host: SocketAddr) -> Vec<u8> {
        use netstack::HasChannel;

        let (netstack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let view = Arc::new(view_with_dead_tailnet_resolver());
        let asked = query.to_vec();
        let plan = LivePlan::replanned_by(view.clone(), watch::channel(view).1, move |now| {
            server_plan(now, &asked, true, Some(host))
        });
        resolve(
            &plan,
            query,
            &netstack.command_channel().into(),
            true,
            Some(host),
        )
        .await
    }

    /// What this node would no longer send to a resolver for a peer, it does not.
    #[test]
    fn a_peers_question_is_planned_again_by_the_rules_of_the_server() {
        let query = query_for(0x50, &["example", "com"]);
        let host = Some("127.0.0.1:53".parse().unwrap());
        let planned =
            |view: &DnsView, egress, host| server_plan(view, &query, egress, host).1.len();
        let mut view = view_with_dead_tailnet_resolver();
        assert_eq!(planned(&view, true, None), 1);
        assert_eq!(planned(&view, true, host), 1, "the resolver of this host");
        for host in [None, host] {
            assert_eq!(planned(&view, false, host), 0, "no egress for peers");
            view.withdrawn = true;
            assert_eq!(planned(&view, true, host), 0, "withdrawn");
            view.withdrawn = false;
        }
        // The user has just selected an exit node for this node's own traffic.
        let selected = ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("x".into()));
        view.live_exit_node = Some(watch::channel(Some(selected)).1);
        assert_eq!(planned(&view, true, None), 0, "the view is not there yet");
        assert_eq!(planned(&view, true, host), 1, "the resolver of this host");
        view.live_exit_node = None;
        view.cfg.resolvers.clear();
        assert_eq!(planned(&view, true, None), 0, "no resolver");
    }

    /// The host resolver's UDP answer is what the asking peer gets.
    #[tokio::test]
    async fn a_host_resolver_answers_over_udp() {
        let resolver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host = resolver.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = resolver.recv_from(&mut buf).await.unwrap();
            let resp = host_answer(&buf[..n], false);
            resolver.send_to(&resp, from).await.unwrap();
            resp
        });

        let got = resolve_on_host(&query_for(0x51, &["example", "com"]), host).await;
        let sent = timeout(Duration::from_secs(1), served)
            .await
            .expect("the host resolver was never asked")
            .unwrap();
        assert_eq!(got, sent);
    }

    /// A truncated UDP answer from the host resolver is asked again over TCP, and the full TCP
    /// answer is what the asking peer gets.
    #[tokio::test]
    async fn a_truncated_host_answer_is_retried_over_tcp() {
        let (tcp, udp) = ts_test_util::tcp_and_udp(std::net::Ipv4Addr::LOCALHOST).await;
        let host = tcp.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&host_answer(&buf[..n], true), from)
                .await
                .unwrap();

            let (mut conn, _) = tcp.accept().await.unwrap();
            let mut len = [0u8; 2];
            conn.read_exact(&mut len).await.unwrap();
            let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
            conn.read_exact(&mut query).await.unwrap();
            let full = host_answer(&query, false);
            let len = u16::try_from(full.len()).unwrap();
            conn.write_all(&len.to_be_bytes()).await.unwrap();
            conn.write_all(&full).await.unwrap();
            full
        });

        let got = resolve_on_host(&query_for(0x52, &["example", "com"]), host).await;
        let full = timeout(Duration::from_secs(1), served)
            .await
            .expect("the host resolver was not asked over UDP then TCP")
            .unwrap();
        assert_eq!(got, full);
        assert_eq!(got[2] & 0x02, 0, "the TCP answer, not the truncated one");
    }

    #[test]
    fn a_subdomain_host_answers_here_like_any_other_peer_name() {
        // The DoH server shares `decide`, so the `dns-subdomain-resolve` walk reaches this path
        // too: a subdomain of one of *this* node's peers is answered locally, from netmap data,
        // exactly as that peer's own name already is (the documented MagicDNS-namespace bleed at
        // the top of this module — it is the same bleed, one name wider, and it still never
        // touches a host socket). It is authoritative, so the egress gate does not apply.
        use std::sync::Arc;

        use crate::peer_tracker::PeerDb;

        let mut node = peer_node("host", "100.64.0.1/32", "fd7a::1/128");
        node.cap_map
            .insert("dns-subdomain-resolve".to_string(), vec![]);

        let mut db = PeerDb::default();
        db.upsert(&reachable(node));
        let mut v = view(&[]);
        v.peers = Some(Arc::new(db));

        let q = query_for(0x9, &["my", "host", "user", "ts", "net"]);
        match server_decide(&v, &q, false, None) {
            ServerDecision::Reply(resp) => {
                assert_eq!(rcode(&resp), 0, "NoError from the subdomain host");
                assert_eq!(
                    u16::from_be_bytes([resp[6], resp[7]]),
                    1,
                    "one A record, the peer's own address"
                );
                assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
            }
            ServerDecision::Forward { .. } => {
                panic!("an authoritative subdomain answer must not forward")
            }
        }
    }

    /// The DoH *server* never marks a peer's answer truncated for size. Upstream's
    /// `HandlePeerDNSQuery` forwards with family `"tcp"` and the guard at the top of
    /// `checkResponseSizeAndSetTC` drops the check entirely; the peer that asked us runs the same
    /// check itself, against its own client's transport, before relaying our answer onward. Setting
    /// `TC` here would tell that peer's client to retry over a transport it never needed.
    #[test]
    fn a_peers_doh_answer_is_never_marked_truncated_for_size() {
        let query = query_for(0x5, &["example", "com"]);
        let mut answer = query.clone();
        answer[2] |= 0x80; // QR=1
        answer.resize(900, 0xAB); // over the 512 bytes a query with no OPT record advertises

        let out = crate::magic_dns::check_response_size_and_set_tc(
            &query,
            answer.clone(),
            PEER_CLIENT_TRANSPORT,
        );
        assert_eq!(
            out, answer,
            "the DoH server relays the peer's answer byte-for-byte"
        );
        assert_eq!(
            out[2] & 0x02,
            0,
            "TC is the requesting peer's call to make, not ours"
        );
    }

    #[test]
    fn unparseable_body_is_formerr() {
        match server_decide(&view(&[]), &[0xAB, 0xCD, 0xFF], true, None) {
            ServerDecision::Reply(resp) => {
                assert_eq!(&resp[0..2], &[0xAB, 0xCD]);
                assert_eq!(rcode(&resp), 1, "FORMERR");
            }
            ServerDecision::Forward { .. } => panic!("garbage must not forward"),
        }
    }

    /// A body with a whole DNS header but no parseable question gets the same FORMERR the
    /// MagicDNS responder sends for the same bytes: id and flags echoed (OPCODE, RD, AD, CD as
    /// sent, QR and AA set, RA mirroring RD), no question section. Go `marshalResponse`,
    /// net/dns/resolver/tsdns.go:1233-1275,1488-1510.
    #[test]
    fn unparseable_body_with_header_echoes_flags_in_formerr() {
        // id 0xBEEF; flags RD|AD|CD (0x0130); QDCOUNT=0, so the question cannot parse.
        let query = [0xBE, 0xEF, 0x01, 0x30, 0, 0, 0, 0, 0, 0, 0, 0];
        let resp = match server_decide(&view(&[]), &query, true, None) {
            ServerDecision::Reply(resp) => resp,
            ServerDecision::Forward { .. } => panic!("a malformed query must not forward"),
        };
        assert_eq!(&resp[0..2], &[0xBE, 0xEF], "id echoed");
        assert_eq!(
            u16::from_be_bytes([resp[2], resp[3]]),
            0x85B1,
            "QR|AA|RD|RA|AD|CD|FORMERR, not a bare QR|FORMERR"
        );
        assert_eq!(resp.len(), 12, "no question section");
        let magic = match crate::magic_dns::decide(&view(&[]), &query) {
            Some(Decision::Reply(resp)) => resp,
            _ => panic!("MagicDNS answers FORMERR for the same bytes"),
        };
        assert_eq!(resp, magic, "DoH and MagicDNS FORMERR are byte-identical");
    }

    // ---------------------------------------------------------------------------------------------
    // The source gate (Go `isPeerAPIDNSAllowed`).
    //
    // Both directions are tested on purpose: a gate that never refuses and a gate that always
    // refuses look identical from one side. Every refusal below is asserted with
    // `forward_exit_egress = true` and against a query the server *would* have resolved, so what is
    // being measured is the gate and not the egress opt-in.

    /// A ruleset granting `src_pfx` TCP access to `dst_pfx` on `ports`, as control compiles one.
    fn tcp_rule(
        src_pfx: &str,
        dst_pfx: &str,
        ports: std::ops::RangeInclusive<u16>,
    ) -> ts_packetfilter::Rule {
        ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec![src_pfx.parse().unwrap()],
                caps: vec![],
            },
            protos: vec![ts_packetfilter::IpProto::TCP],
            dst: vec![ts_packetfilter::DstMatch {
                ports,
                ips: vec![dst_pfx.parse().unwrap()],
            }],
        }
    }

    /// A live filter carrying `rules`, in the shape the packet-filter updater publishes.
    fn filter_of(
        rules: Vec<ts_packetfilter::Rule>,
    ) -> Arc<dyn ts_packetfilter::Filter + Send + Sync> {
        let mut f = ts_packetfilter::HashbrownFilter::new();
        f.insert("acl".to_string(), rules);
        Arc::new(f)
    }

    /// A view holding one peer at `100.64.0.1`/`fd7a::1` plus one upstream resolver, so a public
    /// name is a genuine `Forward` and a refusal can only have come from the gate.
    fn view_with_peer() -> DnsView {
        let mut db = crate::peer_tracker::PeerDb::default();
        db.upsert(&reachable(peer_node(
            "host",
            "100.64.0.1/32",
            "fd7a::1/128",
        )));
        let mut v = view(&[]);
        v.peers = Some(Arc::new(db));
        v
    }

    /// A peer outside tailnet lock gets no DNS from this node, also when the filter is older than the
    /// peer and lets its address out to the internet.
    #[test]
    fn a_peer_outside_the_lock_gets_no_dns() {
        let filter = crate::key_handoff::tests::AllowAll;
        for marked in [false, true] {
            let mut peer = peer_node("host", "100.64.0.1/32", "fd7a::1/128");
            peer.unsigned_peer_api_only = marked;
            let mut db = crate::peer_tracker::PeerDb::default();
            db.upsert(&reachable(peer.clone()));
            let mut v = view(&[]);
            v.peers = Some(Arc::new(db));
            let src = "100.64.0.1".parse().unwrap();
            assert_eq!(dns_source_allowed(&v, Some(&filter), src), !marked);
        }
    }

    /// What this server does with one `/dns-query` POST. Mirrors `handle_conn`'s sequence at the
    /// seams the types allow — the netstack `TcpStream` cannot be constructed in a unit test (the
    /// same limitation `crate::peerapi`'s tests record) — by calling the two production functions
    /// `handle_conn` calls, in its order: gate first, resolve only if the gate allowed.
    enum Served {
        /// The gate refused: `403`, and `server_decide` was never reached.
        Forbidden,
        /// The gate allowed, and this is what the server decided about the name.
        Dns(ServerDecision),
    }

    fn doh_request_path(
        view: &DnsView,
        filter: Option<&(dyn ts_packetfilter::Filter + Send + Sync)>,
        src: std::net::IpAddr,
        query: &[u8],
        forward_exit_egress: bool,
    ) -> Served {
        if !dns_source_allowed(view, filter, src) {
            return Served::Forbidden;
        }
        Served::Dns(server_decide(view, query, forward_exit_egress, None))
    }

    #[test]
    fn probe_destination_is_off_tailnet_per_family() {
        // Go: `netip.AddrFrom4([4]byte{})` for a v4 peer, `2000::` for a v6 one.
        assert_eq!(
            internet_probe_dst("100.64.0.1".parse().unwrap()),
            "0.0.0.0".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(
            internet_probe_dst("fd7a::1".parse().unwrap()),
            "2000::".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn a_peer_the_acl_grants_internet_is_answered() {
        // Control grants this peer the internet through us on port 53 — Go's
        // `CheckTCP(peer, 0.0.0.0, 53) == Accept`. The query is resolved as before.
        let v = view_with_peer();
        let filter = filter_of(vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 53..=53)]);
        let src: std::net::IpAddr = "100.64.0.1".parse().unwrap();

        assert!(dns_source_allowed(&v, Some(&*filter), src));

        let q = query_for(0x10, &["example", "com"]);
        match doh_request_path(&v, Some(&*filter), src, &q, true) {
            Served::Dns(ServerDecision::Forward { .. }) => {}
            Served::Dns(ServerDecision::Reply(_)) => panic!("expected the forward it always got"),
            Served::Forbidden => panic!("an ACL-granted peer must still get its answer"),
        }
    }

    #[test]
    fn a_peer_the_acl_denies_gets_403_and_no_resolution() {
        // The common tailnet policy: this peer may reach every port of every tailnet node — which
        // is how it reached the peerAPI port at all — but control grants it no internet access
        // through us. Go refuses its DNS with `403`, and so do we.
        let v = view_with_peer();
        let filter = filter_of(vec![tcp_rule(
            "100.64.0.1/32",
            "100.64.0.0/10",
            0..=u16::MAX,
        )]);
        let src: std::net::IpAddr = "100.64.0.1".parse().unwrap();

        assert!(!dns_source_allowed(&v, Some(&*filter), src));

        // Exit egress is ON, so the refusal below is the source gate's and not the egress opt-in's:
        // ungated, this exact query forwards.
        let q = query_for(0x11, &["example", "com"]);
        assert!(
            matches!(
                server_decide(&v, &q, true, None),
                ServerDecision::Forward { .. }
            ),
            "the name itself is one this node would have resolved"
        );
        assert!(matches!(
            doh_request_path(&v, Some(&*filter), src, &q, true),
            Served::Forbidden
        ));

        // And the authoritative half is refused too: the gate is about which peer asked, not which
        // name it asked for, so this peer does not get MagicDNS answers for our tailnet either.
        let tailnet_q = query_for(0x12, &["host", "user", "ts", "net"]);
        assert!(matches!(
            doh_request_path(&v, Some(&*filter), src, &tailnet_q, true),
            Served::Forbidden
        ));
    }

    /// A peer that asks from another of its addresses than the first is still that peer, and the ACL
    /// judges the address it asks from.
    #[test]
    fn a_peer_is_known_by_every_address() {
        let mut peer = peer_node("host", "100.64.0.1/32", "fd7a::1/128");
        for further in ["100.64.0.1/32", "100.64.1.1/32", "100.64.2.0/24"] {
            peer.addresses.push(further.parse().unwrap());
        }
        let mut db = crate::peer_tracker::PeerDb::default();
        db.upsert(&reachable(peer.clone()));
        let mut v = view_with_peer();
        v.peers = Some(Arc::new(db));
        let any = filter_of(vec![tcp_rule("0.0.0.0/0", "0.0.0.0/0", 0..=u16::MAX)]);
        let first = filter_of(vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 53..=53)]);
        let further = "100.64.1.1".parse().unwrap();
        assert!(dns_source_allowed(&v, Some(&*any), further));
        assert!(!dns_source_allowed(&v, Some(&*first), further));
        let in_the_range = "100.64.2.1".parse().unwrap();
        assert!(!dns_source_allowed(&v, Some(&*any), in_the_range));
    }

    #[test]
    fn a_source_that_is_no_known_peer_is_refused() {
        // Go's peerAPI resolves the connection's source to a peer before any handler runs and drops
        // the connection when it cannot. An allow-everything ACL does not rescue an unknown source.
        let v = view_with_peer();
        let filter = filter_of(vec![tcp_rule("0.0.0.0/0", "0.0.0.0/0", 0..=u16::MAX)]);

        assert!(!dns_source_allowed(
            &v,
            Some(&*filter),
            "198.51.100.7".parse().unwrap()
        ));
    }

    #[test]
    fn no_compiled_filter_yet_refuses() {
        // Go: `f := b.filterAtomic.Load(); if f == nil { return false }`. Before the first netmap
        // there is nothing to check the peer against, so it is a refusal — never an allow.
        let v = view_with_peer();
        assert!(!dns_source_allowed(&v, None, "100.64.0.1".parse().unwrap()));
    }

    #[test]
    fn an_ipv6_peer_is_checked_against_the_global_unicast_probe() {
        // Same two directions for the v6 arm, where Go probes `2000::` instead of `0.0.0.0`: a rule
        // covering global unicast admits, a tailnet-only rule does not.
        let v = view_with_peer();
        let src: std::net::IpAddr = "fd7a::1".parse().unwrap();

        let internet = filter_of(vec![tcp_rule("fd7a::1/128", "2000::/3", 53..=53)]);
        assert!(dns_source_allowed(&v, Some(&*internet), src));

        let tailnet_only = filter_of(vec![tcp_rule("fd7a::1/128", "fd7a::/48", 0..=u16::MAX)]);
        assert!(!dns_source_allowed(&v, Some(&*tailnet_only), src));
    }

    #[test]
    fn a_rule_on_another_port_does_not_open_dns() {
        // The gate asks about port 53 specifically (Go's `CheckTCP(..., 53)`): a peer granted the
        // internet on 443 alone is not granted this node's resolver.
        let v = view_with_peer();
        let filter = filter_of(vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 443..=443)]);

        assert!(!dns_source_allowed(
            &v,
            Some(&*filter),
            "100.64.0.1".parse().unwrap()
        ));
    }

    // ---------------------------------------------------------------------------------------------
    // How the filter gets here.
    //
    // The gate above is only as good as its input: it refuses when it has no filter, so a filter
    // that goes missing on the way is not a silent no-op, it is this node refusing peers control's
    // ACL admits, until control happens to send another one. These exercise the delivery path from
    // the production `PacketfilterUpdater` to the value `handle_conn` passes to `dns_source_allowed`.

    use kameo::actor::Spawn;

    /// A minimal `ForwarderConfig` for standing up an `Env` (mirrors the sibling actor tests;
    /// nothing here reads the forwarding fields).
    fn forwarder_cfg() -> crate::env::ForwarderConfig {
        crate::env::ForwarderConfig {
            accept_routes: false,
            accept_dns: true,
            exit_node: None,
            exit_node_allow_lan_access: false,
            forward_routes: vec![],
            advertise_exit_node: false,
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            taildrop_dir: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
            ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// A netmap update carrying `rules` as control's packet filter, and nothing else.
    fn netmap_with(rules: Vec<ts_packetfilter::Rule>) -> Arc<ts_control::StateUpdate> {
        Arc::new(ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: None,
            node: None,
            peer_update: None,
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: Some((Some(rules), Default::default())),
            cap_grants: None,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: None,
            ssh_policy: None,
            tka: None,
            online_change: Default::default(),
            peer_seen_change: Default::default(),
            control_time: None,
            netmap_cache: None,
        })
    }

    /// Stand up the production packet-filter updater over a fresh `Env`, returning it with the live
    /// filter cell the peerAPI DoH gate reads.
    fn updater_with_cell() -> (
        kameo::actor::ActorRef<crate::packetfilter::PacketfilterUpdater>,
        crate::packetfilter::LiveFilterRx,
        watch::Sender<Option<crate::packetfilter::PacketFilterState>>,
        crate::env::Env,
    ) {
        updater_with_shields(false)
    }

    fn updater_with_shields(
        block_incoming: bool,
    ) -> (
        kameo::actor::ActorRef<crate::packetfilter::PacketfilterUpdater>,
        crate::packetfilter::LiveFilterRx,
        watch::Sender<Option<crate::packetfilter::PacketFilterState>>,
        crate::env::Env,
    ) {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        // The shutdown sender is dropped here on purpose: nothing in these tests reads it, and the
        // `Env` only ever borrows the receiver.
        let cfg = crate::env::ForwarderConfig {
            block_incoming,
            ..forwarder_cfg()
        };
        let env = crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, filter_rx) = watch::channel(None);
        let updater = crate::packetfilter::PacketfilterUpdater::spawn((
            env.clone(),
            cap_grants_tx,
            filter_tx.clone(),
            watch::channel(None).0,
        ));
        (updater, filter_rx, filter_tx, env)
    }

    /// Run the gate against whatever the cell currently holds, exactly as `handle_conn` does
    /// (`filter_rx.borrow().clone()`, then `dns_source_allowed`).
    fn gate_says_yes(
        view: &DnsView,
        filter_rx: &crate::packetfilter::LiveFilterRx,
        src: &str,
    ) -> bool {
        let filter = filter_rx.borrow().clone();
        dns_source_allowed(view, filter.as_ref().map(|f| &*f.0), src.parse().unwrap())
    }

    /// An exit node with shields up answers no DNS question of a peer.
    #[tokio::test]
    async fn shields_up_refuses_the_dns_of_an_exit_node() {
        for shields_up in [false, true] {
            let (updater, filter_rx, ..) = updater_with_shields(shields_up);
            let rules = vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 0..=u16::MAX)];
            updater.ask(netmap_with(rules)).await.unwrap();
            let answered = gate_says_yes(&view_with_peer(), &filter_rx, "100.64.0.1");
            assert_eq!(answered, !shields_up);
        }
    }

    /// A filter compiled before the gate existed still reaches it. The peerAPI server task is
    /// spawned by `MagicDnsActor::on_start`, which runs on its own task and can therefore attach at
    /// any point relative to the first netmap; a cell written by the updater is readable whenever
    /// the reader shows up, so "the gate started late" cannot turn into "the gate refuses
    /// everyone".
    #[tokio::test]
    async fn a_gate_that_attaches_after_the_first_netmap_still_reads_the_filter() {
        let (updater, filter_rx, filter_tx, _env) = updater_with_cell();
        let v = view_with_peer();

        // Before any netmap: no filter, so the gate refuses (Go's `f == nil`).
        assert!(
            !gate_says_yes(&v, &filter_rx, "100.64.0.1"),
            "no compiled filter yet must refuse"
        );

        // Control grants this peer the internet through us on 53.
        updater
            .tell(netmap_with(vec![tcp_rule(
                "100.64.0.1/32",
                "0.0.0.0/0",
                53..=53,
            )]))
            .await
            .expect("netmap delivered to the packet-filter updater");
        wait_for_filter(&filter_rx).await;

        // The production shape first: `Runtime::spawn` builds the receiver *before* the updater
        // spawns and hands that one to `MagicDnsActor`, so this is the receiver the gate really
        // reads.
        assert!(
            gate_says_yes(&v, &filter_rx, "100.64.0.1"),
            "the receiver held since before the updater spawned must see the compiled filter"
        );

        // And a receiver created *now* — a peerAPI server task that started after that netmap —
        // reads the filter that was compiled before it existed.
        let late_rx = filter_tx.subscribe();
        assert!(
            gate_says_yes(&v, &late_rx, "100.64.0.1"),
            "a gate attaching after the compile must still see the filter"
        );
    }

    /// The gate tracks policy: a later netmap that takes the grant away reaches it too, and the
    /// same peer is refused. Without this direction the test above would pass against a cell that
    /// is written once and then goes stale.
    #[tokio::test]
    async fn a_revoked_grant_reaches_the_gate_too() {
        let (updater, mut filter_rx, _filter_tx, _env) = updater_with_cell();
        let v = view_with_peer();

        updater
            .tell(netmap_with(vec![tcp_rule(
                "100.64.0.1/32",
                "0.0.0.0/0",
                53..=53,
            )]))
            .await
            .expect("first netmap delivered");
        wait_for_filter(&filter_rx).await;
        assert!(gate_says_yes(&v, &filter_rx, "100.64.0.1"));

        // Control re-issues the policy with the peer's internet access removed; it keeps tailnet
        // access, which is how it reaches the peerAPI port at all.
        filter_rx.mark_unchanged();
        updater
            .tell(netmap_with(vec![tcp_rule(
                "100.64.0.1/32",
                "100.64.0.0/10",
                0..=u16::MAX,
            )]))
            .await
            .expect("second netmap delivered");
        filter_rx
            .changed()
            .await
            .expect("the revocation reaches the cell");

        assert!(
            !gate_says_yes(&v, &filter_rx, "100.64.0.1"),
            "a revoked grant must reach the gate, not leave it admitting on a stale filter"
        );
    }

    /// Why the cell, and not a bus subscription feeding one.
    ///
    /// The old shape applied the filter *inside* a bus handler, which is the shape `MagicDnsActor`
    /// has: it parks in handlers — its `Query` handler awaits a DNS forward for up to five seconds
    /// — and while it is parked, its idea of the filter cannot move. That is enough on its own to
    /// leave the gate refusing a peer control has granted, whether the newer filter was queued
    /// behind the park or skipped outright by best-effort delivery.
    ///
    /// So this test parks a subscriber in its handler on the first of three policies and then
    /// contrasts two answers from the *same* production `dns_source_allowed`: one against the cell
    /// the updater writes, one against the newest filter that parked subscriber actually holds.
    /// They differ, and that difference is the defect.
    #[tokio::test]
    async fn a_parked_bus_subscriber_goes_stale_while_the_cell_does_not() {
        let (updater, mut filter_rx, _filter_tx, env) = updater_with_cell();
        let v = view_with_peer();

        // A subscriber that parks in its first handler. The mailbox is the smallest there is, so
        // the two publishes behind the park are queued at most one deep and best-effort delivery
        // may skip the rest outright — either way this subscriber's filter stops moving.
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let last_seen: TapState = Arc::new(std::sync::Mutex::new(None));
        let (release_tx, release_rx) = watch::channel(false);
        let tap = ParkedFilterTap::spawn_with_mailbox(
            (seen.clone(), last_seen.clone(), release_rx),
            kameo::mailbox::bounded(1),
        );
        env.subscribe::<crate::packetfilter::PacketFilterState>(&tap)
            .await
            .expect("tap subscribed to the filter bus");

        // Three policies in a row. Only the last one grants this peer DNS.
        for rules in [
            vec![tcp_rule("100.64.0.1/32", "100.64.0.0/10", 0..=u16::MAX)],
            vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 443..=443)],
            vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 53..=53)],
        ] {
            filter_rx.mark_unchanged();
            updater
                .tell(netmap_with(rules))
                .await
                .expect("netmap delivered");
            filter_rx
                .changed()
                .await
                .expect("each compiled filter reaches the cell");
        }

        // The tap is registered before any of the three, so the first one reaches it — and its
        // handler then parks, so the count cannot rise past one while `release_tx` is unset. That
        // is what the contrast below rests on: the subscriber is stuck on policy #1, and it is
        // stuck there whether the bus dropped the later two or merely queued them.
        wait_for_count(&seen, 1).await;
        let delivered = seen.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            delivered, 1,
            "the tap must be parked on the first policy for the contrast below to mean anything"
        );
        assert!(
            gate_says_yes(&v, &filter_rx, "100.64.0.1"),
            "the gate answers from the newest compiled filter, not from what the bus managed to deliver"
        );

        // And the same gate, asked against the newest filter that subscriber actually holds — the
        // answer the peerAPI DoH gate gave while it applied the filter inside a bus handler —
        // refuses the peer control has granted. The two answers differ, which is the whole defect.
        let stale = last_seen.lock().unwrap().clone();
        assert!(
            !dns_source_allowed(
                &v,
                stale.as_ref().map(|f| &*f.0),
                "100.64.0.1".parse().unwrap()
            ),
            "the parked subscriber is supposed to be stuck on an older policy here"
        );

        release_tx.send_replace(true);
    }

    /// Wait for `counter` to reach `want`, failing the test rather than hanging.
    async fn wait_for_count(counter: &std::sync::atomic::AtomicUsize, want: usize) {
        for _ in 0..200 {
            if counter.load(std::sync::atomic::Ordering::SeqCst) >= want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for the bus tap to receive {want}: got {}",
            counter.load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    /// Wait for the cell to hold a compiled filter, failing the test rather than hanging.
    async fn wait_for_filter(filter_rx: &crate::packetfilter::LiveFilterRx) {
        for _ in 0..200 {
            if filter_rx.borrow().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for the packet-filter updater to write the live filter cell");
    }

    /// The newest filter a bus subscriber actually received — the value a gate fed from a bus
    /// subscription would be answering from.
    type TapState = Arc<std::sync::Mutex<Option<crate::packetfilter::PacketFilterState>>>;

    /// A bus subscriber that parks in its handler, the way `MagicDnsActor` parks while a DNS
    /// forward is in flight. Records what it actually received.
    struct ParkedFilterTap {
        seen: Arc<std::sync::atomic::AtomicUsize>,
        last_seen: TapState,
        release: watch::Receiver<bool>,
    }

    impl kameo::Actor for ParkedFilterTap {
        type Args = (
            Arc<std::sync::atomic::AtomicUsize>,
            TapState,
            watch::Receiver<bool>,
        );
        type Error = crate::Error;

        async fn on_start(
            (seen, last_seen, release): Self::Args,
            _slf: kameo::actor::ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            Ok(Self {
                seen,
                last_seen,
                release,
            })
        }
    }

    impl kameo::message::Message<crate::packetfilter::PacketFilterState> for ParkedFilterTap {
        type Reply = ();

        async fn handle(
            &mut self,
            msg: crate::packetfilter::PacketFilterState,
            _ctx: &mut kameo::message::Context<Self, Self::Reply>,
        ) {
            // Scoped: the guard must not be held across the park below.
            {
                *self.last_seen.lock().unwrap() = Some(msg);
            }
            self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            loop {
                let released = *self.release.borrow_and_update();
                if released || self.release.changed().await.is_err() {
                    return;
                }
            }
        }
    }

    #[test]
    fn resolv_conf_gives_its_first_nameserver() {
        for (conf, expected) in [
            (
                "# comment\nsearch example\nnameserver 192.0.2.8 # inline\nnameserver 192.0.2.1\n",
                Some("192.0.2.8:53"),
            ),
            (
                "nameserver fe80::1%en0\nnameserver 2001:db8::1",
                Some("[2001:db8::1]:53"),
            ),
            (
                "nameserver 100.100.100.100\nnameserver 192.0.2.1\n",
                Some("100.100.100.100:53"),
            ),
            ("", None),
        ] {
            let expected = expected.map(|a| a.parse().unwrap());
            assert_eq!(parse_resolv_conf_nameserver(conf), expected, "{conf:?}");
        }
        for (ip, this_node) in [
            ("100.100.100.100", true),
            ("fd7a:115c:a1e0::53", true),
            ("192.0.2.1", false),
            ("100.64.0.2", false),
        ] {
            assert_eq!(is_this_node(ip.parse().unwrap()), this_node, "{ip}");
        }
    }

    #[test]
    fn the_system_resolver_follows_its_file_and_gives_way_to_the_explicit_one() {
        let path = std::env::temp_dir().join(format!("ts-resolv-test-{}", std::process::id()));
        let (explicit, explicit_rx) = watch::channel(None);
        let resolver = PeerDnsResolver::with_system(explicit_rx, path.clone());
        // Each time at another second, as some file systems do not tell two quick changes apart.
        let seconds = std::cell::Cell::new(0);
        let write = |contents: &str| {
            std::fs::write(&path, contents).unwrap();
            seconds.set(seconds.get() + 1);
            let time = std::time::UNIX_EPOCH + Duration::from_secs(seconds.get());
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(time).unwrap();
        };
        let addr = |a: &str| Some(a.parse::<SocketAddr>().unwrap());

        assert_eq!(resolver.current(None), None, "no file");
        write("nameserver 192.0.2.1\n");
        assert_eq!(resolver.current(None), addr("192.0.2.1:53"));
        write("nameserver 192.0.2.2\n");
        assert_eq!(resolver.current(None), addr("192.0.2.2:53"));
        explicit.send_replace(addr("192.0.2.3:53"));
        assert_eq!(resolver.current(None), addr("192.0.2.3:53"));
        explicit.send_replace(None);
        assert_eq!(resolver.current(None), addr("192.0.2.2:53"));

        // This node put its own address there: what it named before counts, and never this node.
        let hidden = addr("192.0.2.9:53");
        assert_eq!(resolver.current(hidden), addr("192.0.2.2:53"));
        for this_node in ["100.100.100.100", "fd7a:115c:a1e0::53"] {
            write(&format!("nameserver {this_node}\nnameserver 192.0.2.8\n"));
            assert_eq!(resolver.current(hidden), hidden);
            assert_eq!(resolver.current(None), None);
        }
        // Without this node in the file, the host asks no server, and so do its peers.
        write("search example\n");
        assert_eq!(resolver.current(hidden), None);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(resolver.current(hidden), None);
        explicit.send_replace(addr("192.0.2.3:53"));
        assert_eq!(resolver.current(hidden), addr("192.0.2.3:53"));

        // Without a change it is not read again.
        explicit.send_replace(None);
        write("nameserver 192.0.2.4\n");
        assert_eq!(resolver.current(None), addr("192.0.2.4:53"));
        let time = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::write(&path, "nameserver 192.0.2.5\n").unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(time).unwrap();
        assert_eq!(resolver.current(None), addr("192.0.2.4:53"));

        // Without a server in it, it is: it can have been read while it was written.
        write("# nothing here yet\n");
        assert_eq!(resolver.current(None), None);
        let time = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::write(&path, "nameserver 1.2.3.4\n").unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(time).unwrap();
        assert_eq!(resolver.current(None), addr("1.2.3.4:53"));

        // And only so much of it.
        let long = "#".repeat(70_000);
        write(&format!("nameserver 192.0.2.6\n{long}\n"));
        assert_eq!(resolver.current(None), addr("192.0.2.6:53"));
        write(&format!("{long}\nnameserver 192.0.2.7\n"));
        assert_eq!(resolver.current(None), None);
        std::fs::remove_file(&path).unwrap();
    }

    /// A peer's questions to this server over a netstack pair: `100.64.0.1` is a peer that the packet
    /// filter lets out to the internet, any other source is unknown. The tailnet has no resolvers.
    struct PeerDns {
        listener: netstack::netsock::TcpListener,
        server: netstack::netcore::Channel,
        client: netstack::netcore::Channel,
        view_tx: watch::Sender<Arc<DnsView>>,
        /// The view that requests are judged by, if it is not the newest one.
        judged: Option<Option<Arc<DnsView>>>,
        filter: LiveFilterRx,
        _filter_tx: watch::Sender<Option<crate::packetfilter::PacketFilterState>>,
        _netstacks: tokio::task::JoinSet<()>,
    }

    const DOH_ADDR: &str = "100.64.0.2:41234";
    const DOH_PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);

    impl PeerDns {
        async fn start() -> Self {
            use netstack::{HasChannel, netcore::NetstackControl};

            let (mut server_ns, mut client_ns) = netstack::piped_pair(Default::default());
            let (server, client) = (server_ns.command_channel(), client_ns.command_channel());
            let mut netstacks = tokio::task::JoinSet::new();
            netstacks.spawn(async move { server_ns.run_tokio().await });
            netstacks.spawn(async move { client_ns.run_tokio().await });
            let addr: SocketAddr = DOH_ADDR.parse().unwrap();
            server.set_ips([addr.ip()]).await.unwrap();
            let unknown = Ipv4Addr::new(100, 64, 0, 99);
            client
                .set_ips([DOH_PEER.into(), unknown.into()])
                .await
                .unwrap();
            let internet = filter_of(vec![tcp_rule("100.64.0.1/32", "0.0.0.0/0", 0..=65535)]);
            let (filter_tx, filter) =
                watch::channel(Some(crate::packetfilter::PacketFilterState(internet)));
            Self {
                listener: server.tcp_listen(addr).await.unwrap(),
                server,
                client,
                view_tx: watch::channel(Arc::new(view_with_peer())).0,
                judged: None,
                filter,
                _filter_tx: filter_tx,
                _netstacks: netstacks,
            }
        }

        /// The HTTP response of the server at `addr` to `src` for the A record of `app.example.com`.
        async fn post(&self, src: Ipv4Addr, addr: SocketAddr) -> Vec<u8> {
            let query = query_for(0x77, &["app", "example", "com"]);
            let connect = self.client.tcp_connect((src, 0).into(), addr);
            let mut stream = connect.await.unwrap();
            let head = format!(
                "POST /dns-query HTTP/1.1\r\nHost: peer\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                query.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&query).await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            response
        }

        /// The HTTP response to `src` for the A record of `app.example.com`. `forward_exit_egress`
        /// is off, and `resolver` is the resolver of this host.
        async fn ask(
            &self,
            src: Ipv4Addr,
            resolver: SocketAddr,
            connector: Option<&crate::app_connector::AppConnector>,
        ) -> Vec<u8> {
            let resolver = watch::channel(Some(resolver)).1.into();
            self.ask_with(src, &resolver, || false, connector).await
        }

        async fn ask_with(
            &self,
            src: Ipv4Addr,
            resolver: &PeerDnsResolver,
            exit_node_offer: impl Fn() -> bool,
            connector: Option<&crate::app_connector::AppConnector>,
        ) -> Vec<u8> {
            let ask = self.post(src, DOH_ADDR.parse().unwrap());
            let serve = async {
                let mut stream = self.listener.accept().await.unwrap();
                let mut seed = Vec::new();
                let header_end = loop {
                    let mut buf = [0u8; 512];
                    let n = stream.read(&mut buf).await.unwrap();
                    assert!(n > 0, "the request has a header");
                    seed.extend_from_slice(&buf[..n]);
                    if let Some(end) = find_header_end(&seed) {
                        break end;
                    }
                };
                let view_rx = self.view_tx.subscribe();
                let newest = view_rx.borrow().clone();
                let judged = self.judged.clone().unwrap_or(Some(newest));
                handle_conn(
                    crate::peerapi::InsideLock {
                        peer: stream.remote_addr().ip(),
                        stream,
                        outside: &Default::default(),
                    },
                    seed,
                    header_end,
                    "",
                    &self.server.clone().into(),
                    || judged.clone(),
                    &view_rx,
                    &self.filter,
                    exit_node_offer,
                    resolver,
                    connector,
                )
                .await
                .unwrap();
            };
            let (response, ()) =
                timeout(Duration::from_secs(10), async { tokio::join!(ask, serve) })
                    .await
                    .expect("the server answers");
            response
        }
    }

    fn doh_rcode(response: &[u8]) -> u8 {
        assert!(
            response.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{:?}",
            String::from_utf8_lossy(response)
        );
        response[find_header_end(response).unwrap() + 3] & 0x0F
    }

    /// The answer of this host's resolver to `query`: `192.0.2.77`.
    fn answer_77(query: &[u8]) -> Vec<u8> {
        let q = decode_query(query).unwrap();
        encode_response_with_query_flags(
            u16::from_be_bytes([query[2], query[3]]),
            q.id,
            &q.question,
            Rcode::NoError,
            &[ts_dns_wire::RData::A([192, 0, 2, 77])],
            None,
        )
    }

    /// A resolver on loopback that calls `before` with each question, then gives [`answer_77`].
    async fn host_resolver(
        before: impl Fn() + Send + 'static,
    ) -> (SocketAddr, tokio::task::JoinSet<()>) {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let mut task = tokio::task::JoinSet::new();
        task.spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                before();
                drop(udp.send_to(&answer_77(&buf[..n]), from).await);
            }
        });
        (addr, task)
    }

    /// With `forward_exit_egress` off, an App Connector resolves a peer's name with this host's
    /// resolver and learns the address. An unknown source gets 403 and teaches nothing. So does every
    /// peer without a connector.
    #[tokio::test]
    async fn an_app_connector_resolves_for_an_authorized_peer_and_learns() {
        let mut dns = PeerDns::start().await;
        let (resolver, _task) = host_resolver(|| {}).await;
        let connector = crate::app_connector::tests::connector(&["app.example.com"], &[]);

        let unknown = Ipv4Addr::new(100, 64, 0, 99);
        let response = dns.ask(unknown, resolver, Some(&connector)).await;
        assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
        assert!(connector.routes(&[]).is_empty());

        let response = dns.ask(DOH_PEER, resolver, Some(&connector)).await;
        assert_eq!(doh_rcode(&response), 0);
        let learned = vec!["192.0.2.77/32".parse::<ipnet::IpNet>().unwrap()];
        assert_eq!(connector.routes(&[]), learned);

        let response = dns.ask(DOH_PEER, resolver, None).await;
        assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));

        // The newest view knows the peer, but not the one in which the connection came in.
        for judged in [Some(Arc::default()), None] {
            dns.judged = Some(judged);
            let response = dns.ask(DOH_PEER, resolver, Some(&connector)).await;
            assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
        }
    }

    /// A peer gets DNS answers from an exit node only while the node offers to be one. A default route in
    /// the table of the forwarder is not enough, and neither is the permission to let traffic out.
    #[tokio::test]
    async fn a_peer_gets_dns_only_while_the_node_offers_an_exit_node() {
        use ts_forwarder::RouteTable;
        let dns = PeerDns::start().await;
        let (resolver, _task) = host_resolver(|| {}).await;
        let resolver = watch::channel(Some(resolver)).1.into();
        let connector = crate::app_connector::tests::connector(&["app.example.com"], &[]);
        let exit = || RouteTable::new(["0.0.0.0/0", "::/0"].map(|r| r.parse().unwrap()));
        let subnet = RouteTable::new(["192.0.2.0/24".parse().unwrap()]);

        for egress in [true, false] {
            let config = ts_control::Config {
                forward_exit_egress: egress,
                ..Default::default()
            };
            let (env, _prefs) = crate::Env::new_with_runtime_txs(
                ts_keys::NodeState::generate(),
                watch::channel(false).1,
                crate::env::ForwarderConfig::from_control_config(&config),
            );
            // As the server has it: made once, before the changes.
            let offer = env.exit_node_offer();
            for (routes, is_exit) in [
                (subnet.clone(), false),
                (exit().offer_exit_node(false), false),
                (exit(), true),
                (exit().offer_exit_node(false), false),
            ] {
                env.forward_routes.update(routes);
                let response = dns.ask_with(DOH_PEER, &resolver, &offer, None).await;
                if egress && is_exit {
                    assert_eq!(doh_rcode(&response), 0);
                } else {
                    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
                }
                let connector = Some(&connector);
                let response = dns.ask_with(DOH_PEER, &resolver, &offer, connector).await;
                assert_eq!(doh_rcode(&response), 0, "an App Connector always answers");
            }
        }
    }

    /// `accept_dns` is about the DNS of the node itself. Its peers get their answers without it too, from
    /// the server of the host and for names of the tailnet. The names that control filters stay refused.
    #[tokio::test]
    async fn peers_get_dns_from_a_node_that_does_not_accept_it() {
        let dns = PeerDns::start().await;
        let (server, _task) = host_resolver(|| {}).await;
        let resolver = watch::channel(Some(server)).1.into();
        for (filtered, rcode) in [(false, 0), (true, 5)] {
            dns.view_tx.send_modify(|view| {
                let view = Arc::make_mut(view);
                view.accept_dns = false;
                let names = filtered.then(|| "app.example.com".to_owned());
                view.cfg.exit_node_filtered_set = names.into_iter().collect();
            });
            let response = dns.ask_with(DOH_PEER, &resolver, || true, None).await;
            assert_eq!(doh_rcode(&response), rcode, "filtered: {filtered}");
        }
        let mut view = view_with_peer();
        view.accept_dns = false;
        let tailnet = query_for(1, &["host", "user", "ts", "net"]);
        let ServerDecision::Reply(answer) = server_decide(&view, &tailnet, true, None) else {
            panic!("a name of the tailnet was forwarded");
        };
        assert_eq!(rcode(&answer), 0);
    }

    /// A listener that closes each connection, and how many there were.
    async fn closing_server() -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinSet<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = connections.clone();
        let mut task = tokio::task::JoinSet::new();
        task.spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        (addr, connections, task)
    }

    /// What [`crate::Env`] gives the DNS server for peers with these settings.
    fn resolver_with(egress: bool, connector: bool, proxy: Option<SocketAddr>) -> PeerDnsResolver {
        let config = ts_control::Config {
            forward_exit_egress: egress,
            exit_proxy: proxy.map(|addr| ts_control::ExitProxyConfig {
                addr,
                scheme: ts_control::ExitProxyScheme::HttpConnect,
                auth: None,
            }),
            ..Default::default()
        };
        let (env, _prefs) = crate::Env::new_with_runtime_txs(
            ts_keys::NodeState::generate(),
            watch::channel(false).1,
            crate::env::ForwarderConfig::from_control_config(&config),
        );
        env.peer_dns_resolver(connector)
    }

    /// Behind an exit proxy, a peer's question uses the proxy or the tailnet, also over HTTPS.
    #[tokio::test]
    async fn the_exit_proxy_applies_to_the_dns_of_peers() {
        let dns = PeerDns::start().await;
        let (server, connections, _task) = closing_server().await;
        let (proxy, _, _proxy_task) = closing_server().await;
        dns.view_tx.send_modify(|view| {
            Arc::make_mut(view).cfg.resolvers = vec![ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Doh {
                    url: format!("https://{server}/dns-query"),
                    bootstrap_resolution: vec![],
                },
                use_with_exit_node: false,
            }];
        });
        let app = crate::app_connector::tests::connector(&["app.example.com"], &[]);
        let count = || connections.load(std::sync::atomic::Ordering::SeqCst);
        let mut from_host = Vec::new();
        // Whether the traffic of peers leaves here, this is an App Connector, and there is a proxy.
        for (egress, connector, proxied) in [
            (true, false, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            let resolver = resolver_with(egress, connector, proxied.then_some(proxy));
            let before = count();
            let connector = connector.then_some(&app);
            let response = dns
                .ask_with(DOH_PEER, &resolver, || egress, connector)
                .await;
            assert_eq!(doh_rcode(&response), RCODE_SERVFAIL);
            from_host.push(count() - before);
        }
        assert_eq!(from_host, [1, 0, 0, 0]);
    }

    /// The proxy gets the question for a public resolver. If it gives no connection, the peer gets an
    /// error: there is no other way out.
    #[tokio::test]
    async fn a_peers_question_goes_through_the_exit_proxy_or_nowhere() {
        let dns = PeerDns::start().await;
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy.local_addr().unwrap();
        let (asked_tx, mut asked) = tokio::sync::mpsc::unbounded_channel();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            while let Ok((mut stream, _)) = proxy.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = stream.read_u8().await else {
                        break;
                    };
                    head.push(byte);
                }
                let line = String::from_utf8(head)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned();
                asked_tx.send(line).unwrap();
                drop(stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await);
            }
        });
        let resolver = |ip: &str| ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Doh {
                url: "https://dns.example/dns-query".to_owned(),
                bootstrap_resolution: vec![ip.parse().unwrap()],
            },
            use_with_exit_node: false,
        };
        let behind = resolver_with(true, false, Some(addr));
        for (ip, through) in [
            ("203.0.113.7", true),
            // The proxy carries no IPv6, and gets no address of a private network.
            ("2001:db8::7", false),
            ("192.168.77.7", false),
        ] {
            dns.view_tx.send_modify(|view| {
                Arc::make_mut(view).cfg.resolvers = vec![resolver(ip)];
            });
            let response = dns.ask_with(DOH_PEER, &behind, || true, None).await;
            assert_eq!(doh_rcode(&response), RCODE_SERVFAIL, "{ip}");
            let expected = through.then(|| format!("CONNECT {ip}:443 HTTP/1.1"));
            assert_eq!(asked.try_recv().ok(), expected, "{ip}");
        }
    }

    /// An exit node asks the resolver of its host, not those of the tailnet. Without one, and without
    /// any in the tailnet, the peer gets an error.
    #[tokio::test]
    async fn an_exit_node_asks_the_resolver_of_its_host_first() {
        let dns = PeerDns::start().await;
        let (in_tailnet, connections, _tailnet_task) = closing_server().await;
        let (server, _task) = host_resolver(|| {}).await;
        // The node has put its own address into the file.
        let file = format!("ts-resolv-this-node-{}", std::process::id());
        let file = std::env::temp_dir().join(file);
        std::fs::write(&file, "nameserver 100.100.100.100\n").unwrap();
        let resolver = PeerDnsResolver::with_system(watch::channel(None).1, file.clone());
        let set = |host: Option<SocketAddr>, tailnet: bool| {
            dns.view_tx.send_modify(|view| {
                let view = Arc::make_mut(view);
                view.hidden_host_resolver = host;
                let doh = ts_control::DnsResolver {
                    transport: ts_control::ResolverTransport::Doh {
                        url: format!("https://{in_tailnet}/dns-query"),
                        bootstrap_resolution: vec![],
                    },
                    use_with_exit_node: false,
                };
                view.cfg.resolvers = tailnet.then_some(doh).into_iter().collect();
            });
        };
        // The log is no list of what peers ask for.
        let (_guard, log) = ts_test_util::log_lines();
        tracing::info!("the log is on");
        for (host, tailnet, rcode, asked_tailnet) in [
            (Some(server), true, 0, 0),
            (Some(server), false, 0, 0),
            (None, true, RCODE_SERVFAIL, 1),
            (None, false, RCODE_SERVFAIL, 1),
        ] {
            set(host, tailnet);
            let response = dns.ask_with(DOH_PEER, &resolver, || true, None).await;
            let asked = connections.load(std::sync::atomic::Ordering::SeqCst);
            let case = format!("host {host:?}, tailnet {tailnet}");
            assert_eq!(doh_rcode(&response), rcode, "{case}");
            assert_eq!(asked, asked_tailnet, "{case}");
        }
        std::fs::remove_file(&file).unwrap();
        let log = log.lock().unwrap();
        let quiet = |l: &&String| !l.starts_with("DEBUG") && !l.starts_with("TRACE");
        let loud: Vec<_> = log.iter().filter(quiet).collect();
        assert!(!loud.is_empty());
        let peer = DOH_PEER.to_string();
        assert!(
            !loud
                .iter()
                .any(|l| l.contains("example") || l.contains(&peer)),
            "{loud:#?}"
        );
    }

    /// On a host that cannot split DNS, MagicDNS knows the resolvers of the host. A peer's question gets
    /// there only if the traffic of peers leaves from the host itself.
    #[tokio::test]
    async fn behind_an_exit_proxy_no_resolver_of_the_host_sees_a_peers_question() {
        let dns = PeerDns::start().await;
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        let (server, _task) = host_resolver(move || {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })
        .await;
        let set_host_resolver = |addr| {
            dns.view_tx.send_modify(|view| {
                let view = Arc::make_mut(view);
                view.cfg.resolvers.clear();
                view.base_resolvers = vec![ts_control::DnsResolver {
                    transport: ts_control::ResolverTransport::Udp(addr),
                    use_with_exit_node: false,
                }];
            });
        };
        let (proxy, through_proxy, _proxy_task) = closing_server().await;
        // One that is asked over HTTPS does not get it through the proxy either.
        set_host_resolver("8.8.8.8:53".parse().unwrap());
        let resolver = resolver_with(true, false, Some(proxy));
        let response = dns.ask_with(DOH_PEER, &resolver, || true, None).await;
        assert_eq!(doh_rcode(&response), RCODE_SERVFAIL);
        assert_eq!(through_proxy.load(std::sync::atomic::Ordering::SeqCst), 0);

        set_host_resolver(server);
        for (proxied, rcode, questions) in [(true, RCODE_SERVFAIL, 0), (false, 0, 1)] {
            let resolver = resolver_with(true, false, proxied.then_some(proxy));
            let response = dns.ask_with(DOH_PEER, &resolver, || true, None).await;
            assert_eq!(
                asked.load(std::sync::atomic::Ordering::SeqCst),
                questions,
                "behind a proxy: {proxied}"
            );
            assert_eq!(doh_rcode(&response), rcode);
        }
    }

    /// In TUN mode the questions of peers go out through the interface, not through the netstack that
    /// serves them: that one gets no replies. Without the interface they go nowhere.
    #[cfg(all(feature = "tun", any(target_os = "macos", target_os = "linux")))]
    #[tokio::test]
    async fn in_tun_mode_a_peers_question_goes_out_through_the_interface() {
        let dns = PeerDns::start().await;
        let (server, _task) = host_resolver(|| {}).await;
        let addr: SocketAddr = "100.64.0.2:4242".parse().unwrap();
        let config = ts_control::Config {
            forward_exit_egress: true,
            advertise_exit_node: true,
            ..Default::default()
        };
        let peerapi = crate::peerapi::Server {
            port: addr.port(),
            channel: dns.server.clone(),
            filter_rx: dns.filter.clone(),
            cap_grants_rx: watch::channel(Default::default()).1,
            app_connector: None,
        };
        let to_netstack = crate::tun_endpoints::ToNetstack {
            endpoints: Default::default(),
            queue: crate::dataplane::overlay_queue().0,
        };
        let (guard, actor, env) =
            crate::peerapi::tests::spawn_tun(&config, Some(peerapi), to_netstack);
        guard.ready(&actor).await.unwrap();

        let mut map = netmap_with(vec![]);
        // On the loopback interface, which stands for the TUN device.
        let resolver = ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp(server),
            use_with_exit_node: false,
        };
        Arc::get_mut(&mut map).unwrap().dns_config = Some(DnsConfig {
            resolvers: vec![resolver],
            ..Default::default()
        });
        let state = crate::peer_tracker::PeerState {
            peers: view_with_peer().peers.unwrap(),
            upserts: Default::default(),
            deletions: Default::default(),
            silent_disco: false,
            withdrawn: false,
            self_key: None,
            map: Some(map),
        };
        actor.ask(Arc::new(state)).await.unwrap();

        let ask = || timeout(Duration::from_secs(10), dns.post(DOH_PEER, addr));
        assert_eq!(doh_rcode(&ask().await.unwrap()), 2, "SERVFAIL");
        let iface = crate::overlay_dialer::tests::loopback(0);
        env.tun_iface.send_replace(Some(iface));
        let response = ask().await.unwrap();
        assert_eq!(doh_rcode(&response), 0);
        assert!(response.ends_with(&[192, 0, 2, 77]));
    }

    async fn loopback_udp() -> tokio::net::UdpSocket {
        tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    /// `udp` with a TCP listener on the same port. A port that is free for UDP can be taken for TCP.
    /// Then both sockets get another port.
    async fn udp_and_tcp(
        mut udp: tokio::net::UdpSocket,
    ) -> (tokio::net::UdpSocket, tokio::net::TcpListener) {
        loop {
            match tokio::net::TcpListener::bind(udp.local_addr().unwrap()).await {
                Ok(tcp) => return (udp, tcp),
                // The new socket is open before the old one closes, so its port is another one.
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => udp = loopback_udp().await,
                Err(e) => panic!("cannot listen on loopback: {e}"),
            }
        }
    }

    #[tokio::test]
    async fn a_port_that_is_taken_for_tcp_is_not_used() {
        let (udp, held) = udp_and_tcp(loopback_udp().await).await;
        let taken = held.local_addr().unwrap();
        let (udp, tcp) = udp_and_tcp(udp).await;
        assert_ne!(tcp.local_addr().unwrap(), taken);
        assert_eq!(tcp.local_addr().unwrap(), udp.local_addr().unwrap());
    }

    /// The resolver of this host gets nothing more once the tunnel is withdrawn: neither the retry
    /// over TCP nor a new question. The peer gets SERVFAIL and nothing is learned.
    #[tokio::test]
    async fn a_withdrawn_view_ends_a_peers_query_to_the_host_resolver() {
        let dns = PeerDns::start().await;
        let connector = crate::app_connector::tests::connector(&["app.example.com"], &[]);
        for withdraw in [false, true] {
            let (udp, tcp) = udp_and_tcp(loopback_udp().await).await;
            let resolver = udp.local_addr().unwrap();
            let (retried_tx, mut retried) = tokio::sync::mpsc::unbounded_channel();
            let mut tasks = tokio::task::JoinSet::new();
            let view_tx = dns.view_tx.clone();
            tasks.spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                    if withdraw {
                        view_tx.send_modify(|view| Arc::make_mut(view).withdrawn = true);
                    }
                    let mut truncated = answer_77(&buf[..n]);
                    truncated[2] |= 0x02;
                    drop(udp.send_to(&truncated, from).await);
                }
            });
            tasks.spawn(async move {
                while let Ok((mut stream, _)) = tcp.accept().await {
                    let len = stream.read_u16().await.unwrap();
                    let mut query = vec![0; len.into()];
                    stream.read_exact(&mut query).await.unwrap();
                    retried_tx.send(()).ok();
                    let answer = answer_77(&query);
                    stream.write_u16(answer.len() as u16).await.unwrap();
                    stream.write_all(&answer).await.unwrap();
                }
            });

            let response = dns.ask(DOH_PEER, resolver, Some(&connector)).await;
            assert_eq!(retried.try_recv().is_ok(), !withdraw, "withdraw {withdraw}");
            assert_eq!(doh_rcode(&response), if withdraw { 2 } else { 0 });
            assert_eq!(connector.routes(&[]).is_empty(), withdraw);
            connector.forget_learned();
        }

        // The view is still withdrawn. The resolver would answer, so SERVFAIL alone shows it too.
        let (asked_tx, asked) = std::sync::mpsc::channel();
        let (resolver, _task) = host_resolver(move || asked_tx.send(()).unwrap()).await;
        let response = dns.ask(DOH_PEER, resolver, Some(&connector)).await;
        assert!(asked.try_recv().is_err(), "asked while withdrawn");
        assert_eq!(doh_rcode(&response), 2, "SERVFAIL");
    }

    /// An answer counts only for the session and the configuration that its question started with,
    /// also when the later ones name the same domain.
    #[tokio::test]
    async fn an_answer_from_before_a_logout_or_a_new_configuration_is_not_learned() {
        use crate::app_connector::tests::{configure, connector};

        type Change = fn(&crate::app_connector::AppConnector);
        let cases: [(&str, bool, Change); 4] = [
            ("the same map again", true, |ac| {
                configure(ac, &["app.example.com"], &[]);
            }),
            ("logout and login", false, |ac| {
                ac.reset();
                configure(ac, &["app.example.com"], &[]);
            }),
            ("a new configuration", false, |ac| {
                configure(ac, &["app.example.com", "other.example"], &[]);
            }),
            ("an edit of the user's routes", false, |ac| {
                ac.forget_learned();
            }),
        ];
        let dns = PeerDns::start().await;
        for (case, learns, change) in cases {
            let connector = Arc::new(connector(&["app.example.com"], &[]));
            let changed = connector.clone();
            let (resolver, _task) = host_resolver(move || change(&changed)).await;
            let response = dns.ask(DOH_PEER, resolver, Some(&connector)).await;
            assert_eq!(doh_rcode(&response), 0, "{case}: the peer has its answer");
            assert_eq!(!connector.routes(&[]).is_empty(), learns, "{case}");
        }
    }
}

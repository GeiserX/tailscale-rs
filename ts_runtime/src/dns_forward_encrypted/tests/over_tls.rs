//! DNS over HTTPS against a TLS server on this host.
//!
//! The server's certificate must be trusted, and the trusted roots of a process are read once. So
//! each test runs again in a process of its own, with the test's root in `TS_RS_EXTRA_CA_PEM`.

use std::{
    convert::Infallible,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::{Request, Response, Version, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{net::TcpListener, task::JoinSet, time::Instant};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig, SupportedProtocolVersion,
        crypto::ring::default_provider,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
        version::{TLS12, TLS13},
    },
};

use super::{
    super::*,
    {a_query, doh_at, host_plan, some_exit_node},
};

const DIR: &str = "TS_RS_TEST_DOH_DIR";

/// Where a proxy of a test finds the server, which has a certificate for this address too.
const BEHIND_PROXY: &str = "203.0.113.7";

/// Whether this is the process with the test's root. If not, run the test `name` in one.
fn in_child(name: &str) -> bool {
    if std::env::var_os(DIR).is_some() {
        return true;
    }
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(vec![]).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let names = ["127.0.0.1", BEHIND_PROXY].map(str::to_owned);
    let leaf = rcgen::CertificateParams::new(names).unwrap();
    let leaf = leaf.signed_by(&key, &ca, &ca_key).unwrap();

    let dir = std::env::temp_dir().join(format!("ts-doh-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
    std::fs::write(dir.join("leaf.pem"), leaf.pem()).unwrap();
    std::fs::write(dir.join("leaf.key"), key.serialize_pem()).unwrap();
    let test = format!("{}::{name}", module_path!().split_once("::").unwrap().1);
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--nocapture"])
        .env(DIR, &dir)
        .env("TS_RS_EXTRA_CA_PEM", dir.join("ca.pem"))
        .output()
        .unwrap();
    drop(std::fs::remove_dir_all(&dir));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && text.contains("1 passed"),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    false
}

/// What the server does with a request.
#[derive(Clone, Copy, PartialEq)]
enum Reply {
    Answer,
    /// Answer after this time.
    After(Duration),
    Never,
    Status(u16),
    ContentType(&'static str),
    Body(usize),
    /// A header of this length.
    Header(usize),
}

/// What the server does with its open connections.
#[derive(Clone, Copy, PartialEq)]
enum Fate {
    Serve,
    /// Say that no new requests are taken, and finish the ones under way.
    GoAway,
    /// Keep the socket open and do nothing, as a host that lost its network.
    Freeze,
    Close,
}

struct Server {
    addr: SocketAddr,
    reply: Arc<Mutex<Reply>>,
    /// How long it waits before each TLS handshake, as on a long way.
    handshake: Arc<Mutex<Duration>>,
    /// For the connections that are open when it changes.
    fate: watch::Sender<Fate>,
    /// The HTTP version of each request.
    requests: Arc<Mutex<Vec<Version>>>,
    connections: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    /// The most requests under way at one time.
    most: Arc<AtomicUsize>,
    _tasks: JoinSet<()>,
}

impl Server {
    /// A server that offers `alpn` and, like Quad9, answers an HTTP/1.1 request with 505 if it
    /// offers HTTP/2.
    async fn start(alpn: &[&str]) -> Self {
        Self::start_with(alpn, &[&TLS12, &TLS13]).await
    }

    async fn start_with(alpn: &[&str], tls: &[&'static SupportedProtocolVersion]) -> Self {
        let dir = PathBuf::from(std::env::var_os(DIR).unwrap());
        let cert = CertificateDer::from_pem_file(dir.join("leaf.pem")).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(tls)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        let needs_h2 = alpn.contains(&"h2");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut server = Self {
            addr: listener.local_addr().unwrap(),
            reply: Arc::new(Mutex::new(Reply::Answer)),
            handshake: Arc::default(),
            fate: watch::channel(Fate::Serve).0,
            requests: Arc::default(),
            connections: Arc::default(),
            open: Arc::default(),
            most: Arc::default(),
            _tasks: JoinSet::new(),
        };
        let (reply, requests) = (server.reply.clone(), server.requests.clone());
        let handshake = server.handshake.clone();
        let (connections, open) = (server.connections.clone(), server.open.clone());
        let (fate, most) = (server.fate.clone(), server.most.clone());
        let under_way = Arc::new(AtomicUsize::new(0));
        server._tasks.spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                open.fetch_add(1, Ordering::SeqCst);
                let (acceptor, open) = (acceptor.clone(), open.clone());
                let mut fate = fate.subscribe();
                let (reply, requests) = (reply.clone(), requests.clone());
                let (under_way, most) = (under_way.clone(), most.clone());
                let service = service_fn(move |req: Request<Incoming>| {
                    let (reply, version) = (*reply.lock().unwrap(), req.version());
                    requests.lock().unwrap().push(version);
                    let now = under_way.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    let under_way = under_way.clone();
                    async move {
                        let refuse = needs_h2 && version != Version::HTTP_2;
                        let reply = if refuse { Reply::Status(505) } else { reply };
                        let answer = respond(req, reply).await;
                        under_way.fetch_sub(1, Ordering::SeqCst);
                        Ok::<_, Infallible>(answer)
                    }
                });
                let wait = *handshake.lock().unwrap();
                tasks.spawn(async move {
                    if !wait.is_zero() {
                        sleep(wait).await;
                    }
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        open.fetch_sub(1, Ordering::SeqCst);
                        return;
                    };
                    if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                        let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), service);
                        let mut conn = std::pin::pin!(conn);
                        loop {
                            tokio::select! {
                                _ = &mut conn => break,
                                changed = fate.changed() => {
                                    changed.unwrap();
                                    let now = *fate.borrow_and_update();
                                    match now {
                                        Fate::Serve => {}
                                        Fate::GoAway => conn.as_mut().graceful_shutdown(),
                                        Fate::Freeze => std::future::pending().await,
                                        Fate::Close => break,
                                    }
                                }
                            }
                        }
                    } else {
                        let conn = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), service);
                        drop(conn.await);
                    }
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        server
    }

    fn reply_with(&self, reply: Reply) {
        *self.reply.lock().unwrap() = reply;
    }

    /// How long new connections wait for their TLS handshake.
    fn delay_handshakes(&self, wait: Duration) {
        *self.handshake.lock().unwrap() = wait;
    }

    fn is_open(&self, connections: usize) -> bool {
        self.open.load(Ordering::SeqCst) == connections
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<Version> {
        self.requests.lock().unwrap().clone()
    }

    async fn until(&self, what: &str, done: impl Fn(&Self) -> bool) {
        timeout(Duration::from_secs(5), async {
            while !done(self) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(what);
    }
}

fn an_answer() -> Vec<u8> {
    let mut answer = a_query();
    answer[2] = 0x81;
    answer[3] = 0x80;
    answer
}

async fn respond(req: Request<Incoming>, reply: Reply) -> Response<Full<Bytes>> {
    assert_eq!(req.method(), "POST");
    assert_eq!(req.uri().path(), "/dns-query");
    assert_eq!(req.headers()["content-type"], DOH_MEDIA_TYPE);
    assert_eq!(req.headers()["accept"], DOH_MEDIA_TYPE);
    if req.version() == Version::HTTP_2 {
        assert_eq!(req.uri().scheme_str(), Some("https"));
        let authority = req.uri().authority().unwrap();
        assert!(
            ["127.0.0.1", BEHIND_PROXY].contains(&authority.host()),
            "{authority}"
        );
        assert!(!req.headers().contains_key("host"));
    }
    let query = req.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(query, a_query());
    let (mut status, mut content_type, mut body) = (200, DOH_MEDIA_TYPE, an_answer());
    let mut header = 0;
    match reply {
        Reply::Answer => {}
        Reply::After(delay) => sleep(delay).await,
        Reply::Never => std::future::pending().await,
        Reply::Status(code) => status = code,
        Reply::ContentType(other) => content_type = other,
        Reply::Body(len) => body.resize(len, 0),
        Reply::Header(len) => header = len,
    }
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("x-long", "a".repeat(header))
        .body(Full::new(body.into()))
        .unwrap()
}

/// Ask `server` as one query of a node whose earlier queries used the same `plan`.
async fn ask(up: &EncryptedUpstream, plan: &LivePlan) -> Result<Vec<u8>, EncryptedAttemptError> {
    let (answer, _) = ask_encrypted_upstream_with(None, up, &a_query(), plan).await?;
    Ok(answer)
}

/// A peer's question gets its answer through the exit proxy, and the next one uses the same tunnel.
#[tokio::test]
async fn an_exit_proxy_carries_the_questions_of_peers() {
    if !in_child("an_exit_proxy_carries_the_questions_of_peers") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialer = super::proxy_at(proxy.local_addr().unwrap());
    let mut tasks = JoinSet::new();
    let to = server.addr;
    tasks.spawn(async move {
        loop {
            let (mut client, _) = proxy.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(client.read_u8().await.unwrap());
            }
            let connect = format!("CONNECT {BEHIND_PROXY}:443 HTTP/1.1\r\n");
            assert!(head.starts_with(connect.as_bytes()));
            client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut server = tokio::net::TcpStream::connect(to).await.unwrap();
            tokio::spawn(async move {
                drop(tokio::io::copy_bidirectional(&mut client, &mut server).await);
            });
        }
    });
    let resolver = super::doh_resolver(&format!("https://{BEHIND_PROXY}/dns-query"), Vec::new());
    let own = Arc::new(DnsView {
        accept_dns: true,
        ..DnsView::default()
    });
    let view = own.for_peers(Some(&dialer));
    let (scheduled, _) = plan_scheduled_upstreams(Some(&view), std::slice::from_ref(&resolver));
    let UpstreamTarget::Encrypted(up) = &scheduled[0].target else {
        panic!("{scheduled:?}");
    };
    // What the actors publish knows nothing of the proxy.
    let live = watch::channel(own).1;
    let plan = LivePlan::replanned_by(view, live, move |now| {
        let (scheduled, _) = plan_scheduled_upstreams(Some(now), std::slice::from_ref(&resolver));
        (RecursivePlan::Udp(Vec::new()), scheduled)
    });
    for _ in 0..2 {
        assert_eq!(ask(up, &plan).await.unwrap(), an_answer());
    }
    assert_eq!((server.requests().len(), server.connections()), (2, 1));
}

/// Quad9 and CIRA refuse HTTP/1.1, so a query has to go over HTTP/2.
#[tokio::test]
async fn a_server_that_needs_http2_gets_it() {
    if !in_child("a_server_that_needs_http2_gets_it") {
        return;
    }
    let server = Server::start(&["h2", "http/1.1"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    let answer = ask(&up, &plan).await;
    assert_eq!(server.requests(), [Version::HTTP_2]);
    assert_eq!(answer.unwrap(), an_answer());
}

/// A server that chooses HTTP/1.1, or does not know ALPN, gets that. Each query has its own
/// connection.
#[tokio::test]
async fn a_server_without_http2_gets_http1() {
    if !in_child("a_server_without_http2_gets_http1") {
        return;
    }
    for alpn in [&["http/1.1"][..], &[]] {
        let server = Server::start(alpn).await;
        let (up, plan, _select) = host_plan(doh_at(server.addr));
        for _ in 0..2 {
            assert_eq!(ask(&up, &plan).await.unwrap(), an_answer());
        }
        assert_eq!(server.requests(), [Version::HTTP_11; 2]);
        // They do not wait for each other.
        server.delay_handshakes(Duration::from_millis(300));
        let start = Instant::now();
        let answers = futures::future::join_all((0..8).map(|_| ask(&up, &plan))).await;
        assert!(answers.iter().all(Result::is_ok));
        assert!(start.elapsed() < Duration::from_millis(1500));
    }
}

/// Queries share one connection, also when they start together. Never more than 100 are under way
/// on it.
#[tokio::test]
async fn queries_share_one_connection() {
    if !in_child("queries_share_one_connection") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    server.reply_with(Reply::After(Duration::from_millis(200)));
    let answers = futures::future::join_all((0..150).map(|_| ask(&up, &plan))).await;
    assert!(answers.iter().all(Result::is_ok));
    server.reply_with(Reply::Answer);
    ask(&up, &plan).await.unwrap();
    assert_eq!(server.requests().len(), 151);
    assert_eq!(server.connections(), 1);
    assert_eq!(server.most.load(Ordering::SeqCst), 100);
}

/// A GOAWAY lets the query under way finish, and the next one gets a new connection.
#[tokio::test]
async fn a_goaway_moves_new_queries_to_a_new_connection() {
    if !in_child("a_goaway_moves_new_queries_to_a_new_connection") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    server.reply_with(Reply::After(Duration::from_millis(500)));
    let under_way = ask(&up, &plan);
    let then = async {
        server.until("a request", |s| s.requests().len() == 1).await;
        server.reply_with(Reply::Answer);
        server.fate.send_replace(Fate::GoAway);
        // Both right behind the GOAWAY and after it has arrived.
        ask(&up, &plan).await.unwrap();
        ask(&up, &plan).await.unwrap();
    };
    let (first, ()) = tokio::join!(under_way, then);
    assert_eq!(first.unwrap(), an_answer());
    assert_eq!(server.connections(), 2);
}

/// A kept connection can be dead: closed by the server, or silent because the network is gone. The
/// query goes out once more on a new one, in time.
#[tokio::test]
async fn a_dead_kept_connection_is_replaced() {
    if !in_child("a_dead_kept_connection_is_replaced") {
        return;
    }
    for fate in [Fate::Close, Fate::Freeze] {
        let server = Server::start(&["h2"]).await;
        let (up, plan, _select) = host_plan(doh_at(server.addr));
        ask(&up, &plan).await.unwrap();
        server.fate.send_replace(fate);
        // Give a frozen connection the time to stop.
        sleep(Duration::from_millis(50)).await;
        assert_eq!(ask(&up, &plan).await.unwrap(), an_answer());
        assert_eq!(server.connections(), 2);
    }
}

/// The retry is only one, and a query to a live server that is slow is not sent again.
#[tokio::test]
async fn a_query_is_sent_at_most_twice_and_ends_in_time() {
    if !in_child("a_query_is_sent_at_most_twice_and_ends_in_time") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    ask(&up, &plan).await.unwrap();
    server.reply_with(Reply::Never);
    let start = Instant::now();
    ask(&up, &plan).await.unwrap_err();
    let took = start.elapsed();
    assert!(took >= DOH_QUERY_TIMEOUT && took < DOH_QUERY_TIMEOUT + Duration::from_secs(1));
    assert_eq!((server.requests().len(), server.connections()), (2, 1));

    // Both the kept connection and its replacement die with the query on them.
    let kill = async {
        for requests in [3, 4] {
            server
                .until("a request", |s| s.requests().len() == requests)
                .await;
            server.fate.send_replace(Fate::Close);
        }
    };
    let (answer, ()) = tokio::join!(ask(&up, &plan), kill);
    answer.unwrap_err();
    assert_eq!((server.requests().len(), server.connections()), (4, 2));
}

/// The checks of the answer are those of HTTP/1.1, and an answer that fails them costs no
/// connection.
#[tokio::test]
async fn a_bad_http2_response_is_refused() {
    if !in_child("a_bad_http2_response_is_refused") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    server.reply_with(Reply::Body(MAX_DOH_RESPONSE));
    assert_eq!(ask(&up, &plan).await.unwrap().len(), MAX_DOH_RESPONSE);
    for (reply, server_failure) in [
        (Reply::Status(502), true),
        (Reply::Status(404), false),
        (Reply::ContentType("text/html"), false),
        (Reply::Body(MAX_DOH_RESPONSE + 1), false),
    ] {
        server.reply_with(reply);
        let error = ask(&up, &plan).await.unwrap_err();
        let found = matches!(error, EncryptedAttemptError::ServerFailure);
        assert_eq!(found, server_failure, "{error:?}");
    }
    assert_eq!((server.requests().len(), server.connections()), (5, 1));
}

/// The header block has the limit that it has over HTTP/1.1.
#[tokio::test]
async fn a_long_http2_header_is_refused() {
    if !in_child("a_long_http2_header_is_refused") {
        return;
    }
    for (header, fits) in [
        (MAX_DOH_HEADER_BYTES - 1024, true),
        (MAX_DOH_HEADER_BYTES, false),
    ] {
        let server = Server::start(&["h2"]).await;
        let (up, plan, _select) = host_plan(doh_at(server.addr));
        server.reply_with(Reply::Header(header));
        assert_eq!(ask(&up, &plan).await.is_ok(), fits, "{header}");
        assert_eq!(server.requests().len(), 1);
    }
}

/// Go offers nothing older than TLS 1.3. The query does not go out.
#[tokio::test]
async fn a_server_without_tls_1_3_is_not_asked() {
    if !in_child("a_server_without_tls_1_3_is_not_asked") {
        return;
    }
    for alpn in [&["h2"][..], &["http/1.1"]] {
        let server = Server::start_with(alpn, &[&TLS12]).await;
        let (up, plan, _select) = host_plan(doh_at(server.addr));
        ask(&up, &plan).await.unwrap_err();
        assert_eq!((server.requests().len(), server.connections()), (0, 1));
    }
}

const NEVER: Duration = Duration::from_secs(3600);

/// The first query gets no TLS handshake. The next one does not wait for it until both fail, and its
/// connection serves the first one too.
#[tokio::test]
async fn a_dial_that_hangs_does_not_hold_up_other_queries() {
    if !in_child("a_dial_that_hangs_does_not_hold_up_other_queries") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    server.delay_handshakes(NEVER);
    let second = async {
        server.until("a dial", |s| s.connections() == 1).await;
        server.delay_handshakes(Duration::ZERO);
        let start = Instant::now();
        let answer = ask(&up, &plan).await;
        (answer, start.elapsed())
    };
    let (first, (second, took)) = tokio::join!(ask(&up, &plan), second);
    assert_eq!(second.unwrap(), an_answer());
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(first.unwrap(), an_answer());
    ask(&up, &plan).await.unwrap();
    assert_eq!((server.requests().len(), server.connections()), (3, 2));
}

/// Two queries dial. The first connection that is ready serves both and stays, the other one closes.
#[tokio::test]
async fn a_surplus_connection_closes() {
    if !in_child("a_surplus_connection_closes") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    server.delay_handshakes(Duration::from_millis(1500));
    let second = async {
        server.until("a dial", |s| s.connections() == 1).await;
        ask(&up, &plan).await
    };
    let (first, second) = tokio::join!(ask(&up, &plan), second);
    first.unwrap();
    second.unwrap();
    assert_eq!(server.connections(), 2);
    server.until("one closes", |s| s.is_open(1)).await;
    ask(&up, &plan).await.unwrap();
    assert_eq!((server.requests().len(), server.connections()), (3, 2));
}

/// Run `work` until `done` while the clock stands still, so that no timeout can help it.
async fn without_time(work: impl Future, done: impl Fn() -> bool) {
    tokio::time::pause();
    let mut work = std::pin::pin!(work);
    let start = std::time::Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "it waits for a timeout"
        );
        drop(futures::poll!(&mut work));
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
}

/// A query that ends while it opens a connection leaves its turn to the next one at once.
#[tokio::test]
async fn a_cancelled_dial_makes_room_for_the_next() {
    if !in_child("a_cancelled_dial_makes_room_for_the_next") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    server.delay_handshakes(NEVER);
    let mut first = Box::pin(ask(&up, &plan));
    tokio::select! {
        _ = &mut first => panic!("no handshake, no answer"),
        () = server.until("a dial", |s| s.connections() == 1) => {}
    }
    let mut second = Box::pin(ask(&up, &plan));
    timeout(Duration::from_millis(20), &mut second)
        .await
        .unwrap_err();
    assert_eq!(server.connections(), 1, "it waits for the first");
    server.delay_handshakes(Duration::ZERO);
    drop(first);
    without_time(&mut second, || server.requests().len() == 1).await;
    assert_eq!(second.await.unwrap(), an_answer());
}

/// Queries that waited for the first connection to a server learn from it that the server has only
/// HTTP/1.1. They then all dial at once.
#[tokio::test]
async fn queries_that_wait_for_an_http1_server_go_out_together() {
    if !in_child("queries_that_wait_for_an_http1_server_go_out_together") {
        return;
    }
    let server = Server::start(&["http/1.1"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    server.delay_handshakes(Duration::from_millis(50));
    let mut queries = Box::pin(futures::future::join_all((0..8).map(|_| ask(&up, &plan))));
    let first = async {
        server.until("a dial", |s| s.connections() >= 1).await;
        server.delay_handshakes(NEVER);
        server.until("a request", |s| s.requests().len() == 1).await;
    };
    tokio::select! {
        _ = &mut queries => panic!("most get no handshake"),
        () = first => {}
    }
    without_time(queries, || server.connections() == 8).await;
}

/// The host moves to another network. No query uses the old connection, and one that is under way on
/// it, or still dials, goes out again, but only once.
#[tokio::test]
async fn a_change_of_network_ends_the_old_connections() {
    if !in_child("a_change_of_network_ends_the_old_connections") {
        return;
    }
    // Between queries.
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    let connections = &plan.view().doh_connections;
    ask(&up, &plan).await.unwrap();
    connections.network_changed();
    server.until("the old one closes", |s| s.is_open(0)).await;
    ask(&up, &plan).await.unwrap();
    assert_eq!((server.requests().len(), server.connections()), (2, 2));

    // During one, on an old connection and, with HTTP/1.1, on a new one.
    for alpn in ["h2", "http/1.1"] {
        let server = Server::start(&[alpn]).await;
        let (up, plan, _select) = host_plan(doh_at(server.addr));
        let connections = &plan.view().doh_connections;
        ask(&up, &plan).await.unwrap();
        server.reply_with(Reply::Never);
        let change = async {
            server.until("a request", |s| s.requests().len() == 2).await;
            server.reply_with(Reply::Answer);
            connections.network_changed();
        };
        let (answer, ()) = tokio::join!(ask(&up, &plan), change);
        assert_eq!(answer.unwrap(), an_answer());
        assert_eq!(server.requests().len(), 3);

        server.reply_with(Reply::Never);
        let changes = async {
            for requests in [4, 5] {
                let sent = |s: &Server| s.requests().len() == requests;
                server.until("a request", sent).await;
                connections.network_changed();
            }
        };
        let start = Instant::now();
        let (answer, ()) = tokio::join!(ask(&up, &plan), changes);
        answer.unwrap_err();
        assert!(start.elapsed() < DOH_QUERY_TIMEOUT);
        assert_eq!(server.requests().len(), 5);
    }

    // During a dial.
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    server.delay_handshakes(NEVER);
    let change = async {
        server.until("a dial", |s| s.connections() == 1).await;
        server.delay_handshakes(Duration::ZERO);
        plan.view().doh_connections.network_changed();
    };
    let (answer, ()) = tokio::join!(ask(&up, &plan), change);
    assert_eq!(answer.unwrap(), an_answer());
    assert_eq!((server.requests().len(), server.connections()), (1, 2));
}

/// Without queries the connection closes after 10 seconds, as in Go.
#[tokio::test]
async fn an_idle_connection_closes() {
    if !in_child("an_idle_connection_closes") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, _select) = host_plan(doh_at(server.addr));
    ask(&up, &plan).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(9)).await;
    tokio::time::resume();
    sleep(Duration::from_millis(50)).await;
    assert!(server.is_open(1));
    ask(&up, &plan).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(9)).await;
    tokio::time::resume();
    sleep(Duration::from_millis(50)).await;
    assert!(server.is_open(1), "the second query was 9 seconds ago");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    server.until("it closes", |s| s.is_open(0)).await;
    ask(&up, &plan).await.unwrap();
    assert_eq!(server.connections(), 2);
}

/// A connection that was opened from the host is not used once an exit node is selected.
#[tokio::test]
async fn a_kept_host_connection_is_not_used_with_an_exit_node() {
    if !in_child("a_kept_host_connection_is_not_used_with_an_exit_node") {
        return;
    }
    let server = Server::start(&["h2"]).await;
    let (up, plan, select) = host_plan(doh_at(server.addr));
    ask(&up, &plan).await.unwrap();
    select.send_replace(some_exit_node());
    ask(&up, &plan).await.unwrap_err();
    assert_eq!((server.requests().len(), server.connections()), (1, 1));
}

/// The servers that refuse HTTP/1.1, over the internet.
#[tokio::test]
async fn quad9_and_cira_answer() {
    if !ts_test_util::run_net_tests() {
        return;
    }
    for server in ["9.9.9.9", "149.112.121.10"] {
        let (url, _) = doh_endpoint_from_ip(server.parse().unwrap()).unwrap();
        // One address, so that the test does not depend on IPv6.
        let (mut up, plan, _select) = host_plan(super::doh_resolver(&url, Vec::new()));
        up.dial_addrs.retain(|to| to.addr.is_ipv4());
        for _ in 0..2 {
            let answer = ask(&up, &plan).await.unwrap();
            assert_eq!(response_rcode(&answer), Some(0), "{url}");
        }
    }
}

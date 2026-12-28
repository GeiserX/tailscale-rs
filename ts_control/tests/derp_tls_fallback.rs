//! Integration tests for DERP region TLS fallback across servers.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use crypto_box::aead::Aead as _;
use ring::digest::{SHA256, digest};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::ring::default_provider,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    },
    server::TlsStream,
};
use ts_derp::{
    Client, IpUsage, ServerConnInfo, TlsValidationConfig,
    dial::{Error as DialError, TLS_FALLBACK_DELAY, dial_region_tls},
    frame::{FrameType, Magic},
};
use ts_keys::NodeKeyPair;

struct SelfSignedServer {
    addr: SocketAddr,
    pin: [u8; 32],
    accepts: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for SelfSignedServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_tls_server_with_delay(delay: Duration) -> SelfSignedServer {
    start_server(delay, async |mut tls: TlsStream<TcpStream>| {
        drop(tls.shutdown().await);
    })
    .await
}

/// A server that starts TLS after `delay` and then does `serve`.
async fn start_server<F>(
    delay: Duration,
    serve: impl Fn(TlsStream<TcpStream>) -> F + Clone + Send + 'static,
) -> SelfSignedServer
where
    F: Future<Output = ()> + Send + 'static,
{
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert_der: CertificateDer<'static> = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let pin: [u8; 32] = digest(&SHA256, cert_der.as_ref())
        .as_ref()
        .try_into()
        .unwrap();

    let server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let (acceptor, serve) = (acceptor.clone(), serve.clone());
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if let Ok(tls) = acceptor.accept(stream).await {
                    serve(tls).await;
                }
            });
        }
    });
    SelfSignedServer {
        addr,
        pin,
        accepts,
        task,
    }
}

async fn start_tls_server() -> SelfSignedServer {
    start_tls_server_with_delay(Duration::ZERO).await
}

async fn start_hanging_tls_server() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
    });
    (addr, accepts, task)
}

fn pinned_server(addr: SocketAddr, pin: [u8; 32]) -> ServerConnInfo {
    ServerConnInfo {
        hostname: "127.0.0.1".to_owned(),
        ipv4: IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
        ipv6: IpUsage::Disable,
        tls_validation_config: TlsValidationConfig::SelfSigned { sha256: pin },
        https_port: addr.port(),
        stun_port: None,
        stun_only: false,
        supports_port_80: false,
    }
}

#[tokio::test]
async fn first_server_wrong_pin_falls_back_to_healthy_second() {
    let s1 = start_tls_server().await;
    let s2 = start_tls_server().await;

    let info1 = pinned_server(s1.addr, [0xAB; 32]);
    let info2 = pinned_server(s2.addr, s2.pin);

    let start = tokio::time::Instant::now();
    let (_tls, server, remote) =
        tokio::time::timeout(Duration::from_secs(10), dial_region_tls([&info1, &info2]))
            .await
            .expect("dial must finish in time")
            .expect("healthy second server must succeed")
            .expect("must connect to second server");

    assert!(
        start.elapsed() < TLS_FALLBACK_DELAY,
        "immediate TLS failure must start second server without waiting TLS_FALLBACK_DELAY"
    );
    assert_eq!(server.https_port, s2.addr.port());
    assert_eq!(remote, s2.addr);
    assert_eq!(s1.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(s2.accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn first_server_hangs_in_tls_falls_back_to_healthy_second() {
    let (hang_addr, hang_accepts, hang_task) = start_hanging_tls_server().await;
    let s2 = start_tls_server().await;

    let info1 = pinned_server(hang_addr, [0xCD; 32]);
    let info2 = pinned_server(s2.addr, s2.pin);

    let (_tls, server, remote) =
        tokio::time::timeout(Duration::from_secs(10), dial_region_tls([&info1, &info2]))
            .await
            .expect("hanging first server must fall back after TLS_FALLBACK_DELAY")
            .expect("healthy second server must succeed")
            .expect("must connect to second server");

    hang_task.abort();
    assert_eq!(server.https_port, s2.addr.port());
    assert_eq!(remote, s2.addr);
    assert_eq!(hang_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(s2.accepts.load(Ordering::SeqCst), 1);
}

/// A single slow TLS server that answers after `TLS_FALLBACK_DELAY` (3.5 s > 3 s) must still
/// succeed instead of being cut off at 3 s.
#[tokio::test]
async fn slow_tls_server_succeeds_past_fallback_delay() {
    let slow = start_tls_server_with_delay(Duration::from_millis(3500)).await;
    let info = pinned_server(slow.addr, slow.pin);

    let (_tls, server, remote) =
        tokio::time::timeout(Duration::from_secs(10), dial_region_tls([&info]))
            .await
            .expect("slow server must succeed within caller timeout")
            .expect("slow server must not be cut off at TLS_FALLBACK_DELAY")
            .expect("must connect");

    assert_eq!(server.https_port, slow.addr.port());
    assert_eq!(remote, slow.addr);
    assert_eq!(slow.accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn both_servers_refused_returns_tls_error_not_none() {
    let s1 = start_tls_server().await;
    let s2 = start_tls_server().await;

    // Both servers have wrong pins: both are tried once and the TLS error is returned.
    let info1 = pinned_server(s1.addr, [0x11; 32]);
    let info2 = pinned_server(s2.addr, [0x22; 32]);
    let res = tokio::time::timeout(Duration::from_secs(10), dial_region_tls([&info1, &info2]))
        .await
        .expect("dial must finish in time");
    assert!(matches!(res, Err(DialError::Io)));
    assert_eq!(s1.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(s2.accepts.load(Ordering::SeqCst), 1);

    // First server fails TLS (wrong pin), second server refuses TCP: TLS error is kept
    // rather than falling back to Ok(None) ("no server").
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let info_closed = pinned_server(closed_addr, [0x33; 32]);
    let res2 = tokio::time::timeout(
        Duration::from_secs(10),
        dial_region_tls([&info1, &info_closed]),
    )
    .await
    .expect("dial must finish in time");
    assert!(matches!(res2, Err(DialError::Io)));
}

#[tokio::test]
async fn only_stun_only_servers_are_never_dialed() {
    let s1 = start_tls_server().await;
    let s2 = start_tls_server().await;

    let mut info1 = pinned_server(s1.addr, s1.pin);
    info1.stun_only = true;
    let mut info2 = pinned_server(s2.addr, s2.pin);
    info2.stun_only = true;

    let res = dial_region_tls([&info1, &info2]).await;
    assert!(matches!(res, Ok(None)));
    assert_eq!(s1.accepts.load(Ordering::SeqCst), 0);
    assert_eq!(s2.accepts.load(Ordering::SeqCst), 0);
}

/// What a fake DERP server does once TLS is up.
#[derive(Clone, Copy, PartialEq)]
enum Derp {
    /// Complete the handshake and keep the connection.
    Works,
    /// Answer the upgrade with an error.
    RefusesUpgrade,
    /// Upgrade, then close without a server key.
    ClosesBeforeKey,
    /// Never answer the upgrade.
    HangsInUpgrade,
    /// Upgrade, then never send a server key.
    HangsBeforeKey,
}

/// What the clients of a fake DERP server did.
#[derive(Default)]
struct Seen {
    /// Client infos that arrived: sessions registered here.
    registered: AtomicUsize,
    /// Connections that the client closed.
    closed: AtomicUsize,
}

async fn start_derp(delay: Duration, derp: Derp) -> (SelfSignedServer, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let seen_bg = Arc::clone(&seen);
    let server = start_server(delay, move |tls| {
        let seen = Arc::clone(&seen_bg);
        async move {
            // An error is the client hanging up.
            drop(serve_derp(tls, derp, &seen).await);
        }
    })
    .await;
    (server, seen)
}

async fn serve_derp(mut tls: TlsStream<TcpStream>, derp: Derp, seen: &Seen) -> std::io::Result<()> {
    let frame = |typ: FrameType, body: &[u8]| {
        [&[typ as u8][..], &(body.len() as u32).to_be_bytes(), body].concat()
    };

    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tls.read_u8().await?);
    }
    if derp == Derp::RefusesUpgrade {
        tls.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return tls.shutdown().await;
    }
    if derp != Derp::HangsInUpgrade {
        tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
        )
        .await?;
        tls.flush().await?;
    }
    if derp == Derp::ClosesBeforeKey {
        return tls.shutdown().await;
    }

    if derp == Derp::Works {
        let key = NodeKeyPair::new();
        let hello = [Magic::MAGIC.as_ref(), &key.public.to_bytes()[..]].concat();
        tls.write_all(&frame(FrameType::ServerKey, &hello)).await?;
        tls.flush().await?;

        let typ = tls.read_u8().await?;
        assert_eq!(typ, FrameType::ClientInfo as u8);
        let mut info = vec![0; tls.read_u32().await? as usize];
        tls.read_exact(&mut info).await?;
        seen.registered.fetch_add(1, Ordering::SeqCst);

        let client = crypto_box::PublicKey::from_slice(&info[..32]).unwrap();
        let nonce = [7; 24];
        let sealed = crypto_box::SalsaBox::new(&client, &key.private.into())
            .encrypt(&nonce.into(), br#"{"version":2}"#.as_slice())
            .unwrap();
        tls.write_all(&frame(
            FrameType::ServerInfo,
            &[&nonce[..], &sealed].concat(),
        ))
        .await?;
        tls.flush().await?;
    }

    // A client that this server did not get to answer must send nothing more, and hang up.
    let mut rest = Vec::new();
    tls.read_to_end(&mut rest).await.ok();
    assert!(rest.is_empty(), "unexpected data from the client: {rest:?}");
    seen.closed.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

async fn connect(region: &[ServerConnInfo]) -> Result<ts_derp::DefaultClient, ts_derp::Error> {
    tokio::time::timeout(
        Duration::from_secs(20),
        Client::connect(region, &NodeKeyPair::new()),
    )
    .await
    .expect("the connect has its own limit of 10 s")
}

/// The first server needs longer than `TLS_FALLBACK_DELAY` for TLS but works. The second one is
/// quick with TLS and then fails. The attempt must go on to the first.
#[tokio::test]
async fn a_server_that_fails_after_tls_does_not_end_the_attempt_of_a_slow_one() {
    for broken in [Derp::RefusesUpgrade, Derp::ClosesBeforeKey] {
        let (slow, slow_seen) = start_derp(Duration::from_millis(3500), Derp::Works).await;
        let (quick, _) = start_derp(Duration::ZERO, broken).await;

        let client = connect(&[
            pinned_server(slow.addr, slow.pin),
            pinned_server(quick.addr, quick.pin),
        ])
        .await
        .expect("the slow server works");

        assert_eq!(slow_seen.registered.load(Ordering::SeqCst), 1);
        assert_eq!(slow.accepts.load(Ordering::SeqCst), 1);
        assert_eq!(quick.accepts.load(Ordering::SeqCst), 1);
        drop(client);
    }
}

/// A first server that fails after TLS makes the next one start at once, as one that fails in TLS.
#[tokio::test]
async fn a_server_that_fails_after_tls_makes_the_next_one_start_at_once() {
    let (broken, _) = start_derp(Duration::ZERO, Derp::RefusesUpgrade).await;
    let (good, good_seen) = start_derp(Duration::ZERO, Derp::Works).await;

    let start = tokio::time::Instant::now();
    let client = connect(&[
        pinned_server(broken.addr, broken.pin),
        pinned_server(good.addr, good.pin),
    ])
    .await
    .expect("the second server works");

    assert!(start.elapsed() < TLS_FALLBACK_DELAY);
    assert_eq!(good_seen.registered.load(Ordering::SeqCst), 1);
    assert_eq!(broken.accepts.load(Ordering::SeqCst), 1);
    drop(client);
}

/// A server that hangs after TLS loses to the next one. Its connection closes, and the node never
/// registers there: one node key must not have two sessions in a region.
#[tokio::test]
async fn a_server_that_hangs_after_tls_loses_and_gets_no_client_info() {
    for hangs in [Derp::HangsInUpgrade, Derp::HangsBeforeKey] {
        let (hung, hung_seen) = start_derp(Duration::ZERO, hangs).await;
        let (good, good_seen) = start_derp(Duration::ZERO, Derp::Works).await;

        let client = connect(&[
            pinned_server(hung.addr, hung.pin),
            pinned_server(good.addr, good.pin),
        ])
        .await
        .expect("the second server works");

        assert_eq!(good_seen.registered.load(Ordering::SeqCst), 1);
        tokio::time::timeout(Duration::from_secs(5), async {
            while hung_seen.closed.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the connection of the loser must close without any more data");
        assert_eq!(good_seen.closed.load(Ordering::SeqCst), 0);
        drop(client);
    }
}

/// Two healthy servers: the first one is used, and the second one is never dialed.
#[tokio::test]
async fn a_healthy_first_server_is_the_only_one_dialed() {
    let (first, first_seen) = start_derp(Duration::ZERO, Derp::Works).await;
    let (second, _) = start_derp(Duration::ZERO, Derp::Works).await;

    let client = connect(&[
        pinned_server(first.addr, first.pin),
        pinned_server(second.addr, second.pin),
    ])
    .await
    .expect("the first server works");

    assert_eq!(first_seen.registered.load(Ordering::SeqCst), 1);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 0);
    drop(client);
}

/// The error of a region whose only server refuses the upgrade names that, not the TLS dial.
#[tokio::test]
async fn a_failure_after_tls_keeps_its_own_error() {
    let (broken, _) = start_derp(Duration::ZERO, Derp::RefusesUpgrade).await;
    let error = connect(&[pinned_server(broken.addr, broken.pin)])
        .await
        .expect_err("the only server refuses the upgrade");
    assert!(!error.to_string().contains("TLS dial failed"), "{error}");
}

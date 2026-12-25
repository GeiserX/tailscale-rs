//! Integration tests for DERP region TLS fallback across servers.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ring::digest::{SHA256, digest};
use tokio::{io::AsyncWriteExt as _, net::TcpListener};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::ring::default_provider,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    },
};
use ts_derp::{
    IpUsage, ServerConnInfo, TlsValidationConfig,
    dial::{Error as DialError, TLS_FALLBACK_DELAY, dial_region_tls},
};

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
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    drop(tls.shutdown().await);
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

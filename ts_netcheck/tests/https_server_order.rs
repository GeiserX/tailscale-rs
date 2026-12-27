//! Which server of a region the HTTPS probe measures.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use sha2::{Digest as _, Sha256};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::ring::default_provider,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    },
};
use ts_derp::{IpUsage, ServerConnInfo, TlsValidationConfig, dial::TLS_FALLBACK_DELAY};
use ts_netcheck::measure_https_latency;

/// A server that waits for `tls_delay` before each TLS handshake and answers every request with
/// `status`. Also returns how many connections it accepted.
async fn start_server(
    tls_delay: Duration,
    status: &'static str,
) -> (ServerConnInfo, Arc<AtomicUsize>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let sha256 = Sha256::digest(cert_der.as_ref()).into();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                tokio::time::sleep(tls_delay).await;
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut tls = BufReader::new(tls);
                let mut line = String::new();
                while tls.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                    if line == "\r\n" {
                        let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                        if tls.write_all(answer.as_bytes()).await.is_err()
                            || tls.flush().await.is_err()
                        {
                            return;
                        }
                    }
                    line.clear();
                }
            });
        }
    });

    let server = ServerConnInfo {
        hostname: "127.0.0.1".to_owned(),
        ipv4: IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
        ipv6: IpUsage::Disable,
        tls_validation_config: TlsValidationConfig::SelfSigned { sha256 },
        https_port: addr.port(),
        stun_port: None,
        stun_only: false,
        supports_port_80: false,
    };
    (server, accepts)
}

/// Go measures the first server that accepts TCP, however long its TLS handshake takes
/// (`net/netcheck/netcheck.go:1161`, `derp/derphttp/derphttp_client.go:713-733,760-780`). A second
/// server that finishes TLS earlier must not take its place, or the region is lost when that one
/// cannot serve.
#[tokio::test]
async fn a_slow_first_server_is_measured_and_not_replaced() {
    let slow = TLS_FALLBACK_DELAY + Duration::from_millis(500);
    let (first, _) = start_server(slow, "200 OK").await;
    let (second, second_accepts) = start_server(Duration::ZERO, "503 Service Unavailable").await;

    let measured = tokio::time::timeout(
        Duration::from_secs(10),
        measure_https_latency([&first, &second], Default::default()),
    )
    .await
    .expect("the probe must end");

    let (_, server, _) = measured.expect("the first server can be measured");
    assert_eq!(server.https_port, first.https_port);
    assert_eq!(second_accepts.load(Ordering::SeqCst), 0);
}

/// A first server that cannot be measured leaves the region to the next one.
#[tokio::test]
async fn the_next_server_is_measured_after_a_failure() {
    let (first, _) = start_server(Duration::ZERO, "503 Service Unavailable").await;
    let (second, _) = start_server(Duration::ZERO, "200 OK").await;

    let (_, server, _) = tokio::time::timeout(
        Duration::from_secs(10),
        measure_https_latency([&first, &second], Default::default()),
    )
    .await
    .expect("the probe must end")
    .expect("the second server can be measured");
    assert_eq!(server.https_port, second.https_port);
}

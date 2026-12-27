//! Paused-clock integration tests for the control-plane connection handshake time limit.

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::Full;
use noise_protocol::{CipherState, HandshakeStateBuilder, patterns::noise_ik};
use noise_rust_crypto::{Blake2s, X25519, sensitive::Sensitive};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, duplex},
    net::TcpListener,
    time::{Instant, sleep},
};
use ts_control::complete_connection;
use ts_control_noise::ChaCha20Poly1305BigEndian;
use ts_http_util::{ClientExt as _, ResponseExt as _};
use ts_keys::MachineKeyPair;
use url::Url;
use zeroize::Zeroizing;

async fn records<S: AsyncRead + AsyncWrite + Unpin>(
    conn: S,
    plain: tokio::io::DuplexStream,
    mut from_client: CipherState<ChaCha20Poly1305BigEndian>,
    mut to_client: CipherState<ChaCha20Poly1305BigEndian>,
) {
    let (mut conn_rx, mut conn_tx) = tokio::io::split(conn);
    let (mut plain_rx, mut plain_tx) = tokio::io::split(plain);
    let receive = async {
        loop {
            let mut header = [0u8; 3];
            conn_rx.read_exact(&mut header).await?;
            let mut record = vec![0u8; u16::from_be_bytes([header[1], header[2]]).into()];
            conn_rx.read_exact(&mut record).await?;
            let data = from_client.decrypt_vec(&record).expect("valid record");
            plain_tx.write_all(&data).await?;
        }
        #[allow(unreachable_code)]
        std::io::Result::Ok(())
    };
    let send = async {
        let mut buf = [0u8; 4096];
        loop {
            let n = plain_rx.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let enc = to_client.encrypt_vec(&buf[..n]);
            let len = (enc.len() as u16).to_be_bytes();
            conn_tx.write_all(&[4, len[0], len[1]]).await?;
            conn_tx.write_all(&enc).await?;
        }
        std::io::Result::Ok(())
    };
    let _ended: (std::io::Result<()>, std::io::Result<()>) = tokio::join!(receive, send);
}

async fn respond_ok() -> Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
    Ok(hyper::Response::new(Full::new(Bytes::from_static(b"ok"))))
}

async fn serve_slow_upgrade(
    mut stream: tokio::io::DuplexStream,
    control_keys: MachineKeyPair,
    handshake_started: tokio::sync::oneshot::Sender<Instant>,
) {
    let mut reader = BufReader::new(&mut stream);
    let mut head = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap();
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        head.push_str(&line);
    }

    // Pause time once `/key` has finished and all remaining I/O runs over in-memory `duplex`,
    // so paused-clock auto-advance never races the loopback `/key` socket.
    tokio::time::pause();
    let _ = handshake_started.send(Instant::now());

    // Slow but within the 10 s handshake limit: 2 s before 101, 2 s before Noise header,
    // 2 s before Noise body, 1 s before HTTP/2 SETTINGS = 7 s total.
    sleep(Duration::from_secs(2)).await;

    let init = head
        .lines()
        .filter_map(|l| l.split_once(": "))
        .find(|(name, _)| name.eq_ignore_ascii_case("x-tailscale-handshake"))
        .map(|(_, value)| STANDARD.decode(value.trim()).unwrap())
        .expect("x-tailscale-handshake header");
    let version = u16::from_be_bytes([init[0], init[1]]);
    let prologue = format!("Tailscale Control Protocol v{version}");
    let mut noise = HandshakeStateBuilder::<X25519>::new();
    noise.set_pattern(noise_ik());
    noise.set_is_initiator(false);
    noise.set_prologue(prologue.as_bytes());
    noise.set_s(Sensitive::from(Zeroizing::from(
        control_keys.private.to_bytes(),
    )));
    let mut noise = noise.build_handshake_state::<ChaCha20Poly1305BigEndian, Blake2s>();
    noise.read_message_vec(&init[5..]).unwrap();
    let message = noise.write_message_vec(&[]).unwrap();

    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\n\
              Upgrade: tailscale-control-protocol\r\n\
              Connection: upgrade\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();

    sleep(Duration::from_secs(2)).await;
    stream
        .write_all(&[2, 0, message.len() as u8])
        .await
        .unwrap();
    stream.flush().await.unwrap();

    sleep(Duration::from_secs(2)).await;
    stream.write_all(&message).await.unwrap();
    stream.flush().await.unwrap();

    sleep(Duration::from_secs(1)).await;

    let (from_client, to_client) = noise.get_ciphers();
    let (plain, http) = duplex(1 << 16);
    tokio::spawn(records(stream, plain, from_client, to_client));
    let service = hyper::service::service_fn(|_req| respond_ok());
    drop(
        hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(hyper_util::rt::TokioIo::new(http), service)
            .await,
    );
}

/// A slow but working server that completes the HTTP upgrade, Noise handshake, and HTTP/2 setup
/// within the 10 s limit succeeds, and the handshake limit never cuts off the live connection
/// afterward.
#[tokio::test]
async fn slow_server_within_limit_succeeds_and_connection_outlives_handshake_limit() {
    let key_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/", key_listener.local_addr().unwrap())).unwrap();
    let control_keys = MachineKeyPair::new();
    let pub_key = control_keys.public;
    let key_server = tokio::spawn(async move {
        let (mut stream, _) = key_listener.accept().await.unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        let body = format!(r#"{{"legacyPublicKey":"{pub_key}","publicKey":"{pub_key}"}}"#);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    });

    let (client_io, server_io) = duplex(1 << 16);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let upgrade_server = tokio::spawn(serve_slow_upgrade(server_io, control_keys, started_tx));

    let machine_keys = MachineKeyPair::new();
    let h2 = complete_connection(&url, &machine_keys, client_io, true)
        .await
        .expect("slow server within the handshake limit must succeed");
    let started = started_rx.await.unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(7) && elapsed < Duration::from_secs(10),
        "expected ~7s slow handshake within the 10s limit, got {elapsed:?}"
    );

    // Well past the 10 s handshake limit, the connection still carries a request and its answer.
    sleep(Duration::from_secs(30)).await;
    let response = tokio::time::timeout(Duration::from_secs(5), h2.get(&url, None))
        .await
        .expect("the live connection must still answer")
        .expect("the live connection must still take a request");
    let body = response.collect_bytes_limited(16).await.unwrap();
    assert_eq!(body.as_ref(), b"ok");
    key_server.abort();
    upgrade_server.abort();
}

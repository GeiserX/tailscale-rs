//! `Server::listen_tls`, `listen_funnel`, `listen_service` and `up` wait until the node is up, as
//! Go's do, against a control server on 127.0.0.1.
#![cfg(feature = "tsnet")]

use std::{
    convert::Infallible,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use http_body_util::BodyExt as _;
use hyper::{
    Request, Response,
    body::{Body, Bytes, Frame, Incoming},
};
use noise_protocol::{CipherState, DH, HandshakeStateBuilder, U8Array as _, patterns::noise_ik};
use noise_rust_crypto::{Blake2s, X25519};
use serde_json::{Value, json};
use tailscale::{
    CertError, DeviceState, RegistrationError, ServeConfig, ServeTarget, ServiceMode, Status,
    tsnet::{Error, FunnelOptions, Server},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet},
};
use ts_control_noise::ChaCha20Poly1305BigEndian;

/// What control answers a registration.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    /// Nothing yet.
    Silence,
    /// A login URL. The follow-up request then waits for another answer.
    LoginUrl,
    Refusal,
    /// HTTP 500, which says nothing about the login.
    Failure,
    /// Success, but the network map does not come yet.
    Login,
    /// Success, and a map poll that has brought only a keep-alive so far.
    KeepAlive,
    /// Success, and the network map.
    Accept,
}

/// A registration request as control got it: the node key, and whether it asks to end that key now,
/// which is a logout.
#[derive(Clone, Debug, PartialEq)]
struct Registration {
    key: String,
    logout: bool,
}

/// The registration requests control has got, before it answers each.
static REGISTRATIONS: Mutex<Vec<Registration>> = Mutex::new(Vec::new());

/// A response body: `data`, then the end unless the response stays `open`.
struct Reply {
    data: Option<Bytes>,
    open: bool,
}

impl Body for Reply {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.data.take() {
            Some(data) => Poll::Ready(Some(Ok(Frame::data(data)))),
            None if self.open => Poll::Pending,
            None => Poll::Ready(None),
        }
    }
}

/// Start a control server and return its URL.
async fn control(answer: watch::Receiver<Answer>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let key = *X25519::genkey();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(connection(conn, key, answer.clone()));
        }
    });
    url
}

/// One connection: a request for control's key, or the upgrade to HTTP/2 over Noise.
async fn connection(mut conn: TcpStream, key: [u8; 32], answer: watch::Receiver<Answer>) {
    let key = <X25519 as DH>::Key::from_slice(&key);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let Ok(byte) = conn.read_u8().await else {
            return;
        };
        head.push(byte);
    }
    let head = String::from_utf8(head).unwrap();
    if head.starts_with("GET ") {
        let hex: String = X25519::pubkey(&key)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let key = format!("mkey:{hex}");
        let body = json!({"legacyPublicKey": key, "publicKey": key}).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        conn.write_all(response.as_bytes()).await.ok();
        return;
    }

    // The capability version, a header of three bytes and the first Noise message.
    let init = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(name, _)| name.eq_ignore_ascii_case("x-tailscale-handshake"))
        .map(|(_, value)| STANDARD.decode(value).unwrap())
        .expect("a handshake");
    let version = u16::from_be_bytes([init[0], init[1]]);
    let prologue = format!("Tailscale Control Protocol v{version}");
    let mut noise = HandshakeStateBuilder::<X25519>::new();
    noise.set_pattern(noise_ik());
    noise.set_is_initiator(false);
    noise.set_prologue(prologue.as_bytes());
    noise.set_s(key);
    let mut noise = noise.build_handshake_state::<ChaCha20Poly1305BigEndian, Blake2s>();
    noise.read_message_vec(&init[5..]).unwrap();
    let message = noise.write_message_vec(&[]).unwrap();
    let mut response = b"HTTP/1.1 101 Switching Protocols\r\n\
        Upgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\n"
        .to_vec();
    response.extend([2, 0, message.len() as u8]);
    response.extend(message);
    conn.write_all(&response).await.unwrap();

    let (from_client, to_client) = noise.get_ciphers();
    let (plain, http) = tokio::io::duplex(1 << 16);
    tokio::spawn(records(conn, plain, from_client, to_client));
    let service = hyper::service::service_fn(move |request| respond(request, answer.clone()));
    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .serve_connection(hyper_util::rt::TokioIo::new(http), service)
        .await
        .ok();
}

/// Carry `plain` over `conn` in Noise records until either side closes.
async fn records(
    conn: TcpStream,
    plain: tokio::io::DuplexStream,
    mut from_client: CipherState<ChaCha20Poly1305BigEndian>,
    mut to_client: CipherState<ChaCha20Poly1305BigEndian>,
) {
    let (mut conn_rx, mut conn_tx) = conn.into_split();
    let (mut plain_rx, mut plain_tx) = tokio::io::split(plain);
    let receive = async {
        loop {
            let mut header = [0; 3];
            conn_rx.read_exact(&mut header).await?;
            let mut record = vec![0; u16::from_be_bytes([header[1], header[2]]).into()];
            conn_rx.read_exact(&mut record).await?;
            let data = from_client.decrypt_vec(&record).expect("a valid record");
            plain_tx.write_all(&data).await?;
        }
    };
    let send = async {
        let mut data = [0; 4000];
        loop {
            let n = plain_rx.read(&mut data).await?;
            if n == 0 {
                return Ok(());
            }
            let record = to_client.encrypt_vec(&data[..n]);
            conn_tx.write_u8(4).await?;
            conn_tx.write_u16(record.len() as u16).await?;
            conn_tx.write_all(&record).await?;
        }
    };
    let _ended: std::io::Result<()> = tokio::select! {
        end = receive => end,
        end = send => end,
    };
}

async fn respond(
    request: Request<Incoming>,
    mut answer: watch::Receiver<Answer>,
) -> Result<Response<Reply>, hyper::Error> {
    let path = request.uri().path().to_owned();
    let body = request.into_body().collect().await?.to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let mut reply = Reply {
        data: None,
        open: false,
    };
    if path == "/machine/register" {
        let expiry = body["Expiry"].as_str();
        let expiry = expiry.map(|at| at.parse::<DateTime<Utc>>().unwrap());
        REGISTRATIONS.lock().unwrap().push(Registration {
            key: body["NodeKey"].as_str().unwrap().to_owned(),
            logout: expiry.is_some_and(|at| at < DateTime::<Utc>::from(SystemTime::now())),
        });
        let follow_up = body["Followup"].as_str().is_some_and(|url| !url.is_empty());
        let ready = |answer: &Answer| match answer {
            Answer::Silence => false,
            Answer::LoginUrl => !follow_up,
            Answer::Refusal
            | Answer::Failure
            | Answer::Login
            | Answer::KeepAlive
            | Answer::Accept => true,
        };
        let answer = answer.wait_for(ready).await.map(|answer| *answer).ok();
        if answer == Some(Answer::Failure) {
            let mut response = Response::new(reply);
            *response.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
            return Ok(response);
        }
        let mut response = json!({
            "User": {"ID": 1},
            "Login": {"ID": 2, "Provider": "", "LoginName": ""},
            "NodeKeyExpired": false,
            "MachineAuthorized": matches!(answer, Some(Answer::Login | Answer::KeepAlive | Answer::Accept)),
            "AuthURL": "",
            "Error": "",
        });
        match answer {
            Some(Answer::LoginUrl) => response["AuthURL"] = "https://login.example/a/1".into(),
            Some(Answer::Refusal) => response["Error"] = "no such key".into(),
            _ => {}
        }
        reply.data = Some(response.to_string().into());
    } else if path == "/machine/map" && body["Stream"] == true {
        let sent = |answer: &Answer| matches!(answer, Answer::KeepAlive | Answer::Accept);
        let answer = answer.wait_for(sent).await.map(|answer| *answer).ok();
        let map = json!({
            "Node": {
                "ID": 1, "StableID": "self", "Name": "me.tail.ts.net.", "Key": body["NodeKey"],
                "Addresses": ["100.64.0.1/32"], "AllowedIPs": ["100.64.0.1/32"],
                "MachineAuthorized": true,
            },
            "DNSConfig": {"CertDomains": ["me.tail.ts.net"]},
        });
        let map = match answer {
            Some(Answer::KeepAlive) => json!({"KeepAlive": true}).to_string(),
            _ => map.to_string(),
        };
        let mut frame = (map.len() as u32).to_le_bytes().to_vec();
        frame.extend(map.as_bytes());
        reply = Reply {
            data: Some(frame.into()),
            open: true,
        };
    }
    Ok(Response::new(reply))
}

/// Not a name of the node in [`respond`]'s map, so no certificate is ever ordered for it.
const OTHER_NAME: &str = "other.tail.ts.net";

fn tls_config() -> ServeConfig {
    ServeConfig {
        name: OTHER_NAME.into(),
        port: 443,
        target: ServeTarget::Accept,
    }
}

/// The name of a call and its error.
type End = (&'static str, String);

/// The three calls, right after the start of a server whose control does not answer yet.
async fn listen(answer: &watch::Sender<Answer>) -> (Arc<Server>, JoinSet<End>) {
    answer.send_replace(Answer::Silence);
    let mut server = Server::new();
    server.ephemeral = true;
    server.auth_key = Some("tskey-auth-test".into());
    server.control_url = Some(control(answer.subscribe()).await);
    server.configure(|config| {
        config.allow_http_key_fetch = true;
        config.disable_port_mapper = true;
    });
    let server = Arc::new(server);
    let mut calls = JoinSet::new();
    let s = server.clone();
    calls.spawn(async move {
        let end = s.listen_tls(&tls_config()).await;
        ("tls", format!("{:?}", end.err().expect("no certificate")))
    });
    let s = server.clone();
    calls.spawn(async move {
        let options = FunnelOptions::default();
        let end = s.listen_funnel(&tls_config(), options).await;
        let error = end.expect_err("no Funnel access");
        ("funnel", format!("{error:?}"))
    });
    let s = server.clone();
    calls.spawn(async move {
        let mode = ServiceMode::Tcp { port: 80 };
        let end = s.listen_service("svc:web", mode).await;
        ("service", format!("{:?}", end.err().expect("no tags")))
    });
    (server, calls)
}

/// The errors by name, once all calls have ended.
async fn ends(calls: JoinSet<End>) -> [String; 3] {
    let ends = tokio::time::timeout(Duration::from_secs(10), calls.join_all());
    let ends = ends.await.expect("the calls end");
    ["tls", "funnel", "service"].map(|name| {
        let end = ends.iter().find(|(call, _)| *call == name);
        end.expect("each call has a result").1.clone()
    })
}

/// Wait until the state of the device is `wanted`.
async fn reaches(server: &Server, wanted: impl FnMut(&DeviceState) -> bool) {
    let mut state = server.device().await.unwrap().watch_state();
    let reached = tokio::time::timeout(Duration::from_secs(10), state.wait_for(wanted)).await;
    drop(reached.expect("the state comes").unwrap());
}

/// No call has ended, although the device itself refuses a certificate at once.
async fn all_wait(server: &Server, calls: &mut JoinSet<End>) {
    let device = server.device().await.unwrap();
    let refused = device.listen_tls(&tls_config()).await.err();
    let refused = refused.expect("no certificate without a netmap");
    if cfg!(feature = "acme") {
        assert!(matches!(refused, CertError::NoNetmap), "{refused}");
        assert!(refused.to_string().contains("not up yet"), "{refused}");
    }
    assert_eq!(calls.try_join_next().map(Result::unwrap), None);
}

type Up = JoinHandle<Result<Status, Error>>;

/// `Server::up` without a time limit, on its own task.
fn up_task(server: &Arc<Server>) -> Up {
    let server = server.clone();
    tokio::spawn(async move { server.up(None).await })
}

async fn end_of(up: Up) -> Result<Status, Error> {
    let end = tokio::time::timeout(Duration::from_secs(10), up).await;
    end.expect("`up` ends").unwrap()
}

fn registration(error: Error) -> RegistrationError {
    match error {
        Error::Registration(error) => error,
        other => panic!("{other:?}"),
    }
}

/// `HaveNodeKey` of the LocalAPI status: a node has a key once control has sent it a netmap, also
/// after a restart and before control answers then, and has none after a logout, also after a
/// restart (Go `ipn/ipnlocal/local.go:1570,2039-2044,7230-7235,7531-7540`). The identity file is
/// there from the first start on and says nothing about it.
async fn stored_key(answer: &watch::Sender<Answer>) {
    let dir = std::env::temp_dir().join(format!("ts-rs-have-key-{}", std::process::id()));
    let start = async |now: Answer| {
        answer.send_replace(now);
        let mut server = Server::new();
        server.dir = Some(dir.clone());
        server.control_url = Some(control(answer.subscribe()).await);
        server.configure(|config| {
            config.allow_http_key_fetch = true;
            config.disable_port_mapper = true;
        });
        server
    };
    let has_key = async |server: &Server| {
        let client = server.local_client().await.unwrap();
        let body: Value = serde_json::from_slice(&client.status().await.unwrap()).unwrap();
        body.get("HaveNodeKey") == Some(&Value::Bool(true))
    };

    let server = start(Answer::Silence).await;
    assert!(!has_key(&server).await, "a new node");
    server.close(None).await;

    let log_in = async |server: &Server| {
        answer.send_replace(Answer::Accept);
        let ips = tokio::time::timeout(Duration::from_secs(10), server.tailscale_ips()).await;
        ips.expect("a netmap comes").unwrap();
        assert!(has_key(server).await, "a netmap came");
    };

    let server = start(Answer::LoginUrl).await;
    reaches(&server, |state| matches!(state, DeviceState::NeedsLogin(_))).await;
    assert!(!has_key(&server).await, "no login so far");
    answer.send_replace(Answer::Login);
    reaches(&server, |state| *state == DeviceState::Connecting).await;
    assert!(!has_key(&server).await, "no netmap so far");
    log_in(&server).await;
    server.close(None).await;

    let server = start(Answer::Silence).await;
    assert!(has_key(&server).await, "the key of the last run");
    log_in(&server).await;
    server.logout().await.expect("control takes the logout");
    assert!(!has_key(&server).await, "after the logout");
    server.close(None).await;

    let server = start(Answer::Silence).await;
    assert!(!has_key(&server).await, "the last run logged out");
    log_in(&server).await;
    // The caller gives up before control answers; the logout goes on.
    answer.send_replace(Answer::Silence);
    let gave_up = tokio::time::timeout(Duration::from_millis(200), server.logout()).await;
    assert!(gave_up.is_err(), "control does not answer");
    assert!(has_key(&server).await, "control did not take the logout");
    answer.send_replace(Answer::Accept);
    tokio::time::timeout(Duration::from_secs(10), async {
        while has_key(&server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("control took the logout");
    server.close(None).await;

    let server = start(Answer::Silence).await;
    assert!(!has_key(&server).await, "the last run logged out");
    server.close(None).await;

    // Another identity from the hook: what the file says is about the one it replaced.
    let server = start(Answer::Silence).await;
    log_in(&server).await;
    server.close(None).await;
    let mut server = start(Answer::Silence).await;
    server.configure(|config| {
        config.allow_http_key_fetch = true;
        config.disable_port_mapper = true;
        config.key_state = Default::default();
    });
    assert!(!has_key(&server).await, "a key that was never stored");
    server.close(None).await;
    std::fs::remove_dir_all(dir).unwrap();
}

/// A logout during the first login that control fails to take can be sent again on the same server,
/// as Go's can (`control/controlclient/auto.go:856-880`), and nothing registers the node after it.
async fn logout_again(answer: &watch::Sender<Answer>) {
    let (server, calls) = listen(answer).await;
    answer.send_replace(Answer::Failure);
    reaches(&server, |state| {
        matches!(state, DeviceState::Failed(RegistrationError::Control(_)))
    })
    .await;
    let mut key = None;
    for (now, taken) in [
        (Answer::Failure, false),
        (Answer::Failure, false),
        (Answer::Accept, true),
    ] {
        // Control keeps each request before it answers, and the logout ends with the answer.
        REGISTRATIONS.lock().unwrap().clear();
        answer.send_replace(now);
        let logout = tokio::time::timeout(Duration::from_secs(10), server.logout()).await;
        assert_eq!(logout.expect("control answers").is_ok(), taken);
        let got = std::mem::take(&mut *REGISTRATIONS.lock().unwrap());
        let (logouts, others): (Vec<_>, Vec<_>) = got.into_iter().partition(|r| r.logout);
        assert_eq!(logouts.len(), 1, "one request to end the key");
        // The first logout ends the login, which may have sent one more request before it.
        if let Some(key) = &key {
            assert_eq!(logouts[0].key, *key);
            // The servers of the other cases may still try.
            let own = others.iter().find(|r| r.key == *key);
            assert_eq!(own, None, "nothing registers the node");
        }
        key = Some(logouts[0].key.clone());
        let state = server.device().await.unwrap().device_state();
        assert_eq!(state, DeviceState::Failed(RegistrationError::LoggedOut));
    }
    // Longer than the client waits after its first failure.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let late = std::mem::take(&mut *REGISTRATIONS.lock().unwrap());
    let own = late.iter().find(|r| Some(&r.key) == key.as_ref());
    assert_eq!(own, None, "nothing registers the node later");
    server.device().await.unwrap().stop();
    ends(calls).await;
}

/// `Self.Online` of the LocalAPI status is whether control answers the map poll, before the first
/// netmap too: Go always has a `Self`, and a keep-alive opens the poll (`ipn/ipnlocal/local.go:1616-1620`,
/// `control/controlclient/direct.go:1294-1305`).
async fn online_without_a_netmap(answer: &watch::Sender<Answer>) {
    let (server, calls) = listen(answer).await;
    let client = server.local_client().await.unwrap();
    let online = async || {
        let body: Value = serde_json::from_slice(&client.status().await.unwrap()).unwrap();
        assert_eq!(body["TailscaleIPs"], Value::Null, "no netmap");
        body["Self"]["Online"].as_bool().unwrap()
    };
    answer.send_replace(Answer::LoginUrl);
    reaches(&server, |state| matches!(state, DeviceState::NeedsLogin(_))).await;
    answer.send_replace(Answer::Login);
    reaches(&server, |state| *state == DeviceState::Connecting).await;
    assert!(!online().await, "control has not answered the poll");
    answer.send_replace(Answer::KeepAlive);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !online().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a keep-alive came");
    server.logout().await.expect("control takes the logout");
    assert!(!online().await, "the logout ended the poll");
    server.device().await.unwrap().stop();
    ends(calls).await;
}

/// The reply code of the SOCKS5 proxy at `addr` to a connection to `host`, port 80.
async fn socks_reply(addr: SocketAddr, cred: &str, host: &str) -> u8 {
    let mut conn = TcpStream::connect(addr).await.unwrap();
    let mut request = vec![5, 1, 2, 1, 5];
    request.extend(b"tsnet");
    request.push(cred.len() as u8);
    request.extend(cred.as_bytes());
    request.extend([5, 1, 0]);
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            request.push(1);
            request.extend(ip.octets());
        }
        Err(_) => {
            request.extend([3, host.len() as u8]);
            request.extend(host.as_bytes());
        }
    }
    request.extend(80u16.to_be_bytes());
    conn.write_all(&request).await.unwrap();
    // The method, the login, and the start of the reply.
    let mut answer = [0; 6];
    conn.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[..5], [5, 2, 1, 0, 5]);
    answer[5]
}

/// Before the first netmap a connection through the loopback proxy or the HTTP connector fails at
/// once, to a name as to an address. A name has to wait for no netmap.
async fn dials_without_a_netmap(answer: &watch::Sender<Answer>) {
    let (server, calls) = listen(answer).await;
    let proxy = server.loopback().await.unwrap();
    for host in ["100.64.0.2", "peer.tail.ts.net"] {
        let reply = socks_reply(proxy.address, &proxy.proxy_cred, host);
        let reply = tokio::time::timeout(Duration::from_secs(5), reply).await;
        assert_ne!(reply.expect("the proxy answers at once"), 0, "{host}");

        #[cfg(feature = "hyper")]
        {
            use hyper_util::{client::legacy::Client, rt::TokioExecutor};

            let connector = server.device().await.unwrap().http_connector();
            let client = Client::builder(TokioExecutor::new())
                .build::<_, http_body_util::Empty<Bytes>>(connector.await.unwrap());
            let request = client.get(format!("http://{host}/").parse().unwrap());
            let failed = tokio::time::timeout(Duration::from_secs(5), request).await;
            let failed = failed.expect("the connector answers at once").unwrap_err();
            let cause = std::error::Error::source(&failed).unwrap();
            let cause = cause.downcast_ref::<tailscale::Error>();
            assert_eq!(cause, Some(&tailscale::Error::NotConnected), "{host}");
        }
    }
    server.device().await.unwrap().stop();
    ends(calls).await;
}

#[test]
fn listen_calls_wait_until_the_node_is_up() {
    // SAFETY: this is the only test of this program, and no other thread runs yet.
    unsafe {
        std::env::set_var("TS_RS_EXPERIMENT", "this_is_unstable_software");
        std::env::set_var("TS_DISABLE_PORTMAPPER", "1");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let answer = watch::Sender::new(Answer::Silence);
    // One at a time, and boxed: together they are too much for the stack of a test thread.
    runtime.block_on(Box::pin(stored_key(&answer)));
    runtime.block_on(Box::pin(online_without_a_netmap(&answer)));
    runtime.block_on(Box::pin(dials_without_a_netmap(&answer)));
    runtime.block_on(Box::pin(logout_again(&answer)));
    runtime.block_on(Box::pin(async {
        // The node comes up after a login. The errors are then about what the netmap says.
        let (server, mut calls) = listen(&answer).await;
        all_wait(&server, &mut calls).await;
        answer.send_replace(Answer::LoginUrl);
        reaches(&server, |state| matches!(state, DeviceState::NeedsLogin(_))).await;
        all_wait(&server, &mut calls).await;
        answer.send_replace(Answer::Login);
        reaches(&server, |state| *state == DeviceState::Connecting).await;
        let up = up_task(&server);
        all_wait(&server, &mut calls).await;
        answer.send_replace(Answer::Accept);
        let status = end_of(up).await.expect("the node is up");
        assert!(status.self_node.is_some(), "the status has the addresses");
        let [tls, funnel, service] = ends(calls).await;
        if cfg!(feature = "acme") {
            assert!(tls.contains("NotCertDomain"), "{tls}");
        }
        assert_eq!(funnel, "Funnel(NotAllowed)");
        assert_eq!(service, "Service(UntaggedHost)");

        // Control refuses the login.
        let (server, mut calls) = listen(&answer).await;
        all_wait(&server, &mut calls).await;
        answer.send_replace(Answer::Refusal);
        for end in ends(calls).await {
            assert!(end.contains("no such key"), "{end}");
        }

        // Control has a passing failure. `up` and the calls wait for a later attempt.
        let (server, mut calls) = listen(&answer).await;
        let up = up_task(&server);
        answer.send_replace(Answer::Failure);
        reaches(&server, |state| {
            matches!(state, DeviceState::Failed(RegistrationError::Control(_)))
        })
        .await;
        all_wait(&server, &mut calls).await;
        answer.send_replace(Answer::Accept);
        end_of(up).await.expect("the node is up");
        ends(calls).await;

        // A person has to log in: `up` hands over the URL. A refusal ends it too.
        let (server, calls) = listen(&answer).await;
        answer.send_replace(Answer::LoginUrl);
        let error = end_of(up_task(&server)).await.expect_err("nobody is there");
        let url = "https://login.example/a/1".parse().unwrap();
        assert_eq!(registration(error), RegistrationError::NeedsLogin(url));
        answer.send_replace(Answer::Refusal);
        ends(calls).await;
        let error = end_of(up_task(&server)).await.expect_err("a refusal");
        let refused = RegistrationError::AuthRejected("no such key".into());
        assert_eq!(registration(error), refused);

        // The device stops.
        let (server, mut calls) = listen(&answer).await;
        all_wait(&server, &mut calls).await;
        server.device().await.unwrap().stop();
        ends(calls).await;
    }));
}

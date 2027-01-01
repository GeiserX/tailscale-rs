//! A fake DERP server with its STUN responder: one region, one node, on 127.0.0.1. The client pins
//! the self-signed certificate through the DERP map's `CertName`.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};

use crypto_box::{PublicKey, SalsaBox, SecretKey, aead::Aead as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpListener, UdpSocket},
    sync::mpsc,
    task::JoinSet,
};
use tokio_rustls::{TlsAcceptor, rustls};

use crate::control::{NOT_FOUND, expect_upgrade, header, read_head};

// Go `derp/derp.go:80-140`.
const FRAME_SERVER_KEY: u8 = 0x01;
const FRAME_CLIENT_INFO: u8 = 0x02;
const FRAME_SERVER_INFO: u8 = 0x03;
const FRAME_SEND_PACKET: u8 = 0x04;
const FRAME_RECV_PACKET: u8 = 0x05;
const MAGIC: &[u8] = "DERP🔑".as_bytes();
/// The first bytes of a disco message (Go `disco/disco.go:36`).
const DISCO_MAGIC: &[u8] = "TS💬".as_bytes();

/// The frames waiting to go to one client.
type Outbox = mpsc::UnboundedSender<Vec<u8>>;

#[derive(Default)]
struct State {
    clients: HashMap<[u8; 32], Outbox>,
    relay_disco: bool,
    /// Bytes of packets relayed so far, disco messages left out.
    relayed: usize,
    /// The address STUN answers give instead of the sender's own.
    public_ip: Option<Ipv4Addr>,
}

/// The fake DERP server. Dropping it closes every connection.
pub struct Derp {
    /// The DERP map that leads to this server.
    pub map: Value,
    state: Arc<Mutex<State>>,
    _tasks: JoinSet<()>,
}

impl Derp {
    pub async fn start() -> Self {
        let cert = rcgen::generate_simple_self_signed(["derp.example.net".to_owned()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
        let pin: String = Sha256::digest(cert.cert.der())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let map = json!({
            "omitDefaultRegions": true,
            "Regions": { "1": {
                "RegionID": 1,
                "RegionCode": "test",
                "RegionName": "Test",
                "Nodes": [{
                    "Name": "1a",
                    "RegionID": 1,
                    "HostName": "127.0.0.1",
                    "CertName": format!("sha256-raw:{pin}"),
                    "IPv4": "127.0.0.1",
                    "IPv6": "none",
                    "DERPPort": addr.port(),
                    "STUNPort": stun.local_addr().unwrap().port(),
                }],
            } },
        });

        let state = Arc::new(Mutex::new(State::default()));
        let mut tasks = JoinSet::new();
        tasks.spawn(serve_stun(stun, state.clone()));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let shared = state.clone();
        tasks.spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                let (conn, _) = listener.accept().await.unwrap();
                let authority = addr.to_string();
                let (acceptor, state) = (acceptor.clone(), shared.clone());
                conns.spawn(async move {
                    // An error in either step is the client hanging up.
                    if let Ok(tls) = acceptor.accept(conn).await {
                        serve(tls, &authority, &state).await.ok();
                    }
                });
            }
        });
        Self {
            map,
            state,
            _tasks: tasks,
        }
    }

    /// Tell the nodes that they are behind a NAT with this public address.
    pub fn put_behind_nat(&self, public_ip: Ipv4Addr) {
        self.state.lock().unwrap().public_ip = Some(public_ip);
    }

    /// Whether disco messages are relayed too. Without them two peers behind this server cannot
    /// find a direct path.
    pub fn relay_disco(&self, on: bool) {
        self.state.lock().unwrap().relay_disco = on;
    }

    /// How many clients have connected so far.
    pub fn clients(&self) -> usize {
        self.state.lock().unwrap().clients.len()
    }

    /// The DERP map with a relay that takes connections and never speaks TLS. STUN still works.
    pub async fn broken_map(&self) -> (Value, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut map = self.map.clone();
        map["Regions"]["1"]["Nodes"][0]["DERPPort"] = json!(listener.local_addr().unwrap().port());
        (map, listener)
    }

    /// Bytes of packets relayed so far, disco messages left out.
    pub fn relayed(&self) -> usize {
        self.state.lock().unwrap().relayed
    }
}

impl Derp {
    /// Connect a client that lives in the test: the packets that come for `key`.
    pub fn attach(&self, key: [u8; 32]) -> mpsc::UnboundedReceiver<Vec<u8>> {
        let (outbox, mut frames) = mpsc::unbounded_channel::<Vec<u8>>();
        self.state.lock().unwrap().clients.insert(key, outbox);
        let (tx, rx) = mpsc::unbounded_channel();
        // Ends when this server or the test drops its end.
        tokio::spawn(async move {
            while let Some(frame) = frames.recv().await {
                // The type (1), the length (4) and the sender's key (32) come first.
                if tx.send(frame[37..].to_vec()).is_err() {
                    break;
                }
            }
        });
        rx
    }

    /// Send a packet from such a client.
    pub fn send(&self, src: &[u8; 32], dst: &[u8; 32], packet: &[u8]) {
        relay(
            &mut self.state.lock().unwrap(),
            src,
            &[&dst[..], packet].concat(),
        );
    }
}

/// Serve one client: the HTTP upgrade, the key exchange, then relay its packets.
async fn serve(
    mut conn: impl AsyncRead + AsyncWrite + Unpin,
    authority: &str,
    state: &Mutex<State>,
) -> std::io::Result<()> {
    loop {
        let Some(head) = read_head(&mut conn).await else {
            return Ok(());
        };
        let host = header(&head, "host").unwrap_or_default();
        assert_eq!(host.split(':').next(), Some("127.0.0.1"), "{head}");
        match head.lines().next().unwrap() {
            "POST /derp HTTP/1.1" => {
                assert_eq!(host, authority, "{head}");
                expect_upgrade(&head, "DERP");
                break;
            }
            "GET /derp/latency-check HTTP/1.1" => {
                conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await?;
            }
            _ => conn.write_all(NOT_FOUND).await?,
        }
    }
    conn.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
    )
    .await?;

    let secret = SecretKey::generate(&mut crypto_box::aead::OsRng);
    let server_key = [MAGIC, secret.public_key().as_bytes()].concat();
    conn.write_all(&frame(FRAME_SERVER_KEY, &server_key))
        .await?;

    // Client info: the node key (32), a nonce (24) and a box the client's private key sealed.
    let (typ, info) = read_frame(&mut conn).await?;
    assert_eq!(typ, FRAME_CLIENT_INFO);
    let client: [u8; 32] = info[..32].try_into().unwrap();
    let sealed = SalsaBox::new(&PublicKey::from(client), &secret);
    let info = sealed
        .decrypt(info[32..56].into(), &info[56..])
        .expect("the client holds its node key");
    let info: Value = serde_json::from_slice(&info).unwrap();
    assert_eq!(info["version"], 2, "{info}");

    let nonce = [7; 24];
    let reply = sealed
        .encrypt(&nonce.into(), br#"{"version":2}"#.as_slice())
        .unwrap();
    conn.write_all(&frame(FRAME_SERVER_INFO, &[&nonce[..], &reply].concat()))
        .await?;

    let (outbox, mut waiting) = mpsc::unbounded_channel();
    state.lock().unwrap().clients.insert(client, outbox);
    let (mut rx, mut tx) = tokio::io::split(conn);
    let send = async {
        while let Some(frame) = waiting.recv().await {
            tx.write_all(&frame).await?;
            tx.flush().await?;
        }
        Ok(())
    };
    let receive = async {
        loop {
            let (typ, body) = read_frame(&mut rx).await?;
            if typ == FRAME_SEND_PACKET {
                relay(&mut state.lock().unwrap(), &client, &body);
            }
        }
    };
    tokio::select! { r = send => r, r = receive => r }
}

/// Pass a packet from `src` on. The body is the destination's key (32) and the packet.
fn relay(state: &mut State, src: &[u8; 32], body: &[u8]) {
    let (dst, packet) = body.split_at(32);
    if packet.starts_with(DISCO_MAGIC) {
        if !state.relay_disco {
            return;
        }
    } else {
        state.relayed += packet.len();
    }
    if let Some(outbox) = state.clients.get(dst) {
        // A closed outbox is a client that left.
        outbox
            .send(frame(FRAME_RECV_PACKET, &[&src[..], packet].concat()))
            .ok();
    }
}

fn frame(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = vec![typ];
    frame.extend((body.len() as u32).to_be_bytes());
    frame.extend(body);
    frame
}

async fn read_frame(conn: &mut (impl AsyncRead + Unpin)) -> std::io::Result<(u8, Vec<u8>)> {
    let typ = conn.read_u8().await?;
    let mut body = vec![0; conn.read_u32().await? as usize];
    conn.read_exact(&mut body).await?;
    Ok((typ, body))
}

/// Answer STUN binding requests (RFC 8489) with an XOR-MAPPED-ADDRESS.
async fn serve_stun(socket: UdpSocket, state: Arc<Mutex<State>>) {
    const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
    let mut buf = [0; 1500];
    loop {
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        let std::net::SocketAddr::V4(from) = from else {
            continue;
        };
        if n < 20 || buf[..2] != [0, 1] || buf[4..8] != COOKIE {
            continue;
        }
        let public_ip = state.lock().unwrap().public_ip.unwrap_or(*from.ip());
        let mut reply = vec![1, 1, 0, 12];
        reply.extend(&buf[4..20]);
        reply.extend([0, 0x20, 0, 8, 0, 1]);
        reply.extend((from.port() ^ 0x2112).to_be_bytes());
        reply.extend(public_ip.octets().iter().zip(COOKIE).map(|(a, b)| a ^ b));
        // A failed send is a client that left.
        socket.send_to(&reply, from).await.ok();
    }
}

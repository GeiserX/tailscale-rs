//! A fake control server: `GET /key`, the Noise upgrade at `/ts2021`, then registration and map
//! polls over HTTP/2. It hands out what Go's `testcontrol` does
//! (`tstest/integration/testcontrol/testcontrol.go`): every open map poll gets a full map response
//! after each change.

use core::{
    convert::Infallible,
    net::{Ipv4Addr, Ipv6Addr},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::StreamExt as _;
use http_body_util::{BodyExt as _, Full, StreamBody, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use noise_protocol::{HandshakeStateBuilder, patterns::noise_ik};
use noise_rust_crypto::{Blake2s, X25519, sensitive::Sensitive};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
};
use tokio_util::{
    codec::Framed,
    io::{CopyToBytes, SinkWriter, StreamReader},
};
use ts_control_noise::{BiCodec, ChaCha20Poly1305BigEndian};
use ts_keys::{MachinePrivateKey, MachinePublicKey};

/// A node as control knows it.
#[derive(Clone, Debug)]
pub struct Node {
    pub id: u64,
    /// The current node key, `nodekey:<hex>`.
    pub key: String,
    pub machine: String,
    name: String,
    disco: Value,
    endpoints: Value,
    /// Whether its endpoints stay unknown to its peers.
    hidden: bool,
    /// The services it offers to peers, such as its PeerAPI.
    services: Value,
    home_derp: u64,
    user: u64,
    tags: Vec<String>,
    ipv6: Option<Ipv6Addr>,
    /// The prefixes it routes for others.
    routes: Vec<String>,
    /// Whether it may not open connections to its peers.
    jailed: bool,
    /// The prefixes it offers to route, once it has told control.
    pub offered: Vec<String>,
    /// What control lets it do, besides the defaults.
    caps: Value,
    peerapi_only: bool,
    /// When its key expires, as control writes it, or null for never.
    expiry: Value,
    /// The keys that expired. Control never takes one of them again.
    expired: Vec<String>,
    /// How many logins control has answered after the first.
    pub logins: usize,
    /// The key that the current one replaced, as the node said.
    pub replaced: Option<String>,
}

impl Node {
    /// Whether the node told control that it can be reached at `ip`.
    pub fn reachable_at(&self, ip: Ipv4Addr) -> bool {
        let prefix = format!("{ip}:");
        let mut all = self.endpoints.as_array().into_iter().flatten();
        all.any(|e| e.as_str().unwrap().starts_with(&prefix))
    }

    /// Whether the node offered to route `prefix` for others.
    pub fn offers(&self, prefix: &str) -> bool {
        self.offered.iter().any(|route| route == prefix)
    }

    /// Whether the node told control that it listens on `port`.
    pub fn listens_on(&self, port: u16) -> bool {
        let suffix = format!(":{port}");
        let mut all = self.endpoints.as_array().into_iter().flatten();
        all.any(|e| e.as_str().unwrap().ends_with(&suffix))
    }

    /// The disco key it told control last.
    pub fn disco(&self) -> &Value {
        &self.disco
    }

    pub fn ip(&self) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, self.id as u8)
    }

    fn to_json(&self, with_endpoints: bool) -> Value {
        let mut addrs = vec![format!("{}/32", self.ip())];
        addrs.extend(self.ipv6.map(|ip| format!("{ip}/128")));
        let allowed = [&addrs[..], &self.routes].concat();
        // MagicDNS then gives the IPv6 address of a node too. A node that has a directory for it
        // may keep the map.
        let mut caps = json!({ "magicdns-aaaa": null, "cache-network-maps": null });
        for (cap, values) in self.caps.as_object().into_iter().flatten() {
            caps[cap] = values.clone();
        }
        json!({
            "ID": self.id,
            "StableID": format!("n{}", self.id),
            "Name": format!("{}.example.ts.net.", self.name),
            "User": self.user,
            "Tags": self.tags,
            "Key": self.key,
            "Machine": self.machine,
            "DiscoKey": self.disco,
            "Addresses": addrs,
            "AllowedIPs": allowed,
            "CapMap": caps,
            "PrimaryRoutes": self.routes,
            "Endpoints": if with_endpoints && !self.hidden { self.endpoints.clone() } else { Value::Null },
            "Hostinfo": { "Services": self.services },
            "HomeDERP": self.home_derp,
            "Created": "2026-01-01T00:00:00Z",
            "KeyExpiry": self.expiry,
            "MachineAuthorized": true,
            "Online": true,
            "IsJailed": self.jailed,
            "UnsignedPeerAPIOnly": self.peerapi_only,
        })
    }
}

#[derive(Default)]
struct State {
    /// By machine key: a node keeps its identity when its node key changes.
    nodes: BTreeMap<String, Node>,
    /// The number of the last new node.
    last_id: u64,
    with_endpoints: bool,
    derp_map: Value,
    ssh_policy: Value,
    /// DNS settings besides the names of the nodes: `Resolvers` and `Routes`.
    dns: Value,
    without_services: bool,
    /// Whether a map names the peers as changed ones and not as the full list.
    deltas: bool,
    /// The packet filter, or null to let everything through.
    filter: Value,
    /// The capabilities of a node that registers, besides the defaults.
    new_caps: Value,
    /// Whether the map request of an unknown node gets a map with an expired node, as Headscale
    /// 0.29.9 answers it, and not a 404.
    unknown_is_expired: bool,
    /// Why control refuses every login, if it does.
    refusal: String,
    /// How many logins it has refused.
    refused: usize,
    /// How many of the next logins get no answer, because every connection closes.
    lost_logins: usize,
    /// Whether logins wait for their answer.
    holds_logins: bool,
    /// Whether an admin still has to approve every node that logs in.
    holds_approvals: bool,
    /// Whether a login without an auth key needs a person at a URL.
    asks_for_visits: bool,
    /// How many login URLs control has handed out.
    urls: usize,
    /// The login URLs that a person has visited.
    visited: Vec<String>,
    /// Whether it closes every connection.
    away: bool,
    /// Tasks of the open connections.
    conns: JoinSet<()>,
    /// The server was dropped: a connection accepted just then gets no task.
    closed: bool,
    /// Map polls opened so far, by node ID.
    polls: BTreeMap<u64, usize>,
}

struct Inner {
    /// The `host:port` it listens on.
    authority: String,
    key: MachinePrivateKey,
    state: Mutex<State>,
    /// Bumped on every change; every open poll then sends a new map response.
    changed: watch::Sender<u64>,
    holds: mpsc::UnboundedSender<Hold>,
}

/// A request that waits for this server's decision: the next action of an SSH check, or a web client
/// login.
pub struct Hold {
    /// The path and query the node asked for.
    pub target: String,
    /// The `Ts-Lb` header: the node key of the asking node.
    pub node_key: Option<String>,
    /// Takes the answer, as JSON.
    pub answer: oneshot::Sender<Value>,
    /// Ends when the node drops the request.
    pub dropped: oneshot::Receiver<Infallible>,
}

/// The fake control server. Dropping it closes every connection.
pub struct Control {
    pub url: url::Url,
    inner: Arc<Inner>,
    held: tokio::sync::Mutex<mpsc::UnboundedReceiver<Hold>>,
    _accept: JoinSet<()>,
}

impl Drop for Control {
    fn drop(&mut self) {
        // The tasks of the connections hold the state that owns them. A failed test can have
        // poisoned the lock.
        if let Ok(mut state) = self.inner.state.lock() {
            state.closed = true;
            state.conns.abort_all();
        }
    }
}

impl Control {
    pub async fn start(derp_map: Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let url = format!("http://{authority}");
        let (holds, held) = mpsc::unbounded_channel();
        let inner = Arc::new(Inner {
            authority,
            key: MachinePrivateKey::random(),
            state: Mutex::new(State {
                derp_map,
                ..State::default()
            }),
            changed: watch::Sender::new(0),
            holds,
        });
        let mut accept = JoinSet::new();
        let server = inner.clone();
        accept.spawn(async move {
            loop {
                let (conn, _) = listener.accept().await.unwrap();
                if server.lock().away {
                    continue;
                }
                let serve = server.clone().serve(conn);
                let mut state = server.lock();
                if state.closed {
                    return;
                }
                state.conns.spawn(serve);
            }
        });
        Self {
            url: url.parse().unwrap(),
            inner,
            held: held.into(),
            _accept: accept,
        }
    }

    /// Give every node this DERP map.
    pub fn set_derp_map(&self, map: Value) {
        self.inner.change(|s| s.derp_map = map);
    }

    /// Give every node this SSH policy.
    pub fn set_ssh_policy(&self, policy: Value) {
        self.inner.change(|s| s.ssh_policy = policy);
    }

    /// Give every node these `Resolvers` and `Routes`.
    pub fn set_dns(&self, dns: Value) {
        self.inner.change(|s| s.dns = dns);
    }

    /// Whether peers learn of each other's services from the map.
    pub fn hand_out_services(&self, on: bool) {
        self.inner.change(|s| s.without_services = !on);
    }

    /// The next request that waits for a decision.
    pub async fn hold(&self) -> Hold {
        self.held.lock().await.recv().await.unwrap()
    }

    /// Refuse every login from now on, with this reason.
    pub fn refuse_logins(&self, reason: &str) {
        self.inner.lock().refusal = reason.to_owned();
    }

    /// Ask for a [`visit`](Self::visit) at every login with a new node key and no auth key.
    pub fn ask_for_visits(&self) {
        self.inner.lock().asks_for_visits = true;
    }

    /// Approve the login at `url`, as a person does in a browser.
    pub fn visit(&self, url: &url::Url) {
        self.inner.change(|s| s.visited.push(url.to_string()));
    }

    /// How many machines control knows.
    pub fn machines(&self) -> usize {
        self.inner.lock().nodes.len()
    }

    /// Whether peers learn each other's endpoints from the map.
    pub fn hand_out_endpoints(&self, on: bool) {
        self.inner.change(|s| s.with_endpoints = on);
    }

    /// Never tell the peers of the node `name` its endpoints.
    pub fn hide_endpoints(&self, name: &str) {
        self.inner.change_node(name, |n| n.hidden = true);
    }

    /// The node named `name`.
    pub fn node(&self, name: &str) -> Node {
        let state = self.inner.lock();
        let node = state.nodes.values().find(|n| n.name == name);
        node.expect("a registered node").clone()
    }

    /// Add a peer that no device stands behind.
    pub fn add_peer(&self, name: &str) {
        let machine = MachinePrivateKey::random().public_key().to_string();
        let key = ts_keys::NodePrivateKey::random().public_key().to_string();
        self.inner.change(|s| s.register(machine, key, name));
    }

    /// Add a peer with this node key, for which the test speaks at the DERP server.
    pub fn add_raw_peer(&self, name: &str, key: &str) {
        let machine = MachinePrivateKey::random().public_key().to_string();
        self.inner.change(|s| {
            s.register(machine.clone(), key.to_owned(), name);
            s.nodes.get_mut(&machine).unwrap().home_derp = 1;
        });
    }

    /// Give the node `name` another IPv6 address, or none.
    pub fn set_ipv6(&self, name: &str, ip: Option<Ipv6Addr>) {
        self.inner.change_node(name, |n| n.ipv6 = ip);
    }

    /// Let the node `name` route these prefixes for others.
    pub fn set_routes(&self, name: &str, routes: &[&str]) {
        let routes = routes.iter().map(ToString::to_string).collect();
        self.inner.change_node(name, |n| n.routes = routes);
    }

    /// Make `user` the owner of the node named `name`, and give the node these tags. Control sends
    /// a profile for user 1, `user@example.com`, for user 2, `tagged-devices`, and for user 4, with
    /// an empty login name.
    pub fn set_owner(&self, name: &str, user: u64, tags: &[&str]) {
        self.inner.change(|s| {
            let node = s.nodes.values_mut().find(|n| n.name == name);
            let node = node.expect("a registered node");
            node.user = user;
            node.tags = tags.iter().map(ToString::to_string).collect();
        });
    }

    /// Give the node named `name` the subnet route `route`.
    pub fn set_route(&self, name: &str, route: &str) {
        self.inner.change(|s| {
            let node = s.nodes.values_mut().find(|n| n.name == name);
            node.expect("a registered node").routes = vec![route.to_owned()];
        });
    }

    /// Jail the node `name`, or free it. The nodes learn it from a full list of peers, or with
    /// `delta` from a list of changed ones.
    pub fn set_jailed(&self, name: &str, jailed: bool, delta: bool) {
        self.inner.lock().deltas = delta;
        self.inner.change_node(name, |n| n.jailed = jailed);
    }

    /// Give the node `name` these capabilities besides the defaults.
    pub fn set_caps(&self, name: &str, caps: Value) {
        self.inner.change_node(name, |n| n.caps = caps);
    }

    /// Give every node that registers from now on these capabilities besides the defaults.
    pub fn set_new_caps(&self, caps: Value) {
        self.inner.lock().new_caps = caps;
    }

    /// Give every node these packet filter rules, or null to let everything through.
    pub fn set_filter(&self, rules: Value) {
        self.inner.change(|s| s.filter = rules);
    }

    /// Mark the node `name` as outside tailnet lock, or take the mark away.
    pub fn set_peerapi_only(&self, name: &str, peerapi_only: bool) {
        let mark = |n: &mut Node| n.peerapi_only = peerapi_only;
        self.inner.change_node(name, mark);
    }

    /// Expire the current key of the node `name`, as an admin does.
    pub fn expire(&self, name: &str) {
        self.inner.change_node(name, |n| {
            n.expiry = "2026-01-02T00:00:00Z".into();
            n.expired.push(n.key.clone());
        });
    }

    /// Let the key of the node `name` expire at `expiry`.
    pub fn set_expiry(&self, name: &str, expiry: chrono::DateTime<chrono::Utc>) {
        let expiry = expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        self.inner
            .change_node(name, |n| n.expiry = expiry.clone().into());
    }

    /// Answer no login, or answer them all again.
    pub fn hold_logins(&self, hold: bool) {
        self.inner.change(|s| s.holds_logins = hold);
    }

    /// Let every login wait for an admin, or approve them all.
    pub fn hold_approvals(&self, hold: bool) {
        self.inner.change(|s| s.holds_approvals = hold);
    }

    /// How many logins control has refused.
    pub fn refused(&self) -> usize {
        self.inner.lock().refused
    }

    /// Close every connection when one of the next `n` logins comes.
    pub fn lose_logins(&self, n: usize) {
        self.inner.lock().lost_logins = n;
    }

    /// Whether a lost login is still to come.
    pub fn loses_logins(&self) -> bool {
        self.inner.lock().lost_logins > 0
    }

    /// Tell an unknown node that its key expired, as Headscale 0.29.9 does, and not with a 404.
    pub fn answer_unknown_nodes(&self) {
        self.inner.change(|s| s.unknown_is_expired = true);
    }

    /// Remove the node `name`, as an admin does. Its map requests are then those of an unknown node.
    pub fn remove(&self, name: &str) -> Node {
        let node = self.node(name);
        self.inner.change(|s| drop(s.nodes.remove(&node.machine)));
        node
    }

    /// Know a removed node again, as it was.
    pub fn put_back(&self, node: Node) {
        self.inner
            .change(|s| drop(s.nodes.insert(node.machine.clone(), node)));
    }

    /// Close every open connection, as a restart of control does.
    pub fn drop_connections(&self) {
        self.inner.lock().conns.abort_all();
    }

    /// Close every connection, also each new one.
    pub fn go_away(&self) {
        self.inner.lock().away = true;
        self.drop_connections();
    }

    /// How many map polls the node `id` has opened.
    pub fn polls(&self, id: u64) -> usize {
        self.inner.lock().polls.get(&id).copied().unwrap_or(0)
    }

    /// Wait until `f` holds; checked after every change.
    pub async fn wait_for(&self, f: impl Fn(&Self) -> bool) {
        let mut changed = self.inner.changed.subscribe();
        while !f(self) {
            changed.changed().await.unwrap();
        }
    }
}

/// The tailnet IPv6 address of the node `id`, until a test changes it.
fn ipv6(id: u64) -> Ipv6Addr {
    Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, id as u16)
}

impl State {
    fn register(&mut self, machine: String, key: String, name: &str) {
        // A node that comes back after its removal is a new one, with its own number and addresses.
        if !self.nodes.contains_key(&machine) {
            self.last_id += 1;
        }
        let id = self.last_id;
        self.nodes
            .entry(machine.clone())
            .and_modify(|n| {
                if n.key != key {
                    n.expiry = Value::Null;
                }
                n.key.clone_from(&key);
            })
            .or_insert_with(|| Node {
                id,
                key,
                machine,
                name: name.to_owned(),
                disco: Value::Null,
                endpoints: Value::Null,
                hidden: false,
                services: Value::Null,
                home_derp: 0,
                ipv6: Some(ipv6(id)),
                offered: Vec::new(),
                user: 1,
                tags: Vec::new(),
                routes: Vec::new(),
                jailed: false,
                caps: self.new_caps.clone(),
                peerapi_only: false,
                expiry: Value::Null,
                expired: Vec::new(),
                logins: 0,
                replaced: None,
            });
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn change(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.lock());
        self.changed.send_modify(|n| *n += 1);
    }

    fn change_node(&self, name: &str, f: impl FnOnce(&mut Node)) {
        self.change(|s| f(s.nodes.values_mut().find(|n| n.name == name).unwrap()));
    }

    /// Serve the HTTP/1.1 requests of one connection until it upgrades or closes.
    async fn serve(self: Arc<Self>, mut conn: TcpStream) {
        while let Some(head) = read_head(&mut conn).await {
            let host = header(&head, "host");
            assert_eq!(host, Some(self.authority.as_str()), "{head}");
            let request = head.lines().next().unwrap();
            let version = request.strip_prefix("GET /key?v=");
            if let Some(version) = version.and_then(|rest| rest.strip_suffix(" HTTP/1.1")) {
                version.parse::<u16>().expect("a capability version");
                let key = self.key.public_key().to_string();
                let body = json!({ "legacyPublicKey": key, "publicKey": key }).to_string();
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                conn.write_all((head + &body).as_bytes()).await.unwrap();
                continue;
            }
            if request != "POST /ts2021 HTTP/1.1" {
                conn.write_all(NOT_FOUND).await.unwrap();
                continue;
            }
            expect_upgrade(&head, "tailscale-control-protocol");
            let init = header(&head, "x-tailscale-handshake").expect("a handshake header");
            conn.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\n\
                  Connection: upgrade\r\n\r\n",
            )
            .await
            .unwrap();
            return self.serve_noise(conn, STANDARD.decode(init).unwrap()).await;
        }
    }

    /// The responder's half of Noise IK, then HTTP/2 inside it
    /// (Go `control/controlbase/handshake.go`, `Server`).
    async fn serve_noise(self: Arc<Self>, mut conn: TcpStream, init: Vec<u8>) {
        // Version (2), type (1), length (2), payload (96).
        let (head, payload) = init.split_at(5);
        assert_eq!(head[2..], [1, 0, 96]);
        let version = u16::from_be_bytes([head[0], head[1]]);
        let mut hs = HandshakeStateBuilder::<X25519>::new();
        hs.set_pattern(noise_ik());
        hs.set_is_initiator(false);
        let prologue = format!("Tailscale Control Protocol v{version}");
        hs.set_prologue(prologue.as_bytes());
        hs.set_s(Sensitive::from(zeroize::Zeroizing::new(
            self.key.to_bytes(),
        )));
        let mut hs = hs.build_handshake_state::<ChaCha20Poly1305BigEndian, Blake2s>();
        hs.read_message_vec(payload).expect("a valid initiation");
        let machine = MachinePublicKey::from(hs.get_rs().unwrap()).to_string();
        let response = hs.write_message_vec(&[]).unwrap();
        let mut frame = vec![2, 0, response.len() as u8];
        frame.extend(response);
        conn.write_all(&frame).await.unwrap();

        let (rx, tx) = hs.get_ciphers();
        let codec = BiCodec {
            tx: tx.into(),
            rx: rx.into(),
        };
        let (sink, stream) = Framed::new(conn, codec).split::<Bytes>();
        let io = tokio::io::join(
            StreamReader::new(stream),
            SinkWriter::new(CopyToBytes::new(sink)),
        );
        let service = hyper::service::service_fn(move |req| {
            let (this, machine) = (self.clone(), machine.clone());
            async move { Ok::<_, Infallible>(this.answer(machine, req).await) }
        });
        // An error here is the client hanging up.
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(io), service)
            .await
            .ok();
    }

    async fn answer(
        self: Arc<Self>,
        machine: String,
        req: Request<Incoming>,
    ) -> Response<BoxBody<Bytes, Infallible>> {
        let path = req.uri().path_and_query().unwrap().to_string();
        let is_ssh = req.method() == Method::GET && path.starts_with("/machine/ssh/action/");
        if is_ssh || path.starts_with("/machine/webclient/") {
            let (answer, decision) = oneshot::channel();
            // Dropped with this future, which hyper does when the request is cancelled.
            let (_held, dropped) = oneshot::channel();
            let hold = Hold {
                target: path,
                node_key: req
                    .headers()
                    .get("Ts-Lb")
                    .map(|key| key.to_str().unwrap().to_owned()),
                answer,
                dropped,
            };
            self.holds.send(hold).ok();
            // A test that drops `answer` has ended.
            let answer = decision.await.unwrap_or_default();
            return Response::new(full(answer.to_string()));
        }
        if req.method() != Method::POST {
            return not_found();
        }
        let Ok(body) = req.into_body().collect().await else {
            return Response::new(full(String::new()));
        };
        let body: Value = serde_json::from_slice(&body.to_bytes()).unwrap_or_default();
        match path.as_str() {
            "/machine/register" => {
                let lost = {
                    let mut s = self.lock();
                    let lost = s.lost_logins > 0;
                    if lost {
                        s.lost_logins -= 1;
                        s.conns.abort_all();
                    }
                    lost
                };
                if lost {
                    std::future::pending::<()>().await;
                }
                let mut changed = self.changed.subscribe();
                while self.lock().holds_logins {
                    changed.changed().await.ok();
                }
                let key = body["NodeKey"].as_str().unwrap().to_owned();
                let name = body["Hostinfo"]["Hostname"].as_str().unwrap();
                let has_auth_key = body["Auth"]["AuthKey"]
                    .as_str()
                    .is_some_and(|k| !k.is_empty());
                let mut visited = false;
                if let Some(url) = body["Followup"].as_str().filter(|url| !url.is_empty()) {
                    // The answer comes once the person was there.
                    let mut changed = self.changed.subscribe();
                    while !self.lock().visited.iter().any(|v| v == url) {
                        changed.changed().await.ok();
                    }
                    visited = true;
                }
                let mut refusal = self.lock().refusal.clone();
                let mut expired = false;
                let mut auth_url = String::new();
                let mut approved = true;
                self.change(|s| {
                    approved = !s.holds_approvals;
                    let mut known = false;
                    if let Some(node) = s.nodes.get_mut(&machine) {
                        node.logins += 1;
                        expired = node.expired.contains(&key);
                        known = node.key == key;
                    }
                    if expired {
                        refusal.clear();
                    } else if refusal.is_empty() {
                        if s.asks_for_visits && !(has_auth_key || visited || known) {
                            s.urls += 1;
                            auth_url = format!("https://login.example/{}", s.urls);
                            return;
                        }
                        s.register(machine.clone(), key, name);
                        let node = s.nodes.get_mut(&machine).unwrap();
                        node.replaced = body["OldNodeKey"].as_str().map(ToOwned::to_owned);
                    }
                });
                if !refusal.is_empty() {
                    self.lock().refused += 1;
                }
                Response::new(full(
                    json!({
                        "User": { "ID": 1 },
                        "Login": { "ID": 2, "Provider": "", "LoginName": "" },
                        "NodeKeyExpired": expired,
                        "MachineAuthorized": approved && refusal.is_empty() && auth_url.is_empty(),
                        "AuthURL": auth_url,
                        "Error": refusal,
                    })
                    .to_string(),
                ))
            }
            "/machine/map" => self.map(machine, &body),
            _ => not_found(),
        }
    }

    fn map(self: Arc<Self>, machine: String, req: &Value) -> Response<BoxBody<Bytes, Infallible>> {
        let stream = req["Stream"] == true;
        let mut known = false;
        self.change(|s| {
            let Some(node) = s.nodes.get_mut(&machine) else {
                return;
            };
            // A poll with a key that was replaced since is refused, as control does.
            known = req["NodeKey"] == node.key.as_str();
            if !known {
                return;
            }
            node.disco = req["DiscoKey"].clone();
            if req["Endpoints"].is_array() {
                node.endpoints = req["Endpoints"].clone();
            }
            if req["Hostinfo"]["Services"].is_array() {
                node.services = req["Hostinfo"]["Services"].clone();
            }
            if let Some(offered) = req["Hostinfo"]["RoutableIPs"].as_array() {
                let offered = offered.iter().map(|p| p.as_str().unwrap().to_owned());
                node.offered = offered.collect();
            }
            if let Some(region) = req["Hostinfo"]["NetInfo"]["PreferredDERP"].as_u64() {
                node.home_derp = region;
            }
            if stream {
                *s.polls.entry(node.id).or_default() += 1;
            }
        });
        if !known {
            if !(stream && self.lock().unknown_is_expired) {
                return not_found();
            }
            let node = json!({
                "Key": req["NodeKey"],
                "KeyExpiry": "1970-01-01T00:00:01Z",
                "Expired": true,
            });
            let map = json!({ "Node": node }).to_string().into_bytes();
            let len = (map.len() as u32).to_le_bytes();
            let frame = Frame::data([&len[..], &map].concat().into());
            let once = futures_util::stream::once(async move { Ok(frame) });
            return Response::new(BoxBody::new(StreamBody::new(once)));
        }
        if !stream {
            return Response::new(full(String::new()));
        }
        let mut changed = self.changed.subscribe();
        changed.mark_changed();
        let maps = futures_util::stream::unfold(changed, move |mut changed| {
            let (this, machine) = (self.clone(), machine.clone());
            async move {
                changed.changed().await.ok()?;
                changed.borrow_and_update();
                // The poll of a removed node ends.
                let map = this.map_response(&machine)?.to_string();
                let mut frame = (map.len() as u32).to_le_bytes().to_vec();
                frame.extend(map.into_bytes());
                Some((Ok(Frame::data(frame.into())), changed))
            }
        });
        Response::new(BoxBody::new(StreamBody::new(maps)))
    }

    fn map_response(&self, machine: &str) -> Option<Value> {
        let s = self.lock();
        let me = s.nodes.get(machine)?.to_json(true);
        let peers: Vec<_> = s
            .nodes
            .values()
            .filter(|n| n.machine != machine)
            .map(|n| n.to_json(s.with_endpoints))
            .map(|mut n| {
                if s.without_services {
                    n["Hostinfo"] = json!({});
                }
                n
            })
            .collect();
        // MagicDNS for the names of the nodes.
        let mut dns = json!({ "Proxied": true, "Domains": ["example.ts.net"] });
        for (key, value) in s.dns.as_object().into_iter().flatten() {
            dns[key] = value.clone();
        }
        let peers_field = if s.deltas { "PeersChanged" } else { "Peers" };
        let everything = json!([{
            "SrcIPs": ["*"],
            "DstPorts": [{ "IP": "*", "Ports": { "First": 0, "Last": 65535 } }],
        }]);
        Some(json!({
            "Node": me,
            "DERPMap": s.derp_map,
            "Domain": "example.com",
            "DNSConfig": dns,
            peers_field: peers,
            "PacketFilter": if s.filter.is_null() { &everything } else { &s.filter },
            "UserProfiles": [
                { "ID": 1, "LoginName": "user@example.com", "DisplayName": "User" },
                { "ID": 2, "LoginName": "tagged-devices", "DisplayName": "Tagged Devices" },
                { "ID": 4, "LoginName": "", "DisplayName": "Nameless" },
            ],
            "SSHPolicy": s.ssh_policy,
        }))
    }
}

fn full(body: String) -> BoxBody<Bytes, Infallible> {
    Full::new(Bytes::from(body)).boxed()
}

fn not_found() -> Response<BoxBody<Bytes, Infallible>> {
    let mut response = Response::new(full("not found\n".to_owned()));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response
}

/// The answer to an HTTP/1.1 request for anything a fake server does not have.
pub const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

/// Check the headers that ask to switch the connection to `protocol`.
pub fn expect_upgrade(head: &str, protocol: &str) {
    assert_eq!(header(head, "upgrade"), Some(protocol), "{head}");
    let connection = header(head, "connection").unwrap_or_default();
    assert!(connection.eq_ignore_ascii_case("upgrade"), "{head}");
}

/// Read an HTTP/1.1 request head, and nothing after it. `None` when the client hung up.
pub async fn read_head(conn: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(conn.read_u8().await.ok()?);
    }
    Some(String::from_utf8(head).unwrap())
}

/// The value of the header `name` (lower case) in a request head.
pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

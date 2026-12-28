//! SSH check mode (`holdAndDelegate`) through the real server: a client logs in over the tailnet,
//! the server holds it and asks control, and control decides. Who a policy lets in, and when it ends
//! the sessions of a client that is in.

use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};

use serde_json::{Value, json};
use tailscale::{
    Config, Device,
    netstack::TcpStream,
    ssh::{
        ChannelContext, ChannelEvent, ChannelHandler, ChannelServer, SshDecision, SshDenyReason,
        russh::{
            self, Channel, ChannelId, ChannelMsg, MethodKind,
            client::{AuthResult, KeyboardInteractiveAuthResponse as Interactive},
            keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
            server::Handle,
        },
    },
};
use tokio::task::JoinSet;

use crate::{
    nodes::{Net, sees_peer},
    within,
};

/// The SSH username of each session that was told to end.
static ENDED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// A session that answers all input with the local user it runs as.
struct WhoAmI {
    session: Handle,
    channel: ChannelId,
    user: String,
    ssh_user: String,
}

impl ChannelHandler for WhoAmI {
    type Error = std::io::Error;

    async fn new(
        _: tokio::runtime::Handle,
        channel: ChannelId,
        session: Handle,
        _: Arc<Device>,
        ctx: &ChannelContext,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            session,
            channel,
            user: ctx.accept.local_user.clone(),
            ssh_user: ctx.ssh_user.clone(),
        })
    }

    async fn handle_event(&mut self, event: &ChannelEvent) -> Result<(), Self::Error> {
        match event {
            ChannelEvent::Data(_) => {
                let user = self.user.clone().into_bytes();
                self.session.data(self.channel, user).await.unwrap();
            }
            ChannelEvent::Close => ENDED.lock().unwrap().push(self.ssh_user.clone()),
            _ => {}
        }
        Ok(())
    }
}

/// An SSH client that trusts any host key: the tailnet has already authenticated the server.
struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn server_config() -> russh::server::Config {
    russh::server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        ..Default::default()
    }
}

/// A server node, a client node and the network between them.
struct Fixture {
    net: Net,
    client: Device,
    server: Arc<Device>,
    _serve: JoinSet<()>,
}

impl Fixture {
    /// Start an SSH server whose policy sends every client to `check`.
    async fn start(check: Value) -> Self {
        let net = Net::start().await;
        net.control.set_ssh_policy(json!({ "rules": [{
            "principals": [{ "any": true }],
            "sshUsers": { "visitor": "guest" },
            "action": check,
        }] }));
        let (client, server) = tokio::join!(net.join("client"), net.join("server"));
        let server = Arc::new(server);
        within("the policy", async {
            while server
                .ssh_policy()
                .await
                .unwrap()
                .is_none_or(|p| p.rules.is_empty())
            {
                tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            }
        })
        .await;
        let addr = (server.ipv4_addr().await.unwrap(), 22).into();
        let config = server_config();
        let mut serve = JoinSet::new();
        let device = server.clone();
        serve.spawn(async move {
            device
                .serve_ssh::<ChannelServer<WhoAmI>>(config, addr)
                .await
                .unwrap();
        });
        Self {
            net,
            client,
            server,
            _serve: serve,
        }
    }

    /// Change the policy, and wait until the server has it.
    async fn set_policy(&self, mut rules: Vec<Value>) {
        // No node has this ID. It tells this policy from the one before.
        let mark = format!("mark-{}", rand::random::<u64>());
        rules.push(json!({
            "principals": [{ "node": mark }],
            "sshUsers": { "*": "nobody" },
            "action": { "accept": true },
        }));
        self.net.control.set_ssh_policy(json!({ "rules": rules }));
        within("the policy", async {
            while self
                .server
                .ssh_policy()
                .await
                .unwrap()
                .is_none_or(|p| p.rules.last().is_none_or(|r| r.principals[0].node != mark))
            {
                tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// Log in as `user`, whom the policy accepts at once.
    async fn login(&self, user: &str) -> russh::client::Handle<Client> {
        let mut ssh = self.connect().await;
        let result = within("the login", ssh.authenticate_none(user)).await;
        assert!(matches!(result, Ok(AuthResult::Success)), "{result:?}");
        ssh
    }

    /// Open an SSH connection and do the key exchange.
    async fn connect(&self) -> russh::client::Handle<Client> {
        self.connect_to(22).await
    }

    /// [`connect`](Self::connect) to a server on `port`.
    async fn connect_to(&self, port: u16) -> russh::client::Handle<Client> {
        let addr = (self.server.ipv4_addr().await.unwrap(), port).into();
        let handshake = async {
            // The server binds its port on its own task.
            let conn: TcpStream = loop {
                if let Ok(conn) = self.client.tcp_connect(addr).await {
                    break conn;
                }
                tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            };
            russh::client::connect_stream(Default::default(), conn, Client).await
        };
        within("the SSH connection", handshake).await.unwrap()
    }
}

/// Open a session and return what it says it runs as.
async fn who_am_i(ssh: &russh::client::Handle<Client>) -> String {
    let channel = within("the session", ssh.channel_open_session()).await;
    ask(&mut channel.unwrap()).await
}

/// Try to log in with "none" as `user`, and return the text that the client is refused with.
async fn refused(fixture: &Fixture, user: &str) -> String {
    refused_by(fixture.connect().await, user).await
}

/// [`refused`] on an open connection.
async fn refused_by(mut ssh: russh::client::Handle<Client>, user: &str) -> String {
    let result = within("the refusal", ssh.authenticate_none(user)).await;
    let AuthResult::Failure {
        remaining_methods, ..
    } = result.unwrap()
    else {
        panic!("{user:?} got in");
    };
    assert_eq!(&*remaining_methods, &[MethodKind::KeyboardInteractive]);
    let shown = ssh.authenticate_keyboard_interactive_start(user, None);
    let shown = within("the reason", shown).await.unwrap();
    let Interactive::InfoRequest {
        instructions,
        prompts,
        ..
    } = shown
    else {
        panic!("no reason: {shown:?}");
    };
    assert!(prompts.is_empty());
    let end = ssh.authenticate_keyboard_interactive_respond(vec![]);
    let end = within("the end", end).await.unwrap();
    let Interactive::Failure {
        remaining_methods, ..
    } = end
    else {
        panic!("{user:?} got in: {end:?}");
    };
    assert!(remaining_methods.is_empty(), "nothing left to try");
    instructions
}

/// How many connections that have not logged in a peer may have.
const LOGINS: usize = 8;

/// How many of them all peers together may have.
const ALL_LOGINS: usize = 32;

/// Open a connection that does not log in. `None` if the server closes it, and an error if the server
/// lets it wait.
async fn silent_connection(
    from: &Device,
    addr: std::net::SocketAddr,
) -> Result<Option<TcpStream>, tokio::time::error::Elapsed> {
    use tokio::io::AsyncReadExt as _;

    let mut conn = from.tcp_connect(addr).await.unwrap();
    // The server says its version first, on every connection that it serves.
    let mut version = [0; 4];
    let read = conn.read_exact(&mut version);
    let read = tokio::time::timeout(core::time::Duration::from_secs(5), read).await?;
    Ok(read.is_ok().then_some(conn))
}

/// Connections that do not log in take only a part of the places, however many peers they come from.
/// One more is closed at once, and those that have logged in go on.
#[tokio::test(flavor = "multi_thread")]
async fn peers_that_never_log_in_leave_places_for_the_logged_in() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let addr: std::net::SocketAddr = (fixture.server.ipv4_addr().await.unwrap(), 22).into();
    let early = fixture.login("visitor").await;

    let names: Vec<_> = (0..=ALL_LOGINS / LOGINS)
        .map(|n| format!("peer{n}"))
        .collect();
    let mut peers = Vec::new();
    for name in &names {
        peers.push(fixture.net.join(name).await);
        sees_peer(&fixture.server, |p| p.display_name.starts_with(name)).await;
    }
    let (late, silent_peers) = peers.split_last().unwrap();

    let mut silent = Vec::new();
    for peer in silent_peers {
        for _ in 0..LOGINS {
            let conn = within("a silent connection", silent_connection(peer, addr)).await;
            silent.push(conn.unwrap().expect("there is room"));
        }
    }
    assert_eq!(silent.len(), ALL_LOGINS);
    let refused = silent_connection(late, addr).await;
    assert!(matches!(refused, Ok(None)), "closed at once: {refused:?}");

    // The server has places left, and the one that logged in has not lost its own.
    within("a session", early.channel_open_session())
        .await
        .unwrap();

    // With one silent connection less, the other peer logs in. Then its login no longer counts, so
    // there is room for a silent one again beside it.
    drop(silent.pop());
    let (late_ssh, login) = within("the late login", async {
        loop {
            let conn = late.tcp_connect(addr).await.unwrap();
            // The server can still be busy with the end of the silent one.
            let ssh = russh::client::connect_stream(Default::default(), conn, Client).await;
            let Ok(mut ssh) = ssh else { continue };
            let login = ssh.authenticate_none("visitor").await;
            break (ssh, login);
        }
    })
    .await;
    assert!(matches!(login, Ok(AuthResult::Success)), "{login:?}");
    let again = silent_connection(late, addr).await;
    silent.push(again.unwrap().expect("the login no longer counts"));
    within("a session", late_ssh.channel_open_session())
        .await
        .unwrap();
}

/// A peer that opens many connections and never logs in keeps nobody else out. It gets its
/// share, and a login that is over does not count.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_never_logs_in_keeps_nobody_else_out() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let other = fixture.net.join("other").await;
    sees_peer(&fixture.server, |p| p.display_name.starts_with("other")).await;
    let addr: std::net::SocketAddr = (fixture.server.ipv4_addr().await.unwrap(), 22).into();
    // This one waits for the server to listen.
    drop(fixture.connect().await);

    let silent = within("the silent connections", async {
        let mut silent = Vec::new();
        let mut refused = 0;
        // It ends when the server has no slot left for anybody, or refuses again and again. A few can
        // be refused while the server is still busy with the end of the connection above.
        while silent.len() < 64 && refused < 2 * LOGINS {
            match silent_connection(&fixture.client, addr).await {
                Ok(Some(conn)) => silent.push(conn),
                Ok(None) | Err(_) => refused += 1,
            }
        }
        silent
    })
    .await;
    let conn = other.tcp_connect(addr).await.unwrap();
    let login = async {
        let mut ssh = russh::client::connect_stream(Default::default(), conn, Client)
            .await
            .unwrap();
        ssh.authenticate_none("visitor").await
    };
    let login = within("the login of the other peer", login).await;
    assert!(matches!(login, Ok(AuthResult::Success)), "{login:?}");

    assert_eq!(silent.len(), LOGINS, "the share of one peer");

    // Once it has room again, the first peer gets in as often as it logs in.
    drop(silent);
    let mut open = Vec::new();
    within("the logins after that", async {
        while open.len() < 2 * LOGINS {
            let conn = fixture.client.tcp_connect(addr).await.unwrap();
            let ssh = russh::client::connect_stream(Default::default(), conn, Client).await;
            // The server can still be busy with the end of the silent ones.
            let Ok(mut ssh) = ssh else { continue };
            let login = ssh.authenticate_none("visitor").await;
            assert!(matches!(login, Ok(AuthResult::Success)), "{login:?}");
            open.push(ssh);
        }
    })
    .await;
    assert!(open.iter().all(|ssh| !ssh.is_closed()));
}

/// A peer has one share, whichever of its addresses it uses: of the logins, and of the held checks.
#[tokio::test(flavor = "multi_thread")]
async fn the_addresses_of_a_peer_share_its_limits() {
    use tokio::io::AsyncReadExt as _;

    /// How many checks of one peer may be held.
    const CHECKS: usize = 4;

    let fixture = Fixture::start(json!({ "holdAndDelegate": DELEGATE })).await;
    let dual_stack = |name| {
        fixture.net.join_with(Config {
            enable_ipv6: true,
            ..fixture.net.config(name)
        })
    };
    let (peer, server) = tokio::join!(dual_stack("peer"), dual_stack("dual-stack"));
    sees_peer(&peer, |p| p.display_name.starts_with("dual-stack")).await;
    sees_peer(&server, |p| p.display_name.starts_with("peer")).await;
    let server = Arc::new(server);
    // This listens on the addresses of both families.
    let any = (std::net::Ipv4Addr::UNSPECIFIED, 22).into();
    let mut serve = JoinSet::new();
    let device = server.clone();
    serve.spawn(async move {
        let served = device.serve_ssh::<ChannelServer<WhoAmI>>(server_config(), any);
        served.await.unwrap();
    });
    let addrs: [std::net::SocketAddr; 2] = [
        (server.ipv4_addr().await.unwrap(), 22).into(),
        (server.ipv6_addr().await.unwrap(), 22).into(),
    ];
    let connect = async |addr| {
        within("the connection", async {
            loop {
                // The server binds its port on its own task.
                if let Ok(conn) = peer.tcp_connect(addr).await {
                    break conn;
                }
                tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            }
        })
        .await
    };

    // As many held checks as each address could have if it had a share of its own.
    let mut logins = JoinSet::new();
    for addr in addrs.into_iter().cycle().take(2 * CHECKS) {
        let conn = connect(addr).await;
        logins.spawn(async move {
            let ssh = russh::client::connect_stream(Default::default(), conn, Client);
            ssh.await.unwrap().authenticate_none("visitor").await
        });
    }
    for _ in 0..CHECKS {
        let ended = within("the checks over the limit to end", logins.join_next()).await;
        let ended = ended.unwrap().unwrap();
        assert!(!matches!(ended, Ok(AuthResult::Success)), "{ended:?}");
    }
    let next = tokio::time::timeout(core::time::Duration::from_secs(1), logins.join_next());
    assert!(next.await.is_err(), "the others are still held");
    logins.shutdown().await;

    // The logins, on one address after the other. A few can be refused while the server is still
    // busy with the end of the checks.
    let silent = within("the silent connections", async {
        let mut silent = Vec::new();
        let mut refused = 0;
        for addr in addrs.into_iter().cycle() {
            let mut conn = connect(addr).await;
            let mut version = [0; 4];
            match conn.read_exact(&mut version).await {
                Ok(_) => silent.push(conn),
                Err(_) => refused += 1,
            }
            if silent.len() > LOGINS || refused == 2 * LOGINS {
                break;
            }
        }
        silent
    })
    .await;
    assert_eq!(silent.len(), LOGINS, "both addresses together");
}

/// Ask an open session who it runs as.
async fn ask(channel: &mut Channel<russh::client::Msg>) -> String {
    within("the answer", async {
        channel.data(&b"?"[..]).await.unwrap();
        loop {
            if let ChannelMsg::Data { data } = channel.wait().await.unwrap() {
                return String::from_utf8(data.to_vec()).unwrap();
            }
        }
    })
    .await
}

/// Wait until the server ends the session, and return what the user reads on standard error.
async fn last_words(mut channel: Channel<russh::client::Msg>) -> String {
    within("the end of the session", async {
        let mut stderr = Vec::new();
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::ExtendedData { data, ext: 1 } = msg {
                stderr.extend_from_slice(&data);
            }
        }
        String::from_utf8(stderr).unwrap()
    })
    .await
}

/// Wait until `sessions` sessions of `user` were told to end. The server tells them on tasks of
/// their own, so the client can see the end of the connection first.
async fn told_to_end(user: &str, sessions: usize) {
    within("the end of every session", async {
        while ENDED.lock().unwrap().iter().filter(|u| *u == user).count() < sessions {
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Wait until the server closes the connection.
async fn closed(ssh: &russh::client::Handle<Client>) {
    within("the end of the connection", async {
        while !ssh.is_closed() {
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// What Go writes to a session whose access is revoked (`ssh/tailssh/tailssh.go:1097-1101,1402-1406`).
const REVOKED: &str = "\r\n\r\nAccess revoked.\r\n\r\n\r\n";

/// A rule for the nodes of `user@example.com`, who own every node that a test does not change.
fn rule(local_user: &str, action: Value) -> Value {
    json!({
        "principals": [{ "userLogin": "user@example.com" }],
        "sshUsers": { "*": local_user },
        "action": action,
    })
}

/// Where the policy sends a check. Any host will do: the node asks its own control server.
const DELEGATE: &str = "https://unused.example.com/machine/ssh/action/from/$SRC_NODE_ID/to/\
                        $DST_NODE_ID?src=$SRC_NODE_IP&dst=$DST_NODE_IP&ssh=$SSH_USER\
                        &local=$LOCAL_USER";

#[tokio::test(flavor = "multi_thread")]
async fn control_approves_or_rejects_a_held_login() {
    let fixture = Fixture::start(json!({ "holdAndDelegate": DELEGATE })).await;
    let control = &fixture.net.control;
    let (from, to) = (control.node("client"), control.node("server"));

    // Approved, after control sent the node on to a second question.
    let mut ssh = fixture.connect().await;
    let login = tokio::spawn(async move { (ssh.authenticate_none("visitor").await.unwrap(), ssh) });
    let hold = within("the check", control.hold()).await;
    assert_eq!(
        hold.target,
        format!(
            "/machine/ssh/action/from/{}/to/{}?src=100.64.0.{0}&dst=100.64.0.{1}\
             &ssh=visitor&local=guest",
            from.id, to.id
        )
    );
    assert_eq!(hold.node_key, Some(to.key));
    assert!(!login.is_finished(), "let in before control decided");
    let next = json!({ "holdAndDelegate": "https://unused.example.com/machine/ssh/action/second" });
    hold.answer.send(next).unwrap();
    let hold = within("the second check", control.hold()).await;
    assert_eq!(hold.target, "/machine/ssh/action/second");
    assert!(!login.is_finished(), "let in before control decided");
    hold.answer.send(json!({ "accept": true })).unwrap();
    let (result, ssh) = within("the login", login).await.unwrap();
    assert!(matches!(result, AuthResult::Success), "{result:?}");
    assert_eq!(who_am_i(&ssh).await, "guest");

    // Rejected.
    let mut ssh = fixture.connect().await;
    let login = tokio::spawn(async move { ssh.authenticate_none("visitor").await });
    let hold = within("the check", control.hold()).await;
    hold.answer.send(json!({ "reject": true })).unwrap();
    let result = within("the refusal", login).await.unwrap();
    assert!(
        !matches!(result, Ok(AuthResult::Success)),
        "let in although control rejected it"
    );
}

/// With a message for the user, the client sees it before the server asks control.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_login_shows_the_message_first() {
    let message = "Visit https://login.example.com/a/1 to continue.\n";
    let fixture = Fixture::start(json!({ "holdAndDelegate": DELEGATE, "message": message })).await;
    let control = &fixture.net.control;

    let mut ssh = fixture.connect().await;
    let login = tokio::spawn(async move {
        let first = ssh.authenticate_none("visitor").await.unwrap();
        assert!(matches!(first, AuthResult::Failure { .. }), "{first:?}");
        let shown = ssh
            .authenticate_keyboard_interactive_start("visitor", None)
            .await
            .unwrap();
        let Interactive::InfoRequest {
            instructions,
            prompts,
            ..
        } = shown
        else {
            panic!("no message: {shown:?}");
        };
        assert_eq!(instructions.trim_end(), message.trim_end());
        assert!(prompts.is_empty());
        let result = ssh.authenticate_keyboard_interactive_respond(vec![]).await;
        (result.unwrap(), ssh)
    });
    let hold = within("the check", control.hold()).await;
    assert!(!login.is_finished(), "let in before control decided");
    hold.answer.send(json!({ "accept": true })).unwrap();
    let (result, ssh) = within("the login", login).await.unwrap();
    assert!(matches!(result, Interactive::Success), "{result:?}");
    assert_eq!(who_am_i(&ssh).await, "guest");
}

/// A client that hangs up while it is held takes its question to control with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_ends_its_check() {
    let fixture = Fixture::start(json!({ "holdAndDelegate": DELEGATE })).await;
    let control = &fixture.net.control;

    let mut ssh = fixture.connect().await;
    let mut login = JoinSet::new();
    login.spawn(async move { ssh.authenticate_none("visitor").await });
    let hold = within("the check", control.hold()).await;
    // Ends the client's connection with it.
    login.shutdown().await;
    let gone: Result<Infallible, _> = within("the end of the request", hold.dropped).await;
    gone.unwrap_err();
    assert!(hold.answer.is_closed(), "nobody waits for the decision");

    // The server still serves the next client.
    let mut ssh = fixture.connect().await;
    let login = tokio::spawn(async move { ssh.authenticate_none("visitor").await });
    let hold = within("the next check", control.hold()).await;
    hold.answer.send(json!({ "accept": true })).unwrap();
    let result = within("the login", login).await.unwrap().unwrap();
    assert!(matches!(result, AuthResult::Success), "{result:?}");
}

/// A `userLogin` principal lets in the nodes of the user with that login, whatever their tags are,
/// and nobody else (Go `principalMatchesTailscaleIdentity`, `ssh/tailssh/tailssh.go:1790-1807`).
/// A node whose owner has no profile gets in by no rule: `WhoIs` does not know it
/// (`ipn/ipnlocal/local.go:1851-1854`, `ssh/tailssh/tailssh.go:807-810`).
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_lets_in_the_nodes_of_a_user() {
    let net = Net::start().await;
    let server = net.join("server").await;
    let control = &net.control;
    let nodes = [
        ("laptop", 1, &[][..]),
        ("tagged-by-user", 1, &["tag:ci"]),
        ("tagged", 2, &["tag:ci"]),
        ("no-profile", 3, &[]),
        ("no-owner", 0, &["tag:ci"]),
        ("empty-login", 4, &[]),
    ];
    for (name, user, tags) in nodes {
        control.add_peer(name);
        control.set_owner(name, user as u64, tags);
    }
    // Set last, so the server that has it also has the nodes.
    let let_in = async |principal: Value| {
        let policy = json!({ "rules": [{
            "principals": [principal],
            "sshUsers": { "visitor": "guest" },
            "action": { "accept": true },
        }] });
        control.set_ssh_policy(policy.clone());
        let want = principal["userLogin"].as_str().unwrap_or_default();
        within("the policy", async {
            loop {
                let held = server.ssh_policy().await.unwrap();
                if held.is_some_and(|p| {
                    // No rule until the first policy arrives.
                    let Some(rule) = p.rules.first() else {
                        return false;
                    };
                    let held = &rule.principals[0];
                    held.user_login == want && held.any == (principal["any"] == true)
                }) {
                    break;
                }
                tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            }
        })
        .await;
        for (name, user, tags) in nodes {
            let id = format!("n{}", control.node(name).id);
            sees_peer(&server, |p| {
                p.stable_id.0 == id && p.user_id == user && p.tags == tags
            })
            .await;
        }
        let mut accepted = Vec::new();
        for (name, ..) in nodes {
            // A socket of both families reports an IPv4 client as `::ffff:a.b.c.d`.
            let ip = control.node(name).ip();
            let decision = server.authorize_ssh((ip, 1024).into(), "visitor").await;
            let mapped = (ip.to_ipv6_mapped(), 1024).into();
            assert_eq!(
                server.authorize_ssh(mapped, "visitor").await.unwrap(),
                decision.clone().unwrap()
            );
            if let SshDecision::Accept(accept) = decision.unwrap() {
                assert_eq!(accept.local_user, "guest");
                accepted.push(name);
            }
        }
        accepted
    };

    assert_eq!(
        let_in(json!({ "userLogin": "user@example.com" })).await,
        ["laptop", "tagged-by-user"]
    );
    assert_eq!(
        let_in(json!({ "userLogin": "tagged-devices" })).await,
        ["tagged"]
    );
    let nobody: [&str; 0] = [];
    assert_eq!(
        let_in(json!({ "userLogin": "other@example.com" })).await,
        nobody
    );
    // The login is compared as it is, and an empty one names nobody.
    assert_eq!(
        let_in(json!({ "userLogin": "USER@example.com" })).await,
        nobody
    );
    assert_eq!(let_in(json!({ "userLogin": "" })).await, nobody);
    assert_eq!(
        let_in(json!({ "any": true })).await,
        ["laptop", "tagged-by-user", "tagged", "empty-login"]
    );
}

/// A rule that rejects a user stops that user's nodes, although a later rule lets everybody in.
/// Only the node that holds the source address counts: a subnet router does not vouch for the
/// hosts behind it (Go `nodeByIP`, `ipn/ipnlocal/local.go:1797-1856`).
#[tokio::test(flavor = "multi_thread")]
async fn a_reject_rule_for_a_user_wins_over_a_later_accept_rule() {
    let net = Net::start().await;
    let config = Config {
        accept_routes: true,
        ..net.config("server")
    };
    let server = net.join_with(config).await;
    let control = &net.control;
    for (name, user) in [("laptop", 1), ("router", 2)] {
        control.add_peer(name);
        control.set_owner(name, user, &[]);
    }
    control.set_route("router", "10.9.0.0/24");
    control.set_ssh_policy(json!({ "rules": [
        {
            "principals": [{ "userLogin": "user@example.com" }],
            "action": { "reject": true, "message": "not you" },
        },
        {
            "principals": [{ "any": true }],
            "sshUsers": { "visitor": "guest" },
            "action": { "accept": true },
        },
    ] }));
    within("the policy", async {
        while server
            .ssh_policy()
            .await
            .unwrap()
            .is_none_or(|p| p.rules.len() != 2)
        {
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    let router = control.node("router");
    sees_peer(&server, |p| {
        p.stable_id.0 == format!("n{}", router.id)
            && p.allowed_routes.contains(&"10.9.0.0/24".parse().unwrap())
    })
    .await;

    let decide = async |ip: core::net::Ipv4Addr| {
        let decision = server.authorize_ssh((ip, 1024).into(), "visitor").await;
        decision.unwrap()
    };
    let message = "not you".to_owned();
    assert_eq!(
        decide(control.node("laptop").ip()).await,
        SshDecision::Deny(SshDenyReason::ExplicitReject { message })
    );
    let host = decide(router.ip()).await;
    assert!(matches!(host, SshDecision::Accept(_)), "{host:?}");
    assert_eq!(
        decide("10.9.0.5".parse().unwrap()).await,
        SshDecision::Deny(SshDenyReason::NoRuleMatched)
    );
}

/// A refused client reads why, with Go's text (`ssh/tailssh/tailssh.go:408-434,471-508`), and one that
/// gets in reads the message of its rule, once.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_reads_why_it_is_refused_and_its_welcome() {
    let fixture =
        Fixture::start(json!({ "accept": true, "message": "Welcome.\nBe kind.\n" })).await;

    let ssh = fixture.login("visitor").await;
    let mut first = within("a session", ssh.channel_open_session())
        .await
        .unwrap();
    first.data(&b"?"[..]).await.unwrap();
    let mut seen = Vec::new();
    within("the welcome and the answer", async {
        while seen.len() < 2 {
            match first.wait().await.unwrap() {
                ChannelMsg::ExtendedData { data, ext: 1 } => seen.push(data.to_vec()),
                ChannelMsg::Data { data } => seen.push(data.to_vec()),
                _ => {}
            }
        }
    })
    .await;
    assert_eq!(seen, [&b"Welcome.\r\nBe kind.\r\n"[..], b"guest"]);
    let mut second = within("a session", ssh.channel_open_session())
        .await
        .unwrap();
    second.data(&b"?"[..]).await.unwrap();
    within("the answer alone", async {
        loop {
            match second.wait().await.unwrap() {
                ChannelMsg::Data { .. } => break,
                ChannelMsg::ExtendedData { data, .. } => panic!("again: {data:?}"),
                _ => {}
            }
        }
    })
    .await;

    assert_eq!(
        refused(&fixture, "bob").await,
        "tailscale: tailnet policy does not permit you to SSH as user \"bob\"\n"
    );
    let not_me = json!({
        "principals": [{ "userLogin": "other@example.com" }],
        "sshUsers": { "*": "guest" },
        "action": { "accept": true },
    });
    fixture.set_policy(vec![not_me]).await;
    assert_eq!(
        refused(&fixture, "visitor").await,
        "tailscale: tailnet policy does not permit you to SSH to this node\n"
    );
    for (message, want) in [("not you", "not you"), ("", "tailscale: access denied")] {
        let reject = json!({ "reject": true, "message": message });
        fixture.set_policy(vec![rule("guest", reject)]).await;
        assert_eq!(refused(&fixture, "visitor").await, want);
    }
}

/// The policy decides for a client that never asks for "none", also when the server offers nothing
/// else. The password and the key do not matter (Go `ServerConfig`, `ssh/tailssh/tailssh.go:590-640`).
#[tokio::test(flavor = "multi_thread")]
async fn a_password_or_a_key_logs_in_whom_the_policy_accepts() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let addr = (fixture.server.ipv4_addr().await.unwrap(), 2222).into();
    let config = russh::server::Config {
        methods: (&[MethodKind::None][..]).into(),
        ..server_config()
    };
    let mut serve = JoinSet::new();
    let device = fixture.server.clone();
    serve.spawn(async move {
        let served = device.serve_ssh::<ChannelServer<WhoAmI>>(config, addr);
        served.await.unwrap();
    });
    let key = || {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        PrivateKeyWithHashAlg::new(Arc::new(key), None)
    };

    // "visitor" is the only user that the policy maps.
    for user in ["visitor", "visitor+password", "bob", "bob+password"] {
        let mut by_password = fixture.connect_to(2222).await;
        let login = by_password.authenticate_password(user, "any");
        let password = within("a login by password", login).await.unwrap();
        let mut by_key = fixture.connect_to(2222).await;
        let login = by_key.authenticate_publickey(user, key());
        let key = within("a login by key", login).await.unwrap();
        for (result, ssh) in [(password, by_password), (key, by_key)] {
            if user.starts_with("visitor") {
                assert!(matches!(result, AuthResult::Success), "{user}: {result:?}");
                assert_eq!(who_am_i(&ssh).await, "guest");
            } else {
                assert!(
                    matches!(result, AuthResult::Failure { .. }),
                    "{user}: {result:?}"
                );
            }
        }
    }

    // The suffix asks for a password after "none", from the same user only.
    let mut ssh = fixture.connect_to(2222).await;
    for _ in 0..2 {
        let first = within("none", ssh.authenticate_none("visitor+password")).await;
        let AuthResult::Failure {
            remaining_methods,
            partial_success: true,
        } = first.unwrap()
        else {
            panic!("a password is still needed");
        };
        assert_eq!(&*remaining_methods, &[MethodKind::Password]);
        let other = within("bob", ssh.authenticate_password("bob+password", "any")).await;
        assert!(matches!(other, Ok(AuthResult::Failure { .. })), "{other:?}");
    }
    let first = within("none", ssh.authenticate_none("visitor+password")).await;
    assert!(matches!(first, Ok(AuthResult::Failure { .. })), "{first:?}");
    let login = ssh.authenticate_password("visitor+password", "any");
    let last = within("the password", login).await;
    assert!(matches!(last, Ok(AuthResult::Success)), "{last:?}");
    assert_eq!(who_am_i(&ssh).await, "guest");
}

/// The shell server refuses a login whose local user does not exist. The client reads it at login, not
/// as a session that closes at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_login_needs_its_local_user() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let accept = json!({ "accept": true });
    fixture
        .set_policy(vec![rule("no-such-user-xyz", accept)])
        .await;
    let addr = (fixture.server.ipv4_addr().await.unwrap(), 2222).into();
    let mut serve = JoinSet::new();
    serve.spawn(fixture.server.clone().listen_ssh(server_config(), addr));
    assert_eq!(
        refused_by(fixture.connect_to(2222).await, "visitor").await,
        "tailscale: failed to look up local user \"no-such-user-xyz\" \n"
    );
}

/// The user that runs this test. A node that is not root can start a shell for nobody else.
fn this_user() -> String {
    let id = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    String::from_utf8(id.stdout).unwrap().trim().to_owned()
}

/// A login shell on a server of its own, which says "ready" and then runs `script`.
struct Shell {
    /// The login of the shell's client.
    ssh: russh::client::Handle<Client>,
    channel: Channel<russh::client::Msg>,
    /// A directory of the test, `$DIR` in the script.
    dir: std::path::PathBuf,
    pid: String,
    _serve: JoinSet<Result<(), tailscale::Error>>,
}

/// `path` as one word of a shell.
fn quoted(path: &std::path::Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

impl Shell {
    /// Start one under the policy `action`.
    async fn start(fixture: &Fixture, action: Value, script: &str) -> Self {
        fixture.set_policy(vec![rule(&this_user(), action)]).await;
        let addr = (fixture.server.ipv4_addr().await.unwrap(), 2222).into();
        let mut serve = JoinSet::new();
        serve.spawn(fixture.server.clone().listen_ssh(server_config(), addr));

        let dir = std::env::temp_dir().join(format!("ts-ssh-shell-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("script");
        let script = format!("DIR={}\necho \"ready:$$.\"\n{script}\n", quoted(&dir));
        std::fs::write(&file, script).unwrap();
        let mut ssh = fixture.connect_to(2222).await;
        let login = within("the login", ssh.authenticate_none("visitor")).await;
        assert!(matches!(login, Ok(AuthResult::Success)), "{login:?}");
        let mut channel = within("a session", ssh.channel_open_session())
            .await
            .unwrap();
        let line = format!("exec /bin/sh {}\n", quoted(&file));
        channel.data(line.as_bytes()).await.unwrap();
        let pid = within("the shell", async {
            let mut seen = String::new();
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Data { data }) => seen += &String::from_utf8_lossy(&data),
                    Some(_) => {}
                    None => panic!("the session ended: {seen:?}"),
                }
                let pid = seen
                    .split_once("ready:")
                    .and_then(|(_, pid)| pid.split_once('.'));
                if let Some((pid, _)) = pid {
                    break pid.to_owned();
                }
            }
        })
        .await;
        Self {
            ssh,
            channel,
            dir,
            pid,
            _serve: serve,
        }
    }

    /// Wait until the hangup of a client that left has reached [`STAYS`].
    async fn hung_up(&self) {
        let hung_up = self.dir.join("hung-up");
        within("the hangup", async {
            while !hung_up.exists() {
                tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// Whether the shell runs.
    fn runs(&self) -> bool {
        let kill = std::process::Command::new("/bin/kill")
            .args(["-0", &self.pid])
            .stderr(std::process::Stdio::null())
            .status();
        kill.unwrap().success()
    }

    /// Wait until the shell has ended.
    async fn ended(&self) {
        within("the end of the shell", async {
            while self.runs() {
                tokio::time::sleep(core::time::Duration::from_millis(20)).await;
            }
        })
        .await;
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        // A test that failed can leave it.
        drop(
            std::process::Command::new("/bin/kill")
                .args(["-9", &self.pid])
                .stderr(std::process::Stdio::null())
                .status(),
        );
        drop(std::fs::remove_dir_all(&self.dir));
    }
}

/// A shell that notes a hangup, and ends only when it is killed.
const STAYS: &str = "trap 'touch \"$DIR/hung-up\"' HUP; while :; do sleep 0.1; done";

/// A login shell whose client hangs up gets a hangup too, and not a kill, so it can clean up (Go
/// `hangupProcess`, `ssh/tailssh/process_unix.go:126-159`).
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_is_hung_up_when_its_client_leaves() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let script = "trap 'touch \"$DIR/cleaned-up\"; exit' HUP; while :; do sleep 0.1; done";
    let shell = Shell::start(&fixture, json!({ "accept": true }), script).await;
    let cleaned_up = shell.dir.join("cleaned-up");
    assert!(!cleaned_up.exists());
    shell
        .ssh
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    within("the shell to clean up", async {
        while !cleaned_up.exists() {
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    shell.ended().await;
}

/// A policy change that takes a client's access away also ends the shell of a channel that the client
/// closed before.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_change_ends_the_shell_of_a_closed_channel() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let shell = Shell::start(&fixture, json!({ "accept": true }), STAYS).await;
    shell.channel.close().await.unwrap();
    shell.hung_up().await;
    assert!(shell.runs(), "its client only left");
    fixture.set_policy(vec![]).await;
    closed(&shell.ssh).await;
    shell.ended().await;
}

/// Channels that a client opens and closes one after the other do not add up to the limit of a
/// connection.
#[tokio::test(flavor = "multi_thread")]
async fn closed_channels_do_not_count() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let ssh = fixture.login("visitor").await;
    for _ in 0..40 {
        // The end of a session takes the server a moment.
        let mut channel = within("a place for the session", async {
            loop {
                if let Ok(channel) = ssh.channel_open_session().await {
                    break channel;
                }
                tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            }
        })
        .await;
        assert_eq!(ask(&mut channel).await, "guest");
        channel.close().await.unwrap();
    }
}

/// A recorder on `node`: it takes one recording, sends the text of it, and hangs up when it is told to.
fn recorder(
    node: Device,
) -> (
    JoinSet<()>,
    tokio::sync::watch::Receiver<String>,
    tokio::sync::oneshot::Sender<()>,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (cast, seen) = tokio::sync::watch::channel(String::new());
    let (hang_up, told) = tokio::sync::oneshot::channel::<()>();
    let mut serve = JoinSet::new();
    serve.spawn(async move {
        let addr = (node.ipv4_addr().await.unwrap(), 80).into();
        let listener = node.tcp_listen(addr).await.unwrap();
        // It speaks only the older of the two protocols, so it closes the probe for the newer one.
        let mut conn = loop {
            let mut conn = listener.accept().await.unwrap();
            let mut start = [0; 4];
            if conn.read_exact(&mut start).await.is_ok() && &start == b"POST" {
                break conn;
            }
        };
        conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
        let reading = async {
            let mut buf = [0; 1024];
            while let Ok(n @ 1..) = conn.read(&mut buf).await {
                cast.send_modify(|all| *all += &String::from_utf8_lossy(&buf[..n]));
            }
            std::future::pending::<()>().await
        };
        tokio::select! {
            () = reading => {}
            _ = told => {}
        }
        drop(conn);
        // The node stays, so its peers hear of the end.
        std::future::pending::<()>().await
    });
    (serve, seen, hang_up)
}

/// The recording of a shell goes on after its client has left, so a recorder that fails then still ends
/// a shell whose policy asks for that.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_recording_ends_the_shell_of_a_client_that_left() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let node = fixture.net.join("recorder").await;
    sees_peer(&fixture.server, |p| p.display_name.starts_with("recorder")).await;
    let addr = format!("{}:80", node.ipv4_addr().await.unwrap());
    let (_recorder, mut cast, hang_up) = recorder(node);
    let action = json!({
        "accept": true,
        "recorders": [addr],
        "onRecordingFailure": {
            "RejectSessionWithMessage": "no recording",
            "TerminateSessionWithMessage": "recording lost",
        },
    });
    let shell = Shell::start(&fixture, action, STAYS).await;
    let recorded = cast.wait_for(|cast| cast.contains("ready:"));
    within("the recording", recorded).await.unwrap();
    shell
        .ssh
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    shell.hung_up().await;
    assert!(shell.runs(), "its client only left");
    // Longer than the server reads the last output. The end of a recording is an empty chunk.
    tokio::time::sleep(core::time::Duration::from_secs(1)).await;
    let ended = cast.borrow().ends_with("\r\n0\r\n\r\n");
    assert!(!ended, "it is still recorded");
    hang_up.send(()).unwrap();
    shell.ended().await;
}

/// The settings that Go reads from the environment reach the server. They count for a whole process,
/// so the test runs itself again, once for each.
#[test]
fn the_environment_limits_logins_idle_connections_and_terminals() {
    const CHILD: &str = "TS_RS_TEST_SSH_ENVIRONMENT_CHILD";
    if let Ok(setting) = std::env::var(CHILD) {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(limited_by(&setting));
        return;
    }
    // Both times come long before the defaults of 2 and 10 minutes.
    let children = [
        ("TS_SSH_LOGIN_GRACE_TIME", "10"),
        ("TS_SSH_IDLE_TIMEOUT", "10s"),
        ("TS_SSH_DISABLE_PTY", "true"),
    ]
    .map(|(setting, value)| {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ssh::the_environment_limits_logins_idle_connections_and_terminals",
                "--nocapture",
            ])
            .env(CHILD, setting)
            .env(setting, value)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        (setting, child)
    });
    for (setting, child) in children {
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{setting}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// What `setting` does, in a process that has it and none of the others.
async fn limited_by(setting: &str) {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    match setting {
        "TS_SSH_LOGIN_GRACE_TIME" => return closed(&fixture.connect().await).await,
        "TS_SSH_IDLE_TIMEOUT" => return closed(&fixture.login("visitor").await).await,
        _ => {}
    }
    let accept = json!({ "accept": true });
    fixture.set_policy(vec![rule(&this_user(), accept)]).await;
    let addr = (fixture.server.ipv4_addr().await.unwrap(), 2222).into();
    let mut serve = JoinSet::new();
    serve.spawn(fixture.server.clone().listen_ssh(server_config(), addr));
    let mut ssh = fixture.connect_to(2222).await;
    let login = within("the login", ssh.authenticate_none("visitor")).await;
    assert!(matches!(login, Ok(AuthResult::Success)), "{login:?}");
    let channel = within("a session", ssh.channel_open_session()).await;
    let mut channel = channel.unwrap();
    within("the end of the session", async {
        let mut status = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Data { data } => panic!("a shell runs: {data:?}"),
                _ => {}
            }
        }
        assert_eq!(status, Some(1));
    })
    .await;
}

/// `autogroup:nonroot` arrives as `"="`: it gives a client the account it asks for, if there is one
/// and it is not the superuser's (Go `mapLocalUser`, `ssh/tailssh/tailssh.go:1749-1772`).
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_for_every_user_but_root_refuses_root() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let every_user = |local_user| rule(local_user, json!({ "accept": true }));
    let ip = fixture.net.control.node("client").ip();
    let decide = async |user: &str| {
        let decision = fixture.server.authorize_ssh((ip, 1024).into(), user).await;
        decision.unwrap()
    };

    fixture.set_policy(vec![every_user("=")]).await;
    for user in ["root", "0", "00", "no-such-user-xyz", ""] {
        assert_eq!(
            decide(user).await,
            SshDecision::Deny(SshDenyReason::NoUserMapping),
            "{user:?}"
        );
        let mut ssh = fixture.connect().await;
        let result = within("the refusal", ssh.authenticate_none(user)).await;
        assert!(
            matches!(result, Ok(AuthResult::Failure { .. })),
            "{user:?}: {result:?}"
        );
    }

    // The next rule still counts, and a rule may name root.
    fixture
        .set_policy(vec![every_user("="), every_user("root")])
        .await;
    let SshDecision::Accept(accept) = decide("root").await else {
        panic!("the rule that names root applies");
    };
    assert_eq!(accept.local_user, "root");
}

/// A policy that no longer gives a client what it logged in with ends its sessions at once and
/// closes its connection (Go `OnPolicyChange`, `ssh/tailssh/tailssh.go:269-283`).
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_change_ends_the_sessions_it_no_longer_allows() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let accept = || rule("guest", json!({ "accept": true }));
    for (user, rules) in [
        (
            "rejected",
            vec![rule("guest", json!({ "reject": true })), accept()],
        ),
        ("no-rule", vec![]),
        ("other-user", vec![rule("other", json!({ "accept": true }))]),
        (
            "check",
            vec![rule("guest", json!({ "holdAndDelegate": DELEGATE }))],
        ),
    ] {
        fixture.set_policy(vec![accept()]).await;
        let ssh = fixture.login(user).await;
        let mut busy = ssh.channel_open_session().await.unwrap();
        assert_eq!(ask(&mut busy).await, "guest", "{user}");
        let mut idle = ssh.channel_open_session().await.unwrap();
        assert_eq!(ask(&mut idle).await, "guest", "{user}");

        fixture.set_policy(rules).await;
        assert_eq!(last_words(busy).await, REVOKED, "{user}");
        assert_eq!(last_words(idle).await, REVOKED, "{user}");
        closed(&ssh).await;
        told_to_end(user, 2).await;
    }
}

/// A logout ends the open sessions, as Go's does (`ipn/ipnlocal/local.go:5900-5905`). No policy is
/// left to let anybody in.
#[tokio::test(flavor = "multi_thread")]
async fn a_logout_ends_the_open_sessions() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let accept = rule("guest", json!({ "accept": true }));
    fixture.set_policy(vec![accept]).await;
    let ssh = fixture.login("logged-out").await;
    let mut session = ssh.channel_open_session().await.unwrap();
    assert_eq!(ask(&mut session).await, "guest");

    within("the logout", fixture.server.logout()).await.unwrap();
    told_to_end("logged-out", 1).await;
    assert_eq!(fixture.server.ssh_policy().await.unwrap(), None);
}

/// A policy change that still gives a client what it logged in with leaves its sessions open.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_change_that_still_allows_a_session_leaves_it_open() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let first = rule("guest", json!({ "accept": true }));
    fixture.set_policy(vec![first]).await;
    let ssh = fixture.login("still-allowed").await;
    let mut session = ssh.channel_open_session().await.unwrap();
    assert_eq!(ask(&mut session).await, "guest");
    // Another rule accepts it, with more rights and the same local user.
    let wider = json!({ "accept": true, "allowLocalPortForwarding": true });
    for _ in 0..3 {
        fixture.set_policy(vec![rule("guest", wider.clone())]).await;
        tokio::time::sleep(core::time::Duration::from_millis(200)).await;
        assert_eq!(ask(&mut session).await, "guest");
    }
    assert_eq!(who_am_i(&ssh).await, "guest");
}

/// A client whose access is revoked while control decides on it does not get in, whatever control
/// decides.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_revoked_while_it_is_held_does_not_get_in() {
    let fixture = Fixture::start(json!({ "holdAndDelegate": DELEGATE })).await;
    for rules in [vec![], vec![rule("other", json!({ "accept": true }))]] {
        let check = json!({ "holdAndDelegate": DELEGATE });
        fixture.set_policy(vec![rule("guest", check)]).await;
        let mut ssh = fixture.connect().await;
        let login = tokio::spawn(async move { ssh.authenticate_none("held").await });
        let hold = within("the check", fixture.net.control.hold()).await;
        fixture.set_policy(rules).await;
        hold.answer.send(json!({ "accept": true })).unwrap();
        let result = within("the refusal", login).await.unwrap();
        assert!(!matches!(result, Ok(AuthResult::Success)), "{result:?}");
    }
}

/// A session belongs to the node and the owner that logged in. A new owner alone does not end it,
/// and neither does a policy change after that which still allows the old one (Go compares with
/// `conn.info`, `ssh/tailssh/tailssh.go:1788-1807`). A new session is for the new owner, so it is
/// refused and ends the connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_owner_does_not_end_a_session_but_gets_no_new_one() {
    let fixture = Fixture::start(json!({ "accept": true })).await;
    let accept = || vec![rule("guest", json!({ "accept": true }))];
    fixture.set_policy(accept()).await;
    let ssh = fixture.login("new-owner").await;
    let mut session = ssh.channel_open_session().await.unwrap();
    assert_eq!(ask(&mut session).await, "guest");

    let control = &fixture.net.control;
    control.set_owner("client", 2, &["tag:ci"]);
    let id = format!("n{}", control.node("client").id);
    sees_peer(&fixture.server, |p| p.stable_id.0 == id && p.user_id == 2).await;
    fixture.set_policy(accept()).await;
    tokio::time::sleep(core::time::Duration::from_millis(200)).await;
    assert_eq!(ask(&mut session).await, "guest");

    let refused = within("the refusal", ssh.channel_open_session()).await;
    assert!(refused.is_err(), "the new owner has no access");
    assert_eq!(last_words(session).await, REVOKED);
    closed(&ssh).await;
}

//! SSH check mode (`holdAndDelegate`) through the real server: a client logs in over the tailnet,
//! the server holds it and asks control, and control decides. And who a policy lets in.

use std::{convert::Infallible, sync::Arc};

use serde_json::{Value, json};
use tailscale::{
    Config, Device,
    netstack::TcpStream,
    ssh::{
        ChannelContext, ChannelEvent, ChannelHandler, ChannelServer, SshDecision, SshDenyReason,
        russh::{
            self, ChannelId, ChannelMsg,
            client::{AuthResult, KeyboardInteractiveAuthResponse as Interactive},
            keys::{Algorithm, PrivateKey, PublicKeyOrCertificate},
            server::Handle,
        },
    },
};
use tokio::task::JoinSet;

use crate::{
    nodes::{Net, sees_peer},
    within,
};

/// A session that answers all input with the local user it runs as.
struct WhoAmI {
    session: Handle,
    channel: ChannelId,
    user: String,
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
        })
    }

    async fn handle_event(&mut self, event: &ChannelEvent) -> Result<(), Self::Error> {
        if let ChannelEvent::Data(_) = event {
            let user = self.user.clone().into_bytes();
            self.session.data(self.channel, user).await.unwrap();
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
        let addr = (server.ipv4_addr().await.unwrap(), 22).into();
        let config = russh::server::Config {
            keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
            ..Default::default()
        };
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

    /// Open an SSH connection and do the key exchange.
    async fn connect(&self) -> russh::client::Handle<Client> {
        let addr = (self.server.ipv4_addr().await.unwrap(), 22).into();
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
    within("the session", async {
        let mut channel = ssh.channel_open_session().await.unwrap();
        channel.data(&b"?"[..]).await.unwrap();
        loop {
            if let ChannelMsg::Data { data } = channel.wait().await.unwrap() {
                return String::from_utf8(data.to_vec()).unwrap();
            }
        }
    })
    .await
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
    let hold = within("the check", control.ssh_hold()).await;
    assert_eq!(
        hold.target,
        format!(
            "/machine/ssh/action/from/{}/to/{}?src=100.64.0.{0}&dst=100.64.0.{1}\
             &ssh=visitor&local=guest",
            from.id, to.id
        )
    );
    assert_eq!(hold.node_key, to.key);
    assert!(!login.is_finished(), "let in before control decided");
    let next = json!({ "holdAndDelegate": "https://unused.example.com/machine/ssh/action/second" });
    hold.answer.send(next).unwrap();
    let hold = within("the second check", control.ssh_hold()).await;
    assert_eq!(hold.target, "/machine/ssh/action/second");
    assert!(!login.is_finished(), "let in before control decided");
    hold.answer.send(json!({ "accept": true })).unwrap();
    let (result, ssh) = within("the login", login).await.unwrap();
    assert!(matches!(result, AuthResult::Success), "{result:?}");
    assert_eq!(who_am_i(&ssh).await, "guest");

    // Rejected.
    let mut ssh = fixture.connect().await;
    let login = tokio::spawn(async move { ssh.authenticate_none("visitor").await });
    let hold = within("the check", control.ssh_hold()).await;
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
    let hold = within("the check", control.ssh_hold()).await;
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
    let hold = within("the check", control.ssh_hold()).await;
    // Ends the client's connection with it.
    login.shutdown().await;
    let gone: Result<Infallible, _> = within("the end of the request", hold.dropped).await;
    gone.unwrap_err();
    assert!(hold.answer.is_closed(), "nobody waits for the decision");

    // The server still serves the next client.
    let mut ssh = fixture.connect().await;
    let login = tokio::spawn(async move { ssh.authenticate_none("visitor").await });
    let hold = within("the next check", control.ssh_hold()).await;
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

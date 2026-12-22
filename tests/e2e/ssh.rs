//! SSH check mode (`holdAndDelegate`) through the real server: a client logs in over the tailnet,
//! the server holds it and asks control, and control decides.

use std::{convert::Infallible, sync::Arc};

use serde_json::{Value, json};
use tailscale::{
    Device,
    netstack::TcpStream,
    ssh::{
        ChannelContext, ChannelEvent, ChannelHandler, ChannelServer,
        russh::{
            self, ChannelId, ChannelMsg,
            client::{AuthResult, KeyboardInteractiveAuthResponse as Interactive},
            keys::{Algorithm, PrivateKey, PublicKeyOrCertificate},
            server::Handle,
        },
    },
};
use tokio::task::JoinSet;

use crate::{nodes::Net, within};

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

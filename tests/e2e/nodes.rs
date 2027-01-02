//! Two devices on one tailnet: they log in, talk over DERP, find a direct path, rotate a key and
//! survive the loss of control.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use tailscale::{
    Config, Device, DeviceState, Error, LoginError, LoginEvent, LoginFlags, RegistrationError,
    WebClientError, netstack::TcpStream,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::{control::Control, derp::Derp, within};

/// The fake servers of one test.
pub struct Net {
    pub control: Control,
    pub derp: Derp,
}

impl Net {
    pub async fn start() -> Self {
        // `RUST_LOG` shows the engine's side of a failure. A later test finds it already set up.
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init()
            .ok();
        let derp = Derp::start().await;
        let control = Control::start(derp.map.clone()).await;
        Self { control, derp }
    }

    /// Everything a device needs to join this network, and nothing that looks at the real one.
    pub fn config(&self, name: &str) -> Config {
        Config {
            control_server_url: self.control.url.clone(),
            allow_http_key_fetch: true,
            requested_hostname: Some(name.to_owned()),
            disable_port_mapper: true,
            ..Default::default()
        }
    }

    /// Join a device named `name` and wait until it runs.
    pub async fn join(&self, name: &str) -> Device {
        self.join_with(self.config(name)).await
    }

    pub async fn join_with(&self, config: Config) -> Device {
        let device = self.start_with(config).await;
        within("the login", device.wait_until_running(None))
            .await
            .unwrap();
        device
    }

    /// Start a device without waiting for its login.
    pub async fn start_with(&self, config: Config) -> Device {
        Device::new(&config, None).await.unwrap()
    }
}

/// Wait until `device` has a peer for which `f` holds.
pub async fn sees_peer(device: &Device, f: impl Fn(&tailscale::StatusNode) -> bool) {
    let mut netmap = device.watch_netmap().await.unwrap();
    within(
        "the peer in the netmap",
        netmap.wait_for(|n| n.iter().any(&f)),
    )
    .await
    .unwrap();
}

/// Connect `from` to a listener on `to`; both ends of the connection.
pub async fn connect(from: &Device, to: &Device, port: u16) -> (TcpStream, TcpStream) {
    let addr = SocketAddr::new(to.ipv4_addr().await.unwrap().into(), port);
    let listener = to.tcp_listen(addr).await.unwrap();
    within("the TCP connection", async {
        tokio::try_join!(from.tcp_connect(addr), async {
            Ok(listener.accept().await?)
        })
        .unwrap()
    })
    .await
}

/// Send `data` one way and the same number of bytes back.
pub async fn round_trip(
    a: &mut (impl AsyncRead + AsyncWrite + Unpin),
    b: &mut (impl AsyncRead + AsyncWrite + Unpin),
    data: &[u8],
) {
    async fn send(
        from: &mut (impl AsyncWrite + Unpin),
        to: &mut (impl AsyncRead + Unpin),
        data: &[u8],
    ) {
        let mut got = vec![0; data.len()];
        let (sent, read) = tokio::join!(from.write_all(data), to.read_exact(&mut got));
        sent.unwrap();
        read.unwrap();
        assert!(got == data, "the data arrives intact");
    }
    within("the round trip", async {
        send(a, b, data).await;
        send(b, a, data).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_talk_over_derp_then_directly() {
    let net = Net::start().await;
    let (a, b) = tokio::join!(net.join("a"), net.join("b"));
    // The first map: each node has the address control gave it and sees the other.
    assert_eq!(a.ipv4_addr().await.unwrap().octets()[..3], [100, 64, 0]);
    sees_peer(&a, |p| p.display_name.starts_with('b')).await;
    sees_peer(&b, |p| p.display_name.starts_with('a')).await;

    // With no endpoints in the map and no disco through DERP, the relay is the only way.
    let data = vec![42; 64 * 1024];
    let (mut client, mut server) = connect(&a, &b, 80).await;
    round_trip(&mut client, &mut server, &data).await;
    let relayed = net.derp.relayed();
    assert!(
        relayed > 2 * data.len(),
        "only {relayed} bytes went over DERP"
    );
    let b_ip = IpAddr::from(b.ipv4_addr().await.unwrap());
    assert_eq!(a.direct_path(b_ip).await.unwrap(), None);

    // A build sandbox has only loopback, and a node never offers a loopback address.
    if ts_test_util::in_nix_build() {
        return;
    }
    // Now the nodes may tell each other their addresses. The same connection moves to UDP.
    net.derp.relay_disco(true);
    net.control.hand_out_endpoints(true);
    let a_ip = IpAddr::from(a.ipv4_addr().await.unwrap());
    within("a direct path", async {
        while a.direct_path(b_ip).await.unwrap().is_none()
            || b.direct_path(a_ip).await.unwrap().is_none()
        {
            round_trip(&mut client, &mut server, b"still there?").await;
        }
    })
    .await;
    // The route follows the path a moment later. Then the relay carries no data any more.
    within("the data to leave the relay", async {
        loop {
            let relayed = net.derp.relayed();
            round_trip(&mut client, &mut server, &data).await;
            if net.derp.relayed() - relayed < data.len() {
                break;
            }
        }
    })
    .await;
}

/// The program of a peer stops and starts again. The peer then has a new disco key and a new port, and
/// it has nothing to send. This node finds it again, over a direct path.
async fn finds_a_peer_that_starts_again(relay: bool) {
    // A node never offers a loopback address, and a build sandbox has no other.
    if ts_test_util::in_nix_build() {
        return;
    }
    let net = Net::start().await;
    let broken = net.derp.broken_map().await;
    if !relay {
        net.control.set_derp_map(broken.0.clone());
    }
    let config = |key_state| Config {
        ephemeral: false,
        key_state,
        ..net.config("b")
    };
    let (a, mut b) = tokio::join!(net.join("a"), net.join_with(config(Default::default())));
    net.control.hand_out_endpoints(true);
    sees_peer(&a, |p| p.display_name.starts_with('b')).await;
    sees_peer(&b, |p| p.display_name.starts_with('a')).await;
    let ip = IpAddr::from(b.ipv4_addr().await.unwrap());
    // The port tells this process of b from the one before.
    let direct = async || {
        let port_of_b = |port| net.control.node("b").listens_on(port);
        while !matches!(a.direct_path(ip).await.unwrap(), Some((to, _)) if port_of_b(to.port())) {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    let answer = async || {
        while a.ping(ip, std::time::Duration::from_secs(1)).await.is_err() {}
    };
    let found = async || tokio::join!(answer(), direct());
    within("a direct path", found()).await;

    for _ in 0..2 {
        let before = net.control.node("b");
        let keys = b.watch_key_state().borrow().clone();
        drop(b);
        b = net.join_with(config(keys)).await;
        let after = net.control.node("b");
        assert_eq!(after.key, before.key);
        assert_ne!(after.disco(), before.disco(), "a new disco key");
        within("a direct path after the restart", found()).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_starts_again_is_found_with_a_relay() {
    finds_a_peer_that_starts_again(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_starts_again_is_found_without_a_relay() {
    finds_a_peer_that_starts_again(false).await;
}

/// The first connection to a peer comes up over the direct path when the relay does not work, also if
/// only the caller knows an address of the other. Only handshakes can go out before the first session,
/// so what waits for one has to start the search for a path. The relay comes back later, and the
/// traffic stays on the direct path.
#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_connect_without_a_relay() {
    // A node never offers a loopback address, and a build sandbox has no other.
    if ts_test_util::in_nix_build() {
        return;
    }
    let connect_them = async |hidden: Option<&str>| {
        let net = Net::start().await;
        let (map, _relay) = net.derp.broken_map().await;
        net.control.set_derp_map(map);
        let (a, b) = tokio::join!(net.join("a"), net.join("b"));
        if let Some(name) = hidden {
            net.control.hide_endpoints(name);
        }
        net.control.hand_out_endpoints(true);
        sees_peer(&a, |p| p.display_name.starts_with('b')).await;
        sees_peer(&b, |p| p.display_name.starts_with('a')).await;

        let (mut client, mut server) = connect(&a, &b, 80).await;
        round_trip(&mut client, &mut server, b"without a relay").await;
        assert_eq!(net.derp.clients(), 0);

        net.control.set_derp_map(net.derp.map.clone());
        within("the relay", async {
            while net.derp.clients() < 2 {
                round_trip(&mut client, &mut server, b"still there?").await;
            }
        })
        .await;
        let b_ip = IpAddr::from(b.ipv4_addr().await.unwrap());
        // A path found before the first session may lose its trust once, as no traffic kept it yet. Until
        // the next pong the packets go both ways. That is over when the trust of 6.5 s and a round of
        // pings have passed. From then on only the direct path carries them.
        let mut talk = async |seconds| {
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(seconds);
            while tokio::time::Instant::now() < end {
                round_trip(&mut client, &mut server, b"still there?").await;
                assert!(a.direct_path(b_ip).await.unwrap().is_some());
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        talk(9).await;
        let before = net.derp.relayed();
        talk(3).await;
        let relayed = net.derp.relayed() - before;
        assert!(relayed < 1000, "{relayed} bytes went over DERP");
    };
    tokio::join!(connect_them(None), connect_them(Some("a")));
}

/// A dial waits for the login. When control refuses the login for good, the dial fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_login_ends_a_waiting_dial() {
    let net = Net::start().await;
    net.control.refuse_logins("invalid key");
    let device = net.start_with(net.config("a")).await;
    let dial = within("the dial", device.tcp_connect(([100, 64, 0, 9], 80).into())).await;
    assert_eq!(dial.err(), Some(Error::NotConnected));
    let login = within("the login", device.wait_until_running(None)).await;
    assert_eq!(
        login,
        Err(RegistrationError::AuthRejected("invalid key".to_owned()))
    );
}

/// A node that logs in again with a new key keeps its connections, and its peer follows the key.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_node_key_reaches_the_peer() {
    let net = Net::start().await;
    let (a, b) = tokio::join!(net.join("a"), net.join("b"));
    let (mut client, mut server) = connect(&a, &b, 80).await;
    round_trip(&mut client, &mut server, b"with the first key").await;
    let first = net.control.node("a");

    let mut login = a.login(LoginFlags::INTERACTIVE).await.unwrap();
    within(
        "the new login",
        login.wait_for(|e| matches!(e, Some(LoginEvent::Succeeded))),
    )
    .await
    .unwrap();
    let second = net.control.node("a");
    assert_eq!(second.id, first.id);
    assert_ne!(second.key, first.key);

    round_trip(&mut client, &mut server, b"with the second key").await;
}

/// A node that runs logs in again, with a new key or the one it has, and an admin has to approve it.
/// Its state says so until the approval. Then it runs again by itself: the program does nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_that_waits_for_approval_goes_on_after_it() {
    let net = Net::start().await;
    let (a, b) = tokio::join!(net.join("a"), net.join("b"));
    for (new_node_key, port) in [(true, 80), (false, 81)] {
        let first = net.control.node("a");
        net.control.hold_approvals(true);
        let mut state = a.watch_state();
        let _login = a.login(LoginFlags { new_node_key }).await.unwrap();
        let waits = state.wait_for(|s| matches!(s, DeviceState::NeedsMachineAuth));
        within("the wait for approval", waits).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(*state.borrow(), DeviceState::NeedsMachineAuth);

        net.control.hold_approvals(false);
        let runs = state.wait_for(|s| matches!(s, DeviceState::Running));
        within("the approval", runs).await.unwrap();
        let node = net.control.node("a");
        assert_eq!(node.id, first.id);
        assert_eq!(node.key != first.key, new_node_key);
        let (mut client, mut server) = connect(&a, &b, port).await;
        round_trip(&mut client, &mut server, b"approved").await;
    }
}

/// Control refuses a login of a node that runs, or the connection breaks before the answer. The node
/// never says that it waits for approval.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_that_fails_does_not_wait_for_approval() {
    let net = Net::start().await;
    let (a, b) = tokio::join!(net.join("a"), net.join("b"));
    let mut state = a.watch_state();
    let mut waits = a.watch_state();
    let waits = tokio::spawn(async move {
        let waited = waits.wait_for(|s| matches!(s, DeviceState::NeedsMachineAuth));
        waited.await.is_ok()
    });

    net.control.refuse_logins("no");
    let mut login = a.login(LoginFlags::INTERACTIVE).await.unwrap();
    let end = login.wait_for(|e| matches!(e, Some(LoginEvent::Rejected(_))));
    within("the refusal", end).await.unwrap();
    let runs = state.wait_for(|s| matches!(s, DeviceState::Running));
    within("the old key", runs).await.unwrap();
    let (mut client, mut server) = connect(&a, &b, 80).await;
    round_trip(&mut client, &mut server, b"refused").await;

    net.control.refuse_logins("");
    net.control.lose_logins(1);
    let mut login = a.login(LoginFlags::INTERACTIVE).await.unwrap();
    let end = login.wait_for(|e| matches!(e, Some(LoginEvent::Succeeded)));
    within("the login after a lost one", end).await.unwrap();
    assert!(!net.control.loses_logins());
    let runs = state.wait_for(|s| matches!(s, DeviceState::Running));
    within("the new key", runs).await.unwrap();
    round_trip(&mut client, &mut server, b"cut off").await;
    assert!(!waits.is_finished());
    waits.abort();
}

/// A node whose key expired stays offline by default, though it has an auth key. The program logs in
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_node_waits_for_its_program() {
    let net = Net::start().await;
    let auth_key = || Some("tskey-auth-test".to_owned());
    let config = net.config("a");
    let device = Device::new(&config, auth_key()).await.unwrap();
    within("the login", device.wait_until_running(None))
        .await
        .unwrap();
    let mut state = device.watch_state();
    let first = net.control.node("a");
    let address = device.ipv4_addr().await.unwrap();

    net.control.expire("a");
    within(
        "the expiry",
        state.wait_for(|s| matches!(s, DeviceState::Expired)),
    )
    .await
    .unwrap();
    // Two more maps with the expired key bring no login either.
    for ip in ["fd7a:115c:a1e0::8", "fd7a:115c:a1e0::9"] {
        let ip: std::net::Ipv6Addr = ip.parse().unwrap();
        net.control.set_ipv6("a", Some(ip));
        within("the next map", async {
            while device.ipv6_addr().await.unwrap() != ip {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await;
    }
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(*state.borrow(), DeviceState::Expired);
    assert_eq!(net.control.node("a").logins, first.logins);

    // The program logs in, and the auth key is enough.
    let mut login = device.login(LoginFlags::default()).await.unwrap();
    within(
        "the new login",
        login.wait_for(|e| matches!(e, Some(LoginEvent::Succeeded))),
    )
    .await
    .unwrap();
    within("the node", device.wait_until_running(None))
        .await
        .unwrap();
    let second = net.control.node("a");
    assert_eq!(second.id, first.id);
    assert_ne!(second.key, first.key);
    assert_eq!(device.ipv4_addr().await.unwrap(), address);
}

/// A node that an admin removed waits for its program, though it has an auth key, as a Go node does.
/// Its connections fail, and none goes over the network of the host. When control knows the node
/// again, it goes on without a login.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_node_waits_for_its_program() {
    removed_node_waits(false).await;
}

/// Headscale does not refuse the map request of a removed node. It sends a map with nothing but an
/// expired node, without an address.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_headscale_removed_waits_for_its_program() {
    removed_node_waits(true).await;
}

async fn removed_node_waits(headscale: bool) {
    let second = std::time::Duration::from_secs(1);
    let net = Net::start().await;
    let auth_key = Some("tskey-auth-test".to_owned());
    let config = Config {
        // Only the 404 lets an ephemeral node log in again.
        ephemeral: headscale,
        ..net.config("a")
    };
    let device = Device::new(&config, auth_key).await.unwrap();
    let peer = net.join("b").await;
    within("the login", device.wait_until_running(None))
        .await
        .unwrap();
    let (mut client, mut server) = connect(&device, &peer, 80).await;
    round_trip(&mut client, &mut server, b"before").await;

    let mut state = device.watch_state();
    let removed = if headscale {
        net.control.answer_unknown_nodes();
        DeviceState::Expired
    } else {
        DeviceState::NodeRemoved
    };
    let node = net.control.remove("a");
    within("the removal", state.wait_for(|s| *s == removed))
        .await
        .unwrap();

    let on_peer = SocketAddr::new(peer.ipv4_addr().await.unwrap().into(), 81);
    let _listener = peer.tcp_listen(on_peer).await.unwrap();
    let on_host = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for to in [on_peer, on_host.local_addr().unwrap()] {
        let dial = tokio::time::timeout(second, device.tcp_connect(to)).await;
        assert!(!matches!(dial, Ok(Ok(_))), "a connection to {to}");
    }
    assert!(
        tokio::time::timeout(second, on_host.accept())
            .await
            .is_err(),
        "the host carried a connection"
    );
    assert_eq!(*state.borrow(), removed);
    assert_eq!(net.control.machines(), 1, "no login by itself");

    net.control.put_back(node.clone());
    within(
        "the node again",
        state.wait_for(|s| matches!(s, DeviceState::Running)),
    )
    .await
    .unwrap();
    assert_eq!(net.control.node("a").logins, node.logins);
    let (mut client, mut server) = connect(&device, &peer, 82).await;
    round_trip(&mut client, &mut server, b"after").await;

    // The program can also log in, and the auth key is enough.
    net.control.remove("a");
    within("the second removal", state.wait_for(|s| *s == removed))
        .await
        .unwrap();
    device.login(LoginFlags::default()).await.unwrap();
    within(
        "the node after its login",
        state.wait_for(|s| matches!(s, DeviceState::Running)),
    )
    .await
    .unwrap();
    assert_eq!(net.control.machines(), 2);
}

/// Control also removes an ephemeral node that was offline for some time. With an auth key it logs in
/// again by itself, also if the connection ends in the middle of the login.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_ephemeral_node_logs_in_again() {
    let net = Net::start().await;
    let auth_key = Some("tskey-auth-test".to_owned());
    let device = Device::new(&net.config("a"), auth_key).await.unwrap();
    let peer = net.join("b").await;
    within("the login", device.wait_until_running(None))
        .await
        .unwrap();

    for lost in [0, 2] {
        net.control.lose_logins(lost);
        let old = net.control.remove("a");
        assert_eq!(net.control.machines(), 1);
        within("the login", net.control.wait_for(|c| c.machines() == 2)).await;
        assert!(!net.control.loses_logins());
        within("the node", async {
            // The state can still be the one from before the removal.
            while net.control.polls(net.control.node("a").id) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            device.wait_until_running(None).await.unwrap();
        })
        .await;
        let new = net.control.node("a");
        assert_ne!(new.key, old.key);
        assert_eq!(new.logins, 0, "one login");
        // The node is a new one for control, with a new address. A connection from the old one fails.
        within("the new address", async {
            let wait = std::time::Duration::from_secs(1);
            while peer.ping(new.ip().into(), wait).await.is_err() {}
        })
        .await;
        let (mut client, mut server) = connect(&device, &peer, 80).await;
        round_trip(&mut client, &mut server, b"after").await;
    }
}

/// An auth key that is used up brings no ephemeral node back. One login request shows that.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_ephemeral_node_with_a_used_key_asks_once() {
    let net = Net::start().await;
    let auth_key = Some("tskey-auth-test".to_owned());
    let device = Device::new(&net.config("a"), auth_key).await.unwrap();
    within("the login", device.wait_until_running(None))
        .await
        .unwrap();
    let mut state = device.watch_state();
    net.control.refuse_logins("auth key already used");
    net.control.remove("a");
    within(
        "the refusal",
        state.wait_for(|s| matches!(s, DeviceState::NodeRemoved)),
    )
    .await
    .unwrap();
    let health = device.health();
    assert!(
        health.iter().any(|m| m.contains("auth key already used")),
        "{health:?}"
    );
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(*state.borrow(), DeviceState::NodeRemoved);
    assert_eq!(net.control.refused(), 1);
}

/// Wait for the login URL of `device`, and approve it as a person does.
async fn visit(net: &Net, device: &Device) {
    let mut state = device.watch_state();
    let asks = state.wait_for(|s| matches!(s, DeviceState::NeedsLogin(_)));
    let DeviceState::NeedsLogin(url) = within("a login URL", asks).await.unwrap().clone() else {
        unreachable!()
    };
    net.control.visit(&url);
}

/// Start "a" with these keys, visit its login URL if it has no auth key, and wait until it runs.
async fn start_again(net: &Net, config: &Config, auth_key: Option<&str>) -> Device {
    let device = Device::new(config, auth_key.map(ToOwned::to_owned));
    let device = device.await.unwrap();
    if auth_key.is_none() {
        visit(net, &device).await;
    }
    let running = async {
        // A login URL ends the wait early, so ask again until the person was there.
        while let Err(e) = device.wait_until_running(None).await {
            assert!(matches!(e, RegistrationError::NeedsLogin(_)), "{e:?}");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    within("the node", running).await;
    device
}

/// A start with an expired key logs in with a new one, with the auth key or at a login URL, and the
/// node stays the same machine (Go `doLoginOrRegen`, `control/controlclient/direct.go:539-550`). A
/// crash after control took the new key and before the program stored it does not change that: the
/// next start still has the old key and logs in again. The network map that is stored from before says
/// that the key expired. It does not hold the node back, and its traffic flows again.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_node_logs_in_again_at_its_start() {
    let round = async |auth_key: Option<&str>| {
        let net = Net::start().await;
        let peer = net.join("b").await;
        if auth_key.is_none() {
            net.control.ask_for_visits();
        }
        let cache = format!("tsrs-relogin-{}-{}", std::process::id(), auth_key.is_some());
        let cache = std::env::temp_dir().join(cache);
        std::fs::remove_dir_all(&cache).ok();
        let mut config = net.config("a");
        config.netmap_cache_dir = Some(cache.clone());
        let device = start_again(&net, &config, auth_key).await;
        let first = net.control.node("a");
        let address = device.ipv4_addr().await.unwrap();
        net.control.expire("a");
        let mut state = device.watch_state();
        let expiry = state.wait_for(|s| matches!(s, DeviceState::Expired));
        within("the expiry", expiry).await.unwrap();
        config.key_state = device.watch_key_state().borrow().clone();
        device.shutdown(None).await;

        // The second round is the start after such a crash: it has the first key again.
        let mut last = first.key.clone();
        for (case, port) in [("a start", 80), ("a start after a crash", 81)] {
            let device = start_again(&net, &config, auth_key).await;
            let node = net.control.node("a");
            assert_ne!(node.key, last, "{case}");
            assert_eq!(node.id, first.id, "{case}");
            assert_eq!(node.machine, first.machine, "{case}");
            assert_eq!(node.replaced.as_deref(), Some(first.key.as_str()), "{case}");
            assert_eq!(net.control.machines(), 2, "{case}");
            assert_eq!(device.ipv4_addr().await.unwrap(), address, "{case}");
            assert_eq!(*device.watch_state().borrow(), DeviceState::Running);
            let (mut client, mut server) = connect(&device, &peer, port).await;
            round_trip(&mut client, &mut server, case.as_bytes()).await;
            // The program gets the new key to store.
            let stored = device.watch_key_state().borrow().clone();
            assert_eq!(stored.node_key.public_key().to_string(), node.key, "{case}");
            last = node.key;
            device.shutdown(None).await;
        }
        std::fs::remove_dir_all(cache).unwrap();
    };
    tokio::join!(round(Some("tskey-auth-test")), round(None));
}

/// Control refuses the login of an expired node at its start. The stored key stays the old one, and
/// the program can log in on the same device: it has no auth key, so it gets a login URL.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_login_of_an_expired_node_can_be_repeated() {
    let net = Net::start().await;
    let mut config = net.config("a");
    let device = start_again(&net, &config, Some("tskey-auth-test")).await;
    config.key_state = device.watch_key_state().borrow().clone();
    device.shutdown(None).await;
    let first = net.control.node("a");
    net.control.expire("a");

    net.control.refuse_logins("invalid key");
    let device = Device::new(&config, None).await.unwrap();
    let refused = within("the refusal", device.wait_until_running(None)).await;
    let reason = RegistrationError::AuthRejected("invalid key".to_owned());
    assert_eq!(refused, Err(reason));
    let stored = || device.watch_key_state().borrow().node_key.public_key();
    assert_eq!(stored().to_string(), first.key);

    let mut login = device.login(LoginFlags::default()).await.unwrap();
    let end = login.wait_for(|e| matches!(e, Some(LoginEvent::Rejected(_))));
    within("the second refusal", end).await.unwrap();
    assert_eq!(stored().to_string(), first.key);

    net.control.refuse_logins("");
    net.control.ask_for_visits();
    let mut login = device.start_login_interactive().await.unwrap();
    let asks = login.wait_for(|e| matches!(e, Some(LoginEvent::Url(_))));
    within("a login URL", asks).await.unwrap();
    visit(&net, &device).await;
    let end = login.wait_for(|e| matches!(e, Some(LoginEvent::Succeeded)));
    within("the login", end).await.unwrap();
    let mut state = device.watch_state();
    let runs = state.wait_for(|s| matches!(s, DeviceState::Running));
    within("the node", runs).await.unwrap();
    let second = net.control.node("a");
    assert_ne!(second.key, first.key);
    assert_eq!(second.id, first.id);
    assert_eq!(stored().to_string(), second.key);
}

/// A chain that a node with Tailnet Lock stores: one checkpoint that trusts one key.
fn stored_lock() -> Vec<u8> {
    let signer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let key = ts_tka::AumKey {
        kind: ts_tka::KeyKind::Ed25519,
        votes: 1,
        public: signer.verifying_key().to_bytes().to_vec(),
        meta: Vec::new(),
    };
    let mut genesis = ts_tka::Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]]).unwrap();
    genesis.sign(&signer);
    format!("ts-tka-chain-v1\n{}", STANDARD.encode(genesis.serialize())).into_bytes()
}

/// Put `chain` where the node keeps its Tailnet Lock in `cache`.
fn store_chain(cache: &std::path::Path, chain: &[u8]) -> std::path::PathBuf {
    let file = cache.join("tka-chain");
    std::fs::write(&file, chain).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    file
}

/// Control refuses the auth key of a node whose node key is still good. A plain login then sends that
/// same node key again (Go "Try refreshing the current key first", `direct.go:725-727`). So a stored
/// Tailnet Lock does not hold it back: there is no new key to sign.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_after_a_refusal_keeps_a_good_node_key() {
    let round = async |name: &str, chain: Option<Vec<u8>>| {
        let net = Net::start().await;
        let cache = format!("tsrs-good-key-{}-{name}", std::process::id());
        let cache = std::env::temp_dir().join(cache);
        std::fs::remove_dir_all(&cache).ok();
        let mut config = net.config("a");
        config.netmap_cache_dir = Some(cache.clone());
        let device = start_again(&net, &config, Some("tskey-auth-test")).await;
        config.key_state = device.watch_key_state().borrow().clone();
        device.shutdown(None).await;
        let first = net.control.node("a");
        if let Some(chain) = chain {
            store_chain(&cache, &chain);
        }

        net.control.refuse_logins("invalid key");
        let device = Device::new(&config, None).await.unwrap();
        let refused = within("the refusal", device.wait_until_running(None)).await;
        let reason = RegistrationError::AuthRejected("invalid key".to_owned());
        assert_eq!(refused, Err(reason), "{name}");

        net.control.refuse_logins("");
        let mut login = device.login(LoginFlags::default()).await.expect(name);
        let end = login.wait_for(|e| matches!(e, Some(LoginEvent::Succeeded)));
        within("the login", end).await.unwrap();
        let second = net.control.node("a");
        assert_eq!(second.key, first.key, "{name}");
        assert_eq!(second.replaced, None, "{name}");
        device.shutdown(None).await;
        std::fs::remove_dir_all(cache).unwrap();
    };
    tokio::join!(round("plain", None), round("locked", Some(stored_lock())));
}

/// A program can start a node with a new node key while the old one is still good (Go `tailscale up
/// --force-reauth`). There is one registration, so an auth key that works once is enough. The node
/// stays the same machine and its traffic flows. A crash before the program stored the new key is no
/// loss: the next start has the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_with_a_new_login_replaces_a_good_node_key() {
    let net = Net::start().await;
    let peer = net.join("b").await;
    let cache = std::env::temp_dir().join(format!("tsrs-new-login-{}", std::process::id()));
    std::fs::remove_dir_all(&cache).ok();
    let mut config = net.config("a");
    config.netmap_cache_dir = Some(cache.clone());
    let auth_key = || Some("tskey-auth-test".to_owned());
    let device = start_again(&net, &config, auth_key().as_deref()).await;
    let address = device.ipv4_addr().await.unwrap();
    config.key_state = device.watch_key_state().borrow().clone();
    device.shutdown(None).await;
    let first = net.control.node("a");

    let device = Device::new_with_login(&config, auth_key(), LoginFlags::INTERACTIVE);
    let device = device.await.unwrap();
    within("the node", device.wait_until_running(None))
        .await
        .unwrap();
    let second = net.control.node("a");
    assert_ne!(second.key, first.key);
    assert_eq!(second.replaced.as_deref(), Some(first.key.as_str()));
    assert_eq!(second.logins, first.logins + 1);
    assert_eq!((second.id, &second.machine), (first.id, &first.machine));
    assert_eq!(net.control.machines(), 2);
    assert_eq!(device.ipv4_addr().await.unwrap(), address);
    let stored = device.watch_key_state().borrow().node_key.public_key();
    assert_eq!(stored.to_string(), second.key);
    let (mut client, mut server) = connect(&device, &peer, 80).await;
    round_trip(&mut client, &mut server, b"with the new key").await;
    device.shutdown(None).await;

    // As after a crash: the program has only the first key.
    let device = start_again(&net, &config, auth_key().as_deref()).await;
    let last = net.control.node("a");
    assert_eq!(last.key, first.key);
    assert_eq!((last.id, &last.machine), (first.id, &first.machine));
    device.shutdown(None).await;
    std::fs::remove_dir_all(cache).unwrap();
}

/// Control refuses the new login of a node whose old key is still good, or a stored Tailnet Lock holds
/// it back. The program still has the old key, and a normal start with it works. With the lock, control
/// hears nothing at all, so the auth key is not used up.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_new_login_keeps_the_old_node_key() {
    let round = async |name: &str, chain: Option<Vec<u8>>| {
        let net = Net::start().await;
        let cache = format!("tsrs-new-login-{}-{name}", std::process::id());
        let cache = std::env::temp_dir().join(cache);
        std::fs::remove_dir_all(&cache).ok();
        let mut config = net.config("a");
        config.netmap_cache_dir = Some(cache.clone());
        let device = start_again(&net, &config, Some("tskey-auth-test")).await;
        config.key_state = device.watch_key_state().borrow().clone();
        device.shutdown(None).await;
        let first = net.control.node("a");
        let reason = match &chain {
            Some(chain) => {
                store_chain(&cache, chain);
                RegistrationError::TailnetLocked
            }
            None => {
                net.control.refuse_logins("invalid key");
                RegistrationError::AuthRejected("invalid key".to_owned())
            }
        };

        let auth_key = Some("tskey-auth-test".to_owned());
        let device = Device::new_with_login(&config, auth_key, LoginFlags::INTERACTIVE);
        let device = device.await.unwrap();
        let refused = within("the refusal", device.wait_until_running(None)).await;
        assert_eq!(refused, Err(reason), "{name}");
        config.key_state = device.watch_key_state().borrow().clone();
        let stored = config.key_state.node_key.public_key();
        assert_eq!(stored.to_string(), first.key, "{name}");
        device.shutdown(None).await;
        if chain.is_some() {
            assert_eq!(net.control.node("a").logins, first.logins, "{name}");
        }

        net.control.refuse_logins("");
        let device = start_again(&net, &config, Some("tskey-auth-test")).await;
        assert_eq!(net.control.node("a").key, first.key, "{name}");
        device.shutdown(None).await;
        std::fs::remove_dir_all(cache).unwrap();
    };
    tokio::join!(
        round("refused", None),
        round("whole-lock", Some(stored_lock())),
        round("damaged-lock", Some(stored_lock()[..20].to_vec()))
    );
}

/// A login of the program ends when a stored Tailnet Lock refuses it. Removing the lock does not bring
/// that login back, so the device says so until the program logs in again. That login works.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_works_again_when_the_lock_that_refused_it_is_gone() {
    let net = Net::start().await;
    let cache = std::env::temp_dir().join(format!("tsrs-login-lock-{}", std::process::id()));
    std::fs::remove_dir_all(&cache).ok();
    let mut config = net.config("a");
    config.netmap_cache_dir = Some(cache.clone());
    let auth_key = || Some("tskey-auth-test".to_owned());
    let device = start_again(&net, &config, auth_key().as_deref()).await;
    config.key_state = device.watch_key_state().borrow().clone();
    device.shutdown(None).await;
    let first = net.control.node("a");
    store_chain(&cache, &stored_lock());

    // Another refusal lets a login take the place of the first registration. That one ends with the
    // same answer, so from then on nothing goes out unless the program asks for it.
    net.control.refuse_logins("invalid key");
    let device = Device::new(&config, auth_key()).await.unwrap();
    let wait = async || within("an answer", device.wait_until_running(None)).await;
    let rejected = RegistrationError::AuthRejected("invalid key".to_owned());
    assert_eq!(wait().await, Err(rejected));
    let refused = async || {
        let mut login = device.login(LoginFlags::default()).await.unwrap();
        let end = login.wait_for(|e| matches!(e, Some(LoginEvent::Rejected(_))));
        within("the refusal", end).await.unwrap();
    };
    refused().await;
    net.control.expire("a");
    net.control.refuse_logins("");
    refused().await;
    assert_eq!(wait().await, Err(RegistrationError::TailnetLocked));

    device.tka_force_local_disable().await.unwrap();
    assert_eq!(wait().await, Err(RegistrationError::TailnetLocked));
    device.login(LoginFlags::default()).await.unwrap();
    assert_eq!(wait().await, Ok(()));
    let second = net.control.node("a");
    assert_ne!(second.key, first.key);
    assert_eq!((second.id, &second.machine), (first.id, &first.machine));
    device.shutdown(None).await;
    std::fs::remove_dir_all(cache).unwrap();
}

/// Tailnet Lock went off while the node was away, and its key expired. The node knows only its stored
/// lock, so it sends no unsigned key and says why. A lock that it cannot read counts as one. Removing
/// the stored lock is the way out: the login then goes on by itself, as the same machine.
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_lock_holds_the_login_back_until_it_is_removed() {
    let round = async |name: &str, chain: &[u8], readable: bool| {
        let net = Net::start().await;
        let cache = format!("tsrs-stored-lock-{}-{name}", std::process::id());
        let cache = std::env::temp_dir().join(cache);
        std::fs::remove_dir_all(&cache).ok();
        let mut config = net.config("a");
        config.netmap_cache_dir = Some(cache.clone());
        let device = start_again(&net, &config, Some("tskey-auth-test")).await;
        config.key_state = device.watch_key_state().borrow().clone();
        device.shutdown(None).await;
        let first = net.control.node("a");
        net.control.expire("a");
        let file = store_chain(&cache, chain);

        let device = Device::new(&config, Some("tskey-auth-test".to_owned()));
        let device = device.await.unwrap();
        let refused = within("the refusal", device.wait_until_running(None)).await;
        assert_eq!(refused, Err(RegistrationError::TailnetLocked), "{name}");
        let login = device.login(LoginFlags::default()).await;
        assert_eq!(login.err(), Some(LoginError::TailnetLocked), "{name}");
        assert_eq!(net.control.node("a").key, first.key, "{name}");

        device.tka_force_local_disable().await.unwrap();
        assert!(!file.exists(), "{name}");
        within("the node", device.wait_until_running(None))
            .await
            .unwrap();
        let second = net.control.node("a");
        assert_ne!(second.key, first.key, "{name}");
        assert_eq!(second.id, first.id, "{name}");
        assert_eq!(second.machine, first.machine, "{name}");
        let stored = device.watch_key_state().borrow().clone();
        assert_eq!(stored.node_key.public_key().to_string(), second.key);
        // This node never takes that lock again. The damaged one has no name to refuse.
        let refused_locks = stored.disallowed_tka_state_ids.len();
        assert_eq!(refused_locks, usize::from(readable), "{name}");
        device.shutdown(None).await;
        std::fs::remove_dir_all(cache).unwrap();
    };
    let lock = stored_lock();
    tokio::join!(
        round("whole", &lock, true),
        round("damaged", &lock[..lock.len() / 2], false)
    );
}

/// When control goes away, the nodes keep talking. Then they come back to control by themselves
/// and learn what changed.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_come_back_after_control_drops_them() {
    let net = Net::start().await;
    let (a, b) = tokio::join!(net.join("a"), net.join("b"));
    let (mut client, mut server) = connect(&a, &b, 80).await;
    let ids = ["a", "b"].map(|name| net.control.node(name).id);
    let polls = ids.map(|id| net.control.polls(id));

    net.control.drop_connections();
    round_trip(&mut client, &mut server, b"without control").await;

    within(
        "both nodes to poll control again",
        net.control
            .wait_for(|c| (0..2).all(|i| c.polls(ids[i]) > polls[i])),
    )
    .await;
    net.control.add_peer("newcomer");
    sees_peer(&a, |p| p.display_name.starts_with("newcomer")).await;
    sees_peer(&b, |p| p.display_name.starts_with("newcomer")).await;
    round_trip(&mut client, &mut server, b"after control came back").await;
}

/// Whether this node is online is what it knows itself: whether its map poll is open. The last netmap
/// still says that control saw it online (Go v1.106.0 `ipn/ipnlocal/local.go:1618`).
#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_control_is_not_online() {
    let net = Net::start().await;
    let device = net.join("a").await;
    let online = async |wanted: bool| {
        let seen = async || {
            let me = device.status().await.unwrap().self_node;
            me.and_then(|me| me.online)
        };
        while seen().await != Some(wanted) {
            tokio::time::sleep(core::time::Duration::from_millis(5)).await;
        }
    };
    within("online", online(true)).await;
    net.control.go_away();
    within("offline", online(false)).await;
}

/// A web client request ends at control too, once its time is up or its caller is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_web_client_request_ends_with_its_caller() {
    let net = Net::start().await;
    let device = net.join("a").await;
    device.self_node().await.unwrap();
    let id = net.control.node("a").id;

    let (init, (target, node_key)) = within("the login URL", async {
        tokio::join!(device.web_client_init(7), async {
            let hold = net.control.hold().await;
            let answer = json!({ "ID": "s1", "URL": "https://login.example/a" });
            hold.answer.send(answer).unwrap();
            (hold.target, hold.node_key)
        })
    })
    .await;
    assert_eq!(init.unwrap().id, "s1");
    assert_eq!(target, format!("/machine/webclient/init/7/to/{id}"));
    assert_eq!(node_key, None);

    let limit = core::time::Duration::from_millis(300);
    let wait = device.web_client_wait(7, "s1", limit).await;
    assert_eq!(wait.unwrap_err(), WebClientError::Timeout);
    let hold = within("the wait", net.control.hold()).await;
    assert_eq!(hold.target, format!("/machine/webclient/wait/7/to/{id}/s1"));
    within("its end", hold.dropped).await.unwrap_err();

    let hold = tokio::select! {
        end = device.web_client_wait(7, "s1", core::time::Duration::ZERO) => panic!("{end:?}"),
        hold = net.control.hold() => hold,
    };
    within("its end", hold.dropped).await.unwrap_err();
}

const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

/// Wait until the node `a` tells control the public address that the STUN server reports. It has to
/// do so before the first periodic STUN request, which is 20 s after the start at the earliest.
async fn tells_public_address(net: &Net, start: tokio::time::Instant) {
    let told = |c: &Control| c.node("a").reachable_at(PUBLIC_IP);
    tokio::time::timeout_at(
        start + core::time::Duration::from_secs(15),
        net.control.wait_for(told),
    )
    .await
    .expect("the public address before the first periodic request");
}

/// A node asks the STUN servers for its public address as soon as it has a peer. Without that, its
/// peers behind other NATs wait for the first periodic request.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_learns_its_public_address_at_its_first_peer() {
    let net = Net::start().await;
    net.derp.put_behind_nat(PUBLIC_IP);
    let start = tokio::time::Instant::now();
    let _node = net.join("a").await;
    net.control.add_peer("peer");
    tells_public_address(&net, start).await;
}

/// A new DERP map can name other STUN servers. A node asks them at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_derp_map_brings_the_public_address() {
    let net = Net::start().await;
    net.derp.put_behind_nat(PUBLIC_IP);
    let mut without_stun = net.derp.map.clone();
    without_stun["Regions"]["1"]["Nodes"][0]["STUNPort"] = (-1).into();
    net.control.set_derp_map(without_stun);
    let start = tokio::time::Instant::now();
    let node = net.join("a").await;
    net.control.add_peer("peer");
    sees_peer(&node, |p| p.display_name.starts_with("peer")).await;

    net.control.set_derp_map(net.derp.map.clone());
    tells_public_address(&net, start).await;
}

//! Two devices on one tailnet: they log in, talk over DERP, find a direct path, rotate a key and
//! survive the loss of control.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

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

/// A node whose key expired stays offline by default, though it has an auth key. The program logs in
/// again. After a restart with an expired key it needs a new device with a new node key.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_node_waits_for_its_program() {
    let net = Net::start().await;
    let auth_key = || Some("tskey-auth-test".to_owned());
    let mut config = net.config("a");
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
    for ip in [None, Some("fd7a:115c:a1e0::9".parse().unwrap())] {
        net.control.set_ipv6("a", ip);
        within("the next map", device.watch_netmap()).await.unwrap();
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

    // The next key expires while the program does not run.
    config.key_state = device.watch_key_state().borrow().clone();
    device.shutdown(None).await;
    net.control.expire("a");
    let device = Device::new(&config, auth_key()).await.unwrap();
    let refused = within("the refusal", device.wait_until_running(None)).await;
    assert_eq!(refused, Err(RegistrationError::KeyExpired));
    let login = device.login(LoginFlags::default()).await;
    assert_eq!(login.err(), Some(LoginError::Starting));
    device.shutdown(None).await;

    config.rotate_node_key();
    let device = Device::new(&config, auth_key()).await.unwrap();
    within("the new device", device.wait_until_running(None))
        .await
        .unwrap();
    let third = net.control.node("a");
    assert_ne!(third.key, second.key);
    // It is still the same machine, with the same address.
    assert_eq!(third.id, first.id);
    assert_eq!(third.machine, first.machine);
    assert_eq!(device.ipv4_addr().await.unwrap(), address);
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

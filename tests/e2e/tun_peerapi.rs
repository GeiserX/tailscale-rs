//! The PeerAPI of a device on a real TUN interface, and what depends on it: Taildrop, DNS for peers,
//! Funnel and the app connector.

use core::{net::Ipv4Addr, time::Duration};
use std::{
    net::{IpAddr, SocketAddr},
    process::{Child, Command, Stdio},
    sync::Arc,
};

use serde_json::{Value, json};
use tailscale::{Config, Device, ServeConfig, ServeTarget, netstack::TcpStream};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::{TlsConnector, rustls};
use ts_control::FunnelOptions;
use ts_test_util::{in_new_netns, sh, try_sh};

use crate::{
    control::read_head,
    nodes::{Net, round_trip, sees_peer},
    tun::{NAME, prints, tun_config},
    tun_dns::{query, serve_on_host, serve_on_tailnet},
    within,
};

/// Not one of the ports that the kernel gives to a socket that asks for any.
pub const PEERAPI: u16 = 4242;
/// A port that a program of the host listens on.
const HOST: u16 = 8082;
/// This machine on its other network, and another machine there.
const LAN: &str = "192.0.2.2";
const NEIGHBOR: &str = "192.0.2.3";
/// What the name servers answer for every name: one on a peer, and one on this machine.
const FROM_PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const FROM_HOST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
/// What the name server of this machine itself answers.
const FROM_RESOLVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 3);
/// Where programs of this machine find that server. It has none at the start.
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// An address on the other network, where the app is.
const APP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
/// Two more: control configures a route to the first, and nothing leads to the second.
const CONFIGURED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 8);
const OTHER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);

/// Another machine on the network of `lan0`: a second network namespace.
struct Neighbor(Child);

impl Neighbor {
    /// It sends packets for the tailnet to this machine.
    async fn start() -> Self {
        let sleep = Command::new("unshare")
            .args(["--net", "sleep", "600"])
            // It must not keep the output of a failed test open.
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let this = Self(sleep.unwrap());
        let pid = this.0.id();
        let net = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
        within("the second namespace", async {
            while net(&pid.to_string()) == net("self") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        sh("ip link add lan0 type veth peer name lan1");
        sh(&format!("ip link set lan1 netns {pid}"));
        sh(&format!("ip addr add {LAN}/24 dev lan0"));
        sh("ip link set lan0 up");
        for command in [
            &format!("ip addr add {NEIGHBOR}/24 dev lan1"),
            "ip link set lan1 up",
            &format!("ip route add 100.64.0.0/10 via {LAN}"),
        ] {
            sh(&format!("nsenter --net=/proc/{pid}/ns/net {command}"));
        }
        this
    }

    /// Whether a connection from there to `to` opens.
    async fn connects(&self, to: SocketAddr) -> bool {
        let net = format!("--net=/proc/{}/ns/net", self.0.id());
        let dial = format!("exec 3<>/dev/tcp/{}/{}", to.ip(), to.port());
        let mut command = tokio::process::Command::new("nsenter");
        command.args([&net, "timeout", "5", "bash", "-c", &dial]);
        command.output().await.unwrap().status.success()
    }
}

impl Drop for Neighbor {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// Send `request` to the PeerAPI of the node at `ip`, and give the whole response.
async fn ask(peer: &Device, ip: IpAddr, request: &[u8]) -> Vec<u8> {
    within("an answer of the PeerAPI", async {
        let mut stream = peer.tcp_connect((ip, PEERAPI).into()).await.unwrap();
        stream.write_all(request).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        response
    })
    .await
}

fn status(response: &[u8]) -> &str {
    let line = response.split(|&b| b == b'\r').next().unwrap();
    std::str::from_utf8(line).unwrap()
}

/// Ask until the status is `expected`: what control says takes a moment to arrive.
async fn until_status(peer: &Device, ip: IpAddr, request: &[u8], expected: &str) -> Vec<u8> {
    let mut last = Vec::new();
    let done = timeout(Duration::from_secs(20), async {
        loop {
            last = ask(peer, ip, request).await;
            if status(&last).contains(expected) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        done.is_ok(),
        "{expected}: {}",
        String::from_utf8_lossy(&last)
    );
    last
}

fn put(name: &str, body: &str) -> Vec<u8> {
    let len = body.len();
    format!("PUT /v0/put/{name} HTTP/1.1\r\nHost: peer\r\nContent-Length: {len}\r\n\r\n{body}")
        .into_bytes()
}

fn doh(name: &str) -> Vec<u8> {
    let query = query(name);
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nHost: peer\r\nContent-Type: application/dns-message\r\n\
         Content-Length: {}\r\n\r\n",
        query.len()
    );
    [head.as_bytes(), &query].concat()
}

/// Ask for `name` until the answer is `expected`.
pub async fn until_address(peer: &Device, ip: IpAddr, name: &str, expected: Ipv4Addr) {
    let mut last = Vec::new();
    let done = timeout(Duration::from_secs(30), async {
        while !last.ends_with(&expected.octets()) {
            last = until_status(peer, ip, &doh(name), " 200 ").await;
        }
    })
    .await;
    assert!(done.is_ok(), "{name}: {}", String::from_utf8_lossy(&last));
}

/// Whether the PeerAPI of the node at `ip` takes a connection of `peer`.
async fn is_open(peer: &Device, ip: IpAddr) -> bool {
    let dial = peer.tcp_connect((ip, PEERAPI).into());
    matches!(timeout(Duration::from_secs(3), dial).await, Ok(Ok(_)))
}

async fn until_closed(peer: &Device, ip: IpAddr) {
    within("the PeerAPI to close", async {
        while is_open(peer, ip).await {}
    })
    .await;
}

/// Rules that let `ports` through, and make `peer` a Funnel relay for `node`.
fn filter(ports: Value, node: IpAddr, peer: IpAddr) -> Value {
    json!([
        { "SrcIPs": ["*"], "DstPorts": [{ "IP": "*", "Ports": ports }] },
        {
            "SrcIPs": [peer.to_string()],
            "CapGrant": [{
                "Dsts": [format!("{node}/32")],
                "CapMap": { "https://tailscale.com/cap/ingress": null },
            }],
        },
    ])
}

/// A network namespace with a neighbor on `lan0`, where the settings for the system resolver do not
/// reach the real one.
async fn isolate() -> Neighbor {
    let resolvectl = sh("which resolvectl");
    sh(&format!("mount --bind /bin/true {resolvectl}"));
    sh("ip link set lo up");
    std::fs::remove_file(RESOLV_CONF).ok();
    std::fs::write(RESOLV_CONF, "").unwrap();
    Neighbor::start().await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_serves_its_peerapi_to_peers_only() {
    if !in_new_netns("tun_peerapi::root_a_tun_device_serves_its_peerapi_to_peers_only") {
        return;
    }
    let neighbor = isolate().await;
    let inbox = std::env::temp_dir().join(format!("ts-e2e-inbox-{}", std::process::id()));
    let net = Net::start().await;
    let peer = Arc::new(net.join("peer").await);
    let peer_ip = IpAddr::from(peer.ipv4_addr().await.unwrap());
    serve_on_tailnet(&peer, peer_ip, FROM_PEER).await;
    net.control
        .set_dns(json!({ "Resolvers": [{ "Addr": peer_ip.to_string() }] }));
    let config = || Config {
        peerapi_port: Some(PEERAPI),
        taildrop_dir: Some(inbox.clone()),
        advertise_exit_node: true,
        forward_exit_egress: true,
        ..tun_config(&net)
    };
    let tun = net.join_with(config()).await;
    let ip = IpAddr::from(tun.ipv4_addr().await.unwrap());
    sees_peer(&peer, |p| p.display_name.starts_with("tun")).await;
    prints(&format!("ip route get {peer_ip}"), NAME).await;

    taildrop(&net, &tun, &peer, ip).await;
    dns(&net, &tun, &peer, ip).await;
    funnel(&net, &tun, &peer, ip, peer_ip).await;

    // Only the tunnel leads there. The neighbor reaches a program of the host at the same address.
    let host = TcpListener::bind((ip, HOST)).await.unwrap();
    assert!(neighbor.connects(host.local_addr().unwrap()).await);
    let listeners = sh("ss -ltnH");
    assert!(!listeners.contains(&format!(":{PEERAPI} ")), "{listeners}");
    for to in [ip, LAN.parse().unwrap()] {
        assert!(!neighbor.connects((to, PEERAPI).into()).await, "{to}");
    }
    for to in [ip, LAN.parse().unwrap(), "127.0.0.1".parse().unwrap()] {
        let local = tokio::net::TcpStream::connect((to, PEERAPI)).await;
        assert!(local.is_err(), "{to} leads to the PeerAPI");
    }

    // The packet filter comes first, and so do the shields.
    assert!(is_open(&peer, ip).await);
    let others = json!({ "First": 0, "Last": PEERAPI - 1 });
    net.control.set_filter(filter(others, ip, peer_ip));
    until_closed(&peer, ip).await;
    net.control.set_filter(Value::Null);
    within("the PeerAPI to open again", async {
        while !is_open(&peer, ip).await {}
    })
    .await;

    // A jailed peer opens nothing, and nothing else changed.
    net.control.set_jailed("peer", true, false);
    until_closed(&peer, ip).await;
    net.control.set_jailed("peer", false, false);
    within("the PeerAPI to open for a free peer", async {
        while !is_open(&peer, ip).await {}
    })
    .await;
    assert!(tun.shutdown(None).await);

    let mut shielded = config();
    shielded.block_incoming = true;
    let tun = net.join_with(shielded).await;
    let ip = IpAddr::from(tun.ipv4_addr().await.unwrap());
    prints(&format!("ip route get {peer_ip}"), NAME).await;
    // The tunnel is up: a dial out of the shields works.
    let listener = peer.tcp_listen((peer_ip, 80).into()).await.unwrap();
    let (client, server) = within("a dial out", async {
        tokio::join!(tun.tcp_connect((peer_ip, 80).into()), listener.accept())
    })
    .await;
    round_trip(&mut client.unwrap(), &mut server.unwrap(), b"out").await;
    assert!(!is_open(&peer, ip).await, "open behind the shields");
    assert!(tun.shutdown(None).await);
    std::fs::remove_dir_all(&inbox).unwrap();
}

/// The owner's other devices may send files, and those of another user may not.
async fn taildrop(net: &Net, tun: &Device, peer: &Device, ip: IpAddr) {
    let cap = "https://tailscale.com/cap/file-sharing";
    until_status(peer, ip, &put("early.txt", "early"), " 403 ").await;
    net.control.set_caps("tun", json!({ cap: null }));
    until_status(peer, ip, &put("raw.txt", "raw"), " 200 ").await;
    // The device's own client finds the port in what control hands out.
    let node = peer.peer_by_tailnet_ip(ip).await.unwrap().unwrap();
    let sent = peer.send_file(&node, "sent.txt", 4, &b"sent"[..]);
    within("the file", sent).await.unwrap();
    net.control.set_owner("peer", 2, &[]);
    // Ask without a file until the change is there: an earlier upload would still arrive.
    let probe = b"GET /v0/put/ HTTP/1.1\r\nHost: peer\r\n\r\n";
    until_status(peer, ip, probe, " 403 ").await;
    let refused = ask(peer, ip, &put("other.txt", "other")).await;
    assert!(status(&refused).contains(" 403 "), "{}", status(&refused));
    net.control.set_owner("peer", 1, &[]);

    let files = tun.taildrop_waiting_files().unwrap();
    let mut names: Vec<_> = files.into_iter().map(|f| f.name).collect();
    names.sort();
    assert_eq!(names, ["raw.txt", "sent.txt"]);
    let (mut file, len) = tun.taildrop_open_file("sent.txt").unwrap();
    let mut content = String::new();
    std::io::Read::read_to_string(&mut file, &mut content).unwrap();
    assert_eq!((len, content.as_str()), (4, "sent"));
}

/// A peer that uses the device as its exit node gets its DNS from there. The device asks a name
/// server that only the tunnel reaches.
async fn dns(net: &Net, tun: &Device, peer: &Device, ip: IpAddr) {
    until_address(peer, ip, "a.example.org", FROM_PEER).await;
    net.control.set_routes("tun", &["0.0.0.0/0", "::/0"]);
    let exit = ip.to_string().parse().unwrap();
    peer.set_exit_node(Some(exit)).await.unwrap();
    within("an answer by way of the exit node", async {
        loop {
            let got = peer.query_dns("b.example.org", 1).await.unwrap();
            if got.first_address("b.example.org", 1) == Some(FROM_PEER.into()) {
                break;
            }
        }
    })
    .await;
    peer.set_exit_node(None).await.unwrap();

    // The name server of the tailnet can also be a program on the machine of the device.
    serve_on_host((ip, 53).into(), FROM_HOST).await;
    net.control
        .set_dns(json!({ "Resolvers": [{ "Addr": ip.to_string() }] }));
    until_address(peer, ip, "own.example.org", FROM_HOST).await;

    // The name server of the machine itself comes before, as soon as it has one.
    let resolver = Ipv4Addr::new(127, 0, 0, 2);
    serve_on_host((resolver, 53).into(), FROM_RESOLVER).await;
    std::fs::write(RESOLV_CONF, format!("nameserver {resolver}\n")).unwrap();
    until_address(peer, ip, "host.example.org", FROM_RESOLVER).await;
    std::fs::write(RESOLV_CONF, "").unwrap();
    until_address(peer, ip, "tailnet.example.org", FROM_HOST).await;

    // The DNS of the device itself is another matter.
    tun.set_accept_dns(false).await.unwrap();
    until_address(peer, ip, "declined.example.org", FROM_HOST).await;
    tun.set_accept_dns(true).await.unwrap();

    // Without the exit flag it answers nothing, and at once: not even a name of the tailnet.
    tun.set_advertise_exit_node(false).await.unwrap();
    for name in ["d.example.org", "peer.example.ts.net"] {
        let refused = ask(peer, ip, &doh(name)).await;
        assert!(status(&refused).contains(" 403 "), "{}", status(&refused));
    }
    tun.set_advertise_exit_node(true).await.unwrap();
    until_address(peer, ip, "again.example.org", FROM_HOST).await;

    // A peer that may not use the internet here may not ask either.
    let tailnet = json!([{
        "SrcIPs": ["*"],
        "DstPorts": [{ "IP": "100.64.0.0/10", "Ports": { "First": 0, "Last": 65535 } }],
    }]);
    net.control.set_filter(tailnet);
    until_status(peer, ip, &doh("c.example.org"), " 403 ").await;
    net.control.set_filter(Value::Null);
}

/// A public connection arrives by way of a relay, which is a peer with a capability.
async fn funnel(net: &Net, tun: &Device, peer: &Device, ip: IpAddr, peer_ip: IpAddr) {
    const PUBLIC: &str = "tun.example.ts.net";
    let ports = "https://tailscale.com/cap/funnel-ports?ports=443";
    let caps = json!({ "https": null, "funnel": null, ports: null });
    net.control.set_caps("tun", caps);
    let config = ServeConfig {
        name: PUBLIC.to_owned(),
        port: 443,
        target: ServeTarget::Accept,
    };
    let cert = rcgen::generate_simple_self_signed([PUBLIC.to_owned()]).unwrap();
    let (chain, key) = (cert.cert.pem(), cert.key_pair.serialize_pem());
    let mut listener = within("a listener for public connections", async {
        loop {
            let key = ts_control::certified_key_from_pem(chain.as_bytes(), key.as_bytes());
            let acceptor = ts_control::tls_acceptor(key.unwrap()).unwrap();
            let public = FunnelOptions { funnel_only: true };
            match tun.listen_funnel_with_tls(&config, public, acceptor).await {
                Ok(listener) => break listener,
                Err(ts_control::FunnelError::NotAllowed) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("{e}"),
            }
        }
    })
    .await;

    let handoff = format!(
        "POST /v0/ingress HTTP/1.1\r\nHost: peer\r\nTailscale-Ingress-Target: {PUBLIC}:443\r\n\
         Tailscale-Ingress-Src: 203.0.113.9:5555\r\nContent-Length: 0\r\n\r\n"
    );
    until_status(peer, ip, handoff.as_bytes(), " 403 ").await;
    let all = json!({ "First": 0, "Last": 65535 });
    net.control.set_filter(filter(all, ip, peer_ip));
    let relayed = within("the relay to be let in", async {
        loop {
            let mut stream: TcpStream = peer.tcp_connect((ip, PEERAPI).into()).await.unwrap();
            stream.write_all(handoff.as_bytes()).await.unwrap();
            if read_head(&mut stream).await.unwrap().contains(" 101 ") {
                break stream;
            }
        }
    })
    .await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(ring)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = PUBLIC.try_into().unwrap();
    let (mut client, accepted) = within("a public connection", async {
        let connector = TlsConnector::from(Arc::new(client));
        tokio::join!(connector.connect(name, relayed), listener.recv())
    })
    .await;
    let mut accepted = accepted.unwrap();
    assert_eq!(accepted.src, "203.0.113.9:5555");
    round_trip(client.as_mut().unwrap(), &mut accepted.stream, b"public").await;
    net.control.set_filter(Value::Null);
}

/// The device learns the address of an app from the DNS question of a peer, offers a route to it
/// and carries the peer's connection there. It carries nothing else to the internet.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_is_an_app_connector() {
    if !in_new_netns("tun_peerapi::root_a_tun_device_is_an_app_connector") {
        return;
    }
    let _neighbor = isolate().await;
    // The node replaces `/etc/resolv.conf` below, and then starts systemd-resolved again. That must not
    // reach the one of the machine, which a device of another test uses.
    for hidden in ["/run/dbus", "/run/systemd"] {
        if std::path::Path::new(hidden).exists() {
            sh(&format!("mount -t tmpfs tmpfs {hidden}"));
        }
    }
    for address in [APP, CONFIGURED, OTHER] {
        sh(&format!("ip addr add {address}/32 dev lan0"));
    }
    // The resolver of this host, where the connector asks.
    serve_on_host((Ipv4Addr::LOCALHOST, 53).into(), APP).await;
    // In an `/etc` of its own. A mount on the file alone goes away when another process replaces the
    // file, as systemd-resolved does for a device of another test.
    sh("mount -t tmpfs tmpfs /mnt");
    sh("mkdir /mnt/upper /mnt/work");
    let dirs = "lowerdir=/etc,upperdir=/mnt/upper,workdir=/mnt/work";
    sh(&format!("mount -t overlay -o {dirs} overlay /etc"));
    std::fs::remove_file("/etc/resolv.conf").unwrap();
    std::fs::write("/etc/resolv.conf", "nameserver 127.0.0.1\n").unwrap();
    let app = TcpListener::bind((APP, 443)).await.unwrap();

    let net = Net::start().await;
    let peer = Config {
        accept_routes: true,
        ..net.config("peer")
    };
    let peer = net.join_with(peer).await;
    let config = Config {
        peerapi_port: Some(PEERAPI),
        advertise_app_connector: true,
        // Not enough for an exit node: it does not advertise itself as one.
        forward_exit_egress: true,
        forward_tcp_ports: vec![443],
        ..tun_config(&net)
    };
    let tun = net.join_with(config).await;
    let ip = IpAddr::from(tun.ipv4_addr().await.unwrap());
    sees_peer(&peer, |p| p.display_name.starts_with("tun")).await;
    let route = format!("{APP}/32");

    // Before control names an app, the peer gets an answer and no route follows.
    until_address(&peer, ip, "app.test", APP).await;
    assert!(!net.control.node("tun").offers(&route));
    let apps = json!({ "name": "app", "domains": ["app.test"], "connectors": ["*"] });
    net.control
        .set_caps("tun", json!({ "tailscale.com/app-connectors": [apps] }));
    within("the route to the app", async {
        while !net.control.node("tun").offers(&route) {
            until_address(&peer, ip, "app.test", APP).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    net.control.set_routes("tun", &[&route]);
    sees_peer(&peer, |p| p.display_name.starts_with("tun")).await;
    let (client, server) = within("a connection to the app", async {
        loop {
            let both = async { tokio::join!(peer.tcp_connect((APP, 443).into()), app.accept()) };
            // Until the peer has the route, its packets go nowhere.
            if let Ok(both) = timeout(Duration::from_secs(3), both).await {
                break both;
            }
        }
    })
    .await;
    round_trip(
        &mut client.unwrap(),
        &mut server.unwrap().0,
        &[5; 64 * 1024],
    )
    .await;

    // A route that control configures works too. A peer that takes the node for an exit node reaches
    // nothing more, and its DNS questions get their answers as before.
    let configured = TcpListener::bind((CONFIGURED, 443)).await.unwrap();
    let other = TcpListener::bind((OTHER, 443)).await.unwrap();
    let second = format!("{CONFIGURED}/32");
    let apps = json!({
        "name": "app", "domains": ["app.test"], "connectors": ["*"], "routes": [second],
    });
    net.control
        .set_caps("tun", json!({ "tailscale.com/app-connectors": [apps] }));
    within("the configured route", async {
        while !net.control.node("tun").offers(&second) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(!net.control.node("tun").offers("0.0.0.0/0"));
    net.control
        .set_routes("tun", &[&route, &second, "0.0.0.0/0", "::/0"]);
    let exit = ip.to_string().parse().unwrap();
    peer.set_exit_node(Some(exit)).await.unwrap();
    let reaches = async |to: Ipv4Addr, listener: &TcpListener| {
        let both = async { tokio::join!(peer.tcp_connect((to, 443).into()), listener.accept()) };
        timeout(Duration::from_secs(3), both).await.is_ok()
    };
    within("a connection by the configured route", async {
        while !reaches(CONFIGURED, &configured).await {}
    })
    .await;
    assert!(!reaches(OTHER, &other).await, "internet traffic went out");
    until_address(&peer, ip, "other.test", APP).await;
    assert!(!reaches(OTHER, &other).await, "internet traffic went out");
    // Only its own word makes it an exit node.
    tun.set_advertise_exit_node(true).await.unwrap();
    within("a connection by the exit node", async {
        while !reaches(OTHER, &other).await {}
    })
    .await;

    assert!(try_sh("ip route show table 52").is_ok_and(|table| !table.contains(&APP.to_string())));
    assert!(tun.shutdown(None).await);
}

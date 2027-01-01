//! MagicDNS of a device on a real TUN interface, with name servers that only the tailnet reaches.

use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use std::sync::Arc;

use serde_json::json;
use tailscale::{Config, Device};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use ts_test_util::{in_new_netns, sh};

use crate::{
    nodes::{Net, round_trip, sees_peer},
    tun::{NAME, prints, tun_config},
    tun_peerapi::{PEERAPI, until_address},
    within,
};

/// MagicDNS, as every program on the machine asks it.
const MAGIC_DNS: &str = "100.100.100.100:53";
/// A name server behind the peer. Only a route of the peer leads there.
const BEHIND: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 53);
/// What each name server answers for every name.
const FROM_PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const FROM_BEHIND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
const FROM_EXIT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 3);
const FROM_SELF: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 4);
const FROM_HOST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);
const FROM_DHCP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 6);

#[derive(Clone, Copy, Debug)]
enum Over {
    Udp,
    Tcp,
}

/// A query for the IPv4 address of `name`.
pub fn query(name: &str) -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend(label.as_bytes());
    }
    query.extend([0, 0, 1, 0, 1]);
    query
}

/// The answer `ip` to `query`.
fn answer(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let name = query[12..].iter().position(|&b| b == 0).unwrap();
    let question = &query[12..12 + name + 5];
    let mut answer = [&query[..2], &[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0], question].concat();
    answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    answer.extend(ip.octets());
    answer
}

async fn read_message(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut message = vec![0; stream.read_u16().await?.into()];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

async fn write_message(
    stream: &mut (impl AsyncWrite + Unpin),
    message: &[u8],
) -> std::io::Result<()> {
    let len = (message.len() as u16).to_be_bytes();
    stream.write_all(&[&len, message].concat()).await?;
    stream.flush().await
}

/// Answer one query on `stream`, as a name server does over TCP.
async fn serve_stream(mut stream: impl AsyncRead + AsyncWrite + Unpin, ip: Ipv4Addr) {
    if let Ok(query) = read_message(&mut stream).await {
        write_message(&mut stream, &answer(&query, ip)).await.ok();
        // Keep the connection until the client closes it.
        stream.read_u8().await.ok();
    }
}

/// A name server on a tailnet address of `device`, which has a netstack. It answers `with`.
pub async fn serve_on_tailnet(device: &Arc<Device>, ip: IpAddr, with: Ipv4Addr) {
    let addr = SocketAddr::new(ip, 53);
    let udp = device.udp_bind(addr).await.unwrap();
    tokio::spawn(async move {
        while let Ok((from, query)) = udp.recv_from_bytes().await {
            udp.send_to(from, &answer(&query, with)).await.ok();
        }
    });
    let tcp = device.tcp_listen(addr).await.unwrap();
    tokio::spawn(async move {
        while let Ok(stream) = tcp.accept().await {
            tokio::spawn(serve_stream(stream, with));
        }
    });
}

/// A name server on an address of this machine.
pub async fn serve_on_host(addr: SocketAddr, ip: Ipv4Addr) -> SocketAddr {
    let tcp = TcpListener::bind(addr).await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    tokio::spawn(async move {
        let mut query = [0; 1500];
        while let Ok((len, from)) = udp.recv_from(&mut query).await {
            udp.send_to(&answer(&query[..len], ip), from).await.ok();
        }
    });
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            tokio::spawn(serve_stream(stream, ip));
        }
    });
    addr
}

/// Ask `server` once. An error says what came instead of an address.
async fn ask(server: SocketAddr, name: &str, over: Over) -> Result<Ipv4Addr, String> {
    let exchange = async {
        let query = query(name);
        match over {
            Over::Udp => {
                let any = if server.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = UdpSocket::bind(any).await?;
                socket.connect(server).await?;
                socket.send(&query).await?;
                let mut response = vec![0; 1500];
                let len = socket.recv(&mut response).await?;
                response.truncate(len);
                Ok::<_, std::io::Error>(response)
            }
            Over::Tcp => {
                let mut stream = TcpStream::connect(server).await?;
                write_message(&mut stream, &query).await?;
                read_message(&mut stream).await
            }
        }
    };
    let response = timeout(Duration::from_secs(12), exchange).await;
    let response = response
        .map_err(|_| "no answer")?
        .map_err(|e| e.to_string())?;
    match (response[3] & 15, response[7]) {
        (0, 1) => {
            let ip: [u8; 4] = response[response.len() - 4..].try_into().unwrap();
            Ok(ip.into())
        }
        (rcode, answers) => Err(format!("RCODE {rcode} with {answers} answers")),
    }
}

/// Ask for `name` over both transports until the answer is `expected`, for a while: the settings
/// from control take a moment. Gives the failures.
async fn check(what: &str, name: &str, expected: Ipv4Addr) -> Vec<String> {
    let one = async |over| {
        let end = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let got = ask(MAGIC_DNS.parse().unwrap(), name, over).await;
            if got == Ok(expected) {
                eprintln!("{what} over {over:?}: ok");
                return None;
            }
            if tokio::time::Instant::now() > end {
                let failure = format!("{what} over {over:?}: {got:?}");
                eprintln!("{failure}");
                return Some(failure);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let (udp, tcp) = tokio::join!(one(Over::Udp), one(Over::Tcp));
    udp.into_iter().chain(tcp).collect()
}

/// Let the program itself ask for `name` until the answer is `expected`, for a while. Gives the
/// failure.
async fn check_program(tun: &Device, what: &str, name: &str, expected: Ipv4Addr) -> Option<String> {
    let end = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let got = tun.query_dns(name, 1).await.unwrap();
        if got.first_address(name, 1) == Some(expected.into()) {
            eprintln!("{what} for the program: ok");
            return None;
        }
        if tokio::time::Instant::now() > end {
            return Some(format!("{what} for the program: {got:?}"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The program dials `name`, which only a name server in the tailnet knows.
async fn dials_by_name(tun: &Device, peer: &Device, name: &str) {
    let ip = peer.ipv4_addr().await.unwrap();
    let listener = peer.tcp_listen((ip, 80).into()).await.unwrap();
    let addr = format!("{name}:80");
    let (client, server) = within("a dial by name", async {
        tokio::join!(tun.dial_tcp(&addr), listener.accept())
    })
    .await;
    round_trip(&mut client.unwrap(), &mut server.unwrap(), b"by name").await;
}

/// A host where programs read their name servers from `/etc/resolv.conf`, as in most containers. Its
/// programs get the names of the tailnet and all others, also after another program replaces the file,
/// and the file is back at the end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_sets_dns_without_systemd_resolved() {
    if !in_new_netns("tun_dns::root_a_tun_device_sets_dns_without_systemd_resolved") {
        return;
    }
    // Nothing in here may reach the services of the machine.
    for hidden in ["/run/dbus", "/run/systemd"] {
        if std::path::Path::new(hidden).exists() {
            sh(&format!("mount -t tmpfs tmpfs {hidden}"));
        }
    }
    // A bus that does not answer yet. The node asks again, and then there is none.
    let busctl = "#!/bin/sh\n[ -e /etc/asked ] && exit 1\n: > /etc/asked\nexec sleep 1000\n";
    std::fs::write("/etc/busctl", busctl).unwrap();
    sh("chmod +x /etc/busctl");
    sh(&format!("mount --bind /etc/busctl {}", sh("which busctl")));
    sh("ip link set lo up");
    const RESOLV_CONF: &str = "/etc/resolv.conf";
    const BACKUP: &str = "/etc/resolv.pre-tailscale-backup.conf";
    let read = || std::fs::read_to_string(RESOLV_CONF).unwrap();
    std::fs::write("/etc/nsswitch.conf", "hosts: files dns\n").unwrap();
    std::fs::remove_file(RESOLV_CONF).ok();
    std::fs::write(RESOLV_CONF, "nameserver 127.0.0.2\n").unwrap();
    serve_on_host((Ipv4Addr::new(127, 0, 0, 2), 53).into(), FROM_HOST).await;
    serve_on_host((Ipv4Addr::new(127, 0, 0, 3), 53).into(), FROM_DHCP).await;

    let net = Net::start().await;
    let peer = Arc::new(net.join("peer").await);
    let peer_v4 = peer.ipv4_addr().await.unwrap().to_string();
    let config = Config {
        peerapi_port: Some(PEERAPI),
        advertise_exit_node: true,
        forward_exit_egress: true,
        ..tun_config(&net)
    };
    let tun = net.join_with(config).await;
    let ip = tun.ipv4_addr().await.unwrap().into();
    sees_peer(&peer, |p| p.display_name.starts_with("tun")).await;
    let looks_up = |name: &str| format!("getent ahostsv4 {name}");
    prints(&looks_up("peer.example.ts.net"), &peer_v4).await;
    prints(&looks_up("a.example.org"), &FROM_HOST.to_string()).await;
    assert!(read().contains("nameserver 100.100.100.100\n"));
    // An exit node asks the same server for its peers, and not itself.
    until_address(&peer, ip, "b.example.org", FROM_HOST).await;

    let from_dhcp = "nameserver 127.0.0.3\n";
    std::fs::write(RESOLV_CONF, from_dhcp).unwrap();
    prints(&looks_up("peer.example.ts.net"), &peer_v4).await;
    prints(&looks_up("a.example.org"), &FROM_DHCP.to_string()).await;
    until_address(&peer, ip, "b.example.org", FROM_DHCP).await;
    // Also when the tailnet has a server for the programs of the host.
    let of_tailnet = IpAddr::from(peer.ipv4_addr().await.unwrap());
    serve_on_tailnet(&peer, of_tailnet, FROM_PEER).await;
    net.control
        .set_dns(json!({ "Resolvers": [{ "Addr": of_tailnet.to_string() }] }));
    prints(&looks_up("c.example.org"), &FROM_PEER.to_string()).await;
    until_address(&peer, ip, "d.example.org", FROM_DHCP).await;
    prints(
        &format!("cat {RESOLV_CONF}"),
        "nameserver 100.100.100.100\n",
    )
    .await;

    let ours = read();
    assert!(tun.shutdown(None).await);
    assert_eq!(read(), from_dhcp);
    assert!(!std::path::Path::new(BACKUP).exists());

    // What a killed process leaves.
    std::fs::rename(RESOLV_CONF, BACKUP).unwrap();
    std::fs::write(RESOLV_CONF, ours).unwrap();
    tailscale::clean_up_dns().unwrap();
    assert_eq!(read(), from_dhcp);
    assert!(!std::path::Path::new(BACKUP).exists());
}

/// A service manager can give a program a read-only `/etc`. The node then works without the DNS settings
/// of the host, which stay as they are, and says why in its health.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_works_with_a_read_only_etc() {
    if !in_new_netns("tun_dns::root_a_tun_device_works_with_a_read_only_etc") {
        return;
    }
    for hidden in ["/run/dbus", "/run/systemd"] {
        if std::path::Path::new(hidden).exists() {
            sh(&format!("mount -t tmpfs tmpfs {hidden}"));
        }
    }
    sh(&format!("mount --bind /bin/false {}", sh("which busctl")));
    sh("ip link set lo up");
    const RESOLV_CONF: &str = "/etc/resolv.conf";
    let of_host = "nameserver 127.0.0.2\n";
    std::fs::write("/etc/nsswitch.conf", "hosts: files dns\n").unwrap();
    std::fs::remove_file(RESOLV_CONF).ok();
    std::fs::write(RESOLV_CONF, of_host).unwrap();
    serve_on_host((Ipv4Addr::new(127, 0, 0, 2), 53).into(), FROM_HOST).await;
    let names = || {
        let names = std::fs::read_dir("/etc").unwrap();
        let mut names: Vec<_> = names.map(|name| name.unwrap().file_name()).collect();
        names.sort();
        names
    };
    let before = names();
    sh("mount -o remount,bind,ro /etc");
    let refused = std::fs::write(RESOLV_CONF, "").unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ReadOnlyFilesystem);

    let net = Net::start().await;
    let peer = net.join("peer").await;
    let tun = net.join_with(tun_config(&net)).await;
    let is_told = || {
        let health = tun.health();
        (health.iter()).any(|warning| warning.contains("Read-only file system"))
    };
    within("the health warning", async {
        while !is_told() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    dials_by_name(&tun, &peer, "peer.example.ts.net").await;
    // The node tries again after one second and after two more.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(is_told(), "{:?}", tun.health());
    let answer = ask(MAGIC_DNS.parse().unwrap(), "peer.example.ts.net", Over::Udp).await;
    assert_eq!(answer, Ok(peer.ipv4_addr().await.unwrap()));
    prints("getent ahostsv4 a.example.org", &FROM_HOST.to_string()).await;

    assert!(tun.shutdown(None).await);
    assert_eq!(std::fs::read_to_string(RESOLV_CONF).unwrap(), of_host);
    assert_eq!(names(), before);
}

/// In namespaces of its own: an exit node takes the traffic of the whole machine, and the settings
/// for the system resolver must not reach the real one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_asks_name_servers_in_the_tailnet() {
    if !in_new_netns("tun_dns::root_a_tun_device_asks_name_servers_in_the_tailnet") {
        return;
    }
    let resolvectl = sh("which resolvectl");
    sh(&format!("mount --bind /bin/true {resolvectl}"));
    for command in [
        "ip link set lo up",
        "ip link add lan0 type dummy",
        "ip addr add 192.0.2.2/24 dev lan0",
        &format!("ip addr add {BEHIND}/32 dev lan0"),
        "ip link set lan0 up",
        "ip route add default via 192.0.2.1",
        // The peer is on this machine too, so what it forwards to `BEHIND` comes back through the
        // interface from an address of this machine.
        "sysctl -qw net.ipv4.conf.all.accept_local=1",
    ] {
        sh(command);
    }
    serve_on_host((BEHIND, 53).into(), FROM_BEHIND).await;
    let exit_dns = serve_on_host((Ipv4Addr::LOCALHOST, 0).into(), FROM_EXIT).await;

    let net = Net::start().await;
    let peer = Config {
        enable_ipv6: true,
        peerapi_port: Some(8080),
        advertise_exit_node: true,
        advertise_routes: vec![format!("{BEHIND}/32").parse().unwrap()],
        forward_all_ports: true,
        forward_exit_egress: true,
        exit_node_dns: Some(exit_dns),
        ..net.config("peer")
    };
    let peer = Arc::new(net.join_with(peer).await);
    let v4 = IpAddr::from(peer.ipv4_addr().await.unwrap());
    let v6 = IpAddr::from(peer.ipv6_addr().await.unwrap());
    let peer_v4 = peer.ipv4_addr().await.unwrap();
    serve_on_tailnet(&peer, v4, FROM_PEER).await;
    serve_on_tailnet(&peer, v6, peer_v4).await;
    net.control.set_routes("peer", &[&format!("{BEHIND}/32")]);
    let dns = json!({
        "Resolvers": [{ "Addr": BEHIND.to_string() }],
        "Routes": {
            "four.test": [{ "Addr": v4.to_string() }],
            "six.test": [{ "Addr": v6.to_string() }],
        },
    });
    net.control.set_dns(dns.clone());

    let config = Config {
        accept_routes: true,
        ..tun_config(&net)
    };
    assert!(!config.enable_ipv6);
    let tun = net.join_with(config).await;
    sees_peer(&tun, |p| p.display_name.starts_with("peer")).await;
    for ip in [v4, v6] {
        prints(&format!("ip route get {ip}"), NAME).await;
    }
    prints("ip route show table 52", &BEHIND.to_string()).await;

    // The programs of this machine reach the name servers in the tailnet by themselves.
    for (server, answer) in [(v4, FROM_PEER), (v6, peer_v4)] {
        for over in [Over::Udp, Over::Tcp] {
            let got = ask((server, 53).into(), "a.test", over).await;
            assert_eq!(got, Ok(answer), "{server} over {over:?}");
        }
    }

    // This machine can be a name server of the tailnet too.
    let own_v4 = IpAddr::from(tun.ipv4_addr().await.unwrap());
    let own_v6 = IpAddr::from(tun.ipv6_addr().await.unwrap());
    let mut dns = dns;
    for (zone, ip) in [("own-four.test", own_v4), ("own-six.test", own_v6)] {
        serve_on_host((ip, 53).into(), FROM_SELF).await;
        dns["Routes"][zone] = json!([{ "Addr": ip.to_string() }]);
    }
    net.control.set_dns(dns);

    let mut failures = Vec::new();
    // MagicDNS itself works.
    failures.extend(check("a node's name", "peer.example.ts.net", peer_v4).await);
    failures.extend(check("a route to an IPv4 address", "a.four.test", FROM_PEER).await);
    failures.extend(check("a route to an IPv6 address", "a.six.test", peer_v4).await);
    failures.extend(check("an own IPv4 address", "a.own-four.test", FROM_SELF).await);
    failures.extend(check("an own IPv6 address", "a.own-six.test", FROM_SELF).await);
    failures.extend(check("behind a subnet route", "one.example.org", FROM_BEHIND).await);
    // The program of the node gets the same answers, and can dial by them.
    for (what, name, expected) in [
        ("a node's name", "peer.example.ts.net", peer_v4),
        ("a route to an IPv4 address", "a.four.test", FROM_PEER),
        ("a route to an IPv6 address", "a.six.test", peer_v4),
        ("an own IPv4 address", "a.own-four.test", FROM_SELF),
        ("behind a subnet route", "one.example.org", FROM_BEHIND),
    ] {
        failures.extend(check_program(&tun, what, name, expected).await);
    }
    if failures.is_empty() {
        dials_by_name(&tun, &peer, "b.six.test").await;
    }

    // Now the peer is the exit node, first without and then with its PeerAPI.
    net.control.hand_out_services(false);
    net.control.set_routes("peer", &["0.0.0.0/0", "::/0"]);
    let exit = v4.to_string().parse().unwrap();
    tun.set_exit_node(Some(exit)).await.unwrap();
    prints("ip route get 203.0.113.9", NAME).await;
    failures.extend(check("behind the exit node", "two.example.org", FROM_BEHIND).await);
    net.control.hand_out_services(true);
    let what = "the exit node's own DNS";
    failures.extend(check(what, "three.example.org", FROM_EXIT).await);
    failures.extend(check_program(&tun, what, "three.example.org", FROM_EXIT).await);

    assert!(tun.shutdown(None).await);
    assert!(failures.is_empty(), "{failures:#?}");
}

//! A device on a real TUN interface of this machine, with its real routes, firewall and DNS
//! settings. It needs root and systemd-resolved, so CI runs it in a step of its own.

use std::{
    net::{IpAddr, Ipv6Addr},
    panic::AssertUnwindSafe,
};

use futures_util::FutureExt as _;
use serde_json::json;
use tailscale::{Config, Device, DeviceState, LinuxNetfilter, NetfilterMode};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use ts_test_util::{firewall_rules, in_new_netns, sh, try_sh};

use crate::{
    exit_node::{FREE, RawPeer},
    nodes::{Net, round_trip, sees_peer},
    within,
};

pub const NAME: &str = "tsrs-e2e";
const SECOND: &str = "tsrs-second";
/// The UDP port of a node in a network namespace of its own.
const PORT: u16 = 41641;
/// The addresses of MagicDNS.
const DNS_V4: &str = "100.100.100.100";
const DNS_V6: &str = "fd7a:115c:a1e0::53";

/// Wait for the turn of a test whose device uses the interface names and the systemd-resolved of this
/// machine.
async fn machine() -> tokio::sync::MutexGuard<'static, ()> {
    static MACHINE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let turn = MACHINE.lock().await;
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap();
    // Without this, a device replaces the file and leaves systemd-resolved alone.
    let is_stub = text.contains("systemd-resolved") && text.contains("nameserver 127.0.0.53");
    assert!(
        is_stub,
        "this machine does not ask systemd-resolved:\n{text}"
    );
    turn
}

/// Everything of the host that a TUN device may change. `resolvectl` fails when an interface goes
/// away while it lists them, and the failure is then part of the state.
fn host_state() -> String {
    let resolver = ["resolvectl dns", "resolvectl domain"];
    network_state() + &resolver.map(|c| try_sh(c).unwrap_or_else(|e| e)).concat()
}

/// The same without the system resolver.
fn network_state() -> String {
    let mut state = String::new();
    for command in [
        "ip -br addr",
        "ip -4 rule",
        "ip -6 rule",
        "ip -4 route show table all",
        "ip -6 route show table all",
    ] {
        for line in sh(command).lines() {
            // A learned route counts down to its end.
            let line = line.split(" expires ").next().unwrap();
            state += &format!("{line}\n");
        }
    }
    state + &firewall_rules()
}

/// Wait until what `command` prints contains `text`.
pub async fn prints(command: &str, text: &str) {
    within(command, async {
        while !try_sh(command).is_ok_and(|out| out.contains(text)) {
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// Wait until what `command` prints does not contain `text`.
async fn prints_no(command: &str, text: &str) {
    within(command, async {
        while !try_sh(command).is_ok_and(|out| !out.contains(text)) {
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// Wait until the host is as it was `before` the device started.
async fn is_clean(state: fn() -> String, before: &str) {
    let limit = core::time::Duration::from_secs(10);
    let end = tokio::time::Instant::now() + limit;
    while state() != before {
        let left = "the device left something behind";
        assert!(
            tokio::time::Instant::now() < end,
            "{left}:\n{}\nbefore:\n{before}",
            state()
        );
        tokio::time::sleep(core::time::Duration::from_millis(20)).await;
    }
}

/// Join a TUN device and use it as any program on this machine would. If a check in here fails, the
/// host is clean again before the test ends: the runtime, which ends with the test, does that work.
async fn use_tun_device(net: &Net, peer: &Device, before: &str) -> Device {
    // A panic drops the device.
    let checks = AssertUnwindSafe(join_and_check(net, peer)).catch_unwind();
    match checks.await {
        Ok(tun) => tun,
        Err(panic) => {
            is_clean(host_state, before).await;
            std::panic::resume_unwind(panic)
        }
    }
}

async fn join_and_check(net: &Net, peer: &Device) -> Device {
    let tun = net.join_with(tun_config(net)).await;
    sees_peer(peer, |p| p.display_name.starts_with("tun")).await;
    let ips: [IpAddr; 2] = [
        tun.ipv4_addr().await.unwrap().into(),
        tun.ipv6_addr().await.unwrap().into(),
    ];
    let peer_ips: [IpAddr; 2] = [
        peer.ipv4_addr().await.unwrap().into(),
        peer.ipv6_addr().await.unwrap().into(),
    ];
    for ip in ips {
        prints(&addresses(), &ip.to_string()).await;
    }
    for ip in peer_ips {
        prints(&format!("ip route get {ip}"), NAME).await;
    }
    prints(&format!("resolvectl dns {NAME}"), DNS_V4).await;
    prints(&format!("resolvectl dns {NAME}"), DNS_V6).await;
    for option in ["llmnr", "mdns", "dnssec", "dnsovertls"] {
        prints(&format!("resolvectl {option} {NAME}"), ": no").await;
    }
    assert!(host_state().contains("ts-input"));

    // The system resolver sends the queries through the interface, and the engine answers them.
    let answer = sh("resolvectl query --legend=no peer.example.ts.net");
    for ip in peer_ips {
        assert!(answer.contains(&ip.to_string()), "{answer}");
    }

    // The kernel's own TCP, out of the interface and into it.
    for (ip, peer_ip) in ips.into_iter().zip(peer_ips) {
        connect_out(peer, peer_ip).await;
        connect_in(peer, ip).await;
    }
    tun
}

pub fn tun_config(net: &Net) -> Config {
    let mut config = net.config("tun").use_tun(Some(NAME.to_owned()), None);
    config.linux_netfilter = LinuxNetfilter {
        mode: NetfilterMode::On,
        ..Default::default()
    };
    config
}

/// The command that shows the addresses on the interface.
fn addresses() -> String {
    format!("ip -br addr show dev {NAME}")
}

/// Connect from this machine to `peer` at `ip`.
async fn connect_out(peer: &Device, ip: IpAddr) {
    let listener = peer.tcp_listen((ip, 80).into()).await.unwrap();
    within("a connection out of the interface", async {
        let (client, server) = tokio::join!(TcpStream::connect((ip, 80)), listener.accept());
        round_trip(&mut client.unwrap(), &mut server.unwrap(), &[7; 64 * 1024]).await;
    })
    .await;
}

/// Connect from `peer` to this machine at `ip`.
async fn connect_in(peer: &Device, ip: IpAddr) {
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    within("a connection into the interface", async {
        let (client, server) = tokio::join!(peer.tcp_connect(addr), listener.accept());
        round_trip(
            &mut client.unwrap(),
            &mut server.unwrap().0,
            &[9; 64 * 1024],
        )
        .await;
    })
    .await;
}

/// The IPv6 address of the device changes, goes away and comes back.
async fn change_ipv6(net: &Net, peer: &Device, tun: &Device) {
    let peer_ip = IpAddr::from(peer.ipv6_addr().await.unwrap());
    let old = tun.ipv6_addr().await.unwrap();
    let new = Ipv6Addr::from(u128::from(old) + 0x100);
    let dns = format!("resolvectl dns {NAME}");

    net.control.set_ipv6("tun", Some(new));
    prints(&addresses(), &format!("{new}/128")).await;
    prints_no(&addresses(), &format!("{old}/128")).await;
    prints(&dns, DNS_V6).await;
    sees_peer(peer, |p| p.ipv6 == new).await;
    connect_out(peer, peer_ip).await;
    connect_in(peer, new.into()).await;

    // The IPv6 name server needs the address.
    net.control.set_ipv6("tun", None);
    prints_no(&addresses(), &new.to_string()).await;
    prints_no(&dns, DNS_V6).await;
    assert!(sh(&dns).contains(DNS_V4));

    net.control.set_ipv6("tun", Some(old));
    prints(&addresses(), &format!("{old}/128")).await;
    prints(&dns, DNS_V6).await;
    sees_peer(peer, |p| p.ipv6 == old).await;
    connect_out(peer, peer_ip).await;
}

/// Join the peer that the TUN device talks to.
pub async fn join_peer(net: &Net) -> Device {
    let mut config = net.config("peer");
    config.enable_ipv6 = true;
    net.join_with(config).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_passes_packets_and_leaves_nothing_behind() {
    let _machine = machine().await;
    let net = Net::start().await;
    let peer = join_peer(&net).await;
    let before = host_state();

    let tun = use_tun_device(&net, &peer, &before).await;
    let changes = AssertUnwindSafe(change_ipv6(&net, &peer, &tun));
    let changed = changes.catch_unwind().await;
    assert!(tun.shutdown(None).await);
    is_clean(host_state, &before).await;
    changed.unwrap();

    // A device that is only dropped, as when its program fails, cleans up too.
    drop(use_tun_device(&net, &peer, &before).await);
    is_clean(host_state, &before).await;
}

/// systemd-resolved restarts, as after an update of its package, and MagicDNS works again soon.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_sets_dns_again_after_a_restart_of_systemd_resolved() {
    let _machine = machine().await;
    let net = Net::start().await;
    let peer = join_peer(&net).await;
    let before = host_state();
    let tun = net.join_with(tun_config(&net)).await;

    let restarts = AssertUnwindSafe(restart_resolved(&peer)).catch_unwind();
    let restarts = restarts.await;
    assert!(tun.shutdown(None).await);
    is_clean(host_state, &before).await;
    restarts.unwrap();
}

async fn restart_resolved(peer: &Device) {
    let peer_ip = peer.ipv4_addr().await.unwrap().to_string();
    let magic_dns_works = async || {
        for ip in [DNS_V4, DNS_V6] {
            prints(&format!("resolvectl dns {NAME}"), ip).await;
        }
        for option in ["llmnr", "mdns", "dnssec", "dnsovertls"] {
            prints(&format!("resolvectl {option} {NAME}"), ": no").await;
        }
        let query = "resolvectl query --legend=no peer.example.ts.net";
        prints(query, &peer_ip).await;
    };
    magic_dns_works().await;

    let index = std::fs::read_to_string(format!("/sys/class/net/{NAME}/ifindex")).unwrap();
    let saved = format!("/run/systemd/resolve/netif/{}", index.trim());
    // systemd-resolved saves the settings of an interface there and reads them when it starts. Without
    // the file, only the device can bring them back.
    for is_saved in [true, false, false] {
        if !is_saved {
            std::fs::remove_file(&saved).unwrap();
        }
        // This returns when the new one is ready.
        sh("systemctl restart systemd-resolved.service");
        let start = std::time::Instant::now();
        let limit = core::time::Duration::from_secs(15);
        let works = tokio::time::timeout(limit, magic_dns_works()).await;
        assert!(works.is_ok(), "no MagicDNS, settings saved: {is_saved}");
        println!(
            "MagicDNS after {:?}, settings saved: {is_saved}",
            start.elapsed()
        );
    }
}

/// An exit node for IPv6, a second node that is refused, and a kernel with IPv6 turned off. In a
/// network namespace of its own, because an exit node takes the traffic of the whole machine. The
/// system resolver is not in there, so the devices leave DNS alone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_routes_ipv6_only_where_the_kernel_has_it() {
    if !in_new_netns("tun::root_a_tun_device_routes_ipv6_only_where_the_kernel_has_it") {
        return;
    }
    for command in [
        "ip link set lo up",
        "ip link add lan0 type dummy",
        "ip addr add 192.0.2.2/24 dev lan0",
        "ip addr add 2001:db8:1::2/64 dev lan0 nodad",
        "ip link set lan0 up",
        "ip route add default via 192.0.2.1",
        "ip route add default via 2001:db8:1::1",
    ] {
        sh(command);
    }
    let net = Net::start().await;
    let peer = join_peer(&net).await;
    net.control.add_peer("exit");
    net.control.set_routes("exit", &["0.0.0.0/0", "::/0"]);
    let config = || Config {
        accept_dns: false,
        wireguard_listen_port: Some(PORT),
        ..tun_config(&net)
    };
    let before = network_state();

    let tun = net.join_with(config()).await;
    let peer_v4 = IpAddr::from(peer.ipv4_addr().await.unwrap());
    let peer_v6 = IpAddr::from(peer.ipv6_addr().await.unwrap());
    // One address in each half of the IPv6 space.
    let outside = ["2001:db8:2::9", "9001::9"].map(|ip| format!("ip route get {ip}"));
    prints(&format!("ip route get {peer_v6}"), NAME).await;
    for route in &outside {
        assert!(sh(route).contains("lan0"));
    }
    let exit = net.control.node("exit").ip();
    tun.set_exit_node(Some(exit.to_string().parse().unwrap()))
        .await
        .unwrap();
    for route in &outside {
        prints(route, NAME).await;
    }
    let table = sh("ip -6 route show table 52");
    for half in ["::/1 ", "8000::/1 "] {
        assert!(table.lines().any(|l| l.starts_with(half)), "{table}");
    }
    tun.set_exit_node(None).await.unwrap();
    for route in &outside {
        prints(route, "lan0").await;
    }

    // The firewall lets in the UDP port of the node, also after control moved it to a random one.
    let port = |rules: String| {
        let rule = rules.lines().find_map(|line| {
            let iptables = line
                .split_once("--dport ")
                .filter(|_| line.contains("ts-input"));
            iptables.or_else(|| line.split_once("udp dport "))
        });
        rule.map(|(_, end)| end.split(' ').next().unwrap().to_owned())
    };
    assert_eq!(
        port(firewall_rules()).as_deref(),
        Some(PORT.to_string().as_str())
    );
    net.control
        .set_caps("tun", json!({"randomize-client-port": []}));
    within("the firewall to accept the new port", async {
        while port(firewall_rules()).is_none_or(|p| p == PORT.to_string()) {
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        }
    })
    .await;

    // systemd-networkd deletes the rules of others when it restarts. The node puts them back.
    let rules = || sh("ip -4 rule") + &sh("ip -6 rule");
    let complete = rules();
    for family in ["-4", "-6"] {
        for pref in [5210, 5230, 5250, 5270] {
            sh(&format!("ip {family} rule del pref {pref}"));
        }
    }
    assert_ne!(rules(), complete);
    within("the deleted rules to come back", async {
        while rules() != complete {
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        }
    })
    .await;

    // Only one node can own the policy routing of a network namespace. The second one stops
    // when it cannot set its routes. It leaves the first one alone and leaves nothing behind.
    let second = Config {
        requested_hostname: Some("second".to_owned()),
        ..config().use_tun(Some(SECOND.to_owned()), None)
    };
    let second = net.start_with(second).await;
    within("the second node to stop", async {
        while second.status().await.is_ok() {
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    drop(second);
    within("the end of the second interface", async {
        while network_state().contains(SECOND) {
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    connect_out(&peer, peer_v6).await;
    assert!(tun.shutdown(None).await);
    is_clean(network_state, &before).await;

    // New interfaces then come without IPv6.
    sh("sysctl -qw net.ipv6.conf.default.disable_ipv6=1");
    let tun = net.join_with(config()).await;
    prints(&format!("ip route get {peer_v4}"), NAME).await;
    connect_out(&peer, peer_v4).await;
    assert!(!sh(&addresses()).contains("fd7a:"));
    assert!(!sh("ip -6 route show table all").contains(NAME));
    assert!(tun.shutdown(None).await);
    is_clean(network_state, &before).await;
}

/// An interface that the operator made, and that outlives the node, keeps the operator's addresses,
/// also the ones for a Tailscale Service of this node. Those of an earlier node go.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_persistent_tun_device_keeps_service_addresses() {
    if !in_new_netns("tun::root_a_persistent_tun_device_keeps_service_addresses") {
        return;
    }
    sh("ip link set lo up");
    sh(&format!("ip tuntap add dev {NAME} mode tun"));
    let others = ["100.99.1.1/32", "192.0.2.50/32"];
    let stale = "100.64.0.99/32";
    for ip in others.into_iter().chain([stale]) {
        sh(&format!("ip addr add {ip} dev {NAME}"));
    }
    let net = Net::start().await;
    let caps = json!({ "service-host": [{ "svc:web": ["100.99.1.1"] }] });
    net.control.set_new_caps(caps);
    let config = Config {
        accept_dns: false,
        ..tun_config(&net)
    };
    let tun = net.join_with(config).await;
    let own = format!("{}/32", tun.ipv4_addr().await.unwrap());
    prints(&addresses(), &own).await;
    prints_no(&addresses(), stale).await;
    for ip in others {
        assert!(sh(&addresses()).contains(ip), "{}", sh(&addresses()));
    }

    assert!(tun.shutdown(None).await);
    let left = sh(&addresses());
    assert!(!left.contains(&own), "{left}");
    assert!(others.iter().all(|ip| left.contains(ip)), "{left}");
}

/// Control removes the node, and the login that brings it back takes longer than its old key lives. The
/// traffic of the machine goes to the exit node all the time.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_removed_tun_device_keeps_its_routes_while_it_logs_in() {
    if !in_new_netns("tun::root_a_removed_tun_device_keeps_its_routes_while_it_logs_in") {
        return;
    }
    sh("ip link set lo up");
    let net = Net::start().await;
    let _exit = RawPeer::join(&net, "exit", &["0.0.0.0/0", "::/0"]);
    let config = Config {
        accept_dns: false,
        disable_port_mapper: true,
        exit_node: Some(net.control.node("exit").ip().to_string().parse().unwrap()),
        ..tun_config(&net)
    };
    let auth_key = Some("tskey-auth-test".to_owned());
    let tun = Device::new(&config, auth_key).await.unwrap();
    within("the login", tun.wait_until_running(None))
        .await
        .unwrap();
    let route = "ip -4 route get 192.0.2.9";
    prints(route, NAME).await;
    // The engine judges the key 10 seconds after this.
    let expiry = chrono::Utc::now() + chrono::TimeDelta::seconds(3);
    net.control.set_expiry("tun", expiry);
    within("the expiry", async {
        while tun.self_key_expiry_unix().await.unwrap().is_none() {
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        }
    })
    .await;

    net.control.hold_logins(true);
    let old = net.control.remove("tun");
    let mut state = tun.watch_state();
    let relogin = state.wait_for(|s| *s == DeviceState::Reauthenticating);
    within("the login", relogin).await.unwrap();
    while chrono::Utc::now() < expiry + chrono::TimeDelta::seconds(12) {
        let out = sh(route);
        assert!(out.contains(NAME), "{out}");
        assert_eq!(*tun.watch_state().borrow(), DeviceState::Reauthenticating);
        tokio::time::sleep(core::time::Duration::from_millis(100)).await;
    }

    net.control.hold_logins(false);
    within("the node", tun.wait_until_running(None))
        .await
        .unwrap();
    assert_ne!(net.control.node("tun").key, old.key);
    prints(route, NAME).await;
    assert!(tun.shutdown(None).await);
}

/// The exit node sends to programs of this machine under the machine's own tailnet address. The
/// kernel lets that in for IPv6, so the device has to refuse it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_an_exit_node_never_speaks_for_a_tun_device() {
    if !in_new_netns("tun::root_an_exit_node_never_speaks_for_a_tun_device") {
        return;
    }
    sh("ip link set lo up");
    let net = Net::start().await;
    let mut exit = RawPeer::join(&net, "exit", &["0.0.0.0/0", "::/0"]);
    let config = Config {
        accept_dns: false,
        exit_node: Some(net.control.node("exit").ip().to_string().parse().unwrap()),
        ..tun_config(&net)
    };
    let tun = net.join_with(config).await;
    sees_peer(&tun, |p| p.display_name.starts_with("exit")).await;
    prints("ip -4 route get 192.0.2.9", NAME).await;
    prints("ip -6 route get 2001:db8::9", NAME).await;
    exit.talk_to("tun").await;

    let own = [
        IpAddr::from(tun.ipv4_addr().await.unwrap()),
        tun.ipv6_addr().await.unwrap().into(),
    ];
    for (own, free) in own.into_iter().zip(FREE) {
        let socket = UdpSocket::bind((own, 0)).await.unwrap();
        let at = socket.local_addr().unwrap();
        let (forged, free) = (exit.from(own), exit.from(free.parse().unwrap()));
        exit.datagram(forged, at, b"as this machine");
        exit.datagram(free, at, b"as another");
        let mut data = [0; 64];
        let (n, from) = within("the datagram", socket.recv_from(&mut data))
            .await
            .unwrap();
        assert_eq!((from, &data[..n]), (free, &b"as another"[..]));

        let listener = TcpListener::bind((own, 0)).await.unwrap();
        let at = listener.local_addr().unwrap();
        exit.tcp(forged, at, 1000, None, &[]);
        within(
            "a connection through the route",
            exit.connect(free, at, b"x"),
        )
        .await;
        let (_, from) = within("the connection", listener.accept()).await.unwrap();
        assert_eq!(from, free);
        assert!(!exit.got_packet_to(own));
    }
    assert!(tun.shutdown(None).await);
}

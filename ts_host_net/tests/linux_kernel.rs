//! Host routes, policy rules and firewall rules against a real Linux kernel, each test in a network
//! namespace of its own. They need root, so CI runs them in a step of its own.
#![cfg(target_os = "linux")]

use std::{
    net::UdpSocket,
    os::unix::fs::PermissionsExt as _,
    time::{Duration, Instant},
};

use ts_host_net::{
    HostDns, HostNetError, HostRoutes, LinuxNetfilter, NetfilterMode, check_old_exit_routes,
    host_net,
};
use ts_test_util::{firewall_rules, in_new_netns, log_messages, sh, try_sh};

/// A LAN with a default route, and an interface that stands for the TUN.
fn links() {
    for command in [
        "ip link set lo up",
        "ip link add lan0 type dummy",
        "ip addr add 192.0.2.2/24 dev lan0",
        "ip link set lan0 up",
        "ip route add default via 192.0.2.1",
        "ip link add ts0 type dummy",
        "ip addr add 100.64.0.1/32 dev ts0",
        "ip link set ts0 up",
    ] {
        sh(command);
    }
}

fn routes(routed: &[&str]) -> HostRoutes {
    HostRoutes {
        if_name: "ts0".to_owned(),
        self_v4: "100.64.0.1/32".parse().unwrap(),
        routed: routed.iter().map(|net| net.parse().unwrap()).collect(),
        self_v6: None,
        routed_v6: vec![],
        lan_routes: vec![],
        lan_routes_v6: vec![],
        local_routes: vec![],
        local_routes_v6: vec![],
        service_addrs: None,
        netfilter: LinuxNetfilter::default(),
        new_exit_node: false,
    }
}

/// Everything this crate may change, as the kernel reports it.
fn state() -> String {
    let mut state = String::new();
    for command in [
        "ip -4 rule",
        "ip -6 rule",
        "ip -4 route show table all",
        "ip -6 route show table all",
    ] {
        state += &sh(command);
    }
    state + &firewall_rules()
}

/// `state` without the address of the node, which goes with the node.
fn without_address(state: &str) -> String {
    let lines = state.split_inclusive('\n');
    lines
        .filter(|line| !line.starts_with("local 100.64.0.1 dev ts0 "))
        .collect()
}

/// The interface the kernel picks for a packet to `to`; `mark` is a firewall mark.
fn device(to: &str, mark: &str) -> String {
    let route = sh(&format!("ip route get {to} mark {mark}"));
    let mut words = route.split_whitespace().skip_while(|word| *word != "dev");
    words.nth(1).unwrap().to_owned()
}

#[test]
#[ignore = "needs root"]
fn root_routes_steer_packets_until_teardown() {
    if !in_new_netns("root_routes_steer_packets_until_teardown") {
        return;
    }
    links();
    let before = state();
    let mut host = host_net().unwrap();

    host.apply_routes(&routes(&["100.64.0.0/10", "198.51.100.0/24"]))
        .unwrap();
    assert_eq!(device("100.64.0.9", "0"), "ts0");
    assert_eq!(device("198.51.100.9", "0"), "ts0");
    assert_eq!(device("203.0.113.9", "0"), "lan0");
    // The engine's own packets carry this mark. They must not loop into the tunnel.
    assert_eq!(device("198.51.100.9", "0x80000"), "lan0");

    // An exit node takes the rest, but not the LAN. The subnet route is gone.
    let mut exit = routes(&["100.64.0.0/10", "0.0.0.0/0"]);
    exit.local_routes = vec!["192.0.2.0/24".parse().unwrap()];
    host.apply_routes(&exit).unwrap();
    assert_eq!(device("203.0.113.9", "0"), "ts0");
    assert_eq!(device("192.0.2.9", "0"), "lan0");
    assert_eq!(device("203.0.113.9", "0x80000"), "lan0");

    // Another program deletes a rule and a route of it.
    let complete = state();
    sh("ip rule del pref 5270");
    sh("ip route del 0.0.0.0/1 table 52");
    assert_eq!(device("9.9.9.9", "0"), "lan0");
    host.restore_exit_routes();
    host.apply_routes(&exit).unwrap();
    assert_eq!(state(), complete);

    host.apply_routes(&routes(&["100.64.0.0/10"])).unwrap();
    assert_eq!(device("203.0.113.9", "0"), "lan0");
    assert_eq!(device("192.0.2.9", "0"), "lan0");

    host.teardown();
    assert_eq!(state(), without_address(&before));
}

/// Without its netlink socket, the node checks its rules every 10 s. On a host where nothing is missing,
/// that must not take anything out for a moment, write the firewall again or fill the log.
#[test]
#[ignore = "needs root"]
fn root_a_check_of_an_unchanged_host_only_adds_what_is_there() {
    if !in_new_netns("root_a_check_of_an_unchanged_host_only_adds_what_is_there") {
        return;
    }
    links();
    // Each program writes down its call and then does its work.
    let names = [
        "ip",
        "iptables",
        "iptables-restore",
        "ip6tables",
        "ip6tables-restore",
        "nft",
    ];
    let real = names.map(|name| sh(&format!("which {name}")).trim().to_owned());
    sh("mount -t tmpfs tmpfs /usr/local/sbin");
    let calls = "/usr/local/sbin/calls";
    for (name, real) in names.iter().zip(real) {
        let script = format!("#!/bin/sh\necho \"{name} $*\" >> {calls}\nexec {real} \"$@\"\n");
        put_program(name, &script);
    }

    let mut host = host_net().unwrap();
    let mut exit = routes(&["100.64.0.0/10", "0.0.0.0/0"]);
    exit.local_routes = vec!["192.0.2.0/24".parse().unwrap()];
    exit.netfilter.mode = NetfilterMode::On;
    host.apply_routes(&exit).unwrap();
    let first = std::fs::read_to_string(calls).unwrap();
    assert!(
        first.lines().any(|call| !call.starts_with("ip ")),
        "{first}"
    );
    let before = state();

    std::fs::write(calls, "").unwrap();
    let (_guard, log) = log_messages();
    host.restore_exit_routes();
    host.apply_routes(&exit).unwrap();
    let check = std::fs::read_to_string(calls).unwrap();
    for wanted in [" rule add ", " route replace "] {
        assert!(check.contains(wanted), "no{wanted}in:\n{check}");
    }
    for call in check.lines() {
        let adds = call.contains(" rule add ") || call.contains(" route replace ");
        assert!(call.starts_with("ip ") && adds, "{call}");
    }
    assert!(log.lock().unwrap().is_empty(), "{log:?}");
    assert_eq!(state(), before);
}

#[test]
#[ignore = "needs root"]
fn root_a_failed_apply_leaves_nothing_behind() {
    if !in_new_netns("root_a_failed_apply_leaves_nothing_behind") {
        return;
    }
    links();
    let before = state();
    let mut host = host_net().unwrap();
    let mut bad = routes(&["100.64.0.0/10"]);
    bad.if_name = "missing0".to_owned();
    bad.netfilter.mode = NetfilterMode::On;
    host.apply_routes(&bad).unwrap_err();
    assert_eq!(state(), before);
}

/// The IPv4 addresses on the interface that stands for the TUN.
fn addresses() -> Vec<String> {
    let listing = sh("ip -4 -oneline addr show dev ts0");
    let address = |line: &str| line.split_whitespace().nth(3).unwrap().to_owned();
    listing.lines().map(address).collect()
}

/// Making the device can leave it without the node's address: the interface was there before and has
/// the same address with another prefix. The node must have its own at any time, and none afterwards.
#[test]
#[ignore = "needs root"]
fn root_the_nodes_address_comes_and_goes() {
    if !in_new_netns("root_the_nodes_address_comes_and_goes") {
        return;
    }
    links();
    sh("ip addr del 100.64.0.1/32 dev ts0");
    sh("ip addr add 100.64.0.1/24 dev ts0");
    sh("ip addr add 192.0.2.50/32 dev ts0");
    let mut host = host_net().unwrap();
    let mut routes = routes(&["100.64.0.0/10"]);
    routes.service_addrs = Some(vec![]);
    host.apply_routes(&routes).unwrap();
    assert_eq!(addresses(), ["192.0.2.50/32", "100.64.0.1/32"]);
    host.teardown();
    assert_eq!(addresses(), ["192.0.2.50/32"]);

    // Also when nobody told this node about the Services.
    sh("ip addr add 100.64.0.1/32 dev ts0");
    let mut host = host_net().unwrap();
    routes.service_addrs = None;
    host.apply_routes(&routes).unwrap();
    host.teardown();
    assert_eq!(addresses(), ["192.0.2.50/32"]);
}

/// A systemd-resolved that answers late holds the node up only for a short time.
#[test]
#[ignore = "needs root"]
fn root_slow_dns_programs_share_one_time_limit() {
    if !in_new_netns("root_slow_dns_programs_share_one_time_limit") {
        return;
    }
    links();
    // In the place of the real one, in the mount namespace of this test.
    let real = sh("which resolvectl");
    sh("mount -t tmpfs tmpfs /mnt");
    let slow = "/mnt/resolvectl";
    std::fs::write(slow, "#!/bin/sh\necho \"$@\" >> /mnt/calls\nexec sleep 3\n").unwrap();
    std::fs::set_permissions(slow, std::fs::Permissions::from_mode(0o755)).unwrap();
    sh(&format!("mount --bind {slow} {}", real.trim()));

    let mut host = host_net().unwrap();
    let dns = HostDns {
        if_name: "ts0".to_owned(),
        nameservers: vec!["100.100.100.100".parse().unwrap()],
        search_domains: vec!["example.ts.net".to_owned()],
        match_domains: vec![],
    };
    let start = Instant::now();
    let error = host.apply_dns(&dns).unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(9), "{error}");
    let calls = std::fs::read_to_string("/mnt/calls").unwrap();
    assert_eq!(calls.lines().last(), Some("revert ts0"), "{calls}");
}

/// Whether the firewall lets a datagram to this port of this machine in.
fn comes_in(ip: &str, port: u16) -> bool {
    let socket = UdpSocket::bind((ip, port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let from = UdpSocket::bind((ip, 0)).unwrap();
    from.send_to(b"x", (ip, port)).unwrap();
    socket.recv(&mut [0]).is_ok()
}

#[test]
#[ignore = "needs root"]
fn root_firewall_rules_go_in_and_out() {
    if !in_new_netns("root_firewall_rules_go_in_and_out") {
        return;
    }
    links();
    // Rules of the administrator, in both tools, which have to survive. Nothing else comes in.
    sh("iptables -P INPUT DROP");
    sh("ip6tables -P INPUT DROP");
    sh("iptables -A INPUT -s 203.0.113.1 -j DROP");
    sh("nft add table inet admin");
    sh("nft add chain inet admin input");
    sh("nft add rule inet admin input ip saddr 203.0.113.2 drop");
    let before = state();
    let mut host = host_net().unwrap();
    let mut routes = routes(&["100.64.0.0/10"]);
    routes.netfilter = LinuxNetfilter {
        mode: NetfilterMode::On,
        snat_subnet_routes: true,
        stateful_filtering: true,
        remove_cgnat_drop_rule: false,
        udp_port_v4: None,
        udp_port_v6: None,
    };
    host.apply_routes(&routes).unwrap();
    for ip in ["127.0.0.1", "::1"] {
        assert!(!comes_in(ip, 41641), "{ip}");
    }

    // The WireGuard port comes in, and the firewall follows it to another one.
    for (v4, v6) in [(41641, 41642), (41643, 41644)] {
        routes.netfilter.udp_port_v4 = Some(v4);
        routes.netfilter.udp_port_v6 = Some(v6);
        host.apply_routes(&routes).unwrap();
        for port in 41641..=41644 {
            assert_eq!(comes_in("127.0.0.1", port), port == v4, "{port}");
            assert_eq!(comes_in("::1", port), port == v6, "{port}");
        }
    }
    let rules = state();
    // The engine picks iptables or nftables, and `TS_DEBUG_FIREWALL_MODE` can change its choice.
    for (iptables, nftables) in [
        ("-j ts-input", "jump ts-input"),
        ("-j ts-forward", "jump ts-forward"),
        ("-j MASQUERADE", "masquerade"),
        ("-s 203.0.113.1/32", "ip saddr 203.0.113.1 "),
    ] {
        let found = rules.contains(iptables) || rules.contains(nftables);
        assert!(found, "no {iptables} in:\n{rules}");
    }
    assert!(rules.contains("ip saddr 203.0.113.2 drop"), "{rules}");

    host.teardown();
    assert_eq!(state(), without_address(&before));
}

/// Whether the firewall drops packets with a tailnet source address that come from another interface than
/// the TUN.
fn spoofing_guard() -> bool {
    let rules = sh("iptables -S");
    let mut rules = rules.lines();
    let drops = |rule: &str| {
        rule.starts_with("-A ts-input -s 100.64.0.0/10 ! -i ts0 ") && rule.ends_with("-j DROP")
    };
    rules
        .clone()
        .any(|rule| rule.starts_with("-A INPUT ") && rule.ends_with("-j ts-input"))
        && rules.any(drops)
}

/// A crashed node leaves the rule that drops spoofed tailnet addresses. If the firewall of the next one
/// fails halfway, the routes stay in use, so a rule like it must be there at any time.
#[test]
#[ignore = "needs root"]
fn root_a_failed_first_firewall_keeps_the_spoofing_guard() {
    if !in_new_netns("root_a_failed_first_firewall_keeps_the_spoofing_guard") {
        return;
    }
    links();
    for command in [
        "iptables -N ts-input",
        "iptables -A ts-input ! -i ts0 -s 100.64.0.0/10 -j DROP",
        "iptables -I INPUT -m comment --comment ts-host-net -j ts-input",
        // No rule can jump to a chain with a hook, so the `nat` table refuses the new rules.
        "nft add table ip nat",
        "nft add chain ip nat ts-postrouting { type nat hook postrouting priority 100 ; }",
    ] {
        sh(command);
    }
    assert!(spoofing_guard(), "{}", sh("iptables -S"));

    let mut host = host_net().unwrap();
    let mut routes = routes(&["100.64.0.0/10"]);
    routes.netfilter = LinuxNetfilter {
        mode: NetfilterMode::On,
        snat_subnet_routes: true,
        ..Default::default()
    };
    let error = host.apply_routes(&routes).unwrap_err();
    assert!(matches!(error, HostNetError::Firewall(_)), "{error}");
    assert_eq!(device("100.64.0.9", "0"), "ts0");
    assert!(spoofing_guard(), "{}", sh("iptables -S"));

    // The next try completes it.
    sh("nft delete chain ip nat ts-postrouting");
    host.apply_routes(&routes).unwrap();
    assert!(spoofing_guard(), "{}", sh("iptables -S"));
    assert!(sh("iptables -t nat -S").contains("MASQUERADE"));
    host.teardown();
    assert!(!firewall_rules().contains("ts-"), "{}", firewall_rules());
}

/// An `ip6tables` that hangs is no host without an IPv6 firewall, and does not keep the IPv4 rules out,
/// however long it hangs. The node says what is missing, and puts it in when the program works.
#[test]
#[ignore = "needs root"]
fn root_ip6tables_that_hangs_is_asked_again() {
    if !in_new_netns("root_ip6tables_that_hangs_is_asked_again") {
        return;
    }
    links();
    hang(&["ip6tables"]);
    let mut host = host_net().unwrap();
    let mut routes = routes(&["100.64.0.0/10"]);
    routes.netfilter.mode = NetfilterMode::On;
    let error = host.apply_routes(&routes).unwrap_err();
    assert!(matches!(error, HostNetError::Firewall(_)), "{error}");
    assert!(error.to_string().contains("did not end in time"), "{error}");
    assert!(sh("iptables -S").contains("-s 100.64.0.0/10 ! -i ts0"));
    assert_eq!(device("100.64.0.9", "0"), "ts0");

    sh("umount /usr/local/sbin");
    assert!(!sh("ip6tables -S").contains("-j ts-input"));
    host.apply_routes(&routes).unwrap();
    assert!(sh("ip6tables -S").contains("-j ts-input"));
    host.teardown();
    assert!(!firewall_rules().contains("ts-"), "{}", firewall_rules());
}

/// IPv6 can be off on the TUN device alone. The WireGuard socket still has its IPv6 port then.
#[test]
#[ignore = "needs root"]
fn root_the_ipv6_port_comes_in_without_ipv6_on_the_tun() {
    if !in_new_netns("root_the_ipv6_port_comes_in_without_ipv6_on_the_tun") {
        return;
    }
    links();
    std::fs::write("/proc/sys/net/ipv6/conf/ts0/disable_ipv6", "1").unwrap();
    sh("ip6tables -P INPUT DROP");
    let mut host = host_net().unwrap();
    let mut routes = routes(&["100.64.0.0/10"]);
    routes.netfilter.mode = NetfilterMode::On;
    host.apply_routes(&routes).unwrap();
    assert!(!comes_in("::1", 41641));
    routes.netfilter.udp_port_v6 = Some(41641);
    host.apply_routes(&routes).unwrap();
    assert!(comes_in("::1", 41641));
    assert!(!comes_in("::1", 41642));
    host.teardown();
    assert!(!comes_in("::1", 41641));
    assert!(!firewall_rules().contains("ts-"), "{}", firewall_rules());
}

/// `ip monitor` and the file it writes to. They go away also when the test fails: a monitor that stays
/// would keep the output of the test open, and the process outside would wait for its end.
struct Monitor(std::process::Child, String);

impl Drop for Monitor {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
        drop(std::fs::remove_file(&self.1));
    }
}

/// What `work` returns, and what `ip monitor` prints about routes and policy rules while it runs.
fn kernel_changes<T>(work: impl FnOnce() -> T) -> (T, String) {
    let log = format!("/tmp/routes-{}", std::process::id());
    let file = std::fs::File::create(&log).unwrap();
    let monitor = std::process::Command::new("ip")
        .args(["monitor", "route", "rule"])
        .stdout(file)
        .spawn()
        .unwrap();
    let monitor = Monitor(monitor, log.clone());
    // The kernel reports each change. A route of the test marks the begin and the end.
    let changes = |marker: &str| {
        let end = Instant::now() + Duration::from_secs(10);
        // The kernel does not report a route that is already there. The monitor may still start at the
        // first one, so each has another metric.
        for metric in 1.. {
            sh(&format!(
                "ip route add {marker} dev lan0 table 99 metric {metric}"
            ));
            std::thread::sleep(Duration::from_millis(50));
            let seen = std::fs::read_to_string(&log).unwrap();
            if seen.contains(marker) {
                return seen;
            }
            assert!(Instant::now() < end, "no {marker} in:\n{seen}");
        }
        unreachable!("the loop has no end");
    };
    changes("203.0.113.1");
    let result = work();
    let seen = changes("203.0.113.2");
    drop(monitor);
    sh("ip route flush table 99");
    (result, seen)
}

/// A rollback puts the `throw` routes of the LAN back, and `ip` hangs after it did so. The next apply that
/// wants the prefixes in the tunnel puts its routes over them. At no time is there none.
#[test]
#[ignore = "needs root"]
fn root_a_rollback_in_doubt_leaves_no_moment_without_a_route() {
    if !in_new_netns("root_a_rollback_in_doubt_leaves_no_moment_without_a_route") {
        return;
    }
    let nets = ["198.51.100.0/24", "2001:db8:51::/48"];
    let table = || sh("ip -4 route show table 52") + &sh("ip -6 route show table 52");
    links();
    let mut host = host_net().unwrap();
    let mut local = routes(&["100.64.0.0/10"]);
    local.routed_v6 = vec!["fd7a:115c:a1e0::/48".parse().unwrap()];
    let mut tun = local.clone();
    local.local_routes = vec![nets[0].parse().unwrap()];
    local.local_routes_v6 = vec![nets[1].parse().unwrap()];
    tun.routed.push(nets[0].parse().unwrap());
    tun.routed_v6.push(nets[1].parse().unwrap());
    host.apply_routes(&local).unwrap();
    let before = table();
    for net in nets {
        assert!(before.contains(&format!("throw {net} ")), "{before}");
    }

    // The last route is refused, and each `throw` goes in without an answer.
    let ip = sh("which ip");
    let ip = ip.trim();
    sh("mount -t tmpfs tmpfs /usr/local/sbin");
    let script = format!(
        "#!/bin/sh\ncase \"$*\" in\n*2001:db8:9::/48*) echo refused >&2; exit 2;;\n\
         *\"replace throw\"*) {ip} \"$@\"; exec sleep 98765;;\nesac\nexec {ip} \"$@\"\n"
    );
    std::fs::write("/usr/local/sbin/ip", script).unwrap();
    let mode = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions("/usr/local/sbin/ip", mode).unwrap();
    let mut refused = tun.clone();
    refused.routed_v6.push("2001:db8:9::/48".parse().unwrap());
    let error = host.apply_routes(&refused).unwrap_err();
    assert!(!error.routes_in_place(), "{error}");
    sh("umount /usr/local/sbin");
    let in_doubt = table();
    for net in nets {
        assert!(in_doubt.contains(&format!("throw {net} ")), "{in_doubt}");
    }

    let (result, seen) = kernel_changes(|| host.apply_routes(&tun));
    result.unwrap();
    let after = table();
    for net in nets {
        assert!(after.contains(&format!("{net} dev ts0 ")), "{after}");
        assert!(!after.contains(&format!("throw {net} ")), "{after}");
        let of_net: Vec<_> = seen.lines().filter(|line| line.contains(net)).collect();
        assert!(of_net.iter().any(|line| line.contains("dev ts0")), "{seen}");
        assert!(!of_net.iter().any(|l| l.contains("Deleted")), "{seen}");
    }
    host.teardown();
    assert_eq!(table(), "");
}

/// Put programs that hang before the real ones in `PATH`, in the mount namespace of this test, until
/// `umount /usr/local/sbin`.
fn hang(names: &[&str]) {
    sh("mount -t tmpfs tmpfs /usr/local/sbin");
    for name in names {
        put_program(name, "#!/bin/sh\nexec sleep 98765\n");
    }
}

/// Put a program before the real one of that name in `PATH`.
fn put_program(name: &str, script: &str) {
    let program = format!("/usr/local/sbin/{name}");
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(sh(&format!("which {name}")).trim(), program);
}

/// If every program hangs, a change of many routes does not wait for each of them, and neither does the
/// stop. The next start cleans up what such a stop leaves, as after a crash.
#[test]
#[ignore = "needs root"]
fn root_a_start_cleans_up_after_a_stop_whose_programs_all_hang() {
    if !in_new_netns("root_a_start_cleans_up_after_a_stop_whose_programs_all_hang") {
        return;
    }
    links();
    // The interface of a node goes with it, and the next start makes a new one. With the same hardware
    // address it gets the same IPv6 routes.
    let remake = || {
        for command in [
            "ip link del ts0",
            "ip link add ts0 address 02:00:00:00:00:01 type dummy",
            "ip addr add 100.64.0.1/32 dev ts0",
            "ip link set ts0 up",
        ] {
            sh(command);
        }
    };
    remake();
    let before = state();
    let many: Vec<_> = (0..100).map(|n| format!("198.51.100.{n}/32")).collect();
    let many: Vec<_> = many.iter().map(String::as_str).collect();
    let mut wanted = routes(&many);
    wanted.netfilter.mode = NetfilterMode::On;
    // It stays in table 52 when the interface goes.
    wanted.local_routes = vec!["192.0.2.0/24".parse().unwrap()];
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    let complete = state();

    hang(&[
        "ip",
        "iptables",
        "ip6tables",
        "iptables-restore",
        "ip6tables-restore",
        "nft",
    ]);
    let start = Instant::now();
    host.apply_routes(&routes(&[])).unwrap_err();
    let apply = start.elapsed();
    host.teardown();
    let teardown = start.elapsed() - apply;
    for took in [apply, teardown] {
        assert!(took < Duration::from_secs(45), "{apply:?} {teardown:?}");
    }
    drop(host);
    sh("umount /usr/local/sbin");
    assert_eq!(state(), complete, "nothing went");

    remake();
    assert!(sh("ip rule").contains("5270:"), "{}", sh("ip rule"));
    assert!(firewall_rules().contains("ts-input"));
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    assert_eq!(state(), complete);
    host.teardown();
    assert_eq!(state(), without_address(&before));
}

/// [`links`], with a TUN interface that outlives the node.
fn persistent_tun() {
    links();
    for command in [
        "ip link del ts0",
        "ip tuntap add dev ts0 mode tun",
        "ip addr add 100.64.0.1/32 dev ts0",
        "ip link set ts0 up",
    ] {
        sh(command);
    }
}

/// A node with an exit node and `subnet`, for IPv4 and IPv6, next to an open LAN.
fn exit_node_and(subnet: &str) -> HostRoutes {
    let mut wanted = routes(&["100.64.0.0/10", "0.0.0.0/0", subnet]);
    wanted.routed_v6 = ["fd7a:115c:a1e0::/48", "::/0"]
        .map(|net| net.parse().unwrap())
        .into();
    wanted.local_routes = vec!["192.0.2.0/24".parse().unwrap()];
    wanted
}

/// A node on a persistent TUN interface crashes. The next one starts without help, and the traffic of the
/// exit node stays on the interface all the time. It must not leave the host directly for a moment.
#[test]
#[ignore = "needs root"]
fn root_a_start_after_a_crash_takes_over_the_routes_of_a_persistent_tun() {
    if !in_new_netns("root_a_start_after_a_crash_takes_over_the_routes_of_a_persistent_tun") {
        return;
    }
    persistent_tun();
    let before = state();
    let wanted = exit_node_and("198.51.100.0/24");
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    let complete = state();
    // A crash: nothing takes the routes and the rules out.
    host.apply_routes(&exit_node_and("203.0.113.0/24")).unwrap();
    drop(host);
    assert_eq!(device("9.9.9.9", "0"), "ts0");
    // Rules of another program at a priority of ours stay.
    let others = [
        "pref 5210 fwmark 0x40000/0xff0000 table main",
        "pref 5210 from 10.0.0.0/8 table main",
    ];
    for rule in others {
        sh(&format!("ip -4 rule add {rule}"));
    }

    let mut host = host_net().unwrap();
    let (result, seen) = kernel_changes(|| host.apply_routes(&wanted));
    result.unwrap();
    assert_ne!(state(), complete);
    for rule in others {
        sh(&format!("ip -4 rule del {rule}"));
    }
    assert_eq!(state(), complete);
    let gone: Vec<_> = seen
        .lines()
        .filter(|line| line.starts_with("Deleted"))
        .collect();
    // The exception for the LAN goes for a moment. Then its traffic is in the tunnel, not around it.
    for line in &gone {
        assert!(
            line.contains(" 203.0.113.0/24 ") || line.contains("throw 192.0.2.0/24 "),
            "{seen}"
        );
    }
    assert!(
        gone.iter().any(|l| l.contains(" 203.0.113.0/24 ")),
        "{seen}"
    );
    host.teardown();
    assert_eq!(state(), without_address(&before));

    // The next node takes them over, but gets no route of its own in. The firewall stays with the routes,
    // also after its stop. Only a node that has started takes out all of them.
    let [mut wanted, mut refused] = ["198.51.100.0/24", "203.0.113.0/24"].map(exit_node_and);
    wanted.netfilter.mode = NetfilterMode::On;
    refused.netfilter.mode = NetfilterMode::On;
    sh("ip addr add 100.64.0.1/32 dev ts0");
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    assert!(spoofing_guard(), "{}", sh("iptables -S"));
    drop(host);
    let crashed = state();
    let ip = sh("which ip");
    let ip = ip.trim();
    sh("mount -t tmpfs tmpfs /usr/local/sbin");
    put_program(
        "ip",
        &format!("#!/bin/sh\ncase \"$*\" in *203.0.113.0/24*) exit 2;; esac\nexec {ip} \"$@\"\n"),
    );
    let mut host = host_net().unwrap();
    host.address_was_there();
    let error = host.apply_routes(&refused).unwrap_err();
    assert!(!error.routes_in_place(), "{error}");
    assert_eq!(device("9.9.9.9", "0"), "ts0");
    assert!(spoofing_guard(), "{}", sh("iptables -S"));
    host.teardown();
    assert_eq!(state(), crashed);
    sh("umount /usr/local/sbin");
    let mut host = host_net().unwrap();
    host.apply_routes(&refused).unwrap();
    host.teardown();
    assert_eq!(state(), without_address(&before));
}

/// A rule of another program with a priority and a table (or type) of ours, but another mark, survives a
/// start and a stop, although it comes before ours. Go deletes it.
#[test]
#[ignore = "needs root"]
fn root_a_rule_with_another_mark_survives_a_start_and_a_stop() {
    if !in_new_netns("root_a_rule_with_another_mark_survives_a_start_and_a_stop") {
        return;
    }
    links();
    let mark = " fwmark 0x40000/0xff0000";
    let others = [
        ("5210", "table main"),
        ("5230", "table default"),
        ("5250", "type unreachable"),
    ];
    for family in ["-4", "-6"] {
        for (pref, rest) in others {
            sh(&format!("ip {family} rule add pref {pref}{mark} {rest}"));
        }
    }
    let marked = |mark: &str| {
        let count = |family| sh(&format!("ip {family} rule")).matches(mark).count();
        count("-4") + count("-6")
    };
    let foreign = || marked("fwmark 0x40000/0xff0000");
    let before = state();
    assert_eq!(foreign(), 6);
    let wanted = exit_node_and("198.51.100.0/24");
    let ours = || marked("fwmark 0x80000/0xff0000");
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    assert_eq!((foreign(), ours()), (6, 6));
    // A crash: the routes go with the interface. The rules stay, and the next start finds its own behind
    // the others. The interface is only down for a moment, since a new one would have another address for
    // IPv6.
    drop(host);
    sh("ip link set ts0 down");
    sh("ip link set ts0 up");
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    assert_eq!((foreign(), ours()), (6, 6));
    host.teardown();
    assert_eq!((foreign(), ours()), (6, 0));
    assert_eq!(state(), without_address(&before));

    // Without the mark, the same command takes the one of the other program.
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    for family in ["-4", "-6"] {
        for (pref, rest) in others {
            sh(&format!("ip {family} rule del pref {pref} {rest}"));
        }
    }
    assert_eq!((foreign(), ours()), (0, 6));
    host.teardown();
    assert_eq!(ours(), 0);
}

/// A route in table 52 that is not from this node stops the start, and all routes and rules stay. The
/// error gives a command that removes this route and no other.
#[test]
#[ignore = "needs root"]
fn root_a_route_of_another_program_in_table_52_stays() {
    if !in_new_netns("root_a_route_of_another_program_in_table_52_stays") {
        return;
    }
    persistent_tun();
    // A stop takes the address of the node off. Without another one, the kernel would then delete all IPv4
    // routes of the interface.
    sh("ip addr add 192.0.2.3/32 dev ts0");
    let before = state();
    let wanted = exit_node_and("198.51.100.0/24");
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    drop(host);
    let crashed = state();
    let net = "10.9.0.0/16";
    let net6 = "2001:db8:9::/48";
    for route in [
        format!("-4 route add {net} dev ts0 table 52"),
        format!("-4 route add {net} dev lan0 proto 82 table 52"),
        format!("-4 route add {net} dev ts0 proto static table 52"),
        format!("-4 route add {net} dev ts0 proto 82 metric 7 table 52"),
        format!("-4 route add {net} tos 0x10 dev ts0 proto 82 table 52"),
        format!("-4 route add {net} via 192.0.2.1 dev lan0 proto 82 table 52"),
        format!("-4 route add {net} proto 82 table 52 nexthop dev ts0 nexthop dev lan0"),
        format!("-4 route add blackhole {net} proto 82 table 52"),
        format!("-4 route add throw {net} table 52"),
        "-4 route add default dev ts0 proto 82 table 52".to_owned(),
        // Next to one of ours with the same prefix.
        "-4 route add 198.51.100.0/24 dev ts0 proto 82 metric 7 table 52".to_owned(),
        format!("-6 route add {net6} dev ts0 table 52"),
        format!("-6 route add {net6} dev lan0 proto 82 table 52"),
        format!("-6 route add {net6} dev ts0 proto 82 metric 7 table 52"),
        format!(
            "-6 route add {net6} proto 82 table 52 nexthop via fe80::1 dev ts0 nexthop via fe80::2 dev lan0"
        ),
        format!("-6 route add unreachable {net6} proto 82 table 52"),
    ] {
        sh(&format!("ip {route}"));
        let occupied = state();
        assert_ne!(occupied, crashed, "{route}");
        let mut host = host_net().unwrap();
        let error = host.apply_routes(&wanted).unwrap_err().to_string();
        host.teardown();
        assert_eq!(state(), without_address(&occupied), "{route}: {error}");
        sh("ip addr add 100.64.0.1/32 dev ts0");
        let remove = error.split_once("removes only that route: `");
        let remove = remove.and_then(|(_, rest)| rest.split_once('`'));
        let (remove, _) = remove.unwrap_or_else(|| panic!("no command for {route}: {error}"));
        sh(remove);
        assert_eq!(state(), crashed, "{route}: {remove}");
    }
    // Next to one of ours with the same prefix and metric. A command can take ours then, so there is none.
    let net = "198.51.100.0/24";
    for (route, remove) in [
        ("dev ts0", "dev ts0 proto boot"),
        // The first next hop is not the one of our route. Linux compares only as many next hops as the route
        // in the table has, so otherwise even this command takes ours.
        (
            "proto 82 nexthop dev lan0 nexthop dev ts0",
            "proto 82 nexthop dev lan0 nexthop dev ts0",
        ),
    ] {
        sh(&format!("ip -4 route append {net} table 52 {route}"));
        let mut host = host_net().unwrap();
        let error = host.apply_routes(&wanted).unwrap_err().to_string();
        host.teardown();
        sh("ip addr add 100.64.0.1/32 dev ts0");
        assert!(
            error.contains(net) && !error.contains("route del"),
            "{error}"
        );
        sh(&format!("ip -4 route del {net} table 52 {remove}"));
        assert_eq!(state(), crashed, "{route}");
    }
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    host.teardown();
    assert_eq!(state(), without_address(&before));
}

/// Table `main`, as the kernel reports it.
fn main_table() -> String {
    sh("ip -4 route show table main") + &sh("ip -6 route show table main")
}

/// From here on `ip rule` fails, as on a kernel without policy routing.
fn without_policy_routing() {
    let ip = sh("which ip");
    let ip = ip.trim();
    sh("mount -t tmpfs tmpfs /usr/local/sbin");
    let script = format!(
        "#!/bin/sh\ncase \"$*\" in '-4 rule'*|'-6 rule'*) exit 2;; esac\nexec {ip} \"$@\"\n"
    );
    put_program("ip", &script);
}

/// The commands in `messages` that remove a route.
fn remove_commands(messages: &[String]) -> Vec<String> {
    let parts = messages.iter().flat_map(|message| message.split('`'));
    parts
        .filter(|part| part.starts_with("ip -") && part.contains(" route del "))
        .map(str::to_owned)
        .collect()
}

/// Without policy routing, the routes are in table `main`, next to those of the host. After a crash on a
/// persistent TUN, the next node takes over its own and removes what it does not want. Routes of somebody
/// else on the same interface stay, also with the same destination and another metric.
#[test]
#[ignore = "needs root"]
fn root_a_start_after_a_crash_takes_over_only_its_own_routes_in_main() {
    if !in_new_netns("root_a_start_after_a_crash_takes_over_only_its_own_routes_in_main") {
        return;
    }
    persistent_tun();
    // A stop takes the address of the node off. Without another one, the kernel would then delete all IPv4
    // routes of the interface.
    sh("ip addr add 192.0.2.3/32 dev ts0");
    without_policy_routing();
    let [wanted, mut crashed] = ["198.51.100.0/24", "203.0.113.0/24"].map(exit_node_and);
    crashed.routed_v6.push("2001:db8:9::/48".parse().unwrap());
    // A delete that names only the destination takes the one with the lowest metric. For IPv6 that is the
    // foreign one, because ours have 1024.
    let foreign = [
        "-4 route add 203.0.113.0/24 dev ts0 proto static metric 50",
        "-4 route add 198.51.100.0/24 dev ts0 proto static metric 50",
        "-4 route add 10.9.0.0/16 dev ts0",
        // The words that name this one also name the next one, so it gets no command.
        "-4 route add 10.11.0.0/16 dev ts0 proto static",
        "-4 route add 10.11.0.0/16 dev ts0 proto static metric 50",
        "-6 route add 2001:db8:9::/48 dev ts0 proto static metric 100",
        "-6 route add fd7a:115c:a1e0::/48 dev ts0 proto static metric 100",
        "-6 route add 2001:db8:7::/48 dev ts0",
    ];
    for route in foreign {
        sh(&format!("ip {route}"));
    }
    let before = main_table();
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    let complete = main_table();
    assert_eq!(device("9.9.9.9", "0"), "ts0");
    // A crash: nothing takes the routes out.
    host.apply_routes(&crashed).unwrap();
    drop(host);
    let left = main_table();
    assert_ne!(left, complete);

    let mut host = host_net().unwrap();
    let (guard, messages) = log_messages();
    let (result, seen) = kernel_changes(|| host.apply_routes(&wanted));
    result.unwrap();
    assert_eq!(main_table(), complete, "{left}");
    // The traffic of the exit node had its routes all the time.
    let gone: Vec<_> = seen
        .lines()
        .filter(|line| line.starts_with("Deleted"))
        .collect();
    assert_eq!(gone.len(), 2, "{seen}");
    for line in gone {
        assert!(line.contains(" proto 82 "), "{seen}");
        assert!(
            line.contains(" 203.0.113.0/24 ") || line.contains(" 2001:db8:9::/48 "),
            "{seen}"
        );
    }
    // Each foreign route is named once, with a command that removes it and no other. A second run of the
    // command finds nothing.
    host.apply_routes(&wanted).unwrap();
    drop(guard);
    let messages = messages.lock().unwrap().clone();
    let commands = remove_commands(&messages);
    assert_eq!(commands.len(), foreign.len() - 1, "{messages:?}");
    let by_hand = messages.iter().filter(|m| m.contains("remove it by hand"));
    assert_eq!(by_hand.count(), 1, "{messages:?}");
    for command in &commands {
        let table = main_table();
        sh(command);
        let rest = main_table();
        let gone: Vec<_> = table.lines().filter(|l| !rest.contains(l)).collect();
        assert_eq!(gone.len(), 1, "{command}: {gone:?}");
        assert!(!gone[0].contains(" proto 82 "), "{command}: {gone:?}");
        try_sh(command).unwrap_err();
        assert_eq!(main_table(), rest, "{command}");
    }
    for route in foreign {
        sh(&format!("ip {}", route.replace(" add ", " replace ")));
    }
    assert_eq!(main_table(), complete);
    host.teardown();
    assert_eq!(main_table(), before);

    // The route of the node is gone already. The stop must not take the one of somebody else for it.
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    sh("ip -4 route del 198.51.100.0/24 dev ts0 proto 82");
    sh("ip -6 route del fd7a:115c:a1e0::/48 dev ts0 proto 82");
    host.teardown();
    assert_eq!(main_table(), before);
    sh("umount /usr/local/sbin");
}

/// Routes that somebody else added on the TUN, next to those of a crashed node in table `main`. One has
/// the destination and the metric of a route that the node takes over, so it stays, and the log names it.
/// The others have the mark of the node, and later the node needs the same destinations. A command from the
/// log that somebody runs only then must leave the routes of the node alone.
#[test]
#[ignore = "needs root"]
fn root_a_late_command_for_an_old_route_in_main_leaves_the_nodes_routes() {
    if !in_new_netns("root_a_late_command_for_an_old_route_in_main_leaves_the_nodes_routes") {
        return;
    }
    persistent_tun();
    without_policy_routing();
    let mut wanted = exit_node_and("198.51.100.0/24");
    let mut host = host_net().unwrap();
    host.apply_routes(&wanted).unwrap();
    // A crash: nothing takes the routes out.
    drop(host);
    let unmarked = "198.51.100.0/24 dev ts0 scope link";
    for route in [
        "append 198.51.100.0/24 dev ts0",
        "add 10.9.0.0/16 proto 82 nexthop dev ts0 weight 1 nexthop dev lan0 weight 1",
        "add 10.10.0.0/16 dev ts0 proto 82 mtu 1400",
    ] {
        sh(&format!("ip -4 route {route}"));
    }
    let has = |route: &str| {
        let table = main_table();
        table.lines().any(|line| {
            // Nobody has the interface open.
            let line = line.trim_end();
            line.strip_suffix(" linkdown").unwrap_or(line).trim_end() == route
        })
    };
    assert!(has(unmarked), "{}", main_table());

    let mut host = host_net().unwrap();
    let (guard, messages) = log_messages();
    host.apply_routes(&wanted).unwrap();
    drop(guard);
    let messages = messages.lock().unwrap().clone();
    let commands = remove_commands(&messages);
    let nodes = [
        "198.51.100.0/24 dev ts0 proto 82 scope link",
        "10.9.0.0/16 dev ts0 proto 82 scope link",
        "10.10.0.0/16 dev ts0 proto 82 scope link",
    ];
    // Both are there, and nobody would know about the unmarked one without the log.
    assert!(has(nodes[0]) && has(unmarked), "{}", main_table());

    // The node gets more routes, and puts its own in the place of the old ones.
    for net in ["10.9.0.0/16", "10.10.0.0/16"] {
        wanted.routed.push(net.parse().unwrap());
    }
    host.apply_routes(&wanted).unwrap();
    let complete = main_table();
    for route in nodes {
        assert!(has(route), "{route}: {complete}");
    }
    for command in &commands {
        sh(command);
    }
    for route in nodes {
        assert!(has(route), "{route} is gone after {commands:?}");
    }
    assert_eq!(
        commands,
        ["ip -4 route del 198.51.100.0/24 dev ts0 proto boot table main"],
        "{messages:?}"
    );
    assert!(!has(unmarked));
    let by_hand = messages.iter().filter(|m| m.contains("remove it by hand"));
    assert_eq!(by_hand.count(), 2, "{messages:?}");

    // The words that name the old routes really name those of the node now.
    for (words, route) in [
        ("10.9.0.0/16 proto 82", nodes[1]),
        ("10.10.0.0/16 dev ts0 proto 82", nodes[2]),
    ] {
        sh(&format!("ip -4 route del {words} table main"));
        assert!(!has(route), "{words}");
        sh(&format!("ip -4 route add {route}"));
    }
    host.teardown();
    let left = main_table();
    assert!(!left.contains(" proto 82 "), "{left}");
    sh("umount /usr/local/sbin");
}

/// The routes of a crashed exit node in table `main` keep the next node from its control server. The check
/// before that names them, with commands that put the host back on its network, and changes nothing.
#[test]
#[ignore = "needs root"]
fn root_exit_routes_that_a_crash_left_in_main_are_named() {
    if !in_new_netns("root_exit_routes_that_a_crash_left_in_main_are_named") {
        return;
    }
    persistent_tun();
    let named = || {
        let (guard, messages) = log_messages();
        check_old_exit_routes("ts0").unwrap();
        drop(guard);
        let messages = messages.lock().unwrap().clone();
        remove_commands(&messages)
    };
    let clean = main_table();
    assert_eq!(named(), [""; 0]);
    without_policy_routing();
    let mut host = host_net().unwrap();
    host.apply_routes(&exit_node_and("198.51.100.0/24"))
        .unwrap();
    // While the node runs, these are its routes.
    assert_eq!(named(), [""; 0]);
    drop(host);
    // Those of an older version have no mark.
    sh("ip route replace 128.0.0.0/1 dev ts0");
    let left = main_table();
    assert_eq!(device("9.9.9.9", "0"), "ts0");
    let commands = named();
    assert_eq!(main_table(), left);
    assert_eq!(commands.len(), 4, "{commands:?}");
    for command in commands {
        sh(&command);
    }
    assert_eq!(device("9.9.9.9", "0"), "lan0");
    assert_eq!(device("200.9.9.9", "0"), "lan0");
    let rest = main_table();
    for half in ["0.0.0.0/1 ", "128.0.0.0/1 ", "::/1 ", "8000::/1 "] {
        assert!(!rest.lines().any(|line| line.starts_with(half)), "{rest}");
    }
    assert!(rest.contains("198.51.100.0/24 dev ts0 proto 82"), "{rest}");
    assert_ne!(rest, clean);
    sh("umount /usr/local/sbin");
}

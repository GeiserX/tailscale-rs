//! A node crashes on a persistent TUN, and the next start fails: what leaves the host in between, on a real
//! kernel. Each test has a network namespace of its own.

use std::{
    net::UdpSocket,
    os::unix::fs::PermissionsExt as _,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use ts_host_net::{HostRoutes, LinuxNetfilter, NetfilterMode};
use ts_test_util::{firewall_rules, in_new_netns, log_messages, sh, try_sh};
use ts_transport_tun::{AsyncTunTransport, Config};

use super::*;

const SENT: usize = 20;
/// All packets to the internet leave the host directly, over IPv4 and IPv6.
const OPEN: [usize; 2] = [SENT; 2];
const CLOSED: [usize; 2] = [0; 2];
/// On the internet.
const TARGETS: [&str; 2] = ["203.0.113.9:9", "[2001:db8:ff::9]:9"];

/// A real interface `lan0` with a default route, whose other end counts, and a persistent TUN `ts0`.
fn links() {
    for command in [
        "ip link set lo up",
        "ip link add lan0 type veth peer name wire address 02:00:00:00:00:99",
        "ip link set lan0 up",
        "ip link set wire up",
        "ip addr add 192.0.2.2/24 dev lan0",
        "ip -6 addr add 2001:db8:1::2/64 dev lan0 nodad",
        "ip neigh replace 192.0.2.1 lladdr 02:00:00:00:00:99 dev lan0 nud permanent",
        "ip neigh replace 2001:db8:1::1 lladdr 02:00:00:00:00:99 dev lan0 nud permanent",
        "ip -4 route add default via 192.0.2.1 dev lan0",
        "ip -6 route add default via 2001:db8:1::1 dev lan0",
        "nft add table netdev seen",
        "nft add chain netdev seen wire { type filter hook ingress device wire priority 0 ; }",
        "ip tuntap add dev ts0 mode tun",
        "ip link set ts0 up",
    ] {
        sh(command);
    }
    assert_eq!(leaves(), OPEN, "nothing counts without a node");
}

fn count() {
    sh("nft flush chain netdev seen wire");
    sh("nft add rule netdev seen wire ip daddr 203.0.113.9 udp dport 9 counter");
    sh("nft add rule netdev seen wire ip6 daddr 2001:db8:ff::9 udp dport 9 counter");
}

fn counted() -> [usize; 2] {
    std::thread::sleep(Duration::from_millis(50));
    let rules = sh("nft list chain netdev seen wire");
    let counts = rules.lines().filter_map(|line| {
        let (_, count) = line.split_once("counter packets ")?;
        count.split(' ').next()?.parse().ok()
    });
    let counts: Vec<usize> = counts.collect();
    counts.try_into().unwrap_or_else(|_| panic!("{rules}"))
}

fn send() {
    for to in TARGETS {
        let from = if to.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        // Without a route it is an error, and the packet does not count.
        drop(UdpSocket::bind(from).unwrap().send_to(b"x", to));
    }
}

/// How many of [`SENT`] packets to the internet leave by the real interface, for IPv4 and IPv6.
fn leaves() -> [usize; 2] {
    count();
    (0..SENT).for_each(|_| send());
    counted()
}

/// Ends the sender of [`leaves_during`], also after a panic. Otherwise the scope waits for it forever.
struct EndOnDrop<'a>(&'a AtomicBool);

impl Drop for EndOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// What `work` returns, and how many packets leave while it runs.
fn leaves_during<T>(work: impl FnOnce() -> T) -> (T, [usize; 2]) {
    count();
    let end = AtomicBool::new(false);
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !end.load(Ordering::Relaxed) {
                send();
                std::thread::sleep(Duration::from_micros(300));
            }
        });
        let _end = EndOnDrop(&end);
        work()
    });
    (result, counted())
}

/// An exit node with an open LAN. A new route for each IP version comes after all others.
fn wanted(subnet: u8) -> HostRoutes {
    let (v4, v6) = (
        format!("198.51.{subnet}.0/24"),
        format!("2001:db8:{subnet}::/48"),
    );
    HostRoutes {
        if_name: "ts0".to_owned(),
        self_v4: "100.64.0.1/32".parse().unwrap(),
        routed: ["100.64.0.0/10", "0.0.0.0/0", &v4]
            .map(|net| net.parse().unwrap())
            .into(),
        self_v6: Some("fd7a:115c:a1e0::1/128".parse().unwrap()),
        routed_v6: ["fd7a:115c:a1e0::/48", "::/0", &v6]
            .map(|net| net.parse().unwrap())
            .into(),
        lan_routes: vec![],
        lan_routes_v6: vec![],
        local_routes: vec!["192.0.2.0/24".parse().unwrap()],
        local_routes_v6: vec![],
        service_addrs: Some(vec![]),
        netfilter: LinuxNetfilter::default(),
        new_exit_node: false,
    }
}

struct Node {
    device: AsyncTunTransport,
    guard: HostGuard,
}

impl Node {
    /// The device and the host networking, as [`TunActor::take_in`] makes them.
    fn open(routes: &HostRoutes) -> Self {
        let device = AsyncTunTransport::new(&Config {
            name: routes.if_name.clone(),
            mtu: 1280.try_into().unwrap(),
            prefix: routes.self_v4.into(),
        })
        .unwrap();
        let host = host_net_for(&device).unwrap();
        let guard = HostGuard::new(host, watch::channel(Default::default()).0);
        Self { device, guard }
    }

    fn start(routes: &HostRoutes) -> (Self, Option<ts_host_net::HostNetError>) {
        let mut node = Self::open(routes);
        let applied = node.guard.host.apply_routes(routes);
        let failed = applied.err().filter(|error| !error.routes_in_place());
        (node, failed)
    }

    /// As [`TunActor`] does when it stops: the device stays until the host networking is out.
    fn stop(self) {
        drop(self.guard);
        drop(self.device);
    }

    /// Nothing is taken out, as after a kill.
    fn crash(self) {
        let Self { device, mut guard } = self;
        guard.host = Box::new(Nothing);
        drop((guard, device));
    }
}

struct Nothing;

impl ts_host_net::HostNet for Nothing {
    fn apply_routes(&mut self, _: &HostRoutes) -> Result<(), ts_host_net::HostNetError> {
        Ok(())
    }
    fn apply_dns(&mut self, _: &ts_host_net::HostDns) -> Result<(), ts_host_net::HostNetError> {
        Ok(())
    }
    fn teardown(&mut self) {}
}

/// Everything of a node on the host. Without the link-local addresses, which the kernel adds on its own a
/// moment after an interface comes up.
fn state() -> String {
    let addresses = sh("ip -oneline addr show dev ts0");
    let mut addresses: Vec<_> = addresses
        .lines()
        .filter_map(|line| line.split_whitespace().nth(3))
        .collect();
    addresses.sort_unstable();
    let mut state = addresses.join("\n") + "\n";
    for command in [
        "ip -4 rule",
        "ip -6 rule",
        "ip -4 route show table all",
        "ip -6 route show table all",
    ] {
        // Without policy routing there are no rules to show. The interface loses its carrier with the
        // node.
        let shown = try_sh(command).unwrap_or_default();
        state += &shown.replace(" linkdown", "");
    }
    let of_a_node =
        |line: &&str| !line.is_empty() && !line.contains("fe80::") && !line.contains("ff00::/8");
    let lines: Vec<_> = state.lines().filter(of_a_node).collect();
    lines.join("\n") + "\n" + &firewall_rules()
}

/// A node with an exit node runs, and crashes. Returns what it leaves.
fn crash() -> String {
    let (node, failed) = Node::start(&wanted(100));
    assert!(failed.is_none(), "{failed:?}");
    assert_eq!(leaves(), CLOSED);
    node.crash();
    assert_eq!(leaves(), CLOSED);
    state()
}

/// The same, but the address is not there any more.
fn crash_without_address(table: &str) {
    crash();
    let routes = sh(&format!("ip -4 route show table {table} dev ts0 proto 82"));
    sh("ip -4 addr flush dev ts0");
    assert_eq!(leaves(), [SENT, 0]);
    for route in routes.lines() {
        let net = route.split(' ').next().unwrap();
        sh(&format!(
            "ip -4 route add {net} dev ts0 proto 82 table {table}"
        ));
    }
    assert_eq!(leaves(), CLOSED);
}

/// Three starts in a row fail, as when a service manager tries again. Nothing leaves the host, and it is as
/// before. Returns the last error and what the log of its stop says.
fn starts_fail(routes: &HostRoutes, before: &str, case: &str) -> (String, String) {
    let mut last = Default::default();
    for n in 1..=3 {
        let ((node, failed), during) = leaves_during(|| Node::start(routes));
        let failed = failed.unwrap_or_else(|| panic!("{case}: start {n} works"));
        assert_eq!(during, CLOSED, "{case}: start {n}");
        let (guard, messages) = log_messages();
        let ((), during) = leaves_during(|| node.stop());
        drop(guard);
        assert_eq!(during, CLOSED, "{case}: the stop of start {n}");
        assert_eq!(leaves(), CLOSED, "{case}: after start {n}");
        assert_eq!(state(), before, "{case}: after start {n}");
        let messages = messages.lock().unwrap().join("\n");
        assert!(
            !failed.to_string().contains("around the exit node"),
            "{case}: {failed}"
        );
        last = (failed.to_string(), messages);
    }
    last
}

/// The next start works without a gap. Its stop is a normal one and opens the host.
fn start_works(routes: &HostRoutes, case: &str) {
    let ((node, failed), during) = leaves_during(|| Node::start(routes));
    assert!(failed.is_none(), "{case}: {failed:?}");
    assert_eq!(during, CLOSED, "{case}");
    assert_eq!(leaves(), CLOSED, "{case}");
    node.stop();
    assert_eq!(leaves(), OPEN, "{case}: after a normal stop");
    let left = sh("ip -4 route show table all") + &sh("ip -6 route show table all");
    assert!(!left.contains(" proto 82"), "{case}: {left}");
}

const STAYS: &str = "this host stays off the network on purpose";
const WAY_OUT: &str = "run `ip link set dev ts0 down`";

/// Another program has a route in table 52, so the start is refused.
#[tokio::test]
#[ignore = "needs root"]
async fn root_a_refused_start_after_a_crash_lets_nothing_out() {
    if !in_new_netns(
        "tun_actor::failed_start_tests::root_a_refused_start_after_a_crash_lets_nothing_out",
    ) {
        return;
    }
    links();
    let mut moved = wanted(100);
    moved.self_v4 = "100.64.0.2/32".parse().unwrap();
    let foreign4 = "-4 route add 10.9.0.0/16 dev ts0 table 52";
    let foreign6 = "-6 route add 2001:db8:9::/48 dev ts0 table 52";
    for (case, before, foreign, routes) in [
        ("IPv4", "", foreign4, &wanted(100)),
        ("IPv6", "", foreign6, &wanted(100)),
        // Nobody can tell this from the address that the crashed node left.
        (
            "an address from before",
            "100.64.0.1/32",
            foreign4,
            &wanted(100),
        ),
        ("a second address", "192.0.2.3/32", foreign4, &wanted(100)),
        // Each start adds this one itself, and takes it off.
        ("a new address", "", foreign4, &moved),
    ] {
        if !before.is_empty() {
            sh(&format!("ip addr add {before} dev ts0"));
        }
        crash();
        sh(&format!("ip {foreign}"));
        let (error, log) = starts_fail(routes, &state(), case);
        assert!(error.contains("table 52 is in use"), "{error}");
        assert!(
            log.contains(STAYS) && log.contains(WAY_OUT),
            "{case}: {log}"
        );
        sh(&format!("ip {}", foreign.replace(" add ", " del ")));
        start_works(routes, case);
        sh("ip -4 addr flush dev ts0");
    }
}

/// From here on `ip` fails for these arguments.
fn refuse(pattern: &str) {
    let case = format!("case \"$*\" in {pattern}) echo no >&2; exit 2;; esac");
    replace_ip(&format!("{case}\nexec ip \"$@\""));
}

/// From here on `ip` is this script, in which `ip` is the real one.
fn replace_ip(script: &str) {
    let real = sh("which -a ip");
    let real = real.lines().find(|path| !path.starts_with("/usr/local/"));
    if !sh("mount").contains(" /usr/local/sbin ") {
        sh("mount -t tmpfs tmpfs /usr/local/sbin");
    }
    let program = "/usr/local/sbin/ip";
    let real = real.unwrap();
    let script = script.replace("exec ip ", &format!("exec {real} "));
    let script = format!(
        "#!/bin/sh\n{}\n",
        script.replace("=ip ", &format!("={real} "))
    );
    std::fs::write(program, script).unwrap();
    std::fs::set_permissions(program, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(sh("which ip").trim(), program);
}

/// The start takes the old routes over, and the very last route that it adds is refused. Also if the node
/// uses no exit node any more: it did not get far enough to take the old routes out.
#[tokio::test]
#[ignore = "needs root"]
async fn root_a_start_that_fails_at_its_last_route_lets_nothing_out() {
    if !in_new_netns(
        "tun_actor::failed_start_tests::root_a_start_that_fails_at_its_last_route_lets_nothing_out",
    ) {
        return;
    }
    links();
    let mut wanted_on = wanted(101);
    wanted_on.netfilter.mode = NetfilterMode::Off;
    let mut without_exit = wanted_on.clone();
    without_exit.routed.retain(|net| net.prefix_len() != 0);
    without_exit.routed_v6.retain(|net| net.prefix_len() != 0);
    without_exit.local_routes.clear();
    // The second one is a kernel without policy routing. The crashed node had other subnets.
    for always in ["never", "'-4 rule'*|'-6 rule'*"] {
        for (case, routes) in [("exit node", &wanted_on), ("no exit node", &without_exit)] {
            refuse(always);
            let before = crash();
            refuse(&format!("{always}|'-6 route replace 2001:db8:101::'*"));
            let (error, log) = starts_fail(routes, &before, case);
            assert!(error.contains("2001:db8:101::/48"), "{error}");
            assert!(
                log.contains(STAYS) && log.contains(WAY_OUT),
                "{case}: {log}"
            );
            refuse(always);
            let (node, failed) = Node::start(routes);
            assert!(failed.is_none(), "{failed:?}");
            let now = if case == "exit node" { CLOSED } else { OPEN };
            assert_eq!(leaves(), now, "{always} {case}");
            node.stop();
            assert_eq!(leaves(), OPEN);
        }
    }
}

/// `ip` cannot tell what is in the tables, or gives no answer.
#[tokio::test]
#[ignore = "needs root"]
async fn root_a_start_that_cannot_read_the_routes_lets_nothing_out() {
    if !in_new_netns(
        "tun_actor::failed_start_tests::root_a_start_that_cannot_read_the_routes_lets_nothing_out",
    ) {
        return;
    }
    links();
    let before = crash();
    refuse("*'route show table 52'");
    // The state has another command for the same routes.
    let (error, log) = starts_fail(&wanted(100), &before, "the table");
    assert!(error.contains("cannot inspect IPv4 table 52"), "{error}");
    assert!(
        log.contains("it is not known whether ts0 still has"),
        "{log}"
    );
    assert!(!log.contains(WAY_OUT), "{log}");

    // The first call has no end.
    refuse(
        "'-4 rule') if mkdir /usr/local/sbin/hung 2>/dev/null; then exec sleep 98765; fi;; never",
    );
    let (node, failed) = Node::start(&wanted(100));
    let failed = failed.unwrap().to_string();
    assert!(failed.contains("did not end in time"), "{failed}");
    assert!(!failed.contains("around the exit node"), "{failed}");
    node.stop();
    assert_eq!(leaves(), CLOSED);
    assert_eq!(state(), before);
    start_works(&wanted(100), "after a call without an end");
}

/// The command in the log frees IPv4 and IPv6, and the next start works after it.
#[tokio::test]
#[ignore = "needs root"]
async fn root_the_command_after_a_failed_start_frees_the_host() {
    if !in_new_netns(
        "tun_actor::failed_start_tests::root_the_command_after_a_failed_start_frees_the_host",
    ) {
        return;
    }
    links();
    crash();
    let foreign = "10.9.0.0/16 dev lan0 table 52";
    sh(&format!("ip -4 route add {foreign}"));
    let (_, log) = starts_fail(&wanted(100), &state(), "refused");
    let (_, command) = log.split_once("directly, run `").unwrap();
    let (command, _) = command.split_once('`').unwrap();
    sh(command);
    assert_eq!(leaves(), OPEN);

    // A start that fails now has nothing to keep, and does not say so.
    let (node, failed) = Node::start(&wanted(100));
    assert!(failed.is_some());
    let (guard, messages) = log_messages();
    node.stop();
    drop(guard);
    let log = messages.lock().unwrap().join("\n");
    assert!(!log.contains(STAYS), "{log}");
    assert_eq!(leaves(), OPEN);

    sh(&format!("ip -4 route del {foreign}"));
    let (node, failed) = Node::start(&wanted(100));
    assert!(failed.is_none(), "{failed:?}");
    assert_eq!(leaves(), CLOSED);
    node.stop();
    assert_eq!(leaves(), OPEN);
}

/// A start that fails without an earlier crash leaves nothing. A stop before the first apply changes
/// nothing, whoever set the address.
#[tokio::test]
#[ignore = "needs root"]
async fn root_a_failed_start_takes_out_only_what_it_did() {
    if !in_new_netns(
        "tun_actor::failed_start_tests::root_a_failed_start_takes_out_only_what_it_did",
    ) {
        return;
    }
    links();
    refuse("'-6 route replace 2001:db8:101::'*");
    for address in ["", "100.64.0.1/32"] {
        if !address.is_empty() {
            sh(&format!("ip addr add {address} dev ts0"));
        }
        let before = state();
        let (node, failed) = Node::start(&wanted(101));
        assert!(failed.is_some());
        let (guard, messages) = log_messages();
        node.stop();
        drop(guard);
        assert_eq!(state(), before, "{address}");
        let log = messages.lock().unwrap().join("\n");
        assert!(!log.contains(STAYS), "{log}");
        assert_eq!(leaves(), OPEN);
    }
    let before = crash();
    Node::open(&wanted(100)).stop();
    assert_eq!(leaves(), CLOSED);
    assert_eq!(state(), before);
}

/// Without policy routing, the old routes are in the main table. The start knows less than usual about them:
/// `ip` does not show who added a route, or does not show the table at all.
#[tokio::test]
#[ignore = "needs root"]
async fn root_a_start_that_cannot_tell_whose_the_routes_are_lets_nothing_out() {
    if !in_new_netns(
        "tun_actor::failed_start_tests::root_a_start_that_cannot_tell_whose_the_routes_are_lets_nothing_out",
    ) {
        return;
    }
    links();
    let no_rules = "'-4 rule'*|'-6 rule'*";
    let last = "'-6 route replace 2001:db8:101::'*";

    // As the `ip` of BusyBox.
    refuse(no_rules);
    crash();
    replace_ip(&format!(
        "case \"$*\" in {no_rules}|{last}) exit 2;; *'route show'*) ;; *) exec ip \"$@\";; esac\n\
         real=ip \n\
         shown=$($real \"$@\") || exit\n\
         echo \"$shown\" | sed 's/ proto [^ ]*//; s/ pref [^ ]*//'"
    ));
    let (_, log) = starts_fail(&wanted(101), &state(), "no protocols");
    assert!(
        log.contains("it is not known whether ts0 still has"),
        "{log}"
    );
    refuse(no_rules);
    start_works(&wanted(101), "no protocols");

    sh("ip -4 addr flush dev ts0");
    let before = crash();
    refuse(&format!("{no_rules}|*'route show table main'*"));
    let (error, log) = starts_fail(&wanted(101), &before, "no table");
    assert!(error.contains("cannot read the main table"), "{error}");
    assert!(
        log.contains("it is not known whether ts0 still has"),
        "{log}"
    );
    refuse(no_rules);
    start_works(&wanted(101), "no table");

    // Without an exit node the start goes on. A route of it is refused, and another one cannot be deleted.
    crash_without_address("main");
    let mut without_exit = wanted(101);
    without_exit.routed.retain(|net| net.prefix_len() != 0);
    without_exit.routed_v6.retain(|net| net.prefix_len() != 0);
    refuse(&format!(
        "{no_rules}|{last}|*'route show table main'*|*'route del 100.64.0.0/10'*"
    ));
    for n in 1..=3 {
        let (node, failed) = Node::start(&without_exit);
        assert!(failed.is_some(), "start {n}");
        let ((), during) = leaves_during(|| node.stop());
        assert_eq!(during, CLOSED, "the stop of start {n}");
        assert_eq!(leaves(), CLOSED, "after start {n}");
    }
    refuse(no_rules);
    start_works(&wanted(101), "a route that stays");
}

/// The IPv4 routes of a crashed node are there, but its address is not. Each failed start brings the address,
/// and would take the routes along with it.
#[tokio::test]
#[ignore = "needs root"]
async fn root_a_failed_start_leaves_its_address_for_old_routes() {
    if !in_new_netns(
        "tun_actor::failed_start_tests::root_a_failed_start_leaves_its_address_for_old_routes",
    ) {
        return;
    }
    links();
    let foreign = "10.9.0.0/16 dev ts0 table 52";
    for refused in [true, false] {
        crash_without_address("52");
        if refused {
            sh(&format!("ip -4 route add {foreign}"));
        } else {
            // The start looks at the routes, and its last one is refused.
            refuse("'-6 route replace 2001:db8:101::'*");
        }
        for n in 1..=3 {
            let (node, failed) = Node::start(&wanted(101));
            assert!(failed.is_some(), "start {n}");
            let ((), during) = leaves_during(|| node.stop());
            assert_eq!(during, CLOSED, "the stop of start {n}");
            assert_eq!(leaves(), CLOSED, "after start {n}");
        }
        match refused {
            true => drop(sh(&format!("ip -4 route del {foreign}"))),
            false => refuse("never"),
        }
        start_works(&wanted(101), "the next start");
    }
}

/// The whole way through [`TunActor`], which stops when its start fails.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_failed_start_of_the_actor_lets_nothing_out() {
    use super::tests::{
        fixture_node,
        host_dns_reconcile_tests::{spawn_tun_actor_with_config, state_update},
    };

    if !in_new_netns(
        "tun_actor::failed_start_tests::root_a_failed_start_of_the_actor_lets_nothing_out",
    ) {
        return;
    }
    links();
    let foreign = "10.9.0.0/16 dev ts0 table 52";
    for crashed in [false, true] {
        let leaves_then = if crashed {
            crash();
            CLOSED
        } else {
            sh("ip addr add 100.64.0.1/32 dev ts0");
            OPEN
        };
        sh(&format!("ip -4 route add {foreign}"));
        let before = state();
        let config = ts_control::TunConfig {
            name: Some("ts0".to_owned()),
            mtu: None,
        };
        let (actor, _env, _prefs, _dns, _router, _shutdown) =
            spawn_tun_actor_with_config(true, config).await;
        drop(actor.tell(state_update(Some(fixture_node()), None)).await);
        // Also for the end of the stop, which takes the routes out.
        actor.wait_for_shutdown_with_result(|_| ()).await;
        assert_eq!(leaves(), leaves_then, "after a crash: {crashed}");
        assert_eq!(state(), before, "after a crash: {crashed}");
        sh(&format!("ip -4 route del {foreign}"));
        sh("ip -4 addr flush dev ts0");
    }
}

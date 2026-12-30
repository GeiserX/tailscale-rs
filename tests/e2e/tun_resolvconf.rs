//! MagicDNS of a device on a host where a real `resolvconf` manages `/etc/resolv.conf`: the one of
//! Debian or openresolv. The two packages exclude each other, so CI runs this once with each, in a
//! container of its own (`.github/workflows/linux-dns.yml`).

use core::{net::Ipv4Addr, time::Duration};
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use tailscale::Config;
use ts_test_util::{in_new_netns, sh, try_sh};

use crate::{
    nodes::Net,
    tun::{prints, tun_config},
    tun_dns::serve_on_host,
    within,
};

const RESOLV_CONF: &str = "/etc/resolv.conf";
const MAGIC_DNS: &str = "nameserver 100.100.100.100\n";
/// The name servers of two leases, and what each answers for every name. openresolv treats those on
/// a loopback address in a way of its own.
const FIRST: (&str, Ipv4Addr) = ("192.0.2.53", Ipv4Addr::new(203, 0, 113, 5));
const SECOND: (&str, Ipv4Addr) = ("192.0.2.54", Ipv4Addr::new(203, 0, 113, 6));

/// Every file under `/etc` and in the folder where both programs keep their records, with what is in
/// it, or where a link leads.
fn files() -> BTreeMap<PathBuf, String> {
    let mut files = BTreeMap::new();
    let mut folders = vec![PathBuf::from("/etc"), PathBuf::from("/run/resolvconf")];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let kind = fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_symlink() {
                let to = fs::read_link(&path).unwrap();
                files.insert(path, format!("a link to {}", to.display()));
            } else {
                let text = String::from_utf8_lossy(&fs::read(&path).unwrap()).into_owned();
                files.insert(path, text);
            }
        }
    }
    files
}

/// The files that are not as they were `before`, with what is in them now.
fn changed(before: &BTreeMap<PathBuf, String>) -> BTreeMap<PathBuf, Option<String>> {
    let now = files();
    let paths = before.keys().chain(now.keys());
    paths
        .filter(|path| before.get(*path) != now.get(*path))
        .map(|path| (path.clone(), now.get(path).cloned()))
        .collect()
}

/// What a DHCP client does with a new lease.
fn lease((server, _): (&str, Ipv4Addr)) {
    let mut resolvconf = Command::new("resolvconf")
        .args(["-a", "lan0.dhclient"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = resolvconf.stdin.take().unwrap();
    writeln!(stdin, "nameserver {server}").unwrap();
    drop(stdin);
    assert!(resolvconf.wait().unwrap().success());
}

/// The programs of this machine get the names of the tailnet and all others.
async fn resolves(others: (&str, Ipv4Addr)) {
    // The address of a node.
    prints("getent ahostsv4 peer.example.ts.net", "100.").await;
    prints("getent ahostsv4 a.example.org", &others.1.to_string()).await;
}

/// A process with a node, which is killed at the end.
struct Killed(Child);

impl Killed {
    /// Run [`a_node_that_is_killed`].
    fn start() -> Self {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("tun_resolvconf::a_node_that_is_killed")
            .env(A_NODE, "1");
        Self(command.spawn().unwrap())
    }
}

impl Drop for Killed {
    fn drop(&mut self) {
        // SIGKILL.
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

const A_NODE: &str = "TS_RS_TEST_NODE_TO_KILL";

/// Not a test by itself: the node of [`Killed`], in the network namespace of the test.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "part of the_real_resolvconf_gets_our_dns_and_loses_it"]
async fn a_node_that_is_killed() {
    if std::env::var_os(A_NODE).is_none() {
        return;
    }
    let net = Net::start().await;
    let _peer = net.join("peer").await;
    let _tun = net.join_with(tun_config(&net)).await;
    core::future::pending::<()>().await;
}

/// A node gives its settings to the real `resolvconf`. Names resolve, also after a new lease. After a
/// stop, and after a repair of what a killed process leaves, each file is as the program alone has it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, and Debian's resolvconf or openresolv"]
async fn the_real_resolvconf_gets_our_dns_and_loses_it() {
    if !in_new_netns("tun_resolvconf::the_real_resolvconf_gets_our_dns_and_loses_it") {
        return;
    }
    for command in [
        "ip link set lo up",
        "ip link add lan0 type dummy",
        &format!("ip addr add {}/24 dev lan0", FIRST.0),
        &format!("ip addr add {}/24 dev lan0", SECOND.0),
        "ip link set lan0 up",
    ] {
        sh(command);
    }
    for (server, answer) in [FIRST, SECOND] {
        serve_on_host(format!("{server}:53").parse().unwrap(), answer).await;
    }
    fs::write("/etc/nsswitch.conf", "hosts: files dns\n").unwrap();
    let debian = sh("resolvconf --version").starts_with("Debian resolvconf");
    fs::remove_file(RESOLV_CONF).ok();
    if debian {
        // As its package sets it up on a host. A container has a mount there.
        std::os::unix::fs::symlink("../run/resolvconf/resolv.conf", RESOLV_CONF).unwrap();
        sh("resolvconf --enable-updates");
    }
    let read = || fs::read_to_string(RESOLV_CONF).unwrap();

    lease(SECOND);
    let before = files();
    assert!(read().contains(SECOND.0), "{}", read());
    lease(FIRST);
    prints("getent ahostsv4 a.example.org", &FIRST.1.to_string()).await;

    let net = Net::start().await;
    let _peer = net.join("peer").await;
    let tun = net.join_with(tun_config(&net)).await;
    resolves(FIRST).await;
    let text = read();
    assert!(text.contains(MAGIC_DNS), "{text}");
    assert!(!text.contains(FIRST.0), "{text}");
    // Only Debian's one needs a script of ours. No file of the direct way is there.
    let script = Path::new("/etc/resolvconf/update-libc.d/tailscale");
    assert_eq!(script.exists(), debian);
    assert!(!Path::new("/etc/resolv.pre-tailscale-backup.conf").exists());

    lease(SECOND);
    resolves(SECOND).await;
    assert!(tun.shutdown(None).await);
    assert_eq!(changed(&before), BTreeMap::new(), "after a stop");
    prints("getent ahostsv4 a.example.org", &SECOND.1.to_string()).await;

    // `None`: `clean_up_dns` does the repair. Otherwise the next start, which does it before it reaches
    // a control server.
    let unreachable = Config {
        control_server_url: "http://127.0.0.1:9".parse().unwrap(),
        ..tun_config(&net)
    };
    for next in [
        None,
        Some((unreachable, false)),
        Some((tun_config(&net), true)),
    ] {
        let node = Killed::start();
        resolves(SECOND).await;
        drop(node);
        // So the checks below cannot pass without a repair.
        assert!(read().contains(MAGIC_DNS), "{}", read());
        assert!(try_sh("getent ahostsv4 a.example.org").is_err());

        let Some((config, control)) = next else {
            tailscale::clean_up_dns().unwrap();
            assert_eq!(changed(&before), BTreeMap::new(), "after clean_up_dns");
            continue;
        };
        let tun = within("the next start", net.start_with(config)).await;
        if control {
            resolves(SECOND).await;
        } else {
            prints("getent ahostsv4 a.example.org", &SECOND.1.to_string()).await;
            // The names come back a moment before our script is gone.
            within("the repair at the next start", async {
                while !changed(&before).is_empty() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
        }
        assert!(tun.shutdown(None).await);
        assert_eq!(changed(&before), BTreeMap::new(), "after the next stop");
    }
}

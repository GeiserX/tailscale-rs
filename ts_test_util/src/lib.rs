#![doc = include_str!("../README.md")]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use tokio::net::{TcpListener, TcpSocket, UdpSocket};

/// Check whether an environment variable is truthy (case-insensitive: `1`, `on`, `true`,
/// `yes`).
pub fn env_var_is_truthy(var_name: &str) -> bool {
    const TRUTHY_STRINGS: &[&str] = &["1", "true", "on", "yes"];

    std::env::var(var_name).is_ok_and(|mut s| {
        s.make_ascii_lowercase();

        TRUTHY_STRINGS.contains(&s.as_str())
    })
}

/// Report whether this is a Nix build.
///
/// Checks the `NIX_BUILD_TOP` env var.
pub fn in_nix_build() -> bool {
    std::env::var("NIX_BUILD_TOP").is_ok()
}

/// Returns `true` if tests that require network access should be run; `false` otherwise.
/// Tests must opt in to this behavior by checking this function.
///
/// Tests that call this function will only be run if the `TS_RS_TEST_NET` environment
/// variable is set to a "truthy" value ([`env_var_is_truthy`]).
pub fn run_net_tests() -> bool {
    env_var_is_truthy("TS_RS_TEST_NET")
}

/// Return the value of a test-specific Tailscale auth key, loaded from the
/// `TS_RS_TEST_AUTHKEY` environment variable.
///
/// The env var is specifically named to avoid collision with a client-oriented auth key and
/// to ensure the caller means the key to be used in tests.
pub fn auth_key() -> Option<String> {
    std::env::var("TS_RS_TEST_AUTHKEY").ok()
}

/// Run the test `name` of this binary again in a process that has the environment variable `key`, and
/// panic unless it passes there. The variables of this process belong to all its tests.
pub fn rerun_with_env(name: &str, key: &str, value: &str) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env(key, value)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    // A name that matches no test passes too.
    assert!(
        out.status.success() && text.contains("1 passed"),
        "with {key}={value}:\n{text}"
    );
}

/// A free UDP port below the ones that systems pick for port 0. A test can leave it and come back:
/// no other program gets it in between.
///
/// # Panics
///
/// If no such port is free, or a socket cannot be opened.
pub fn quiet_udp_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    for _ in 0..10_000 {
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Another process of the same tests starts at another port.
        let port =
            20_000 + (std::process::id().wrapping_mul(97).wrapping_add(next) % 10_000) as u16;
        match std::net::UdpSocket::bind(("0.0.0.0", port)) {
            Ok(_) => return port,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("cannot bind UDP port {port}: {e}"),
        }
    }
    panic!("no free UDP port")
}

/// A loopback address that refuses every TCP connect for as long as the returned guard lives.
///
/// Its port belongs to a connected socket. So nothing listens there, and no other socket can take
/// the port. A port that a test binds and then frees is not safe: the kernel can give it to
/// another test's listener, or to the connecting socket itself, which then connects to itself.
/// Binding without listening is not enough either: macOS drops the SYN instead of refusing it.
///
/// # Panics
///
/// If loopback sockets cannot be opened.
pub async fn refusing_port() -> (impl Sized, SocketAddr) {
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let peer = TcpListener::bind(any).await.unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    // Bound by hand: Linux can share a port that `connect` picks between several connections.
    socket.bind(any).unwrap();
    let addr = socket.local_addr().unwrap();
    let stream = socket.connect(peer.local_addr().unwrap()).await.unwrap();
    ((peer, stream), addr)
}

/// A TCP listener and a UDP socket on `ip` with one port number, as a DNS server has.
///
/// The kernel picks a port that is free for TCP. Another socket can already use the same number for
/// UDP, so then this takes another port.
///
/// # Panics
///
/// If sockets cannot be opened on `ip`.
pub async fn tcp_and_udp(ip: impl Into<IpAddr>) -> (TcpListener, UdpSocket) {
    let any = SocketAddr::from((ip.into(), 0));
    loop {
        let tcp = TcpListener::bind(any).await.unwrap();
        match UdpSocket::bind(tcp.local_addr().unwrap()).await {
            Ok(udp) => return (tcp, udp),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("{e}"),
        }
    }
}

/// What this thread has logged since the guard was made.
type Logged = (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<String>>>);

/// Collect the messages, without their fields, that this thread logs while the guard lives.
pub fn log_messages() -> Logged {
    collect_log(|event| {
        let mut message = None;
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                if field.name() == "message" {
                    message = Some(format!("{value:?}"));
                }
            },
        );
        message
    })
}

/// Collect what this thread logs while the guard lives: a line for each event, which starts with its
/// level and has all its fields.
pub fn log_lines() -> Logged {
    collect_log(|event| {
        let mut line = event.metadata().level().to_string();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                line += &format!(" {field}={value:?}");
            },
        );
        Some(line)
    })
}

fn collect_log(line: fn(&tracing::Event<'_>) -> Option<String>) -> Logged {
    struct Log(
        fn(&tracing::Event<'_>) -> Option<String>,
        Arc<Mutex<Vec<String>>>,
    );
    impl tracing::Subscriber for Log {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            self.1.lock().unwrap().extend((self.0)(event));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let lines = Arc::<Mutex<Vec<String>>>::default();
    let guard = tracing::subscriber::set_default(Log(line, lines.clone()));
    (guard, lines)
}

/// Run the ignored test `name` again in a network namespace of its own, which needs root.
///
/// Returns `true` in the process inside the namespace, where the test does its work. Returns
/// `false` in the first process once the inner one has passed. The namespace starts with nothing
/// but a loopback interface that is down, and it goes away with the inner process, also when the
/// test fails. Mounts made in there stay in there too, and `/etc` is a copy without `/etc/skel`.
///
/// It is a process and not a thread, because `/proc/net` shows the namespace of the main thread.
///
/// # Panics
///
/// If the namespace cannot be made, or if the test fails in it.
#[cfg(target_os = "linux")]
pub fn in_new_netns(name: &str) -> bool {
    const INSIDE: &str = "TS_RS_TEST_IN_NETNS";
    if std::env::var_os(INSIDE).is_some() {
        return true;
    }
    // A TUN device can set the DNS of the machine in `/etc`. The files for a new user can hold whole
    // toolchains, and each test would copy them into memory.
    const OWN_ETC: &str = "mount -t tmpfs tmpfs /mnt && mkdir /mnt/etc && \
        find /etc -mindepth 1 -maxdepth 1 ! -name skel -exec cp -a -t /mnt/etc {} + && \
        mount --bind /mnt/etc /etc && umount /mnt && exec \"$@\"";
    let out = std::process::Command::new("unshare")
        .args(["--net", "--mount", "sh", "-c", OWN_ETC, "sh"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--nocapture", name])
        .env(INSIDE, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    // A name that matches no test passes too.
    let passed = out.status.success() && text.contains("1 passed");
    assert!(passed, "{name} in a network namespace:\n{text}");
    false
}

/// Run a command given as one string of words, and return what it prints.
///
/// # Panics
///
/// If the command cannot start or fails.
#[cfg(target_os = "linux")]
pub fn sh(command: &str) -> String {
    try_sh(command).unwrap_or_else(|e| panic!("{e}"))
}

/// Like [`sh`], but give the message of a command that fails. For a command that can fail while the
/// host changes, such as one that lists interfaces while one of them goes away.
///
/// # Errors
///
/// If the command fails.
///
/// # Panics
///
/// If the command cannot start.
#[cfg(target_os = "linux")]
pub fn try_sh(command: &str) -> Result<String, String> {
    let mut words = command.split_whitespace();
    let program = words.next().expect("a command");
    let out = std::process::Command::new(program).args(words).output();
    let out = out.unwrap_or_else(|e| panic!("{command}: {e}"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("{command}: {stderr}"));
    }
    Ok(String::from_utf8(out.stdout).unwrap())
}

/// The firewall rules of this network namespace and the engine's `ts-` chains, from both iptables
/// and nftables. Empty tables and built-in chains, which can stay behind, and counters are left out.
///
/// # Panics
///
/// If `iptables-save`, `ip6tables-save` or `nft` is missing, or if `nft` fails.
#[cfg(target_os = "linux")]
pub fn firewall_rules() -> String {
    let mut rules = String::new();
    for command in ["iptables-save", "ip6tables-save"] {
        let out = std::process::Command::new(command).output();
        let out = out.unwrap_or_else(|e| panic!("{command}: {e}"));
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if line.starts_with("-A") || line.starts_with(":ts-") {
                rules += &format!("{line}\n");
            }
        }
        // It cannot read some native nftables rules. `nft` shows those.
        if !out.status.success() {
            rules += &format!("{command} failed\n");
        }
    }
    for line in sh("nft -s list ruleset").lines() {
        let line = line.trim();
        let mut frame = ["table ", "chain ", "type ", "#", "}"].iter();
        let is_frame = line.is_empty() || frame.any(|start| line.starts_with(start));
        if !is_frame || line.contains("ts-") {
            rules += &format!("{line}\n");
        }
    }
    rules
}

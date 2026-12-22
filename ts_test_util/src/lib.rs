#![doc = include_str!("../README.md")]

use std::net::{Ipv4Addr, SocketAddr};

use tokio::net::{TcpListener, TcpSocket};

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

//! End-to-end tests of whole [`tailscale::Device`]s inside one process.
//!
//! Each test starts a fake control server ([`control`]) and a fake DERP server ([`derp`]) on
//! 127.0.0.1, then joins real devices to them. Nothing leaves the machine. The fakes speak the wire
//! protocols with their own code, so a mistake in the client's framing cannot hide itself.
//!
//! Like every program that uses the engine, they need `TS_RS_EXPERIMENT=this_is_unstable_software` in
//! the environment.
//!
//! The tests wait for events. [`within`] only stops a broken test from hanging.

// Only the SSH tests hold a login, and only the TUN tests change addresses and routes.
#[cfg_attr(
    not(all(feature = "ssh", feature = "tun", target_os = "linux")),
    allow(dead_code)
)]
mod control;
mod derp;
mod exit_node;
#[cfg(all(feature = "tun", target_os = "linux"))]
mod forward;
mod jailed;
mod nodes;
mod self_dial;
#[cfg(feature = "ssh")]
mod ssh;
#[cfg(all(feature = "tun", target_os = "linux"))]
mod tun;
#[cfg(all(feature = "tun", target_os = "linux"))]
mod tun_dns;
#[cfg(all(feature = "tun", target_os = "linux"))]
mod tun_listen;
#[cfg(all(feature = "tun", target_os = "linux"))]
mod tun_peerapi;
#[cfg(all(feature = "tun", target_os = "linux"))]
mod tun_resolvconf;

use core::{future::Future, time::Duration};

/// The limit for one step. It is a hang guard: no test depends on how long a step takes.
const HANG: Duration = Duration::from_secs(60);

/// Wait for `step`, and fail with `what` if it hangs.
async fn within<F: Future>(what: &str, step: F) -> F::Output {
    tokio::time::timeout(HANG, step)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

//! A device on a real TUN interface of this machine, with its real routes, firewall and DNS
//! settings. It needs root and systemd-resolved, so CI runs it in a step of its own.

use std::{net::IpAddr, panic::AssertUnwindSafe};

use futures_util::FutureExt as _;
use tailscale::{Device, LinuxNetfilter, NetfilterMode};
use tokio::net::{TcpListener, TcpStream};
use ts_test_util::{firewall_rules, sh, try_sh};

use crate::{
    nodes::{Net, round_trip, sees_peer},
    within,
};

const NAME: &str = "tsrs-e2e";

/// Everything of the host that a TUN device may change. `resolvectl` fails when an interface goes
/// away while it lists them, and the failure is then part of the state.
fn host_state() -> String {
    let mut state = String::new();
    for command in [
        "ip -br addr",
        "ip -4 rule",
        "ip -6 rule",
        "ip -4 route show table all",
        "ip -6 route show table all",
        "resolvectl dns",
        "resolvectl domain",
    ] {
        for line in try_sh(command).unwrap_or_else(|e| e).lines() {
            // A learned route counts down to its end.
            let line = line.split(" expires ").next().unwrap();
            state += &format!("{line}\n");
        }
    }
    state + &firewall_rules()
}

/// Wait until what `command` prints contains `text`.
async fn prints(command: &str, text: &str) {
    within(command, async {
        while !try_sh(command).is_ok_and(|out| out.contains(text)) {
            tokio::time::sleep(core::time::Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// Wait until the host is as it was `before` the device started.
async fn is_clean(before: &str) {
    let limit = core::time::Duration::from_secs(10);
    let end = tokio::time::Instant::now() + limit;
    while host_state() != before {
        let left = "the device left something behind";
        assert!(
            tokio::time::Instant::now() < end,
            "{left}:\n{}\nbefore:\n{before}",
            host_state()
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
            is_clean(before).await;
            std::panic::resume_unwind(panic)
        }
    }
}

async fn join_and_check(net: &Net, peer: &Device) -> Device {
    let mut config = net.config("tun").use_tun(Some(NAME.to_owned()), None);
    config.linux_netfilter = LinuxNetfilter {
        mode: NetfilterMode::On,
        ..Default::default()
    };
    let tun = net.join_with(config).await;
    sees_peer(peer, |p| p.display_name.starts_with("tun")).await;
    let ip = IpAddr::from(tun.ipv4_addr().await.unwrap());
    let peer_ip = IpAddr::from(peer.ipv4_addr().await.unwrap());
    prints(&format!("ip route get {peer_ip}"), NAME).await;
    prints(&format!("resolvectl dns {NAME}"), "100.100.100.100").await;
    assert!(host_state().contains("ts-input"));

    // The system resolver sends the query through the interface, and the engine answers it.
    let answer = sh("resolvectl query --legend=no peer.example.ts.net");
    assert!(answer.contains(&peer_ip.to_string()), "{answer}");

    // The kernel's own TCP, out of the interface and into it.
    let listener = peer.tcp_listen((peer_ip, 80).into()).await.unwrap();
    within("a connection out of the interface", async {
        let (client, server) = tokio::join!(TcpStream::connect((peer_ip, 80)), listener.accept());
        round_trip(&mut client.unwrap(), &mut server.unwrap(), &[7; 64 * 1024]).await;
    })
    .await;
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
    tun
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_passes_packets_and_leaves_nothing_behind() {
    let net = Net::start().await;
    let peer = net.join("peer").await;
    let before = host_state();

    let tun = use_tun_device(&net, &peer, &before).await;
    assert!(tun.shutdown(None).await);
    is_clean(&before).await;

    // A device that is only dropped, as when its program fails, cleans up too.
    drop(use_tun_device(&net, &peer, &before).await);
    is_clean(&before).await;
}

//! A peer that control marks as jailed: it may answer this node, and may not open anything to it.

use core::time::Duration;
use std::net::SocketAddr;

use tailscale::{Config, Device, LoginEvent, LoginFlags};

use crate::{
    nodes::{Net, connect, round_trip, sees_peer},
    within,
};

const LISTENER: u16 = 80;
const PEERAPI: u16 = 8080;

/// The time for an answer that may not come.
const SHORT: Duration = Duration::from_millis(500);

/// Whether `from` can open a connection to `to`. A dropped SYN has no answer in the dialer's stack.
async fn opens(from: &Device, to: SocketAddr) -> bool {
    let dial = tokio::time::timeout(SHORT, from.tcp_connect(to)).await;
    matches!(dial, Ok(Ok(_)))
}

/// Wait until `from` can open a connection to `to`, or until it cannot.
async fn wait_until_opens(from: &Device, to: SocketAddr, expected: bool) {
    let change = async {
        while opens(from, to).await != expected {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    within(if expected { "free" } else { "jailed" }, change).await;
}

/// The jail starts and ends with the map that says so, a full one or a delta, and stays when the
/// peer gets a new key. Connections that are open go on.
#[tokio::test(flavor = "multi_thread")]
async fn a_jailed_peer_opens_nothing_until_control_frees_it() {
    let net = Net::start().await;
    let config = Config {
        peerapi_port: Some(PEERAPI),
        ..net.config("node")
    };
    let (node, peer) = tokio::join!(net.join_with(config), net.join("peer"));
    sees_peer(&node, |p| p.display_name.starts_with("peer")).await;
    sees_peer(&peer, |p| p.display_name.starts_with("node")).await;
    let node_ip = node.ipv4_addr().await.unwrap().into();
    let peer_ip = peer.ipv4_addr().await.unwrap().into();
    let at = |port| SocketAddr::new(node_ip, port);

    let (mut client, mut server) = connect(&peer, &node, 7).await;
    let _listener = node.tcp_listen(at(LISTENER)).await.unwrap();
    for port in [LISTENER, PEERAPI] {
        wait_until_opens(&peer, at(port), true).await;
    }
    within("the ping", async {
        while peer.ping(node_ip, SHORT).await.is_err() {}
    })
    .await;

    for (port, delta) in [(8, true), (9, false)] {
        net.control.set_jailed("peer", true, delta);
        wait_until_opens(&peer, at(LISTENER), false).await;
        assert!(!opens(&peer, at(PEERAPI)).await);
        assert!(peer.ping(node_ip, SHORT).await.is_err());

        round_trip(&mut client, &mut server, b"open before the jail").await;
        let (mut out, mut back) = connect(&node, &peer, port).await;
        round_trip(&mut out, &mut back, b"opened by the node").await;
        within("the ping of the node", async {
            while node.ping(peer_ip, SHORT).await.is_err() {}
        })
        .await;

        net.control.set_jailed("peer", false, delta);
        wait_until_opens(&peer, at(LISTENER), true).await;
    }

    net.control.set_jailed("peer", true, false);
    wait_until_opens(&peer, at(LISTENER), false).await;
    let first = net.control.node("peer").key;
    let mut login = peer.login(LoginFlags::INTERACTIVE).await.unwrap();
    let done = login.wait_for(|e| matches!(e, Some(LoginEvent::Succeeded)));
    within("the new login", done).await.unwrap();
    assert_ne!(net.control.node("peer").key, first);
    // The node knows the new key once it reaches the peer.
    let (mut out, mut back) = connect(&node, &peer, 10).await;
    round_trip(&mut out, &mut back, b"with the new key").await;
    assert!(!opens(&peer, at(LISTENER)).await, "still jailed");
}

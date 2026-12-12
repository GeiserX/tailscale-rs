//! Source selection and delivery through the public TCP socket API.

use std::{
    net::{IpAddr, SocketAddr},
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use ts_netstack_smoltcp_core::{
    Config, Error, HasChannel, Netstack, Pipe, PipeDev,
    smoltcp::{phy::Medium, time::Instant},
};
use ts_netstack_smoltcp_socket::CreateSocket;

fn pair() -> [Netstack; 2] {
    let mut stacks = [1, 2].map(|_| {
        Netstack::new(
            Config {
                tcp_buffer_size: 1024,
                ..Config::default()
            },
            Instant::ZERO,
        )
    });
    for (stack, suffix) in stacks.iter_mut().zip([1, 2]) {
        assert!(stack.direct_set_ips([
            IpAddr::from([100, 64, 0, suffix]),
            IpAddr::from([0xfd00, 0, 0, 0, 0, 0, 0, suffix.into()]),
            IpAddr::from([100, 100, 100, 100]),
            IpAddr::from([0xfd00, 0, 0, 0, 0, 0, 0, 100]),
        ]));
    }
    stacks
}

fn drive<T>(stacks: &mut [Netstack; 2], task: impl Future<Output = T>) -> T {
    let (a, b) = Pipe::unbounded();
    let mut devices = [a, b].map(|pipe| PipeDev {
        pipe,
        medium: Medium::Ip,
        mtu: 1500,
    });
    let mut cx = Context::from_waker(Waker::noop());
    let mut task = pin!(task);
    for tick in 0..128 {
        if let Poll::Ready(result) = task.as_mut().poll(&mut cx) {
            return result;
        }
        for (stack, dev) in stacks.iter_mut().zip(&mut devices) {
            stack.process_cmds();
            stack.poll_device_io(Instant::from_millis(tick), dev);
        }
    }
    panic!("TCP task did not complete");
}

// Go v1.106.0 tsnet/tsnet.go:972-982 and wgengine/netstack/netstack.go:1009-1027.
#[test]
fn concurrent_dials_report_the_source_seen_by_each_peer() {
    for (node, wildcard, peer, alias) in [
        (
            "100.64.0.1:0",
            "0.0.0.0:0",
            "100.64.0.2:80",
            "100.100.100.100:40000",
        ),
        ("[fd00::1]:0", "[::]:0", "[fd00::2]:80", "[fd00::64]:40000"),
    ] {
        let node: SocketAddr = node.parse().unwrap();
        let wildcard = wildcard.parse().unwrap();
        let peer = peer.parse().unwrap();
        let alias = alias.parse().unwrap();
        let mut stacks = pair();
        let client = stacks[0].command_channel();
        let server = stacks[1].command_channel();
        drive(&mut stacks, async {
            let listener = server.tcp_listen(peer).await.unwrap();
            let (a, b, c) = tokio::try_join!(
                client.tcp_connect(node, peer),
                client.tcp_connect(wildcard, peer),
                client.tcp_connect(alias, peer),
            )
            .unwrap();
            assert_eq!(a.local_addr().ip(), node.ip());
            assert_eq!(b.local_addr().ip(), node.ip());
            assert_ne!(a.local_addr().port(), 0);
            assert_ne!(b.local_addr().port(), 0);
            assert_ne!(a.local_addr(), b.local_addr());
            assert_eq!(c.local_addr(), alias);
            assert!(client.bound_tcp_ports().await.unwrap().is_empty());
            let clients = [a, b, c];
            for (i, socket) in clients.iter().enumerate() {
                assert_eq!(socket.send(&[i as u8]).await.unwrap(), 1);
            }
            for _ in &clients {
                let accepted = listener.accept().await.unwrap();
                let mut buf = [0xff];
                assert_eq!(accepted.recv(&mut buf).await.unwrap(), 1);
                let socket = &clients[usize::from(buf[0])];
                assert_eq!(accepted.remote_addr(), socket.local_addr());
                assert_eq!(accepted.local_addr(), peer);
                assert_eq!(accepted.send(&buf).await.unwrap(), 1);
                assert_eq!(socket.recv_bytes().await.unwrap().as_ref(), buf);
            }
        });
    }
}

#[test]
fn blocking_dial_selects_the_destination_family_and_keeps_an_explicit_port() {
    let mut stacks = pair();
    let client = stacks[0].command_channel();
    let server = stacks[1].command_channel();
    let peer = "[fd00::2]:80".parse().unwrap();
    let listener = drive(&mut stacks, server.tcp_listen(peer)).unwrap();
    let worker = std::thread::spawn(move || {
        client.tcp_connect_blocking("0.0.0.0:4444".parse().unwrap(), peer)
    });
    let cmd = stacks[0]
        .wait_for_cmd_blocking(Some(Duration::from_secs(5)))
        .unwrap();
    stacks[0].process_one_cmd(cmd);
    let accepted = drive(&mut stacks, listener.accept()).unwrap();
    let stream = worker.join().unwrap().unwrap();
    assert_eq!(stream.local_addr(), "[fd00::1]:4444".parse().unwrap());
    assert_eq!(stream.local_addr(), accepted.remote_addr());
}

#[test]
fn invalid_destinations_and_missing_source_family_fail_before_handshake() {
    let mut stacks = pair();
    assert!(stacks[0].direct_set_ips([IpAddr::from([100, 64, 0, 1])]));
    let client = stacks[0].command_channel();
    drive(&mut stacks, async {
        for dest in ["[fd00::2]:80", "100.64.0.2:0", "0.0.0.0:80", "[::]:80"] {
            let err = client
                .tcp_connect("0.0.0.0:0".parse().unwrap(), dest.parse().unwrap())
                .await
                .unwrap_err();
            assert_eq!(err, Error::unaddressable());
        }
    });
}

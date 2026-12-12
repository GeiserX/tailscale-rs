//! UDP port allocation through both socket creation APIs.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use ts_netstack_smoltcp_socket::{
    CreateSocket,
    netcore::{
        HasChannel, Netstack, Pipe, PipeDev,
        smoltcp::{phy::Medium, time::Instant},
    },
};

// Go v1.106.0 tsnet/tsnet_test.go:3050,3361,3529. Drive two real stacks over an in-memory
// IP link and verify that the source the peer sees is the one reported by local_addr().
#[tokio::test]
async fn ephemeral_udp_echo() {
    for (client, server) in [("192.0.2.1", "192.0.2.2"), ("2001:db8::1", "2001:db8::2")] {
        let client: IpAddr = client.parse().unwrap();
        let server: IpAddr = server.parse().unwrap();
        let mut left = Netstack::new(Default::default(), Instant::ZERO);
        let mut right = Netstack::new(Default::default(), Instant::ZERO);
        assert!(left.direct_set_ips([client]));
        assert!(right.direct_set_ips([server]));
        let dial = left.command_channel();
        let listen = right.command_channel();
        let (a, b) = Pipe::unbounded();
        let device = |pipe| PipeDev {
            pipe,
            medium: Medium::Ip,
            mtu: 1500,
        };
        let (mut a, mut b) = (device(a), device(b));
        let driver = async {
            loop {
                tokio::select! {
                    Some(cmd) = left.wait_for_cmd() => left.process_one_cmd(cmd),
                    Some(cmd) = right.wait_for_cmd() => right.process_one_cmd(cmd),
                }
                left.poll_device_io(Instant::ZERO, &mut a);
                right.poll_device_io(Instant::ZERO, &mut b);
                left.poll_device_io(Instant::ZERO, &mut a);
            }
        };
        let exchange = async {
            let echo = listen.udp_bind((server, 0).into()).await.unwrap();
            let dest = echo.local_addr();
            assert_eq!(dest.ip(), server);
            assert_ne!(dest.port(), 0);
            let local = SocketAddr::new(client, 0);
            let (first, second) =
                tokio::try_join!(dial.udp_bind(local), dial.udp_bind(local)).unwrap();
            assert_ne!(first.local_addr(), second.local_addr());
            for (sock, data) in [(&first, b"one"), (&second, b"two")] {
                assert_eq!(sock.local_addr().ip(), client);
                assert_ne!(sock.local_addr().port(), 0);
                sock.send_to(dest, data).await.unwrap();
            }
            for _ in 0..2 {
                let (from, data) = echo.recv_from_bytes().await.unwrap();
                echo.send_to(from, &data).await.unwrap();
            }
            for (sock, data) in [(&second, b"two"), (&first, b"one")] {
                let (from, to, reply) = sock.recv_from_with_dst_bytes().await.unwrap();
                assert_eq!(from, dest);
                assert_eq!(to, sock.local_addr());
                assert_eq!(reply.as_ref(), data);
            }

            // Socket leg of Go tsnet/dns_split_test.go:25. MagicDNS uses a wildcard source,
            // so the wire IP comes from the interface and the port from the bind.
            let resolver = listen.udp_bind((server, 53).into()).await.unwrap();
            let query = dial.udp_bind("0.0.0.0:0".parse().unwrap()).await.unwrap();
            query
                .send_to(resolver.local_addr(), b"query")
                .await
                .unwrap();
            let (from, _) = resolver.recv_from_bytes().await.unwrap();
            assert_eq!(from, SocketAddr::new(client, query.local_addr().port()));
            resolver.send_to(from, b"answer").await.unwrap();
            let (from, answer) = query.recv_from_bytes().await.unwrap();
            assert_eq!(from, resolver.local_addr());
            assert_eq!(answer.as_ref(), b"answer");
        };
        tokio::select! {
            () = driver => unreachable!(),
            () = exchange => {}
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("UDP echo timed out"),
        }
    }
}

#[test]
fn blocking_wildcard_reports_port_and_releases_it_on_drop() {
    let mut stack = Netstack::new(Default::default(), Instant::ZERO);
    let ch = stack.command_channel();
    let client = std::thread::spawn(move || {
        let sock = ch.udp_bind_blocking("0.0.0.0:0".parse().unwrap()).unwrap();
        let bound = sock.local_addr();
        assert_eq!(bound.ip(), std::net::Ipv4Addr::UNSPECIFIED);
        assert_ne!(bound.port(), 0);
        assert!(ch.udp_bind_blocking(bound).is_err());
        drop(sock);
        assert_eq!(ch.udp_bind_blocking(bound).unwrap().local_addr(), bound);
    });
    while !client.is_finished() {
        if let Ok(cmd) = stack.wait_for_cmd_blocking(Some(Duration::from_millis(50))) {
            stack.process_one_cmd(cmd);
        }
    }
    client.join().unwrap();
}

#[test]
fn dropping_bind_with_a_buffered_reply_releases_only_its_port() {
    use std::task::{Context, Poll, Waker};

    use ts_netstack_smoltcp_socket::netcore::{Config, tcp};

    for full_queue in [false, true] {
        let mut stack = Netstack::new(
            Config {
                command_channel_capacity: full_queue.then_some(1),
                ..Config::default()
            },
            Instant::ZERO,
        );
        let ch = stack.command_channel();
        let addr = "192.0.2.1:12345".parse().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut abandoned = Box::pin(ch.udp_bind(addr));
        assert!(abandoned.as_mut().poll(&mut cx).is_pending());
        stack.process_cmds();
        if full_queue {
            ch.request_nonblocking(None, tcp::listen::Command::BoundPorts)
                .unwrap();
        }
        drop(abandoned);
        stack.process_cmds();

        let mut retry = Box::pin(ch.udp_bind(addr));
        assert!(retry.as_mut().poll(&mut cx).is_pending());
        stack.process_cmds();
        let Poll::Ready(result) = retry.as_mut().poll(&mut cx) else {
            panic!("no bind reply");
        };
        let live = result.unwrap();
        assert_eq!(live.local_addr(), addr);
        let mut collision = Box::pin(ch.udp_bind(addr));
        assert!(collision.as_mut().poll(&mut cx).is_pending());
        stack.process_cmds();
        assert!(matches!(
            collision.as_mut().poll(&mut cx),
            Poll::Ready(Err(_))
        ));
    }
}

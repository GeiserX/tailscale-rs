//! TCP listener allocation and ownership through the public socket wrappers.
use std::{
    future::Future,
    net::SocketAddr,
    pin::pin,
    task::{Context, Waker},
    time::Duration,
};

use ts_netstack_smoltcp_socket::{
    CreateSocket,
    netcore::{
        Config, HasChannel, Netstack, Pipe, PipeDev, flume,
        smoltcp::{phy::Medium, time::Instant},
    },
};

fn stack() -> Netstack {
    Netstack::new(
        Config {
            loopback: true,
            tcp_buffer_size: 1024,
            ..Config::default()
        },
        Instant::ZERO,
    )
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

// Drive an in-memory loopback device deterministically between polls, without a runtime
// or sleeps. Bound the work so a lost connection fails the test rather than hanging it.
fn drive<T>(stack: &mut Netstack, task: impl Future<Output = T>) -> T {
    let (tx, rx) = flume::unbounded();
    let mut dev = PipeDev {
        pipe: Pipe { tx, rx },
        medium: Medium::Ip,
        mtu: 1500,
    };
    let mut task = pin!(task);
    let mut cx = Context::from_waker(Waker::noop());
    for tick in 0..100 {
        if let std::task::Poll::Ready(result) = task.as_mut().poll(&mut cx) {
            return result;
        }
        stack.process_cmds();
        stack.poll_device_io(Instant::from_millis(tick), &mut dev);
    }
    panic!("TCP task did not complete");
}

// Go v1.106.0 tsnet/tsnet_test.go:4093-4123.
#[test]
fn three_ephemeral_listeners_accept_independently() {
    let mut stack = stack();
    let ch = stack.command_channel();
    drive(&mut stack, async {
        let wildcard: SocketAddr = "[::]:0".parse().unwrap();
        let (a, b, c) = tokio::try_join!(
            ch.tcp_listen(wildcard),
            ch.tcp_listen(wildcard),
            ch.tcp_listen(wildcard)
        )
        .unwrap();
        let listeners = [a, b, c];
        let mut ports = listeners.each_ref().map(|l| l.local_addr().port());
        ports.sort_unstable();
        assert_eq!(ports, [10002, 10003, 10004]);
        let mut bound = ch.bound_tcp_ports().await.unwrap();
        bound.sort_unstable();
        assert_eq!(bound, ports);
        for (i, listener) in listeners.iter().enumerate() {
            let local = listener.local_addr();
            assert_eq!(local.ip(), wildcard.ip());
            let dest = addr(local.port());
            let source = addr(50000 + i as u16);
            let (server, client) =
                tokio::try_join!(listener.accept(), ch.tcp_connect(source, dest)).unwrap();
            assert_eq!(server.local_addr(), dest);
            assert_eq!(server.remote_addr(), source);
            assert_eq!(client.send(&[i as u8]).await.unwrap(), 1);
            let mut buf = [0xff];
            assert_eq!(server.recv(&mut buf).await.unwrap(), 1);
            assert_eq!(buf, [i as u8]);
            assert!(ch.tcp_listen(dest).await.is_err());
        }
        drop(listeners);
        assert!(ch.bound_tcp_ports().await.unwrap().is_empty());
    });
}

#[test]
fn blocking_listen_returns_assigned_address_and_releases_on_drop() {
    let mut stack = stack();
    let ch = stack.command_channel();
    let worker = std::thread::spawn(move || {
        let local: SocketAddr = "[::1]:0".parse().unwrap();
        let listener = ch.tcp_listen_blocking(local).unwrap();
        let assigned = listener.local_addr();
        assert_eq!(assigned, "[::1]:10002".parse().unwrap());
        assert!(ch.tcp_listen_blocking(assigned).is_err());
        drop(listener);
        assert_eq!(
            ch.tcp_listen_blocking(assigned).unwrap().local_addr(),
            assigned
        );
    });
    while !worker.is_finished() {
        if let Ok(cmd) = stack.wait_for_cmd_blocking(Some(Duration::from_millis(10))) {
            stack.process_one_cmd(cmd);
        }
    }
    worker.join().unwrap();
}

#[test]
fn dropping_listen_before_or_after_the_reply_releases_only_its_port() {
    for (after_reply, full_queue) in [(false, false), (true, false), (true, true)] {
        let mut stack = Netstack::new(
            Config {
                command_channel_capacity: full_queue.then_some(1),
                ..Config::default()
            },
            Instant::ZERO,
        );
        let ch = stack.command_channel();
        let live = drive(&mut stack, ch.tcp_listen(addr(12345))).unwrap();
        {
            let mut pending = pin!(ch.tcp_listen(addr(0)));
            assert!(
                pending
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            if after_reply {
                stack.process_cmds();
            }
            if full_queue {
                ch.request_nonblocking(
                    None,
                    ts_netstack_smoltcp_socket::netcore::tcp::listen::Command::BoundPorts,
                )
                .unwrap();
            }
        }
        stack.process_cmds();
        drive(&mut stack, async {
            assert_eq!(
                ch.bound_tcp_ports().await.unwrap(),
                vec![live.local_addr().port()]
            );
            let rebound = ch.tcp_listen(addr(10002)).await.unwrap();
            assert_eq!(rebound.local_addr(), addr(10002));
        });
    }
}

#[test]
fn queued_listen_can_reuse_a_cancelled_reservation_before_the_reap_command() {
    for capacity in [None, Some(1)] {
        let mut stack = Netstack::new(
            Config {
                command_channel_capacity: capacity,
                ..Config::default()
            },
            Instant::ZERO,
        );
        let ch = stack.command_channel();
        let local = addr(12345);
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = Box::pin(ch.tcp_listen(local));
        assert!(first.as_mut().poll(&mut cx).is_pending());
        stack.process_cmds(); // The successful reply is buffered.
        let mut next = pin!(ch.tcp_listen(local));
        assert!(next.as_mut().poll(&mut cx).is_pending());
        drop(first); // ReapCancelled goes behind the second listen or hits a full queue.
        stack.process_cmds();

        let listener = drive(&mut stack, next).unwrap();
        assert_eq!(listener.local_addr(), local);
        assert!(drive(&mut stack, ch.tcp_listen(local)).is_err());
    }
}

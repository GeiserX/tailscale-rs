//! A stream that outlives its socket, through the public socket wrappers.
use std::{
    future::Future,
    net::SocketAddr,
    pin::pin,
    task::{Context, Poll, Waker},
};

use ts_netstack_smoltcp_socket::{
    CreateSocket,
    netcore::{
        Config, HasChannel, Netstack, NetstackControl, Pipe, PipeDev, flume,
        smoltcp::{phy::Medium, time::Instant},
    },
};

/// A stack on an in-memory loopback device, with a clock of its own.
struct Loopback {
    stack: Netstack,
    dev: PipeDev,
    now: i64,
}

impl Loopback {
    fn new() -> Self {
        let (tx, rx) = flume::unbounded();
        Self {
            stack: Netstack::new(
                Config {
                    loopback: true,
                    tcp_buffer_size: 1024,
                    ..Config::default()
                },
                Instant::ZERO,
            ),
            dev: PipeDev {
                pipe: Pipe { tx, rx },
                medium: Medium::Ip,
                mtu: 1500,
            },
            now: 0,
        }
    }

    fn step(&mut self) {
        self.now += 1;
        self.stack.process_cmds();
        self.stack
            .poll_device_io(Instant::from_millis(self.now), &mut self.dev);
    }

    fn drive<T>(&mut self, task: impl Future<Output = T>) -> T {
        let mut task = pin!(task);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..100 {
            if let Poll::Ready(result) = task.as_mut().poll(&mut cx) {
                return result;
            }
            self.step();
        }
        panic!("TCP task did not complete");
    }
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// The peer resets a connection whose stream is still held. The stack frees the socket, and the next
/// connection takes its place. Neither use nor drop of the old stream may touch that one.
#[test]
fn dropping_the_stream_of_a_reset_connection_leaves_the_next_one_working() {
    for use_first in [false, true] {
        let mut net = Loopback::new();
        let ch = net.stack.command_channel();
        let listener = net.drive(ch.tcp_listen(addr(80))).unwrap();
        let (old, old_peer) = net
            .drive(async {
                tokio::try_join!(listener.accept(), ch.tcp_connect(addr(50000), addr(80)))
            })
            .unwrap();
        // Resets the dialed end only: the accepted one has another local port.
        net.drive(ch.abort_tcp([addr(0).ip()], 50000)).unwrap();
        drop(old_peer);
        // Past the sweep that frees sockets nobody closed.
        for _ in 0..250 {
            net.step();
        }

        let (new, new_peer) = net
            .drive(async {
                tokio::try_join!(ch.tcp_connect(addr(50001), addr(80)), listener.accept())
            })
            .unwrap();
        if use_first {
            net.drive(new_peer.send(b"for new")).unwrap();
            assert!(net.drive(old.recv_bytes()).is_err());
            assert!(net.drive(old.send(b"from old")).is_err());
            assert_eq!(net.drive(new.recv_bytes()).unwrap(), "for new");
            old.shutdown_write();
        }
        drop(old);
        for _ in 0..250 {
            net.step();
        }

        for (from, to) in [(&new, &new_peer), (&new_peer, &new)] {
            assert_eq!(net.drive(from.send(b"hello")), Ok(5), "{use_first}");
            assert_eq!(net.drive(to.recv_bytes()).unwrap(), "hello");
        }
    }
}

//! Reports the endpoints of a stack to its owner.
use alloc::boxed::Box;
use core::net::{IpAddr, SocketAddr};

use crate::Netstack;

/// A TCP or UDP endpoint that takes packets into the stack. An address of `None` means any
/// address.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Endpoint {
    /// A TCP listener.
    TcpListener {
        /// The address it listens on.
        addr: Option<IpAddr>,
        /// The port it listens on.
        port: u16,
    },
    /// A TCP connection, from the first SYN until the stack drops its socket.
    TcpFlow {
        /// This end.
        local: SocketAddr,
        /// The other end.
        remote: SocketAddr,
    },
    /// A bound UDP socket.
    Udp {
        /// The address it is bound to.
        addr: Option<IpAddr>,
        /// The port it is bound to.
        port: u16,
    },
}

impl Endpoint {
    pub(crate) fn listener(local: SocketAddr) -> Self {
        Self::TcpListener {
            addr: (!local.ip().is_unspecified()).then_some(local.ip()),
            port: local.port(),
        }
    }

    /// smoltcp identifies endpoints by IP and port, ignoring IPv6 scope and flow info.
    pub(crate) fn flow(local: SocketAddr, remote: SocketAddr) -> Self {
        Self::TcpFlow {
            local: SocketAddr::new(local.ip(), local.port()),
            remote: SocketAddr::new(remote.ip(), remote.port()),
        }
    }
}

/// Whether an [`Endpoint`] came or went.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointChange {
    /// The stack takes packets for the endpoint from now on.
    Opened,
    /// The stack has no use for its packets any more.
    Closed,
}

pub(crate) type EndpointObserver = Box<dyn Fn(Endpoint, EndpointChange) + Send + Sync>;

impl Netstack {
    /// Report each endpoint that opens or closes from now on to `observer`.
    ///
    /// This lets a stack share its addresses with another one, for example the kernel's: the owner
    /// gives this stack the packets for its endpoints and the other stack the rest, as gVisor's
    /// `FindTransportEndpoint` does for Go (v1.106.0 `wgengine/netstack/netstack.go:1375-1413`).
    ///
    /// The observer runs on the stack task, before the reply to the command that made the change.
    /// It must be cheap and must not block. The same endpoint can open twice, for example when a
    /// peer uses a port again while the old connection still closes; it is in use until it has
    /// closed as often.
    pub fn observe_endpoints(
        &mut self,
        observer: impl Fn(Endpoint, EndpointChange) + Send + Sync + 'static,
    ) {
        self.endpoint_observer = Some(Box::new(observer));
    }

    pub(crate) fn report_endpoint(&self, endpoint: Endpoint, change: EndpointChange) {
        if let Some(observer) = &self.endpoint_observer {
            observer(endpoint, change);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, sync::Arc};
    use std::sync::Mutex;

    use smoltcp::{phy::Medium, time::Instant};

    use super::*;
    use crate::{
        Command, Config, Pipe, PipeDev, Request, Response,
        tcp::{listen, stream},
        udp,
    };

    /// How often each endpoint is open.
    type Open = Arc<Mutex<BTreeMap<Endpoint, usize>>>;

    fn observed() -> (Netstack, Open) {
        let mut stack = Netstack::new(
            Config {
                loopback: true,
                ..Default::default()
            },
            Instant::ZERO,
        );
        let open = Open::default();
        let seen = open.clone();
        stack.observe_endpoints(move |endpoint, change| {
            let mut seen = seen.lock().unwrap();
            let count = seen.entry(endpoint).or_default();
            *count = match change {
                EndpointChange::Opened => *count + 1,
                EndpointChange::Closed => count.checked_sub(1).expect("closed once too often"),
            };
            if *count == 0 {
                seen.remove(&endpoint);
            }
        });
        (stack, open)
    }

    fn endpoints(open: &Open) -> alloc::vec::Vec<Endpoint> {
        open.lock().unwrap().keys().copied().collect()
    }

    fn run(
        stack: &mut Netstack,
        handle: Option<smoltcp::iface::SocketHandle>,
        command: impl Into<Command>,
    ) -> flume::Receiver<Response> {
        let (resp, reply) = flume::bounded(1);
        stack.process_one_cmd(Request {
            handle,
            command: command.into(),
            resp,
        });
        reply
    }

    fn local(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn a_udp_bind_is_an_endpoint_until_it_closes() {
        let (mut stack, open) = observed();
        let mut bind = |addr: &str, port| {
            let endpoint = SocketAddr::new(addr.parse().unwrap(), port);
            let reply = run(&mut stack, None, udp::Command::Bind { endpoint });
            match reply.try_recv() {
                Ok(Response::Udp(udp::Response::Bound { handle, .. })) => handle,
                other => panic!("{other:?}"),
            }
        };
        let one = bind("127.0.0.1", 53);
        let any = bind("0.0.0.0", 54);
        let addr = Some(local(0).ip());
        let one_open = Endpoint::Udp { addr, port: 53 };
        let any_open = Endpoint::Udp {
            addr: None,
            port: 54,
        };
        assert_eq!(endpoints(&open), [any_open, one_open]);
        for handle in [one, any, any] {
            run(&mut stack, Some(handle), udp::Command::Close);
        }
        assert_eq!(endpoints(&open), []);
    }

    /// A connection is an endpoint of its own from its first SYN, before anyone accepts it. It
    /// stays one when the listener closes, until its socket is gone.
    #[test]
    fn a_connection_outlives_its_listener() {
        let (mut stack, open) = observed();
        let (pipe, wire) = Pipe::unbounded();
        let mut dev = PipeDev {
            pipe,
            medium: Medium::Ip,
            mtu: 1500,
        };
        let listen = listen::Command::Listen {
            local_endpoint: SocketAddr::from(([0; 4], 80)),
        };
        let listener = match run(&mut stack, None, listen).try_recv() {
            Ok(Response::TcpListen(listen::Response::Listening { handle })) => handle,
            other => panic!("{other:?}"),
        };
        let listening = Endpoint::TcpListener {
            addr: None,
            port: 80,
        };
        assert_eq!(endpoints(&open), [listening]);

        let connect = stream::Command::Connect {
            local_endpoint: local(50000),
            remote_endpoint: local(80),
        };
        let connected = run(&mut stack, None, connect);
        let client = Endpoint::flow(local(50000), local(80));
        let server = Endpoint::flow(local(80), local(50000));
        assert_eq!(endpoints(&open), [listening, client]);

        // The SYN comes in. Its answer is on the wire, not back yet.
        let mut step = |stack: &mut Netstack, now| {
            stack.poll_device_io(now, &mut dev);
            while let Ok(packet) = wire.rx.try_recv() {
                wire.tx.send(packet).unwrap();
            }
        };
        step(&mut stack, Instant::ZERO);
        step(&mut stack, Instant::ZERO);
        assert_eq!(endpoints(&open), [listening, server, client]);

        for _ in 0..4 {
            step(&mut stack, Instant::ZERO);
        }
        let Ok(Response::TcpStream(stream::Response::Connected { handle, .. })) =
            connected.try_recv()
        else {
            panic!("the connection did not come up");
        };
        let close = listen::Command::Close { handle: listener };
        run(&mut stack, None, close);
        assert_eq!(endpoints(&open), [server, client]);

        run(&mut stack, Some(handle), stream::Command::Close);
        for second in 0..60 {
            step(&mut stack, Instant::from_secs(second));
        }
        assert_eq!(endpoints(&open), []);
    }
}

//! TCP listener handoff for gated ingress and the channel-only accept/dial path.

use std::{
    future::Future,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use tokio::task::JoinSet;
use ts_netstack_smoltcp::{CreateSocket, netcore::Channel, netsock::TcpStream as OverlayTcpStream};

use crate::{
    class::{RouteTable, route_gone},
    dialer::RealDialer,
    flow_log,
    flows::Flows,
};

/// Forwarder-owned set of in-flight channel-only TCP splice tasks.
///
/// Owned by [`crate::Forwarder::run`] so dropping or cancelling the forwarder aborts every
/// in-flight splice and closes its backend socket, while reaping an idle per-port listener still
/// lets established TCP splices outlive their listener.
#[derive(Default)]
pub(crate) struct SpliceTasks {
    tasks: Arc<Mutex<JoinSet<()>>>,
}

impl SpliceTasks {
    pub(crate) fn spawner(&self) -> SpliceSpawner {
        SpliceSpawner {
            tasks: Arc::downgrade(&self.tasks),
        }
    }
}

/// Weak handle used by per-port TCP listeners to spawn splice tasks into the forwarder's
/// [`SpliceTasks`] set.
#[derive(Clone)]
pub(crate) struct SpliceSpawner {
    tasks: Weak<Mutex<JoinSet<()>>>,
}

impl SpliceSpawner {
    pub(crate) fn spawn<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let Some(tasks) = self.tasks.upgrade() else {
            return;
        };
        let mut set = tasks.lock().unwrap_or_else(|e| e.into_inner());
        while set.try_join_next().is_some() {}
        set.spawn(fut);
    }
}

/// Max time to wait for the real backend dial to complete before dropping the flow.
///
/// A backend that accepts-then-stalls (or never completes the handshake) must not pin a task and
/// its sockets indefinitely. On timeout the flow is dropped (fail-closed) — never direct-dialed.
pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Run a TCP forwarder for a single port.
///
/// Listens on the wildcard address `0.0.0.0:port` of the forwarder's any-IP netstack, so it
/// captures inbound flows to *any* destination IP on this port. With a SYN gate, the
/// accepted stream returns to the matching dial task. Channel-only callers still
/// classify and dial here.
///
/// A connection that [`Flows`] has no room for is dropped (fail-closed, never dialed).
///
/// Loops until the netstack channel closes.
pub(crate) async fn run_tcp_port<D: RealDialer>(
    channel: Channel,
    port: u16,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    flows: Flows,
    ready: Option<tokio::sync::oneshot::Sender<()>>,
    splices: SpliceSpawner,
) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
    let listen_addr = std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port);
    let listener = channel.tcp_listen(listen_addr).await?;
    tracing::debug!(%port, "tcp forwarder listening");
    if let Some(ready) = ready {
        let _ = ready.send(());
    }

    // The all-port manager shares one dialer between TCP and UDP. Identify
    // our private listener adapter once, before entering the accept loop.
    if let Some(gated) =
        (dialer.as_ref() as &dyn std::any::Any).downcast_ref::<crate::syn_gate::Listeners>()
    {
        gated.registered(port);
        loop {
            gated.accept(listener.accept().await?).await;
        }
    }

    loop {
        let overlay = listener.accept().await?;
        // Dropping is fail-closed: it never direct-dials.
        let Some(permit) = flows.tcp(overlay.remote_addr().ip()) else {
            continue;
        };
        let routes = routes.clone();
        let dialer = dialer.clone();
        let flows = flows.clone();
        splices.spawn(async move {
            // Hold it for the whole splice lifetime; released on drop.
            let _permit = permit;
            splice_one(overlay, routes, dialer, &flows).await;
        });
    }
}

/// Classify, dial, and bidirectionally splice a single accepted overlay flow.
async fn splice_one<D: RealDialer>(
    overlay: OverlayTcpStream,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    flows: &Flows,
) {
    // The original packet destination, captured under any-IP acceptance. This is what the peer
    // intended to reach, and what we must dial.
    let dst = overlay.local_addr();
    let peer = overlay.remote_addr();

    let class = routes.borrow().classify(dst.ip());
    let Some(class) = class else {
        flow_log::not_advertised(peer, dst);
        return;
    };

    // From before the dial, so that no connection is made for a route that is gone.
    let gone = route_gone(routes, dst, class, dialer.clone());
    tokio::pin!(gone);
    // Bound the dial: a backend that accepts-then-stalls must not pin this task forever. On
    // timeout we drop the flow (fail-closed) — never fall back to a direct dial.
    let dialed = tokio::select! {
        biased;
        () = gone.as_mut() => {
            tracing::debug!(%dst, %peer, "tcp dial given up: no route covers it any more");
            reset(overlay, None).await;
            return;
        }
        dialed = tokio::time::timeout(DIAL_TIMEOUT, dialer.dial_tcp(class, dst)) => dialed,
    };
    let real = match dialed {
        Ok(Ok(real)) => real,
        Ok(Err(e)) => {
            flow_log::not_dialed(flows, class, peer, dst, Some(&e));
            return;
        }
        Err(_elapsed) => {
            flow_log::not_dialed(flows, class, peer, dst, None);
            return;
        }
    };

    splice(overlay, real, gone).await;
}

/// End both sides with a reset. Neither may take the data that it has for all of it.
pub(crate) async fn reset(overlay: OverlayTcpStream, real: Option<tokio::net::TcpStream>) {
    if let Some(real) = real {
        real.set_zero_linger().ok();
    }
    if let Err(e) = overlay.abort().await {
        tracing::debug!(err = %e, "could not reset a stream");
    }
}

/// Copy both ways until both directions have ended, or reset both sides once the route is `gone`.
pub(crate) async fn splice(
    mut overlay: OverlayTcpStream,
    mut real: tokio::net::TcpStream,
    gone: impl Future<Output = ()>,
) {
    let dst = overlay.local_addr();
    let peer = overlay.remote_addr();
    let coalesce = crate::splice::enabled();
    overlay.set_coalesced_reads(coalesce);
    let copied = tokio::select! {
        biased;
        () = gone => {
            tracing::debug!(%dst, %peer, "tcp splice reset: no route covers it any more");
            return reset(overlay, Some(real)).await;
        }
        copied = crate::splice::copy(&mut overlay, &mut real, coalesce) => copied,
    };
    match copied {
        Ok((to_real, to_peer)) => {
            tracing::debug!(%dst, %peer, to_real, to_peer, "tcp splice finished");
        }
        Err(e) => {
            tracing::debug!(%dst, %peer, error = %e, "tcp splice ended");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use ts_netstack_smoltcp::{
        Netstack, WakingPipe, WakingPipeDev,
        netcore::{HasChannel, NetstackControl, smoltcp},
    };

    use super::*;
    use crate::{
        DirectDialer, PortSpec,
        flows::Flows,
        syn_gate::{Owner, Timeouts},
    };

    /// Go wgengine/netstack/netstack.go:1721-1727 releases attempt slots at
    /// establishment. Two established splices can share one attempt slot,
    /// but the third one is over the share of one peer: two of three.
    #[tokio::test]
    async fn global_cap_bounds_aggregate_inflight_across_two_ports() {
        tokio::time::timeout(Duration::from_secs(15), async {
            check_cross_port_cap(true).await;
            check_cross_port_cap(false).await;
        })
        .await
        .unwrap();
    }

    async fn check_cross_port_cap(gated: bool) {
        let peer_ip = Ipv4Addr::new(100, 64, 0, 1);
        let (peer_pipe, mut from_peer) = WakingPipe::unbounded();
        let (fwd_pipe, mut to_fwd) = WakingPipe::unbounded();
        let stack = |pipe| {
            Netstack::new(
                WakingPipeDev {
                    pipe,
                    mtu: 1500,
                    medium: smoltcp::phy::Medium::Ip,
                },
                Default::default(),
            )
        };
        let mut peer = stack(peer_pipe);
        let mut fwd = stack(fwd_pipe);
        let peer_ch = peer.command_channel();
        let fwd_ch = fwd.command_channel();
        tokio::spawn(async move { peer.run_tokio().await });
        tokio::spawn(async move { fwd.run_tokio().await });
        peer_ch.set_ips([peer_ip.into()]).await.unwrap();
        fwd_ch.set_any_ip(true).await.unwrap();

        let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ports = [
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        ];
        let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
        let (_routes_tx, routes) = tokio::sync::watch::channel(routes);
        let dialer = Arc::new(DirectDialer);
        let owner = Owner::default();
        let replies = from_peer.tx.clone();
        let mut limits = crate::FlowLimits::default();
        limits.attempts = 1;
        limits.memory = 3 * limits.tcp_connection;
        let flows = Flows::with_limits(limits);
        let gate = gated.then(|| {
            owner.gate(
                dialer.clone(),
                routes.clone(),
                &PortSpec::Ports(ports.to_vec()),
                None,
                to_fwd.tx.clone(),
                Arc::new(move |p| assert!(replies.try_send(&p))),
                flows.clone(),
                Timeouts::default(),
            )
        });
        let splices = SpliceTasks::default();
        for port in ports {
            let (ready, registered) = tokio::sync::oneshot::channel();
            if gated {
                tokio::spawn(run_tcp_port(
                    fwd_ch.clone(),
                    port,
                    routes.clone(),
                    owner.listeners(dialer.clone()),
                    flows.clone(),
                    Some(ready),
                    splices.spawner(),
                ));
            } else {
                tokio::spawn(run_tcp_port(
                    fwd_ch.clone(),
                    port,
                    routes.clone(),
                    dialer.clone(),
                    flows.clone(),
                    Some(ready),
                    splices.spawner(),
                ));
            }
            registered.await.unwrap();
        }
        tokio::spawn(async move {
            while let Some(p) = from_peer.rx.recv_async().await {
                if !gate.as_ref().is_some_and(|g| g.consume(&p)) {
                    assert!(to_fwd.tx.try_send(&p));
                }
            }
        });
        tokio::spawn(async move {
            while let Some(p) = to_fwd.rx.recv_async().await {
                assert!(from_peer.tx.try_send(&p));
            }
        });

        let local = |port| SocketAddr::new(peer_ip.into(), port);
        let mut held = Vec::new();
        for (i, sink) in [&a, &b].into_iter().enumerate() {
            let mut client = peer_ch
                .tcp_connect(local(20000 + i as u16), sink.local_addr().unwrap())
                .await
                .unwrap();
            let (mut server, _) = sink.accept().await.unwrap();
            // Wait for the splice itself before spending the next attempt.
            client.write_u8(42).await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), 42);
            held.push((client, server));
        }
        let extra = peer_ch
            .tcp_connect(local(20002), a.local_addr().unwrap())
            .await;
        if gated {
            assert!(extra.is_err(), "over-cap SYN must be reset");
        } else {
            // Channel-only API has no ingress hook. Preserve its splice bound.
            assert_eq!(extra.unwrap().read(&mut [0]).await.unwrap(), 0);
        }

        // The end of a connection gives its share back.
        drop(held);
        while !flows.is_unused() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// A peer netstack wired to an any-IP forwarder netstack. Returns the peer's IP and both
    /// command channels.
    pub(crate) async fn linked_stacks() -> (Ipv4Addr, Channel, Channel) {
        let peer_ip = Ipv4Addr::new(100, 64, 0, 1);
        let (peer_pipe, mut from_peer) = WakingPipe::unbounded();
        let (fwd_pipe, mut to_fwd) = WakingPipe::unbounded();
        let stack = |pipe| {
            Netstack::new(
                WakingPipeDev {
                    pipe,
                    mtu: 1500,
                    medium: smoltcp::phy::Medium::Ip,
                },
                Default::default(),
            )
        };
        let mut peer = stack(peer_pipe);
        let mut fwd = stack(fwd_pipe);
        let peer_ch = peer.command_channel();
        let fwd_ch = fwd.command_channel();
        tokio::spawn(async move { peer.run_tokio().await });
        tokio::spawn(async move { fwd.run_tokio().await });
        peer_ch.set_ips([peer_ip.into()]).await.unwrap();
        fwd_ch.set_any_ip(true).await.unwrap();

        tokio::spawn(async move {
            while let Some(p) = from_peer.rx.recv_async().await {
                assert!(to_fwd.tx.try_send(&p));
            }
        });
        tokio::spawn(async move {
            while let Some(p) = to_fwd.rx.recv_async().await {
                assert!(from_peer.tx.try_send(&p));
            }
        });
        (peer_ip, peer_ch, fwd_ch)
    }

    /// The all-port reaper aborts an idle per-port listener task. A splice that listener already
    /// accepted must keep running; only dropping the forwarder-owned set ends it.
    #[tokio::test]
    async fn splice_outlives_its_listener_until_the_owner_drops() {
        let (peer_ip, peer_ch, fwd_ch) = linked_stacks().await;
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = backend.local_addr().unwrap();
        let (_routes_tx, routes) =
            tokio::sync::watch::channel(RouteTable::new(["127.0.0.0/8".parse().unwrap()]));
        let splices = SpliceTasks::default();
        let (ready, registered) = tokio::sync::oneshot::channel();
        let listener = tokio::spawn(run_tcp_port(
            fwd_ch,
            dst.port(),
            routes,
            Arc::new(DirectDialer),
            Flows::default(),
            Some(ready),
            splices.spawner(),
        ));
        registered.await.unwrap();

        let local = SocketAddr::new(peer_ip.into(), 21001);
        let mut client = peer_ch.tcp_connect(local, dst).await.unwrap();
        let (mut server, _) = backend.accept().await.unwrap();
        client.write_u8(1).await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), 1);

        // Evict the listener, as the idle-port reaper does.
        listener.abort();
        assert!(listener.await.unwrap_err().is_cancelled());

        let wait = Duration::from_secs(2);
        client.write_u8(2).await.unwrap();
        let got = tokio::time::timeout(wait, server.read_u8()).await;
        assert_eq!(got.expect("splice died with its listener").unwrap(), 2);
        server.write_u8(3).await.unwrap();
        let got = tokio::time::timeout(wait, client.read_u8()).await;
        assert_eq!(got.expect("splice died with its listener").unwrap(), 3);

        drop(splices);
        let eof = tokio::time::timeout(wait, server.read(&mut [0u8; 1]))
            .await
            .expect("backend socket stayed open after its owner dropped")
            .unwrap();
        assert_eq!(eof, 0, "expected EOF on backend after the owner dropped");
    }

    #[tokio::test]
    async fn dropping_forwarder_aborts_inflight_tcp_splices() {
        let (peer_ip, peer_ch, fwd_ch) = linked_stacks().await;

        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = backend.local_addr().unwrap();
        let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
        let forwarder =
            crate::Forwarder::new(fwd_ch, routes, DirectDialer, vec![dst.port()], vec![]);
        let fwd_task = tokio::spawn(async move {
            let _ = forwarder.run().await;
        });

        let local = SocketAddr::new(peer_ip.into(), 21000);
        let mut client = loop {
            match peer_ch.tcp_connect(local, dst).await {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        let (mut server, _) = backend.accept().await.unwrap();
        client.write_u8(7).await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), 7);

        // Shut down the forwarder; its owned splice tasks must abort and close their backend sockets.
        fwd_task.abort();
        drop(fwd_task.await);

        let eof = tokio::time::timeout(Duration::from_secs(2), server.read(&mut [0u8; 1]))
            .await
            .expect("backend socket stayed open after forwarder shut down")
            .unwrap();
        assert_eq!(eof, 0, "expected EOF on backend after forwarder abort");
    }
}

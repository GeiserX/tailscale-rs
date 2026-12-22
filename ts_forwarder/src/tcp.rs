//! TCP listener handoff for gated ingress and the channel-only accept/dial path.

use std::{
    future::Future,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use tokio::{sync::Semaphore, task::JoinSet};
use ts_netstack_smoltcp::{CreateSocket, netcore::Channel, netsock::TcpStream as OverlayTcpStream};

use crate::{class::RouteTable, dialer::RealDialer};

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

/// Max concurrent in-flight spliced TCP connections per port listener.
///
/// Bounds the per-flow `tokio::spawn` fan-out so a flood of accepts (especially under all-port
/// mode) cannot grow tasks/sockets without limit. When saturated, new flows are dropped rather
/// than queued — dropping an over-cap flow is fail-closed (it is never direct-dialed).
///
/// `pub(crate)` so the all-port manager's global-cap sizing invariant can be asserted in tests.
pub(crate) const MAX_INFLIGHT_SPLICES: usize = 512;

/// Run a TCP forwarder for a single port.
///
/// Listens on the wildcard address `0.0.0.0:port` of the forwarder's any-IP netstack, so it
/// captures inbound flows to *any* destination IP on this port. With a SYN gate, the
/// accepted stream returns to the matching dial task. Channel-only callers still
/// classify and dial here, with the following limits.
///
/// `global_inflight` is an optional process-wide flow semaphore shared across *all* port
/// listeners of an all-port forwarder. When `Some`, each accepted flow must acquire a global
/// permit (in addition to this listener's per-port [`MAX_INFLIGHT_SPLICES`] bound) before it is
/// spliced; at the global cap the flow is dropped (fail-closed). This bounds the *aggregate*
/// concurrent flow count across the up-to-`MAX_PORTS` listeners all-port mode can spawn, whose
/// per-port caps would otherwise multiply into a multi-hundred-GiB ceiling. When `None` (the
/// explicit-port path, whose port set is operator-bounded) only the per-port cap applies.
///
/// Loops until the netstack channel closes.
pub(crate) async fn run_tcp_port<D: RealDialer>(
    channel: Channel,
    port: u16,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    global_inflight: Option<Arc<Semaphore>>,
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
            gated.accept(listener.accept().await?);
        }
    }

    // Bounds concurrent spliced flows on this listener; saturated => drop new flows.
    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_SPLICES));

    loop {
        let overlay = listener.accept().await?;
        // Acquire a slot up front; if none is free we are at capacity, so drop the flow rather
        // than spawn an unbounded task. Dropping is fail-closed: it never direct-dials.
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            tracing::warn!(
                %port,
                peer = %overlay.remote_addr(),
                "drop: at max in-flight tcp splices ({MAX_INFLIGHT_SPLICES})"
            );
            continue;
        };
        // Then, if a global (cross-port) cap is configured, acquire an owned global permit too.
        // Ordering is per-port first (above) then global (here): both are non-blocking
        // `try_acquire_owned`, so neither can stall the accept loop and there is no lock held
        // across an await. At the global cap we DROP the flow (fail-closed, never direct-dial),
        // exactly like the per-port drop. `None` => no global gate (behaves as before).
        let global_permit = match &global_inflight {
            Some(sem) => {
                let Ok(gp) = sem.clone().try_acquire_owned() else {
                    tracing::warn!(
                        %port,
                        peer = %overlay.remote_addr(),
                        "drop: at max GLOBAL in-flight tcp splices"
                    );
                    continue;
                };
                Some(gp)
            }
            None => None,
        };
        let routes = routes.borrow().clone();
        let dialer = dialer.clone();
        splices.spawn(async move {
            // Hold both permits for the whole splice lifetime; released on drop.
            let _permit = permit;
            let _global = global_permit;
            splice_one(overlay, routes, dialer).await;
        });
    }
}

/// Classify, dial, and bidirectionally splice a single accepted overlay flow.
async fn splice_one<D: RealDialer>(overlay: OverlayTcpStream, routes: RouteTable, dialer: Arc<D>) {
    // The original packet destination, captured under any-IP acceptance. This is what the peer
    // intended to reach, and what we must dial.
    let dst = overlay.local_addr();
    let peer = overlay.remote_addr();

    let Some(class) = routes.classify(dst.ip()) else {
        tracing::warn!(%dst, %peer, "drop: destination not advertised");
        return;
    };

    // Bound the dial: a backend that accepts-then-stalls must not pin this task forever. On
    // timeout we drop the flow (fail-closed) — never fall back to a direct dial.
    let dialed = match tokio::time::timeout(DIAL_TIMEOUT, dialer.dial_tcp(class, dst)).await {
        Ok(result) => result,
        Err(_elapsed) => {
            tracing::warn!(%dst, %peer, ?class, "drop: tcp dial timed out");
            return;
        }
    };

    let real = match dialed {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(%dst, %peer, ?class, error = %e, "tcp dial refused or failed");
            return;
        }
    };

    splice(overlay, real).await;
}

pub(crate) async fn splice(mut overlay: OverlayTcpStream, mut real: tokio::net::TcpStream) {
    let dst = overlay.local_addr();
    let peer = overlay.remote_addr();
    let coalesce = crate::splice::enabled();
    overlay.set_coalesced_reads(coalesce);
    match crate::splice::copy(&mut overlay, &mut real, coalesce).await {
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
        syn_gate::{Limits, Owner},
    };

    /// Go wgengine/netstack/netstack.go:1721-1727 releases attempt slots at
    /// establishment. Two established splices can share one attempt slot,
    /// but their buffer reservations must still prevent a third splice.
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
        let gate = gated.then(|| {
            let mut limits = Limits::new(true);
            limits.attempts = 1;
            limits.per_client = 1;
            limits.splices = 2;
            owner.gate(
                dialer.clone(),
                routes.clone(),
                &PortSpec::Ports(ports.to_vec()),
                None,
                to_fwd.tx.clone(),
                Arc::new(move |p| assert!(replies.try_send(&p))),
                limits,
            )
        });
        let global = Arc::new(Semaphore::new(2));
        let splices = SpliceTasks::default();
        for port in ports {
            let (ready, registered) = tokio::sync::oneshot::channel();
            if gated {
                tokio::spawn(run_tcp_port(
                    fwd_ch.clone(),
                    port,
                    routes.clone(),
                    owner.listeners(dialer.clone()),
                    None,
                    Some(ready),
                    splices.spawner(),
                ));
            } else {
                tokio::spawn(run_tcp_port(
                    fwd_ch.clone(),
                    port,
                    routes.clone(),
                    dialer.clone(),
                    Some(global.clone()),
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
            assert_eq!(global.available_permits(), 0);
            assert_eq!(extra.unwrap().read(&mut [0]).await.unwrap(), 0);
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
            None,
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

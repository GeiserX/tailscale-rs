//! The forwarder orchestrator: owns the listener/bind tasks and route state.

use std::sync::Arc;

use ts_netstack_smoltcp::{WakingPipeSender, netcore::Channel};

use crate::{
    all_port::{run_gated_all_ports, run_tcp_all_ports, run_udp_all_ports},
    class::RouteTable,
    dialer::RealDialer,
    flows::{FlowLimits, Flows},
    port_gate::{OpenRequests, PortGate},
    syn_gate::{Owner, Reply, SynGate, Timeouts},
    tcp::{SpliceTasks, run_tcp_port},
    udp::run_udp_port,
};

/// Which destination ports a [`Forwarder`] forwards for advertised routes.
///
/// # All-port parity vs smoltcp 0.13.1
///
/// Go `tsnet`'s gVisor forwarders demultiplex *every* destination port through a single accept
/// hook. smoltcp 0.13.1 has no such hook (see the crate-level docs for the exact source
/// references): a SYN to a port with no listener is RST'd inside the iface ingress loop before
/// our code runs, and a socket can only listen/bind a *fixed* port (port 0 is rejected). So
/// there is no single-socket all-port accept, and eagerly opening 65535 listeners would make
/// every packet's accept scan `O(65535)` — unusably slow.
///
/// [`PortSpec::All`] is the closest *usable* mechanism: a raw-socket observer suppresses the
/// unmatched-SYN RST and reveals each new destination port, and a per-port any-IP listener is
/// started **on demand** for that port (the private `all_port` module). Every port is forwarded
/// through the identical accept → classify → dial chokepoint; steady-state socket count is the
/// number of *active* ports, not the full range.
#[derive(Clone, Debug)]
pub enum PortSpec {
    /// Forward only this explicit set of ports (one eager listener/bind per port).
    Ports(Vec<u16>),
    /// Forward every port via the on-demand listener manager (see [`PortSpec`] docs).
    All,
}

/// Inbound subnet-router / exit-node forwarding dataplane.
///
/// Spawns one task per configured TCP and UDP port against a *dedicated any-IP netstack*
/// channel (see crate docs for why it must be dedicated). Each task accepts inbound overlay
/// flows to any destination IP on its port, classifies them against the current route table,
/// and dials a real OS socket through the injected [`RealDialer`] — the single anti-leak
/// chokepoint.
pub struct Forwarder<D: RealDialer> {
    channel: Channel,
    dialer: Arc<D>,
    routes_tx: tokio::sync::watch::Sender<RouteTable>,
    routes_rx: tokio::sync::watch::Receiver<RouteTable>,
    tcp: PortSpec,
    udp: PortSpec,
    /// Gated all-port mode: open requests from the [`PortGate`] in front of the netstack ingress.
    gated: Option<(PortGate, OpenRequests)>,
    syn_owner: Option<Owner>,
    /// Sends a refusal to the peer. Set together with the SYN gate.
    reject: Option<Reply>,
    /// What the peers use together. The gates share it.
    flows: Flows,
}

impl<D: RealDialer> Forwarder<D> {
    /// Construct a forwarder for an explicit set of TCP and UDP ports.
    ///
    /// `channel` must address a netstack with any-IP acceptance enabled (a dedicated forwarder
    /// netstack — never the application netstack). `tcp_ports` / `udp_ports` are the ports
    /// forwarded for every advertised route (see the per-port parity note in the crate docs).
    ///
    /// This is a thin wrapper over [`Forwarder::new_with_spec`] with
    /// [`PortSpec::Ports`]; existing callers/tests keep working unchanged.
    pub fn new(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        tcp_ports: Vec<u16>,
        udp_ports: Vec<u16>,
    ) -> Self {
        Self::new_with_spec(
            channel,
            routes,
            dialer,
            PortSpec::Ports(tcp_ports),
            PortSpec::Ports(udp_ports),
        )
    }

    /// Construct a forwarder that forwards **every** TCP and UDP port for advertised routes.
    ///
    /// This is the all-port subnet-router mode (gVisor-style coverage). It still classifies
    /// every destination IP through the [`RouteTable`] and gates every flow through the
    /// configured [`RealDialer`] — an all-port exit-node flow under [`DirectDialer`] is still
    /// dropped at dial time. See [`PortSpec::All`] for the smoltcp-0.13.1 cost tradeoff.
    ///
    /// Only an IPv4 packet opens a port here. IPv6 to a port that is not open yet is refused. Use
    /// [`Forwarder::all_ports_gated`] to open ports for both families.
    ///
    /// [`DirectDialer`]: crate::DirectDialer
    pub fn all_ports(channel: Channel, routes: RouteTable, dialer: D) -> Self {
        Self::new_with_spec(channel, routes, dialer, PortSpec::All, PortSpec::All)
    }

    /// Construct a forwarder from explicit [`PortSpec`]s for TCP and UDP.
    pub fn new_with_spec(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        tcp: PortSpec,
        udp: PortSpec,
    ) -> Self {
        let (routes_tx, routes_rx) = tokio::sync::watch::channel(routes);
        Self {
            channel,
            dialer: Arc::new(dialer),
            routes_tx,
            routes_rx,
            tcp,
            udp,
            gated: None,
            syn_owner: None,
            reject: None,
            flows: Flows::default(),
        }
    }

    /// Set what the flows of all peers may use together, instead of [`FlowLimits::default`]. A flow
    /// over the limit is refused like one that cannot be dialed. One peer cannot use all of it, see
    /// [`Self::set_peer_lookup`].
    ///
    /// Without a [`SynGate`] ([`Self::syn_gate`]), a TCP connection counts only from the moment it is
    /// accepted. The netstack then holds buffers for handshakes in progress that are not in these
    /// limits, for each port up to its `tcp_listen_backlog`.
    pub fn set_flow_limits(&self, limits: FlowLimits) {
        self.flows.set_limits(limits);
    }

    /// Say which peer may send from an address, so that all addresses of a peer share its part of the
    /// [`FlowLimits`]. `lookup` gives a number that no other peer has and that the peer keeps when
    /// its key changes, or `None` if nobody may send from the address. All addresses without a peer count as one.
    ///
    /// It is called for each new flow, not for each packet, and must not block. It may answer
    /// differently later: a flow that is open stays counted for the peer that it had at the start.
    ///
    /// Without this, each source address counts as a peer. Then a peer that sends from many
    /// addresses, as a subnet router does, can use everything.
    pub fn set_peer_lookup(
        &self,
        lookup: impl Fn(std::net::IpAddr) -> Option<u64> + Send + Sync + 'static,
    ) {
        self.flows.set_peer_lookup(Arc::new(lookup));
    }

    /// Construct an all-port forwarder whose ingress goes through a [`PortGate`].
    ///
    /// `ingress` is the forwarder netstack's ingress queue. Every inbound packet must be offered
    /// to the returned gate ([`PortGate::ingress`]) instead of being written to `ingress`
    /// directly: the gate holds the first packets to a port with no listener yet and releases them
    /// once it is registered, so no SYN, DNS query or QUIC Initial is lost to a cold port. Ports,
    /// routes and dialing otherwise behave as in [`Forwarder::all_ports`].
    pub fn all_ports_gated(
        channel: Channel,
        routes: RouteTable,
        dialer: D,
        ingress: WakingPipeSender,
    ) -> (Self, PortGate) {
        let mut fwd = Self::new_with_spec(
            channel,
            routes,
            dialer,
            PortSpec::Ports(vec![]),
            PortSpec::Ports(vec![]),
        );
        let (gate, requests) = PortGate::new(ingress, fwd.flows.clone());
        fwd.gated = Some((gate.clone(), requests));
        (fwd, gate)
    }

    /// Enable dial-before-accept for TCP on this forwarder. Pass every
    /// inbound packet to [`SynGate::consume`] first, then send unconsumed
    /// packets to the usual port gate or ingress. `reject` sends a reset or an
    /// ICMPv6 refusal back to the peer and must not block. Use [`Self::all_ports_gated`] for
    /// on-demand listeners, so the first released SYN reaches a ready socket.
    ///
    /// `reject` also carries the ICMP echo replies of relayed subnet pings. Use
    /// [`Self::syn_gate_with_ping_replies`] to send those through their own callback.
    pub fn syn_gate(
        &mut self,
        ingress: WakingPipeSender,
        reject: impl Fn(Vec<u8>) + Send + Sync + 'static,
    ) -> SynGate {
        let reject: Reply = Arc::new(reject);
        let ping_reply = reject.clone();
        self.syn_gate_inner(ingress, reject, ping_reply)
    }

    /// [`Self::syn_gate`], with the ICMP echo replies of relayed subnet pings sent through
    /// `ping_reply` instead of `reject`. A reset answers a refusal and a caller may rate-limit it;
    /// an echo reply answers a ping that succeeded. Both callbacks must not block.
    pub fn syn_gate_with_ping_replies(
        &mut self,
        ingress: WakingPipeSender,
        reject: impl Fn(Vec<u8>) + Send + Sync + 'static,
        ping_reply: impl Fn(Vec<u8>) + Send + Sync + 'static,
    ) -> SynGate {
        self.syn_gate_inner(ingress, Arc::new(reject), Arc::new(ping_reply))
    }

    fn syn_gate_inner(
        &mut self,
        ingress: WakingPipeSender,
        reject: Reply,
        ping_reply: Reply,
    ) -> SynGate {
        if matches!(self.tcp, PortSpec::All) {
            // A raw observer depends on a SYN retransmit. The SYN gate
            // suppresses duplicates, so use on-demand TCP listeners instead.
            self.gated = Some(PortGate::new(ingress.clone(), self.flows.clone()));
            self.tcp = PortSpec::Ports(vec![]);
        }
        self.reject = Some(reject.clone());
        let owner = self.syn_owner.get_or_insert_with(Owner::default);
        let gate = self.gated.as_ref().map(|(gate, _)| gate.clone());
        owner.gate_with_ping_replies(
            self.dialer.clone(),
            self.routes_rx.clone(),
            &self.tcp,
            gate,
            ingress,
            reject,
            ping_reply,
            self.flows.clone(),
            Timeouts::default(),
        )
    }

    /// A handle for updating the advertised route table while the forwarder runs.
    ///
    /// An open flow ends when no advertised route covers its destination any more. A TCP connection is
    /// reset.
    pub fn route_updater(&self) -> RouteUpdater {
        RouteUpdater {
            tx: self.routes_tx.clone(),
        }
    }

    /// Take the routes from `updater` instead of the table of the constructor. Call it before
    /// [`Self::syn_gate`] and [`Self::run`].
    pub fn set_route_updater(&mut self, updater: &RouteUpdater) {
        self.routes_tx = updater.tx.clone();
        self.routes_rx = updater.tx.subscribe();
    }

    /// Run the forwarder.
    ///
    /// For [`PortSpec::Ports`] this spawns one eager listener/bind task per configured port.
    /// For [`PortSpec::All`] it spawns the on-demand all-port manager (the private `all_port` module),
    /// which lazily starts a per-port listener the first time a flow to that port is seen.
    ///
    /// Returns when any spawned task exits (which only happens if the netstack channel closes),
    /// propagating its error.
    pub async fn run(self) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
        if let Some(owner) = &self.syn_owner {
            let listeners = owner.listeners(self.dialer.clone());
            self.run_ports(listeners).await
        } else {
            let dialer = self.dialer.clone();
            self.run_ports(dialer).await
        }
    }

    async fn run_ports<L: RealDialer>(
        self,
        dialer: Arc<L>,
    ) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
        let mut tasks = tokio::task::JoinSet::new();
        let splices = SpliceTasks::default();

        if let Some((gate, requests)) = self.gated {
            let channel = self.channel.clone();
            let routes = self.routes_rx.clone();
            let dialer = dialer.clone();
            let splices = splices.spawner();
            let reject = self.reject.clone();
            let flows = self.flows.clone();
            tasks.spawn(async move {
                run_gated_all_ports(
                    channel, routes, dialer, gate, requests, splices, reject, flows,
                )
                .await
            });
        }

        match self.tcp {
            PortSpec::Ports(ports) => {
                for port in ports {
                    let channel = self.channel.clone();
                    let routes = self.routes_rx.clone();
                    let dialer = dialer.clone();
                    let splices = splices.spawner();
                    let flows = self.flows.clone();
                    tasks.spawn(async move {
                        run_tcp_port(channel, port, routes, dialer, flows, None, splices).await
                    });
                }
            }
            PortSpec::All => {
                let channel = self.channel.clone();
                let routes = self.routes_rx.clone();
                let dialer = dialer.clone();
                let splices = splices.spawner();
                let flows = self.flows.clone();
                tasks.spawn(async move {
                    run_tcp_all_ports(channel, routes, dialer, splices, flows).await
                });
            }
        }

        match self.udp {
            PortSpec::Ports(ports) => {
                for port in ports {
                    let channel = self.channel.clone();
                    let routes = self.routes_rx.clone();
                    let dialer = dialer.clone();
                    let reject = self.reject.clone();
                    let flows = self.flows.clone();
                    tasks.spawn(async move {
                        run_udp_port(channel, port, routes, dialer, flows, reject, None, None).await
                    });
                }
            }
            PortSpec::All => {
                let channel = self.channel.clone();
                let routes = self.routes_rx.clone();
                let dialer = dialer.clone();
                let reject = self.reject.clone();
                let flows = self.flows.clone();
                tasks.spawn(async move {
                    run_udp_all_ports(channel, routes, dialer, reject, flows).await
                });
            }
        }

        // Keep the route sender alive for the lifetime of the run so receivers don't see the
        // channel close while tasks are live.
        let _routes_tx = self.routes_tx;

        // Drain tasks as they finish. A per-port/manager task only returns when the netstack
        // channel closes (returning its error), so the *first* clean return is treated as
        // shutdown and propagated. A `JoinError` (a per-port task panicked or was cancelled)
        // must NOT collapse the whole forwarder: it is logged at ERROR and we keep draining the
        // remaining tasks so the rest of the forwarding plane stays up.
        while let Some(res) = tasks.join_next().await {
            match res {
                Ok(task_result) => return task_result,
                Err(join_err) => {
                    tracing::error!(
                        error = %join_err,
                        "forwarder task failed (panic/cancel); continuing with remaining tasks"
                    );
                    // Continue draining; one dead flow/port task must not kill all forwarding.
                }
            }
        }

        Ok(())
    }
}

/// Handle to update a running [`Forwarder`]'s advertised routes.
#[derive(Clone)]
pub struct RouteUpdater {
    tx: tokio::sync::watch::Sender<RouteTable>,
}

impl RouteUpdater {
    /// A handle for a forwarder that does not exist yet, see [`Forwarder::set_route_updater`].
    pub fn new(routes: RouteTable) -> Self {
        Self {
            tx: tokio::sync::watch::Sender::new(routes),
        }
    }

    /// Whether the node offers to be an exit node now ([`RouteTable::offers_exit_node`]).
    pub fn offers_exit_node(&self) -> bool {
        self.tx.borrow().offers_exit_node()
    }

    /// Replace the advertised route table. Open flows that it does not cover end.
    pub fn update(&self, routes: RouteTable) {
        self.tx.send_replace(routes);
    }

    /// The route table that newly accepted flows see.
    pub fn current(&self) -> RouteTable {
        self.tx.borrow().clone()
    }
}

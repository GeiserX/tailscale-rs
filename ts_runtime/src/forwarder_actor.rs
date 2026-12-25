//! Owns the inbound subnet-router / exit-node forwarder and its dedicated any-IP netstack.
//!
//! The forwarder netstack is *separate* from the application netstack ([`NetstackActor`]): it has
//! any-IP acceptance enabled so it captures inbound overlay flows addressed to destinations this
//! node does not own (the advertised subnet routes / exit-node default route), and splices them to
//! real OS sockets via [`ts_forwarder`]. Routing of inbound packets to this netstack's transport is
//! done in [`route_updater`](crate::route_updater): advertised prefixes resolve to this transport,
//! the node's own addresses to the application transport.
//!
//! [`NetstackActor`]: crate::netstack_actor::NetstackActor

use std::{
    net::IpAddr,
    sync::{Arc, RwLock},
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use netstack::{
    HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::task::JoinSet;
use ts_bart::RoutingTable;
use ts_forwarder::{
    Admit, DirectDialer, ExitDnsDialer, FlowLimits, Forwarder, HostExitDialer, PortGate,
    ProxyExitDialer, RealDialer, RouteTable, RouteUpdater, SynGate,
};
use ts_transport::PeerId;

use crate::{
    Error,
    dataplane::{OverlayFromDataplane, OverlayToDataplane},
    env::Env,
    peer_tracker::PeerDb,
    src_filter::SourceFilterState,
};

pub struct ForwarderActor {
    joinset: JoinSet<()>,
    channel: Channel,
    /// Live handle to swap the forwarder's accept/dial route table at runtime (a
    /// `set_advertise_routes`). New flows see the new set; in-flight flows keep their classification.
    route_updater: RouteUpdater,
    owners: SourceOwners,
}

/// The table by which the dataplane checks which peer may send from an address, and those peers.
/// The forwarder counts flows by the control ID of the node, because a new key makes the node another
/// peer while its flows are open. Each network map replaces both at once, and nobody holds the lock for longer than one
/// lookup.
type SourceOwners = Arc<RwLock<(Arc<ts_bart::Table<PeerId>>, Arc<PeerDb>)>>;

fn owner_of(owners: &SourceOwners, source: IpAddr) -> Option<u64> {
    let owners = owners.read().unwrap_or_else(|e| e.into_inner());
    let (table, peers) = &*owners;
    let node = peers.peers().get(table.lookup(source)?)?;
    Some(node.id.cast_unsigned())
}

/// Build a [`Forwarder`] with the given dialer and spawn its run loop onto `joinset`.
///
/// Generic over the concrete [`RealDialer`] so the fail-closed [`DirectDialer`] and the opt-in
/// [`HostExitDialer`] share one run-loop body — only the dialer type differs, so the two gate arms
/// can't drift. When `all_ports` is set the explicit `tcp_ports`/`udp_ports` sets are ignored and
/// the forwarder runs in gated all-port mode, returning the [`PortGate`] every inbound packet
/// must be offered to (instead of writing it to `ingress`); otherwise it forwards exactly the
/// configured port sets.
#[allow(clippy::too_many_arguments)]
fn spawn_forwarder<D: RealDialer>(
    joinset: &mut JoinSet<()>,
    channel: Channel,
    routes: RouteTable,
    dialer: D,
    all_ports: bool,
    tcp_ports: Vec<u16>,
    udp_ports: Vec<u16>,
    ingress: netstack::WakingPipeSender,
    replies: OverlayToDataplane,
    budget: SharedRejectBudget,
    limits: FlowLimits,
    owners: SourceOwners,
) -> (RouteUpdater, SynGate, Option<PortGate>) {
    let (mut forwarder, gate) = match forwarder_mode(all_ports) {
        ForwarderMode::AllPorts => {
            let (f, g) = Forwarder::all_ports_gated(channel, routes, dialer, ingress.clone());
            (f, Some(g))
        }
        ForwarderMode::Ports => (
            Forwarder::new(channel, routes, dialer, tcp_ports, udp_ports),
            None,
        ),
    };
    forwarder.set_flow_limits(limits);
    forwarder.set_peer_lookup(move |source| owner_of(&owners, source));
    let syn_gate = forwarder.syn_gate_with_ping_replies(
        ingress,
        rejection_sender(replies.clone(), budget),
        ping_reply_sender(replies),
    );
    // Grab the live route-update handle BEFORE `run()` consumes the forwarder, so the actor can
    // push a new `RouteTable` (a runtime `set_advertise_routes`) onto the running forwarder. New
    // flows pick up the change; in-flight flows keep their classification.
    let route_updater = forwarder.route_updater();
    joinset.spawn(async move {
        if let Err(e) = forwarder.run().await {
            tracing::error!(error = %e, "forwarder run loop exited");
        }
    });
    (route_updater, syn_gate, gate)
}

/// The callback that sends the TCP reset for a refused SYN and the ICMPv6 error for a refused IPv6
/// packet. They skip the bounded netstack ingress, so they draw from a budget. Over budget the
/// packet is still consumed, just not answered.
fn rejection_sender(
    replies: OverlayToDataplane,
    budget: SharedRejectBudget,
) -> impl Fn(Vec<u8>) + Send + Sync + 'static {
    move |packet| {
        if budget.take() {
            send_reply(&replies, packet, "rejection");
        }
    }
}

/// The callback that sends the ICMP echo reply of a relayed subnet ping. It does not draw from
/// the rejection budget: the reply answers a ping the host really made, and Go injects it with no
/// rate limit (wgengine/netstack/netstack.go:1466-1480). The relay already bounds concurrent pings.
fn ping_reply_sender(replies: OverlayToDataplane) -> impl Fn(Vec<u8>) + Send + Sync + 'static {
    move |packet| send_reply(&replies, packet, "ICMP echo reply")
}

/// Queue one forwarder-made packet for the dataplane without blocking; `what` names it in the log
/// when it is dropped.
fn send_reply(replies: &OverlayToDataplane, packet: Vec<u8>, what: &str) {
    match replies.try_send(vec![packet.into()]) {
        Ok(()) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            tracing::debug!("dataplane input full; {what} dropped");
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            tracing::debug!("dataplane gone; {what} not sent");
        }
    }
}

/// Token bucket for rejections (TCP RST / ICMPv6) the forwarder sends back to peers:
/// [`RejectBudget::PER_SEC`] per second, bursting to the same.
struct RejectBudget {
    tokens: f64,
    last: std::time::Instant,
}

impl RejectBudget {
    const PER_SEC: f64 = 1000.0;

    fn new() -> Self {
        Self {
            tokens: Self::PER_SEC,
            last: std::time::Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = std::time::Instant::now();
        let refill = now.duration_since(self.last).as_secs_f64() * Self::PER_SEC;
        self.tokens = (self.tokens + refill).min(Self::PER_SEC);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// One [`RejectBudget`] shared by every rejection path of a forwarder, so mixed traffic cannot
/// double the allowance.
#[derive(Clone)]
struct SharedRejectBudget(std::sync::Arc<std::sync::Mutex<RejectBudget>>);

impl SharedRejectBudget {
    fn new() -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(
            RejectBudget::new(),
        )))
    }

    fn take(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Which concrete dialer the forwarder is wired with — the anti-leak gate's only output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialerChoice {
    /// Fail-closed default: structurally refuses exit-node egress.
    Direct,
    /// Explicit opt-in: egresses exit-node flows via this host's real IP.
    HostExit,
    /// Explicit opt-in: egresses exit-node flows through an upstream proxy (fails closed).
    Proxy,
}

/// Pure selection of the forwarder dialer from the `forward_exit_egress` gate and whether an exit
/// proxy is configured, factored out of `on_start` so it can be unit-tested without a netstack.
///
/// - exit egress off => fail-closed `DirectDialer` (a proxy config is ignored unless egress is on).
/// - exit egress on, proxy configured => `ProxyExitDialer` (egress via the proxy IP, fail-closed).
/// - exit egress on, no proxy => `HostExitDialer` (egress via this host's real IP).
fn dialer_choice(forward_exit_egress: bool, has_exit_proxy: bool) -> DialerChoice {
    match (forward_exit_egress, has_exit_proxy) {
        (false, _) => DialerChoice::Direct,
        (true, true) => DialerChoice::Proxy,
        (true, false) => DialerChoice::HostExit,
    }
}

/// Whether the forwarder runs in all-port mode or forwards an explicit port set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwarderMode {
    /// All TCP/UDP ports per advertised route (gated on-demand listeners).
    AllPorts,
    /// Exactly the configured TCP/UDP port sets.
    Ports,
}

/// Pure selection of the forwarder port mode from the `forward_all_ports` flag. All-port mode is
/// chosen iff (and only iff) `forward_all_ports` is set; otherwise the explicit port sets.
fn forwarder_mode(forward_all_ports: bool) -> ForwarderMode {
    if forward_all_ports {
        ForwarderMode::AllPorts
    } else {
        ForwarderMode::Ports
    }
}

impl kameo::Actor for ForwarderActor {
    type Args = (
        Env,
        netstack::netcore::Config,
        // `Config::forward_memory`.
        Option<usize>,
        OverlayToDataplane,
        OverlayFromDataplane,
    );
    type Error = Error;

    async fn on_start(
        (env, config, forward_memory, netstack_up, netstack_down): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        // Before the first network map: whoever publishes the table starts after this.
        env.subscribe::<SourceFilterState>(&slf).await?;
        let owners = SourceOwners::default();
        let limits = crate::forwarder_limits::flow_limits(&config, forward_memory);
        let max_batch_bytes = crate::netstack_actor::EGRESS_BATCH.saturating_mul(config.mtu);
        let (
            mut netstack,
            netstack::WakingPipe {
                rx: netstack_down_rx,
                tx: netstack_down_tx,
            },
        ) = crate::netstack_actor::piped_ingress_bounded(config);
        let channel = netstack.command_channel();

        let mut joinset = JoinSet::new();

        joinset.spawn(async move {
            netstack.run_tokio().await;
        });

        // Pump packets emitted by the forwarder netstack down into the dataplane (out the overlay).
        let replies = netstack_up.clone();
        joinset.spawn(crate::netstack_actor::pump_egress(
            netstack_down_rx,
            netstack_up,
            max_batch_bytes,
            "forwarder",
        ));

        // Enable any-IP acceptance BEFORE the forwarder starts accepting, so the first inbound flow
        // to a foreign destination is captured rather than rejected. This is the dedicated forwarder
        // netstack; never the application netstack (see `SetAnyIp` safety constraints). The netstack
        // run loop is already spawned above, so this round-trips. A failure here means the freshly
        // spawned netstack channel is already gone — a fatal startup error.
        if let Err(e) = channel.set_any_ip(true).await {
            tracing::error!(error = %e, "enabling any-IP on forwarder netstack");
            return Err(Error {
                kind: crate::ErrorKind::ActorGone,
                message_ty: None,
                target_actor: None,
            });
        }

        // The forwarder dials precisely the prefixes we advertise (advertise == forward). The dialer
        // is the single anti-leak chokepoint, selected here by the `forward_exit_egress` gate plus
        // whether an upstream exit proxy is configured:
        //
        // - `DirectDialer` (default, fail-closed): dials real sockets for subnet routes and
        //   *structurally refuses* exit-node egress, so a 0.0.0.0/0 or ::/0 flow routed to this
        //   netstack is refused at dial time, never leaked out our real IP.
        // - `HostExitDialer` (explicit opt-in, no proxy configured): also egresses exit-node flows
        //   via this host's real IP. Chosen only when the operator set `forward_exit_egress`, which
        //   is an auditable, deliberate act (see its config docs).
        // - `ProxyExitDialer` (explicit opt-in, exit proxy configured): egresses exit-node flows
        //   through the configured upstream proxy (e.g. a residential proxy), so the node's real
        //   origin IP never leaves. Fails closed — any proxy connect/handshake failure drops the
        //   flow rather than falling back to a direct host-IP dial.
        //
        // The dialers are distinct concrete types (`Forwarder<D>` is generic), so we branch on the
        // gate to pick the dialer but funnel all arms through one `spawn_forwarder` helper — the
        // run-loop body lives in exactly one place so the fail-closed and opt-in arms can't drift.
        let routes = RouteTable::new(env.forward_routes.iter().copied());
        let all_ports = env.forward_all_ports;
        let tcp_ports = env.forward_tcp_ports.as_ref().clone();
        let udp_ports = env.forward_udp_ports.as_ref().clone();
        let n_routes = env.forward_routes.len();
        let n_tcp_ports = tcp_ports.len();
        let n_udp_ports = udp_ports.len();

        let choice = dialer_choice(env.forward_exit_egress, env.exit_proxy.is_some());
        let reject_budget = SharedRejectBudget::new();
        let (route_updater, syn_gate, gate) = match choice {
            DialerChoice::Proxy => {
                // `dialer_choice` returns `Proxy` only when `exit_proxy.is_some()`, so this clone
                // is always present; expressed as an expect so a future gate change can't silently
                // fall through to a direct dial (which would leak the real IP).
                let proxy_config = env
                    .exit_proxy
                    .clone()
                    .expect("dialer_choice returned Proxy without an exit proxy configured");
                spawn_forwarder(
                    &mut joinset,
                    channel.clone(),
                    routes,
                    ProxyExitDialer::new(proxy_config),
                    all_ports,
                    tcp_ports,
                    udp_ports,
                    netstack_down_tx.clone(),
                    replies,
                    reject_budget,
                    limits,
                    owners.clone(),
                )
            }
            DialerChoice::HostExit => spawn_forwarder(
                &mut joinset,
                channel.clone(),
                routes,
                ExitDnsDialer::with_resolver(HostExitDialer, env.exit_host_resolver()),
                all_ports,
                tcp_ports,
                udp_ports,
                netstack_down_tx.clone(),
                replies,
                reject_budget,
                limits,
                owners.clone(),
            ),
            DialerChoice::Direct => spawn_forwarder(
                &mut joinset,
                channel.clone(),
                routes,
                DirectDialer,
                all_ports,
                tcp_ports,
                udp_ports,
                netstack_down_tx.clone(),
                replies,
                reject_budget,
                limits,
                owners.clone(),
            ),
        };

        // Pump packets the dataplane routed to this transport up into the forwarder netstack,
        // dropping what its bounded ingress queue has no room for. In all-port mode they go through
        // the port gate.
        joinset.spawn(async move {
            let batching = ts_netstack_smoltcp::netcore::experiment::enabled(
                ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
            );
            let pass = |b: &[u8]| {
                if batching {
                    netstack_down_tx.try_send_deferred(b)
                } else {
                    netstack_down_tx.try_send(b)
                }
            };
            let admit = |b: &[u8]| {
                if syn_gate.consume(b) {
                    return true;
                }
                match &gate {
                    Some(gate) => {
                        (if batching {
                            gate.ingress_with(b, pass)
                        } else {
                            gate.ingress(b)
                        }) != Admit::Dropped
                    }
                    None => pass(b),
                }
            };
            crate::netstack_actor::pump_ingress_with_batch_wake(
                netstack_down,
                admit,
                || {
                    if batching {
                        netstack_down_tx.notify_receive();
                    }
                },
                "forwarder",
                batching,
            )
            .await;

            tracing::warn!("forwarder netstack uplink shut down!");
        });

        tracing::debug!(
            n_routes,
            n_tcp_ports,
            n_udp_ports,
            all_ports,
            exit_egress = env.forward_exit_egress,
            exit_proxy = env.exit_proxy.is_some(),
            exit_node_dns = ?*env.exit_host_resolver().borrow(),
            dialer = ?choice,
            "forwarder started"
        );

        Ok(Self {
            joinset,
            channel,
            route_updater,
            owners,
        })
    }

    /// The forwarder's tasks own the connections it dialed.
    async fn on_stop(
        &mut self,
        _: kameo::actor::WeakActorRef<Self>,
        _: kameo::error::ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.joinset.shutdown().await;
        Ok(())
    }
}

#[kameo::messages]
impl ForwarderActor {
    #[message]
    pub fn get_channel(&self) -> (Channel,) {
        (self.channel.clone(),)
    }

    /// Replace the forwarder's accept/dial route table with `routes` (a runtime
    /// `set_advertise_routes`). New flows are classified against the new set; in-flight flows keep
    /// their existing classification. The local half of advertising routes — paired with the wire
    /// half (re-advertising `Hostinfo.RoutableIPs` to control) so the node both forwards and is
    /// granted exactly the prefixes it advertises.
    #[message]
    pub fn update_routes(&self, routes: Vec<ipnet::IpNet>) {
        self.route_updater.update(RouteTable::new(routes));
    }
}

impl Message<SourceFilterState> for ForwarderActor {
    type Reply = ();

    async fn handle(&mut self, msg: SourceFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        let mut owners = self.owners.write().unwrap_or_else(|e| e.into_inner());
        let old = std::mem::replace(&mut *owners, (msg.0, msg.1));
        drop(owners);
        // After the lock, because it can be large.
        drop(old);
    }
}

/// Reads the prefixes that the running forwarder accepts.
#[cfg(test)]
pub(crate) struct InstalledRoutes;

#[cfg(test)]
impl kameo::message::Message<InstalledRoutes> for ForwarderActor {
    type Reply = Vec<ipnet::IpNet>;

    async fn handle(
        &mut self,
        _msg: InstalledRoutes,
        _ctx: &mut kameo::message::Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.route_updater.current().prefixes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    /// The rejection budget allows a burst of `PER_SEC`, then refuses until it refills.
    #[test]
    fn reject_budget_caps_burst() {
        let mut b = super::RejectBudget::new();
        let allowed = (0..3000).filter(|_| b.take()).count();
        assert!((1000..1010).contains(&allowed), "allowed {allowed}");
    }

    /// Clones share one bucket: two rejection paths together get one burst.
    #[test]
    fn shared_reject_budget_is_one_bucket() {
        let syn = super::SharedRejectBudget::new();
        let ipv6 = syn.clone();
        let allowed = (0..1500)
            .filter(|_| syn.take())
            .chain((0..1500).filter(|_| ipv6.take()))
            .count();
        assert!((1000..1010).contains(&allowed), "allowed {allowed}");
    }

    use super::*;
    use crate::env::ForwarderConfig;

    /// An ICMP echo reply is sent even when the rejection budget is spent. Before the split, echo replies went through the reset callback, shared
    /// its budget and were logged as "TCP rejection dropped".
    #[tokio::test]
    async fn ping_replies_skip_the_rejection_budget() {
        let (up, mut rx) = crate::dataplane::OverlayToDataplane::for_test(
            crate::dataplane::DatapathActivity::new(),
        );
        // Spent far beyond what the test's run time could refill.
        let budget = SharedRejectBudget(std::sync::Arc::new(std::sync::Mutex::new(RejectBudget {
            tokens: -1.0e9,
            last: std::time::Instant::now(),
        })));
        let reset = rejection_sender(up.clone(), budget.clone());
        let pong = ping_reply_sender(up);

        reset(vec![1]);
        assert!(rx.try_recv().is_err(), "a reset over budget is not sent");
        pong(vec![2]);
        let sent = rx.try_recv().expect("the echo reply is sent over budget");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].as_ref(), &[2]);
    }

    /// Build a `ForwarderConfig` toggling only the two gate bools (the historically swap-prone
    /// adjacent params), leaving everything else fail-closed/empty.
    fn cfg(forward_all_ports: bool, forward_exit_egress: bool) -> ForwarderConfig {
        ForwarderConfig {
            accept_routes: false,
            accept_dns: true,
            exit_node: None,
            exit_node_allow_lan_access: false,
            forward_routes: vec![],
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports,
            forward_exit_egress,
            block_incoming: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            taildrop_dir: None,
            enable_ipv6: false,
            wireguard_listen_port: None,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
            ingress_active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn proxy_cfg() -> ts_forwarder::ProxyConfig {
        ts_forwarder::ProxyConfig {
            addr: "203.0.113.7:1080".parse().unwrap(),
            scheme: ts_forwarder::ProxyScheme::Socks5,
            auth: None,
        }
    }

    #[test]
    fn host_exit_dialer_iff_forward_exit_egress() {
        // Fail-closed default: no exit egress => the direct (refusing) dialer.
        assert_eq!(
            dialer_choice(cfg(false, false).forward_exit_egress, false),
            DialerChoice::Direct
        );
        // Opt-in: exit egress, no proxy => the host-exit dialer that egresses via the real IP.
        assert_eq!(
            dialer_choice(cfg(false, true).forward_exit_egress, false),
            DialerChoice::HostExit
        );
        // The all-ports flag is orthogonal: it must not affect the dialer gate.
        assert_eq!(
            dialer_choice(cfg(true, false).forward_exit_egress, false),
            DialerChoice::Direct
        );
        assert_eq!(
            dialer_choice(cfg(true, true).forward_exit_egress, false),
            DialerChoice::HostExit
        );
    }

    #[test]
    fn proxy_dialer_iff_exit_egress_and_proxy_configured() {
        // Exit egress on + proxy configured => proxy dialer (egress via the proxy IP).
        assert_eq!(
            dialer_choice(cfg(false, true).forward_exit_egress, true),
            DialerChoice::Proxy
        );
        // A configured proxy with exit egress OFF must NOT enable proxy egress — fail-closed wins,
        // so the real IP can never leak just because a proxy happens to be configured.
        assert_eq!(
            dialer_choice(cfg(false, false).forward_exit_egress, true),
            DialerChoice::Direct
        );
        // Exit egress on, no proxy => host-exit (real IP), proxy dialer only when one is set.
        assert_eq!(
            dialer_choice(cfg(false, true).forward_exit_egress, false),
            DialerChoice::HostExit
        );
    }

    #[test]
    fn exit_proxy_converts_through_control_config() {
        // The transport-only ts_control type round-trips into the ts_forwarder dialer config via
        // ForwarderConfig::from_control_config (the only place ts_control<->ts_forwarder cross).
        let control = ts_control::Config {
            forward_exit_egress: true,
            exit_proxy: Some(ts_control::ExitProxyConfig {
                addr: "198.51.100.9:8080".parse().unwrap(),
                scheme: ts_control::ExitProxyScheme::HttpConnect,
                auth: Some(("user".to_owned(), "pass".to_owned())),
            }),
            ..Default::default()
        };

        let fwd = ForwarderConfig::from_control_config(&control);
        // It selects the proxy dialer.
        assert_eq!(
            dialer_choice(fwd.forward_exit_egress, fwd.exit_proxy.is_some()),
            DialerChoice::Proxy
        );
        let proxy = fwd.exit_proxy.expect("proxy threaded through");
        assert_eq!(proxy.addr, "198.51.100.9:8080".parse().unwrap());
        assert_eq!(proxy.scheme, ts_forwarder::ProxyScheme::HttpConnect);
        assert_eq!(proxy.auth, Some(("user".to_owned(), "pass".to_owned())));
    }

    #[test]
    fn exit_proxy_absent_when_unconfigured() {
        let control = ts_control::Config::default();
        let fwd = ForwarderConfig::from_control_config(&control);
        assert!(fwd.exit_proxy.is_none());
        // Touch the helper constructor so it's covered and the unused-fn lint stays quiet.
        let cfg = proxy_cfg();
        assert_eq!(cfg.scheme, ts_forwarder::ProxyScheme::Socks5);
    }

    #[test]
    fn all_ports_mode_iff_forward_all_ports() {
        assert_eq!(
            forwarder_mode(cfg(false, false).forward_all_ports),
            ForwarderMode::Ports
        );
        assert_eq!(
            forwarder_mode(cfg(true, false).forward_all_ports),
            ForwarderMode::AllPorts
        );
        // Orthogonal to the exit-egress gate.
        assert_eq!(
            forwarder_mode(cfg(false, true).forward_all_ports),
            ForwarderMode::Ports
        );
        assert_eq!(
            forwarder_mode(cfg(true, true).forward_all_ports),
            ForwarderMode::AllPorts
        );
    }

    /// Minimal IPv6 TCP SYN (40-byte IPv6 header + 20-byte TCP header) with valid checksum.
    fn ipv6_syn(to: core::net::SocketAddrV6) -> Vec<u8> {
        ipv6_syn_from("fd7a:115c:a1e0::1".parse().unwrap(), to)
    }

    fn ipv6_syn_from(src: core::net::Ipv6Addr, to: core::net::SocketAddrV6) -> Vec<u8> {
        let dst = *to.ip();
        let mut v6_syn = vec![0u8; 60];
        v6_syn[0] = 0x60; // version 6
        v6_syn[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload len
        v6_syn[6] = 6; // TCP
        v6_syn[7] = 64; // hop limit
        v6_syn[8..24].copy_from_slice(&src.octets());
        v6_syn[24..40].copy_from_slice(&dst.octets());
        {
            let mut tcp =
                netstack::netcore::smoltcp::wire::TcpPacket::new_unchecked(&mut v6_syn[40..]);
            tcp.set_src_port(12345);
            tcp.set_dst_port(to.port());
            tcp.set_header_len(20);
            tcp.set_syn(true);
            tcp.fill_checksum(&src.into(), &dst.into());
        }
        v6_syn
    }

    /// The forwarder accepts an IPv6 connection to an advertised subnet, after it reached the real
    /// destination. `enable_ipv6` is off: it says nothing about forwarded traffic.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ipv6_subnet_connection_is_forwarded() {
        use kameo::actor::Spawn as _;
        use netstack::netcore::smoltcp::wire::{Ipv6Packet, TcpPacket};

        let backend = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let std::net::SocketAddr::V6(to) = backend.local_addr().unwrap() else {
            unreachable!()
        };
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            ForwarderConfig {
                forward_routes: vec!["::1/128".parse().unwrap()],
                ..cfg(true, false)
            },
        );
        let (up, mut rx) = crate::dataplane::OverlayToDataplane::for_test(
            crate::dataplane::DatapathActivity::new(),
        );
        let (down_tx, down_rx) = tokio::sync::mpsc::unbounded_channel();
        let forwarder = ForwarderActor::spawn((env, Default::default(), None, up, down_rx));
        down_tx
            .send(vec![ts_packet::PacketMut::from(ipv6_syn(to))])
            .unwrap();

        let limit = std::time::Duration::from_secs(10);
        let answer = tokio::time::timeout(limit, rx.recv())
            .await
            .expect("the SYN was swallowed")
            .unwrap();
        let ip = Ipv6Packet::new_checked(answer[0].as_ref()).unwrap();
        assert_eq!(ip.src_addr(), *to.ip());
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn() && tcp.ack(), "expected SYN|ACK, got {tcp}");
        tokio::time::timeout(limit, backend.accept())
            .await
            .expect("the destination was not dialed")
            .unwrap();
        forwarder.kill();
    }

    /// `Config::forward_memory` reaches the running forwarder: without room for a connection, it
    /// refuses one and does not dial.
    #[tokio::test]
    async fn forward_memory_limits_the_running_forwarder() {
        use kameo::actor::Spawn as _;
        use netstack::netcore::smoltcp::wire::{Ipv6Packet, TcpPacket};

        let backend = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let std::net::SocketAddr::V6(to) = backend.local_addr().unwrap() else {
            unreachable!()
        };
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            ForwarderConfig {
                forward_routes: vec!["::1/128".parse().unwrap()],
                ..cfg(true, false)
            },
        );
        let (up, mut rx) = crate::dataplane::OverlayToDataplane::for_test(
            crate::dataplane::DatapathActivity::new(),
        );
        let (down_tx, down_rx) = tokio::sync::mpsc::unbounded_channel();
        let forwarder = ForwarderActor::spawn((env, Default::default(), Some(1), up, down_rx));
        down_tx
            .send(vec![ts_packet::PacketMut::from(ipv6_syn(to))])
            .unwrap();
        let answer = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
            .await
            .expect("the SYN was swallowed")
            .unwrap();
        let ip = Ipv6Packet::new_checked(answer[0].as_ref()).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.rst(), "expected a reset, got {tcp}");
        forwarder.kill();
    }

    /// A forwarder with room for 9 TCP connections, of which a peer that is alone gets 6.
    struct SmallForwarder {
        env: Env,
        forwarder: kameo::actor::ActorRef<ForwarderActor>,
        down: tokio::sync::mpsc::UnboundedSender<Vec<ts_packet::PacketMut>>,
        up: tokio::sync::mpsc::Receiver<Vec<ts_packet::PacketMut>>,
        backend: tokio::net::TcpListener,
        _shutdown: tokio::sync::watch::Sender<bool>,
    }

    impl SmallForwarder {
        async fn new() -> Self {
            use kameo::actor::Spawn as _;

            let backend = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
            let port = backend.local_addr().unwrap().port();
            let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
            let env = Env::new(
                ts_keys::NodeState::generate(),
                shutdown_rx,
                ForwarderConfig {
                    forward_routes: vec!["::1/128".parse().unwrap()],
                    forward_tcp_ports: vec![port],
                    ..cfg(false, false)
                },
            );
            let (replies, up) = crate::dataplane::OverlayToDataplane::for_test(
                crate::dataplane::DatapathActivity::new(),
            );
            let (down, down_rx) = tokio::sync::mpsc::unbounded_channel();
            let memory = Some(9 * (512 << 10));
            let args = (env.clone(), Default::default(), memory, replies, down_rx);
            let forwarder = ForwarderActor::spawn(args);
            forwarder.ask(GetChannel).await.unwrap();
            Self {
                env,
                forwarder,
                down,
                up,
                backend,
                _shutdown,
            }
        }

        /// Returns when the forwarder has these peers.
        async fn publish(&self, peers: &crate::peer_tracker::PeerDb) {
            use crate::src_filter::{SourceFilterState, source_filter};

            let filter = source_filter(peers, true, None);
            let state = SourceFilterState(filter.into(), peers.clone().into());
            self.env.publish(state).await.unwrap();
            // The bus answers in order, and so does the forwarder.
            self.env
                .subscribe::<SourceFilterState>(&self.forwarder)
                .await
                .unwrap();
            self.forwarder.ask(GetChannel).await.unwrap();
        }

        /// Whether a connection from `src` is accepted.
        async fn connects(&mut self, src: &str) -> bool {
            use netstack::netcore::smoltcp::wire::{Ipv6Packet, TcpPacket};

            let std::net::SocketAddr::V6(to) = self.backend.local_addr().unwrap() else {
                unreachable!()
            };
            let src: core::net::Ipv6Addr = src.parse().unwrap();
            let syn = ts_packet::PacketMut::from(ipv6_syn_from(src, to));
            self.down.send(vec![syn]).unwrap();
            loop {
                let limit = std::time::Duration::from_secs(10);
                let answer = tokio::time::timeout(limit, self.up.recv()).await;
                let answer = answer.expect("no answer").unwrap();
                let ip = Ipv6Packet::new_checked(answer[0].as_ref()).unwrap();
                // Not a repeated SYN-ACK for an earlier one.
                if ip.dst_addr() == src {
                    return !TcpPacket::new_checked(ip.payload()).unwrap().rst();
                }
            }
        }

        /// How many connections from 20 addresses in the subnet of [`router`] are accepted.
        async fn connect_from_subnet(&mut self, first: u16) -> usize {
            let mut open = 0;
            for host in first..first + 20 {
                open += usize::from(self.connects(&format!("2001:db8::{host:x}")).await);
            }
            open
        }
    }

    /// Node 1 at `fd7a:115c:a1e0::1`, with a route for `2001:db8::/32`.
    fn router(key: u8) -> ts_control::Node {
        let mut node = plain_node(1, key);
        node.accepted_routes.push("2001:db8::/32".parse().unwrap());
        node
    }

    fn plain_node(id: i64, key: u8) -> ts_control::Node {
        use crate::peer_tracker::tka_tests::{at_addresses, peer_node};

        let node = peer_node(&format!("n{id}"), [key; 32], vec![]);
        let mut node = at_addresses(node, &[&format!("fd7a:115c:a1e0::{id:x}/128")]);
        node.id = id;
        // Without one, nobody can reach the node and it gets no routes.
        node.disco_key = Some([key; 32].into());
        node.accepted_routes = node.addresses.clone();
        node
    }

    /// A peer may send from every address of its routes. All of them together get the share of one
    /// peer, so another peer still gets a connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_subnet_router_gets_the_share_of_one_peer() {
        let mut small = SmallForwarder::new().await;
        let mut peers = crate::peer_tracker::PeerDb::default();
        peers.upsert(&router(1));
        peers.upsert(&plain_node(2, 2));
        small.publish(&peers).await;

        let open = small.connect_from_subnet(0x100).await;
        assert!(
            small.connects("fd7a:115c:a1e0::2").await,
            "one peer has all {open} connections"
        );
        assert_eq!(open, 6);
        assert!(!small.connects("fd7a:115c:a1e0::1").await);
        small.forwarder.kill();
    }

    /// A node with a new key is a new peer, but its open connections still count for it. Another node
    /// has its own share.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_key_brings_no_second_share() {
        let mut small = SmallForwarder::new().await;
        let mut peers = crate::peer_tracker::PeerDb::default();
        let before = peers.upsert(&router(1));
        peers.upsert(&plain_node(2, 2));
        small.publish(&peers).await;
        assert_eq!(small.connect_from_subnet(0x100).await, 6);

        assert_ne!(peers.upsert(&router(3)), before);
        small.publish(&peers).await;
        assert_eq!(small.connect_from_subnet(0x200).await, 0);
        assert!(small.connects("fd7a:115c:a1e0::2").await);
        small.forwarder.kill();
    }

    /// Inline IPv6 rejections in the forwarder ingress pump never block when the bounded
    /// dataplane input is full, and handle a closed dataplane without panicking or stalling.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ipv6_reject_never_blocks_when_dataplane_input_is_full_or_closed() {
        use kameo::actor::Spawn as _;

        let v6_syn = ipv6_syn("[2001:db8::2]:80".parse().unwrap());
        assert!(
            ts_forwarder::reject_ipv6(&v6_syn).is_some(),
            "precondition: test packet triggers an inline IPv6 rejection reply"
        );
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            ForwarderConfig::from_control_config(&ts_control::Config::default()),
        );
        let (up, rx) = crate::dataplane::OverlayToDataplane::for_test(
            crate::dataplane::DatapathActivity::new(),
        );
        // Pre-fill the single bounded slot and keep `rx` parked so the dataplane input is full.
        up.try_send(vec![ts_packet::PacketMut::from(vec![0xaa; 20])])
            .expect("filler occupies the bounded slot");

        let (down_tx, down_rx) = tokio::sync::mpsc::unbounded_channel();
        let forwarder = ForwarderActor::spawn((env, Default::default(), None, up, down_rx));

        // Feed a burst of IPv6 packets into the forwarder ingress pump while the dataplane is full.
        for _ in 0..16 {
            down_tx
                .send(vec![ts_packet::PacketMut::from(v6_syn.clone())])
                .expect("forwarder ingress open");
        }

        // The actor stays responsive and the bounded queue never grows past its single slot.
        tokio::time::timeout(std::time::Duration::from_secs(5), forwarder.ask(GetChannel))
            .await
            .expect("forwarder responds while dataplane input is full")
            .expect("actor alive");
        assert_eq!(rx.len(), 1, "bounded dataplane input stays at capacity 1");

        // Closing the dataplane input is handled separately from full and does not stall or panic.
        drop(rx);
        down_tx
            .send(vec![ts_packet::PacketMut::from(v6_syn)])
            .expect("forwarder ingress still open");
        tokio::time::timeout(std::time::Duration::from_secs(5), forwarder.ask(GetChannel))
            .await
            .expect("forwarder responds after dataplane input closes")
            .expect("actor alive");

        forwarder.kill();
    }
}

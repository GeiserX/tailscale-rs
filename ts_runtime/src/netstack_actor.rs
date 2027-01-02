//! The application netstack actor: the userspace TCP/IP stack carrying this node's own tailnet
//! traffic.
//!
//! [`NetstackActor`] pumps packets between the dataplane overlay queues and an in-process netstack,
//! and on each control update assigns the node's overlay addresses ([`overlay_addresses`]): its IPv4
//! tailnet address, the MagicDNS service IP, and any hosted VIP-service addresses.
//!
//! IPv6-off by default: the node's IPv6 overlay address (and any v6 VIP) is assigned only when
//! [`Env::enable_ipv6`] is set, keeping the default posture byte-for-byte the IPv4-only path.
//!
//! In TUN mode it carries only the sockets of this process, on the node's own addresses, and gets
//! only the packets that [`TunEndpoints`] picks for it. The kernel has the rest.

use core::net::IpAddr;
use std::sync::{Arc, OnceLock};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use netstack::{
    HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::task::JoinSet;
use ts_packet::PacketMut;

use crate::{
    Error,
    dataplane::{OverlayFromDataplane, OverlayToDataplane},
    env::Env,
    tun_endpoints::TunEndpoints,
};

mod drops;

pub struct NetstackActor {
    drop_addresses: tokio::sync::watch::Sender<drops::Addresses>,
    _joinset: JoinSet<()>,
    channel: Channel,

    /// Whether the kernel has the node's addresses, and this netstack only its sockets.
    in_tun_mode: bool,

    /// Whether IPv6 is enabled on the tailnet overlay (captured from [`Env::tailnet_ipv6`] at
    /// spawn). Gates whether the node's IPv6 overlay address is assigned to the netstack. When
    /// `false` (the default IPv4-only posture) the netstack is handed no IPv6 overlay address, so
    /// behavior is byte-for-byte the historical IPv4-only path.
    enable_ipv6: bool,
}

/// The most packets the dataplane may have queued for one netstack before further ingress is
/// dropped — the depth of the netstack's receive ring.
///
/// A peer can deliver packets faster than the single netstack task drains them. Before this bound
/// the backlog grew without limit, so an authenticated peer flooding small packets could exhaust the
/// host's memory. Now the queue sheds load the way a NIC with a full rx ring does: TCP retransmits
/// what was dropped and UDP is lossy by contract.
pub(crate) const INGRESS_QUEUE_PACKETS: usize = 4096;

/// Most packets a netstack egress pump hands the dataplane at once.
pub(crate) const EGRESS_BATCH: usize = 64;

/// The most packets a netstack's output queue holds before what the netstack emits next is
/// dropped.
///
/// Go gives each netstack outbound queue 512 slots (wgengine/netstack/netstack.go:435) and drops
/// the new packet when one is full (link_endpoint.go:67-85). Before this bound a reader that fell
/// behind (a stalled dataplane, a slow encryption path) let a netstack queue its output without
/// limit.
pub(crate) const EGRESS_QUEUE_PACKETS: usize = 512;

/// Process-wide queue-full drops, using Go's client metric name
/// (wgengine/netstack/netstack.go:508-518). The registry retains the count across stack
/// restarts. Each pipe also has its own [`netstack::WakingPipeReceiver::dropped_full`].
fn metric_outbound_queue_full_dropped() -> &'static ts_metrics::Metric {
    static M: OnceLock<&'static ts_metrics::Metric> = OnceLock::new();
    M.get_or_init(|| {
        ts_metrics::Metric::new_counter("netstack_outbound_queue_full_dropped_packets")
    })
}

fn lossy_egress(mtu: usize) -> netstack::LossyEgress {
    // Register before the first packet so zero is visible and drops never lock the registry.
    metric_outbound_queue_full_dropped();
    let mut egress = netstack::LossyEgress::new(
        EGRESS_QUEUE_PACKETS,
        EGRESS_QUEUE_PACKETS.saturating_mul(mtu),
    );
    egress.on_drop = Some(|| metric_outbound_queue_full_dropped().inc());
    egress
}

/// A packet the netstack emitted, as a [`PacketMut`]: zero-copy when the pipe's buffer is uniquely
/// owned (it always is: the pipe copies each packet in), a copy otherwise.
pub(crate) fn into_packet(buf: bytes::Bytes) -> PacketMut {
    match buf.try_into_mut() {
        Ok(owned) => owned.into(),
        Err(shared) => PacketMut::from(&shared[..]),
    }
}

/// Move packets emitted by a netstack into the bounded dataplane input queue, batching up to
/// [`EGRESS_BATCH`] packets and `max_batch_bytes` payload bytes per handoff.
///
/// Only this dedicated pump awaits bounded admission into the dataplane (Go
/// `wgengine/netstack/netstack.go:1088-1111`, `net/tstun/wrap.go:313,494-523`). When the
/// dataplane stalls, waiting here holds at most one batch in the channel plus one pending batch
/// per pump, while backpressuring the netstack's lossy output pipe so smoltcp keeps receiving and
/// sheds overflow instead of growing memory without limit. Aborting the task on shutdown cancels
/// the wait immediately without leaking permits or closing the shared dataplane receiver.
pub(crate) async fn pump_egress(
    from_netstack: netstack::WakingPipeReceiver,
    to_dataplane: OverlayToDataplane,
    max_batch_bytes: usize,
    netstack_name: &'static str,
) {
    let none = |_: &[u8]| false;
    pump_egress_except(
        from_netstack,
        none,
        to_dataplane,
        max_batch_bytes,
        netstack_name,
    )
    .await;
}

/// [`pump_egress`] without the packets that `take` takes: it returns whether it took the packet,
/// and it must not wait.
async fn pump_egress_except(
    mut from_netstack: netstack::WakingPipeReceiver,
    mut take: impl FnMut(&[u8]) -> bool,
    to_dataplane: OverlayToDataplane,
    max_batch_bytes: usize,
    netstack_name: &'static str,
) {
    while let Some(first) = from_netstack.recv_async().await {
        if take(&first) {
            tokio::task::consume_budget().await;
            continue;
        }
        // Hand the dataplane whatever is already queued as one batch, so encryption and the
        // underlay send can work per batch rather than per packet.
        let mut batch = Vec::with_capacity(EGRESS_BATCH);
        let mut batch_bytes = first.len();
        batch.push(into_packet(first));
        for _ in 1..EGRESS_BATCH {
            if batch_bytes >= max_batch_bytes {
                break;
            }
            let Some(more) = from_netstack.try_recv() else {
                break;
            };
            if !take(&more) {
                batch_bytes = batch_bytes.saturating_add(more.len());
                batch.push(into_packet(more));
            }
        }
        if to_dataplane.send_async(batch).await.is_err() {
            break;
        }
    }

    tracing::warn!(netstack = netstack_name, "netstack downlink shut down!");
}

/// Give a netstack's packets for this node's own addresses back to it, as Go does
/// (`wgengine/netstack/netstack.go:1063-1085,1166-1184`): no peer has them, and only the netstack
/// has a socket for them. They pass neither the packet filter nor the tunnel. `to_netstack` drops
/// what it has no room for.
fn loopback(
    mut addresses: tokio::sync::watch::Receiver<drops::Addresses>,
    to_netstack: netstack::WakingPipeSender,
) -> impl FnMut(&[u8]) -> bool {
    let mut current = addresses.borrow_and_update().clone();
    move |packet| {
        if addresses.has_changed().unwrap_or(false) {
            current = addresses.borrow_and_update().clone();
        }
        let own = current.queue_for(packet) == Some(drops::Queue::Loopback);
        if own {
            to_netstack.try_send(packet);
        }
        own
    }
}

/// Build a netstack whose ingress queue holds at most [`INGRESS_QUEUE_PACKETS`] packets and that
/// many MTU-sized packets' worth of bytes, and whose output queue holds at most
/// [`EGRESS_QUEUE_PACKETS`] packets and that many MTUs.
///
/// The ingress byte cap is separate because a packet from a peer is not limited to this
/// stack's MTU — over DERP it can be up to 64 KiB — so the count alone would not cap memory. With
/// the default 1280-byte overlay MTU each stack allows 5 MiB in and 640 KiB out.
///
/// The output queue sheds load instead of waiting: a packet the netstack emits while it is full is
/// dropped and counted, and the netstack keeps receiving. TCP retransmits what was dropped and UDP
/// is lossy by contract, as in Go.
pub(crate) fn piped_ingress_bounded(
    config: netstack::netcore::Config,
) -> (
    netstack::Netstack<netstack::WakingPipeDev>,
    netstack::WakingPipe,
) {
    piped_with_addresses(config, None)
}

fn piped_with_addresses(
    config: netstack::netcore::Config,
    addresses: Option<tokio::sync::watch::Receiver<drops::Addresses>>,
) -> (
    netstack::Netstack<netstack::WakingPipeDev>,
    netstack::WakingPipe,
) {
    let max_bytes = INGRESS_QUEUE_PACKETS.saturating_mul(config.mtu);
    let egress = lossy_egress(config.mtu);
    let (mut stack, pipe) = netstack::piped_ingress_bounded_lossy_egress(
        config,
        INGRESS_QUEUE_PACKETS,
        max_bytes,
        egress,
    );
    let counters = drops::counters();
    let empty = drops::Addresses::default();
    stack.observe_egress_drops(move |packet| {
        // Only the application stack has node addresses. The forwarding stack
        // sends to peers and the host DNS stack replies from a service IP.
        let current = addresses.as_ref().map(|rx| rx.borrow());
        counters.record(packet, current.as_deref().unwrap_or(&empty));
    });
    if ts_netstack_smoltcp::netcore::experiment::enabled(
        ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
    ) {
        // A continuously refilled pipe must not monopolise the driver. Egress needs no budget
        // here: a single TCP socket emits only one segment per smoltcp egress pass.
        stack.set_ingress_budget(Some(128));
    }
    (stack, pipe)
}

/// Move packets the dataplane routed to a netstack into that netstack's ingress queue, dropping
/// any packet the queue has no room for. Returns how many it dropped, once the dataplane side
/// closes.
///
/// It never waits on the netstack. Waiting would only move the backlog upstream into the
/// dataplane's queue for this transport, which holds more and drops the newest too.
///
/// Drops are logged at `debug!` only, once when a run of drops starts and once when it ends: the
/// rate is peer-driven, so it must not be able to drive an operator's default-level log.
#[cfg(test)]
pub(crate) async fn pump_ingress(
    from_dataplane: OverlayFromDataplane,
    to_netstack: netstack::WakingPipeSender,
    netstack_name: &'static str,
) -> u64 {
    pump_ingress_with(from_dataplane, |b| to_netstack.try_send(b), netstack_name).await
}

/// [`pump_ingress`] with a custom admission step: `admit` takes each packet and returns whether
/// it was accepted (`false` counts as a drop). It must not wait.
#[cfg(test)]
pub(crate) async fn pump_ingress_with(
    from_dataplane: OverlayFromDataplane,
    admit: impl FnMut(&[u8]) -> bool,
    netstack_name: &'static str,
) -> u64 {
    pump_ingress_with_budget(from_dataplane, admit, netstack_name, false).await
}

/// Admission pump with bounded packet work between yields, independent of channel readiness.
#[cfg(test)]
pub(crate) async fn pump_ingress_with_budget(
    from_dataplane: OverlayFromDataplane,
    admit: impl FnMut(&[u8]) -> bool,
    netstack_name: &'static str,
    cooperative: bool,
) -> u64 {
    pump_ingress_with_batch_wake(from_dataplane, admit, || {}, netstack_name, cooperative).await
}

/// RX batching keeps this admission-side bound even without full work budgeting: flush deferred
/// wakes before yielding, including when one channel message carries more than 128 packets.
pub(crate) async fn pump_ingress_with_batch_wake(
    mut from_dataplane: OverlayFromDataplane,
    mut admit: impl FnMut(&[u8]) -> bool,
    mut finish_batch: impl FnMut(),
    netstack_name: &'static str,
    cooperative: bool,
) -> u64 {
    let mut dropped: u64 = 0;
    let mut dropping = false;
    let mut processed = 0;

    while let Some(bufs) = from_dataplane.recv().await {
        for buf in bufs {
            if processed == 128 {
                finish_batch();
                if cooperative {
                    tokio::task::yield_now().await;
                }
                processed = 0;
            }
            processed += 1;
            let buf: PacketMut = buf;
            if admit(buf.as_ref()) {
                if dropping {
                    dropping = false;
                    tracing::debug!(
                        netstack = netstack_name,
                        dropped_total = dropped,
                        "netstack ingress queue has room again"
                    );
                }
            } else {
                dropped += 1;
                if !dropping {
                    dropping = true;
                    tracing::debug!(
                        netstack = netstack_name,
                        max_packets = INGRESS_QUEUE_PACKETS,
                        "netstack ingress queue full; dropping inbound packets"
                    );
                }
            }
        }
        finish_batch();
    }

    dropped
}

/// Assemble the overlay address list to hand the netstack for a given self-node.
///
/// Always includes the node's IPv4 tailnet address and the MagicDNS service IP
/// (`100.100.100.100`, which lets the in-netstack DNS responder bind `:53`). The IPv6 tailnet
/// address is included **only** when `enable_ipv6` is `true`; when `false` (the default) it is
/// dropped, keeping the assigned set byte-for-byte the historical IPv4-only path.
///
/// The decoder synthesizes `0.0.0.0` / `::` for a family control did not assign; those
/// placeholders are never put on the interface (Go v1.106.0 `tsnet/tsnet.go:976-977,988-989`
/// binds only the addresses `TailscaleIPs()` reports as valid).
pub(crate) fn overlay_addresses(self_node: &ts_control::Node, enable_ipv6: bool) -> Vec<IpAddr> {
    let tailnet_address = &self_node.tailnet_address;
    let mut addrs = Vec::new();

    let v4 = tailnet_address.ipv4.addr();
    if !v4.is_unspecified() {
        addrs.push(v4.into());
    }

    let v6 = tailnet_address.ipv6.addr();
    if enable_ipv6 && !v6.is_unspecified() {
        addrs.push(v6.into());
    }

    // MagicDNS service IP (100.100.100.100) — lets the in-netstack DNS responder bind :53.
    addrs.push(core::net::Ipv4Addr::new(100, 100, 100, 100).into());

    // Tailscale VIP-service addresses control assigned this host (`service-host` cap). The netstack
    // must accept packets for these so a `Device::listen_service`-bound listener can answer; they
    // are control-assigned and also injected into the node's AllowedIPs. When IPv6 is disabled on
    // the overlay, drop any v6 VIP — the fork is IPv4-only by default and the netstack holds no v6
    // address to bind. Deduplicated against the addresses already added.
    for vip in self_node.service_addresses() {
        if vip.is_ipv6() && !enable_ipv6 {
            continue;
        }
        if !addrs.contains(&vip) {
            addrs.push(vip);
        }
    }

    addrs
}

/// Assemble the node's own tailnet addresses eligible as automatic outbound dial sources.
///
/// Mirrors Go `tsnet.Server.TailscaleIPs` (`tsnet/tsnet.go:972-995`): excludes the MagicDNS
/// service IP (`100.100.100.100`), VIP service addresses, and unspecified placeholders so an
/// IPv6-only (or IPv4-only) node never dials out from a service address.
pub(crate) fn node_dial_sources(self_node: &ts_control::Node, enable_ipv6: bool) -> Vec<IpAddr> {
    let tailnet_address = &self_node.tailnet_address;
    let mut sources = Vec::new();
    let v4 = tailnet_address.ipv4.addr();
    if !v4.is_unspecified() {
        sources.push(v4.into());
    }
    if enable_ipv6 {
        let v6 = tailnet_address.ipv6.addr();
        if !v6.is_unspecified() {
            sources.push(v6.into());
        }
    }
    sources
}

impl kameo::Actor for NetstackActor {
    type Args = (
        Env,
        netstack::netcore::Config,
        OverlayToDataplane,
        OverlayFromDataplane,
        // `Some` in TUN mode.
        Option<TunEndpoints>,
    );
    type Error = Error;

    async fn on_start(
        (env, config, netstack_up, netstack_down, tun): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<AddressesApplied>(&slf).await?;
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        // Capture the gate up-front: the netstack is handed an IPv6 overlay address only when
        // IPv6 is enabled on the tailnet overlay (default `false`, IPv4-only).
        let enable_ipv6 = env.tailnet_ipv6;
        let (drop_addresses, addresses) = tokio::sync::watch::channel(drops::Addresses::default());

        let max_batch_bytes = EGRESS_BATCH.saturating_mul(config.mtu);
        let (
            mut netstack,
            netstack::WakingPipe {
                rx: netstack_down_rx,
                tx: netstack_down_tx,
            },
        ) = piped_with_addresses(config, Some(addresses.clone()));
        let in_tun_mode = tun.is_some();
        if let Some(endpoints) = tun {
            netstack.observe_endpoints(move |endpoint, change| endpoints.change(endpoint, change));
        }
        let channel = netstack.command_channel();

        let mut joinset = JoinSet::new();

        joinset.spawn(async move {
            netstack.run_tokio().await;
        });

        joinset.spawn(pump_egress_except(
            netstack_down_rx,
            loopback(addresses, netstack_down_tx.clone()),
            netstack_up,
            max_batch_bytes,
            "application",
        ));

        joinset.spawn(async move {
            let batching = ts_netstack_smoltcp::netcore::experiment::enabled(
                ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
            );
            pump_ingress_with_batch_wake(
                netstack_down,
                |b| {
                    if batching {
                        netstack_down_tx.try_send_deferred(b)
                    } else {
                        netstack_down_tx.try_send(b)
                    }
                },
                || {
                    if batching {
                        netstack_down_tx.notify_receive();
                    }
                },
                "application",
                batching,
            )
            .await;

            tracing::warn!("netstack uplink shut down!");
        });

        Ok(Self {
            drop_addresses,
            _joinset: joinset,
            channel,
            in_tun_mode,
            enable_ipv6,
        })
    }
}

#[kameo::messages]
impl NetstackActor {
    #[message]
    pub fn get_channel(&self) -> (Channel,) {
        (self.channel.clone(),)
    }
}

impl Message<Arc<ts_control::StateUpdate>> for NetstackActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(self_node) = &msg.node else {
            return;
        };

        tracing::debug!(new_tailnet_ips = ?self_node.tailnet_address, self.enable_ipv6);

        let dial_sources = node_dial_sources(self_node, self.enable_ipv6);
        let ips = if self.in_tun_mode {
            dial_sources.clone()
        } else {
            overlay_addresses(self_node, self.enable_ipv6)
        };
        self.drop_addresses.send_replace(drops::Addresses {
            local: dial_sources.clone(),
            vip: self_node.service_addresses(),
        });

        if let Err(e) = self
            .channel
            .set_ips_with_dial_sources(ips, dial_sources)
            .await
        {
            tracing::error!(error = %e, "setting netstack ips");
        }
    }
}

/// Sent on the bus after a map. The netstack has the addresses of that map when every copy of this is
/// gone: the bus keeps the order, and [`NetstackActor`] drops its copy when it gets there. Without a
/// netstack nobody keeps one, so the sender of the map never waits for nothing.
#[derive(Clone)]
pub(crate) struct AddressesApplied(pub(crate) Arc<tokio::sync::oneshot::Sender<()>>);

impl Message<AddressesApplied> for NetstackActor {
    type Reply = ();

    async fn handle(&mut self, msg: AddressesApplied, _ctx: &mut Context<Self, Self::Reply>) {
        drop(msg.0);
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use ipnet::{Ipv4Net, Ipv6Net};
    use kameo::prelude::{Context, Message};
    use ts_control::{Node, NodeCapMap, StableNodeId, TailnetAddress};

    use super::overlay_addresses;

    fn tailnet_address() -> TailnetAddress {
        TailnetAddress {
            ipv4: Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 1), 32).unwrap(),
            ipv6: Ipv6Net::new(
                core::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1),
                128,
            )
            .unwrap(),
        }
    }

    /// Build a minimal self-node hosting the given VIP service addresses under a single service.
    /// `overlay_addresses` reads the flattened `Node::service_addresses()` set, so the exact service
    /// name is irrelevant here; the cap map is left empty.
    fn self_node(service_addresses: Vec<IpAddr>) -> Node {
        let addr = tailnet_address();
        let mut service_vips: std::collections::BTreeMap<String, Vec<IpAddr>> =
            std::collections::BTreeMap::new();
        if !service_addresses.is_empty() {
            service_vips.insert("svc:test".to_string(), service_addresses);
        }
        Node {
            id: 1,
            stable_id: StableNodeId("n1".to_string()),
            hostname: "host".to_string(),
            user_id: 0,
            tailnet: Some("tail1.ts.net".to_string()),
            tags: vec![],
            addresses: vec![addr.ipv4.into(), addr.ipv6.into()],
            tailnet_address: addr,
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: NodeCapMap::new(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips,
            unsigned_peer_api_only: false,
            extra: Default::default(),
        }
    }

    /// A family control did not assign is decoded as the `0.0.0.0` / `::` placeholder; neither may
    /// reach the netstack interface, even with IPv6 enabled.
    #[test]
    fn unassigned_family_placeholders_are_not_overlay_addresses() {
        let mut v4_only = self_node(vec![]);
        v4_only.tailnet_address.ipv6 = Ipv6Net::new(core::net::Ipv6Addr::UNSPECIFIED, 128).unwrap();
        assert_eq!(
            overlay_addresses(&v4_only, true),
            vec![
                IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            ],
        );

        let mut v6_only = self_node(vec![]);
        v6_only.tailnet_address.ipv4 = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 32).unwrap();
        assert_eq!(
            overlay_addresses(&v6_only, true),
            vec![
                IpAddr::V6(tailnet_address().ipv6.addr()),
                IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            ],
        );
    }

    /// Gate OFF (the default IPv4-only posture): the assembled address list must contain NO IPv6
    /// overlay address — byte-for-byte the historical IPv4-only path (v4 + MagicDNS service IP).
    #[test]
    fn gate_off_drops_ipv6_overlay_address() {
        let node = self_node(vec![]);
        let addr = &node.tailnet_address;
        let ips = overlay_addresses(&node, false);

        assert!(
            !ips.iter().any(|ip| ip.is_ipv6()),
            "gate-off address list must contain no IPv6 address: {ips:?}"
        );
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(addr.ipv4.addr()),
                IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            ],
            "gate-off list must be exactly [ipv4, 100.100.100.100]"
        );
    }

    /// Gate ON: the node's IPv6 overlay address is included.
    #[test]
    fn gate_on_includes_ipv6_overlay_address() {
        let node = self_node(vec![]);
        let addr = &node.tailnet_address;
        let ips = overlay_addresses(&node, true);

        assert!(
            ips.contains(&IpAddr::V6(addr.ipv6.addr())),
            "gate-on address list must contain the IPv6 overlay address: {ips:?}"
        );
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(addr.ipv4.addr()),
                IpAddr::V6(addr.ipv6.addr()),
                IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            ],
            "gate-on list must be exactly [ipv4, ipv6, 100.100.100.100]"
        );
    }

    /// A hosted IPv4 VIP-service address is appended so the netstack accepts packets for it.
    #[test]
    fn vip_service_v4_address_is_accepted() {
        let vip = IpAddr::V4(Ipv4Addr::new(100, 65, 32, 1));
        let node = self_node(vec![vip]);
        let ips = overlay_addresses(&node, false);
        assert!(
            ips.contains(&vip),
            "the VIP-service address must be in the accepted set: {ips:?}"
        );
    }

    /// With IPv6 disabled on the overlay (default), an IPv6 VIP is dropped — the netstack holds no
    /// v6 address to bind and the fork is IPv4-only by default.
    #[test]
    fn vip_service_v6_address_dropped_when_ipv6_disabled() {
        let vip6: IpAddr = "fd7a:115c:a1e0::1234".parse().unwrap();
        let vip4 = IpAddr::V4(Ipv4Addr::new(100, 65, 32, 1));
        let node = self_node(vec![vip4, vip6]);
        let ips = overlay_addresses(&node, false);
        assert!(ips.contains(&vip4));
        assert!(
            !ips.contains(&vip6),
            "IPv6 VIP must be dropped when IPv6 is disabled: {ips:?}"
        );
    }

    /// With IPv6 enabled, an IPv6 VIP is accepted.
    #[test]
    fn vip_service_v6_address_accepted_when_ipv6_enabled() {
        let vip6: IpAddr = "fd7a:115c:a1e0::1234".parse().unwrap();
        let node = self_node(vec![vip6]);
        let ips = overlay_addresses(&node, true);
        assert!(ips.contains(&vip6));
    }

    // Go v1.106.0 tsnet/tsnet.go:972-995: dial sources include only the node's own
    // non-unspecified TailscaleIPs, never 100.100.100.100 or hosted VIP service addresses.
    #[test]
    fn node_dial_sources_excludes_service_and_unspecified_ips() {
        let vip4 = IpAddr::V4(Ipv4Addr::new(100, 65, 32, 1));
        let vip6: IpAddr = "fd7a:115c:a1e0::1234".parse().unwrap();

        let mut v6_only = self_node(vec![vip4, vip6]);
        v6_only.tailnet_address.ipv4 = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 32).unwrap();
        assert_eq!(
            super::node_dial_sources(&v6_only, true),
            vec![IpAddr::V6(v6_only.tailnet_address.ipv6.addr())]
        );

        let mut v4_only = self_node(vec![vip4, vip6]);
        v4_only.tailnet_address.ipv6 = Ipv6Net::new(core::net::Ipv6Addr::UNSPECIFIED, 128).unwrap();
        assert_eq!(
            super::node_dial_sources(&v4_only, true),
            vec![IpAddr::V4(v4_only.tailnet_address.ipv4.addr())]
        );
        assert_eq!(
            super::node_dial_sources(&v4_only, false),
            vec![IpAddr::V4(v4_only.tailnet_address.ipv4.addr())]
        );
    }

    // End-to-end actor wiring check: an IPv6-only node configured with overlay_addresses +
    // node_dial_sources rejects both IPv4 TCP dials and wildcard IPv4 UDP sends immediately
    // with unaddressable instead of picking 100.100.100.100 or a hosted IPv4 VIP.
    #[tokio::test]
    async fn ipv6_only_actor_netstack_rejects_ipv4_tcp_and_udp_dials() {
        use netstack::{
            CreateSocket, HasChannel,
            netcore::{Error, NetstackControl},
        };

        let vip4 = IpAddr::V4(Ipv4Addr::new(100, 65, 32, 1));
        let mut node = self_node(vec![vip4]);
        node.tailnet_address.ipv4 = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 32).unwrap();

        let (mut stack, _pipe) = super::piped_ingress_bounded(netstack::netcore::Config::default());
        let ch = stack.command_channel();
        let driver = tokio::spawn(async move { stack.run_tokio().await });

        ch.set_ips_with_dial_sources(
            overlay_addresses(&node, true),
            super::node_dial_sources(&node, true),
        )
        .await
        .unwrap();

        let tcp_err = ch
            .tcp_connect(
                "0.0.0.0:0".parse().unwrap(),
                "100.64.0.2:80".parse().unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(tcp_err, Error::unaddressable());

        let udp = ch.udp_bind("0.0.0.0:0".parse().unwrap()).await.unwrap();
        let udp_err = udp
            .send_to("100.64.0.2:53".parse().unwrap(), b"query")
            .await
            .unwrap_err();
        assert_eq!(udp_err, Error::unaddressable());

        drop(udp);
        drop(ch);
        driver.abort();
    }

    /// A map that has nothing but the node itself.
    fn state_update(node: ts_control::Node) -> ts_control::StateUpdate {
        ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: None,
            node: Some(node),
            peer_update: None,
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: None,
            cap_grants: None,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: None,
            ssh_policy: None,
            tka: None,
            online_change: Default::default(),
            peer_seen_change: Default::default(),
            control_time: None,
            netmap_cache: None,
        }
    }

    /// The way of a peer's packet in TUN mode, from the TUN pump to a listener and back to the
    /// dataplane. The actor has the node's own addresses and nothing else, and IPv6 although the
    /// underlay has none.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn in_tun_mode_a_listener_gets_the_packets_of_peers_and_answers_them() {
        use kameo::actor::Spawn;
        use netstack::CreateSocket;

        use crate::{
            dataplane::OverlayToDataplane,
            tun_endpoints::{ToNetstack, TunEndpoints},
        };

        let mut env = crate::peer_tracker::tka_tests::test_env();
        env.tailnet_ipv6 = true;
        assert!(!env.enable_ipv6);
        let endpoints = TunEndpoints::default();
        endpoints.add_addresses(super::node_dial_sources(&self_node(vec![]), true));
        let (queue, from_tun) = crate::dataplane::overlay_queue();
        let (up, mut to_peers) = OverlayToDataplane::for_test(env.datapath_activity.clone());
        let config = netstack::netcore::Config::default();
        let args = (env.clone(), config, up, from_tun, Some(endpoints.clone()));
        let actor = super::NetstackActor::spawn(args);
        actor.wait_for_startup().await;
        let vip = IpAddr::V4(Ipv4Addr::new(100, 65, 32, 1));
        let update = state_update(self_node(vec![vip]));
        actor.ask(std::sync::Arc::new(update)).await.unwrap();
        let (channel,) = actor.ask(super::GetChannel).await.unwrap();
        let pump = ToNetstack { endpoints, queue };

        let syn = |src: &str, dst: &str| {
            let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
            let builder = match (src, dst) {
                (IpAddr::V4(src), IpAddr::V4(dst)) => {
                    etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
                }
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    etherparse::PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
                }
                _ => panic!("one family"),
            };
            let mut packet = Vec::new();
            let tcp = builder.tcp(4000, 80, 1, 1024).syn();
            tcp.write(&mut packet, &[]).unwrap();
            vec![ts_packet::PacketMut::from(&packet[..])]
        };
        let own = "100.64.0.1";
        let peer = "100.64.0.2";
        assert_eq!(pump.divert(syn(peer, own)).len(), 1, "nobody listens");

        let listener = channel.tcp_listen("0.0.0.0:80".parse().unwrap()).await;
        let listener = listener.unwrap();
        for dst in ["100.100.100.100", "100.65.32.1"] {
            assert_eq!(
                pump.divert(syn(peer, dst)).len(),
                1,
                "{dst} is not the node's"
            );
        }
        for (src, dst) in [(peer, own), ("fd7a:115c:a1e0::2", "fd7a:115c:a1e0::1")] {
            assert!(pump.divert(syn(src, dst)).is_empty());
            let sent = tokio::time::timeout(core::time::Duration::from_secs(5), to_peers.recv());
            let sent = sent.await.expect("an answer").unwrap();
            let answer = etherparse::SlicedPacket::from_ip(sent[0].as_ref()).unwrap();
            let Some(etherparse::TransportSlice::Tcp(tcp)) = answer.transport else {
                panic!("not TCP");
            };
            assert!(tcp.syn() && tcp.ack() && !tcp.rst());
            assert_eq!((tcp.source_port(), tcp.destination_port()), (80, 4000));
        }
        // The program reaches its own listener too, without the kernel and the tunnel.
        for own in [own, "fd7a:115c:a1e0::1"] {
            let own: IpAddr = own.parse().unwrap();
            let dial = channel.tcp_connect((own, 0).into(), (own, 80).into());
            let both = async { tokio::join!(dial, listener.accept()) };
            let both = tokio::time::timeout(core::time::Duration::from_secs(5), both);
            let (client, server) = both.await.expect("a connection to itself");
            client.unwrap();
            assert_eq!(server.unwrap().remote_addr().ip(), own);
            assert!(to_peers.try_recv().is_err(), "nothing goes to the peers");
        }

        drop(listener);
        tokio::time::timeout(core::time::Duration::from_secs(5), async {
            // Not the peer of the half-open connections: those stay until they are closed.
            while pump.divert(syn("100.64.0.3", own)).is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the port goes back to the kernel");
    }

    /// Gives the actor the command channel of another netstack.
    struct UseChannel(netstack::netcore::Channel);

    impl Message<UseChannel> for super::NetstackActor {
        type Reply = ();
        async fn handle(&mut self, msg: UseChannel, _: &mut Context<Self, Self::Reply>) {
            self.channel = msg.0;
        }
    }

    /// Whoever sends a map and then [`super::AddressesApplied`] learns when the netstack has the
    /// addresses of that map, and not when the actor only got the message.
    #[tokio::test]
    async fn the_addresses_are_applied_when_the_netstack_has_them() {
        use core::time::Duration;

        use kameo::actor::Spawn;
        use netstack::HasChannel;

        let env = crate::peer_tracker::tka_tests::test_env();
        let (_to_netstack, from_dataplane) = crate::dataplane::overlay_queue();
        let (up, _to_peers) =
            crate::dataplane::OverlayToDataplane::for_test(env.datapath_activity.clone());
        let config = netstack::netcore::Config::default();
        let args = (env.clone(), config.clone(), up, from_dataplane, None);
        let actor = super::NetstackActor::spawn(args);
        actor.wait_for_startup().await;
        // Nobody runs this netstack yet, so it takes no command.
        let (mut stack, _pipe) = super::piped_ingress_bounded(config);
        actor
            .ask(UseChannel(stack.command_channel()))
            .await
            .unwrap();

        let update = state_update(self_node(vec![]));
        env.publish(std::sync::Arc::new(update)).await.unwrap();
        let (applied, mut done) = tokio::sync::oneshot::channel::<()>();
        let applied = super::AddressesApplied(std::sync::Arc::new(applied));
        env.publish(applied).await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(200), &mut done).await;
        assert!(early.is_err(), "the netstack does not have them yet");

        let driver = tokio::spawn(async move { stack.run_tokio().await });
        let end = tokio::time::timeout(Duration::from_secs(10), done).await;
        assert!(end.expect("the actor lets go of it").is_err());
        driver.abort();
    }

    /// A dataplane feeding a netstack that is not draining: the pump keeps the ring's worth and
    /// drops the rest, and it finishes rather than waiting for room. Before the bound every one of
    /// these packets stayed queued.
    #[tokio::test]
    async fn pump_ingress_drops_past_the_ring_and_never_waits() {
        // Never run, so nothing takes packets off its ingress queue.
        let (_stack, pipe) = super::piped_ingress_bounded(netstack::netcore::Config::default());

        let (to_pump, from_dataplane) = crate::dataplane::overlay_queue();
        let extra = 100;
        for _ in 0..super::INGRESS_QUEUE_PACKETS + extra {
            to_pump
                .try_send(vec![ts_packet::PacketMut::from(vec![0u8; 40])])
                .unwrap();
        }
        drop(to_pump);

        let dropped = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            super::pump_ingress(from_dataplane, pipe.tx, "test"),
        )
        .await
        .expect("the pump must drop on a full queue, not wait for the netstack");

        assert_eq!(dropped, extra as u64);
    }

    /// Packets bigger than the MTU (a DERP-relayed peer can send up to 64 KiB) hit the byte cap long
    /// before the packet count, so a flood of them still queues at most `INGRESS_QUEUE_PACKETS` MTUs.
    #[tokio::test]
    async fn pump_ingress_caps_bytes_for_oversized_packets() {
        let config = netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        };
        let (_stack, pipe) = super::piped_ingress_bounded(config);

        let packet_len = 64 * 1024;
        let fits = super::INGRESS_QUEUE_PACKETS * 1280 / packet_len;
        let sent = fits + 40;

        let (to_pump, from_dataplane) = crate::dataplane::overlay_queue();
        for _ in 0..sent {
            to_pump
                .try_send(vec![ts_packet::PacketMut::from(vec![0u8; packet_len])])
                .unwrap();
        }
        drop(to_pump);

        let dropped = super::pump_ingress(from_dataplane, pipe.tx, "test").await;

        assert_eq!(dropped, (sent - fits) as u64);
    }

    /// Dropping at the ingress queue is safe for TCP: with a ring so shallow that a burst overflows
    /// it, a transfer still arrives whole, because the sender retransmits what was dropped.
    ///
    /// The sender here is smoltcp running Reno, as gVisor does in Go. Slow start grows the window
    /// until a burst overflows the 8 slots, and Reno recovers each loss by fast retransmit and a
    /// halved window, so 500 kB arrives in tens of milliseconds. Without congestion control the
    /// sender pushed the whole receive window into the ring on every round, recovered only by
    /// retransmission timeout with exponential backoff, and could not move even 100 kB inside the
    /// 60 s limit below.
    #[tokio::test]
    async fn tcp_transfer_completes_through_a_dropping_ingress_queue() {
        use core::net::{SocketAddr, SocketAddrV4};

        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), 40000);
        const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 2), 8080);
        const LEN: usize = 500_000;

        let config = netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        };

        let mut joinset = tokio::task::JoinSet::new();

        // The receiving stack sits behind the bounded ingress queue and the production pump.
        let (mut server_stack, server_pipe) =
            netstack::piped_ingress_bounded(config.clone(), 8, 8 * 1280);
        let server_channel = server_stack.command_channel();
        joinset.spawn(async move { server_stack.run_tokio().await });
        server_channel
            .set_ips([IpAddr::V4(*SERVER.ip())])
            .await
            .unwrap();

        let (mut client_stack, client_pipe) = netstack::piped(config);
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        client_channel
            .set_ips([IpAddr::V4(*CLIENT.ip())])
            .await
            .unwrap();

        // Client -> server: through the dataplane-shaped channel into `pump_ingress`.
        let (to_pump, from_dataplane) = crate::dataplane::overlay_queue();
        let mut client_rx = client_pipe.rx;
        let client_to_server = tokio::spawn(async move {
            while let Some(pkt) = client_rx.recv_async().await {
                if to_pump
                    .send(vec![ts_packet::PacketMut::from(pkt.to_vec())])
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let pump = tokio::spawn(super::pump_ingress(from_dataplane, server_pipe.tx, "test"));

        // Server -> client: unbounded, so every drop in this test is on the bounded side.
        let mut server_rx = server_pipe.rx;
        let client_tx = client_pipe.tx;
        joinset.spawn(async move {
            while let Some(pkt) = server_rx.recv_async().await {
                client_tx.send_async(&pkt).await;
            }
        });

        let listener = server_channel
            .tcp_listen(SocketAddr::V4(SERVER))
            .await
            .unwrap();
        let reader = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let mut got = Vec::with_capacity(LEN);
            stream.read_to_end(&mut got).await.unwrap();
            got
        });

        let sent: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let transfer = async {
            let mut stream = client_channel
                .tcp_connect(SocketAddr::V4(CLIENT), SocketAddr::V4(SERVER))
                .await
                .unwrap();
            stream.write_all(&sent).await.unwrap();
            stream.shutdown().await.unwrap();
            reader.await.unwrap()
        };
        let got = tokio::time::timeout(std::time::Duration::from_secs(60), transfer)
            .await
            .expect("the transfer completes despite ingress drops");

        assert!(got == sent, "the server receives exactly what was sent");

        client_to_server.abort();
        let dropped = pump.await.unwrap();
        assert!(
            dropped > 0,
            "the ingress queue overflowed, so the transfer exercised retransmission"
        );
    }

    #[test]
    fn output_byte_limit_tracks_the_configured_mtu() {
        for mtu in [1280, 1500] {
            let egress = super::lossy_egress(mtu);
            assert_eq!(egress.max_packets, 512);
            assert_eq!(egress.max_bytes, 512 * mtu);
        }
    }

    /// Serialize tests that cause drops in the process-wide counter.
    static EGRESS_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const LOCAL: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);

    /// An ACK to an unbound port generates a synchronous reset on the receive path
    /// (Go `queueTestACK`, wgengine/netstack/queue_liveness_test.go:63-79).
    fn ack(src_port: u16) -> [u8; 40] {
        ack_between(src_port, PEER, LOCAL)
    }

    fn ack_between(src_port: u16, src: Ipv4Addr, dst: Ipv4Addr) -> [u8; 40] {
        use netstack::netcore::smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber};

        let mut frame = [0; 40];
        let mut ip = Ipv4Packet::new_unchecked(&mut frame[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_src_addr(src);
        ip.set_dst_addr(dst);
        ip.fill_checksum();

        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_src_port(src_port);
        tcp.set_dst_port(54321);
        tcp.set_header_len(20);
        tcp.set_ack(true);
        tcp.set_ack_number(TcpSeqNumber(1));
        tcp.set_window_len(u16::MAX);
        tcp.fill_checksum(&src.into(), &dst.into());
        frame
    }

    fn is_reset_to(frame: &[u8], port: u16) -> bool {
        frame.len() >= 40
            && frame[9] == 6
            && frame[22..24] == port.to_be_bytes()
            && frame[33] & 0x04 != 0
    }

    /// Wait for an observed state, failing after 30 s. The stacks run on other worker threads, so
    /// a stack blocked on a full queue cannot stop this check from failing.
    async fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while !cond() {
            assert!(
                tokio::time::Instant::now() < end,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    /// Start a factory-built stack (the application and forwarder netstacks both come from it) on
    /// its own task, owning `LOCAL`.
    async fn running_stack(joinset: &mut tokio::task::JoinSet<()>) -> netstack::WakingPipe {
        use netstack::{HasChannel, netcore::NetstackControl};

        let config = netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        };
        let (mut stack, pipe) = super::piped_ingress_bounded(config);
        let channel = stack.command_channel();
        joinset.spawn(async move { stack.run_tokio().await });
        channel.set_ips([IpAddr::V4(LOCAL)]).await.unwrap();
        pipe
    }

    fn exported_counter(sample: &str) -> i64 {
        let prefix = format!("{sample} ");
        let text = ts_metrics::write_prometheus();
        let mut values = text.lines().filter_map(|line| line.strip_prefix(&prefix));
        let value = values.next().expect("registered before overflow");
        assert!(values.next().is_none());
        value.parse().unwrap()
    }

    #[tokio::test]
    async fn only_peer_bound_overflows_count_as_user_drops() {
        use netstack::{HasChannel, netcore::NetstackControl};

        let _serial = EGRESS_TESTS.lock().await;
        let mut joinset = tokio::task::JoinSet::new();
        let dns = Ipv4Addr::new(100, 100, 100, 100);
        let (_tx, rx) = tokio::sync::watch::channel(super::drops::Addresses {
            local: vec![LOCAL.into()],
            vip: vec![],
        });
        let (mut stack, pipe) = super::piped_with_addresses(Default::default(), Some(rx));
        let channel = stack.command_channel();
        joinset.spawn(async move { stack.run_tokio().await });
        channel.set_ips([LOCAL.into(), dns.into()]).await.unwrap();
        const HOST: &str = "counter_outbound_queue_full_dropped_packets_host";
        const LOOP: &str = "counter_outbound_queue_full_dropped_packets_loopback";
        const WG: &str = "counter_outbound_queue_full_dropped_packets_wireguard";
        const USER: &str = r#"tailscaled_outbound_dropped_packets_total{reason="queue_full"}"#;
        let before = [HOST, LOOP, WG, USER].map(exported_counter);
        for port in 1000..1512 {
            assert!(pipe.tx.try_send(&ack(port)));
        }
        // A reset from MagicDNS goes to the host. A reset to our own address loops
        // back. Only the third overflow is bound for another peer.
        assert!(pipe.tx.try_send(&ack_between(1512, LOCAL, dns)));
        assert!(pipe.tx.try_send(&ack_between(1513, LOCAL, LOCAL)));
        assert!(pipe.tx.try_send(&ack(1514)));
        until("all replies dropped", || pipe.rx.dropped_full() == 3).await;
        let after = [HOST, LOOP, WG, USER].map(exported_counter);
        // A TUN DNS test can also drop host replies in parallel.
        assert!(after[0] > before[0]);
        for i in 1..4 {
            assert_eq!(after[i] - before[i], 1);
        }
        joinset.shutdown().await;
    }

    /// Each netstack holds at most 512 output packets while nobody reads them: the oldest stay, in
    /// order, and every newer one is dropped and counted, per pipe and in the process-wide total.
    /// Before the bound every reply stayed queued.
    ///
    /// Go: 512 slots per outbound queue (wgengine/netstack/netstack.go:435), each drop counted
    /// (link_endpoint.go:408-419) and summed over stacks (netstack.go:508-518).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn output_queue_holds_512_and_counts_each_overflow() {
        let _serial = EGRESS_TESTS.lock().await;
        let mut joinset = tokio::task::JoinSet::new();
        let mut pipes = vec![
            running_stack(&mut joinset).await,
            running_stack(&mut joinset).await,
        ];

        // Read the public export before causing a drop, without initializing the metric
        // from the test. Also check that both stacks registered a single counter.
        const NAME: &str = "netstack_outbound_queue_full_dropped_packets";
        let exported = || {
            let text = ts_metrics::write_prometheus();
            assert!(text.contains(&format!("# TYPE {NAME} counter\n")));
            exported_counter(NAME)
        };
        let before = exported();
        let sent = 513;
        for pipe in &pipes {
            for i in 0..sent {
                assert!(pipe.tx.try_send(&ack(1000 + i as u16)));
            }
        }
        for pipe in &pipes {
            until("one reply dropped per stack", || {
                pipe.rx.dropped_full() >= 1
            })
            .await;
        }

        // A pipe's count can become visible just before its callback runs. Both drops
        // must reach the export while the queues are still full, before shutdown.
        until("both queue-full callbacks", || {
            super::metric_outbound_queue_full_dropped().value() >= before + 2
        })
        .await;
        // The host DNS stack can also overflow concurrently in TUN tests.
        if cfg!(feature = "tun") {
            assert!(exported() - before >= 2);
        } else {
            assert_eq!(exported() - before, 2);
        }
        tokio::time::timeout(std::time::Duration::from_secs(10), joinset.shutdown())
            .await
            .expect("both drivers stop with their queues full");
        for pipe in &mut pipes {
            assert_eq!(pipe.rx.dropped_full(), 1, "exactly one reply did not fit");
            for i in 0..512 {
                let frame = pipe.rx.try_recv().expect("the oldest 512 replies are kept");
                assert!(
                    is_reset_to(&frame, 1000 + i as u16),
                    "reply {i} out of order"
                );
            }
            assert!(pipe.rx.try_recv().is_none(), "nothing past 512 was kept");
        }
        assert!(exported() - before >= 2);
    }

    /// A TCP connection survives a loss forced by a full output queue: with the server's queue full
    /// of other replies, its SYN-ACK is dropped; once the reader resumes, retransmission completes
    /// the transfer byte for byte, and the stack kept receiving all along.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_recovers_from_a_reply_dropped_on_a_full_output_queue() {
        let _serial = EGRESS_TESTS.lock().await;
        // The production factory uses std::time::Instant, so advancing Tokio time cannot
        // expire smoltcp's retransmission timer. Bound setup, loss and recovery together.
        tokio::time::timeout(std::time::Duration::from_secs(60), tcp_recovery())
            .await
            .expect("the transfer completes after the forced loss");
    }

    async fn tcp_recovery() {
        use core::net::{SocketAddr, SocketAddrV4};

        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const CLIENT: SocketAddrV4 = SocketAddrV4::new(PEER, 40000);
        const SERVER: SocketAddrV4 = SocketAddrV4::new(LOCAL, 8080);
        const LEN: usize = 100_000;

        // The server comes from the production factory; the test keeps its command channel.
        let config = netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        };
        let (mut server_stack, server_pipe) = super::piped_ingress_bounded(config.clone());
        let server_channel = server_stack.command_channel();
        let mut joinset = tokio::task::JoinSet::new();
        joinset.spawn(async move { server_stack.run_tokio().await });
        server_channel
            .set_ips([IpAddr::V4(*SERVER.ip())])
            .await
            .unwrap();
        let listener = server_channel
            .tcp_listen(SocketAddr::V4(SERVER))
            .await
            .unwrap();

        // Fill the server's output queue with resets nobody reads, plus one that overflows.
        for i in 0..=super::EGRESS_QUEUE_PACKETS {
            assert!(server_pipe.tx.try_send(&ack(1000 + i as u16)));
        }
        until("the server's output queue to fill", || {
            server_pipe.rx.dropped_full() == 1
        })
        .await;

        let (mut client_stack, client_pipe) = netstack::piped(config);
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        client_channel
            .set_ips([IpAddr::V4(*CLIENT.ip())])
            .await
            .unwrap();

        // Client -> server: through the dataplane-shaped channel into the production pump.
        let (to_pump, from_dataplane) = crate::dataplane::overlay_queue();
        let mut client_rx = client_pipe.rx;
        joinset.spawn(async move {
            while let Some(pkt) = client_rx.recv_async().await {
                if to_pump
                    .send(vec![ts_packet::PacketMut::from(pkt.to_vec())])
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let server_tx = server_pipe.tx;
        joinset.spawn(async move {
            super::pump_ingress(from_dataplane, server_tx, "test").await;
        });

        let reader = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let mut got = Vec::with_capacity(LEN);
            stream.read_to_end(&mut got).await.unwrap();
            got
        });
        let sent: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let client = {
            let sent = sent.clone();
            tokio::spawn(async move {
                let mut stream = client_channel
                    .tcp_connect(SocketAddr::V4(CLIENT), SocketAddr::V4(SERVER))
                    .await
                    .unwrap();
                stream.write_all(&sent).await.unwrap();
                stream.shutdown().await.unwrap();
            })
        };

        // The server answers the SYN into its full queue: that reply is lost.
        let mut server_rx = server_pipe.rx;
        until("the server's SYN-ACK to be dropped", || {
            server_rx.dropped_full() >= 2
        })
        .await;

        // Resume reading: server -> client, unbounded.
        let client_tx = client_pipe.tx;
        joinset.spawn(async move {
            while let Some(pkt) = server_rx.recv_async().await {
                client_tx.send_async(&pkt).await;
            }
        });

        client.await.unwrap();
        let got = reader.await.unwrap();
        assert!(got == sent, "the server receives exactly what was sent");
        joinset.shutdown().await;
    }

    /// Parking the dataplane reader while both the application and forwarder egress pumps are
    /// driven bounds the dataplane input queue to one batch, lets backpressure reach the lossy
    /// netstack pipes, keeps actor commands responsive, cancels a parked pump promptly, and
    /// delivers packets again once the reader resumes (Go `wgengine/netstack/netstack.go:1088-1111`,
    /// `net/tstun/wrap.go:313,494-523`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_dataplane_bounds_both_egress_pumps_and_cancels_cleanly() {
        use netstack::{HasChannel, netcore::NetstackControl};

        let _serial = EGRESS_TESTS.lock().await;
        let activity =
            crate::dataplane::DatapathActivity::idle_for(std::time::Duration::from_secs(60));
        let (up, mut rx) = crate::dataplane::OverlayToDataplane::for_test(activity);

        let config = netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        };
        let max_batch_bytes = super::EGRESS_BATCH.saturating_mul(config.mtu);
        let (mut stack_a, pipe_a) = super::piped_ingress_bounded(config.clone());
        let (mut stack_b, pipe_b) = super::piped_ingress_bounded(config);
        let channel_a = stack_a.command_channel();
        let channel_b = stack_b.command_channel();

        let mut joinset = tokio::task::JoinSet::new();
        joinset.spawn(async move { stack_a.run_tokio().await });
        joinset.spawn(async move { stack_b.run_tokio().await });
        channel_a.set_ips([IpAddr::V4(LOCAL)]).await.unwrap();
        channel_b.set_ips([IpAddr::V4(LOCAL)]).await.unwrap();

        let pump_a = tokio::spawn(super::pump_egress(
            pipe_a.rx,
            up.clone(),
            max_batch_bytes,
            "application",
        ));
        let pump_b = tokio::spawn(super::pump_egress(
            pipe_b.rx,
            up.clone(),
            max_batch_bytes,
            "forwarder",
        ));

        // Park the dataplane reader (`rx`) and drive both stacks past their pipe + batch capacity.
        let before = super::metric_outbound_queue_full_dropped().value();
        let burst = super::EGRESS_QUEUE_PACKETS + super::EGRESS_BATCH * 4;
        for i in 0..burst {
            assert!(pipe_a.tx.try_send(&ack(2000 + i as u16)));
            assert!(pipe_b.tx.try_send(&ack(4000 + i as u16)));
        }

        // One stack alone can drop at most `burst - EGRESS_QUEUE_PACKETS` replies, so exceeding
        // that total proves both lossy pipes overflowed. Check `rx.len()` here too: tokio's mpsc
        // lowers `capacity()` on permit reservation just before the message becomes visible in
        // `rx.len()`.
        let both_overflowed = (burst - super::EGRESS_QUEUE_PACKETS) as i64 + 1;
        until(
            "the bounded dataplane input to fill and backpressure both netstack pipes",
            || {
                up.capacity() == 0
                    && rx.len() == ts_dataplane::async_tokio::BOUNDED_OVERLAY_INPUT_CAPACITY
                    && super::metric_outbound_queue_full_dropped().value()
                        >= before + both_overflowed
            },
        )
        .await;

        assert_eq!(
            rx.len(),
            ts_dataplane::async_tokio::BOUNDED_OVERLAY_INPUT_CAPACITY,
            "a stalled dataplane must hold at most one queued batch"
        );

        // Both netstack command channels keep making progress while the egress pumps are parked.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            channel_a.set_ips([IpAddr::V4(LOCAL)]),
        )
        .await
        .expect("stack A command responds while dataplane is stalled")
        .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            channel_b.set_ips([IpAddr::V4(LOCAL)]),
        )
        .await
        .expect("stack B command responds while dataplane is stalled")
        .unwrap();

        // Cancelling a parked pump finishes promptly and leaves the shared receiver usable.
        pump_b.abort();
        let aborted = tokio::time::timeout(std::time::Duration::from_secs(5), pump_b)
            .await
            .expect("parked pump cancels promptly");
        assert!(aborted.unwrap_err().is_cancelled());

        // Resume reading: drain what is queued and verify a fresh reply from stack A arrives.
        let first = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("queued batch is readable after release")
            .expect("shared receiver stays open");
        assert!(!first.is_empty());

        // Probe once per drained batch: while `pipe_a`'s lossy egress queue is still full of
        // stalled replies a single probe's reset can be dropped, but once the backlog drains
        // below capacity a probe is guaranteed to be enqueued and delivered.
        const PROBE_PORT: u16 = 55555;
        let found = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                assert!(pipe_a.tx.try_send(&ack(PROBE_PORT)));
                let Some(batch) = rx.recv().await else {
                    return false;
                };
                if batch.iter().any(|p| is_reset_to(p.as_ref(), PROBE_PORT)) {
                    return true;
                }
            }
        })
        .await
        .expect("fresh reply arrives once dataplane drains");
        assert!(found, "the shared receiver closed before the probe's reset");

        pump_a.abort();
        drop(pump_a.await);
        joinset.shutdown().await;
    }

    /// The shared egress pump preserves the 64-packet fast path when bytes permit, and splits
    /// batches when the byte budget is tighter.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pump_egress_preserves_64_packet_fast_path_and_caps_batch_bytes() {
        let _serial = EGRESS_TESTS.lock().await;

        // 1. 64-packet fast path: fill the pipe's 512-slot output queue before starting the pump,
        //    so the first batch sees >64 ready packets and hands off exactly EGRESS_BATCH.
        {
            let mut joinset = tokio::task::JoinSet::new();
            let pipe = running_stack(&mut joinset).await;
            for i in 0..=super::EGRESS_QUEUE_PACKETS {
                assert!(pipe.tx.try_send(&ack(1000 + i as u16)));
            }
            until("pipe output queue full", || pipe.rx.dropped_full() >= 1).await;

            let (up, mut rx) = crate::dataplane::OverlayToDataplane::for_test(
                crate::dataplane::DatapathActivity::new(),
            );
            let pump = tokio::spawn(super::pump_egress(
                pipe.rx,
                up,
                super::EGRESS_BATCH * 1280,
                "fast-path",
            ));
            let batch = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .expect("first batch delivered")
                .expect("channel open");
            assert_eq!(batch.len(), super::EGRESS_BATCH);

            pump.abort();
            drop(pump.await);
            joinset.shutdown().await;
        }

        // 2. Byte cap: each TCP reset is 40 bytes; with max_batch_bytes = 80, the pump caps each
        //    batch at 2 packets even when 512 are queued.
        {
            let mut joinset = tokio::task::JoinSet::new();
            let pipe = running_stack(&mut joinset).await;
            for i in 0..=super::EGRESS_QUEUE_PACKETS {
                assert!(pipe.tx.try_send(&ack(3000 + i as u16)));
            }
            until("pipe output queue full", || pipe.rx.dropped_full() >= 1).await;

            let (up, mut rx) = crate::dataplane::OverlayToDataplane::for_test(
                crate::dataplane::DatapathActivity::new(),
            );
            let pump = tokio::spawn(super::pump_egress(pipe.rx, up, 80, "byte-cap"));
            let batch = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .expect("byte-capped batch delivered")
                .expect("channel open");
            assert_eq!(batch.len(), 2);

            pump.abort();
            drop(pump.await);
            joinset.shutdown().await;
        }
    }

    /// The two ways into the bounded dataplane input. `try_send` (inline rejections) reports a
    /// full queue without waiting and a closed dataplane apart from it (Go `TryInjectOutbound`,
    /// `net/tstun/wrap.go:1524-1538,535-547`). `send_async` (the netstack, forwarder and TUN
    /// pumps) waits for room instead of dropping (Go `InjectOutboundContext`,
    /// `net/tstun/wrap.go:494-523`), and waiting senders are admitted in arrival order, so no pump
    /// starves another. Activity is recorded only when a batch is admitted.
    #[tokio::test]
    async fn overlay_input_waits_in_order_drops_only_best_effort_and_reports_closed() {
        use futures::FutureExt as _;

        let activity =
            crate::dataplane::DatapathActivity::idle_for(std::time::Duration::from_secs(60));
        let (up, mut rx) = crate::dataplane::OverlayToDataplane::for_test(activity.clone());
        let pkt = |tag: u8| vec![ts_packet::PacketMut::from(vec![tag; 20])];

        // Fill the single slot.
        up.try_send(pkt(1)).expect("first batch fits");
        assert!(
            activity.idle_duration() < std::time::Duration::from_secs(5),
            "admitted batch records datapath activity"
        );

        // A best-effort reply is refused at once while the queue is full.
        assert!(matches!(
            up.try_send(pkt(2)),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        ));

        // Two pumps wait for room; neither is dropped and neither resolves while the slot is held.
        let a = tokio::spawn({
            let up = up.clone();
            async move { up.send_async(pkt(10)).await.is_ok() }
        });
        tokio::task::yield_now().await;
        let b = tokio::spawn({
            let up = up.clone();
            async move { up.send_async(pkt(20)).await.is_ok() }
        });
        tokio::task::yield_now().await;
        assert_eq!(rx.len(), 1, "waiting senders do not grow the queue");
        // Each freed slot goes to the oldest waiter; a best-effort reply cannot take it first.
        let mut order = Vec::new();
        for waiters_left in [2, 1] {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .expect("a waiting sender is admitted once the slot frees")
                .expect("receiver open");
            order.push(got[0].as_ref()[0]);
            assert!(
                matches!(
                    up.try_send(pkt(99)),
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_))
                ),
                "the freed slot belongs to a waiting sender ({waiters_left} left)"
            );
        }
        let got = rx.recv().await.expect("receiver open");
        order.push(got[0].as_ref()[0]);
        assert_eq!(
            order,
            [1, 10, 20],
            "waiters are admitted in arrival order, none dropped"
        );
        assert!(a.await.unwrap() && b.await.unwrap());

        // Once the dataplane receiver is gone, both ways report it, without recording activity.
        let closed_activity =
            crate::dataplane::DatapathActivity::idle_for(std::time::Duration::from_secs(60));
        let (closed_up, closed_rx) =
            crate::dataplane::OverlayToDataplane::for_test(closed_activity.clone());
        drop(closed_rx);
        assert!(matches!(
            closed_up.try_send(pkt(4)),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
        ));
        assert!(matches!(
            closed_up.send_async(pkt(6)).now_or_never(),
            Some(Err(_))
        ));
        assert!(
            closed_activity.idle_duration() >= std::time::Duration::from_secs(60),
            "failed send must not record datapath activity"
        );
    }

    /// `DataPlane::step` drains the bounded runtime overlay input queue and frees its slot.
    #[tokio::test]
    async fn dataplane_step_drains_bounded_overlay_input() {
        let dp = ts_dataplane::async_tokio::DataPlane::new(ts_tunnel::NodeKeyPair::new());
        let (_id, tx, _rx) = dp.new_bounded_overlay_transport().await;
        let batch = || vec![ts_packet::PacketMut::from(vec![0x45, 0, 0, 20])];

        tx.try_send(batch()).expect("first batch fits");
        assert!(matches!(
            tx.try_send(batch()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        ));

        dp.step().await;

        tx.try_send(batch()).expect("step drained the bounded slot");
    }
}

#[cfg(test)]
mod idle_derp;

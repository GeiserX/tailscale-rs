//! Where a packet of a netstack goes. Go v1.106.0 routes before admission
//! (wgengine/netstack/netstack.go:1068-1082,1190-1218,1258-1275). Our pipes are per stack, so a
//! packet is routed after it, and a refused one only to count it.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::OnceLock,
};

use netstack::netcore::smoltcp::wire::{Ipv4Packet, Ipv6Packet};
use ts_metrics::Metric;

const SERVICE_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
const SERVICE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53));

#[derive(Clone, Default)]
pub(super) struct Addresses {
    pub local: Vec<IpAddr>,
    pub vip: Vec<IpAddr>,
}

#[derive(PartialEq)]
pub(super) enum Queue {
    WireGuard,
    Host,
    Loopback,
}

impl Addresses {
    /// `None` for what is not an IP packet.
    pub(super) fn queue_for(&self, packet: &[u8]) -> Option<Queue> {
        let (src, dst) = endpoints(packet)?;
        let local = self.local.contains(&dst);
        Some(
            if matches!(src, SERVICE_V4 | SERVICE_V6) || (local && self.vip.contains(&src)) {
                Queue::Host
            } else if local {
                Queue::Loopback
            } else {
                Queue::WireGuard
            },
        )
    }
}

pub(super) struct Counters {
    wireguard: &'static Metric,
    host: &'static Metric,
    loopback: &'static Metric,
    peer_drops: &'static Metric,
}

// Register once across application, forwarding and DNS stacks. Go exposes the
// per-queue counters in netstack.go:2299-2305 and the shared user metric in
// util/usermetric/metrics.go:50-57,70-78.
pub(super) fn counters() -> &'static Counters {
    static COUNTERS: OnceLock<Counters> = OnceLock::new();
    COUNTERS.get_or_init(|| Counters {
        wireguard: Metric::new_counter("counter_outbound_queue_full_dropped_packets_wireguard"),
        host: Metric::new_counter("counter_outbound_queue_full_dropped_packets_host"),
        loopback: Metric::new_counter("counter_outbound_queue_full_dropped_packets_loopback"),
        peer_drops: Metric::new_counter_with_reason(
            "tailscaled_outbound_dropped_packets_total",
            "queue_full",
        ),
    })
}

impl Counters {
    // Only WireGuard-bound drops contribute to the user metric (link_endpoint.go:408-419,
    // netstack.go:472-478). An unrecognised frame still counts in the aggregate.
    pub(super) fn record(&self, packet: &[u8], addresses: &Addresses) {
        match addresses.queue_for(packet) {
            None => {}
            Some(Queue::Host) => self.host.inc(),
            Some(Queue::Loopback) => self.loopback.inc(),
            Some(Queue::WireGuard) => {
                self.wireguard.inc();
                self.peer_drops.inc();
            }
        }
    }
}

fn endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            Some((ip.src_addr().into(), ip.dst_addr().into()))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            Some((ip.src_addr().into(), ip.dst_addr().into()))
        }
        _ => None,
    }
}

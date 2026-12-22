//! Outbound overlay routing, for originating from the local device.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ts_bart::{RoutingTable, Table};
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, PeerId};

/// The Tailscale service IPv4 address, Go `tsaddr.TailscaleServiceIP` (`100.100.100.100`).
const SERVICE_IPV4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// The Tailscale service IPv6 address, Go `tsaddr.TailscaleServiceIPv6` (`fd7a:115c:a1e0::53`).
const SERVICE_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

/// Whether `addr` is one of the two Tailscale service addresses.
///
/// Both are this node's own. No peer owns them, so a packet to either one must never be sent over
/// WireGuard, whatever the route table says. Go handles both before peer routing: its
/// `handleLocalPackets` (`wgengine/netstack/netstack.go`) absorbs every packet to either address.
fn is_service_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4 == SERVICE_IPV4,
        IpAddr::V6(v6) => v6 == SERVICE_IPV6,
    }
}

/// An outbound routing action.
#[derive(Debug, Clone)]
pub enum RouteAction {
    /// Drop the packet.
    ///
    /// This is semantically equivalent to having no route, and can be used
    /// to notch out a set of addresses from a larger route.
    Drop,

    /// Send to a wireguard peer.
    Wireguard(PeerId),

    /// Loop the packet back to a local overlay transport.
    ///
    /// Used for things like DNS serving.
    Loopback(OverlayTransportId),
}

/// Routes packets that originate from the local device.
#[derive(Default)]
pub struct Router {
    table: Table<RouteAction>,
}

/// The result of routing a batch of packets.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Result {
    /// Packets to send through wireguard.
    pub to_wireguard: HashMap<PeerId, Vec<PacketMut>>,
    /// Packets to return to a local transport.
    pub loopback: HashMap<OverlayTransportId, Vec<PacketMut>>,
}

impl Router {
    /// Assigns a batch of packets to their next hop.
    ///
    /// Packets that don't match any routes are dropped. So is every packet to a Tailscale service
    /// address (`100.100.100.100` or `fd7a:115c:a1e0::53`), before the route lookup: those are
    /// handled on this node, and a selected exit node's default route would otherwise match them
    /// and send them to that peer.
    ///
    /// Each next hop gets its packets in the order they were given, also when they have different
    /// destinations, as behind a subnet router or an exit node (wireguard-go
    /// `device/send.go:423-471`).
    pub fn route(&self, packets: impl IntoIterator<Item = PacketMut>) -> Result {
        let mut ret = Result::default();

        for packet in packets {
            let Some(addr) = packet.get_dst_addr() else {
                continue;
            };
            let _span = tracing::trace_span!("route_by_addr", %addr, len = packet.len()).entered();

            if is_service_addr(addr) {
                tracing::trace!("tailscale service address; never routed");
                continue;
            }

            match self.table.lookup(addr) {
                Some(RouteAction::Wireguard(peer)) => {
                    tracing::trace!(%peer, "wireguard");
                    ret.to_wireguard.entry(*peer).or_default().push(packet);
                }
                Some(RouteAction::Loopback(id)) => {
                    tracing::trace!(overlay_id = ?id, "loopback");
                    ret.loopback.entry(*id).or_default().push(packet);
                }
                Some(RouteAction::Drop) => {
                    tracing::trace!("explicit drop");
                }
                None => {
                    tracing::trace!("no route");
                }
            }
        }

        ret
    }

    /// Look up the WireGuard peer that would route a packet to `addr`, if any.
    ///
    /// Tailscale service addresses (`100.100.100.100` / `fd7a:115c:a1e0::53`) return `None` even
    /// when a default exit-node route is installed, matching [`Self::route`].
    pub fn lookup_peer(&self, addr: IpAddr) -> Option<PeerId> {
        if is_service_addr(addr) {
            return None;
        }
        match self.table.lookup(addr) {
            Some(RouteAction::Wireguard(peer)) => Some(*peer),
            _ => None,
        }
    }

    /// Replaces the router's current routes with the provided ones.
    ///
    /// Returns the previous set of routes.
    pub fn swap(&mut self, routes: Table<RouteAction>) -> Table<RouteAction> {
        std::mem::replace(&mut self.table, routes)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    /// Build a minimal IPv4 packet with the given destination.
    fn v4_packet(dst: Ipv4Addr, payload: &[u8]) -> PacketMut {
        let mut packet = PacketMut::new(20);
        packet[0] = 0x45;
        packet[16..20].copy_from_slice(dst.octets().as_ref());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn test_outbound_overlay() {
        let peer_a = PeerId(0);
        let peer_b = PeerId(1);
        let magicdns = 42.into();

        let mut routes = Table::default();
        routes.insert(
            "1.2.3.4/32".parse().unwrap(),
            RouteAction::Wireguard(peer_a),
        );
        routes.insert(
            "2.3.4.0/24".parse().unwrap(),
            RouteAction::Wireguard(peer_b),
        );
        routes.insert(
            "100.100.100.101/32".parse().unwrap(),
            RouteAction::Loopback(magicdns),
        );

        let mut router = Router::default();
        let prev = router.swap(routes);
        assert_eq!(prev.size4(), 0);
        assert_eq!(prev.size6(), 0);

        let pkt_a = v4_packet("1.2.3.4".parse().unwrap(), b"for peer A");
        let pkt_b = v4_packet("2.3.4.15".parse().unwrap(), b"for peer B");
        let pkt_magicdns = v4_packet("100.100.100.101".parse().unwrap(), b"for magicdns");
        let pkt_drop = v4_packet("8.8.8.8".parse().unwrap(), b"dropped");
        let packets = vec![pkt_a.clone(), pkt_b.clone(), pkt_magicdns.clone(), pkt_drop];
        let got = router.route(packets);
        let want = Result {
            to_wireguard: HashMap::from([(peer_a, vec![pkt_a]), (peer_b, vec![pkt_b])]),
            loopback: HashMap::from([(magicdns, vec![pkt_magicdns])]),
        };
        assert_eq!(got, want);
    }

    /// A peer that carries many destinations gets their packets in the order they were written,
    /// interleaved with another peer's and with loopback traffic (wireguard-go `device/send.go:
    /// 424-471` appends each packet to its peer's queue as it reads it).
    #[test]
    fn each_next_hop_keeps_the_order_packets_were_written_in() {
        let (exit, other, local) = (PeerId(1), PeerId(2), OverlayTransportId(3));
        let mut routes = Table::default();
        routes.insert("0.0.0.0/0".parse().unwrap(), RouteAction::Wireguard(exit));
        routes.insert(
            "100.64.0.2/32".parse().unwrap(),
            RouteAction::Wireguard(other),
        );
        routes.insert(
            "100.100.100.101/32".parse().unwrap(),
            RouteAction::Loopback(local),
        );
        let mut router = Router::default();
        router.swap(routes);

        // 32 distinct internet destinations behind the exit peer, each followed by a packet to the
        // other peer and one to the loopback transport.
        let mut packets = Vec::new();
        let (mut want_exit, mut want_other, mut want_local) = (Vec::new(), Vec::new(), Vec::new());
        for i in 0u8..32 {
            let to_exit = v4_packet(Ipv4Addr::new(198, 51, 100, i), &[i]);
            let to_other = v4_packet(Ipv4Addr::new(100, 64, 0, 2), &[i]);
            let to_local = v4_packet(Ipv4Addr::new(100, 100, 100, 101), &[i]);
            packets.extend([to_exit.clone(), to_other.clone(), to_local.clone()]);
            want_exit.push(to_exit);
            want_other.push(to_other);
            want_local.push(to_local);
        }

        let got = router.route(packets);
        assert_eq!(got.to_wireguard[&exit], want_exit);
        assert_eq!(got.to_wireguard[&other], want_other);
        assert_eq!(got.loopback[&local], want_local);
    }

    /// Build a minimal IPv6 packet with the given destination.
    fn v6_packet(dst: Ipv6Addr, payload: &[u8]) -> PacketMut {
        let mut packet = PacketMut::new(40);
        packet[0] = 0x60;
        packet[24..40].copy_from_slice(dst.octets().as_ref());
        packet.extend_from_slice(payload);
        packet
    }

    /// A packet to either Tailscale service address is dropped even when a selected exit node's
    /// default routes (`0.0.0.0/0` and `::/0`) match it, and even when a more specific route names
    /// the address itself. Go handles both addresses on the node, before peer routing. Ordinary
    /// traffic on the same default routes still goes to the exit peer.
    #[test]
    fn service_addresses_never_route_to_a_peer() {
        let exit = PeerId(7);
        let other = PeerId(8);
        let mut routes = Table::default();
        routes.insert("0.0.0.0/0".parse().unwrap(), RouteAction::Wireguard(exit));
        routes.insert("::/0".parse().unwrap(), RouteAction::Wireguard(exit));
        routes.insert(
            "100.100.100.100/32".parse().unwrap(),
            RouteAction::Wireguard(other),
        );
        routes.insert(
            "fd7a:115c:a1e0::53/128".parse().unwrap(),
            RouteAction::Wireguard(other),
        );
        let mut router = Router::default();
        router.swap(routes);

        let pkt_v4 = v4_packet("8.8.8.8".parse().unwrap(), b"to the internet");
        let pkt_v6 = v6_packet("2001:db8::1".parse().unwrap(), b"to the internet");
        let packets = vec![
            v4_packet(SERVICE_IPV4, b"quad-100"),
            v6_packet(SERVICE_IPV6, b"ipv6 service ip"),
            pkt_v4.clone(),
            pkt_v6.clone(),
        ];
        let got = router.route(packets);
        assert!(got.loopback.is_empty());
        assert_eq!(
            got.to_wireguard.keys().collect::<Vec<_>>(),
            vec![&exit],
            "no service-address packet reaches any peer"
        );
        let mut to_exit = got.to_wireguard[&exit].clone();
        to_exit.sort_by_key(|p| p.as_ref().to_vec());
        let mut want = vec![pkt_v4, pkt_v6];
        want.sort_by_key(|p| p.as_ref().to_vec());
        assert_eq!(
            to_exit, want,
            "only the ordinary traffic reaches the exit peer"
        );
    }
}

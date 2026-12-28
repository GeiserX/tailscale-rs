//! Where a datagram came from, as far as the handshake checks under load tell one origin from another.

use core::net::{IpAddr, Ipv6Addr, SocketAddr};

use ts_transport::{Path, UnderlayTransportId};

use crate::config::PeerId;

/// Where the underlay got a datagram from ([`crate::Endpoint::recv_from`]).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Source {
    /// The peer that the underlay found for the datagram.
    ///
    /// Only [`Path::Authenticated`] proves it. For the other paths it is the peer that owns the source
    /// address, and anyone can send with that address.
    pub peer: PeerId,
    /// The way the datagram came. A cookie reply goes back on it.
    pub path: Path,
}

/// What the limit of handshake messages under load is counted for ([`Source::limit_key`]).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub(super) enum LimitKey {
    /// A host that sends UDP to us: its IPv4 address in IPv6 form, or the /64 of its IPv6 address.
    Host(Ipv6Addr),
    /// One session of a peer relay.
    Relay(SocketAddr, u32),
    /// A peer of a transport that authenticates its peers.
    Peer(UnderlayTransportId, PeerId),
}

impl Source {
    /// What counts as one source for the limit of handshake messages under load.
    ///
    /// For direct UDP it is the IP address without the port, as in wireguard-go (`DstIP`). Go counts
    /// each IPv6 address for itself. A host commonly has a whole /64, so here a /64 is one source.
    ///
    /// Go also takes the address of a peer relay alone. Here each session of the relay counts for
    /// itself, so that peers behind one relay do not share a limit. The relay's port is part of it
    /// because two relays can have the same address and each numbers its own sessions.
    pub(super) fn limit_key(&self) -> LimitKey {
        match self.path {
            Path::Direct(addr) => LimitKey::Host(match addr.ip().to_canonical() {
                IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64),
            }),
            Path::PeerRelay { relay, vni } => {
                let relay = SocketAddr::new(relay.ip().to_canonical(), relay.port());
                LimitKey::Relay(relay, vni)
            }
            Path::Authenticated(transport) => LimitKey::Peer(transport, self.peer),
        }
    }

    /// What a cookie for this source is bound to (the `src` argument of wireguard-go's
    /// `CookieChecker.CreateReply` and `CheckMAC2`).
    ///
    /// Everything needed to open a cookie reply is public, so whoever sees one can use the cookie. It
    /// must not be worth anything on another way to this node. Go uses the source address
    /// (`lazyEndpoint.DstToBytes`, `wgengine/magicsock/magicsock.go`) without the identifier of a
    /// peer relay, and one made-up address for each peer it already knows (`endpoint.DstToBytes`).
    pub(super) fn cookie_binding(&self) -> [u8; 27] {
        let mut binding = [0; 27];
        let (kind, rest) = binding.split_at_mut(1);
        let mut address = |addr: SocketAddr| {
            let ip = match addr.ip() {
                IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                IpAddr::V6(ip) => ip,
            };
            let scope = match addr {
                SocketAddr::V4(_) => 0,
                SocketAddr::V6(addr) => addr.scope_id(),
            };
            rest[..16].copy_from_slice(&ip.octets());
            rest[16..18].copy_from_slice(&addr.port().to_be_bytes());
            rest[18..22].copy_from_slice(&scope.to_be_bytes());
        };
        match self.path {
            Path::Direct(addr) => address(addr),
            Path::PeerRelay { relay, vni } => {
                kind[0] = 1;
                address(relay);
                rest[22..].copy_from_slice(&vni.to_be_bytes());
            }
            // Here the peer is part of the origin: the transport carries all of its peers.
            Path::Authenticated(transport) => {
                kind[0] = 2;
                rest[..4].copy_from_slice(&transport.0.to_be_bytes());
                rest[4..8].copy_from_slice(&self.peer.0.to_be_bytes());
            }
        }
        binding
    }
}

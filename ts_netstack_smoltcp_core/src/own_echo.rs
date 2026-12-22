//! Keeps smoltcp from answering a ping to an address that is not the interface's own.
//!
//! smoltcp's echo reply has no such check: it also answers broadcasts, and every address when the
//! interface accepts any IP. A forwarder would then report hosts as up that do not answer. Go
//! leaves a ping to a subnet address to a real ping (v1.106.0
//! `wgengine/netstack/netstack.go:1501-1516`).

use smoltcp::{
    phy::{Device, DeviceCapabilities, Medium, PacketMeta, RxToken},
    time::Instant,
    wire::{
        Icmpv4Message, Icmpv6Message, IpAddress, IpCidr, IpProtocol, IpVersion, Ipv4Packet,
        Ipv6ExtHeader, Ipv6Packet,
    },
};

/// A device that drops echo requests to an address outside `own` as they are received.
pub(crate) struct OwnEchoOnly<'d, D> {
    pub(crate) dev: &'d mut D,
    pub(crate) own: &'d [IpCidr],
}

impl<D: Device> Device for OwnEchoOnly<'_, D> {
    type RxToken<'a>
        = OwnEchoToken<'a, D::RxToken<'a>>
    where
        Self: 'a;
    type TxToken<'a>
        = D::TxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, now: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let ip = self.dev.capabilities().medium == Medium::Ip;
        let (rx, tx) = self.dev.receive(now)?;
        let own = ip.then_some(self.own);
        Some((OwnEchoToken { rx, own }, tx))
    }

    fn transmit(&mut self, now: Instant) -> Option<Self::TxToken<'_>> {
        self.dev.transmit(now)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.dev.capabilities()
    }
}

pub(crate) struct OwnEchoToken<'a, R> {
    rx: R,
    /// `None` when the frames are not IP packets.
    own: Option<&'a [IpCidr]>,
}

impl<R: RxToken> RxToken for OwnEchoToken<'_, R> {
    fn consume<T, F>(self, f: F) -> T
    where
        F: FnOnce(&[u8]) -> T,
    {
        self.rx.consume(|packet| {
            let foreign = self.own.is_some_and(|own| {
                echo_request_dst(packet)
                    .is_some_and(|dst| !own.iter().any(|cidr| cidr.address() == dst))
            });
            // smoltcp ignores an empty frame.
            f(if foreign { &[] } else { packet })
        })
    }

    fn meta(&self) -> PacketMeta {
        self.rx.meta()
    }
}

/// The destination of `packet` if it is an echo request, or a later fragment of an ICMPv4 message:
/// that one does not tell the type, and alone it would hold smoltcp's only reassembly buffer.
fn echo_request_dst(packet: &[u8]) -> Option<IpAddress> {
    if packet.is_empty() {
        return None;
    }
    match IpVersion::of_packet(packet).ok()? {
        IpVersion::Ipv4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            let echo = ip.next_header() == IpProtocol::Icmp
                && (ip.frag_offset() != 0
                    || ip
                        .payload()
                        .first()
                        .is_some_and(|t| Icmpv4Message::from(*t) == Icmpv4Message::EchoRequest));
            echo.then(|| ip.dst_addr().into())
        }
        IpVersion::Ipv6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            let (mut next, mut payload) = (ip.next_header(), ip.payload());
            // The only extension header smoltcp reads past.
            if next == IpProtocol::HopByHop {
                let header = Ipv6ExtHeader::new_checked(payload).ok()?;
                next = header.next_header();
                payload = payload.get(usize::from(header.header_len()) * 8 + 8..)?;
            }
            let echo = next == IpProtocol::Icmpv6
                && payload
                    .first()
                    .is_some_and(|t| Icmpv6Message::from(*t) == Icmpv6Message::EchoRequest);
            echo.then(|| ip.dst_addr().into())
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;

    use bytes::Bytes;
    use smoltcp::{
        phy::{ChecksumCapabilities, Medium},
        time::Instant,
        wire::{IPV4_HEADER_LEN, Icmpv4Packet, Icmpv4Repr, IpProtocol, Ipv4Packet, Ipv4Repr},
    };

    use crate::{Config, Netstack, Pipe, PipeDev};

    /// An echo request in two fragments, of which the first holds only the ICMP header.
    fn fragments(dst: Ipv4Addr) -> [Bytes; 2] {
        let caps = ChecksumCapabilities::default();
        let echo = Icmpv4Repr::EchoRequest {
            ident: 7,
            seq_no: 1,
            data: b"hello",
        };
        let mut icmp = alloc::vec![0; echo.buffer_len()];
        echo.emit(&mut Icmpv4Packet::new_unchecked(&mut icmp[..]), &caps);
        [(true, 0, &icmp[..8]), (false, 8, &icmp[8..])].map(|(more, offset, payload)| {
            let ip = Ipv4Repr {
                src_addr: Ipv4Addr::new(100, 64, 0, 1),
                dst_addr: dst,
                next_header: IpProtocol::Icmp,
                payload_len: payload.len(),
                hop_limit: 64,
            };
            let mut bytes = alloc::vec![0; IPV4_HEADER_LEN + payload.len()];
            let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ip.emit(&mut packet, &caps);
            packet.payload_mut().copy_from_slice(payload);
            packet.set_dont_frag(false);
            packet.set_more_frags(more);
            packet.set_frag_offset(offset);
            packet.fill_checksum();
            bytes.into()
        })
    }

    #[test]
    fn fragmented_request_is_answered_only_for_an_own_address() {
        let own = Ipv4Addr::new(100, 64, 0, 2);
        let mut stack = Netstack::new(Config::default(), Instant::ZERO);
        assert!(stack.direct_set_ips([own.into()]));
        stack.iface.set_any_ip(true);
        let (peer, pipe) = Pipe::unbounded();
        let mut dev = PipeDev {
            pipe,
            medium: Medium::Ip,
            mtu: 1280,
        };

        for (dst, replies) in [(Ipv4Addr::new(100, 70, 8, 13), 0), (own, 1)] {
            for fragment in fragments(dst) {
                peer.tx.send(fragment).unwrap();
            }
            stack.poll_device_io(Instant::ZERO, &mut dev);
            assert_eq!(peer.rx.drain().count(), replies, "{dst}");
        }
    }
}

//! Integration tests for ping over a piped pair of netstacks.
//!
//! A netstack answers echo requests to its own addresses, as gVisor does in Go's netstack mode.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use ts_netstack_smoltcp_socket::{CreateSocket, ping};

extern crate ts_netstack_smoltcp_core as netcore;

use netcore::{
    NetstackControl,
    smoltcp::{
        phy::ChecksumCapabilities,
        wire::{
            IPV4_HEADER_LEN, IPV6_HEADER_LEN, Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr,
            IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
        },
    },
};

#[path = "../examples/common/mod.rs"]
pub mod common;

#[tokio::test]
async fn ping_peer_returns_rtt() -> common::Result<()> {
    common::init();

    let (stack_a, _stack_b) = common::spawn_piped_netstacks(Default::default(), None).await?;

    let rtt = ping(
        &stack_a,
        common::NETSTACK_IP,
        IpAddr::V4(common::NETSTACK_IP2),
        Duration::from_secs(5),
    )
    .await
    .expect("ping should succeed");

    assert!(rtt <= Duration::from_secs(5), "rtt within timeout: {rtt:?}");
    Ok(())
}

#[tokio::test]
async fn ping_rejects_ipv6() -> common::Result<()> {
    common::init();

    let (stack_a, _stack_b) = common::spawn_piped_netstacks(Default::default(), None).await?;

    let err = ping(
        &stack_a,
        common::NETSTACK_IP,
        "::1".parse::<IpAddr>().unwrap(),
        Duration::from_millis(200),
    )
    .await
    .expect_err("ipv6 ping must be rejected");

    assert!(matches!(
        err,
        ts_netstack_smoltcp_socket::PingError::Ipv6Unsupported
    ));
    Ok(())
}

#[tokio::test]
async fn ping_to_an_address_nobody_owns_times_out() -> common::Result<()> {
    common::init();

    // stack_b answers only for its own address.
    let (stack_a, _stack_b) = common::spawn_piped_netstacks(Default::default(), None).await?;

    let err = ping(
        &stack_a,
        common::NETSTACK_IP,
        "192.168.32.99".parse::<IpAddr>().unwrap(),
        Duration::from_millis(300),
    )
    .await
    .expect_err("ping must time out when nobody owns the address");

    assert!(matches!(
        err,
        ts_netstack_smoltcp_socket::PingError::Timeout
    ));
    Ok(())
}

/// An IPv4 echo request with sequence number `seq_no`.
fn echo_v4(src: Ipv4Addr, dst: Ipv4Addr, seq_no: u16) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let echo = Icmpv4Repr::EchoRequest {
        ident: 7,
        seq_no,
        data: b"hello",
    };
    let ip = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Icmp,
        payload_len: echo.buffer_len(),
        hop_limit: 64,
    };
    let mut packet = vec![0; IPV4_HEADER_LEN + echo.buffer_len()];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet[..]), &caps);
    echo.emit(
        &mut Icmpv4Packet::new_unchecked(&mut packet[IPV4_HEADER_LEN..]),
        &caps,
    );
    packet
}

/// An IPv6 echo request with sequence number `seq_no`, behind a hop-by-hop header if `hop_by_hop`.
fn echo_v6(src: Ipv6Addr, dst: Ipv6Addr, seq_no: u16, hop_by_hop: bool) -> Vec<u8> {
    let echo = Icmpv6Repr::EchoRequest {
        ident: 7,
        seq_no,
        data: b"hello",
    };
    // Next header, length 0 (8 bytes), and one PadN option that fills it.
    let extension: &[u8] = if hop_by_hop {
        &[IpProtocol::Icmpv6.into(), 0, 1, 4, 0, 0, 0, 0]
    } else {
        &[]
    };
    let ip = Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: if hop_by_hop {
            IpProtocol::HopByHop
        } else {
            IpProtocol::Icmpv6
        },
        payload_len: extension.len() + echo.buffer_len(),
        hop_limit: 64,
    };
    let icmp_at = IPV6_HEADER_LEN + extension.len();
    let mut packet = vec![0; icmp_at + echo.buffer_len()];
    ip.emit(&mut Ipv6Packet::new_unchecked(&mut packet[..]));
    packet[IPV6_HEADER_LEN..icmp_at].copy_from_slice(extension);
    echo.emit(
        &src,
        &dst,
        &mut Icmpv6Packet::new_unchecked(&mut packet[icmp_at..]),
        &ChecksumCapabilities::default(),
    );
    packet
}

/// `ping` is IPv4 only, so this sends the ICMPv6 echo requests by hand.
#[tokio::test]
async fn ipv6_echo_request_to_own_address_is_answered() -> common::Result<()> {
    common::init();

    let (a_ip, b_ip): (Ipv6Addr, Ipv6Addr) = ("fd7a::1".parse()?, "fd7a::2".parse()?);
    let (stack_a, stack_b) = common::spawn_piped_netstacks(Default::default(), None).await?;
    stack_a.set_ips([a_ip.into()]).await?;
    stack_b.set_ips([b_ip.into()]).await?;

    let sock = stack_a.raw_open(false, IpProtocol::Icmpv6).await?;
    // A raw socket sends only packets of its own protocol.
    let hop_by_hop_sock = stack_a.raw_open(false, IpProtocol::HopByHop).await?;
    for (seq_no, hop_by_hop) in [(3, false), (4, true)] {
        let sender = if hop_by_hop { &hop_by_hop_sock } else { &sock };
        sender
            .send(&echo_v6(a_ip, b_ip, seq_no, hop_by_hop))
            .await?;
        let reply = tokio::time::timeout(Duration::from_secs(5), sock.recv_bytes()).await??;

        let packet = Ipv6Packet::new_checked(&reply[..])?;
        assert_eq!((packet.src_addr(), packet.dst_addr()), (b_ip, a_ip));
        let icmp = Icmpv6Packet::new_checked(packet.payload())?;
        assert_eq!(
            Icmpv6Repr::parse(&b_ip, &a_ip, &icmp, &ChecksumCapabilities::default())?,
            Icmpv6Repr::EchoReply {
                ident: 7,
                seq_no,
                data: b"hello",
            }
        );
    }
    Ok(())
}

/// Stack B accepts any IP, as the forwarder's does. The replies keep the order of the requests, so
/// the first one must be to the last request, the only one for an address that B owns.
async fn only_own_addresses_answer(
    stack_a: netcore::Channel,
    stack_b: netcore::Channel,
) -> common::Result<()> {
    let (a4, b4) = (common::NETSTACK_IP, common::NETSTACK_IP2);
    let (a6, b6): (Ipv6Addr, Ipv6Addr) = ("fd7a::1".parse()?, "fd7a::2".parse()?);
    stack_a.set_ips([a4.into(), a6.into()]).await?;
    stack_b.set_ips([b4.into(), b6.into()]).await?;
    stack_b.set_any_ip(true).await?;

    let v4 = stack_a.raw_open(true, IpProtocol::Icmp).await?;
    for dst in ["100.70.8.13", "192.0.2.1", "255.255.255.255", "224.0.0.1"] {
        v4.send(&echo_v4(a4, dst.parse()?, 1)).await?;
    }
    v4.send(&echo_v4(a4, b4, 2)).await?;
    let reply = tokio::time::timeout(Duration::from_secs(5), v4.recv_bytes()).await??;
    assert_eq!(Ipv4Packet::new_checked(&reply[..])?.src_addr(), b4);

    let v6 = stack_a.raw_open(false, IpProtocol::Icmpv6).await?;
    // A raw socket sends only packets of its own protocol.
    let hop_by_hop_sock = stack_a.raw_open(false, IpProtocol::HopByHop).await?;
    for (sender, hop_by_hop) in [(&v6, false), (&hop_by_hop_sock, true)] {
        for dst in ["fd7a::99".parse()?, b6] {
            sender.send(&echo_v6(a6, dst, 1, hop_by_hop)).await?;
        }
        let reply = tokio::time::timeout(Duration::from_secs(5), v6.recv_bytes()).await??;
        assert_eq!(Ipv6Packet::new_checked(&reply[..])?.src_addr(), b6);
    }
    Ok(())
}

#[tokio::test]
async fn only_own_addresses_answer_async() -> common::Result<()> {
    common::init();
    let (a, b) = common::spawn_piped_netstacks(Default::default(), None).await?;
    only_own_addresses_answer(a, b).await
}

#[tokio::test]
async fn only_own_addresses_answer_blocking() -> common::Result<()> {
    common::init();
    let (a, b) = tokio::task::spawn_blocking(|| {
        common::spawn_piped_netstacks_threaded(Default::default(), None)
    })
    .await??;
    only_own_addresses_answer(a, b).await
}

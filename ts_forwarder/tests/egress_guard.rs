//! Leak firewall: where the public dialers may take a peer's traffic.
//!
//! A `RealDialer` is the single place where an overlay flow becomes a real OS socket. A node that
//! hides its host's address depends on two properties, for IPv4 and IPv6 alike:
//! - [`DirectDialer`], the default, never takes exit-node traffic out;
//! - [`ProxyExitDialer`] never falls back to a direct connection. It refuses what the proxy cannot
//!   carry.
//!
//! These tests use the public API only. The `forwarder_egress` check of the `checks` crate makes
//! sure that no other file of `ts_forwarder` opens a socket.

use std::net::SocketAddr;

use ts_forwarder::{
    DialError, DirectDialer, FlowClass, HostExitDialer, ProxyConfig, ProxyExitDialer, ProxyScheme,
    RealDialer,
};

/// Destinations of both families, on the internet and elsewhere.
fn dsts() -> Vec<SocketAddr> {
    [
        "8.8.8.8:443",
        "[2606:4700:4700::1111]:443",
        "[fd7a:115c:a1e0:b1a:0:7:a01:203]:443",
        "[::1]:80",
        "[::]:80",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect()
}

#[tokio::test]
async fn direct_dialer_never_takes_exit_traffic_out() {
    for dst in dsts() {
        assert!(
            matches!(
                DirectDialer.dial_tcp(FlowClass::ExitNode, dst).await,
                Err(DialError::ExitEgressRefused)
            ),
            "{dst}"
        );
        assert!(
            matches!(
                DirectDialer.dial_udp(FlowClass::ExitNode, dst, 0).await,
                Err(DialError::ExitEgressRefused)
            ),
            "{dst}"
        );
    }
}

/// An exit user must not reach this host's own services or its private network.
#[tokio::test]
async fn host_exit_dialer_keeps_ipv6_exit_traffic_on_the_internet() {
    let service = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    for dst in [
        service.local_addr().unwrap(),
        "[::ffff:127.0.0.1]:80".parse().unwrap(),
        "[fd00:ec2::254]:80".parse().unwrap(),
        "[fd7a:115c:a1e0::1]:443".parse().unwrap(),
        "[fd7a:115c:a1e0:b1a:0:7:a01:203]:443".parse().unwrap(),
        "[fe80::1]:80".parse().unwrap(),
    ] {
        assert!(
            matches!(
                HostExitDialer.dial_tcp(FlowClass::ExitNode, dst).await,
                Err(DialError::ForbiddenDestination(_))
            ),
            "{dst}"
        );
        assert!(
            matches!(
                HostExitDialer.dial_udp(FlowClass::ExitNode, dst, 0).await,
                Err(DialError::ForbiddenDestination(_))
            ),
            "{dst}"
        );
    }
}

/// No IPv6 flow gets past the proxy dialer: not to the proxy, and not directly. The services here
/// answer, so a direct connection would succeed.
#[tokio::test]
async fn proxy_dialer_refuses_ipv6_and_never_dials_it_directly() {
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let dialer = ProxyExitDialer::new(ProxyConfig {
        addr: proxy.local_addr().unwrap(),
        scheme: ProxyScheme::Socks5,
        auth: None,
    });
    for dst in [
        service.local_addr().unwrap(),
        "[2606:4700:4700::1111]:443".parse().unwrap(),
    ] {
        for class in [FlowClass::ExitNode, FlowClass::Subnet] {
            assert!(
                matches!(
                    dialer.dial_tcp(class, dst).await,
                    Err(DialError::ForbiddenDestination(_))
                ),
                "{class:?} {dst}"
            );
            assert!(
                matches!(
                    dialer.dial_udp(class, dst, 0).await,
                    Err(DialError::ForbiddenDestination(_))
                ),
                "{class:?} {dst}"
            );
        }
    }
    for listener in [proxy, service] {
        let accepted =
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept()).await;
        assert!(accepted.is_err(), "something connected");
    }
}

/// UDP cannot go through the proxy, so it goes nowhere.
#[tokio::test]
async fn proxy_dialer_refuses_udp() {
    let dialer = ProxyExitDialer::new(ProxyConfig {
        addr: "127.0.0.1:1080".parse().unwrap(),
        scheme: ProxyScheme::Socks5,
        auth: None,
    });
    for dst in ["10.0.0.1:53", "[fd7a:115c:a1e0:b1a:0:7:a01:203]:53"] {
        assert!(
            matches!(
                dialer
                    .dial_udp(FlowClass::Subnet, dst.parse().unwrap(), 0)
                    .await,
                Err(DialError::ProxyUdpUnsupported)
            ),
            "{dst}"
        );
    }
}

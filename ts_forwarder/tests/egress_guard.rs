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

/// `TS_4VIA6_ALLOW_LOCAL` opens the listed 4via6 targets on this host to subnet flows, and nothing
/// else: no other target, no exit traffic, and nothing by way of a proxy.
#[tokio::test]
async fn only_a_listed_local_4via6_target_is_dialed() {
    const LIST: &str = "TS_4VIA6_ALLOW_LOCAL";
    // Not the variable itself: it can be set where the tests run.
    const CHILD: &str = "TS_TEST_4VIA6_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // The variable is read once per process, so the rest of the test needs its own one.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "only_a_listed_local_4via6_target_is_dialed"])
            .env(CHILD, "1")
            .env(LIST, "127.0.0.1, 169.254.7.0/24")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("1 passed"), "{text}");
        return;
    }

    let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = service.local_addr().unwrap().port();
    let via = |v4: &str| -> SocketAddr {
        let [a, b, c, d] = v4.parse::<std::net::Ipv4Addr>().unwrap().octets();
        format!("[fd7a:115c:a1e0:b1a:0:7:{a:02x}{b:02x}:{c:02x}{d:02x}]:{port}")
            .parse()
            .unwrap()
    };
    let listed = via("127.0.0.1");
    let tcp = DirectDialer.dial_tcp(FlowClass::Subnet, listed).await;
    assert_eq!(
        tcp.unwrap().peer_addr().unwrap(),
        service.local_addr().unwrap()
    );
    let udp = DirectDialer.dial_udp(FlowClass::Subnet, listed, 0).await;
    let udp = udp.unwrap();
    assert_eq!(udp.sock.peer_addr().unwrap(), service.local_addr().unwrap());
    assert_eq!(udp.spoof_src, listed.ip());

    let forbidden = |result: Result<_, DialError>, what: &str| {
        assert!(
            matches!(result, Err(DialError::ForbiddenDestination(_))),
            "{what}"
        );
    };
    for target in ["127.0.0.2", "169.254.169.254", "100.64.0.1", "0.0.0.0"] {
        let dst = via(target);
        forbidden(
            DirectDialer
                .dial_tcp(FlowClass::Subnet, dst)
                .await
                .map(drop),
            target,
        );
    }
    // Neither the 4via6 address nor the listed one itself is an exit destination.
    for dst in [listed, service.local_addr().unwrap()] {
        let exit = HostExitDialer.dial_tcp(FlowClass::ExitNode, dst).await;
        forbidden(exit.map(drop), "exit traffic");
    }
    let proxy = ProxyExitDialer::new(ProxyConfig {
        addr: service.local_addr().unwrap(),
        scheme: ProxyScheme::Socks5,
        auth: None,
    });
    for class in [FlowClass::ExitNode, FlowClass::Subnet] {
        let through_proxy = proxy.dial_tcp(class, listed).await;
        forbidden(through_proxy.map(drop), "the loopback of the proxy");
    }
}

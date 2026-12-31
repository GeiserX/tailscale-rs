//! How this node's own DNS questions reach a server through the tailnet.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::{io, sync::Arc};

use netstack::{CreateSocket as _, netcore::Channel};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpSocket, UdpSocket},
    sync::watch,
};

use crate::{
    env::TunInterface,
    magic_dns::{DnsView, MAGIC_DNS_IP, MAGIC_DNS_IP_V6, MAX_UPSTREAM_RESPONSE},
};

/// A TCP connection through the tailnet.
pub(crate) trait OverlayStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> OverlayStream for T {}

/// Opens connections that only the tailnet carries. A failure never falls back to the network of
/// the host.
#[derive(Clone)]
pub(crate) enum OverlayDialer {
    /// Netstack mode: the netstack that has the node's addresses.
    Netstack(Channel),
    /// TUN mode: the kernel has the node's addresses, so only its sockets get the replies.
    #[cfg_attr(not(feature = "tun"), allow(dead_code))]
    Tun(TunDialer),
}

impl From<Channel> for OverlayDialer {
    fn from(channel: Channel) -> Self {
        Self::Netstack(channel)
    }
}

impl OverlayDialer {
    /// The TUN interface, `None` in netstack mode and while there is none.
    pub(crate) fn tun_interface(&self) -> Option<TunInterface> {
        match self {
            Self::Netstack(_) => None,
            Self::Tun(tun) => tun.iface.borrow().clone(),
        }
    }

    /// Connect to `to`.
    pub(crate) async fn tcp_connect(&self, to: SocketAddr) -> io::Result<Box<dyn OverlayStream>> {
        match self {
            Self::Netstack(channel) => {
                let stream = channel.tcp_connect(any_port(to), to).await;
                Ok(Box::new(stream.map_err(io::Error::other)?))
            }
            Self::Tun(tun) => Ok(Box::new(tun.tcp_socket(to)?.connect(to).await?)),
        }
    }

    /// Send `query` to `to` in one datagram, and give the first datagram that comes back with the
    /// address it came from.
    pub(crate) async fn udp_exchange(
        &self,
        to: SocketAddr,
        query: &[u8],
    ) -> io::Result<(SocketAddr, Vec<u8>)> {
        match self {
            Self::Netstack(channel) => {
                let socket = channel.udp_bind(any_port(to)).await;
                let socket = socket.map_err(io::Error::other)?;
                let sent = socket.send_to(to, query).await;
                sent.map_err(io::Error::other)?;
                let (from, response) = socket.recv_from_bytes().await.map_err(io::Error::other)?;
                Ok((from, response.to_vec()))
            }
            Self::Tun(tun) => {
                let socket = tun.udp_socket(to).await?;
                socket.send_to(query, to).await?;
                // One byte more than is relayed, so that a longer answer shows (Go's
                // `maxResponseBytes+1`).
                let mut response = vec![0; MAX_UPSTREAM_RESPONSE + 1];
                let (len, from) = socket.recv_from(&mut response).await?;
                response.truncate(len);
                Ok((from, response))
            }
        }
    }
}

/// Makes sockets of the host that reach only the tailnet.
///
/// Go too asks with sockets of the host here (v1.106.0 `net/tsdial/tsdial.go:645-674`,
/// `dialOneUser`), and leaves the way to the routes except in the macOS network extension
/// (`net/tsdial/peerapi_macios_ext.go`). Here every socket is bound to the TUN interface, so that a
/// missing route cannot send a question over the physical network. No socket has the mark that lets
/// the packets of the tunnel itself pass by the TUN.
#[derive(Clone)]
pub(crate) struct TunDialer {
    /// The interface, `None` while there is none.
    pub(crate) iface: watch::Receiver<Option<TunInterface>>,
    /// Has the node's own addresses.
    pub(crate) view: watch::Receiver<Arc<DnsView>>,
}

impl TunDialer {
    fn tcp_socket(&self, to: SocketAddr) -> io::Result<TcpSocket> {
        let bound = self.bound_to(to.ip())?;
        let socket = match to {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        match bound {
            Bound::Interface(iface) => bind_to_interface(&socket, &iface, to.is_ipv6())?,
            Bound::OwnAddress => socket.bind(SocketAddr::new(to.ip(), 0))?,
        }
        Ok(socket)
    }

    async fn udp_socket(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        match self.bound_to(to.ip())? {
            Bound::Interface(iface) => {
                let socket = UdpSocket::bind(any_port(to)).await?;
                bind_to_interface(&socket, &iface, to.is_ipv6())?;
                Ok(socket)
            }
            Bound::OwnAddress => UdpSocket::bind(SocketAddr::new(to.ip(), 0)).await,
        }
    }

    /// What a socket that talks to `to` must be bound to.
    fn bound_to(&self, to: IpAddr) -> io::Result<Bound> {
        // The interface would hand the question back to MagicDNS, which would ask again.
        if to == MAGIC_DNS_IP || to == MAGIC_DNS_IP_V6 {
            return Err(io::Error::other("MagicDNS cannot be its own upstream"));
        }
        // A node without an address of one family has the unspecified one. As the node's own, it would
        // lead to the loopback of this host.
        if to.is_unspecified() {
            return Err(io::Error::other("a DNS server needs a specified address"));
        }
        let Some(iface) = self.iface.borrow().clone() else {
            return Err(io::Error::other("no TUN interface to send through"));
        };
        let is_own = self.view.borrow().self_node.as_ref().is_some_and(|node| {
            let own = &node.tailnet_address;
            to == own.ipv4.addr() || to == own.ipv6.addr()
        });
        Ok(if is_own {
            Bound::OwnAddress
        } else {
            Bound::Interface(iface)
        })
    }
}

enum Bound {
    Interface(TunInterface),
    /// The server is on this host, and the kernel delivers to its own address without the
    /// interface. This bind fails when the host does not have the address.
    OwnAddress,
}

/// The unspecified address of the family of `to`, with a port that the system picks.
pub(crate) fn any_port(to: SocketAddr) -> SocketAddr {
    match to {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

/// Bind `socket` to exactly this interface, so that its packets cannot follow a route to another one
/// or go to an interface that took over the name. `ipv6` is the family of the socket.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn bind_to_interface(
    socket: &impl std::os::fd::AsRawFd,
    iface: &TunInterface,
    ipv6: bool,
) -> io::Result<()> {
    let (name, index) = (&iface.name, iface.index.get());
    let check = || {
        let c_name = std::ffi::CString::new(name.as_str())?;
        // SAFETY: `c_name` is a valid NUL-terminated C string.
        match unsafe { libc::if_nametoindex(c_name.as_ptr()) } {
            0 => Err(io::Error::other(format!("interface {name} not found"))),
            found if found == index => Ok(()),
            found => Err(io::Error::other(format!(
                "interface {name} index mismatch: expected {index}, found {found}"
            ))),
        }
    };
    let set = |level, option, value: &[u8]| {
        // SAFETY: the descriptor is open for as long as `socket` is borrowed, and the pointer and
        // the length are those of `value`.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                value.as_ptr().cast(),
                value.len() as libc::socklen_t,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        let text = format!("bind a socket to {name} (ifindex {index}): {error}");
        // Keeps the code for the fallback below.
        Err((error.raw_os_error(), io::Error::new(error.kind(), text)))
    };
    check()?;
    #[cfg(target_os = "macos")]
    let bound = if ipv6 {
        set(
            libc::IPPROTO_IPV6,
            libc::IPV6_BOUND_IF,
            &index.to_ne_bytes(),
        )
    } else {
        set(libc::IPPROTO_IP, libc::IP_BOUND_IF, &index.to_ne_bytes())
    };
    #[cfg(target_os = "linux")]
    let bound = {
        let _ = ipv6;
        match set(
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            &index.to_ne_bytes(),
        ) {
            // Before Linux 5.0 there is only the name.
            Err((Some(libc::ENOPROTOOPT), _)) => {
                set(libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name.as_bytes())
            }
            bound => bound,
        }
    };
    bound.map_err(|(_, error)| error)?;
    // The name can have moved to another interface since the first check.
    check()
}

/// Bind `socket` to `iface` on Windows via `IP_UNICAST_IF` (IPv4, big-endian) or
/// `IPV6_UNICAST_IF` (IPv6, host order), matching Go v1.106.0
/// `net/netns/netns_windows.go:165-200`. Checks that the adapter alias still resolves to the
/// expected interface index before and after binding so a replaced adapter never receives traffic.
#[cfg(windows)]
pub(crate) fn bind_to_interface(
    socket: &impl std::os::windows::io::AsRawSocket,
    iface: &TunInterface,
    ipv6: bool,
) -> io::Result<()> {
    bind_to_interface_with(iface, ts_netns::interface_index_by_name, |index| {
        ts_netns::bind_to_interface_index(socket, index, ipv6)
    })
}

#[cfg(any(windows, test))]
fn bind_to_interface_with(
    iface: &TunInterface,
    lookup: impl Fn(&str) -> Option<core::num::NonZeroU32>,
    bind: impl FnOnce(core::num::NonZeroU32) -> io::Result<()>,
) -> io::Result<()> {
    let check = || match lookup(&iface.name) {
        None => Err(io::Error::other(format!(
            "interface {} not found",
            iface.name
        ))),
        Some(found) if found == iface.index => Ok(()),
        Some(found) => Err(io::Error::other(format!(
            "interface {} index mismatch: expected {}, found {found}",
            iface.name, iface.index
        ))),
    };
    check()?;
    bind(iface.index).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "bind a socket to {} (ifindex {}): {error}",
                iface.name, iface.index
            ),
        )
    })?;
    check()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(crate) fn bind_to_interface<S>(_: &S, iface: &TunInterface, _ipv6: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "binding a socket to interface {} (ifindex {}) is not supported on this platform",
            iface.name, iface.index
        ),
    ))
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) mod tests {
    use core::{num::NonZeroU32, time::Duration};

    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        time::timeout,
    };

    use super::*;

    const LOOPBACK: &str = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };

    /// The loopback interface, as the TUN of the test: it leads to servers of the test. `wrong`
    /// gives it the index of another interface.
    pub(crate) fn loopback(wrong: u32) -> TunInterface {
        let name = std::ffi::CString::new(LOOPBACK).unwrap();
        // SAFETY: `name` is a valid NUL-terminated C string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        TunInterface {
            name: LOOPBACK.to_owned(),
            index: NonZeroU32::new(index + wrong).unwrap(),
        }
    }

    /// The node has only the IPv4 address `own`.
    fn dialer(iface: Option<TunInterface>, own: Option<Ipv4Addr>) -> OverlayDialer {
        let self_node = own.map(|ip| {
            let mut node = crate::status::tests::node("self", "self", None, &ip.to_string());
            node.tailnet_address.ipv6 = Ipv6Addr::UNSPECIFIED.into();
            node
        });
        let view = DnsView {
            self_node,
            ..DnsView::default()
        };
        OverlayDialer::Tun(TunDialer {
            iface: watch::channel(iface).1,
            view: watch::channel(Arc::new(view)).1,
        })
    }

    /// Servers on `ip` that send back what they get, over UDP and TCP.
    pub(crate) async fn echo(ip: IpAddr) -> SocketAddr {
        let (tcp, udp) = ts_test_util::tcp_and_udp(ip).await;
        let addr = tcp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 100];
            loop {
                let (len, from) = udp.recv_from(&mut buf).await.unwrap();
                udp.send_to(&buf[..len], from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let mut buf = [0; 5];
                stream.read_exact(&mut buf).await.unwrap();
                stream.write_all(&buf).await.unwrap();
            }
        });
        addr
    }

    async fn over_udp(dialer: &OverlayDialer, to: SocketAddr) -> io::Result<()> {
        let exchange = timeout(Duration::from_secs(5), dialer.udp_exchange(to, b"query"));
        assert_eq!(exchange.await.expect("in time")?, (to, b"query".to_vec()));
        Ok(())
    }

    async fn over_tcp(dialer: &OverlayDialer, to: SocketAddr) -> io::Result<()> {
        let exchange = async {
            let mut stream = dialer.tcp_connect(to).await?;
            stream.write_all(b"query").await?;
            let mut buf = [0; 5];
            stream.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"query");
            Ok(())
        };
        timeout(Duration::from_secs(5), exchange)
            .await
            .expect("in time")
    }

    /// The servers are in reach of every socket of this machine, so only the bind can keep a
    /// question from them.
    #[tokio::test]
    async fn a_tun_socket_goes_through_the_tun_interface_or_not_at_all() {
        for ip in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            Ipv6Addr::LOCALHOST.into(),
        ] {
            let server = echo(ip).await;
            let right = dialer(Some(loopback(0)), None);
            over_udp(&right, server).await.unwrap();
            over_tcp(&right, server).await.unwrap();

            let gone = TunInterface {
                name: "ts-no-such-tun".to_owned(),
                ..loopback(0)
            };
            for (iface, expected) in [
                (None, "no TUN interface"),
                (Some(gone), "not found"),
                (Some(loopback(100)), "index mismatch"),
            ] {
                let wrong = dialer(iface, None);
                for result in [
                    over_udp(&wrong, server).await,
                    over_tcp(&wrong, server).await,
                ] {
                    let error = result.expect_err(expected).to_string();
                    assert!(error.contains(expected), "{error}");
                }
            }
        }
    }

    /// The interface that the kernel keeps for `socket`, 0 for none.
    pub(crate) fn bound_interface(socket: &impl std::os::fd::AsRawFd, ipv6: bool) -> u32 {
        #[cfg(target_os = "macos")]
        let (level, option) = if ipv6 {
            (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
        } else {
            (libc::IPPROTO_IP, libc::IP_BOUND_IF)
        };
        #[cfg(target_os = "linux")]
        let (level, option) = {
            let _ = ipv6;
            (libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX)
        };
        let mut index = 0_u32;
        let mut len = size_of::<u32>() as libc::socklen_t;
        // SAFETY: the descriptor is open for as long as `socket` is borrowed, and the pointers and
        // the length are those of `index` and `len`.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&raw mut index).cast(),
                &raw mut len,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        index
    }

    /// The checks of the name alone do not keep a socket on the interface.
    #[tokio::test]
    async fn the_kernel_keeps_a_tun_socket_on_the_tun_interface() {
        let iface = loopback(0);
        let index = iface.index.get();
        let OverlayDialer::Tun(tun) = dialer(Some(iface), None) else {
            unreachable!("a TUN dialer");
        };
        for to in ["192.0.2.1:53", "[2001:db8::1]:53"] {
            let to: SocketAddr = to.parse().unwrap();
            let udp = tun.udp_socket(to).await.unwrap();
            assert_eq!(bound_interface(&udp, to.is_ipv6()), index, "UDP to {to}");
            let tcp = tun.tcp_socket(to).unwrap();
            assert_eq!(bound_interface(&tcp, to.is_ipv6()), index, "TCP to {to}");
        }
    }

    /// Not even when the node has no IPv6 address, which its config shows as `::`.
    #[tokio::test]
    async fn an_unspecified_address_is_never_a_dns_server() {
        let dialer = dialer(Some(loopback(0)), Some(Ipv4Addr::LOCALHOST));
        for ip in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            Ipv6Addr::LOCALHOST.into(),
        ] {
            let mut to = echo(ip).await;
            to.set_ip(any_port(to).ip());
            for result in [over_udp(&dialer, to).await, over_tcp(&dialer, to).await] {
                let error = result.expect_err("asked this host").to_string();
                assert!(error.contains("specified address"), "{error}");
            }
        }
    }

    #[tokio::test]
    async fn a_dns_server_on_an_own_address_is_asked_on_this_host() {
        let server = echo(Ipv4Addr::LOCALHOST.into()).await;
        // The interface does not lead to the server, as a TUN does not lead to its own address.
        let dialer = dialer(Some(loopback(100)), Some(Ipv4Addr::LOCALHOST));
        over_udp(&dialer, server).await.unwrap();
        over_tcp(&dialer, server).await.unwrap();
    }

    #[tokio::test]
    async fn magic_dns_is_never_its_own_upstream() {
        let dialer = dialer(Some(loopback(0)), None);
        for ip in [IpAddr::from(MAGIC_DNS_IP), MAGIC_DNS_IP_V6.into()] {
            let to = SocketAddr::new(ip, 53);
            for result in [over_udp(&dialer, to).await, over_tcp(&dialer, to).await] {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("its own upstream"), "{error}");
            }
        }
    }

    #[test]
    fn windows_bind_to_interface_checks_index_before_and_after_bind() {
        let idx = NonZeroU32::new(7).unwrap();
        let other = NonZeroU32::new(8).unwrap();
        let iface = TunInterface {
            name: "Tailscale".to_owned(),
            index: idx,
        };

        // Missing adapter fails before calling bind.
        let err = bind_to_interface_with(&iface, |_| None, |_| panic!("must not bind"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not found"), "{err}");

        // Mismatched index before bind fails before calling bind.
        let err = bind_to_interface_with(&iface, |_| Some(other), |_| panic!("must not bind"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("index mismatch"), "{err}");

        // Bind failure propagates with adapter name and index.
        let err = bind_to_interface_with(
            &iface,
            |_| Some(idx),
            |_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("Tailscale (ifindex 7)"), "{err}");

        // Adapter replaced during bind is caught by the post-bind check.
        let calls = core::cell::Cell::new(0u8);
        let err = bind_to_interface_with(
            &iface,
            |_| {
                let n = calls.get();
                calls.set(n + 1);
                Some(if n == 0 { idx } else { other })
            },
            |got| {
                assert_eq!(got, idx);
                Ok(())
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("index mismatch"), "{err}");

        // Matching index before and after succeeds.
        bind_to_interface_with(
            &iface,
            |_| Some(idx),
            |got| {
                assert_eq!(got, idx);
                Ok(())
            },
        )
        .unwrap();
    }
}

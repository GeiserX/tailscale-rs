//! Sockets for a DNS server on the local network while an exit node is in use.
//!
//! The host may ask such a server outside the tunnel, but only on the network that it is on now. An
//! unbound socket follows the routes at the moment of the sending, and those can lead to another network
//! by then. So a socket from here has the address and the interface that this host uses for the server,
//! and [`LanPath::check`] looks right before the sending whether both still belong to its subnet.
//!
//! The address alone does not name the interface: two can have the same one, and Linux takes the address of
//! another interface if that of the route has none. So the kernel is asked for the interface too.
//!
//! No socket has the mark that lets the packets of the tunnel itself pass by the TUN. Go leaves the way to
//! the routes (v1.106.8 `net/tsdial/tsdial.go`).

use core::{
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
};
use std::io;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use ts_netns::RouteProtocol;

use crate::{
    dns_forward_encrypted::subnet_of,
    env::TunInterface,
    overlay_dialer::{OverlayDialer, OverlayStream, any_port, bind_to_interface},
};

/// The way from this host to a server on an attached network.
#[derive(Debug, PartialEq, Eq)]
struct LanPath {
    to: SocketAddr,
    protocol: RouteProtocol,
    /// The address of this host that the server sees.
    source: IpAddr,
    /// The interface of the route, with `source` and an address in the subnet of the server. `None` if the
    /// server is on this host.
    iface: Option<TunInterface>,
}

/// The way that the kernel chooses now.
enum Way {
    /// Into the TUN interface of this node, for example to a subnet router for the same range. Nothing of
    /// that leaves outside the tunnel.
    Tunnel,
    Lan(LanPath),
}

impl Way {
    async fn to(
        to: SocketAddr,
        protocol: RouteProtocol,
        tun: Option<&TunInterface>,
    ) -> io::Result<Self> {
        let source = source_for(to).await?;
        let host = Host::now(to, protocol).await?;
        if tun.is_some_and(|tun| host.sends_into(tun, source)) {
            return Ok(Self::Tunnel);
        }
        LanPath::find(to, protocol, source, &host).map(Self::Lan)
    }
}

/// What this host says at one moment about the way to a server.
struct Host {
    interfaces: Vec<if_addrs::Interface>,
    /// The interface of the route. `None` if the server is on this host, and on a system without a lookup:
    /// every one but Linux and macOS.
    route: Option<NonZeroU32>,
    /// This system sends from an address only out of an interface that has it, so without a route the
    /// address can name the interface. Windows does so. Other systems can take another interface.
    source_names_interface: bool,
}

impl Host {
    /// An error if the kernel does not name the interface of the route. The question must not go out then.
    ///
    /// The lookups can wait for the kernel, so they run on a thread for that.
    async fn now(to: SocketAddr, protocol: RouteProtocol) -> io::Result<Self> {
        let look = move || {
            let interfaces = if_addrs::get_if_addrs()?;
            let route = if is_on_this_host(to, &interfaces) {
                None
            } else {
                route_to(to, protocol).map_err(|error| {
                    let text = format!("no interface for the DNS server {to}: {error}");
                    io::Error::new(error.kind(), text)
                })?
            };
            Ok(Self {
                interfaces,
                route,
                source_names_interface: cfg!(windows),
            })
        };
        tokio::task::spawn_blocking(look)
            .await
            .map_err(io::Error::other)?
    }

    fn sends_into(&self, tun: &TunInterface, source: IpAddr) -> bool {
        match self.route {
            Some(route) => route == tun.index,
            None => {
                let is_tun =
                    |i: &if_addrs::Interface| i.ip() == source && i.index == Some(tun.index.get());
                self.interfaces.iter().any(is_tun)
            }
        }
    }

    /// The interface that sends from `source`: that of the route if it has the address. Without a route, it
    /// is the only one with the address, if this system sends from no other.
    fn interface(&self, to: SocketAddr, source: IpAddr) -> io::Result<&if_addrs::Interface> {
        let mut with_source = self.interfaces.iter().filter(|i| i.ip() == source);
        if let Some(route) = self.route {
            let is_route = |i: &&if_addrs::Interface| i.index == Some(route.get());
            return with_source.find(is_route).ok_or_else(|| {
                let name = self.interfaces.iter().find(is_route);
                let name = name.map_or("without an address", |i| i.name.as_str());
                io::Error::other(format!(
                    "the route to the DNS server {to} leads out of interface {route} ({name}), which \
                     does not have the address {source}"
                ))
            });
        }
        if !self.source_names_interface {
            return Err(io::Error::other(format!(
                "this system does not name the interface of the route to the DNS server {to}"
            )));
        }
        // One that is down sends nothing.
        let mut with_source = with_source.filter(|i| !is_down(i));
        let first = with_source.next().ok_or_else(|| {
            io::Error::other(format!("no interface that is up has the address {source}"))
        })?;
        if let Some(other) = with_source.find(|other| other.index != first.index) {
            return Err(io::Error::other(format!(
                "{} and {} have the same address {source}, so the way to the DNS server {to} is not clear",
                first.name, other.name
            )));
        }
        Ok(first)
    }
}

fn is_on_this_host(server: SocketAddr, interfaces: &[if_addrs::Interface]) -> bool {
    server.ip().is_loopback() || interfaces.iter().any(|i| i.ip() == server.ip())
}

fn is_down(interface: &if_addrs::Interface) -> bool {
    use if_addrs::IfOperStatus::{Down, LowerLayerDown, NotPresent};
    matches!(interface.oper_status, Down | LowerLayerDown | NotPresent)
}

/// The interface of the route for a socket of this module. Those have no mark, so the lookup has none
/// either. This can block for a short time.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn route_to(to: SocketAddr, protocol: RouteProtocol) -> io::Result<Option<NonZeroU32>> {
    ts_netns::interface_of_route(to, protocol).map(Some)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn route_to(_: SocketAddr, _: RouteProtocol) -> io::Result<Option<NonZeroU32>> {
    Ok(None)
}

impl LanPath {
    /// An error if the routes lead elsewhere: out of an interface that does not have `source`, or that is
    /// not in the subnet of the server. Also if it is not clear which interface they lead to.
    fn find(
        to: SocketAddr,
        protocol: RouteProtocol,
        source: IpAddr,
        host: &Host,
    ) -> io::Result<Self> {
        let path = |iface| Self {
            to,
            protocol,
            source,
            iface,
        };
        if is_on_this_host(to, &host.interfaces) {
            return Ok(path(None));
        }
        let chosen = host.interface(to, source)?;
        // Any address of the interface can have the subnet: with DHCPv6 and SLAAC on one interface, the
        // kernel often takes the DHCPv6 address, which is alone in its `/128`.
        let same = |i: &&if_addrs::Interface| i.index == chosen.index;
        let mut subnets = host.interfaces.iter().filter(same).filter_map(subnet_of);
        let index = chosen.index.and_then(NonZeroU32::new);
        match index {
            Some(index) if subnets.any(|net| net.contains(&to.ip())) => {
                let name = chosen.name.clone();
                Ok(path(Some(TunInterface { name, index })))
            }
            _ => Err(io::Error::other(format!(
                "the way to the DNS server {to} leads out of {}, which is not in its network",
                chosen.name
            ))),
        }
    }

    /// Whether the route still leads out of the same interface, and that one still has the address and the
    /// subnet of the server.
    ///
    /// Linux alone does not refuse such a socket. IPv4 takes the source address of any interface, and sends
    /// to a server that it has no route for as if it were on the link (`net/ipv4/route.c`,
    /// `ip_route_output_key_hash_rcu`). IPv6 sends through a gateway in spite of `SO_DONTROUTE`.
    ///
    /// A change between this and the sending is not seen: one UDP question, or the start of one TCP
    /// connection, can still go out on the interface that was chosen.
    async fn check(&self) -> io::Result<()> {
        let host = Host::now(self.to, self.protocol).await?;
        if Self::find(self.to, self.protocol, self.source, &host)? != *self {
            return Err(io::Error::other(format!(
                "this host is no longer on the network of the DNS server {}",
                self.to
            )));
        }
        Ok(())
    }

    async fn udp_exchange(&self, query: &[u8]) -> io::Result<(SocketAddr, Vec<u8>)> {
        let socket = self.udp_socket().await?;
        self.check().await?;
        crate::magic_dns::exchange(&socket, self.to, query).await
    }

    async fn tcp_connect(&self) -> io::Result<TcpStream> {
        let socket = self.tcp_socket()?;
        self.check().await?;
        let stream = socket.connect(self.to).await?;
        self.check().await?;
        Ok(stream)
    }

    async fn udp_socket(&self) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind((self.source, 0)).await?;
        self.hold(&socket)?;
        Ok(socket)
    }

    fn tcp_socket(&self) -> io::Result<TcpSocket> {
        let socket = match self.to {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        self.hold(&socket)?;
        socket.bind((self.source, 0).into())?;
        Ok(socket)
    }

    /// Keep the packets of `socket` on the interface.
    fn hold(
        &self,
        #[cfg(unix)] socket: &impl std::os::fd::AsRawFd,
        #[cfg(windows)] socket: &impl std::os::windows::io::AsRawSocket,
    ) -> io::Result<()> {
        let Some(iface) = &self.iface else {
            return Ok(());
        };
        match bind_to_interface(socket, iface, self.to.is_ipv6()) {
            // Linux before 5.7 lets only root do this. The address, no gateway and the check remain.
            Err(error)
                if cfg!(target_os = "linux") && error.kind() == io::ErrorKind::PermissionDenied =>
            {
                tracing::debug!(%error, "a socket for a local DNS server has no fixed interface");
            }
            result => result?,
        }
        #[cfg(unix)]
        never_through_a_gateway(socket);
        Ok(())
    }
}

/// The address of this host that the kernel would use to reach `to` now. Nothing is sent.
async fn source_for(to: SocketAddr) -> io::Result<IpAddr> {
    let probe = UdpSocket::bind(any_port(to)).await?;
    probe.connect(to).await?;
    Ok(probe.local_addr()?.ip())
}

/// Send only to a network that the interface is in. A system without this still has the address, the
/// interface and the check. So has Linux with IPv6, where the option changes nothing here. Windows ignores
/// it ("Microsoft providers silently ignore this option", `SOL_SOCKET` socket options).
#[cfg(unix)]
fn never_through_a_gateway(socket: &impl std::os::fd::AsRawFd) {
    let on: libc::c_int = 1;
    // SAFETY: the descriptor is open for as long as `socket` is borrowed, and the pointer and the length
    // are those of `on`.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DONTROUTE,
            (&raw const on).cast(),
            size_of_val(&on) as libc::socklen_t,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        tracing::debug!(%error, "a socket for a local DNS server may use a gateway");
    }
}

/// [`OverlayDialer::udp_exchange`], but on the local network.
pub(crate) async fn udp_exchange(
    channel: &OverlayDialer,
    to: SocketAddr,
    query: &[u8],
) -> io::Result<(SocketAddr, Vec<u8>)> {
    let tun = channel.tun_interface();
    match Way::to(to, RouteProtocol::Udp, tun.as_ref()).await? {
        Way::Tunnel => channel.udp_exchange(to, query).await,
        Way::Lan(path) => path.udp_exchange(query).await,
    }
}

/// [`OverlayDialer::tcp_connect`], but on the local network. The caller sends right after this.
pub(crate) async fn tcp_connect(
    channel: Option<&OverlayDialer>,
    to: SocketAddr,
) -> io::Result<Box<dyn OverlayStream>> {
    let tun = channel.and_then(OverlayDialer::tun_interface);
    let way = Way::to(to, RouteProtocol::Tcp, tun.as_ref()).await?;
    match (way, channel) {
        (Way::Tunnel, Some(channel)) => channel.tcp_connect(to).await,
        (Way::Tunnel, None) => Err(io::Error::other("no TUN interface to send through")),
        (Way::Lan(path), _) => Ok(Box::new(path.tcp_connect().await?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(name: &str, index: u32, addr: &str) -> if_addrs::Interface {
        let addr = match addr.parse().unwrap() {
            ipnet::IpNet::V4(net) => if_addrs::IfAddr::V4(if_addrs::Ifv4Addr {
                ip: net.addr(),
                netmask: net.netmask(),
                prefixlen: net.prefix_len(),
                broadcast: None,
            }),
            ipnet::IpNet::V6(net) => if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                ip: net.addr(),
                netmask: net.netmask(),
                prefixlen: net.prefix_len(),
                broadcast: None,
            }),
        };
        if_addrs::Interface {
            name: name.to_owned(),
            addr,
            index: Some(index),
            oper_status: if_addrs::IfOperStatus::Up,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }

    /// The kernel names the interface of its route. That must have the source address and be in the subnet
    /// of the server, or the question would go to another network.
    #[test]
    fn the_way_is_the_interface_of_the_route_in_the_subnet_of_the_server() {
        let mut interfaces = vec![
            interface("lo", 1, "127.0.0.1/8"),
            interface("lan0", 2, "192.0.2.2/24"),
            interface("lan1", 3, "192.0.2.3/24"),
            interface("lan1", 3, "2001:db8::3/64"),
            interface("vpn0", 4, "198.51.100.4/24"),
            interface("ptp0", 5, "192.0.2.5/32"),
            interface("lan2", 6, "2001:db8::52/128"),
            interface("lan2", 6, "2001:db8::6/64"),
            interface("lan3", 7, "2001:db8::7/128"),
            interface("lan3", 7, "2001:db8:1::7/64"),
            interface("lan4", 8, "203.0.113.2/24"),
            interface("lan4", 8, "203.0.113.2/25"),
            interface("lan5", 9, "203.0.113.4/24"),
            interface("lan6", 10, "203.0.113.4/24"),
            interface("lan7", 11, "192.0.2.2/32"),
            interface("lan7", 11, "2001:db8::3/128"),
            interface("down0", 12, "192.0.2.3/24"),
        ];
        interfaces.last_mut().unwrap().oper_status = if_addrs::IfOperStatus::Down;
        let mut host = Host {
            interfaces,
            route: None,
            source_names_interface: true,
        };
        let mut found = |to: &str, source: &str, route| {
            host.route = NonZeroU32::new(route);
            let (to, source) = (to.parse().unwrap(), source.parse().unwrap());
            LanPath::find(to, RouteProtocol::Udp, source, &host)
                .ok()
                .map(|path| (path.source.to_string(), path.iface.map(|i| i.index.get())))
        };
        let on = |source: &str, index| Some((source.to_owned(), index));
        const V4: &str = "192.0.2.53:53";
        const V6: &str = "[2001:db8::53]:53";
        const TWICE: &str = "203.0.113.53:53";
        // The number of the interface of the route. 0 is no answer, as on Windows.
        for (to, source, route, way) in [
            (V4, "192.0.2.2", 2, on("192.0.2.2", Some(2))),
            (V4, "192.0.2.3", 3, on("192.0.2.3", Some(3))),
            (V6, "2001:db8::3", 3, on("2001:db8::3", Some(3))),
            // From DHCPv6, next to one from SLAAC.
            (V6, "2001:db8::52", 6, on("2001:db8::52", Some(6))),
            (V6, "2001:db8::7", 7, None),
            // Another network, a single address, and an address that is gone.
            (V4, "198.51.100.4", 4, None),
            (V4, "192.0.2.5", 5, None),
            (V4, "192.0.2.9", 2, None),
            // The same address alone on another interface, and the route leads there.
            (V4, "192.0.2.2", 11, None),
            (V6, "2001:db8::3", 11, None),
            // The interface of the route does not have the address, is not known, or has none.
            (V4, "192.0.2.2", 3, None),
            (V4, "192.0.2.2", 99, None),
            // Twice on one interface, and on two.
            (TWICE, "203.0.113.2", 8, on("203.0.113.2", Some(8))),
            (TWICE, "203.0.113.4", 9, on("203.0.113.4", Some(9))),
            (TWICE, "203.0.113.4", 10, on("203.0.113.4", Some(10))),
            // Servers on this host.
            ("192.0.2.3:53", "192.0.2.3", 0, on("192.0.2.3", None)),
            ("127.0.0.53:53", "127.0.0.1", 0, on("127.0.0.1", None)),
            // Without an answer the address must name the interface. One that is down does not count.
            (V4, "192.0.2.3", 0, on("192.0.2.3", Some(3))),
            (V6, "2001:db8::52", 0, on("2001:db8::52", Some(6))),
            (TWICE, "203.0.113.2", 0, on("203.0.113.2", Some(8))),
            (V4, "198.51.100.4", 0, None),
            // On two interfaces in the subnet, and on one in it and one that is not.
            (TWICE, "203.0.113.4", 0, None),
            (V4, "192.0.2.2", 0, None),
            (V6, "2001:db8::3", 0, None),
        ] {
            assert_eq!(found(to, source, route), way, "{to} from {source}, {route}");
        }

        // On a system that is not Windows, the address alone is not enough. A server on this host is.
        host.source_names_interface = false;
        for (to, source, route, found) in [
            (V4, "192.0.2.3", 0, false),
            (V4, "192.0.2.3", 3, true),
            ("192.0.2.3:53", "192.0.2.3", 0, true),
        ] {
            host.route = NonZeroU32::new(route);
            let (server, source) = (to.parse().unwrap(), source.parse().unwrap());
            let path = LanPath::find(server, RouteProtocol::Udp, source, &host);
            assert_eq!(path.is_ok(), found, "{to}, {route}: {path:?}");
        }
    }

    /// A route into the tunnel counts also if the source address is of another interface. Without an
    /// answer of the kernel, the address decides.
    #[test]
    fn a_route_into_the_tunnel_is_seen() {
        let tun = TunInterface {
            name: "ts0".to_owned(),
            index: NonZeroU32::new(5).unwrap(),
        };
        let mut host = Host {
            interfaces: vec![
                interface("lan0", 2, "192.0.2.2/24"),
                interface("ts0", 5, "100.64.0.1/32"),
            ],
            route: None,
            // Not needed for the tunnel, so it is found on every system.
            source_names_interface: false,
        };
        for (source, route, into) in [
            ("100.64.0.1", 5, true),
            ("192.0.2.2", 5, true),
            ("100.64.0.1", 2, false),
            ("192.0.2.2", 2, false),
            ("100.64.0.1", 0, true),
            ("192.0.2.2", 0, false),
        ] {
            host.route = NonZeroU32::new(route);
            let found = host.sends_into(&tun, source.parse().unwrap());
            assert_eq!(found, into, "{source}, {route}");
        }
    }

    /// The person who reads the log must see which interface the route has, and why it does not fit.
    #[test]
    fn a_refusal_names_the_interface_and_the_reason() {
        let interfaces = vec![
            interface("lan0", 2, "192.0.2.2/24"),
            interface("lan1", 3, "192.0.2.2/32"),
            interface("lan2", 4, "192.0.2.4/24"),
        ];
        let mut host = Host {
            interfaces,
            route: None,
            source_names_interface: true,
        };
        for (route, text) in [
            (3, "leads out of lan1, which is not in its network"),
            (
                4,
                "leads out of interface 4 (lan2), which does not have the address 192.0.2.2",
            ),
            (
                9,
                "leads out of interface 9 (without an address), which does not have the address 192.0.2.2",
            ),
            (0, "lan0 and lan1 have the same address 192.0.2.2"),
        ] {
            host.route = NonZeroU32::new(route);
            let to = "192.0.2.53:53".parse().unwrap();
            let source = "192.0.2.2".parse().unwrap();
            let error = LanPath::find(to, RouteProtocol::Udp, source, &host).unwrap_err();
            let error = error.to_string();
            assert!(error.contains(text), "{error}");
            assert!(error.contains("192.0.2.53:53"), "{error}");
        }
    }

    /// The check compares with the interfaces of now.
    #[tokio::test]
    async fn a_way_ends_with_its_address() {
        let to = "192.0.2.53:53".parse().unwrap();
        let source = "192.0.2.2".parse().unwrap();
        let host = Host {
            interfaces: vec![interface("lan0", 2, "192.0.2.2/24")],
            route: NonZeroU32::new(2),
            source_names_interface: false,
        };
        let path = LanPath::find(to, RouteProtocol::Udp, source, &host).unwrap();
        // This host has no address of a documentation range.
        assert!(path.check().await.is_err());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    mod sockets {
        use core::time::Duration;

        use tokio::{io::AsyncWriteExt as _, time::timeout};

        use super::*;
        use crate::overlay_dialer::tests::{bound_interface, echo, loopback};

        fn uses_no_gateway(socket: &impl std::os::fd::AsRawFd) -> bool {
            let mut on: libc::c_int = 0;
            let mut len = size_of_val(&on) as libc::socklen_t;
            // SAFETY: the descriptor is open for as long as `socket` is borrowed, and the pointers and
            // the length are those of `on` and `len`.
            let result = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_DONTROUTE,
                    (&raw mut on).cast(),
                    &raw mut len,
                )
            };
            assert_eq!(result, 0, "{}", io::Error::last_os_error());
            on != 0
        }

        /// Both kinds of socket have the address, the interface and no gateway, and still reach a server
        /// on the link. The loopback interface stands for the local network.
        #[tokio::test]
        async fn a_socket_has_the_three_limits() {
            for ip in ["127.0.0.1", "::1"].map(|ip| ip.parse::<IpAddr>().unwrap()) {
                let to = echo(ip).await;
                let path = LanPath {
                    to,
                    protocol: RouteProtocol::Udp,
                    source: ip,
                    iface: Some(loopback(0)),
                };
                let index = loopback(0).index.get();
                let udp = path.udp_socket().await.unwrap();
                let tcp = path.tcp_socket().unwrap();
                assert_eq!(udp.local_addr().unwrap().ip(), ip);
                assert_eq!(tcp.local_addr().unwrap().ip(), ip);
                assert_eq!(bound_interface(&udp, ip.is_ipv6()), index);
                assert_eq!(bound_interface(&tcp, ip.is_ipv6()), index);
                assert!(uses_no_gateway(&udp) && uses_no_gateway(&tcp), "{ip}");

                let limit = Duration::from_secs(5);
                let answer = timeout(limit, crate::magic_dns::exchange(&udp, to, b"query"));
                assert_eq!(answer.await.unwrap().unwrap(), (to, b"query".to_vec()));
                let mut stream = timeout(limit, tcp.connect(to)).await.unwrap().unwrap();
                stream.write_all(b"query").await.unwrap();

                // An interface that is not there any more gets no question.
                let gone = LanPath {
                    iface: Some(loopback(100)),
                    ..path
                };
                assert!(gone.udp_socket().await.is_err() && gone.tcp_socket().is_err());
            }
        }

        /// Since Linux 5.7, only root can choose the interface of a socket again. Before, this was so for
        /// the first time too. The error is the same, and it must not stop the question.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn a_question_does_not_need_the_right_to_choose_the_interface() {
            let ip = IpAddr::from([127, 0, 0, 1]);
            let path = LanPath {
                to: (ip, 53).into(),
                protocol: RouteProtocol::Udp,
                source: ip,
                iface: Some(loopback(0)),
            };
            let socket = UdpSocket::bind((ip, 0)).await.unwrap();
            bind_to_interface(&socket, &loopback(0), false).unwrap();
            assert!(!uses_no_gateway(&socket));
            let again = bind_to_interface(&socket, &loopback(0), false);
            // SAFETY: `geteuid` has no preconditions.
            if unsafe { libc::geteuid() } != 0 {
                assert_eq!(again.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            }
            path.hold(&socket).unwrap();
            assert!(uses_no_gateway(&socket));
        }
    }

    /// Against the kernel, in a network namespace. Each interface is one end of a cable, and `nft` counts
    /// at its other end the frames for the server that really went out.
    #[cfg(target_os = "linux")]
    mod kernel {
        use core::time::Duration;
        use std::sync::Arc;

        use tokio::{sync::watch, time::timeout};
        use ts_control::{DnsResolver, ResolverTransport};
        use ts_test_util::sh;

        use super::*;
        use crate::{
            dns_forward_encrypted::{LivePlan, forward_scheduled},
            magic_dns::{ClientTransport, DnsView, plan_question},
            overlay_dialer::TunDialer,
        };

        const SHORT: Duration = Duration::from_millis(300);

        struct Net {
            family: &'static str,
            server: &'static str,
            /// Of this host, in the subnet of the server.
            own: &'static str,
            /// Of this host on another network, and the gateway there.
            other: &'static str,
            gateway: &'static str,
            len: u8,
            host_len: u8,
        }

        const NETS: [Net; 2] = [
            Net {
                family: "-4",
                server: "192.0.2.53",
                own: "192.0.2.2",
                other: "198.51.100.2",
                gateway: "198.51.100.1",
                len: 24,
                host_len: 32,
            },
            Net {
                family: "-6",
                server: "2001:db8::53",
                own: "2001:db8::2",
                other: "2001:db8:1::2",
                gateway: "2001:db8:1::1",
                len: 64,
                host_len: 128,
            },
        ];

        impl Net {
            fn to(&self) -> SocketAddr {
                SocketAddr::new(self.server.parse().unwrap(), 53)
            }

            fn addr(&self, change: &str, addr: &str, len: u8, dev: &str) {
                // Usable at once, without a search for a second owner.
                let nodad = if change == "add" && self.family == "-6" {
                    "nodad"
                } else {
                    ""
                };
                let family = self.family;
                sh(&format!(
                    "ip {family} addr {change} {addr}/{len} dev {dev} {nodad}"
                ));
            }

            /// `dev` has a host that answers for `ip`, so the kernel can send there at once.
            fn answers(&self, ip: &str, dev: &str) {
                let family = self.family;
                sh(&format!(
                    "ip {family} neigh replace {ip} lladdr 02:00:00:00:00:99 dev {dev} nud permanent"
                ));
            }

            fn host_route(&self, dev: &str) {
                let (family, server) = (self.family, self.server);
                sh(&format!("ip {family} route replace {server} dev {dev}"));
            }
        }

        /// New interfaces, `lan0` in the subnet of the server.
        fn links(net: &Net) {
            for dev in ["lan0", "lan1", "ts0"] {
                drop(ts_test_util::try_sh(&format!("ip link del {dev}")));
            }
            drop(ts_test_util::try_sh("nft delete table netdev seen"));
            sh("nft add table netdev seen");
            for dev in ["lan0", "lan1", "ts0"] {
                sh(&format!("ip link add {dev} type veth peer name {dev}p"));
                sh(&format!("ip link set {dev}p up"));
                sh(&format!("ip link set {dev} up"));
                sh(&format!(
                    "nft add chain netdev seen {dev} {{ type filter hook ingress device {dev}p priority 0 ; }}"
                ));
                count(net, dev);
            }
            net.addr("add", net.own, net.len, "lan0");
            net.answers(net.server, "lan0");
        }

        const PROTOCOLS: [&str; 2] = ["udp", "tcp"];

        /// Count from 0 what goes out of `dev` to the server, UDP and TCP apart. `nft` cannot set a
        /// counter inside a rule back to 0.
        fn count(net: &Net, dev: &str) {
            let ip = if net.family == "-4" { "ip" } else { "ip6" };
            let server = net.server;
            sh(&format!("nft flush chain netdev seen {dev}"));
            for protocol in PROTOCOLS {
                sh(&format!(
                    "nft add rule netdev seen {dev} {ip} daddr {server} meta l4proto {protocol} counter"
                ));
            }
        }

        /// What went to the server since the last call, and out of which interface: `lan0 udp`.
        fn went_out(net: &Net) -> Vec<String> {
            let mut out = Vec::new();
            for dev in ["lan0", "lan1", "ts0"] {
                let rules = sh(&format!("nft list chain netdev seen {dev}"));
                let counts = rules
                    .lines()
                    .filter_map(|line| line.split_once("counter packets "));
                let counts: Vec<_> = counts.map(|(_, count)| count).collect();
                assert_eq!(counts.len(), PROTOCOLS.len(), "{rules}");
                for (count, protocol) in counts.iter().zip(PROTOCOLS) {
                    if !count.starts_with("0 ") {
                        out.push(format!("{dev} {protocol}"));
                    }
                }
                count(net, dev);
            }
            out
        }

        async fn lan_path(net: &Net) -> LanPath {
            match Way::to(net.to(), RouteProtocol::Udp, None).await.unwrap() {
                Way::Lan(path) => path,
                Way::Tunnel => panic!("there is no tunnel"),
            }
        }

        /// This host leaves the network of the server after the way was chosen. Nothing goes out for the
        /// server any more, also not on the old interface, where a host answers for its address.
        #[tokio::test]
        #[ignore = "needs root"]
        async fn root_a_question_for_a_local_server_does_not_go_out_on_another_network() {
            if !ts_test_util::in_new_netns(
                "lan_dns::tests::kernel::root_a_question_for_a_local_server_does_not_go_out_on_another_network",
            ) {
                return;
            }
            type Change = fn(&Net);
            let changes: [(&str, Change); 5] = [
                ("the address is gone", |net| {
                    net.addr("del", net.own, net.len, "lan0");
                }),
                ("the interface is on another network", |net| {
                    net.addr("del", net.own, net.len, "lan0");
                    net.addr("add", net.other, net.len, "lan0");
                    let (family, gateway) = (net.family, net.gateway);
                    sh(&format!("ip {family} route add default via {gateway}"));
                    net.answers(gateway, "lan0");
                }),
                ("the same address, but only a gateway", |net| {
                    net.addr("del", net.own, net.len, "lan0");
                    net.addr("add", net.other, net.len, "lan0");
                    net.addr("add", net.own, net.host_len, "lan0");
                    let (family, gateway) = (net.family, net.gateway);
                    sh(&format!("ip {family} route add default via {gateway}"));
                    net.answers(gateway, "lan0");
                }),
                ("the subnet is on another interface", |net| {
                    net.addr("del", net.own, net.len, "lan0");
                    net.addr("add", net.own, net.len, "lan1");
                    net.answers(net.server, "lan1");
                }),
                ("the route leads to another interface", |net| {
                    net.host_route("lan1");
                    net.answers(net.server, "lan1");
                }),
            ];
            for net in &NETS {
                links(net);
                let mut sources = vec![net.own];
                if net.family == "-6" {
                    // From DHCPv6, next to one from SLAAC. It has more bits of the server's address.
                    sources.push("2001:db8::52");
                }
                for source in sources {
                    if source != net.own {
                        net.addr("add", source, net.host_len, "lan0");
                    }
                    let path = lan_path(net).await;
                    assert_eq!(path.source.to_string(), source);
                    drop(timeout(SHORT, path.udp_exchange(b"query")).await);
                    assert_eq!(went_out(net), ["lan0 udp"], "from {source}");
                    drop(timeout(SHORT, path.tcp_connect()).await);
                    assert_eq!(went_out(net), ["lan0 tcp"], "from {source}");
                }

                for (what, change) in changes {
                    links(net);
                    let path = lan_path(net).await;
                    let udp = path.udp_socket().await.unwrap();
                    let tcp = path.tcp_socket().unwrap();
                    change(net);
                    net.answers(net.server, "lan0");
                    let what = format!("{} {what}", net.family);

                    // What the limits of the sockets do alone.
                    let sent = udp.send_to(b"query", net.to()).await;
                    eprintln!("{what}: UDP alone {sent:?} {:?}", went_out(net));
                    let opened = timeout(SHORT, tcp.connect(net.to())).await;
                    eprintln!("{what}: TCP alone {opened:?} {:?}", went_out(net));

                    let asked = timeout(SHORT, path.udp_exchange(b"query")).await;
                    assert!(matches!(asked, Ok(Err(_))), "{what}: {asked:?}");
                    let opened = timeout(SHORT, path.tcp_connect()).await;
                    assert!(matches!(opened, Ok(Err(_))), "{what}: {opened:?}");
                    assert_eq!(went_out(net), <[&str; 0]>::default(), "{what}");
                }
            }
        }

        /// The address of this host does not always name the interface of the route. A question leaves by
        /// that interface if it is in the subnet of the server, and else not at all.
        #[tokio::test]
        #[ignore = "needs root"]
        async fn root_a_question_leaves_by_the_interface_of_the_route() {
            if !ts_test_util::in_new_netns(
                "lan_dns::tests::kernel::root_a_question_leaves_by_the_interface_of_the_route",
            ) {
                return;
            }
            type Setup = fn(&Net);
            let cases: [(&str, Setup, Option<&str>); 5] = [
                ("the address only on lan0", |_| {}, Some("lan0")),
                (
                    "the address without the subnet on lan1",
                    |net| {
                        net.addr("add", net.own, net.host_len, "lan1");
                        net.host_route("lan1");
                    },
                    None,
                ),
                (
                    "the address with the subnet on lan1",
                    |net| {
                        net.addr("add", net.own, net.len, "lan1");
                        net.host_route("lan1");
                    },
                    Some("lan1"),
                ),
                ("no address on lan1", |net| net.host_route("lan1"), None),
                (
                    "another address on lan1, and a route with that of lan0",
                    |net| {
                        net.addr("add", net.other, net.len, "lan1");
                        let (family, server, own) = (net.family, net.server, net.own);
                        sh(&format!(
                            "ip {family} route replace {server} dev lan1 src {own}"
                        ));
                    },
                    None,
                ),
            ];
            // All of them, so that one that is wrong does not hide the next.
            let mut wrong = Vec::new();
            for net in &NETS {
                for (what, setup, out) in cases {
                    links(net);
                    setup(net);
                    net.answers(net.server, "lan1");
                    for (protocol, name) in
                        [(RouteProtocol::Udp, "udp"), (RouteProtocol::Tcp, "tcp")]
                    {
                        let way = Way::to(net.to(), protocol, None).await;
                        if let Ok(Way::Lan(path)) = &way {
                            match protocol {
                                RouteProtocol::Udp => {
                                    drop(timeout(SHORT, path.udp_exchange(b"query")).await);
                                }
                                RouteProtocol::Tcp => {
                                    drop(timeout(SHORT, path.tcp_connect()).await);
                                }
                            }
                        }
                        let expected: Vec<_> =
                            out.iter().map(|out| format!("{out} {name}")).collect();
                        let went = went_out(net);
                        if went != expected {
                            wrong.push(format!("{} {what}, {name}: {went:?}", net.family));
                        }
                    }
                }
            }

            // The same link-local address on two networks: the scope id names the one that is meant.
            for dev in ["lan0", "lan1"] {
                let link = sh(&format!("ip -o link show {dev}"));
                let index: u32 = link.split(':').next().unwrap().parse().unwrap();
                let to = format!("[fe80::53%{index}]:53").parse().unwrap();
                for protocol in [RouteProtocol::Udp, RouteProtocol::Tcp] {
                    let found = ts_netns::interface_of_route(to, protocol);
                    if !matches!(found, Ok(found) if found.get() == index) {
                        wrong.push(format!("{to} on {dev}, {protocol:?}: {found:?}"));
                    }
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
        }

        /// A whole question, over UDP, TCP and HTTPS, with an exit node in use and LAN access on. It goes
        /// where the routes lead if that is the local network or the tunnel, and else nowhere. The mark of
        /// the host sockets of the node leads to another network here, so neither the sockets nor the
        /// lookup of the route may have it.
        #[tokio::test]
        #[ignore = "needs root"]
        async fn root_a_question_stays_on_the_local_network_or_in_the_tunnel() {
            if !ts_test_util::in_new_netns(
                "lan_dns::tests::kernel::root_a_question_stays_on_the_local_network_or_in_the_tunnel",
            ) {
                return;
            }
            for net in &NETS {
                links(net);
                net.addr("add", net.other, net.len, "lan1");
                net.answers(net.server, "lan1");
                net.answers(net.server, "ts0");
                let tun = if net.family == "-4" {
                    "100.64.0.1"
                } else {
                    "fd7a:115c:a1e0::1"
                };
                net.addr("add", tun, net.host_len, "ts0");
                let (family, server) = (net.family, net.server);
                sh(&format!(
                    "ip {family} rule add pref 100 fwmark 0x80000/0xff0000 table 99"
                ));
                sh(&format!("ip {family} route add {server} dev lan1 table 99"));

                for (route, out) in [(None, "lan0"), (Some("lan1"), ""), (Some("ts0"), "ts0")] {
                    if let Some(dev) = route {
                        net.host_route(dev);
                    }
                    for (protocols, client, transport) in [
                        (
                            &["udp"][..],
                            ClientTransport::Udp,
                            ResolverTransport::Udp(net.to()),
                        ),
                        // For a client over TCP, the TCP hop starts together with the UDP one.
                        (
                            &["udp", "tcp"],
                            ClientTransport::Tcp,
                            ResolverTransport::Udp(net.to()),
                        ),
                        (
                            &["tcp"],
                            ClientTransport::Udp,
                            ResolverTransport::Doh {
                                url: format!(
                                    "https://{}/dns-query",
                                    SocketAddr::new(net.to().ip(), 443)
                                ),
                                bootstrap_resolution: Vec::new(),
                            },
                        ),
                    ] {
                        went_out(net);
                        ask(client, transport).await;
                        let mut expected = Vec::new();
                        if !out.is_empty() {
                            expected.extend(protocols.iter().map(|p| format!("{out} {p}")));
                        }
                        assert_eq!(went_out(net), expected, "{family}, route to {route:?}");
                    }
                }
            }
        }

        async fn ask(client: ClientTransport, transport: ResolverTransport) {
            let name = ts_dns_wire::Name(vec!["example".into(), "com".into()]);
            let query = ts_dns_wire::encode_query(0x1337, &name, &ts_dns_wire::QType::A, 1);
            let id = ts_control::StableNodeId("exit".into());
            let mut view = DnsView {
                accept_dns: true,
                tun: true,
                exit_selector: Some(ts_control::ExitNodeSelector::StableId(id)),
                live_exit_node_allow_lan_access: Some(watch::channel(true).1),
                ..DnsView::default()
            };
            view.cfg.resolvers = vec![DnsResolver {
                transport,
                use_with_exit_node: false,
            }];
            let (_, scheduled) = plan_question(&view, &query);
            assert!(!scheduled.is_empty());
            let view = Arc::new(view);
            let live = watch::channel(view.clone()).1;
            let interfaces = if_addrs::get_if_addrs().unwrap();
            let index = interfaces.iter().find(|i| i.name == "ts0").unwrap().index;
            let tun = TunInterface {
                name: "ts0".to_owned(),
                index: index.unwrap().try_into().unwrap(),
            };
            let channel = OverlayDialer::Tun(TunDialer {
                iface: watch::channel(Some(tun)).1,
                view: live.clone(),
            });
            let plan = LivePlan::new(view, live, query.clone());
            let ask =
                forward_scheduled(&channel, &scheduled, &[], &query, Vec::new(), client, &plan);
            drop(timeout(SHORT, ask).await);
        }
    }
}

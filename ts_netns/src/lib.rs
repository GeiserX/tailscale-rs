#![doc = include_str!("../README.md")]

use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;

/// Firewall mark set on Linux underlay sockets so policy routing rules send
/// them to the host `main` table instead of Tailscale's table 52.
///
/// Go v1.106.0 `tsconst/linuxfw.go:42` (`LinuxBypassMarkNum`).
pub const LINUX_BYPASS_MARK: u32 = 0x8_0000;

/// Firewall mark mask claiming bits 16..=23 for Tailscale.
///
/// Go v1.106.0 `tsconst/linuxfw.go:32` (`LinuxFwmarkMaskNum`).
pub const LINUX_FWMARK_MASK: u32 = 0xff_0000;

/// Process-wide toggle mirroring Go `net/netns/netns.go:29-35` (`SetEnabled`).
/// Enabled by default; disabling skips mark/bind on all subsequent sockets.
static DISABLED: AtomicBool = AtomicBool::new(false);

/// Enable or disable underlay socket bypass for the process.
///
/// Matches Go v1.106.0 `net/netns/netns.go:31-35` (`netns.SetEnabled`).
pub fn set_enabled(on: bool) {
    DISABLED.store(!on, Ordering::Relaxed);
}

/// Report whether underlay socket bypass is currently enabled.
pub fn is_enabled() -> bool {
    !DISABLED.load(Ordering::Relaxed)
}

/// Apply platform underlay bypass options to `sock` for traffic associated with `addr`.
///
/// Loopback addresses are skipped (Go `net/netns/netns_linux.go:92-95`,
/// `net/netns/netns_darwin.go:44-46`), because binding a loopback socket to an
/// external interface breaks localhost delivery on macOS and is unnecessary on Linux.
///
/// - **Linux**: sets `SO_MARK = LINUX_BYPASS_MARK` (`0x80000`). If the process
///   lacks permission (`EPERM`/`EACCES` or non-root `geteuid() != 0`), the error
///   is ignored so unprivileged / netstack-mode callers keep working
///   (Go `net/netns/netns_linux.go:75-81,108-112`).
/// - **macOS**: binds to the interface of the unscoped `/0` default route via
///   `IP_BOUND_IF` (v4) or `IPV6_BOUND_IF` (v6). The TUN's own exit-node routes are
///   `/1` halves, so they never count as the default. The routing table is read again
///   for every socket, so a rebind after a link change follows the new default. If no
///   default route is present (e.g. offline), returns `Ok(())`
///   (Go `net/netns/netns_darwin.go:48-55,295-315`).
/// - **Other platforms**: no-op.
pub fn apply_underlay_bypass(sock: &SockRef<'_>, addr: SocketAddr) -> io::Result<()> {
    if !is_enabled() || addr.ip().is_loopback() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        linux::apply_bypass_mark(sock)
    }
    #[cfg(target_os = "macos")]
    {
        macos::bind_to_default_interface(sock, addr.is_ipv6())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = sock;
        Ok(())
    }
}

/// Create a nonblocking UDP socket, apply [`apply_underlay_bypass`], and bind it to `addr`.
///
/// For IPv6 bind addresses, clears `IPV6_V6ONLY` to match `tokio::net::UdpSocket::bind`'s
/// dual-stack default.
pub fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(false)?;
    }
    s.set_nonblocking(true)?;
    apply_underlay_bypass(&SockRef::from(&s), addr)?;
    s.bind(&addr.into())?;
    UdpSocket::from_std(s.into())
}

/// Dial a TCP connection to `addr` with [`apply_underlay_bypass`] applied before `connect(2)`.
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    apply_underlay_bypass(&SockRef::from(&socket), addr)?;
    socket.connect(addr).await
}

/// Resolve `(host, port)` and dial the first address that connects, applying
/// [`apply_underlay_bypass`] to each socket before `connect(2)`.
pub async fn connect_tcp_host(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs = tokio::net::lookup_host((host, port)).await?;
    let mut last_err = None;
    for addr in addrs {
        match connect_tcp(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve to any addresses",
        )
    }))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    #[tokio::test]
    async fn bind_udp_loopback_skips_bypass_and_binds() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let sock = bind_udp(addr).expect("loopback UDP bind succeeds");
        assert!(sock.local_addr().unwrap().ip().is_loopback());
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                SockRef::from(&sock).mark().unwrap(),
                0,
                "loopback sockets must not be marked"
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                SockRef::from(&sock).device_index_v4().unwrap(),
                None,
                "loopback sockets must not be bound to an interface"
            );
        }
    }

    #[tokio::test]
    async fn bind_udp_unspecified_succeeds() {
        let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let sock = bind_udp(addr).expect("unspecified UDP bind succeeds");
        assert!(sock.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn connect_tcp_loopback_succeeds() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(connect_tcp(addr), listener.accept());
        assert!(client.is_ok());
        assert!(server.is_ok());
    }

    /// Go v1.106.0 net/netns/netns.go:29-35 and tailscaled.go:882: with netns disabled
    /// (netstack mode) a non-loopback socket is neither marked nor bound to an interface.
    #[test]
    fn disabled_leaves_non_loopback_sockets_untouched() {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let addr = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 41641));
        set_enabled(false);
        let res = apply_underlay_bypass(&SockRef::from(&s), addr);
        set_enabled(true);
        res.unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(SockRef::from(&s).mark().unwrap(), 0);
        #[cfg(target_os = "macos")]
        assert_eq!(SockRef::from(&s).device_index_v4().unwrap(), None);
    }
}

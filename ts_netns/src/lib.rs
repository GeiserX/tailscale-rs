#![doc = include_str!("../README.md")]

use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(target_os = "linux", target_os = "macos", test))]
mod route;
#[cfg(any(windows, test))]
mod windows;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use route::interface_of_route;
#[cfg(windows)]
pub use windows::{bind_to_interface_index, interface_index_by_name, set_excluded_interface_luid};

/// The protocol of the packets that a route is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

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

/// Process-wide bypass hook for unit tests in this crate and downstream crates.
///
/// Only compiled under `#[cfg(test)]` or the dev-only `test-util` feature.
#[cfg(any(test, feature = "test-util"))]
pub mod test_hooks {
    use std::{
        io,
        net::SocketAddr,
        sync::{Arc, Mutex},
    };

    type BypassHook = Arc<dyn Fn(SocketAddr) -> io::Result<()> + Send + Sync>;

    static HOOK: Mutex<Option<BypassHook>> = Mutex::new(None);
    static SERIALIZE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Guard that uninstalls the active bypass hook and releases test serialization on drop.
    pub struct BypassHookGuard {
        _lock: tokio::sync::MutexGuard<'static, ()>,
    }

    impl Drop for BypassHookGuard {
        fn drop(&mut self) {
            *HOOK.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    /// Install a process-wide hook invoked on every [`crate::apply_underlay_bypass`] call
    /// (including loopback addresses, before the platform mark/bind runs).
    ///
    /// Serializes concurrent tests in the same binary via an async mutex so parallel tests
    /// cannot clobber each other's hook. Returning `Err` from `hook` aborts the bypass
    /// (and therefore `connect_tcp` / `connect_tcp_host` / `bind_udp`) before any syscall.
    pub async fn install_bypass_hook(
        hook: impl Fn(SocketAddr) -> io::Result<()> + Send + Sync + 'static,
    ) -> BypassHookGuard {
        let lock = SERIALIZE.lock().await;
        *HOOK.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(hook));
        BypassHookGuard { _lock: lock }
    }

    /// Blocking variant of [`install_bypass_hook`] for synchronous unit tests.
    pub fn install_bypass_hook_blocking(
        hook: impl Fn(SocketAddr) -> io::Result<()> + Send + Sync + 'static,
    ) -> BypassHookGuard {
        let lock = SERIALIZE.blocking_lock();
        *HOOK.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(hook));
        BypassHookGuard { _lock: lock }
    }

    pub(crate) fn run(addr: SocketAddr) -> io::Result<()> {
        let hook = HOOK.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(hook) = hook {
            hook(addr)?;
        }
        Ok(())
    }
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
/// - **Windows**: binds to the non-Tailscale `/0` default-route interface via
///   `IP_UNICAST_IF` (big-endian index, v4) and/or `IPV6_UNICAST_IF` (host-endian
///   index, v6), binding both on dual-stack IPv6 sockets. Queries the IP Helper
///   routing table on every socket so a rebind after a link change follows the new
///   default. Returns an error if the lookup or `setsockopt` fails; if no default
///   route is present (`ERROR_NOT_FOUND` or none up), leaves that family unbound
///   (Go `net/netns/netns_windows.go:33-208`).
/// - **Other platforms**: no-op.
pub fn apply_underlay_bypass(sock: &SockRef<'_>, addr: SocketAddr) -> io::Result<()> {
    #[cfg(any(test, feature = "test-util"))]
    test_hooks::run(addr)?;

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
    #[cfg(windows)]
    {
        windows::bind_to_default_interface(sock, addr)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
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
///
/// # Panics
///
/// Panics if at least two different addresses are left to dial and the Tokio runtime has no time
/// driver (`enable_time` or `enable_all`).
pub async fn connect_tcp_host(host: &str, port: u16) -> io::Result<TcpStream> {
    connect_tcp_host_where(host, port, |_| true).await
}

/// [`connect_tcp_host`], but only to the resolved addresses that `wanted` accepts, such as those
/// of one address family.
///
/// # Panics
///
/// Panics if at least two different addresses are left to dial and the Tokio runtime has no time
/// driver (`enable_time` or `enable_all`).
pub async fn connect_tcp_host_where(
    host: &str,
    port: u16,
    wanted: impl Fn(&SocketAddr) -> bool,
) -> io::Result<TcpStream> {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let addrs = tokio::net::lookup_host((host, port)).await?;
    dial_addrs_with(addrs.filter(wanted), connect_tcp).await
}

/// Delay between starting consecutive dial attempts when a hostname resolves to multiple
/// addresses (Go v1.106.8 `net/dnscache/dnscache.go:680`, `fallbackDelay = 300ms`).
pub const RACE_DIAL_FALLBACK_DELAY: Duration = Duration::from_millis(300);

/// Deduplicate `addrs` and interleave IPv6 and IPv4 addresses v6-first,
/// matching Go v1.106.8 `net/netx/racedial.go:25-34` (`slicesx.Interleave(v6, v4)`).
fn interleave_v6_first(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() {
            if !v6.contains(&addr) {
                v6.push(addr);
            }
        } else if !v4.contains(&addr) {
            v4.push(addr);
        }
    }
    let mut ordered = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        match (i6.next(), i4.next()) {
            (Some(a), Some(b)) => {
                ordered.push(a);
                ordered.push(b);
            }
            (Some(a), None) => ordered.push(a),
            (None, Some(b)) => ordered.push(b),
            (None, None) => break,
        }
    }
    ordered
}

/// Race dial attempts across `addrs` with Happy-Eyeballs-style staggering:
/// addresses are interleaved v6-first, a new dial starts every [`RACE_DIAL_FALLBACK_DELAY`]
/// (or immediately when an in-flight dial fails), the first success wins and drops losers,
/// and if all fail the first error is returned (Go v1.106.8 `net/netx/racedial.go:21-90`).
async fn dial_addrs_with<T>(
    addrs: impl IntoIterator<Item = SocketAddr>,
    dial: impl AsyncFn(SocketAddr) -> io::Result<T>,
) -> io::Result<T> {
    let ordered = interleave_v6_first(addrs);
    if ordered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve to any addresses",
        ));
    }
    if ordered.len() == 1 {
        return dial(ordered[0]).await;
    }

    let mut remaining = ordered.into_iter();
    let mut in_flight = FuturesUnordered::new();
    if let Some(first) = remaining.next() {
        in_flight.push(dial(first));
    }

    let mut first_err: Option<io::Error> = None;
    let mut next_timer = Box::pin(tokio::time::sleep(RACE_DIAL_FALLBACK_DELAY));
    let mut have_more = true;

    loop {
        if have_more {
            tokio::select! {
                biased;
                res = in_flight.next(), if !in_flight.is_empty() => {
                    match res {
                        Some(Ok(stream)) => return Ok(stream),
                        Some(Err(err)) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                            if let Some(next_addr) = remaining.next() {
                                in_flight.push(dial(next_addr));
                                next_timer
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + RACE_DIAL_FALLBACK_DELAY);
                            } else {
                                have_more = false;
                            }
                        }
                        None => {}
                    }
                }
                () = &mut next_timer => {
                    if let Some(next_addr) = remaining.next() {
                        in_flight.push(dial(next_addr));
                        next_timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + RACE_DIAL_FALLBACK_DELAY);
                    } else {
                        have_more = false;
                    }
                }
            }
        } else {
            match in_flight.next().await {
                Some(Ok(stream)) => return Ok(stream),
                Some(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                None => {
                    return Err(first_err.unwrap_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "could not resolve to any addresses",
                        )
                    }));
                }
            }
        }
    }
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

    #[tokio::test]
    async fn bypass_hook_records_udp_and_tcp_calls() {
        use std::sync::{Arc, Mutex};

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let udp_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        let _guard = test_hooks::install_bypass_hook(move |addr| {
            if addr == udp_addr || addr == tcp_addr {
                rec.lock().unwrap().push(addr);
            }
            Ok(())
        })
        .await;

        let _udp = bind_udp(udp_addr).unwrap();

        let (c1, s1) = tokio::join!(connect_tcp(tcp_addr), listener.accept());
        c1.unwrap();
        s1.unwrap();

        let (c2, s2) = tokio::join!(
            connect_tcp_host("127.0.0.1", tcp_addr.port()),
            listener.accept()
        );
        c2.unwrap();
        s2.unwrap();

        let seen = recorded.lock().unwrap().clone();
        assert_eq!(seen.iter().filter(|&&a| a == tcp_addr).count(), 2);
        assert!(seen.contains(&udp_addr));
    }

    #[tokio::test]
    async fn bypass_hook_error_aborts_before_connect() {
        use std::sync::{Arc, Mutex};

        let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        let _guard = test_hooks::install_bypass_hook(move |addr| {
            if addr == target {
                rec.lock().unwrap().push(addr);
                return Err(io::Error::other("intercepted"));
            }
            Ok(())
        })
        .await;

        let err = connect_tcp(target).await.unwrap_err();
        assert!(err.to_string().contains("intercepted"), "{err}");
        assert_eq!(*recorded.lock().unwrap(), vec![target]);
    }

    #[tokio::test]
    async fn connect_tcp_host_strips_ipv6_brackets() {
        use std::{
            net::Ipv6Addr,
            sync::{Arc, Mutex},
        };

        let target = SocketAddr::from((Ipv6Addr::LOCALHOST, 8443));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        let _guard = test_hooks::install_bypass_hook(move |addr| {
            if addr == target {
                rec.lock().unwrap().push(addr);
                return Err(io::Error::other("intercepted"));
            }
            Ok(())
        })
        .await;

        let err = connect_tcp_host("[::1]", 8443).await.unwrap_err();
        assert!(err.to_string().contains("intercepted"), "{err}");
        assert_eq!(*recorded.lock().unwrap(), vec![target]);
    }

    #[tokio::test(start_paused = true)]
    async fn black_hole_first_address_does_not_block_second_address() {
        let black_hole = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        let live = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 443));
        let start = tokio::time::Instant::now();

        let got = tokio::time::timeout(
            Duration::from_secs(1),
            dial_addrs_with([black_hole, live], async move |addr| {
                if addr == black_hole {
                    std::future::pending::<io::Result<SocketAddr>>().await
                } else {
                    Ok(addr)
                }
            }),
        )
        .await
        .expect("a black-hole first address must not block the second address")
        .expect("second address must succeed");

        assert_eq!(got, live);
        assert_eq!(start.elapsed(), RACE_DIAL_FALLBACK_DELAY);
    }

    #[test]
    fn interleave_v6_first_and_deduplicates() {
        use std::net::Ipv6Addr;

        let v4_a = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        let v4_b = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 443));
        let v6_a = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        let v6_b = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 443));

        assert_eq!(
            interleave_v6_first([v4_a, v4_b, v6_a, v6_b, v4_a, v6_a]),
            vec![v6_a, v4_a, v6_b, v4_b]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fast_failure_boosts_next_address_immediately() {
        let first = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        let second = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 443));
        let start = tokio::time::Instant::now();

        let got = dial_addrs_with([first, second], async move |addr| {
            if addr == first {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
            } else {
                Ok(addr)
            }
        })
        .await
        .expect("second address must succeed after fast failure");

        assert_eq!(got, second);
        assert_eq!(start.elapsed(), Duration::from_millis(10));
    }

    #[tokio::test(start_paused = true)]
    async fn all_failed_dials_return_first_error() {
        let first = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        let second = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 443));

        let err = dial_addrs_with([first, second], async move |addr| {
            if addr == first {
                Err::<(), _>(io::Error::other("first error"))
            } else {
                Err(io::Error::other("second error"))
            }
        })
        .await
        .unwrap_err();

        assert!(err.to_string().contains("first error"), "{err}");
    }
}

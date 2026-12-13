//! Linux underlay socket bypass via `SO_MARK`.
//!
//! Port of Go v1.106.0 `net/netns/netns_linux.go:73-120` and `tsconst/linuxfw.go:31-42`.

use std::io;

use socket2::SockRef;

use crate::LINUX_BYPASS_MARK;

/// Set `SO_MARK = LINUX_BYPASS_MARK` (`0x80000`) on `sock` so Linux policy routing rules
/// send the socket's packets to the `main` table instead of Tailscale's table 52.
///
/// Mirrors Go `net/netns/netns_linux.go:75-81,108-120`: `SO_MARK` requires `CAP_NET_ADMIN`,
/// so `EPERM`/`EACCES` (and any error when running unprivileged) is logged and ignored so
/// non-root / netstack-mode callers keep working.
pub(crate) fn apply_bypass_mark(sock: &SockRef<'_>) -> io::Result<()> {
    match sock.set_mark(LINUX_BYPASS_MARK) {
        Ok(()) => Ok(()),
        Err(e) if should_ignore_mark_error(&e) => {
            tracing::debug!(
                error = %e,
                mark = format_args!("{LINUX_BYPASS_MARK:#x}"),
                "ts_netns: ignoring SO_MARK error (insufficient privilege)"
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Whether a `setsockopt(SO_MARK)` failure should be ignored.
///
/// Go `net/netns/netns_linux.go:75-81` ignores errors when `os.Getuid() != 0`. We also
/// ignore `EPERM`/`EACCES` for root processes in capability-restricted containers
/// (missing `CAP_NET_ADMIN`).
fn should_ignore_mark_error(err: &io::Error) -> bool {
    if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
        return true;
    }
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    unsafe { libc::geteuid() != 0 }
}

#[cfg(test)]
mod tests {
    use socket2::{Domain, Protocol, Socket, Type};

    use super::*;

    #[test]
    fn apply_bypass_mark_succeeds_or_ignores_unprivileged_eperm() {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let sock_ref = SockRef::from(&sock);
        apply_bypass_mark(&sock_ref).expect("apply_bypass_mark must not fail");
        let mark = sock_ref.mark().expect("SO_MARK getsockopt succeeds");
        // Without CAP_NET_ADMIN the mark stays 0; with it, it must be LINUX_BYPASS_MARK.
        assert!(
            mark == 0 || mark == LINUX_BYPASS_MARK,
            "unexpected SO_MARK value: {mark:#x}"
        );
    }

    #[test]
    fn apply_bypass_mark_tcp_socket_succeeds() {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let sock_ref = SockRef::from(&sock);
        apply_bypass_mark(&sock_ref).expect("apply_bypass_mark on TCP must not fail");
        let mark = sock_ref.mark().expect("SO_MARK getsockopt succeeds");
        assert!(
            mark == 0 || mark == LINUX_BYPASS_MARK,
            "unexpected TCP SO_MARK value: {mark:#x}"
        );
    }

    /// Requires `CAP_NET_ADMIN` (e.g. root in a live TUN test environment): proves
    /// `SO_MARK` is actually written to `0x80000` on both UDP and TCP underlay sockets.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN on Linux to assert non-zero SO_MARK"]
    fn live_so_mark_sets_bypass_mark() {
        for (ty, proto) in [(Type::DGRAM, Protocol::UDP), (Type::STREAM, Protocol::TCP)] {
            let sock = Socket::new(Domain::IPV4, ty, Some(proto)).unwrap();
            let sock_ref = SockRef::from(&sock);
            apply_bypass_mark(&sock_ref).unwrap();
            assert_eq!(sock_ref.mark().unwrap(), LINUX_BYPASS_MARK);
        }
    }
}

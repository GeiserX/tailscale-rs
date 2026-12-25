//! Optional local bind address and port for netcheck probe sockets.
//!
//! Mirrors Go v1.106.0:
//! - `cmd/tailscale/cli/netcheck.go:283-322` (`createNetcheckBindString`)
//! - `net/netcheck/standalone.go:25-67` (`Client.Standalone`)

use core::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
};
use std::{io, time::Instant};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::{net::UdpSocket, sync::mpsc::UnboundedSender};

/// Optional local bind address and/or UDP port for netcheck STUN probe sockets.
///
/// Matches Go's `--bind-address` and `--bind-port` flags in `cmd/tailscale/cli/netcheck.go:57-58`
/// and `Client.Standalone` (`net/netcheck/standalone.go:25-67`):
/// - When `bind_address` is `None`, IPv4 binds `0.0.0.0:<port>` and (if IPv6 probing is enabled)
///   IPv6 binds `[::]:<port>` with `IPV6_V6ONLY` set so both families can share `<port>`.
/// - When `bind_address` is `Some(IpAddr::V4(ip))`, only an IPv4 socket is bound on `(ip, port)`.
/// - When `bind_address` is `Some(IpAddr::V6(ip))`, only an IPv6 socket is bound on `(ip, port)`.
/// - `bind_port` `None` or `Some(0)` lets the OS choose an ephemeral port.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeBindConfig {
    /// Local IP address to bind the probe socket to (`--bind-address`).
    pub bind_address: Option<IpAddr>,
    /// Local UDP port to bind the probe socket to (`--bind-port`; `0` or `None` = OS-assigned).
    pub bind_port: Option<u16>,
}

/// Errors parsing a CLI/env bind specification (`cmd/tailscale/cli/netcheck.go:288-322`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BindParseError {
    /// `--bind-port` was outside `0..=65535`.
    #[error("invalid bind port number: {0}")]
    InvalidPort(i32),

    /// `--bind-address` was not a valid IP address.
    #[error("invalid bind address: {0:?}")]
    InvalidAddress(String),

    /// `TS_DEBUG_NETCHECK_UDP_BIND` could not be parsed as `:port` or `ip:port`.
    #[error("invalid bind string: {0:?}")]
    InvalidBindString(String),
}

impl ProbeBindConfig {
    /// Whether a bind address or port was asked for. Such a report always binds its own sockets.
    pub fn is_explicit(&self) -> bool {
        self.bind_address.is_some() || self.bind_port.is_some()
    }

    /// Resolve CLI `--bind-address`, `--bind-port`, and `TS_DEBUG_NETCHECK_UDP_BIND` into a
    /// [`ProbeBindConfig`], matching Go `createNetcheckBindString`
    /// (`cmd/tailscale/cli/netcheck.go:288-322`).
    pub fn from_cli_and_env(
        cli_address: Option<&str>,
        cli_port: Option<i32>,
        env_bind: Option<&str>,
    ) -> Result<Self, BindParseError> {
        let port = match cli_port {
            Some(p) => {
                if !(0..=i32::from(u16::MAX)).contains(&p) {
                    return Err(BindParseError::InvalidPort(p));
                }
                Some(p as u16)
            }
            None => None,
        };

        if let Some(addr_str) = cli_address {
            let ip: IpAddr = addr_str
                .parse()
                .map_err(|_| BindParseError::InvalidAddress(addr_str.to_owned()))?;
            return Ok(Self {
                bind_address: Some(ip),
                bind_port: Some(port.unwrap_or(0)),
            });
        }

        if let Some(p) = port {
            return Ok(Self {
                bind_address: None,
                bind_port: Some(p),
            });
        }

        if let Some(env_str) = env_bind.filter(|s| !s.is_empty()) {
            return Self::parse_bind_string(env_str);
        }

        Ok(Self::default())
    }

    /// Parse a Go-style bind string (`":0"`, `":41641"`, `"192.0.2.1:0"`, `"[::1]:41641"`).
    pub fn parse_bind_string(s: &str) -> Result<Self, BindParseError> {
        if let Some(port_str) = s.strip_prefix(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| BindParseError::InvalidBindString(s.to_owned()))?;
            return Ok(Self {
                bind_address: None,
                bind_port: Some(port),
            });
        }
        let addr: SocketAddr = s
            .parse()
            .map_err(|_| BindParseError::InvalidBindString(s.to_owned()))?;
        Ok(Self {
            bind_address: Some(addr.ip()),
            bind_port: Some(addr.port()),
        })
    }

    /// Effective UDP port (`0` when unspecified).
    pub fn port(&self) -> u16 {
        self.bind_port.unwrap_or(0)
    }

    /// Target IPv4 bind address, if IPv4 probing is allowed by this bind config.
    pub fn v4_bind_addr(&self) -> Option<SocketAddr> {
        match self.bind_address {
            None => Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, self.port()))),
            Some(IpAddr::V4(ip)) => Some(SocketAddr::from((ip, self.port()))),
            Some(IpAddr::V6(_)) => None,
        }
    }

    /// Target IPv6 bind address, if IPv6 probing is allowed by this bind config.
    pub fn v6_bind_addr(&self) -> Option<SocketAddr> {
        match self.bind_address {
            None => Some(SocketAddr::from((Ipv6Addr::UNSPECIFIED, self.port()))),
            Some(IpAddr::V6(ip)) => Some(SocketAddr::from((ip, self.port()))),
            Some(IpAddr::V4(_)) => None,
        }
    }
}

/// A UDP socket that its owner reads, and that netcheck sends its STUN probes from.
///
/// With one set ([`NetcheckClient::with_probe_socket`](crate::NetcheckClient::with_probe_socket)),
/// a report describes the NAT mapping of that socket. It is Go's `Client.SendPacket` and
/// `Client.ReceiveSTUNPacket` (`net/netcheck/netcheck.go:238-240,310-354`).
pub trait ProbeSocket: core::fmt::Debug + Send + Sync {
    /// Send `request`, a STUN Binding Request with the id `tx_id`, to `server`. The owner of the
    /// socket passes the matching response to `replies`, or drops `replies` when none can come.
    /// A send that cannot finish may wait: the report drops it at its deadline.
    fn send_probe<'a>(
        &'a self,
        tx_id: crate::stun::TxId,
        request: &'a [u8],
        server: SocketAddr,
        replies: &'a UnboundedSender<ProbeReply>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

    /// Which socket is bound now: a number that goes up each time the owner binds a new one, or 0
    /// while none is bound.
    fn generation(&self) -> u64;
}

/// A response to a probe sent through a [`ProbeSocket`].
#[derive(Debug, Clone)]
pub struct ProbeReply {
    /// The STUN message as it arrived.
    pub packet: Vec<u8>,
    /// The [`ProbeSocket::generation`] that sent the probe.
    pub generation: u64,
    /// When the probe left. The latency counts from here, so a wait for the socket, for example
    /// during a rebind, must come before it.
    pub sent: Instant,
    /// When the message arrived.
    pub received: Instant,
}

/// Bound UDP sockets for a single netcheck report (`net/netcheck/standalone.go:34-48`).
pub(crate) struct ProbeSockets {
    pub v4: Option<UdpSocket>,
    pub v6: Option<UdpSocket>,
}

/// Bind a nonblocking UDP socket with [`ts_netns::apply_underlay_bypass`].
///
/// Must run inside a Tokio runtime, which the returned socket is registered with.
///
/// For IPv6 sockets we set `IPV6_V6ONLY = true` so a `udp4` socket and a `udp6` socket can bind
/// the same port (e.g. `--bind-port 41641`) without `EADDRINUSE`, matching Go's separate `"udp4"`
/// and `"udp6"` `ListenPacket` calls (`net/netcheck/standalone.go:34,42`).
pub(crate) fn bind_udp_single_family(addr: SocketAddr) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_nonblocking(true)?;
    ts_netns::apply_underlay_bypass(&SockRef::from(&sock), addr)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

/// Bind the IPv4 and (when `enable_ipv6` is true) IPv6 probe sockets according to `bind`.
///
/// Mirrors Go `Client.Standalone` (`net/netcheck/standalone.go:32-66`): if at least one enabled
/// family binds, returns `Ok`; returns `Err` only if every attempted family fails to bind.
pub(crate) fn bind_probe_sockets(
    bind: &ProbeBindConfig,
    enable_ipv6: bool,
) -> io::Result<ProbeSockets> {
    let mut last_err: Option<io::Error> = None;
    let mut attempted = 0usize;

    let v4 = match bind.v4_bind_addr() {
        Some(addr) => {
            attempted += 1;
            match bind_udp_single_family(addr) {
                Ok(s) => Some(s),
                Err(e) => {
                    tracing::debug!(%addr, error = %e, "netcheck: udp4 bind failed");
                    last_err = Some(e);
                    None
                }
            }
        }
        None => None,
    };

    let v6 = if enable_ipv6 {
        match bind.v6_bind_addr() {
            Some(addr) => {
                attempted += 1;
                match bind_udp_single_family(addr) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        tracing::debug!(%addr, error = %e, "netcheck: udp6 bind failed");
                        last_err = Some(e);
                        None
                    }
                }
            }
            None => None,
        }
    } else {
        None
    };

    if v4.is_none() && v6.is_none() && attempted > 0 {
        return Err(last_err.unwrap_or_else(|| io::Error::other("failed to bind probe socket")));
    }

    Ok(ProbeSockets { v4, v6 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_cli_and_env_matches_go_rules() {
        // Default: OS picks both.
        assert_eq!(
            ProbeBindConfig::from_cli_and_env(None, None, None).unwrap(),
            ProbeBindConfig {
                bind_address: None,
                bind_port: None,
            }
        );

        // CLI port only.
        assert_eq!(
            ProbeBindConfig::from_cli_and_env(None, Some(41641), Some("127.0.0.1:9999")).unwrap(),
            ProbeBindConfig {
                bind_address: None,
                bind_port: Some(41641),
            }
        );

        // CLI address only -> port defaults to 0.
        assert_eq!(
            ProbeBindConfig::from_cli_and_env(Some("127.0.0.1"), None, Some(":9999")).unwrap(),
            ProbeBindConfig {
                bind_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                bind_port: Some(0),
            }
        );

        // CLI address + port.
        assert_eq!(
            ProbeBindConfig::from_cli_and_env(Some("::1"), Some(5555), None).unwrap(),
            ProbeBindConfig {
                bind_address: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                bind_port: Some(5555),
            }
        );

        // Env fallback.
        assert_eq!(
            ProbeBindConfig::from_cli_and_env(None, None, Some(":12345")).unwrap(),
            ProbeBindConfig {
                bind_address: None,
                bind_port: Some(12345),
            }
        );
        assert_eq!(
            ProbeBindConfig::from_cli_and_env(None, None, Some("127.0.0.1:12345")).unwrap(),
            ProbeBindConfig {
                bind_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                bind_port: Some(12345),
            }
        );

        // Invalid port / address.
        assert_eq!(
            ProbeBindConfig::from_cli_and_env(None, Some(-1), None),
            Err(BindParseError::InvalidPort(-1))
        );
        assert_eq!(
            ProbeBindConfig::from_cli_and_env(None, Some(70000), None),
            Err(BindParseError::InvalidPort(70000))
        );
        assert!(matches!(
            ProbeBindConfig::from_cli_and_env(Some("not-an-ip"), None, None),
            Err(BindParseError::InvalidAddress(_))
        ));
    }

    #[tokio::test]
    async fn bind_probe_sockets_honors_explicit_v4_address_and_port() {
        let probe = ProbeBindConfig {
            bind_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            bind_port: Some(0),
        };
        let socks = bind_probe_sockets(&probe, true).expect("loopback v4 bind succeeds");
        let v4 = socks.v4.expect("v4 socket bound");
        assert!(socks.v6.is_none(), "explicit v4 address must not bind v6");
        assert_eq!(
            v4.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }
}

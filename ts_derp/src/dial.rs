//! Logic for connecting to a derp server.

use core::{
    future::Future,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use std::io;

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    task::JoinSet,
    time,
};
use ts_tls_util::ServerName;

use crate::{IpUsage, ServerConnInfo, TlsValidationConfig};

/// Error that may occur while dialing a derp server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// IO error occurred.
    #[error("io error occurred")]
    Io,

    /// Bad parameter.
    #[error("invalid parameter")]
    InvalidParam,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Error::Io
    }
}

/// Dial a TLS connection to the first server that can successfully establish a TCP
/// connection (they are tried serially in the order presented).
///
/// A returned error is specifically an error constructing the TLS connection.
///
/// Returns `Ok(None)` iff no server could be reached, either due to connectivity errors or
/// because they were not configured to be reachable (see the note in [`dial_region_tcp`]).
/// Self-signed server certs are supported via SHA-256 cert pinning (see
/// [`TlsValidationConfig::SelfSigned`]).
pub async fn dial_region_tls<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        &'c ServerConnInfo,
        SocketAddr,
    )>,
    Error,
> {
    Ok(dial_region_tls_with_local(servers)
        .await?
        .map(|(tls_conn, server, remote_addr, _local_addr)| (tls_conn, server, remote_addr)))
}

/// Like [`dial_region_tls`], also returning the underlying TCP socket's local address (if known)
/// so the caller can detect after a network rebind whether the connection is bound to an address
/// that left the default-route interface (Go v1.106.0 `derphttp.Client.LocalAddr`,
/// derp/derphttp/derphttp_client.go:1095-1105).
pub(crate) async fn dial_region_tls_with_local<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        &'c ServerConnInfo,
        SocketAddr,
        Option<SocketAddr>,
    )>,
    Error,
> {
    let Some((conn, server)) = dial_region_tcp(servers).await else {
        return Ok(None);
    };
    let remote_addr = conn.peer_addr()?;
    let local_addr = conn.local_addr().ok();

    let tls_conn = match &server.tls_validation_config {
        TlsValidationConfig::CommonName { common_name } => {
            ts_tls_util::connect(
                ServerName::try_from(common_name.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp common name");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        #[cfg(feature = "insecure-for-tests")]
        TlsValidationConfig::InsecureForTests => {
            tracing::warn!(%server.hostname, "using insecure TLS for tests");

            ts_tls_util::connect_insecure(
                ServerName::try_from(server.hostname.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp hostname");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        TlsValidationConfig::SelfSigned { sha256 } => {
            // Self-hosted / self-signed DERP (e.g. embedded in a self-hosted control plane): accept
            // exactly the cert whose DER matches the configured SHA-256 pin. The
            // SNI still uses the configured hostname (typically an IP literal),
            // but trust is the pin, not the public PKI. Fail-closed: a mismatched
            // cert is a hard handshake error, never a downgrade.
            ts_tls_util::connect_pinned(
                ServerName::try_from(server.hostname.clone())
                    .map_err(|e| {
                        tracing::error!(error = %e, "derp self-signed hostname");
                        Error::InvalidParam
                    })?
                    .to_owned(),
                *sha256,
                conn,
            )
            .await?
        }
    };

    Ok(Some((tls_conn, server, remote_addr, local_addr)))
}

/// How long one server gets to accept a TCP connection before the next server is tried. This
/// covers DNS (for [`IpUsage::UseDns`]) and the TCP connect of both address families.
///
/// Go v1.106.0 `dialNodeTimeout` (derp/derphttp/derphttp_client.go:804,835).
pub const DIAL_NODE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Discard late results even if both the timer and the I/O are ready on the same poll.
/// Tokio's `timeout_at` polls the inner future first.
pub(crate) async fn before_deadline<F: Future>(
    deadline: time::Instant,
    step: F,
) -> Option<F::Output> {
    if time::Instant::now() >= deadline {
        return None;
    }
    let result = time::timeout_at(deadline, step).await.ok()?;
    (time::Instant::now() < deadline).then_some(result)
}

/// Attempt to establish a TCP connection to one of the listed servers.
///
/// The servers are attempted serially; both IPv4 and IPv6 connections are concurrently
/// attempted for each server (if respectively enabled in the [`ServerConnInfo`]). Each server
/// gets [`DIAL_NODE_TIMEOUT`]; a server that has not connected by then counts as failed and the
/// next one is tried (Go `dialRegion`, derp/derphttp/derphttp_client.go:710-727).
///
/// Returns `None` if no server could be dialed, whether due to encountered errors or
/// because they were not configured to be reachable (both ipv4/ipv6 disabled or stun_only).
pub async fn dial_region_tcp<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Option<(TcpStream, &'c ServerConnInfo)> {
    let (conn, server) = dial_region_with(servers, dial_server).await?;
    tracing::trace!(
        remote_addr = %conn.peer_addr().unwrap_or((core::net::Ipv4Addr::UNSPECIFIED, 0).into()),
        %server.hostname,
        "derp tcp dial ok",
    );
    Some((conn, server))
}

/// [`dial_region_tcp`] with the per-server dial supplied by the caller, so tests can stand in a
/// server that never answers.
async fn dial_region_with<'c, C, F>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
    mut dial: impl FnMut(&'c ServerConnInfo) -> F,
) -> Option<(C, &'c ServerConnInfo)>
where
    F: Future<Output = Result<Option<C>, Error>>,
{
    for server in servers {
        if server.stun_only {
            tracing::trace!(%server.hostname, "server is stun only, skip");
            continue;
        }

        // SelfSigned is now supported via SHA-256 cert pinning in dial_region_tls.
        // InsecureForTests is allowed through -- TLS verification is skipped in dial_region_tls.

        let deadline = time::Instant::now() + DIAL_NODE_TIMEOUT;
        match before_deadline(deadline, dial(server)).await {
            Some(Ok(Some(conn))) => return Some((conn, server)),
            Some(Ok(None)) => {
                continue;
            }
            Some(Err(e)) => {
                tracing::error!(error = %e, %server.hostname, "failed tcp dialing server");
                continue;
            }
            None => {
                tracing::error!(
                    %server.hostname,
                    timeout_ms = DIAL_NODE_TIMEOUT.as_millis() as u64,
                    "tcp dial of derp server timed out",
                );
                continue;
            }
        }
    }

    None
}

/// Attempt a TCP connection to a single server.
///
/// IPv4 and IPv6 connections are raced concurrently: the first one to establish wins and is
/// used.
///
/// Returns `None` iff the server has both IPv4 and IPv6 configured as [`IpUsage::Disable`].
pub async fn dial_server(server: &ServerConnInfo) -> Result<Option<TcpStream>, Error> {
    let mut js = JoinSet::new();

    // TODO(npry): respect ipv6 preference. The go client just adds a flat 200ms sleep to
    //  the ipv4 sample in this case.

    js.spawn(dial_by_ipusage(
        server.ipv4,
        server.hostname.clone(),
        server.https_port,
    ));
    js.spawn(dial_by_ipusage(
        server.ipv6,
        server.hostname.clone(),
        server.https_port,
    ));

    let mut last_error = None;

    while let Some(task) = js.join_next().await {
        // A JoinError is either a cancellation (not the case by inspection) or a task panic.
        // Hence, this unwrap just forwards the inner panic, which is the behavior we want here.
        match task.unwrap() {
            Ok(Some(stream)) => return Ok(Some(stream)),
            Ok(None) => {
                continue;
            }
            Err(e) => {
                last_error = Some(e);
                continue;
            }
        }
    }

    if let Some(e) = last_error {
        Err(e.into())
    } else {
        Ok(None)
    }
}

#[tracing::instrument(skip_all, level = "trace")]
async fn dial_by_ipusage(
    ip: IpUsage<impl Into<IpAddr>>,
    hostname: String,
    port: u16,
) -> io::Result<Option<TcpStream>> {
    match ip {
        IpUsage::Disable => Ok(None),
        IpUsage::FixedAddr(ip) => ts_netns::connect_tcp(SocketAddr::new(ip.into(), port))
            .await
            .map(Some),
        IpUsage::UseDns => ts_netns::connect_tcp_host(&hostname, port).await.map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TlsValidationConfig;

    fn server(hostname: &str) -> ServerConnInfo {
        ServerConnInfo {
            hostname: hostname.to_owned(),
            ipv4: IpUsage::UseDns,
            ipv6: IpUsage::Disable,
            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: hostname.to_owned(),
            },
            https_port: 443,
            stun_port: None,
            stun_only: false,
            supports_port_80: false,
        }
    }

    /// A server that never answers the TCP dial is given up after Go's 1.5 s `dialNodeTimeout`,
    /// and the next server in the region is dialed (derp/derphttp/derphttp_client.go:716-723,804).
    #[tokio::test(start_paused = true)]
    async fn a_stalled_server_is_skipped_after_the_node_timeout() {
        let servers = [server("stalled.example"), server("next.example")];
        let start = time::Instant::now();
        let mut dialed = Vec::new();
        let got = time::timeout(
            Duration::from_secs(60),
            dial_region_with(&servers, |server| {
                dialed.push(server.hostname.clone());
                let stalled = server.hostname == "stalled.example";
                async move {
                    if stalled {
                        // Neither connects nor fails: a SYN into a black hole.
                        std::future::pending::<()>().await;
                    }
                    Ok(Some(server.hostname.clone()))
                }
            }),
        )
        .await
        .expect("a stalled server must not hang the region dial");

        let (conn, server) = got.expect("the next server must be dialed");
        assert_eq!(conn, "next.example");
        assert_eq!(server.hostname, "next.example");
        assert_eq!(dialed, ["stalled.example", "next.example"]);
        assert_eq!(start.elapsed(), Duration::from_millis(1500));
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_tcp_success_does_not_win_after_the_node_timeout() {
        let servers = [server("late.example"), server("next.example")];
        let mut dial = Box::pin(dial_region_with(&servers, async |server| {
            if server.hostname == "late.example" {
                time::sleep(Duration::from_secs(2)).await;
            }
            Ok(Some(()))
        }));
        assert!(futures::poll!(&mut dial).is_pending());
        // The executor resumes after both the TCP result and its timeout are ready.
        time::advance(Duration::from_secs(2)).await;
        assert_eq!(dial.await.unwrap().1.hostname, "next.example");
    }

    /// Every server stalls: the region dial reports no server, one node timeout per server.
    #[tokio::test(start_paused = true)]
    async fn a_region_of_stalled_servers_gives_up() {
        let servers = [server("a.example"), server("b.example")];
        let start = time::Instant::now();
        let got = time::timeout(
            Duration::from_secs(60),
            dial_region_with(&servers, async |_| {
                std::future::pending::<Result<Option<()>, Error>>().await
            }),
        )
        .await
        .expect("stalled servers must not hang the region dial");
        assert!(got.is_none());
        assert_eq!(start.elapsed(), DIAL_NODE_TIMEOUT * 2);
    }
}

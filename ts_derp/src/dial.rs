//! Logic for connecting to a derp server.

use core::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::Duration,
};
use std::io;

use futures::{StreamExt as _, stream::FuturesUnordered};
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

/// Dial a TLS connection to a server in the region.
///
/// Non-STUN-only servers are started in the order presented, each at most once. If the most
/// recently started server fails TCP or TLS, the next server starts immediately. If it is still
/// handshaking after [`TLS_FALLBACK_DELAY`] (3 s), the next server starts in parallel while
/// earlier handshakes keep running; the first server to complete TLS wins and all other
/// in-flight connections are dropped.
///
/// Unlike Go (`derp/derphttp/derphttp_client.go:755-780`), which returns the first TCP connection
/// and does not try subsequent servers if TLS fails or stalls, this races later servers after
/// [`TLS_FALLBACK_DELAY`] or on failure. The only hard deadline on TLS is the caller's.
///
/// A returned error is specifically an error establishing TLS when no server in the region
/// succeeded; if at least one server reached TLS and failed, that error is returned rather than
/// `Ok(None)`.
///
/// Returns `Ok(None)` iff no server could be reached over TCP, either due to connectivity errors
/// or because they were not configured to be reachable (see the note in [`dial_region_tcp`]).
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
    dial_region_tls_prefer_ipv6(servers, false).await
}

/// Like [`dial_region_tls`], delaying IPv4 dials by [`IPV4_DIAL_DELAY`] when `prefer_ipv6` is
/// `true` and the server has IPv6 enabled (Go v1.106.0 `dialNode`,
/// derp/derphttp/derphttp_client.go:855-866).
pub async fn dial_region_tls_prefer_ipv6<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
    prefer_ipv6: bool,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        &'c ServerConnInfo,
        SocketAddr,
    )>,
    Error,
> {
    Ok(dial_region_tls_with_local(servers, prefer_ipv6)
        .await?
        .map(|(tls_conn, server, remote_addr, _local_addr)| (tls_conn, server, remote_addr)))
}

/// How long the most recently started server runs before the next non-STUN-only server in the
/// region is started in parallel. Earlier handshakes keep running; the first to complete TLS wins
/// and the others are dropped. The only hard deadline on TLS is the caller's.
///
/// Differs from Go (`derp/derphttp/derphttp_client.go:755-780`), which runs TLS only on the first
/// server that accepts TCP and does not try later servers if TLS fails or stalls.
pub const TLS_FALLBACK_DELAY: Duration = Duration::from_secs(3);

enum TlsAttemptOutcome<'c, T> {
    Connected(T, &'c ServerConnInfo),
    TcpFailed,
    TlsFailed(Error),
}

async fn dial_tcp_node<C, F>(server: &ServerConnInfo, dial: F) -> Option<C>
where
    F: Future<Output = Result<Option<C>, Error>>,
{
    let deadline = time::Instant::now() + DIAL_NODE_TIMEOUT;
    match before_deadline(deadline, dial).await {
        Some(Ok(Some(conn))) => Some(conn),
        Some(Ok(None)) => None,
        Some(Err(e)) => {
            tracing::error!(error = %e, %server.hostname, "failed tcp dialing server");
            None
        }
        None => {
            tracing::error!(
                %server.hostname,
                timeout_ms = DIAL_NODE_TIMEOUT.as_millis() as u64,
                "tcp dial of derp server timed out",
            );
            None
        }
    }
}

async fn tls_handshake_server(
    server: &ServerConnInfo,
    conn: TcpStream,
    remote_addr: SocketAddr,
) -> Result<ts_tls_util::TlsStream<TcpStream>, Error> {
    let tls_result = match &server.tls_validation_config {
        TlsValidationConfig::CommonName { common_name } => {
            // Go `derp/derphttp/derphttp_client.go:274-279,738-750` and
            // `net/tlsdial/tlsdial.go:242-249`: send `HostName` as TLS SNI while validating
            // the certificate against `CertName`.
            let sni = if server.hostname.is_empty() {
                server_name(common_name)?
            } else {
                server_name(&server.hostname)?
            };
            let expected = server_name(common_name)?.to_owned();
            ts_tls_util::connect_with_cert_name(sni, expected, conn).await
        }
        #[cfg(feature = "insecure-for-tests")]
        TlsValidationConfig::InsecureForTests => {
            tracing::warn!(%server.hostname, "using insecure TLS for tests");

            ts_tls_util::connect_insecure(server_name(&server.hostname)?, conn).await
        }
        TlsValidationConfig::SelfSigned { sha256 } => {
            // Self-hosted / self-signed DERP: accept the cert whose DER matches the SHA-256 pin.
            // When `HostName` is empty, pass the dialed IP literal so hostname verification is
            // skipped, matching Go `net/tlsdial/tlsdial.go:340`.
            let sni = if server.hostname.is_empty() {
                ServerName::IpAddress(remote_addr.ip().into())
            } else {
                server_name(&server.hostname)?.to_owned()
            };
            ts_tls_util::connect_pinned(sni, *sha256, conn).await
        }
        TlsValidationConfig::InvalidPin => {
            tracing::error!(%server.hostname, "refusing DERP server with malformed sha256-raw pin");
            return Err(Error::InvalidParam);
        }
    };

    tls_result.map_err(|e| {
        // Log the underlying TLS/IO error before collapsing to `Error::Io` so a failure on an
        // earlier server stays visible even if a later server succeeds.
        tracing::warn!(error = %e, %server.hostname, "derp server TLS handshake failed");
        Error::from(e)
    })
}

async fn attempt_tls_server<'c, C, T, FD, FT>(
    idx: usize,
    server: &'c ServerConnInfo,
    tcp_fut: FD,
    handshake_tls: &impl Fn(&'c ServerConnInfo, C) -> FT,
) -> (usize, TlsAttemptOutcome<'c, T>)
where
    FD: Future<Output = Result<Option<C>, Error>>,
    FT: Future<Output = Result<T, Error>>,
{
    let Some(conn) = dial_tcp_node(server, tcp_fut).await else {
        return (idx, TlsAttemptOutcome::TcpFailed);
    };
    match handshake_tls(server, conn).await {
        Ok(tls_conn) => (idx, TlsAttemptOutcome::Connected(tls_conn, server)),
        Err(err) => (idx, TlsAttemptOutcome::TlsFailed(err)),
    }
}

/// [`dial_region_tls_with_local`] with injectable TCP and TLS steps for deterministic tests.
///
/// Starts non-STUN-only servers in order, each at most once, bounded by the region's server count.
/// Starts the next server immediately if the most recently started server fails, or after
/// [`TLS_FALLBACK_DELAY`] while keeping earlier handshakes running. The first TLS success wins and
/// dropping `in_flight` closes every losing socket (and closes every socket if the caller cancels).
///
/// Known limit: the choice is made when TLS completes, before the HTTP upgrade and the DERP
/// handshake. If one server is slow and another one completes TLS but then fails those steps, the
/// slow server is already dropped and the attempt fails. The complete fix is to choose the server
/// after the whole DERP setup.
async fn dial_region_tls_with<'c, C, T, FD, FT>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
    mut dial_tcp: impl FnMut(&'c ServerConnInfo) -> FD,
    handshake_tls: impl Fn(&'c ServerConnInfo, C) -> FT,
) -> Result<Option<(T, &'c ServerConnInfo)>, Error>
where
    FD: Future<Output = Result<Option<C>, Error>>,
    FT: Future<Output = Result<T, Error>>,
{
    let mut remaining = servers.into_iter().filter(|server| {
        if server.stun_only {
            tracing::trace!(%server.hostname, "server is stun only, skip");
            false
        } else {
            true
        }
    });

    let mut in_flight = FuturesUnordered::new();
    let mut next_idx: usize = 0;
    let mut latest_idx: Option<usize> = None;
    let mut fallback_timer: Option<Pin<Box<time::Sleep>>>;
    let mut best_err: Option<Error> = None;

    macro_rules! start_next {
        () => {
            if let Some(server) = remaining.next() {
                let idx = next_idx;
                next_idx += 1;
                latest_idx = Some(idx);
                let tcp_fut = dial_tcp(server);
                in_flight.push(attempt_tls_server(idx, server, tcp_fut, &handshake_tls));
                fallback_timer = Some(Box::pin(time::sleep(TLS_FALLBACK_DELAY)));
            } else {
                fallback_timer = None;
            }
        };
    }

    start_next!();

    while !in_flight.is_empty() {
        tokio::select! {
            biased;
            Some((idx, outcome)) = in_flight.next() => {
                match outcome {
                    TlsAttemptOutcome::Connected(tls_conn, server) => {
                        return Ok(Some((tls_conn, server)));
                    }
                    TlsAttemptOutcome::TcpFailed => {
                        if latest_idx == Some(idx) || in_flight.is_empty() {
                            start_next!();
                        }
                    }
                    TlsAttemptOutcome::TlsFailed(err) => {
                        match (&best_err, err) {
                            (_, Error::InvalidParam) => best_err = Some(Error::InvalidParam),
                            (None, Error::Io) => best_err = Some(Error::Io),
                            (Some(_), Error::Io) => {}
                        }
                        if latest_idx == Some(idx) || in_flight.is_empty() {
                            start_next!();
                        }
                    }
                }
            }
            () = async {
                if let Some(timer) = fallback_timer.as_mut() {
                    timer.await;
                }
            }, if fallback_timer.is_some() => {
                start_next!();
            }
        }
    }

    match best_err {
        Some(err) => Err(err),
        None => Ok(None),
    }
}

/// Like [`dial_region_tls`], also returning the underlying TCP socket's local address (if known)
/// so the caller can detect after a network rebind whether the connection is bound to an address
/// that left the default-route interface (Go v1.106.0 `derphttp.Client.LocalAddr`,
/// derp/derphttp/derphttp_client.go:1095-1105).
pub(crate) async fn dial_region_tls_with_local<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
    prefer_ipv6: bool,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        &'c ServerConnInfo,
        SocketAddr,
        Option<SocketAddr>,
    )>,
    Error,
> {
    let Some(((tls_conn, remote_addr, local_addr), server)) = dial_region_tls_with(
        servers,
        |s| dial_server_prefer_ipv6(s, prefer_ipv6),
        async |server, conn| {
            let remote_addr = conn.peer_addr()?;
            let local_addr = conn.local_addr().ok();
            tracing::trace!(%remote_addr, %server.hostname, "derp tcp dial ok");
            let tls_conn = tls_handshake_server(server, conn, remote_addr).await?;
            Ok((tls_conn, remote_addr, local_addr))
        },
    )
    .await?
    else {
        return Ok(None);
    };

    Ok(Some((tls_conn, server, remote_addr, local_addr)))
}

/// The TLS name of a DERP server's `host`, where an IPv6 address can be in brackets.
fn server_name(host: &str) -> Result<ServerName<'_>, Error> {
    ts_tls_util::host_server_name(host).ok_or_else(|| {
        tracing::error!(host, "derp server name");
        Error::InvalidParam
    })
}

/// How long one server gets to accept a TCP connection before the next server is tried. This
/// covers DNS (for [`IpUsage::UseDns`]) and the TCP connect of both address families.
///
/// Go v1.106.0 `dialNodeTimeout` (derp/derphttp/derphttp_client.go:804,835).
pub const DIAL_NODE_TIMEOUT: Duration = Duration::from_millis(1500);

/// How long the IPv4 dial waits before starting when IPv6 is preferred, giving IPv6 a head start
/// in the dual-stack race.
///
/// Go v1.106.0 `dialNode` (derp/derphttp/derphttp_client.go:855-866).
pub const IPV4_DIAL_DELAY: Duration = Duration::from_millis(200);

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
    dial_region_tcp_prefer_ipv6(servers, false).await
}

/// Like [`dial_region_tcp`], delaying IPv4 dials by [`IPV4_DIAL_DELAY`] when `prefer_ipv6` is
/// `true` and the server has IPv6 enabled (Go v1.106.0 `dialNode`,
/// derp/derphttp/derphttp_client.go:855-866).
pub async fn dial_region_tcp_prefer_ipv6<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
    prefer_ipv6: bool,
) -> Option<(TcpStream, &'c ServerConnInfo)> {
    let (conn, server) =
        dial_region_with(servers, |s| dial_server_prefer_ipv6(s, prefer_ipv6)).await?;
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

        if let Some(conn) = dial_tcp_node(server, dial(server)).await {
            return Some((conn, server));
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
    dial_server_prefer_ipv6(server, false).await
}

/// Like [`dial_server`], holding back the IPv4 dial by [`IPV4_DIAL_DELAY`] (200 ms) when
/// `prefer_ipv6` is `true` and both address families are enabled (Go v1.106.0 `dialNode`,
/// derp/derphttp/derphttp_client.go:855-866).
pub async fn dial_server_prefer_ipv6(
    server: &ServerConnInfo,
    prefer_ipv6: bool,
) -> Result<Option<TcpStream>, Error> {
    dial_server_with(
        server,
        prefer_ipv6,
        |ip, host, port| dial_by_ipusage(ip, host, port, SocketAddr::is_ipv4),
        |ip, host, port| dial_by_ipusage(ip, host, port, SocketAddr::is_ipv6),
    )
    .await
}

/// [`dial_server_prefer_ipv6`] with injectable per-family dialers for deterministic tests.
async fn dial_server_with<C, F4, F6>(
    server: &ServerConnInfo,
    prefer_ipv6: bool,
    dial_v4: impl FnOnce(IpUsage<core::net::Ipv4Addr>, String, u16) -> F4 + Send + 'static,
    dial_v6: impl FnOnce(IpUsage<core::net::Ipv6Addr>, String, u16) -> F6 + Send + 'static,
) -> Result<Option<C>, Error>
where
    C: Send + 'static,
    F4: Future<Output = io::Result<Option<C>>> + Send + 'static,
    F6: Future<Output = io::Result<Option<C>>> + Send + 'static,
{
    let mut js = JoinSet::new();

    let delay_ipv4 = prefer_ipv6
        && !matches!(server.ipv4, IpUsage::Disable)
        && !matches!(server.ipv6, IpUsage::Disable);

    let ipv4 = server.ipv4;
    let ipv6 = server.ipv6;
    let hostname_v4 = server.hostname.clone();
    let hostname_v6 = server.hostname.clone();
    let port = server.https_port;

    js.spawn(async move {
        if delay_ipv4 {
            // Go v1.106.0 derp/derphttp/derphttp_client.go:855-866: hold IPv4 back by 200 ms
            // when IPv6 is preferred so IPv6 has a head start in the race. If IPv6 wins first,
            // dropping `js` aborts this task before IPv4 dials.
            time::sleep(IPV4_DIAL_DELAY).await;
        }
        dial_v4(ipv4, hostname_v4, port).await
    });
    js.spawn(async move { dial_v6(ipv6, hostname_v6, port).await });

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
    family: fn(&SocketAddr) -> bool,
) -> io::Result<Option<TcpStream>> {
    match ip {
        IpUsage::Disable => Ok(None),
        IpUsage::FixedAddr(ip) => ts_netns::connect_tcp(SocketAddr::new(ip.into(), port))
            .await
            .map(Some),
        // Go dials "tcp4" and "tcp6", so a task never takes an address of the other family.
        IpUsage::UseDns => ts_netns::connect_tcp_host_where(&hostname, port, family)
            .await
            .map(Some),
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

    /// A STUN-only server is not dialed, whatever its port.
    #[tokio::test]
    async fn a_stun_only_server_is_not_dialed() {
        let mut stun = server("stun.example.com");
        stun.stun_only = true;
        let servers = [stun, server("derp.example.com")];
        let mut dialed = Vec::new();
        let conn = dial_region_with(&servers, |server| {
            dialed.push(server.hostname.as_str());
            core::future::ready(Ok(Some(())))
        })
        .await;
        assert_eq!(conn.unwrap().1.hostname, "derp.example.com");
        assert_eq!(dialed, ["derp.example.com"]);
    }

    /// A name with only IPv4 addresses is not dialed by the IPv6 task, which starts first when
    /// IPv6 is preferred.
    #[tokio::test]
    async fn a_dns_dial_keeps_to_its_address_family() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dial = |family| {
            dial_by_ipusage(
                IpUsage::<core::net::Ipv4Addr>::UseDns,
                "127.0.0.1".to_owned(),
                port,
                family,
            )
        };
        assert!(dial(SocketAddr::is_ipv6).await.is_err());
        assert!(dial(SocketAddr::is_ipv4).await.unwrap().is_some());
    }

    /// A server named by an IPv6 address, in brackets as in a URL or without, gets a TLS handshake
    /// under each way to check its certificate.
    #[tokio::test]
    async fn a_tls_dial_takes_an_ipv6_address() {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("https://{address}").parse().unwrap();
        let from_url = ServerConnInfo::default_from_url(&url).unwrap();
        assert_eq!(from_url.https_url_ipv6().unwrap(), Some(url));
        let pinned = ServerConnInfo {
            tls_validation_config: TlsValidationConfig::SelfSigned { sha256: [0; 32] },
            ..from_url.clone()
        };
        let plain = ServerConnInfo {
            ipv6: IpUsage::FixedAddr(core::net::Ipv6Addr::LOCALHOST),
            https_port: address.port(),
            ..server("::1")
        };
        for server in [from_url, pinned, plain] {
            let server = ServerConnInfo {
                ipv4: IpUsage::Disable,
                ..server
            };
            let hello = async {
                let mut conn = listener.accept().await.unwrap().0;
                let first = conn.read_u8().await;
                first.expect("the client starts a handshake")
            };
            let dial = async {
                let ended = dial_region_tls([&server]).await.map(|_| ());
                panic!("the dial ended: {ended:?}")
            };
            let first = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::select! { biased; first = hello => first, never = dial => never }
            });
            // 22 is a TLS handshake record.
            assert_eq!(first.await.expect("in time"), 22, "{server:?}");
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

    fn dual_stack_server(hostname: &str) -> ServerConnInfo {
        ServerConnInfo {
            ipv4: IpUsage::UseDns,
            ipv6: IpUsage::UseDns,
            ..server(hostname)
        }
    }

    /// When IPv6 is preferred and both families are enabled, IPv4 is held back by 200 ms so IPv6
    /// can win without starting an IPv4 dial (Go v1.106.0 derp/derphttp/derphttp_client.go:855-866).
    #[tokio::test(start_paused = true)]
    async fn prefer_ipv6_delays_ipv4_and_lets_ipv6_win() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let srv = dual_stack_server("dual.example");
        let start = time::Instant::now();
        let v4_started = Arc::new(AtomicBool::new(false));
        let v4_started_clone = v4_started.clone();

        let got = dial_server_with(
            &srv,
            true,
            move |_, _, _| {
                v4_started_clone.store(true, Ordering::SeqCst);
                async { Ok(Some("v4")) }
            },
            async |_, _, _| {
                time::sleep(Duration::from_millis(50)).await;
                Ok(Some("v6"))
            },
        )
        .await
        .expect("dial must succeed");

        assert_eq!(got, Some("v6"));
        assert_eq!(start.elapsed(), Duration::from_millis(50));
        assert!(
            !v4_started.load(Ordering::SeqCst),
            "IPv4 dial must not start when IPv6 succeeds within IPV4_DIAL_DELAY"
        );
    }

    /// When IPv6 is preferred and IPv6 stalls (or fails), IPv4 starts after exactly 200 ms and
    /// wins (Go v1.106.0 derp/derphttp/derphttp_client.go:855-866).
    #[tokio::test(start_paused = true)]
    async fn prefer_ipv6_falls_back_to_ipv4_after_200ms() {
        let srv = dual_stack_server("dual.example");
        let start = time::Instant::now();

        let got = dial_server_with(
            &srv,
            true,
            async |_, _, _| Ok(Some("v4")),
            async |_, _, _| {
                std::future::pending::<()>().await;
                Ok(Some("v6"))
            },
        )
        .await
        .expect("dial must fall back to IPv4");

        assert_eq!(got, Some("v4"));
        assert_eq!(start.elapsed(), IPV4_DIAL_DELAY);
    }

    /// When IPv6 is not preferred, IPv4 starts immediately without the 200 ms delay.
    #[tokio::test(start_paused = true)]
    async fn without_prefer_ipv6_ipv4_starts_immediately() {
        let srv = dual_stack_server("dual.example");
        let start = time::Instant::now();

        let got = dial_server_with(
            &srv,
            false,
            async |_, _, _| Ok(Some("v4")),
            async |_, _, _| {
                time::sleep(Duration::from_millis(50)).await;
                Ok(Some("v6"))
            },
        )
        .await
        .expect("dial must succeed");

        assert_eq!(got, Some("v4"));
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// When IPv6 is disabled on the server, `prefer_ipv6` must not add a wasted 200 ms sleep to
    /// the sole IPv4 dial.
    #[tokio::test(start_paused = true)]
    async fn prefer_ipv6_does_not_delay_when_ipv6_is_disabled() {
        let srv = server("v4only.example");
        let start = time::Instant::now();

        let got = dial_server_with(
            &srv,
            true,
            async |_, _, _| Ok(Some("v4")),
            async |ip, _, _| {
                assert_eq!(ip, IpUsage::Disable);
                Ok(None)
            },
        )
        .await
        .expect("v4-only dial must succeed");

        assert_eq!(got, Some("v4"));
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn dial_region_tls_rejects_malformed_pin() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = ServerConnInfo {
            hostname: "127.0.0.1".to_owned(),
            ipv4: IpUsage::FixedAddr(core::net::Ipv4Addr::LOCALHOST),
            ipv6: IpUsage::Disable,
            tls_validation_config: TlsValidationConfig::from_str("sha256-raw:zz", "127.0.0.1"),
            https_port: addr.port(),
            stun_port: None,
            stun_only: false,
            supports_port_80: false,
        };
        let (dial_res, _accept) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(dial_region_tls([&srv]), listener.accept())
        })
        .await
        .expect("malformed pin must fail promptly rather than starting a TLS handshake");
        assert!(matches!(dial_res, Err(Error::InvalidParam)));
    }

    #[tokio::test]
    async fn pinned_tls_dial_with_empty_hostname_starts_handshake() {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = ServerConnInfo {
            hostname: String::new(),
            ipv4: IpUsage::FixedAddr(core::net::Ipv4Addr::LOCALHOST),
            ipv6: IpUsage::Disable,
            tls_validation_config: TlsValidationConfig::SelfSigned { sha256: [0; 32] },
            https_port: addr.port(),
            stun_port: None,
            stun_only: false,
            supports_port_80: false,
        };
        let hello = async {
            let mut conn = listener.accept().await.unwrap().0;
            conn.read_u8().await.expect("client starts a TLS handshake")
        };
        let dial = async {
            let ended = dial_region_tls([&srv]).await.map(|_| ());
            panic!("dial ended before handshake: {ended:?}")
        };
        let first = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! { biased; first = hello => first, never = dial => never }
        })
        .await
        .expect("handshake starts in time");
        assert_eq!(first, 22, "TLS handshake record");
    }

    #[tokio::test]
    async fn dial_region_tls_sends_hostname_as_sni_not_cert_name() {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = ServerConnInfo {
            hostname: "front.derp.example".to_owned(),
            ipv4: IpUsage::FixedAddr(core::net::Ipv4Addr::LOCALHOST),
            ipv6: IpUsage::Disable,
            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: "cert.derp.example".to_owned(),
            },
            https_port: addr.port(),
            stun_port: None,
            stun_only: false,
            supports_port_80: false,
        };

        let read_client_hello = async {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 5];
            conn.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 22, "TLS handshake record");
            let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0u8; len];
            conn.read_exact(&mut body).await.unwrap();
            body
        };

        let dial = async {
            drop(dial_region_tls([&srv]).await);
        };

        let (body, ()) = tokio::join!(read_client_hello, dial);
        assert!(
            body.windows(b"front.derp.example".len())
                .any(|w| w == b"front.derp.example"),
            "ClientHello must carry HostName as SNI"
        );
        assert!(
            !body
                .windows(b"cert.derp.example".len())
                .any(|w| w == b"cert.derp.example"),
            "ClientHello must not carry CertName as SNI"
        );
    }

    /// Guard that flips an `AtomicBool` when dropped, so tests can assert that losing or
    /// cancelled in-flight connections are closed.
    struct CloseGuard(std::sync::Arc<core::sync::atomic::AtomicBool>);
    impl Drop for CloseGuard {
        fn drop(&mut self) {
            self.0.store(true, core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// A single slow server answering after `TLS_FALLBACK_DELAY` (4 s > 3 s) is not cut off.
    #[tokio::test(start_paused = true)]
    async fn one_slow_tls_server_succeeds_past_fallback_delay() {
        let servers = [server("slow.example")];
        let start = time::Instant::now();
        let (got, chosen) = dial_region_tls_with(
            &servers,
            |s| {
                let name = s.hostname.clone();
                async move { Ok(Some(name)) }
            },
            async |_, name| {
                time::sleep(Duration::from_secs(4)).await;
                Ok(name)
            },
        )
        .await
        .expect("slow single server must succeed")
        .expect("must connect");

        assert_eq!(chosen.hostname, "slow.example");
        assert_eq!(got, "slow.example");
        assert_eq!(start.elapsed(), Duration::from_secs(4));
    }

    /// Three slow servers (5 s each): server 2 starts at 3 s while server 1 keeps running;
    /// server 1 wins at 5 s, server 2 is dropped/closed, and server 3 never starts.
    #[tokio::test(start_paused = true)]
    async fn all_slow_tls_servers_let_first_finish_and_close_losers() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let servers = [
            server("a.example"),
            server("b.example"),
            server("c.example"),
        ];
        let start = time::Instant::now();
        let mut started = Vec::new();
        let b_closed = Arc::new(AtomicBool::new(false));
        let b_closed_bg = Arc::clone(&b_closed);

        let (got, chosen) = dial_region_tls_with(
            &servers,
            |s| {
                started.push((s.hostname.clone(), start.elapsed()));
                let guard = if s.hostname == "b.example" {
                    Some(CloseGuard(Arc::clone(&b_closed_bg)))
                } else {
                    None
                };
                let name = s.hostname.clone();
                async move { Ok(Some((name, guard))) }
            },
            async |_, (name, _guard)| {
                time::sleep(Duration::from_secs(5)).await;
                Ok(name)
            },
        )
        .await
        .expect("slow servers must succeed")
        .expect("must connect");

        assert_eq!(chosen.hostname, "a.example");
        assert_eq!(got, "a.example");
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert_eq!(
            started,
            vec![
                ("a.example".to_owned(), Duration::ZERO),
                ("b.example".to_owned(), TLS_FALLBACK_DELAY),
            ]
        );
        assert!(
            b_closed.load(Ordering::SeqCst),
            "losing in-flight handshake must be dropped and closed"
        );
    }

    /// First server hangs in TLS; second starts at `TLS_FALLBACK_DELAY` (3 s) and wins, closing
    /// the hanging first server and returning the winner's node and local address.
    #[tokio::test(start_paused = true)]
    async fn first_tls_hangs_second_starts_after_delay_and_wins() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let servers = [server("hung.example"), server("good.example")];
        let start = time::Instant::now();
        let first_closed = Arc::new(AtomicBool::new(false));
        let first_closed_bg = Arc::clone(&first_closed);

        let (local, chosen) = dial_region_tls_with(
            &servers,
            |s| {
                let hung = s.hostname == "hung.example";
                let guard = hung.then(|| CloseGuard(Arc::clone(&first_closed_bg)));
                let local = if hung {
                    SocketAddr::from(([127, 0, 0, 1], 40001))
                } else {
                    SocketAddr::from(([127, 0, 0, 1], 40002))
                };
                async move { Ok(Some((local, guard))) }
            },
            async |s, (local, _guard)| {
                if s.hostname == "hung.example" {
                    std::future::pending::<Result<SocketAddr, Error>>().await
                } else {
                    time::sleep(Duration::from_millis(100)).await;
                    Ok(local)
                }
            },
        )
        .await
        .expect("second server must succeed")
        .expect("must connect to second server");

        assert_eq!(chosen.hostname, "good.example");
        assert_eq!(local, SocketAddr::from(([127, 0, 0, 1], 40002)));
        assert_eq!(
            start.elapsed(),
            TLS_FALLBACK_DELAY + Duration::from_millis(100)
        );
        assert!(
            first_closed.load(Ordering::SeqCst),
            "hanging first socket must be closed when second wins"
        );
    }

    /// First server fails TLS immediately; second server starts immediately without waiting
    /// `TLS_FALLBACK_DELAY` and returns its own node and local address.
    #[tokio::test(start_paused = true)]
    async fn first_tls_fails_immediately_second_starts_without_delay() {
        let servers = [server("bad-tls.example"), server("good.example")];
        let start = time::Instant::now();
        let mut started = Vec::new();
        let (local, chosen) = dial_region_tls_with(
            &servers,
            |s| {
                started.push((s.hostname.clone(), start.elapsed()));
                let local = if s.hostname == "bad-tls.example" {
                    SocketAddr::from(([127, 0, 0, 1], 40001))
                } else {
                    SocketAddr::from(([127, 0, 0, 1], 40002))
                };
                async move { Ok(Some(local)) }
            },
            async |s, local| {
                if s.hostname == "bad-tls.example" {
                    Err(Error::Io)
                } else {
                    Ok(local)
                }
            },
        )
        .await
        .expect("second server must succeed")
        .expect("must connect to second server");

        assert_eq!(chosen.hostname, "good.example");
        assert_eq!(local, SocketAddr::from(([127, 0, 0, 1], 40002)));
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(
            started,
            vec![
                ("bad-tls.example".to_owned(), Duration::ZERO),
                ("good.example".to_owned(), Duration::ZERO),
            ]
        );
    }

    /// Dropping the region-dial future while multiple handshakes are in flight closes every socket.
    #[tokio::test(start_paused = true)]
    async fn dropping_region_dial_closes_all_in_flight_sockets() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let servers = [server("a.example"), server("b.example")];
        let a_closed = Arc::new(AtomicBool::new(false));
        let b_closed = Arc::new(AtomicBool::new(false));
        let a_bg = Arc::clone(&a_closed);
        let b_bg = Arc::clone(&b_closed);

        let result = time::timeout(
            Duration::from_secs(4),
            dial_region_tls_with(
                &servers,
                |s| {
                    let guard = if s.hostname == "a.example" {
                        CloseGuard(Arc::clone(&a_bg))
                    } else {
                        CloseGuard(Arc::clone(&b_bg))
                    };
                    async move { Ok(Some(guard)) }
                },
                async |_, _guard| std::future::pending::<Result<(), Error>>().await,
            ),
        )
        .await;

        assert!(result.is_err(), "caller timeout must cancel the dial");
        assert!(a_closed.load(Ordering::SeqCst), "socket a must be closed");
        assert!(b_closed.load(Ordering::SeqCst), "socket b must be closed");
    }

    /// When all servers fail, `Error::InvalidParam` is kept ahead of `Error::Io` and TCP failures.
    #[tokio::test(start_paused = true)]
    async fn invalid_param_outranks_io_and_tcp_failure_when_all_fail() {
        let servers = [
            server("io-fail.example"),
            server("bad-param.example"),
            server("tcp-refused.example"),
        ];
        let err = dial_region_tls_with(
            &servers,
            |s| {
                let refused = s.hostname == "tcp-refused.example";
                async move {
                    if refused {
                        Err(Error::Io)
                    } else {
                        Ok(Some(()))
                    }
                }
            },
            async |s, ()| {
                if s.hostname == "bad-param.example" {
                    Err::<(), _>(Error::InvalidParam)
                } else {
                    Err(Error::Io)
                }
            },
        )
        .await
        .expect_err("all failing must return the TLS error");
        assert_eq!(err, Error::InvalidParam);
    }

    #[tokio::test(start_paused = true)]
    async fn stun_only_servers_are_skipped_in_tls_dial() {
        let mut stun = server("stun.example");
        stun.stun_only = true;
        let servers = [stun];
        let mut dialed = 0usize;
        let got = dial_region_tls_with(
            &servers,
            |_| {
                dialed += 1;
                async { Ok(Some(())) }
            },
            async |_, ()| Ok(()),
        )
        .await
        .expect("stun-only region returns Ok(None)");
        assert!(got.is_none());
        assert_eq!(dialed, 0);
    }
}

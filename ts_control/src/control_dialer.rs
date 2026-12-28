use core::fmt::{Debug, Formatter};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    time::{Instant, sleep},
};
use tokio_util::future::FutureExt;
use ts_bitset::BitsetDyn;
use ts_capabilityversion::CapabilityVersion;
use ts_http_util::{BytesBody, Http2};
use ts_keys::MachinePublicKey;
use url::Url;

use crate::{
    DialCandidate, DialMode, DialPlan, Error, Operation,
    tokio::control_tls::{self, ControlTls},
};

/// Caches the control server's Noise public key across connect races, as Go's `Direct`
/// caches `serverNoiseKey` (`control/controlclient/direct.go:682-699,1719-1740`).
///
/// Concurrent dial-plan candidates share a single in-flight `/key` fetch, and subsequent
/// reconnects reuse the cached key without requiring direct reachability to `/key` (needed
/// on ACE-only networks once the key is known). Keyed by `(control_url, allow_http_key_fetch)`
/// so a key fetched over insecure HTTP is never reused when HTTPS is required.
///
/// Like Go, a cached key is never cleared: a failed handshake keeps it, and a new client
/// (a new login) starts with an empty cache. Go's server answers a client that used a stale key
/// by closing the connection without a Noise response (`control/controlbase/handshake.go:276-279`),
/// so the client cannot tell a rotated key from a dropped connection anyway.
#[derive(Default)]
pub(crate) struct ControlKeyCache {
    cached: Mutex<Option<(Url, bool, MachinePublicKey)>>,
}

impl ControlKeyCache {
    #[cfg(test)]
    fn new_with(url: Url, allow_http_key_fetch: bool, key: MachinePublicKey) -> Self {
        Self {
            cached: Mutex::new(Some((url, allow_http_key_fetch, key))),
        }
    }

    async fn get_or_try_init<F, Fut, E>(
        &self,
        url: &Url,
        allow_http_key_fetch: bool,
        fetch: F,
    ) -> Result<MachinePublicKey, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<MachinePublicKey, E>>,
    {
        let mut guard = self.cached.lock().await;
        if let Some((cached_url, cached_http, key)) = guard.as_ref()
            && cached_url == url
            && *cached_http == allow_http_key_fetch
        {
            return Ok(*key);
        }
        let key = fetch().await?;
        *guard = Some((url.clone(), allow_http_key_fetch, key));
        Ok(key)
    }

    async fn get_or_fetch(
        &self,
        url: &Url,
        allow_http_key_fetch: bool,
    ) -> Result<MachinePublicKey, Error> {
        self.get_or_try_init(url, allow_http_key_fetch, async || {
            crate::tokio::fetch_control_key(url, allow_http_key_fetch)
                .await
                .map_err(Error::from)
        })
        .await
    }
}

/// Base dial allowance before adding the Noise handshake allowance (Go v1.106.8
/// `control/ts2021/client.go:232-261`).
const DIAL_BASE_TIMEOUT: Duration = Duration::from_secs(5);
/// Extra time added after the longest dial-plan candidate so the HTTP upgrade and Noise handshake
/// can finish (Go v1.106.8 `control/ts2021/client.go:246-249`).
const HANDSHAKE_EXTRA_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DIAL_TIMEOUT: Duration = Duration::from_secs(60);

/// End-to-end time limit for dialing control, completing the Noise handshake, reading any early
/// payload, and starting HTTP/2. Uses Go's `ts2021.Client.dial` formula
/// (`control/ts2021/client.go:232-261`): `max(5 s, max(start_delay + timeout)) + 5 s`, clamped to
/// `[5 s, 60 s]` (10 s without a dial plan).
fn dial_timeout(plan: &DialPlan) -> Duration {
    let mut timeout = DIAL_BASE_TIMEOUT;
    if let DialPlan::Plan(candidates) = plan {
        for candidate in candidates {
            let end = candidate.start_delay_sec.saturating_add(candidate.timeout);
            if end > timeout {
                timeout = end;
            }
        }
    }
    timeout
        .saturating_add(HANDSHAKE_EXTRA_TIMEOUT)
        .clamp(MIN_DIAL_TIMEOUT, MAX_DIAL_TIMEOUT)
}

/// Manages state for control dial plan and handles selection of successive dial candidates.
pub struct ControlDialer {
    plan: DialPlan,
    timestamp: Instant,
    attempted_candidates: ts_dynbitset::DynBitset,
    control_key: Arc<ControlKeyCache>,
}

impl Default for ControlDialer {
    fn default() -> Self {
        Self::with_key_cache(Arc::default())
    }
}

/// Creates a TCP connection on the basis of a specific [`DialCandidate`].
///
/// Produced by [`ControlDialer::next_dialer`].
pub trait TcpDialer {
    /// Open a TCP connection using the [`DialCandidate`] assigned to this dialer.
    ///
    /// - `host` is used if the [`DialCandidate`] requires DNS lookup.
    ///   **Ignored** for plain IP [`DialCandidate`]s.
    /// - `port` is the TCP port to connect to.
    ///
    /// Calling this function marks the current candidate as "attempted": the next call to
    /// [`ControlDialer::next_dialer`] will use the next available candidate.
    fn dial(
        self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = tokio::io::Result<TcpStream>> + Send;
}

enum ControlTcpDialer<'a> {
    UseDns,
    Planned {
        attempted: &'a mut ts_dynbitset::DynBitset,
        candidate: &'a DialCandidate,
        index: usize,
    },
}

impl Debug for ControlTcpDialer<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            ControlTcpDialer::UseDns => write!(f, "TcpDialer::Dns"),
            ControlTcpDialer::Planned { candidate, .. } => match &candidate.mode {
                DialMode::Ip(ip) => f.debug_tuple("TcpDialer::Ip").field(ip).finish(),
                DialMode::Dns => write!(f, "TcpDialer::PlannedDns"),
                DialMode::Ace { ip: Some(ip), host } => f
                    .debug_tuple("TcpDialer::Ace")
                    .field(ip)
                    .field(host)
                    .finish(),
                DialMode::Ace { host, .. } => f.debug_tuple("TcpDialer::Ace").field(host).finish(),
            },
        }
    }
}

impl TcpDialer for ControlTcpDialer<'_> {
    async fn dial(self, host: &str, port: u16) -> tokio::io::Result<TcpStream> {
        // Go v1.106.0 control/ts2021/client.go:273 passes `Dialer.SystemDial`
        // (`net/tsdial/tsdial.go:597` -> `net/netns/netns.go:105`) into `controlhttp.Dialer`
        // so control sockets bypass the TUN default route.
        match self {
            ControlTcpDialer::UseDns => ts_netns::connect_tcp_host(host, port).await,
            ControlTcpDialer::Planned {
                candidate,
                attempted: used,
                index,
            } => {
                used.set(index);

                match candidate.mode {
                    DialMode::Ip(ip) => {
                        ts_netns::connect_tcp(SocketAddr::new(ip, port))
                            .timeout(candidate.timeout)
                            .await?
                    }
                    DialMode::Dns => {
                        ts_netns::connect_tcp_host(host, port)
                            .timeout(candidate.timeout)
                            .await?
                    }
                    DialMode::Ace { .. } => {
                        // An ACE dial yields a TLS tunnel, not a `TcpStream`, so this single-step
                        // API cannot return one. `next_dialer` skips every `Ace` candidate before
                        // it can reach here; `full_connect_next` dials ACE. `candidate.mode` is
                        // control-supplied wire data, so return a typed error rather than panic.
                        Err(tokio::io::Error::new(
                            tokio::io::ErrorKind::Unsupported,
                            "control dial plan: ACE needs full_connect_next",
                        ))
                    }
                }
            }
        }
    }
}

impl ControlDialer {
    /// Construct a dialer that shares `control_key` with other dialers (e.g., across
    /// reconnects in `Connector::Dial`).
    pub(crate) fn with_key_cache(control_key: Arc<ControlKeyCache>) -> Self {
        Self {
            plan: DialPlan::default(),
            timestamp: Instant::now(),
            attempted_candidates: Default::default(),
            control_key,
        }
    }

    /// Update the stored dial plan with the new `plan`.
    ///
    /// Returns whether the dial plan changed. Resubmission of the same dial plan is
    /// idempotent.
    pub fn update_dial_plan(&mut self, plan: &DialPlan) -> bool {
        if &self.plan == plan {
            return false;
        }

        self.plan = plan.clone();
        // Indices in the old plan can name completely different IPs in this one.
        self.clear_attempted();
        self.timestamp = Instant::now();

        true
    }

    /// Clear the set of attempted dial candidates.
    ///
    /// This will cause future connection attempts to retry all available dialers in
    /// priority order.
    pub fn clear_attempted(&mut self) {
        self.attempted_candidates.clear_all();
    }

    /// Get the next dialer candidate from the dial plan.
    ///
    /// This single-step API falls back to DNS if no untried candidate is ready.
    /// Use [`Self::full_connect_next`] to race the entire plan, including delayed candidates.
    ///
    /// NB: the returned [`TcpDialer`] does not mark its corresponding candidate as having
    /// been attempted until [`TcpDialer::dial`] is called -- it is fine semantically to
    /// drop the returned dialer without calling `dial`.
    pub fn next_dialer(&mut self) -> impl TcpDialer + Debug {
        match &self.plan {
            DialPlan::UseDns => ControlTcpDialer::UseDns,
            DialPlan::Plan(candidates) => {
                let mut selected_candidate: Option<(usize, usize, &DialCandidate)> = None;
                let elapsed = self.timestamp.elapsed();

                // TODO(npry): ensure candidate sorting, optimistically stop early
                for (i, candidate) in candidates.iter().enumerate() {
                    if self.attempted_candidates.test(i) {
                        continue;
                    }

                    if elapsed < candidate.start_delay_sec {
                        continue;
                    }

                    if matches!(candidate.mode, DialMode::Ace { .. }) {
                        // A `TcpDialer` returns a bare `TcpStream`; ACE needs a TLS tunnel.
                        // `full_connect_next` dials ACE candidates.
                        continue;
                    }

                    if selected_candidate.is_none_or(|(prio, _idx, elem)| prio < elem.priority) {
                        selected_candidate = Some((candidate.priority, i, candidate));
                    }
                }

                let (i, candidate) = match selected_candidate {
                    Some((_prio, i, elem)) => (i, elem),
                    None => {
                        tracing::warn!(
                            "no dialer candidates available: falling back to system dns"
                        );
                        return ControlTcpDialer::UseDns;
                    }
                };

                ControlTcpDialer::Planned {
                    candidate,
                    index: i,
                    attempted: &mut self.attempted_candidates,
                }
            }
        }
    }

    // Go v1.106.0 control/controlhttp/client.go:104-169. Every connection gets a fresh
    // race, independent of the cursor used by next_dialer. Every candidate is raced (IP,
    // DNS and ACE alike, `client.go:122-149`), and the final DNS dial (`None`) runs only
    // after every candidate failed or timed out (`client.go:161-164`). Dropping the futures
    // on success or caller cancellation also cancels pending timers and connections.
    async fn dial_with<T, F>(&self, dial: impl Fn(Option<DialMode>) -> F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        let overall = dial_timeout(&self.plan);
        let run = async {
            let DialPlan::Plan(candidates) = &self.plan else {
                return dial(None).await;
            };

            let start = Instant::now();
            let mut attempts = FuturesUnordered::new();
            for candidate in candidates {
                let dial = &dial;
                attempts.push(async move {
                    let delay = candidate.start_delay_sec.saturating_sub(start.elapsed());
                    if !delay.is_zero() {
                        sleep(delay).await;
                    }
                    // The timeout starts after the delay and covers the entire handshake
                    // (`client.go:129`).
                    let result = dial(Some(candidate.mode.clone()))
                        .timeout(candidate.timeout)
                        .await;
                    (&candidate.mode, result)
                });
            }

            while let Some((mode, result)) = attempts.next().await {
                match result {
                    Ok(Ok(conn)) => return Ok(conn),
                    Ok(Err(error)) => tracing::debug!(?mode, %error, "control candidate failed"),
                    Err(_) => tracing::debug!(?mode, "control candidate timed out"),
                }
            }

            if !candidates.is_empty() {
                tracing::debug!("every dial plan candidate failed; falling back to DNS");
            }
            dial(None).await
        };
        run.timeout(overall).await.unwrap_or_else(|_| {
            tracing::warn!(timeout = ?overall, "control connection timed out");
            Err(Error::NetworkError(Operation::ConnectToControlServer))
        })
    }

    /// Race every candidate of the plan through [`complete_connection`], falling back to
    /// the configured hostname only when no candidate succeeds.
    ///
    /// Without the key of the control server it dials nobody: it asks `url` for the key first, and an
    /// error there is the result. The caller tries again.
    #[tracing::instrument(skip_all, fields(control_url = %crate::origin(url)))]
    pub async fn full_connect_next(
        &mut self,
        url: &Url,
        machine_keys: &ts_keys::MachineKeyPair,
        allow_http_key_fetch: bool,
    ) -> Result<Http2<BytesBody>, Error> {
        let host = url.host_str().ok_or(Error::InvalidUrl(url.clone()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| Error::InvalidUrl(url.clone()))?;

        // Go has the key before it dials, cached across races in its client-wide `serverNoiseKey`
        // (`control/controlclient/direct.go:682-699,1719-1740`). `fetch_control_key` bounds its own
        // HTTP fetch to `KEY_FETCH_TIMEOUT`; this outer timeout also bounds waiting on the shared
        // `ControlKeyCache` lock if an earlier caller's fetch is still in flight.
        let control_key = self
            .control_key
            .get_or_fetch(url, allow_http_key_fetch)
            .timeout(crate::tokio::KEY_FETCH_TIMEOUT)
            .await
            .map_err(|_| Error::NetworkError(Operation::ConnectToControlServer))??;
        let control_key = &control_key;
        self.dial_with(async |mode| {
            let io_error = |e: tokio::io::Error| {
                tracing::debug!(error = %e, %host, port, ?mode, "dialing control");
                Error::io_error(e, Operation::ConnectToControlServer)
            };
            if let Some(DialMode::Ace { host: ace_host, ip }) = &mode {
                let upgrade_url = ace_upgrade_url(url)?;
                let stream = ace_dial(ace_host, *ip, &ace_target(&upgrade_url)?)
                    .await
                    .map_err(io_error)?;
                tracing::debug!(%ace_host, "control tunnel through ACE");
                let conn = open_ts2021(
                    &upgrade_url,
                    machine_keys,
                    stream,
                    control_key,
                    ControlTls::Default,
                )
                .await?;
                return finish(conn).await;
            }
            let conn = control_tls::staged(url, async |tls| {
                let conn = match &mode {
                    Some(DialMode::Ip(ip)) => {
                        ts_netns::connect_tcp(SocketAddr::new(*ip, port)).await
                    }
                    _ => ControlTcpDialer::UseDns.dial(host, port).await,
                }
                .map_err(io_error)?;
                tracing::debug!(remote_endpoint = ?conn.peer_addr(), ?tls, "tcp connection to control");
                open_ts2021(url, machine_keys, conn, control_key, tls).await
            })
            .await?;
            finish(conn).await
        })
        .await
    }
}

/// The port Go's ACE proxy dialer uses to reach the ACE host (`net/ace/ace.go:44`, `ACEPort`
/// zero means 443; `feature/ace/ace.go` never sets it).
const ACE_PORT: u16 = 443;

/// Upper bound on the ACE proxy's CONNECT response head. Go reads it with no limit
/// (`net/ace/ace.go:105`); a proxy that never ends its headers must not grow memory forever.
const ACE_MAX_RESPONSE_HEAD: usize = 16 * 1024;

/// The URL the ts2021 upgrade uses through an ACE tunnel.
///
/// Go never tries HTTPS through ACE (`control/controlhttp/client.go:261-263` drops `u443`), so
/// the upgrade is plain HTTP inside the proxy's TLS tunnel, to the control host's HTTP port.
/// That port is the URL's own port for an `http` URL and 80 otherwise (Go
/// `control/ts2021/client.go:150-171`, then `strDef(a.HTTPPort, "80")` at `client.go:253`).
fn ace_upgrade_url(url: &Url) -> Result<Url, Error> {
    // Build u80 from the authority alone (client.go:251-255). The HTTP request uses an
    // absolute URL, so cloning the control URL would expose its userinfo to the proxy.
    let host = url
        .host_str()
        .ok_or_else(|| Error::InvalidUrl(url.clone()))?;
    let port = match url.scheme() {
        "http" => url.port().unwrap_or(80),
        "https" => 80,
        _ => return Err(Error::InvalidUrl(url.clone())),
    };
    Url::parse(&format!("http://{host}:{port}")).map_err(|_| Error::InvalidUrl(url.clone()))
}

/// The CONNECT target: always the control host and port, never an IP (Go `tailcfg.go`
/// `ControlIPCandidate.ACEHost`).
fn ace_target(upgrade_url: &Url) -> Result<String, Error> {
    let host = upgrade_url
        .host_str()
        .ok_or_else(|| Error::InvalidUrl(upgrade_url.clone()))?;
    let port = upgrade_url
        .port_or_known_default()
        .ok_or_else(|| Error::InvalidUrl(upgrade_url.clone()))?;
    Ok(format!("{host}:{port}"))
}

/// Open a tunnel to `target` through the ACE proxy `ace_host`
/// (Go v1.106.0 `net/ace/ace.go:46-125`).
///
/// Dials `ace_ip` when control supplied it, else resolves `ace_host`, on port 443. Then runs a
/// verified TLS handshake with SNI `ace_host` and sends `CONNECT target`.
async fn ace_dial(
    ace_host: &str,
    ace_ip: Option<IpAddr>,
    target: &str,
) -> tokio::io::Result<impl AsyncRead + AsyncWrite + Send + Unpin + 'static> {
    // Go v1.106.0 control/controlhttp/client.go:431-434 wraps `SystemDial` (`net/netns`)
    // into `net/ace/ace.go:58`, so ACE proxy dials also bypass the TUN default route.
    let tcp = match ace_ip {
        Some(ip) => ts_netns::connect_tcp(SocketAddr::new(ip, ACE_PORT)).await?,
        None => ts_netns::connect_tcp_host(ace_host, ACE_PORT).await?,
    };
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(ace_host.to_owned())
        .map_err(|e| tokio::io::Error::new(tokio::io::ErrorKind::InvalidInput, e))?;
    let tls = ts_tls_util::connect(server_name, tcp).await?;
    ace_connect(tls, ace_host, target).await
}

/// Send `CONNECT target` over an open proxy connection and read the proxy's answer (Go v1.106.0
/// `net/ace/ace.go:100-124`). Only a 200 with nothing after its header block opens the tunnel.
async fn ace_connect<S>(mut stream: S, ace_host: &str, target: &str) -> tokio::io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt, BufReader, Error as IoError, ErrorKind};
    use ts_http_util::{HeaderName, HeaderValue, StatusCode};

    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {ace_host}\r\n\r\n").as_bytes())
        .await?;
    stream.flush().await?;

    // Like Go's bufio.Reader + http.ReadResponse (ace.go:104-105), accept CRLF or LF.
    // Limit the reader before collecting lines, including a fragmented final delimiter.
    let mut reader = BufReader::with_capacity(4096, &mut stream).take(ACE_MAX_RESPONSE_HEAD as u64);
    let mut line = Vec::new();
    let mut first_line = true;
    loop {
        line.clear();
        reader.read_until(b'\n', &mut line).await?;
        if line.pop() != Some(b'\n') {
            return Err(if reader.limit() == 0 {
                IoError::new(
                    ErrorKind::InvalidData,
                    "ACE CONNECT response head too large",
                )
            } else {
                IoError::new(
                    ErrorKind::UnexpectedEof,
                    "reading ACE CONNECT response: connection closed",
                )
            });
        }
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        if first_line {
            let mut parts = line.split(|&b| b == b' ');
            let version = parts.next();
            let code = parts.find(|part| !part.is_empty()).unwrap_or_default();
            if !matches!(version, Some(b"HTTP/1.0" | b"HTTP/1.1"))
                || HeaderValue::from_bytes(line).is_err()
            {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    "malformed ACE CONNECT status line",
                ));
            }
            let code = StatusCode::from_bytes(code)
                .map_err(|e| IoError::new(ErrorKind::InvalidData, e))?;
            if code != StatusCode::OK {
                return Err(IoError::other(format!("ACE CONNECT response: {code}")));
            }
            first_line = false;
        } else if line.is_empty() {
            break;
        } else {
            let mut parts = line.splitn(2, |&b| b == b':');
            if parts
                .next()
                .is_none_or(|name| HeaderName::from_bytes(name).is_err())
                || parts
                    .next()
                    .is_none_or(|value| HeaderValue::from_bytes(value).is_err())
            {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    "malformed ACE CONNECT header",
                ));
            }
        }
    }

    let buffered = reader.get_ref().buffer().len();
    if buffered != 0 {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            format!("unexpected {buffered} bytes of buffered data after ACE CONNECT"),
        ));
    }
    Ok(stream)
}

/// Complete a connection to control over the supplied I/O `stream`.
///
/// Establishes an http1 connection over `stream`, wrapping it in a TLS connection if
/// `url`'s scheme is `https`. Then upgrades the connection over ts2021 and establishes an
/// inner http2 connection.
pub async fn complete_connection<Io>(
    url: &Url,
    machine_keys: &ts_keys::MachineKeyPair,
    stream: Io,
    allow_http_key_fetch: bool,
) -> Result<Http2<BytesBody>, Error>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let control_key = crate::tokio::fetch_control_key(url, allow_http_key_fetch).await?;
    complete_connection_with_key(url, machine_keys, stream, &control_key).await
}

async fn complete_connection_with_key<Io>(
    url: &Url,
    machine_keys: &ts_keys::MachineKeyPair,
    stream: Io,
    control_key: &MachinePublicKey,
) -> Result<Http2<BytesBody>, Error>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let handshake = async {
        let conn = open_ts2021(url, machine_keys, stream, control_key, ControlTls::Default).await?;
        finish(conn).await
    };
    handshake
        .timeout(crate::tokio::CONNECT_TIMEOUT)
        .await
        .unwrap_or_else(|_| {
            tracing::warn!(
                timeout = ?crate::tokio::CONNECT_TIMEOUT,
                "control connection handshake timed out"
            );
            Err(Error::NetworkError(Operation::ConnectToControlServer))
        })
}

/// Run the ts2021 upgrade and its Noise handshake over `stream`. `upgrade_url` picks TLS, with the key
/// exchange `tls` names, or plain HTTP.
async fn open_ts2021<Io>(
    upgrade_url: &Url,
    machine_keys: &ts_keys::MachineKeyPair,
    stream: Io,
    control_key: &MachinePublicKey,
    tls: ControlTls,
) -> Result<impl AsyncRead + AsyncWrite + Send + Unpin + 'static + use<Io>, Error>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let h1_client = match upgrade_url.scheme() {
        "https" => {
            let conn = control_tls::handshake(upgrade_url, stream, tls)
                .await
                .map_err(|e| Error::io_error(e, Operation::ConnectToControlServer))?;
            ts_http_util::http1::connect(conn).await?
        }
        "http" => ts_http_util::http1::connect(stream).await?,
        other => {
            tracing::error!(invalid_scheme = other);
            return Err(Error::InvalidUrl(upgrade_url.clone()));
        }
    };
    let (handshake, init_msg) = ts_control_noise::Handshake::initialize(
        &crate::tokio::CONTROL_PROTOCOL_VERSION,
        &machine_keys.private,
        control_key,
        CapabilityVersion::CURRENT,
    );
    Ok(crate::tokio::upgrade_ts2021(upgrade_url, &init_msg, handshake, h1_client).await?)
}

/// Read the server's early payload and start HTTP/2 over an open ts2021 connection.
async fn finish(
    conn: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
) -> Result<Http2<BytesBody>, Error> {
    let conn = crate::tokio::read_challenge_packet(conn).await?;
    let h2_conn = ts_http_util::http2::connect(conn).await?;
    tracing::debug!("http2 connection to control established");
    Ok(h2_conn)
}

#[cfg(test)]
mod tests {
    use crate::InternalErrorKind;
    use std::{cell::RefCell, future::pending};

    use super::*;

    const FIRST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    const SECOND: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));
    const IP_FIRST: Option<DialMode> = Some(DialMode::Ip(FIRST));
    const IP_SECOND: Option<DialMode> = Some(DialMode::Ip(SECOND));

    fn candidate(ip: IpAddr, delay: u64) -> DialCandidate {
        DialCandidate {
            mode: DialMode::Ip(ip),
            priority: 1,
            start_delay_sec: Duration::from_secs(delay),
            timeout: Duration::from_secs(10),
        }
    }

    fn with_mode(mode: DialMode, delay: u64) -> DialCandidate {
        DialCandidate {
            mode,
            ..candidate(FIRST, delay)
        }
    }

    fn ace() -> DialMode {
        DialMode::Ace {
            ip: Some(FIRST),
            host: "proxy.example".into(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn attempted_indices_belong_to_one_plan() {
        let mut dialer = ControlDialer::default();
        let first = DialPlan::Plan(vec![candidate(FIRST, 0)]);
        assert!(dialer.update_dial_plan(&first));
        // Model the bit set by TcpDialer::dial without opening a socket.
        dialer.attempted_candidates.set(0);
        assert!(!dialer.update_dial_plan(&first));
        assert!(dialer.attempted_candidates.test(0));

        assert!(dialer.update_dial_plan(&DialPlan::Plan(vec![candidate(SECOND, 0)])));
        assert!(!dialer.attempted_candidates.test(0));
        assert_eq!(dialer.dial_with(async |m| Ok(m)).await.unwrap(), IP_SECOND);
    }

    #[tokio::test(start_paused = true)]
    async fn every_reconnect_races_delayed_ips_and_cancels_the_loser() {
        let mut dialer = ControlDialer::default();
        dialer.update_dial_plan(&DialPlan::Plan(vec![
            candidate(FIRST, 1),
            candidate(SECOND, 3),
        ]));
        let stalled = tokio::sync::Mutex::new(());
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(60)).await;
            let start = Instant::now();
            let winner = dialer
                .dial_with(async |mode| match mode {
                    IP_FIRST => {
                        assert_eq!(start.elapsed(), Duration::from_secs(1));
                        let _guard = stalled.lock().await;
                        pending().await
                    }
                    IP_SECOND => {
                        assert!(
                            stalled.try_lock().is_err(),
                            "first dial must still be pending"
                        );
                        Ok(SECOND)
                    }
                    _ => panic!("unexpected dial {mode:?}"),
                })
                .await
                .unwrap();
            assert_eq!(winner, SECOND);
            assert_eq!(start.elapsed(), Duration::from_secs(3));
            assert!(stalled.try_lock().is_ok(), "losing dial was not cancelled");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_waits_for_delayed_candidate_timeout() {
        let mut dialer = ControlDialer::default();
        dialer.update_dial_plan(&DialPlan::Plan(vec![
            candidate(FIRST, 0),
            candidate(SECOND, 2),
        ]));
        let start = Instant::now();
        let calls = RefCell::new(Vec::new());
        dialer
            .dial_with(async |mode| {
                calls
                    .borrow_mut()
                    .push((mode.clone(), start.elapsed().as_secs()));
                match mode {
                    IP_FIRST => Err(Error::NetworkError(Operation::ConnectToControlServer)),
                    Some(_) => pending().await,
                    None => Ok(()),
                }
            })
            .await
            .unwrap();
        assert_eq!(*calls.borrow(), [(IP_FIRST, 0), (IP_SECOND, 2), (None, 12)]);
    }

    // Go dials an empty plan straight through DNS (`control/controlhttp/client.go:106`).
    #[tokio::test(start_paused = true)]
    async fn no_plan_uses_dns_immediately() {
        let mut dialer = ControlDialer::default();
        let start = Instant::now();
        for plan in [DialPlan::UseDns, DialPlan::Plan(vec![])] {
            dialer.update_dial_plan(&plan);
            assert_eq!(dialer.dial_with(async |m| Ok(m)).await.unwrap(), None);
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    // A candidate with neither IP nor ACE host is dialed by DNS on its own delay and timeout
    // (Go `client.go:131`), and counts towards "every candidate failed" (`client.go:161`).
    #[tokio::test(start_paused = true)]
    async fn dns_candidate_keeps_its_delay_and_timeout() {
        let mut dialer = ControlDialer::default();
        dialer.update_dial_plan(&DialPlan::Plan(vec![with_mode(DialMode::Dns, 2)]));
        let start = Instant::now();
        let calls = RefCell::new(Vec::new());
        dialer
            .dial_with(async |mode| {
                calls
                    .borrow_mut()
                    .push((mode.clone(), start.elapsed().as_secs()));
                match mode {
                    Some(_) => pending().await,
                    None => Ok(()),
                }
            })
            .await
            .unwrap();
        assert_eq!(*calls.borrow(), [(Some(DialMode::Dns), 2), (None, 12)]);
    }

    // Go races ACE candidates with the others (`client.go:122-149`): the ACE candidate is
    // dialed after its delay, and it wins without a DNS fallback.
    #[tokio::test(start_paused = true)]
    async fn ace_candidate_races_after_its_delay() {
        let mut dialer = ControlDialer::default();
        dialer.update_dial_plan(&DialPlan::Plan(vec![
            with_mode(ace(), 5),
            candidate(SECOND, 0),
        ]));
        let start = Instant::now();
        let calls = RefCell::new(Vec::new());
        let winner = dialer
            .dial_with(async |mode| {
                calls
                    .borrow_mut()
                    .push((mode.clone(), start.elapsed().as_secs()));
                match mode {
                    IP_SECOND => Err(Error::NetworkError(Operation::ConnectToControlServer)),
                    Some(DialMode::Ace { .. }) => Ok(mode),
                    _ => panic!("unexpected dial {mode:?}"),
                }
            })
            .await
            .unwrap();
        assert_eq!(winner, Some(ace()));
        assert_eq!(*calls.borrow(), [(IP_SECOND, 0), (Some(ace()), 5)]);
    }

    // Go closes a pending CONNECT when the candidate times out or loses the race
    // (net/ace/ace.go:63-78, control/controlhttp/client.go:110-113,129).
    #[tokio::test(start_paused = true)]
    async fn stalled_ace_connect_is_cancelled() {
        for has_winner in [false, true] {
            let mut dialer = ControlDialer::default();
            let mut plan = vec![with_mode(ace(), 1)];
            if has_winner {
                plan.push(candidate(SECOND, 3));
            }
            dialer.update_dial_plan(&DialPlan::Plan(plan));
            let start = Instant::now();
            let peer = RefCell::new(None);
            let winner = dialer
                .dial_with(async |mode| {
                    if let Some(DialMode::Ace { host, .. }) = &mode {
                        let (client, proxy) = tokio::io::duplex(1024);
                        peer.replace(Some(proxy));
                        ace_connect(client, host, "control.example:80")
                            .await
                            .unwrap();
                        panic!("proxy never answered");
                    }
                    Ok(mode)
                })
                .await
                .unwrap();
            assert_eq!(winner, if has_winner { IP_SECOND } else { None });
            assert_eq!(
                start.elapsed(),
                Duration::from_secs(if has_winner { 3 } else { 11 })
            );
            let mut request = Vec::new();
            peer.into_inner()
                .unwrap()
                .read_to_end(&mut request)
                .await
                .unwrap();
            assert!(request.starts_with(b"CONNECT control.example:80 "));
        }
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    // Go tries only plain HTTP through ACE (`client.go:261-263`), on the control's HTTP port
    // (`control/ts2021/client.go:150-171`).
    #[test]
    fn ace_tunnels_plain_http_to_the_control_http_port() {
        for (control, upgrade, target) in [
            (
                "https://controlplane.example",
                "http://controlplane.example/",
                "controlplane.example:80",
            ),
            (
                "https://hs.example:8443/",
                "http://hs.example/",
                "hs.example:80",
            ),
            (
                "http://hs.example:8080",
                "http://hs.example:8080/",
                "hs.example:8080",
            ),
            ("http://hs.example", "http://hs.example/", "hs.example:80"),
            ("http://[::1]:8080", "http://[::1]:8080/", "[::1]:8080"),
        ] {
            let up = ace_upgrade_url(&url(control)).unwrap();
            assert_eq!(up.as_str(), upgrade, "{control}");
            assert_eq!(ace_target(&up).unwrap(), target, "{control}");
        }
    }

    // Go builds u80 from the hostname and port alone (control/controlhttp/client.go:251-255).
    // Inspect the actual HTTP request before the Noise handshake completes.
    #[tokio::test]
    async fn ace_upgrade_excludes_control_url_credentials() {
        use tokio::io::{AsyncBufReadExt, BufReader};

        let control = url("https://user:sample@control.example/private?query=value");
        let upgrade = ace_upgrade_url(&control).unwrap();
        let keys = ts_keys::MachineKeyPair::new();
        let control_key = ts_keys::MachinePrivateKey::random().public_key();
        let (client, proxy) = tokio::io::duplex(4096);
        let request = async move {
            let mut lines = BufReader::new(proxy).lines();
            let mut head = Vec::new();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.is_empty() {
                    break;
                }
                head.push(line);
            }
            head.join("\n").to_ascii_lowercase()
        };
        let (conn, head) = tokio::join!(
            open_ts2021(&upgrade, &keys, client, &control_key, ControlTls::Default),
            request,
        );
        assert!(conn.is_err(), "the proxy did not complete Noise");
        assert!(head.starts_with("post "));
        assert!(head.contains("/ts2021 http/1.1"));
        assert!(head.contains("\nx-tailscale-handshake:"));
        for forbidden in ["user:sample", "private?", "query=", "authorization:"] {
            assert!(
                !head.contains(forbidden),
                "unexpected {forbidden} in upgrade"
            );
        }
        assert_eq!(upgrade.as_str(), "http://control.example/");
    }

    /// Run `ace_connect` against a fake proxy that checks the request and answers `reply`.
    async fn connect_through(reply: &'static [u8]) -> tokio::io::Result<Vec<u8>> {
        const REQUEST: &[u8] = b"CONNECT control.example:80 HTTP/1.1\r\nHost: ace.example\r\n\r\n";
        let (client, mut proxy) = tokio::io::duplex(64 * 1024);
        let proxy = async move {
            let mut req = vec![0; REQUEST.len()];
            proxy.read_exact(&mut req).await.unwrap();
            assert_eq!(req, REQUEST);
            // Split the answer to prove the reader joins partial reads.
            let (a, b) = reply.split_at(reply.len().min(7));
            proxy.write_all(a).await.unwrap();
            tokio::task::yield_now().await;
            proxy.write_all(b).await.unwrap();
            let mut tunneled = [0; 4];
            if proxy.read_exact(&mut tunneled).await.is_ok() {
                proxy.write_all(b"pong").await.unwrap();
            }
        };
        let client = async {
            let mut tunnel = ace_connect(client, "ace.example", "control.example:80").await?;
            tunnel.write_all(b"ping").await?;
            let mut out = vec![0; 4];
            tunnel.read_exact(&mut out).await?;
            Ok(out)
        };
        let (result, ()) = tokio::join!(client, proxy);
        result
    }

    #[tokio::test]
    async fn ace_connect_opens_a_tunnel_on_200() {
        let out = connect_through(b"HTTP/1.1 200 Connection established\r\nVia: ace\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(out, b"pong");
    }

    // Go uses http.ReadResponse (net/ace/ace.go:105), which also accepts LF line endings.
    #[tokio::test]
    async fn ace_connect_accepts_lf() {
        let stream = tokio::io::join(&b"HTTP/1.0 200 OK\nVia: ace\n\n"[..], tokio::io::sink());
        ace_connect(stream, "ace.example", "control.example:80")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn ace_connect_bounds_fragmented_response() {
        for size in [ACE_MAX_RESPONSE_HEAD, ACE_MAX_RESPONSE_HEAD + 1] {
            let mut head = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
            head.resize(size - 4, b'a');
            head.extend_from_slice(b"\r\n\r\n");
            // Force the last read to straddle the limit.
            let stream = tokio::io::join(head[..7].chain(&head[7..]), tokio::io::sink());
            let result = ace_connect(stream, "ace.example", "control.example:80").await;
            assert_eq!(result.is_ok(), size == ACE_MAX_RESPONSE_HEAD, "{size}");
        }
    }

    // Go fails anything but 200 (`net/ace/ace.go:117-119`).
    #[tokio::test]
    async fn ace_connect_rejects_a_refusal() {
        let err = connect_through(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("407"), "{err}");
    }

    // Go fails when the proxy sent bytes after its answer (`net/ace/ace.go:121-123`).
    #[tokio::test]
    async fn ace_connect_rejects_bytes_after_the_answer() {
        let err = connect_through(b"HTTP/1.1 200 OK\r\n\r\nextra")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), tokio::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("5 bytes"), "{err}");
    }

    #[tokio::test]
    async fn ace_connect_rejects_bad_answers() {
        for reply in [
            &b"garbage\r\n\r\n"[..],
            b"HTTP/1.1 2xx OK\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 200OK\r\n\r\n",
            b"HTTP/oops 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nbad header\r\n\r\n",
            b"\r\n\r\n",
        ] {
            let (client, mut proxy) = tokio::io::duplex(1024);
            proxy.write_all(reply).await.unwrap();
            let err = ace_connect(client, "ace.example", "control.example:80")
                .await
                .expect_err("malformed answer must fail");
            assert_eq!(err.kind(), tokio::io::ErrorKind::InvalidData, "{reply:?}");
        }

        let (client, proxy) = tokio::io::duplex(1024);
        drop(proxy);
        let err = ace_connect(client, "ace.example", "control.example:80")
            .await
            .expect_err("closed proxy must fail");
        assert!(
            matches!(
                err.kind(),
                tokio::io::ErrorKind::UnexpectedEof | tokio::io::ErrorKind::BrokenPipe
            ),
            "{err}"
        );

        let (client, mut proxy) = tokio::io::duplex(64 * 1024);
        proxy.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
        proxy
            .write_all(&b"X: y\r\n".repeat(4 * 1024))
            .await
            .unwrap();
        let err = ace_connect(client, "ace.example", "control.example:80")
            .await
            .expect_err("endless head must fail");
        assert!(err.to_string().contains("too large"), "{err}");
    }

    #[tokio::test]
    async fn full_connect_next_offers_post_quantum_tls_first() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control = url(&format!("https://{}", listener.local_addr().unwrap()));
        let mut dialer = ControlDialer::with_key_cache(Arc::new(ControlKeyCache::new_with(
            control.clone(),
            false,
            ts_keys::MachinePrivateKey::random().public_key(),
        )));
        let keys = ts_keys::MachineKeyPair::new();
        let (conn, [first, second]) = tokio::join!(
            dialer.full_connect_next(&control, &keys, false),
            control_tls::tests::client_hello_lengths(listener),
        );
        assert!(conn.is_err());
        assert!(first > 1184 && second < 1184, "{first}, then {second}");
    }

    /// Every TCP dial path in `control_dialer` (UseDns, planned IP, planned DNS,
    /// `full_connect_next` IP candidate, and ACE with or without IP) must invoke
    /// `ts_netns::apply_underlay_bypass` so control traffic bypasses TUN exit-node routes
    /// (Go v1.106.0 `control/ts2021/client.go:273`, `net/tsdial/tsdial.go:597`).
    #[tokio::test]
    async fn every_control_dial_path_invokes_netns_bypass() {
        use std::sync::{Arc, Mutex};

        let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let expected = vec![
            SocketAddr::new(loopback, 18443),
            SocketAddr::new(FIRST, 18443),
            SocketAddr::new(loopback, 18444),
            // Post-quantum TLS, then default TLS, for each.
            SocketAddr::new(SECOND, 19443),
            SocketAddr::new(SECOND, 19443),
            SocketAddr::new(loopback, 19443),
            SocketAddr::new(loopback, 19443),
            SocketAddr::new(FIRST, ACE_PORT),
            SocketAddr::new(loopback, ACE_PORT),
        ];
        let match_set = expected.clone();

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        let _guard = ts_netns::test_hooks::install_bypass_hook(move |addr| {
            if match_set.contains(&addr) {
                rec.lock().unwrap().push(addr);
                return Err(tokio::io::Error::other("intercepted"));
            }
            Ok(())
        })
        .await;

        // 1. ControlTcpDialer::UseDns
        let mut dialer = ControlDialer::default();
        let err = dialer
            .next_dialer()
            .dial("127.0.0.1", 18443)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("intercepted"), "{err}");

        // 2. ControlTcpDialer::Planned(DialMode::Ip)
        let mut dialer = ControlDialer::default();
        dialer.update_dial_plan(&DialPlan::Plan(vec![candidate(FIRST, 0)]));
        let err = dialer
            .next_dialer()
            .dial("unused.example", 18443)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("intercepted"), "{err}");

        // 3. ControlTcpDialer::Planned(DialMode::Dns)
        let mut dialer = ControlDialer::default();
        dialer.update_dial_plan(&DialPlan::Plan(vec![with_mode(DialMode::Dns, 0)]));
        let err = dialer
            .next_dialer()
            .dial("127.0.0.1", 18444)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("intercepted"), "{err}");

        // 4. full_connect_next: races planned DialMode::Ip, then falls back to DNS (127.0.0.1).
        // The key is cached, so that no `/key` fetch dials too.
        let mut dialer = ControlDialer::with_key_cache(Arc::new(ControlKeyCache::new_with(
            url("https://127.0.0.1:19443"),
            false,
            ts_keys::MachinePrivateKey::random().public_key(),
        )));
        dialer.update_dial_plan(&DialPlan::Plan(vec![candidate(SECOND, 0)]));
        let keys = ts_keys::MachineKeyPair::new();
        let res = dialer
            .full_connect_next(&url("https://127.0.0.1:19443"), &keys, false)
            .await;
        assert!(res.is_err());

        // 5. ace_dial with explicit IP
        let err = ace_dial("ace.example", Some(FIRST), "control.example:80")
            .await
            .err()
            .expect("hook must intercept ace_dial(Some(ip))");
        assert!(err.to_string().contains("intercepted"), "{err}");

        // 6. ace_dial with DNS host
        let err = ace_dial("127.0.0.1", None, "control.example:80")
            .await
            .err()
            .expect("hook must intercept ace_dial(None)");
        assert!(err.to_string().contains("intercepted"), "{err}");

        assert_eq!(*recorded.lock().unwrap(), expected);
    }

    // Go caches the control server's public key on the client across reconnects
    // (`control/controlclient/direct.go:682-699,1719-1740`), so a reconnect (including one on an
    // ACE-only network where a direct `/key` is blocked) does not fetch `/key` again.
    #[tokio::test]
    async fn full_connect_next_caches_control_key_across_reconnects() {
        let server = key_test_server::spawn(key_test_server::Upgrade::Refuse).await;
        let keys = ts_keys::MachineKeyPair::new();
        let mut dialer = ControlDialer::default();

        for _ in 0..2 {
            drop(
                dialer
                    .full_connect_next(&server.url, &keys, true)
                    .await
                    .expect_err("503 upgrade must fail"),
            );
        }

        assert_eq!(
            server.key_fetches(),
            1,
            "reconnect must reuse the cached control key instead of fetching /key again"
        );
        assert_eq!(
            server.upgrades(),
            2,
            "both attempts must reach /ts2021 with the cached key"
        );
    }

    // Concurrent dials sharing one cache (the logout's and the map poll's) make one `/key`
    // fetch: the second waits for the first instead of fetching again, which this server
    // answers with 503.
    #[tokio::test]
    async fn concurrent_connects_share_one_key_fetch() {
        let server = key_test_server::spawn(key_test_server::Upgrade::Refuse).await;
        let keys = ts_keys::MachineKeyPair::new();
        let cache = Arc::new(ControlKeyCache::default());
        let mut a = ControlDialer::with_key_cache(Arc::clone(&cache));
        let mut b = ControlDialer::with_key_cache(cache);

        let (ra, rb) = tokio::join!(
            a.full_connect_next(&server.url, &keys, true),
            b.full_connect_next(&server.url, &keys, true),
        );
        drop(ra.expect_err("503 upgrade must fail"));
        drop(rb.expect_err("503 upgrade must fail"));

        assert_eq!(server.key_fetches(), 1);
        assert_eq!(server.upgrades(), 2, "both dials must reach /ts2021");
    }

    // Go never clears `serverNoiseKey` once set (`direct.go:682-699` only fetches while it is
    // zero), so a failed Noise handshake keeps the key: the next connect does not fetch `/key`.
    #[tokio::test]
    async fn noise_handshake_failure_keeps_the_cached_key() {
        let server = key_test_server::spawn(key_test_server::Upgrade::BadNoiseResponse).await;
        let keys = ts_keys::MachineKeyPair::new();
        let mut dialer = ControlDialer::default();

        for _ in 0..2 {
            let err = dialer
                .full_connect_next(&server.url, &keys, true)
                .await
                .expect_err("bad Noise response must fail");
            assert!(
                matches!(
                    err,
                    Error::Internal(
                        InternalErrorKind::NoiseHandshake,
                        Operation::ConnectToControlServer
                    )
                ),
                "expected NoiseHandshake, got {err:?}"
            );
        }

        assert_eq!(server.key_fetches(), 1);
        assert_eq!(server.upgrades(), 2);
    }

    #[tokio::test]
    async fn control_key_cache_is_keyed_by_url_and_key_fetch_policy() {
        let cache = ControlKeyCache::default();
        let url_a = url("http://control-a.example/");
        let url_b = url("http://control-b.example/");
        let key1 = ts_keys::MachinePrivateKey::random().public_key();
        let key2 = ts_keys::MachinePrivateKey::random().public_key();
        let key3 = ts_keys::MachinePrivateKey::random().public_key();
        let cached = async || -> Result<MachinePublicKey, ()> {
            panic!("the cached key should have been returned")
        };

        let got = cache
            .get_or_try_init(&url_a, true, async || Ok::<_, ()>(key1))
            .await
            .unwrap();
        assert_eq!(got, key1);
        let got = cache.get_or_try_init(&url_a, true, cached).await.unwrap();
        assert_eq!(got, key1);

        // A key fetched over http must not be reused once https is required.
        let got = cache
            .get_or_try_init(&url_a, false, async || Ok::<_, ()>(key2))
            .await
            .unwrap();
        assert_eq!(got, key2);

        // Another control URL fetches its own key.
        let got = cache
            .get_or_try_init(&url_b, false, async || Ok::<_, ()>(key3))
            .await
            .unwrap();
        assert_eq!(got, key3);

        // A failed fetch caches nothing.
        cache
            .get_or_try_init(&url_a, false, async || Err::<MachinePublicKey, ()>(()))
            .await
            .unwrap_err();
        let got = cache
            .get_or_try_init(&url_a, false, async || Ok::<_, ()>(key1))
            .await
            .unwrap();
        assert_eq!(got, key1);
    }

    #[tokio::test]
    async fn full_connect_next_classifies_tcp_refusal_as_network_error() {
        let (_held, addr) = ts_test_util::refusing_port().await;

        let url = Url::parse(&format!("http://{addr}")).unwrap();
        let machine_keys = ts_keys::MachineKeyPair::new();
        // Cached, so that the dial itself is refused and not the `/key` fetch before it.
        let mut dialer = ControlDialer::with_key_cache(Arc::new(ControlKeyCache::new_with(
            url.clone(),
            true,
            ts_keys::MachinePrivateKey::random().public_key(),
        )));

        let err = dialer
            .full_connect_next(&url, &machine_keys, true)
            .await
            .unwrap_err();
        assert_eq!(err, Error::NetworkError(Operation::ConnectToControlServer));
    }

    #[tokio::test(start_paused = true)]
    async fn dns_fallback_without_plan_times_out() {
        let dialer = ControlDialer::default();
        let start = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(30),
            dialer.dial_with(async |_| pending::<Result<(), Error>>().await),
        )
        .await
        .expect("unplanned DNS dial must time out");
        assert_eq!(
            res,
            Err(Error::NetworkError(Operation::ConnectToControlServer))
        );
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn dns_fallback_after_plan_failure_times_out() {
        let mut dialer = ControlDialer::default();
        dialer.update_dial_plan(&DialPlan::Plan(vec![candidate(FIRST, 0)]));
        let start = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(30),
            dialer.dial_with(async |mode| match mode {
                Some(_) => Err(Error::NetworkError(Operation::ConnectToControlServer)),
                None => pending::<Result<(), Error>>().await,
            }),
        )
        .await
        .expect("fallback DNS dial must time out");
        assert_eq!(
            res,
            Err(Error::NetworkError(Operation::ConnectToControlServer))
        );
        assert_eq!(start.elapsed(), Duration::from_secs(15));
    }

    #[tokio::test(start_paused = true)]
    async fn complete_connection_times_out_on_stalled_stream() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncBufReadExt, BufReader};

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let request_seen = Arc::new(AtomicBool::new(false));
        let request_seen_bg = Arc::clone(&request_seen);
        let server = tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server_io);
            let mut line = String::new();
            let mut first = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if first.is_empty() {
                    first = line.clone();
                }
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            assert!(first.starts_with("POST /ts2021 "), "got {first:?}");
            request_seen_bg.store(true, Ordering::SeqCst);
            pending::<()>().await;
        });

        let url = Url::parse("http://control.example/").unwrap();
        let machine_keys = ts_keys::MachineKeyPair::new();
        let control_key = ts_keys::MachinePrivateKey::random().public_key();
        let start = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(30),
            complete_connection_with_key(&url, &machine_keys, client_io, &control_key),
        )
        .await
        .expect("stalled complete_connection must time out");
        server.abort();

        assert!(
            request_seen.load(Ordering::SeqCst),
            "server must have received the upgrade request"
        );
        assert_eq!(
            res.err(),
            Some(Error::NetworkError(Operation::ConnectToControlServer))
        );
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[test]
    fn dial_timeout_matches_go_bounds() {
        assert_eq!(dial_timeout(&DialPlan::UseDns), Duration::from_secs(10));
        assert_eq!(
            dial_timeout(&DialPlan::Plan(vec![])),
            Duration::from_secs(10)
        );
        assert_eq!(
            dial_timeout(&DialPlan::Plan(vec![candidate(FIRST, 2)])),
            Duration::from_secs(17)
        );
        assert_eq!(
            dial_timeout(&DialPlan::Plan(vec![candidate(FIRST, 100)])),
            Duration::from_secs(60)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_dns_dial_within_limit_succeeds() {
        let dialer = ControlDialer::default();
        let start = Instant::now();
        let res = dialer
            .dial_with(async |_| {
                sleep(Duration::from_secs(8)).await;
                Ok("connected")
            })
            .await;
        assert_eq!(res, Ok("connected"));
        assert_eq!(start.elapsed(), Duration::from_secs(8));
    }

    /// A second caller waiting on the shared `ControlKeyCache` lock while an earlier fetch stalls
    /// is bounded by the outer `KEY_FETCH_TIMEOUT` (30 s total, not 20 s wait + 30 s own fetch).
    #[tokio::test(start_paused = true)]
    async fn concurrent_key_fetch_waiter_is_bounded_by_key_fetch_timeout() {
        let cache = Arc::new(ControlKeyCache::default());
        let url = Url::parse("http://control.example/").unwrap();
        let cache_a = Arc::clone(&cache);
        let url_a = url.clone();
        let first = tokio::spawn(async move {
            let res: Result<MachinePublicKey, Error> = cache_a
                .get_or_try_init(&url_a, true, async || {
                    sleep(Duration::from_secs(20)).await;
                    Err(Error::NetworkError(Operation::ConnectToControlServer))
                })
                .await;
            drop(res);
        });
        tokio::task::yield_now().await;

        let start = Instant::now();
        let second = cache
            .get_or_try_init(&url, true, async || {
                sleep(crate::tokio::KEY_FETCH_TIMEOUT).await;
                Err(Error::NetworkError(Operation::ConnectToControlServer))
            })
            .timeout(crate::tokio::KEY_FETCH_TIMEOUT)
            .await;
        assert!(second.is_err(), "waiter must time out at 30 s total");
        assert_eq!(start.elapsed(), crate::tokio::KEY_FETCH_TIMEOUT);
        first.await.unwrap();
    }
}

/// A plain-http control server for the key cache tests: it counts `GET /key` and
/// `POST /ts2021` requests, serves the key once and answers every later `/key` with 503.
#[cfg(test)]
pub(crate) mod key_test_server {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use url::Url;

    const UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";

    /// How the server answers the ts2021 upgrade.
    #[derive(Clone, Copy)]
    pub(crate) enum Upgrade {
        /// 503, so the dial fails before the Noise handshake.
        Refuse,
        /// 101, then a well-formed Noise response that fails to decrypt.
        BadNoiseResponse,
    }

    pub(crate) struct Server {
        pub(crate) url: Url,
        key_fetches: Arc<AtomicUsize>,
        upgrades: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Server {
        pub(crate) fn key_fetches(&self) -> usize {
            self.key_fetches.load(Ordering::SeqCst)
        }

        pub(crate) fn upgrades(&self) -> usize {
            self.upgrades.load(Ordering::SeqCst)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    pub(crate) async fn spawn(upgrade: Upgrade) -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let key_fetches = Arc::new(AtomicUsize::new(0));
        let upgrades = Arc::new(AtomicUsize::new(0));
        let public = ts_keys::MachinePrivateKey::random().public_key();
        let key_body = format!(r#"{{"legacyPublicKey":"{public}","publicKey":"{public}"}}"#);

        let (kf, ur) = (Arc::clone(&key_fetches), Arc::clone(&upgrades));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (kf, ur, key_body) = (Arc::clone(&kf), Arc::clone(&ur), key_body.clone());
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) if line == "\r\n" || line == "\n" => break,
                            Ok(_) => {}
                        }
                    }
                    let mut stream = reader.into_inner();
                    let is = |method: &str, path: &str| {
                        request_line.starts_with(method) && request_line.contains(path)
                    };
                    let response = if is("GET ", "/key") {
                        if kf.fetch_add(1, Ordering::SeqCst) == 0 {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                 Content-Length: {}\r\n\r\n{key_body}",
                                key_body.len()
                            )
                            .into_bytes()
                        } else {
                            UNAVAILABLE.to_vec()
                        }
                    } else if is("POST ", "/ts2021") {
                        ur.fetch_add(1, Ordering::SeqCst);
                        match upgrade {
                            Upgrade::Refuse => UNAVAILABLE.to_vec(),
                            Upgrade::BadNoiseResponse => {
                                // A Noise Response frame (type 2, length 48) of zeros: the
                                // right shape, so only its decryption fails.
                                let mut resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                                    Upgrade: tailscale-control-protocol\r\n\
                                    Connection: upgrade\r\n\r\n"
                                    .to_vec();
                                resp.extend_from_slice(&[0x02, 0x00, 48]);
                                resp.extend_from_slice(&[0u8; 48]);
                                resp
                            }
                        }
                    } else {
                        UNAVAILABLE.to_vec()
                    };
                    drop(stream.write_all(&response).await);
                    drop(stream.shutdown().await);
                });
            }
        });

        Server {
            url,
            key_fetches,
            upgrades,
            task,
        }
    }
}

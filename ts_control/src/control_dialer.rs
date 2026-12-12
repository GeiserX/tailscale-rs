use core::fmt::{Debug, Formatter};
use std::net::IpAddr;

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::OnceCell,
    time::{Instant, sleep},
};
use tokio_util::future::FutureExt;
use ts_bitset::BitsetDyn;
use ts_capabilityversion::CapabilityVersion;
use ts_http_util::{BytesBody, Http2};
use url::Url;

use crate::{DialCandidate, DialMode, DialPlan, Error, InternalErrorKind, Operation};

/// Manages state for control dial plan and handles selection of successive dial candidates.
pub struct ControlDialer {
    plan: DialPlan,
    timestamp: Instant,
    attempted_candidates: ts_dynbitset::DynBitset,
}

impl Default for ControlDialer {
    fn default() -> Self {
        Self {
            plan: DialPlan::default(),
            timestamp: Instant::now(),
            attempted_candidates: Default::default(),
        }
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
        match self {
            ControlTcpDialer::UseDns => TcpStream::connect(format!("{host}:{port}")).await,
            ControlTcpDialer::Planned {
                candidate,
                attempted: used,
                index,
            } => {
                used.set(index);

                match candidate.mode {
                    DialMode::Ip(ip) => {
                        TcpStream::connect((ip, port))
                            .timeout(candidate.timeout)
                            .await?
                    }
                    DialMode::Ace { .. } => {
                        // ACE (CONNECT-proxy) dial mode is not implemented. `next_dialer` skips every
                        // `Ace` candidate before it can reach here, so this arm is unreachable today —
                        // but `candidate.mode` is control-supplied wire data, so return a typed error
                        // rather than `unimplemented!()`: a future change that wires Ace dialing
                        // without re-checking the skip must NOT be able to panic the reconnect path on
                        // a hostile/MITM control dial plan (which would drop the node off control).
                        Err(tokio::io::Error::new(
                            tokio::io::ErrorKind::Unsupported,
                            "control dial plan: ACE dial mode is unsupported",
                        ))
                    }
                }
            }
        }
    }
}

impl ControlDialer {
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
                        // TODO(npry): ACE unsupported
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
    // race, independent of the cursor used by next_dialer. Dropping the futures on
    // success or caller cancellation also cancels pending timers and connections.
    async fn dial_with<T, F>(&self, dial: impl Fn(Option<IpAddr>) -> F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        let DialPlan::Plan(candidates) = &self.plan else {
            return dial(None).await;
        };

        let start = Instant::now();
        let mut attempts = FuturesUnordered::new();
        for candidate in candidates {
            let DialMode::Ip(ip) = candidate.mode else {
                // An ACE IP belongs to the proxy, never dial it as a control IP.
                continue;
            };
            let dial = &dial;
            attempts.push(async move {
                let delay = candidate.start_delay_sec.saturating_sub(start.elapsed());
                if !delay.is_zero() {
                    sleep(delay).await;
                }
                // The timeout starts after the delay and covers the entire handshake.
                let result = dial(Some(ip)).timeout(candidate.timeout).await;
                (ip, result)
            });
        }

        while let Some((ip, result)) = attempts.next().await {
            match result {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(error)) => tracing::debug!(%ip, %error, "control candidate failed"),
                Err(_) => tracing::debug!(%ip, "control candidate timed out"),
            }
        }

        dial(None).await
    }

    /// Race the plan's direct IPs through [`complete_connection`], falling back to
    /// the configured hostname only when no supported candidate succeeds.
    #[tracing::instrument(skip_all, fields(control_url = %url))]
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

        // All candidates use the same control hostname. Share a successful /key
        // bootstrap within this race only, so concurrent handshakes need one fetch.
        let control_key = OnceCell::new();
        self.dial_with(async |ip| {
            let conn = match ip {
                Some(ip) => TcpStream::connect((ip, port)).await,
                None => ControlTcpDialer::UseDns.dial(host, port).await,
            }
            .map_err(|e| {
                tracing::debug!(error = %e, %host, port, ?ip, "dialing tcp");
                Error::Internal(InternalErrorKind::Io, Operation::ConnectToControlServer)
            })?;

            tracing::debug!(remote_endpoint = ?conn.peer_addr(), "tcp connection to control");
            complete_with_key(url, machine_keys, conn, allow_http_key_fetch, &control_key).await
        })
        .await
    }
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
    complete_with_key(
        url,
        machine_keys,
        stream,
        allow_http_key_fetch,
        &OnceCell::new(),
    )
    .await
}

async fn complete_with_key<Io>(
    url: &Url,
    machine_keys: &ts_keys::MachineKeyPair,
    stream: Io,
    allow_http_key_fetch: bool,
    control_key: &OnceCell<ts_keys::MachinePublicKey>,
) -> Result<Http2<BytesBody>, Error>
where
    Io: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let h1_client = match url.scheme() {
        "https" => {
            let conn = ts_tls_util::connect(
                ts_tls_util::server_name(url).ok_or_else(|| Error::InvalidUrl(url.clone()))?,
                stream,
            )
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "establishing tls connection");
                Error::io_error(e, Operation::ConnectToControlServer)
            })?;
            ts_http_util::http1::connect(conn).await?
        }
        "http" => ts_http_util::http1::connect(stream).await?,
        other => {
            tracing::error!(invalid_scheme = other);
            return Err(Error::InvalidUrl(url.clone()));
        }
    };
    let control_public_key = control_key
        .get_or_try_init(|| crate::tokio::fetch_control_key(url, allow_http_key_fetch))
        .await?;

    let (handshake, init_msg) = ts_control_noise::Handshake::initialize(
        &crate::tokio::CONTROL_PROTOCOL_VERSION,
        &machine_keys.private,
        control_public_key,
        CapabilityVersion::CURRENT,
    );

    let conn = crate::tokio::upgrade_ts2021(url, &init_msg, handshake, h1_client).await?;
    let conn = crate::tokio::read_challenge_packet(conn).await?;

    let h2_conn = ts_http_util::http2::connect(conn).await?;
    tracing::debug!("http2 connection to control established");

    Ok(h2_conn)
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, future::pending, time::Duration};

    use super::*;

    const FIRST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    const SECOND: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));

    fn candidate(ip: IpAddr, delay: u64) -> DialCandidate {
        DialCandidate {
            mode: DialMode::Ip(ip),
            priority: 1,
            start_delay_sec: Duration::from_secs(delay),
            timeout: Duration::from_secs(10),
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
        assert_eq!(
            dialer.dial_with(async |ip| Ok(ip)).await.unwrap(),
            Some(SECOND)
        );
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
                .dial_with(async |ip| match ip {
                    Some(FIRST) => {
                        assert_eq!(start.elapsed(), Duration::from_secs(1));
                        let _guard = stalled.lock().await;
                        pending().await
                    }
                    Some(SECOND) => {
                        assert!(
                            stalled.try_lock().is_err(),
                            "first dial must still be pending"
                        );
                        Ok(SECOND)
                    }
                    _ => panic!("unexpected DNS fallback"),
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
            .dial_with(async |ip| {
                calls.borrow_mut().push((ip, start.elapsed().as_secs()));
                match ip {
                    Some(FIRST) => Err(Error::NetworkError(Operation::ConnectToControlServer)),
                    Some(_) => pending().await,
                    None => Ok(()),
                }
            })
            .await
            .unwrap();
        assert_eq!(
            *calls.borrow(),
            [(Some(FIRST), 0), (Some(SECOND), 2), (None, 12)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn no_direct_candidates_use_dns_immediately() {
        let mut ace = candidate(FIRST, 5);
        ace.mode = DialMode::Ace {
            ip: Some(FIRST),
            host: "proxy.example".into(),
        };
        let mut dialer = ControlDialer::default();
        let start = Instant::now();
        for plan in [
            DialPlan::UseDns,
            DialPlan::Plan(vec![]),
            DialPlan::Plan(vec![ace]),
        ] {
            dialer.update_dial_plan(&plan);
            assert_eq!(dialer.dial_with(async |ip| Ok(ip)).await.unwrap(), None);
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}

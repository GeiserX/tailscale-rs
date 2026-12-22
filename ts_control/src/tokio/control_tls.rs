//! Which TLS the ts2021 connection to an `https` control URL uses (Go `control/controlhttp`, commit
//! e0edbdac6). The Noise handshake inside it is X25519 only, so TLS is what protects recorded
//! traffic from a later quantum computer.

use core::{fmt::Display, time::Duration};
use std::io;

use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{error::Elapsed, sleep, timeout},
};
use url::Url;

/// The key exchange an attempt offers (Go `tlsMode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlTls {
    /// Post-quantum, or P-384.
    PqOrP384,
    /// The default groups, for a server or network the first does not work with.
    Default,
}

/// How long the [`ControlTls::PqOrP384`] attempt runs alone (Go `Dialer.fallbackDelay`).
const FALLBACK_DELAY: Duration = Duration::from_millis(500);

/// How long the [`ControlTls::PqOrP384`] attempt may take in all. A network that swallows its larger
/// ClientHello must not hide the fallback's error for longer.
const PREFERRED_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether a `TS_DISABLE_NOISE_PQ_HTTPS` value turns the [`ControlTls::PqOrP384`] attempt off: one
/// that Go's `strconv.ParseBool` reads as true.
fn disables_pq(value: &str) -> bool {
    matches!(value, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

/// Open a ts2021 connection to `url`: over [`ControlTls::PqOrP384`], and [`ControlTls::Default`] too
/// if that fails or stalls. An `http` URL gets one attempt, without TLS.
///
/// `attempt` ends with the Noise handshake, where Go's race ends too. The caller must already have
/// control's key, so that fetching it does not use up the time the first attempt runs alone.
pub(crate) async fn staged<T, E, F>(url: &Url, attempt: impl Fn(ControlTls) -> F) -> Result<T, E>
where
    E: Display,
    F: Future<Output = Result<T, E>>,
{
    // Tests must not depend on the environment.
    let disabled = cfg!(not(test))
        && std::env::var("TS_DISABLE_NOISE_PQ_HTTPS").is_ok_and(|v| disables_pq(&v));
    staged_unless(disabled, url, attempt).await
}

async fn staged_unless<T, E, F>(
    disabled: bool,
    url: &Url,
    attempt: impl Fn(ControlTls) -> F,
) -> Result<T, E>
where
    E: Display,
    F: Future<Output = Result<T, E>>,
{
    if disabled || url.scheme() != "https" {
        return attempt(ControlTls::Default).await;
    }
    prefer(attempt(ControlTls::PqOrP384), attempt(ControlTls::Default)).await
}

/// Run `preferred`, and `fallback` too once `preferred` fails or [`FALLBACK_DELAY`] passes. The first
/// success wins and drops the other (Go `dialHostOpt`).
async fn prefer<T, E: Display>(
    preferred: impl Future<Output = Result<T, E>>,
    fallback: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    fn success<T, E: Display>(result: Result<Result<T, E>, Elapsed>) -> Option<T> {
        let error: &dyn Display = match &result {
            Ok(Ok(_)) => return result.ok()?.ok(),
            Ok(Err(error)) => error,
            Err(elapsed) => elapsed,
        };
        tracing::debug!(%error, "post-quantum control connection failed");
        None
    }

    // The block drops the attempt, and its socket, as soon as it times out.
    let mut preferred = core::pin::pin!(async move { timeout(PREFERRED_TIMEOUT, preferred).await });
    let mut fallback = core::pin::pin!(fallback);
    tokio::select! {
        biased;
        result = &mut preferred => return match success(result) {
            Some(conn) => Ok(conn),
            None => fallback.await,
        },
        () = sleep(FALLBACK_DELAY) => {}
    }
    tokio::select! {
        biased;
        result = &mut preferred => match success(result) {
            Some(conn) => Ok(conn),
            None => fallback.await,
        },
        result = &mut fallback => match result {
            Ok(conn) => Ok(conn),
            Err(error) => success(preferred.await).ok_or(error),
        },
    }
}

/// Run the TLS handshake with the control server at `url` over `io`, for an HTTP/1.1 upgrade.
pub(crate) async fn handshake<Io>(
    url: &Url,
    io: Io,
    tls: ControlTls,
) -> io::Result<ts_tls_util::TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    let name = ts_tls_util::server_name(url)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "control URL has no host"))?;
    let alpn = [b"http/1.1".to_vec()];
    let conn = match tls {
        // `prefer` logs why this fails.
        ControlTls::PqOrP384 => ts_tls_util::connect_pq_or_p384(name, io, alpn).await?,
        ControlTls::Default => ts_tls_util::connect_alpn(name, io, alpn)
            .await
            .inspect_err(|e| tracing::error!(error = %e, "establishing tls connection"))?,
    };
    let group = conn.get_ref().1.negotiated_key_exchange_group();
    tracing::info!(group = ?group.map(|g| g.name()), "tls connection to control");
    Ok(conn)
}

#[cfg(test)]
pub(crate) mod tests {
    use core::cell::Cell;

    use tokio::{io::AsyncReadExt, net::TcpListener, time::Instant};

    use super::*;

    #[test]
    fn disable_knob_reads_values_as_go_does() {
        for on in ["1", "t", "T", "true", "TRUE", "True"] {
            assert!(disables_pq(on), "{on}");
        }
        for off in ["", "0", "f", "false", "yes", " 1"] {
            assert!(!disables_pq(off), "{off}");
        }
    }

    #[tokio::test]
    async fn only_an_https_url_with_pq_enabled_gets_two_attempts() {
        use ControlTls::{Default, PqOrP384};
        for (disabled, url, want) in [
            (false, "https://control.example", vec![PqOrP384, Default]),
            (true, "https://control.example", vec![Default]),
            (false, "http://control.example", vec![Default]),
        ] {
            let seen = std::cell::RefCell::new(Vec::new());
            let result: Result<(), _> =
                staged_unless(disabled, &Url::parse(url).unwrap(), async |tls| {
                    seen.borrow_mut().push(tls);
                    Err("refused")
                })
                .await;
            assert_eq!(result, Err("refused"));
            assert_eq!(*seen.borrow(), want, "{url}");
        }
    }

    /// Accept two connections and drop each after its first TLS record. Returns the records' lengths.
    /// Only a ClientHello with an ML-KEM-768 share is longer than that share's 1184 bytes.
    pub(crate) async fn client_hello_lengths(listener: TcpListener) -> [usize; 2] {
        let mut lengths = [0; 2];
        for length in &mut lengths {
            let (mut conn, _) = timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("a connection")
                .unwrap();
            let mut header = [0; 5];
            conn.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 22, "a TLS handshake record");
            *length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            conn.read_exact(&mut vec![0; *length]).await.unwrap();
        }
        lengths
    }

    /// Resolves to `result` after `ms`, and records when it was first polled.
    async fn stage(
        started: &Cell<Option<Instant>>,
        ms: u64,
        result: Result<u8, &'static str>,
    ) -> Result<u8, &'static str> {
        started.set(Some(Instant::now()));
        sleep(Duration::from_millis(ms)).await;
        result
    }

    // Go starts the next stage when the last one fails or its delay passes, and takes the first
    // success (`dialHostOpt`).
    #[tokio::test(start_paused = true)]
    async fn default_tls_starts_when_the_preferred_attempt_fails_or_stalls() {
        let (pq, tls) = (Err("pq"), Err("default"));
        // (preferred, fallback) as (ms, result); then when the fallback starts, the result and when.
        for (first, second, fallback_at, want, at) in [
            ((499, Ok(1)), (0, Ok(2)), None, Ok(1), 499),
            ((100, pq), (50, Ok(2)), Some(100), Ok(2), 150),
            ((9000, Ok(1)), (200, Ok(2)), Some(500), Ok(2), 700),
            ((600, Ok(1)), (200, Ok(2)), Some(500), Ok(1), 600),
            ((600, pq), (300, Ok(2)), Some(500), Ok(2), 800),
            ((900, Ok(1)), (100, tls), Some(500), Ok(1), 900),
            ((900, pq), (100, tls), Some(500), tls, 900),
            ((60_000, Ok(1)), (100, tls), Some(500), tls, 10_000),
        ] {
            let start = Instant::now();
            let (a, b) = (Cell::new(None), Cell::new(None));
            let got = prefer(stage(&a, first.0, first.1), stage(&b, second.0, second.1)).await;
            assert_eq!(got, want);
            assert_eq!(start.elapsed(), Duration::from_millis(at));
            assert_eq!(a.get(), Some(start));
            assert_eq!(
                b.get().map(|t| t - start),
                fallback_at.map(Duration::from_millis)
            );
        }
    }
}

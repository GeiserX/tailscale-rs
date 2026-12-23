//! Control RPCs for web client browser-session authentication over Noise.
//!
//! Mirrors Go `ipn/ipnlocal/web_client.go:155-207` (`newWebClientAuthURL`, `waitWebClientAuthURL`,
//! `doWebClientNoiseRequest`) and `client/web/auth.go`:
//! - `POST /machine/webclient/init/{src}/to/{dst}` creates a browser-session auth URL and ID.
//! - `POST /machine/webclient/wait/{src}/to/{dst}/{id}` long-polls until the user completes
//!   authentication or the bounded wait elapses.
//!
//! Neither the auth URL nor the session auth ID/token is ever written to logs.

use core::time::Duration;
use std::fmt;

use bytes::Bytes;
use ts_control_serde::{NodeId, WebClientAuthResponse};
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt, StatusCode};
use url::Url;

use crate::tokio::connect::ConnectionError;

/// Upper bound on a single `/machine/webclient/init` RPC (fresh Noise connect + POST + read).
pub const WEB_CLIENT_INIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default upper bound for `/machine/webclient/wait` long-polls when the caller wants a standard
/// bounded wait.
pub const DEFAULT_WEB_CLIENT_WAIT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Hard upper bound for any `/machine/webclient/wait` long-poll so a hung control server or a
/// caller-supplied `Duration::MAX` can never pin a Noise connection indefinitely.
pub const MAX_WEB_CLIENT_WAIT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Internal failure kinds a web-client auth request can surface.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum WebClientInternalErrorKind {
    /// Failed to build or parse a URL for the request.
    Url,
    /// Failed to deserialize the response JSON.
    SerDe,
    /// A non-transient HTTP/Noise failure.
    Http,
    /// The response body was not valid UTF-8.
    Utf8,
}

impl fmt::Display for WebClientInternalErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebClientInternalErrorKind::Url => write!(f, "URL parsing error"),
            WebClientInternalErrorKind::SerDe => write!(f, "serialization/deserialization error"),
            WebClientInternalErrorKind::Http => write!(f, "unsuccessful HTTP request"),
            WebClientInternalErrorKind::Utf8 => write!(f, "invalid UTF8"),
        }
    }
}

/// Errors from a `/machine/webclient/init` or `/machine/webclient/wait` Noise request.
#[derive(thiserror::Error, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum WebClientError {
    /// A transient network error; the caller may retry.
    #[error("network error in web client auth request")]
    NetworkError,
    /// No answer within the time limit of the request. After a wait, the user has most likely not
    /// finished the login yet: wait again with the same ID.
    #[error("web client auth request timed out")]
    Timeout,
    /// Control answered with another status than 200 (Go `ipn/ipnlocal/web_client.go:200-202`).
    ///
    /// `body` is what control wrote. It can name the session, so neither `Display` nor `Debug` has
    /// it, where Go puts it in the text of the error: read the field to show it.
    #[error("http error {status}")]
    BadHttpResponse {
        /// HTTP status code returned by control.
        status: u16,
        /// Response body text returned by control.
        body: String,
    },
    /// This node has not received its self node ID from control yet (Go `web_client.go:176-179`).
    #[error("no self node available for web client auth request")]
    NoSelfNode,
    /// The supplied session auth `id` is empty or contains disallowed path characters.
    #[error("invalid web client auth session id")]
    InvalidId,
    /// An internal failure (URL/serde/HTTP/UTF-8).
    #[error("error in web client auth request: {0}")]
    Internal(WebClientInternalErrorKind),
}

impl fmt::Debug for WebClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkError => f.write_str("NetworkError"),
            Self::Timeout => f.write_str("Timeout"),
            Self::BadHttpResponse { status, body } => f
                .debug_struct("BadHttpResponse")
                .field("status", status)
                .field("body", &format_args!("<{} bytes>", body.len()))
                .finish(),
            Self::NoSelfNode => f.write_str("NoSelfNode"),
            Self::InvalidId => f.write_str("InvalidId"),
            Self::Internal(kind) => f.debug_tuple("Internal").field(kind).finish(),
        }
    }
}

impl From<url::ParseError> for WebClientError {
    fn from(_error: url::ParseError) -> Self {
        tracing::error!("bad URL building web client auth request");
        WebClientError::Internal(WebClientInternalErrorKind::Url)
    }
}

impl From<serde_json::Error> for WebClientError {
    fn from(_error: serde_json::Error) -> Self {
        tracing::error!("serde error decoding web client auth response");
        WebClientError::Internal(WebClientInternalErrorKind::SerDe)
    }
}

impl From<core::str::Utf8Error> for WebClientError {
    fn from(_error: core::str::Utf8Error) -> Self {
        tracing::error!("invalid utf8 in web client auth response");
        WebClientError::Internal(WebClientInternalErrorKind::Utf8)
    }
}

impl From<ts_http_util::Error> for WebClientError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "http error in web client auth request");
        if crate::http_error_is_recoverable(error) {
            WebClientError::NetworkError
        } else {
            WebClientError::Internal(WebClientInternalErrorKind::Http)
        }
    }
}

impl From<ConnectionError> for WebClientError {
    fn from(error: ConnectionError) -> Self {
        use crate::tokio::connect::InternalErrorKind as Conn;
        match error {
            ConnectionError::NetworkError => WebClientError::NetworkError,
            ConnectionError::Internal(k) => WebClientError::Internal(match k {
                Conn::Url => WebClientInternalErrorKind::Url,
                Conn::SerDe => WebClientInternalErrorKind::SerDe,
                Conn::Http
                | Conn::MessageFormat
                | Conn::Io
                | Conn::ChallengeLength
                | Conn::NoiseHandshake => WebClientInternalErrorKind::Http,
            }),
        }
    }
}

/// Validate a web client auth session ID before placing it in a single URL path segment.
/// Rejects empty IDs, dot segments, non-ASCII-graphic bytes, and URL delimiters (`/`, `\`, `?`,
/// `#`, `%`).
fn validate_auth_id(id: &str) -> Result<(), WebClientError> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        return Err(WebClientError::InvalidId);
    }
    Ok(())
}

/// Clamp a caller-supplied `/machine/webclient/wait` timeout to the bounded production window:
/// zero uses [`DEFAULT_WEB_CLIENT_WAIT_TIMEOUT`], and values above [`MAX_WEB_CLIENT_WAIT_TIMEOUT`]
/// are clamped.
pub fn clamp_web_client_wait_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        DEFAULT_WEB_CLIENT_WAIT_TIMEOUT
    } else {
        timeout.min(MAX_WEB_CLIENT_WAIT_TIMEOUT)
    }
}

async fn run_bounded_web_client<F>(
    bound: Duration,
    kind: &'static str,
    src: NodeId,
    dst: NodeId,
    rpc: F,
) -> Result<WebClientAuthResponse, WebClientError>
where
    F: core::future::Future<Output = Result<WebClientAuthResponse, WebClientError>>,
{
    match tokio::time::timeout(bound, rpc).await {
        Ok(result) => result,
        Err(_elapsed) => {
            tracing::warn!(
                timeout = ?bound,
                kind,
                src,
                dst,
                "web client auth request timed out"
            );
            Err(WebClientError::Timeout)
        }
    }
}

/// Ask control to create a new web-client browser-session auth URL for `src` managing `dst`
/// (`POST /machine/webclient/init/{src}/to/{dst}`, Go `ipn/ipnlocal/web_client.go:155-207`).
///
/// Opens a fresh Noise channel, bounded by `WEB_CLIENT_INIT_TIMEOUT`. Never logs the auth URL or
/// session ID.
pub async fn web_client_init(
    config: &crate::Config,
    node_keystate: &ts_keys::NodeState,
    src: NodeId,
    dst: NodeId,
) -> Result<WebClientAuthResponse, WebClientError> {
    let control_url = &config.server_url;
    let rpc = async {
        let http2_conn = crate::tokio::connect(
            control_url,
            &node_keystate.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;
        web_client_init_with(control_url, src, dst, &http2_conn).await
    };

    run_bounded_web_client(WEB_CLIENT_INIT_TIMEOUT, "init", src, dst, rpc).await
}

/// Wait on control for an existing web-client browser-session auth request `id` to complete
/// (`POST /machine/webclient/wait/{src}/to/{dst}/{id}`, Go `ipn/ipnlocal/web_client.go:169-207`).
///
/// Opens a fresh Noise channel and bounds the whole connect + long-poll wait by `timeout` (a zero
/// duration uses [`DEFAULT_WEB_CLIENT_WAIT_TIMEOUT`]; values above [`MAX_WEB_CLIENT_WAIT_TIMEOUT`]
/// are clamped). Never logs `id` or the returned auth URL.
pub async fn web_client_wait(
    config: &crate::Config,
    node_keystate: &ts_keys::NodeState,
    src: NodeId,
    dst: NodeId,
    id: &str,
    timeout: Duration,
) -> Result<WebClientAuthResponse, WebClientError> {
    validate_auth_id(id)?;
    let bound = clamp_web_client_wait_timeout(timeout);
    let control_url = &config.server_url;
    let rpc = async {
        let http2_conn = crate::tokio::connect(
            control_url,
            &node_keystate.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;
        web_client_wait_with(control_url, src, dst, id, &http2_conn).await
    };

    run_bounded_web_client(bound, "wait", src, dst, rpc).await
}

pub(crate) async fn web_client_init_with(
    control_url: &Url,
    src: NodeId,
    dst: NodeId,
    http2_conn: &Http2<BytesBody>,
) -> Result<WebClientAuthResponse, WebClientError> {
    let path = format!("/machine/webclient/init/{src}/to/{dst}");
    let url = control_url.join(&path)?;
    tracing::debug!(src, dst, "sending web client init request");
    post_web_client(url, http2_conn, "init").await
}

pub(crate) async fn web_client_wait_with(
    control_url: &Url,
    src: NodeId,
    dst: NodeId,
    id: &str,
    http2_conn: &Http2<BytesBody>,
) -> Result<WebClientAuthResponse, WebClientError> {
    validate_auth_id(id)?;
    let path = format!("/machine/webclient/wait/{src}/to/{dst}/{id}");
    let url = control_url.join(&path)?;
    tracing::debug!(src, dst, "sending web client wait request");
    post_web_client(url, http2_conn, "wait").await
}

async fn post_web_client(
    url: Url,
    http2_conn: &Http2<BytesBody>,
    kind: &'static str,
) -> Result<WebClientAuthResponse, WebClientError> {
    // No `Ts-Lb` header: Go adds none here (`ipn/ipnlocal/web_client.go:191-195`).
    let response = http2_conn.post(&url, [], Bytes::new().into()).await?;

    let status = response.status();
    let body = response
        .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
        .await;
    if status != StatusCode::OK {
        tracing::error!(kind, %status, "web client auth request failed");
        return Err(WebClientError::BadHttpResponse {
            status: status.as_u16(),
            // As in Go, a refusal without a readable text is still a refusal.
            body: String::from_utf8_lossy(&body.unwrap_or_default()).into_owned(),
        });
    }
    let body = body?;
    Ok(serde_json::from_str(core::str::from_utf8(&body)?)?)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use http_body_util::Full;
    use hyper::{Request, Response, body::Incoming};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    use super::*;

    #[tokio::test]
    async fn web_client_init_and_wait_match_go_paths_and_decode_response() {
        // A control URL with a path prefix must still resolve to root-relative `/machine/...`
        // (Go `ipn/ipnlocal/web_client.go:183-189`).
        let control = Url::parse("https://control.example/prefix/sub/").unwrap();

        let (client, server) = tokio::io::duplex(65536);
        let service = hyper::service::service_fn(move |req: Request<Incoming>| {
            assert_eq!(req.method(), hyper::Method::POST);
            assert_eq!(req.headers().get("ts-lb"), None);
            let body = match req.uri().path() {
                "/machine/webclient/init/42/to/99" => {
                    r#"{"ID":"tok-abc","URL":"https://login.tailscale.com/a/secret"}"#
                }
                "/machine/webclient/wait/42/to/99/tok-abc" => r#"{"ID":"tok-abc","Complete":true}"#,
                path => panic!("unexpected path {path}"),
            };
            std::future::ready(Ok::<_, Infallible>(Response::new(Full::new(
                Bytes::from_static(body.as_bytes()),
            ))))
        });
        let task = tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service),
        );
        let conn = ts_http_util::http2::connect(client).await.unwrap();

        let init = web_client_init_with(&control, 42, 99, &conn).await.unwrap();
        assert_eq!(init.id, "tok-abc");
        assert_eq!(init.url, "https://login.tailscale.com/a/secret");
        assert!(!init.complete);

        let waited = web_client_wait_with(&control, 42, 99, &init.id, &conn)
            .await
            .unwrap();
        assert_eq!(waited.id, "tok-abc");
        assert!(waited.url.is_empty());
        assert!(waited.complete);

        drop(conn);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn web_client_wait_rejects_invalid_ids_without_sending() {
        let config = crate::Config::default();
        let keys = ts_keys::NodeState::generate();
        for bad in [
            "", ".", "..", "a/b", "a\\b", "id?x=1", "id#frag", "a b", "id%2f",
        ] {
            let err = web_client_wait(&config, &keys, 1, 2, bad, Duration::from_secs(5))
                .await
                .unwrap_err();
            assert_eq!(err, WebClientError::InvalidId, "id={bad:?}");
        }
    }

    #[test]
    fn clamp_wait_timeout_bounds_zero_and_huge_values() {
        assert_eq!(
            clamp_web_client_wait_timeout(Duration::ZERO),
            DEFAULT_WEB_CLIENT_WAIT_TIMEOUT
        );
        assert_eq!(
            clamp_web_client_wait_timeout(Duration::from_secs(15)),
            Duration::from_secs(15)
        );
        assert_eq!(
            clamp_web_client_wait_timeout(Duration::MAX),
            MAX_WEB_CLIENT_WAIT_TIMEOUT
        );
    }

    /// Only 200 is an answer, and the text of a refusal is all the caller has to go by.
    #[tokio::test]
    async fn a_refusal_carries_the_status_and_the_text_of_control() {
        let control = Url::parse("https://control.example/").unwrap();
        let (client, server) = tokio::io::duplex(65536);
        let service = hyper::service::service_fn(async |req: Request<Incoming>| {
            let (status, body) = match req.uri().path() {
                "/machine/webclient/init/1/to/2" => (403, "you may not manage this node"),
                _ => (201, "{}"),
            };
            let answer = Response::builder().status(status);
            answer.body(Full::new(Bytes::from_static(body.as_bytes())))
        });
        let _task = tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service),
        );
        let conn = ts_http_util::http2::connect(client).await.unwrap();

        let init = web_client_init_with(&control, 1, 2, &conn).await;
        let refusal = WebClientError::BadHttpResponse {
            status: 403,
            body: "you may not manage this node".into(),
        };
        assert_eq!(init.unwrap_err(), refusal);
        let wait = web_client_wait_with(&control, 1, 2, "id", &conn).await;
        let refusal = WebClientError::BadHttpResponse {
            status: 201,
            body: "{}".into(),
        };
        assert_eq!(wait.unwrap_err(), refusal);
    }

    #[tokio::test(start_paused = true)]
    async fn web_client_wait_production_deadline_bounds_stalled_control() {
        let control = Url::parse("https://control.example/").unwrap();
        let (client, server) = tokio::io::duplex(65536);
        let service = hyper::service::service_fn(async move |_req: Request<Incoming>| {
            std::future::pending::<()>().await;
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
        });
        let _task = tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service),
        );
        let conn = ts_http_util::http2::connect(client).await.unwrap();

        let start = tokio::time::Instant::now();
        let bound = clamp_web_client_wait_timeout(Duration::ZERO);
        let err = run_bounded_web_client(
            bound,
            "wait",
            1,
            2,
            web_client_wait_with(&control, 1, 2, "tok-1", &conn),
        )
        .await
        .unwrap_err();
        assert_eq!(err, WebClientError::Timeout);
        assert_eq!(start.elapsed(), DEFAULT_WEB_CLIENT_WAIT_TIMEOUT);
    }

    /// Neither the auth URL nor the session ID/token may ever appear in logs, on success or on
    /// HTTP/parse errors.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn web_client_never_logs_auth_url_or_token() {
        const SECRET_ID: &str = "tok-super-secret-id-98765";
        const SECRET_URL: &str = "https://login.tailscale.com/a/super-secret-url-token";

        let control = Url::parse("https://control.example/").unwrap();
        let (client, server) = tokio::io::duplex(65536);
        let service = hyper::service::service_fn(move |req: Request<Incoming>| {
            let resp = match req.uri().path() {
                "/machine/webclient/init/1/to/2" => Response::new(Full::new(Bytes::from(format!(
                    r#"{{"ID":"{SECRET_ID}","URL":"{SECRET_URL}"}}"#
                )))),
                path if path.starts_with("/machine/webclient/wait/1/to/2/") => Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from(format!(
                        "failed for {SECRET_ID} {SECRET_URL}"
                    ))))
                    .unwrap(),
                other => panic!("unexpected path {other}"),
            };
            std::future::ready(Ok::<_, Infallible>(resp))
        });
        let task = tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service),
        );
        let conn = ts_http_util::http2::connect(client).await.unwrap();

        let init = web_client_init_with(&control, 1, 2, &conn).await.unwrap();
        assert_eq!(init.id, SECRET_ID);
        assert_eq!(init.url, SECRET_URL);

        let err = web_client_wait_with(&control, 1, 2, SECRET_ID, &conn)
            .await
            .unwrap_err();
        let refusal = WebClientError::BadHttpResponse {
            status: 500,
            body: format!("failed for {SECRET_ID} {SECRET_URL}"),
        };
        assert_eq!(err, refusal, "the caller gets the text");
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(text.contains("500"), "{text}");
            assert!(!text.contains("secret"), "{text}");
        }

        assert!(!logs_contain(SECRET_ID), "session id/token was logged");
        assert!(!logs_contain(SECRET_URL), "auth URL was logged");
        assert!(
            !logs_contain("super-secret-url-token"),
            "auth URL token was logged"
        );

        drop(conn);
        task.await.unwrap().unwrap();
    }
}

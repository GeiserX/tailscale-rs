//! Control RPC to submit a client audit log record over Noise (`POST /machine/audit-log`).
//!
//! Mirrors Go `controlclient.Direct.sendAuditLog` (`control/controlclient/direct.go:1930-1962`)
//! and `apiResponseError` retryability (`control/controlclient/errors.go:12-51`).

use core::time::Duration;
use std::fmt;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::{AuditLogRequest, ClientAuditAction};
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt, StatusCode};
use url::Url;

use crate::tokio::connect::ConnectionError;

const LOAD_BALANCER_HEADER_KEY: &str = "Ts-Lb";

/// Upper bound on a single `/machine/audit-log` RPC (fresh Noise connect + POST + response read).
pub const AUDIT_LOG_TIMEOUT: Duration = Duration::from_secs(30);

/// Non-retryable internal failure kinds for `/machine/audit-log`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AuditLogInternalErrorKind {
    /// Failed to build or parse the endpoint URL.
    Url,
    /// Failed to serialize the JSON request body.
    SerDe,
}

impl fmt::Display for AuditLogInternalErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditLogInternalErrorKind::Url => write!(f, "URL parsing error"),
            AuditLogInternalErrorKind::SerDe => write!(f, "serialization error"),
        }
    }
}

/// Errors from `POST /machine/audit-log` (Go `control/controlclient/errors.go:12-51`).
#[derive(Debug, thiserror::Error, Clone, Eq, PartialEq)]
pub enum AuditLogError {
    /// Noise connection could not be established (Go `errNoNoiseClient`, retryable).
    #[error("no noise client available for audit log")]
    NoNoiseClient,
    /// No node key is available yet (Go `errNoNodeKey`, retryable), or the node has another one than the
    /// caller expects.
    #[error("no node key available for audit log")]
    NoNodeKey,
    /// Transport/HTTP POST failure or timeout (Go `errHTTPPostFailure`, retryable).
    #[error("http failure sending audit log")]
    HttpPostFailure,
    /// Control returned a non-200 HTTP status (Go `errBadHTTPResponse`). Retryable for 429 and
    /// 500/502/503/504 (`control/controlclient/errors.go:40-51`).
    #[error("http error {status}: {body}")]
    BadHttpResponse {
        /// HTTP status code returned by control.
        status: u16,
        /// Response body text returned by control.
        body: String,
    },
    /// Non-retryable local error (URL or JSON serialization).
    #[error("audit log internal error: {0}")]
    Internal(AuditLogInternalErrorKind),
}

impl AuditLogError {
    /// Whether this error is transient and should be retried by the audit logger, matching Go
    /// `auditlog.IsRetryableError` (`ipn/auditlog/auditlog.go:70-77`) and
    /// `controlclient.apiResponseError` (`control/controlclient/errors.go:34-51`).
    pub fn is_retryable(&self) -> bool {
        match self {
            AuditLogError::NoNoiseClient
            | AuditLogError::NoNodeKey
            | AuditLogError::HttpPostFailure => true,
            AuditLogError::BadHttpResponse { status, .. } => {
                matches!(status, 429 | 500 | 502 | 503 | 504)
            }
            AuditLogError::Internal(_) => false,
        }
    }
}

impl From<url::ParseError> for AuditLogError {
    fn from(_: url::ParseError) -> Self {
        AuditLogError::Internal(AuditLogInternalErrorKind::Url)
    }
}

impl From<serde_json::Error> for AuditLogError {
    fn from(_: serde_json::Error) -> Self {
        AuditLogError::Internal(AuditLogInternalErrorKind::SerDe)
    }
}

impl From<ts_http_util::Error> for AuditLogError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::warn!(%error, "http error sending audit log");
        AuditLogError::HttpPostFailure
    }
}

impl From<ConnectionError> for AuditLogError {
    fn from(error: ConnectionError) -> Self {
        tracing::warn!(%error, "noise connection error sending audit log");
        AuditLogError::NoNoiseClient
    }
}

/// Submit one client audit log record to control (`POST /machine/audit-log`) over Noise
/// (Go `controlclient.Direct.sendAuditLog`, `control/controlclient/direct.go:1930-1962`).
///
/// Bounded by [`AUDIT_LOG_TIMEOUT`]; a timeout returns [`AuditLogError::HttpPostFailure`]
/// (retryable).
pub async fn send_audit_log(
    config: &crate::Config,
    node_keystate: &ts_keys::NodeState,
    action: ClientAuditAction,
    details: String,
    timestamp: Option<DateTime<Utc>>,
) -> Result<(), AuditLogError> {
    let control_url = &config.server_url;
    let deadline = tokio::time::Instant::now() + AUDIT_LOG_TIMEOUT;
    let rpc = async {
        let http2_conn = crate::tokio::connect(
            control_url,
            &node_keystate.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;
        send_audit_log_with(
            control_url,
            node_keystate,
            action,
            details,
            timestamp,
            &http2_conn,
            deadline,
        )
        .await
    };

    match tokio::time::timeout_at(deadline, rpc).await {
        Ok(res) => res,
        Err(_) => {
            tracing::warn!(timeout = ?AUDIT_LOG_TIMEOUT, "audit-log request timed out");
            Err(AuditLogError::HttpPostFailure)
        }
    }
}

/// Upper bound on error response body bytes read for diagnostics on non-200 replies.
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;
/// Upper bound on waiting for a non-200 error response body before returning the HTTP status
/// directly. Strictly smaller than [`AUDIT_LOG_TIMEOUT`] so a non-retryable 4xx whose body never
/// arrives still classifies as `BadHttpResponse` instead of timing out into retryable
/// `HttpPostFailure`.
const ERROR_BODY_TIMEOUT: Duration = Duration::from_secs(2);

/// Send `POST /machine/audit-log` over an already-established Noise HTTP/2 connection
/// (Go `control/controlclient/direct.go:1930-1962`, `control/ts2021/client.go:323-329`).
///
/// Mirrors Go's wire shape: sends `Content-Type: application/json`, leaves `Timestamp` out of
/// the wire request (`direct.go:1941-1946`), and judges HTTP `200 OK` by status before reading
/// any response body (`direct.go:1956-1961`). An error body is not read past `deadline`, so a caller
/// that gives up at `deadline` still gets a status that came just before it.
pub(crate) async fn send_audit_log_with(
    control_url: &Url,
    node_keystate: &ts_keys::NodeState,
    action: ClientAuditAction,
    details: String,
    _timestamp: Option<DateTime<Utc>>,
    http2_conn: &Http2<BytesBody>,
    deadline: tokio::time::Instant,
) -> Result<(), AuditLogError> {
    let node_public_key = node_keystate.node_keys.public;
    let req = AuditLogRequest {
        version: CapabilityVersion::CURRENT,
        node_key: node_public_key,
        action,
        details,
        // Go `Direct.sendAuditLog` (`direct.go:1941-1946`) omits Timestamp on the wire.
        timestamp: None,
    };

    let body = serde_json::to_string(&req)?;
    let url = control_url.join("/machine/audit-log")?;
    let resp = http2_conn
        .post(
            &url,
            [
                (
                    LOAD_BALANCER_HEADER_KEY.parse().unwrap(),
                    node_public_key.to_string().parse().unwrap(),
                ),
                (
                    "content-type".parse().unwrap(),
                    "application/json".parse().unwrap(),
                ),
            ],
            Bytes::from(body).into(),
        )
        .await?;
    let status = resp.status();
    // Judge by status first (`direct.go:1956-1961`): a 200 OK is accepted regardless of body
    // size, and a non-200 error status (such as 400) must stay `BadHttpResponse` even if the
    // error body is oversized, truncated, or never arrives.
    if status == StatusCode::OK {
        return Ok(());
    }
    let body_deadline = deadline.min(tokio::time::Instant::now() + ERROR_BODY_TIMEOUT);
    let resp_body = match tokio::time::timeout_at(
        body_deadline,
        resp.collect_bytes_limited(MAX_ERROR_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) | Err(_) => Bytes::new(),
    };
    check_audit_log_status(status, &resp_body)
}

/// Map control's HTTP status on `/machine/audit-log` matching Go `direct.go:1957-1961`: only HTTP
/// `200 OK` succeeds; everything else yields [`AuditLogError::BadHttpResponse`].
fn check_audit_log_status(status: StatusCode, body: &[u8]) -> Result<(), AuditLogError> {
    if status == StatusCode::OK {
        return Ok(());
    }
    let text = String::from_utf8_lossy(body).into_owned();
    Err(AuditLogError::BadHttpResponse {
        status: status.as_u16(),
        body: text,
    })
}

#[cfg(test)]
mod tests {
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn retryable_error_classification_matches_go_controlclient() {
        assert!(AuditLogError::NoNoiseClient.is_retryable());
        assert!(AuditLogError::NoNodeKey.is_retryable());
        assert!(AuditLogError::HttpPostFailure.is_retryable());
        for retryable_status in [429, 500, 502, 503, 504] {
            assert!(
                AuditLogError::BadHttpResponse {
                    status: retryable_status,
                    body: String::new(),
                }
                .is_retryable(),
                "status {retryable_status} must be retryable"
            );
        }
        for permanent_status in [400, 401, 403, 404, 422, 501] {
            assert!(
                !AuditLogError::BadHttpResponse {
                    status: permanent_status,
                    body: String::new(),
                }
                .is_retryable(),
                "status {permanent_status} must not be retryable"
            );
        }
        assert!(!AuditLogError::Internal(AuditLogInternalErrorKind::SerDe).is_retryable());
    }

    #[tokio::test]
    async fn send_audit_log_posts_json_to_machine_audit_log() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (tx, rx) = oneshot::channel::<(String, String, Option<String>, Bytes)>();
        let tx = std::sync::Arc::new(std::sync::Mutex::new(Some(tx)));

        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let tx = tx.clone();
                async move {
                    let method = req.method().to_string();
                    let path = req.uri().path().to_string();
                    let ct = req
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                    if let Some(ch) = tx.lock().unwrap().take() {
                        drop(ch.send((method, path, ct, bytes)));
                    }
                    Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::new())))
                }
            });
            drop(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(server_io), svc)
                    .await,
            );
        });

        let conn = ts_http_util::http2::connect(client_io).await.unwrap();
        let control = Url::parse("https://controlplane.example.com/").unwrap();
        let keys = ts_keys::NodeState::generate();

        send_audit_log_with(
            &control,
            &keys,
            ClientAuditAction::node_disconnect(),
            "maintenance".to_string(),
            DateTime::from_timestamp(1_700_000_000, 0),
            &conn,
            tokio::time::Instant::now() + AUDIT_LOG_TIMEOUT,
        )
        .await
        .unwrap();

        let (method, path, content_type, body) = rx.await.unwrap();
        assert_eq!(method, "POST");
        assert_eq!(path, "/machine/audit-log");
        assert_eq!(content_type.as_deref(), Some("application/json"));
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["Action"], "DISCONNECT_NODE");
        assert_eq!(json["Details"], "maintenance");
        assert_eq!(json["NodeKey"], keys.node_keys.public.to_string());
        assert!(
            json.get("Timestamp").is_none(),
            "Timestamp must be omitted on the wire as in Go direct.go:1941-1946"
        );
    }

    #[tokio::test]
    async fn status_judged_before_body_read_for_200_and_400() {
        let oversized = Bytes::from(vec![b'x'; MAX_ERROR_BODY_BYTES + 2048]);
        for (status_code, expect_ok) in [(StatusCode::OK, true), (StatusCode::BAD_REQUEST, false)] {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let body_clone = oversized.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let body = body_clone.clone();
                    async move {
                        let resp = Response::builder()
                            .status(status_code)
                            .body(Full::new(body))
                            .unwrap();
                        Ok::<_, hyper::Error>(resp)
                    }
                });
                drop(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(server_io), svc)
                        .await,
                );
            });

            let conn = ts_http_util::http2::connect(client_io).await.unwrap();
            let control = Url::parse("https://controlplane.example.com/").unwrap();
            let keys = ts_keys::NodeState::generate();
            let res = send_audit_log_with(
                &control,
                &keys,
                ClientAuditAction::node_disconnect(),
                "reason".to_string(),
                None,
                &conn,
                tokio::time::Instant::now() + AUDIT_LOG_TIMEOUT,
            )
            .await;
            if expect_ok {
                assert_eq!(res, Ok(()), "200 OK with large body must succeed");
            } else {
                assert!(
                    matches!(res, Err(AuditLogError::BadHttpResponse { status: 400, .. })),
                    "400 with oversized body must be non-retryable BadHttpResponse, got {res:?}"
                );
                assert!(!res.unwrap_err().is_retryable());
            }
        }
    }

    #[tokio::test]
    async fn hanging_400_body_stays_non_retryable() {
        struct NeverBody;
        impl hyper::body::Body for NeverBody {
            type Data = Bytes;
            type Error = std::convert::Infallible;

            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>>
            {
                std::task::Poll::Pending
            }
        }

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let svc = service_fn(async move |_req: Request<Incoming>| {
                let resp = Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(NeverBody)
                    .unwrap();
                Ok::<_, hyper::Error>(resp)
            });
            drop(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(server_io), svc)
                    .await,
            );
        });

        let conn = ts_http_util::http2::connect(client_io).await.unwrap();
        let control = Url::parse("https://controlplane.example.com/").unwrap();
        let keys = ts_keys::NodeState::generate();
        // As in `send_audit_log`: the caller stops at the same deadline.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let send = send_audit_log_with(
            &control,
            &keys,
            ClientAuditAction::node_disconnect(),
            "reason".to_string(),
            None,
            &conn,
            deadline,
        );
        let res = tokio::time::timeout_at(deadline, send)
            .await
            .expect("the status comes before the deadline");
        assert!(
            matches!(res, Err(AuditLogError::BadHttpResponse { status: 400, .. })),
            "400 whose body never arrives must stay BadHttpResponse(400), got {res:?}"
        );
        assert!(!res.unwrap_err().is_retryable());
    }
}

//! Workload-identity-federation (WIF) + OAuth-client auth-key bootstrap.
//!
//! Resolves an effective pre-auth key from OAuth-client credentials or ambient workload-identity
//! federation *before* node registration. Faithfully ports Go Tailscale's
//! `feature/oauthkey` + `feature/identityfederation` (+ `wif`): given an OAuth client secret or a
//! WIF client ID plus an OIDC ID token (or an audience to fetch one for), it exchanges those for a
//! short-lived API access token and then mints a fresh tailnet auth key via the public Tailscale
//! API.
//!
//! This is **SaaS-only**: a self-hosted control plane does not implement the
//! `/api/v2/oauth/token`, `/api/v2/oauth/token-exchange`, or `/api/v2/tailnet/-/keys` endpoints
//! (tracked upstream as a closed-unimplemented issue). The whole subsystem therefore lives behind the
//! off-by-default `identity-federation` cargo feature, mirroring Go's optional `feature/`
//! blank-import gating.
//!
//! ## Resolution precedence (Go `tsnet.go resolveAuthKey`)
//!
//! 1. An `auth_key` beginning with `tskey-client-` is itself an OAuth client secret → OAuth path.
//! 2. Else a non-empty `client_secret`: one beginning with `tskey-client-` → OAuth path with that
//!    secret; any other value is returned unchanged as the auth key.
//! 3. Else a `client_id` set (with an ID token or an audience) → WIF token-exchange path.
//! 4. Else the `auth_key` is returned unchanged (a plain pre-auth key, or `None`).
//!
//! All HTTP is done over the crate's existing `ts_http_util` substrate (ring-based TLS via
//! `ts_tls_util`); no new TLS/HTTP/AWS-SDK dependencies are introduced.
//!
//! ## Trust note
//!
//! The OAuth client secret string may carry a `?baseURL=` query that redirects the token-mint and
//! CreateKey calls to that host — so the secret and the minted auth key are sent there. This matches
//! Go's behavior, and the secret is the operator's own credential, so it is a self-directed choice
//! rather than an injection vector. Still: treat the OAuth secret / `client_secret` config value as
//! **fully operator-trusted input** — never accept it from a less-trusted source, since a hostile
//! `baseURL` would exfiltrate the credential and the minted key to an attacker-chosen host.

use core::time::Duration;

use bytes::Bytes;
use rand::RngExt as _;
use ts_http_util::{BytesBody, ClientExt, ResponseExt, StatusCode};
use url::Url;

/// Per-attempt HTTP timeout for WIF JWT token-exchange requests only (Go
/// `feature/identityfederation/identityfederation.go:130`: `http.Client{Timeout: 10 * time.Second}`;
/// Go's OAuth client-credentials flow `feature/oauthkey/oauthkey.go:53-63` sets no timeout).
const WIF_TOKEN_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Initial exponential backoff delay for transient auth-exchange retries (Go
/// `util/authretry/authretry.go:26`: `backoff.WithInitialBackoff(1*time.Second)`).
const RETRY_INITIAL_BACKOFF: Duration = Duration::from_secs(1);

/// Maximum exponential backoff delay for transient auth-exchange retries (Go
/// `util/authretry/authretry.go:26`: `30*time.Second`).
const RETRY_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Prefix that marks a secret/client-id string as an OAuth client credential (Go `oauthkey`).
const OAUTH_CLIENT_PREFIX: &str = "tskey-client-";

/// Default Tailscale API base URL used by the OAuth-client and CreateKey paths (Go default).
const DEFAULT_API_BASE_URL: &str = "https://api.tailscale.com";

/// GCP instance-metadata server host (Go `identityfederation` GCP detector).
const GCP_METADATA_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";

/// Errors resolving an auth key via OAuth-client credentials or workload-identity federation.
#[derive(Debug, thiserror::Error)]
pub enum WifError {
    /// A WIF input combination that is structurally invalid (mirrors Go's verbatim messages).
    #[error("{0}")]
    Validation(String),

    /// An HTTP request failed to send, returned a non-2xx status, or its body could not be read.
    #[error("http error in workload-identity request: {0}")]
    Http(String),

    /// No ambient workload identity (GitHub Actions / GCP / AWS) could be detected to mint a token.
    #[error("no ambient workload identity available to obtain an ID token")]
    NoAmbientIdentity,

    /// A response body could not be parsed (bad JSON, missing field, or invalid UTF-8).
    #[error("failed to parse response: {0}")]
    Parse(String),
}

impl From<ts_http_util::Error> for WifError {
    fn from(error: ts_http_util::Error) -> Self {
        WifError::Http(error.to_string())
    }
}

impl From<url::ParseError> for WifError {
    fn from(error: url::ParseError) -> Self {
        WifError::Http(format!("bad URL: {error}"))
    }
}

/// Inputs for resolving an auth key (Go `tsnet.Server` WIF fields +
/// `cmd/tailscale/cli/up.go:107` `--auth-exchange-attempts`).
///
/// `Debug` hides the keys, the secret and the token. The client ID is hidden too, because it can
/// hold a `tskey-client-...` value.
#[derive(Clone)]
pub struct WifConfig {
    /// An explicit auth key. If it begins with `tskey-client-` it is treated as an OAuth client
    /// secret; otherwise it is returned unchanged as a plain pre-auth key.
    pub auth_key: Option<String>,
    /// OAuth/WIF client ID (itself a `tskey-client-...` string for the WIF path).
    pub client_id: Option<String>,
    /// OAuth client secret (a `tskey-client-...` string for the OAuth path). Used only when
    /// `auth_key` is empty; a value without the `tskey-client-` prefix is used as the auth key
    /// itself, as in Go.
    pub client_secret: Option<String>,
    /// A pre-obtained OIDC ID token (JWT) for the WIF path.
    pub id_token: Option<String>,
    /// An audience to mint an ambient OIDC ID token for, when `id_token` is not supplied.
    pub audience: Option<String>,
    /// Tags applied to the minted auth key. Required non-empty for the OAuth/WIF CreateKey call.
    pub tags: Vec<String>,
    /// Maximum number of attempts to acquire an OAuth or workload-identity-federation access token
    /// (Go `cmd/tailscale/cli/up.go:107`, `util/authretry/authretry.go:20-66`). Values `> 1` retry
    /// token exchange on transient errors (HTTP 5xx or per-attempt deadline exceeded) with
    /// quadratic backoff (`min(n² s, 30 s)` with 0.5–1.5x jitter). Values `<= 1` (including `0`)
    /// make a single attempt. Defaults to `1`.
    pub auth_exchange_attempts: u32,
}

impl core::fmt::Debug for WifConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hidden = |value: &Option<String>| value.as_ref().map(|_| "<redacted>");
        f.debug_struct("WifConfig")
            .field("auth_key", &hidden(&self.auth_key))
            .field("client_id", &hidden(&self.client_id))
            .field("client_secret", &hidden(&self.client_secret))
            .field("id_token", &hidden(&self.id_token))
            .field("audience", &self.audience)
            .field("tags", &self.tags)
            .field("auth_exchange_attempts", &self.auth_exchange_attempts)
            .finish()
    }
}

impl Default for WifConfig {
    fn default() -> Self {
        Self {
            auth_key: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            tags: Vec::new(),
            auth_exchange_attempts: 1,
        }
    }
}

/// A parsed OAuth client secret / client ID: the bare `tskey-client-...` value plus the
/// query-string options that follow it.
///
/// `Debug` is hand-written to redact `stripped`: it holds a live `tskey-client-...` bearer secret,
/// and a derived `Debug` would print it verbatim into any log/trace/panic that formats this struct.
/// The non-secret options are still shown for debuggability.
#[derive(Clone, PartialEq, Eq)]
struct OAuthSecret {
    /// The `tskey-client-...` value with any `?...` query stripped.
    stripped: String,
    /// Whether the minted key should be ephemeral (default `true`).
    ephemeral: bool,
    /// Whether the minted key should be pre-authorized (default `false`).
    preauthorized: bool,
    /// Optional API base URL override (default [`DEFAULT_API_BASE_URL`]).
    base_url: String,
}

impl core::fmt::Debug for OAuthSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OAuthSecret")
            .field("stripped", &"<redacted>")
            .field("ephemeral", &self.ephemeral)
            .field("preauthorized", &self.preauthorized)
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl OAuthSecret {
    /// Parse a `tskey-client-XXXX[?ephemeral=BOOL&preauthorized=BOOL&baseURL=URL]` string.
    ///
    /// Pure (no I/O). Defaults: `ephemeral=true`, `preauthorized=false`,
    /// `base_url=https://api.tailscale.com`. The query string is stripped from `stripped`.
    fn parse(secret: &str) -> Self {
        let (value, query) = match secret.split_once('?') {
            Some((v, q)) => (v, Some(q)),
            None => (secret, None),
        };

        let mut ephemeral = true;
        let mut preauthorized = false;
        let mut base_url = DEFAULT_API_BASE_URL.to_string();

        if let Some(query) = query {
            for (key, val) in url::form_urlencoded::parse(query.as_bytes()) {
                match key.as_ref() {
                    "ephemeral" => ephemeral = val == "true",
                    "preauthorized" => preauthorized = val == "true",
                    "baseURL" if !val.is_empty() => base_url = val.into_owned(),
                    _ => {}
                }
            }
        }

        OAuthSecret {
            stripped: value.to_string(),
            ephemeral,
            preauthorized,
            base_url,
        }
    }
}

/// Validate the workload-identity-federation input combination (Go, verbatim error conditions).
///
/// Pure (no I/O). Assumes a `client_id` is present (the WIF path). Returns the four Go error
/// strings for the invalid combinations, `Ok(())` otherwise.
fn validate_wif(id_token: Option<&str>, audience: Option<&str>) -> Result<(), WifError> {
    let has_id_token = id_token.is_some();
    let has_audience = audience.is_some();

    if !has_id_token && !has_audience {
        return Err(WifError::Validation(
            "client ID for workload identity federation found, but ID token and audience are empty"
                .to_string(),
        ));
    }
    if has_id_token && has_audience {
        return Err(WifError::Validation(
            "only one of ID token and audience should be set for workload identity federation"
                .to_string(),
        ));
    }
    Ok(())
}

/// Validate WIF inputs when a `client_id` is *not* present but an `id_token`/`audience` is
/// (Go: the dangling-field error conditions).
fn validate_wif_no_client_id(
    id_token: Option<&str>,
    audience: Option<&str>,
) -> Result<(), WifError> {
    if id_token.is_some() {
        return Err(WifError::Validation(
            "ID token for workload identity federation found, but client ID is empty".to_string(),
        ));
    }
    if audience.is_some() {
        return Err(WifError::Validation(
            "audience for workload identity federation found, but client ID is empty".to_string(),
        ));
    }
    Ok(())
}

/// Build the `client_credentials` token-request form body (Go OAuth path).
///
/// Pure (no I/O). Produces `grant_type=client_credentials&client_id=some-client-id&client_secret=…`.
fn client_credentials_body(stripped_secret: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("client_id", "some-client-id")
        .append_pair("client_secret", stripped_secret)
        .finish()
}

/// Build the WIF `token-exchange` form body (Go's BESPOKE form — NOT RFC 8693).
///
/// Pure (no I/O). Produces `grant_type=authorization_code&code=&client_id=…&jwt=<idToken>`.
fn token_exchange_body(stripped_client_id: &str, id_token: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", "")
        .append_pair("client_id", stripped_client_id)
        .append_pair("jwt", id_token)
        .finish()
}

/// Build the CreateKey JSON request body (Go `client/tailscale/keys.go`).
///
/// Pure (no I/O). Serializes the exact
/// `{"capabilities":{"devices":{"create":{...}}}}` shape.
fn create_key_body(ephemeral: bool, preauthorized: bool, tags: &[String]) -> String {
    let create = serde_json::json!({
        "reusable": false,
        "ephemeral": ephemeral,
        "preauthorized": preauthorized,
        "tags": tags,
    });
    let body = serde_json::json!({
        "capabilities": { "devices": { "create": create } }
    });
    // Serialization of a `serde_json::Value` cannot fail.
    body.to_string()
}

/// Extract the `access_token` field from an OAuth/token-exchange response body.
///
/// Pure (no I/O).
fn parse_token_response(body: &[u8]) -> Result<String, WifError> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| WifError::Parse(format!("token response JSON: {e}")))?;
    value
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| WifError::Parse("token response missing access_token".to_string()))
}

/// Extract the `key` field from a CreateKey response body.
///
/// Pure (no I/O).
fn parse_create_key_response(body: &[u8]) -> Result<String, WifError> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| WifError::Parse(format!("create-key response JSON: {e}")))?;
    value
        .get("key")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| WifError::Parse("create-key response missing key".to_string()))
}

/// Extract the GitHub Actions OIDC token (`value` field) from its token-request response body.
///
/// Pure (no I/O).
fn parse_github_token(body: &[u8]) -> Result<String, WifError> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| WifError::Parse(format!("github oidc JSON: {e}")))?;
    value
        .get("value")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| WifError::Parse("github oidc response missing value".to_string()))
}

/// An error from a single token-exchange attempt, tagged with whether Go's `isRetriableError`
/// (`util/authretry/authretry.go:50-66`) considers it transient.
struct ExchangeAttemptError {
    err: WifError,
    transient: bool,
}

impl ExchangeAttemptError {
    fn permanent(err: WifError) -> Self {
        Self {
            err,
            transient: false,
        }
    }

    fn transient(err: WifError) -> Self {
        Self {
            err,
            transient: true,
        }
    }

    fn from_http(err: ts_http_util::Error) -> Self {
        // Go `util/authretry/authretry.go:50-66` retries only deadlines and upstream 5xx, not
        // generic I/O or TLS errors. A dial that ran out of time counts as a deadline, because
        // the error of Go's dialer is a `context.DeadlineExceeded` (`net/net.go`, `timeoutError`).
        Self {
            transient: err == ts_http_util::Error::Timeout,
            err: WifError::from(err),
        }
    }
}

/// Check HTTP status for a token-exchange response, marking 5xx responses transient and 4xx
/// responses permanent (Go `util/authretry/authretry.go:50-66`). Never includes the response body
/// in the error so echoed credentials cannot leak into logs or error strings.
fn check_exchange_status(status: StatusCode, body: Bytes) -> Result<Bytes, ExchangeAttemptError> {
    match check_status(status, body) {
        Ok(body) => Ok(body),
        Err(err) => Err(ExchangeAttemptError {
            err,
            transient: status.is_server_error(),
        }),
    }
}

/// Compute the jittered quadratic backoff delay before retry `retry_index` (0-based, so Go's
/// 1-based failure count `n = retry_index + 1`), matching Go `util/backoff/backoff.go:82-92`
/// (`min(n² * 1s, 30s)` randomized in `[0.5 * d, 1.5 * d]`).
fn retry_backoff_delay(retry_index: u32) -> Duration {
    let n = u64::from(retry_index).saturating_add(1);
    let base = RETRY_INITIAL_BACKOFF
        .saturating_mul(u32::try_from(n.saturating_mul(n)).unwrap_or(u32::MAX))
        .min(RETRY_MAX_BACKOFF);
    let half_nanos = u64::try_from((base / 2).as_nanos()).unwrap_or(0);
    let span_nanos = u64::try_from(base.as_nanos()).unwrap_or(0);
    Duration::from_nanos(half_nanos + rand::rng().random_range(0..=span_nanos))
}

/// Run `op` up to `attempts.max(1)` times, retrying only transient errors with Go's quadratic
/// backoff (`util/authretry/authretry.go:20-44`, `util/backoff/backoff.go:82-92`). Values `<= 1`
/// call `op` once and never sleep.
async fn retry_on_transient_failure<T, F, Fut>(
    name: &'static str,
    attempts: u32,
    mut op: F,
) -> Result<T, WifError>
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = Result<T, ExchangeAttemptError>>,
{
    let attempts = attempts.max(1);
    let mut attempt = 0u32;
    loop {
        match op().await {
            Ok(val) => return Ok(val),
            Err(ExchangeAttemptError { err, transient }) => {
                if attempt + 1 >= attempts || !transient {
                    return Err(err);
                }
                let delay = retry_backoff_delay(attempt);
                tracing::warn!(
                    operation = name,
                    attempt = attempt + 1,
                    max_attempts = attempts,
                    ?delay,
                    error = %err,
                    "transient auth-exchange error, retrying"
                );
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
        }
    }
}

/// Apply an optional per-attempt deadline to a token-exchange attempt, classifying a timeout as
/// transient (`context.DeadlineExceeded`, Go `util/authretry/authretry.go:57-59`). `None` imposes
/// no deadline (matching Go's OAuth path, `feature/oauthkey/oauthkey.go:53-63`).
async fn run_with_optional_timeout<F>(
    timeout: Option<Duration>,
    send: F,
) -> Result<Bytes, ExchangeAttemptError>
where
    F: core::future::Future<Output = Result<Bytes, ExchangeAttemptError>>,
{
    match timeout {
        Some(limit) => tokio::time::timeout(limit, send).await.unwrap_or_else(|_| {
            Err(ExchangeAttemptError::transient(WifError::Http(format!(
                "token exchange timed out after {limit:?}"
            ))))
        }),
        None => send.await,
    }
}

/// A connection to the API.
type Api = ts_http_util::Http1<BytesBody>;

/// Connect to `url`. The two paths take this step as an argument, so their tests run without TLS.
async fn connect_api(url: Url) -> Result<Api, ts_http_util::Error> {
    ts_http_util::http1::connect_tls(&url).await
}

/// POST a token-exchange form body to `url` over TLS with an optional per-attempt timeout,
/// classifying only upstream 5xx statuses and per-attempt deadlines as transient (Go
/// `authretry.go:50-66`).
async fn post_token_exchange<C: core::future::Future<Output = Result<Api, ts_http_util::Error>>>(
    url: &Url,
    body: &str,
    timeout: Option<Duration>,
    connect: impl Fn(Url) -> C,
) -> Result<Bytes, ExchangeAttemptError> {
    let send = async {
        let client = connect(url.clone())
            .await
            .map_err(ExchangeAttemptError::from_http)?;
        let headers = [(
            ts_http_util::HeaderName::from_static("content-type"),
            ts_http_util::HeaderValue::from_static("application/x-www-form-urlencoded"),
        )];
        let response = client
            .post(url, headers, Bytes::from(body.to_owned()).into())
            .await
            .map_err(ExchangeAttemptError::from_http)?;
        // The status alone decides on a retry, also when the error body cannot be read.
        check_exchange_status(response.status(), Bytes::new())?;
        response
            .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
            .await
            .map_err(ExchangeAttemptError::from_http)
    };

    run_with_optional_timeout(timeout, send).await
}

/// Map a non-2xx `status` to [`WifError::Http`] without copying the response body (which may echo
/// credentials), else return the body bytes unchanged.
///
/// Pure (no I/O): the body is already collected by the caller, keeping this off the generic
/// `Incoming` response type that `ts_http_util` does not re-export.
fn check_status(status: StatusCode, body: Bytes) -> Result<Bytes, WifError> {
    if !status.is_success() {
        return Err(WifError::Http(format!("status {status}")));
    }
    Ok(body)
}

/// Like [`check_status`], with the API's own `message` in the error, as Go reports it
/// (`client/tailscale/keys.go:112-113`): it says why control refused the key, such as a tag that
/// is not allowed. The token exchange must not use this, because its errors can echo credentials.
fn check_api_status(status: StatusCode, body: Bytes) -> Result<Bytes, WifError> {
    const MAX_MESSAGE: usize = 512;
    if status.is_success() {
        return Ok(body);
    }
    let value = serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default();
    let message = value.get("message").and_then(serde_json::Value::as_str);
    Err(WifError::Http(match message {
        Some(message) => format!(
            "status {status}: {}",
            message.chars().take(MAX_MESSAGE).collect::<String>()
        ),
        None => format!("status {status}"),
    }))
}

/// Mint a tailnet auth key via the public API using a bearer `access_token` (Go CreateKey).
async fn create_key<C: core::future::Future<Output = Result<Api, ts_http_util::Error>>>(
    base_url: &str,
    access_token: String,
    ephemeral: bool,
    preauthorized: bool,
    tags: &[String],
    connect: impl Fn(Url) -> C,
) -> Result<String, WifError> {
    let url = Url::parse(base_url)?.join("/api/v2/tailnet/-/keys")?;
    let body = create_key_body(ephemeral, preauthorized, tags);

    let client = connect(url.clone()).await?;
    let headers = [
        (
            ts_http_util::HeaderName::from_static("authorization"),
            ts_http_util::HeaderValue::from_str(&format!("Bearer {access_token}"))
                .map_err(|e| WifError::Http(format!("bad authorization header: {e}")))?,
        ),
        (
            ts_http_util::HeaderName::from_static("content-type"),
            ts_http_util::HeaderValue::from_static("application/json"),
        ),
    ];
    let response = client.post(&url, headers, Bytes::from(body).into()).await?;
    let status = response.status();
    let body = response
        .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
        .await?;
    let body = check_api_status(status, body)?;
    parse_create_key_response(&body)
}

/// OAuth-client path (Go `feature/oauthkey/oauthkey.go:59-63,87-99`): exchange the client secret
/// for an access token (retrying transient failures up to `attempts`), then mint an auth key once.
async fn resolve_oauth_client<
    C: core::future::Future<Output = Result<Api, ts_http_util::Error>>,
>(
    secret: &OAuthSecret,
    tags: &[String],
    attempts: u32,
    connect: impl Fn(Url) -> C,
) -> Result<String, WifError> {
    let token_url = Url::parse(&secret.base_url)?.join("/api/v2/oauth/token")?;
    let body = client_credentials_body(&secret.stripped);
    resolve_oauth_client_with(
        attempts,
        // Go `feature/oauthkey/oauthkey.go:53-63` sets no 10 s timeout on OAuth token fetches.
        || post_token_exchange(&token_url, &body, None, &connect),
        |access_token| {
            create_key(
                &secret.base_url,
                access_token,
                secret.ephemeral,
                secret.preauthorized,
                tags,
                &connect,
            )
        },
    )
    .await
}

async fn resolve_oauth_client_with<E, EFut, C, CFut>(
    attempts: u32,
    mut exchange: E,
    mint_key: C,
) -> Result<String, WifError>
where
    E: FnMut() -> EFut,
    EFut: core::future::Future<Output = Result<Bytes, ExchangeAttemptError>>,
    C: FnOnce(String) -> CFut,
    CFut: core::future::Future<Output = Result<String, WifError>>,
{
    let access_token = retry_on_transient_failure("oauth-token", attempts, || {
        let fut = exchange();
        async move {
            let resp = fut.await?;
            parse_token_response(&resp).map_err(ExchangeAttemptError::permanent)
        }
    })
    .await?;
    mint_key(access_token).await
}

/// Obtain an ambient OIDC ID token for `audience` by detecting the workload environment
/// (GitHub Actions → GCP → AWS), mirroring Go's `feature/identityfederation` detectors.
async fn obtain_ambient_id_token(audience: &str) -> Result<String, WifError> {
    // GitHub Actions.
    if let (Ok(request_url), Ok(request_token)) = (
        std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL"),
        std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
    ) {
        let mut url = Url::parse(&request_url)?;
        url.query_pairs_mut().append_pair("audience", audience);
        let client = ts_http_util::http1::connect_tls::<BytesBody>(&url).await?;
        let headers = [
            (
                ts_http_util::HeaderName::from_static("authorization"),
                ts_http_util::HeaderValue::from_str(&format!("Bearer {request_token}"))
                    .map_err(|e| WifError::Http(format!("bad authorization header: {e}")))?,
            ),
            (
                ts_http_util::HeaderName::from_static("accept"),
                ts_http_util::HeaderValue::from_static("application/json"),
            ),
        ];
        let response = client.get(&url, headers).await?;
        let status = response.status();
        let body = response
            .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
            .await?;
        let body = check_status(status, body)?;
        return parse_github_token(&body);
    }

    // GCP instance metadata server.
    if let Ok(token) = obtain_gcp_id_token(audience).await {
        return Ok(token);
    }

    // AWS: read the OIDC JWT from the web-identity token file.
    if let Ok(path) = std::env::var("AWS_WEB_IDENTITY_TOKEN_FILE") {
        let token = tokio::fs::read_to_string(&path)
            .await
            .map_err(|e| WifError::Http(format!("reading AWS_WEB_IDENTITY_TOKEN_FILE: {e}")))?;
        return Ok(token.trim().to_string());
    }

    Err(WifError::NoAmbientIdentity)
}

/// GCP detector: `GET` the instance-metadata identity endpoint; the response body is the raw JWT.
async fn obtain_gcp_id_token(audience: &str) -> Result<String, WifError> {
    let mut url = Url::parse(GCP_METADATA_URL)?;
    url.query_pairs_mut()
        .append_pair("audience", audience)
        .append_pair("format", "full");
    let client = ts_http_util::http1::connect_tcp::<BytesBody>(&url).await?;
    let headers = [(
        ts_http_util::HeaderName::from_static("metadata-flavor"),
        ts_http_util::HeaderValue::from_static("Google"),
    )];
    let response = client.get(&url, headers).await?;
    let status = response.status();
    let body = response
        .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
        .await?;
    let body = check_status(status, body)?;
    let token = core::str::from_utf8(&body)
        .map_err(|e| WifError::Parse(format!("gcp id token utf8: {e}")))?;
    Ok(token.trim().to_string())
}

/// WIF path (Go `feature/identityfederation/identityfederation.go:62-68`): obtain/accept an ID
/// token, exchange it for an access token at the control server (retrying transient failures up to
/// `attempts`), then mint an auth key once.
async fn resolve_wif<C: core::future::Future<Output = Result<Api, ts_http_util::Error>>>(
    client_id: &OAuthSecret,
    id_token: Option<&str>,
    audience: Option<&str>,
    control_url: &Url,
    tags: &[String],
    attempts: u32,
    connect: impl Fn(Url) -> C,
) -> Result<String, WifError> {
    let id_token = match id_token {
        Some(t) => t.to_string(),
        None => {
            // Validation guarantees `audience` is Some here.
            let audience = audience.expect("validation ensures audience is present");
            obtain_ambient_id_token(audience).await?
        }
    };

    let exchange_url = control_url.join("/api/v2/oauth/token-exchange")?;
    let body = token_exchange_body(&client_id.stripped, &id_token);
    let base_url = control_url.as_str().trim_end_matches('/');
    resolve_wif_with(
        attempts,
        // Go `feature/identityfederation/identityfederation.go:130` sets a 10 s client timeout.
        || {
            let limit = Some(WIF_TOKEN_EXCHANGE_TIMEOUT);
            post_token_exchange(&exchange_url, &body, limit, &connect)
        },
        |access_token| {
            create_key(
                base_url,
                access_token,
                client_id.ephemeral,
                client_id.preauthorized,
                tags,
                &connect,
            )
        },
    )
    .await
}

async fn resolve_wif_with<E, EFut, C, CFut>(
    attempts: u32,
    mut exchange: E,
    mint_key: C,
) -> Result<String, WifError>
where
    E: FnMut() -> EFut,
    EFut: core::future::Future<Output = Result<Bytes, ExchangeAttemptError>>,
    C: FnOnce(String) -> CFut,
    CFut: core::future::Future<Output = Result<String, WifError>>,
{
    let access_token = retry_on_transient_failure("exchange-jwt", attempts, || {
        let fut = exchange();
        async move {
            let resp = fut.await?;
            parse_token_response(&resp).map_err(ExchangeAttemptError::permanent)
        }
    })
    .await?;
    mint_key(access_token).await
}

/// Resolve the effective pre-auth key, performing the OAuth-client or WIF exchange if configured.
///
/// Returns `Ok(Some(authkey))` when an exchange produced (or an explicit key was given) a key,
/// `Ok(None)` when no credentials were supplied (caller proceeds keyless), or `Err` on
/// validation/HTTP failure. `control_url` is the configured control-server base used for the WIF
/// token-exchange and CreateKey calls.
///
/// Precedence faithfully mirrors Go `tsnet/tsnet.go:1082-1134` (`resolveAuthKey`):
/// 1. A non-empty `auth_key`: if it starts with `tskey-client-`, exchange it as an OAuth client
///    secret; otherwise return it unchanged without consulting `client_secret` or WIF fields.
/// 2. Else a non-empty `client_secret`: if it starts with `tskey-client-`, exchange it as the
///    OAuth secret; otherwise return it unchanged as the auth key, as Go's OAuth hook does.
/// 3. Else a set `client_id` selects the WIF token-exchange path (and dangling `id_token` /
///    `audience` without `client_id` fails validation).
/// 4. Else return `cfg.auth_key` unchanged (`None` or empty).
pub async fn resolve_auth_key(
    cfg: &WifConfig,
    control_url: &Url,
) -> Result<Option<String>, WifError> {
    // 1. Non-empty auth_key takes precedence over client_secret and WIF
    // (Go tsnet/tsnet.go:1083-1104).
    if let Some(auth_key) = cfg.auth_key.as_deref().filter(|k| !k.is_empty()) {
        if auth_key.starts_with(OAUTH_CLIENT_PREFIX) {
            let secret = OAuthSecret::parse(auth_key);
            return resolve_oauth_client(
                &secret,
                &cfg.tags,
                cfg.auth_exchange_attempts,
                connect_api,
            )
            .await
            .map(Some);
        }
        return Ok(Some(auth_key.to_owned()));
    }

    // 2. A non-empty client_secret takes the auth key's place (Go tsnet/tsnet.go:1089-1096): a
    // `tskey-client-` secret is exchanged, and any other value is returned unchanged as the auth
    // key (Go feature/oauthkey/oauthkey.go:40-43), so WIF is not consulted.
    if let Some(client_secret) = cfg.client_secret.as_deref().filter(|s| !s.is_empty()) {
        if client_secret.starts_with(OAUTH_CLIENT_PREFIX) {
            let secret = OAuthSecret::parse(client_secret);
            return resolve_oauth_client(
                &secret,
                &cfg.tags,
                cfg.auth_exchange_attempts,
                connect_api,
            )
            .await
            .map(Some);
        }
        return Ok(Some(client_secret.to_owned()));
    }

    // 3. client_id selects the WIF token-exchange path.
    if let Some(client_id) = cfg.client_id.as_deref() {
        validate_wif(cfg.id_token.as_deref(), cfg.audience.as_deref())?;
        // `base_url` from the client_id's `?baseURL=` query is intentionally unused on the WIF path:
        // the WIF token-exchange + CreateKey go to the configured control server (`control_url`).
        // Only the OAuth-client-secret path honors `?baseURL=`.
        let parsed = OAuthSecret::parse(client_id);
        let key = resolve_wif(
            &parsed,
            cfg.id_token.as_deref(),
            cfg.audience.as_deref(),
            control_url,
            &cfg.tags,
            cfg.auth_exchange_attempts,
            connect_api,
        )
        .await?;
        return Ok(Some(key));
    }

    // No client_id: a dangling id_token/audience is an error (Go).
    validate_wif_no_client_id(cfg.id_token.as_deref(), cfg.audience.as_deref())?;

    // 4. Return the (plain pre-auth key or None) unchanged; no exchange.
    Ok(cfg.auth_key.clone())
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, future::Ready, sync::Mutex};

    use futures_util::FutureExt as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use ts_http_util::Error;

    use super::*;

    #[test]
    fn debug_of_the_config_shows_no_secret() {
        let secret = |name: &str| Some(format!("hidden-{name}"));
        let config = WifConfig {
            auth_key: secret("auth-key"),
            client_id: secret("client-id"),
            client_secret: secret("client-secret"),
            id_token: secret("id-token"),
            audience: Some("the audience".into()),
            tags: vec!["tag:ci".into()],
            auth_exchange_attempts: 3,
        };
        for shown in [format!("{config:?}"), format!("{config:#?}")] {
            assert!(!shown.contains("hidden-"), "{shown}");
            assert_eq!(shown.matches("<redacted>").count(), 4, "{shown}");
            assert!(shown.contains("the audience") && shown.contains("tag:ci"));
        }
        assert!(format!("{:?}", WifConfig::default()).contains("auth_key: None"));
    }

    // --- OAuth secret parsing ---

    #[test]
    fn parse_oauth_secret_with_query() {
        let s = OAuthSecret::parse("tskey-client-abc?ephemeral=false&preauthorized=true");
        assert_eq!(s.stripped, "tskey-client-abc");
        assert!(!s.ephemeral);
        assert!(s.preauthorized);
        assert_eq!(s.base_url, DEFAULT_API_BASE_URL);
    }

    #[test]
    fn parse_oauth_secret_defaults() {
        let s = OAuthSecret::parse("tskey-client-xyz");
        assert_eq!(s.stripped, "tskey-client-xyz");
        assert!(s.ephemeral);
        assert!(!s.preauthorized);
        assert_eq!(s.base_url, DEFAULT_API_BASE_URL);
    }

    #[test]
    fn parse_oauth_secret_base_url_override() {
        let s = OAuthSecret::parse("tskey-client-abc?baseURL=https://example.com");
        assert_eq!(s.stripped, "tskey-client-abc");
        assert_eq!(s.base_url, "https://example.com");
    }

    // --- WIF validation (the 4 Go error conditions + valid cases) ---

    #[test]
    fn wif_validation_both_empty_errors() {
        let err = validate_wif(None, None).unwrap_err();
        assert!(matches!(err, WifError::Validation(m)
            if m == "client ID for workload identity federation found, but ID token and audience are empty"));
    }

    #[test]
    fn wif_validation_both_set_errors() {
        let err = validate_wif(Some("jwt"), Some("aud")).unwrap_err();
        assert!(matches!(err, WifError::Validation(m)
            if m == "only one of ID token and audience should be set for workload identity federation"));
    }

    #[test]
    fn wif_validation_id_token_only_passes() {
        validate_wif(Some("jwt"), None).unwrap();
    }

    #[test]
    fn wif_validation_audience_only_passes() {
        validate_wif(None, Some("aud")).unwrap();
    }

    #[test]
    fn wif_validation_no_client_id_with_id_token_errors() {
        let err = validate_wif_no_client_id(Some("jwt"), None).unwrap_err();
        assert!(matches!(err, WifError::Validation(m)
            if m == "ID token for workload identity federation found, but client ID is empty"));
    }

    #[test]
    fn wif_validation_no_client_id_with_audience_errors() {
        let err = validate_wif_no_client_id(None, Some("aud")).unwrap_err();
        assert!(matches!(err, WifError::Validation(m)
            if m == "audience for workload identity federation found, but client ID is empty"));
    }

    // --- Body builders ---

    #[test]
    fn create_key_body_json() {
        let body = create_key_body(true, false, &["tag:server".to_string()]);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        let expected = serde_json::json!({
            "capabilities": {
                "devices": {
                    "create": {
                        "reusable": false,
                        "ephemeral": true,
                        "preauthorized": false,
                        "tags": ["tag:server"],
                    }
                }
            }
        });
        assert_eq!(value, expected);
    }

    #[test]
    fn token_form_body_client_credentials() {
        let body = client_credentials_body("tskey-client-abc");
        assert_eq!(
            body,
            "grant_type=client_credentials&client_id=some-client-id&client_secret=tskey-client-abc"
        );
    }

    #[test]
    fn token_form_body_token_exchange() {
        let body = token_exchange_body("tskey-client-abc", "header.payload.sig");
        assert_eq!(
            body,
            "grant_type=authorization_code&code=&client_id=tskey-client-abc&jwt=header.payload.sig"
        );
    }

    // --- Response parsing ---

    #[test]
    fn parse_token_response_ok() {
        let body = br#"{"access_token":"ABC","token_type":"Bearer","expires_in":3600}"#;
        assert_eq!(parse_token_response(body).unwrap(), "ABC");
    }

    #[test]
    fn parse_token_response_missing_field() {
        let err = parse_token_response(br#"{"token_type":"Bearer"}"#).unwrap_err();
        assert!(matches!(err, WifError::Parse(_)));
    }

    #[test]
    fn a_refused_create_key_says_why_and_nothing_else() {
        let body = Bytes::from_static(br#"{"message":"tag:a is not allowed","token":"hidden"}"#);
        let err = check_api_status(StatusCode::FORBIDDEN, body).unwrap_err();
        assert!(
            matches!(&err, WifError::Http(m) if m == "status 403 Forbidden: tag:a is not allowed")
        );

        let err = check_api_status(StatusCode::FORBIDDEN, Bytes::from_static(b"hidden"));
        assert!(matches!(err, Err(WifError::Http(m)) if m == "status 403 Forbidden"));

        let long = format!(r#"{{"message":"{}"}}"#, "é".repeat(5000));
        let err = check_api_status(StatusCode::FORBIDDEN, long.into()).unwrap_err();
        assert!(err.to_string().chars().count() < 600);
    }

    #[test]
    fn parse_create_key_response_ok() {
        let body = br#"{"id":"k1","key":"tskey-auth-XYZ","created":"now"}"#;
        assert_eq!(parse_create_key_response(body).unwrap(), "tskey-auth-XYZ");
    }

    #[test]
    fn parse_create_key_response_missing_field() {
        let err = parse_create_key_response(br#"{"id":"k1"}"#).unwrap_err();
        assert!(matches!(err, WifError::Parse(_)));
    }

    #[test]
    fn parse_github_token_ok() {
        let body = br#"{"value":"gha.jwt.token","count":1}"#;
        assert_eq!(parse_github_token(body).unwrap(), "gha.jwt.token");
    }

    // --- Precedence / short-circuit (no network) ---

    #[tokio::test]
    async fn precedence_plain_auth_key_returned_unchanged() {
        let cfg = WifConfig {
            auth_key: Some("tskey-auth-PLAIN".to_string()),
            ..Default::default()
        };
        let control = Url::parse("https://api.tailscale.com").unwrap();
        let resolved = resolve_auth_key(&cfg, &control).await.unwrap();
        assert_eq!(resolved, Some("tskey-auth-PLAIN".to_string()));
    }

    /// Go passes a non-empty `ClientSecret` to the OAuth hook in the auth key's place
    /// (tsnet/tsnet.go:1089-1096), and the hook returns a value without the `tskey-client-` prefix
    /// unchanged (feature/oauthkey/oauthkey.go:40-43). So it becomes the auth key, and WIF fields
    /// are not consulted. An empty one is ignored.
    #[tokio::test]
    async fn precedence_unprefixed_client_secret_is_the_auth_key() {
        let control = Url::parse("https://api.tailscale.com").unwrap();
        let cfg = WifConfig {
            client_secret: Some("tskey-auth-FROM-SECRET".to_string()),
            client_id: Some("cid-only".to_string()),
            id_token: Some("jwt".to_string()),
            audience: Some("aud".to_string()),
            ..Default::default()
        };
        assert_eq!(
            resolve_auth_key(&cfg, &control).await.unwrap(),
            Some("tskey-auth-FROM-SECRET".to_string())
        );

        let cfg = WifConfig {
            client_secret: Some(String::new()),
            ..Default::default()
        };
        assert_eq!(resolve_auth_key(&cfg, &control).await.unwrap(), None);
    }

    #[tokio::test]
    async fn precedence_no_credentials_returns_none() {
        let cfg = WifConfig::default();
        let control = Url::parse("https://api.tailscale.com").unwrap();
        let resolved = resolve_auth_key(&cfg, &control).await.unwrap();
        assert_eq!(resolved, None);
    }

    #[tokio::test]
    async fn precedence_dangling_id_token_without_client_id_errors() {
        let cfg = WifConfig {
            id_token: Some("jwt".to_string()),
            ..Default::default()
        };
        let control = Url::parse("https://api.tailscale.com").unwrap();
        let err = resolve_auth_key(&cfg, &control).await.unwrap_err();
        assert!(matches!(err, WifError::Validation(_)));
    }

    #[tokio::test]
    async fn precedence_plain_auth_key_beats_federation_fields() {
        let control = Url::parse("https://api.tailscale.com").unwrap();

        // Plain auth key with only client_id set must not trigger WIF validation.
        let cfg = WifConfig {
            auth_key: Some("tskey-auth-PLAIN".to_string()),
            client_id: Some("cid-only".to_string()),
            ..Default::default()
        };
        assert_eq!(
            resolve_auth_key(&cfg, &control).await.unwrap(),
            Some("tskey-auth-PLAIN".to_string())
        );

        // Plain auth key with dangling id_token or audience must also pass through.
        let cfg = WifConfig {
            auth_key: Some("tskey-auth-PLAIN".to_string()),
            id_token: Some("jwt".to_string()),
            audience: Some("aud".to_string()),
            ..Default::default()
        };
        assert_eq!(
            resolve_auth_key(&cfg, &control).await.unwrap(),
            Some("tskey-auth-PLAIN".to_string())
        );

        // Plain auth key beats an OAuth client_secret (Go tsnet/tsnet.go:1089-1092).
        let cfg = WifConfig {
            auth_key: Some("tskey-auth-PLAIN".to_string()),
            client_secret: Some("tskey-client-should-not-be-used".to_string()),
            ..Default::default()
        };
        assert_eq!(
            resolve_auth_key(&cfg, &control).await.unwrap(),
            Some("tskey-auth-PLAIN".to_string())
        );
    }

    // --- Retry on transient auth-exchange failures (Go util/authretry/authretry.go) ---

    #[test]
    fn wif_config_default_attempts_matches_go() {
        assert_eq!(WifConfig::default().auth_exchange_attempts, 1);
    }

    #[test]
    fn check_exchange_status_classifies_5xx_transient_and_4xx_permanent() {
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let err = check_exchange_status(status, Bytes::from_static(b"boom")).unwrap_err();
            assert!(err.transient, "{status} must be retriable");
        }
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let err = check_exchange_status(status, Bytes::from_static(b"nope")).unwrap_err();
            assert!(!err.transient, "{status} must not be retriable");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retry_attempts_le_one_never_retries_even_on_transient_error() {
        for attempts in [0u32, 1] {
            let mut calls = 0u32;
            let start = tokio::time::Instant::now();
            let err = retry_on_transient_failure("test", attempts, || {
                calls += 1;
                async {
                    Err::<String, _>(ExchangeAttemptError::transient(WifError::Http(
                        "status 503".into(),
                    )))
                }
            })
            .await
            .unwrap_err();
            assert!(matches!(err, WifError::Http(_)));
            assert_eq!(calls, 1, "attempts={attempts} must make a single call");
            assert_eq!(start.elapsed(), Duration::ZERO);
        }
    }

    #[test]
    fn http_io_errors_are_not_retriable_like_go() {
        for err in [
            ts_http_util::Error::Io,
            ts_http_util::Error::InvalidResponse,
        ] {
            let attempt_err = ExchangeAttemptError::from_http(err);
            assert!(
                !attempt_err.transient,
                "Go authretry only retries deadlines and 5xx, not generic I/O/TLS errors"
            );
        }
    }

    #[test]
    fn retry_backoff_matches_go_quadratic_schedule_and_jitter() {
        // Go util/backoff/backoff.go:82-92: n = 1, 2, 3, 4, 5, 6 -> min(n^2 * 1s, 30s),
        // jittered in [0.5 * d, 1.5 * d].
        for (retry_index, expected_base_secs) in [
            (0, 1u64),
            (1, 4),
            (2, 9),
            (3, 16),
            (4, 25),
            (5, 30),
            (10, 30),
        ] {
            let base = Duration::from_secs(expected_base_secs);
            let lo = base / 2;
            let hi = base + base / 2;
            for _ in 0..32 {
                let d = retry_backoff_delay(retry_index);
                assert!(
                    d >= lo && d <= hi,
                    "retry_index={retry_index}: {d:?} not in [{lo:?}, {hi:?}]"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retry_succeeds_after_transient_5xx_with_backoff() {
        let mut calls = 0u32;
        let start = tokio::time::Instant::now();
        let token = retry_on_transient_failure("test", 3, || {
            calls += 1;
            let n = calls;
            async move {
                if n < 3 {
                    Err(ExchangeAttemptError::transient(WifError::Http(
                        "status 503".into(),
                    )))
                } else {
                    Ok("access-token-ok".to_string())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(token, "access-token-ok");
        assert_eq!(calls, 3);
        // n=1 sleeps in [0.5s, 1.5s], n=2 sleeps in [2.0s, 6.0s] -> total in [2.5s, 7.5s].
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(2500) && elapsed <= Duration::from_millis(7500),
            "unexpected quadratic backoff elapsed: {elapsed:?}"
        );
    }

    /// Neither the retry warning nor the final returned `WifError` may include the server's error
    /// response body, which can echo OAuth secrets or JWTs.
    #[tokio::test(start_paused = true)]
    #[tracing_test::traced_test]
    async fn retry_and_error_never_log_or_return_response_body_secrets() {
        const SENTINEL_SECRET: &str = "tskey-client-SENTINEL-SECRET-999";
        const SENTINEL_JWT: &str = "eyJ.SENTINEL-JWT-PAYLOAD.sig";
        let body = format!("upstream rejected {SENTINEL_SECRET} / {SENTINEL_JWT}");

        let err = retry_on_transient_failure("oauth-token", 2, || {
            let body = body.clone();
            async move { check_exchange_status(StatusCode::SERVICE_UNAVAILABLE, Bytes::from(body)) }
        })
        .await
        .unwrap_err();

        let displayed = err.to_string();
        let debugged = format!("{err:?}");
        for text in [&displayed, &debugged] {
            assert!(
                !text.contains(SENTINEL_SECRET),
                "secret leaked in error: {text}"
            );
            assert!(!text.contains(SENTINEL_JWT), "jwt leaked in error: {text}");
        }
        assert!(!logs_contain(SENTINEL_SECRET), "secret leaked in logs");
        assert!(!logs_contain(SENTINEL_JWT), "jwt leaked in logs");
    }

    /// Production OAuth and WIF paths retry only token exchange on 5xx and invoke CreateKey
    /// exactly once once an access token is acquired.
    #[tokio::test(start_paused = true)]
    async fn production_oauth_and_wif_paths_call_create_key_exactly_once() {
        use std::sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        };

        for is_wif in [false, true] {
            let exchanges = Arc::new(AtomicU32::new(0));
            let create_keys = Arc::new(AtomicU32::new(0));
            let ex = exchanges.clone();
            let ck = create_keys.clone();

            let key = if is_wif {
                resolve_wif_with(
                    3,
                    || {
                        let n = ex.fetch_add(1, Ordering::SeqCst) + 1;
                        async move {
                            if n < 3 {
                                check_exchange_status(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    Bytes::from_static(b"try again"),
                                )
                            } else {
                                Ok(Bytes::from_static(br#"{"access_token":"tok-wif"}"#))
                            }
                        }
                    },
                    |tok| {
                        let ck = ck.clone();
                        async move {
                            assert_eq!(tok, "tok-wif");
                            ck.fetch_add(1, Ordering::SeqCst);
                            Ok("tskey-auth-MINTED".to_string())
                        }
                    },
                )
                .await
                .unwrap()
            } else {
                resolve_oauth_client_with(
                    3,
                    || {
                        let n = ex.fetch_add(1, Ordering::SeqCst) + 1;
                        async move {
                            if n < 3 {
                                check_exchange_status(
                                    StatusCode::BAD_GATEWAY,
                                    Bytes::from_static(b"try again"),
                                )
                            } else {
                                Ok(Bytes::from_static(br#"{"access_token":"tok-oauth"}"#))
                            }
                        }
                    },
                    |tok| {
                        let ck = ck.clone();
                        async move {
                            assert_eq!(tok, "tok-oauth");
                            ck.fetch_add(1, Ordering::SeqCst);
                            Ok("tskey-auth-MINTED".to_string())
                        }
                    },
                )
                .await
                .unwrap()
            };
            assert_eq!(key, "tskey-auth-MINTED");
            assert_eq!(exchanges.load(Ordering::SeqCst), 3, "is_wif={is_wif}");
            assert_eq!(create_keys.load(Ordering::SeqCst), 1, "is_wif={is_wif}");
        }
    }

    /// Dropping / cancelling the exchange future during the backoff sleep stops further attempts
    /// and never calls CreateKey.
    #[tokio::test(start_paused = true)]
    async fn cancelling_during_backoff_stops_retries_and_skips_create_key() {
        use std::sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        };

        let exchanges = Arc::new(AtomicU32::new(0));
        let create_keys = Arc::new(AtomicU32::new(0));

        tokio::select! {
            _ = resolve_oauth_client_with(
                5,
                || {
                    exchanges.fetch_add(1, Ordering::SeqCst);
                    async {
                        check_exchange_status(
                            StatusCode::SERVICE_UNAVAILABLE,
                            Bytes::from_static(b"busy"),
                        )
                    }
                },
                |_| {
                    create_keys.fetch_add(1, Ordering::SeqCst);
                    async { Ok("tskey-auth-NEVER".to_string()) }
                },
            ) => panic!("exchange should still be sleeping in backoff"),
            // Let attempt 1 run and enter the backoff sleep (>= 0.5 s), then cancel.
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }

        assert_eq!(exchanges.load(Ordering::SeqCst), 1);

        // Advance well past any backoff window; no second attempt or CreateKey may run.
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(exchanges.load(Ordering::SeqCst), 1);
        assert_eq!(create_keys.load(Ordering::SeqCst), 0);
    }

    /// What the API does with one connection: refuse the dial, or answer this body after a while.
    type Turn = Result<(u64, &'static str), ts_http_util::Error>;

    /// An API that takes these turns, one for each connection, over plain HTTP in memory.
    fn api(turns: impl IntoIterator<Item = Turn>) -> impl Fn(Url) -> Ready<Result<Api, Error>> {
        let turns = Mutex::new(turns.into_iter().collect::<VecDeque<_>>());
        move |_| {
            let turn = turns.lock().unwrap().pop_front();
            let turn = turn.expect("a connection more than planned");
            std::future::ready(turn.map(|(secs, body)| {
                let (client, mut server) = tokio::io::duplex(65536);
                tokio::spawn(async move {
                    let mut request = [0; 4096];
                    assert_ne!(server.read(&mut request).await.unwrap(), 0);
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    let length = body.len();
                    let answer =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}");
                    server.write_all(answer.as_bytes()).await.ok();
                    // The connection stays open until the client is done with it.
                    server.read_u8().await.ok();
                });
                let connect = ts_http_util::http1::connect(client);
                connect.now_or_never().expect("no I/O yet").unwrap()
            }))
        }
    }

    const TOKEN: &str = r#"{"access_token":"tok"}"#;
    const KEY: &str = r#"{"key":"tskey-auth-MINTED"}"#;

    /// Run the exchange of an OAuth client, or of a workload identity, and say how long it took.
    async fn exchange(
        wif: bool,
        attempts: u32,
        turns: impl IntoIterator<Item = Turn>,
    ) -> (Result<String, WifError>, Duration) {
        let start = tokio::time::Instant::now();
        let id = OAuthSecret::parse("tskey-client-abc");
        let key = if wif {
            let control = Url::parse("https://control.example").unwrap();
            resolve_wif(&id, Some("jwt"), None, &control, &[], attempts, api(turns)).await
        } else {
            resolve_oauth_client(&id, &[], attempts, api(turns)).await
        };
        (key, start.elapsed())
    }

    /// A slow OAuth token response (> 10 s) must still succeed on the default single attempt: Go
    /// sets the 10 s deadline only for WIF (`identityfederation.go:130`), not OAuth
    /// (`oauthkey.go:53-63`). Minting the key has no limit in either.
    #[tokio::test(start_paused = true)]
    async fn a_slow_oauth_exchange_has_no_time_limit() {
        let (key, took) = exchange(false, 1, [Ok((200, TOKEN)), Ok((100, KEY))]).await;
        assert_eq!(key.unwrap(), "tskey-auth-MINTED");
        assert_eq!(took, Duration::from_secs(300));
    }

    /// WIF enforces the 10 s per-attempt deadline (`identityfederation.go:130`), treating a
    /// timeout as transient so a subsequent attempt can succeed.
    #[tokio::test(start_paused = true)]
    async fn a_slow_wif_exchange_times_out_after_10_seconds_and_is_retried() {
        let (key, took) = exchange(true, 1, [Ok((11, TOKEN))]).await;
        assert!(matches!(key, Err(WifError::Http(_))), "{key:?}");
        assert_eq!(took, Duration::from_secs(10));

        let turns = [Ok((11, TOKEN)), Ok((9, TOKEN)), Ok((100, KEY))];
        let (key, took) = exchange(true, 2, turns).await;
        assert_eq!(key.unwrap(), "tskey-auth-MINTED");
        // The wait before the second attempt is 0.5 to 1.5 s.
        let took = took.as_secs_f32();
        assert!((119.5..=120.6).contains(&took), "{took}");
    }

    /// Go retries a dial that ran out of time, and no other failure to connect. It mints the key
    /// only once.
    #[tokio::test(start_paused = true)]
    async fn only_a_dial_that_timed_out_is_retried() {
        for wif in [false, true] {
            let turns = [Err(Error::Timeout), Ok((0, TOKEN)), Ok((0, KEY))];
            let (key, _) = exchange(wif, 2, turns).await;
            assert_eq!(key.unwrap(), "tskey-auth-MINTED", "wif={wif}");

            for end in [Error::Io, Error::InvalidResponse] {
                exchange(wif, 2, [Err(end)]).await.0.unwrap_err();
            }
            let turns = [Ok((0, TOKEN)), Err(Error::Timeout)];
            exchange(wif, 2, turns).await.0.unwrap_err();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retry_stops_immediately_on_permanent_error() {
        let mut calls = 0u32;
        let start = tokio::time::Instant::now();
        let err = retry_on_transient_failure("test", 5, || {
            calls += 1;
            async {
                Err::<String, _>(ExchangeAttemptError::permanent(WifError::Http(
                    "status 401".into(),
                )))
            }
        })
        .await
        .unwrap_err();
        assert!(matches!(err, WifError::Http(_)));
        assert_eq!(calls, 1, "permanent error must not be retried");
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_exhausts_all_attempts_and_returns_last_error() {
        let mut calls = 0u32;
        let err = retry_on_transient_failure("test", 4, || {
            calls += 1;
            let n = calls;
            async move {
                Err::<String, _>(ExchangeAttemptError::transient(WifError::Http(format!(
                    "attempt {n}"
                ))))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(calls, 4);
        assert!(err.to_string().contains("attempt 4"), "{err}");
    }
}

//! Hand-rolled client-side ACME ([RFC 8555]) DNS-01 engine that mints a *real* Let's Encrypt
//! certificate for a node's `*.ts.net` MagicDNS name, talking **directly** to Let's Encrypt over
//! this crate's existing ring-based HTTPS stack.
//!
//! # Why hand-rolled (ring-only is structural)
//!
//! `instant-acme` would bundle a second `hyper`/`hyper-rustls` TLS stack and defaults to
//! `aws-lc-rs` (a `CryptoProvider`-init race plus the aws-lc supply-chain/musl risk). To keep the
//! crate **ring-only**, this engine is built directly on:
//!
//! - [`ts_http_util`] — ring HTTPS via `ts_tls_util` (the same substrate `crate::wif` uses; see
//!   it for the `connect_tls` / `ClientExt::{get,post}` / `ResponseExt::collect_bytes` idiom — we
//!   additionally read response headers via [`http::Response::headers`]),
//! - [`ring`] — ES256 JWS signing (P-256, fixed `r||s`) and SHA-256 digests,
//! - [`rcgen`] (ring backend) — the finalize CSR.
//!
//! No `instant-acme`, no `aws-lc-rs`, no `openssl`, no second TLS stack enter the dependency graph.
//!
//! # DNS-01 flow ([RFC 8555] §7) implemented by [`issue_certificate`]
//!
//! 1. account key (ECDSA P-256), 2. fetch the directory and a `Replay-Nonce`, 3. `newAccount`
//! (`jwk` header) → account URL (the `kid`), 4. `newOrder` → authorization + finalize URLs,
//! 5. POST-as-GET the authorization → the `dns-01` challenge `token`, 6. compute the key
//! authorization + TXT digest ([RFC 8555] §8.1/§8.4, [RFC 7638] §3) and publish it via the
//! [`crate::cert::PublishTxt`] seam (control's `set-dns`), 7. after the last record, wait until the CA
//! can see them ([`crate::cert::PublishTxt::settle`]), signal every challenge ready, poll the
//! authorizations to `valid` and the order to `ready`, 8. finalize with a fresh-cert-key CSR, poll the order to `valid`,
//! 9. download the PEM chain and assemble an [`IssuedCert`] (the chain + leaf-key PEMs and a
//! [`CertifiedKey`] built from them via [`crate::cert::certified_key_from_pem`]).
//!
//! [`renew_certificate`] is the same flow, and its order names the certificate that it replaces.
//! [`renewal_info`] asks the CA when to do that ([RFC 9773], ACME Renewal Information).
//!
//! Every ACME POST body is a flattened JWS (`{"protected","payload","signature"}`,
//! `application/jose+json`); `base64url` is **always unpadded**.
//!
//! # Deployment caveat (DOA against a self-hosted control plane)
//!
//! The DNS-01 TXT publish goes through [`crate::cert::PublishTxt`], backed by the node's
//! `POST /machine/set-dns` Noise RPC. **A self-hosted control plane typically returns HTTP 501** for `set-dns`, so this
//! engine cannot complete a challenge there — it is built for full `tsnet` parity and works against
//! real Let's Encrypt / Pebble plus a control plane that implements `set-dns` (and owns the
//! `ts.net` zone). This mirrors the SaaS-only posture of `crate::wif`.
//!
//! [RFC 8555]: https://www.rfc-editor.org/rfc/rfc8555.txt
//! [RFC 7638]: https://www.rfc-editor.org/rfc/rfc7638.txt
//! [RFC 9773]: https://www.rfc-editor.org/rfc/rfc9773.txt
//! [`http::Response::headers`]: ts_http_util::Response::headers
//! [`issue_certificate`]: crate::acme::issue_certificate
//! [`renew_certificate`]: crate::acme::renew_certificate
//! [`renewal_info`]: crate::acme::renewal_info
//! [`IssuedCert`]: crate::acme::IssuedCert
//! [`CertifiedKey`]: tokio_rustls::rustls::sign::CertifiedKey

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngExt as _;
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use serde_json::Value;
use tokio_rustls::rustls::sign::CertifiedKey;
use ts_http_util::{BytesBody, ClientExt as _, HeaderMap, Response, ResponseExt, StatusCode};
use url::Url;

use crate::{
    cert::{CertError, PublishTxt, certified_key_from_pem},
    cert_cache::RenewalInfo,
};

/// The production Let's Encrypt v2 ACME directory URL.
///
/// Pass this as `directory_url` to [`issue_certificate`] for real issuance; tests/staging point at
/// Pebble or the LE staging directory instead.
pub const LETS_ENCRYPT_PRODUCTION_DIRECTORY: &str =
    "https://acme-v02.api.letsencrypt.org/directory";

/// Maximum number of polling iterations for an authorization or order to reach `valid`.
const MAX_POLL_TRIES: usize = 30;

/// Default delay between polls when the server sends no `Retry-After` header.
const DEFAULT_POLL_DELAY: Duration = Duration::from_secs(2);

/// Longest single wait honored from a server `Retry-After` while polling (10 minutes).
///
/// Go waits for whatever `Retry-After` the CA sends. The cap only stops one huge or hostile value
/// from parking a renewal for days; with [`MAX_POLL_TRIES`] it bounds the total poll wait.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

/// How often one request is sent at least, before the last error of the CA is returned.
///
/// An order can be older than [`MAX_RETRY_TIME`], because the CA can ask for long waits between polls.
/// A request then still has these tries.
const MAX_REQUEST_TRIES: u32 = 6;

/// How long after the start of an order a request is still sent more than [`MAX_REQUEST_TRIES`] times.
/// The wait before that try and the time to get a new nonce count too.
///
/// Go tries again until its caller gives up (`tempfork/acme/http.go:172-204`). There is no such caller
/// for a renewal in the background, so the time is limited here. Go v1.106.8 has no such limit. The
/// later `issuanceTimeout` of Go (commit 61111234e) is also ten minutes, but for the whole order.
const MAX_RETRY_TIME: Duration = Duration::from_secs(10 * 60);

/// Longest wait before a retry when the CA names none. Go `defaultBackoff`
/// (`tempfork/acme/http.go:68-90`).
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(10);

/// Longest wait that a rate limit may ask for and still be waited out inside one order. After a
/// longer one the caller gets [`CertError::RateLimited`] and can decide.
const MAX_RATE_LIMIT_WAIT: Duration = MAX_RETRY_BACKOFF;

/// Longest `Retry-After` of a rate limit that is taken as given (7 days, the longest period over
/// which Let's Encrypt counts). It bounds how long one wrong value can stop a domain.
const MAX_RATE_LIMIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Per-request timeout for a single ACME HTTP round-trip (connect + send + read response).
///
/// Mirrors `set_dns`'s `SET_DNS_TIMEOUT`: each individual call to Let's Encrypt is bounded so a
/// peer that accepts the TCP/TLS connection then stalls cannot hang [`issue_certificate`] forever.
/// This bounds each HTTP call independently; it does not change the [`MAX_POLL_TRIES`] poll loop.
const ACME_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum accepted ACME response body size (256 KiB).
///
/// ACME responses are small JSON objects or a short PEM chain, so this is generous; the cap exists
/// only so a hostile or buggy directory cannot stream unbounded bytes into memory.
const ACME_MAX_RESPONSE: usize = 256 * 1024;

/// Base64url-encode `input` with **no** `=` padding (the only encoding ACME/JWS uses).
///
/// Uses the URL-safe alphabet (`-`/`_`, never `+`/`/`).
fn b64u(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(input)
}

/// SHA-256 digest of `input` (ring), returned as raw bytes.
fn sha256(input: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, input)
        .as_ref()
        .to_vec()
}

/// An ACME account key: an ECDSA P-256 key pair used to sign every JWS-protected ACME request
/// (`alg: ES256`). The same account key identifies the ACME account across renewals, so callers
/// persist its PKCS#8 DER (from [`AcmeAccountKey::generate`]) keyed to the node identity.
pub struct AcmeAccountKey {
    /// The ring ECDSA key pair (fixed `r||s` signatures — exactly the 64-byte form ES256 needs).
    key_pair: EcdsaKeyPair,
    /// A random source for ECDSA's per-signature nonce.
    rng: SystemRandom,
}

impl AcmeAccountKey {
    /// Generate a fresh account key, returning it plus its PKCS#8 DER encoding to persist.
    ///
    /// Reload later with [`AcmeAccountKey::from_pkcs8`].
    pub fn generate() -> Result<(Self, Vec<u8>), CertError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| CertError::Acme(format!("generating account key: {e}")))?;
        let der = pkcs8.as_ref().to_vec();
        let key = Self::from_pkcs8(&der)?;
        Ok((key, der))
    }

    /// Load an account key from its PKCS#8 DER (as returned by [`AcmeAccountKey::generate`]).
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, CertError> {
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &rng)
            .map_err(|e| CertError::Acme(format!("loading account key: {e}")))?;
        Ok(Self { key_pair, rng })
    }

    /// Load an account key from its SEC1 DER, the form in which Go stores it (`encodeECDSAKey`,
    /// `feature/acme/certstore.go:329-336`).
    pub(crate) fn from_sec1(der: &[u8]) -> Result<Self, CertError> {
        /// PKCS#8 before the key: version 0, and the algorithm, `id-ecPublicKey` with `prime256v1`.
        const HEAD: [u8; 24] = [
            0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ];
        // `ring` needs the public key in it. A P-256 key with that has 109 bytes, and 121 with the curve
        // too. In this range, all lengths have the same form.
        let Ok(len @ 102..=127) = u8::try_from(der.len()) else {
            return Err(CertError::Acme("loading account key: not P-256".into()));
        };
        let mut pkcs8 = zeroize::Zeroizing::new(Vec::with_capacity(160));
        pkcs8.extend_from_slice(&[0x30, 0x81, 26 + len]);
        pkcs8.extend_from_slice(&HEAD);
        pkcs8.extend_from_slice(&[0x04, len]);
        pkcs8.extend_from_slice(der);
        Self::from_pkcs8(&pkcs8)
    }

    /// The uncompressed SEC1 public point (`0x04 || X || Y`, 65 bytes), split into the JWK `x`/`y`
    /// base64url-unpadded coordinates.
    pub(crate) fn public_xy(&self) -> (String, String) {
        let pubkey = self.key_pair.public_key().as_ref();
        // SEC1 uncompressed: byte 0 is 0x04, then 32-byte X, then 32-byte Y.
        let x = b64u(&pubkey[1..33]);
        let y = b64u(&pubkey[33..65]);
        (x, y)
    }

    /// The public JWK JSON object used in the `newAccount` `jwk` protected header.
    ///
    /// Members are in canonical (lexical) order so the same value also feeds the thumbprint.
    fn public_jwk(&self) -> Value {
        let (x, y) = self.public_xy();
        serde_json::json!({"crv": "P-256", "kty": "EC", "x": x, "y": y})
    }

    /// The canonical JWK JSON string for RFC 7638 thumbprinting: members in EXACT lexical order
    /// (`crv` < `kty` < `x` < `y`) with **zero** whitespace.
    fn canonical_jwk_json(&self) -> String {
        let (x, y) = self.public_xy();
        format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)
    }

    /// The RFC 7638 JWK thumbprint: `base64url_nopad(SHA256(canonical_jwk_json))`.
    fn jwk_thumbprint(&self) -> String {
        b64u(&sha256(self.canonical_jwk_json().as_bytes()))
    }

    /// ES256-sign `signing_input`, returning the 64-byte fixed `r||s` signature.
    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, CertError> {
        self.key_pair
            .sign(&self.rng, signing_input)
            .map(|sig| sig.as_ref().to_vec())
            .map_err(|e| CertError::Acme(format!("signing JWS: {e}")))
    }
}

/// The JWS protected-header key material: either the full public `jwk` (for `newAccount`) or the
/// account `kid` URL (for every other request).
enum JwsKey<'a> {
    /// Embed the public JWK (used only by `newAccount`).
    Jwk,
    /// Reference the existing account by its URL (`kid`).
    Kid(&'a str),
}

/// Build a flattened JWS JSON string for an ACME request ([RFC 8555] §6.2).
///
/// `payload` is the already-serialized request body bytes (empty for POST-as-GET). The signing
/// input is `b64u(protected) + "." + b64u(payload)`, signed with ES256.
fn build_jws(
    account_key: &AcmeAccountKey,
    url: &str,
    nonce: &str,
    key: JwsKey<'_>,
    payload: &[u8],
) -> Result<String, CertError> {
    let mut protected = serde_json::Map::new();
    protected.insert("alg".into(), Value::from("ES256"));
    protected.insert("nonce".into(), Value::from(nonce));
    protected.insert("url".into(), Value::from(url));
    match key {
        JwsKey::Jwk => {
            protected.insert("jwk".into(), account_key.public_jwk());
        }
        JwsKey::Kid(kid) => {
            protected.insert("kid".into(), Value::from(kid));
        }
    }
    let protected_json = Value::Object(protected).to_string();
    let protected_b64 = b64u(protected_json.as_bytes());
    let payload_b64 = b64u(payload);

    let signing_input = format!("{protected_b64}.{payload_b64}");
    let signature = account_key.sign(signing_input.as_bytes())?;
    let signature_b64 = b64u(&signature);

    Ok(serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": signature_b64,
    })
    .to_string())
}

/// The DNS-01 challenge material for one authorization: the full TXT record name and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dns01Challenge {
    /// The full record name to publish: `_acme-challenge.<name>`, without the `*.` of a wildcard.
    record_name: String,
    /// The base64url-unpadded TXT value (always 43 chars): `b64u(SHA256(key_authorization))`.
    txt_value: String,
}

/// The names to order for `name`: `name`, and for a wildcard also the name below it, which the
/// wildcard does not cover. Go `issueACMECert` and `certRequest` (`feature/acme/cert.go:517-526`,
/// `feature/acme/certstore.go:312-320`).
pub(crate) fn order_names(name: &str) -> Vec<String> {
    core::iter::once(name)
        .chain(name.strip_prefix("*."))
        .map(str::to_owned)
        .collect()
}

/// Compute the DNS-01 record name + TXT value for `name` from the challenge `token` and the
/// account key's thumbprint ([RFC 8555] §8.1/§8.4).
///
/// Pure (no I/O), so it is unit-testable without a network.
///
/// The CA validates a wildcard at the name below it, so the record of `*.host` is
/// `_acme-challenge.host` ([RFC 8555] §8.4; Go `fulfillACMEDNS01Challenge`,
/// `feature/acme/cert.go:671-673`). The key authorization is
/// `"{token}.{thumbprint}"` and the published TXT value is `b64u_nopad(SHA256(key_authorization))`.
fn prepare_dns01(name: &str, token: &str, account_key: &AcmeAccountKey) -> Dns01Challenge {
    let thumbprint = account_key.jwk_thumbprint();
    let key_authorization = format!("{token}.{thumbprint}");
    let txt_value = b64u(&sha256(key_authorization.as_bytes()));
    Dns01Challenge {
        record_name: format!(
            "_acme-challenge.{}",
            name.strip_prefix("*.").unwrap_or(name)
        ),
        txt_value,
    }
}

/// A response reduced to the parts the ACME flow needs: status, headers, and the collected body.
///
/// `ts_http_util` does not re-export its `hyper::body::Incoming` response-body type, so instead of
/// naming it, [`consume`] immediately collects each response into this owned struct (using only the
/// re-exported [`StatusCode`]/[`HeaderMap`] and the [`ResponseExt`] trait). Everything downstream
/// works on `Parts`, keeping `hyper`/`http` out of this crate's direct dependencies.
struct Parts {
    /// The HTTP status line.
    status: StatusCode,
    /// The response headers (read for `Replay-Nonce` / `Location` / `Retry-After`).
    headers: HeaderMap,
    /// The fully collected response body.
    body: bytes::Bytes,
}

impl Parts {
    /// Read a single header as an owned `String`, if present and valid UTF-8.
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    /// Whether the body is an ACME problem document of `kind`, for example `badNonce`. The case is
    /// ignored, and only the end of the type is compared, as in Go `isBadNonce`
    /// (`tempfork/acme/http.go:307-315`).
    fn is_problem(&self, kind: &str) -> bool {
        serde_json::from_slice::<Value>(&self.body)
            .ok()
            .as_ref()
            .and_then(|problem| problem.get("type")?.as_str()?.rsplit_once(':'))
            .is_some_and(|(_, last)| last.eq_ignore_ascii_case(kind))
    }

    /// Whether the CA refused the request because of a rate limit: status 429, or the problem type
    /// alone, which is what Go `RateLimit` looks at (`tempfork/acme/types.go:191-206`).
    fn is_rate_limit(&self) -> bool {
        self.status == StatusCode::TOO_MANY_REQUESTS || self.is_problem("rateLimited")
    }

    /// The wait that the `Retry-After` header asks for, if there is a usable one.
    fn retry_after(&self) -> Option<Duration> {
        self.header("retry-after").as_deref().and_then(retry_after)
    }

    /// How long to wait before the request that got this answer is sent again, or `None` if another
    /// try cannot help, a rate limit lasts longer than [`MAX_RATE_LIMIT_WAIT`], or there were
    /// [`MAX_REQUEST_TRIES`] and `elapsed` with the wait is not less than [`MAX_RETRY_TIME`].
    ///
    /// Go `Client.post` and `isRetriable` (`tempfork/acme/http.go:172-204`, `:321-323`): a used or
    /// unknown nonce, a server error and a rate limit are worth another try.
    fn retry_delay(&self, tries: u32, elapsed: Duration) -> Option<Duration> {
        let retriable =
            self.is_problem("badNonce") || self.status.is_server_error() || self.is_rate_limit();
        let named = self.retry_after();
        let too_long = self.is_rate_limit() && named > Some(MAX_RATE_LIMIT_WAIT);
        if !retriable || too_long {
            return None;
        }
        let wait = match named {
            Some(wait) => wait.min(MAX_RETRY_AFTER),
            None => Duration::from_secs(1 << (tries - 1).min(30)).min(MAX_RETRY_BACKOFF),
        };
        let wait = wait + Duration::from_millis(rand::rng().random_range(1..=1000));
        (tries < MAX_REQUEST_TRIES || elapsed + wait < MAX_RETRY_TIME).then_some(wait)
    }
}

/// Reduce a client response to its status + headers + collected body ([`Parts`]).
///
/// Generic over the response body so this crate never names `ts_http_util`'s `Incoming` type; the
/// bound is exactly what [`ResponseExt::collect_bytes`] requires.
async fn consume<B>(resp: Response<B>) -> Result<Parts, CertError>
where
    Response<B>: ResponseExt,
{
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .collect_bytes_limited(ACME_MAX_RESPONSE)
        .await
        .map_err(http_err)?;
    check_body_size(body.len())?;
    Ok(Parts {
        status,
        headers,
        body,
    })
}

/// Reject a response body larger than [`ACME_MAX_RESPONSE`].
///
/// Pure (no I/O): factored out of [`consume`] so the cap is unit-testable without a server.
fn check_body_size(len: usize) -> Result<(), CertError> {
    if len > ACME_MAX_RESPONSE {
        return Err(CertError::Acme("ACME response body too large".into()));
    }
    Ok(())
}

/// Run a single ACME HTTP round-trip future, bounded by [`ACME_HTTP_TIMEOUT`].
///
/// Wraps the whole connect + send + read-response future so a peer that accepts the connection
/// then stalls is abandoned instead of hanging forever. Hard to unit-test without a stalling
/// server, so it is exercised only indirectly via the real ACME flow.
async fn with_timeout<F>(round_trip: F) -> Result<Parts, CertError>
where
    F: core::future::Future<Output = Result<Parts, CertError>>,
{
    match tokio::time::timeout(ACME_HTTP_TIMEOUT, round_trip).await {
        Ok(result) => result,
        Err(_elapsed) => Err(CertError::Acme("ACME HTTP request timed out".into())),
    }
}

/// Whether `url` targets a loopback address (`127.0.0.1`, `::1`, or `localhost`).
///
/// Only compiled in unit tests and with the `test-util` feature, for local fake ACME servers.
#[cfg(any(test, feature = "test-util"))]
fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Connect to an ACME endpoint over HTTPS (in tests, loopback `http://` is also allowed for
/// in-process fake ACME servers).
async fn acme_connect(url: &Url) -> Result<ts_http_util::http1::Http1<BytesBody>, CertError> {
    match url.scheme() {
        "https" => ts_http_util::http1::connect_tls::<BytesBody>(url)
            .await
            .map_err(http_err),
        #[cfg(any(test, feature = "test-util"))]
        "http" if is_loopback_url(url) => ts_http_util::http1::connect_tcp::<BytesBody>(url)
            .await
            .map_err(http_err),
        other => Err(CertError::Acme(format!(
            "ACME URL scheme {other:?} is not allowed (use https)"
        ))),
    }
}

/// Connect, POST `jws` (Content-Type `application/jose+json`) to `url`, and return its [`Parts`].
///
/// The whole connect + POST + response read is bounded by [`ACME_HTTP_TIMEOUT`].
async fn acme_post(url: &Url, jws: String) -> Result<Parts, CertError> {
    with_timeout(async {
        let client = acme_connect(url).await?;
        let headers = [(
            ts_http_util::HeaderName::from_static("content-type"),
            ts_http_util::HeaderValue::from_static("application/jose+json"),
        )];
        let resp = client
            .post(url, headers, bytes::Bytes::from(jws).into())
            .await
            .map_err(http_err)?;
        consume(resp).await
    })
    .await
}

/// Connect and GET `url`, returning its [`Parts`].
///
/// The directory fetch and the `newNonce` seed are plain GETs; the whole connect + GET + response
/// read is bounded by [`ACME_HTTP_TIMEOUT`], same as [`acme_post`].
async fn acme_get(url: &Url) -> Result<Parts, CertError> {
    with_timeout(async {
        let client = acme_connect(url).await?;
        let resp = client.get(url, []).await.map_err(http_err)?;
        consume(resp).await
    })
    .await
}

/// Map a `ts_http_util::Error` into [`CertError::Io`].
fn http_err(error: ts_http_util::Error) -> CertError {
    CertError::Io(std::io::Error::other(error.to_string()))
}

/// The directory endpoint URLs we use from `GET <directory>`.
struct Directory {
    /// `newNonce` endpoint (seed/refresh the anti-replay nonce).
    new_nonce: Url,
    /// `newAccount` endpoint.
    new_account: Url,
    /// `newOrder` endpoint.
    new_order: Url,
    /// `renewalInfo` endpoint, if the CA has one (RFC 9773 section 3).
    renewal_info: Option<Url>,
}

/// Parse the endpoint URLs we need from a directory JSON body.
fn parse_directory(body: &[u8]) -> Result<Directory, CertError> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|e| CertError::Acme(format!("directory JSON: {e}")))?;
    let field = |k: &str| -> Result<Url, CertError> {
        let s = v
            .get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| CertError::Acme(format!("directory missing {k}")))?;
        Url::parse(s).map_err(|e| CertError::Acme(format!("directory {k} URL: {e}")))
    };
    Ok(Directory {
        new_nonce: field("newNonce")?,
        new_account: field("newAccount")?,
        new_order: field("newOrder")?,
        // An order needs no renewal information, so a bad value does not stop one.
        renewal_info: field("renewalInfo").ok(),
    })
}

/// [`acme_get`] with the retries of [`Parts::retry_delay`]. Go `Client.get`
/// (`tempfork/acme/http.go:128-156`). `what` names the resource for the error.
///
/// `start` is the start of the order. The request has no nonce that the CA could refuse, so such an
/// answer gets no time beyond the first tries.
///
/// `end` is when the caller stops waiting, if it does. A rate limit that lasts until then is returned
/// at once, because the caller could not tell it from a slow answer.
async fn acme_get_retrying(
    url: &Url,
    what: &str,
    start: tokio::time::Instant,
    end: Option<tokio::time::Instant>,
) -> Result<Parts, CertError> {
    let mut tries = 0;
    loop {
        tries += 1;
        let parts = acme_get(url).await?;
        if parts.status.is_success() {
            return Ok(parts);
        }
        let elapsed = if parts.is_problem("badNonce") {
            MAX_RETRY_TIME
        } else {
            start.elapsed()
        };
        let Some(delay) = parts.retry_delay(tries, elapsed) else {
            return Err(status_err(what, &parts));
        };
        let too_late = end.is_some_and(|end| tokio::time::Instant::now() + delay >= end);
        if too_late && parts.is_rate_limit() {
            return Err(status_err(what, &parts));
        }
        tokio::time::sleep(delay).await;
    }
}

/// A live ACME session: the account key, the directory, the account `kid` and the current
/// `Replay-Nonce`.
struct Session<'a> {
    /// Signs every request.
    account_key: &'a AcmeAccountKey,
    /// The directory endpoints.
    directory: Directory,
    /// The account URL returned by `newAccount`, used as the `kid` for every later request.
    kid: Option<String>,
    /// The nonce of the last answer, until a request uses it.
    nonce: Option<String>,
    /// When the order started.
    start: tokio::time::Instant,
}

impl Session<'_> {
    /// The nonce for the next request. It is used only once: without a fresh one from the last
    /// answer, the CA is asked for one (Go `popNonce`, `tempfork/acme/acme.go:692-717`).
    /// `end` is that of [`acme_get_retrying`].
    async fn next_nonce(&mut self, end: Option<tokio::time::Instant>) -> Result<String, CertError> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }
        acme_get_retrying(&self.directory.new_nonce, "newNonce", self.start, end)
            .await?
            .header("replay-nonce")
            .ok_or_else(|| CertError::Acme("newNonce response missing Replay-Nonce".into()))
    }

    /// POST `payload` to `url`, signed with the account, and return the answer if it is a success.
    /// An answer that is worth another try gets one, with a new nonce and signature
    /// ([`Parts::retry_delay`]).
    ///
    /// `payload` is empty (`&[]`) for POST-as-GET. `what` names the request for the error.
    async fn post(&mut self, what: &str, url: &Url, payload: &[u8]) -> Result<Parts, CertError> {
        let parts = self.send(what, url, payload).await?;
        if parts.status.is_success() {
            Ok(parts)
        } else {
            Err(status_err(what, &parts))
        }
    }

    /// Like [`post`](Self::post), but an answer that is no success is returned too, after the same tries.
    async fn send(&mut self, what: &str, url: &Url, payload: &[u8]) -> Result<Parts, CertError> {
        let mut tries = 0;
        loop {
            let nonce = self.next_nonce(None).await?;
            let key = self.kid.as_deref().map_or(JwsKey::Jwk, JwsKey::Kid);
            let jws = build_jws(self.account_key, url.as_str(), &nonce, key, payload)?;
            let parts = acme_post(url, jws).await?;
            self.nonce = parts.header("replay-nonce");
            if parts.status.is_success() {
                return Ok(parts);
            }
            tries += 1;
            let Some(delay) = parts.retry_delay(tries, self.start.elapsed()) else {
                return Ok(parts);
            };
            tracing::debug!(
                what,
                status = %parts.status,
                ?delay,
                "the ACME CA refused a request; trying it again"
            );
            tokio::time::sleep(delay).await;
            if parts.is_problem("badNonce") {
                // As in Go, trust no nonce from before this answer, and not the one in it.
                self.nonce = None;
            }
            if tries >= MAX_REQUEST_TRIES {
                let end = self.start + MAX_RETRY_TIME;
                let Ok(nonce) = tokio::time::timeout_at(end, self.next_nonce(Some(end))).await
                else {
                    return Ok(parts);
                };
                self.nonce = Some(nonce?);
            }
        }
    }

    /// Order `payload` for `name`. The order names the certificate that it `replaces` as
    /// [`renew_certificate`] says.
    async fn new_order(
        &mut self,
        name: &str,
        mut payload: Value,
        replaces: Option<&str>,
    ) -> Result<Parts, CertError> {
        let url = self.directory.new_order.clone();
        let plain = payload.to_string();
        let replaces = replaces.filter(|_| self.directory.renewal_info.is_some());
        if let Some(replaces) = replaces {
            payload["replaces"] = replaces.into();
        }
        let mut answer = self
            .send("newOrder", &url, payload.to_string().as_bytes())
            .await?;
        // A refused nonce says nothing about the old certificate.
        if replaces.is_some()
            && answer.status.is_client_error()
            && !answer.is_rate_limit()
            && !answer.is_problem("badNonce")
        {
            tracing::info!(
                name,
                error = %status_err("newOrder", &answer),
                "the ACME CA does not take the order as a renewal; ordering without the old certificate"
            );
            answer = self.send("newOrder", &url, plain.as_bytes()).await?;
        }
        if !answer.status.is_success() {
            return Err(status_err("newOrder", &answer));
        }
        Ok(answer)
    }
}

/// The product of one successful ACME issuance: the ready-to-serve [`CertifiedKey`] **plus** the
/// raw PEM pair it was assembled from, so a caller that needs the on-disk `.crt` + `.key` (the
/// daemon's `tnet cert`, Go's `LocalClient.CertPair`) gets them from the *same* issuance without a
/// second order or any attempt to export the key out of the opaque `CertifiedKey`.
///
/// The two PEMs are exactly the bytes [`crate::cert::certified_key_from_pem`] consumed to build
/// [`certified`](Self::certified): [`cert_chain_pem`](Self::cert_chain_pem) is the leaf+intermediate
/// chain Let's Encrypt returned, and [`key_pem`](Self::key_pem) is the freshly generated leaf
/// private key (PKCS#8 PEM). They are guaranteed to match (the key matches the leaf), because
/// `certified_key_from_pem` verifies that before this value is returned.
///
/// # Secret handling
///
/// [`key_pem`](Self::key_pem) is **private key material**. It is never logged anywhere in this
/// crate; a holder must treat it the same way (persist to a `0600` file, never trace it). Only the
/// cert chain / name / success are safe to log.
pub struct IssuedCert {
    /// The ready-to-serve rustls cert+signing-key, built from the two PEMs below (key-matches-leaf
    /// already verified).
    pub certified: CertifiedKey,
    /// The leaf+chain certificate PEM exactly as Let's Encrypt returned it (safe to log/persist).
    pub cert_chain_pem: String,
    /// The leaf **private key** PEM (PKCS#8). Secret — never log it; persist to a `0600` file.
    pub key_pem: String,
}

fn build_csr(names: Vec<String>) -> Result<(Vec<u8>, String), CertError> {
    let mut cert_params = rcgen::CertificateParams::new(names)
        .map_err(|e| CertError::Acme(format!("building CSR params: {e}")))?;
    // Clear rcgen's default CommonName ("rcgen self signed cert"): Let's Encrypt treats a
    // non-empty CN as a requested identifier and rejects the finalize request when it does not
    // match the order. Leaving the subject empty lets the SAN carry the domain without hitting
    // the 64-byte CommonName length limit.
    cert_params.distinguished_name = rcgen::DistinguishedName::new();
    let cert_key = rcgen::KeyPair::generate()
        .map_err(|e| CertError::Acme(format!("generating cert key: {e}")))?;
    let csr = cert_params
        .serialize_request(&cert_key)
        .map_err(|e| CertError::Acme(format!("serializing CSR: {e}")))?;
    Ok((csr.der().to_vec(), cert_key.serialize_pem()))
}

/// Issue a real certificate for `name` via the full RFC 8555 DNS-01 flow against `directory_url`.
///
/// The certificate for a wildcard `*.host` also covers `host`.
///
/// `account_key` is the persisted ACME account key (see [`AcmeAccountKey::generate`]); `publisher`
/// is the control-plane seam ([`PublishTxt`]) that publishes the `_acme-challenge.<name>` TXT.
/// Returns an [`IssuedCert`] — the assembled [`CertifiedKey`] (leaf+chain from Let's Encrypt plus a
/// freshly generated cert key) ready to serve, **plus** the raw chain + leaf-key PEMs it was built
/// from (so a caller needing the on-disk `.crt`/`.key` pair gets them from this same issuance) — or
/// [`CertError`] on any ACME/HTTP failure (fail-closed: no cert is returned unless the order reached
/// `valid` and the chain assembled).
///
/// The leaf private key is generated fresh here and surfaced only as [`IssuedCert::key_pem`]; it is
/// never logged.
///
/// `directory_url` lets tests point at Pebble/staging; production is
/// [`LETS_ENCRYPT_PRODUCTION_DIRECTORY`].
pub async fn issue_certificate(
    name: &str,
    directory_url: &Url,
    account_key: &AcmeAccountKey,
    publisher: &(impl PublishTxt + Sync),
) -> Result<IssuedCert, CertError> {
    renew_certificate(name, None, directory_url, account_key, publisher).await
}

/// Ask the CA at `directory_url` when to renew the certificate with the ID `cert_id`
/// ([`crate::cert_renewal_id`]). `None` if the CA does not offer that (RFC 9773).
///
/// There is one try. Go `FetchRenewalInfo` (`tempfork/acme/acme.go:277-303`).
pub async fn renewal_info(
    directory_url: &Url,
    cert_id: &str,
) -> Result<Option<RenewalInfo>, CertError> {
    let get = async |what: &str, url: &Url| {
        let parts = acme_get(url).await?;
        if parts.status.is_success() {
            Ok(parts)
        } else {
            Err(status_err(what, &parts))
        }
    };
    let directory = parse_directory(&get("directory", directory_url).await?.body)?;
    let Some(base) = directory.renewal_info else {
        return Ok(None);
    };
    let url = format!("{}/{cert_id}", base.as_str().trim_end_matches('/'));
    let url = Url::parse(&url).map_err(|e| CertError::Acme(format!("renewalInfo URL: {e}")))?;
    let answer = get("renewalInfo", &url).await?;
    parse_renewal_info(&answer.body, answer.retry_after()).map(Some)
}

/// Parse a RenewalInfo object (RFC 9773 section 4.2).
fn parse_renewal_info(
    body: &[u8],
    retry_after: Option<Duration>,
) -> Result<RenewalInfo, CertError> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|e| CertError::Acme(format!("renewalInfo JSON: {e}")))?;
    let time = |k: &str| {
        let time = v
            .get("suggestedWindow")
            .and_then(|window| window.get(k)?.as_str())
            .ok_or_else(|| CertError::Acme(format!("renewalInfo missing {k}")))?;
        chrono::DateTime::parse_from_rfc3339(time)
            .map(|time| time.to_utc())
            .map_err(|e| CertError::Acme(format!("renewalInfo {k}: {e}")))
    };
    let explanation = v.get("explanationURL").and_then(Value::as_str);
    Ok(RenewalInfo {
        start: time("start")?,
        end: time("end")?,
        explanation_url: explanation.map(str::to_owned),
        retry_after,
    })
}

/// [`issue_certificate`] for a name that has a certificate already.
///
/// `replaces` is the ID of that certificate ([`crate::cert_renewal_id`]). The order names it if the CA
/// offers renewal information, so that the CA sees a renewal. Let's Encrypt has no rate limit for
/// those. A CA can refuse such an order, for example because another account ordered the old certificate
/// or because it was replaced before. Then there is one more try without the ID, except after a rate
/// limit or a refused nonce. Go `authorizeOrder` (`feature/acme/cert.go:635-665`).
pub async fn renew_certificate(
    name: &str,
    replaces: Option<&str>,
    directory_url: &Url,
    account_key: &AcmeAccountKey,
    publisher: &(impl PublishTxt + Sync),
) -> Result<IssuedCert, CertError> {
    let start = tokio::time::Instant::now();
    // 1. Directory.
    let dir = acme_get_retrying(directory_url, "directory", start, None).await?;
    // 2. The first request asks for a nonce.
    let mut session = Session {
        account_key,
        directory: parse_directory(&dir.body)?,
        kid: None,
        nonce: None,
        start,
    };

    // 3. newAccount (jwk header) → the account URL is the kid for all later requests.
    let account_payload = serde_json::json!({"termsOfServiceAgreed": true}).to_string();
    let new_account_url = session.directory.new_account.clone();
    let kid = session
        .post("newAccount", &new_account_url, account_payload.as_bytes())
        .await?
        .header("location")
        .ok_or_else(|| CertError::Acme("newAccount response missing Location (kid)".into()))?;
    session.kid = Some(kid);

    // 4. newOrder.
    let names = order_names(name);
    let identifiers: Vec<Value> = names
        .iter()
        .map(|name| serde_json::json!({"type": "dns", "value": name}))
        .collect();
    let order_payload = serde_json::json!({"identifiers": identifiers});
    let order_resp = session.new_order(name, order_payload, replaces).await?;
    let order_url = order_resp
        .header("location")
        .ok_or_else(|| CertError::Acme("newOrder response missing Location (order URL)".into()))?;
    let order: Value = serde_json::from_slice(&order_resp.body)
        .map_err(|e| CertError::Acme(format!("newOrder JSON: {e}")))?;
    let authorizations = order
        .get("authorizations")
        .and_then(Value::as_array)
        .ok_or_else(|| CertError::Acme("order missing authorizations".into()))?
        .iter()
        .filter_map(Value::as_str)
        .map(|url| Url::parse(url).map_err(|e| CertError::Acme(format!("authorization URL: {e}"))))
        .collect::<Result<Vec<_>, _>>()?;
    let finalize_url = order
        .get("finalize")
        .and_then(Value::as_str)
        .ok_or_else(|| CertError::Acme("order missing finalize URL".into()))?
        .to_string();

    // 5–6. For each authorization: find dns-01, publish TXT.
    let mut challenge_urls = Vec::new();
    for authz_url in &authorizations {
        let authz_resp = session.post("authorization", authz_url, &[]).await?;
        let authz: Value = serde_json::from_slice(&authz_resp.body)
            .map_err(|e| CertError::Acme(format!("authorization JSON: {e}")))?;
        // The CA can reuse the authorization of an earlier order (Go `issueACMECert`,
        // `feature/acme/cert.go:704-706`).
        if authz.get("status").and_then(Value::as_str) == Some("valid") {
            continue;
        }
        let challenge = authz
            .get("challenges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|c| c.get("type").and_then(Value::as_str) == Some("dns-01"))
            .ok_or_else(|| CertError::Acme("authorization has no dns-01 challenge".into()))?;
        let token = challenge
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| CertError::Acme("dns-01 challenge missing token".into()))?;
        let challenge_url = challenge
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| CertError::Acme("dns-01 challenge missing url".into()))?
            .to_string();

        // 6. key authorization + TXT digest, published via control's set-dns.
        let dns01 = prepare_dns01(name, token, account_key);
        publisher
            .publish_txt(&dns01.record_name, &dns01.txt_value)
            .await?;

        challenge_urls.push(
            Url::parse(&challenge_url)
                .map_err(|e| CertError::Acme(format!("challenge URL: {e}")))?,
        );
    }
    // 7. Signal ready only when every record is published and had time to spread: both records of a
    // wildcard have the same name, and a resolver of the CA can keep the first answer it gets (Go
    // `issueACMECert`, `feature/acme/cert.go:739-751`).
    if !challenge_urls.is_empty() {
        publisher.settle().await;
    }
    for challenge_url in &challenge_urls {
        // POST the challenge URL with payload `{}`.
        session
            .post("challenge-ready", challenge_url, b"{}")
            .await?;
    }
    for authz_url in &authorizations {
        poll_status(&mut session, authz_url, "authorization", &["valid"]).await?;
    }
    // The order becomes `ready` some time after its last authorization is valid, and a CA may refuse
    // to finalize it before (RFC 8555 section 7.4). Go `WaitOrder` ends at the same two states.
    let order_url =
        Url::parse(&order_url).map_err(|e| CertError::Acme(format!("order URL: {e}")))?;
    poll_status(&mut session, &order_url, "order", &["ready", "valid"]).await?;

    // 8. Finalize: fresh cert key + CSR for the names of the order.
    let (csr_der, cert_key_pem) = build_csr(names)?;
    let csr_b64 = b64u(&csr_der);

    let finalize_url =
        Url::parse(&finalize_url).map_err(|e| CertError::Acme(format!("finalize URL: {e}")))?;
    let finalize_payload = serde_json::json!({"csr": csr_b64}).to_string();
    session
        .post("finalize", &finalize_url, finalize_payload.as_bytes())
        .await?;

    // 9. Poll the order to valid → it then carries the certificate URL.
    let final_order = poll_status(&mut session, &order_url, "order", &["valid"]).await?;
    let certificate_url = final_order
        .get("certificate")
        .and_then(Value::as_str)
        .ok_or_else(|| CertError::Acme("valid order missing certificate URL".into()))?
        .to_string();

    // 10. Download the PEM chain (POST-as-GET) and assemble the CertifiedKey.
    let certificate_url = Url::parse(&certificate_url)
        .map_err(|e| CertError::Acme(format!("certificate URL: {e}")))?;
    let cert_resp = session
        .post("certificate-download", &certificate_url, &[])
        .await?;

    // Assemble the ready-to-serve `CertifiedKey` from the LE chain + the leaf key generated above,
    // and surface those SAME PEMs (one issuance, two consumers). `certified_key_from_pem` verifies
    // the key matches the leaf, so `IssuedCert` always carries a matched pair.
    let certified = certified_key_from_pem(&cert_resp.body, cert_key_pem.as_bytes())?;
    // The chain is bytes; LE returns ASCII PEM, but handle a non-UTF8 body as an ACME error rather
    // than assuming. (The leaf key PEM is already a `String` from `rcgen`.)
    let cert_chain_pem = String::from_utf8(cert_resp.body.to_vec())
        .map_err(|_| CertError::Acme("certificate chain PEM was not valid UTF-8".into()))?;
    Ok(IssuedCert {
        certified,
        cert_chain_pem,
        key_pem: cert_key_pem,
    })
}

/// Poll `url` (POST-as-GET) until its JSON `status` is one of `until`, returning the final JSON.
///
/// Errors on `status: "invalid"`, on exhausting [`MAX_POLL_TRIES`], or on HTTP failure. Honors a
/// `Retry-After` header (seconds, capped at [`MAX_RETRY_AFTER`]) when present, else waits
/// [`DEFAULT_POLL_DELAY`]. `what` names the resource for error messages.
async fn poll_status(
    session: &mut Session<'_>,
    url: &Url,
    what: &str,
    until: &[&str],
) -> Result<Value, CertError> {
    for _ in 0..MAX_POLL_TRIES {
        let resp = session.post(what, url, &[]).await?;
        let delay = poll_delay(resp.header("retry-after").as_deref());
        let value: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| CertError::Acme(format!("{what} poll JSON: {e}")))?;
        match value.get("status").and_then(Value::as_str) {
            Some(status) if until.contains(&status) => return Ok(value),
            Some("invalid") => {
                return Err(CertError::Acme(format!("{what} became invalid: {value}")));
            }
            _ => {
                tokio::time::sleep(delay).await;
            }
        }
    }
    Err(CertError::Acme(format!(
        "{what} did not reach {} within {MAX_POLL_TRIES} polls",
        until.join(" or ")
    )))
}

/// Delay before the next poll: the `Retry-After` header when present, capped at
/// [`MAX_RETRY_AFTER`], else [`DEFAULT_POLL_DELAY`].
fn poll_delay(header: Option<&str>) -> Duration {
    header
        .and_then(retry_after)
        .map_or(DEFAULT_POLL_DELAY, |wait| wait.min(MAX_RETRY_AFTER))
}

/// The wait that a `Retry-After` value asks for: whole seconds or an HTTP-date, as in Go
/// `retryAfter` (`tempfork/acme/http.go:95-104`). `None` if it is neither, or a date in the past.
fn retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if let Ok(secs) = value.parse() {
        return Some(Duration::from_secs(secs));
    }
    crate::tokio::parse_http_date(value)?
        .duration_since(std::time::SystemTime::now())
        .ok()
}

/// Wrap a non-2xx response's status + truncated body preview in [`CertError::Acme`], or in
/// [`CertError::RateLimited`] if the CA refused the request because of a rate limit.
fn status_err(what: &str, parts: &Parts) -> CertError {
    let mut preview = parts.body.to_vec();
    preview.truncate(512);
    let preview = String::from_utf8_lossy(&preview);
    let detail = format!("{what} returned status {}: {preview}", parts.status);
    if parts.is_rate_limit() {
        return CertError::RateLimited {
            retry_after: parts.retry_after().map(|wait| wait.min(MAX_RATE_LIMIT)),
            detail,
        };
    }
    CertError::Acme(detail)
}

#[cfg(all(test, feature = "acme"))]
mod tests {
    use std::pin::Pin;

    use super::*;

    /// A `PublishTxt` that records the (name, value) pairs it is asked to publish.
    struct MockPublisher {
        records: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl MockPublisher {
        fn new() -> Self {
            Self {
                records: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl PublishTxt for MockPublisher {
        fn publish_txt(
            &self,
            name: &str,
            value: &str,
        ) -> Pin<Box<dyn core::future::Future<Output = Result<(), CertError>> + Send + '_>>
        {
            self.records
                .lock()
                .unwrap()
                .push((name.to_string(), value.to_string()));
            Box::pin(async { Ok(()) })
        }
    }

    /// A freshly generated account key round-trips through PKCS#8 and yields valid JWK coords.
    fn fresh_key() -> AcmeAccountKey {
        let (_key, der) = AcmeAccountKey::generate().expect("generate");
        AcmeAccountKey::from_pkcs8(&der).expect("reload")
    }

    #[test]
    fn base64url_is_unpadded_and_url_safe() {
        // 0xFB 0xFF 0xFE encodes to "+/+ " in standard base64 → "-_-" region in URL-safe.
        let encoded = b64u(&[0xfb, 0xff, 0xbf]);
        assert!(!encoded.contains('='), "must have no padding: {encoded}");
        assert!(!encoded.contains('+'), "must be URL-safe: {encoded}");
        assert!(!encoded.contains('/'), "must be URL-safe: {encoded}");
        // This specific input exercises both URL-safe substitutions.
        assert_eq!(encoded, "-_-_");
    }

    #[test]
    fn canonical_jwk_is_lexical_and_whitespace_free() {
        let key = fresh_key();
        let canonical = key.canonical_jwk_json();
        // Exact member order crv<kty<x<y, no whitespace.
        assert!(canonical.starts_with(r#"{"crv":"P-256","kty":"EC","x":""#));
        assert!(canonical.ends_with(r#""}"#));
        assert!(!canonical.contains(' '));
        assert!(!canonical.contains('\n'));
        // Order check: crv index < kty index < x index < y index.
        let i_crv = canonical.find("crv").unwrap();
        let i_kty = canonical.find("kty").unwrap();
        let i_x = canonical.find(r#""x":"#).unwrap();
        let i_y = canonical.find(r#""y":"#).unwrap();
        assert!(i_crv < i_kty && i_kty < i_x && i_x < i_y);
    }

    #[test]
    fn thumbprint_is_43_char_unpadded_b64url() {
        let key = fresh_key();
        let tp = key.jwk_thumbprint();
        // SHA-256 → 32 bytes → 43 unpadded base64url chars.
        assert_eq!(tp.len(), 43, "thumbprint: {tp}");
        assert!(!tp.contains('='));
        assert!(!tp.contains('+') && !tp.contains('/'));
    }

    #[test]
    fn jwk_x_y_are_32_byte_coords() {
        let key = fresh_key();
        let (x, y) = key.public_xy();
        // 32 raw bytes → base64url-unpadded → 43 chars.
        assert_eq!(x.len(), 43, "x: {x}");
        assert_eq!(y.len(), 43, "y: {y}");
        assert!(!x.contains('=') && !y.contains('='));
    }

    #[test]
    fn prepare_dns01_key_authorization_and_txt_value() {
        let key = fresh_key();
        let dns01 = prepare_dns01("host.tail1234.ts.net", "tok-EN-FACE-123", &key);
        assert_eq!(dns01.record_name, "_acme-challenge.host.tail1234.ts.net");
        // txt_value = b64u(SHA256("tok.thumbprint")); always 43 unpadded base64url chars.
        assert_eq!(dns01.txt_value.len(), 43, "txt: {}", dns01.txt_value);
        assert!(!dns01.txt_value.contains('='));
        // Recompute independently to prove the exact key-authorization formula.
        let key_auth = format!("tok-EN-FACE-123.{}", key.jwk_thumbprint());
        let expected = b64u(&sha256(key_auth.as_bytes()));
        assert_eq!(dns01.txt_value, expected);
    }

    #[test]
    fn jws_has_three_fields_and_verifiable_signature() {
        let key = fresh_key();
        let jws = build_jws(
            &key,
            "https://acme.example/new-order",
            "abc-nonce",
            JwsKey::Kid("https://acme.example/acct/1"),
            b"{}",
        )
        .expect("build jws");
        let v: Value = serde_json::from_str(&jws).unwrap();
        let protected_b64 = v.get("protected").and_then(Value::as_str).unwrap();
        let payload_b64 = v.get("payload").and_then(Value::as_str).unwrap();
        let signature_b64 = v.get("signature").and_then(Value::as_str).unwrap();

        // Protected header decodes to the expected JSON with kid (not jwk).
        let protected_json = URL_SAFE_NO_PAD.decode(protected_b64).unwrap();
        let header: Value = serde_json::from_slice(&protected_json).unwrap();
        assert_eq!(header.get("alg").and_then(Value::as_str), Some("ES256"));
        assert_eq!(
            header.get("nonce").and_then(Value::as_str),
            Some("abc-nonce")
        );
        assert_eq!(
            header.get("url").and_then(Value::as_str),
            Some("https://acme.example/new-order")
        );
        assert_eq!(
            header.get("kid").and_then(Value::as_str),
            Some("https://acme.example/acct/1")
        );
        assert!(header.get("jwk").is_none());

        // Signature is the 64-byte fixed r||s form.
        let sig = URL_SAFE_NO_PAD.decode(signature_b64).unwrap();
        assert_eq!(sig.len(), 64, "ES256 fixed signature is 64 bytes");

        // Round-trip verify with ring to prove the signing input is correct.
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let peer = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            key.key_pair.public_key().as_ref(),
        );
        peer.verify(signing_input.as_bytes(), &sig)
            .expect("signature must verify");
    }

    #[test]
    fn newaccount_jws_uses_jwk_not_kid() {
        let key = fresh_key();
        let jws = build_jws(
            &key,
            "https://acme.example/new-acct",
            "n1",
            JwsKey::Jwk,
            br#"{"termsOfServiceAgreed":true}"#,
        )
        .expect("build jws");
        let v: Value = serde_json::from_str(&jws).unwrap();
        let protected_b64 = v.get("protected").and_then(Value::as_str).unwrap();
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected_b64).unwrap()).unwrap();
        let jwk = header.get("jwk").expect("newAccount uses jwk header");
        assert_eq!(jwk.get("crv").and_then(Value::as_str), Some("P-256"));
        assert_eq!(jwk.get("kty").and_then(Value::as_str), Some("EC"));
        assert!(header.get("kid").is_none());
    }

    #[tokio::test]
    async fn mock_publisher_records_the_challenge() {
        let key = fresh_key();
        let publisher = MockPublisher::new();
        let dns01 = prepare_dns01("host.tail1234.ts.net", "the-token", &key);
        publisher
            .publish_txt(&dns01.record_name, &dns01.txt_value)
            .await
            .unwrap();
        let records = publisher.records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, "_acme-challenge.host.tail1234.ts.net");
        assert_eq!(records[0].1, dns01.txt_value);
    }

    #[test]
    fn check_body_size_caps_at_max() {
        // At or below the cap is accepted; one byte over is rejected.
        check_body_size(0).expect("empty body ok");
        check_body_size(ACME_MAX_RESPONSE).expect("exactly at cap ok");
        let err = check_body_size(ACME_MAX_RESPONSE + 1).expect_err("over cap rejected");
        assert!(matches!(err, CertError::Acme(m) if m.contains("too large")));
    }

    #[test]
    fn generate_then_from_pkcs8_round_trips() {
        // `generate()` returns the key + its PKCS#8 DER to persist; reloading that exact DER must
        // succeed and yield identical JWK coordinates and thumbprint (the persistence contract).
        let (k1, der) = AcmeAccountKey::generate().expect("generate");
        let k2 = AcmeAccountKey::from_pkcs8(&der).expect("reload persisted DER");
        assert_eq!(k1.canonical_jwk_json(), k2.canonical_jwk_json());
        assert_eq!(k1.jwk_thumbprint(), k2.jwk_thumbprint());
        // Reloading the same DER a second time is also stable.
        let k3 = AcmeAccountKey::from_pkcs8(&der).expect("reload again");
        assert_eq!(k2.jwk_thumbprint(), k3.jwk_thumbprint());
    }

    /// A fixed, committed ECDSA P-256 account key (PKCS#8 DER), so the JWK/thumbprint below are
    /// reproducible byte-for-byte. Generated once with `AcmeAccountKey::generate()` and pinned.
    const FIXED_PKCS8_HEX: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420ed5474cb46ef01de295207f9f91ae8a8cca0b9d9a3182c9355328442f2ecc55aa144034200041e9b8e358664e3b6a4bb56c2301efcfdca4120fcef7574ed1bf1287882adb32b5a2f5597fd7eb76e3dd8f3744e7f4c1dde4c7384a27acc78d53fbcd16f4bc062";

    fn fixed_key() -> AcmeAccountKey {
        let der: Vec<u8> = (0..FIXED_PKCS8_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&FIXED_PKCS8_HEX[i..i + 2], 16).unwrap())
            .collect();
        AcmeAccountKey::from_pkcs8(&der).expect("load fixed key")
    }

    /// RFC 7638 known-answer test (self-pinned-literal variant). The existing thumbprint tests use
    /// freshly generated keys, so they only check shape/self-consistency — a member-reorder or a
    /// base64/digest drift in the live `newAccount` JWK would pass them yet break against Let's
    /// Encrypt. This pins the EXACT canonical bytes and an independently computed thumbprint for a
    /// FIXED key, so any reorder / whitespace / base64 / digest change breaks the test.
    ///
    /// (We pin our own canonical literal rather than the RFC's published RSA example, which is not a
    /// P-256 vector; the literal is the engine's `canonical_jwk_json()` output captured once and
    /// hardcoded here. The thumbprint RHS is recomputed via `ring` directly, independent of the
    /// function under test's internal path.)
    #[test]
    fn jwk_thumbprint_known_answer_rfc7638() {
        let key = fixed_key();

        // 1. The canonical JWK string is byte-for-byte the RFC 7638 §3 form: members in lexical
        //    order (crv < kty < x < y) with ZERO whitespace. This is the regression guard the
        //    fresh-key tests lack — a reorder here silently breaks LE.
        const EXPECTED_CANONICAL: &str = r#"{"crv":"P-256","kty":"EC","x":"HpuONYZk47aku1bCMB78_cpBIPzvdXTtG_EoeIKtsys","y":"Wi9Vl_1-t2492PN0Tn9MHd5Mc4Siesx41T-80W9LwGI"}"#;
        assert_eq!(
            key.canonical_jwk_json(),
            EXPECTED_CANONICAL,
            "canonical JWK must be byte-identical (member order + no whitespace)"
        );

        // 2. Independent-path thumbprint: SHA-256 of THAT exact literal, base64url-unpadded, computed
        //    here with `ring::digest` + `URL_SAFE_NO_PAD` directly (not via `jwk_thumbprint`'s code).
        let expected_thumbprint = URL_SAFE_NO_PAD.encode(
            ring::digest::digest(&ring::digest::SHA256, EXPECTED_CANONICAL.as_bytes()).as_ref(),
        );
        assert_eq!(
            key.jwk_thumbprint(),
            expected_thumbprint,
            "thumbprint must equal base64url_nopad(SHA256(canonical JWK))"
        );
        // Also pin the literal known-answer constant (captured once from the fixed key).
        assert_eq!(
            key.jwk_thumbprint(),
            "8NZV0yNd0fBPk--o9T4HK4Koyyb9cv_I9w5TfuDqiqo"
        );
    }

    /// The `jwk` embedded in the `newAccount` JWS header (`public_jwk`) must serialize with the SAME
    /// member order as `canonical_jwk_json` (the thumbprint input). If the header JWK and the
    /// thumbprint input disagree on order, Let's Encrypt computes a different thumbprint than we
    /// publish in the DNS-01 TXT and silently fails — exactly the silent-LE-failure the auditor
    /// flagged. Pinning byte-equality of the header JWK to the canonical string guards it.
    #[test]
    fn public_jwk_header_member_order_matches_canonical() {
        let key = fixed_key();
        // `serde_json::Value` (a `BTreeMap`) serializes object keys in sorted order, which for these
        // members (crv < kty < x < y) is the canonical order — assert it byte-for-byte.
        let header_jwk = serde_json::to_string(&key.public_jwk()).unwrap();
        assert_eq!(
            header_jwk,
            key.canonical_jwk_json(),
            "newAccount header JWK must be byte-identical-ordered to the thumbprint input"
        );
    }

    // ----- Offline ACME state-machine coverage -----
    //
    // SEAM STATUS: the full order→authz→challenge→poll→finalize flow lives in `issue_certificate`,
    // which is HARD-WIRED to `ts_http_util` via the free functions `acme_get` / `acme_post`
    // (`ts_http_util::http1::connect_tls`). There is NO injectable HTTP-client/transport trait — the
    // flow takes only `(name, directory_url, account_key, publisher)`, so a mock transport cannot be
    // substituted without refactoring production code to add a seam. Per the task scope, we do NOT
    // add that seam in this pass. The only network-driving end-to-end coverage remains the env-gated
    // Pebble integration test elsewhere.
    //
    // What IS testable offline without a refactor are the pure helpers the state machine is built
    // from: directory parsing, header extraction (the `Replay-Nonce` /
    // `Location` / `Retry-After` reads), and error formatting. We cover those below. (The JWS/JWK/
    // DNS-01 builders and the response-size cap are already covered by the tests above.)

    /// A server `Retry-After` is honored up to [`MAX_RETRY_AFTER`], so one huge or hostile value
    /// cannot park a renewal for days; the total wait stays bounded by [`MAX_POLL_TRIES`].
    #[test]
    fn poll_delay_honors_and_caps_retry_after() {
        assert_eq!(poll_delay(None), DEFAULT_POLL_DELAY);
        assert_eq!(poll_delay(Some("not a number")), DEFAULT_POLL_DELAY);
        assert_eq!(poll_delay(Some(" 7 ")), Duration::from_secs(7));
        assert_eq!(poll_delay(Some("360")), Duration::from_secs(360));
        assert_eq!(poll_delay(Some("86400")), Duration::from_secs(10 * 60));
        assert_eq!(
            poll_delay(Some("18446744073709551615")),
            Duration::from_secs(10 * 60)
        );
    }

    /// `parse_directory` extracts exactly the three endpoint URLs the flow uses, ignoring extras.
    #[test]
    fn parse_directory_extracts_three_endpoints() {
        let body = br#"{
            "newNonce": "https://acme.example/acme/new-nonce",
            "newAccount": "https://acme.example/acme/new-acct",
            "newOrder": "https://acme.example/acme/new-order",
            "revokeCert": "https://acme.example/acme/revoke-cert",
            "meta": {"termsOfService": "https://acme.example/tos"}
        }"#;
        let dir = match parse_directory(body) {
            Ok(d) => d,
            Err(e) => panic!("valid directory must parse: {e:?}"),
        };
        assert_eq!(
            dir.new_nonce.as_str(),
            "https://acme.example/acme/new-nonce"
        );
        assert_eq!(
            dir.new_account.as_str(),
            "https://acme.example/acme/new-acct"
        );
        assert_eq!(
            dir.new_order.as_str(),
            "https://acme.example/acme/new-order"
        );
    }

    /// A directory missing a required endpoint is a fail-closed `CertError::Acme`, naming the field.
    #[test]
    fn parse_directory_missing_field_errors() {
        // No `newOrder`.
        let body = br#"{
            "newNonce": "https://acme.example/acme/new-nonce",
            "newAccount": "https://acme.example/acme/new-acct"
        }"#;
        let err = match parse_directory(body) {
            Err(e) => e,
            Ok(_) => panic!("missing newOrder must error"),
        };
        assert!(
            matches!(err, CertError::Acme(m) if m.contains("newOrder")),
            "error must name the missing field"
        );
    }

    /// A directory whose endpoint is not a valid URL is rejected (fail-closed).
    #[test]
    fn parse_directory_bad_url_errors() {
        let body = br#"{
            "newNonce": "not a url",
            "newAccount": "https://acme.example/acme/new-acct",
            "newOrder": "https://acme.example/acme/new-order"
        }"#;
        let err = match parse_directory(body) {
            Err(e) => e,
            Ok(_) => panic!("invalid URL must error"),
        };
        assert!(matches!(err, CertError::Acme(_)), "got {err:?}");
    }

    /// Non-JSON directory body is rejected.
    #[test]
    fn parse_directory_non_json_errors() {
        let err = match parse_directory(b"<html>not json</html>") {
            Err(e) => e,
            Ok(_) => panic!("non-JSON must error"),
        };
        assert!(
            matches!(err, CertError::Acme(m) if m.contains("directory JSON")),
            "error must indicate a directory JSON parse failure"
        );
    }

    /// `Parts::header` reads a present header case-insensitively (the flow reads `replay-nonce`,
    /// `location`, `retry-after`) and returns `None` for an absent one — the exact nonce/Location
    /// extraction the state machine depends on.
    #[test]
    fn parts_header_read_and_absent() {
        let mut headers = HeaderMap::new();
        headers.insert(
            ts_http_util::HeaderName::from_static("replay-nonce"),
            ts_http_util::HeaderValue::from_static("nonce-abc-123"),
        );
        headers.insert(
            ts_http_util::HeaderName::from_static("location"),
            ts_http_util::HeaderValue::from_static("https://acme.example/acct/42"),
        );
        let parts = Parts {
            status: StatusCode::OK,
            headers,
            body: bytes::Bytes::new(),
        };
        // `http::HeaderMap` lookup is case-insensitive — assert the flow can read these regardless of
        // the case the server used.
        assert_eq!(
            parts.header("Replay-Nonce").as_deref(),
            Some("nonce-abc-123")
        );
        assert_eq!(
            parts.header("replay-nonce").as_deref(),
            Some("nonce-abc-123")
        );
        assert_eq!(
            parts.header("location").as_deref(),
            Some("https://acme.example/acct/42")
        );
        assert_eq!(parts.header("retry-after"), None);
    }

    /// `status_err` (the error path used when the server returns a non-2xx, e.g. an order that goes
    /// `invalid` or any 4xx/5xx) names the failing step, includes the status, and previews the body.
    #[test]
    fn status_err_includes_step_status_and_body_preview() {
        let parts = Parts {
            status: StatusCode::FORBIDDEN,
            headers: HeaderMap::new(),
            body: bytes::Bytes::from_static(
                br#"{"type":"urn:ietf:params:acme:error:unauthorized"}"#,
            ),
        };
        let err = status_err("newOrder", &parts);
        let CertError::Acme(msg) = err else {
            panic!("expected CertError::Acme, got {err:?}");
        };
        assert!(msg.contains("newOrder"), "names the step: {msg}");
        assert!(msg.contains("403"), "includes the status: {msg}");
        assert!(msg.contains("unauthorized"), "previews the body: {msg}");
    }

    /// `status_err` truncates a huge body to the 512-byte preview rather than echoing it whole.
    #[test]
    fn status_err_truncates_long_body() {
        let big = vec![b'x'; 4096];
        let parts = Parts {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            headers: HeaderMap::new(),
            body: bytes::Bytes::from(big),
        };
        let CertError::Acme(msg) = status_err("finalize", &parts) else {
            panic!("expected CertError::Acme");
        };
        // The preview is capped at 512 bytes; the whole message stays bounded well under the body.
        assert!(
            msg.len() < 700,
            "preview must be truncated, got {} chars",
            msg.len()
        );
        assert!(msg.contains("finalize") && msg.contains("500"));
    }

    #[tokio::test]
    async fn acme_connect_refuses_non_loopback_http() {
        let url: Url = "http://acme.example.com/dir".parse().unwrap();
        let err = match acme_connect(&url).await {
            Err(e) => e,
            Ok(_) => panic!("non-loopback http must be refused"),
        };
        assert!(matches!(err, CertError::Acme(msg) if msg.contains("not allowed")));
    }

    /// The TXT records that a [`FakeCa`] sees, as `(name, value)`.
    type TxtRecords = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

    impl PublishTxt for TxtRecords {
        fn publish_txt(
            &self,
            name: &str,
            value: &str,
        ) -> Pin<Box<dyn core::future::Future<Output = Result<(), CertError>> + Send + '_>>
        {
            self.lock().unwrap().push((name.into(), value.into()));
            Box::pin(async { Ok(()) })
        }

        fn settle(&self) -> Pin<Box<dyn core::future::Future<Output = ()> + Send + '_>> {
            Box::pin(async {})
        }
    }

    /// One HTTP answer of a [`FakeCa`]: status line, extra header lines, body.
    type Answer = (&'static str, String, String);

    fn problem(status: &'static str, kind: &str) -> Answer {
        let body = format!(r#"{{"type":"urn:ietf:params:acme:error:{kind}","detail":"{kind}"}}"#);
        (status, String::new(), body)
    }

    /// What a [`FakeCa`] knows about its one account and one order.
    #[derive(Default)]
    struct CaState {
        /// The path of every request so far.
        requests: Vec<String>,
        /// Answers to give once each, before the normal one, to a request for that path.
        scripted: Vec<(&'static str, Answer)>,
        nonces: std::collections::HashSet<String>,
        next_nonce: u64,
        /// The names of the order, and whether the authorization of each is valid.
        names: Vec<(String, bool)>,
        /// How many authorizations of the order, from the first, are valid from an earlier order.
        reused: usize,
        /// How often the order still shows `pending` after all its authorizations are valid.
        pending_polls: usize,
        ready: bool,
        chain: String,
        /// The answer to a question for renewal information. `None` for a CA without it.
        renewal_info: Option<Answer>,
        /// The payload of every `newOrder` that it read.
        orders: Vec<Value>,
        /// The public key of the last account that logged in.
        account: Value,
        /// The account that ordered the certificate which a renewal replaces. `null` for any.
        owner: Value,
    }

    /// An in-process ACME CA on loopback. It never touches a real one. It checks what Let's Encrypt
    /// checks of the flow: each nonce is used once, the TXT record is there when a challenge is
    /// accepted, the order is ready before it is finalized, and the CSR has exactly the names of the
    /// order, its common name included. It does not check signatures.
    struct FakeCa {
        directory: Url,
        state: std::sync::Arc<std::sync::Mutex<CaState>>,
        records: TxtRecords,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for FakeCa {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl FakeCa {
        async fn start(state: CaState) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let directory = format!("{base}/dir").parse().unwrap();
            let state = std::sync::Arc::new(std::sync::Mutex::new(state));
            let records = TxtRecords::default();
            let (state_srv, records_srv) = (state.clone(), records.clone());
            let task = tokio::spawn(async move {
                while let Ok((sock, _)) = listener.accept().await {
                    serve_one(sock, |path, body| {
                        state_srv
                            .lock()
                            .unwrap()
                            .answer(&base, path, body, &records_srv)
                    })
                    .await;
                }
            });
            Self {
                directory,
                state,
                records,
                task,
            }
        }

        async fn issue(&self, name: &str) -> Result<IssuedCert, CertError> {
            issue_certificate(name, &self.directory, &fresh_key(), &self.records).await
        }

        /// How often `path` was requested.
        fn requests(&self, path: &str) -> usize {
            let state = self.state.lock().unwrap();
            state.requests.iter().filter(|p| *p == path).count()
        }
    }

    /// Read one HTTP request and write the answer of `answer` to its path and body.
    async fn serve_one(
        mut sock: tokio::net::TcpStream,
        answer: impl FnOnce(&str, &[u8]) -> Answer,
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut buf = Vec::new();
        let (head, body_at) = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break (String::from_utf8_lossy(&buf[..pos]).into_owned(), pos + 4);
            }
            if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                return;
            }
        };
        let body_len = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.trim().parse().unwrap());
        while buf.len() < body_at + body_len {
            if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                return;
            }
        }
        let path = head.split_whitespace().nth(1).unwrap_or("/");
        let (status, headers, body) = answer(path, &buf[body_at..]);
        let reply = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        drop(sock.write_all(reply.as_bytes()).await);
    }

    impl CaState {
        fn answer(&mut self, base: &str, path: &str, body: &[u8], records: &TxtRecords) -> Answer {
            self.requests.push(path.to_owned());
            let (status, headers, body) = self.route(base, path, body, records);
            self.next_nonce += 1;
            let nonce = format!("nonce-{}", self.next_nonce);
            self.nonces.insert(nonce.clone());
            (status, format!("{headers}Replay-Nonce: {nonce}\r\n"), body)
        }

        fn route(&mut self, base: &str, path: &str, body: &[u8], records: &TxtRecords) -> Answer {
            let ok = |body: String| ("200 OK", String::new(), body);
            if path == "/dir" {
                let mut directory = serde_json::json!({
                    "newNonce": format!("{base}/nonce"),
                    "newAccount": format!("{base}/acct"),
                    "newOrder": format!("{base}/new-order"),
                });
                if self.renewal_info.is_some() {
                    directory["renewalInfo"] = format!("{base}/ari").into();
                }
                return ok(directory.to_string());
            }
            if path.starts_with("/ari/") {
                return self.renewal_info.clone().unwrap();
            }
            if path == "/nonce" {
                if let Some(at) = self.scripted.iter().position(|(p, _)| *p == path) {
                    return self.scripted.remove(at).1;
                }
                return ok(String::new());
            }

            // Everything else is a signed POST.
            let field = |v: &Value, k: &str| {
                let raw = URL_SAFE_NO_PAD.decode(v[k].as_str().unwrap()).unwrap();
                serde_json::from_slice::<Value>(&raw).unwrap_or_default()
            };
            let jws: Value = serde_json::from_slice(body).unwrap();
            let nonce = field(&jws, "protected")["nonce"]
                .as_str()
                .unwrap()
                .to_owned();
            if !self.nonces.remove(&nonce) {
                return problem("400 Bad Request", "badNonce");
            }
            let payload = field(&jws, "payload");
            if path == "/new-order" {
                self.orders.push(payload.clone());
            }
            if let Some(at) = self.scripted.iter().position(|(p, _)| *p == path) {
                return self.scripted.remove(at).1;
            }

            let order = |status: &str, names: usize| {
                let authz: Vec<_> = (0..names).map(|i| format!("{base}/authz/{i}")).collect();
                serde_json::json!({
                    "status": status,
                    "authorizations": authz,
                    "finalize": format!("{base}/finalize"),
                    "certificate": format!("{base}/cert"),
                })
                .to_string()
            };
            match path {
                "/acct" => {
                    self.account = field(&jws, "protected")["jwk"].clone();
                    let location = format!("Location: {base}/acct/1\r\n");
                    ("201 Created", location, r#"{"status":"valid"}"#.into())
                }
                // As Let's Encrypt (`validateReplacementOrder`).
                "/new-order"
                    if !payload["replaces"].is_null()
                        && !self.owner.is_null()
                        && self.owner != self.account =>
                {
                    problem("403 Forbidden", "unauthorized")
                }
                "/new-order" => {
                    self.names = payload["identifiers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .enumerate()
                        .map(|(i, id)| (id["value"].as_str().unwrap().to_owned(), i < self.reused))
                        .collect();
                    let location = format!("Location: {base}/order\r\n");
                    ("201 Created", location, order("pending", self.names.len()))
                }
                "/order" if !self.chain.is_empty() => ok(order("valid", self.names.len())),
                "/order" => {
                    let valid = self.names.iter().all(|(_, valid)| *valid);
                    if valid && self.pending_polls > 0 {
                        self.pending_polls -= 1;
                    } else {
                        self.ready = valid;
                    }
                    let status = if self.ready { "ready" } else { "pending" };
                    let (code, _, body) = ok(order(status, self.names.len()));
                    (code, "Retry-After: 0\r\n".into(), body)
                }
                "/finalize" if !self.ready => problem("403 Forbidden", "orderNotReady"),
                "/finalize" => {
                    let csr = payload["csr"].as_str().unwrap();
                    let csr = URL_SAFE_NO_PAD.decode(csr).unwrap();
                    let want: std::collections::BTreeSet<_> =
                        self.names.iter().map(|(n, _)| n.clone()).collect();
                    if csr_identifiers(&csr) != want {
                        return problem("403 Forbidden", "unauthorized");
                    }
                    self.chain = sign_csr(&csr, want.into_iter().collect());
                    ok(order("processing", self.names.len()))
                }
                "/cert" => ok(self.chain.clone()),
                _ => {
                    let (kind, index) = path[1..].split_once('/').unwrap();
                    let (name, valid) = &mut self.names[index.parse::<usize>().unwrap()];
                    // An authorization names the base domain of a wildcard (RFC 8555 section 7.1.4).
                    let base_name = name.strip_prefix("*.").unwrap_or(name);
                    let record = format!("_acme-challenge.{base_name}");
                    let status = match (kind, *valid) {
                        ("chall", _) => {
                            *valid = records.lock().unwrap().iter().any(|(n, _)| *n == record);
                            "processing"
                        }
                        ("authz", true) => "valid",
                        ("authz", false)
                            if self.requests.iter().any(|p| p.starts_with("/chall")) =>
                        {
                            "invalid"
                        }
                        _ => "pending",
                    };
                    ok(serde_json::json!({
                        "status": status,
                        "identifier": {"type": "dns", "value": base_name},
                        "challenges": [{
                            "type": "dns-01",
                            "url": format!("{base}/chall/{index}"),
                            "token": format!("token-{index}"),
                        }],
                    })
                    .to_string())
                }
            }
        }
    }

    fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let &tag = input.first()?;
        let &len_byte = input.get(1)?;
        let (len, hdr) = if len_byte & 0x80 == 0 {
            (usize::from(len_byte), 2)
        } else {
            let n = usize::from(len_byte & 0x7f);
            let mut len = 0usize;
            for &b in input.get(2..2 + n)? {
                len = (len << 8) | usize::from(b);
            }
            (len, 2 + n)
        };
        Some((tag, input.get(hdr..hdr + len)?, input.get(hdr + len..)?))
    }

    struct CsrPubKey(Vec<u8>);
    impl rcgen::PublicKeyData for CsrPubKey {
        fn der_bytes(&self) -> &[u8] {
            &self.0
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }

    fn csr_pubkey(csr_der: &[u8]) -> CsrPubKey {
        let (_, req_seq, _) = der_tlv(csr_der).unwrap();
        let (_, cri, _) = der_tlv(req_seq).unwrap();
        let (_, _, rest) = der_tlv(cri).unwrap();
        let (_, _, rest) = der_tlv(rest).unwrap();
        let (_, spki, _) = der_tlv(rest).unwrap();
        let (_, _, rest) = der_tlv(spki).unwrap();
        let (_, bit_str, _) = der_tlv(rest).unwrap();
        CsrPubKey(bit_str[1..].to_vec())
    }

    // Extract the set of requested identifiers from a PKCS#10 CSR the way Let's Encrypt
    // (Boulder) does: Subject CommonName (if any) plus all SAN dNSName entries.
    fn csr_identifiers(csr_der: &[u8]) -> std::collections::BTreeSet<String> {
        const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
        const OID_EXT_REQ: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
        const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

        let mut idents = std::collections::BTreeSet::new();
        let (_, req_seq, _) = der_tlv(csr_der).unwrap();
        let (_, cri, _) = der_tlv(req_seq).unwrap();
        // version
        let (_, _, rest) = der_tlv(cri).unwrap();
        // subject (Name = SEQUENCE OF RDN)
        let (_, mut subject, rest) = der_tlv(rest).unwrap();
        while !subject.is_empty() {
            let (_, mut rdn, next_rdn) = der_tlv(subject).unwrap();
            subject = next_rdn;
            while !rdn.is_empty() {
                let (_, atv, next_atv) = der_tlv(rdn).unwrap();
                rdn = next_atv;
                let (oid_tag, oid_val, after_oid) = der_tlv(atv).unwrap();
                let (_, val_bytes, _) = der_tlv(after_oid).unwrap();
                if oid_tag == 0x06 && oid_val == OID_COMMON_NAME && !val_bytes.is_empty() {
                    idents.insert(String::from_utf8_lossy(val_bytes).into_owned());
                }
            }
        }
        // subjectPKInfo
        let (_, _, rest) = der_tlv(rest).unwrap();
        // attributes [0] IMPLICIT
        if let Some((0xa0, mut attrs, _)) = der_tlv(rest) {
            while !attrs.is_empty() {
                let (_, attr, next_attr) = der_tlv(attrs).unwrap();
                attrs = next_attr;
                let (oid_tag, oid_val, after_oid) = der_tlv(attr).unwrap();
                if oid_tag != 0x06 || oid_val != OID_EXT_REQ {
                    continue;
                }
                let (_, vals_set, _) = der_tlv(after_oid).unwrap();
                let (_, mut exts, _) = der_tlv(vals_set).unwrap();
                while !exts.is_empty() {
                    let (_, ext, next_ext) = der_tlv(exts).unwrap();
                    exts = next_ext;
                    let (e_tag, e_oid, after_e_oid) = der_tlv(ext).unwrap();
                    if e_tag != 0x06 || e_oid != OID_SAN {
                        continue;
                    }
                    let (mut t, mut v, rem) = der_tlv(after_e_oid).unwrap();
                    if t == 0x01 {
                        // optional critical BOOLEAN
                        let next = der_tlv(rem).unwrap();
                        t = next.0;
                        v = next.1;
                    }
                    if t == 0x04 {
                        let (_, mut gnames, _) = der_tlv(v).unwrap();
                        while !gnames.is_empty() {
                            let (gn_tag, gn_val, next_gn) = der_tlv(gnames).unwrap();
                            gnames = next_gn;
                            assert_eq!(gn_tag, 0x82, "a dNSName");
                            idents.insert(String::from_utf8_lossy(gn_val).into_owned());
                        }
                    }
                }
            }
        }
        idents
    }

    /// The chain of a certificate for `names` and the key of the request `csr`, from a new CA.
    fn sign_csr(csr: &[u8], names: Vec<String>) -> String {
        let ca_params = rcgen::CertificateParams::new(vec!["fake-acme-ca.local".into()]).unwrap();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf = rcgen::CertificateParams::new(names).unwrap();
        let leaf = leaf.signed_by(&csr_pubkey(csr), &ca, &ca_key).unwrap();
        format!("{}{}", leaf.pem(), ca.pem())
    }

    /// The whole flow for one name, from the directory to the certificate.
    #[tokio::test]
    async fn issue_certificate_against_fake_acme_server() {
        let ca = FakeCa::start(CaState::default()).await;
        let account_key = fresh_key();
        let issued = issue_certificate(
            "node.tailnet.ts.net",
            &ca.directory,
            &account_key,
            &ca.records,
        )
        .await
        .expect("the fake CA issues");

        let expected = prepare_dns01("node.tailnet.ts.net", "token-0", &account_key);
        assert_eq!(
            *ca.records.lock().unwrap(),
            [(
                "_acme-challenge.node.tailnet.ts.net".to_owned(),
                expected.txt_value
            )]
        );
        assert!(issued.cert_chain_pem.contains("BEGIN CERTIFICATE"));
        assert!(issued.key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(!issued.certified.cert.is_empty());
    }

    const OLD: &str = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE";

    /// A CA with renewal information, and `state` for the rest.
    async fn ca_with_renewal_info(state: CaState) -> FakeCa {
        let window = r#"{"suggestedWindow":{"start":"2026-01-02T04:00:00Z","end":"2026-01-03T04:00:00+01:00"},"explanationURL":"https://ca.example/why"}"#;
        let answer = ("200 OK", "Retry-After: 21600\r\n".into(), window.into());
        FakeCa::start(CaState {
            renewal_info: Some(answer),
            ..state
        })
        .await
    }

    /// Renew with `key` and return what each order said about the old certificate.
    async fn renew(
        ca: &FakeCa,
        key: &AcmeAccountKey,
    ) -> (Result<IssuedCert, CertError>, Vec<Value>) {
        let name = "node.tailnet.ts.net";
        let result = renew_certificate(name, Some(OLD), &ca.directory, key, &ca.records).await;
        let state = ca.state.lock().unwrap();
        let replaces = state.orders.iter().map(|o| o["replaces"].clone());
        (result, replaces.collect())
    }

    #[tokio::test]
    async fn the_ca_says_when_to_renew() {
        let ca = ca_with_renewal_info(CaState::default()).await;
        let info = renewal_info(&ca.directory, OLD).await.unwrap().unwrap();
        assert_eq!(info.start.to_string(), "2026-01-02 04:00:00 UTC");
        assert_eq!(info.end.to_string(), "2026-01-03 03:00:00 UTC");
        assert_eq!(
            info.explanation_url.as_deref(),
            Some("https://ca.example/why")
        );
        assert_eq!(info.retry_after, Some(Duration::from_secs(21600)));
        assert_eq!(ca.requests(&format!("/ari/{OLD}")), 1);

        // One without it is not asked.
        let ca = FakeCa::start(CaState::default()).await;
        assert_eq!(renewal_info(&ca.directory, OLD).await.unwrap(), None);
        assert_eq!(ca.state.lock().unwrap().requests, ["/dir"]);
    }

    /// Each bad answer is an error, after one try.
    #[tokio::test]
    async fn a_bad_answer_about_the_renewal_is_an_error() {
        let ok = |body: &str| ("200 OK", String::new(), body.to_owned());
        let limit = (
            "429 Too Many Requests",
            "Retry-After: 7200\r\n".into(),
            String::new(),
        );
        for (what, answer) in [
            ("not found", problem("404 Not Found", "malformed")),
            ("server error", problem("500 Oops", "serverInternal")),
            ("rate limit", limit),
            ("no JSON", ok("<html>")),
            ("no window", ok("{}")),
            (
                "no end",
                ok(r#"{"suggestedWindow":{"start":"2026-01-02T04:00:00Z"}}"#),
            ),
            (
                "no time",
                ok(r#"{"suggestedWindow":{"start":"now","end":"later"}}"#),
            ),
            ("a number", ok(r#"{"suggestedWindow":{"start":1,"end":2}}"#)),
        ] {
            let ca = FakeCa::start(CaState {
                renewal_info: Some(answer),
                ..CaState::default()
            })
            .await;
            match renewal_info(&ca.directory, OLD).await {
                Err(CertError::RateLimited { retry_after, .. }) if what == "rate limit" => {
                    assert_eq!(retry_after, Some(Duration::from_secs(7200)));
                }
                Err(CertError::Acme(_)) if what != "rate limit" => {}
                other => panic!("{what}: {other:?}"),
            }
            assert_eq!(ca.requests(&format!("/ari/{OLD}")), 1, "{what}");
        }
    }

    /// An order names the old certificate, but only if the CA has renewal information.
    #[tokio::test]
    async fn a_renewal_names_the_old_certificate() {
        let ca = ca_with_renewal_info(CaState::default()).await;
        let (issued, orders) = renew(&ca, &fresh_key()).await;
        assert!(issued.is_ok());
        assert_eq!(orders, [OLD]);

        let ca = FakeCa::start(CaState::default()).await;
        let (issued, orders) = renew(&ca, &fresh_key()).await;
        assert!(issued.is_ok());
        assert_eq!(orders, [Value::Null]);
    }

    /// The CA can refuse an order because of the old certificate. Then one without it follows at once. A rate limit
    /// ends the order, and a temporary error changes nothing about it.
    #[tokio::test]
    async fn a_refused_renewal_becomes_an_ordinary_order() {
        let old = Value::from(OLD);
        for (status, kind) in [
            ("400 Bad Request", "malformed"),
            ("403 Forbidden", "unauthorized"),
            ("404 Not Found", "malformed"),
            ("409 Conflict", "alreadyReplaced"),
        ] {
            let ca = ca_with_renewal_info(CaState {
                scripted: vec![("/new-order", problem(status, kind))],
                ..CaState::default()
            })
            .await;
            let (issued, orders) = renew(&ca, &fresh_key()).await;
            assert!(issued.is_ok(), "{status}");
            assert_eq!(orders, [old.clone(), Value::Null], "{status}");
        }

        // The second refusal is final.
        let refused = ("/new-order", problem("403 Forbidden", "unauthorized"));
        let ca = ca_with_renewal_info(CaState {
            scripted: vec![refused; 3],
            ..CaState::default()
        })
        .await;
        let (issued, orders) = renew(&ca, &fresh_key()).await;
        assert!(matches!(issued, Err(CertError::Acme(_))));
        assert_eq!(orders, [old.clone(), Value::Null]);

        let (status, _, body) = problem("429 Too Many Requests", "rateLimited");
        let limit = (status, "Retry-After: 7200\r\n".to_owned(), body);
        let ca = ca_with_renewal_info(CaState {
            scripted: vec![("/new-order", limit)],
            ..CaState::default()
        })
        .await;
        let (issued, orders) = renew(&ca, &fresh_key()).await;
        assert!(matches!(issued, Err(CertError::RateLimited { .. })));
        assert_eq!(orders, [OLD]);

        let ca = ca_with_renewal_info(CaState {
            scripted: repeated("/new-order", "500 Oops", "serverInternal", 1),
            ..CaState::default()
        })
        .await;
        let (issued, orders) = renew(&ca, &fresh_key()).await;
        assert!(issued.is_ok());
        assert_eq!(orders, [old.clone(), old]);
    }

    /// The key in the node's state comes before the one in the certificate folder, so the old certificate can be
    /// from another account. That costs one refused request.
    #[tokio::test]
    async fn a_certificate_of_another_account_is_renewed_too() {
        let (first, second) = (fresh_key(), fresh_key());
        for (key, orders) in [(&first, 1), (&second, 2)] {
            let ca = ca_with_renewal_info(CaState::default()).await;
            let old = issue_certificate("node.tailnet.ts.net", &ca.directory, &first, &ca.records);
            assert!(old.await.is_ok());
            {
                let mut state = ca.state.lock().unwrap();
                let account = state.account.clone();
                assert!(account.is_object());
                *state = CaState {
                    renewal_info: state.renewal_info.take(),
                    owner: account,
                    ..CaState::default()
                };
            }
            let (issued, sent) = renew(&ca, key).await;
            assert!(issued.is_ok());
            assert_eq!(sent.len(), orders);
            assert_eq!(sent[0], OLD);
        }
    }

    /// A wrong address for the renewal information does not stop an order.
    #[test]
    fn a_directory_with_a_bad_renewal_info_is_used() {
        for bad in ["null", "7", r#""no url""#] {
            let directory = format!(
                r#"{{"newNonce":"https://a/n","newAccount":"https://a/a","newOrder":"https://a/o","renewalInfo":{bad}}}"#
            );
            assert!(
                parse_directory(directory.as_bytes())
                    .unwrap()
                    .renewal_info
                    .is_none()
            );
        }
    }

    #[test]
    fn csr_omits_rcgen_default_common_name() {
        let (csr_der, _key_pem) = build_csr(vec!["node.tailnet.ts.net".into()]).expect("build_csr");
        let needle = b"rcgen self signed cert";
        assert!(
            !csr_der.windows(needle.len()).any(|w| w == needle),
            "CSR DER must not contain rcgen's default CommonName"
        );
    }

    /// A wildcard is ordered and certified with its base name. Both challenges are at the base name,
    /// each with its own value, and no record has a `*` in its name.
    #[tokio::test]
    async fn a_wildcard_is_issued_with_its_base_name() {
        let ca = FakeCa::start(CaState::default()).await;
        let account_key = fresh_key();
        let name = "*.node.tailnet.ts.net";
        issue_certificate(name, &ca.directory, &account_key, &ca.records)
            .await
            .expect("the fake CA issues");

        let record = "_acme-challenge.node.tailnet.ts.net";
        let want = ["token-0", "token-1"].map(|token| {
            let dns01 = prepare_dns01(name, token, &account_key);
            assert_eq!(dns01.record_name, record);
            (record.to_owned(), dns01.txt_value)
        });
        assert_eq!(*ca.records.lock().unwrap(), want);
        // The fake CA refuses a CSR with other names than the order.
        assert_eq!(
            order_names(name),
            ["*.node.tailnet.ts.net", "node.tailnet.ts.net"]
        );
    }

    /// Publishes to a [`FakeCa`] and notes each step among the requests that the CA gets.
    struct Noted<'a>(&'a FakeCa);

    impl PublishTxt for Noted<'_> {
        fn publish_txt(
            &self,
            name: &str,
            value: &str,
        ) -> Pin<Box<dyn core::future::Future<Output = Result<(), CertError>> + Send + '_>>
        {
            let (name, value) = (name.to_owned(), value.to_owned());
            Box::pin(async move {
                self.0.state.lock().unwrap().requests.push("publish".into());
                self.0.records.publish_txt(&name, &value).await
            })
        }

        fn settle(&self) -> Pin<Box<dyn core::future::Future<Output = ()> + Send + '_>> {
            Box::pin(async { self.0.state.lock().unwrap().requests.push("settle".into()) })
        }
    }

    /// The CA hears of the first challenge only after every record is published and had time to
    /// spread. An authorization that is already valid gets no record and no challenge.
    #[tokio::test]
    async fn challenges_start_after_all_records_and_skip_valid_authorizations() {
        for (reused, want) in [
            (
                0,
                &["publish", "publish", "settle", "/chall/0", "/chall/1"][..],
            ),
            (1, &["publish", "settle", "/chall/1"][..]),
            (2, &[][..]),
        ] {
            let ca = FakeCa::start(CaState {
                reused,
                ..CaState::default()
            })
            .await;
            let name = "*.node.tailnet.ts.net";
            issue_certificate(name, &ca.directory, &fresh_key(), &Noted(&ca))
                .await
                .expect("the fake CA issues");
            let state = ca.state.lock().unwrap();
            let steps: Vec<_> = state
                .requests
                .iter()
                .filter(|step| !step.starts_with('/') || step.starts_with("/chall"))
                .collect();
            assert_eq!(steps, want, "{reused} valid from an earlier order");
        }
    }

    /// A publisher that does not say otherwise waits as long as Go.
    #[tokio::test(start_paused = true)]
    async fn records_get_30_seconds_to_spread() {
        let start = tokio::time::Instant::now();
        MockPublisher::new().settle().await;
        assert_eq!(start.elapsed(), Duration::from_secs(30));
    }

    /// The default wait can be made before a runtime runs it, as in `block_on(publisher.settle())`.
    #[test]
    fn the_default_wait_can_be_made_outside_a_runtime() {
        let publisher = MockPublisher::new();
        let wait = publisher.settle();
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(wait);
    }

    /// A CA can refuse a nonce at any time (RFC 8555 section 6.5). The request is sent again with a
    /// new one, also `newAccount`, which has no account URL yet.
    #[tokio::test]
    async fn a_refused_nonce_is_replaced() {
        for path in ["/acct", "/new-order", "/finalize"] {
            let ca = FakeCa::start(CaState {
                scripted: vec![(path, problem("400 Bad Request", "badNonce"))],
                ..CaState::default()
            })
            .await;
            if let Err(e) = ca.issue("node.tailnet.ts.net").await {
                panic!("{path}: {e}");
            }
            assert_eq!(ca.requests(path), 2, "{path}");
            assert_eq!(ca.requests("/nonce"), 2, "{path}: the nonce was replaced");
        }
    }

    /// A CA behind several servers can refuse many nonces in a row, and a busy one can answer many
    /// requests with an error. The order goes on for as long as its time lasts.
    #[tokio::test]
    async fn many_temporary_errors_do_not_end_an_order() {
        let errors = MAX_REQUEST_TRIES as usize + 2;
        let cases = [
            ("/new-order", "400 Bad Request", "badNonce"),
            ("/new-order", "500 Oops", "serverInternal"),
            ("/new-order", "429 Too Many Requests", "rateLimited"),
            ("/nonce", "503 Busy", "serverInternal"),
        ];
        let runs = cases.map(async |(path, status, kind)| {
            let ca = FakeCa::start(CaState {
                scripted: repeated(path, status, kind, errors),
                ..CaState::default()
            })
            .await;
            if let Err(e) = ca.issue("node.tailnet.ts.net").await {
                panic!("{path} {status}: {e}");
            }
            assert_eq!(ca.requests(path), errors + 1, "{path} {status}");
            if kind == "badNonce" {
                assert_eq!(ca.requests("/nonce"), errors + 1, "a new nonce each time");
            }
        });
        futures_util::future::join_all(runs).await;
    }

    /// A session with `ca` for an order that started `age` ago.
    async fn session_of_age<'a>(
        ca: &FakeCa,
        account_key: &'a AcmeAccountKey,
        age: Duration,
    ) -> Session<'a> {
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        tokio::time::advance(age).await;
        tokio::time::resume();
        let directory = acme_get(&ca.directory).await.unwrap();
        Session {
            account_key,
            directory: parse_directory(&directory.body).unwrap(),
            kid: None,
            nonce: None,
            start,
        }
    }

    /// `count` answers to `path`, all the same and with no wait.
    fn repeated(
        path: &'static str,
        status: &'static str,
        kind: &str,
        count: usize,
    ) -> Vec<(&'static str, Answer)> {
        let (status, _, body) = problem(status, kind);
        let answer = (status, "Retry-After: 0\r\n".to_owned(), body);
        vec![(path, answer); count]
    }

    /// A CA that refuses each nonce does not refuse the renewal. So no order without the old certificate
    /// follows, and the error comes back.
    #[tokio::test]
    async fn refused_nonces_do_not_make_a_renewal_an_ordinary_order() {
        let tries = MAX_REQUEST_TRIES as usize;
        let ca = ca_with_renewal_info(CaState {
            scripted: repeated("/new-order", "400 Bad Request", "badNonce", tries),
            ..CaState::default()
        })
        .await;
        let key = fresh_key();
        let mut session = session_of_age(&ca, &key, MAX_RETRY_TIME).await;
        let name = "node.tailnet.ts.net";
        let payload = serde_json::json!({"identifiers": [{"type": "dns", "value": name}]});
        let answer = session.new_order(name, payload, Some(OLD)).await;
        let orders: Vec<_> = {
            let state = ca.state.lock().unwrap();
            state.orders.iter().map(|o| o["replaces"].clone()).collect()
        };
        assert_eq!(orders, vec![Value::from(OLD); tries]);
        let err = answer.err().unwrap();
        assert!(err.to_string().contains("badNonce"), "{err}");
    }

    /// A CA that wrongly refuses the nonce of a plain GET gets the usual tries, not ten minutes.
    #[tokio::test]
    async fn a_plain_get_has_the_usual_tries() {
        let tries = MAX_REQUEST_TRIES as usize;
        let ca = FakeCa::start(CaState {
            scripted: repeated("/nonce", "400 Bad Request", "badNonce", tries + 2),
            ..CaState::default()
        })
        .await;
        let url = ca.directory.join("/nonce").unwrap();
        let err = acme_get_retrying(&url, "newNonce", tokio::time::Instant::now(), None)
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("badNonce"), "{err}");
        assert_eq!(ca.requests("/nonce"), tries);
    }

    /// The time to get a new nonce counts too. After the first tries, the request is not sent again
    /// once the time is over, and the CA is not asked for the nonce again.
    #[tokio::test]
    async fn a_new_nonce_that_comes_too_late_is_not_used() {
        let tries = MAX_REQUEST_TRIES as usize;
        let mut scripted = repeated("/acct", "400 Bad Request", "badNonce", tries);
        scripted.extend(vec![
            ("/nonce", ("200 OK", String::new(), String::new()));
            tries
        ]);
        let (status, _, body) = problem("503 Busy", "serverInternal");
        scripted.push(("/nonce", (status, "Retry-After: 9\r\n".into(), body)));
        let ca = FakeCa::start(CaState {
            scripted,
            ..CaState::default()
        })
        .await;
        let key = fresh_key();
        // The waits before the last nonce take at most a second each.
        let age = MAX_RETRY_TIME - Duration::from_secs(8);
        let mut session = session_of_age(&ca, &key, age).await;
        let url = session.directory.new_account.clone();
        let err = session.post("newAccount", &url, b"{}").await.err().unwrap();
        assert!(err.to_string().contains("badNonce"), "{err}");
        assert_eq!(ca.requests("/acct"), tries);
        assert_eq!(ca.requests("/nonce"), tries + 1, "the last one was cut off");
    }

    /// A rate limit on the new nonce is waited out while the order has time. One that lasts longer
    /// than that is the error, with its wait, so that nobody asks the CA before it is over.
    #[tokio::test]
    async fn a_rate_limit_on_a_new_nonce_is_not_lost_at_the_end_of_the_time() {
        let tries = MAX_REQUEST_TRIES as usize;
        for (left, wait) in [(Duration::from_secs(60), 1), (Duration::from_secs(8), 9)] {
            let mut scripted = repeated("/acct", "400 Bad Request", "badNonce", tries);
            scripted.extend(vec![
                ("/nonce", ("200 OK", String::new(), String::new()));
                tries
            ]);
            let (status, _, body) = problem("429 Too Many Requests", "rateLimited");
            scripted.push(("/nonce", (status, format!("Retry-After: {wait}\r\n"), body)));
            let ca = FakeCa::start(CaState {
                scripted,
                ..CaState::default()
            })
            .await;
            let key = fresh_key();
            // The waits before the last nonce take at most a second each.
            let mut session = session_of_age(&ca, &key, MAX_RETRY_TIME - left).await;
            let url = session.directory.new_account.clone();
            let answer = session.post("newAccount", &url, b"{}").await;
            if wait == 1 {
                answer.unwrap();
                assert_eq!(ca.requests("/acct"), tries + 1);
                assert_eq!(ca.requests("/nonce"), tries + 2);
                continue;
            }
            let err = answer.err().unwrap();
            let CertError::RateLimited { retry_after, .. } = &err else {
                panic!("the rate limit was lost: {err}");
            };
            assert_eq!(*retry_after, Some(Duration::from_secs(wait)));
            assert_eq!(ca.requests("/acct"), tries);
            assert_eq!(ca.requests("/nonce"), tries + 1);
        }
    }

    /// The CA is not asked again before the time that it named, also not after a short rate limit.
    #[tokio::test]
    async fn a_request_waits_as_long_as_the_ca_asks() {
        for (status, kind) in [
            ("400 Bad Request", "badNonce"),
            ("429 Too Many Requests", "rateLimited"),
            ("503 Busy", "serverInternal"),
        ] {
            let (status, _, body) = problem(status, kind);
            let ca = FakeCa::start(CaState {
                scripted: vec![("/acct", (status, "Retry-After: 2\r\n".to_owned(), body))],
                ..CaState::default()
            })
            .await;
            let key = fresh_key();
            let mut session = session_of_age(&ca, &key, Duration::ZERO).await;
            let url = session.directory.new_account.clone();
            let start = std::time::Instant::now();
            session.post("newAccount", &url, b"{}").await.unwrap();
            assert!(start.elapsed() >= Duration::from_secs(2), "{status}");
            assert_eq!(ca.requests("/acct"), 2, "{status}");
        }
    }

    /// The CA can ask for long waits between polls, so an order can be older than
    /// [`MAX_RETRY_TIME`]. A temporary error does not end it: the request has its usual tries.
    #[tokio::test]
    async fn a_request_of_an_old_order_has_its_usual_tries() {
        let tries = MAX_REQUEST_TRIES as usize;
        let refused = ("400 Bad Request", "badNonce");
        let broken = ("500 Oops", "serverInternal");
        for ((status, kind), errors, ok) in [
            (refused, 1, true),
            (refused, tries - 1, true),
            (refused, tries, false),
            (broken, tries - 1, true),
            (broken, tries, false),
        ] {
            let ca = FakeCa::start(CaState {
                scripted: repeated("/acct", status, kind, errors),
                ..CaState::default()
            })
            .await;
            let key = fresh_key();
            let mut session = session_of_age(&ca, &key, 2 * MAX_RETRY_TIME).await;
            let url = session.directory.new_account.clone();
            let answer = session.post("newAccount", &url, b"{}").await;
            assert_eq!(answer.is_ok(), ok, "{errors} times {status}");
            assert_eq!(ca.requests("/acct"), tries.min(errors + 1));
        }
    }

    /// A server error and a short rate limit are tried again; another refusal is final.
    #[tokio::test]
    async fn only_temporary_errors_are_tried_again() {
        let answer = |status, kind| {
            let (status, _, body) = problem(status, kind);
            (status, "Retry-After: 0\r\n".to_owned(), body)
        };
        let ca = FakeCa::start(CaState {
            scripted: vec![
                ("/new-order", answer("500 Oops", "serverInternal")),
                ("/new-order", answer("429 Too Many Requests", "rateLimited")),
            ],
            ..CaState::default()
        })
        .await;
        ca.issue("node.tailnet.ts.net").await.unwrap();
        assert_eq!(ca.requests("/new-order"), 3);

        let ca = FakeCa::start(CaState {
            scripted: vec![("/new-order", answer("403 Forbidden", "rejectedIdentifier"))],
            ..CaState::default()
        })
        .await;
        let err = ca.issue("node.tailnet.ts.net").await.err().unwrap();
        assert!(err.to_string().contains("rejectedIdentifier"), "{err}");
        assert_eq!(ca.requests("/new-order"), 1);
    }

    /// The order can stay `pending` for a while after its last authorization is valid. It is
    /// finalized only when it is `ready`.
    #[tokio::test]
    async fn an_order_is_finalized_only_when_it_is_ready() {
        let ca = FakeCa::start(CaState {
            pending_polls: 2,
            ..CaState::default()
        })
        .await;
        ca.issue("node.tailnet.ts.net").await.unwrap();
        assert_eq!(ca.requests("/finalize"), 1);
        assert_eq!(ca.requests("/order"), 4, "pending twice, ready, then valid");
    }

    /// The waits between tries grow like Go's, follow the CA when it names one, and end.
    #[test]
    fn retry_delays_grow_follow_the_ca_and_end() {
        let parts = |status, retry_after: Option<&'static str>, body: &'static str| Parts {
            status,
            headers: retry_after
                .map(|v| {
                    (
                        ts_http_util::HeaderName::from_static("retry-after"),
                        ts_http_util::HeaderValue::from_static(v),
                    )
                })
                .into_iter()
                .collect(),
            body: bytes::Bytes::from_static(body.as_bytes()),
        };
        // Without the random part, which is at most a second.
        let secs = |p: &Parts, tries| {
            let delay = p.retry_delay(tries, Duration::ZERO)?;
            Some((delay - Duration::from_millis(1)).as_secs())
        };
        let busy = parts(StatusCode::SERVICE_UNAVAILABLE, None, "");

        let named = parts(StatusCode::SERVICE_UNAVAILABLE, Some("30"), "");
        assert_eq!(secs(&named, 1), Some(30));
        let huge = parts(StatusCode::BAD_GATEWAY, Some("18446744073709551615"), "");
        assert_eq!(secs(&huge, 1), Some(MAX_RETRY_AFTER.as_secs()));
        // A rate limit is waited out only if it is short.
        let limit = StatusCode::TOO_MANY_REQUESTS;
        assert_eq!(secs(&parts(limit, Some("10"), ""), 1), Some(10));
        assert_eq!(secs(&parts(limit, Some("11"), ""), 1), None);
        assert_eq!(secs(&parts(limit, None, ""), 1), Some(1));

        let nonce = r#"{"type":"urn:acme:error:badnonce"}"#;
        assert_eq!(
            secs(&parts(StatusCode::BAD_REQUEST, None, nonce), 1),
            Some(1)
        );
        // The request is sent again until the order takes too long.
        let left = |secs| MAX_RETRY_TIME - Duration::from_secs(secs);
        let refused = parts(StatusCode::BAD_REQUEST, None, nonce);
        for answer in [&refused, &busy, &parts(limit, None, "")] {
            let waits: Vec<_> = (1..=7).map(|n| secs(answer, n)).collect();
            assert_eq!(waits, [1, 2, 4, 8, 10, 10, 10].map(Some));
            assert_eq!(secs(answer, 100), Some(10));
            assert!(answer.retry_delay(100, left(12)).is_some());
            assert_eq!(answer.retry_delay(100, left(10)), None);
            // The first tries do not depend on the age of the order.
            for tries in 1..=MAX_REQUEST_TRIES {
                let delay = answer.retry_delay(tries, 2 * MAX_RETRY_TIME);
                assert_eq!(delay.is_some(), tries < MAX_REQUEST_TRIES, "{tries}");
            }
        }
        // Neither the CA nor the wait can move a try behind the end of that time.
        let named = parts(StatusCode::BAD_REQUEST, Some("600"), nonce);
        assert_eq!(named.retry_delay(MAX_REQUEST_TRIES, Duration::ZERO), None);
        let named = parts(StatusCode::BAD_REQUEST, Some("60"), nonce);
        assert_eq!(secs(&named, MAX_REQUEST_TRIES), Some(60));
        assert_eq!(named.retry_delay(MAX_REQUEST_TRIES, left(60)), None);
        let other = r#"{"type":"urn:ietf:params:acme:error:malformed"}"#;
        assert_eq!(secs(&parts(StatusCode::BAD_REQUEST, None, other), 1), None);
        assert_eq!(secs(&parts(StatusCode::NOT_FOUND, None, "<html>"), 1), None);
    }

    /// `Retry-After` can be a number of seconds or a date.
    #[test]
    fn retry_after_reads_seconds_and_dates() {
        assert_eq!(retry_after(" 7 "), Some(Duration::from_secs(7)));
        assert_eq!(retry_after("Sun, 06 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(retry_after("soon"), None);
        let year = Duration::from_secs(365 * 24 * 60 * 60);
        assert!(retry_after("Fri, 01 Jan 2286 00:00:00 GMT") > Some(year));
    }

    /// A rate limit that lasts longer than an order can wait ends the order at once, with the time
    /// that the CA named. The cache keeps it: the other callers ask the CA nothing.
    #[tokio::test]
    async fn a_long_rate_limit_reaches_every_caller_and_the_ca_only_once() {
        struct Issuer(FakeCa);
        impl crate::CertIssuer for Issuer {
            fn issue(
                &self,
                domain: &str,
            ) -> Pin<
                Box<
                    dyn core::future::Future<Output = Result<crate::CertBundle, CertError>>
                        + Send
                        + '_,
                >,
            > {
                let domain = domain.to_owned();
                Box::pin(async move { Ok(self.0.issue(&domain).await?.into()) })
            }
        }

        let (status, _, body) = problem("429 Too Many Requests", "rateLimited");
        let limit = (status, "Retry-After: 60\r\n".to_owned(), body);
        let issuer = Issuer(
            FakeCa::start(CaState {
                scripted: vec![("/new-order", limit)],
                ..CaState::default()
            })
            .await,
        );
        let cache = crate::CertCache::new();
        let calls = (0..10).map(|_| cache.get_or_issue("node.tailnet.ts.net", None, &issuer));
        for result in futures_util::future::join_all(calls).await {
            match result {
                Err(CertError::RateLimited {
                    retry_after: Some(wait),
                    detail,
                }) => {
                    assert!((50..=60).contains(&wait.as_secs()), "{wait:?}");
                    assert!(detail.contains("newOrder"), "{detail}");
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(issuer.0.requests("/new-order"), 1);
    }

    /// What counts as a rate limit, and what the error says about it.
    #[test]
    fn status_err_reports_rate_limits() {
        let err = |status, retry_after: Option<&'static str>, body: &'static str| {
            let mut headers = HeaderMap::new();
            if let Some(v) = retry_after {
                headers.insert(
                    ts_http_util::HeaderName::from_static("retry-after"),
                    ts_http_util::HeaderValue::from_static(v),
                );
            }
            let body = bytes::Bytes::from_static(body.as_bytes());
            match status_err(
                "newOrder",
                &Parts {
                    status,
                    headers,
                    body,
                },
            ) {
                CertError::RateLimited { retry_after, .. } => Some(retry_after),
                _ => None,
            }
        };
        let limited = r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#;
        let secs = |s| Some(Some(Duration::from_secs(s)));
        assert_eq!(err(StatusCode::TOO_MANY_REQUESTS, Some("90"), ""), secs(90));
        assert_eq!(
            err(StatusCode::TOO_MANY_REQUESTS, None, limited),
            Some(None)
        );
        // Let's Encrypt also answers 503 with this type when it is busy.
        let busy = StatusCode::SERVICE_UNAVAILABLE;
        assert_eq!(err(busy, Some("120"), limited), secs(120));
        assert_eq!(err(busy, Some("120"), ""), None);
        assert_eq!(
            err(StatusCode::TOO_MANY_REQUESTS, Some("99999999999999"), ""),
            secs(MAX_RATE_LIMIT.as_secs())
        );
    }
}

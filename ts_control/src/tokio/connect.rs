use alloc::string::String;
use core::{fmt, str::FromStr};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use ts_capabilityversion::CapabilityVersion;
use ts_http_util::{BytesBody, ClientExt, EmptyBody, HeaderName, HeaderValue, Http2, ResponseExt};
use ts_keys::{MachineKeyPair, MachinePublicKey};
use url::Url;
use zerocopy::network_endian::U32;

use crate::tokio::{
    control_tls::{self, ControlTls},
    prefixed_reader::PrefixedReader,
};

const CHALLENGE_MAGIC: [u8; 5] = [0xFF, 0xFF, 0xFF, b'T', b'S'];
const HANDSHAKE_HEADER_KEY: &str = "X-Tailscale-Handshake";
/// Maximum early payload length accepted before HTTP/2 (Go v1.106.8 `control/ts2021/conn.go:144`).
const MAX_CHALLENGE_LENGTH: usize = 10 << 20;
const UPGRADE_HEADER_VALUE: &str = "tailscale-control-protocol";

/// End-to-end time limit for establishing a control connection when no dial plan is in use
/// (Go v1.106.8 `control/ts2021/client.go:232-261`: 5 s base + 5 s handshake allowance).
/// Covers DNS, TCP, TLS, the HTTP/1.1 upgrade, the Noise handshake, the optional early payload,
/// and HTTP/2 setup, never the live connection afterward.
pub(crate) const CONNECT_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(10);

/// Upper bound on fetching the control server's Noise public key from `/key`.
pub(crate) const KEY_FETCH_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(30);

lazy_static::lazy_static! {
    /// The version of the control protocol this node will use to communicate with the control
    /// plane; corresponds to the node's capability version.
    pub static ref CONTROL_PROTOCOL_VERSION: String = format!("Tailscale Control Protocol v{}", CapabilityVersion::CURRENT);
}

#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
pub enum ConnectionError {
    #[error("internal error during connection: {0}")]
    Internal(InternalErrorKind),
    #[error("Network error")]
    NetworkError,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InternalErrorKind {
    Url,
    Http,
    SerDe,
    MessageFormat,
    Io,
    ChallengeLength,
    NoiseHandshake,
}

impl fmt::Display for InternalErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InternalErrorKind::Url => write!(f, "URL parsing error"),
            InternalErrorKind::Http => write!(f, "unsuccessful HTTP request or upgrade"),
            InternalErrorKind::SerDe => write!(f, "serialization/deserialization error"),
            InternalErrorKind::MessageFormat => write!(f, "message format error"),
            InternalErrorKind::Io => write!(f, "I/O error"),
            InternalErrorKind::ChallengeLength => write!(f, "challenge too long"),
            InternalErrorKind::NoiseHandshake => write!(f, "error in Noise handshake"),
        }
    }
}

impl ConnectionError {
    fn io_error(field: &'static str, stage: &'static str, err: std::io::Error) -> Self {
        tracing::error!("could not read {field} from {stage} message: {err}");

        if crate::is_network_error(&err) {
            ConnectionError::NetworkError
        } else {
            ConnectionError::Internal(InternalErrorKind::Io)
        }
    }
}

impl From<serde_json::Error> for ConnectionError {
    fn from(error: serde_json::Error) -> Self {
        tracing::error!(%error, "deserialization error");
        ConnectionError::Internal(InternalErrorKind::SerDe)
    }
}

impl From<ts_http_util::Error> for ConnectionError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "http error connecting to control server");

        if crate::http_error_is_recoverable(error) {
            ConnectionError::NetworkError
        } else {
            ConnectionError::Internal(InternalErrorKind::Http)
        }
    }
}

impl From<url::ParseError> for ConnectionError {
    fn from(error: url::ParseError) -> Self {
        tracing::error!(%error, "bad URL");
        ConnectionError::Internal(InternalErrorKind::Url)
    }
}

/// Maximum characters shown when logging a cleartext Noise handshake refusal message.
const DISPLAYED_SERVER_ERROR_CHARS: usize = 256;

/// Escapes and bounds an unauthenticated server refusal message before logging it,
/// matching [`crate::RateLimitError`] formatting (`ts_control/src/rate_limit.rs:52-68`).
struct DisplayServerError<'a>(&'a str);

impl fmt::Display for DisplayServerError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cut = self
            .0
            .char_indices()
            .nth(DISPLAYED_SERVER_ERROR_CHARS)
            .map_or(self.0.len(), |(at, _)| at);
        write!(f, "{}", self.0[..cut].escape_debug())?;
        if cut < self.0.len() {
            write!(f, "... ({} more bytes)", self.0.len() - cut)?;
        }
        Ok(())
    }
}

impl From<ts_control_noise::Error> for ConnectionError {
    fn from(error: ts_control_noise::Error) -> Self {
        match error {
            ts_control_noise::Error::BadFormat => {
                ConnectionError::Internal(InternalErrorKind::MessageFormat)
            }
            ts_control_noise::Error::HandshakeFailed => {
                ConnectionError::Internal(InternalErrorKind::NoiseHandshake)
            }
            ts_control_noise::Error::ServerError(msg) => {
                tracing::error!(
                    server_error = %DisplayServerError(&msg),
                    "control server refused Noise handshake"
                );
                ConnectionError::Internal(InternalErrorKind::NoiseHandshake)
            }
            ts_control_noise::Error::Io(error) => {
                tracing::error!(%error, "IO error in Noise communication");
                ConnectionError::Internal(InternalErrorKind::Io)
            }
        }
    }
}

impl From<ConnectionError> for crate::Error {
    fn from(e: ConnectionError) -> Self {
        match e {
            ConnectionError::Internal(k) => {
                crate::Error::Internal(k.into(), crate::Operation::ConnectToControlServer)
            }
            ConnectionError::NetworkError => {
                crate::Error::NetworkError(crate::Operation::ConnectToControlServer)
            }
        }
    }
}

impl From<InternalErrorKind> for crate::InternalErrorKind {
    fn from(e: InternalErrorKind) -> Self {
        match e {
            InternalErrorKind::Url => crate::InternalErrorKind::Url,
            InternalErrorKind::Http => crate::InternalErrorKind::Http,
            InternalErrorKind::SerDe => crate::InternalErrorKind::SerDe,
            InternalErrorKind::MessageFormat => crate::InternalErrorKind::MessageFormat,
            InternalErrorKind::Io => crate::InternalErrorKind::Io,
            InternalErrorKind::ChallengeLength => crate::InternalErrorKind::Challenge,
            InternalErrorKind::NoiseHandshake => crate::InternalErrorKind::NoiseHandshake,
        }
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ControlPublicKeys {
    legacy_public_key: MachinePublicKey,
    public_key: MachinePublicKey,
}

impl fmt::Display for ControlPublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.public_key)
    }
}

#[tracing::instrument(skip_all, fields(control_url = %crate::origin(control_url)), err)]
pub async fn connect(
    control_url: &Url,
    machine_keys: &MachineKeyPair,
    allow_http_key_fetch: bool,
) -> Result<Http2<BytesBody>, ConnectionError> {
    let control_key = fetch_control_key(control_url, allow_http_key_fetch).await?;
    connect_with_key(control_url, machine_keys, &control_key).await
}

async fn connect_with_key(
    control_url: &Url,
    machine_keys: &MachineKeyPair,
    control_key: &MachinePublicKey,
) -> Result<Http2<BytesBody>, ConnectionError> {
    connect_with_key_via(control_url, machine_keys, control_key, |tls| {
        connect_ts2021_h1(control_url, tls)
    })
    .await
}

async fn connect_with_key_via<F>(
    control_url: &Url,
    machine_keys: &MachineKeyPair,
    control_key: &MachinePublicKey,
    dial_h1: impl Fn(ControlTls) -> F,
) -> Result<Http2<BytesBody>, ConnectionError>
where
    F: core::future::Future<Output = Result<ts_http_util::Http1<EmptyBody>, ConnectionError>>,
{
    let handshake = async {
        let conn = control_tls::staged(control_url, async |tls| {
            let h1_client = dial_h1(tls).await?;
            let (handshake, init_msg) = ts_control_noise::Handshake::initialize(
                &CONTROL_PROTOCOL_VERSION,
                &machine_keys.private,
                control_key,
                CapabilityVersion::CURRENT,
            );
            upgrade_ts2021(control_url, &init_msg, handshake, h1_client).await
        })
        .await?;

        // The early payload (challenge packet) is optional. The server may send
        // the magic prefix [FF FF FF 'T' 'S'] followed by a JSON challenge, or it
        // may go straight to HTTP/2 (whose first frame starts with different bytes).
        // Read the first 9 bytes (same size as an HTTP/2 frame header) and check.
        let conn = read_challenge_packet(conn).await?;

        let h2_conn = ts_http_util::http2::connect(conn).await?;
        Ok(h2_conn)
    };
    // Boxed: with one more layer, the type of the future gets too deep for callers to compile.
    tokio::time::timeout(CONNECT_TIMEOUT, Box::pin(handshake))
        .await
        .unwrap_or_else(|_| {
            tracing::warn!(timeout = ?CONNECT_TIMEOUT, "control connection handshake timed out");
            Err(ConnectionError::NetworkError)
        })
}

/// [`connect_h1`] for the ts2021 upgrade, with the key exchange `tls` names for an `https` URL.
async fn connect_ts2021_h1(
    url: &Url,
    tls: ControlTls,
) -> Result<ts_http_util::Http1<EmptyBody>, ConnectionError> {
    if url.scheme() == "http" {
        return connect_h1(url).await;
    }
    // Every dial and TLS failure is worth a retry, as in `connect_h1`.
    let io_error = |error: std::io::Error| {
        tracing::debug!(%error, ?tls, "connecting to control");
        ConnectionError::NetworkError
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Err(ConnectionError::Internal(InternalErrorKind::Url));
    };
    let conn = ts_netns::connect_tcp_host(host, port)
        .await
        .map_err(io_error)?;
    let conn = control_tls::handshake(url, conn, tls)
        .await
        .map_err(io_error)?;
    Ok(ts_http_util::http1::connect(conn).await?)
}

/// Connect an HTTP/1.1 client to the control server, using TLS for https://
/// URLs and plain TCP for http:// URLs.
async fn connect_h1(url: &Url) -> Result<ts_http_util::Http1<EmptyBody>, ConnectionError> {
    // Go v1.106.0 control/controlclient/direct.go:358-360 dials control HTTP (the `/key`
    // bootstrap included) over `SystemDial`, so it bypasses a TUN exit-node default route.
    if url.scheme() == "http" {
        Ok(ts_http_util::http1::connect_tcp_system(url).await?)
    } else {
        Ok(ts_http_util::http1::connect_tls_system(url).await?)
    }
}

/// Build the `/key` fetch URL, applying the http→https upgrade policy.
///
/// Pure (no I/O) so the scheme decision is unit-testable. By default the unauthenticated key
/// bootstrap is upgraded to `https` even for an `http://` control URL; the upgrade is skipped when
/// the caller opts into http (`allow_http_key_fetch`) or the `insecure-keyfetch` build feature is
/// on. An `https://` control URL is unaffected (already https). `set_scheme` only fails as a no-op
/// when the scheme is unchanged, so its result is intentionally ignored.
fn key_fetch_url(control_url: &Url, allow_http_key_fetch: bool) -> Result<Url, url::ParseError> {
    let mut key_url = control_url.join("/key")?;
    let force_https = !allow_http_key_fetch && !cfg!(feature = "insecure-keyfetch");
    if force_https {
        let _ = key_url.set_scheme("https");
    }
    Ok(key_url)
}

/// Fetch the control server's machine public key from `GET /key`.
///
/// The `/key` bootstrap is unauthenticated, so by default it is forced over `https` even when the
/// control URL is `http://`. Pass `allow_http_key_fetch = true` (from
/// [`Config::allow_http_key_fetch`](crate::Config::allow_http_key_fetch)) to fetch it over the same
/// `http` scheme as the control URL — required for a plain-http control plane (e.g. a self-hosted
/// Headscale on a `http://host:port` LAN endpoint), and only safe over a trusted network path. The
/// compile-time `insecure-keyfetch` feature forces http unconditionally (build-time escape hatch);
/// the runtime flag is the per-deployment knob and supersedes the need for that feature.
#[tracing::instrument(skip_all, fields(control_url = %crate::origin(control_url), allow_http_key_fetch), ret, err, level = "trace")]
pub async fn fetch_control_key(
    control_url: &Url,
    allow_http_key_fetch: bool,
) -> Result<MachinePublicKey, ConnectionError> {
    fetch_control_key_via(control_url, allow_http_key_fetch, connect_h1).await
}

async fn fetch_control_key_via(
    control_url: &Url,
    allow_http_key_fetch: bool,
    dial_h1: impl AsyncFnOnce(&Url) -> Result<ts_http_util::Http1<EmptyBody>, ConnectionError>,
) -> Result<MachinePublicKey, ConnectionError> {
    let mut key_url = key_fetch_url(control_url, allow_http_key_fetch)?;

    if key_url.scheme() == "http" {
        tracing::warn!("fetching control key over insecure http");
    }

    key_url
        .query_pairs_mut()
        .extend_pairs([("v", CapabilityVersion::CURRENT.to_string())]);

    let fetch = async {
        let client = dial_h1(&key_url).await?;
        let response = client.get(&key_url, None).await?;
        if !response.status().is_success() {
            let status = response.status();
            tracing::error!(
                status_code = status.as_str(),
                "failed to retrieve control server machine public key"
            );

            return Err(ConnectionError::Internal(InternalErrorKind::Http));
        }

        let control_keys: ControlPublicKeys = serde_json::from_slice(
            &response
                .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
                .await?,
        )?;
        Ok(control_keys.public_key)
    };
    // Boxed for the same reason as the handshake in `connect_with_key_via`.
    tokio::time::timeout(KEY_FETCH_TIMEOUT, Box::pin(fetch))
        .await
        .unwrap_or_else(|_| {
            tracing::warn!(timeout = ?KEY_FETCH_TIMEOUT, "control key fetch timed out");
            Err(ConnectionError::NetworkError)
        })
}

#[tracing::instrument(skip_all, fields(control_url = %crate::origin(control_url), %init_msg), err)]
pub async fn upgrade_ts2021<C: ts_http_util::Client<EmptyBody>>(
    control_url: &Url,
    init_msg: &str,
    mut handshake: ts_control_noise::Handshake,
    h1_client: C,
) -> Result<impl AsyncRead + AsyncWrite + Unpin + 'static + use<C>, ConnectionError> {
    let ts2021_url = control_url.join("/ts2021")?;

    tracing::trace!("started NoiseIK handshake, upgrading to TS2021");

    let resp = h1_client
        .send(ts_http_util::make_upgrade_req(
            &ts2021_url,
            UPGRADE_HEADER_VALUE,
            [(
                HeaderName::from_str(HANDSHAKE_HEADER_KEY).unwrap(),
                HeaderValue::from_str(init_msg).expect("handshake header is valid"),
            )],
        )?)
        .await?;

    let upgraded = ts_http_util::do_upgrade(resp).await.map_err(|error| {
        tracing::error!(%error, "could not upgrade control connection to TS2021 protocol");
        ConnectionError::Internal(InternalErrorKind::Http)
    })?;

    let conn = handshake.complete(upgraded).await?;

    tracing::debug!("upgraded control connection from HTTP/1.1 to TS2021");

    Ok(conn)
}

/// Read the optional early payload (challenge packet) from the server.
///
/// The server may send a challenge packet with magic prefix [FF FF FF 'T' 'S'] followed
/// by a JSON payload, or it may go straight to HTTP/2. This function checks for the magic header
/// and consumes the payload if present, otherwise chaining the bytes back for consumption by the
/// HTTP/2 parser.
#[tracing::instrument(skip_all, err, level = "trace")]
pub async fn read_challenge_packet<Conn>(
    mut conn: Conn,
) -> Result<PrefixedReader<Conn>, ConnectionError>
where
    Conn: AsyncRead + Unpin,
{
    let mut magic = [0u8; CHALLENGE_MAGIC.len()];

    conn.read_exact(&mut magic)
        .await
        .map_err(|err| ConnectionError::io_error("header", "early_payload", err))?;

    // This isn't an early challenge payload, it's the start of the HTTP/2 header -- chain it back
    if magic != CHALLENGE_MAGIC {
        return Ok(PrefixedReader::new(conn, Bytes::copy_from_slice(&magic)));
    }

    let mut challenge_len: U32 = 0.into();
    conn.read_exact(challenge_len.as_mut())
        .await
        .map_err(|err| ConnectionError::io_error("length", "challenge", err))?;

    let challenge_len = challenge_len.get() as usize;
    if challenge_len > MAX_CHALLENGE_LENGTH {
        tracing::error!(
            challenge_len,
            "invalid challenge length; must be less than {MAX_CHALLENGE_LENGTH} bytes"
        );
        return Err(ConnectionError::Internal(
            InternalErrorKind::ChallengeLength,
        ));
    }

    // Read and discard the challenge JSON in bounded chunks without allocating the full payload.
    let mut limited = conn.take(challenge_len as u64);
    let copied = tokio::io::copy(&mut limited, &mut tokio::io::sink())
        .await
        .map_err(|err| ConnectionError::io_error("body", "challenge", err))?;
    if copied != challenge_len as u64 {
        return Err(ConnectionError::io_error(
            "body",
            "challenge",
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("truncated early payload: got {copied} of {challenge_len} bytes"),
            ),
        ));
    }

    tracing::trace!(
        n_bytes = challenge_len,
        "read and discarded early challenge payload"
    );

    Ok(PrefixedReader::new(
        limited.into_inner(),
        Default::default(),
    ))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    /// Control named by an IPv6 address gets a TLS handshake, for its key and for the connection.
    #[tokio::test]
    async fn control_can_have_an_ipv6_address() {
        use tokio::io::AsyncReadExt as _;

        let server = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let url: Url = format!("https://{}", server.local_addr().unwrap())
            .parse()
            .unwrap();
        let name = ts_tls_util::server_name(&url).unwrap();
        assert_eq!(name.to_str(), "::1");
        let hello = async {
            let mut conn = server.accept().await.unwrap().0;
            conn.read_u8().await.unwrap()
        };
        let first = tokio::time::timeout(core::time::Duration::from_secs(5), async {
            tokio::select! {
                first = hello => Ok(first),
                ended = fetch_control_key(&url, false) => Err(ended.map(drop)),
            }
        });
        // 22 is a TLS handshake record.
        assert_eq!(first.await.expect("in time"), Ok(22));
    }

    /// Capture the HTTP requests from the real connector up to the Noise upgrade.
    #[tokio::test]
    async fn key_query_and_noise_initiation_declare_the_hybrid_release() {
        use tokio::{
            io::{AsyncBufReadExt, BufReader},
            net::TcpListener,
        };

        assert_eq!(
            CONTROL_PROTOCOL_VERSION.as_str(),
            "Tailscale Control Protocol v152"
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let keys = MachineKeyPair::new();
        // Either socket may be accepted first. The upgrade request waits for the
        // key response, so read both sockets concurrently and classify by method.
        let serve = async || {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            let request = request.trim_end();
            if request.starts_with("GET ") {
                assert_eq!(request, "GET /key?v=152 HTTP/1.1");
                let key = MachineKeyPair::new().public;
                let body = serde_json::to_string(&ControlPublicKeys {
                    legacy_public_key: key,
                    public_key: key,
                })
                .unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                reader
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
                return "key";
            }
            // The upgrade client sends the absolute form. Accept the origin form too.
            let target = request
                .strip_prefix("POST ")
                .unwrap()
                .strip_suffix(" HTTP/1.1")
                .unwrap();
            assert_eq!(url.join(target).unwrap(), url.join("/ts2021").unwrap());
            let mut lines = reader.lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case(HANDSHAKE_HEADER_KEY)
                {
                    // Base64 of the big-endian version 152 followed by initiation type 1.
                    assert!(value.trim().starts_with("AJgB"));
                    return "upgrade";
                }
            }
            panic!("missing Noise initiation");
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (result, a, b) = tokio::join!(connect(&url, &keys, true), serve(), serve());
            assert_ne!(a, b, "expected one key request and one upgrade");
            assert!(result.is_err(), "test server stops at the upgrade request");
        })
        .await
        .expect("loopback bootstrap");
    }

    /// Login and the one-off RPCs connect here, so it must prefer post-quantum TLS too.
    #[tokio::test]
    async fn connect_offers_post_quantum_tls_first() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("https://{}", listener.local_addr().unwrap())).unwrap();
        let keys = MachineKeyPair::new();
        let control_key = ts_keys::MachinePrivateKey::random().public_key();
        let (conn, [first, second]) = tokio::join!(
            connect_with_key(&url, &keys, &control_key),
            control_tls::tests::client_hello_lengths(listener),
        );
        assert!(conn.is_err());
        assert!(first > 1184 && second < 1184, "{first}, then {second}");
    }

    // The `insecure-keyfetch` build feature forces http unconditionally; these scheme-policy tests
    // assert the DEFAULT (feature-off) behavior, so skip them when it's on.
    #[cfg(not(feature = "insecure-keyfetch"))]
    mod key_fetch_scheme {
        use url::Url;

        use super::super::key_fetch_url;

        /// An `http://` control URL upgrades the key fetch to `https` by default (fail-closed).
        #[test]
        fn http_control_upgrades_to_https_by_default() {
            let u = Url::parse("http://192.168.10.11:30443/").unwrap();
            let key = key_fetch_url(&u, false).unwrap();
            assert_eq!(key.scheme(), "https");
            assert_eq!(key.path(), "/key");
        }

        /// With `allow_http_key_fetch = true`, an `http://` control URL fetches `/key` over http —
        /// the fix that lets a plain-http LAN/NodePort control plane (e.g. Headscale) register.
        #[test]
        fn http_control_stays_http_when_allowed() {
            let u = Url::parse("http://192.168.10.11:30443/").unwrap();
            let key = key_fetch_url(&u, true).unwrap();
            assert_eq!(key.scheme(), "http");
            assert_eq!(key.host_str(), Some("192.168.10.11"));
            assert_eq!(key.port(), Some(30443));
        }

        /// An `https://` control URL is unaffected by the flag — it stays https either way.
        #[test]
        fn https_control_stays_https_regardless() {
            let u = Url::parse("https://controlplane.tailscale.com/").unwrap();
            assert_eq!(key_fetch_url(&u, false).unwrap().scheme(), "https");
            assert_eq!(key_fetch_url(&u, true).unwrap().scheme(), "https");
        }
    }

    /// Build a challenge packet: magic + big-endian length + JSON body.
    fn make_challenge(json: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&CHALLENGE_MAGIC);
        buf.extend_from_slice(&(json.len() as u32).to_be_bytes());
        buf.extend_from_slice(json);
        buf
    }

    /// Test that when the server sends an early challenge packet (production control
    /// server behavior), the magic+length+JSON is consumed and subsequent HTTP/2 data
    /// is passed through unmodified.
    #[tokio::test]
    async fn challenge_present() {
        let json = b"{\"nodeKeyChallenge\":\"test\"}";
        let payload = b"HTTP/2 data after challenge";

        let mut data = make_challenge(json);
        data.extend_from_slice(payload);

        let (mut writer, reader) = duplex(1024);
        writer.write_all(&data).await.unwrap();
        drop(writer);

        let mut conn = read_challenge_packet(reader).await.unwrap();

        let mut out = Vec::new();
        conn.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, payload);
    }

    /// An early payload larger than 1024 bytes (e.g. 4 KiB) must be accepted and discarded
    /// in chunks, matching Go's 10 MiB ceiling (`control/ts2021/conn.go:144`).
    #[tokio::test]
    async fn challenge_over_1024_bytes_succeeds() {
        let json = vec![b' '; 4096];
        let payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

        let mut data = make_challenge(&json);
        data.extend_from_slice(payload);

        let (mut writer, reader) = duplex(8192);
        let write_task = tokio::spawn(async move {
            writer.write_all(&data).await.unwrap();
        });

        let mut conn = read_challenge_packet(reader).await.unwrap();
        let mut out = Vec::new();
        conn.read_to_end(&mut out).await.unwrap();
        write_task.await.unwrap();
        assert_eq!(out, payload);
    }

    #[tokio::test]
    async fn challenge_over_10_mib_is_rejected() {
        let mut header = Vec::new();
        header.extend_from_slice(&CHALLENGE_MAGIC);
        header.extend_from_slice(&((MAX_CHALLENGE_LENGTH as u32) + 1).to_be_bytes());
        let err = read_challenge_packet(&header[..])
            .await
            .err()
            .expect("oversized early payload must fail");
        assert_eq!(
            err,
            ConnectionError::Internal(InternalErrorKind::ChallengeLength)
        );
    }

    #[tokio::test]
    async fn truncated_challenge_returns_error() {
        let mut data = Vec::new();
        data.extend_from_slice(&CHALLENGE_MAGIC);
        data.extend_from_slice(&100u32.to_be_bytes());
        data.extend_from_slice(&[b'x'; 10]);
        let err = read_challenge_packet(&data[..])
            .await
            .err()
            .expect("truncated early payload must fail");
        assert_eq!(err, ConnectionError::Internal(InternalErrorKind::Io));
    }

    /// Test that when the server skips the early challenge and goes straight to HTTP/2
    /// (testcontrol behavior), all bytes are preserved -- the 9-byte peek that didn't
    /// match the magic is chained back so the HTTP/2 parser sees the full stream.
    #[tokio::test]
    async fn challenge_absent() {
        let payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

        let (mut writer, reader) = duplex(1024);
        writer.write_all(payload).await.unwrap();
        drop(writer);

        let mut conn = read_challenge_packet(reader).await.unwrap();

        let mut out = Vec::new();
        conn.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, payload);
    }

    /// The control HTTP client (`/key` bootstrap and the h1 upgrade) dials around a TUN exit-node
    /// route through `ts_netns`, for both schemes, as Go dials control over `SystemDial`
    /// (control/controlclient/direct.go:358-360).
    #[tokio::test]
    async fn connect_h1_dials_through_netns() {
        use std::{
            net::{Ipv4Addr, SocketAddr},
            sync::{Arc, Mutex},
        };

        // TEST-NET-1: never reached, the hook fails the dial first.
        let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 18080));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        let _guard = ts_netns::test_hooks::install_bypass_hook(move |addr| {
            if addr == target {
                rec.lock().unwrap().push(addr);
                return Err(std::io::Error::other("intercepted"));
            }
            Ok(())
        })
        .await;

        for scheme in ["http", "https"] {
            let u = Url::parse(&format!("{scheme}://192.0.2.7:18080/key")).unwrap();
            assert!(connect_h1(&u).await.is_err(), "{scheme}");
        }
        assert_eq!(*recorded.lock().unwrap(), vec![target, target]);
    }

    #[test]
    fn server_error_log_escapes_newlines_and_bounds_length() {
        let injected = DisplayServerError("nope\nERROR forged\r\x1b[31m").to_string();
        assert!(
            !injected.contains('\n'),
            "newline must be escaped: {injected}"
        );
        assert!(!injected.contains('\r'), "CR must be escaped: {injected}");
        assert_eq!(injected, r"nope\nERROR forged\r\u{1b}[31m");

        let long = "a".repeat(DISPLAYED_SERVER_ERROR_CHARS + 50);
        let formatted = DisplayServerError(&long).to_string();
        assert!(formatted.ends_with("... (50 more bytes)"), "{formatted}");
        assert_eq!(
            formatted.len(),
            DISPLAYED_SERVER_ERROR_CHARS + "... (50 more bytes)".len()
        );
    }

    #[test]
    fn server_error_conversion_logs_escaped_single_line() {
        use std::sync::{Arc, Mutex};

        use tracing::{
            Event, Metadata, Subscriber,
            field::{Field, Visit},
            span,
        };

        #[derive(Default)]
        struct FieldCapture(Arc<Mutex<Vec<String>>>);
        impl Visit for FieldCapture {
            fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
                if field.name() == "server_error" {
                    self.0.lock().unwrap().push(format!("{value:?}"));
                }
            }
        }
        struct CaptureSub(Arc<Mutex<Vec<String>>>);
        impl Subscriber for CaptureSub {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
                span::Id::from_u64(1)
            }
            fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
            fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
            fn event(&self, event: &Event<'_>) {
                let mut v = FieldCapture(self.0.clone());
                event.record(&mut v);
            }
            fn enter(&self, _: &span::Id) {}
            fn exit(&self, _: &span::Id) {}
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(CaptureSub(captured.clone()), || {
            let err = ConnectionError::from(ts_control_noise::Error::ServerError("a\nb".into()));
            assert_eq!(
                err,
                ConnectionError::Internal(InternalErrorKind::NoiseHandshake)
            );
        });

        let values = captured.lock().unwrap();
        assert_eq!(
            values.len(),
            1,
            "expected one server_error log field: {values:?}"
        );
        assert!(
            !values[0].contains('\n'),
            "server_error log field must not contain a raw newline, got: {:?}",
            values[0]
        );
        assert_eq!(values[0], r"a\nb");
    }

    /// Wraps an in-memory stream and counts bytes read by the client, so paused-time stall tests
    /// can assert that the client actually reached the target protocol stage before timing out.
    struct CountingIo<T> {
        inner: T,
        bytes_read: std::sync::Arc<core::sync::atomic::AtomicUsize>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for CountingIo<T> {
        fn poll_read(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let poll = core::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            if let core::task::Poll::Ready(Ok(())) = &poll {
                let delta = buf.filled().len() - before;
                self.bytes_read
                    .fetch_add(delta, core::sync::atomic::Ordering::SeqCst);
            }
            poll
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for CountingIo<T> {
        fn poll_write(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
            buf: &[u8],
        ) -> core::task::Poll<std::io::Result<usize>> {
            core::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            core::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            core::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn read_http_head(stream: &mut tokio::io::DuplexStream) -> String {
        use tokio::io::{AsyncBufReadExt, BufReader};

        let mut reader = BufReader::new(stream);
        let mut head = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            head.push_str(&line);
        }
        head
    }

    /// Drive `connect_with_key_via` over an in-memory `duplex` stream, send `101` (unless
    /// `stall_before_upgrade`) plus `after_upgrade`, then stall forever. Asserts the server saw
    /// `POST /ts2021`, the client consumed all sent bytes (reaching the intended stage), and the
    /// handshake timed out at 10 s.
    async fn assert_stalled_connect_times_out(
        after_upgrade: &'static [u8],
        stall_before_upgrade: bool,
    ) {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        let (client_io, mut server_io) = duplex(4096);
        let bytes_read = Arc::new(AtomicUsize::new(0));
        let request_seen = Arc::new(AtomicBool::new(false));
        let request_seen_bg = Arc::clone(&request_seen);

        let reply = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: {UPGRADE_HEADER_VALUE}\r\nConnection: upgrade\r\n\r\n"
        );
        let expected_read = if stall_before_upgrade {
            0
        } else {
            reply.len() + after_upgrade.len()
        };

        let server = tokio::spawn(async move {
            let head = read_http_head(&mut server_io).await;
            assert!(
                head.starts_with("POST /ts2021 "),
                "expected POST /ts2021, got {head:?}"
            );
            request_seen_bg.store(true, Ordering::SeqCst);
            if !stall_before_upgrade {
                server_io.write_all(reply.as_bytes()).await.unwrap();
                if !after_upgrade.is_empty() {
                    server_io.write_all(after_upgrade).await.unwrap();
                }
                server_io.flush().await.unwrap();
            }
            std::future::pending::<()>().await;
        });

        let client_cell = std::sync::Mutex::new(Some(CountingIo {
            inner: client_io,
            bytes_read: Arc::clone(&bytes_read),
        }));
        let url = Url::parse("http://control.example/").unwrap();
        let keys = MachineKeyPair::new();
        let control_key = ts_keys::MachinePrivateKey::random().public_key();
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            connect_with_key_via(&url, &keys, &control_key, |_| {
                let io = client_cell.lock().unwrap().take().expect("one dial");
                async move { Ok(ts_http_util::http1::connect(io).await?) }
            }),
        )
        .await
        .expect("stalled control handshake must time out");
        server.abort();

        assert!(
            request_seen.load(Ordering::SeqCst),
            "server must have received the upgrade request"
        );
        assert_eq!(
            bytes_read.load(Ordering::SeqCst),
            expected_read,
            "client must have read up to the stalled stage before timing out"
        );
        assert_eq!(result.err(), Some(ConnectionError::NetworkError));
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_after_tcp_times_out() {
        assert_stalled_connect_times_out(&[], true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn silent_after_http_upgrade_times_out() {
        assert_stalled_connect_times_out(&[], false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn noise_header_without_body_times_out() {
        const HEADER_ONLY: [u8; 3] = [ts_control_noise::MessageType::Response as u8, 0, 48];
        assert_stalled_connect_times_out(&HEADER_ONLY, false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn noise_error_text_that_never_ends_times_out() {
        const PARTIAL_ERROR: [u8; 7] = [
            ts_control_noise::MessageType::Error as u8,
            0,
            100,
            b'p',
            b'a',
            b'r',
            b't',
        ];
        assert_stalled_connect_times_out(&PARTIAL_ERROR, false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn fetch_control_key_times_out_on_stalled_server() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let (client_io, mut server_io) = duplex(4096);
        let request_seen = Arc::new(AtomicBool::new(false));
        let request_seen_bg = Arc::clone(&request_seen);
        let server = tokio::spawn(async move {
            let head = read_http_head(&mut server_io).await;
            assert!(
                head.starts_with("GET /key?"),
                "expected GET /key, got {head:?}"
            );
            request_seen_bg.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        });

        let url = Url::parse("http://control.example/").unwrap();
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            fetch_control_key_via(&url, true, async |_| {
                Ok(ts_http_util::http1::connect(client_io).await?)
            }),
        )
        .await
        .expect("stalled /key fetch must time out");
        server.abort();

        assert!(
            request_seen.load(Ordering::SeqCst),
            "server must have received the /key request"
        );
        assert_eq!(result.err(), Some(ConnectionError::NetworkError));
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(30));
    }
}

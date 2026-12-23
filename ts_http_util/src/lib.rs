#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]

use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, UPGRADE};
pub use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header::HOST,
};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use tokio::net::TcpStream;

mod client;
mod error;
pub mod http1;
pub mod http2;

pub use client::{Client, ClientExt};
pub use error::Error;
pub use http1::Http1;
pub use http2::Http2;
pub use hyper::upgrade::on as upgrade;
pub use sealed::ResponseExt;

/// The body of an HTTP [`Request`] or [`Response`] that's always empty; i.e., the body will always
/// be zero bytes in length.
pub type EmptyBody = Empty<Bytes>;

/// The body of an HTTP [`Request`] or [`Response`] that may contain one or more bytes; i.e., a body
/// may be present.
pub type BytesBody = Full<Bytes>;

/// A connection that has been upgraded from HTTP/1.1 to a different protocol, such as HTTP/2 or
/// DERP, via HTTP/1.1's upgrade mechanism.protocol upgrade
pub type Upgraded = hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>;

/// Upgrade a [`Response`] from HTTP/1.1 to the requested protocol.
pub async fn do_upgrade(resp: Response<Incoming>) -> hyper::Result<Upgraded> {
    let upgraded = hyper::upgrade::on(resp).await?;
    Ok(hyper_util::rt::TokioIo::new(upgraded))
}

mod sealed {
    use futures::TryStreamExt;
    use http_body_util::{BodyExt, Limited};
    use tokio::io::AsyncRead;
    use tokio_util::io::StreamReader;

    use crate::Error;

    /// Helper methods for [`http::Response`].
    pub trait ResponseExt {
        /// Collect the response body into a [`bytes::Bytes`] with **no size limit**.
        ///
        /// Use this only when the body is locally generated or otherwise trusted to be small. For
        /// any body read from a network peer (a control/DERP/upstream server response — all of which
        /// this fork treats as hostile-capable), prefer
        /// [`collect_bytes_limited`][Self::collect_bytes_limited]: `collect()` here buffers the
        /// *entire* body into memory before returning, so a malicious or MITM'd server answering a
        /// short request with a multi-gigabyte streamed body would OOM the client (a length check
        /// *after* `collect_bytes` is too late — the allocation already happened).
        fn collect_bytes(self) -> impl Future<Output = Result<bytes::Bytes, Error>> + Send;
        /// Collect the response body into a [`bytes::Bytes`], failing if it exceeds `max` bytes.
        ///
        /// The body is wrapped in [`http_body_util::Limited`], which aborts collection as soon as
        /// more than `max` bytes arrive — so the allocation is bounded *during* the read, mirroring
        /// Go's `io.LimitedReader`-bounded body reads. An over-limit body yields
        /// [`Error::BodyTooLarge`] (distinct from a transient [`Error::Io`], so callers can treat it
        /// as terminal). This is the body reader every network-response caller should use; pick `max`
        /// to comfortably fit the largest legitimate response for that endpoint.
        fn collect_bytes_limited(
            self,
            max: usize,
        ) -> impl Future<Output = Result<bytes::Bytes, Error>> + Send;
        /// Convert the response body into an [`AsyncRead`].
        fn into_read(self) -> impl AsyncRead + Send + Unpin + 'static;
    }

    impl<B> ResponseExt for http::Response<B>
    where
        B: hyper::body::Body + Send + Unpin + 'static,
        B::Data: Send + 'static,
        B::Error: core::error::Error + Send + Sync + 'static,
    {
        async fn collect_bytes(self) -> Result<bytes::Bytes, Error> {
            let buf = self
                .into_body()
                .collect()
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "collecting response body");
                    Error::Io
                })?
                .to_bytes();

            Ok(buf)
        }

        async fn collect_bytes_limited(self, max: usize) -> Result<bytes::Bytes, Error> {
            // `Limited` errors (with a boxed `LengthLimitError`) once the body exceeds `max`, so
            // collection stops there instead of buffering an unbounded body — the cap binds the
            // allocation, not just a post-hoc length check.
            let buf = Limited::new(self.into_body(), max)
                .collect()
                .await
                .map_err(|e| {
                    // Distinguish "the peer exceeded the cap" (terminal — an attack/misconfig signal,
                    // not worth retrying) from a transient mid-read I/O failure. `Limited` boxes a
                    // `LengthLimitError` for the former.
                    if e.downcast_ref::<http_body_util::LengthLimitError>()
                        .is_some()
                    {
                        tracing::error!(max, "response body exceeded the size limit");
                        Error::BodyTooLarge
                    } else {
                        tracing::error!(error = %e, max, "collecting response body (limited)");
                        Error::Io
                    }
                })?
                .to_bytes();

            Ok(buf)
        }

        fn into_read(self) -> impl AsyncRead + Send + Unpin + 'static {
            StreamReader::new(
                self.into_body()
                    .into_data_stream()
                    .map_err(tokio::io::Error::other),
            )
        }
    }
}

/// Create a [`Request`] to upgrade from HTTP/1.1 to the given `protocol`, which can be sent to the
/// server via an [`Http1`] client to start the [HTTP/1.1 protocol upgrade] process.
///
/// Some protocols, such as TS2021, require additional headers in the initial request to
/// successfully upgrade; these can be provided via `extra_headers`.
///
/// [HTTP/1.1 protocol upgrade]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Protocol_upgrade_mechanism
pub fn make_upgrade_req(
    u: &url::Url,
    protocol: &str,
    extra_headers: impl IntoIterator<Item = (HeaderName, HeaderValue)>,
) -> Result<Request<EmptyBody>, Error> {
    // Use POST for the upgrade request. Some server implementations accept both
    // GET and POST, but others (e.g. Go's testcontrol) only accept POST. POST
    // is what Go's controlhttp client sends, so use it for widest compatibility.
    //
    // The target is the path alone, and `Host` names the port, as for every other request this
    // client sends and as Go's `http.Transport` writes them. Only a proxy is sent a whole URL.
    let (host_name, host) = host_header(u).ok_or(Error::InvalidInput)?;
    let mut req = Request::post(&u[url::Position::BeforePath..url::Position::AfterQuery])
        .header(host_name, host)
        .header(UPGRADE, protocol)
        .header(CONNECTION, "Upgrade")
        .body(EmptyBody::new())
        .map_err(|e| {
            tracing::error!(error = %e, "creating upgrade request");
            Error::InvalidInput
        })?;

    req.headers_mut().extend(extra_headers);

    Ok(req)
}

/// Produce a `Host` header for the given URL.
///
/// Includes the port when the URL carries a non-default one (`u.port()` is `Some`), per
/// RFC 7230 §5.4 — e.g. `localhost:14000`. Origin servers that reconstruct their own absolute
/// URLs from the `Host` header (such as an ACME directory emitting `newNonce`/`newAccount`
/// endpoints) would otherwise drop the port and advertise unreachable `:443` URLs.
///
/// Returns `None` if `u.host_str()` is `None` or includes non-ascii-printable characters.
pub fn host_header(u: &url::Url) -> Option<(HeaderName, HeaderValue)> {
    let host = match u.port() {
        Some(port) => format!("{}:{port}", u.host_str()?),
        None => u.host_str()?.to_owned(),
    };
    Some((HOST, HeaderValue::from_str(&host).ok()?))
}

/// Which route a dial takes out of the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    /// The host's normal routing, as Go's default `http.Client` dials. With an exit node on a TUN
    /// device, this goes through the tunnel.
    Default,
    /// Around the tunnel, through [`ts_netns`], as Go's `tsdial.Dialer.SystemDial`
    /// (`net/tsdial/tsdial.go:576-600`, `net/netns/netns.go:105-141`).
    System,
}

/// How long a lookup and dial over [`Route::Default`] may take, and then its TLS handshake: the
/// limits of Go's `http.DefaultTransport` (`net/http/transport.go`, `DialContext` and
/// `TLSHandshakeTimeout`). The callers of [`Route::System`] set their own.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Give `dial` its [`DIAL_TIMEOUT`].
async fn in_dial_time<T>(dial: impl Future<Output = T>) -> Result<T, Error> {
    let dialed = tokio::time::timeout(DIAL_TIMEOUT, dial).await;
    dialed.map_err(|_| {
        tracing::error!("dialing tcp timed out");
        Error::Timeout
    })
}

async fn dial_tcp(url: &url::Url, route: Route) -> Result<TcpStream, Error> {
    dial_tcp_with(url, route, |host, port| TcpStream::connect((host, port))).await
}

/// [`dial_tcp`], which connects a [`Route::Default`] dial with `connect`.
async fn dial_tcp_with<C>(
    url: &url::Url,
    route: Route,
    connect: impl FnOnce(String, u16) -> C,
) -> Result<TcpStream, Error>
where
    C: Future<Output = std::io::Result<TcpStream>>,
{
    let host = url.host_str().ok_or(Error::InvalidInput)?;
    let port = url
        .port_or_known_default()
        .ok_or(Error::InvalidInput)
        .inspect_err(|_err| tracing::error!("unknown url port"))?;
    let conn = match route {
        Route::Default => {
            // The URL has an IPv6 address in brackets, which no lookup takes.
            let host = host.trim_start_matches('[').trim_end_matches(']');
            in_dial_time(connect(host.to_owned(), port)).await?
        }
        Route::System => ts_netns::connect_tcp_host(host, port).await,
    }
    .map_err(|e| {
        tracing::error!(error = %e, url = %url.origin().ascii_serialization(), "dialing tcp");
        Error::Io
    })?;

    Ok(conn)
}

async fn dial_tls(
    url: &url::Url,
    alpn: impl IntoIterator<Item = Vec<u8>>,
    route: Route,
) -> Result<ts_tls_util::TlsStream<TcpStream>, Error> {
    let server_name = ts_tls_util::server_name(url)
        .ok_or_else(|| {
            tracing::error!(url = %url.origin().ascii_serialization(), "parsing server name");
            Error::InvalidInput
        })?
        .to_owned();

    let conn = dial_tcp(url, route).await?;

    let handshake = ts_tls_util::connect_alpn(server_name, conn, alpn);
    let done = match route {
        Route::Default => tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake)
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())),
        Route::System => handshake.await,
    };
    done.map_err(|e| {
        tracing::error!(error = %e, "dialing tls connection");
        Error::Io
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> url::Url {
        url::Url::parse(s).unwrap()
    }

    #[test]
    fn host_header_omits_default_https_port() {
        let (name, value) = host_header(&url("https://h/")).unwrap();
        assert_eq!(name, HOST);
        assert_eq!(value, "h");
        assert!(!value.to_str().unwrap().contains(":443"));
    }

    #[test]
    fn host_header_omits_default_http_port() {
        let (name, value) = host_header(&url("http://h/")).unwrap();
        assert_eq!(name, HOST);
        assert_eq!(value, "h");
        assert!(!value.to_str().unwrap().contains(":80"));
    }

    #[test]
    fn host_header_includes_non_default_port() {
        let (name, value) = host_header(&url("https://localhost:14000/")).unwrap();
        assert_eq!(name, HOST);
        assert_eq!(value, "localhost:14000");
        let (_, value) = host_header(&url("https://[::1]:14000/")).unwrap();
        assert_eq!(value, "[::1]:14000", "an IPv6 address keeps its brackets");
    }

    /// Both routes reach a server whose URL has an IPv6 address, up to the TLS handshake.
    #[tokio::test]
    async fn a_tls_dial_takes_an_ipv6_address() {
        use tokio::io::AsyncReadExt as _;

        let server = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let url = url(&format!("https://{}/", server.local_addr().unwrap()));
        for route in [Route::Default, Route::System] {
            let hello = async {
                let mut conn = server.accept().await.unwrap().0;
                conn.read_u8().await.unwrap()
            };
            let first = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::select! {
                    first = hello => Ok(first),
                    ended = dial_tls(&url, [], route) => Err(ended.map(drop)),
                }
            });
            // 22 is a TLS handshake record.
            assert_eq!(first.await.expect("in time"), Ok(22), "{route:?}");
        }
    }

    /// A dial without an answer ends like Go's, and says that it was the time.
    #[tokio::test(start_paused = true)]
    async fn a_dial_without_an_answer_times_out_after_30_seconds() {
        let start = tokio::time::Instant::now();
        let url = url("http://[2001:db8::1]:81/");
        let dial = dial_tcp_with(&url, Route::Default, |host, port| {
            assert_eq!((host.as_str(), port), ("2001:db8::1", 81));
            std::future::pending()
        });
        let dial = tokio::time::timeout(Duration::from_secs(3600), dial).await;
        let dial = dial.expect("a dial has a limit").map(drop);
        assert_eq!(dial, Err(Error::Timeout));
        assert_eq!(start.elapsed().as_secs(), 30);
    }

    /// A server that never answers the handshake gets 10 seconds.
    #[tokio::test]
    async fn a_tls_handshake_without_an_answer_fails_after_10_seconds() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = url(&format!("https://{}/", listener.local_addr().unwrap()));
        let dial = tokio::spawn(async move {
            let dial = dial_tls(&url, [], Route::Default).await.map(drop);
            (dial, tokio::time::Instant::now())
        });
        // The hello arrives, so the handshake waits for the server from here on.
        let (conn, _) = listener.accept().await.unwrap();
        conn.readable().await.unwrap();
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let (dial, end) = dial.await.unwrap();
        assert_eq!(dial, Err(Error::Io));
        assert_eq!((end - start).as_secs_f32().round(), 10.0);
    }

    /// An upgrade request names its server as any other request does: the path as the target, and
    /// the port in `Host`.
    #[test]
    fn an_upgrade_request_has_a_path_target_and_the_port_in_host() {
        let req = make_upgrade_req(&url("http://h:8080/ts2021?a=b"), "p", None).unwrap();
        assert_eq!(req.uri(), "/ts2021?a=b");
        assert_eq!(req.headers()[HOST], "h:8080");
        assert_eq!(req.headers()[UPGRADE], "p");
    }

    /// `collect_bytes_limited` must accept a body up to and including `max` bytes and reject anything
    /// larger, bounding the allocation during the read (a control/DERP/upstream server can't OOM the
    /// client by streaming an oversized body to a small request). Pins the boundary: `< max` and
    /// `== max` succeed, `max + 1` errors.
    #[tokio::test]
    async fn collect_bytes_limited_caps_the_body() {
        use http_body_util::Full;

        async fn collect(len: usize, max: usize) -> Result<bytes::Bytes, Error> {
            let body = Full::new(Bytes::from(vec![0u8; len]));
            Response::new(body).collect_bytes_limited(max).await
        }

        const MAX: usize = 1024;

        // Below the cap: ok, full body returned.
        let under = collect(MAX - 1, MAX)
            .await
            .expect("a body under the cap is collected");
        assert_eq!(under.len(), MAX - 1);

        // Exactly at the cap: ok (Limited allows == max, rejects only > max).
        let at = collect(MAX, MAX)
            .await
            .expect("a body exactly at the cap is collected");
        assert_eq!(at.len(), MAX);

        // Over the cap: rejected with the distinct BodyTooLarge (not a generic Io), allocation
        // bounded — never buffers the whole oversized body.
        let over = collect(MAX + 1, MAX).await;
        assert!(
            matches!(over, Err(Error::BodyTooLarge)),
            "a body over the cap must be rejected as BodyTooLarge, got {over:?}"
        );
    }

    /// A system dial (control's `/key` bootstrap and `connect_h1`) goes through `ts_netns`, as Go
    /// dials control over `SystemDial` (control/controlclient/direct.go:358-360). A default dial
    /// (ACME, WIF) does not: Go uses a plain `http.Client` for those (feature/acme/certstore.go:405,
    /// feature/identityfederation/identityfederation.go:130).
    #[tokio::test]
    async fn only_system_dials_take_the_netns_bypass() {
        use std::{
            net::Ipv4Addr,
            sync::{Arc, Mutex},
        };

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        let _guard = ts_netns::test_hooks::install_bypass_hook(move |seen| {
            if seen == addr {
                rec.lock().unwrap().push(seen);
            }
            Ok(())
        })
        .await;

        let u = url(&format!("http://127.0.0.1:{}/key", addr.port()));

        let (client, server) = tokio::join!(dial_tcp(&u, Route::Default), listener.accept());
        client.unwrap();
        server.unwrap();
        assert!(
            recorded.lock().unwrap().is_empty(),
            "a default dial must not take the bypass"
        );

        let (client, server) = tokio::join!(dial_tcp(&u, Route::System), listener.accept());
        client.unwrap();
        server.unwrap();
        assert_eq!(*recorded.lock().unwrap(), vec![addr]);
    }
}

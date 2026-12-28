//! HTTP/2 client implementation, and utilities to establish an HTTP/2 connection over TCP or
//! TLS.
use std::{
    fmt::{Debug, Formatter},
    sync::Arc,
    time::Duration,
};

use http::{Request, Response};
use hyper::{
    body::{Body, Incoming},
    client::conn::http2::SendRequest,
};
use hyper_util::rt::{TokioExecutor, TokioTimer, tokio::WithHyperIo};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    task::JoinSet,
};

use crate::{Client, Error};

/// An HTTP/2 client that can connect to a server and send HTTP requests/receive HTTP responses.
#[derive(Clone)]
pub struct Http2<B> {
    inner: Arc<Inner<B>>,
}

impl<B> Debug for Http2<B> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http2").finish_non_exhaustive()
    }
}

struct Inner<B> {
    client: Mutex<SendRequest<B>>,
    _runner: JoinSet<()>,
}

impl<B> Client<B> for Http2<B>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Send + Sync + 'static,
{
    async fn send(&self, req: Request<B>) -> Result<Response<Incoming>, Error> {
        // Hold the lock only to queue the request, not while waiting for the response: HTTP/2
        // multiplexes requests, and a caller can leave a request's future unpolled while it sends
        // another on the same connection. The map poll does exactly that: while its post-connect
        // update is in flight it may answer a c2n ping, and holding the lock across the update's
        // response would leave the c2n answer waiting for a future nobody polls.
        let response = self.inner.client.lock().await.send_request(req);

        response
            .await
            .inspect_err(|e| {
                tracing::error!(error = %e, "sending request");
            })
            .map_err(Error::from)
    }
}

impl<B> Http2<B> {
    /// Whether the connection takes no more requests: it is closed, or the server sent a GOAWAY.
    /// `false` promises nothing, because either can be on its way.
    pub async fn is_closed(&self) -> bool {
        self.inner.client.lock().await.is_closed()
    }
}

/// The largest flow-control window (RFC 9113 section 6.9.1).
const MAX_WINDOW: u32 = (1 << 31) - 1;

/// How a connection finds out that the server is gone, and how much the server can send.
///
/// Start from the [default](Self::default), which is what [`connect`] uses.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Settings {
    /// Send a PING when nothing has arrived for this long.
    pub keep_alive_interval: Duration,
    /// Close the connection when the answer to a PING takes longer than this.
    pub keep_alive_timeout: Duration,
    /// Send PINGs also while no request is under way.
    pub keep_alive_while_idle: bool,
    /// How many bytes of one response can wait here unread, up to 2^31 - 1 (RFC 9113 section
    /// 6.9.1). `None` is the default of `hyper`.
    pub stream_window: Option<u32>,
    /// The same for all responses together, with the same limit.
    pub connection_window: Option<u32>,
    /// The longest header block of a response, counted as in RFC 9113 section 6.5.2. A longer one
    /// fails the request.
    pub max_header_list_size: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            keep_alive_interval: Duration::from_secs(60),
            keep_alive_timeout: Duration::from_secs(20),
            keep_alive_while_idle: true,
            stream_window: None,
            connection_window: None,
            max_header_list_size: 16 * 1024,
        }
    }
}

/// Establish a connection to an HTTP/2 server over an existing connection.
pub async fn connect<B>(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> Result<Http2<B>, Error>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    // Configure HTTP/2 protocol-level keep-alive PINGs. The control map poll is a long-lived
    // stream that can sit idle between netmap updates (control sends an application keep-alive only
    // ~once a minute), so without PINGs a half-open/silently-dead connection is never detected at
    // the transport layer and the poll hangs indefinitely. `keep_alive_while_idle(true)` makes
    // hyper PING even when no request body is in flight, and `keep_alive_timeout` tears the
    // connection down if a PING goes unanswered — turning a dead connection into a read error the
    // caller reconnects from. This is defense-in-depth alongside the read watchdog in the map-poll
    // reader: the PING (≈80s to tear-down) usually wins, and the read watchdog is the backstop for
    // the case where PINGs are answered but no application frame ever flows (a control server stuck
    // *above* the h2 layer). Interval/timeout mirror Go's ~60s keep-alive cadence.
    //
    // The settings apply to every `connect` caller, not just the long poll, but they are inert for
    // the short request/response callers (key fetch, register, set-dns, tka-sync, logout, ACME):
    // each issues one RPC and drops the connection within milliseconds — far inside the 60s
    // interval — so no idle PING is ever emitted on them. PING is a connection-level frame an
    // RFC-9113 §6.7 server MUST answer and never carries a stream id, so it cannot RST a request.
    connect_with(io, Settings::default()).await
}

/// Like [`connect`], with `settings`.
///
/// Fails with [`Error::InvalidInput`] if a window is larger than HTTP/2 allows.
pub async fn connect_with<B>(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    settings: Settings,
) -> Result<Http2<B>, Error>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    // `h2` panics on a connection window that is too large, and sends such a stream window to the
    // server.
    let mut windows = [settings.stream_window, settings.connection_window].into_iter();
    if windows.any(|window| window > Some(MAX_WINDOW)) {
        return Err(Error::InvalidInput);
    }
    let (client, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(settings.keep_alive_interval)
        .keep_alive_timeout(settings.keep_alive_timeout)
        .keep_alive_while_idle(settings.keep_alive_while_idle)
        .initial_stream_window_size(settings.stream_window)
        .initial_connection_window_size(settings.connection_window)
        .max_header_list_size(settings.max_header_list_size)
        .handshake(WithHyperIo::new(io))
        .await
        .inspect_err(|e| {
            tracing::error!(error = %e, "http2 handshake");
        })
        .map_err(Error::from)?;

    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        if let Err(e) = conn.await {
            tracing::error!(?e, "error in http/2 connection; closing connection");
        }
    });

    Ok(Http2 {
        inner: Arc::new(Inner {
            client: Mutex::new(client),
            _runner: tasks,
        }),
    })
}

/// Establish an HTTP/2 connection to the server at the given `url` over plaintext TCP.
pub async fn connect_tcp<B>(url: &url::Url) -> Result<Http2<B>, Error>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    let conn = crate::dial_tcp(url, crate::Route::Default).await?;
    connect(conn).await
}

/// Establish an HTTP/2 connection to the server at the given `url` over encrypted TLS.
pub async fn connect_tls<B>(url: &url::Url) -> Result<Http2<B>, Error>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    let conn = crate::dial_tls(url, [b"h2".to_vec()], crate::Route::Default).await?;
    connect(conn).await
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body_util::Empty;
    use tracing_test::traced_test;

    use super::*;
    use crate::ClientExt;

    #[tokio::test]
    async fn a_window_that_http2_does_not_allow_is_an_error() {
        let connect = async |stream_window, connection_window| {
            let settings = Settings {
                stream_window,
                connection_window,
                ..Settings::default()
            };
            let (io, _server) = tokio::io::duplex(4096);
            connect_with::<Empty<Bytes>>(io, settings).await.map(drop)
        };
        let most = Some(MAX_WINDOW);
        assert_eq!(connect(most, most).await, Ok(()));
        let more = Some(MAX_WINDOW + 1);
        assert_eq!(connect(more, None).await, Err(Error::InvalidInput));
        assert_eq!(connect(None, more).await, Err(Error::InvalidInput));
    }

    #[tokio::test]
    #[traced_test]
    async fn http2_over_tls_over_tcp() {
        if !ts_test_util::run_net_tests() {
            return;
        }

        let url: url::Url = "https://controlplane.tailscale.com/key".parse().unwrap();
        let client = connect_tls::<Empty<Bytes>>(&url).await.unwrap();

        let resp = client.get(&url, []).await.unwrap();
        tracing::info!("{:?}", resp);
    }
}

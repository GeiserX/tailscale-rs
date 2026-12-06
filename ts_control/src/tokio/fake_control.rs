//! A fake control server for tests: an HTTP/2 connection whose server side records every request
//! body, so a test can check what the client actually sends. It runs over an in-memory duplex
//! ([`connect`], [`connect_with`]) or over TCP on 127.0.0.1 ([`connect_loopback_with`]).

use std::{convert::Infallible, sync::Arc};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    time::Instant,
};
use ts_http_util::{BytesBody, Http2, Request, Response};

/// A request the fake control server received: its path (with the query, if any), its JSON body,
/// and when it arrived. A body that is not JSON, such as a c2n answer, is a JSON string holding the
/// body's text.
pub(crate) type Received = (String, serde_json::Value, Instant);

/// A canned failure response, as Go testcontrol's `MaybeRejectRequest` returns one: the status,
/// an optional `Retry-After` value and the body.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rejection {
    pub(crate) status: u16,
    pub(crate) retry_after: Option<&'static str>,
    pub(crate) body: &'static str,
}

/// Decides, from a request's path and JSON body, whether to answer it with a [`Rejection`].
pub(crate) type Reject = Arc<dyn Fn(&str, &serde_json::Value) -> Option<Rejection> + Send + Sync>;

/// How the fake control server answers. By default it accepts every registration, keeps a
/// streaming map request open without sending a frame, and answers every other request with an
/// empty `200`.
#[derive(Clone, Default)]
pub(crate) struct FakeControl {
    /// Rejects some requests instead of answering them normally.
    pub(crate) reject: Option<Reject>,
    /// What a streaming map response sends before it stays open.
    pub(crate) stream_prefix: Bytes,
    /// If set, a streaming map response then sends a `{"KeepAlive":true}` frame at this interval,
    /// as control does about once a minute, so the client's read watchdog does not end the stream.
    pub(crate) keep_alive: Option<core::time::Duration>,
    /// If set, a streaming map response ends cleanly this long after it started, as when control
    /// closes the poll.
    pub(crate) stream_ends_after: Option<core::time::Duration>,
    /// If set, the first streaming map response sends these chunks, as the test writes them,
    /// after `stream_prefix`, so a test can split a frame across reads.
    pub(crate) stream_chunks: Option<Arc<std::sync::Mutex<Option<mpsc::UnboundedReceiver<Bytes>>>>>,
    /// If set, a non-streaming map request is answered this long after it arrived.
    pub(crate) update_delay: Option<core::time::Duration>,
    /// If set, a logout (a register with an `Expiry`) is answered this long after it arrived.
    pub(crate) logout_delay: Option<core::time::Duration>,
    /// If set, a registration (a register without an `Expiry`) is answered this long after it
    /// arrived.
    pub(crate) register_delay: Option<core::time::Duration>,
}

impl FakeControl {
    /// A control server that keeps its streaming map responses alive: a keep-alive frame at once
    /// and then every minute, as control sends them.
    pub(crate) fn with_keep_alives() -> Self {
        Self {
            stream_prefix: keep_alive_frame(),
            keep_alive: Some(core::time::Duration::from_secs(60)),
            ..Default::default()
        }
    }
}

/// One length-prefixed `{"KeepAlive":true}` map response frame.
fn keep_alive_frame() -> Bytes {
    const KEEP_ALIVE: &[u8] = br#"{"KeepAlive":true}"#;
    let mut frame = (KEEP_ALIVE.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(KEEP_ALIVE);
    frame.into()
}

/// Connect to a default fake control server over an in-memory duplex. Each request is sent on the
/// returned channel before it is answered.
pub(crate) async fn connect() -> (Http2<BytesBody>, mpsc::UnboundedReceiver<Received>) {
    connect_with(FakeControl::default()).await
}

/// Connect to `control` over an in-memory duplex.
pub(crate) async fn connect_with(
    control: FakeControl,
) -> (Http2<BytesBody>, mpsc::UnboundedReceiver<Received>) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let rx = serve(control, server_io);
    let client = ts_http_util::http2::connect(client_io)
        .await
        .expect("http2 handshake");
    (client, rx)
}

/// Connect to `control` over TCP on 127.0.0.1.
pub(crate) async fn connect_loopback_with(
    control: FakeControl,
) -> (Http2<BytesBody>, mpsc::UnboundedReceiver<Received>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 127.0.0.1");
    let addr = listener.local_addr().unwrap();
    let (client_io, server_io) = tokio::join!(tokio::net::TcpStream::connect(addr), async {
        listener.accept().await.expect("accept").0
    });
    let rx = serve(control, server_io);
    let client = ts_http_util::http2::connect(client_io.expect("connect 127.0.0.1"))
        .await
        .expect("http2 handshake");
    (client, rx)
}

fn serve(
    control: FakeControl,
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> mpsc::UnboundedReceiver<Received> {
    let (tx, rx) = mpsc::unbounded_channel();
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let tx = tx.clone();
        let control = control.clone();
        async move {
            let path = req
                .uri()
                .path_and_query()
                .map_or_else(|| req.uri().path().to_owned(), |pq| pq.as_str().to_owned());
            let method = req.method().clone();
            let body = req.into_body().collect().await?.to_bytes();
            // Go testcontrol's `serveC2N` takes a c2n answer only by `POST` and answers anything
            // else with a 500, never handing the answer on; do the same, so a test reading the
            // answers cannot be satisfied by one sent with another method.
            if path.starts_with("/c2n/") && method != hyper::Method::POST {
                return Ok(Response::builder()
                    .status(hyper::StatusCode::INTERNAL_SERVER_ERROR)
                    .body(full("POST required\n"))
                    .unwrap());
            }
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_else(|_| {
                serde_json::Value::String(String::from_utf8_lossy(&body).into_owned())
            });
            let streaming = json["Stream"] == true;
            let rejection = control
                .reject
                .as_ref()
                .and_then(|reject| reject(&path, &json));
            let logout = path == "/machine/register" && !json["Expiry"].is_null();
            drop(tx.send((path.clone(), json, Instant::now())));
            if let Some(Rejection {
                status,
                retry_after,
                body,
            }) = rejection
            {
                let mut response = Response::builder().status(status);
                if let Some(retry_after) = retry_after {
                    response = response.header("Retry-After", retry_after);
                }
                return Ok(response.body(full(body)).unwrap());
            }
            if path == "/machine/map"
                && !streaming
                && let Some(delay) = control.update_delay
            {
                tokio::time::sleep(delay).await;
            }
            if path == "/machine/register"
                && !logout
                && let Some(delay) = control.register_delay
            {
                tokio::time::sleep(delay).await;
            }
            if logout && let Some(delay) = control.logout_delay {
                tokio::time::sleep(delay).await;
            }
            let body = if path == "/machine/register" {
                full(
                    r#"{"User":{"ID":1},"Login":{"ID":2,"Provider":"","LoginName":""},"NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"","Error":""}"#,
                )
            } else if streaming {
                let prefix = futures_util::stream::iter(
                    (!control.stream_prefix.is_empty())
                        .then(|| Ok(Frame::data(control.stream_prefix.clone()))),
                );
                let keep_alives = futures_util::stream::unfold(control.keep_alive, async |every| {
                    let Some(every) = every else {
                        return core::future::pending().await;
                    };
                    tokio::time::sleep(every).await;
                    Some((Ok(Frame::data(keep_alive_frame())), Some(every)))
                });
                let chunks = control
                    .stream_chunks
                    .as_ref()
                    .and_then(|chunks| chunks.lock().unwrap().take());
                let chunks = futures_util::stream::unfold(chunks, async |chunks| {
                    let mut chunks = chunks?;
                    let chunk = chunks.recv().await?;
                    Some((Ok(Frame::data(chunk)), Some(chunks)))
                });
                let frames = futures_util::StreamExt::chain(
                    futures_util::StreamExt::chain(prefix, chunks),
                    keep_alives,
                );
                match control.stream_ends_after {
                    Some(after) => StreamBody::new(futures_util::StreamExt::take_until(
                        frames,
                        tokio::time::sleep(after),
                    ))
                    .boxed(),
                    None => StreamBody::new(frames).boxed(),
                }
            } else {
                full("")
            };
            Ok::<_, hyper::Error>(Response::new(body))
        }
    });
    tokio::spawn(
        hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(hyper_util::rt::TokioIo::new(io), service),
    );
    rx
}

fn full(body: &'static str) -> BoxBody<Bytes, Infallible> {
    Full::new(Bytes::from_static(body.as_bytes())).boxed()
}

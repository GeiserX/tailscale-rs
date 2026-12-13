//! A fake control server for tests: an HTTP/2 connection whose server side records every request
//! body, so a test can check what the client actually sends. It runs over an in-memory duplex
//! ([`connect`], [`connect_with`]) or over TCP on 127.0.0.1 ([`connect_loopback_with`]).
//!
//! Fixtures that mirror Go testcontrol (`tstest/integration/testcontrol/testcontrol.go`, v1.106.0)
//! for the expiry and node-removal work: [`ExpireAllNodes`] (`SetExpireAllNodes`, which is also
//! what puts `NodeKeyExpired` in a register response) and [`FakeControl::rejecting_map_requests`]
//! (`RejectRequestForPath("/machine/map", ...)`, as `TestMapRequestNodeRemoved` uses it).

use std::{convert::Infallible, sync::Arc};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, watch},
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

/// Scripts the answer to a registration that is not a logout: from the request's JSON, the response
/// body and how long to wait before sending it, or `None` for the usual answer.
pub(crate) type RegisterScript =
    Arc<dyn Fn(&serde_json::Value) -> Option<(String, Option<core::time::Duration>)> + Send + Sync>;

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
    /// If set, control answers as Go testcontrol does under `SetExpireAllNodes`; see
    /// [`ExpireAllNodes`].
    pub(crate) expire_all: Option<ExpireAllNodes>,
    /// If set, answers a registration that is not a logout; see [`RegisterScript`].
    pub(crate) register_script: Option<RegisterScript>,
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

    /// Go `TestMapRequestNodeRemoved`'s control (`controlclient_test.go:600-633`):
    /// `RejectRequestForPath("/machine/map", ...)` answers every map request, streaming or not, with
    /// `status` and the body `node not found`, as `http.Error` writes it (`testcontrol.go:560-567`,
    /// `:2050-2058`). Registration and everything else are answered as usual.
    pub(crate) fn rejecting_map_requests(status: u16) -> Self {
        Self {
            reject: Some(Arc::new(move |path, _| {
                (path == "/machine/map").then_some(Rejection {
                    status,
                    retry_after: None,
                    body: "node not found\n",
                })
            })),
            ..Self::with_keep_alives()
        }
    }
}

/// Go testcontrol's `SetExpireAllNodes` switch (`testcontrol.go:380-390`), shared by every
/// connection whose [`FakeControl::expire_all`] holds a clone. While it is on:
///
/// - every register request, a logout too, is answered with `"NodeKeyExpired": true` (Go
///   `serveRegister`, `testcontrol.go:1152-1177`; this control requires no auth, so the response
///   still has `MachineAuthorized` and no `AuthURL`);
/// - every map response this control generates carries the self node with `KeyExpiry` one minute
///   before now (Go `serveMap`, `testcontrol.go:1605-1609`). While it is off the self node has no
///   `KeyExpiry`, as a testcontrol node's zero expiry is omitted.
///
/// A streaming map response sends one such self-node response when it opens, after any
/// [`FakeControl::stream_prefix`] and after [`FakeControl::stream_chunks`] has closed, and another
/// after each [`set`](Self::set), on or off, changed or not, as Go sends `updateSelfChanged` to
/// every node. Calls made while a response is still pending give one response with the latest
/// value, as Go's one-slot update channel does.
///
/// The self node is this fake's own, not one a test seeded: [`SELF_NODE`] with the `Key` of the
/// map request (Go generates it from the registered node, `testcontrol.go:1690-1749`). Unlike Go,
/// the fake pushes to every poll that is open, without checking the node is registered or closing
/// an older poll of the same node, and frames are plain JSON even though the client asks for zstd.
/// A non-streaming map request is still answered with an empty body: the client does not read it.
#[derive(Clone)]
pub(crate) struct ExpireAllNodes(Arc<watch::Sender<bool>>);

/// The self node [`ExpireAllNodes`] sends, before its `Key` and `KeyExpiry`: a usable node with
/// addresses and allowed IPs, as a testcontrol node has (`testcontrol.go:1105-1139`). Its
/// addresses are documentation addresses, where testcontrol gives `100.64.x.y` and the matching
/// `Tailscale4To6` address.
const SELF_NODE: &str = r#"{"ID": 1, "StableID": "self-1",
    "Addresses": ["192.0.2.1/32", "2001:db8::1/128"],
    "AllowedIPs": ["192.0.2.1/32", "2001:db8::1/128"], "MachineAuthorized": true}"#;

impl Default for ExpireAllNodes {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }
}

impl ExpireAllNodes {
    /// Go `Server.SetExpireAllNodes(expired)`.
    pub(crate) fn set(&self, expired: bool) {
        self.0.send_modify(|all_expired| *all_expired = expired);
    }

    fn expired(&self) -> bool {
        *self.0.borrow()
    }

    /// The register response Go testcontrol sends while the switch reads `expired`.
    fn register_response(&self) -> String {
        format!(
            r#"{{"User":{{"ID":1}},"Login":{{"ID":2,"Provider":"","LoginName":""}},"NodeKeyExpired":{},"MachineAuthorized":true,"AuthURL":"","Error":""}}"#,
            self.expired()
        )
    }

    /// The self-node map responses for the map request whose node key is `node_key`: one now and
    /// one after each [`set`](Self::set).
    fn self_frames(
        &self,
        node_key: serde_json::Value,
    ) -> impl futures_util::Stream<Item = Result<Frame<Bytes>, Infallible>> + use<> {
        let mut switch = self.0.subscribe();
        switch.mark_changed();
        futures_util::stream::unfold(switch, move |mut switch| {
            let node_key = node_key.clone();
            async move {
                switch.changed().await.ok()?;
                let expired = *switch.borrow_and_update();
                let mut node: serde_json::Value = serde_json::from_str(SELF_NODE).unwrap();
                node["Key"] = node_key;
                if expired {
                    // Go `time.Now().Add(-1 * time.Minute)`, as RFC 3339 like Go's `time.Time`.
                    let expiry = super::netmap_cache_writer::now() - chrono::TimeDelta::minutes(1);
                    node["KeyExpiry"] = serde_json::to_value(expiry).unwrap();
                }
                let body = serde_json::json!({ "Node": node }).to_string();
                Some((Ok(Frame::data(frame(body.as_bytes()))), switch))
            }
        })
    }
}

/// One length-prefixed, uncompressed map response frame.
fn frame(body: &[u8]) -> Bytes {
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(body);
    frame.into()
}

/// One length-prefixed `{"KeepAlive":true}` map response frame.
fn keep_alive_frame() -> Bytes {
    frame(br#"{"KeepAlive":true}"#)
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
            let node_key = json["NodeKey"].clone();
            let rejection = control
                .reject
                .as_ref()
                .and_then(|reject| reject(&path, &json));
            let logout = path == "/machine/register" && !json["Expiry"].is_null();
            // A rejected request is recorded but does not take a scripted answer, so the next
            // accepted registration gets the answer the script meant for it.
            let scripted = (path == "/machine/register" && !logout && rejection.is_none())
                .then(|| {
                    control
                        .register_script
                        .as_ref()
                        .and_then(|script| script(&json))
                })
                .flatten();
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
            let body = if let Some((body, delay)) = scripted {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                Full::new(Bytes::from(body)).boxed()
            } else if path == "/machine/register"
                && let Some(expire_all) = &control.expire_all
            {
                Full::new(Bytes::from(expire_all.register_response())).boxed()
            } else if path == "/machine/register" {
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
                let self_frames = futures_util::StreamExt::flat_map(
                    futures_util::stream::iter(control.expire_all.clone()),
                    move |expire_all| expire_all.self_frames(node_key.clone()),
                );
                let frames = futures_util::StreamExt::chain(
                    futures_util::StreamExt::chain(prefix, chunks),
                    futures_util::stream::select(self_frames, keep_alives),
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

mod tests {
    use ts_http_util::{ClientExt as _, ResponseExt as _};

    use super::*;

    /// POST `body` to `path` on `control`; the response.
    async fn post(control: FakeControl, path: &str, body: &str) -> Response<Incoming> {
        let (client, _received) = connect_with(control).await;
        let url = url::Url::parse("http://control.example/")
            .unwrap()
            .join(path)
            .unwrap();
        client
            .post(&url, None, Bytes::from(body.to_owned()).into())
            .await
            .expect("control answers")
    }

    /// The whole body of `response`, which must end within a second: a map poll answered by
    /// mistake stays open, and must fail the test rather than stall it.
    async fn body(response: Response<Incoming>) -> String {
        let body = tokio::time::timeout(
            core::time::Duration::from_secs(1),
            response.collect_bytes_limited(1 << 20),
        )
        .await
        .expect("the body ends")
        .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    /// [`ExpireAllNodes`] sets `NodeKeyExpired` in a register response, a logout's too, as the
    /// client's decoder reads it, following the switch both ways.
    #[tokio::test]
    async fn expire_all_nodes_sets_node_key_expired() {
        let expire_all = ExpireAllNodes::default();
        let control = FakeControl {
            expire_all: Some(expire_all.clone()),
            ..Default::default()
        };
        for (expired, request) in [
            (false, r#"{"NodeKey":"nodekey:00"}"#),
            (true, r#"{"NodeKey":"nodekey:00"}"#),
            (
                true,
                r#"{"NodeKey":"nodekey:00","Expiry":"2000-01-01T00:00:00Z"}"#,
            ),
            (false, r#"{"NodeKey":"nodekey:00"}"#),
        ] {
            expire_all.set(expired);
            let response = post(control.clone(), "machine/register", request).await;
            assert_eq!(response.status(), 200);
            let body = body(response).await;
            let response: ts_control_serde::RegisterResponse<'_> =
                serde_json::from_str(&body).unwrap();
            assert_eq!(response.node_key_expired, expired, "{request}: {body}");
            assert!(response.machine_authorized, "{body}");
            assert!(response.auth_url.is_empty(), "{body}");
        }
    }

    /// A registration that `reject` answers does not take a scripted answer: the next accepted
    /// registration gets the script's first answer.
    #[tokio::test]
    async fn rejected_registration_does_not_consume_the_script() {
        let rejected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let control = FakeControl {
            reject: Some(Arc::new(move |_, _| {
                (!rejected.swap(true, std::sync::atomic::Ordering::SeqCst)).then_some(Rejection {
                    status: 500,
                    retry_after: None,
                    body: "down",
                })
            })),
            register_script: Some(Arc::new(move |_| {
                let n = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some((format!("answer {n}"), None))
            })),
            ..Default::default()
        };
        let response = post(control.clone(), "machine/register", "{}").await;
        assert_eq!(response.status(), 500);
        let response = post(control, "machine/register", "{}").await;
        assert_eq!(response.status(), 200);
        assert_eq!(body(response).await, "answer 0");
    }

    /// [`FakeControl::rejecting_map_requests`] answers every map request with the status and Go's
    /// `http.Error` body, and answers a registration as usual.
    #[tokio::test]
    async fn rejecting_map_requests_rejects_only_map_requests() {
        for status in [404, 500] {
            for request in [r#"{"Stream":true}"#, r#"{"Stream":false,"OmitPeers":true}"#] {
                let control = FakeControl::rejecting_map_requests(status);
                let response = post(control, "machine/map", request).await;
                assert_eq!(response.status(), status, "{request}");
                assert_eq!(body(response).await, "node not found\n", "{request}");
            }
            let control = FakeControl::rejecting_map_requests(status);
            let response = post(control, "machine/register", "{}").await;
            assert_eq!(response.status(), 200);
        }
    }
}

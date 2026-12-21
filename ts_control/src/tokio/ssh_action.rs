//! Long-poll Tailscale SSH check actions over control's Noise channel.

use std::{future::Future, io};

use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use url::Url;

/// Reusable Noise HTTP/2 client for one Tailscale SSH `holdAndDelegate` session.
///
/// Reuses a single Noise connection across retries and chained `holdAndDelegate`
/// hops instead of dialing a fresh connection per attempt (Go
/// `ssh/tailssh/tailssh.go:1339-1374` and `control/controlclient/direct.go:1806-1815`).
/// On a transport error, the broken connection is dropped so the next retry dials
/// a fresh one. Dropping the client closes the connection when the hold ends.
#[derive(Debug)]
pub struct SshActionClient {
    control: Url,
    machine_keys: ts_keys::MachineKeyPair,
    node_public_key: ts_keys::NodePublicKey,
    allow_http_key_fetch: bool,
    conn: Option<Http2<BytesBody>>,
}

impl SshActionClient {
    /// Create a per-hold SSH action client targeting `config.server_url`.
    /// The Noise connection is dialed lazily on the first [`fetch`](Self::fetch).
    pub fn new(config: &crate::Config, keys: &ts_keys::NodeState) -> Self {
        Self {
            control: config.server_url.clone(),
            machine_keys: keys.machine_keys.clone(),
            node_public_key: keys.node_keys.public,
            allow_http_key_fetch: config.allow_http_key_fetch,
            conn: None,
        }
    }

    /// Send one SSH check GET over this hold's Noise connection, dialing on
    /// first use or after a prior transport failure.
    pub async fn fetch(&mut self, target: &str) -> io::Result<(u16, Vec<u8>)> {
        let url = resolve_ssh_action_url(&self.control, target)?;
        let control = &self.control;
        let machine_keys = &self.machine_keys;
        let allow_http_key_fetch = self.allow_http_key_fetch;
        fetch_with_cached_conn(&mut self.conn, &url, self.node_public_key, async || {
            super::connect(control, machine_keys, allow_http_key_fetch)
                .await
                .map_err(io::Error::other)
        })
        .await
    }
}

/// Send one SSH check GET to the configured control server over Noise. The caller
/// owns the per-hold deadline and retries (Go ssh/tailssh/tailssh.go:1339-1374,
/// ipn/ipnlocal/local.go:8497-8506 and control/controlclient/direct.go:1806-1815).
///
/// For a multi-attempt or multi-hop hold, prefer [`SshActionClient`] so retries
/// and hops share one Noise connection.
pub async fn fetch_ssh_action(
    config: &crate::Config,
    keys: &ts_keys::NodeState,
    target: &str,
) -> io::Result<(u16, Vec<u8>)> {
    let mut client = SshActionClient::new(config, keys);
    client.fetch(target).await
}

fn resolve_ssh_action_url(control: &Url, target: &str) -> io::Result<Url> {
    // Only accept origin-form targets. A network-path reference or a backslash
    // can make Url::join replace the authority, even with a leading slash.
    if !target.starts_with('/') || target.starts_with("//") || target.contains(['\\', '#']) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let url = control.join(target).map_err(io::Error::other)?;
    if url.origin() != control.origin() || url.authority() != control.authority() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(url)
}

async fn fetch_with_cached_conn<F, Fut>(
    cached: &mut Option<Http2<BytesBody>>,
    url: &Url,
    node: ts_keys::NodePublicKey,
    dial: F,
) -> io::Result<(u16, Vec<u8>)>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = io::Result<Http2<BytesBody>>>,
{
    if cached.is_none() {
        *cached = Some(dial().await?);
    }
    let conn = cached
        .as_ref()
        .expect("cached connection was just initialized");
    match fetch_ssh_action_with(url, node, conn).await {
        Ok(res) => Ok(res),
        Err(err) => {
            *cached = None;
            Err(err)
        }
    }
}

async fn fetch_ssh_action_with(
    url: &Url,
    node: ts_keys::NodePublicKey,
    conn: &Http2<BytesBody>,
) -> io::Result<(u16, Vec<u8>)> {
    let response = conn
        .get(
            url,
            [("Ts-Lb".parse().unwrap(), node.to_string().parse().unwrap())],
        )
        .await
        .map_err(io::Error::other)?;
    let status = response.status().as_u16();
    let body = response
        .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
        .await
        .map_err(io::Error::other)?;
    Ok((status, body.to_vec()))
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Request, Response, body::Incoming};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    use super::*;

    // The in-memory peer stands in for the established Noise connection, as in
    // tokio::fake_control. Go ssh/tailssh/tailssh.go:1339-1374.
    #[tokio::test]
    async fn ssh_action_get_follows_a_hold_on_control() {
        let control = Url::parse("https://control.example/").unwrap();
        let keys = ts_keys::NodeState::generate();
        let node = keys.node_keys.public;
        for accept in [true, false] {
            let (client, server) = tokio::io::duplex(65536);
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                assert_eq!(req.method(), hyper::Method::GET);
                assert_eq!(req.headers()["ts-lb"], node.to_string());
                assert_eq!(req.headers()["host"], "control.example");
                let body = match req.uri().path_and_query().unwrap().as_str() {
                    "/machine/ssh/action/1?user=test%2Buser" => {
                        r#"{"holdAndDelegate":"https://control.example/machine/ssh/action/2"}"#
                    }
                    "/machine/ssh/action/2" if accept => r#"{"accept":true}"#,
                    "/machine/ssh/action/2" => r#"{"reject":true}"#,
                    path => panic!("unexpected target {path}"),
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
            let first = control
                .join("/machine/ssh/action/1?user=test%2Buser")
                .unwrap();
            let (status, body) = fetch_ssh_action_with(&first, node, &conn).await.unwrap();
            assert_eq!(status, 200);
            let next = crate::SshAction::from_json(&body)
                .unwrap()
                .hold_and_delegate;
            let next = Url::parse(&next).unwrap();
            let (status, body) = fetch_ssh_action_with(&next, node, &conn).await.unwrap();
            assert_eq!(status, 200);
            let action = crate::SshAction::from_json(&body).unwrap();
            assert_eq!((action.accept, action.reject), (accept, !accept));
            drop(conn);
            task.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn ssh_action_cannot_replace_control_authority() {
        let config = crate::Config::default();
        let keys = ts_keys::NodeState::generate();
        for target in [
            "//elsewhere.example/",
            "https://elsewhere.example/",
            "/\\other",
            "relative",
        ] {
            let err = fetch_ssh_action(&config, &keys, target).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    /// One Noise HTTP/2 connection is reused across non-200 retries and chained
    /// `holdAndDelegate` hops; only a transport failure drops the cached
    /// connection and triggers a redial on the next retry (Go
    /// `ssh/tailssh/tailssh.go:1339-1374`, `control/controlclient/direct.go:1806-1815`).
    #[tokio::test]
    async fn cached_conn_reuses_one_connection_and_redials_after_transport_error() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let control = Url::parse("https://control.example/").unwrap();
        let keys = ts_keys::NodeState::generate();
        let node = keys.node_keys.public;
        let dials = Arc::new(AtomicUsize::new(0));
        let attempt = Arc::new(AtomicUsize::new(0));
        let mut cached: Option<Http2<BytesBody>> = None;

        let spawn_server = async |dials: Arc<AtomicUsize>, attempt: Arc<AtomicUsize>| {
            let dial_num = dials.fetch_add(1, Ordering::SeqCst) + 1;
            let (client, server) = tokio::io::duplex(65536);
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let n = attempt.fetch_add(1, Ordering::SeqCst);
                let path = req.uri().path_and_query().unwrap().as_str().to_owned();
                let resp = match (dial_num, n, path.as_str()) {
                    // First attempt on conn 1: 503 retryable status -> connection stays cached.
                    (1, 0, "/machine/ssh/action/1") => Response::builder()
                        .status(503)
                        .body(Full::new(Bytes::from_static(b"busy")))
                        .unwrap(),
                    // Second attempt on conn 1: delegate to hop 2.
                    (1, 1, "/machine/ssh/action/1") => Response::new(Full::new(Bytes::from_static(
                        br#"{"holdAndDelegate":"https://control.example/machine/ssh/action/2"}"#,
                    ))),
                    // Third attempt on conn 1 (hop 2): accept.
                    (1, 2, "/machine/ssh/action/2") => {
                        Response::new(Full::new(Bytes::from_static(br#"{"accept":true}"#)))
                    }
                    // Second connection after transport drop: accept.
                    (2, _, "/machine/ssh/action/3") => {
                        Response::new(Full::new(Bytes::from_static(br#"{"accept":true}"#)))
                    }
                    other => panic!("unexpected request {other:?}"),
                };
                std::future::ready(Ok::<_, Infallible>(resp))
            });
            let task = tokio::spawn(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(server), service),
            );
            let conn = ts_http_util::http2::connect(client).await.unwrap();
            (conn, task)
        };

        let first = control.join("/machine/ssh/action/1").unwrap();
        let second = control.join("/machine/ssh/action/2").unwrap();
        let third = control.join("/machine/ssh/action/3").unwrap();

        let (conn1, task1) = spawn_server(dials.clone(), attempt.clone()).await;
        let mut first_conn = Some(conn1);

        // Retry 1 (503), retry 2 (holdAndDelegate), and hop 2 (accept) all share dial #1.
        let (status, _) = fetch_with_cached_conn(&mut cached, &first, node, async || {
            Ok(first_conn.take().expect("dial 1"))
        })
        .await
        .unwrap();
        assert_eq!(status, 503);
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        let (status, body) = fetch_with_cached_conn(&mut cached, &first, node, async || {
            panic!("must reuse cached connection on retry after 503")
        })
        .await
        .unwrap();
        assert_eq!(status, 200);
        assert!(
            !crate::SshAction::from_json(&body)
                .unwrap()
                .hold_and_delegate
                .is_empty()
        );

        let (status, body) = fetch_with_cached_conn(&mut cached, &second, node, async || {
            panic!("must reuse cached connection across holdAndDelegate hops")
        })
        .await
        .unwrap();
        assert_eq!(status, 200);
        assert!(crate::SshAction::from_json(&body).unwrap().accept);
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        // Kill the server behind conn 1 -> transport error evicts cached connection.
        task1.abort();
        drop(task1.await);
        let err = fetch_with_cached_conn(&mut cached, &third, node, async || {
            panic!("should attempt cached connection before detecting drop")
        })
        .await
        .unwrap_err();
        drop(err);
        assert!(
            cached.is_none(),
            "transport error must drop dead connection"
        );

        // Next retry dials conn #2 and succeeds.
        let (conn2, task2) = spawn_server(dials.clone(), attempt.clone()).await;
        let (status, body) = fetch_with_cached_conn(&mut cached, &third, node, async || Ok(conn2))
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert!(crate::SshAction::from_json(&body).unwrap().accept);
        assert_eq!(dials.load(Ordering::SeqCst), 2);

        drop(cached);
        task2.await.unwrap().unwrap();
    }
}

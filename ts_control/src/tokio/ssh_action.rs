//! Long-poll Tailscale SSH check actions over control's Noise channel.

use std::io;

use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use url::Url;

/// Send one SSH check GET to the configured control server over Noise. The caller
/// owns the per-hold deadline and retries (Go ssh/tailssh/tailssh.go:1339-1374,
/// ipn/ipnlocal/local.go:8497-8506 and control/controlclient/direct.go:1806-1815).
pub async fn fetch_ssh_action(
    config: &crate::Config,
    keys: &ts_keys::NodeState,
    target: &str,
) -> io::Result<(u16, Vec<u8>)> {
    let control = &config.server_url;
    // Only accept origin-form targets. A network-path reference or a backslash
    // can make Url::join replace the authority, even with a leading slash.
    if !target.starts_with('/') || target.starts_with("//") || target.contains(['\\', '#']) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let url = control.join(target).map_err(io::Error::other)?;
    if url.origin() != control.origin() || url.authority() != control.authority() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }

    let conn = super::connect(control, &keys.machine_keys, config.allow_http_key_fetch)
        .await
        .map_err(io::Error::other)?;
    fetch_ssh_action_with(&url, keys.node_keys.public, &conn).await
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
}

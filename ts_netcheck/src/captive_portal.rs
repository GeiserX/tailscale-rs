//! Captive portal detection using DERP port-80 `/generate_204` endpoints.
//!
//! Mirrors Go v1.106.0:
//! - `net/captivedetection/endpoints.go:91-161` (`availableEndpoints`, `responseLooksLikeCaptive`)
//! - `net/captivedetection/captivedetection.go:67,146-232` (`Timeout`, `detectOnInterface`,
//!   `verifyCaptivePortalEndpoint`)

use core::{net::SocketAddr, time::Duration};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use ts_control::DerpMap;
use ts_derp::{IpUsage, RegionId};

/// Per-endpoint captive portal probe timeout (`net/captivedetection/captivedetection.go:67`).
pub const CAPTIVE_PORTAL_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum number of endpoints probed concurrently (`net/captivedetection/captivedetection.go:149`).
const MAX_ENDPOINTS: usize = 5;

/// Longest response head read from an endpoint. The other side is plain HTTP and may be anyone, so
/// the time limit alone would not bound the memory it can make us hold.
const MAX_RESPONSE_HEAD: u64 = 64 * 1024;

/// A DERP port-80 captive-portal endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CaptiveEndpoint {
    /// Target TCP address (IPv4 port 80 in production; configurable port in tests).
    pub addr: SocketAddr,
    /// Value sent in the HTTP `Host` header and `X-Tailscale-Challenge: ts_<host>`.
    pub host: String,
    /// `true` when this endpoint belongs to the preferred DERP region (sorted first).
    pub preferred: bool,
}

/// Collect DERP port-80 captive-portal endpoints from `map`, prioritizing `preferred_derp`
/// (`net/captivedetection/endpoints.go:91-133`).
pub(crate) fn derp_captive_endpoints(
    map: &DerpMap,
    preferred_derp: Option<RegionId>,
) -> Vec<CaptiveEndpoint> {
    let mut out = Vec::new();
    for (&id, region) in map {
        if region.info.no_measure_no_home || region.info.avoid {
            continue;
        }
        let preferred = preferred_derp == Some(id);
        for server in &region.servers {
            if !server.supports_port_80 {
                continue;
            }
            if let IpUsage::FixedAddr(ip) = server.ipv4 {
                out.push(CaptiveEndpoint {
                    addr: SocketAddr::from((ip, 80)),
                    host: ip.to_string(),
                    preferred,
                });
            }
        }
    }
    // Preferred DERP region endpoints sort first (Go `DERPMapPreferred` < `DERPMapOther`).
    out.sort_by_key(|e| !e.preferred);
    out.truncate(MAX_ENDPOINTS);
    out
}

/// Detect whether the network appears to be behind a captive portal by probing up to
/// [`MAX_ENDPOINTS`] DERP port-80 endpoints concurrently.
///
/// Returns `Some(true)` if any endpoint returns a captive-portal-like response (non-204 status or
/// missing/mismatched `X-Tailscale-Response`), `Some(false)` if at least one endpoint answered
/// cleanly (or all failed/errored without indicating interception, matching Go
/// `captivedetection.go:71-72`), and `None` if there were no eligible endpoints to check.
pub(crate) async fn detect_captive_portal(
    map: &DerpMap,
    preferred_derp: Option<RegionId>,
    now_unix: i64,
) -> Option<bool> {
    let endpoints = derp_captive_endpoints(map, preferred_derp);
    if endpoints.is_empty() {
        return None;
    }
    Some(detect_on_endpoints(endpoints, now_unix).await)
}

pub(crate) async fn detect_on_endpoints(endpoints: Vec<CaptiveEndpoint>, now_unix: i64) -> bool {
    let mut js = tokio::task::JoinSet::new();
    for ep in endpoints {
        js.spawn(async move {
            tokio::time::timeout(
                CAPTIVE_PORTAL_TIMEOUT,
                probe_captive_endpoint(&ep, now_unix),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false)
        });
    }

    while let Some(res) = js.join_next().await {
        if matches!(res, Ok(true)) {
            js.abort_all();
            return true;
        }
    }
    false
}

fn head_too_long() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "HTTP response head too long",
    )
}

/// Probe a single captive-portal endpoint over plain HTTP/1.1 (`net/captivedetection/captivedetection.go:196-232`).
///
/// Returns `Ok(true)` if the response looks like a captive portal, `Ok(false)` if the server
/// returned `204 No Content` with the expected `X-Tailscale-Response: response ts_<host>` header,
/// or `Err` on transport/parse error or a head longer than [`MAX_RESPONSE_HEAD`].
pub(crate) async fn probe_captive_endpoint(
    ep: &CaptiveEndpoint,
    now_unix: i64,
) -> std::io::Result<bool> {
    let mut stream = ts_netns::connect_tcp(ep.addr).await?;
    let challenge = format!("ts_{}", ep.host);
    let req = format!(
        "GET /generate_204?t={now_unix} HTTP/1.1\r\n\
         Host: {}\r\n\
         Cache-Control: no-cache, no-store, must-revalidate, no-transform, max-age=0\r\n\
         X-Tailscale-Challenge: {challenge}\r\n\
         Connection: close\r\n\r\n",
        ep.host
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream.take(MAX_RESPONSE_HEAD));
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).await? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "empty HTTP response",
        ));
    }

    if !status_line.ends_with('\n') && reader.get_ref().limit() == 0 {
        return Err(head_too_long());
    }

    // Parse status code from "HTTP/1.x <code> ...".
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed HTTP status")
        })?;

    let expected_response = format!("response {challenge}");
    let mut challenge_matched = false;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        if !line.ends_with('\n') && reader.get_ref().limit() == 0 {
            return Err(head_too_long());
        }
        if n == 0 {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("x-tailscale-response")
            && val.trim() == expected_response
        {
            challenge_matched = true;
        }
    }

    // Go `endpoints.go:141-156`: non-204 OR missing/wrong X-Tailscale-Response => captive portal.
    if status_code != 204 {
        return Ok(true);
    }
    if !challenge_matched {
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    async fn serve_one(response: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            drop(sock.read(&mut buf).await);
            sock.write_all(response.as_bytes()).await.unwrap();
            drop(sock.shutdown().await);
        });
        (addr, handle)
    }

    /// Go `net/captivedetection/endpoints.go:91-94`.
    #[test]
    fn regions_to_avoid_give_no_endpoints() {
        let region = |id: u8, flag: &str| {
            serde_json::json!({
                "RegionID": id, "RegionCode": "r", "RegionName": "R", flag: true,
                "Nodes": [{
                    "Name": "n", "RegionID": id, "HostName": "derp.test", "CanPort80": true,
                    "IPv4": format!("192.0.2.{id}"),
                }],
            })
        };
        let json = serde_json::json!({ "Regions": {
            "1": region(1, "Avoid"),
            "2": region(2, "NoMeasureNoHome"),
            "3": region(3, "NoFlag"),
        }})
        .to_string();
        let map: ts_control_serde::DerpMap<'_> = serde_json::from_str(&json).unwrap();
        let map: DerpMap = ts_control::convert_derp_map(&map).collect();
        let hosts: Vec<_> = derp_captive_endpoints(&map, None)
            .into_iter()
            .map(|e| e.host)
            .collect();
        assert_eq!(hosts, ["192.0.2.3"]);
    }

    #[tokio::test]
    async fn clean_204_with_matching_challenge_is_not_captive() {
        let (addr, server) = serve_one(
            "HTTP/1.1 204 No Content\r\nX-Tailscale-Response: response ts_127.0.0.1\r\n\r\n",
        )
        .await;
        let ep = CaptiveEndpoint {
            addr,
            host: "127.0.0.1".to_owned(),
            preferred: true,
        };
        let found = detect_on_endpoints(vec![ep], 1_700_000_000).await;
        server.await.unwrap();
        assert!(!found);
    }

    #[tokio::test]
    async fn redirect_302_is_detected_as_captive_portal() {
        let (addr, server) =
            serve_one("HTTP/1.1 302 Found\r\nLocation: http://portal.local/login\r\n\r\n").await;
        let ep = CaptiveEndpoint {
            addr,
            host: "127.0.0.1".to_owned(),
            preferred: true,
        };
        let found = detect_on_endpoints(vec![ep], 1_700_000_000).await;
        server.await.unwrap();
        assert!(found);
    }

    #[tokio::test]
    async fn status_204_without_challenge_response_is_detected_as_captive() {
        let (addr, server) = serve_one("HTTP/1.1 204 No Content\r\n\r\n").await;
        let ep = CaptiveEndpoint {
            addr,
            host: "127.0.0.1".to_owned(),
            preferred: true,
        };
        let found = detect_on_endpoints(vec![ep], 1_700_000_000).await;
        server.await.unwrap();
        assert!(found);
    }

    /// An endpoint that never ends its status line or its headers is cut off at the head limit,
    /// not at the probe timeout, and proves no captive portal.
    #[tokio::test]
    async fn endless_response_head_is_cut_off() {
        for prefix in [
            "HTTP/1.1 204 ",
            "HTTP/1.1 204 No Content\r\nX-Long: ",
            "HTTP/1.1 204 No Content\r\n",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                sock.write_all(prefix.as_bytes()).await.unwrap();
                let chunk = if prefix.ends_with('\n') {
                    "A: b\r\n".repeat(1024)
                } else {
                    "a".repeat(8 * 1024)
                };
                // Ends when the client hangs up.
                while sock.write_all(chunk.as_bytes()).await.is_ok() {}
            });
            let ep = CaptiveEndpoint {
                addr,
                host: "127.0.0.1".to_owned(),
                preferred: true,
            };
            let got = tokio::time::timeout(
                Duration::from_secs(2),
                probe_captive_endpoint(&ep, 1_700_000_000),
            )
            .await
            .expect("cut off before the timeout");
            assert_eq!(
                got.map_err(|e| e.kind()),
                Err(std::io::ErrorKind::InvalidData),
                "{prefix:?}"
            );
            server.await.unwrap();
        }
    }
}

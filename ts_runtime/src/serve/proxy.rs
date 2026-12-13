//! HTTP/1 reverse proxy. Both direct and path-selected proxies enter here after TLS.

use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use ts_control::UserProfile;

use super::{Tracker, write_http_status};

/// Only the transport can select Funnel or supply a source address. Never consult request headers.
pub(super) enum Caller {
    Tailnet(SocketAddr, Option<UserProfile>),
    Funnel(Option<SocketAddr>),
}

impl Caller {
    pub(super) async fn lookup(addr: SocketAddr, tracker: Option<&Tracker>) -> Self {
        let who = match tracker.and_then(Tracker::upgrade) {
            Some(actor) => actor
                .ask(crate::peer_tracker::Whois { addr })
                .await
                .ok()
                .flatten(),
            None => None,
        };
        // Go v1.106.0 ipn/ipnlocal/serve.go:1177-1189. A tagged node has no human identity.
        Self::Tailnet(
            addr,
            who.filter(|w| w.node.tags.is_empty())
                .and_then(|w| w.user_profile),
        )
    }
}

// ListenFunnel currently hands these streams back to the embedder. The public source is
// informational only, even if it happens to name a tailnet address.
impl From<&crate::funnel::FunnelAccepted> for Caller {
    fn from(conn: &crate::funnel::FunnelAccepted) -> Self {
        Self::Funnel(conn.src.parse().ok())
    }
}

/// Go v1.106.0 ipn/ipnlocal/serve.go:1211-1224, mime.QEncoding.Encode("utf-8", v).
/// A 75-byte encoded word leaves 63 bytes after the delimiters and charset. Split between runes.
fn encode(value: &str) -> String {
    use std::fmt::Write;
    if value
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t'))
    {
        return value.into();
    }
    let mut out = String::from("=?utf-8?q?");
    let mut used = 0;
    for ch in value.chars() {
        let len = match ch {
            '!'..='~' if !matches!(ch, '=' | '?' | '_') => 1,
            ' ' => 1,
            _ => 3 * ch.len_utf8(),
        };
        if used + len > 63 {
            out.push_str("?= =?utf-8?q?");
            used = 0;
        }
        used += len;
        match ch {
            ' ' => out.push('_'),
            _ if len == 1 => out.push(ch),
            _ => {
                for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
                    write!(out, "={byte:02X}").expect("writing to a String");
                }
            }
        }
    }
    out.push_str("?=");
    out
}

/// Rebuild one complete request head. Go v1.106.0 ipn/ipnlocal/serve.go:1010-1012,
/// 1149-1209,1226-1237. Serve planning refuses AcceptAppCaps, so there is no grant to add.
fn rewrite(head: &[u8], caller: &Caller) -> Option<(Vec<u8>, u64)> {
    use std::io::Write;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(head).ok()? != httparse::Status::Complete(head.len()) {
        return None;
    }
    let method = req.method?;
    if method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let mut out = Vec::with_capacity(head.len() + 256);
    write!(out, "{method} {} HTTP/1.{}\r\n", req.path?, req.version?).ok()?;
    let mut host = None;
    let mut length = None;
    for h in req.headers.iter() {
        // Match CGI aliases too (delHeaderVariants). Never copy hop-by-hop framing or
        // let a protocol switch or trailers create an unchecked second header block.
        let name = h.name.to_ascii_lowercase().replace('_', "-");
        match name.as_str() {
            "tailscale-headers-info"
            | "tailscale-app-capabilities"
            | "tailscale-funnel-request"
            | "forwarded"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-proto"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "te" => continue,
            _ if name.starts_with("tailscale-user-") => continue,
            "transfer-encoding" | "trailer" | "upgrade" => return None,
            "content-length" => {
                if length.is_some()
                    || h.name.contains('_')
                    || !h.value.iter().all(u8::is_ascii_digit)
                {
                    return None;
                }
                let n = std::str::from_utf8(h.value).ok()?.parse::<u64>().ok()?;
                length = Some(n);
                write!(out, "Content-Length: {n}\r\n").ok()?;
                continue;
            }
            "host" => {
                if host.is_some() {
                    return None;
                }
                host = Some(h.value);
            }
            _ => {}
        }
        write!(out, "{}: ", h.name).ok()?;
        out.extend_from_slice(h.value);
        out.extend_from_slice(b"\r\n");
    }
    if let Some(host) = host {
        out.extend_from_slice(b"X-Forwarded-Host: ");
        out.extend_from_slice(host);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"X-Forwarded-Proto: https\r\n");
    let src = match caller {
        Caller::Tailnet(src, user) => {
            if let Some(user) = user {
                write!(
                    out,
                    "Tailscale-User-Login: {}\r\n",
                    encode(&user.login_name)
                )
                .ok()?;
                write!(
                    out,
                    "Tailscale-User-Name: {}\r\n",
                    encode(user.display_name.as_deref().unwrap_or_default())
                )
                .ok()?;
                // WhoIs does not retain ProfilePicURL. Go emits an empty value when absent.
                out.extend_from_slice(b"Tailscale-User-Profile-Pic: \r\nTailscale-Headers-Info: https://tailscale.com/s/serve-headers\r\n");
            }
            Some(*src)
        }
        Caller::Funnel(src) => {
            out.extend_from_slice(b"Tailscale-Funnel-Request: ?1\r\n");
            *src
        }
    };
    if let Some(src) = src {
        write!(out, "X-Forwarded-For: {}\r\n", src.ip()).ok()?;
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Some((out, length.unwrap_or_default()))
}

/// Serve one request per connection. Bound *both* the read-ahead and the remaining stream by
/// Content-Length. A second request must never ride the first request's identity or route.
pub(super) async fn forward<S>(
    port: u16,
    tls: S,
    to: &str,
    head: &[u8],
    buffered: &[u8],
    caller: Caller,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some((head, length)) = rewrite(head, &caller) else {
        write_http_status(port, tls, "400 Bad Request").await;
        return;
    };
    let Ok(mut backend) = tokio::net::TcpStream::connect(to).await else {
        write_http_status(port, tls, "502 Bad Gateway").await;
        return;
    };
    let (reader, mut writer) = tokio::io::split(tls);
    let (mut response, mut request) = backend.split();
    let upload = async {
        request.write_all(&head).await?;
        let mut body = buffered.chain(reader).take(length);
        if tokio::io::copy(&mut body, &mut request).await? != length {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        // The request is length-framed. Keep the socket open for HTTP servers that
        // treat a TCP half-close before the response as a client disconnect.
        Ok::<_, std::io::Error>(())
    };
    // Relay interim responses (100 Continue) and let an early final response end the upload.
    let download = async {
        tokio::io::copy(&mut response, &mut writer).await?;
        writer.shutdown().await
    };
    tokio::pin!(download);
    let result = tokio::select! {
        result = &mut download => result,
        result = upload => match result {
            Ok(()) => download.await,
            Err(e) => Err(e),
        },
    };
    if let Err(e) = result {
        tracing::debug!(%port, %to, error = %e, "serve proxy: request ended");
    }
}

#[cfg(test)]
mod tests {
    use super::encode;

    #[test]
    fn q_encoding_keeps_words_bounded_and_controls_out_of_headers() {
        assert_eq!(encode("A\r\nB_?="), "=?utf-8?q?A=0D=0AB=5F=3F=3D?=");
        let first = "a".repeat(62);
        assert_eq!(
            encode(&format!("{first}ë")),
            format!("=?utf-8?q?{first}?= =?utf-8?q?=C3=AB?=")
        );
    }
}

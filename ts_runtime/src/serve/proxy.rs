//! HTTP/1 reverse proxy. Both direct and path-selected proxies enter here after TLS.

use std::{io, net::SocketAddr};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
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

/// How much of the client stream may follow the rewritten head to the backend.
#[derive(Debug, PartialEq, Eq)]
enum Body {
    Length(u64),
    /// Decoded and re-encoded chunk by chunk, so the request ends at the last chunk.
    Chunked,
    /// No body. Client bytes reach the backend only after it answers 101 Switching Protocols
    /// with a matching `Upgrade` protocol (Go net/http/httputil handleUpgradeResponse).
    Upgrade(String),
}

/// True for HTTP-family upgrade tokens (`h2c`, `h2`, `HTTP/1.1`, `HTTP/2.0`, etc.). Switching to
/// an HTTP protocol and splicing raw bytes would let later requests carry forged identity headers.
fn is_http_upgrade_protocol(token: &[u8]) -> bool {
    let name = token
        .split(|&b| b == b'/')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    name.eq_ignore_ascii_case(b"h2c")
        || name.eq_ignore_ascii_case(b"h2")
        || name.eq_ignore_ascii_case(b"http")
}

/// True when `headers` carries a `Connection` header naming `token` (case-insensitive).
fn connection_has_token(headers: &[httparse::Header<'_>], token: &str) -> bool {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("connection"))
        .flat_map(|h| h.value.split(|&b| b == b','))
        .any(|t| t.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

/// Go's `httputil.upgradeType` (net/http/httputil/reverseproxy.go:815-820): returns the first
/// `Upgrade` header value only when `Connection` names `upgrade`.
fn upgrade_type<'a>(headers: &'a [httparse::Header<'a>]) -> Option<&'a [u8]> {
    if !connection_has_token(headers, "upgrade") {
        return None;
    }
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("upgrade"))
        .map(|h| h.value.trim_ascii())
}

/// Longest chunk-size or trailer line accepted in a chunked upload.
const MAX_CHUNK_LINE: u64 = 4096;
/// Most trailer lines accepted after the last chunk. They are read and dropped.
const MAX_TRAILER_LINES: usize = 64;

/// Rebuild one complete request head. Go v1.106.0 ipn/ipnlocal/serve.go:1010-1012,
/// 1149-1209,1226-1237. Serve planning refuses AcceptAppCaps, so there is no grant to add.
/// Hop-by-hop handling follows Go's httputil.ReverseProxy (removeHopByHopHeaders, upgradeType).
fn rewrite(head: &[u8], caller: &Caller) -> Option<(Vec<u8>, Body)> {
    use std::io::Write;
    let mut headers = [httparse::EMPTY_HEADER; super::MAX_HTTP_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(head).ok()? != httparse::Status::Complete(head.len()) {
        return None;
    }
    let method = req.method?;
    if method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    // Headers the Connection header names are hop-by-hop too.
    let nominated: Vec<String> = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("connection"))
        .flat_map(|h| h.value.split(|&b| b == b','))
        .map(|t| String::from_utf8_lossy(t.trim_ascii()).to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let version = req.version?;
    let mut out = Vec::with_capacity(head.len() + 256);
    write!(out, "{method} {} HTTP/1.{version}\r\n", req.path?).ok()?;
    let mut host = None;
    let mut length = None;
    let mut chunked = false;
    let mut upgrade = None;
    for h in req.headers.iter() {
        // Match CGI aliases too (delHeaderVariants). Never copy hop-by-hop framing as is.
        let name = h.name.to_ascii_lowercase().replace('_', "-");
        let framing = matches!(
            name.as_str(),
            "content-length" | "transfer-encoding" | "upgrade" | "host"
        );
        if framing && h.name.contains('_') {
            return None;
        }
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
            | "te"
            | "trailer"
            | "proxy-authenticate"
            | "proxy-authorization" => continue,
            _ if name.starts_with("tailscale-user-") => continue,
            "transfer-encoding" => {
                // Go's server accepts only chunked (net/http transfer.go parseTransferEncoding).
                if chunked || !h.value.trim_ascii().eq_ignore_ascii_case(b"chunked") {
                    return None;
                }
                chunked = true;
                continue;
            }
            "upgrade" => {
                upgrade.get_or_insert(h.value);
                continue;
            }
            "content-length" => {
                if length.is_some() || !h.value.iter().all(u8::is_ascii_digit) {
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
            _ if nominated.contains(&h.name.to_ascii_lowercase()) => continue,
            _ => {}
        }
        write!(out, "{}: ", h.name).ok()?;
        out.extend_from_slice(h.value);
        out.extend_from_slice(b"\r\n");
    }
    // Go's server ignores Transfer-Encoding on HTTP/1.0 (net/http/transfer.go:646-649), so
    // forwarding chunked on HTTP/1.0 would desync framing. RFC 9110 §7.8 limits Upgrade to 1.1.
    if chunked && (length.is_some() || version != 1) {
        return None;
    }
    // Go switches protocols only when Connection names upgrade; otherwise Upgrade is dropped.
    let upgrade = upgrade
        .filter(|_| nominated.iter().any(|t| t == "upgrade"))
        .map(|p| p.trim_ascii());
    if let Some(protocol) = upgrade {
        // After 101 the client stream is spliced unparsed. A switch to an HTTP protocol would let
        // later requests on it carry their own identity headers, so only opaque protocols pass.
        if version != 1
            || chunked
            || length.unwrap_or_default() != 0
            || protocol.is_empty()
            || !protocol.iter().all(|b| (b' '..=b'~').contains(b))
            || protocol
                .split(|&b| b == b',')
                .any(|p| is_http_upgrade_protocol(p.trim_ascii()))
        {
            return None;
        }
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
                // Go sends it unencoded, and empty when there is no picture. Its HTTP client writes a
                // line break in a value as a space, so the text cannot start another header.
                let picture = user.profile_pic_url.as_deref().unwrap_or_default();
                write!(
                    out,
                    "Tailscale-User-Profile-Pic: {}\r\n",
                    picture.replace(char::is_control, " ").trim_matches(' ')
                )
                .ok()?;
                out.extend_from_slice(
                    b"Tailscale-Headers-Info: https://tailscale.com/s/serve-headers\r\n",
                );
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
    let body = if let Some(protocol) = upgrade {
        out.extend_from_slice(b"Connection: Upgrade\r\nUpgrade: ");
        out.extend_from_slice(protocol);
        out.extend_from_slice(b"\r\n\r\n");
        Body::Upgrade(String::from_utf8(protocol.to_vec()).ok()?)
    } else if chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        Body::Chunked
    } else {
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        Body::Length(length.unwrap_or_default())
    };
    Some((out, body))
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// One CRLF-terminated line, without the CRLF.
async fn read_line<R: AsyncBufRead + Unpin>(src: &mut R) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    (&mut *src)
        .take(MAX_CHUNK_LINE)
        .read_until(b'\n', &mut line)
        .await?;
    match line.strip_suffix(b"\r\n") {
        Some(l) => Ok(l.to_vec()),
        None => Err(invalid("unterminated chunk line")),
    }
}

/// Copy one chunked body. Go's server decodes the chunks (net/http/internal/chunked.go) and its
/// transport encodes them again, so chunk extensions never reach the backend. Request trailers
/// are read and dropped: nothing after the last chunk is forwarded.
async fn copy_chunked<R, W>(src: &mut R, dst: &mut W) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = read_line(src).await?;
        let size = line.split(|&b| b == b';').next().unwrap_or_default();
        let size = std::str::from_utf8(size.trim_ascii_end())
            .ok()
            .filter(|s| !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or_else(|| invalid("bad chunk size"))?;
        if size == 0 {
            // Up to MAX_TRAILER_LINES fields, then the blank line that ends the body.
            for _ in 0..=MAX_TRAILER_LINES {
                if read_line(src).await?.is_empty() {
                    return dst.write_all(b"0\r\n\r\n").await;
                }
            }
            return Err(invalid("too many trailer lines"));
        }
        dst.write_all(format!("{size:x}\r\n").as_bytes()).await?;
        if tokio::io::copy(&mut (&mut *src).take(size), dst).await? != size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if !read_line(src).await?.is_empty() {
            return Err(invalid("chunk data longer than its size"));
        }
        dst.write_all(b"\r\n").await?;
    }
}

/// Serve one request per connection. Bound *both* the read-ahead and the remaining stream by
/// the request's framing. A second request must never ride the first request's identity or route.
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
    let Some((head, body)) = rewrite(head, &caller) else {
        write_http_status(port, tls, "400 Bad Request").await;
        return;
    };
    let Ok(mut backend) = tokio::net::TcpStream::connect(to).await else {
        write_http_status(port, tls, "502 Bad Gateway").await;
        return;
    };
    let (reader, writer) = tokio::io::split(tls);
    let reader = buffered.chain(reader);
    let result = match body {
        Body::Upgrade(protocol) => upgrade(&head, &protocol, reader, writer, &mut backend).await,
        body => exchange(&head, body, reader, writer, &mut backend).await,
    };
    if let Err(e) = result {
        tracing::debug!(%port, %to, error = %e, "serve proxy: request ended");
    }
}

async fn exchange<R, W>(
    head: &[u8],
    body: Body,
    reader: R,
    mut writer: W,
    backend: &mut tokio::net::TcpStream,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut response, mut request) = backend.split();
    let upload = async {
        request.write_all(head).await?;
        // The request is framed. Keep the socket open for HTTP servers that treat a TCP
        // half-close before the response as a client disconnect. Discard whatever the client
        // sends next and return at its EOF: Go's server cancels the request when the client
        // closes (net/http server.go connReader.handleReadError), so the exchange ends there
        // even if the backend never closes.
        let mut sink = tokio::io::sink();
        match body {
            Body::Length(length) => {
                let mut body = reader.take(length);
                if tokio::io::copy(&mut body, &mut request).await? != length {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                tokio::io::copy(&mut body.into_inner(), &mut sink).await?;
            }
            Body::Chunked => {
                let mut body = BufReader::new(reader);
                copy_chunked(&mut body, &mut request).await?;
                tokio::io::copy(&mut body, &mut sink).await?;
            }
            Body::Upgrade(_) => return Err(invalid("upgrade has no body")),
        }
        Ok::<_, io::Error>(())
    };
    // Relay interim responses (100 Continue). The final response or a client close ends it.
    let download = async {
        tokio::io::copy(&mut response, &mut writer).await?;
        writer.shutdown().await
    };
    tokio::select! {
        result = download => result,
        result = upload => result,
    }
}

/// The most client bytes [`upgrade`] keeps while it waits for the backend's answer.
const MAX_EARLY_BYTES: usize = super::MAX_HTTP_HEAD;

/// The backend's answer to an upgrade request, after any interim 1xx heads were relayed.
enum Answer {
    /// A final head that parsed: the head bytes, its status, and for 101 whether the `Upgrade`
    /// protocol matches the request.
    Final(Vec<u8>, u16, bool),
    /// A head that does not parse as an HTTP/1 response.
    Malformed,
}

/// Read one response head from `backend`, starting with the bytes already in `pending`. Returns
/// the head through its blank line and leaves any bytes after it in `pending`.
async fn read_response_head<S>(backend: &mut S, pending: &mut Vec<u8>) -> io::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(end) = crate::peerapi_doh::find_header_end(pending) {
            let rest = pending.split_off(end);
            return Ok(std::mem::replace(pending, rest));
        }
        let limit = tmp
            .len()
            .min(super::MAX_HTTP_HEAD.saturating_sub(pending.len()));
        if limit == 0 {
            return Err(invalid("response head too large"));
        }
        let n = backend.read(&mut tmp[..limit]).await?;
        if n == 0 {
            return Err(invalid("no response head"));
        }
        pending.extend_from_slice(&tmp[..n]);
    }
}

/// Relay interim 1xx heads (103 Early Hints, 100 Continue) to the client in order and return the
/// final answer. Go's transport treats every 1xx except 101 as interim and the reverse proxy
/// relays each one (net/http transport.go:2711-2729, httputil/reverseproxy.go:546-560).
async fn read_answer<S, W>(
    backend: &mut S,
    pending: &mut Vec<u8>,
    writer: &mut W,
    requested: &str,
) -> io::Result<Answer>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let head = read_response_head(backend, pending).await?;
        let mut headers = [httparse::EMPTY_HEADER; super::MAX_HTTP_HEADERS];
        let mut parsed = httparse::Response::new(&mut headers);
        let code = match (parsed.parse(&head), parsed.code) {
            (Ok(httparse::Status::Complete(_)), Some(code)) => code,
            _ => return Ok(Answer::Malformed),
        };
        if (100..200).contains(&code) && code != 101 {
            writer.write_all(&head).await?;
            writer.flush().await?;
            continue;
        }
        let matched = code == 101
            && upgrade_type(parsed.headers)
                .is_some_and(|proto| proto.eq_ignore_ascii_case(requested.as_bytes()));
        return Ok(Answer::Final(head, code, matched));
    }
}

/// Go's ReverseProxy splices both directions only after the backend answers 101 with a matching
/// `Upgrade` protocol (net/http/httputil/reverseproxy.go:822-832 handleUpgradeResponse). Until
/// then no client byte reaches the backend.
///
/// While it waits for the answer, Go's server reads one byte ahead from the client and cancels
/// the request if the client closes (net/http server.go:741-776, 809-817). Do the same: a client
/// that goes away ends the wait, and the bytes it sends are kept and forwarded after 101.
///
/// Go stops watching after that one byte, so a client that sends a byte and then closes leaves
/// the handler waiting on a silent backend (server.go:747-770). Here that wait would also hold
/// the port's connection permit, so keep reading while the answer is pending, up to
/// [`MAX_EARLY_BYTES`]. A client close then always ends the wait. A client that sends more than
/// that before the answer ends the request: WebSocket and h2c clients send nothing before 101
/// (RFC 6455 section 4.1, RFC 7540 section 3.2).
async fn upgrade<R, W>(
    head: &[u8],
    requested: &str,
    mut reader: R,
    mut writer: W,
    backend: &mut tokio::net::TcpStream,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    backend.write_all(head).await?;
    let mut pending = Vec::new();
    let mut early = Vec::new();
    let answer = {
        let answer = read_answer(backend, &mut pending, &mut writer, requested);
        tokio::pin!(answer);
        let mut tmp = [0u8; 1024];
        loop {
            // Read at most one byte past the limit: exactly MAX_EARLY_BYTES is allowed, and only
            // a byte beyond it ends the request.
            if early.len() > MAX_EARLY_BYTES {
                return Err(invalid("client sent too much before the upgrade answer"));
            }
            let room = tmp.len().min(MAX_EARLY_BYTES + 1 - early.len());
            tokio::select! {
                result = &mut answer => break result?,
                n = reader.read(&mut tmp[..room]) => {
                    let n = n?;
                    if n == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    early.extend_from_slice(&tmp[..n]);
                }
            }
        }
    };
    let (response, code, matched) = match answer {
        Answer::Final(response, code, matched) if code != 101 || matched => {
            (response, code, matched)
        }
        Answer::Final(..) | Answer::Malformed => {
            writer
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            drop(writer.flush().await);
            drop(writer.shutdown().await);
            return Err(invalid("backend upgrade response refused"));
        }
    };
    writer.write_all(&response).await?;
    writer.write_all(&pending).await?;
    writer.flush().await?;
    let (mut from_backend, mut to_backend) = backend.split();
    let download = async {
        tokio::io::copy(&mut from_backend, &mut writer).await?;
        writer.shutdown().await
    };
    if code == 101 && matched {
        let upload = async {
            tokio::io::copy(&mut early.as_slice().chain(reader), &mut to_backend).await?;
            to_backend.shutdown().await
        };
        tokio::try_join!(download, upload)?;
    } else {
        // Relay the refusal. Discard the client's bytes so either side closing ends the exchange.
        let mut sink = tokio::io::sink();
        let discard = tokio::io::copy(&mut reader, &mut sink);
        tokio::select! {
            result = download => result?,
            result = discard => {
                result?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Body, Caller, encode, rewrite};

    // Go's httputil.ReverseProxy removeHopByHopHeaders and upgradeType.
    #[test]
    fn hop_by_hop_and_connection_named_headers_never_reach_the_backend() {
        let caller = Caller::Tailnet("192.0.2.1:1".parse().unwrap(), None);
        let (out, body) = rewrite(
            b"GET / HTTP/1.1\r\nConnection: X-Drop\r\nX-Drop: 1\r\nUpgrade: websocket\r\n\
            Proxy-Authorization: secret\r\nX-Keep: 1\r\n\r\n",
            &caller,
        )
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(body, Body::Length(0));
        assert!(out.contains("X-Keep: 1\r\n"), "{out}");
        for gone in ["X-Drop", "Upgrade", "Proxy-Authorization"] {
            assert!(!out.contains(gone), "{out}");
        }
        assert!(out.ends_with("Connection: close\r\n\r\n"), "{out}");
    }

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

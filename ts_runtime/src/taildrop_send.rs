//! Taildrop file *sender* — the client half of Tailscale's peer-to-peer file transfer.
//!
//! Where [`crate::taildrop`] + `peerapi` implement the *receiving* half (a peer pushes a
//! file to this node and it lands in the on-disk store), this module implements the *sending* half:
//! pushing a local file to a peer over the overlay peerAPI as `PUT /v0/put/<name>`, faithfully
//! mirroring Go's wire sender.
//!
//! ## Wire contract
//!
//! Before uploading, we issue `GET http://<peer>/v0/put/<url.PathEscape(name)>` (Go
//! `feature/taildrop/localapi.go:332-367`). When the peer returns `200 OK` with newline-delimited
//! [`BlockChecksum`](crate::taildrop::BlockChecksum) JSON objects (either chunked or
//! EOF-delimited), we hash matching blocks from the local reader and skip them
//! (`feature/taildrop/resume.go:105-149`). If the `GET` fails or returns `404`/`405` (an older
//! peer without resume support), we fall back cleanly to offset `0`.
//!
//! We then emit `PUT http://<peer>/v0/put/<url.PathEscape(name)>` with `Content-Length: <rem>`
//! (and `Range: bytes=<offset>-` when `offset > 0`) and stream the remaining file bytes, expecting
//! HTTP `200` on success. The receiver returns `409 Conflict` when a transfer for that name is
//! already in progress, and `403` when the sender lacks the file-send capability. The name is
//! percent-escaped exactly like Go `url.PathEscape` (see `path_escape`), the encoder counterpart
//! to the receiver's `percent_decode_strict`.
//!
//! ## Anti-leak
//!
//! ALL traffic rides the overlay netstack `channel` (`channel.tcp_connect`), so it travels the
//! encrypted WireGuard tunnel to the peer — **never a host socket**. Both tailnet IPv4 and IPv6
//! peerAPI destinations are supported when the caller binds the matching local tailnet IP.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{LazyLock, Mutex},
    time::Duration,
};

use netstack::{CreateSocket, netcore::Channel};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use ts_control::StableNodeId;

/// How long we wait to dial the peer's peerAPI over the overlay before giving up.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long we wait for the peer's HTTP response head once the body has been sent. There is no
/// overall body-send timeout — files can be large; we rely on the connection itself for liveness.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a single write (the request head, or one body chunk) may block before we give up. This
/// bounds an otherwise-unbounded `write_all` against a hostile peer that accepts the connection then
/// never drains its receive window — without it, the post-flush [`RESPONSE_TIMEOUT`] would never be
/// reached because the body write hangs first. There is still no *total* body-send deadline (a slow
/// but live peer streaming a large file is fine); this only caps a single stalled write.
const WRITE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Cap on the response headers we will buffer. The body is irrelevant (the receiver returns `{}`);
/// only the status line matters, so a tiny cap suffices and bounds memory against a hostile peer.
const MAX_RESP_HEADERS: usize = 8 * 1024;
/// Timeout for the optional pre-PUT `GET /v0/put/<name>` resume probe (Go `localapi.go:336`: 10 s).
const RESUME_GET_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum bytes accepted for a single NDJSON `BlockChecksum` line (a valid line is ~100 bytes).
/// Bounds memory against a hostile peer streaming an unterminated line.
const MAX_CHECKSUM_LINE_LEN: usize = 1024;

/// Errors from the Taildrop file *sender* ([`send_file`]). Payload-free except
/// [`TaildropSendError::UnexpectedStatus`] so the type stays cheap to construct and compare.
#[derive(Debug)]
pub enum TaildropSendError {
    /// Dialing the peer's peerAPI over the overlay failed.
    Connect,
    /// A write to or read from the overlay stream failed.
    Io,
    /// The file name failed [`crate::taildrop::validate_base_name`] (the receiver would reject it).
    InvalidName,
    /// The receiver returned `403` — this sender lacks the file-send capability.
    Forbidden,
    /// The receiver returned `409`, or this process is sending the same name to the same peer — a
    /// transfer for this name is already in progress.
    Conflict,
    /// The receiver returned an HTTP status we do not handle. Carries the status code.
    UnexpectedStatus(u16),
    /// The dial or the response read exceeded its timeout.
    Timeout,
}

impl core::fmt::Display for TaildropSendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TaildropSendError::Connect => write!(f, "failed to dial peer over the overlay"),
            TaildropSendError::Io => write!(f, "taildrop send I/O error"),
            TaildropSendError::InvalidName => write!(f, "invalid taildrop file name"),
            TaildropSendError::Forbidden => {
                write!(
                    f,
                    "peer rejected transfer: file-send capability denied (403)"
                )
            }
            TaildropSendError::Conflict => {
                write!(f, "a transfer for this file is already in progress")
            }
            TaildropSendError::UnexpectedStatus(code) => {
                write!(f, "peer returned unexpected status {code}")
            }
            TaildropSendError::Timeout => write!(f, "taildrop send timed out"),
        }
    }
}

impl std::error::Error for TaildropSendError {}

/// Percent-escape a path segment exactly like Go `url.PathEscape`: unreserved bytes
/// (`A-Z a-z 0-9 - _ . ~`) pass through verbatim; every other byte is encoded as `%XX` with
/// uppercase hex. This is the encoder counterpart to the receiver's `percent_decode` (in
/// `peerapi`), so `percent_decode(path_escape(x)) == x` holds. Hand-rolled, no new deps.
pub(crate) fn path_escape(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for &b in name.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

/// Map a 4-bit nibble (`0..=15`) to its uppercase ASCII hex digit.
fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'A' + (nibble - 10)) as char,
    }
}

/// Classify an HTTP status code into a send result. Pure, so it is unit-testable without a live
/// stream: `2xx` is success; `403`/`409` map to their dedicated errors; anything else is
/// [`TaildropSendError::UnexpectedStatus`].
fn classify_status(code: u16) -> Result<(), TaildropSendError> {
    match code {
        200..=299 => Ok(()),
        403 => Err(TaildropSendError::Forbidden),
        409 => Err(TaildropSendError::Conflict),
        _ => Err(TaildropSendError::UnexpectedStatus(code)),
    }
}

/// Parse the 3-digit status code out of an HTTP/1.1 status line (`HTTP/1.1 <code> <reason>\r\n`).
/// Pure and unit-testable: returns `None` if no `HTTP/`-prefixed status line with three ASCII
/// digits after the first space can be found.
fn parse_status_line(head: &[u8]) -> Option<u16> {
    if !head.starts_with(b"HTTP/") {
        return None;
    }
    let space = head.iter().position(|&b| b == b' ')?;
    let digits = head.get(space + 1..space + 4)?;
    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = (digits[0] - b'0') as u16 * 100
        + (digits[1] - b'0') as u16 * 10
        + (digits[2] - b'0') as u16;
    Some(code)
}

/// Whether an HTTP/1.1 response header block contains `Transfer-Encoding: chunked`.
fn is_chunked_response(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    text.lines().skip(1).any(|line| {
        let Some((name, val)) = line.split_once(':') else {
            return false;
        };
        name.trim().eq_ignore_ascii_case("transfer-encoding")
            && val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
    })
}

/// Read an HTTP/1.1 response head up to `\r\n\r\n`, returning `(status_code, head_bytes,
/// body_seed_bytes)` where `body_seed_bytes` are any body bytes already read past the header
/// terminator.
async fn read_response_head<S>(stream: &mut S) -> Result<(u16, Vec<u8>, Vec<u8>), TaildropSendError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = crate::peerapi_doh::find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_RESP_HEADERS {
            return Err(TaildropSendError::Io);
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| TaildropSendError::Io)?;
        if n == 0 {
            return Err(TaildropSendError::Io);
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let code = parse_status_line(&buf[..header_end]).ok_or(TaildropSendError::Io)?;
    let seed = buf.split_off(header_end);
    Ok((code, buf, seed))
}

/// Streaming decoder for an HTTP/1.1 response body that handles both raw EOF-delimited bodies
/// (our Rust receiver) and `Transfer-Encoding: chunked` bodies (Go's `net/http` server), yielding
/// newline-delimited JSON lines bounded by [`MAX_CHECKSUM_LINE_LEN`].
struct ChecksumLineReader<S> {
    stream: S,
    raw_buf: Vec<u8>,
    raw_pos: usize,
    chunked: bool,
    chunk_remaining: usize,
    chunk_eof: bool,
    need_chunk_crlf: bool,
    decoded: Vec<u8>,
}

impl<S: AsyncRead + Unpin> ChecksumLineReader<S> {
    fn new(stream: S, seed: Vec<u8>, chunked: bool) -> Self {
        Self {
            stream,
            raw_buf: seed,
            raw_pos: 0,
            chunked,
            chunk_remaining: 0,
            chunk_eof: false,
            need_chunk_crlf: false,
            decoded: Vec::new(),
        }
    }

    async fn read_raw_more(&mut self) -> std::io::Result<usize> {
        if self.raw_pos > 0 {
            self.raw_buf.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
        let mut tmp = [0u8; 4096];
        let n = self.stream.read(&mut tmp).await?;
        self.raw_buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }

    async fn read_raw_line(&mut self, max_len: usize) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(rel) = self.raw_buf[self.raw_pos..]
                .iter()
                .position(|&b| b == b'\n')
            {
                let end = self.raw_pos + rel + 1;
                if rel + 1 > max_len {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "chunk header line too long",
                    ));
                }
                let line = self.raw_buf[self.raw_pos..end].to_vec();
                self.raw_pos = end;
                return Ok(Some(line));
            }
            if self.raw_buf.len() - self.raw_pos > max_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk header line too long",
                ));
            }
            if self.read_raw_more().await? == 0 {
                return Ok(None);
            }
        }
    }

    async fn fill_decoded(&mut self) -> std::io::Result<usize> {
        if !self.chunked {
            if self.raw_pos < self.raw_buf.len() {
                self.decoded
                    .extend_from_slice(&self.raw_buf[self.raw_pos..]);
                let n = self.raw_buf.len() - self.raw_pos;
                self.raw_pos = self.raw_buf.len();
                return Ok(n);
            }
            let n = self.read_raw_more().await?;
            if n > 0 {
                self.decoded
                    .extend_from_slice(&self.raw_buf[self.raw_pos..]);
                self.raw_pos = self.raw_buf.len();
            }
            return Ok(n);
        }

        if self.chunk_eof {
            return Ok(0);
        }
        loop {
            if self.chunk_remaining > 0 {
                if self.raw_pos == self.raw_buf.len() && self.read_raw_more().await? == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated chunked body",
                    ));
                }
                let avail = self.raw_buf.len() - self.raw_pos;
                let take = avail.min(self.chunk_remaining);
                self.decoded
                    .extend_from_slice(&self.raw_buf[self.raw_pos..self.raw_pos + take]);
                self.raw_pos += take;
                self.chunk_remaining -= take;
                if self.chunk_remaining == 0 {
                    self.need_chunk_crlf = true;
                }
                return Ok(take);
            }
            if self.need_chunk_crlf {
                let Some(crlf) = self.read_raw_line(16).await? else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "missing chunk CRLF",
                    ));
                };
                if crlf != b"\r\n" && crlf != b"\n" {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid chunk terminator",
                    ));
                }
                self.need_chunk_crlf = false;
            }
            let Some(size_line) = self.read_raw_line(64).await? else {
                self.chunk_eof = true;
                return Ok(0);
            };
            let s = std::str::from_utf8(&size_line)
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "non-utf8 chunk")
                })?
                .trim();
            let hex_part = s.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(hex_part, 16).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size")
            })?;
            if size == 0 {
                self.chunk_eof = true;
                return Ok(0);
            }
            self.chunk_remaining = size;
        }
    }

    /// Read the next `BlockChecksum` JSON object from the stream, or `Ok(None)` at EOF.
    async fn next_checksum(&mut self) -> std::io::Result<Option<crate::taildrop::BlockChecksum>> {
        loop {
            if let Some(pos) = self.decoded.iter().position(|&b| b == b'\n') {
                if pos > MAX_CHECKSUM_LINE_LEN {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "checksum line exceeds limit",
                    ));
                }
                let line: Vec<u8> = self.decoded.drain(..=pos).collect();
                let trimmed = line.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                let cs: crate::taildrop::BlockChecksum = serde_json::from_slice(trimmed)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                return Ok(Some(cs));
            }
            if self.decoded.len() > MAX_CHECKSUM_LINE_LEN {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "checksum line exceeds limit",
                ));
            }
            if self.fill_decoded().await? == 0 {
                let trimmed = self.decoded.trim_ascii();
                if trimmed.is_empty() {
                    return Ok(None);
                }
                let cs: crate::taildrop::BlockChecksum = serde_json::from_slice(trimmed)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                self.decoded.clear();
                return Ok(Some(cs));
            }
        }
    }
}

/// Tracks resume progress across `GET /v0/put/<name>` so that even if the probe times out or
/// stops mid-stream, every byte already read from the local `reader` is accounted for:
/// `offset` matched bytes were skipped on the receiver, and `prefix` holds any bytes already
/// consumed from `reader` past `offset` that must still be sent before the remaining `reader`.
#[derive(Debug, Default)]
struct ResumeProgress {
    offset: u64,
    prefix: Vec<u8>,
}

/// Discard the leading prefix of `reader` whose blocks match the remote checksums from `checksums`,
/// updating `progress` in place as each byte is consumed (Go `resumeReader`,
/// `feature/taildrop/resume.go:105-149`).
///
/// Storing consumed bytes in `progress.prefix` before hashing guarantees that cancelling this
/// future (for example on timeout) never loses bytes already read from `reader`.
async fn resume_reader<R, S>(
    reader: &mut R,
    checksums: &mut ChecksumLineReader<S>,
    progress: &mut ResumeProgress,
) -> Result<(), std::io::Error>
where
    R: AsyncRead + Unpin,
    S: AsyncRead + Unpin,
{
    let mut chunk = vec![0u8; crate::taildrop::BLOCK_SIZE];

    loop {
        let cs = match checksums.next_checksum().await {
            Ok(Some(cs)) => cs,
            Ok(None) => return Ok(()),
            Err(e) => {
                tracing::debug!(
                    error = %e,
                    offset = progress.offset,
                    "taildrop resume: stopping after checksum read error"
                );
                return Ok(());
            }
        };

        // Validate remote block metadata before reading (Go `resume.go:121`). Also reject `size == 0`
        // so a hostile receiver cannot cause an infinite zero-byte loop.
        if cs.algo != crate::taildrop::HASH_ALGORITHM
            || cs.size == 0
            || cs.size > crate::taildrop::BLOCK_SIZE as u64
            || cs.checksum.len() != 64
        {
            tracing::debug!(
                algo = %cs.algo,
                size = cs.size,
                offset = progress.offset,
                "taildrop resume: ignoring invalid block checksum"
            );
            return Ok(());
        }

        let want = cs.size as usize;
        progress.prefix.clear();
        while progress.prefix.len() < want {
            let need = want - progress.prefix.len();
            let n = reader.read(&mut chunk[..need]).await?;
            if n == 0 {
                break;
            }
            progress.prefix.extend_from_slice(&chunk[..n]);
        }
        if progress.prefix.is_empty() {
            return Ok(());
        }

        let local_hex = crate::taildrop::sha256_hex(&progress.prefix);
        if !local_hex.eq_ignore_ascii_case(&cs.checksum) {
            // Mismatch: resume from `progress.offset` and keep `progress.prefix` for the PUT.
            return Ok(());
        }
        progress.offset = progress.offset.saturating_add(progress.prefix.len() as u64);
        progress.prefix.clear();
    }
}

/// Probe the receiver for partial-file block checksums (`GET /v0/put/<escaped>`) over `stream`
/// and advance `reader` past matching blocks into `progress` (Go
/// `feature/taildrop/localapi.go:332-367`).
///
/// Any non-200 response (for example `405` or `404` from an older peer without resume support)
/// or transport/parse failure leaves `progress` with all bytes consumed so far intact. Only a
/// local `reader` I/O error returns `Err(TaildropSendError::Io)`.
async fn probe_resume_over_stream<S, R>(
    mut stream: S,
    dst: SocketAddr,
    escaped_name: &str,
    reader: &mut R,
    progress: &mut ResumeProgress,
) -> Result<(), TaildropSendError>
where
    S: AsyncRead + AsyncWriteExt + Unpin,
    R: AsyncRead + Unpin,
{
    let req =
        format!("GET /v0/put/{escaped_name} HTTP/1.1\r\nHost: {dst}\r\nConnection: close\r\n\r\n");
    if write_all_bounded(&mut stream, req.as_bytes())
        .await
        .is_err()
    {
        return Ok(());
    }
    if stream.flush().await.is_err() {
        return Ok(());
    }

    let Ok((code, head, seed)) = read_response_head(&mut stream).await else {
        return Ok(());
    };
    if code != 200 {
        tracing::debug!(%dst, status = code, "taildrop resume: GET returned non-200; sending from offset 0");
        return Ok(());
    }
    let chunked = is_chunked_response(&head);
    let mut checksums = ChecksumLineReader::new(stream, seed, chunked);
    resume_reader(reader, &mut checksums, progress)
        .await
        .map_err(|_| TaildropSendError::Io)
}

/// Execute the `PUT /v0/put/<escaped>` over `stream`, starting at `offset` (emitting `Range:
/// bytes=<offset>-` when `offset > 0`) and writing `prefix` followed by the remainder of `reader`.
///
/// Enforces that the total bytes written match `content_length - offset` exactly (Go
/// `localapi.go:375-382` and `net/http`'s transfer writer): if `prefix` + `reader` yields fewer
/// or more bytes than declared, fails with [`TaildropSendError::Io`] without reporting success.
async fn put_file_over_stream<S, R>(
    mut stream: S,
    dst: SocketAddr,
    escaped_name: &str,
    offset: u64,
    content_length: u64,
    prefix: &[u8],
    reader: &mut R,
) -> Result<(), TaildropSendError>
where
    S: AsyncRead + AsyncWriteExt + Unpin,
    R: AsyncRead + Unpin,
{
    let remaining_len = content_length
        .checked_sub(offset)
        .ok_or(TaildropSendError::Io)?;
    if prefix.len() as u64 > remaining_len {
        return Err(TaildropSendError::Io);
    }

    let head = if offset > 0 {
        format!(
            "PUT /v0/put/{escaped_name} HTTP/1.1\r\nHost: {dst}\r\nRange: bytes={offset}-\r\nContent-Length: {remaining_len}\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "PUT /v0/put/{escaped_name} HTTP/1.1\r\nHost: {dst}\r\nContent-Length: {remaining_len}\r\nConnection: close\r\n\r\n"
        )
    };
    write_all_bounded(&mut stream, head.as_bytes()).await?;

    let mut sent: u64 = 0;
    if !prefix.is_empty() {
        write_all_bounded(&mut stream, prefix).await?;
        sent += prefix.len() as u64;
    }

    // Stream exactly `remaining_len - sent` bytes from `reader`, and verify EOF immediately after.
    // On the heap: in the future it would take the stack of the caller, many times in a debug build.
    let mut buf = vec![0u8; 64 * 1024];
    while sent < remaining_len {
        let want = (remaining_len - sent).min(buf.len() as u64) as usize;
        let n = reader
            .read(&mut buf[..want])
            .await
            .map_err(|_| TaildropSendError::Io)?;
        if n == 0 {
            // Source ended shorter than declared Content-Length.
            return Err(TaildropSendError::Io);
        }
        write_all_bounded(&mut stream, &buf[..n]).await?;
        sent += n as u64;
    }

    // Confirm the source has no extra bytes past the declared length (matching net/http
    // `ErrContentLength` when body exceeds Content-Length).
    let mut extra = [0u8; 1];
    let trailing = reader
        .read(&mut extra)
        .await
        .map_err(|_| TaildropSendError::Io)?;
    if trailing != 0 {
        return Err(TaildropSendError::Io);
    }

    timeout(WRITE_IDLE_TIMEOUT, stream.flush())
        .await
        .map_err(|_| TaildropSendError::Timeout)?
        .map_err(|_| TaildropSendError::Io)?;

    // Read just the response head (the body is irrelevant), bounded by both size and time.
    let code = timeout(RESPONSE_TIMEOUT, read_response_status(&mut stream))
        .await
        .map_err(|_| TaildropSendError::Timeout)??;

    match classify_status(code) {
        Ok(()) => Ok(()),
        Err(e) => {
            tracing::warn!(%dst, status = code, "taildrop send: peer rejected transfer");
            Err(e)
        }
    }
}

/// The sends in progress in this process: own addresses, peer and file name. The peer is its stable
/// id, because its address can change, or its family, while a send runs.
static SENDING: LazyLock<Mutex<HashSet<SendKey>>> = LazyLock::new(Mutex::default);

type SendKey = ((Ipv4Addr, Option<Ipv6Addr>), StableNodeId, String);

/// The right to send one file name to one peer, freed on drop. Take it before [`send_file`] and
/// before the peer's address is chosen.
#[derive(Debug)]
pub struct SendClaim(SendKey);

impl SendClaim {
    /// Fails with [`TaildropSendError::Conflict`] while another claim on the same name and peer
    /// lives.
    ///
    /// The receiver refuses a second transfer of a name only during the `PUT`. The offset comes from
    /// a probe before it, and another send in between makes that offset wrong: the file would mix
    /// both sources. So one claim covers the probe and the `PUT`.
    pub fn new(
        own: (Ipv4Addr, Option<Ipv6Addr>),
        peer: &StableNodeId,
        name: &str,
    ) -> Result<Self, TaildropSendError> {
        let key = (own, peer.clone(), name.to_owned());
        let mut sending = SENDING.lock().unwrap_or_else(|p| p.into_inner());
        if !sending.insert(key.clone()) {
            return Err(TaildropSendError::Conflict);
        }
        Ok(Self(key))
    }
}

impl Drop for SendClaim {
    fn drop(&mut self) {
        let mut sending = SENDING.lock().unwrap_or_else(|p| p.into_inner());
        sending.remove(&self.0);
    }
}

/// Send the contents of `reader` (`content_length` bytes) to peer `dst` as a Taildrop
/// `PUT /v0/put/<name>` over the overlay netstack `channel`, binding locally to `self_ip`.
///
/// The name is validated up front ([`crate::taildrop::validate_base_name`]) — the receiver would
/// reject an unsafe name anyway, so we fail fast — then percent-escaped into the request path.
/// Before the `PUT`, we probe `GET /v0/put/<name>` for partial-file block checksums and skip any
/// matching prefix (Go `feature/taildrop/localapi.go:332-383`, `resume.go:105-149`), sending
/// `Range: bytes=<offset>-` and the remaining bytes.
///
/// Hold a [`SendClaim`] for the whole call, so that two sends of one name to one peer do not mix.
///
/// Anti-leak: all connections are dialed over `channel`, so they ride the encrypted overlay —
/// never a host socket.
pub async fn send_file<R>(
    channel: &Channel,
    self_ip: IpAddr,
    dst: SocketAddr,
    name: &str,
    content_length: u64,
    mut reader: R,
) -> Result<(), TaildropSendError>
where
    R: AsyncRead + Unpin,
{
    // Fail fast on an unsafe name: the receiver validates it identically and would reject the PUT.
    crate::taildrop::validate_base_name(name).ok_or(TaildropSendError::InvalidName)?;

    let escaped = path_escape(name);
    let local = SocketAddr::new(self_ip, 0);
    tracing::debug!(%dst, name, content_length, "taildrop send: probing resume checksums");

    // Step 1: best-effort GET /v0/put/<name> to resume an existing partial file.
    // `progress` is updated in place as `reader` advances so a timeout never discards already-
    // consumed bytes or resets `offset` behind `reader`'s position.
    let mut progress = ResumeProgress::default();
    let probe_res = timeout(RESUME_GET_TIMEOUT, async {
        let stream = channel
            .tcp_connect(local, dst)
            .await
            .map_err(|_| TaildropSendError::Connect)?;
        probe_resume_over_stream(stream, dst, &escaped, &mut reader, &mut progress).await
    })
    .await;
    match probe_res {
        Ok(Ok(())) => {}
        // A local reader I/O error means the source itself failed — fail the transfer.
        Ok(Err(TaildropSendError::Io)) => return Err(TaildropSendError::Io),
        Ok(Err(e)) => {
            tracing::debug!(
                %dst,
                name,
                error = %e,
                offset = progress.offset,
                "taildrop resume probe failed; continuing PUT from current progress"
            );
        }
        Err(_) => {
            tracing::debug!(
                %dst,
                name,
                offset = progress.offset,
                buffered = progress.prefix.len(),
                "taildrop resume probe timed out; continuing PUT from current progress"
            );
        }
    }

    // Step 2: PUT /v0/put/<name> with the remaining bytes (and Range header when resuming).
    tracing::debug!(
        %dst,
        name,
        offset = progress.offset,
        content_length,
        "taildrop send: dialing peer for PUT"
    );
    let stream = timeout(CONNECT_TIMEOUT, channel.tcp_connect(local, dst))
        .await
        .map_err(|_| TaildropSendError::Timeout)?
        .map_err(|_| TaildropSendError::Connect)?;

    put_file_over_stream(
        stream,
        dst,
        &escaped,
        progress.offset,
        content_length,
        &progress.prefix,
        &mut reader,
    )
    .await
}

/// `write_all` one buffer to `stream`, bounded by [`WRITE_IDLE_TIMEOUT`] so a peer that accepts the
/// connection but never drains its receive window cannot block the send indefinitely. A timeout is a
/// [`TaildropSendError::Timeout`]; any other write failure is [`TaildropSendError::Io`].
async fn write_all_bounded<S>(stream: &mut S, data: &[u8]) -> Result<(), TaildropSendError>
where
    S: AsyncWriteExt + Unpin,
{
    timeout(WRITE_IDLE_TIMEOUT, stream.write_all(data))
        .await
        .map_err(|_| TaildropSendError::Timeout)?
        .map_err(|_| TaildropSendError::Io)
}

/// Read an HTTP/1.1 response head from `stream` until the `\r\n\r\n` terminator, then parse out the
/// status code. Caps the buffered headers at [`MAX_RESP_HEADERS`]; an oversized or unparseable head,
/// or an early EOF, is an [`TaildropSendError::Io`]. The `find_header_end` gate guarantees the buffer
/// passed to [`parse_status_line`] is always a fully `\r\n\r\n`-terminated head.
async fn read_response_status<S>(stream: &mut S) -> Result<u16, TaildropSendError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if crate::peerapi_doh::find_header_end(&buf).is_some() {
            break;
        }
        if buf.len() > MAX_RESP_HEADERS {
            return Err(TaildropSendError::Io);
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| TaildropSendError::Io)?;
        if n == 0 {
            return Err(TaildropSendError::Io);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    parse_status_line(&buf).ok_or(TaildropSendError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_sent_to_a_peer_once_at_a_time() {
        let own = (Ipv4Addr::new(100, 64, 0, 1), None);
        let peer = &StableNodeId("claim-peer".into());
        let other = &StableNodeId("claim-other".into());
        let first = SendClaim::new(own, peer, "claim.txt").unwrap();
        assert!(matches!(
            SendClaim::new(own, peer, "claim.txt"),
            Err(TaildropSendError::Conflict)
        ));
        assert!(SendClaim::new(own, peer, "other.txt").is_ok());
        assert!(SendClaim::new(own, other, "claim.txt").is_ok());
        drop(first);
        assert!(SendClaim::new(own, peer, "claim.txt").is_ok());
    }

    #[test]
    fn path_escape_leaves_unreserved_verbatim() {
        assert_eq!(path_escape("photo.jpg"), "photo.jpg");
        assert_eq!(
            path_escape("AZaz09-_.~"),
            "AZaz09-_.~",
            "all unreserved bytes pass through"
        );
    }

    #[test]
    fn path_escape_encodes_reserved() {
        assert_eq!(path_escape("my file.txt"), "my%20file.txt");
        assert_eq!(path_escape("a/b"), "a%2Fb");
        // Uppercase hex, non-ASCII multibyte.
        assert_eq!(path_escape("é"), "%C3%A9");
    }

    #[test]
    fn classify_status_maps_codes() {
        assert!(classify_status(200).is_ok());
        assert!(classify_status(204).is_ok());
        assert!(matches!(
            classify_status(403),
            Err(TaildropSendError::Forbidden)
        ));
        assert!(matches!(
            classify_status(409),
            Err(TaildropSendError::Conflict)
        ));
        assert!(matches!(
            classify_status(500),
            Err(TaildropSendError::UnexpectedStatus(500))
        ));
    }

    #[test]
    fn parse_status_line_extracts_code() {
        assert_eq!(
            parse_status_line(b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\n"),
            Some(200)
        );
        assert_eq!(parse_status_line(b"HTTP/1.1 409 Conflict\r\n"), Some(409));
        assert_eq!(parse_status_line(b"not http at all"), None);
        assert_eq!(parse_status_line(b"HTTP/1.1 XX OK\r\n"), None);
        assert_eq!(parse_status_line(b""), None);
    }

    #[test]
    fn send_error_display_is_non_empty() {
        for e in [
            TaildropSendError::Connect,
            TaildropSendError::Io,
            TaildropSendError::InvalidName,
            TaildropSendError::Forbidden,
            TaildropSendError::Conflict,
            TaildropSendError::UnexpectedStatus(418),
            TaildropSendError::Timeout,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }

    #[tokio::test]
    async fn resume_skips_matching_blocks_and_sends_range_put() {
        use crate::taildrop::{BLOCK_SIZE, BlockChecksum, HASH_ALGORITHM, sha256_hex};

        // 2 full blocks + 500 bytes tail. Receiver already has block 0 + 1000 bytes of block 1.
        let mut full = vec![0u8; BLOCK_SIZE * 2 + 500];
        for (i, b) in full.iter_mut().enumerate() {
            *b = ((i * 31) % 251) as u8;
        }
        let partial_len = BLOCK_SIZE + 1000;
        let blocks = vec![
            BlockChecksum {
                checksum: sha256_hex(&full[..BLOCK_SIZE]),
                algo: HASH_ALGORITHM.into(),
                size: BLOCK_SIZE as u64,
            },
            BlockChecksum {
                checksum: sha256_hex(&full[BLOCK_SIZE..partial_len]),
                algo: HASH_ALGORITHM.into(),
                size: 1000,
            },
        ];

        // Simulate Go's chunked GET /v0/put/big.bin response.
        let (client_get, mut server_get) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let n = server_get.read(&mut req_buf).await.unwrap();
            assert!(
                std::str::from_utf8(&req_buf[..n])
                    .unwrap()
                    .starts_with("GET /v0/put/big.bin HTTP/1.1\r\n")
            );
            server_get
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            for b in &blocks {
                let mut line = serde_json::to_vec(b).unwrap();
                line.push(b'\n');
                let hdr = format!("{:x}\r\n", line.len());
                server_get.write_all(hdr.as_bytes()).await.unwrap();
                server_get.write_all(&line).await.unwrap();
                server_get.write_all(b"\r\n").await.unwrap();
            }
            server_get.write_all(b"0\r\n\r\n").await.unwrap();
            server_get.shutdown().await.unwrap();
        });

        let dst: SocketAddr = "100.64.0.2:4242".parse().unwrap();
        let mut reader = &full[..];
        let mut progress = ResumeProgress::default();
        probe_resume_over_stream(client_get, dst, "big.bin", &mut reader, &mut progress)
            .await
            .unwrap();
        assert_eq!(progress.offset, partial_len as u64);
        assert!(progress.prefix.is_empty());

        // Now send the PUT and verify Range header + remaining body bytes.
        let expected_remaining = full.len() - partial_len;
        let (client_put, mut server_put) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = server_put.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&tmp[..n]);
                if let Some(pos) = crate::peerapi_doh::find_header_end(&received) {
                    let body_len = received.len() - pos;
                    if body_len == expected_remaining {
                        server_put
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}\n")
                            .await
                            .unwrap();
                        server_put.shutdown().await.unwrap();
                        return received;
                    }
                }
            }
            received
        });

        put_file_over_stream(
            client_put,
            dst,
            "big.bin",
            progress.offset,
            full.len() as u64,
            &progress.prefix,
            &mut reader,
        )
        .await
        .unwrap();

        let received = server_task.await.unwrap();
        let hdr_end = crate::peerapi_doh::find_header_end(&received).unwrap();
        let head = std::str::from_utf8(&received[..hdr_end]).unwrap();
        assert!(head.contains(&format!("Range: bytes={partial_len}-\r\n")));
        assert!(head.contains(&format!("Content-Length: {}\r\n", full.len() - partial_len)));
        assert_eq!(&received[hdr_end..], &full[partial_len..]);
    }

    #[tokio::test]
    async fn resume_preserves_mismatched_block_bytes_and_handles_hostile_checksums() {
        use crate::taildrop::{BLOCK_SIZE, BlockChecksum, HASH_ALGORITHM, sha256_hex};

        let mut full = vec![0u8; BLOCK_SIZE + 100];
        full[..BLOCK_SIZE].fill(0xAA);
        full[BLOCK_SIZE..].fill(0xBB);

        // Block 0 matches; block 1 has a wrong checksum.
        let blocks = vec![
            BlockChecksum {
                checksum: sha256_hex(&full[..BLOCK_SIZE]),
                algo: HASH_ALGORITHM.into(),
                size: BLOCK_SIZE as u64,
            },
            BlockChecksum {
                checksum: "0".repeat(64),
                algo: HASH_ALGORITHM.into(),
                size: 100,
            },
        ];

        let (client_get, mut server_get) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move {
            let mut req_buf = [0u8; 256];
            let _ = server_get.read(&mut req_buf).await.unwrap();
            server_get
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            for b in &blocks {
                let mut line = serde_json::to_vec(b).unwrap();
                line.push(b'\n');
                server_get.write_all(&line).await.unwrap();
            }
            server_get.shutdown().await.unwrap();
        });

        let dst: SocketAddr = "100.64.0.2:4242".parse().unwrap();
        let mut reader = &full[..];
        let mut progress = ResumeProgress::default();
        probe_resume_over_stream(client_get, dst, "m.bin", &mut reader, &mut progress)
            .await
            .unwrap();
        assert_eq!(progress.offset, BLOCK_SIZE as u64);
        assert_eq!(progress.prefix, &full[BLOCK_SIZE..]);
        assert!(reader.is_empty());

        // Hostile receiver sending `size: 0` or `405 Method Not Allowed` falls back to offset 0.
        for resp in [
            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_string(),
            format!(
                "HTTP/1.1 200 OK\r\n\r\n{{\"checksum\":\"{}\",\"algo\":\"sha256\",\"size\":0}}\n",
                "a".repeat(64)
            ),
            format!(
                "HTTP/1.1 200 OK\r\n\r\n{{\"checksum\":\"{}\",\"algo\":\"md5\",\"size\":10}}\n",
                "a".repeat(64)
            ),
        ] {
            let (client_get, mut server_get) = tokio::io::duplex(16 * 1024);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 256];
                let _ = server_get.read(&mut req_buf).await.unwrap();
                server_get.write_all(resp.as_bytes()).await.unwrap();
                server_get.shutdown().await.unwrap();
            });
            let mut r = &b"hello"[..];
            let mut p = ResumeProgress::default();
            probe_resume_over_stream(client_get, dst, "h.bin", &mut r, &mut p)
                .await
                .unwrap();
            assert_eq!(p.offset, 0);
            assert!(p.prefix.is_empty());
            assert_eq!(r, b"hello");
        }
    }

    #[tokio::test]
    async fn resume_timeout_after_partial_read_preserves_offset_and_bytes() {
        use crate::taildrop::{BlockChecksum, HASH_ALGORITHM, sha256_hex};

        let full = b"abcdef";
        let first_block = BlockChecksum {
            checksum: sha256_hex(b"ab"),
            algo: HASH_ALGORITHM.into(),
            size: 2,
        };

        // Receiver sends 1 matching checksum ("ab") then stalls forever before closing.
        let (client_get, mut server_get) = tokio::io::duplex(4096);
        let (sent_first_tx, sent_first_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut req_buf = [0u8; 256];
            let _ = server_get.read(&mut req_buf).await.unwrap();
            server_get
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut line = serde_json::to_vec(&first_block).unwrap();
            line.push(b'\n');
            server_get.write_all(&line).await.unwrap();
            server_get.flush().await.unwrap();
            let _ = sent_first_tx.send(());
            // Hold stream open so the resume probe times out waiting for the next checksum.
            std::future::pending::<()>().await;
        });

        let dst: SocketAddr = "100.64.0.2:4242".parse().unwrap();
        let mut reader = &full[..];
        let mut progress = ResumeProgress::default();
        let res = {
            let probe_fut =
                probe_resume_over_stream(client_get, dst, "t.bin", &mut reader, &mut progress);
            tokio::pin!(probe_fut);
            tokio::select! {
                _ = async {
                    let _ = sent_first_rx.await;
                    // Yield so the probe reads and hashes the first block before timing out on
                    // the stalled second block.
                    for _ in 0..8 {
                        tokio::task::yield_now().await;
                    }
                } => Err(()),
                r = &mut probe_fut => Ok(r),
            }
        };
        assert!(res.is_err(), "probe must time out on stalled stream");

        // Even though the probe timed out, `progress` kept the matched offset (2) and `reader`
        // holds the exact remaining bytes (`cdef`) — nothing was dropped.
        assert_eq!(progress.offset, 2);
        assert!(progress.prefix.is_empty());
        assert_eq!(reader, b"cdef");

        // The subsequent PUT sends `Range: bytes=2-` and `cdef` (4 bytes), never `offset=0` with 4 bytes.
        let (client_put, mut server_put) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = server_put.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&tmp[..n]);
                if let Some(pos) = crate::peerapi_doh::find_header_end(&received)
                    && received.len() - pos == 4
                {
                    server_put
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}\n")
                        .await
                        .unwrap();
                    server_put.shutdown().await.unwrap();
                    return received;
                }
            }
            received
        });

        put_file_over_stream(
            client_put,
            dst,
            "t.bin",
            progress.offset,
            full.len() as u64,
            &progress.prefix,
            &mut reader,
        )
        .await
        .unwrap();
        let received = server_task.await.unwrap();
        let hdr_end = crate::peerapi_doh::find_header_end(&received).unwrap();
        let head = std::str::from_utf8(&received[..hdr_end]).unwrap();
        assert!(head.contains("Range: bytes=2-\r\n"));
        assert!(head.contains("Content-Length: 4\r\n"));
        assert_eq!(&received[hdr_end..], b"cdef");
    }

    #[test]
    fn the_future_of_a_put_is_small() {
        let dst: SocketAddr = "100.64.0.2:4242".parse().unwrap();
        let (client, _server) = tokio::io::duplex(1);
        let mut file = &b""[..];
        let put = put_file_over_stream(client, dst, "file", 0, 0, &[], &mut file);
        let size = size_of_val(&put);
        assert!(size < 8 * 1024, "{size} bytes");
    }

    #[tokio::test]
    async fn put_fails_when_source_is_shorter_or_longer_than_declared_length() {
        let dst: SocketAddr = "100.64.0.2:4242".parse().unwrap();

        // Source is shorter than declared (declares 10, provides 4).
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut sink = Vec::new();
            drop(server.read_to_end(&mut sink).await);
        });
        let mut short = &b"abcd"[..];
        assert!(matches!(
            put_file_over_stream(client, dst, "short.bin", 0, 10, &[], &mut short).await,
            Err(TaildropSendError::Io)
        ));

        // Source is longer than declared (declares 2 remaining, provides 4).
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut received = Vec::new();
            drop(server.read_to_end(&mut received).await);
            received
        });
        let mut long = &b"wxyz"[..];
        assert!(matches!(
            put_file_over_stream(client, dst, "long.bin", 2, 4, &[], &mut long).await,
            Err(TaildropSendError::Io)
        ));
        let received = server_task.await.unwrap();
        let hdr_end = crate::peerapi_doh::find_header_end(&received).unwrap();
        // Must never write more than the 2 declared bytes to the wire.
        assert_eq!(&received[hdr_end..], b"wx");

        // Prefix longer than remaining_len is rejected immediately.
        let (client, _server) = tokio::io::duplex(4096);
        let mut empty = &b""[..];
        assert!(matches!(
            put_file_over_stream(client, dst, "pref.bin", 0, 2, b"abcd", &mut empty).await,
            Err(TaildropSendError::Io)
        ));
    }

    #[tokio::test]
    async fn resume_rejects_oversized_line_oversized_block_and_propagates_reader_error() {
        use crate::taildrop::{BLOCK_SIZE, BlockChecksum, sha256_hex};

        let dst: SocketAddr = "100.64.0.2:4242".parse().unwrap();

        // Unterminated checksum line past MAX_CHECKSUM_LINE_LEN and block size > BLOCK_SIZE both
        // stop resume cleanly at offset 0 without consuming local bytes.
        let huge_line = format!(
            "HTTP/1.1 200 OK\r\n\r\n{}",
            "x".repeat(MAX_CHECKSUM_LINE_LEN + 128)
        );
        let huge_block = format!(
            "HTTP/1.1 200 OK\r\n\r\n{{\"checksum\":\"{}\",\"algo\":\"sha256\",\"size\":{}}}\n",
            "a".repeat(64),
            BLOCK_SIZE + 1
        );
        for resp in [huge_line, huge_block] {
            let (client_get, mut server_get) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let mut req = [0u8; 256];
                drop(server_get.read(&mut req).await);
                drop(server_get.write_all(resp.as_bytes()).await);
                drop(server_get.shutdown().await);
            });
            let mut reader = &b"hello"[..];
            let mut progress = ResumeProgress::default();
            probe_resume_over_stream(client_get, dst, "lim.bin", &mut reader, &mut progress)
                .await
                .unwrap();
            assert_eq!(progress.offset, 0);
            assert!(progress.prefix.is_empty());
            assert_eq!(reader, b"hello");
        }

        // A local reader I/O error during resume probe must propagate as Err(TaildropSendError::Io).
        struct FailingReader(usize);
        impl AsyncRead for FailingReader {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.0 == 0 {
                    return std::task::Poll::Ready(Err(std::io::Error::other("disk failure")));
                }
                self.0 -= 1;
                buf.put_slice(b"a");
                std::task::Poll::Ready(Ok(()))
            }
        }
        let cs = BlockChecksum {
            checksum: sha256_hex(b"aaaaa"),
            algo: "sha256".into(),
            size: 5,
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\n\r\n{}\n",
            serde_json::to_string(&cs).unwrap()
        );
        let (client_get, mut server_get) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut req = [0u8; 256];
            drop(server_get.read(&mut req).await);
            drop(server_get.write_all(resp.as_bytes()).await);
            drop(server_get.shutdown().await);
        });
        let mut failing = FailingReader(2);
        let mut progress = ResumeProgress::default();
        assert!(matches!(
            probe_resume_over_stream(client_get, dst, "err.bin", &mut failing, &mut progress).await,
            Err(TaildropSendError::Io)
        ));
    }
}

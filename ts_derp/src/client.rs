use core::{fmt, net::SocketAddr};

use crypto_box::aead::{Aead, AeadCore, AeadMutInPlace, OsRng};
use futures::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf},
    sync::{Mutex, oneshot, watch},
    time,
};
use tokio_util::codec::{Decoder, FramedRead, FramedWrite};
use ts_http_util::Client as _;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, BatchSendIter, UnderlayTransport};
use url::Url;

use std::{collections::HashMap, io, time::Instant};

use crate::{
    Error, ServerConnInfo, frame,
    frame::{
        ClientInfo, FrameType, Health, PeerGoneReason, Ping, RawFrame, Restarting, ServerInfo,
        ServerKey,
    },
    rate_limit::RateLimiter,
};

type DefaultIo = ts_http_util::Upgraded;

/// Type alias for the default derp client over upgraded HTTP on a tokio executor.
pub type DefaultClient = Client<DefaultIo>;

/// A server-to-client DERP message returned by [`Client::recv_event`].
#[derive(Debug)]
pub enum RecvEvent {
    /// A relayed data packet from a peer.
    Packet(NodePublicKey, PacketMut),
    /// The DERP server reported that a peer is no longer connected to it
    /// (Go v1.106.0 `derp.PeerGoneMessage`, derp/derp_client.go:723-738).
    PeerGone {
        /// The peer that disconnected or is not present on this DERP server.
        peer: NodePublicKey,
        /// Why the peer is gone (defaults to [`PeerGoneReason::Disconnected`] for 32-byte frames).
        reason: PeerGoneReason,
    },
    /// A server-initiated DERP `Ping` frame that the caller should answer with
    /// [`Client::send_pong`] off the read path (Go v1.106.0 `derp.PingMessage`,
    /// derp/derp_client.go:740-748).
    Ping([u8; 8]),
}

type DecodedFrame = <frame::Codec as Decoder>::Item;

// The public codec skips complete unknown frames internally. Surface that progress to
// the deadline loop even if no known frame followed (Go derp/derp_client.go:644-646).
struct ClientDecoder;

impl Decoder for ClientDecoder {
    type Item = Option<DecodedFrame>;
    type Error = io::Error;

    fn decode(&mut self, src: &mut bytes::BytesMut) -> io::Result<Option<Self::Item>> {
        let before = src.len();
        let frame = frame::Codec.decode(src)?;
        // The codec never consumes a partial frame.
        Ok((src.len() != before).then_some(frame))
    }
}

struct Reader<Io> {
    frames: FramedRead<ReadHalf<Io>, ClientDecoder>,
    // Keep the deadline across cancellations by the region loop's outbound select arms.
    deadline: Option<time::Instant>,
    failed: Option<io::ErrorKind>,
    last_frame: watch::Sender<time::Instant>,
}

impl<Io: AsyncRead + AsyncWrite> Reader<Io> {
    fn new(frames: FramedRead<ReadHalf<Io>, frame::Codec>) -> Self {
        Self {
            frames: frames.map_decoder(|_| ClientDecoder),
            deadline: None,
            failed: None,
            last_frame: watch::Sender::new(time::Instant::now()),
        }
    }

    async fn next_frame(&mut self) -> io::Result<DecodedFrame> {
        // Go v1.106.0 derp/derp_client.go:585-605,616-642. A read error is terminal.
        // The deadline covers the whole frame, including both header and body.
        const READ_TIMEOUT: time::Duration = time::Duration::from_secs(120);
        if let Some(kind) = self.failed {
            return Err(kind.into());
        }
        loop {
            let deadline = *self
                .deadline
                .get_or_insert_with(|| time::Instant::now() + READ_TIMEOUT);
            let error = match time::timeout_at(deadline, self.frames.next()).await {
                // Tokio polls the inner future first. After cancellation it may be
                // ready even though the original deadline has already passed.
                Ok(Some(Ok(_))) if time::Instant::now() >= deadline => {
                    io::Error::new(io::ErrorKind::TimedOut, "DERP frame read timed out")
                }
                Ok(Some(Ok(frame))) => {
                    self.deadline = None;
                    self.last_frame.send_replace(time::Instant::now());
                    if let Some(frame) = frame {
                        return Ok(frame);
                    }
                    continue;
                }
                Ok(Some(Err(e))) => e,
                Ok(None) => io::Error::new(io::ErrorKind::UnexpectedEof, "derp stream ended"),
                Err(_) => io::Error::new(io::ErrorKind::TimedOut, "DERP frame read timed out"),
            };
            self.failed = Some(error.kind());
            return Err(error);
        }
    }
}

/// Single-region DERP client.
pub struct Client<Io> {
    read_conn: Mutex<Reader<Io>>,
    write_conn: Mutex<FramedWrite<WriteHalf<Io>, frame::Codec>>,
    /// Send rate-limiter from the server's `ServerInfo` token-bucket advertisement, or `None` when
    /// the server advertised no limit. Gates the data-packet send path ([`send_one`](Self::send_one))
    /// so we honor the server's `TokenBucketBytesPerSecond` directive — mirroring Go
    /// `derp.Client.send`'s `rate.AllowN` drop.
    ///
    /// A **`std::sync::Mutex`** (not the async `tokio::Mutex` used for the conns): [`allow_n`] is a
    /// tiny synchronous float computation with no `.await`, so a blocking mutex is the right tool —
    /// and crucially its `!Send` guard makes "never held across an await" a *compile-time* guarantee
    /// rather than a property maintained by hand. Held only across the cheap token check, never the
    /// socket write (Go holds one `wmu` for both; splitting keeps the limiter check off the write
    /// critical section while preserving correctness — tokens are debited atomically here and a
    /// dropped packet never reaches the write).
    ///
    /// [`allow_n`]: crate::rate_limit::RateLimiter::allow_n
    rate_limiter: std::sync::Mutex<Option<RateLimiter>>,
    /// Local TCP socket address captured at dial time, if this client was created over TCP
    /// (Go v1.106.0 `derphttp.Client.LocalAddr`, derp/derphttp/derphttp_client.go:1095-1105).
    local_addr: Option<SocketAddr>,
    /// In-flight client-initiated DERP pings keyed by their 8-byte payload, resolved when
    /// [`recv_one`](Self::recv_one) reads the matching `FrameType::Pong`
    /// (Go v1.106.0 `derphttp.Client.Ping`, derp/derphttp/derphttp_client.go:1053-1074).
    pending_pings: std::sync::Mutex<HashMap<[u8; 8], oneshot::Sender<()>>>,
    /// When the last frame arrived; see [`last_frame`](Self::last_frame).
    last_frame: watch::Sender<time::Instant>,
}

/// Unregisters an in-flight DERP ping from [`Client::pending_pings`] on drop so timeouts, errors,
/// and cancellations never leak entries.
struct PendingPingGuard<'a> {
    pending: &'a std::sync::Mutex<HashMap<[u8; 8], oneshot::Sender<()>>>,
    payload: [u8; 8],
}

impl Drop for PendingPingGuard<'_> {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.payload);
    }
}

/// The longest a DERP connect may take, from the first DNS lookup through TCP, TLS, the HTTP
/// upgrade and the DERP key exchange. Go v1.106.0 `connectLocked` uses the same bound for the same
/// steps (derp/derphttp/derphttp_client.go:414-419,505-527).
pub const CONNECT_TIMEOUT: time::Duration = time::Duration::from_secs(10);

async fn connect_step<T>(
    deadline: Option<time::Instant>,
    step: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let Some(deadline) = deadline else {
        return step.await;
    };
    crate::dial::before_deadline(deadline, step)
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "derp connect timed out"))?
}

/// A connection on which the server has sent its key, and the client has not answered yet.
#[derive(Debug)]
struct Greeted<Io> {
    read: FramedRead<ReadHalf<Io>, frame::Codec>,
    write: FramedWrite<WriteHalf<Io>, frame::Codec>,
    server_key: ServerKey,
}

/// The connection to the chosen server, with the local address of its TCP socket (if known).
type Connected = (Greeted<DefaultIo>, Option<SocketAddr>);

/// Read the server's key, the first frame of a DERP connection.
async fn read_server_key<Io: AsyncRead + AsyncWrite>(conn: Io) -> Result<Greeted<Io>, Error> {
    let (read_conn, write_conn) = tokio::io::split(conn);
    let mut read = FramedRead::new(read_conn, frame::Codec);
    let frame = read.next().await.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "stream ended before server key",
        )
    })??;
    let (server_key, _rest) = frame
        .get()
        .as_type::<ServerKey>()
        .ok_or_else(|| io::Error::other("initial message was not serverkey"))?;
    server_key.validate()?;
    Ok(Greeted {
        server_key: *server_key,
        read,
        write: FramedWrite::new(write_conn, frame::Codec),
    })
}

/// Connect to a server of the derp region, up to and including its server key, failing with
/// [`io::ErrorKind::TimedOut`] at `deadline`.
///
/// Each server gets [`DIAL_NODE_TIMEOUT`](crate::dial::DIAL_NODE_TIMEOUT) to accept a TCP
/// connection before the next one is tried.
#[tracing::instrument(skip_all, err)]
async fn connect_until<'c>(
    region: impl IntoIterator<Item = &'c ServerConnInfo>,
    deadline: time::Instant,
    prefer_ipv6: bool,
) -> Result<Option<Connected>, Error> {
    connect_step(Some(deadline), connect_unbounded(region, prefer_ipv6)).await
}

async fn connect_unbounded<'c>(
    region: impl IntoIterator<Item = &'c ServerConnInfo>,
    prefer_ipv6: bool,
) -> Result<Option<Connected>, Error> {
    // The HTTP upgrade and the server key belong to each server's attempt, so a server that fails
    // there does not end the attempts of the others. Go has one server at this point and gives up
    // (v1.106.8 derp/derphttp/derphttp_client.go:498-503,623-642). The client info is not sent here:
    // only the chosen server may register this node.
    let setup_error = std::sync::Mutex::new(None);
    let connected =
        crate::dial::dial_region_tls_then(region, prefer_ipv6, async |conn, addr, local_addr| {
            match upgrade(conn, addr).await {
                Ok(greeted) => Ok((greeted, local_addr)),
                Err(e) => {
                    tracing::warn!(error = %e, %addr, "derp server failed after TLS");
                    *setup_error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e);
                    Err(crate::dial::Error::Io)
                }
            }
        })
        .await;

    // Every failure is an `Err`, so the caller's reconnect loop retries. A region where no server
    // could be reached is `Ok(None)`.
    match connected {
        Ok(connected) => Ok(connected.map(|(conn, _server)| conn)),
        Err(e) => Err(setup_error
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or_else(|| e.into())),
    }
}

/// Upgrade a TLS connection to DERP and read the server's key.
async fn upgrade(
    conn: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    addr: SocketAddr,
) -> Result<Greeted<DefaultIo>, Error> {
    let url = Url::parse(&format!("https://{addr}/derp"))?;

    let client = ts_http_util::http1::connect(conn).await?;

    let resp = client
        .send(ts_http_util::make_upgrade_req(&url, "DERP", None)?)
        .await?;

    let upgraded = ts_http_util::do_upgrade(resp)
        .await
        .map_err(tokio::io::Error::other)
        .map_err(Error::from)?;

    read_server_key(upgraded).await
}

impl<Io> Client<Io>
where
    Io: AsyncRead + AsyncWrite,
{
    /// Perform a derp handshake over the given transport and return a [`Client`].
    #[tracing::instrument(skip_all)]
    pub async fn handshake(conn: Io, node_keypair: &NodeKeyPair) -> Result<Self, Error> {
        Self::handshake_until(conn, node_keypair, None, None).await
    }

    /// [`handshake`](Self::handshake), with the server key read and the client info write failing
    /// with [`io::ErrorKind::TimedOut`] at `deadline`. Go bounds the same two steps
    /// (`derp.NewClient`'s `recvServerKey` and `sendClientKey`) by the connect timeout
    /// (derp/derphttp/derphttp_client.go:505-527,640, derp/derp_client.go:165-174). The
    /// `ServerInfo` read after them is Go's first `Recv`, under the 120 s read deadline.
    async fn handshake_until(
        conn: Io,
        node_keypair: &NodeKeyPair,
        deadline: Option<time::Instant>,
        local_addr: Option<SocketAddr>,
    ) -> Result<Self, Error> {
        let greeted = connect_step(deadline, read_server_key(conn)).await?;
        Self::register(greeted, node_keypair, deadline, local_addr).await
    }

    /// Answer the server's key with the client info, which registers this node there, and read the
    /// `ServerInfo`.
    async fn register(
        greeted: Greeted<Io>,
        node_keypair: &NodeKeyPair,
        deadline: Option<time::Instant>,
        local_addr: Option<SocketAddr>,
    ) -> Result<Self, Error> {
        let Greeted {
            read: fr,
            write: mut fw,
            server_key: sk,
        } = greeted;

        tracing::trace!(
            server_public_key = %sk.key,
            "derp server public key"
        );

        let (client_info, encrypted) = make_clientinfo(node_keypair, &sk.key)?;
        tracing::trace!(?client_info);

        let client_info = RawFrame::from_body(&client_info, encrypted.len())?;
        connect_step(deadline, async {
            Ok(fw.send((client_info, encrypted.as_ref())).await?)
        })
        .await?;

        tracing::trace!("sent client info");

        // ServerInfo is the first frame read by Go's Recv (derp/derp_client.go:647-663).
        let mut fr = Reader::new(fr);
        let frame = fr.next_frame().await?;
        let (si, payload) = frame
            .get()
            .as_type::<ServerInfo>()
            .ok_or_else(|| std::io::Error::other("frame was not serverinfo"))?;

        tracing::trace!(server_info = ?si, "got server info");

        let info = decrypt_server_info(node_keypair, &sk, si, payload)?;
        tracing::trace!(server_info = ?info);

        // Honor the server's advertised send rate-limit (Go `setSendRateLimiter`): a zero/absent
        // `TokenBucketBytesPerSecond` means no limiter, otherwise a token bucket the data-packet
        // send path gates on. Previously this decoded payload was dropped on the floor, so the
        // client sent at full rate regardless of the server's directive.
        let rate_limiter = RateLimiter::from_server_info(
            info.token_bucket_bytes_per_second(),
            info.token_bucket_bytes_burst(),
        );

        let last_frame = fr.last_frame.clone();
        Ok(Self {
            read_conn: Mutex::new(fr),
            write_conn: Mutex::new(fw),
            rate_limiter: std::sync::Mutex::new(rate_limiter),
            local_addr,
            pending_pings: std::sync::Mutex::new(HashMap::new()),
            last_frame,
        })
    }

    /// When the last frame of any type arrived, KeepAlive and unknown types included. It follows the
    /// client while frames are read and keeps the last value once the client is dropped (Go
    /// `health.Tracker.NoteDERPRegionReceivedFrame`, `wgengine/magicsock/derp.go:602-605`).
    pub fn last_frame(&self) -> watch::Receiver<time::Instant> {
        self.last_frame.subscribe()
    }

    /// The local TCP address of the underlying connection, if captured at dial time
    /// (Go v1.106.0 `derphttp.Client.LocalAddr`, derp/derphttp/derphttp_client.go:1095-1105).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Attach a local socket address to this client (for custom transports or tests).
    pub fn with_local_addr(mut self, local_addr: Option<SocketAddr>) -> Self {
        self.local_addr = local_addr;
        self
    }

    /// Send a DERP `Ping` frame and wait up to `timeout` for the server's matching `Pong`
    /// (Go v1.106.0 `derphttp.Client.Ping`, derp/derphttp/derphttp_client.go:1053-1074).
    ///
    /// Another task must be concurrently calling [`recv_one`](Self::recv_one) (or
    /// `UnderlayTransport::recv`) on this client to read incoming frames and resolve the pong.
    pub async fn ping(&self, timeout: time::Duration) -> Result<(), Error> {
        let deadline = time::Instant::now() + timeout;
        let nonce = crypto_box::SalsaBox::generate_nonce(&mut OsRng);
        let payload: [u8; 8] = nonce[..8].try_into().expect("nonce is 24 bytes");

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self
                .pending_pings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.insert(payload, tx);
        }
        let _guard = PendingPingGuard {
            pending: &self.pending_pings,
            payload,
        };

        connect_step(Some(deadline), self.send_frame(&Ping { payload })).await?;

        match crate::dial::before_deadline(deadline, rx).await {
            Some(Ok(())) => Ok(()),
            Some(Err(_)) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "derp ping waiter closed").into())
            }
            None => Err(io::Error::new(io::ErrorKind::TimedOut, "derp ping timed out").into()),
        }
    }

    /// Tell the DERP server whether this region is the client's preferred (home) DERP
    /// (Go v1.106.0 `derp.Client.NotePreferred`, derp/derp_client.go:411-432).
    pub async fn note_preferred(&self, preferred: bool) -> Result<(), Error> {
        self.send_frame(&frame::NotePreferred {
            is_home: u8::from(preferred),
        })
        .await
    }

    /// Reply to a server-initiated DERP `Ping` frame with a matching `Pong`
    /// (Go v1.106.0 `derp.Client.SendPong`, derp/derp_client.go:400-409).
    pub async fn send_pong(&self, payload: [u8; 8]) -> Result<(), Error> {
        self.send_frame(&frame::Pong { payload }).await
    }

    /// Send a data packet to a nodekey on the derp server.
    ///
    /// Gated by the server-advertised send rate-limit (if any): when over the limit the packet is
    /// **dropped silently** (`Ok(())`, no frame written) — matching Go `derp.Client.send`'s
    /// `if !c.rate.AllowN(...) { return nil }`. A drop is not an error: the data plane retransmits,
    /// and surfacing it as `Err` would tear down the region task. Only data packets are rate-limited;
    /// control frames ([`send_frame`](Self::send_frame), e.g. Pong) bypass the limiter, exactly as Go
    /// rate-limits only `Send` and not `SendPing`/`SendPong`.
    pub async fn send_one(&self, node_key: NodePublicKey, msg: &[u8]) -> Result<(), Error> {
        // The wire size Go feeds to `AllowN`: frame header + dest key + payload. Computed even when
        // no limiter is set (cheap) so the check is a single branch below.
        let wire_len = crate::rate_limit::send_packet_wire_len(msg.len());
        {
            // Recover from a poisoned lock rather than propagate: the guarded value is a lone token
            // bucket with no cross-field invariant, and `allow_n` can't panic, so a poisoned guard
            // can only come from an unrelated panic elsewhere — `into_inner` keeps the limiter live.
            let mut limiter = self
                .rate_limiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(limiter) = limiter.as_mut()
                && !limiter.allow_n(Instant::now(), wire_len)
            {
                // Over the server's advertised rate: drop the packet (fail-open, like Go).
                tracing::trace!(%node_key, wire_len, "derp send over rate limit, dropping packet");
                return Ok(());
            }
        }
        self.send_frame_with_extra(&frame::SendPacket { dest: node_key }, msg)
            .await
    }

    /// Send a frame to the derp server.
    pub async fn send_frame(
        &self,
        frame: &(impl frame::Body + zerocopy::IntoBytes + zerocopy::Immutable + Send),
    ) -> Result<(), Error> {
        self.send_frame_with_extra(frame, &[]).await
    }

    /// Send a frame to the derp server with the specified additional payload.
    pub async fn send_frame_with_extra(
        &self,
        frame: &(impl frame::Body + zerocopy::IntoBytes + zerocopy::Immutable + Send),
        additional_payload: &[u8],
    ) -> Result<(), Error> {
        let raw = RawFrame::from_body(frame, additional_payload.len())?;

        {
            let mut wr = self.write_conn.lock().await;
            wr.send((raw, additional_payload)).await?;
        }

        Ok(())
    }

    /// Waits for a single data packet from a peer to arrive via this DERP server and returns it.
    /// DERP control messages (KeepAlive, Ping, PeerGone, etc) are handled inline and are not
    /// returned. Use [`recv_event`](Self::recv_event) to also observe `PeerGone` notifications.
    ///
    /// Each complete frame renews the 120-second read deadline. After a read error,
    /// including a timeout, reconnect before receiving more packets.
    pub async fn recv_one(&self) -> Result<(NodePublicKey, PacketMut), Error> {
        loop {
            match self.recv_event().await? {
                RecvEvent::Packet(src, pkt) => return Ok((src, pkt)),
                RecvEvent::PeerGone { peer, reason } => {
                    tracing::debug!(%peer, %reason, "peer gone from derp server");
                }
                RecvEvent::Ping(payload) => {
                    self.send_pong(payload).await?;
                }
            }
        }
    }

    /// Waits for the next actionable DERP message: a relayed peer packet, a
    /// [`RecvEvent::PeerGone`] notification, or a server-initiated [`RecvEvent::Ping`]
    /// (Go v1.106.0 `derp.Client.Recv`, derp/derp_client.go:647-760).
    ///
    /// KeepAlive, Pong, Health, Restarting, and unknown control frames are handled inline.
    /// `Ping` is returned as [`RecvEvent::Ping`] so callers can answer it with
    /// [`send_pong`](Self::send_pong) off the read path. Each complete frame renews the
    /// 120-second read deadline. After a read error, including a timeout, reconnect before
    /// receiving more frames.
    pub async fn recv_event(&self) -> Result<RecvEvent, Error> {
        loop {
            let frame = self.read_conn.lock().await.next_frame().await?;
            let frame = frame.get();

            match frame.header.typ {
                // TODO (dylan): handle other control message types
                // TODO (dylan): handle other data message types (ForwardPacket, etc)
                #[allow(deprecated)]
                FrameType::KeepAlive => {
                    // Reading the frame renewed the deadline. No reply (derp_client.go:664-668).
                    tracing::trace!("received KeepAlive frame");
                }
                FrameType::Ping => {
                    let Some((&ping, _)) = frame.as_type::<Ping>() else {
                        tracing::warn!("ping frame was not ping");
                        continue;
                    };

                    tracing::trace!(payload = ?ping.payload, "ping");
                    return Ok(RecvEvent::Ping(ping.payload));
                }
                FrameType::Pong => {
                    // Go v1.106.0 derp/derp_client.go:750-758, derphttp_client.go:1053-1074.
                    let Some((&pong, _)) = frame.as_type::<frame::Pong>() else {
                        tracing::warn!("dropping short derp pong frame");
                        continue;
                    };

                    tracing::trace!(payload = ?pong.payload, "received pong");

                    let waiter = self
                        .pending_pings
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&pong.payload);
                    if let Some(tx) = waiter {
                        let _ = tx.send(());
                    }
                }
                FrameType::PeerGone => {
                    // Wire body: a 32-byte peer key, optionally followed by a 1-byte reason code.
                    // The reason byte is a later protocol addition, so a 32-byte (reason-less) body
                    // is valid and the reason defaults to `Disconnected` — exactly as Go's
                    // `derp_client` does: `if n < KeyLen { continue }`, then
                    // `reason := PeerGoneReasonDisconnected; if n > KeyLen { reason = ..b[KeyLen] }`.
                    // KeyLen is 32, NOT 33 — an earlier revision wrongly required the full 33-byte
                    // `PeerGone` struct via `as_type`, silently dropping a legitimate 32-byte
                    // (reason-less) PeerGone. A body shorter than the 32-byte key is server junk:
                    // drop it and keep reading rather than panicking and unwinding the DERP region
                    // task (severing the relay for DERP-only peers).
                    const KEY_LEN: usize = 32;
                    let body = frame.raw_body;
                    let Some(key_bytes) = body.get(..KEY_LEN) else {
                        tracing::warn!(len = body.len(), "dropping short derp peer-gone frame");
                        continue;
                    };
                    let key = NodePublicKey::from(
                        <[u8; KEY_LEN]>::try_from(key_bytes).expect("slice is exactly KEY_LEN"),
                    );
                    // Reason byte is optional and parsed totally (any byte maps to a
                    // `PeerGoneReason`, never an error), so an unknown/future reason code never
                    // tears down the loop — Go casts the byte unvalidated.
                    let reason = body
                        .get(KEY_LEN)
                        .map(|&b| PeerGoneReason::from(b))
                        .unwrap_or(PeerGoneReason::Disconnected);

                    return Ok(RecvEvent::PeerGone { peer: key, reason });
                }
                FrameType::Health => {
                    // The server reports a connection-health problem; the whole trailing payload is
                    // a UTF-8 problem string (empty = healthy again). Informational, NOT a teardown
                    // signal — Go's client returns it as a `HealthMessage` and the engine forwards it
                    // to a health tracker, never disconnecting. Log it and keep reading.
                    let problem = frame
                        .as_type::<Health>()
                        .map(|(_health, payload)| String::from_utf8_lossy(payload))
                        .unwrap_or_default();
                    if problem.is_empty() {
                        tracing::debug!("derp server reports connection healthy again");
                    } else {
                        tracing::warn!(%problem, "derp server reports connection health problem");
                    }
                }
                FrameType::Restarting => {
                    // The server announces it is restarting, advising when / how long to reconnect
                    // (two big-endian u32 millisecond durations). Advisory only — Go's own clients
                    // parse but don't act on the timings, relying on the normal reconnect-with-backoff
                    // path once the connection drops; we do the same (log and keep reading — the loop
                    // ends naturally when the server closes the connection, then the caller reconnects
                    // with backoff). A short (<8-byte) frame is tolerated, not fatal.
                    match frame.as_type::<Restarting>() {
                        Some((restarting, _rest)) => tracing::info!(
                            reconnect_in_ms = restarting.reconnect.get(),
                            try_for_ms = restarting.total.get(),
                            "derp server is restarting"
                        ),
                        None => tracing::warn!("dropping short derp server-restarting frame"),
                    }
                }
                FrameType::RecvPacket => {
                    // Server-originated, length-capped but with no minimum, so a body shorter than
                    // the 32-byte source `NodePublicKey` makes `as_type` return `None`. A raw
                    // `.unwrap()` would panic and unwind the DERP region task; instead drop the
                    // short packet and keep reading, mirroring Go's `if n < keyLen { logf; continue }`.
                    let Some((recv, payload)) = frame.as_type::<frame::RecvPacket>() else {
                        tracing::warn!("dropping short derp recv-packet frame");
                        continue;
                    };

                    return Ok(RecvEvent::Packet(recv.src, payload.into()));
                }
                t => {
                    // A known-but-not-yet-handled server frame type is SKIPPED, never fatal — like
                    // Go's DERP client (`recvTimeout` has a `default: continue`). Treating it as an
                    // error (the old behavior) tore down and reconnected the connection on benign
                    // control frames the server legitimately sends, flapping the home-DERP relay that
                    // DERP-only peers depend on. Unknown types are skipped by the codec.
                    tracing::debug!(frame_type = ?t, "ignoring unhandled derp frame type");
                }
            }
        }
    }
}

impl Client<DefaultIo> {
    /// Connect to and handshake with the derp server with the given URL over HTTP.
    pub async fn connect<'c>(
        region: impl IntoIterator<Item = &'c ServerConnInfo>,
        node_keypair: &NodeKeyPair,
    ) -> Result<Self, Error> {
        Self::connect_prefer_ipv6(region, node_keypair, false).await
    }

    /// Like [`connect`](Self::connect), holding back IPv4 TCP dials by
    /// [`IPV4_DIAL_DELAY`](crate::dial::IPV4_DIAL_DELAY) when `prefer_ipv6` is `true` and a
    /// server has IPv6 enabled (Go v1.106.0 `dialNode`, derp/derphttp/derphttp_client.go:855-866).
    pub async fn connect_prefer_ipv6<'c>(
        region: impl IntoIterator<Item = &'c ServerConnInfo>,
        node_keypair: &NodeKeyPair,
        prefer_ipv6: bool,
    ) -> Result<Self, Error> {
        // `connect` returns `Ok(None)` when no server in the region was reachable. This method must
        // yield a `Client`, so a `None` is a (retryable) connection failure, not a success — surface
        // it as an `Err` for the caller's reconnect loop rather than `.unwrap()`-panicking.
        // One deadline for the dial, TLS, the HTTP upgrade and the key exchange, as Go's
        // `connectLocked` has (derp/derphttp/derphttp_client.go:414-419).
        let deadline = time::Instant::now() + CONNECT_TIMEOUT;
        let (greeted, local_addr) = connect_until(region, deadline, prefer_ipv6)
            .await?
            .ok_or_else(|| {
                Error::IoFailure(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "no derp server in region was reachable",
                ))
            })?;

        Client::register(greeted, node_keypair, Some(deadline), local_addr).await
    }
}

impl<Io> fmt::Debug for Client<Io> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<Io> fmt::Display for Client<Io> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Client").finish()
    }
}

fn make_clientinfo(
    node_keypair: &NodeKeyPair,
    server_key: &ts_keys::DerpServerPublicKey,
) -> Result<(ClientInfo, Vec<u8>), Error> {
    let cbox = crypto_box::SalsaBox::new(&server_key.into(), &(&node_keypair.private).into());
    let nonce = crypto_box::SalsaBox::generate_nonce(&mut OsRng);

    let json = serde_json::to_vec(&frame::ClientInfoPayload {
        can_ack_pings: false,
        is_prober: false,
        // A leaf client sends no mesh key; `None` omits the field entirely (Go omits a zero
        // `DERPMesh`). The old `"none"` sentinel was never a valid Go `DERPMesh` and only happened
        // to be ignored because the snake_case key never matched anything server-side.
        mesh_key: None,
        version: 2,
    })?;
    let encrypted = cbox
        .encrypt(&nonce, &json[..])
        .map_err(|_| frame::Error::EncryptionFailed)?;

    Ok((
        ClientInfo {
            key: node_keypair.public,
            nonce: nonce.into(),
        },
        encrypted,
    ))
}

fn decrypt_server_info(
    node_keypair: &NodeKeyPair,
    sk: &ServerKey,
    server_info: &ServerInfo,
    payload: &[u8],
) -> Result<frame::ServerInfoPayload, Error> {
    let mut payload = PacketMut::from(payload);

    let mut cbox = crypto_box::SalsaBox::new(&sk.key.into(), &(&node_keypair.private).into());
    cbox.decrypt_in_place(&server_info.nonce.into(), &[], &mut payload)
        .map_err(|e| frame::Error::DecryptionFailed(format!("err: {e}")))?;

    let sip = serde_json::from_slice::<frame::ServerInfoPayload>(payload.as_ref())?;
    if sip.version() != frame::PROTOCOL_VERSION {
        return Err(Error::UnsupportedProtocolVersion(
            sip.version(),
            frame::PROTOCOL_VERSION,
        ));
    }

    Ok(sip)
}

impl<Io> UnderlayTransport for Client<Io>
where
    Io: AsyncRead + AsyncWrite + Send,
{
    type PeerKey = NodePublicKey;
    type Error = Error;

    async fn send(
        &self,
        packet_batch: impl BatchSendIter<Self::PeerKey>,
    ) -> Result<(), Self::Error> {
        for (key, pkt) in packet_batch.batch_iter() {
            for pkt in pkt {
                let bytes = pkt.as_ref();
                if bytes.len() > frame::MAX_PACKET_SIZE {
                    // Match Go `wgengine/magicsock/derp.go`: log and drop an oversized outbound
                    // packet rather than tearing down the DERP session.
                    tracing::warn!(
                        %key,
                        len = bytes.len(),
                        max = frame::MAX_PACKET_SIZE,
                        "derp send: dropping oversized packet"
                    );
                    continue;
                }
                self.send_one(key, bytes).await?;
            }
        }

        Ok(())
    }

    async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
        [self.recv_one().await.map(|(k, pkt)| (k, [pkt]))]
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncWriteExt;
    use tokio_util::codec::{FramedRead, FramedWrite};

    use super::*;
    use crate::{
        Error, IpUsage, ServerConnInfo, TlsValidationConfig,
        frame::{self, Header, RawFrame},
    };

    fn client_pair() -> (Client<tokio::io::DuplexStream>, tokio::io::DuplexStream) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (read_conn, write_conn) = tokio::io::split(client_io);
        let read_conn = Reader::new(FramedRead::new(read_conn, frame::Codec));
        let last_frame = read_conn.last_frame.clone();
        let client = Client {
            read_conn: Mutex::new(read_conn),
            write_conn: Mutex::new(FramedWrite::new(write_conn, frame::Codec)),
            // These recv/control-frame tests don't exercise the send rate-limit; no limiter.
            rate_limiter: std::sync::Mutex::new(None),
            local_addr: None,
            pending_pings: std::sync::Mutex::new(HashMap::new()),
            last_frame,
        };
        (client, server_io)
    }

    /// Build a `Client` over an in-memory duplex whose server side has already been fed `frames`
    /// (each `(FrameType, body)`), then closed. Lets `recv_one` be driven against synthetic
    /// server→client frames without a real DERP server.
    async fn client_fed(frames: &[(FrameType, &[u8])]) -> Client<tokio::io::DuplexStream> {
        let (client, mut server_io) = client_pair();

        // Encode each frame onto the server side using the wire Codec, then EOF. The body lives in
        // `raw_body`; pass it as the extra-payload tuple element (the `(RawFrame, &[u8])` encoder)
        // with an empty `RawFrame` body so the header length matches `raw_body.len()`.
        let mut enc = FramedWrite::new(&mut server_io, frame::Codec);
        for (typ, body) in frames {
            let header = Header::new(*typ, body.len() as u32).expect("valid header");
            let raw = RawFrame {
                header,
                raw_body: &[],
            };
            // `SinkExt::feed` with an explicit tuple item disambiguates the two `Encoder` impls.
            futures::SinkExt::<(RawFrame, &[u8])>::feed(&mut enc, (raw, *body))
                .await
                .expect("encode frame");
        }
        futures::SinkExt::<(RawFrame, &[u8])>::flush(&mut enc)
            .await
            .expect("flush");
        server_io.shutdown().await.expect("close server side");

        client
    }

    async fn send_server_key(server: &mut tokio::io::DuplexStream) {
        let key = ServerKey {
            magic: frame::Magic::MAGIC,
            key: ts_keys::DerpServerPublicKey::from([7; 32]),
        };
        FramedWrite::new(server, frame::Codec)
            .send(RawFrame::from_body(&key, 0).unwrap())
            .await
            .unwrap();
    }

    /// A KeepAlive or an unknown frame is handled inside the client, yet it is a sign of life.
    #[tokio::test(start_paused = true)]
    #[allow(deprecated)]
    async fn a_frame_the_client_handles_moves_the_last_frame_time() {
        moves_the_last_frame_time(client_fed(&[(FrameType::KeepAlive, &[])]).await).await;

        let (client, mut server) = client_pair();
        server.write_all(&[0x7f, 0, 0, 0, 0]).await.unwrap();
        drop(server);
        moves_the_last_frame_time(client).await;
    }

    async fn moves_the_last_frame_time(client: Client<tokio::io::DuplexStream>) {
        let last = client.last_frame();
        let connected = *last.borrow();
        time::advance(Duration::from_secs(60)).await;
        // The stream ends after the frame.
        assert!(client.recv_event().await.is_err());
        assert_eq!(*last.borrow() - connected, Duration::from_secs(60));
        let heard = *last.borrow();
        drop(client);
        assert_eq!(*last.borrow(), heard);
    }

    #[tokio::test(start_paused = true)]
    async fn recv_deadline_covers_server_info() {
        let (client, mut server) = tokio::io::duplex(4096);
        send_server_key(&mut server).await;
        let keys = NodeKeyPair::new();
        let start = time::Instant::now();
        let result = time::timeout(
            Duration::from_secs(121),
            Client::handshake_until(client, &keys, Some(start + CONNECT_TIMEOUT), None),
        )
        .await
        .expect("server stopped responding after the greeting");
        assert_eq!(start.elapsed(), Duration::from_secs(120));
        assert!(matches!(result, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
    }

    /// A server that upgrades and then never sends its key fails the handshake at the connect
    /// deadline, as Go's `recvServerKey` does under `connectLocked`'s 10 s context
    /// (derp/derphttp/derphttp_client.go:414-419,505-527).
    #[tokio::test(start_paused = true)]
    async fn connect_deadline_covers_the_server_key() {
        let (client, _server) = tokio::io::duplex(4096);
        let keys = NodeKeyPair::new();
        let start = time::Instant::now();
        let result = time::timeout(
            Duration::from_secs(60),
            Client::handshake_until(client, &keys, Some(start + CONNECT_TIMEOUT), None),
        )
        .await
        .expect("a silent server must not hang the handshake");
        assert!(matches!(result, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn connect_deadline_covers_a_blocked_client_info_write() {
        // Enough space for ServerKey (45 bytes), too little for ClientInfo.
        let (client, mut server) = tokio::io::duplex(48);
        let keys = NodeKeyPair::new();
        let start = time::Instant::now();
        let deadline = start + CONNECT_TIMEOUT;
        let mut handshake = Box::pin(Client::handshake_until(client, &keys, Some(deadline), None));
        assert!(futures::poll!(&mut handshake).is_pending());
        time::advance(Duration::from_secs(9)).await;
        send_server_key(&mut server).await;
        let result = time::timeout(Duration::from_secs(20), handshake)
            .await
            .expect("a blocked write must time out");
        assert!(matches!(result, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn a_buffered_server_key_cannot_revive_an_expired_connect() {
        let (client, mut server) = tokio::io::duplex(4096);
        let keys = NodeKeyPair::new();
        let deadline = time::Instant::now() + CONNECT_TIMEOUT;
        let mut handshake = Box::pin(Client::handshake_until(client, &keys, Some(deadline), None));
        assert!(futures::poll!(&mut handshake).is_pending());
        time::advance(CONNECT_TIMEOUT + Duration::from_secs(1)).await;
        send_server_key(&mut server).await;
        let result = time::timeout(Duration::from_secs(1), handshake)
            .await
            .expect("a late key must not start the 120 s ServerInfo wait");
        assert!(matches!(result, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
    }

    /// A server that accepts TCP and never answers the TLS ClientHello (a captive portal, a broken
    /// middlebox) fails the connect at its deadline instead of hanging the region. Go closes the
    /// TCP connection when `connectLocked`'s context ends (derp/derphttp/derphttp_client.go:505-527).
    /// Loopback only; a short deadline stands in for [`CONNECT_TIMEOUT`].
    #[tokio::test]
    async fn connect_deadline_covers_a_stalled_tls_handshake() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut byte = [0u8; 1];
            conn.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte[0], 0x16, "expected a TLS handshake record");
            // Never answer. The timeout must close the socket and let us read EOF.
            tokio::io::copy(&mut conn, &mut tokio::io::sink())
                .await
                .unwrap();
        });
        let region = [ServerConnInfo {
            hostname: "derp.invalid".to_owned(),
            ipv4: IpUsage::FixedAddr(core::net::Ipv4Addr::LOCALHOST),
            ipv6: IpUsage::Disable,
            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: "derp.invalid".to_owned(),
            },
            https_port: port,
            stun_port: None,
            stun_only: false,
            supports_port_80: false,
        }];

        let deadline = time::Instant::now() + Duration::from_secs(1);
        let result = time::timeout(
            Duration::from_secs(30),
            super::connect_until(&region, deadline, false),
        )
        .await
        .expect("a stalled TLS handshake must not hang the connect");
        assert!(
            matches!(&result, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut),
            "expected a timeout, got {:?}",
            result.map(|_| ())
        );
        assert!(time::Instant::now() >= deadline);
        time::timeout(Duration::from_secs(5), server)
            .await
            .expect("timed-out TLS client kept its socket open")
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn recv_deadline_disconnects_silent_relay() {
        let (client, _server) = client_pair();
        let start = time::Instant::now();
        let result = time::timeout(Duration::from_secs(121), client.recv_one())
            .await
            .expect("read must time out");
        assert!(matches!(result, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert!(start.elapsed() >= Duration::from_secs(120));
    }

    #[tokio::test(start_paused = true)]
    async fn recv_deadline_survives_cancellation_and_partial_frames() {
        let (client, mut server) = client_pair();
        // The region loop cancels recv whenever an outgoing packet wins its select.
        assert!(futures::poll!(Box::pin(client.recv_one())).is_pending());
        time::advance(Duration::from_secs(90)).await;
        server
            .write_all(&[FrameType::RecvPacket as u8, 0, 0, 0, 32, 1])
            .await
            .unwrap();
        let mut recv = Box::pin(client.recv_one());
        assert!(futures::poll!(&mut recv).is_pending());
        time::advance(Duration::from_secs(29)).await;
        assert!(futures::poll!(&mut recv).is_pending());
        let result = time::timeout(Duration::from_secs(2), recv)
            .await
            .expect("120s read deadline");
        assert!(matches!(result, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));

        // A late completion cannot revive a connection that already timed out.
        server.write_all(&[1; 31]).await.unwrap();
        let retry = time::timeout(Duration::from_secs(1), client.recv_one())
            .await
            .unwrap();
        assert!(matches!(retry, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
    }

    #[tokio::test(start_paused = true)]
    #[allow(deprecated)]
    async fn buffered_packet_cannot_revive_an_expired_read() {
        let (client, mut server) = client_pair();
        assert!(futures::poll!(Box::pin(client.recv_one())).is_pending());
        time::advance(Duration::from_secs(121)).await;
        server
            .write_all(&[FrameType::RecvPacket as u8, 0, 0, 0, 33])
            .await
            .unwrap();
        server.write_all(&[7; 33]).await.unwrap();
        for _ in 0..2 {
            let result = client.recv_one().await;
            assert!(
                matches!(result, Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    #[allow(deprecated)]
    async fn recv_deadline_renews_on_keepalive_and_skipped_frames() {
        let (client, mut server) = client_pair();
        let mut recv = Box::pin(client.recv_one());
        assert!(futures::poll!(&mut recv).is_pending());
        for typ in [FrameType::KeepAlive as u8, 0x7f] {
            time::advance(Duration::from_secs(90)).await;
            assert!(futures::poll!(&mut recv).is_pending());
            server.write_all(&[typ, 0, 0, 0, 0]).await.unwrap();
            assert!(futures::poll!(&mut recv).is_pending());
        }
        time::advance(Duration::from_secs(90)).await;
        assert!(futures::poll!(&mut recv).is_pending());
        server
            .write_all(&[FrameType::RecvPacket as u8, 0, 0, 0, 33])
            .await
            .unwrap();
        server.write_all(&[7; 33]).await.unwrap();
        let (src, packet) = recv.await.expect("still receiving after 270 seconds");
        assert_eq!(src, NodePublicKey::from([7; 32]));
        assert_eq!(packet.as_ref(), &[7]);
    }

    /// Wiring guard for the server-advertised send rate-limit: `send_one` must DROP (silently, as
    /// `Ok`) a data packet that would exceed the limiter, writing nothing to the wire — and a
    /// `send_one` that fits must reach the server. This locks the rate-limit gate in `send_one`
    /// against silent removal; without it, deleting the `allow_n` check leaves every other test green.
    ///
    /// We build a `Client` whose write half is a duplex we read back: a tiny burst admits the first
    /// packet, the second (same instant, over the drained bucket) is dropped, so exactly one
    /// `FrameSendPacket` lands on the wire.
    #[tokio::test]
    async fn send_one_honors_server_rate_limit() {
        use crate::rate_limit::{RateLimiter, send_packet_wire_len};

        let (mut client, server_io) = client_pair();

        // A 4-byte payload's wire size, and a burst that admits exactly ONE such packet (rate 0 so
        // no refill within the test — `from_server_info` rejects rate 0, so build directly).
        let payload = [1u8, 2, 3, 4];
        let one_packet = send_packet_wire_len(payload.len());
        client.rate_limiter = std::sync::Mutex::new(Some(RateLimiter::new(1, one_packet)));

        let dest = NodePublicKey::from([0x42u8; 32]);
        // First send fits the full burst → delivered. Second (same instant, bucket drained) → dropped.
        client
            .send_one(dest, &payload)
            .await
            .expect("first send ok");
        client
            .send_one(dest, &payload)
            .await
            .expect("second send (dropped) is still Ok");

        // Drop the client so its write half closes, giving the reader an EOF after the delivered
        // frame(s) — otherwise `next()` would block waiting for more.
        drop(client);

        // Read back what actually reached the server: exactly one SendPacket frame.
        let mut server_rd = FramedRead::new(server_io, frame::Codec);
        let mut delivered = 0usize;
        while let Some(frame) = server_rd.next().await {
            let frame = frame.expect("decode client→server frame");
            if frame.get().as_type::<frame::SendPacket>().is_some() {
                delivered += 1;
            }
        }
        assert_eq!(
            delivered, 1,
            "only the in-budget packet reaches the wire; the over-limit one is dropped"
        );
    }

    /// The hybrid handshake messages (a 1348-byte initiation, a 1196-byte response) cross DERP
    /// framing intact both ways: sent as one `SendPacket` carrying the whole message, and delivered
    /// whole from a `RecvPacket`. Retried ones are copied to DERP when the direct path cannot carry
    /// them.
    #[tokio::test]
    async fn hybrid_handshake_sizes_cross_derp_framing() {
        for len in [1348usize, 1196] {
            let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();

            let (client, server_io) = client_pair();
            let dest = NodePublicKey::from([0x42u8; 32]);
            client.send_one(dest, &msg).await.expect("send");
            drop(client);
            let mut server_rd = FramedRead::new(server_io, frame::Codec);
            let sent = server_rd.next().await.expect("one frame").expect("decode");
            let (send, payload) = sent
                .get()
                .as_type::<frame::SendPacket>()
                .expect("a SendPacket frame");
            assert_eq!((send.dest, payload), (dest, &msg[..]), "{len} bytes");
            assert!(server_rd.next().await.is_none(), "{len} bytes: one frame");

            let src: NodePublicKey = [7u8; 32].into();
            let mut recv_body = src.to_bytes().to_vec();
            recv_body.extend_from_slice(&msg);
            let client = client_fed(&[(FrameType::RecvPacket, &recv_body)]).await;
            let (got_src, pkt) = client.recv_one().await.expect("delivered");
            assert_eq!((got_src, pkt.as_ref()), (src, &msg[..]), "{len} bytes");
        }
    }

    /// Regression: a `Health` frame (0x14) must be consumed in-band, NOT treated as a fatal
    /// "unexpected frame type". Before the fix, `recv_one` returned `Err(UnexpectedRecvFrameType)`
    /// on any non-data control frame, tearing down + reconnecting the DERP connection on benign
    /// frames the server legitimately sends (flapping the home-DERP relay). Here we feed a Health
    /// frame then EOF: the loop must skip the Health frame and surface the EOF (`UnexpectedEof`),
    /// proving the Health frame itself was not the error.
    #[tokio::test]
    async fn health_frame_is_skipped_not_fatal() {
        let client = client_fed(&[(FrameType::Health, b"duplicate connection")]).await;
        let got = client.recv_one().await;
        match got {
            Err(Error::IoFailure(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected EOF after a skipped Health frame, got {other:?}"),
        }
    }

    /// Regression: a `Restarting` frame (0x15) — two big-endian u32 ms durations — is likewise
    /// skipped, not fatal.
    #[tokio::test]
    async fn restarting_frame_is_skipped_not_fatal() {
        // Restarting: reconnect_in = 1234ms, try_for = 5678ms (big-endian u32s).
        let mut body = Vec::new();
        body.extend_from_slice(&1234u32.to_be_bytes());
        body.extend_from_slice(&5678u32.to_be_bytes());
        let client = client_fed(&[(FrameType::Restarting, &body)]).await;
        let got = client.recv_one().await;
        match got {
            Err(Error::IoFailure(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected EOF after a skipped Restarting frame, got {other:?}"),
        }
    }

    /// Regression for the forward-compatible catch-all: a known-but-unhandled server frame type
    /// (here `Pong`, 0x13, which the client never special-cases) must hit the `t => skip` arm and be
    /// ignored. The codec skips unknown wire types before this match.
    #[tokio::test]
    async fn unhandled_known_frame_type_is_skipped_not_fatal() {
        let client = client_fed(&[(FrameType::Pong, &[0u8; 8])]).await;
        match client.recv_one().await {
            Err(Error::IoFailure(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected EOF after a skipped Pong frame, got {other:?}"),
        }
    }

    /// The production scenario: a `Health` control frame interleaved *before* a real `RecvPacket`
    /// data frame. `recv_one` must skip the Health frame and then DELIVER the following data packet
    /// (src + payload) — proving the loop continues to useful data, not merely that the control
    /// frame wasn't fatal. A refactor that turned the Health arm into an early `return` would pass
    /// the skip-then-EOF tests but fail this one.
    #[tokio::test]
    async fn health_frame_is_skipped_then_following_data_packet_is_delivered() {
        let src: NodePublicKey = [7u8; 32].into();
        // RecvPacket wire body = src (32 bytes) followed by the data payload.
        let mut recv_body = Vec::new();
        recv_body.extend_from_slice(&src.to_bytes());
        recv_body.extend_from_slice(b"hello-derp");
        let client = client_fed(&[
            (FrameType::Health, b"duplicate connection"),
            (FrameType::RecvPacket, &recv_body),
        ])
        .await;
        let (got_src, pkt) = client
            .recv_one()
            .await
            .expect("data packet delivered after a skipped Health frame");
        assert_eq!(
            got_src, src,
            "delivered packet carries the original src key"
        );
        assert_eq!(
            pkt.as_ref(),
            b"hello-derp",
            "delivered packet carries the payload"
        );
    }

    /// Regression (tsr-8w0): a `RecvPacket` frame whose body is shorter than the 32-byte source key
    /// must be DROPPED, not panic the recv loop. The body is server-originated and only length-
    /// capped (no minimum), so a malicious/buggy/MITM DERP server can send a 0–31-byte RecvPacket;
    /// the old `as_type().unwrap()` panicked and unwound the DERP region task (severing the relay for
    /// DERP-only peers). The loop must skip it and keep reading — here a valid packet follows and is
    /// delivered, proving skip-then-continue (Go's `if n < keyLen { logf; continue }`).
    #[tokio::test]
    async fn short_recv_packet_is_dropped_then_following_packet_delivered() {
        let src: NodePublicKey = [9u8; 32].into();
        let mut good = Vec::new();
        good.extend_from_slice(&src.to_bytes());
        good.extend_from_slice(b"after-short");
        let client = client_fed(&[
            // 5-byte body: far shorter than the 32-byte src key → as_type None.
            (FrameType::RecvPacket, &[1u8, 2, 3, 4, 5]),
            (FrameType::RecvPacket, &good),
        ])
        .await;
        let (got_src, pkt) = client
            .recv_one()
            .await
            .expect("a valid packet after a short one must still be delivered");
        assert_eq!(got_src, src);
        assert_eq!(pkt.as_ref(), b"after-short");
    }

    /// Regression (tsr-8w0): a `PeerGone` frame shorter than the 32-byte key must be dropped, not
    /// panic. Feed a too-short PeerGone then EOF: the loop must skip it and surface the EOF
    /// (`UnexpectedEof`), proving the short PeerGone was not fatal.
    #[tokio::test]
    async fn short_peer_gone_is_dropped_not_fatal() {
        // 10-byte body: shorter than the 32-byte key → dropped.
        let client = client_fed(&[(FrameType::PeerGone, &[0u8; 10])]).await;
        match client.recv_one().await {
            Err(Error::IoFailure(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected EOF after a skipped short PeerGone frame, got {other:?}"),
        }
    }

    /// A 32-byte (reason-less) PeerGone is the older, valid wire form: Go's `derp_client` accepts it
    /// (`if n < KeyLen { continue }` with KeyLen=32, reason defaulted). It must NOT be dropped — a
    /// prior revision required the full 33-byte struct and silently dropped this. Feed a 32-byte
    /// PeerGone then a valid packet: the packet must be delivered, proving the PeerGone was consumed
    /// (not dropped, not fatal) and the loop continued.
    #[tokio::test]
    async fn reasonless_32_byte_peer_gone_is_accepted_then_continues() {
        let src: NodePublicKey = [9u8; 32].into();
        let mut good = Vec::new();
        good.extend_from_slice(&src.to_bytes());
        good.extend_from_slice(b"after-gone");
        let client = client_fed(&[
            (FrameType::PeerGone, &[0xABu8; 32]), // 32-byte key, no reason byte
            (FrameType::RecvPacket, &good),
        ])
        .await;
        let (got_src, pkt) = client.recv_one().await.expect(
            "a 32-byte reason-less PeerGone must be accepted, then the next packet delivered",
        );
        assert_eq!(got_src, src);
        assert_eq!(pkt.as_ref(), b"after-gone");
    }

    /// A PeerGone carrying an UNKNOWN reason byte (e.g. a future code, or Go's mesh `0xf0`) must NOT
    /// tear down the recv loop: Go casts the byte unvalidated. A prior revision errored the whole
    /// loop on any byte other than 0x00/0x01. Feed a 33-byte PeerGone with reason 0xee then a valid
    /// packet: the packet must be delivered, proving the unknown reason was tolerated.
    #[tokio::test]
    async fn peer_gone_with_unknown_reason_is_not_fatal() {
        let src: NodePublicKey = [9u8; 32].into();
        let mut gone = vec![0xABu8; 32];
        gone.push(0xee); // unknown reason byte
        let mut good = Vec::new();
        good.extend_from_slice(&src.to_bytes());
        good.extend_from_slice(b"after-gone");
        let client =
            client_fed(&[(FrameType::PeerGone, &gone), (FrameType::RecvPacket, &good)]).await;
        let (got_src, pkt) = client
            .recv_one()
            .await
            .expect("an unknown PeerGone reason must be tolerated, then the next packet delivered");
        assert_eq!(got_src, src);
        assert_eq!(pkt.as_ref(), b"after-gone");
    }

    /// A region whose only server has both IP families disabled: `dial_region_tls` returns
    /// `Ok(None)` (unreachable) synchronously, with no network I/O.
    fn unreachable_region() -> Vec<ServerConnInfo> {
        vec![ServerConnInfo {
            hostname: "derp.invalid".to_owned(),
            ipv4: IpUsage::Disable,
            ipv6: IpUsage::Disable,
            // Both IP families are disabled, so the dial returns `Ok(None)` before TLS is ever
            // attempted — the validation variant is irrelevant here (just pick a non-feature-gated
            // one).
            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: "derp.invalid".to_owned(),
            },
            https_port: 443,
            stun_port: None,
            stun_only: false,
            supports_port_80: false,
        }]
    }

    /// Regression for `tsr-u6i`: the region connect must report an unreachable region as `Ok(None)`,
    /// never `.unwrap()`-panic. (The bug `.unwrap()`'d the `dial_region_tls` result, which panics on
    /// a TLS-setup `Err`; this also pins that the no-reachable-server path stays a clean `Ok(None)`.)
    #[tokio::test]
    async fn connect_unreachable_region_is_none_not_panic() {
        let region = unreachable_region();
        let got =
            super::connect_until(&region, time::Instant::now() + CONNECT_TIMEOUT, false).await;
        assert!(
            matches!(got, Ok(None)),
            "an unreachable region must be Ok(None), got {got:?}"
        );
    }

    /// Regression for `tsr-u6i`: `Client::connect` must yield an `Err` for an unreachable region
    /// rather than `.unwrap()`-panicking on the `Ok(None)`. A panic here unwinds the spawned region
    /// task past its reconnect loop and is silently absorbed by the `JoinSet`, permanently killing
    /// the region; an `Err` lets the loop retry.
    #[tokio::test]
    async fn client_connect_unreachable_region_is_err_not_panic() {
        let region = unreachable_region();
        let keys = ts_keys::NodeKeyPair::new();
        let got = super::Client::connect(&region, &keys).await;
        assert!(
            got.is_err(),
            "Client::connect on an unreachable region must be Err, not a panic or Ok"
        );
    }

    /// Client-initiated `ping` resolves `Ok(())` when the server echoes the matching 8-byte
    /// `Pong` while `recv_one` is reading (Go v1.106.0 `derphttp.Client.Ping`,
    /// derp/derphttp/derphttp_client.go:1053-1074).
    #[tokio::test(start_paused = true)]
    async fn ping_succeeds_when_matching_pong_arrives() {
        let (client, server_io) = client_pair();
        let client = std::sync::Arc::new(client);
        let (server_read, server_write) = tokio::io::split(server_io);
        let mut server_fr = FramedRead::new(server_read, frame::Codec);
        let mut server_fw = FramedWrite::new(server_write, frame::Codec);

        let reader = tokio::spawn({
            let client = client.clone();
            async move {
                drop(client.recv_one().await);
            }
        });

        let server = tokio::spawn(async move {
            let frame = server_fr.next().await.unwrap().unwrap();
            let (ping, _) = frame
                .get()
                .as_type::<Ping>()
                .expect("client must send a Ping frame");
            let pong: frame::Pong = (*ping).into();
            server_fw
                .send(RawFrame::from_body(&pong, 0).unwrap())
                .await
                .unwrap();
        });

        client
            .ping(Duration::from_secs(3))
            .await
            .expect("matching pong must resolve ping");
        server.await.unwrap();
        reader.abort();
        assert!(
            client.pending_pings.lock().unwrap().is_empty(),
            "completed ping must not leave an entry in pending_pings"
        );
    }

    /// A `Pong` with a different payload must not satisfy an in-flight `ping`, which times out
    /// at the deadline and cleans up its waiter.
    #[tokio::test(start_paused = true)]
    async fn ping_ignores_mismatched_pong_and_times_out() {
        let (client, server_io) = client_pair();
        let client = std::sync::Arc::new(client);
        let (server_read, server_write) = tokio::io::split(server_io);
        let mut server_fr = FramedRead::new(server_read, frame::Codec);
        let mut server_fw = FramedWrite::new(server_write, frame::Codec);

        let reader = tokio::spawn({
            let client = client.clone();
            async move {
                drop(client.recv_one().await);
            }
        });

        let server = tokio::spawn(async move {
            let frame = server_fr.next().await.unwrap().unwrap();
            let (ping, _) = frame
                .get()
                .as_type::<Ping>()
                .expect("client must send a Ping frame");
            let mut wrong = ping.payload;
            wrong[0] ^= 0xff;
            let pong = frame::Pong { payload: wrong };
            server_fw
                .send(RawFrame::from_body(&pong, 0).unwrap())
                .await
                .unwrap();
            // Keep the server half open until the ping times out.
            std::future::pending::<()>().await;
        });

        let start = time::Instant::now();
        let err = client
            .ping(Duration::from_secs(3))
            .await
            .expect_err("mismatched pong must not resolve ping");
        assert!(
            matches!(err, Error::IoFailure(ref io) if io.kind() == io::ErrorKind::TimedOut),
            "expected TimedOut, got {err:?}"
        );
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        server.abort();
        reader.abort();
        assert!(
            client.pending_pings.lock().unwrap().is_empty(),
            "timed-out ping must clean up pending_pings"
        );
    }

    /// `Client::note_preferred` writes a `FrameType::NotePreferred` frame carrying `0x01` when
    /// preferred and `0x00` when not (Go v1.106.0 `derp.Client.NotePreferred`,
    /// derp/derp_client.go:411-432).
    #[tokio::test]
    async fn note_preferred_writes_wire_frame() {
        let (client, server_io) = client_pair();
        client.note_preferred(true).await.expect("send true");
        client.note_preferred(false).await.expect("send false");
        drop(client);

        let mut server_rd = FramedRead::new(server_io, frame::Codec);
        let first = server_rd
            .next()
            .await
            .expect("first frame")
            .expect("decode");
        let (note1, rest1) = first
            .get()
            .as_type::<frame::NotePreferred>()
            .expect("first frame must be NotePreferred");
        assert_eq!(note1.is_home, 1);
        assert!(rest1.is_empty());

        let second = server_rd
            .next()
            .await
            .expect("second frame")
            .expect("decode");
        let (note2, rest2) = second
            .get()
            .as_type::<frame::NotePreferred>()
            .expect("second frame must be NotePreferred");
        assert_eq!(note2.is_home, 0);
        assert!(rest2.is_empty());
        assert!(server_rd.next().await.is_none());
    }

    /// `Client::recv_event` surfaces `PeerGone` frames (both 32-byte reasonless and 33-byte with
    /// explicit reason) and continues delivering subsequent data packets (Go v1.106.0
    /// `derp.Client.Recv`, derp/derp_client.go:723-738).
    #[tokio::test]
    async fn recv_event_surfaces_peer_gone_and_following_packet() {
        let peer_a = NodePublicKey::from([0x11u8; 32]);
        let peer_b = NodePublicKey::from([0x22u8; 32]);
        let mut not_here_body = peer_b.to_bytes().to_vec();
        not_here_body.push(1); // PeerGoneReason::NotHere

        let mut pkt_body = peer_a.to_bytes().to_vec();
        pkt_body.extend_from_slice(b"hello");

        let client = client_fed(&[
            (FrameType::PeerGone, &peer_a.to_bytes()),
            (FrameType::PeerGone, &not_here_body),
            (FrameType::RecvPacket, &pkt_body),
        ])
        .await;

        match client.recv_event().await.expect("first PeerGone") {
            RecvEvent::PeerGone { peer, reason } => {
                assert_eq!(peer, peer_a);
                assert_eq!(reason, PeerGoneReason::Disconnected);
            }
            other => panic!("expected PeerGone(Disconnected), got {other:?}"),
        }

        match client.recv_event().await.expect("second PeerGone") {
            RecvEvent::PeerGone { peer, reason } => {
                assert_eq!(peer, peer_b);
                assert_eq!(reason, PeerGoneReason::NotHere);
            }
            other => panic!("expected PeerGone(NotHere), got {other:?}"),
        }

        match client.recv_event().await.expect("following packet") {
            RecvEvent::Packet(src, pkt) => {
                assert_eq!(src, peer_a);
                assert_eq!(pkt.as_ref(), b"hello");
            }
            other => panic!("expected Packet, got {other:?}"),
        }
    }

    /// Receiving a server Ping via `recv_event` must not acquire `write_conn` or block when the
    /// write half is stalled.
    #[tokio::test(start_paused = true)]
    async fn recv_event_returns_ping_without_blocking_on_write_conn() {
        let payload = [1, 2, 3, 4, 5, 6, 7, 8];
        let client = client_fed(&[(FrameType::Ping, &payload)]).await;
        // Hold the write lock to simulate a blocked writer task.
        let _write_guard = client.write_conn.lock().await;
        let event = tokio::time::timeout(Duration::from_secs(1), client.recv_event())
            .await
            .expect("recv_event must not block on write_conn")
            .expect("ping frame decodes");
        match event {
            RecvEvent::Ping(got) => assert_eq!(got, payload),
            other => panic!("expected Ping, got {other:?}"),
        }
    }
}

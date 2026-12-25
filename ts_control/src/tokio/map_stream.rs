use alloc::collections::BTreeMap;

use bytes::Bytes;
use futures_util::Stream;
use tokio::io::{AsyncRead, AsyncReadExt};
use ts_control_serde::{MapRequest, MapResponse, PingRequest};
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use ts_packetfilter as pf;
use ts_packetfilter_state as pf_state;
use url::Url;

use super::map_watchdog::{FramePart, MAP_RESPONSE_TIMEOUT as MAP_READ_WATCHDOG, MapPollWatchdog};
use crate::{DialPlan, NodeId};

#[derive(Debug, thiserror::Error, Clone, Eq, PartialEq)]
pub enum MapStreamError {
    #[error("serialization error")]
    SerDe,
    #[error("unsuccessful HTTP request or upgrade")]
    Http,
    #[error("node removed by control")]
    NodeRemoved,
    #[error("Network error")]
    NetworkError,
    /// Control rate-limited the map request: HTTP 429, or 503 with a `Retry-After` (Go
    /// `sendMapRequest`, capability version 147).
    #[error("map request {0}")]
    RateLimited(crate::RateLimitError),
}

impl From<serde_json::Error> for MapStreamError {
    fn from(error: serde_json::Error) -> Self {
        tracing::error!(%error, "serialization error sending map request");
        MapStreamError::SerDe
    }
}

impl From<ts_http_util::Error> for MapStreamError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "http error sending map request");

        if crate::http_error_is_recoverable(error) {
            MapStreamError::NetworkError
        } else {
            MapStreamError::Http
        }
    }
}

impl From<MapStreamError> for crate::Error {
    fn from(e: MapStreamError) -> Self {
        match e {
            MapStreamError::SerDe => crate::Error::Internal(
                crate::InternalErrorKind::SerDe,
                crate::Operation::MapRequest,
            ),
            MapStreamError::NodeRemoved => crate::Error::Internal(
                crate::InternalErrorKind::NodeRemoved,
                crate::Operation::MapRequest,
            ),
            MapStreamError::Http => {
                crate::Error::Internal(crate::InternalErrorKind::Http, crate::Operation::MapRequest)
            }
            MapStreamError::NetworkError => {
                crate::Error::NetworkError(crate::Operation::MapRequest)
            }
            MapStreamError::RateLimited(rle) => crate::Error::RateLimited(rle),
        }
    }
}

/// An update to the peers recorded in the netmap.
#[derive(Debug)]
pub enum PeerUpdate {
    /// Complete peer state.
    Full(Vec<crate::Node>),

    /// Delta update to the peer state.
    Delta {
        /// Peers added to or changed in the state.
        upsert: Vec<crate::Node>,
        /// Peer [`NodeId`]s removed from the state.
        remove: Vec<NodeId>,
    },

    /// A continuing map session's whole folded peer set, as the runtime's compatibility
    /// publication sends it (design §2d.5): the rows that changed since the set it published last
    /// and the ids that left it, for a consumer that tracks the set, and every row, shared by
    /// `Arc`, for one that admits the whole set again (the peer tracker's Tailnet-Lock pass).
    /// Applying `remove` then `upsert` to the last published set gives `all`.
    Rebuild {
        /// Peers added to or changed in the set.
        upsert: Vec<crate::Node>,
        /// Peer [`NodeId`]s that left the set.
        remove: Vec<NodeId>,
        /// The whole set.
        all: super::fold::PeerMap,
    },
}

/// The components of a packet filter update.
///
/// These can't be merged into a single map due to the update rules.
pub type FilterUpdate = (Option<pf::Ruleset>, BTreeMap<String, Option<pf::Ruleset>>);

/// An update to the netmap state produced from a mapresponse.
#[derive(Debug)]
pub struct StateUpdate {
    /// The opaque map-session handle, set only when control assigns one (the first
    /// [`MapResponse`] of a session). Carried so a reconnect can request stream resumption via
    /// `MapRequestBuilder::map_session`. `None` on
    /// responses that don't (re)establish a session.
    pub session_handle: Option<alloc::string::String>,
    /// The sequence number of this [`MapResponse`] within its session, or `0` when control omits
    /// it (e.g. keep-alives). The last non-zero value is what a reconnect resumes after. NOTE: `seq`
    /// is only assigned within a *named* map session (one whose first response carried a
    /// `MapSessionHandle`) and may be `0` on a substantive response — a control plane that does not
    /// implement map-session resumption (e.g. Headscale) leaves it `0` on *every* response. So `seq`
    /// is a resume cursor, NOT a keep-alive discriminator; use [`keep_alive`](Self::keep_alive) for
    /// that.
    pub seq: i64,
    /// Whether this is a bare keep-alive heartbeat (`MapResponse.KeepAlive`), carrying no netmap
    /// content. Control sends these periodically to keep the long-poll connection live. This is the
    /// authoritative "is this a substantive response?" signal (Go's `controlclient` classifies
    /// keep-alives solely by this flag, never by `seq`): a non-keep-alive response is one that
    /// (re)establishes or updates the netmap, and is what resets the reconnect backoff.
    pub keep_alive: bool,
    /// New derp map is available.
    pub derp: Option<crate::DerpMap>,
    /// New self-node.
    pub node: Option<crate::Node>,
    /// Updates to the set of peers in the netmap (a full re-sync or a whole-node delta).
    pub peer_update: Option<PeerUpdate>,
    /// Field-level patches to peers already in the netmap (`MapResponse.PeersChangedPatch`). Each
    /// [`PeerChange`][crate::PeerChange] sets only the fields it carries on the matching node,
    /// leaving the rest untouched; a patch whose node id is unknown to the current netmap is
    /// ignored (the wire contract — a patch never creates a node). Control uses these for
    /// mid-session reachability changes — chiefly a peer's UDP endpoints / home DERP when it
    /// re-establishes connectivity — so they MUST be applied or the netmap keeps stale endpoints and
    /// the peer can't re-handshake. A **separate channel** from [`peer_update`](Self::peer_update),
    /// filled only by the legacy frame decoder (the netmap cache's replay): a response with a
    /// non-empty `Peers` list has no patches here, as Go drops them (`map.go:578`); otherwise the
    /// consumer applies `peer_update` then `peer_patches`. The live map status never fills it:
    /// the client's fold has already applied every patch to the rows it publishes. Empty when
    /// this response carried no patches.
    pub peer_patches: Vec<crate::PeerChange>,
    /// User profiles (`MapResponse.UserProfiles`) carried by this response: the owner identity for
    /// nodes, keyed by user id. Control sends these incrementally — only new or changed profiles
    /// per response — so the consumer (the runtime's peer tracker) must **accumulate** them across
    /// updates, not replace. Empty when this response carried none.
    pub user_profiles: Vec<crate::UserProfile>,
    /// Send a ping request.
    pub ping: Option<PingRequest>,
    /// Update to the packet filter.
    pub packetfilter: Option<FilterUpdate>,
    /// The peer-capability grants retained from this response's packet-filter application rules
    /// (Go `tailcfg.FilterRule` cap-grants), which the network-rule compile in `packetfilter` drops.
    /// `Some` exactly when `packetfilter` is `Some` (the same source rules); the consumer keeps
    /// these for flow-scoped WhoIs (`apitype.WhoIsResponse.CapMap`). Empty `Vec` when the response's
    /// rules carried no application/cap-grant rule.
    pub cap_grants: Option<Vec<ts_packetfilter_state::CapGrant>>,
    /// This URL should be displayed to the user or opened in their browser automatically.
    pub pop_browser_url: Option<Url>,
    /// New dial plan sent by control.
    pub dial_plan: Option<DialPlan>,
    /// New DNS configuration for the MagicDNS responder. `None` means no change.
    pub dns_config: Option<crate::DnsConfig>,
    /// New Tailscale SSH policy pushed by control. `None` means no change in this response;
    /// `Some` replaces the active policy (an empty rule set means "deny all", fail-closed).
    pub ssh_policy: Option<crate::SshPolicy>,
    /// New Tailnet Lock (TKA) status from control (`MapResponse.TKAInfo`). `None` means no change in
    /// this response; `Some` carries the current authority head + disablement signal.
    pub tka: Option<crate::TkaStatus>,
    /// Per-peer online-status flips (`MapResponse.OnlineChange`), keyed by control node [`NodeId`](crate::NodeId).
    /// The dominant standalone channel for online transitions (control sends these far more often
    /// than a full [`PeerChange`](crate::PeerChange)). Each entry *sets* `Node::online` to the given
    /// value; empty when this response carried none.
    pub online_change: alloc::collections::BTreeMap<crate::NodeId, bool>,
    /// Per-peer last-seen flips (`MapResponse.PeerSeenChange`), keyed by control node [`NodeId`](crate::NodeId).
    /// `true` ⇒ the peer was just seen (set last-seen to now); `false` ⇒ clear last-seen (unknown).
    /// This drives ONLY `last_seen`, never `online` — online is driven solely by `online_change`
    /// (conflating them re-introduces a fixed bug). Empty when this response carried none.
    pub peer_seen_change: alloc::collections::BTreeMap<crate::NodeId, bool>,
    /// Control's own clock at the moment it wrote this response (`MapResponse.ControlTime`), when
    /// it sent one. `None` on responses that carry no timestamp (most of them — control sends it
    /// periodically, not on every response) or Go's zero time.
    ///
    /// Fed to [`ExpiryManager::on_control_time`](crate::ExpiryManager::on_control_time), which
    /// stores the local-to-control offset so every node-key expiry comparison is made against
    /// control's clock rather than this host's. Without it a node with a skewed clock either
    /// expires peers early or never notices they expired at all.
    pub control_time: Option<chrono::DateTime<chrono::Utc>>,
    /// The acknowledgement the consumer that installs this update sends once it has
    /// ([`NetmapCacheAck::installed_with_peers`](crate::NetmapCacheAck::installed_with_peers); the
    /// runtime's peer tracker), so the netmap cache is written from the installed netmap (Go writes
    /// it after `setNetMapLocked`). `None` when no cache is configured, for a keep-alive, and for a
    /// netmap replayed from the cache.
    pub netmap_cache: Option<crate::NetmapCacheAck>,
}

/// Upper bound on a single netmap frame as read off the wire, checked before allocating the read
/// buffer.
///
/// The frame length is a `u32` read straight off the (authenticated, ts2021-Noise) control stream;
/// without a cap, a frame could make the client hold up to ~4 GiB, so a malformed or
/// hostile control frame OOMs the client. Every other framed path in the fork bounds before
/// allocating (DERP 64 KiB, TKA-sync 10 MiB, control-noise `MAX_MESSAGE_SIZE`); this matches that
/// discipline. Since we advertise `Compress = "zstd"` (see [`MapRequestBuilder`][crate::MapRequestBuilder]),
/// this length is the *compressed* frame size.
///
/// 256 MiB is Go's `maxCompressedMapResponseSize` (`control/controlclient/direct.go:1468-1474`),
/// which says that production traffic has hit a 16 MB cap. A frame above the cap ends the poll, and
/// the next poll starts with the same frame, so a cap below a real netmap keeps the node offline.
/// The decompressed size is bounded separately by [`MAX_DECODED_NETMAP`] (the
/// decompression-amplification / zip-bomb guard).
const MAX_NETMAP_FRAME: u32 = 256 << 20;

/// Upper bound on a single netmap frame *after* zstd decompression — the zip-bomb / decompression-
/// amplification guard.
///
/// Control answers every streaming map poll `Compress = "zstd"` framed (Go
/// `control/controlclient/direct.go`), so each frame is decompressed before it is deserialized. A
/// small compressed frame can expand enormously (a zstd bomb), so the decompressed output is bounded
/// independently of the on-wire [`MAX_NETMAP_FRAME`]: the reader decompresses at most this many bytes
/// and ends the stream if a frame would exceed it, rather than letting a hostile (or buggy) control
/// frame drive an unbounded allocation. 1 GiB is Go's `maxDecodedMapResponseSize`
/// (`control/controlclient/direct.go:1476-1479`).
///
/// This output cap is the *binding* allocation bound. [`decompress_frame`] passes it to zrip as the
/// output limit, and zrip enforces it inside the decoder: a raw, RLE or literals-only block is
/// checked before it is written, and sequence execution stops at the limit, so no block expands
/// past the cap first. zstd's own 128 KiB block limit (RFC 8878 `Block_Maximum_Size`) is not that
/// bound: like C zstd's one-shot decoder, zrip holds a block to it (plus 32 bytes) only when the
/// block's literals go to the output, and lets a block with in-place raw literals fill the cap. A
/// frame that declares a content size above the cap is refused before any block is read; a smaller
/// declared size is reserved once and is also the most that frame may write. A declared *window*
/// drives no allocation: the one-shot decoder writes into a single flat output buffer. Peak
/// *transient* allocation is therefore about the cap (the output `Vec`, grown by doubling when no
/// content size is declared, plus the context's kilobytes of decoder tables), freed when the frame
/// is dropped, and non-stacking (the map poll drives a single frame reader per node).
const MAX_DECODED_NETMAP: u64 = 1 << 30;

/// The largest window a zstd frame may declare, in its window descriptor or (for a single-segment
/// frame) as its content size, before [`decompress_frame`] refuses it unread.
///
/// 512 MiB is the limit Go's client runs under: `control/controlclient/direct.go` `decodeMsg` calls
/// `zstdframe.AppendDecode` with no options, which leaves `klauspost/compress`'s
/// `zstd.MaxWindowSize` (`1 << 29`) in force, and a frame above it fails with
/// `ErrWindowSizeExceeded`. zrip's one-shot decoder sets no window cap of its own (its output
/// buffer is the history), so [`decompress_frame`] checks this limit itself. The limit is a refusal
/// only: the window is not allocated up front, so [`MAX_DECODED_NETMAP`] stays the allocation bound.
const MAX_ZSTD_WINDOW: u64 = 1 << 29;

/// The 4-byte zstd frame magic (`0xFD2FB528`, little-endian on the wire). Used to distinguish a
/// `Compress = "zstd"` framed response from an uncompressed one, so a control plane that ignored the
/// `Compress` request (and replied in plain JSON) still decodes instead of wedging the poll.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Decompress one raw map-poll frame into the JSON bytes to deserialize.
///
/// Control answers every streaming map poll `Compress = "zstd"` framed (we advertise it on every
/// request, like Go), so the common path is: recognize the zstd magic, check the declared window
/// against [`MAX_ZSTD_WINDOW`], then decompress the frame with `zstd` (one context per map poll,
/// reused across frames) under an output limit of [`MAX_DECODED_NETMAP`] (the zip-bomb guard — a
/// tiny frame can otherwise expand to gigabytes). Only the first frame is decoded; any bytes after
/// it are ignored.
///
/// A frame that does *not* begin with the zstd magic is returned verbatim: a control plane may ignore
/// the `Compress` request and reply uncompressed (Go's own `decodeMsg` keeps a keep-alive fast-path
/// and otherwise always decodes, but tolerating plain JSON here costs nothing on the wire and avoids
/// a silent stall against a non-Go control plane). JSON never begins with `0x28`, so the two forms
/// are unambiguous.
///
/// Text that is not valid Unicode is repaired as Go's `encoding/json` repairs it
/// ([`repair_text`]).
///
/// Returns `None` on a malformed or oversized zstd frame, or one declaring a window above
/// [`MAX_ZSTD_WINDOW`], which the caller turns into "end the stream
/// and reconnect" — the same recovery as every other frame-read failure in [`map_stream_with_watchdog`].
fn decompress_frame(
    zstd: &mut zrip::DecompressContext,
    frame: &[u8],
) -> Option<alloc::vec::Vec<u8>> {
    decompress_frame_within(zstd, frame, MAX_DECODED_NETMAP)
}

/// [`decompress_frame`] with a limit of `max` bytes, on the decompressed text and on the repaired one.
fn decompress_frame_within(
    zstd: &mut zrip::DecompressContext,
    frame: &[u8],
    max: u64,
) -> Option<alloc::vec::Vec<u8>> {
    // Not zstd-framed: a control plane that replied uncompressed. Return the bytes as-is.
    if frame.len() < ZSTD_MAGIC.len() || frame[..ZSTD_MAGIC.len()] != ZSTD_MAGIC {
        return repair_text(frame.to_vec(), max);
    }

    let header = zrip::frame::header::parse_frame_header(frame)
        .inspect_err(|e| tracing::error!(error = %e, "initializing zstd decoder for netmap frame"))
        .ok()?;
    if header.window_size > MAX_ZSTD_WINDOW {
        tracing::error!(
            window = header.window_size,
            max = MAX_ZSTD_WINDOW,
            "zstd netmap frame window exceeds bound; ending stream"
        );
        return None;
    }

    // zrip stops at `max` (zip-bomb guard) instead of letting the frame drive an
    // unbounded allocation. The output `Vec` is NOT pre-reserved to the cap: that would force a
    // 1 GiB allocation on every keep-alive and small netmap. zrip reserves a declared content size
    // once (refusing one above the cap), and otherwise grows the `Vec` as blocks decode.
    let mut decoded = alloc::vec::Vec::new();
    match zstd.decompress_after_magic_into(&frame[ZSTD_MAGIC.len()..], &mut decoded, max as usize) {
        Ok(_) => repair_text(decoded, max),
        Err(zrip::DecompressError::OutputTooSmall) => {
            tracing::error!(
                max,
                "decompressed netmap frame exceeds bound; ending stream"
            );
            None
        }
        Err(e) => {
            tracing::error!(error = %e, "decompressing netmap frame");
            None
        }
    }
}

/// `json` with U+FFFD in place of what is no Unicode text: bytes that are not UTF-8, and the escape of
/// half a surrogate pair (`\\ud800` on its own).
///
/// Go's `encoding/json` puts U+FFFD there and decodes the message (`decode.go`, `unquoteBytes`), one
/// for each byte that is not UTF-8, so names that differ in the number of these bytes stay different.
/// `serde_json` refuses the whole message, so one such name would end every map poll.
///
/// U+FFFD is longer than the byte it replaces. `None` when the repaired text would be longer than
/// `max` bytes, which is known before any of it is allocated.
fn repair_text(json: alloc::vec::Vec<u8>, max: u64) -> Option<alloc::vec::Vec<u8>> {
    const REPLACEMENT: &[u8; 6] = b"\\ufffd";
    /// The UTF-16 unit that the `\uXXXX` escape at the start of `text` stands for.
    fn unit(text: &[u8]) -> Option<u32> {
        let digits = text.strip_prefix(b"\\u")?.get(..4)?;
        digits.iter().try_fold(0, |unit, digit| {
            Some(unit << 4 | char::from(*digit).to_digit(16)?)
        })
    }

    let mut json = match alloc::string::String::from_utf8(json) {
        Ok(text) => text.into_bytes(),
        Err(e) => {
            let len: usize = (e.as_bytes().utf8_chunks())
                .map(|chunk| {
                    chunk.valid().len()
                        + chunk.invalid().len() * char::REPLACEMENT_CHARACTER.len_utf8()
                })
                .sum();
            if len as u64 > max {
                tracing::error!(
                    len,
                    max,
                    "repaired netmap frame exceeds bound; ending stream"
                );
                return None;
            }
            let mut text = alloc::string::String::with_capacity(len);
            for chunk in e.as_bytes().utf8_chunks() {
                text.push_str(chunk.valid());
                text.extend(chunk.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER));
            }
            text.into_bytes()
        }
    };
    let mut at = 0;
    while let Some(next) = memchr::memchr(b'\\', &json[at..]) {
        at += next;
        at += match (unit(&json[at..]), json.get(at + 6..).and_then(unit)) {
            (Some(0xd800..=0xdbff), Some(0xdc00..=0xdfff)) => 12,
            (Some(0xd800..=0xdfff), _) => {
                json[at..at + 6].copy_from_slice(REPLACEMENT);
                6
            }
            (Some(_), _) => 6,
            // An escape of two bytes. The second can be a backslash, which starts none.
            (None, _) => 2,
        };
        if at >= json.len() {
            break;
        }
    }
    Some(json)
}

/// Runs the live map poll's per-frame work on one raw frame at a time.
///
/// **Unstable benchmark seam**: `#[doc(hidden)]`, no semver guarantee. It is `pub` only so
/// `benches/netmap_decode.rs` can drive the private frame path (`decompress_frame`, then
/// `state_update_from_frame`); it is not part of the supported public surface.
#[doc(hidden)]
#[derive(Default)]
pub struct NetmapFrameDecoder {
    zstd: zrip::DecompressContext,
}

impl NetmapFrameDecoder {
    /// Decompresses one raw map-poll frame into its JSON bytes, as the live map poll does.
    pub fn decompress(&mut self, frame: &[u8]) -> Option<alloc::vec::Vec<u8>> {
        decompress_frame(&mut self.zstd, frame)
    }

    /// Decompresses one raw map-poll frame and decodes it into a [`StateUpdate`].
    pub fn state_update(&mut self, frame: &[u8]) -> Option<StateUpdate> {
        state_update_from_frame(&self.decompress(frame)?)
    }
}

/// One frame of the live poll.
pub(super) struct MapFrame {
    /// The decompressed `MapResponse` JSON.
    pub(super) json: alloc::vec::Vec<u8>,
    /// This host's clock when the frame arrived, before any `Debug.SleepSeconds` pause. Go
    /// publishes `ControlTime` before that pause (`direct.go:1323-1326`).
    pub(super) received_at: chrono::DateTime<chrono::Utc>,
}

/// The test view of the poll: each frame decoded into a [`StateUpdate`]. It ends at the first
/// framing or JSON error, as the live poll does.
#[cfg(test)]
pub fn map_stream(reader: impl AsyncRead + Unpin) -> impl Stream<Item = StateUpdate> {
    use futures_util::StreamExt as _;
    map_stream_inner(reader, None)
        .map(|frame| frame.ok().and_then(|f| state_update_from_frame(&f.json)))
        .take_while(|update| core::future::ready(update.is_some()))
        .filter_map(core::future::ready)
}

/// The live netmap poll: read each length-prefixed frame off `reader` and decompress it into the
/// `MapResponse` JSON, which the client's run loop decodes and folds in one step.
///
/// The stream ends after control closes the body at a frame boundary, or after the one error
/// (a read failure, a frame cut short, the read watchdog, an oversized or undecompressable frame)
/// that ends the poll.
pub(super) fn map_stream_with_watchdog(
    reader: impl AsyncRead + Unpin,
    watchdog: MapPollWatchdog,
) -> impl Stream<Item = Result<MapFrame, crate::Error>> {
    map_stream_inner(reader, Some(watchdog))
}

// Observe each successful read, including bytes buffered by an incomplete read_exact.
// Never inspect or retain the bytes in the watchdog itself.
// `Ok(false)`: the reader ended before the first byte.
async fn read_exact_observed(
    reader: &mut (impl AsyncRead + Unpin),
    mut buf: &mut [u8],
    watchdog: Option<&MapPollWatchdog>,
) -> std::io::Result<bool> {
    let mut first = true;
    while !buf.is_empty() {
        let count = reader.read(buf).await?;
        if count == 0 {
            if first {
                return Ok(false);
            }
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        first = false;
        if let Some(watchdog) = watchdog {
            watchdog.frame_bytes_received(count);
        }
        buf = &mut buf[count..];
    }
    Ok(true)
}

/// Read a frame body of `len` bytes, or `None` when the reader ends before it is complete.
///
/// The buffer grows with what arrives, so a length alone does not make the client allocate it.
async fn read_body(
    reader: &mut (impl AsyncRead + Unpin),
    len: usize,
    watchdog: Option<&MapPollWatchdog>,
) -> std::io::Result<Option<alloc::vec::Vec<u8>>> {
    const FIRST: usize = 64 << 10;
    let mut body = alloc::vec::Vec::new();
    while body.len() < len {
        let read = body.len();
        body.resize(len.min((read * 2).max(FIRST)), 0);
        if !read_exact_observed(reader, &mut body[read..], watchdog).await? {
            return Ok(None);
        }
    }
    Ok(Some(body))
}

/// Upper bound on a control-requested `MapResponse.Debug.SleepSeconds` pause
/// (Go `sleepAsRequested`, `control/controlclient/direct.go:1698`: `const maxSleep = 5 * time.Minute`).
const MAX_DEBUG_SLEEP: core::time::Duration = core::time::Duration::from_secs(5 * 60);

/// How often [`sleep_as_requested`] rearms [`MapPollWatchdog`] during a long backpressure pause
/// so the 120s watchdog does not kill a stream that is sleeping on control's own instruction
/// (Go `sleepAsRequested`, `control/controlclient/direct.go:1693-1696`).
const DEBUG_SLEEP_REARM_INTERVAL: core::time::Duration =
    core::time::Duration::from_secs(MAP_READ_WATCHDOG.as_secs() / 2);

/// Minimal projection of a `MapResponse` frame for reading `Debug.SleepSeconds` before delivering
/// the frame (Go `control/controlclient/direct.go:1340-1343`, `1415-1419`; `map.go:168-172`).
/// `Debug` is the same type the full decode uses, so both read `SleepSeconds` the same way.
#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DebugSleepHeader {
    #[serde(default)]
    keep_alive: Option<bool>,
    #[serde(default)]
    debug: Option<ts_control_serde::Debug>,
}

/// Extract control's requested `Debug.SleepSeconds` pause from a decoded `MapResponse` frame.
///
/// Returns `Some((duration, capped))` when the frame is a non-`KeepAlive` response with
/// `Debug.SleepSeconds > 0`, clamping durations above [`MAX_DEBUG_SLEEP`] to [`MAX_DEBUG_SLEEP`].
/// Keep-alive frames and non-positive values return `None`.
fn debug_sleep_duration(decoded: &[u8]) -> Option<(core::time::Duration, bool)> {
    let header: DebugSleepHeader = serde_json::from_slice(decoded).ok()?;
    if header.keep_alive.unwrap_or(false) {
        return None;
    }
    let d = header.debug?.sleep_seconds;
    if d.is_zero() {
        None
    } else if d > MAX_DEBUG_SLEEP {
        Some((MAX_DEBUG_SLEEP, true))
    } else {
        Some((d, false))
    }
}

/// Sleep for a server-requested `Debug.SleepSeconds` pause, periodically rearming the poll
/// watchdog so long pauses (up to 5 minutes) do not trip the 120s watchdog timer.
async fn sleep_as_requested(
    d: core::time::Duration,
    capped: bool,
    watchdog: Option<&MapPollWatchdog>,
) {
    if capped {
        tracing::info!(
            sleep_secs = d.as_secs_f64(),
            "sleeping for server-requested debug duration (capped at 5m)"
        );
    } else {
        tracing::info!(
            sleep_secs = d.as_secs_f64(),
            "sleeping for server-requested debug duration"
        );
    }

    // Go stops the watchdog once a message is decoded and restarts it at the next read
    // (`direct.go:1272-1288`), so the sleep never counts against it. Rearm before every chunk,
    // the first included: the deadline still runs from the previous delivered response, which
    // can be close to 120s old by the time this frame finished arriving.
    let mut remaining = d;
    while !remaining.is_zero() {
        if let Some(wd) = watchdog {
            wd.rearm();
        }
        let chunk = remaining.min(DEBUG_SLEEP_REARM_INTERVAL);
        tokio::time::sleep(chunk).await;
        remaining = remaining.saturating_sub(chunk);
    }
}

fn map_stream_inner(
    reader: impl AsyncRead + Unpin,
    watchdog: Option<MapPollWatchdog>,
) -> impl Stream<Item = Result<MapFrame, crate::Error>> {
    // One zstd context per map poll: its decoder tables and buffers are reused across frames.
    futures_util::stream::unfold(
        Some((reader, watchdog, zrip::DecompressContext::new())),
        async |state| {
            let (mut reader, watchdog, mut zstd) = state?;
            match next_frame(&mut reader, watchdog.as_ref(), &mut zstd).await {
                Ok(Some(json)) => {
                    let received_at = super::netmap_cache_writer::now();
                    if let Some((sleep, capped)) = debug_sleep_duration(&json) {
                        sleep_as_requested(sleep, capped, watchdog.as_ref()).await;
                    }
                    let frame = MapFrame { json, received_at };
                    Some((Ok(frame), Some((reader, watchdog, zstd))))
                }
                Ok(None) => None,
                Err(e) => Some((Err(e), None)),
            }
        },
    )
}

/// Read and decompress the next frame. `Ok(None)`: control closed the body at a frame boundary.
async fn next_frame(
    reader: &mut (impl AsyncRead + Unpin),
    wd: Option<&MapPollWatchdog>,
    zstd: &mut zrip::DecompressContext,
) -> Result<Option<alloc::vec::Vec<u8>>, crate::Error> {
    let network = || crate::Error::NetworkError(crate::Operation::MapRequest);
    let format = || {
        crate::Error::Internal(
            crate::InternalErrorKind::MessageFormat,
            crate::Operation::MapRequest,
        )
    };
    let timed_out = || {
        if let Some(watchdog) = wd {
            watchdog.log_timeout();
        } else {
            tracing::warn!(
                watchdog_secs = MAP_READ_WATCHDOG.as_secs(),
                "no complete netmap frame within the keep-alive watchdog; ending stream to reconnect"
            );
        }
        network()
    };
    // One deadline for the complete response: a late prefix must not extend the body wait.
    let deadline = tokio::time::Instant::now() + MAP_READ_WATCHDOG;
    // Watchdog the length read: this is where the stream idles between frames, so a silently
    // dead long poll blocks here. A timeout ends the stream → reconnect.
    if let Some(watchdog) = wd {
        watchdog.reading_frame_part(FramePart::Prefix, 4);
    }
    let mut prefix = [0; 4];
    match tokio::time::timeout_at(deadline, read_exact_observed(reader, &mut prefix, wd)).await {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => return Ok(None),
        Ok(Err(e)) => {
            tracing::error!(error = %e, "could not read netmap length");
            return Err(network());
        }
        Err(_elapsed) => return Err(timed_out()),
    }

    let msg_len = u32::from_le_bytes(prefix);

    // Bound the frame before allocating: a `u32` length of `0xFFFF_FFFF` would otherwise force a
    // ~4 GiB zeroed allocation (OOM). End the stream on an over-large frame rather than abort.
    if msg_len > MAX_NETMAP_FRAME {
        tracing::error!(
            ?msg_len,
            max = MAX_NETMAP_FRAME,
            "netmap frame too large; ending stream"
        );
        return Err(format());
    }

    tracing::trace!(?msg_len, "reading netmap");

    // Watchdog the body read too: once the length is in, the body should follow promptly. A
    // stall here (announced length, body never delivered) is the same dead-connection signal.
    if let Some(watchdog) = wd {
        watchdog.reading_frame_part(FramePart::Body, msg_len as usize);
    }
    let body = read_body(reader, msg_len as usize, wd);
    let buf = match tokio::time::timeout_at(deadline, body).await {
        Ok(Ok(Some(body))) => body,
        Ok(Ok(None)) => {
            tracing::error!("netmap body cut short");
            return Err(network());
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, "could not read netmap");
            return Err(network());
        }
        Err(_elapsed) => return Err(timed_out()),
    };

    if let Some(watchdog) = wd {
        watchdog.processing_frame();
    }

    // We advertise `Compress = "zstd"` on every map request, so control frames each `MapResponse`
    // as an independent zstd frame (Go `control/controlclient/direct.go` does the same and
    // unconditionally `zstdframe.AppendDecode`s the reply). Decompress before deserializing,
    // bounding the decompressed size against a zstd bomb. A frame that is NOT zstd-framed (a
    // control plane that ignored our `Compress` request and replied uncompressed) is parsed
    // as-is — graceful degradation, never a silent stall, at no wire-fingerprint cost (the
    // request is byte-identical to Go's either way). A malformed/oversized zstd frame ends the
    // stream with an error so the caller reconnects, mirroring the other frame-read failures.
    let decoded = decompress_frame(zstd, &buf).ok_or_else(format)?;
    if let Some(watchdog) = wd {
        watchdog.frame_received();
    }
    Ok(Some(decoded))
}

/// `map_response` as the wire trace shows it: the self node's log-upload bearer token removed
/// ([`without_log_upload_auth`]).
pub(super) fn for_trace<'a>(map_response: &MapResponse<'a>) -> MapResponse<'a> {
    let mut sanitized = map_response.clone();
    if let Some(node) = sanitized.node.as_mut() {
        without_log_upload_auth(node);
    }
    sanitized
}

/// Remove [`NODE_ATTR_LOG_UPLOAD_AUTH`](crate::NODE_ATTR_LOG_UPLOAD_AUTH) from a wire node's
/// `CapMap` and `Capabilities`, keeping every other capability (Go `stripLogUploadAuth`,
/// `ipn/ipnlocal/logauth.go`). Only ever applied to the self node, as in Go.
fn without_log_upload_auth(node: &mut ts_control_serde::Node<'_>) {
    node.cap_map.remove(crate::NODE_ATTR_LOG_UPLOAD_AUTH);
    #[allow(deprecated)] // Go strips the deprecated `Capabilities` list too.
    node.capabilities
        .retain(|cap| *cap != crate::NODE_ATTR_LOG_UPLOAD_AUTH);
}

/// Decode one decompressed map-poll frame (the raw `MapResponse` JSON) into a [`StateUpdate`].
///
/// The cold-start netmap cache ([`NetmapCache::load_state_update`]) decodes the frame it persisted
/// with this, in the cache's own format until the cache stores the installed netmap. The live map
/// poll folds each response in the client's run loop instead. `None` on a frame that is not
/// decodable as a `MapResponse`.
pub(crate) fn state_update_from_frame(decoded: &[u8]) -> Option<StateUpdate> {
    let map_response: MapResponse = serde_json::from_slice(decoded)
        .inspect_err(|e| {
            // The error's category and position only: a `serde_json` message quotes the value it
            // rejected, and in a malformed frame that can be the self node's log-upload bearer
            // token (`"log-upload-auth": "<token>"` without its array, say).
            tracing::error!(
                category = ?e.classify(),
                line = e.line(),
                column = e.column(),
                "deserializing netmap"
            );
        })
        .ok()?;

    // The wire trace is taken before `Node::from_self` drops the self node's log-upload bearer
    // token below, so trace a copy without it: the token is a secret.
    if tracing::enabled!(tracing::Level::TRACE) {
        tracing::trace!(map_response = ?for_trace(&map_response));
    }

    let packetfilter = packet_filter(&map_response);
    let cap_grants = cap_grants(&map_response);

    fn nonempty<T>(x: &Option<Vec<T>>) -> bool {
        x.as_ref().is_some_and(|x| !x.is_empty())
    }

    // `peers_changed_patch` carries field-level patches to already-known peers, a SEPARATE
    // channel (`peer_patches`) the consumer applies after a delta. A non-empty `Peers` list
    // precludes them, as Go returns before the patches (`map.go:578`) and the client's fold does.
    let peer_patches: Vec<crate::PeerChange> = if nonempty(&map_response.peers) {
        Vec::new()
    } else {
        map_response
            .peers_changed_patch
            .iter()
            .flatten()
            .map(crate::PeerChange::from)
            .collect()
    };

    // A full peer set is signalled by a NON-EMPTY `peers`, matching Go `controlclient`
    // `updatePeersStateFromResponse` (`if len(resp.Peers) > 0`): Go treats a nil OR zero-length
    // `Peers` identically as "not a full set" and falls through to delta handling. A
    // present-but-empty `"Peers": []` (which a non-Go control plane — Headscale, a custom server,
    // or a `nil`->`[]` re-encoder — can emit, since Go's own `omitempty` never serializes one)
    // must NOT be read as a full reset: gating on `Some` rather than non-empty here would build a
    // `PeerUpdate::Full(empty)` and the peer tracker's `Full` path would evict EVERY peer,
    // blackholing the tailnet datapath until the next full resync. Gate on non-empty so `[]`
    // becomes a no-op delta instead. (`tailcfg.go`: "Peers, if non-empty, is the complete list".)
    let peer_update = if nonempty(&map_response.peers) {
        let full_map = map_response.peers.unwrap_or_default();
        Some(PeerUpdate::Full(
            full_map.iter().map(crate::Node::from).collect(),
        ))
    } else if nonempty(&map_response.peers_removed) || nonempty(&map_response.peers_changed) {
        Some(PeerUpdate::Delta {
            remove: map_response.peers_removed.unwrap_or_default(),
            upsert: map_response
                .peers_changed
                .unwrap_or_default()
                .iter()
                .map(crate::Node::from)
                .collect(),
        })
    } else {
        None
    };

    Some(StateUpdate {
        session_handle: (!map_response.map_session_handle.is_empty())
            .then(|| map_response.map_session_handle.to_string()),
        seq: map_response.seq,
        // `KeepAlive` is `omitempty` on the wire, so an absent value means "not a
        // keep-alive" (a substantive response). Default `None` to `false` accordingly.
        keep_alive: map_response.keep_alive.unwrap_or(false),
        peer_update,
        peer_patches,
        user_profiles: map_response
            .user_profiles
            .iter()
            .map(crate::UserProfile::from)
            .collect(),
        // The self node, without the log-upload bearer token (Go `stripLogUploadAuth`).
        node: map_response.node.as_ref().map(crate::Node::from_self),
        derp: map_response
            .derp_map
            .as_ref()
            .map(|x| crate::convert_derp_map(x).collect()),
        ping: map_response.ping_request,
        packetfilter,
        cap_grants,
        pop_browser_url: map_response.pop_browser_url.and_then(|u| {
            u.parse()
                .inspect_err(|e| tracing::error!(error = %e, "invalid pop browser url"))
                .ok()
        }),
        dial_plan: map_response.control_dial_plan.map(Into::into),
        dns_config: map_response
            .dns_config
            .as_ref()
            .map(crate::DnsConfig::from_serde),
        ssh_policy: map_response
            .ssh_policy
            .as_ref()
            .map(crate::SshPolicy::from_serde),
        tka: map_response
            .tka_info
            .as_ref()
            .map(crate::TkaStatus::from_serde),
        // Online/last-seen delta maps (channels C/D). `NodeId` is the control node id
        // (`Id`), so these copy across directly. The runtime folds them into its map with the
        // rest of the frame (`FoldedMap`), which its peer tracker installs.
        online_change: map_response.online_change.clone(),
        peer_seen_change: map_response.peer_seen_change.clone(),
        // Control's clock, when this response carried it. The consumer keeps the delta against the
        // local clock and makes every expiry comparison against the adjusted time. Go ignores a
        // zero `ControlTime` (`direct.go:1323`).
        control_time: map_response
            .control_time
            .filter(|t| *t != super::client::go_zero_time()),
        netmap_cache: None,
    })
}

/// Whether the response has a filter rule that Go refuses, and with it the whole filter
/// ([`PacketFilterRules::is_refused`](super::PacketFilterRules::is_refused)).
///
/// This looks at one response alone. A refused chunk stays in force until control replaces or removes
/// it, so a caller that applies responses one after the other must keep the refused chunks between
/// them, as [`FoldedMap`](super::FoldedMap) does.
///
/// A response with a refused `PacketFilter` and `"*": null` in `PacketFilters` is refused here. Go
/// removes that `PacketFilter` before it reads the rules (`control/controlclient/map.go:449-469`).
fn filter_is_refused(map_response: &MapResponse<'_>) -> bool {
    let named = map_response.packet_filters.values().flatten();
    map_response
        .packet_filter
        .iter()
        .chain(named)
        .flatten()
        .any(|rule| rule.is_refused())
}

fn packet_filter(map_response: &MapResponse<'_>) -> Option<FilterUpdate> {
    if map_response.packet_filter.is_none() && map_response.packet_filters.is_empty() {
        return None;
    }
    if filter_is_refused(map_response) {
        return Some((None, BTreeMap::from([(pf::CLEAR_MAP_KEY.into(), None)])));
    }

    Some((
        map_response
            .packet_filter
            .as_ref()
            .map(|x| pf_state::rules_to_pf(x).collect()),
        map_response
            .packet_filters
            .iter()
            .map(|(rule_name, rules)| {
                (
                    rule_name.to_string(),
                    rules
                        .as_ref()
                        .map(|x| Some(pf_state::rules_to_pf(x).collect()))
                        .unwrap_or_default(),
                )
            })
            .collect(),
    ))
}

/// Retain the peer-capability grants from the same packet-filter rules [`packet_filter`] compiles —
/// the application-rule cap-grants that the network-rule compile discards. Collected across the
/// legacy `packet_filter` and every named `packet_filters` ruleset. `Some` exactly when
/// [`packet_filter`] is `Some`; an empty `Vec` means the rules carried no cap-grant. Backs
/// flow-scoped WhoIs.
fn cap_grants(map_response: &MapResponse<'_>) -> Option<Vec<ts_packetfilter_state::CapGrant>> {
    if map_response.packet_filter.is_none() && map_response.packet_filters.is_empty() {
        return None;
    }

    let mut grants = Vec::new();
    if filter_is_refused(map_response) {
        return Some(grants);
    }
    if let Some(rules) = map_response.packet_filter.as_ref() {
        grants.extend(pf_state::retain_cap_grants(rules));
    }
    for rules in map_response.packet_filters.values().flatten() {
        grants.extend(pf_state::retain_cap_grants(rules));
    }
    Some(grants)
}

#[tracing::instrument(skip_all, fields(control_url = %crate::origin(url)))]
pub async fn send_map_request(
    map_request: MapRequest<'_>,
    url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<impl AsyncRead + 'static, MapStreamError> {
    tracing::debug!("sending map request to control server...");

    let body = if cfg!(debug_assertions) {
        serde_json::to_string_pretty(&map_request)?
    } else {
        serde_json::to_string(&map_request)?
    };
    tracing::trace!(
        %body,
        "sending map request"
    );

    let resp = http2_conn.post(url, None, Bytes::from(body).into()).await?;

    let status = resp.status();
    tracing::trace!(?status, "received map response");

    // A rate limit is a typed error carrying control's delay, so the caller waits that long
    // instead of its own backoff (Go `sendMapRequest`, `control/controlclient/direct.go`).
    if super::rate_limit::is_rate_limited_response(&resp) {
        let rle = super::rate_limit::parse_rate_limit_error(resp).await;
        tracing::warn!(
            status = status.as_u16(),
            retry_after = ?rle.retry_after,
            "control rate-limited the map request"
        );
        return Err(MapStreamError::RateLimited(rle));
    }

    // Go control/controlclient/direct.go:1219-1224 classifies the status alone.
    // A 500 can carry exactly the same body as a 404.
    if status == ts_http_util::StatusCode::NOT_FOUND {
        return Err(MapStreamError::NodeRemoved);
    }
    if !status.is_success() {
        tracing::error!(
            status = status.as_u16(),
            "failed to register map updates with unsuccessful HTTP status code"
        );
        return Err(MapStreamError::Http);
    }

    Ok(resp.into_read())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use futures_util::StreamExt;

    use super::*;

    /// Frame each JSON body the way control does on a real map poll: zstd-compress the body, then
    /// prefix it with a little-endian u32 length (of the *compressed* bytes). Because we advertise
    /// `Compress = "zstd"`, this is what control sends, so the tests exercise the production
    /// decompression path in `decompress_frame` rather than a bypassed plain-JSON one. Returns a
    /// single buffer the `map_stream` reader can consume.
    fn frame(bodies: &[&str]) -> Vec<u8> {
        let mut buf = Vec::new();
        for body in bodies {
            let compressed = zrip::compress(body.as_bytes(), 1).expect("compress test frame");
            buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            buf.extend_from_slice(&compressed);
        }
        buf
    }

    /// Like [`frame`], but leaves each body uncompressed (plain JSON, length-prefixed). Models a
    /// control plane that ignored our `Compress = "zstd"` request and replied uncompressed; the
    /// reader must still decode it (graceful degradation) via the non-zstd-magic branch of
    /// `decompress_frame`.
    fn frame_uncompressed(bodies: &[&str]) -> Vec<u8> {
        let mut buf = Vec::new();
        for body in bodies {
            buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
            buf.extend_from_slice(body.as_bytes());
        }
        buf
    }

    /// Go `TestMapRequestRateLimited`, case for case, against a fake control on 127.0.0.1: the
    /// first map request is rejected with the case's status and `Retry-After` and "slow down".
    /// `429` and `503` with a header are a rate limit with that delay and message; `503` without
    /// one is the generic failure. The second request succeeds and its body decodes to a netmap,
    /// and control saw exactly two map requests.
    #[tokio::test]
    async fn map_request_rate_limited_matches_go() {
        use core::{
            sync::atomic::{AtomicUsize, Ordering},
            time::Duration,
        };
        use std::sync::Arc;

        use crate::tokio::fake_control::{FakeControl, Rejection, connect_loopback_with};

        for (name, status, retry_after, want) in [
            (
                "429-with-header",
                429,
                Some("30"),
                Some(Duration::from_secs(30)),
            ),
            (
                "503-with-header",
                503,
                Some("45"),
                Some(Duration::from_secs(45)),
            ),
            ("503-no-header", 503, None, None),
        ] {
            let attempts = Arc::new(AtomicUsize::new(0));
            let control = FakeControl {
                reject: Some(Arc::new({
                    let attempts = attempts.clone();
                    move |path: &str, _: &serde_json::Value| {
                        (path == "/machine/map" && attempts.fetch_add(1, Ordering::SeqCst) == 0)
                            .then_some(Rejection {
                                status,
                                retry_after,
                                body: "slow down",
                            })
                    }
                })),
                stream_prefix: frame(&[r#"{"Seq":1}"#]).into(),
                ..Default::default()
            };
            let (h2_client, _received) = connect_loopback_with(control).await;
            let node_keys = ts_keys::NodeState::generate();
            let url: Url = "http://127.0.0.1/machine/map".parse().unwrap();
            let request = || {
                crate::map_request_builder::MapRequestBuilder::new(&node_keys)
                    .stream(true)
                    .build()
            };

            let Err(err) = send_map_request(request(), &url, &h2_client).await else {
                panic!("{name}: want an error on the first map request");
            };
            match want {
                Some(retry_after) => {
                    let MapStreamError::RateLimited(rle) = &err else {
                        panic!("{name}: want a rate limit, got {err:?}");
                    };
                    assert_eq!(rle.retry_after, retry_after, "{name}");
                    assert_eq!(rle.msg, "slow down", "{name}");
                    assert!(
                        matches!(
                            crate::Error::from(err.clone()),
                            crate::Error::RateLimited(_)
                        ),
                        "{name}"
                    );
                }
                None => assert_eq!(err, MapStreamError::Http, "{name}"),
            }

            let reader = send_map_request(request(), &url, &h2_client)
                .await
                .unwrap_or_else(|e| panic!("{name}: map request after the rejection: {e:?}"));
            let mut stream = core::pin::pin!(map_stream(reader));
            let update = stream.next().await.expect("a netmap");
            assert_eq!(update.seq, 1, "{name}");
            assert_eq!(attempts.load(Ordering::SeqCst), 2, "{name}");
        }
    }

    /// An `AsyncRead` that serves `prefix` bytes and then stalls forever (always `Pending`),
    /// modelling a half-open/silently-dead long-poll connection: bytes flowed, then the peer went
    /// silent without closing. Used to prove the read watchdog ends the stream instead of hanging.
    struct StallAfter {
        prefix: alloc::collections::VecDeque<u8>,
    }

    impl StallAfter {
        fn new(prefix: &[u8]) -> Self {
            Self {
                prefix: prefix.iter().copied().collect(),
            }
        }
    }

    impl tokio::io::AsyncRead for StallAfter {
        fn poll_read(
            mut self: core::pin::Pin<&mut Self>,
            _cx: &mut core::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            if self.prefix.is_empty() {
                // Drained: stall forever. With a paused test clock the watchdog `timeout` is the
                // only timer left, so it advances and fires — exactly the dead-connection case.
                return core::task::Poll::Pending;
            }
            while buf.remaining() > 0 {
                let Some(b) = self.prefix.pop_front() else {
                    break;
                };
                buf.put_slice(&[b]);
            }
            core::task::Poll::Ready(Ok(()))
        }
    }

    /// A long poll that delivers a frame and then goes silent (no further bytes, no close) must end
    /// the stream once the read watchdog elapses, so the caller reconnects. Without the watchdog
    /// the second `next()` would await forever (the node would silently stop getting updates).
    /// `start_paused` makes the 120s watchdog fire instantly (auto-advanced virtual time).
    #[tokio::test(start_paused = true)]
    async fn map_stream_watchdog_ends_stream_on_silent_connection() {
        let reader = StallAfter::new(&frame(&[r#"{"MapSessionHandle":"sess-1","Seq":1}"#]));

        let mut stream = core::pin::pin!(map_stream(reader));

        // First frame arrives normally.
        let update = stream.next().await.expect("first frame");
        assert_eq!(update.seq, 1);

        // The connection then goes silent: the watchdog must end the stream (None), not hang.
        assert!(
            stream.next().await.is_none(),
            "watchdog must end the stream on a silent connection"
        );
    }

    /// A connection that never delivers even the first frame must also be bounded by the watchdog
    /// (the idle-from-the-start case — e.g. control accepted the request then went silent).
    #[tokio::test(start_paused = true)]
    async fn map_stream_watchdog_ends_stream_when_no_frame_ever_arrives() {
        let reader = StallAfter::new(&[]);

        let mut stream = core::pin::pin!(map_stream(reader));

        assert!(
            stream.next().await.is_none(),
            "watchdog must end a stream that never produces a frame"
        );
    }

    /// A frame whose length prefix arrives but whose body stalls mid-way must be bounded by the
    /// body-read watchdog (announced length, body never completes — a torn connection).
    #[tokio::test(start_paused = true)]
    async fn map_stream_watchdog_ends_stream_on_partial_body() {
        // 4-byte LE length says 64 bytes follow, but we supply only the prefix + 3 body bytes.
        let mut bytes = 64u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"abc");
        let reader = StallAfter::new(&bytes);

        let mut stream = core::pin::pin!(map_stream(reader));

        assert!(
            stream.next().await.is_none(),
            "watchdog must end the stream when the body never completes"
        );
    }

    // Receiving only a length is not a MapResponse and must not buy another 120s.
    #[tokio::test(start_paused = true)]
    async fn map_stream_watchdog_uses_one_deadline_for_length_and_body() {
        use tokio::io::AsyncWriteExt;
        let (reader, mut writer) = tokio::io::duplex(64);
        let _writer = tokio::spawn(async move {
            tokio::time::sleep(core::time::Duration::from_secs(119)).await;
            writer.write_all(&64u32.to_le_bytes()).await.unwrap();
            core::future::pending::<()>().await;
        });
        let mut stream = core::pin::pin!(map_stream(reader));
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            MAP_READ_WATCHDOG + core::time::Duration::from_secs(1),
            stream.next(),
        )
        .await;
        assert!(
            result.is_ok(),
            "partial frame extended the watchdog past 120s"
        );
        assert!(result.unwrap().is_none());
        assert_eq!(started.elapsed(), MAP_READ_WATCHDOG);
    }

    #[tokio::test]
    async fn map_stream_carries_session_handle_and_seq() {
        let buf = frame(&[r#"{"MapSessionHandle":"sess-xyz","Seq":12}"#]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");

        assert_eq!(update.session_handle.as_deref(), Some("sess-xyz"));
        assert_eq!(update.seq, 12);
    }

    /// Go keeps `PingRequest.Types` as a string and ignores unknown entries
    /// (`control/controlclient/direct.go:1661-1667`). An unknown entry must not fail the whole
    /// `MapResponse`, end the poll, or hide the known entries alongside it.
    #[tokio::test]
    async fn unknown_ping_type_does_not_end_map_poll() {
        let buf = frame(&[
            r#"{
                "Seq": 1,
                "PingRequest": {
                    "URL": "https://controlplane.example.com/ping/abc123",
                    "Types": "disco,unknownthing",
                    "IP": "100.64.0.9"
                }
            }"#,
            r#"{"Seq": 2}"#,
        ]);

        let updates: Vec<StateUpdate> = map_stream(&buf[..]).collect().await;

        assert_eq!(updates.len(), 2, "the poll must reach the next frame");
        let ping = updates[0].ping.as_ref().expect("the ping must survive");
        assert_eq!(
            ping.types,
            [
                ts_control_serde::PingType::Disco,
                ts_control_serde::PingType::Unknown
            ]
        );
        assert_eq!(updates[1].seq, 2);
    }

    /// Go answers c2n only when `Types` is exactly "c2n" (`control/controlclient/direct.go:1648`).
    /// In a longer list, "c2n" and unknown entries are logged and skipped
    /// (`direct.go:1661-1667`), so nothing is posted back.
    #[tokio::test]
    async fn c2n_is_answered_only_when_it_is_the_only_ping_type() {
        use ts_control_serde::PingType::{C2N, Unknown};

        let cases = [
            (alloc::vec![C2N], true),
            (alloc::vec![Unknown, C2N], false),
            (alloc::vec![C2N, Unknown], false),
            (alloc::vec![C2N, C2N], false),
            (alloc::vec![Unknown], false),
        ];
        for (types, answered) in cases {
            let ping = PingRequest {
                url: Url::parse("https://control.example/c2n/s1/n/abc").unwrap(),
                url_is_noise: true,
                log: false,
                types: types.clone(),
                ip: None,
                payload: Some("GET /echo HTTP/1.1\r\nHost: c2n\r\n\r\n".into()),
            };
            let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
            let control_url = Url::parse("http://control.example/").unwrap();

            super::super::ping::handle_ping(
                &ping,
                &control_url,
                &h2_client,
                &crate::Config::default(),
            )
            .await
            .expect("the ping is handled");

            let sent: Vec<_> = core::iter::from_fn(|| received.try_recv().ok()).collect();
            if answered {
                assert_eq!(sent.len(), 1, "{types:?}: one c2n answer");
                let (path, body, _) = &sent[0];
                assert_eq!(path, "/c2n/s1/n/abc");
                assert!(
                    body.as_str()
                        .expect("a textual HTTP response")
                        .starts_with("HTTP/1.1 200 OK"),
                    "{types:?}"
                );
            } else {
                assert!(sent.is_empty(), "{types:?}: no answer, as in Go");
            }
        }
    }

    /// `MapResponse.UserProfiles` is the owner identity for the netmap's nodes, and its `Groups`
    /// field is the one owner attribute a node cannot re-derive from anything else control sends —
    /// so it is what an embedder authorising a connection on group membership reads. It must
    /// survive the whole map-poll read (zstd frame → `MapResponse` → `StateUpdate`), in the order
    /// control sent it.
    #[tokio::test]
    async fn map_stream_carries_user_profile_groups() {
        let buf = frame(&[r#"{
            "Seq": 3,
            "UserProfiles": [{
                "ID": 42,
                "LoginName": "alice@example.com",
                "DisplayName": "Alice Smith",
                "Groups": ["engineering@example.com", "group:eng"]
            }]
        }"#]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");

        let profile = update
            .user_profiles
            .first()
            .expect("the response carried one profile");
        assert_eq!(profile.id, 42);
        assert_eq!(profile.login_name, "alice@example.com");
        assert_eq!(profile.groups, ["engineering@example.com", "group:eng"]);
    }

    /// `Groups` is `omitempty` in Go: a control server with nothing to report — or any server older
    /// than the field — sends no key. The profile must still arrive, with an EMPTY group list. If
    /// the decode failed instead, the whole `MapResponse` would be dropped and the node would lose
    /// the netmap, not just the groups.
    #[tokio::test]
    async fn map_stream_profile_without_groups_keeps_the_profile() {
        let buf = frame(&[
            r#"{"Seq": 3, "UserProfiles": [{"ID": 42, "LoginName": "alice@example.com"}]}"#,
        ]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");

        let profile = update
            .user_profiles
            .first()
            .expect("an omitted Groups must not cost us the profile");
        assert_eq!(profile.login_name, "alice@example.com");
        assert!(profile.groups.is_empty());
    }

    #[tokio::test]
    async fn map_stream_empty_handle_maps_to_none() {
        // A keep-alive-style response with no session handle and seq 0 must surface as None/0 so
        // the resume cursor is left untouched, and `keep_alive` must surface as `true` so the
        // backoff-reset gate can tell it apart from a substantive netmap.
        let buf = frame(&[r#"{"KeepAlive":true}"#]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");

        assert_eq!(update.session_handle, None);
        assert_eq!(update.seq, 0);
        assert!(
            update.keep_alive,
            "a KeepAlive response must surface keep_alive=true"
        );
    }

    #[tokio::test]
    async fn map_stream_substantive_response_has_keep_alive_false() {
        // A response that omits `KeepAlive` (the wire default) is substantive and must surface
        // `keep_alive == false` even when it carries no `Seq` — this is the Headscale-style case the
        // backoff-reset gate must treat as progress (gating on `seq` would wrongly skip it).
        let buf = frame(&[r#"{ "Node": { "Name": "n" } }"#]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");

        assert_eq!(update.seq, 0, "this fixture omits Seq (Headscale-style)");
        assert!(
            !update.keep_alive,
            "a response without KeepAlive must surface keep_alive=false (substantive)"
        );
    }

    #[tokio::test]
    async fn map_stream_surfaces_peers_changed_patch() {
        // A response carrying only `PeersChangedPatch` (control's mid-session reachability update)
        // must surface in `peer_patches`, not be dropped. Regression for the pre-fix code that
        // logged + discarded these, wedging idle peers that moved (stale endpoints → no re-handshake).
        let buf = frame(&[r#"{
            "Seq": 7,
            "PeersChangedPatch": [
                { "NodeID": 42, "Endpoints": ["203.0.113.7:41641"], "DERPRegion": 5 }
            ]
        }"#]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");

        // Patches ride their own channel; with no `Peers*` set there is no `peer_update`.
        assert!(
            update.peer_update.is_none(),
            "no whole-node set in this response"
        );
        assert_eq!(update.peer_patches.len(), 1);
        assert_eq!(update.peer_patches[0].id, 42);
        assert_eq!(
            update.peer_patches[0].underlay_addresses.as_deref(),
            Some(&["203.0.113.7:41641".parse().unwrap()][..])
        );
        assert_eq!(
            update.peer_patches[0].derp_region,
            Some(ts_derp::RegionId(core::num::NonZeroU32::new(5).unwrap()))
        );
    }

    #[tokio::test]
    async fn map_stream_carries_both_delta_and_patch_when_co_occurring() {
        // Regression for `tsr-5u0`: when a full/delta resync and patches arrive in the SAME response,
        // BOTH must be surfaced — the resync in `peer_update`, the patches in `peer_patches` — so the
        // consumer can apply the peer set then the patches (Go's `controlclient` order). The pre-fix
        // code kept only the resync in the single `peer_update` slot and silently dropped the patch.
        let buf = frame(&[r#"{
            "Seq": 8,
            "PeersChanged": [
                { "ID": 1, "StableID": "n1", "Name": "a.ts.net.", "User": 1,
                  "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000000" }
            ],
            "PeersChangedPatch": [ { "NodeID": 1, "DERPRegion": 9 } ]
        }"#]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");

        // The whole-node delta is present...
        assert!(matches!(update.peer_update, Some(PeerUpdate::Delta { .. })));
        // ...AND the patch is no longer dropped — it rides `peer_patches` alongside it.
        assert_eq!(update.peer_patches.len(), 1, "patch must not be dropped");
        assert_eq!(update.peer_patches[0].id, 1);
        assert_eq!(
            update.peer_patches[0].derp_region,
            Some(ts_derp::RegionId(core::num::NonZeroU32::new(9).unwrap()))
        );
    }

    /// Regression for `tsr-x2a`: a present-but-empty `"Peers": []` must NOT be read as a full peer
    /// reset. Go `controlclient` gates the full set on `len(resp.Peers) > 0`, treating nil and
    /// zero-length identically as "not a full set"; the pre-fix code gated on `Some`, so `[]` built a
    /// `PeerUpdate::Full(empty)` and the peer tracker evicted every peer (blackholing the datapath).
    /// A non-Go control plane (Headscale / custom / a `nil`->`[]` re-encoder) can emit `[]`, so this
    /// is reachable. With no `PeersChanged`/`PeersRemoved` either, the response is a pure no-op.
    #[tokio::test]
    async fn empty_peers_array_is_noop_not_full_wipe() {
        let buf = frame(&[r#"{ "Seq": 9, "Peers": [] }"#]);
        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");
        assert!(
            update.peer_update.is_none(),
            "an empty Peers:[] must be a no-op, NOT PeerUpdate::Full(empty) which would wipe all peers"
        );
    }

    /// Positive control: a NON-empty `Peers` is still a full reset (`PeerUpdate::Full`), so the
    /// non-empty gate did not break the real full-resync path.
    #[tokio::test]
    async fn nonempty_peers_array_is_full_reset() {
        let buf = frame(&[r#"{
            "Seq": 10,
            "Peers": [
                { "ID": 1, "StableID": "n1", "Name": "a.ts.net.", "User": 1,
                  "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000000" }
            ]
        }"#]);
        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");
        match update.peer_update {
            Some(PeerUpdate::Full(peers)) => {
                assert_eq!(peers.len(), 1, "the one peer is the full set")
            }
            other => panic!("a non-empty Peers must be PeerUpdate::Full, got {other:?}"),
        }
    }

    /// The self node's `StableTailnetID` (capability version 148, Go `TestStableTailnetID`'s
    /// input) reaches the domain self node: no `Node` in the frame leaves no self node; a self
    /// node without the field, or with Go's zero values `""`/`null`, has none; a populated one
    /// carries it.
    #[test]
    fn self_node_stable_tailnet_id_is_decoded() {
        let self_id = |body: &str| {
            state_update_from_frame(body.as_bytes())
                .expect("a decodable frame")
                .node
                .map(|node| node.stable_tailnet_id)
        };
        assert_eq!(self_id(r#"{"Seq": 1}"#), None, "no self node");
        for body in [
            r#"{"Node": {"ID": 1, "StableID": "nself"}}"#,
            r#"{"Node": {"ID": 1, "StableID": "nself", "StableTailnetID": ""}}"#,
            r#"{"Node": {"ID": 1, "StableID": "nself", "StableTailnetID": null}}"#,
        ] {
            assert_eq!(self_id(body), Some(None), "{body}");
        }
        assert_eq!(
            self_id(
                r#"{"Node": {"ID": 1, "StableID": "nself", "StableTailnetID": "tailnet-abcd"}}"#
            ),
            Some(Some(crate::StableTailnetId("tailnet-abcd".to_string())))
        );
    }

    /// Go ignores a zero `ControlTime` (`direct.go:1323`), so an update carries none for it.
    #[test]
    fn a_zero_control_time_is_none() {
        let control_time = |body: &str| {
            state_update_from_frame(body.as_bytes())
                .expect("a decodable frame")
                .control_time
                .map(|t| t.timestamp())
        };
        assert_eq!(control_time(r#"{"Seq": 1}"#), None);
        assert_eq!(
            control_time(r#"{"Seq": 1, "ControlTime": "0001-01-01T00:00:00Z"}"#),
            None
        );
        assert_eq!(
            control_time(r#"{"Seq": 1, "ControlTime": "2026-01-02T03:04:05Z"}"#),
            Some(1_767_323_045)
        );
    }

    /// Control sends `StableTailnetID` on the self node only (Go `tailcfg.Node`: "it is empty for
    /// peers"). A peer that carries one anyway, in a full `Peers` set or in `PeersChanged`, keeps
    /// it, as Go stores peer nodes as received (`control/controlclient/map.go`) and returns them
    /// whole from WhoIs. It does not become the self node's.
    #[test]
    fn peer_stable_tailnet_id_is_kept_as_sent() {
        let other = Some(crate::StableTailnetId("tailnet-other".to_string()));
        let full = state_update_from_frame(
            br#"{
                "Node": {"ID": 1, "StableID": "nself"},
                "Peers": [{"ID": 2, "StableID": "npeer", "StableTailnetID": "tailnet-other"}]
            }"#,
        )
        .expect("a decodable frame");
        assert_eq!(full.node.expect("self node").stable_tailnet_id, None);
        match full.peer_update {
            Some(PeerUpdate::Full(peers)) => {
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].stable_tailnet_id, other);
            }
            other => panic!("expected a full peer set, got {other:?}"),
        }

        let delta = state_update_from_frame(
            br#"{"PeersChanged": [{"ID": 2, "StableID": "npeer", "StableTailnetID": "tailnet-other"}]}"#,
        )
        .expect("a decodable frame");
        assert!(delta.node.is_none());
        match delta.peer_update {
            Some(PeerUpdate::Delta { upsert, .. }) => {
                assert_eq!(upsert.len(), 1);
                assert_eq!(upsert[0].stable_tailnet_id, other);
            }
            other => panic!("expected a delta, got {other:?}"),
        }
    }

    /// The log-upload bearer token of `log_upload_auth_frame`.
    const LOG_UPLOAD_TOKEN: &str = "super-secret-log-token";

    /// A frame whose self node carries the log-upload token (capability version 151) in `CapMap`,
    /// with `log-upload-auth` and `debug` in `Capabilities` too: Go
    /// `TestLogUploadAuthNotPublished`'s node. With `peers`, it is a full netmap with one peer that
    /// carries the attribute too (its own, which Go leaves alone).
    fn log_upload_auth_frame(token: &str, peers: bool) -> String {
        let peers = if peers {
            r#", "Peers": [{"ID": 8, "StableID": "npeer", "Addresses": ["192.0.2.8/32"],
                "CapMap": {"log-upload-auth": ["peer-own-value"]}}]"#
        } else {
            ""
        };
        format!(
            r#"{{"Node": {{"ID": 7, "StableID": "nself", "User": 1,
                "Addresses": ["192.0.2.7/32"],
                "Capabilities": ["log-upload-auth", "debug"],
                "CapMap": {{"log-upload-auth": ["{token}"], "debug": ["keep-me"]}}}}{peers}}}"#
        )
    }

    /// Go `ipn/ipnlocal/logauth_test.go:TestLogUploadAuthNotPublished`, at the boundary this port
    /// strips at (Go `setNetMapLocked` calls `stripLogUploadAuth` before anything observes the
    /// netmap; here no [`StateUpdate`] is built with the token). Through the live map poll, a full
    /// netmap and then a self-only frame that carries a refreshed token (control's rotation, Go's
    /// "concise netmap delta with just the self CapMap"):
    ///
    /// - the self node's cap map has no `log-upload-auth` and keeps `debug` with its value (Go
    ///   checks `CapMap`, `Capabilities` and `AllCaps`; the domain node has the cap map only);
    /// - the token is in neither the update's `Debug` output nor the wire trace, while the trace did
    ///   fire (the kept `debug` value is in it);
    /// - a peer's own `log-upload-auth` is not touched (Go strips the self node only).
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn log_upload_auth_is_stripped_before_any_state_update() {
        let refreshed = "refreshed-log-token";
        let buf = frame(&[
            &log_upload_auth_frame(LOG_UPLOAD_TOKEN, true),
            &log_upload_auth_frame(refreshed, false),
        ]);
        let updates: Vec<StateUpdate> = map_stream(&buf[..]).collect().await;
        assert_eq!(updates.len(), 2);

        for (name, update) in ["full netmap", "self-only rotation"].iter().zip(&updates) {
            let node = update.node.as_ref().expect("self node");
            assert!(
                !node.cap_map.contains_key(crate::NODE_ATTR_LOG_UPLOAD_AUTH),
                "{name}: self cap map still holds the token"
            );
            assert_eq!(
                node.cap_map.get("debug"),
                Some(&vec![r#""keep-me""#.to_string()]),
                "{name}: other caps are kept"
            );
            let debug = format!("{update:?}");
            assert!(!debug.contains(LOG_UPLOAD_TOKEN), "{name}: Debug");
            assert!(!debug.contains(refreshed), "{name}: Debug");
        }

        match &updates[0].peer_update {
            Some(PeerUpdate::Full(peers)) => assert_eq!(
                peers[0].cap_map.get(crate::NODE_ATTR_LOG_UPLOAD_AUTH),
                Some(&vec![r#""peer-own-value""#.to_string()])
            ),
            other => panic!("expected a full peer set, got {other:?}"),
        }

        assert!(logs_contain("keep-me"), "the wire trace fired");
        assert!(!logs_contain(LOG_UPLOAD_TOKEN));
        assert!(!logs_contain(refreshed));
    }

    /// Go `TestLogUploadAuthNotPublished`'s `Capabilities` check, on the wire node the trace
    /// prints: the traced self node's deprecated `Capabilities` list is exactly `["debug"]` and its
    /// `CapMap` keeps `debug` only, while the decoded original and a peer's own entry are untouched.
    #[test]
    #[allow(deprecated)] // the deprecated `Capabilities` list is what this checks.
    fn traced_self_node_drops_log_upload_auth_from_both_cap_lists() {
        let body = log_upload_auth_frame(LOG_UPLOAD_TOKEN, true);
        let map_response: MapResponse = serde_json::from_str(&body).expect("decodes");

        let traced = for_trace(&map_response);
        let node = traced.node.as_ref().expect("self node");
        assert_eq!(node.capabilities, ["debug"]);
        assert_eq!(node.cap_map.keys().collect::<Vec<_>>(), ["debug"]);

        let peer = &traced.peers.as_ref().expect("peers")[0];
        assert!(peer.cap_map.contains_key(crate::NODE_ATTR_LOG_UPLOAD_AUTH));

        let original = map_response.node.as_ref().expect("self node");
        assert_eq!(original.capabilities, ["log-upload-auth", "debug"]);
        assert!(
            original
                .cap_map
                .contains_key(crate::NODE_ATTR_LOG_UPLOAD_AUTH)
        );
    }

    /// A frame that fails to decode is logged without the value the decoder rejected. A
    /// `serde_json` error message quotes it, and here it is the log-upload token, sent as a bare
    /// string instead of the array `CapMap` values are. The error is still logged.
    #[test]
    #[tracing_test::traced_test]
    fn decode_error_log_omits_the_rejected_value() {
        for body in [
            format!(
                r#"{{"Node": {{"ID": 7, "CapMap": {{"log-upload-auth": "{LOG_UPLOAD_TOKEN}"}}}}}}"#
            ),
            format!(r#"{{"Node": {{"ID": 7, "Capabilities": "{LOG_UPLOAD_TOKEN}"}}}}"#),
        ] {
            assert!(state_update_from_frame(body.as_bytes()).is_none(), "{body}");
        }
        assert!(logs_contain("deserializing netmap"));
        assert!(!logs_contain(LOG_UPLOAD_TOKEN));
    }

    /// The subtle fallthrough edge: an empty `"Peers": []` co-present with a delta must produce a
    /// `Delta`, NOT `None` and NOT `Full`. Go ignores `PeersChanged`/`PeersRemoved` only when `Peers`
    /// is NON-empty; when `Peers` is empty the delta fields are honored. A future refactor that
    /// short-circuited `[]`→`None` before checking the delta fields would pass the other two tests
    /// but silently drop the delta (a netmap-staleness regression) — this pins that it doesn't.
    #[tokio::test]
    async fn empty_peers_with_delta_is_delta_not_noop() {
        let buf = frame(&[r#"{ "Seq": 11, "Peers": [], "PeersRemoved": [42] }"#]);
        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream.next().await.expect("one update");
        match update.peer_update {
            Some(PeerUpdate::Delta { remove, upsert }) => {
                assert_eq!(
                    remove.len(),
                    1,
                    "the PeersRemoved entry is honored as a delta removal"
                );
                assert!(upsert.is_empty(), "no PeersChanged ⇒ no upserts");
            }
            other => {
                panic!("empty Peers + PeersRemoved must be Delta (delta honored), got {other:?}")
            }
        }
    }

    /// Cross-implementation interop KAT: a zstd frame produced by a FOREIGN encoder (the reference
    /// `zstd` CLI v1.5.7, `zstd -c -19`) must decode to the original JSON and drive a `StateUpdate`.
    /// This is the property that actually matters in production — control (Go's `klauspost/compress`
    /// zstd encoder) frames each `MapResponse`, and we must decode *its* output, not just frames our
    /// own test encoder round-trips. A foreign-encoder vector proves real interop. Embedded as a
    /// const so the test is hermetic (no CLI needed at test time).
    #[tokio::test]
    async fn decodes_foreign_zstd_frame_interop_kat() {
        // zstd frame for {"MapSessionHandle":"sess-golden","Seq":7}
        // produced by the reference zstd CLI v1.5.7 (`zstd -c -19`) — a FOREIGN encoder, 55 bytes.
        const GOLDEN_ZSTD_FRAME: &[u8] = &[
            0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x68, 0x51, 0x01, 0x00, 0x7b, 0x22, 0x4d, 0x61, 0x70,
            0x53, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x48, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x22,
            0x3a, 0x22, 0x73, 0x65, 0x73, 0x73, 0x2d, 0x67, 0x6f, 0x6c, 0x64, 0x65, 0x6e, 0x22,
            0x2c, 0x22, 0x53, 0x65, 0x71, 0x22, 0x3a, 0x37, 0x7d, 0xaf, 0xf4, 0x50, 0x88,
        ];

        // Sanity: the embedded vector is a real zstd frame (magic), produced by a different encoder
        // than the tests' own (`zrip::compress`). It carries a content checksum, which is verified.
        assert_eq!(&GOLDEN_ZSTD_FRAME[..4], &ZSTD_MAGIC);

        // Length-prefix it as control would on the wire, then feed it through the reader.
        let mut buf = (GOLDEN_ZSTD_FRAME.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(GOLDEN_ZSTD_FRAME);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream
            .next()
            .await
            .expect("one update from the foreign zstd frame");
        assert_eq!(update.session_handle.as_deref(), Some("sess-golden"));
        assert_eq!(update.seq, 7);
    }

    /// Graceful degradation: a control plane that ignores our `Compress = "zstd"` request and replies
    /// with an uncompressed (plain-JSON) frame must STILL decode — `decompress_frame` recognizes the
    /// absence of the zstd magic and parses the body verbatim. Without this tolerance such a control
    /// plane would wedge the poll (every frame failing to "decompress"). Costs nothing on the wire:
    /// our request is byte-identical either way.
    #[tokio::test]
    async fn decodes_uncompressed_frame_when_control_ignores_compress() {
        let buf = frame_uncompressed(&[r#"{"MapSessionHandle":"sess-plain","Seq":3}"#]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream
            .next()
            .await
            .expect("uncompressed frame must still decode");
        assert_eq!(update.session_handle.as_deref(), Some("sess-plain"));
        assert_eq!(update.seq, 3);
    }

    /// A round-trip through our own `frame()` helper (which now zstd-compresses, like control) must
    /// decode — the baseline that every other content test in this module implicitly relies on, made
    /// explicit. Pairs with the foreign-encoder KAT above (encode-side ⊕ decode-side coverage).
    #[tokio::test]
    async fn decodes_self_compressed_zstd_frame() {
        let buf = frame(&[r#"{"MapSessionHandle":"sess-self","Seq":9}"#]);
        // The helper really did compress (zstd magic present after the 4-byte length prefix).
        assert_eq!(&buf[4..8], &ZSTD_MAGIC);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream
            .next()
            .await
            .expect("self-compressed frame must decode");
        assert_eq!(update.session_handle.as_deref(), Some("sess-self"));
        assert_eq!(update.seq, 9);
    }

    /// Zip-bomb guard: a frame that says it decompresses to more than `MAX_DECODED_NETMAP` is refused
    /// from its header, before a byte is reserved for it (`zstd_output_limit_without_content_size`
    /// covers frames that do not say). The on-wire `MAX_NETMAP_FRAME` cannot give this protection.
    #[tokio::test]
    async fn rejects_zstd_bomb_exceeding_decoded_bound() {
        // Go's limits (`control/controlclient/direct.go:1474,1479`).
        const { assert!(MAX_NETMAP_FRAME == 256 << 20 && MAX_DECODED_NETMAP == 1 << 30) };

        // Frame header: an 8-byte content size and a 1 MiB window; then one raw block of `{}`.
        let mut bomb = ZSTD_MAGIC.to_vec();
        bomb.extend_from_slice(&[0b1100_0000, 10 << 3]);
        bomb.extend_from_slice(&(MAX_DECODED_NETMAP + 1).to_le_bytes());
        bomb.extend_from_slice(&[(2 << 3) | 0b001, 0, 0]);
        bomb.extend_from_slice(b"{}");
        let header = zrip::frame::header::parse_frame_header(&bomb).expect("bomb header");
        assert_eq!(header.frame_content_size, Some(MAX_DECODED_NETMAP + 1));
        assert_eq!(decompress(&bomb).map(|d| d.len()), None);

        let mut buf = (bomb.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&bomb);
        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        assert!(
            stream.next().await.is_none(),
            "a frame decompressing past MAX_DECODED_NETMAP must end the stream, not allocate it"
        );
    }

    /// A length that no body follows makes the client allocate a part of it only.
    #[tokio::test]
    async fn a_body_is_allocated_as_it_arrives() {
        use core::{
            pin::Pin,
            task::{Context, Poll},
        };

        /// Gives `left` bytes, then ends. Keeps the largest buffer it was asked to fill.
        struct Body {
            left: usize,
            asked: usize,
        }
        impl AsyncRead for Body {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ::tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.asked = self.asked.max(buf.remaining());
                let count = self.left.min(buf.remaining());
                buf.initialize_unfilled_to(count).fill(b'x');
                buf.advance(count);
                self.left -= count;
                Poll::Ready(Ok(()))
            }
        }

        let max = MAX_NETMAP_FRAME as usize;
        for left in [0, 1_000_000] {
            let mut body = Body { left, asked: 0 };
            assert!(
                read_body(&mut body, max, None)
                    .await
                    .map_or(true, |b| b.is_none())
            );
            assert!(
                body.asked <= 2 * left.max(64 << 10),
                "{} for {left}",
                body.asked
            );
        }
        let mut whole = Body {
            left: 1_000_000,
            asked: 0,
        };
        let body = read_body(&mut whole, 1_000_000, None)
            .await
            .unwrap()
            .unwrap();
        assert!(body.len() == 1_000_000 && body.iter().all(|b| *b == b'x'));
    }

    /// A map past 16 MiB on the wire, or past 64 MiB decompressed, is one Go takes. Refusing it would
    /// end every poll at the same frame.
    #[tokio::test]
    async fn accepts_a_map_as_large_as_go_does() {
        let body = |pad: usize| {
            let filler = "a".repeat(pad << 20);
            alloc::format!(r#"{{"Pad":"{filler}","Seq":5}}"#)
        };
        for buf in [frame_uncompressed(&[&body(17)]), frame(&[&body(65)])] {
            let mut stream = core::pin::pin!(map_stream(&buf[..]));
            assert_eq!(stream.next().await.map(|update| update.seq), Some(5));
        }
    }

    /// A frame with a rule that Go refuses clears the filter, whatever its other rules allow.
    #[test]
    fn a_refused_rule_clears_the_filter() {
        let good = r#"{"SrcIPs": ["*"],
            "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}],
            "CapGrant": [{"Dsts": ["0.0.0.0/0"], "CapMap": {"example.com/cap": null}}]}"#;
        let refused = r#"{"SrcIPs": ["10.0.0.0"], "SrcBits": [8],
            "DstPorts": [{"IP": "*", "Ports": {"First": 22, "Last": 22}}]}"#;
        let filter = |json: String| {
            let update = state_update_from_frame(json.as_bytes()).expect("decodes");
            let (base, named) = update.packetfilter.expect("a filter");
            let rules = named.into_values().flatten().map(|rules| rules.len());
            let rules = rules.sum::<usize>() + base.map_or(0, |rules: pf::Ruleset| rules.len());
            (rules, update.cap_grants.expect("a filter").len())
        };
        assert_eq!(filter(format!(r#"{{"PacketFilter": [{good}]}}"#)), (1, 1));
        assert_eq!(
            filter(format!(r#"{{"PacketFilter": [{good}, {refused}]}}"#)),
            (0, 0)
        );
        let named = format!(r#"{{"PacketFilters": {{"a": [{good}], "b": [{refused}]}}}}"#);
        assert_eq!(filter(named), (0, 0));
    }

    /// Go's `encoding/json` reads bytes that are not UTF-8, and half a surrogate pair, as U+FFFD.
    #[tokio::test]
    async fn text_that_is_not_unicode_is_repaired_like_go() {
        let repaired = |json: &[u8]| {
            String::from_utf8(repair_text(json.to_vec(), MAX_DECODED_NETMAP).unwrap()).unwrap()
        };
        for (sent, want) in [
            (&br#"plain \n \" \\ \u0026"#[..], r#"plain \n \" \\ \u0026"#),
            (br"\ud83d\ude00", r"\ud83d\ude00"),
            (br"\ud800", r"\ufffd"),
            (br"\uDC00x", r"\ufffdx"),
            (br"\ud800\ud83d\ude00", r"\ufffd\ud83d\ude00"),
            (br"\ud800\n", r"\ufffd\n"),
            // A backslash, then the text "ud800".
            (br"\\ud800", r"\\ud800"),
            (br"\", r"\"),
            (br"\ud8", r"\ud8"),
            (b"a\xffb", "a\u{fffd}b"),
            // One for each byte, also for a sequence that is cut short.
            (b"a\xe0\xa0b", "a\u{fffd}\u{fffd}b"),
            (b"a\xf0\x90\x80b", "a\u{fffd}\u{fffd}\u{fffd}b"),
        ] {
            assert_eq!(repaired(sent), want);
        }

        // Valid text is not copied.
        let valid = "a\u{e9}\\ud800".as_bytes().to_vec();
        let at = valid.as_ptr();
        let same = repair_text(valid, MAX_DECODED_NETMAP).unwrap();
        assert_eq!(same.as_ptr(), at);

        let mut decoder = NetmapFrameDecoder::default();
        let update = decoder.state_update(b"{\"MapSessionHandle\":\"a\\ud800\xff\"}");
        assert_eq!(
            update.expect("decodes").session_handle.as_deref(),
            Some("a\u{fffd}\u{fffd}")
        );
    }

    /// A zstd frame holding ONE compressed block of `sequences` sequences, hand-assembled because no
    /// conforming encoder will emit a block this dense. Each sequence is one literal `a` followed by
    /// a 65539-byte match at offset 1, so the block decompresses to `sequences * 65540` bytes of `a`
    /// from two bytes of bitstream per sequence.
    ///
    /// The literals are RLE (one `a` byte for all of them), or raw (`sequences` bytes of `a` in the
    /// block) when `raw_literals` is set. Decoders have differed on whether zstd's 128 KiB block
    /// limit applies to a raw-literals block's output (see
    /// `zstd_block_cannot_expand_past_the_decoded_bound`).
    fn one_block_frame(sequences: u16, raw_literals: bool) -> Vec<u8> {
        // The two-byte forms of the literals header and the sequence count top out here.
        assert!((1..4096).contains(&sequences));

        let mut block = Vec::new();
        // Literals section header (RFC 8878 3.1.1.3.1.1): the type in the low two bits (raw 0,
        // RLE 1), then the regenerated size, in one byte up to 31 or two bytes up to 4095.
        let literals_type = if raw_literals { 0b00 } else { 0b01 };
        if sequences < 32 {
            block.push((sequences as u8) << 3 | literals_type);
        } else {
            block.push(((sequences & 0xf) as u8) << 4 | 0b0100 | literals_type);
            block.push((sequences >> 4) as u8);
        }
        if raw_literals {
            block.resize(block.len() + usize::from(sequences), b'a');
        } else {
            block.push(b'a');
        }
        // Sequences section: the count, in one byte below 128 or two bytes below 0x7f00.
        if sequences < 128 {
            block.push(sequences as u8);
        } else {
            block.push((sequences >> 8) as u8 | 0x80);
            block.push(sequences as u8);
        }
        // All three tables in RLE mode: literals-length code 1 (one literal), offset code 0
        // (repeat the last offset, initially 1), and match-length code 52 (65539 plus 16 extra
        // bits).
        block.extend_from_slice(&[0b0101_0100, 1, 0, 52]);
        // The bitstream: RLE tables carry no state bits, so each sequence is just its 16 zero
        // match-length extra bits. It is read backwards from a final byte holding the end mark.
        block.resize(block.len() + 2 * usize::from(sequences), 0);
        block.push(1);

        let mut frame = ZSTD_MAGIC.to_vec();
        // Frame header: no content size, no checksum, no dictionary; then a 1 MiB window, so the
        // block size limit is the format's own 128 KiB rather than a smaller window.
        frame.extend_from_slice(&[0x00, 10 << 3]);
        // Block header: last block, compressed, and the block's size.
        let header = (block.len() as u32) << 3 | 0b101;
        frame.extend_from_slice(&header.to_le_bytes()[..3]);
        frame.extend_from_slice(&block);
        frame
    }

    /// The per-block half of the zip-bomb guard (RUSTSEC-2026-0344, in the previous decoder). zstd
    /// caps what one block may decompress to at 128 KiB (RFC 8878 `Block_Maximum_Size`), and C
    /// zstd's one-shot decoder enforces it, with 32 bytes of slack, on a block whose literals it
    /// places in the output buffer, as it does RLE literals. A decoder that expands a whole block
    /// before checking any limit lets a frame under 128 KB ask for gigabytes. The largest frame
    /// here decodes to about 2 MB, far inside `MAX_DECODED_NETMAP`, so only the block limit can
    /// refuse it.
    #[test]
    fn rejects_zstd_block_decompressing_past_the_block_limit() {
        // One sequence stays inside the limit and decodes, so the frames built here are well-formed
        // and the refusals below are the limit's doing.
        let decoded = decompress(&one_block_frame(1, false)).expect("a block inside the limit");
        assert_eq!(decoded.len(), 65_540);
        assert!(decoded.iter().all(|&byte| byte == b'a'));

        // Three sequences are the first step past the limit and its slack: 196,620 bytes against
        // 131,104. (Two, 131,080 bytes, fall inside the slack, which C zstd 1.5.7 allows too.)
        assert_eq!(
            decompress(&one_block_frame(3, false)).map(|d| d.len()),
            None
        );

        let bomb = one_block_frame(31, false);
        assert!(bomb.len() < 100);
        assert_eq!(decompress(&bomb).map(|d| d.len()), None);
    }

    /// The decoded-size bound holds inside a single compressed block. C zstd's one-shot decoder
    /// before 1.6.0 left raw literals in the block when at least 32 bytes followed them, and then
    /// let the block's sequences fill the whole output buffer, past the 128 KiB block limit; zrip
    /// did the same from 0.8.17 to 0.8.26. Since 0.8.27 zrip bounds every block's output, as C
    /// zstd 1.6.0 does, so the block limit refuses such a block too. A frame of about 3 KB here
    /// asks one block for about 72 MB, and must be refused before it is written, whichever limit
    /// does it.
    #[test]
    fn zstd_block_cannot_expand_past_the_decoded_bound() {
        // One sequence stays inside the block limit and decodes, so the frames built here are
        // well-formed and the refusals below are the limits' doing.
        let decoded = decompress(&one_block_frame(1, true)).expect("a raw-literals block");
        assert_eq!(decoded.len(), 65_540);
        assert!(decoded.iter().all(|&byte| byte == b'a'));

        // A raw-literals block eight times the block limit (16 sequences, 1,048,640 bytes).
        assert_eq!(
            decompress(&one_block_frame(16, true)).map(|d| d.len()),
            None
        );

        let bomb = one_block_frame(1100, true);
        assert!(bomb.len() < 4096, "a tiny frame on the wire");
        assert_eq!(decompress(&bomb).map(|d| d.len()), None);
        // Inside `MAX_DECODED_NETMAP`, so again with a limit below what the block asks for.
        const LIMIT: u64 = 64 << 20;
        const { assert!(1100 * 65_540 > LIMIT) };
        assert_eq!(decompress_within(&bomb, LIMIT).map(|d| d.len()), None);
    }

    /// [`decompress_frame`] with a fresh zstd context.
    fn decompress(frame: &[u8]) -> Option<Vec<u8>> {
        decompress_frame(&mut zrip::DecompressContext::new(), frame)
    }

    /// [`decompress`] with another limit than `MAX_DECODED_NETMAP`, which no test can fill.
    fn decompress_within(frame: &[u8], max: u64) -> Option<Vec<u8>> {
        decompress_frame_within(&mut zrip::DecompressContext::new(), frame, max)
    }

    /// A zstd frame without a content size, holding RLE blocks of `b'a'` that add up to `len`.
    fn rle_frame(len: usize) -> Vec<u8> {
        const BLOCK: usize = 128 * 1024;
        let mut frame = ZSTD_MAGIC.to_vec();
        // Frame header: no content size, no checksum, no dictionary; then a 1 MiB window.
        frame.extend_from_slice(&[0x00, 10 << 3]);
        let mut left = len;
        while left > 0 {
            let size = left.min(BLOCK);
            left -= size;
            // Block header: RLE, its regenerated size, and the last-block bit; then the byte.
            let header = (size as u32) << 3 | 0b010 | u32::from(left == 0);
            frame.extend_from_slice(&header.to_le_bytes()[..3]);
            frame.push(b'a');
        }
        frame
    }

    /// The decoded-size bound holds for a frame that does not declare its content size, where the
    /// decoder only learns the size block by block: exactly the limit decodes, and one more byte ends
    /// the stream.
    #[test]
    fn zstd_output_limit_without_content_size() {
        let max = 4 << 20;
        let within = |frame: &[u8]| decompress_within(frame, max as u64).map(|d| d.len());
        let at_limit = rle_frame(max);
        assert!(at_limit.len() < 4096, "a tiny frame on the wire");
        assert_eq!(within(&at_limit), Some(max));
        assert_eq!(within(&rle_frame(max + 1)), None);
    }

    /// The limit holds for the text after its repair too, compressed or not: exactly the limit is
    /// taken, and one more byte ends the stream.
    #[test]
    fn repaired_text_has_the_limit_of_the_decompressed_text() {
        let text = b"a\xff\xffb";
        let mut frame = ZSTD_MAGIC.to_vec();
        // No content size, a 1 MiB window; then the last block, stored raw.
        frame.extend_from_slice(&[0x00, 10 << 3]);
        frame.extend_from_slice(&((text.len() as u32) << 3 | 1).to_le_bytes()[..3]);
        frame.extend_from_slice(text);
        for sent in [&frame[..], text] {
            let repaired = "a\u{fffd}\u{fffd}b".as_bytes();
            assert_eq!(decompress_within(sent, 8).as_deref(), Some(repaired));
            assert_eq!(decompress_within(sent, 7), None);
        }
    }

    /// A frame whose content checksum does not match its content ends the stream, as in Go
    /// (`klauspost/compress` verifies the checksum by default).
    #[test]
    fn rejects_zstd_frame_with_bad_checksum() {
        let mut frame = raw_block_frame(10 << 3);
        // Set the checksum flag in the frame header descriptor and append a wrong checksum.
        frame[ZSTD_MAGIC.len()] |= 0x04;
        frame.extend_from_slice(&[0; 4]);
        assert_eq!(decompress(&frame), None);
    }

    /// A zstd frame of one 3-byte raw block behind the given `Window_Descriptor` byte (RFC 8878:
    /// the top five bits are the exponent over 1 KiB, the low three add eighths of that).
    fn raw_block_frame(window_descriptor: u8) -> Vec<u8> {
        let mut frame = ZSTD_MAGIC.to_vec();
        // Frame header: no content size, no checksum, no dictionary; then the window.
        frame.extend_from_slice(&[0x00, window_descriptor]);
        // Block header: last block, raw, 3 bytes; then the block.
        frame.extend_from_slice(&[(3 << 3) | 0b001, 0, 0]);
        frame.extend_from_slice(b"abc");
        frame
    }

    /// The declared-window limit is Go's, not the decoder's default. Go's client decodes a map-poll
    /// frame under `klauspost/compress`'s `zstd.MaxWindowSize` of 512 MiB and fails one above it
    /// with `ErrWindowSizeExceeded`. zrip's one-shot decoder has no window cap of its own, so
    /// `decompress_frame` checks [`MAX_ZSTD_WINDOW`] itself.
    #[test]
    fn zstd_window_limit_matches_go() {
        // 256 MiB is past ruzstd's old default and zrip's streaming cap, and inside Go's limit;
        // 512 MiB is Go's limit exactly.
        for (log2, descriptor) in [(28, 18 << 3), (29, 19 << 3)] {
            assert_eq!(
                decompress(&raw_block_frame(descriptor)).as_deref(),
                Some(&b"abc"[..]),
                "a 2^{log2}-byte window is inside the limit and must decode"
            );
        }
        assert_eq!(MAX_ZSTD_WINDOW, 1 << 29);

        // One eighth past the limit (576 MiB) is the next window the format can express, and 1 TiB
        // is the kind of header a hostile frame would carry.
        for descriptor in [(19 << 3) | 1, 30 << 3] {
            assert_eq!(
                decompress(&raw_block_frame(descriptor)),
                None,
                "a window past Go's 512 MiB limit must end the stream"
            );
        }
    }

    /// Accept-side of the decoded-size bound: a frame that decompresses to a LARGE but in-bounds body
    /// (here ~1 MiB of valid JSON, well under the cap) must be accepted, not rejected. This
    /// pins that the `take(MAX + 1)` + `len > MAX` guard does not have an off-by-one that would
    /// wrongly reject a legitimately large netmap (the silent-regression-on-big-tailnets hazard). The
    /// body is real JSON padded with an ignored field so it both decompresses big AND deserializes.
    #[tokio::test]
    async fn accepts_large_in_bounds_decoded_frame() {
        // ~1 MiB of filler in an unknown field (serde ignores it), plus the fields we assert on.
        let filler = "a".repeat(1024 * 1024);
        let body = alloc::format!(r#"{{"Pad":"{filler}","MapSessionHandle":"sess-big","Seq":5}}"#);
        let buf = frame(&[&body]);
        // Sanity: the decompressed body really is ~1 MiB (far above a keep-alive, far below the cap).
        assert!(body.len() as u64 > 1_000_000 && (body.len() as u64) < MAX_DECODED_NETMAP);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream
            .next()
            .await
            .expect("a large in-bounds frame must be accepted");
        assert_eq!(update.session_handle.as_deref(), Some("sess-big"));
        assert_eq!(update.seq, 5);
    }

    /// A bad frame in the MIDDLE of a stream must end the stream cleanly after the earlier good frames
    /// were delivered — not panic, and not retroactively drop the good frames. Proves the per-frame
    /// failure recovery is uniform regardless of position (first good frame yields a `StateUpdate`,
    /// the following malformed frame ends the stream).
    #[tokio::test]
    async fn good_frame_then_malformed_ends_stream_after_first() {
        // Frame 1: a valid (zstd-compressed) substantive response. Frame 2: zstd magic + junk.
        let mut buf = frame(&[r#"{"MapSessionHandle":"sess-1","Seq":1}"#]);
        let mut bad = ZSTD_MAGIC.to_vec();
        bad.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x00]);
        buf.extend_from_slice(&(bad.len() as u32).to_le_bytes());
        buf.extend_from_slice(&bad);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let first = stream
            .next()
            .await
            .expect("the first good frame must be delivered");
        assert_eq!(first.seq, 1);
        assert!(
            stream.next().await.is_none(),
            "the malformed second frame must end the stream after the first was delivered"
        );
    }

    /// A frame that decompresses but is not a `MapResponse` ends the stream too, as the live poll
    /// does: a later good frame is not delivered.
    #[tokio::test]
    async fn good_frame_then_invalid_json_ends_stream_after_first() {
        let buf = frame(&[
            r#"{"MapSessionHandle":"sess-1","Seq":1}"#,
            "not json",
            r#"{"Seq":2}"#,
        ]);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        assert_eq!(stream.next().await.map(|u| u.seq), Some(1));
        assert!(
            stream.next().await.is_none(),
            "the invalid frame ends the stream before the third frame"
        );
    }

    /// A frame that begins with the zstd magic but is then truncated/garbage must end the stream
    /// (`None`) — a decode error is treated as a torn connection (reconnect), never a panic or hang.
    #[tokio::test]
    async fn rejects_malformed_zstd_frame() {
        // zstd magic followed by junk that is not a valid frame body.
        let mut body = ZSTD_MAGIC.to_vec();
        body.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x00]);

        let mut buf = (body.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&body);

        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        assert!(
            stream.next().await.is_none(),
            "a malformed zstd frame must end the stream cleanly"
        );
    }

    /// Control backpressure (`MapResponse.Debug.SleepSeconds`) must pause before delivering the
    /// non-keepalive frame (Go `control/controlclient/map.go:168-172`, `direct.go:1415-1419`,
    /// `1697-1714`).
    #[tokio::test(start_paused = true)]
    async fn debug_sleep_seconds_pauses_before_delivering_frame() {
        let buf = frame(&[r#"{"Seq":1,"Debug":{"SleepSeconds":12.5}}"#]);
        let start = tokio::time::Instant::now();
        let mut stream = core::pin::pin!(map_stream(&buf[..]));
        let update = stream
            .next()
            .await
            .expect("frame must be delivered after the requested sleep");
        assert_eq!(update.seq, 1);
        assert_eq!(start.elapsed(), core::time::Duration::from_millis(12_500));
    }

    /// A `Debug.SleepSeconds` above Go's 5-minute ceiling (`const maxSleep = 5 * time.Minute`,
    /// `control/controlclient/direct.go:1698`) must clamp to 5 minutes and periodically rearm the
    /// 120s `MapPollWatchdog` so a long backpressure pause does not trigger a false watchdog kill.
    #[tokio::test(start_paused = true)]
    async fn debug_sleep_seconds_caps_at_five_minutes_and_keeps_watchdog_alive() {
        let buf = frame(&[r#"{"Seq":2,"Debug":{"SleepSeconds":900}}"#]);
        let (connected_tx, _connected_rx) = tokio::sync::watch::channel(Default::default());
        let watchdog = MapPollWatchdog::new(connected_tx);
        let start = tokio::time::Instant::now();
        let mut stream = core::pin::pin!(map_stream_with_watchdog(&buf[..], watchdog.clone()));

        // Poll the stream alongside the watchdog deadline the way `Client`'s run loop does:
        // if `stream` fails to rearm the watchdog before 120s, the deadline branch fires first.
        let mut deadline = Box::pin(tokio::time::sleep_until(watchdog.deadline()));
        let frame = core::future::poll_fn(|cx| {
            let current = watchdog.deadline();
            if deadline.deadline() != current {
                deadline.as_mut().reset(current);
            }
            assert!(
                deadline.as_mut().poll(cx).is_pending(),
                "watchdog must not expire during a server-requested Debug.SleepSeconds pause"
            );
            stream.as_mut().poll_next(cx)
        })
        .await
        .expect("stream must yield the frame")
        .expect("frame must succeed");

        assert_eq!(start.elapsed(), core::time::Duration::from_secs(5 * 60));
        let update = state_update_from_frame(&frame.json).expect("decodable MapResponse");
        assert_eq!(update.seq, 2);
    }

    /// Keep-alive frames skip `HandleNonKeepAliveMapResponse` (Go `direct.go:1340-1343`) and
    /// zero/omitted `SleepSeconds` do not sleep (`direct.go:1415`).
    #[tokio::test(start_paused = true)]
    async fn debug_sleep_seconds_ignored_on_keepalive_and_zero() {
        let buf = frame(&[
            r#"{"KeepAlive":true,"Debug":{"SleepSeconds":30}}"#,
            r#"{"Seq":3,"Debug":{"SleepSeconds":0}}"#,
            r#"{"Seq":4,"Debug":{}}"#,
        ]);
        let start = tokio::time::Instant::now();
        let mut stream = core::pin::pin!(map_stream(&buf[..]));

        let ka = stream.next().await.expect("keepalive frame");
        assert!(ka.keep_alive);
        let zero = stream.next().await.expect("zero-sleep frame");
        assert_eq!(zero.seq, 3);
        let empty = stream.next().await.expect("empty-debug frame");
        assert_eq!(empty.seq, 4);
        assert_eq!(start.elapsed(), core::time::Duration::ZERO);
    }

    #[test]
    fn debug_sleep_duration_bounds_and_edge_cases() {
        assert_eq!(debug_sleep_duration(br#"{"Seq":1}"#), None);
        assert_eq!(
            debug_sleep_duration(br#"{"Seq":1,"Debug":{"SleepSeconds":0}}"#),
            None
        );
        assert_eq!(
            debug_sleep_duration(br#"{"Seq":1,"Debug":{"SleepSeconds":-5}}"#),
            None
        );
        assert_eq!(
            debug_sleep_duration(br#"{"KeepAlive":true,"Debug":{"SleepSeconds":10}}"#),
            None
        );
        assert_eq!(
            debug_sleep_duration(br#"{"Seq":1,"Debug":{"SleepSeconds":2.5}}"#),
            Some((core::time::Duration::from_millis(2_500), false))
        );
        assert_eq!(
            debug_sleep_duration(br#"{"Seq":1,"Debug":{"SleepSeconds":300}}"#),
            Some((MAX_DEBUG_SLEEP, false))
        );
        assert_eq!(
            debug_sleep_duration(br#"{"Seq":1,"Debug":{"SleepSeconds":301}}"#),
            Some((MAX_DEBUG_SLEEP, true))
        );
        assert_eq!(
            debug_sleep_duration(br#"{"Seq":1,"Debug":{"SleepSeconds":1e300}}"#),
            Some((MAX_DEBUG_SLEEP, true))
        );
        assert_eq!(
            debug_sleep_duration(br#"{"Seq":1,"Debug":{"SleepSeconds":null}}"#),
            None
        );
        assert_eq!(debug_sleep_duration(b"not json"), None);
    }

    /// The watchdog deadline runs from the previous delivered response. A sleep that starts when
    /// that response is already 100s old must rearm at once, not after its first 60s chunk, or the
    /// run loop's 120s watchdog kills a poll that is sleeping on control's own instruction.
    #[tokio::test(start_paused = true)]
    async fn debug_sleep_rearms_watchdog_before_first_chunk() {
        let buf = frame(&[r#"{"Seq":5,"Debug":{"SleepSeconds":90}}"#]);
        let (connected_tx, _connected_rx) = tokio::sync::watch::channel(Default::default());
        let watchdog = MapPollWatchdog::new(connected_tx);
        // The last response was 100s ago when this frame arrives.
        tokio::time::advance(core::time::Duration::from_secs(100)).await;
        let start = tokio::time::Instant::now();
        let mut stream = core::pin::pin!(map_stream_with_watchdog(&buf[..], watchdog.clone()));

        let mut deadline = Box::pin(tokio::time::sleep_until(watchdog.deadline()));
        let frame = core::future::poll_fn(|cx| {
            let polled = stream.as_mut().poll_next(cx);
            let current = watchdog.deadline();
            if deadline.deadline() != current {
                deadline.as_mut().reset(current);
            }
            assert!(
                deadline.as_mut().poll(cx).is_pending(),
                "watchdog must not expire while sleeping on Debug.SleepSeconds"
            );
            polled
        })
        .await
        .expect("stream must yield the frame")
        .expect("frame must succeed");

        assert_eq!(start.elapsed(), core::time::Duration::from_secs(90));
        let update = state_update_from_frame(&frame.json).expect("decodable MapResponse");
        assert_eq!(update.seq, 5);
    }

    /// Go ignores a negative `SleepSeconds` (`direct.go:1415`). It must not fail the decode of the
    /// whole frame, which would end the poll and reconnect.
    #[test]
    fn negative_debug_sleep_does_not_reject_the_frame() {
        let update = state_update_from_frame(br#"{"Seq":7,"Debug":{"SleepSeconds":-5}}"#)
            .expect("a negative SleepSeconds decodes");
        assert_eq!(update.seq, 7);
    }
}

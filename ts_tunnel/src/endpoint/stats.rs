//! What the endpoint counts per peer: wireguard-go's `rxBytes`, `txBytes` and
//! `lastHandshakeNano` (`device/peer.go:42-44`), which Tailscale reports as `PeerStatus.RxBytes`,
//! `TxBytes` and `LastHandshake`.
//!
//! The endpoint runs under `&mut self`, so these are plain fields of the peer: a packet costs its
//! length and an addition.

use std::time::SystemTime;

use ts_keys::NodePublicKey;
use ts_packet::PacketMut;

use super::{Endpoint, PeerId, TimerKind};
use crate::messages::MIN_MESSAGE_SIZE;

/// The headroom wireguard-go keeps in front of each message it sends and counts with it
/// (`MessageEncapsulatingTransportSize`, `device/noise-protocol.go:74`; `SendBuffers` sums whole
/// buffers, `device/peer.go:268-275`). Added here so both report the same number for the same
/// packets.
const SEND_HEADROOM: u64 = 8;

/// A peer's byte counts and last handshake, as wireguard-go counts them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerStats {
    /// Bytes received: every handshake message that was accepted and every transport message that
    /// authenticated, keepalives included, at its size on the wire
    /// (`device/receive.go:367,403,503,556`).
    pub rx_bytes: u64,
    /// Bytes sent: every message handed over for the peer except a cookie reply, at its size on the
    /// wire plus the 8 bytes of headroom wireguard-go counts with each (`device/peer.go:268-275`).
    pub tx_bytes: u64,
    /// When the last handshake completed, on the wall clock (`timersHandshakeComplete`,
    /// `device/timers.go:205-212`): for the initiator when the response arrives, for the responder
    /// when the first packet on the new keypair does.
    pub last_handshake: Option<SystemTime>,
}

impl PeerStats {
    /// Count messages that go out to the peer.
    pub(super) fn sent(&mut self, packets: &[PacketMut]) {
        self.tx_bytes += packets
            .iter()
            .map(|packet| packet.len() as u64 + SEND_HEADROOM)
            .sum::<u64>();
    }

    /// Count an accepted handshake message of `len` bytes.
    pub(super) fn received_handshake(&mut self, len: usize) {
        self.rx_bytes += len as u64;
    }

    /// Count transport messages by the plaintexts, padding included, that authenticated.
    pub(super) fn received(&mut self, plaintexts: &[PacketMut]) {
        self.rx_bytes += plaintexts
            .iter()
            .map(|packet| (packet.len() + MIN_MESSAGE_SIZE) as u64)
            .sum::<u64>();
    }
}

impl Endpoint {
    /// The counts of every active peer, with its id and node key.
    ///
    /// A peer is active from its first handshake message until 540 s pass with no new keypair. That
    /// is how long a peer exists in wireguard-go under Tailscale, which creates it on first use
    /// (`device/device.go:615-640`) and removes it once its keys are zeroed
    /// (`device/timers.go:134-146`). Its counts start at zero each time it becomes active, and also
    /// after [`remove_peer`](Self::remove_peer) or a change of its node key or PSK.
    pub fn peer_stats(&self) -> impl Iterator<Item = (PeerId, NodePublicKey, PeerStats)> + '_ {
        self.peers
            .iter()
            .filter(|(_, peer)| peer.timers.is_pending(TimerKind::ZeroKeyMaterial))
            .map(|(&id, peer)| (id, peer.config.key, peer.stats))
    }
}

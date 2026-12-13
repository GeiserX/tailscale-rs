use core::fmt::{Debug, Formatter};

use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned,
    byteorder::little_endian::{U32, U64},
};

#[repr(transparent)]
#[derive(
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Copy,
    Clone,
    FromBytes,
    IntoBytes,
    Immutable,
    KnownLayout,
    Unaligned,
    Hash,
)]
pub struct SessionId(U32);

impl SessionId {
    pub fn random() -> Self {
        let v: u32 = rand::random();
        SessionId(v.into())
    }
}

impl From<u32> for SessionId {
    fn from(v: u32) -> Self {
        SessionId(v.into())
    }
}

impl From<SessionId> for u32 {
    fn from(v: SessionId) -> Self {
        v.0.into()
    }
}

#[repr(u8)]
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
pub enum MessageType {
    HandshakeInitiation = 1,
    HandshakeResponse = 2,
    CookieReply = 3,
    TransportData = 4,
}

#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct HandshakeInitiation {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub sender_id: SessionId,
    pub ephemeral_pub: [u8; 32],
    pub static_pub_sealed: [u8; 32 + 16],
    pub timestamp_sealed: [u8; 12 + 16],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl Default for HandshakeInitiation {
    fn default() -> Self {
        Self {
            msg_type: MessageType::HandshakeInitiation,
            _reserved: Default::default(),
            sender_id: Default::default(),
            ephemeral_pub: Default::default(),
            static_pub_sealed: [0; 32 + 16], // no Default impl for such a large array
            timestamp_sealed: Default::default(),
            mac1: Default::default(),
            mac2: Default::default(),
        }
    }
}

#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct HandshakeResponse {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub sender_id: SessionId,
    pub receiver_id: SessionId,
    pub ephemeral_pub: [u8; 32],
    pub auth_tag: [u8; 16],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl Default for HandshakeResponse {
    fn default() -> Self {
        Self {
            msg_type: MessageType::HandshakeResponse,
            _reserved: Default::default(),
            sender_id: Default::default(),
            receiver_id: Default::default(),
            ephemeral_pub: Default::default(),
            auth_tag: Default::default(),
            mac1: Default::default(),
            mac2: Default::default(),
        }
    }
}

/// Length of a sealed ML-KEM-768 encapsulation key (1184 bytes) in a hybrid initiation.
pub const KEM_EK_SEALED_LEN: usize = 1184 + 16;
/// Length of a sealed ML-KEM-768 ciphertext (1088 bytes) in a hybrid response.
pub const KEM_CT_SEALED_LEN: usize = 1088 + 16;

/// A hybrid (`Noise_IKhfs+psk2`) handshake initiation: 1348 bytes. It is a classic initiation
/// with the sealed ML-KEM encapsulation key inserted after the ephemeral key (wireguard-go
/// `MessageInitiation.marshal`).
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct HandshakeInitiationHybrid {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub sender_id: SessionId,
    pub ephemeral_pub: [u8; 32],
    pub kem_ek_sealed: [u8; KEM_EK_SEALED_LEN],
    pub static_pub_sealed: [u8; 32 + 16],
    pub timestamp_sealed: [u8; 12 + 16],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl Default for HandshakeInitiationHybrid {
    fn default() -> Self {
        Self {
            msg_type: MessageType::HandshakeInitiation,
            _reserved: Default::default(),
            sender_id: Default::default(),
            ephemeral_pub: Default::default(),
            kem_ek_sealed: [0; KEM_EK_SEALED_LEN],
            static_pub_sealed: [0; 32 + 16],
            timestamp_sealed: Default::default(),
            mac1: Default::default(),
            mac2: Default::default(),
        }
    }
}

/// A hybrid handshake response: 1196 bytes. It is a classic response with the sealed ML-KEM
/// ciphertext inserted before the empty payload's tag.
#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct HandshakeResponseHybrid {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub sender_id: SessionId,
    pub receiver_id: SessionId,
    pub ephemeral_pub: [u8; 32],
    pub kem_ct_sealed: [u8; KEM_CT_SEALED_LEN],
    pub auth_tag: [u8; 16],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl Default for HandshakeResponseHybrid {
    fn default() -> Self {
        Self {
            msg_type: MessageType::HandshakeResponse,
            _reserved: Default::default(),
            sender_id: Default::default(),
            receiver_id: Default::default(),
            ephemeral_pub: Default::default(),
            kem_ct_sealed: [0; KEM_CT_SEALED_LEN],
            auth_tag: Default::default(),
            mac1: Default::default(),
            mac2: Default::default(),
        }
    }
}

/// The retry bit: bit 31 of the little-endian type word, i.e. the top bit of its last byte
/// (wireguard-go `handshakeRetryMask`). Tailscale sets it on retried hybrid handshakes only, so
/// that a retry can be routed over a more reliable path. It is outside the transcript and carries
/// no authenticity: never base a security decision on it.
const RETRY_BIT: u8 = 0x80;

/// Check a hybrid message's little-endian type word with only the retry bit masked, as
/// wireguard-go `parseTypeField` does: the three bytes after the type byte must be zero apart from
/// the retry bit, or the message is dropped.
fn hybrid_type_word(raw: &[u8], ty: MessageType) -> Result<(), ()> {
    let word = raw.first_chunk::<4>().map(|w| u32::from_le_bytes(*w));
    match word {
        Some(w) if w & !(u32::from(RETRY_BIT) << 24) == ty as u32 => Ok(()),
        _ => Err(()),
    }
}

/// Whether a packet carries the retry bit (wireguard-go `device.PacketIsRetry`): at least four bytes
/// and bit 31 of the little-endian type word set, whatever the type.
///
/// Tailscale sets it on retried hybrid handshakes, and the hybrid response echoes it, so that a
/// caller can also send them over a more reliable path. It is an unauthenticated hint: never base a
/// security decision on it.
pub fn is_retry(msg: &[u8]) -> bool {
    msg.get(3).is_some_and(|b| b & RETRY_BIT != 0)
}

/// Set the retry bit on a handshake message. Call before writing the MACs, which cover it.
pub fn set_retry(msg: &mut [u8]) {
    msg[3] |= RETRY_BIT;
}

/// A parsed handshake initiation of either kind.
#[derive(Clone, Copy)]
pub enum Initiation<'p> {
    Classic(&'p HandshakeInitiation),
    Hybrid(&'p HandshakeInitiationHybrid),
}

macro_rules! either {
    ($self:ident, $m:ident => $e:expr) => {
        match $self {
            Self::Classic($m) => $e,
            Self::Hybrid($m) => $e,
        }
    };
}

impl<'p> Initiation<'p> {
    pub fn sender_id(self) -> SessionId {
        either!(self, m => m.sender_id)
    }
    pub fn ephemeral_pub(self) -> &'p [u8; 32] {
        either!(self, m => &m.ephemeral_pub)
    }
    pub fn static_pub_sealed(self) -> &'p [u8; 48] {
        either!(self, m => &m.static_pub_sealed)
    }
    pub fn timestamp_sealed(self) -> &'p [u8; 28] {
        either!(self, m => &m.timestamp_sealed)
    }
    pub fn kem_ek_sealed(self) -> Option<&'p [u8; KEM_EK_SEALED_LEN]> {
        match self {
            Self::Classic(_) => None,
            Self::Hybrid(m) => Some(&m.kem_ek_sealed),
        }
    }
    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::Hybrid(_))
    }
    pub fn as_bytes(self) -> &'p [u8] {
        either!(self, m => m.as_bytes())
    }
}

/// A parsed handshake response of either kind.
#[derive(Clone, Copy)]
pub enum Response<'p> {
    Classic(&'p HandshakeResponse),
    Hybrid(&'p HandshakeResponseHybrid),
}

impl<'p> Response<'p> {
    pub fn sender_id(self) -> SessionId {
        either!(self, m => m.sender_id)
    }
    pub fn receiver_id(self) -> SessionId {
        either!(self, m => m.receiver_id)
    }
    pub fn ephemeral_pub(self) -> &'p [u8; 32] {
        either!(self, m => &m.ephemeral_pub)
    }
    pub fn auth_tag(self) -> &'p [u8; 16] {
        either!(self, m => &m.auth_tag)
    }
    pub fn kem_ct_sealed(self) -> Option<&'p [u8; KEM_CT_SEALED_LEN]> {
        match self {
            Self::Classic(_) => None,
            Self::Hybrid(m) => Some(&m.kem_ct_sealed),
        }
    }
    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::Hybrid(_))
    }
    pub fn as_bytes(self) -> &'p [u8] {
        either!(self, m => m.as_bytes())
    }
}

/// The shortest datagram that can be any WireGuard message: a transport header plus the
/// Poly1305 tag of an empty payload, i.e. a keepalive (wireguard-go `MinMessageSize` =
/// `MessageKeepaliveSize`, 32 bytes). wireguard-go's receive loop skips anything shorter before
/// it reads the type field (`device/receive.go`, `RoutineReceiveIncoming`).
pub(crate) const MIN_MESSAGE_SIZE: usize = size_of::<TransportDataHeader>() + 16;

#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct TransportDataHeader {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub receiver_id: SessionId,
    pub nonce: U64,
}

impl Debug for TransportDataHeader {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransportDataHeader")
            .field("msg_type", &self.msg_type)
            .field("receiver_id", &self.receiver_id)
            .field("nonce", &self.nonce)
            .finish()
    }
}

impl<'packet> TryFrom<&'packet [u8]> for &'packet TransportDataHeader {
    type Error = ();

    fn try_from(value: &'packet [u8]) -> Result<Self, Self::Error> {
        Ok(TransportDataHeader::try_ref_from_prefix(value)
            .map_err(|_| ())?
            .0)
    }
}

impl Default for TransportDataHeader {
    fn default() -> Self {
        Self {
            msg_type: MessageType::TransportData,
            _reserved: Default::default(),
            receiver_id: Default::default(),
            nonce: Default::default(),
        }
    }
}

#[repr(C)]
#[derive(TryFromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct CookieReply {
    pub msg_type: MessageType,
    pub _reserved: [u8; 3],
    pub receiver_id: SessionId,
    pub nonce: [u8; 24],
    pub cookie_sealed: [u8; 16 + 16],
}
impl Default for CookieReply {
    fn default() -> Self {
        Self {
            msg_type: MessageType::CookieReply,
            _reserved: Default::default(),
            receiver_id: Default::default(),
            nonce: Default::default(),
            cookie_sealed: Default::default(),
        }
    }
}

pub enum Message<'packet> {
    HandshakeInitiation(Initiation<'packet>),
    HandshakeResponse(Response<'packet>),
    TransportDataHeader(&'packet TransportDataHeader),
    CookieReply(&'packet CookieReply),
}

impl<'packet> TryFrom<&'packet [u8]> for Message<'packet> {
    type Error = ();

    fn try_from(raw: &'packet [u8]) -> Result<Message<'packet>, Self::Error> {
        let Ok((msg_type, _)) = MessageType::try_ref_from_prefix(raw) else {
            return Err(());
        };

        // Handshake messages are told apart by their exact length (wireguard-go `receive.go`):
        // 148 or 1348 bytes for an initiation, 92 or 1196 for a response. The type byte ignores
        // the retry bit, which lives in the last byte of the type word. Classic messages keep the
        // historical leniency about the other reserved bytes; hybrid ones must match Go's
        // `parseTypeField` exactly.
        match msg_type {
            MessageType::HandshakeInitiation => HandshakeInitiation::try_ref_from_bytes(raw)
                .map(Initiation::Classic)
                .map_err(|_| ())
                .or_else(|()| {
                    hybrid_type_word(raw, MessageType::HandshakeInitiation)?;
                    HandshakeInitiationHybrid::try_ref_from_bytes(raw)
                        .map(Initiation::Hybrid)
                        .map_err(|_| ())
                })
                .map(Message::HandshakeInitiation),
            MessageType::HandshakeResponse => HandshakeResponse::try_ref_from_bytes(raw)
                .map(Response::Classic)
                .map_err(|_| ())
                .or_else(|()| {
                    hybrid_type_word(raw, MessageType::HandshakeResponse)?;
                    HandshakeResponseHybrid::try_ref_from_bytes(raw)
                        .map(Response::Hybrid)
                        .map_err(|_| ())
                })
                .map(Message::HandshakeResponse),
            MessageType::TransportData => TransportDataHeader::try_ref_from_prefix(raw)
                .map(|(header, _)| Message::TransportDataHeader(header))
                .map_err(|_| ()),
            MessageType::CookieReply => CookieReply::try_ref_from_bytes(raw)
                .map(Message::CookieReply)
                .map_err(|_| ()),
        }
    }
}

impl Message<'_> {
    pub fn receiver_id(&self) -> Option<SessionId> {
        match self {
            Message::HandshakeInitiation(_) => None,
            Message::HandshakeResponse(resp) => Some(resp.receiver_id()),
            Message::TransportDataHeader(data) => Some(data.receiver_id),
            Message::CookieReply(cookie) => Some(cookie.receiver_id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_word(msg: &[u8]) -> u32 {
        u32::from_le_bytes(*msg.first_chunk().unwrap())
    }

    /// Port of wireguard-go `TestRetryEncoding`: the type word of each kind, with and without the
    /// retry bit, and `is_retry` on it.
    #[test]
    fn retry_encoding_matches_go() {
        let init = HandshakeInitiation::default();
        assert_eq!(type_word(init.as_bytes()), 1, "classic initiation");
        let resp = HandshakeResponse::default();
        assert_eq!(type_word(resp.as_bytes()), 2, "classic response");

        let hybrid_init = HandshakeInitiationHybrid::default();
        let mut init = hybrid_init.as_bytes().to_vec();
        assert_eq!(init.len(), 1348);
        assert_eq!(type_word(&init), 1, "hybrid initiation");
        assert!(!is_retry(&init));
        set_retry(&mut init);
        assert_eq!(
            type_word(&init),
            0x8000_0001,
            "hybrid initiation with retry"
        );
        assert!(is_retry(&init));

        let hybrid_resp = HandshakeResponseHybrid::default();
        let mut resp = hybrid_resp.as_bytes().to_vec();
        assert_eq!(resp.len(), 1196);
        assert_eq!(type_word(&resp), 2, "hybrid response");
        assert!(!is_retry(&resp));
        set_retry(&mut resp);
        assert_eq!(type_word(&resp), 0x8000_0002, "hybrid response with retry");
        assert!(is_retry(&resp));

        // Go `parseTypeField` reports no retry for a packet shorter than the type word.
        for len in 0..=3 {
            assert!(!is_retry(&[0x80; 3][..len]));
        }
    }

    /// Port of tailscale v1.106.0 magicsock `Test_packetLooksLike` subtest
    /// `retry-fixtures-packet-is-retry`, with the same fixtures: a zeroed 46-byte buffer (Geneve
    /// header + disco magic + key length) that starts with the type word, and byte 3 `|= 0x80`.
    /// Go asserts only that the two retry fixtures are retries. `device.PacketIsRetry` reads only
    /// the type word, so this test also checks the fixtures without the bit, the bare type word
    /// and a second bit in byte 3. The magicsock classification of these fixtures
    /// (`packetLooksLikeWireGuard`) lands with DERP mirroring.
    #[test]
    fn retry_bit_on_bare_type_word_fixtures_matches_go() {
        const FIXTURE_LEN: usize = 8 + 6 + 32;
        for ty in [1u32, 2] {
            let mut pkt = [0u8; FIXTURE_LEN];
            pkt[..4].copy_from_slice(&ty.to_le_bytes());
            assert!(!is_retry(&pkt), "type {ty} without the retry bit");
            pkt[3] |= 0x80;
            assert!(is_retry(&pkt), "type {ty} with the retry bit");
            // Go reads only the four-byte type word.
            assert!(is_retry(&pkt[..4]), "type {ty}: the type word alone");
            assert_eq!(type_word(&pkt), 0x8000_0000 | ty);
            // Only bit 31 counts, not the whole last byte.
            pkt[3] |= 0x01;
            assert!(
                is_retry(&pkt[..4]),
                "type {ty}: the retry bit beside another bit"
            );
            pkt[3] = 0x01;
            assert!(!is_retry(&pkt[..4]), "type {ty}: non-retry bit in byte 3");
        }
    }

    /// A hybrid message parses only if its little-endian type word, with the retry bit masked,
    /// is exactly the message type (wireguard-go `parseTypeField`). Every other bit of the three
    /// reserved bytes drops it. Classic messages keep their historical leniency.
    #[test]
    fn hybrid_type_word_must_match_with_only_the_retry_bit_masked() {
        let hybrid_init = HandshakeInitiationHybrid::default();
        let hybrid_resp = HandshakeResponseHybrid::default();
        let classic_init = HandshakeInitiation::default();
        let classic_resp = HandshakeResponse::default();
        for bit in 8..32 {
            let flip = 1u32 << bit;
            for (msg, hybrid) in [
                (hybrid_init.as_bytes(), true),
                (hybrid_resp.as_bytes(), true),
                (classic_init.as_bytes(), false),
                (classic_resp.as_bytes(), false),
            ] {
                let mut msg = msg.to_vec();
                let word = type_word(&msg) | flip;
                msg[..4].copy_from_slice(&word.to_le_bytes());
                let parsed = match Message::try_from(&msg[..]) {
                    Ok(Message::HandshakeInitiation(m)) => Some(m.is_hybrid()),
                    Ok(Message::HandshakeResponse(m)) => Some(m.is_hybrid()),
                    Ok(_) => panic!("type word {word:#010x} parsed as another type"),
                    Err(()) => None,
                };
                let want = (!hybrid || bit == 31).then_some(hybrid);
                assert_eq!(parsed, want, "type word {word:#010x}, {} bytes", msg.len());
            }
        }

        // The example from review: byte 1 set on an otherwise valid hybrid initiation.
        let mut msg = hybrid_init.as_bytes().to_vec();
        msg[1] = 1;
        assert_eq!(type_word(&msg), 0x0000_0101);
        assert!(Message::try_from(&msg[..]).is_err());
        // All reserved bits at once, retry included.
        msg[1..4].fill(0xff);
        assert!(Message::try_from(&msg[..]).is_err());
    }
}

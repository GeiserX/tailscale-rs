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

/// Whether a handshake message carries the retry bit.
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
        // the retry bit, which lives in the last byte of the type word.
        match msg_type {
            MessageType::HandshakeInitiation => HandshakeInitiation::try_ref_from_bytes(raw)
                .map(Initiation::Classic)
                .or_else(|_| {
                    HandshakeInitiationHybrid::try_ref_from_bytes(raw).map(Initiation::Hybrid)
                })
                .map(Message::HandshakeInitiation)
                .map_err(|_| ()),
            MessageType::HandshakeResponse => HandshakeResponse::try_ref_from_bytes(raw)
                .map(Response::Classic)
                .or_else(|_| HandshakeResponseHybrid::try_ref_from_bytes(raw).map(Response::Hybrid))
                .map(Message::HandshakeResponse)
                .map_err(|_| ()),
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

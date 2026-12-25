use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes, network_endian::U16};

/// Type for messages sent to and from a Tailscale control server.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
#[repr(u8)]
pub enum MessageType {
    /// Initiation message (client to control).
    Initiation = 0x1,

    /// Response to an initiation (received from control).
    Response = 0x2,

    /// An error occurred.
    ///
    /// The body of the message is a cleartext string describing it.
    Error = 0x3,

    /// Encrypted data.
    Record = 0x4,
}

/// A message header (3 bytes).
#[derive(Copy, Clone, Debug, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct Header {
    /// The type of the message.
    pub typ: MessageType,
    /// The length of the following body (not including the header).
    pub len: U16,
}

static_assertions::const_assert_eq!(size_of::<Header>(), 3);

/// An initiation message.
///
/// Distinct from other message types in that it starts with the capability version.
#[derive(IntoBytes, KnownLayout, Immutable)]
#[repr(C)]
pub struct Initiation {
    /// The capability version of this node.
    pub capability_version: U16,
    /// The typical header.
    pub hdr: Header,
    /// The payload, consisting of the noise handshake initiation.
    pub payload: [u8; Self::PAYLOAD_LEN],
}

/// The fixed length of a control-server handshake **response** (Noise IK message 2) body, in bytes:
/// the responder ephemeral `e` (32) + the `ee`/`se` AEAD tag (16) = 48. Mirrors Go's
/// `responseMessage` payload length (`control/controlbase`: a fixed 51-byte `responseMessage` =
/// 3-byte header + 48-byte payload). Used to bound the handshake-response read so a malicious/buggy
/// control server cannot make the client allocate on an attacker-controlled `Header::len` before the
/// type/length are validated.
pub const RESPONSE_PAYLOAD_LEN: usize = 48;

/// Maximum length of a cleartext `MessageType::Error` handshake refusal body we will read
/// into memory. Bounds allocations against an untrusted `u16` length on the wire while
/// comfortably holding any human-readable control server error message.
pub const MAX_ERROR_MESSAGE_LEN: usize = 4096;

impl Initiation {
    /// The fixed length of an [`Initiation`] payload, in bytes.
    pub const PAYLOAD_LEN: usize = 96;

    /// Construct a new initiation message.
    pub fn new(
        capability_version: u16,
        overhead_len: u16,
        payload: [u8; Self::PAYLOAD_LEN],
    ) -> Self {
        Self {
            capability_version: capability_version.into(),
            hdr: Header {
                typ: MessageType::Initiation,
                len: overhead_len.into(),
            },
            payload,
        }
    }
}

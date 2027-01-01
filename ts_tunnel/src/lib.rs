#![doc = include_str!("../README.md")]

mod config;
mod endpoint;
mod handshake;
mod kem;
mod macs;
mod messages;
mod replay;
mod session;
mod time;
mod transport_aead;

pub use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};
pub use ts_transport::{Path, UnderlayTransportId};

pub use crate::{
    config::{PeerConfig, PeerId, Psk},
    endpoint::{
        Endpoint, Event, EventResult, KeyChanged, MAX_PRIORITY_MESSAGE_CONTENT_SIZE, PathWanted,
        PeerSessionInfo, PeerStats, PeerWireGuardState, RecvResult, SendResult, Source,
    },
    messages::is_retry,
};

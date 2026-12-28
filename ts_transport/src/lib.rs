#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

use core::{
    error::Error,
    fmt::{Debug, Display, Formatter},
    net::SocketAddr,
};

use ts_packet::PacketMut;

mod batch_iter;
mod map_key;

pub use batch_iter::{BatchRecvIter, BatchSendIter};
pub use map_key::{MapPeerKey, PeerLookup};

/// The unique id of an overlay transport.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OverlayTransportId(pub u32);

impl From<u32> for OverlayTransportId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<OverlayTransportId> for u32 {
    fn from(value: OverlayTransportId) -> Self {
        value.0
    }
}

/// The unique id of an underlay transport.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnderlayTransportId(pub u32);

impl From<u32> for UnderlayTransportId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<UnderlayTransportId> for u32 {
    fn from(value: UnderlayTransportId) -> Self {
        value.0
    }
}

/// The unique id of a peer.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub u32);

impl Display for PeerId {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        Debug::fmt(self, f)
    }
}

/// The way a datagram came to this node.
///
/// A receiver under load answers a WireGuard handshake message with a cookie, which proves only that
/// its sender gets what is sent this way. So it has to tell one way from another, also for the same
/// peer.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum Path {
    /// Straight from this UDP source address. Nothing authenticates it: anyone can send with it.
    Direct(SocketAddr),
    /// Through a peer relay. Nothing authenticates this either.
    PeerRelay {
        /// The UDP source address, which is the relay's.
        relay: SocketAddr,
        /// The virtual network identifier of the relay's session between two peers.
        vni: u32,
    },
    /// Over an underlay transport that authenticates which peer sent the datagram, as the server of
    /// a DERP region does.
    Authenticated(UnderlayTransportId),
}

/// An abstract transport that can carry packets to configurable destinations.
pub trait UnderlayTransport {
    /// The type of key this transport uses to identify peers.
    ///
    /// The runtime generally wants to use [`PeerId`] here, but transports will almost
    /// always want to use a different key type for communication (however the peer is
    /// known on the wire).
    ///
    /// To decouple, transport implementations can use their wire type here, while the
    /// runtime wraps the implementation with [`UnderlayTransportExt::with_key_lookup`]
    /// to provide functionality to convert the wire type to and from [`PeerId`].
    type PeerKey: Send + Sync + 'static;

    /// The error type that this transport may produce.
    type Error: Error + Send + Sync + 'static;

    /// Send packets through the transport.
    ///
    /// The return type should be interpreted as meaning essentially
    /// `HashMap<PeerId, Vec<PacketMut>>`. It is set up this way to enable the caller
    /// to use iterators to transform a collection of a slightly different shape, or e.g.
    /// look up `PeerId`s on-the-fly, without having to `.collect()` into an
    /// intermediary collection.
    fn send(
        &self,
        packet_batch: impl BatchSendIter<Self::PeerKey>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Receive packets from the transport.
    ///
    /// The return type should be interpreted as meaning essentially
    /// `HashMap<PeerId, Vec<PacketMut>>`, but allows for the implementation to
    /// use iterators to map a collection of a slightly different shape, or e.g. look up
    /// `PeerId`s on-the-fly, without having to `.collect()` into an intermediary
    /// collection.
    fn recv(
        &self,
    ) -> impl Future<Output = impl BatchRecvIter<Self::PeerKey, Error = Self::Error>> + Send;

    /// [`recv`](Self::recv), with the [`Path`] each group of packets took.
    ///
    /// `None` is for a transport that authenticates the peer itself, as DERP does. A transport that
    /// finds the peer by the source address must override this and give that address.
    fn recv_with_path(
        &self,
    ) -> impl Future<Output = impl BatchRecvIter<(Self::PeerKey, Option<Path>), Error = Self::Error>>
    + Send
    where
        Self: Sync,
    {
        async {
            let received = self.recv().await.batch_iter();
            received.map(|group| group.map(|(key, packets)| ((key, None), packets)))
        }
    }
}

impl<T> UnderlayTransport for alloc::sync::Arc<T>
where
    T: UnderlayTransport + Send + Sync,
{
    type PeerKey = T::PeerKey;
    type Error = T::Error;

    fn send(
        &self,
        packet_batch: impl BatchSendIter<Self::PeerKey>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        (**self).send(packet_batch)
    }

    fn recv(
        &self,
    ) -> impl Future<Output = impl BatchRecvIter<Self::PeerKey, Error = Self::Error>> + Send {
        (**self).recv()
    }

    fn recv_with_path(
        &self,
    ) -> impl Future<Output = impl BatchRecvIter<(Self::PeerKey, Option<Path>), Error = Self::Error>>
    + Send {
        (**self).recv_with_path()
    }
}

/// Extension methods on [`UnderlayTransport`].
pub trait UnderlayTransportExt: UnderlayTransport {
    /// Map the keys used by this transport with the given [`PeerLookup`].
    fn with_key_lookup<DstKey, Lookup>(self, lookup: Lookup) -> MapPeerKey<Self, Lookup, DstKey>
    where
        Self: Sized + Send + Sync,
        Lookup: PeerLookup<Self::PeerKey, DstKey> + PeerLookup<DstKey, Self::PeerKey> + Send + Sync,
        DstKey: Send + Sync + 'static,
    {
        MapPeerKey::new(self, lookup)
    }
}

impl<T> UnderlayTransportExt for T where T: UnderlayTransport {}

/// A transport that can carry packets to and from the overlay network.
pub trait OverlayTransport {
    /// The error type this transport may produce.
    type Error: Error + Send + Sync + 'static;

    /// Send packets onto the overlay transport.
    fn send<PacketIter>(
        &self,
        packets: PacketIter,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send
    where
        PacketIter: IntoIterator<Item = PacketMut> + Send,
        PacketIter::IntoIter: Send;

    /// Receive packets from the overlay transport.
    fn recv(
        &self,
    ) -> impl Future<Output = impl IntoIterator<Item = Result<PacketMut, Self::Error>> + Send> + Send;
}

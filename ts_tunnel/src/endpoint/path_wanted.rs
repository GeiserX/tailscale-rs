//! Tell the embedder when a peer needs a way to be reached.

use std::panic::{RefUnwindSafe, UnwindSafe};

use super::{Endpoint, EndpointState, Peer, PeerId};

/// Why a path to a peer is wanted now ([`Endpoint::set_path_wanted_hook`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathWanted {
    /// A packet with content goes to the peer, or waits for a session with it.
    Data,
    /// A valid handshake initiation of the peer got an answer, which has to reach it. This is so for the
    /// first session, and each time the peer renews the keys.
    HandshakeAnswer,
}

/// The unwind bounds keep those traits on [`Endpoint`].
pub(super) type Hook = Box<dyn Fn(PeerId, PathWanted) + Send + Sync + UnwindSafe + RefUnwindSafe>;

impl Peer {
    pub(super) fn want_path(&self, endpoint: &EndpointState, why: PathWanted) {
        if let Some(hook) = &endpoint.path_wanted_hook {
            hook(self.id, why);
        }
    }
}

impl Endpoint {
    /// Call `hook` when a peer needs a path: for each batch of packets to it, for each retry of a
    /// handshake that packets wait for, and for each answer to a valid initiation.
    ///
    /// An embedder that looks for paths only when a transport sends data finds none without it if its
    /// relay does not work: the first session has no data yet, and the data of a later one may reach no
    /// transport. A handshake that only keepalives cause is not reported, so a peer that is away costs
    /// nothing.
    ///
    /// It runs inside the endpoint's calls, for each batch, so it must be quick.
    pub fn set_path_wanted_hook(
        &mut self,
        hook: impl Fn(PeerId, PathWanted) + Send + Sync + UnwindSafe + RefUnwindSafe + 'static,
    ) {
        self.state.path_wanted_hook = Some(Box::new(hook));
    }
}

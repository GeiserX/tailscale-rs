//! The WireGuard session state of each peer: wireguard-go's `PeerSessionState`
//! (`device/device.go:747-773`) and its transitions (`device/peer.go:544-586`), which Tailscale
//! reports as `ipn.PeerWireGuardState`.
//!
//! A transition happens only at a handshake, a timer, a key change or a removal, so the packet path
//! does nothing for it.

use core::fmt;
use std::{
    panic::{RefUnwindSafe, UnwindSafe},
    time::Instant,
};

use ts_time::TimeRange;

use super::{Endpoint, EndpointState, HANDSHAKE_RETRANSMIT_COALESCE, Peer, TimerKind};
use crate::{PeerId, session::REJECT_AFTER_TIME};

/// The WireGuard session state of a peer (Go `ipn.PeerWireGuardState`, `ipn/backend.go:531-545`).
///
/// [`Display`](fmt::Display) writes the name Go uses in JSON, such as `established`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PeerWireGuardState {
    /// No handshake is in progress and no session keys are kept.
    #[default]
    None,
    /// A handshake is in progress and there is no usable session.
    Handshake,
    /// There is a session with usable keys. A rekey does not leave this state.
    Established,
    /// The session's keys may no longer be used: 180 s passed since they were derived, a rekey was
    /// given up, or this node's private key changed.
    Expired,
}

impl fmt::Display for PeerWireGuardState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::None => "none",
            Self::Handshake => "handshake",
            Self::Established => "established",
            Self::Expired => "expired",
        })
    }
}

/// Called with each transition ([`Endpoint::set_session_state_hook`]).
///
/// The unwind bounds keep those traits on [`Endpoint`].
pub(super) type Hook =
    Box<dyn Fn(PeerId, PeerWireGuardState) + Send + Sync + UnwindSafe + RefUnwindSafe>;

/// A peer's current state.
#[derive(Default)]
pub(super) struct SessionState {
    current: PeerWireGuardState,
    /// Whether a keypair was derived since the peer last held none (Go `hasKeyMaterial`). Kept
    /// apart from the keypairs because expired ones are retired here before Go drops them (D4).
    derived: bool,
}

impl Peer {
    /// Go `noteSessionStateLocked` (`device/peer.go:552-563`): only a change is reported.
    fn note_session_state(&mut self, endpoint: &EndpointState, state: PeerWireGuardState) {
        if core::mem::replace(&mut self.session_state.current, state) != state
            && let Some(hook) = &endpoint.session_state_hook
        {
            hook(self.id, state);
        }
    }

    /// An initiation goes out (Go `noteSessionHandshakeStarted`): a peer with a usable session
    /// stays established while it rekeys.
    pub(super) fn note_handshake_started(&mut self, endpoint: &EndpointState) {
        if self.session_state.current != PeerWireGuardState::Established {
            self.note_session_state(endpoint, PeerWireGuardState::Handshake);
        }
    }

    /// The handshake was given up (Go `noteSessionHandshakeStopped`).
    pub(super) fn note_handshake_stopped(&mut self, endpoint: &EndpointState) {
        let state = if self.session_state.derived {
            PeerWireGuardState::Expired
        } else {
            PeerWireGuardState::None
        };
        self.note_session_state(endpoint, state);
    }

    /// A keypair was derived (Go `timersSessionDerived`, `device/timers.go:215-226`): the session
    /// is established, expires in 180 s, and the peer goes idle in 540 s.
    pub(super) fn note_session_derived(&mut self, endpoint: &mut EndpointState) {
        self.session_state.derived = true;
        self.note_session_state(endpoint, PeerWireGuardState::Established);
        let target = Instant::now() + REJECT_AFTER_TIME;
        let tr = TimeRange::new(target, target + HANDSHAKE_RETRANSMIT_COALESCE);
        self.timers.arm(
            &mut endpoint.scheduler,
            self.id,
            TimerKind::SessionExpired,
            tr,
        );
        self.arm_zero_key_material(&mut endpoint.scheduler);
    }

    /// 180 s passed since the last keypair was derived (Go `expiredSession`,
    /// `device/timers.go:148-156`).
    pub(super) fn session_expired(&mut self, endpoint: &EndpointState) {
        self.note_session_state(endpoint, PeerWireGuardState::Expired);
    }

    /// This node's private key changed (Go `ExpireCurrentKeypairs`, `device/peer.go:413-416`). An
    /// idle peer does not exist in Go, so it has nothing to expire.
    pub(super) fn note_keypairs_expired(&mut self, endpoint: &EndpointState) {
        self.timers.cancel(TimerKind::SessionExpired);
        if self.timers.is_pending(TimerKind::ZeroKeyMaterial) {
            self.note_session_state(endpoint, PeerWireGuardState::Expired);
        }
    }

    /// The peer lost its keys: it went idle or was removed (Go `ZeroAndFlushAll`,
    /// `device/peer.go:389-392`).
    pub(super) fn note_keys_zeroed(&mut self, endpoint: &EndpointState) {
        self.session_state.derived = false;
        self.note_session_state(endpoint, PeerWireGuardState::None);
    }
}

impl Endpoint {
    /// Call `hook` with each change of a peer's session state (wireguard-go
    /// `Device.SetSessionStateFunc`, `device/device.go:800`), in the order they happen.
    ///
    /// It runs inside the endpoint's calls, so it must be quick. A peer starts in
    /// [`PeerWireGuardState::None`], and goes back to it when it is removed, changes its node key or
    /// PSK, or has no new keys for 540 s. Changes before this call are not repeated.
    pub fn set_session_state_hook(
        &mut self,
        hook: impl Fn(PeerId, PeerWireGuardState) + Send + Sync + UnwindSafe + RefUnwindSafe + 'static,
    ) {
        self.state.session_state_hook = Some(Box::new(hook));
    }
}

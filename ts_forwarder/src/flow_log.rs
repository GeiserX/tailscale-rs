//! What the log says about a flow that did not get through. On an exit node, a line for each flow
//! would be a list of the addresses that each peer visits. So those lines are at the debug level.

use core::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::{FlowClass, dialer::DialError, flows::Flows};

/// The time between two warnings about exit flows.
const PAUSE: Duration = Duration::from_secs(60);

/// Log that `dst` is in no advertised route. It can be one that the peer uses this node as an exit node
/// for, after the node stopped to be one.
pub(crate) fn not_advertised(peer: SocketAddr, dst: SocketAddr) {
    tracing::debug!(%dst, %peer, "drop: destination not advertised");
}

/// Log that the dial of a flow failed, or that it timed out without an `error`.
pub(crate) fn not_dialed(
    flows: &Flows,
    class: FlowClass,
    peer: SocketAddr,
    dst: SocketAddr,
    error: Option<&DialError>,
) {
    let reason = error.map_or("timed out".to_owned(), ToString::to_string);
    if class == FlowClass::Subnet {
        tracing::warn!(%dst, %peer, ?class, reason, "drop: dial failed");
        return;
    }
    tracing::debug!(%dst, %peer, ?class, reason, "drop: dial failed");
    // A peer asked for an address that it may not reach. That says nothing about this node.
    if matches!(error, Some(DialError::ForbiddenDestination(_))) {
        return;
    }
    if flows.may_warn(Instant::now()) {
        tracing::warn!(
            reason = without_address(error),
            "a connection of a peer to the internet failed; the debug level shows each one"
        );
    }
}

/// Whether the pause since the `last` warning about an exit flow is over. Then `now` is the new last time.
pub(crate) fn is_due(last: &mut Option<Instant>, now: Instant) -> bool {
    let due = last.is_none_or(|last| now.duration_since(last) >= PAUSE);
    if due {
        *last = Some(now);
    }
    due
}

/// The kind of `error`. Its text can name the destination.
fn without_address(error: Option<&DialError>) -> String {
    match error {
        None => "timed out".to_owned(),
        Some(DialError::Io(e)) => e.kind().to_string(),
        Some(DialError::ForbiddenDestination(_)) => "destination forbidden".to_owned(),
        Some(DialError::ProxyHandshake(_)) => "upstream proxy handshake failed".to_owned(),
        Some(
            e @ (DialError::ExitEgressRefused
            | DialError::NotAdvertised
            | DialError::ProxyUdpUnsupported),
        ) => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_warning_in_a_minute() {
        let (mut last, start) = (None, Instant::now());
        let due = [0, 59, 60, 61, 119, 120]
            .map(|secs| is_due(&mut last, start + Duration::from_secs(secs)));
        assert_eq!(due, [true, false, true, false, false, true]);
    }

    #[test]
    fn a_warning_names_no_destination() {
        let dst: SocketAddr = "203.0.113.7:443".parse().unwrap();
        for error in [
            DialError::ForbiddenDestination(dst),
            DialError::ProxyHandshake(format!("no way to {dst}")),
            std::io::Error::other(format!("no way to {dst}")).into(),
        ] {
            assert!(error.to_string().contains("203.0.113.7"));
            assert!(!without_address(Some(&error)).contains("203.0.113.7"));
        }
    }
}

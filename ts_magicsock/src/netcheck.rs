//! STUN probes that netcheck sends from the magicsock socket.
//!
//! Go's netcheck client has no socket of its own inside `tailscaled`: it sends through
//! `Conn.sendUDPNetcheck` and gets every STUN reply the socket receives (Go v1.106.0
//! `wgengine/magicsock/magicsock.go:731-738,1703-1718,1965-1969`). The mapping it reports is
//! therefore the one WireGuard uses. These probes are kept apart from the endpoint sweep's own
//! transactions, so that a report neither uses up the sweep's budget nor changes what the sweep
//! has learned.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::stun::StunTxId;

/// How long a probe waits for its reply: the length of a whole report (Go
/// `net/netcheck/netcheck.go:61`).
const PROBE_TTL: Duration = Duration::from_secs(5);

/// Cap on the probes in flight. A report sends at most six for each DERP region.
const MAX_PROBES: usize = 1024;

/// A STUN response to a probe sent with
/// [`MagicSock::send_netcheck_probe`](crate::MagicSock::send_netcheck_probe).
#[derive(Debug, Clone)]
pub struct NetcheckReply {
    /// The STUN message as it arrived.
    pub packet: Vec<u8>,
    /// The generation of the socket that sent the probe
    /// ([`MagicSock::socket_generation`](crate::MagicSock::socket_generation)). Two replies tell
    /// how the NAT maps one socket only if they have the same generation.
    pub generation: u64,
    /// When the probe was handed to the socket. A send that first waited for a new socket does not
    /// count that wait.
    pub sent: Instant,
    /// When the reply was read from the socket.
    pub received: Instant,
}

/// Takes the reply to one probe. Dropped unused when no reply can come any more.
pub(crate) type OnReply = Box<dyn FnOnce(NetcheckReply) + Send>;

struct Probe {
    sent: Instant,
    generation: u64,
    on_reply: OnReply,
}

/// The netcheck probes that wait for a reply, by transaction id.
#[derive(Default)]
pub(crate) struct NetcheckProbes(Mutex<HashMap<StunTxId, Probe>>);

impl NetcheckProbes {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<StunTxId, Probe>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Expect a reply to `tx_id`. Returns `false` when too many probes are in flight.
    pub(crate) fn expect(
        &self,
        tx_id: StunTxId,
        generation: u64,
        on_reply: OnReply,
        now: Instant,
    ) -> bool {
        let mut probes = self.lock();
        probes.retain(|_, p| now.duration_since(p.sent) < PROBE_TTL);
        if probes.len() >= MAX_PROBES {
            return false;
        }
        let probe = Probe {
            sent: now,
            generation,
            on_reply,
        };
        probes.insert(tx_id, probe);
        true
    }

    /// Hand a STUN response to the report that waits for it. Returns `false` when it answers no
    /// netcheck probe. A reply is used once, so a report gets at most one message for each probe.
    pub(crate) fn deliver(&self, packet: &[u8], now: Instant) -> bool {
        // The transaction id occupies bytes[8..20] of every STUN message.
        let Some(tx_id) = packet.get(8..20).and_then(|b| StunTxId::try_from(b).ok()) else {
            return false;
        };
        let Some(probe) = self.lock().remove(&tx_id) else {
            return false;
        };
        (probe.on_reply)(NetcheckReply {
            packet: packet.to_vec(),
            generation: probe.generation,
            sent: probe.sent,
            received: now,
        });
        true
    }

    pub(crate) fn forget(&self, tx_id: &StunTxId) {
        self.lock().remove(tx_id);
    }

    /// Drop the probes of every socket but the one with `generation`: the others are gone.
    pub(crate) fn keep_generation(&self, generation: u64) {
        self.lock().retain(|_, p| p.generation == generation);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, TryRecvError, channel};

    use super::*;

    fn waiter() -> (OnReply, Receiver<NetcheckReply>) {
        let (tx, rx) = channel();
        (Box::new(move |reply| tx.send(reply).unwrap()), rx)
    }

    fn packet(tx_id: StunTxId) -> Vec<u8> {
        [&[0u8; 8][..], &tx_id, b"rest"].concat()
    }

    #[test]
    fn a_reply_goes_once_to_the_probe_that_asked() {
        let probes = NetcheckProbes::default();
        let now = Instant::now();
        let ((on_a, rx_a), (on_b, rx_b)) = (waiter(), waiter());
        assert!(probes.expect([1; 12], 3, on_a, now));
        assert!(probes.expect([2; 12], 4, on_b, now));

        assert!(!probes.deliver(&packet([9; 12]), now), "an unknown id");
        assert!(!probes.deliver(&[0; 19], now), "too short for an id");
        assert!(probes.deliver(&packet([2; 12]), now));
        assert!(!probes.deliver(&packet([2; 12]), now), "answered twice");
        let reply = rx_b.try_recv().unwrap();
        assert_eq!((reply.packet, reply.generation), (packet([2; 12]), 4));
        probes.keep_generation(3);
        assert_eq!(rx_a.try_recv().unwrap_err(), TryRecvError::Empty);
        probes.keep_generation(4);
        assert_eq!(rx_a.try_recv().unwrap_err(), TryRecvError::Disconnected);
    }

    #[test]
    fn probes_are_bounded_and_expire() {
        let probes = NetcheckProbes::default();
        let now = Instant::now();
        let id = |n: usize| {
            let mut id = [0; 12];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            id
        };
        for n in 0..MAX_PROBES {
            assert!(probes.expect(id(n), 1, waiter().0, now));
        }
        assert!(!probes.expect(id(MAX_PROBES), 1, waiter().0, now), "full");
        assert!(probes.expect(id(MAX_PROBES), 1, waiter().0, now + PROBE_TTL));
        assert_eq!(probes.lock().len(), 1, "expired probes are dropped");
    }
}

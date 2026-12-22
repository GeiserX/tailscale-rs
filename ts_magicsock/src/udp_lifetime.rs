//! UDP path lifetime probing: how long an idle direct path survives the NATs and firewalls on it.
//!
//! Go's `probeUDPLifetime` (`wgengine/magicsock/endpoint.go:159-350,745-868,1215-1247`). It is a
//! measurement only, reported through the `magicsock_udp_lifetime_*` counters, and control turns it
//! on with the `probe-udp-lifetime` node attribute; it is off otherwise. When a session goes idle,
//! the best direct address is pinged once after it has been silent for almost 10 s, then 30 s, then
//! 60 s. Each answered ping proves that the path outlives that much silence. Of the two nodes only
//! the one with the lower disco key probes, and it starts at most one cycle a day per peer.
//!
//! This holds the state; [`PeerPaths`](crate::path::PeerPaths) drives it.

use core::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::{disco::TxId, metrics::metrics};

/// The silences to test, common NAT and firewall timeouts (Go `defaultProbeUDPLifetimeConfig`).
const CLIFFS: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

/// The least time between the starts of two cycles (Go `CycleCanStartEvery`).
const CYCLE_CAN_START_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// How long before the cliff the ping goes, for round trips and timer jitter (Go
/// `udpLifetimeProbeCliffSlack`).
const CLIFF_SLACK: Duration = Duration::from_secs(2);

/// How far from its target silence a ping may go (Go `udpLifetimeProbeSchedulingTolerance`).
const SCHEDULING_TOLERANCE: Duration = Duration::from_millis(250);

/// One peer's probing state.
#[derive(Debug, Default)]
pub(crate) struct UdpLifetime {
    /// This node probes, not the peer: its disco key is the lower one.
    we_probe: bool,
    /// The session was active and its end has not been seen yet.
    session_open: bool,
    /// When to ping next.
    pub(crate) due: Option<Instant>,
    /// The best address when `due` was set. A cycle belongs to one address.
    addr: Option<SocketAddr>,
    /// When the first cliff of the last cycle was pinged.
    cycle_started: Option<Instant>,
    cycle_active: bool,
    /// Index into [`CLIFFS`] of the cliff to ping, or being pinged.
    cliff: usize,
    /// The last probe ping.
    pub(crate) last_tx: Option<TxId>,
}

impl UdpLifetime {
    pub(crate) fn new(session_open: bool) -> Self {
        Self {
            session_open,
            ..Self::default()
        }
    }

    /// End the cycle (Go `resetCycleEndpointLocked`). When it started is kept, for the daily limit.
    pub(crate) fn reset(&mut self) {
        self.due = None;
        self.addr = None;
        self.cycle_active = false;
        self.cliff = 0;
    }

    /// Advance to `now`, and return whether to ping `best` now. `quiet_for` is how long nothing was
    /// sent to or received from the peer.
    pub(crate) fn poll(
        &mut self,
        now: Instant,
        we_probe: bool,
        session_active: bool,
        heartbeat_disabled: bool,
        best: Option<SocketAddr>,
        quiet_for: Duration,
    ) -> bool {
        self.we_probe = we_probe;
        if session_active {
            // The cycle, if any, goes on at the end of this session (Go `heartbeat` stops the timer).
            self.session_open = true;
            self.due = None;
            return false;
        }
        if std::mem::take(&mut self.session_open) {
            // Go schedules from the heartbeat that finds the session idle, and that heartbeat does
            // not run under `silent-disco`.
            if !heartbeat_disabled
                && let Some(wait) = self
                    .target(best, now)
                    .and_then(|target| target.checked_sub(quiet_for))
            {
                self.schedule(now + wait, best);
                metrics().udp_lifetime.cliffs_scheduled.inc();
            }
            return false;
        }
        if self.due.is_none_or(|due| now < due) {
            return false;
        }
        self.due = None;
        let target = self.target(best, now).filter(|_| best == self.addr);
        let Some(target) = target else {
            self.reset();
            return false;
        };
        if quiet_for > target + SCHEDULING_TOLERANCE {
            // Too late for this cliff. The end of a later session tries it again.
            metrics().udp_lifetime.cliffs_missed.inc();
            return false;
        }
        if quiet_for + SCHEDULING_TOLERANCE < target {
            self.schedule(now + (target - quiet_for), best);
            metrics().udp_lifetime.cliffs_rescheduled.inc();
            return false;
        }
        if self.cliff == 0 {
            self.cycle_started = Some(now);
            self.cycle_active = true;
        }
        true
    }

    /// The ping `tx_id` ended: `answered`, or timed out or could not be sent. Go
    /// `probeUDPLifetimeCliffDoneLocked`.
    pub(crate) fn ping_done(
        &mut self,
        tx_id: TxId,
        answered: bool,
        best: Option<SocketAddr>,
        now: Instant,
    ) {
        if !self.cycle_active || self.due.is_some() || self.last_tx != Some(tx_id) {
            return;
        }
        let m = &metrics().udp_lifetime;
        m.cliffs_completed.inc();
        if answered && self.cliff + 1 < CLIFFS.len() {
            self.cliff += 1;
            if let Some(target) = self.target(best, now) {
                self.schedule(now + target, best);
                m.cliffs_scheduled.inc();
            }
            return;
        }
        // How many cliffs the path outlived.
        m.cycle_complete_at[self.cliff + usize::from(answered)].inc();
        m.cycles_completed.inc();
        self.reset();
    }

    fn schedule(&mut self, due: Instant, best: Option<SocketAddr>) {
        self.addr = best;
        self.due = Some(due);
    }

    /// The silence after which to ping, if this peer is to be probed at all (Go
    /// `maybeProbeUDPLifetimeLocked`).
    fn target(&self, best: Option<SocketAddr>, now: Instant) -> Option<Duration> {
        best?;
        let too_soon = !self.cycle_active
            && self
                .cycle_started
                .is_some_and(|at| now.saturating_duration_since(at) < CYCLE_CAN_START_EVERY);
        (self.we_probe && !too_soon).then(|| CLIFFS[self.cliff] - CLIFF_SLACK)
    }
}

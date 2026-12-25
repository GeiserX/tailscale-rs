//! Peer-relay client state: the `CallMeMaybeVia` → bind-handshake → relayed ping/pong path.
//!
//! A peer that cannot be reached directly may still be reachable through a **UDP relay server**
//! (upstream `net/udprelay`, driven client-side by `wgengine/magicsock/relaymanager.go`). The peer
//! asks a relay to allocate an endpoint for the two of us, then tells us about it over DERP with a
//! [`CallMeMaybeVia`][ts_disco_protocol::CallMeMaybeVia]. Before either side may push data through
//! that endpoint it must complete a 3-way bind handshake with the relay server:
//!
//! ```text
//!   us ──BindUDPRelayEndpoint (0x04, Geneve control)──────────▶ relay server
//!   us ◀─BindUDPRelayEndpointChallenge (0x05, Geneve control)── relay server
//!   us ──BindUDPRelayEndpointAnswer (0x06, Geneve control)────▶ relay server
//!   us ──disco Ping (Geneve, sealed to the PEER)─────────────▶ relay ──▶ peer
//!   us ◀─disco Pong (Geneve, sealed by the PEER)────────────── relay ◀── peer
//! ```
//!
//! Only after that pong does the relay `addr:port` become a usable path. Everything on the relay
//! leg is wrapped in a Geneve header ([`ts_packet::geneve`]) carrying the endpoint's VNI: the
//! three handshake messages with the control bit set (that is how the relay server knows to
//! terminate them rather than forward them), the relayed ping/pong and the WireGuard data without
//! it.
//!
//! Two framings, two trust levels — deliberately kept out of [`PeerPaths`][crate::PeerPaths]:
//! a relay `addr:port` is the *relay server's* address, not the peer's, so it must never become a
//! naked disco-ping target or a naked WireGuard destination. Mixing it into the direct candidate
//! set would do exactly that.

use core::{net::SocketAddr, time::Duration};
use std::{collections::HashMap, time::Instant};

use ts_keys::DiscoPublicKey;

use crate::{disco::TxId, path::TRUST_DURATION};

/// Maximum number of relay `addr:port`s accepted from one `CallMeMaybeVia`.
///
/// Anti-amplification, the relay-path analogue of
/// [`MAX_INBOUND_CALLMEMAYBE_ENDPOINTS`][crate::disco::MAX_INBOUND_CALLMEMAYBE_ENDPOINTS]: every
/// accepted address gets a bind message emitted from the real host socket, so an authenticated
/// peer that stuffed a `CallMeMaybeVia` with thousands of addresses could otherwise turn this node
/// into a host-sourced scanner. A real relay server advertises a handful of addresses (one per
/// address family per interface). Upstream applies no cap here, so this is deliberately stricter
/// than Go; the addresses beyond the cap are dropped, which at worst costs a relay path we would
/// have had.
pub(crate) const MAX_RELAY_ADDR_PORTS: usize = 8;

/// The longest steady-state lifetime taken from a relay endpoint. Go's relay server uses five
/// minutes (`net/udprelay/server.go`); anything far beyond that is a malformed or hostile value.
pub(crate) const MAX_STEADY_STATE_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// `now + d`, with `d` capped at [`MAX_STEADY_STATE_LIFETIME`] so the sum cannot panic. On the
/// (theoretical) overflow of even that, the deadline is `now`: the entry lapses rather than
/// living forever.
fn deadline_after(now: Instant, d: Duration) -> Instant {
    now.checked_add(d.min(MAX_STEADY_STATE_LIFETIME))
        .unwrap_or(now)
}

/// Maximum relayed disco pings outstanding on one relay endpoint at a time.
///
/// Mirrors Go's `limitPings` in `relayManager.handshakeServerEndpoint`: an inbound relayed ping
/// makes us send one back, so without a cap two peers could ping-amplify each other through the
/// relay. Go's comment — "inbound pings trigger outbound pings, so we want to be a little
/// defensive" — is the whole reason.
const MAX_RELAY_PINGS_IN_FLIGHT: usize = 10;

/// Go's refresh ping timeout (wgengine/magicsock/magicsock.go:4322-4324, tsconst/ping.go:11).
/// Also bounds how long we keep outstanding probes when sending another ping.
const RELAY_PING_TIMEOUT: Duration = Duration::from_secs(5);

/// A relay endpoint a peer told us about (upstream `disco.UDPRelayEndpoint`, itself a mirror of
/// `net/udprelay/endpoint.ServerEndpoint`), in owned host-order form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayServerEndpoint {
    /// The relay server's disco key. The three bind-handshake messages are sealed to *this* key;
    /// the ping/pong that ride the same Geneve framing are sealed to the peer's.
    pub server_disco: DiscoPublicKey,
    /// The two client disco keys the relay server will accept on this endpoint. For a
    /// `CallMeMaybeVia` we act on, these must be exactly {our disco key, the sender's}.
    pub client_disco: [DiscoPublicKey; 2],
    /// The relay server's Lamport clock for this allocation. A later allocation for the same peer
    /// supersedes an earlier one; an equal-or-older one is ignored.
    pub lamport_id: u64,
    /// The Geneve Virtual Network Identifier that selects this endpoint on the relay server.
    pub vni: u32,
    /// How long the server keeps the endpoint while the handshake is still in progress.
    pub bind_lifetime: Duration,
    /// How long the server keeps the endpoint once bound and idle.
    pub steady_state_lifetime: Duration,
    /// The relay server's candidate addresses, already capped at `MAX_RELAY_ADDR_PORTS`.
    pub addr_ports: Vec<SocketAddr>,
}

impl RelayServerEndpoint {
    /// Read a wire [`UdpRelayEndpoint`][ts_disco_protocol::UdpRelayEndpoint] into owned form,
    /// keeping at most [`MAX_RELAY_ADDR_PORTS`] addresses.
    pub(crate) fn from_wire(wire: &ts_disco_protocol::UdpRelayEndpoint) -> Self {
        Self {
            server_disco: wire.server_disco,
            client_disco: wire.client_disco,
            lamport_id: wire.lamport_id(),
            vni: wire.vni(),
            bind_lifetime: wire.bind_lifetime(),
            // Peer-supplied: a Go negative duration arrives as a huge count. Clamped here, as the
            // bind lifetime is at its point of use, so no deadline built from it can overflow.
            steady_state_lifetime: wire.steady_state_lifetime().min(MAX_STEADY_STATE_LIFETIME),
            addr_ports: wire
                .addr_ports
                .iter()
                .take(MAX_RELAY_ADDR_PORTS)
                .map(|e| e.socket_addr())
                .collect(),
        }
    }

    /// Whether this endpoint was allocated for exactly the pair (`us`, `peer`).
    ///
    /// Fail-closed identity check on an otherwise peer-supplied message: the relay server will
    /// only carry traffic for the two keys it was told about, so a `CallMeMaybeVia` naming any
    /// other pair is either a mistake or an attempt to make us handshake against an endpoint that
    /// is not ours. Order is not significant — the server does not assign the slots by role.
    pub(crate) fn is_for_pair(&self, us: &DiscoPublicKey, peer: &DiscoPublicKey) -> bool {
        let [a, b] = &self.client_disco;
        (a == us && b == peer) || (a == peer && b == us)
    }
}

/// How far through the 3-way bind handshake one relay endpoint has got.
///
/// Only the client-side states of Go's `disco.BindUDPRelayHandshakeState`; the server-side ones
/// (`ChallengeSent`, `AnswerReceived`) belong to a relay server, which this fork is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum HandshakeState {
    /// We sent [`BindUdpRelayEndpoint`][ts_disco_protocol::BindUdpRelayEndpoint] to every
    /// candidate address and are waiting for a challenge.
    BindSent,
    /// We answered a challenge and pinged the peer through the relay; waiting for the pong that
    /// makes the path usable.
    AnswerSent,
}

/// What one endpoint's bind handshake is currently bound to, which decides how an inbound relayed
/// ping or pong on that endpoint is matched against the address it came from.
///
/// Upstream `relayManager` keys outstanding handshake work by `addrPortVNI{from, vni}`, recorded
/// when it accepts the challenge that work answers (`wgengine/magicsock/relaymanager.go:611-635`),
/// and hands a relayed ping or pong to a handshake only under that key (`:653-663`); before the
/// challenge is answered the handshake ignores a relayed ping outright (`:983-986`), and the path
/// it makes usable is `done.pongReceivedFrom` (`:735`), the challenger's by construction. Once
/// the handshake is done the work is gone: later pongs are ordinary refresh pongs, which
/// `endpoint.handlePongConnLocked` matches by transaction id alone
/// (`wgengine/magicsock/endpoint.go:1962-1968`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayBinding {
    /// No challenge has been answered yet, so no address is bound to this handshake: nothing
    /// arriving on the endpoint is the handshake's own.
    Unanswered,
    /// The handshake is outstanding and bound to the address whose challenge it answered. Only a
    /// relayed ping or pong from that address is this handshake's.
    Handshake(SocketAddr),
    /// A pong has confirmed a path, so the handshake is over and does not run again for this
    /// endpoint — a fresh allocation is what starts a new one. Holds whether or not the confirmed
    /// address's trust has since lapsed: a lapsed path is refreshed by ping/pong, not re-bound.
    Confirmed,
}

/// A relay `addr:port` a relayed pong has confirmed.
#[derive(Debug, Clone, Copy)]
struct ConfirmedRelay {
    addr: SocketAddr,
    latency: Duration,
    trust_until: Instant,
    /// Go would have cleared `bestAddr` here, so an untrusted send no longer copies to it (see
    /// [`RelayPath::last_addr`]). Only a pong, which records the address afresh, undoes it.
    failure: Option<RelayFailure>,
    /// An unreachable refresh is forgotten and cannot time out. When we stop
    /// retrying, stop sending untrusted copies to the same address too.
    retry_until: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayFailure {
    Unreachable,
    TimedOut,
}

impl ConfirmedRelay {
    fn retry_expired(&self, now: Instant) -> bool {
        self.retry_until.is_some_and(|until| now >= until)
    }

    /// `ping` went unanswered past its deadline. If it was sent to this address and the address was
    /// untrusted by then, the untrusted copies end, as Go's `discoPingTimeout` clears `bestAddr`
    /// (`wgengine/magicsock/endpoint.go:1249-1264`). Later pings still in flight may restore it.
    fn note_ping_timeout(&mut self, ping: &RelayPing) {
        if self.addr == ping.to && self.trust_until <= ping.deadline {
            self.failure = Some(RelayFailure::TimedOut);
        }
    }
}

/// The relay address a peer was last sent through, now that its trust has lapsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LastRelay {
    pub(crate) addr: SocketAddr,
    pub(crate) vni: u32,
    /// When its trust lapsed.
    pub(crate) trust_until: Instant,
}

/// A relayed ping awaiting its pong.
///
/// Each ping keeps the deadline it was sent with, so a rebind that drops the confirmed address
/// does not change which timer judges it: a refresh ping expires [`RELAY_PING_TIMEOUT`] after it
/// was sent and a handshake ping when the bind does, as Go keeps the two timers apart
/// (`wgengine/magicsock/endpoint.go:1249-1264,1411-1415` and `relaymanager.go:928-933,1010-1031`).
#[derive(Debug, Clone, Copy)]
struct RelayPing {
    /// The relay address the ping was sent to.
    to: SocketAddr,
    /// When it was sent.
    sent: Instant,
    /// A pong at or after this instant counts for nothing.
    deadline: Instant,
    /// Sent to refresh a confirmed path (matched by transaction id alone), not as a handshake
    /// probe.
    refresh: bool,
}

/// One peer's relay endpoint and the handshake/liveness state for it.
#[derive(Debug)]
pub(crate) struct RelayPath {
    /// The endpoint the peer advertised.
    pub(crate) endpoint: RelayServerEndpoint,
    /// The handshake generation we put in our bind message. Non-zero, per upstream ("clients must
    /// set a new, nonzero value at the start of every handshake").
    pub(crate) generation: u32,
    /// How far the handshake has got.
    pub(crate) state: HandshakeState,
    /// Initial probes share one bind deadline, including retries.
    handshake_started: Instant,
    /// Relayed pings awaiting a pong, by transaction id.
    in_flight: HashMap<TxId, RelayPing>,
    /// The last confirmed relay address. It stays recorded for refresh probes after trust lapses.
    confirmed: Option<ConfirmedRelay>,
    /// The relay address we answered a challenge from, if we have. This is where a retry ping goes
    /// while the endpoint is handshook-but-unconfirmed: an endpoint may advertise several
    /// addresses, and only the one that challenged us is known to be live. It is also what the
    /// outstanding handshake is *bound* to — see [`binding`](Self::binding).
    answered_addr: Option<SocketAddr>,
    /// The bind handshake finished once (a pong confirmed the path). A path that loses trust
    /// afterwards, on a rebind, keeps re-pinging but has no handshake running: in Go the work
    /// ended when the path was installed, so a new offer for the same allocation starts a fresh
    /// bind from the new source (`relaymanager.go:755-819`).
    bind_done: bool,
}

impl RelayPath {
    /// Start tracking a freshly-advertised endpoint, in the `BindSent` state.
    pub(crate) fn new(endpoint: RelayServerEndpoint, generation: u32) -> Self {
        Self {
            endpoint,
            generation,
            state: HandshakeState::BindSent,
            handshake_started: Instant::now(),
            in_flight: HashMap::new(),
            confirmed: None,
            answered_addr: None,
            bind_done: false,
        }
    }

    /// Record that we answered a challenge from `addr` and are now waiting on the peer.
    ///
    /// This is the point upstream records `addrPortVNI{from, vni}` against the handshake, so it is
    /// also the point the handshake becomes bound to `addr`.
    pub(crate) fn note_answered(&mut self, addr: SocketAddr) {
        self.state = HandshakeState::AnswerSent;
        self.answered_addr = Some(addr);
    }

    /// What this endpoint's handshake is bound to right now.
    pub(crate) fn binding(&self) -> RelayBinding {
        match (self.confirmed.is_some(), self.answered_addr) {
            (true, _) => RelayBinding::Confirmed,
            (false, Some(addr)) => RelayBinding::Handshake(addr),
            (false, None) => RelayBinding::Unanswered,
        }
    }

    /// Whether a relayed pong arriving from `from` is one this endpoint may consume.
    ///
    /// While the handshake is outstanding only the address it answered may answer it, which is
    /// upstream's rule: a relayed pong whose `(source, VNI)` is not the key the handshake was
    /// recorded under is discarded with "No outstanding work tied to this addrPortVNI", and the
    /// path that upstream then makes usable is the challenge's own source by construction. Without
    /// this a pong that merely carried a valid transaction id could confirm a path at an address
    /// that never challenged this node.
    ///
    /// Once a path is confirmed the handshake is over and refresh pongs are matched by transaction
    /// id alone, exactly as `endpoint.handlePongConnLocked` does: a relay server may legitimately
    /// answer from a port other than the one it listens on, and nothing is ever sent to a pong's
    /// source.
    ///
    /// A refresh ping still in flight across a rebind keeps that rule: Go matches its pong by
    /// transaction id (`endpoint.go:1962-1968,2020-2047`), whatever port the relay answers from.
    ///
    /// Call this *before* [`note_pong`](Self::note_pong) rather than folding it in: a pong that is
    /// not this handshake's must not consume the transaction id of a ping still waiting for its
    /// real answer.
    pub(crate) fn accepts_pong_from(&self, from: SocketAddr, tx_id: &TxId) -> bool {
        if self.in_flight.get(tx_id).is_some_and(|ping| ping.refresh) {
            return true;
        }
        match self.binding() {
            RelayBinding::Confirmed => true,
            RelayBinding::Handshake(addr) => addr == from,
            RelayBinding::Unanswered => false,
        }
    }

    /// The relay server, VNI and bind generation this path is on.
    pub(crate) fn key(&self) -> PathKey {
        (
            self.endpoint.server_disco,
            self.endpoint.vni,
            self.generation,
        )
    }

    /// Whether a ping with `tx_id` sent on this path is still awaiting its pong.
    pub(crate) fn has_ping(&self, tx_id: &TxId) -> bool {
        self.in_flight.contains_key(tx_id)
    }

    /// Whether this endpoint's bind handshake is still running: not confirmed and inside its bind
    /// deadline. This is Go's outstanding `relayHandshakeWork` for the endpoint.
    pub(crate) fn bind_running(&self, now: Instant) -> bool {
        self.confirmed.is_none() && !self.bind_done && !self.handshake_expired(now)
    }

    // Go v1.106.0 wgengine/magicsock/relaymanager.go:928-933,1010-1030.
    // The bind timer starts with the handshake, not with each individual ping.
    fn handshake_expired(&self, now: Instant) -> bool {
        now >= self.handshake_deadline()
    }

    fn handshake_deadline(&self) -> Instant {
        self.handshake_started + self.endpoint.bind_lifetime.min(Duration::from_secs(30))
    }

    /// Record a relayed ping we just sent, so its pong is recognized as solicited.
    ///
    /// Returns `false` (and records nothing) when [`MAX_RELAY_PINGS_IN_FLIGHT`] pings are already
    /// outstanding after pruning the timed-out ones — the caller must then not send. Dropping the
    /// *new* ping rather than evicting an old one is the fail-safe choice: it keeps a ping-storm
    /// bounded without invalidating a probe that may still be answered.
    pub(crate) fn note_ping_sent(&mut self, tx_id: TxId, to: SocketAddr, now: Instant) -> bool {
        let refresh = self.confirmed.is_some();
        if !refresh && self.handshake_expired(now) {
            // Refuse the handshake ping, but keep refresh probes still inside their own deadline:
            // a pong to one of them can still restore trust.
            self.in_flight.retain(|_, ping| ping.deadline > now);
            return false;
        }
        self.expire_pings(now);
        if self.in_flight.len() >= MAX_RELAY_PINGS_IN_FLIGHT {
            return false;
        }
        let deadline = if refresh {
            now + RELAY_PING_TIMEOUT
        } else {
            self.handshake_deadline()
        };
        self.in_flight.insert(
            tx_id,
            RelayPing {
                to,
                sent: now,
                deadline,
                refresh,
            },
        );
        true
    }

    /// The ping `tx_id` could not be sent, so its silence says nothing about the path (Go
    /// `forgetDiscoPing`, `wgengine/magicsock/endpoint.go:1267-1273, 1323-1325`). A ping of the
    /// handshake stays recorded: Go counts it toward the handshake's limit whether or not it left
    /// (`relaymanager.go:945-960`).
    pub(crate) fn forget_ping(&mut self, tx_id: &TxId, unreachable: bool) {
        if let Some(ping) = self.in_flight.get(tx_id).copied()
            && ping.refresh
        {
            self.in_flight.remove(tx_id);
            // A pong that arrived during the send has already renewed trust.
            if unreachable
                && let Some(c) = &mut self.confirmed
                && c.addr == ping.to
                && c.trust_until <= ping.sent + TRUST_DURATION
            {
                c.retry_until.get_or_insert(ping.deadline);
            }
        }
    }

    /// Consume a relayed pong. Returns the address the matching ping was **sent to** and the
    /// round-trip latency when `tx_id` matched a ping we sent through this endpoint, and marks
    /// that address confirmed and trusted unless a better one is still trusted.
    ///
    /// Refresh pongs must arrive before the ping times out. The transaction id is single-use
    /// (removed on match), so a replayed pong confirms nothing.
    /// The address we sent to is what gets confirmed, because that is the address we must send
    /// through; the peer's own address never appears here.
    ///
    /// The returned address is what lets the caller tell a winning pong from a losing one: compare
    /// it against [`usable`](Self::usable) and they differ exactly when a rival address answered
    /// and the incumbent was kept. A latency alone cannot express that, and the caller acts on the
    /// difference — the pong's source only describes the path it came over, so it must not be
    /// attributed to a path that is not the one carrying data.
    pub(crate) fn note_pong(
        &mut self,
        tx_id: TxId,
        now: Instant,
    ) -> Option<(SocketAddr, Duration)> {
        let ping = self.in_flight.remove(&tx_id)?;
        let RelayPing {
            to, sent, deadline, ..
        } = ping;
        let latency = now.saturating_duration_since(sent);
        // Go expires refresh probes even if no later send prunes them
        // (wgengine/magicsock/endpoint.go:1411-1415, 1249-1264, 1293, 1962-1968).
        // Initial handshake probes use a separate bind timer (relaymanager.go:928-933, 1010-1030).
        // Each ping carries its own deadline, so a rebind in between changes neither.
        if now >= deadline {
            if let Some(c) = &mut self.confirmed {
                c.note_ping_timeout(&ping);
            }
            return None;
        }
        if self.confirmed.is_none() {
            // The first valid pong ends the handshake. Discard its other probes so
            // their replies cannot refresh trust (Go v1.106.0 relaymanager.go:709-730, 1010-1023).
            self.in_flight.clear();
        }
        match self.confirmed {
            // A rival address replaces a trusted incumbent only when Go's `betterAddr` ranks it
            // higher. A losing rival must not extend the incumbent's trust (Go v1.106.0
            // wgengine/magicsock/endpoint.go:2020-2047).
            Some(c)
                if c.trust_until > now
                    && c.addr != to
                    && !crate::path::better_addr((to, latency), (c.addr, c.latency)) => {}
            _ => {
                self.confirmed = Some(ConfirmedRelay {
                    addr: to,
                    latency,
                    trust_until: now + TRUST_DURATION,
                    failure: None,
                    retry_until: None,
                });
            }
        }
        Some((to, latency))
    }

    /// The confirmed relay address and VNI, if one is confirmed and still trusted.
    ///
    /// `None` once trust lapses, exactly like the direct path: the caller then keeps the peer on
    /// DERP rather than pushing data at a relay that may have dropped the binding.
    pub(crate) fn usable(&self, now: Instant) -> Option<(SocketAddr, u32)> {
        let c = self.confirmed?;
        (c.trust_until > now).then_some((c.addr, self.endpoint.vni))
    }

    /// Retain the last trust deadline even when the address no longer gets copies.
    pub(crate) fn last_trusted(&self) -> Option<Instant> {
        Some(self.confirmed?.trust_until)
    }

    /// The confirmed relay address once its trust has lapsed, until Go would have cleared it.
    ///
    /// Go's `bestAddr` can be a relay address, and while it is untrusted each packet goes to it
    /// **and** over DERP (`endpoint.addrForSendLocked`, `wgengine/magicsock/endpoint.go:635-652`).
    /// It stops when a ping to it times out while it is untrusted (`:1249-1264`), on a
    /// bad-endpoint send error (`:1887-1898`) or on a rebind (`:1903-1912`). An unreachable
    /// refresh also ends copies once its retry window closes. While trusted, [`usable`](Self::usable)
    /// answers instead.
    fn last_addr(&mut self, now: Instant) -> Option<LastRelay> {
        self.expire_pings(now);
        let c = self.confirmed?;
        (c.trust_until <= now && c.failure.is_none() && !c.retry_expired(now)).then_some(
            LastRelay {
                addr: c.addr,
                vni: self.endpoint.vni,
                trust_until: c.trust_until,
            },
        )
    }

    /// Drop the pings past their deadline, each timing out as
    /// [`ConfirmedRelay::note_ping_timeout`] says.
    fn expire_pings(&mut self, now: Instant) {
        let confirmed = &mut self.confirmed;
        self.in_flight.retain(|_, ping| {
            if ping.deadline > now {
                return true;
            }
            if let Some(c) = confirmed {
                c.note_ping_timeout(ping);
            }
            false
        });
    }

    /// Stop sending on an unreachable relay, keeping the allocation for refresh
    /// pings. Go wgengine/magicsock/endpoint.go:1887-1898 clears bestAddr for a
    /// relay without touching the direct candidates.
    ///
    /// A send may wait, for example for a new socket. If a pong renewed the trust after `sent`,
    /// the start of the send, the error is older than the proof that the relay works, so it
    /// changes nothing. Go has no such check.
    pub(crate) fn note_bad_endpoint(
        &mut self,
        addr: SocketAddr,
        vni: u32,
        sent: Instant,
        now: Instant,
    ) {
        if let Some(c) = &mut self.confirmed
            && c.addr == addr
            && self.endpoint.vni == vni
            && c.trust_until <= sent + TRUST_DURATION
        {
            c.trust_until = c.trust_until.min(now);
            c.failure.get_or_insert(RelayFailure::Unreachable);
            c.retry_until.get_or_insert(now + RELAY_PING_TIMEOUT);
        }
    }

    /// Drop the confirmed address, keeping the endpoint, its handshake and the relayed pings
    /// still in flight. Called on a rebind: the relay server bound this node's old source, so the
    /// path carries data again only after a relayed pong over the new socket. The retry ping goes
    /// to the address that answered the challenge (see [`wants_ping`](Self::wants_ping)).
    ///
    /// A ping sent before the rebind can still be answered: Go's rebind clears `bestAddr` but not
    /// `sentPing` (`wgengine/magicsock/endpoint.go:1903-1912`), and its relay handshake keeps its
    /// `sentPingAt` across a socket change (`relaymanager.go:1010-1023`), so such a pong confirms
    /// the path again. The direct path keeps its pings the same way. Each ping keeps its own
    /// deadline; those already past it are dropped here, as no pong could still count for them.
    pub(crate) fn invalidate_trust(&mut self) {
        // Only a previously confirmed path starts a new validation window. A socket
        // change does not renew the timer of an outstanding bind (Go v1.106.0
        // wgengine/magicsock/relaymanager.go:928-933,1028-1031).
        let now = Instant::now();
        if self.confirmed.take().is_some() {
            self.handshake_started = now;
            self.bind_done = true;
        }
        self.in_flight.retain(|_, ping| ping.deadline > now);
    }

    /// Test-only: let the confirmed address's trust lapse now, keeping the address, as
    /// `TRUST_DURATION` passing without a pong does.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn lapse_trust_for_test(&mut self) {
        if let Some(c) = &mut self.confirmed {
            c.trust_until = Instant::now();
        }
    }

    /// The last measured relayed round-trip latency, if the path is confirmed.
    pub(crate) fn latency(&self) -> Option<Duration> {
        Some(self.confirmed?.latency)
    }

    /// Whether the path should be re-pinged now to keep (or regain) its trust.
    ///
    /// Unconfirmed-but-answered endpoints are re-pinged so a lost ping or pong does not strand the
    /// handshake; a confirmed one is re-pinged once it is within `refresh_lead` of expiry, on the
    /// same schedule as a direct best path.
    pub(crate) fn wants_ping(&self, now: Instant, refresh_lead: Duration) -> bool {
        match self.confirmed {
            Some(c) => {
                c.failure != Some(RelayFailure::TimedOut)
                    && !c.retry_expired(now)
                    && c.trust_until.saturating_duration_since(now) <= refresh_lead
            }
            None => self.state == HandshakeState::AnswerSent && !self.handshake_expired(now),
        }
    }
}

/// The server and VNI identify a relay allocation (Go `relaymanager.go:759-775`).
/// The bind generation distinguishes a fresh handshake for that same allocation
/// from the lapsed path still carrying refresh pings.
pub(crate) type PathKey = (DiscoPublicKey, u32, u32);

/// Who a relayed `(addr, VNI)` belongs to, for attributing inbound relayed WireGuard.
#[derive(Debug, Clone, Copy)]
struct Attribution {
    peer: DiscoPublicKey,
    server: DiscoPublicKey,
    /// `None` while the path is in use or still a candidate. `Some` for a confirmed path this node
    /// does not send through: the peer may still send through it, since each side picks its own
    /// outbound relay. The entry lives while data keeps arriving on it, see
    /// [`RelayPaths::peer_for_addr`].
    receive_only: Option<ReceiveOnly>,
}

#[derive(Debug, Clone, Copy)]
struct ReceiveOnly {
    /// Dropped at or after this instant unless data arrives first.
    until: Instant,
    /// How far each datagram pushes `until`: the endpoint's steady-state lifetime, after which the
    /// relay server forgets an idle binding too.
    idle: Duration,
}

/// Every peer's relay path, plus the reverse lookup the data path needs.
#[derive(Debug, Default)]
pub(crate) struct RelayPaths {
    by_peer: HashMap<DiscoPublicKey, RelayPath>,
    /// `(relay addr, VNI)` → owner, so an inbound Geneve-wrapped WireGuard datagram can be
    /// attributed without opening anything. Holds the path in use and every confirmed path this
    /// node keeps only for receiving (see [`Attribution::receive_only`]).
    by_addr_vni: HashMap<(SocketAddr, u32), Attribution>,
    /// Handshakes with other relay endpoints that run while the peer's path in `by_peer` is still
    /// confirmed or still binding. Go runs one handshake per `(endpoint, relay server)` and only
    /// installs the result once a pong proves it works (`relaymanager.go:747-872`,
    /// `endpoint.go:113-137`); keeping candidates apart from the path in use is what stops an
    /// endpoint that never answers from evicting one that works. At most
    /// [`MAX_RUNNING_BINDS`] per peer, counting a running bind in `by_peer` too.
    candidates: HashMap<DiscoPublicKey, Vec<RelayPath>>,
}

// Go limits concurrent binds by server (relaymanager.go:777-791). Keep this
// fork's bound of one main bind plus four others even when the main slot
// holds a previously confirmed path instead of a handshake.
const MAX_RUNNING_BINDS: usize = 5;
const MAX_RECEIVE_ONLY: usize = 4;

/// What [`RelayPaths::promote`] did with a confirmed candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Promotion {
    /// It is now the path in use.
    Installed,
    /// The path in use stays. The candidate is dropped, but its addresses keep attributing
    /// inbound data for as long as the peer sends through it.
    ReceiveOnly,
    /// It was not a confirmed candidate.
    Gone,
}

impl RelayPaths {
    /// Start tracking a relay endpoint for `peer`, as Go's
    /// `relayManager.handleNewServerEndpointRunLoop` decides whether to start a handshake
    /// (`wgengine/magicsock/relaymanager.go:747-872`).
    ///
    /// Returns `false` without changing anything when no handshake should start:
    /// - a bind on the same relay server and VNI is running, for any peer, and its Lamport ID is
    ///   not older (`:759-775`);
    /// - a bind with the same relay server is running for this peer and `endpoint` is not newer
    ///   by Lamport ID (`:777-791`). Lamport IDs are per server, so only the same server's IDs
    ///   are compared;
    /// - the path in use is trusted and is this very endpoint (same server and VNI): rebinding it
    ///   could only move the relay's binding and drop packets (`:804-819`).
    ///
    /// A newer bind cancels an older running bind. A confirmed path, even
    /// after trust lapses, keeps its pings until a candidate wins (see
    /// [`promote`](Self::promote)).
    pub(crate) fn insert(
        &mut self,
        peer: DiscoPublicKey,
        endpoint: RelayServerEndpoint,
        generation: u32,
    ) -> bool {
        let now = Instant::now();
        let same_allocation = |p: &RelayPath| {
            p.endpoint.server_disco == endpoint.server_disco && p.endpoint.vni == endpoint.vni
        };
        let lamport = endpoint.lamport_id;

        // Duplicate work by server + VNI, whichever peer it is for (relaymanager.go:759-775).
        if let Some((owner, key)) = self.running_bind(now, same_allocation) {
            if self
                .path(&owner, key)
                .is_some_and(|p| p.endpoint.lamport_id >= lamport)
            {
                return false;
            }
            self.cancel(&owner, key);
        }
        // Duplicate work by this peer + server (relaymanager.go:777-791).
        let server = endpoint.server_disco;
        let same_server = |p: &RelayPath| p.endpoint.server_disco == server;
        let running = self
            .paths_of(&peer)
            .find(|p| p.bind_running(now) && same_server(p))
            .map(|p| (p.key(), p.endpoint.lamport_id));
        if let Some((old, old_lamport)) = running {
            if lamport <= old_lamport {
                return false;
            }
            self.cancel(&peer, old);
        }
        // Any other bind of this peer's on the same server is finished and superseded, as is
        // any candidate whose bind ended without a pong.
        if let Some(cands) = self.candidates.get_mut(&peer) {
            cands.retain(|c| !same_server(c) && c.bind_running(now));
            if cands.is_empty() {
                self.candidates.remove(&peer);
            }
        }

        // The trusted path in use is this endpoint: no new handshake (relaymanager.go:804-819).
        if let Some(cur) = self.by_peer.get(&peer)
            && cur.usable(now).is_some()
            && same_allocation(cur)
        {
            return false;
        }

        let path = RelayPath::new(endpoint, generation);
        match self.by_peer.get(&peer) {
            Some(cur) if cur.confirmed.is_some() || cur.bind_running(now) || cur.bind_done => {
                let cands = self.candidates.entry(peer).or_default();
                if cands.len() + usize::from(cur.bind_running(now)) >= MAX_RUNNING_BINDS {
                    return false;
                }
                cands.push(path);
            }
            _ => {
                let old = self.by_peer.get(&peer);
                let old = old.map(|p| (p.endpoint.server_disco, p.endpoint.steady_state_lifetime));
                if let Some((old_server, idle)) = old {
                    self.release_addrs(&peer, old_server, server, now, idle);
                }
                self.by_peer.insert(peer, path);
            }
        }
        true
    }

    /// The first running bind (in use or candidate, any peer) that `pick` selects.
    fn running_bind(
        &self,
        now: Instant,
        pick: impl Fn(&RelayPath) -> bool,
    ) -> Option<(DiscoPublicKey, PathKey)> {
        let current = self.by_peer.iter();
        let cands = self
            .candidates
            .iter()
            .flat_map(|(peer, c)| c.iter().map(move |p| (peer, p)));
        current
            .chain(cands)
            .find(|(_, p)| p.bind_running(now) && pick(p))
            .map(|(peer, p)| (*peer, p.key()))
    }

    /// Cancel a running bind: drop the path, in use or candidate. The path in use takes with it
    /// what its relay server attributes to `peer` for sending. A candidate has no attribution yet,
    /// so cancelling one leaves the entries of the path in use alone, even on the same server.
    fn cancel(&mut self, peer: &DiscoPublicKey, key: PathKey) {
        if self.by_peer.get(peer).is_some_and(|p| p.key() == key) {
            self.by_addr_vni
                .retain(|_, a| !(a.peer == *peer && a.server == key.0 && a.receive_only.is_none()));
            self.by_peer.remove(peer);
        } else if let Some(cands) = self.candidates.get_mut(peer) {
            cands.retain(|c| c.key() != key);
            if cands.is_empty() {
                self.candidates.remove(peer);
            }
        }
    }

    /// Whether any bind handshake for `peer` is running, in use or candidate (Go
    /// `relayManager.hasActiveWorkForEndpointRunLoop`, handshake half).
    pub(crate) fn bind_running(&self, peer: &DiscoPublicKey, now: Instant) -> bool {
        self.paths_of(peer).any(|p| p.bind_running(now))
    }

    /// Every path of `peer`: the one in use first, then the candidates.
    fn paths_of<'a>(&'a self, peer: &DiscoPublicKey) -> impl Iterator<Item = &'a RelayPath> {
        self.by_peer
            .get(peer)
            .into_iter()
            .chain(self.candidates.get(peer).into_iter().flatten())
    }

    /// `peer`'s path for relay endpoint `key`, in use or candidate.
    pub(crate) fn path(&self, peer: &DiscoPublicKey, key: PathKey) -> Option<&RelayPath> {
        self.paths_of(peer).find(|p| p.key() == key)
    }

    /// Mutable [`path`](Self::path).
    pub(crate) fn path_mut(
        &mut self,
        peer: &DiscoPublicKey,
        key: PathKey,
    ) -> Option<&mut RelayPath> {
        if self.by_peer.get(peer).is_some_and(|p| p.key() == key) {
            return self.by_peer.get_mut(peer);
        }
        self.candidates
            .get_mut(peer)?
            .iter_mut()
            .find(|p| p.key() == key)
    }

    /// Whether `key` is `peer`'s path in use.
    pub(crate) fn is_current(&self, peer: &DiscoPublicKey, key: PathKey) -> bool {
        self.by_peer.get(peer).is_some_and(|p| p.key() == key)
    }

    /// The path whose relayed ping or pong this is, for a message from `peer` arriving from `from`
    /// on `vni` carrying `tx_id`: the path that sent that ping and accepts its answer from `from`
    /// (see [`RelayPath::accepts_pong_from`]).
    ///
    /// Matching on the transaction id is what keeps two relay servers that use the same VNI
    /// apart: Go asks the endpoint first, which matches its own pings by transaction id, and only
    /// then the relay manager, which matches by `(source, VNI)`
    /// (`wgengine/magicsock/magicsock.go:2425-2437`, `relaymanager.go:658-663`).
    pub(crate) fn pong_owner(
        &self,
        peer: &DiscoPublicKey,
        tx_id: &TxId,
        from: SocketAddr,
        vni: u32,
    ) -> Option<PathKey> {
        self.paths_of(peer)
            .find(|p| {
                p.endpoint.vni == vni && p.has_ping(tx_id) && p.accepts_pong_from(from, tx_id)
            })
            .map(RelayPath::key)
    }

    /// The handshake of `peer` bound to `from` on `vni`, if one is (Go's `addrPortVNI` lookup,
    /// `relaymanager.go:653-657`).
    pub(crate) fn handshake_bound_to(
        &self,
        peer: &DiscoPublicKey,
        from: SocketAddr,
        vni: u32,
    ) -> Option<PathKey> {
        let now = Instant::now();
        self.paths_of(peer)
            .find(|p| {
                p.endpoint.vni == vni
                    && p.bind_running(now)
                    && p.binding() == RelayBinding::Handshake(from)
            })
            .map(RelayPath::key)
    }

    /// Whether `peer` has any relay path on `vni`, or `(from, vni)` already attributes to it. A
    /// relayed ping is answered only then: this fork's bound on the pongs an unknown sender can
    /// draw (Go pongs every relayed ping, `relaymanager.go:637-648`).
    pub(crate) fn knows(
        &self,
        peer: &DiscoPublicKey,
        from: SocketAddr,
        vni: u32,
        now: Instant,
    ) -> bool {
        self.paths_of(peer).any(|p| p.endpoint.vni == vni)
            || self.peer_for_addr(from, vni, now) == Some(*peer)
    }

    /// Whether a running handshake other than `key` is already bound to `(from, vni)`. Go then
    /// leaves both alone and discards the challenge (`relaymanager.go:625-631`).
    ///
    /// Only a bind inside its deadline owns the slot: Go frees `(source, VNI)` when the handshake
    /// times out (`relaymanager.go:722-730,1028-1031`), even though the endpoint itself may stay
    /// around. Without that, a relay server that restarts at the same address and hands the same
    /// VNI to another peer could never complete that peer's handshake.
    pub(crate) fn bound_elsewhere(
        &self,
        from: SocketAddr,
        vni: u32,
        key: PathKey,
        now: Instant,
    ) -> bool {
        self.by_peer
            .values()
            .chain(self.candidates.values().flatten())
            .any(|p| {
                p.key() != key
                    && p.endpoint.vni == vni
                    && p.bind_running(now)
                    && p.binding() == RelayBinding::Handshake(from)
            })
    }

    /// A candidate's pong just confirmed it: install it as the path in use if Go would (Go
    /// `endpoint.udpRelayEndpointReady`, `wgengine/magicsock/endpoint.go:113-137`): the path in use
    /// is not trusted, or is on the same relay server (the relay now forwards only the new
    /// binding), or the candidate is the better address.
    ///
    /// Either way the candidate's handshake is over and it leaves the candidates; Go deletes only
    /// that server's work (`relaymanager.go:709-727`). So a path in use whose own bind is still
    /// running on another server is not dropped when the candidate is installed: it becomes a
    /// candidate and can still win once its pong arrives. A confirmed path displaced by the
    /// candidate, or a candidate that is not installed, keeps attributing inbound data (see
    /// [`Promotion::ReceiveOnly`]); `observed` are the candidate's confirmed addresses.
    pub(crate) fn promote(
        &mut self,
        peer: &DiscoPublicKey,
        key: PathKey,
        observed: [SocketAddr; 2],
        now: Instant,
    ) -> Promotion {
        let Some(cands) = self.candidates.get_mut(peer) else {
            return Promotion::Gone;
        };
        let Some(index) = cands.iter().position(|c| c.key() == key) else {
            return Promotion::Gone;
        };
        let cand = cands.remove(index);
        if cands.is_empty() {
            self.candidates.remove(peer);
        }
        let Some((cand_addr, _)) = cand.usable(now) else {
            return Promotion::Gone;
        };
        let install = match self.by_peer.get(peer) {
            None => true,
            Some(cur) => match (cur.usable(now), cur.latency()) {
                (Some((cur_addr, _)), Some(cur_latency)) => {
                    cur.endpoint.server_disco == cand.endpoint.server_disco
                        || crate::path::better_addr(
                            (cand_addr, cand.latency().unwrap_or_default()),
                            (cur_addr, cur_latency),
                        )
                }
                _ => true,
            },
        };
        let idle = cand.endpoint.steady_state_lifetime;
        if !install {
            self.attribute(
                *peer,
                key.0,
                observed,
                key.1,
                Some(ReceiveOnly::new(now, idle)),
            );
            return Promotion::ReceiveOnly;
        }
        if let Some(old) = self.by_peer.insert(*peer, cand) {
            if old.bind_running(now) && old.endpoint.server_disco != key.0 {
                self.candidates.entry(*peer).or_default().push(old);
            } else {
                let idle = old.endpoint.steady_state_lifetime;
                self.release_addrs(peer, old.endpoint.server_disco, key.0, now, idle);
            }
        }
        Promotion::Installed
    }

    /// The peer whose relay handshake is with `server_disco` on `vni`, if any.
    #[cfg(test)]
    pub(crate) fn peer_for_server(
        &self,
        server_disco: &DiscoPublicKey,
        vni: u32,
    ) -> Option<DiscoPublicKey> {
        self.handshake_for_server(server_disco, vni)
            .map(|(peer, _)| peer)
    }

    /// The peer and path whose bind handshake is with `server_disco` on `vni`, in use or
    /// candidate.
    ///
    /// A relay server's challenge names neither the peer nor us, so this pairing — the sender's
    /// disco key plus the cleartext Geneve VNI — is the only thing that binds a challenge to the
    /// handshake it belongs to. Matches Go's `handshakeWorkByServerDiscoVNI`.
    pub(crate) fn handshake_for_server(
        &self,
        server_disco: &DiscoPublicKey,
        vni: u32,
    ) -> Option<(DiscoPublicKey, PathKey)> {
        // Go retires this lookup on timeout (relaymanager.go:709-731). Keep the
        // allocation's Lamport ID for ordering, but never answer a late challenge.
        let now = Instant::now();
        let current = self.by_peer.iter();
        let cands = self
            .candidates
            .iter()
            .flat_map(|(peer, c)| c.iter().map(move |p| (peer, p)));
        current
            .chain(cands)
            .find(|(_, p)| {
                p.endpoint.server_disco == *server_disco
                    && p.endpoint.vni == vni
                    && p.bind_running(now)
            })
            .map(|(peer, p)| (*peer, p.key()))
    }

    /// The peer a Geneve-wrapped datagram from `addr` on `vni` belongs to.
    ///
    /// A receive-only entry (see [`Attribution::receive_only`]) counts until it has gone `idle`
    /// without verified activity from the peer (see [`renew`](Self::renew)). Go needs no such
    /// entry: it hands an unknown source to WireGuard, which names the peer
    /// (`wgengine/magicsock/magicsock.go:1984-2004`). This receive path drops an unknown source,
    /// so it must remember every relay path the peer may send through.
    ///
    /// A lookup never extends an entry: the datagram it attributes has not been through
    /// WireGuard yet, so anyone able to send from the relay's address could keep it alive.
    pub(crate) fn peer_for_addr(
        &self,
        addr: SocketAddr,
        vni: u32,
        now: Instant,
    ) -> Option<DiscoPublicKey> {
        let entry = self.by_addr_vni.get(&(addr, vni))?;
        match entry.receive_only {
            Some(r) if now >= r.until => None,
            _ => Some(entry.peer),
        }
    }

    /// `peer` was just verified active on `(addr, vni)`: a relayed ping it sealed arrived there.
    /// Keep a receive-only entry on that exact address and VNI for another `idle`, as a relay
    /// server keeps a binding alive on the disco traffic it forwards
    /// (`net/udprelay/server.go:785-798`). An entry that already lapsed is dropped instead.
    pub(crate) fn renew(
        &mut self,
        peer: &DiscoPublicKey,
        addr: SocketAddr,
        vni: u32,
        now: Instant,
    ) {
        let Some(entry) = self.by_addr_vni.get_mut(&(addr, vni)) else {
            return;
        };
        if entry.peer != *peer {
            return;
        }
        if let Some(r) = &mut entry.receive_only {
            if now >= r.until {
                self.by_addr_vni.remove(&(addr, vni));
            } else {
                r.until = deadline_after(now, r.idle);
            }
        }
    }

    /// Mutable access to a peer's relay path in use.
    pub(crate) fn get_mut(&mut self, peer: &DiscoPublicKey) -> Option<&mut RelayPath> {
        self.by_peer.get_mut(peer)
    }

    /// Read-only access to a peer's relay path in use.
    pub(crate) fn get(&self, peer: &DiscoPublicKey) -> Option<&RelayPath> {
        self.by_peer.get(peer)
    }

    /// The relay address `peer` was last sent through, while it has no trusted relay path and Go
    /// would still copy packets to it (see [`RelayPath::last_addr`]). A new bind
    /// does not end the copies until it is confirmed.
    pub(crate) fn last_addr(&mut self, peer: &DiscoPublicKey, now: Instant) -> Option<LastRelay> {
        self.by_peer.get_mut(peer)?.last_addr(now)
    }

    /// A send to `peer` through `addr` on `vni`, started at `sent`, failed as unreachable (see
    /// [`RelayPath::note_bad_endpoint`]).
    pub(crate) fn note_bad_endpoint(
        &mut self,
        peer: &DiscoPublicKey,
        addr: SocketAddr,
        vni: u32,
        sent: Instant,
        now: Instant,
    ) {
        if let Some(path) = self.by_peer.get_mut(peer) {
            path.note_bad_endpoint(addr, vni, sent, now);
        }
    }

    /// Make `addrs` on `vni` — and nothing else of this relay server's — attribute inbound
    /// datagrams to `peer`, for the path in use on `server`.
    ///
    /// Called once a relayed pong confirms a path, with the address we send through and the source
    /// the pong actually arrived from (a relay may legitimately answer from a different port than
    /// it listens on).
    ///
    /// # Why a source that differs from the address we send to is still attributed
    ///
    /// It has to be, for the data path to work at all: inbound relayed WireGuard is attributed by
    /// the source it arrives from, and a relay that answers a ping from one port sends data from
    /// that port too. Drop the differing source and a path that is confirmed and live carries
    /// nothing inbound.
    ///
    /// It is never a path to the peer: it decides which peer an inbound Geneve datagram is offered to,
    /// and that datagram still has to satisfy WireGuard's own crypto afterwards. Only a cookie reply
    /// to such a datagram is sent to it, and only if its address is one that this node may send to
    /// ([`MagicSock::send_on_path`](crate::MagicSock::send_on_path)). And a source only reaches here on a pong this
    /// endpoint accepted: while the handshake was outstanding, from the address that challenged us
    /// (see [`RelayPath::accepts_pong_from`]); afterwards, on a refresh pong sealed by the peer
    /// carrying a transaction id from a ping this node sent to an already-sanitized address. An
    /// off-path sender can produce neither. Growth is bounded by replacing rather than
    /// accumulating, as below.
    ///
    /// Replacing rather than accumulating is what bounds the map. A confirming pong arrives on
    /// every refresh, roughly every [`TRUST_DURATION`] for as long as the path lives, so a relay
    /// that answers from a varying source port would otherwise add an entry every few seconds and
    /// never drop one: growth for a single peer, driven from the wire, with nothing to stop it
    /// short of the path being replaced or removed. Only the addresses currently in use on each
    /// relay server can carry data, so only those are kept, and at most
    /// [`MAX_RECEIVE_ONLY`] receive-only servers per peer.
    pub(crate) fn set_confirmed_addrs(
        &mut self,
        peer: DiscoPublicKey,
        server: DiscoPublicKey,
        addrs: impl IntoIterator<Item = SocketAddr>,
        vni: u32,
    ) {
        self.attribute(peer, server, addrs, vni, None);
    }

    /// Replace `peer`'s attribution on `server` with `addrs` on `vni`.
    fn attribute(
        &mut self,
        peer: DiscoPublicKey,
        server: DiscoPublicKey,
        addrs: impl IntoIterator<Item = SocketAddr>,
        vni: u32,
        receive_only: Option<ReceiveOnly>,
    ) {
        self.by_addr_vni
            .retain(|_, a| !(a.peer == peer && a.server == server));
        for addr in addrs {
            self.by_addr_vni.insert(
                (addr, vni),
                Attribution {
                    peer,
                    server,
                    receive_only,
                },
            );
        }
        if receive_only.is_some() {
            self.cap_receive_only(&peer);
        }
    }

    /// The path in use on `old_server` was just replaced by one on `new_server`. On the same
    /// server its bindings are gone (the relay forwards only the new one), so its attribution
    /// goes too. On another server the peer may still send through it, so it is kept as
    /// receive-only.
    fn release_addrs(
        &mut self,
        peer: &DiscoPublicKey,
        old_server: DiscoPublicKey,
        new_server: DiscoPublicKey,
        now: Instant,
        idle: Duration,
    ) {
        if old_server == new_server {
            self.by_addr_vni
                .retain(|_, a| !(a.peer == *peer && a.server == old_server));
            return;
        }
        self.keep_for_receiving(peer, old_server, now, idle);
        self.cap_receive_only(peer);
    }

    /// Nothing is sent to `peer` through `server` any more, but the peer may still send through it.
    /// So keep its attribution as receive-only, until it has been idle for `idle`.
    fn keep_for_receiving(
        &mut self,
        peer: &DiscoPublicKey,
        server: DiscoPublicKey,
        now: Instant,
        idle: Duration,
    ) {
        for a in self.by_addr_vni.values_mut() {
            if a.peer == *peer && a.server == server && a.receive_only.is_none() {
                a.receive_only = Some(ReceiveOnly::new(now, idle));
            }
        }
    }

    /// Keep at most [`MAX_RECEIVE_ONLY`] receive-only relay servers for `peer`, dropping the
    /// ones nearest to expiry first.
    fn cap_receive_only(&mut self, peer: &DiscoPublicKey) {
        let now = Instant::now();
        self.by_addr_vni
            .retain(|_, a| a.peer != *peer || a.receive_only.is_none_or(|r| now < r.until));
        let mut servers: Vec<(Instant, DiscoPublicKey)> = Vec::new();
        for a in self.by_addr_vni.values() {
            if a.peer == *peer
                && let Some(r) = a.receive_only
                && !servers.iter().any(|(_, s)| *s == a.server)
            {
                servers.push((r.until, a.server));
            }
        }
        if servers.len() <= MAX_RECEIVE_ONLY {
            return;
        }
        servers.sort_by_key(|(until, _)| *until);
        let drop: Vec<_> = servers[..servers.len() - MAX_RECEIVE_ONLY]
            .iter()
            .map(|(_, s)| *s)
            .collect();
        self.by_addr_vni.retain(|_, a| {
            !(a.peer == *peer && a.receive_only.is_some() && drop.contains(&a.server))
        });
    }

    /// Drop a peer's relay paths entirely (it left the netmap, or the caller is tearing it down).
    pub(crate) fn remove(&mut self, peer: &DiscoPublicKey) {
        self.forget_addrs(peer);
        self.by_peer.remove(peer);
        self.candidates.remove(peer);
    }

    /// Move `peer`'s relay state from the disco key `previous` to `current`, as Go keeps it on the
    /// endpoint when the active disco key changes (`endpoint.changedActiveDiscoLocked` and
    /// `invalidateDiscoPathLocked`, `wgengine/magicsock/endpoint.go:1717-1724,2322-2338`).
    ///
    /// Go keeps `bestAddr`, a relay address included, so data is still copied to it, but ends its
    /// trust, forgets the pings in flight and stops the relay handshakes of the endpoint
    /// (`relayManager.stopWork`). So a confirmed path moves untrusted and is re-pinged at once,
    /// while a path that was never confirmed and every candidate are dropped. Inbound attributions
    /// follow the peer, which may still send through them.
    ///
    /// A path already tracked under `current` wins: the peer built it with the key it uses now.
    /// Returns whether a confirmed path moved.
    pub(crate) fn rekey(
        &mut self,
        previous: &DiscoPublicKey,
        current: &DiscoPublicKey,
        now: Instant,
    ) -> bool {
        self.candidates.remove(previous);
        let old = self.by_peer.remove(previous);
        let mut moved = false;
        if let Some(cur) = self.by_peer.get(current) {
            let new_server = cur.endpoint.server_disco;
            if let Some(old) = &old {
                let idle = old.endpoint.steady_state_lifetime;
                self.release_addrs(previous, old.endpoint.server_disco, new_server, now, idle);
            }
        } else if let Some(mut path) = old {
            if let Some(c) = &mut path.confirmed {
                c.trust_until = c.trust_until.min(now);
                path.in_flight.clear();
                self.by_peer.insert(*current, path);
                moved = true;
            } else {
                let (server, idle) = (
                    path.endpoint.server_disco,
                    path.endpoint.steady_state_lifetime,
                );
                self.keep_for_receiving(previous, server, now, idle);
            }
        }
        for a in self.by_addr_vni.values_mut() {
            if a.peer == *previous {
                a.peer = *current;
            }
        }
        self.cap_receive_only(current);
        moved
    }

    /// [`RelayPath::invalidate_trust`] for every peer's path, on a rebind. Receive-only entries
    /// go too: the relay server bound this node's old source, so nothing arrives on them now.
    pub(crate) fn invalidate_trust(&mut self) {
        for path in self
            .by_peer
            .values_mut()
            .chain(self.candidates.values_mut().flatten())
        {
            path.invalidate_trust();
        }
        self.by_addr_vni.retain(|_, a| a.receive_only.is_none());
    }

    /// Keep only the peers in `live`, dropping the rest's relay paths and `(addr, VNI)`
    /// attributions in one pass over each map.
    pub(crate) fn retain(&mut self, live: &std::collections::HashSet<DiscoPublicKey>) {
        self.by_peer.retain(|peer, _| live.contains(peer));
        self.by_addr_vni.retain(|_, a| live.contains(&a.peer));
        self.candidates.retain(|peer, _| live.contains(peer));
    }

    /// Every path that currently wants a relayed ping, with the address to ping through.
    pub(crate) fn wanting_ping(
        &mut self,
        now: Instant,
        refresh_lead: Duration,
    ) -> Vec<(DiscoPublicKey, PathKey, SocketAddr)> {
        let candidates = self
            .candidates
            .iter_mut()
            .flat_map(|(peer, cands)| cands.iter_mut().map(move |p| (peer, p)));
        self.by_peer
            .iter_mut()
            .chain(candidates)
            .filter_map(|(peer, path)| {
                // A quiet peer may have no sends to prune expired probes.
                path.expire_pings(now);
                if !path.wants_ping(now, refresh_lead) {
                    return None;
                }
                // Re-ping the confirmed address when there is one, else the address whose
                // challenge we answered — never a candidate we have heard nothing from.
                let addr = path.confirmed.map(|c| c.addr).or(path.answered_addr)?;
                Some((*peer, path.key(), addr))
            })
            .collect()
    }

    /// Remove every `(addr, vni)` attribution belonging to `peer`.
    fn forget_addrs(&mut self, peer: &DiscoPublicKey) {
        self.by_addr_vni.retain(|_, a| a.peer != *peer);
    }
}

impl ReceiveOnly {
    fn new(now: Instant, idle: Duration) -> Self {
        Self {
            until: deadline_after(now, idle),
            idle,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> DiscoPublicKey {
        DiscoPublicKey::from([b; 32])
    }

    fn endpoint(lamport_id: u64, vni: u32, addr: &str) -> RelayServerEndpoint {
        RelayServerEndpoint {
            server_disco: key(9),
            client_disco: [key(1), key(2)],
            lamport_id,
            vni,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec![addr.parse().unwrap()],
        }
    }

    #[test]
    fn pair_check_accepts_either_slot_order_and_rejects_a_third_party() {
        let ep = endpoint(1, 7, "192.0.2.10:41641");
        assert!(ep.is_for_pair(&key(1), &key(2)));
        assert!(ep.is_for_pair(&key(2), &key(1)));
        assert!(
            !ep.is_for_pair(&key(1), &key(3)),
            "an endpoint allocated for someone else must be refused"
        );
    }

    #[test]
    fn a_newer_lamport_id_supersedes_and_an_older_one_is_ignored() {
        let mut paths = RelayPaths::default();
        assert!(paths.insert(key(2), endpoint(5, 7, "192.0.2.10:41641"), 1));
        assert!(
            !paths.insert(key(2), endpoint(5, 8, "192.0.2.11:41641"), 2),
            "an equal Lamport id does not supersede"
        );
        assert!(
            !paths.insert(key(2), endpoint(4, 9, "192.0.2.12:41641"), 3),
            "an older Lamport id does not supersede"
        );
        assert_eq!(paths.get(&key(2)).unwrap().endpoint.vni, 7);
        assert!(paths.insert(key(2), endpoint(6, 11, "192.0.2.13:41641"), 4));
        assert_eq!(paths.get(&key(2)).unwrap().endpoint.vni, 11);
    }

    #[test]
    fn only_a_refresh_ping_is_forgotten_when_unsent() {
        let now = Instant::now();
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        assert!(path.note_ping_sent([1; 12], relay, now));
        path.forget_ping(&[1; 12], false);
        assert!(path.has_ping(&[1; 12]), "counts toward the handshake");

        assert!(path.note_pong([1; 12], now).is_some());
        assert!(path.note_ping_sent([2; 12], relay, now));
        path.forget_ping(&[2; 12], true);
        assert!(!path.has_ping(&[2; 12]));
    }

    #[test]
    fn a_pong_confirms_the_relay_address_and_trust_expires() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        assert_eq!(path.usable(now), None);

        assert!(path.note_ping_sent([1u8; 12], relay, now));
        assert!(
            path.note_pong([1u8; 12], now + Duration::from_millis(20))
                .is_some()
        );
        assert_eq!(
            path.usable(now + Duration::from_millis(20)),
            Some((relay, 7))
        );
        assert_eq!(
            path.usable(now + TRUST_DURATION + Duration::from_secs(1)),
            None,
            "an unrefreshed relay path must lapse back to DERP"
        );
    }

    #[test]
    fn a_pong_reopens_refreshes_after_an_unreachable_send() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let addr = path.endpoint.addr_ports[0];
        assert!(path.note_ping_sent([1; 12], addr, now));
        assert!(path.note_pong([1; 12], now).is_some());
        let sent = now + TRUST_DURATION;
        assert!(path.note_ping_sent([2; 12], addr, sent));
        path.forget_ping(&[2; 12], true);
        let retry = sent + Duration::from_secs(2);
        assert!(path.note_ping_sent([3; 12], addr, retry));

        let deadline = sent + RELAY_PING_TIMEOUT;
        assert!(
            path.last_addr(deadline - Duration::from_millis(1))
                .is_some()
        );
        assert_eq!(path.last_addr(deadline), None);
        assert!(!path.wants_ping(deadline, Duration::ZERO));

        // The retry's own deadline still allows its pong.
        assert!(path.note_pong([3; 12], deadline).is_some());
        let lapsed = deadline + TRUST_DURATION;
        assert!(path.wants_ping(lapsed, Duration::ZERO));
        assert_eq!(path.last_addr(lapsed).unwrap().addr, addr);
    }

    #[test]
    fn an_unreachable_rival_does_not_stop_refreshes_of_the_confirmed_address() {
        let now = Instant::now();
        let mut offer = endpoint(1, 7, "192.0.2.10:41641");
        let addr = offer.addr_ports[0];
        let rival = "192.0.2.11:41641".parse().unwrap();
        offer.addr_ports.push(rival);
        let mut path = RelayPath::new(offer, 1);
        assert!(path.note_ping_sent([1; 12], addr, now));
        assert!(path.note_pong([1; 12], now).is_some());
        assert!(path.note_ping_sent([2; 12], rival, now));
        path.forget_ping(&[2; 12], true);

        let lapsed = now + TRUST_DURATION;
        assert!(path.wants_ping(lapsed, Duration::ZERO));
        assert_eq!(path.last_addr(lapsed).unwrap().addr, addr);
    }

    #[test]
    fn a_refresh_send_error_does_not_silence_a_newer_confirmation() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let addr = path.endpoint.addr_ports[0];
        assert!(path.note_ping_sent([1; 12], addr, now));
        assert!(path.note_pong([1; 12], now).is_some());
        assert!(path.note_ping_sent([2; 12], addr, now));
        assert!(path.note_ping_sent([3; 12], addr, now));
        let later = now + Duration::from_secs(1);
        assert!(path.note_pong([3; 12], later).is_some());
        path.forget_ping(&[2; 12], true);
        assert!(path.wants_ping(later + TRUST_DURATION, Duration::ZERO));
    }

    #[test]
    fn an_unreachable_relay_has_a_bounded_refresh_window() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let addr = path.endpoint.addr_ports[0];
        assert!(path.note_ping_sent([1; 12], addr, now));
        assert!(path.note_pong([1; 12], now).is_some());
        path.note_bad_endpoint(addr, 7, now, now);

        // A local send error forgets the ping, so it will never time out.
        let retry = now + Duration::from_secs(2);
        assert!(path.wants_ping(retry, Duration::ZERO));
        assert!(path.note_ping_sent([2; 12], addr, retry));
        path.forget_ping(&[2; 12], true);
        path.note_bad_endpoint(addr, 7, retry, retry);
        assert!(!path.wants_ping(now + RELAY_PING_TIMEOUT, Duration::ZERO));
    }

    // Go wgengine/magicsock/endpoint.go:1887-1898. Only the relay address and VNI that
    // failed lose trust. The allocation stays so the refresh ping can win it back.
    #[test]
    fn an_unreachable_relay_loses_trust_only_for_its_own_address_and_vni() {
        let now = Instant::now();
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let other: SocketAddr = "192.0.2.11:41641".parse().unwrap();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        assert!(path.note_ping_sent([1u8; 12], relay, now));
        assert!(path.note_pong([1u8; 12], now).is_some());
        let later = now + Duration::from_secs(1);

        path.note_bad_endpoint(other, 7, later, later);
        path.note_bad_endpoint(relay, 8, later, later);
        assert_eq!(path.usable(later), Some((relay, 7)));

        path.note_bad_endpoint(relay, 7, later, later);
        assert_eq!(path.usable(later), None);
        assert!(path.wants_ping(later, Duration::ZERO));
    }

    /// The error of a send that began before the last pong says nothing about the relay now.
    #[test]
    fn a_late_send_error_does_not_end_renewed_trust() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        assert!(path.note_ping_sent([1; 12], relay, at(0)));
        assert!(path.note_pong([1; 12], at(0)).is_some());

        // A send starts at 1 s. The relay answers at 2 s, then the send fails.
        assert!(path.note_ping_sent([2; 12], relay, at(1)));
        assert!(path.note_pong([2; 12], at(2)).is_some());
        path.note_bad_endpoint(relay, 7, at(1), at(3));
        assert_eq!(path.usable(at(3)), Some((relay, 7)));
        assert!(path.wants_ping(at(2) + TRUST_DURATION, Duration::ZERO));

        // A send that started after the answer still ends the trust.
        path.note_bad_endpoint(relay, 7, at(3), at(3));
        assert_eq!(path.usable(at(3)), None);
    }

    #[test]
    fn a_faster_rival_takes_over_and_a_slower_one_does_not_refresh_the_incumbent() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let b: SocketAddr = "192.0.2.11:41641".parse().unwrap();

        // `a` confirms with a 100ms round trip.
        assert!(path.note_ping_sent([1u8; 12], a, now));
        path.note_pong([1u8; 12], now + Duration::from_millis(100));
        assert_eq!(path.usable(now + Duration::from_millis(100)), Some((a, 7)));

        // A slower rival neither takes over nor extends `a`'s trust window.
        let held = now + Duration::from_millis(100) + TRUST_DURATION;
        assert!(path.note_ping_sent([2u8; 12], b, now));
        assert_eq!(
            path.note_pong([2u8; 12], now + Duration::from_millis(300)),
            Some((b, Duration::from_millis(300))),
            "a losing pong still reports the address it answered for, so the caller can tell it \
             apart from the confirmed one"
        );
        assert_eq!(path.usable(now + Duration::from_millis(300)), Some((a, 7)));
        assert_eq!(
            path.usable(held + Duration::from_millis(1)),
            None,
            "a rival pong must not keep the incumbent alive past its own trust"
        );

        // A faster rival does take over.
        let later = held + Duration::from_secs(1);
        assert!(path.note_ping_sent([3u8; 12], a, later));
        path.note_pong([3u8; 12], later + Duration::from_millis(100));
        assert!(path.note_ping_sent([4u8; 12], b, later));
        assert_eq!(
            path.note_pong([4u8; 12], later + Duration::from_millis(10)),
            Some((b, Duration::from_millis(10)))
        );
        assert_eq!(path.usable(later + Duration::from_millis(10)), Some((b, 7)));
    }

    /// Go compares two addresses of one relay server with `betterAddr`, as it does two direct ones
    /// (`wgengine/magicsock/endpoint.go:2020-2047`): a gain of 1% or less changes nothing, and an
    /// IPv6 address is worth a small latency loss.
    #[test]
    fn a_rival_relay_address_is_ranked_as_go_ranks_it() {
        let now = Instant::now();
        let v4: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let other_v4: SocketAddr = "192.0.2.11:41641".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:41641".parse().unwrap();
        let confirmed = |incumbent: SocketAddr, rival: SocketAddr, rival_ms: u64| {
            let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
            assert!(path.note_ping_sent([1u8; 12], incumbent, now));
            path.note_pong([1u8; 12], now + Duration::from_millis(100));
            assert!(path.note_ping_sent([2u8; 12], rival, now));
            path.note_pong([2u8; 12], now + Duration::from_millis(rival_ms));
            path.usable(now + Duration::from_millis(rival_ms))
                .unwrap()
                .0
        };
        assert_eq!(
            confirmed(v4, other_v4, 99),
            v4,
            "1% faster is no reason to move"
        );
        assert_eq!(confirmed(v4, other_v4, 90), other_v4, "10% faster is");
        assert_eq!(confirmed(v4, v6, 105), v6, "IPv6 outweighs 5% more latency");
        assert_eq!(
            confirmed(v6, v4, 95),
            v6,
            "and is kept over a 5% faster IPv4 address"
        );
    }

    #[test]
    fn a_slower_relay_wins_only_after_the_incumbent_expires() {
        let mut ep = endpoint(1, 7, "192.0.2.10:41641");
        let incumbent = ep.addr_ports[0];
        let rival = "192.0.2.11:41641".parse().unwrap();
        ep.addr_ports.push(rival);
        let mut path = RelayPath::new(ep, 1);
        path.note_answered(incumbent);
        let now = Instant::now();
        assert!(path.note_ping_sent([1; 12], incumbent, now));
        assert!(path.note_pong([1; 12], now).is_some());

        // Both probes leave while the incumbent is trusted. Trust at pong time decides.
        let expiry = now + TRUST_DURATION;
        let sent = expiry - Duration::from_millis(100);
        assert!(path.note_ping_sent([2; 12], rival, sent));
        assert!(path.note_ping_sent([3; 12], rival, sent));
        let before = expiry - Duration::from_millis(1);
        assert!(path.note_pong([2; 12], before).is_some());
        assert_eq!(path.usable(before), Some((incumbent, 7)));
        assert_eq!(path.usable(expiry), None);

        let after = expiry + Duration::from_millis(1);
        assert!(path.note_pong([3; 12], after).is_some());
        assert_eq!(path.usable(after), Some((rival, 7)));
        assert_eq!(path.latency(), Some(after - sent));
        assert_eq!(path.usable(after + TRUST_DURATION), None);
    }

    #[test]
    fn initial_handshake_pong_can_arrive_after_the_refresh_timeout() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = path.endpoint.addr_ports[0];
        path.note_answered(relay);
        assert!(path.note_ping_sent([1; 12], relay, now));
        let elapsed = RELAY_PING_TIMEOUT + Duration::from_secs(1);
        assert!(elapsed < path.endpoint.bind_lifetime);
        assert!(path.note_ping_sent([2; 12], relay, now + RELAY_PING_TIMEOUT));
        assert_eq!(
            path.note_pong([1; 12], now + elapsed),
            Some((relay, elapsed))
        );
        assert_eq!(path.usable(now + elapsed), Some((relay, 7)));

        // The retry was sent before confirmation. Its reply cannot refresh this path,
        // even if it arrives within the normal refresh timeout.
        let confirmed = now + elapsed;
        assert_eq!(
            path.note_pong([2; 12], confirmed + Duration::from_secs(3)),
            None
        );
        assert_eq!(path.latency(), Some(elapsed));
        assert_eq!(path.usable(confirmed + TRUST_DURATION), None);
    }

    #[test]
    fn handshake_retries_do_not_extend_the_bind_deadline() {
        for (advertised, limit) in [(60, 30), (3, 3)] {
            let mut ep = endpoint(1, 7, "192.0.2.10:41641");
            ep.bind_lifetime = Duration::from_secs(advertised);
            let mut path = RelayPath::new(ep, 1);
            let relay = path.endpoint.addr_ports[0];
            let deadline = path.handshake_started + Duration::from_secs(limit);
            path.note_answered(relay);
            assert!(path.note_ping_sent([1; 12], relay, deadline - Duration::from_secs(1)));
            assert_eq!(path.note_pong([1; 12], deadline), None);
            assert!(!path.wants_ping(deadline, Duration::ZERO));
            assert!(!path.note_ping_sent([2; 12], relay, deadline));
        }
    }

    #[test]
    fn a_rebind_does_not_extend_an_unconfirmed_handshake() {
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = path.endpoint.addr_ports[0];
        let now = Instant::now();
        path.handshake_started = now - Duration::from_secs(20);
        let deadline = path.handshake_started + path.endpoint.bind_lifetime;
        path.note_answered(relay);
        assert!(path.note_ping_sent([1; 12], relay, now));

        path.invalidate_trust();
        assert_eq!(
            path.note_pong([1; 12], deadline),
            None,
            "the bind deadline still applies to a ping sent before the rebind"
        );
        assert!(path.note_ping_sent([2; 12], relay, now));
        assert_eq!(path.note_pong([2; 12], deadline), None);
        assert!(!path.wants_ping(deadline, Duration::ZERO));
    }

    /// A relayed ping sent before a rebind is kept: its pong confirms the path again, during the
    /// handshake and on a confirmed path, as Go keeps `sentPing` and the handshake's `sentPingAt`
    /// across a rebind (`endpoint.go:1903-1912`, `relaymanager.go:1010-1023`).
    #[test]
    fn a_relayed_ping_sent_before_a_rebind_still_confirms_the_path() {
        let now = Instant::now();
        let mut handshake = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = handshake.endpoint.addr_ports[0];
        handshake.note_answered(relay);
        assert!(handshake.note_ping_sent([1; 12], relay, now));
        handshake.invalidate_trust();
        assert!(handshake.note_pong([1; 12], now).is_some());
        assert_eq!(handshake.usable(now), Some((relay, 7)));

        let mut confirmed = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        confirmed.note_answered(relay);
        assert!(confirmed.note_ping_sent([1; 12], relay, now));
        assert!(confirmed.note_pong([1; 12], now).is_some());
        assert!(confirmed.note_ping_sent([2; 12], relay, now));
        confirmed.invalidate_trust();
        assert_eq!(confirmed.usable(now), None, "the rebind drops the trust");
        assert!(confirmed.note_pong([2; 12], now).is_some());
        assert_eq!(confirmed.usable(now), Some((relay, 7)));
    }

    /// A relayed ping already past its timeout at the rebind is dropped then, so it cannot hold
    /// one of the capped in-flight slots while the path revalidates.
    #[test]
    fn a_rebind_drops_relayed_pings_past_their_timeout() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = path.endpoint.addr_ports[0];
        path.note_answered(relay);
        assert!(path.note_ping_sent([1; 12], relay, now));
        assert!(path.note_pong([1; 12], now).is_some());
        assert!(path.note_ping_sent([2; 12], relay, now - RELAY_PING_TIMEOUT));
        path.invalidate_trust();
        assert!(!path.in_flight.contains_key(&[2; 12]));
    }

    /// A refresh ping keeps its own five-second deadline across a rebind: one answered just
    /// inside it confirms the path again and one answered just after it does not, although the
    /// rebind dropped the confirmed address (`endpoint.go:1249-1264,1411-1415,1903-1912`).
    #[test]
    fn a_refresh_ping_keeps_its_timeout_across_a_rebind() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = path.endpoint.addr_ports[0];
        path.note_answered(relay);
        let start = now - Duration::from_secs(4);
        assert!(path.note_ping_sent([1; 12], relay, start));
        assert!(path.note_pong([1; 12], start).is_some());
        assert!(path.note_ping_sent([2; 12], relay, start));
        assert!(path.note_ping_sent([3; 12], relay, start));
        path.invalidate_trust();

        let late = start + RELAY_PING_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            path.note_pong([2; 12], late),
            None,
            "a refresh pong after its 5 s timeout must not restore trust"
        );
        assert_eq!(path.usable(late), None);

        let in_time = start + RELAY_PING_TIMEOUT - Duration::from_millis(1);
        assert!(path.note_pong([3; 12], in_time).is_some());
        assert_eq!(path.usable(in_time), Some((relay, 7)));
    }

    /// A handshake ping refused because the bind window has closed leaves a refresh probe that is
    /// still inside its own deadline in place, so its pong can still restore trust after a rebind.
    #[test]
    fn a_refused_handshake_ping_keeps_live_refresh_probes() {
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        path.endpoint.bind_lifetime = Duration::from_secs(1);
        let relay = path.endpoint.addr_ports[0];
        path.note_answered(relay);
        let start = Instant::now() - Duration::from_secs(2);
        assert!(path.note_ping_sent([1; 12], relay, start));
        assert!(path.note_pong([1; 12], start).is_some());
        assert!(path.note_ping_sent([2; 12], relay, start));
        path.invalidate_trust();

        let now = Instant::now();
        assert!(
            !path.note_ping_sent([3; 12], relay, now + Duration::from_secs(2)),
            "the bind window has closed"
        );
        let in_time = now + Duration::from_millis(2500);
        assert!(in_time < start + RELAY_PING_TIMEOUT);
        assert!(path.note_pong([2; 12], in_time).is_some());
        assert_eq!(path.usable(in_time), Some((relay, 7)));
    }

    /// A handshake ping keeps the bind deadline across a rebind, not the five-second refresh
    /// timeout: six seconds into a live bind its pong still confirms the path
    /// (`relaymanager.go:928-933,1010-1031`).
    #[test]
    fn a_handshake_ping_keeps_the_bind_deadline_across_a_rebind() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = path.endpoint.addr_ports[0];
        assert!(path.endpoint.bind_lifetime > Duration::from_secs(6));
        let sent = now - Duration::from_secs(6);
        path.handshake_started = sent;
        path.note_answered(relay);
        assert!(path.note_ping_sent([1; 12], relay, sent));
        path.invalidate_trust();
        assert!(path.note_pong([1; 12], now).is_some());
        assert_eq!(path.usable(now), Some((relay, 7)));
    }

    /// A refresh ping still in flight at a rebind is matched by its transaction id whatever port
    /// the relay answers from, as before the rebind (`endpoint.go:1962-1968,2020-2047`). An
    /// unknown transaction id from that port is still refused while the handshake is bound.
    #[test]
    fn a_refresh_pong_from_another_relay_port_is_accepted_across_a_rebind() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = path.endpoint.addr_ports[0];
        let other_port: SocketAddr = "192.0.2.10:3478".parse().unwrap();
        path.note_answered(relay);
        assert!(path.note_ping_sent([1; 12], relay, now));
        assert!(path.note_pong([1; 12], now).is_some());
        assert!(path.note_ping_sent([2; 12], relay, now));
        path.invalidate_trust();

        assert!(!path.accepts_pong_from(other_port, &[9; 12]));
        assert!(path.accepts_pong_from(other_port, &[2; 12]));
        assert!(path.note_pong([2; 12], now).is_some());
        assert_eq!(path.usable(now), Some((relay, 7)));
    }

    #[test]
    fn a_rebind_cannot_revive_an_expired_bind() {
        let mut paths = RelayPaths::default();
        let peer = key(2);
        assert!(paths.insert(peer, endpoint(1, 7, "192.0.2.10:41641"), 1));
        let path = paths.get_mut(&peer).unwrap();
        path.handshake_started = Instant::now() - path.endpoint.bind_lifetime;
        assert_eq!(paths.peer_for_server(&key(9), 7), None);
        paths.invalidate_trust();
        assert_eq!(paths.peer_for_server(&key(9), 7), None);
        assert!(paths.insert(peer, endpoint(2, 7, "192.0.2.10:41641"), 2));
        assert_eq!(paths.peer_for_server(&key(9), 7), Some(peer));
    }

    #[test]
    fn a_confirmed_path_can_revalidate_after_its_initial_bind_deadline() {
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = path.endpoint.addr_ports[0];
        let now = Instant::now();
        let start = now - path.endpoint.bind_lifetime;
        path.handshake_started = start;
        path.note_answered(relay);
        assert!(path.note_ping_sent([1; 12], relay, start));
        assert!(path.note_pong([1; 12], start).is_some());

        path.invalidate_trust();
        let retry = Instant::now();
        assert!(path.wants_ping(retry, Duration::ZERO));
        assert!(path.note_ping_sent([2; 12], relay, retry));
        assert!(path.note_pong([2; 12], retry).is_some());
        assert_eq!(path.usable(retry), Some((relay, 7)));
    }

    #[test]
    fn refresh_pongs_expire_even_without_another_send() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay = path.endpoint.addr_ports[0];
        path.note_answered(relay);
        assert!(path.note_ping_sent([1; 12], relay, now));
        assert!(path.note_pong([1; 12], now).is_some());

        // Both replies arrive after trust lapses. Only the second probe is still live.
        let sent = now + TRUST_DURATION - Duration::from_secs(1);
        let tick = Duration::from_millis(1);
        assert!(path.note_ping_sent([2; 12], relay, sent));
        assert!(path.note_ping_sent([3; 12], relay, sent + tick));
        let deadline = sent + RELAY_PING_TIMEOUT;
        assert_eq!(path.note_pong([2; 12], deadline), None);
        assert_eq!(path.usable(deadline), None);
        assert_eq!(path.latency(), Some(Duration::ZERO));
        assert_eq!(
            path.note_pong([3; 12], deadline),
            Some((relay, RELAY_PING_TIMEOUT - tick))
        );
        assert_eq!(path.usable(deadline), Some((relay, 7)));
    }

    #[test]
    fn an_unsolicited_pong_confirms_nothing() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        assert!(path.note_pong([9u8; 12], now).is_none());
        assert_eq!(path.usable(now), None);
    }

    #[test]
    fn a_transaction_id_is_single_use() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        assert!(path.note_ping_sent([3u8; 12], relay, now));
        assert!(path.note_pong([3u8; 12], now).is_some());
        assert!(
            path.note_pong([3u8; 12], now).is_none(),
            "a replayed pong must not re-confirm"
        );
    }

    #[test]
    fn in_flight_refresh_pings_are_capped_and_pruned() {
        let now = Instant::now();
        let mut path = RelayPath::new(endpoint(1, 7, "192.0.2.10:41641"), 1);
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        path.note_answered(relay);
        assert!(path.note_ping_sent([255; 12], relay, now));
        assert!(path.note_pong([255; 12], now).is_some());
        for i in 0..MAX_RELAY_PINGS_IN_FLIGHT {
            assert!(path.note_ping_sent([i as u8; 12], relay, now));
        }
        assert!(
            !path.note_ping_sent([200u8; 12], relay, now),
            "the cap must refuse the next ping"
        );
        // Once the outstanding ones time out they are pruned and room reappears.
        let later = now + RELAY_PING_TIMEOUT + Duration::from_secs(1);
        assert!(path.note_ping_sent([201u8; 12], relay, later));
    }

    #[test]
    fn attribution_follows_the_peer_and_is_dropped_with_it() {
        let mut paths = RelayPaths::default();
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
        paths.set_confirmed_addrs(key(2), key(9), [relay], 7);
        assert_eq!(paths.peer_for_addr(relay, 7, Instant::now()), Some(key(2)));
        assert_eq!(
            paths.peer_for_addr(relay, 8, Instant::now()),
            None,
            "the VNI is part of the key"
        );
        paths.remove(&key(2));
        assert_eq!(paths.peer_for_addr(relay, 7, Instant::now()), None);
    }

    #[test]
    fn attribution_is_replaced_not_accumulated() {
        let mut paths = RelayPaths::default();
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);

        // A relay that answers from a fresh source port on every refresh pong. Without
        // replacement each round would leave another entry behind for this one peer.
        for port in 50_000u16..50_064 {
            let observed: SocketAddr = format!("192.0.2.10:{port}").parse().unwrap();
            paths.set_confirmed_addrs(key(2), key(9), [relay, observed], 7);
            assert_eq!(
                paths.peer_for_addr(observed, 7, Instant::now()),
                Some(key(2))
            );
        }

        assert_eq!(
            paths.by_addr_vni.len(),
            2,
            "the map must hold only the addresses in use, not one per pong ever seen"
        );
        assert_eq!(paths.peer_for_addr(relay, 7, Instant::now()), Some(key(2)));
        assert_eq!(
            paths.peer_for_addr("192.0.2.10:50000".parse().unwrap(), 7, Instant::now()),
            None,
            "a source port the relay has stopped using must stop attributing"
        );
    }

    #[test]
    fn replacing_attribution_leaves_another_peers_entries_alone() {
        let mut paths = RelayPaths::default();
        let a: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let b: SocketAddr = "192.0.2.11:41641".parse().unwrap();
        paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
        paths.insert(key(3), endpoint(1, 8, "192.0.2.11:41641"), 1);
        paths.set_confirmed_addrs(key(2), key(9), [a], 7);
        paths.set_confirmed_addrs(key(3), key(9), [b], 8);

        paths.set_confirmed_addrs(key(2), key(9), [a], 7);
        assert_eq!(paths.peer_for_addr(b, 8, Instant::now()), Some(key(3)));
    }

    #[test]
    fn a_challenge_is_matched_by_server_key_and_vni() {
        let mut paths = RelayPaths::default();
        paths.insert(key(2), endpoint(1, 7, "192.0.2.10:41641"), 1);
        assert_eq!(paths.peer_for_server(&key(9), 7), Some(key(2)));
        assert_eq!(paths.peer_for_server(&key(9), 8), None);
        assert_eq!(paths.peer_for_server(&key(8), 7), None);
    }

    /// Go `relaymanager_test.go:TestRelayManager_handleNewServerEndpointRunLoop` (capability
    /// version 129 reworked the Go code it tests), for the cases this per-peer model shares with
    /// Go's per-`(endpoint, server)` one: an allocation from the same relay server for the same
    /// peer supersedes on a higher Lamport id whether or not the VNI changes
    /// (`eq-server-ep-neq-VNI-higher-lamport`, `eq-server-endpoint-vni-higher-lamport`), a lower
    /// one changes nothing on either VNI (both `…-lower-lamport` cases) and neither does an equal
    /// one, and stopping the work leaves both
    /// lookups empty (Go's cleanup, `wantHandshakeWorkCount(t, rm, 0)`).
    #[test]
    fn same_server_supersedes_by_lamport_and_remove_empties_both_maps() {
        let mut paths = RelayPaths::default();
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let observed: SocketAddr = "192.0.2.10:50000".parse().unwrap();
        // The stored path's handshake generation is asserted too: the bind we send for an
        // allocation and the challenge answer we derive from the stored path must carry the same
        // one (Go's relay server refuses an answer whose generation differs from the bind's,
        // `net/udprelay/server.go`).
        let assert_only = |paths: &mut RelayPaths,
                           peer: DiscoPublicKey,
                           lamport: u64,
                           vni: u32,
                           generation: u32| {
            let path = paths.get(&peer).expect("path");
            assert_eq!(
                (path.endpoint.lamport_id, path.endpoint.vni, path.generation),
                (lamport, vni, generation)
            );
            assert_eq!(paths.peer_for_server(&key(9), vni), Some(peer));
            assert_eq!(paths.by_addr_vni.len(), 2);
            assert_eq!(paths.peer_for_addr(relay, vni, Instant::now()), Some(peer));
            assert_eq!(
                paths.peer_for_addr(observed, vni, Instant::now()),
                Some(peer)
            );
        };

        // Lamport 1 / VNI 1, then lamport 2 / VNI 2, from the same server for the same peer.
        assert!(paths.insert(key(2), endpoint(1, 1, "192.0.2.10:41641"), 1));
        paths.set_confirmed_addrs(key(2), key(9), [relay, observed], 1);
        assert_only(&mut paths, key(2), 1, 1, 1);
        assert!(paths.insert(key(2), endpoint(2, 2, "192.0.2.10:41641"), 2));
        assert_eq!(
            paths.peer_for_server(&key(9), 1),
            None,
            "the superseded allocation must no longer match a server challenge"
        );
        assert!(
            paths.by_addr_vni.is_empty(),
            "the superseded allocation's attributions must go with it"
        );
        paths.set_confirmed_addrs(key(2), key(9), [relay, observed], 2);
        assert_only(&mut paths, key(2), 2, 2, 2);

        // An older allocation arriving late, on another VNI (`eq-server-ep-neq-VNI-lower-lamport`)
        // or on the same one (`eq-server-endpoint-vni-lower-lamport`), or an equal Lamport id,
        // changes nothing.
        for (lamport, vni) in [(1, 1), (1, 2), (2, 2), (2, 1)] {
            assert!(
                !paths.insert(key(2), endpoint(lamport, vni, "192.0.2.10:41641"), 3),
                "lamport {lamport} / VNI {vni} must not supersede lamport 2"
            );
            assert_only(&mut paths, key(2), 2, 2, 2);
        }

        // The same VNI on a higher Lamport id supersedes too.
        assert!(paths.insert(key(2), endpoint(3, 2, "192.0.2.10:41641"), 4));
        assert!(paths.by_addr_vni.is_empty());
        paths.set_confirmed_addrs(key(2), key(9), [relay, observed], 2);
        assert_only(&mut paths, key(2), 3, 2, 4);

        paths.remove(&key(2));
        assert!(
            paths.by_peer.is_empty(),
            "remove must empty the per-peer map"
        );
        assert!(
            paths.by_addr_vni.is_empty(),
            "remove must empty the address attribution map"
        );
        assert_eq!(paths.peer_for_server(&key(9), 2), None);
        assert_eq!(paths.peer_for_addr(relay, 2, Instant::now()), None);
    }

    /// An endpoint on relay server `server`.
    fn endpoint_on(server: u8, lamport_id: u64, vni: u32, addr: &str) -> RelayServerEndpoint {
        RelayServerEndpoint {
            server_disco: key(server),
            ..endpoint(lamport_id, vni, addr)
        }
    }

    /// Answer `peer`'s handshake on `key` from its first address and confirm it with a pong
    /// measured at `latency`, returning that address.
    fn confirm(
        paths: &mut RelayPaths,
        peer: DiscoPublicKey,
        key: PathKey,
        tx: u8,
        latency: Duration,
    ) -> SocketAddr {
        let now = Instant::now();
        let path = paths.path_mut(&peer, key).expect("path");
        let relay = path.endpoint.addr_ports[0];
        path.note_answered(relay);
        assert!(path.note_ping_sent([tx; 12], relay, now - latency));
        assert!(path.note_pong([tx; 12], now).is_some());
        relay
    }

    #[test]
    fn a_relay_timeout_stops_periodic_pings_but_keeps_later_transactions() {
        let peer = key(2);
        let mut paths = RelayPaths::default();
        assert!(paths.insert(peer, endpoint(1, 7, "192.0.2.10:41641"), 1));
        let addr = confirm(&mut paths, peer, (key(9), 7, 1), 1, Duration::ZERO);
        let path = paths.get_mut(&peer).unwrap();
        let lapsed = Instant::now() + TRUST_DURATION;
        assert!(path.note_ping_sent([2; 12], addr, lapsed));
        assert!(path.note_ping_sent([3; 12], addr, lapsed + Duration::from_secs(1)));
        let timeout = lapsed + RELAY_PING_TIMEOUT;
        assert!(paths.wanting_ping(timeout, Duration::ZERO).is_empty());
        let path = paths.get_mut(&peer).unwrap();
        assert!(path.note_pong([3; 12], timeout).is_some());
        assert!(path.usable(timeout).is_some());
    }

    #[test]
    fn a_reused_allocation_pings_back_from_the_running_bind() {
        let peer = key(2);
        let mut paths = RelayPaths::default();
        let offer = endpoint(1, 7, "192.0.2.10:41641");
        assert!(paths.insert(peer, offer.clone(), 1));
        let addr = confirm(&mut paths, peer, (key(9), 7, 1), 1, Duration::ZERO);
        paths.invalidate_trust();
        paths.get_mut(&peer).unwrap().handshake_started -= offer.bind_lifetime;

        assert!(paths.insert(peer, offer, 2));
        let fresh = (key(9), 7, 2);
        paths.path_mut(&peer, fresh).unwrap().note_answered(addr);
        assert_eq!(paths.handshake_bound_to(&peer, addr, 7), Some(fresh));
    }

    #[test]
    fn a_new_bind_after_rebind_keeps_the_old_refresh_transaction() {
        let peer = key(2);
        let mut paths = RelayPaths::default();
        let offer = endpoint(1, 7, "192.0.2.10:41641");
        let old = (key(9), 7, 1);
        assert!(paths.insert(peer, offer.clone(), 1));
        let addr = confirm(&mut paths, peer, old, 1, Duration::ZERO);
        let tx = [2; 12];
        assert!(
            paths
                .get_mut(&peer)
                .unwrap()
                .note_ping_sent(tx, addr, Instant::now())
        );
        paths.invalidate_trust();

        assert!(paths.insert(peer, offer, 2));
        assert_eq!(paths.pong_owner(&peer, &tx, addr, 7), Some(old));
    }

    #[test]
    fn the_main_handshake_counts_toward_the_relay_bind_limit() {
        let peer = key(2);
        let mut paths = RelayPaths::default();
        let addr = "192.0.2.10:41641";
        for server in 10..15 {
            assert!(paths.insert(peer, endpoint_on(server, 1, 7, addr), u32::from(server)));
        }
        assert!(!paths.insert(peer, endpoint_on(15, 1, 7, addr), 15));
    }

    #[test]
    fn a_late_send_error_cannot_restart_a_timed_out_relay() {
        let peer = key(2);
        let mut paths = RelayPaths::default();
        assert!(paths.insert(peer, endpoint(1, 7, "192.0.2.10:41641"), 1));
        let addr = confirm(&mut paths, peer, (key(9), 7, 1), 1, Duration::ZERO);
        let lapsed = Instant::now() + TRUST_DURATION;
        let path = paths.get_mut(&peer).unwrap();
        assert!(path.note_ping_sent([2; 12], addr, lapsed));
        let timeout = lapsed + RELAY_PING_TIMEOUT;
        assert!(paths.wanting_ping(timeout, Duration::ZERO).is_empty());
        paths.note_bad_endpoint(&peer, addr, 7, timeout, timeout);
        assert!(paths.wanting_ping(timeout, Duration::ZERO).is_empty());
    }

    #[test]
    fn a_lapsed_relay_leaves_room_for_five_running_binds() {
        let peer = key(2);
        let mut paths = RelayPaths::default();
        let addr = "192.0.2.10:41641";
        assert!(paths.insert(peer, endpoint(1, 7, addr), 1));
        confirm(&mut paths, peer, (key(9), 7, 1), 1, Duration::ZERO);
        paths.get_mut(&peer).unwrap().lapse_trust_for_test();
        for server in 10..15 {
            assert!(paths.insert(peer, endpoint_on(server, 1, 7, addr), u32::from(server)));
        }
        assert!(!paths.insert(peer, endpoint_on(15, 1, 7, addr), 15));
        assert!(paths.last_addr(&peer, Instant::now()).is_some());
    }

    /// Go compares Lamport IDs per relay server and VNI across every endpoint first
    /// (`relaymanager.go:759-775`): another peer's running bind on the same server and VNI wins
    /// unless the new endpoint is newer, and then it is cancelled.
    #[test]
    fn a_running_bind_on_the_same_server_and_vni_is_ordered_by_lamport_across_peers() {
        let mut paths = RelayPaths::default();
        assert!(paths.insert(key(2), endpoint_on(9, 5, 7, "192.0.2.10:41641"), 1));
        assert!(
            !paths.insert(key(3), endpoint_on(9, 5, 7, "192.0.2.10:41641"), 2),
            "an equal Lamport ID on the same server and VNI is a duplicate"
        );
        assert!(paths.path(&key(2), (key(9), 7, 1)).is_some());
        assert!(paths.insert(key(3), endpoint_on(9, 6, 7, "192.0.2.10:41641"), 3));
        assert!(
            paths.path(&key(2), (key(9), 7, 1)).is_none(),
            "the older bind is cancelled"
        );
        assert_eq!(paths.peer_for_server(&key(9), 7), Some(key(3)));
        // Another server may use the same VNI: no ordering between the two.
        assert!(paths.insert(key(2), endpoint_on(8, 1, 7, "192.0.2.11:41641"), 4));
    }

    /// An older offer that arrives late starts a candidate on the server of the path in use.
    /// Offering the path in use again cancels that candidate, and must not take the inbound
    /// attribution of the trusted path with it.
    #[test]
    fn cancelling_a_candidate_keeps_the_attribution_of_the_path_in_use() {
        let peer = key(2);
        let addr = "192.0.2.10:41641";
        let mut paths = RelayPaths::default();
        assert!(paths.insert(peer, endpoint_on(9, 10, 7, addr), 1));
        let relay = confirm(
            &mut paths,
            peer,
            (key(9), 7, 1),
            1,
            Duration::from_millis(10),
        );
        paths.attribute(peer, key(9), [relay], 7, None);

        assert!(paths.insert(peer, endpoint_on(9, 9, 8, addr), 2));
        assert!(paths.path(&peer, (key(9), 8, 2)).is_some(), "a candidate");
        assert!(!paths.insert(peer, endpoint_on(9, 10, 7, addr), 3));
        assert!(paths.path(&peer, (key(9), 8, 2)).is_none(), "cancelled");
        assert_eq!(paths.peer_for_addr(relay, 7, Instant::now()), Some(peer));
    }

    /// Minor: the first candidate to finish must not erase a bind still running on another
    /// server. Go deletes only the finished server's work (`relaymanager.go:709-727`), so the
    /// other bind keeps its probes and can still win, in either completion order.
    #[test]
    fn a_running_bind_survives_another_servers_promotion_in_either_order() {
        let peer = key(2);
        let (ka, kb) = ((key(9), 7, 1), (key(8), 8, 2));

        // B finishes first, while A (the path in use) is still binding.
        let mut paths = RelayPaths::default();
        assert!(paths.insert(peer, endpoint_on(9, 1, 7, "192.0.2.10:41641"), 1));
        assert!(paths.insert(peer, endpoint_on(8, 1, 8, "192.0.2.11:41641"), 2));
        let a_addr = paths.path(&peer, ka).unwrap().endpoint.addr_ports[0];
        let now = Instant::now();
        {
            let a = paths.path_mut(&peer, ka).unwrap();
            a.note_answered(a_addr);
            assert!(a.note_ping_sent([0xA; 12], a_addr, now));
        }
        let b_addr = confirm(&mut paths, peer, kb, 0xB, Duration::from_millis(200));
        assert_eq!(
            paths.promote(&peer, kb, [b_addr, b_addr], now),
            Promotion::Installed
        );
        assert!(paths.is_current(&peer, kb));
        let a = paths
            .path(&peer, ka)
            .expect("A's bind is kept as a candidate");
        assert!(a.has_ping(&[0xA; 12]), "with its probe still in flight");
        assert_eq!(paths.pong_owner(&peer, &[0xA; 12], a_addr, 7), Some(ka));
        // A answers faster and takes over.
        assert!(
            paths
                .path_mut(&peer, ka)
                .unwrap()
                .note_pong([0xA; 12], now)
                .is_some()
        );
        assert_eq!(
            paths.promote(&peer, ka, [a_addr, a_addr], now),
            Promotion::Installed
        );
        assert!(paths.is_current(&peer, ka));

        // A finishes first: it is the path in use, and B is then judged against it.
        let mut paths = RelayPaths::default();
        assert!(paths.insert(peer, endpoint_on(9, 1, 7, "192.0.2.10:41641"), 1));
        assert!(paths.insert(peer, endpoint_on(8, 1, 8, "192.0.2.11:41641"), 2));
        confirm(&mut paths, peer, ka, 0xA, Duration::ZERO);
        let b_addr = confirm(&mut paths, peer, kb, 0xB, Duration::from_millis(200));
        assert_eq!(
            paths.promote(&peer, kb, [b_addr, b_addr], Instant::now()),
            Promotion::ReceiveOnly
        );
        assert!(paths.is_current(&peer, ka));
    }

    /// A confirmed relay path this node does not send through still attributes inbound data while
    /// the peer is verifiably active on it. A lookup alone never extends it; [`RelayPaths::renew`]
    /// does, for that peer on that exact address and VNI. It goes after its idle lifetime, on a
    /// rebind, and with the peer, and at most [`MAX_RECEIVE_ONLY`] relay servers are kept per
    /// peer.
    #[test]
    fn receive_only_attribution_lives_while_the_peer_is_active() {
        let peer = key(2);
        let mut paths = RelayPaths::default();
        let addr: SocketAddr = "192.0.2.11:41641".parse().unwrap();
        let now = Instant::now();
        let idle = Duration::from_secs(300);
        paths.attribute(peer, key(8), [addr], 8, Some(ReceiveOnly::new(now, idle)));
        assert_eq!(paths.peer_for_addr(addr, 8, now + idle / 2), Some(peer));
        assert_eq!(
            paths.peer_for_addr(addr, 8, now + idle),
            None,
            "a lookup does not extend it"
        );

        paths.renew(&key(3), addr, 8, now + idle / 2);
        assert_eq!(
            paths.peer_for_addr(addr, 8, now + idle),
            None,
            "another peer's activity"
        );
        paths.renew(&peer, addr, 9, now + idle / 2);
        assert_eq!(
            paths.peer_for_addr(addr, 8, now + idle),
            None,
            "another VNI"
        );
        paths.renew(&peer, addr, 8, now + idle / 2);
        assert_eq!(
            paths.peer_for_addr(addr, 8, now + idle),
            Some(peer),
            "verified activity extends it"
        );
        paths.renew(&peer, addr, 8, now + idle * 3);
        assert!(
            paths.by_addr_vni.is_empty(),
            "renewing a lapsed entry drops it"
        );

        for s in 0..=MAX_RECEIVE_ONLY as u8 {
            let a = SocketAddr::from(([192, 0, 2, 20 + s], 41641));
            let later = now + Duration::from_secs(u64::from(s));
            paths.attribute(
                peer,
                key(40 + s),
                [a],
                8,
                Some(ReceiveOnly::new(later, idle)),
            );
        }
        assert_eq!(paths.by_addr_vni.len(), MAX_RECEIVE_ONLY, "capped per peer");
        assert_eq!(
            paths.peer_for_addr(SocketAddr::from(([192, 0, 2, 20], 41641)), 8, now),
            None,
            "the one nearest to expiry went first"
        );

        paths.invalidate_trust();
        assert!(paths.by_addr_vni.is_empty(), "a rebind drops them");
    }

    /// Receive-only deadlines never overflow, whatever lifetime they are given.
    #[test]
    fn receive_only_deadlines_saturate() {
        let peer = key(2);
        let mut paths = RelayPaths::default();
        let addr: SocketAddr = "192.0.2.11:41641".parse().unwrap();
        let now = Instant::now();
        paths.attribute(
            peer,
            key(8),
            [addr],
            8,
            Some(ReceiveOnly::new(now, Duration::MAX)),
        );
        paths.renew(&peer, addr, 8, now);
        assert_eq!(
            paths.peer_for_addr(addr, 8, now + MAX_STEADY_STATE_LIFETIME / 2),
            Some(peer)
        );
        assert_eq!(
            paths.peer_for_addr(addr, 8, now + MAX_STEADY_STATE_LIFETIME),
            None,
            "capped at the maximum lifetime"
        );
    }

    /// Go `changedActiveDiscoLocked` (`endpoint.go:1721-1724,2322-2338`): the relay address stays,
    /// untrusted, and the pings and handshakes under the old key end.
    #[test]
    fn a_disco_key_change_keeps_the_confirmed_relay_and_drops_running_binds() {
        let now = Instant::now();
        let (old, new) = (key(2), key(3));
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let mut paths = RelayPaths::default();
        assert!(paths.insert(old, endpoint(1, 7, "192.0.2.10:41641"), 1));
        let path = paths.get_mut(&old).unwrap();
        assert!(path.note_ping_sent([1u8; 12], relay, now));
        assert!(path.note_pong([1u8; 12], now).is_some());
        assert!(path.note_ping_sent([2u8; 12], relay, now));
        paths.set_confirmed_addrs(old, key(9), [relay], 7);
        // A bind with a second relay server is running beside it.
        assert!(paths.insert(old, endpoint_on(8, 1, 5, "192.0.2.20:41641"), 2));
        assert!(paths.bind_running(&old, now));

        assert!(paths.rekey(&old, &new, now));

        assert!(paths.get(&old).is_none());
        assert_eq!(paths.get(&new).unwrap().usable(now), None, "trust ends");
        let last = paths.last_addr(&new, now).expect("still copied to");
        assert_eq!((last.addr, last.vni), (relay, 7));
        assert_eq!(paths.peer_for_addr(relay, 7, now), Some(new));
        assert!(
            !paths.bind_running(&new, now),
            "the running bind is cancelled"
        );
        assert!(
            paths
                .get_mut(&new)
                .unwrap()
                .note_pong([2u8; 12], now)
                .is_none(),
            "a pong to a ping sealed to the old key counts for nothing"
        );
        assert_eq!(
            paths.wanting_ping(now, Duration::ZERO),
            vec![(new, (key(9), 7, 1), relay)],
            "the kept address is pinged again at once"
        );
    }

    /// A rebind ends the confirmation, and the key change then drops the path. Its attribution must
    /// not stay for ever: no path and no expiry would be left to remove it.
    #[test]
    fn a_disco_key_change_bounds_the_attribution_of_an_unconfirmed_relay() {
        let now = Instant::now();
        let (old, new) = (key(2), key(3));
        let relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let mut paths = RelayPaths::default();
        assert!(paths.insert(old, endpoint(1, 7, "192.0.2.10:41641"), 1));
        paths.set_confirmed_addrs(old, key(9), [relay], 7);
        paths.invalidate_trust();
        assert_eq!(paths.peer_for_addr(relay, 7, now), Some(old));

        assert!(!paths.rekey(&old, &new, now));

        assert!(paths.get(&new).is_none());
        let idle = endpoint(1, 7, "192.0.2.10:41641").steady_state_lifetime;
        assert_eq!(
            paths.peer_for_addr(relay, 7, now + idle),
            None,
            "it expires"
        );
    }

    #[test]
    fn a_disco_key_change_keeps_a_relay_already_built_under_the_new_key() {
        let now = Instant::now();
        let (old, new) = (key(2), key(3));
        let old_relay: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let mut paths = RelayPaths::default();
        assert!(paths.insert(old, endpoint(1, 7, "192.0.2.10:41641"), 1));
        paths.set_confirmed_addrs(old, key(9), [old_relay], 7);
        assert!(paths.insert(new, endpoint_on(8, 1, 5, "192.0.2.20:41641"), 2));

        assert!(!paths.rekey(&old, &new, now));

        assert_eq!(paths.get(&new).unwrap().key(), (key(8), 5, 2));
        assert!(paths.bind_running(&new, now), "its own bind goes on");
        assert_eq!(
            paths.peer_for_addr(old_relay, 7, now),
            Some(new),
            "the peer may still send through the old relay"
        );
    }

    /// A lapsed relay address still gets the UDP half of an untrusted send (Go
    /// `endpoint.go:635-652`) until a ping sent to it times out while it is untrusted
    /// (`endpoint.go:1249-1264`). A ping that timed out while it was trusted ends nothing, and a
    /// later pong brings the address back.
    #[test]
    fn a_lapsed_relay_address_is_kept_until_a_ping_to_it_times_out() {
        let relay: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        let peer = key(2);
        let mut paths = RelayPaths::default();
        assert!(paths.insert(peer, endpoint_on(9, 1, 7, "198.51.100.7:41641"), 1));
        let t0 = Instant::now();
        assert_eq!(paths.last_addr(&peer, t0), None, "never confirmed");
        let path = paths.get_mut(&peer).unwrap();
        path.note_answered(relay);
        assert!(path.note_ping_sent([1; 12], relay, t0));
        assert!(path.note_pong([1; 12], t0).is_some());
        // Unanswered, and past its timeout before trust lapses.
        assert!(path.note_ping_sent([2; 12], relay, t0));
        assert_eq!(paths.last_addr(&peer, t0), None, "trusted");

        let lapsed = t0 + TRUST_DURATION;
        let last = LastRelay {
            addr: relay,
            vni: 7,
            trust_until: lapsed,
        };
        assert_eq!(paths.last_addr(&peer, lapsed), Some(last));

        let path = paths.get_mut(&peer).unwrap();
        assert!(path.note_ping_sent([3; 12], relay, lapsed));
        let timeout = lapsed + RELAY_PING_TIMEOUT;
        assert_eq!(
            paths.last_addr(&peer, timeout - Duration::from_millis(1)),
            Some(last)
        );
        assert_eq!(paths.last_addr(&peer, timeout), None, "the ping timed out");

        // The address is still refreshed, and a pong restores it.
        let path = paths.get_mut(&peer).unwrap();
        assert!(path.note_ping_sent([4; 12], relay, timeout));
        assert!(path.note_pong([4; 12], timeout).is_some());
        assert!(path.usable(timeout).is_some());
        assert!(
            paths
                .last_addr(&peer, timeout + TRUST_DURATION)
                .is_some_and(|l| l.addr == relay)
        );
    }

    /// Go clears `bestAddr` on a bad-endpoint error, a rebind and a peer reset
    /// (`endpoint.go:1887-1912`), so nothing more is copied to a lapsed relay address after one.
    #[test]
    fn a_bad_endpoint_a_rebind_or_removal_ends_the_untrusted_relay_copies() {
        let relay: SocketAddr = "198.51.100.7:41641".parse().unwrap();
        let peer = key(2);
        let lapsed = || {
            let mut paths = RelayPaths::default();
            assert!(paths.insert(peer, endpoint_on(9, 1, 7, "198.51.100.7:41641"), 1));
            let path = paths.get_mut(&peer).unwrap();
            path.note_answered(relay);
            let now = Instant::now();
            assert!(path.note_ping_sent([1; 12], relay, now));
            assert!(path.note_pong([1; 12], now).is_some());
            path.lapse_trust_for_test();
            paths
        };
        // The same address while another bind is pending.
        let binding = || {
            let mut paths = lapsed();
            assert!(paths.insert(peer, endpoint_on(8, 1, 3, "198.51.100.8:41641"), 2));
            let later = Instant::now() + RELAY_PING_TIMEOUT * 2;
            assert!(paths.last_addr(&peer, later).is_some(), "no ping timed out");
            assert!(
                paths
                    .wanting_ping(later, Duration::ZERO)
                    .iter()
                    .any(|(_, _, addr)| *addr == relay)
            );
            paths
        };
        for make in [&lapsed as &dyn Fn() -> RelayPaths, &binding] {
            let mut paths = make();
            let now = Instant::now();
            paths.note_bad_endpoint(&peer, relay, 8, now, now);
            assert!(paths.last_addr(&peer, now).is_some(), "another VNI");
            paths.note_bad_endpoint(&peer, relay, 7, now, now);
            assert_eq!(paths.last_addr(&peer, now), None, "bad endpoint");

            let mut paths = make();
            paths.invalidate_trust();
            assert_eq!(paths.last_addr(&peer, Instant::now()), None, "rebind");

            let mut paths = make();
            paths.remove(&peer);
            assert_eq!(paths.last_addr(&peer, Instant::now()), None, "removed");

            let mut paths = make();
            paths.retain(&std::collections::HashSet::new());
            assert_eq!(paths.last_addr(&peer, Instant::now()), None, "not live");
        }
    }

    /// Go keeps the untrusted `bestAddr` while a new relay bind runs and replaces it only once
    /// that bind is confirmed (`endpoint.go:113-137`). Its refresh ping can still time out.
    #[test]
    fn a_new_bind_does_not_end_the_copies_to_the_lapsed_relay() {
        let (old, new): (SocketAddr, SocketAddr) = (
            "198.51.100.7:41641".parse().unwrap(),
            "198.51.100.8:41641".parse().unwrap(),
        );
        let peer = key(2);
        let mut paths = RelayPaths::default();
        assert!(paths.insert(peer, endpoint_on(9, 1, 7, "198.51.100.7:41641"), 1));
        let path = paths.get_mut(&peer).unwrap();
        path.note_answered(old);
        let now = Instant::now();
        assert!(path.note_ping_sent([1; 12], old, now));
        assert!(path.note_pong([1; 12], now).is_some());
        path.lapse_trust_for_test();
        let pinged = Instant::now();
        assert!(path.note_ping_sent([2; 12], old, pinged));

        assert!(paths.insert(peer, endpoint_on(8, 1, 3, "198.51.100.8:41641"), 2));
        let timeout = pinged + RELAY_PING_TIMEOUT;
        let just_before = timeout - Duration::from_millis(1);
        assert!(
            paths
                .last_addr(&peer, just_before)
                .is_some_and(|l| (l.addr, l.vni) == (old, 7))
        );
        // A newer offer that cancels the running bind changes nothing.
        assert!(paths.insert(peer, endpoint_on(8, 2, 4, "198.51.100.8:41641"), 3));
        assert!(paths.last_addr(&peer, just_before).is_some());
        assert_eq!(paths.last_addr(&peer, timeout), None);

        let key = (key(8), 4, 3);
        let path = paths.path_mut(&peer, key).unwrap();
        path.note_answered(new);
        let now = Instant::now();
        assert!(path.note_ping_sent([3; 12], new, now));
        assert!(path.note_pong([3; 12], now).is_some());
        assert_eq!(
            paths.promote(&peer, key, [new, new], now),
            Promotion::Installed
        );
        assert_eq!(paths.last_addr(&peer, now), None, "the new path is trusted");
        assert!(paths.is_current(&peer, key));
    }
}

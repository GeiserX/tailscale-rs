//! Peer-relay **allocation** client: asking a peer relay server for an endpoint.
//!
//! [`crate::relay`] covers the half where a peer allocated a relay endpoint and told us about it in
//! a `CallMeMaybeVia`. This module is the other half, upstream's `relayManager` allocation work
//! (`wgengine/magicsock/relaymanager.go`). When a peer has no trusted direct path and the tailnet
//! has peer relay servers we may use, we ask each server to allocate an endpoint for the pair of
//! us over DERP:
//!
//! ```text
//!   us ──AllocateUDPRelayEndpointRequest (0x08, over DERP)───▶ relay server
//!   us ◀─AllocateUDPRelayEndpointResponse (0x09, over DERP)── relay server
//!   us ──CallMeMaybeVia (0x07, over DERP)────────────────────▶ peer
//!   us ──bind handshake + relayed ping (see crate::relay)────▶ relay server ──▶ peer
//! ```
//!
//! Without this, two of our nodes behind hard NAT never use a peer relay: neither side asks for
//! an endpoint, so neither side ever sends the `CallMeMaybeVia` the other would act on.
//!
//! [`RelayManager`] is a plain state machine. It owns no socket and no clock: the caller passes the
//! time in, seals and sends the [`AllocRequest`]s it returns, and hands it each response. That
//! keeps every Go timing rule testable without a network.

use core::time::Duration;
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

use ts_keys::{DiscoPublicKey, NodePublicKey};

use crate::relay::RelayServerEndpoint;

/// The minimum time between two relay path discoveries for one peer (Go
/// `discoverUDPRelayPathsInterval`, `wgengine/magicsock/magicsock.go:4298-4300`).
pub const DISCOVER_UDP_RELAY_PATHS_INTERVAL: Duration = Duration::from_secs(30);

/// How often we look for a better relay path while a relay path already works (Go
/// `upgradeUDPRelayInterval`, `wgengine/magicsock/magicsock.go:4294-4296`).
pub const UPGRADE_UDP_RELAY_INTERVAL: Duration = Duration::from_secs(60);

/// How long one allocation request waits for its response (Go
/// `allocateUDPRelayEndpointRequestTimeout`, `wgengine/magicsock/relaymanager.go:1037`).
pub const ALLOCATE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// When an allocation request with no response yet is sent once more (Go
/// `udprelay.ServerRetryAfter`, `net/udprelay/endpoint/endpoint.go:18`, used at
/// `wgengine/magicsock/relaymanager.go:1067-1072`). DERP can drop a frame between its two streams,
/// and a relay server that has not learned its own addresses yet answers nothing.
pub const ALLOCATE_RETRY_AFTER: Duration = Duration::from_secs(3);

/// A peer relay server we may ask for endpoints (Go `candidatePeerRelay`,
/// `wgengine/magicsock/magicsock.go:3125-3131`).
///
/// The caller decides who qualifies, as Go's `Conn.updateRelayServersSet` does: a peer whose
/// capability version is relay capable and which holds the `relay-target` peer capability on us.
/// The DERP home region is not kept here: the caller resolves it when it sends, from the same
/// netmap, so a home change needs no extra event (Go `relayManager.handleDERPHomeChange`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RelayServer {
    /// The relay server's node key: the DERP destination of the request.
    pub node_key: NodePublicKey,
    /// The relay server node's disco key: the request is sealed to it, and the response must be
    /// sealed by it.
    pub disco_key: DiscoPublicKey,
}

/// One allocation request to seal and send over DERP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocRequest {
    /// The relay server to send it to.
    pub server: RelayServer,
    /// The pair of client disco keys, sorted as Go's `key.NewSortedPairOfDiscoPublic` sorts them.
    pub client_disco: [DiscoPublicKey; 2],
    /// The request generation the server echoes back.
    pub generation: u32,
}

/// A relay endpoint a server allocated for us and a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocated {
    /// The peer the endpoint is for.
    pub peer_disco: DiscoPublicKey,
    /// The peer's node key: the DERP destination of the `CallMeMaybeVia` that tells it.
    pub peer_node: NodePublicKey,
    /// The server that allocated it.
    pub server: RelayServer,
    /// The endpoint itself.
    pub endpoint: RelayServerEndpoint,
}

/// What we know about a peer's paths when we decide whether to look for relay paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerPathState {
    /// The peer has a trusted direct path.
    pub trusted_direct: bool,
    /// The peer has a trusted peer-relay path.
    pub trusted_relay: bool,
}

/// One allocation request in flight (Go `relayEndpointAllocWork`).
#[derive(Debug, Clone)]
struct AllocWork {
    peer_disco: DiscoPublicKey,
    peer_node: NodePublicKey,
    server: RelayServer,
    generation: u32,
    started: Instant,
    retried: bool,
}

/// The allocation-client state (the allocation half of Go's `relayManager`).
#[derive(Debug, Default)]
pub struct RelayManager {
    /// The relay servers we may use, by node key (Go `serversByNodeKey`).
    servers: HashMap<NodePublicKey, RelayServer>,
    /// Requests in flight, by server node key and sorted client pair (Go
    /// `allocWorkByDiscoKeysByServerNodeKey`).
    work: HashMap<(NodePublicKey, [DiscoPublicKey; 2]), AllocWork>,
    /// How many requests in `work` belong to each peer, so the per-peer check that gates every
    /// discovery is one lookup (Go keys its work by endpoint, `allocWorkByCandidatePeerRelayByEndpoint`).
    work_per_peer: HashMap<DiscoPublicKey, usize>,
    /// When relay path discovery last started per peer (Go `endpoint.lastUDPRelayPathDiscovery`).
    last_discovery: HashMap<DiscoPublicKey, Instant>,
    /// The last request generation handed out (Go `allocGeneration`).
    generation: u32,
}

/// Count one request less for `peer` in a [`RelayManager::work_per_peer`] map.
fn release(work_per_peer: &mut HashMap<DiscoPublicKey, usize>, peer: &DiscoPublicKey) {
    if let Some(n) = work_per_peer.get_mut(peer) {
        *n -= 1;
        if *n == 0 {
            work_per_peer.remove(peer);
        }
    }
}

/// Sort a disco key pair the way Go's `key.NewSortedPairOfDiscoPublic` does: by the raw key
/// bytes, smaller first (`types/key/disco.go:98-108`).
pub fn sorted_pair(a: DiscoPublicKey, b: DiscoPublicKey) -> [DiscoPublicKey; 2] {
    if a < b { [a, b] } else { [b, a] }
}

impl RelayManager {
    /// Replace the relay server set (Go `relayManager.handleRelayServersSet`).
    ///
    /// Requests in flight to a server that left the set are kept until they finish or time out,
    /// as in Go, which does not cancel allocation work on a server-set update.
    pub fn set_servers(&mut self, servers: impl IntoIterator<Item = RelayServer>) {
        self.servers = servers.into_iter().map(|s| (s.node_key, s)).collect();
    }

    /// Whether any relay server is known (Go `relayManager.hasPeerRelayServers`).
    pub fn has_servers(&self) -> bool {
        !self.servers.is_empty()
    }

    /// Whether to start relay path discovery for `peer` now (Go
    /// `endpoint.wantUDPRelayPathDiscoveryLocked`, `wgengine/magicsock/endpoint.go:963-997`).
    ///
    /// The caller checks the two gates Go reads off the endpoint itself first: the peer's
    /// capability version is relay capable (`endpoint.relayCapable`), and this node may act as a
    /// relay client at all (`Conn.relayClientEnabled`).
    pub fn want_discovery(
        &self,
        peer: &DiscoPublicKey,
        now: Instant,
        paths: PeerPathState,
    ) -> bool {
        if !self.has_servers() {
            return false;
        }
        if paths.trusted_direct {
            return false;
        }
        let last = self.last_discovery.get(peer).copied();
        if let Some(last) = last
            && now.saturating_duration_since(last) < DISCOVER_UDP_RELAY_PATHS_INTERVAL
        {
            return false;
        }
        // No trusted path at all: Go's `now.After(de.trustBestAddrUntil)`.
        if !paths.trusted_relay {
            return true;
        }
        // A relay path works: look for a better one once a minute.
        last.is_some_and(|last| now.saturating_duration_since(last) >= UPGRADE_UDP_RELAY_INTERVAL)
    }

    /// Start relay path discovery for a peer: one allocation request per relay server (Go
    /// `endpoint.discoverUDPRelayPathsLocked` and `relayManager.allocateAllServersRunLoop`,
    /// `wgengine/magicsock/endpoint.go:955-961`, `wgengine/magicsock/relaymanager.go:1101-1150`).
    ///
    /// Records the discovery time even when nothing is sent, as Go does. Sends nothing while a
    /// request or a bind handshake for this peer is still running (Go
    /// `hasActiveWorkForEndpointRunLoop`, `relaymanager.go:166-171,205-208`, which counts both
    /// kinds of work); the caller reports a running bind in `bind_running`. A server
    /// that already has a request in flight for the same pair of keys is skipped (Go logs it as a
    /// suspected disco key collision across peers).
    pub fn start_discovery(
        &mut self,
        peer_disco: DiscoPublicKey,
        peer_node: NodePublicKey,
        our_disco: DiscoPublicKey,
        now: Instant,
        bind_running: bool,
    ) -> Vec<AllocRequest> {
        self.last_discovery.insert(peer_disco, now);
        if self.servers.is_empty() || bind_running || self.has_work_for(&peer_disco) {
            return Vec::new();
        }
        let client_disco = sorted_pair(our_disco, peer_disco);
        let mut out = Vec::new();
        let mut servers: Vec<RelayServer> = self.servers.values().copied().collect();
        // Deterministic order, so a test (and a log) sees the same sequence every run.
        servers.sort_by_key(|s| s.node_key);
        for server in servers {
            let key = (server.node_key, client_disco);
            // Go guards against two endpoints sharing a disco key here. Work is keyed by the peer's
            // disco key in this crate, so the per-peer check above already covers it; the guard
            // stays so a request in flight is never overwritten.
            if self.work.contains_key(&key) {
                tracing::debug!(
                    server = %server.node_key,
                    "[unexpected] relay allocation: suspected disco key collision on server",
                );
                continue;
            }
            self.generation = self.generation.wrapping_add(1);
            let generation = self.generation;
            self.work.insert(
                key,
                AllocWork {
                    peer_disco,
                    peer_node,
                    server,
                    generation,
                    started: now,
                    retried: false,
                },
            );
            *self.work_per_peer.entry(peer_disco).or_default() += 1;
            out.push(AllocRequest {
                server,
                client_disco,
                generation,
            });
        }
        out
    }

    /// Advance the request timers: resend each request still unanswered after
    /// [`ALLOCATE_RETRY_AFTER`] once, and give up on any unanswered after
    /// [`ALLOCATE_REQUEST_TIMEOUT`] (Go `relayManager.allocateServerEndpoint`,
    /// `wgengine/magicsock/relaymanager.go:1039-1099`). Returns the requests to resend.
    pub fn poll(&mut self, now: Instant) -> Vec<AllocRequest> {
        self.expire(now);
        let mut out = Vec::new();
        for ((_, client_disco), w) in &mut self.work {
            if !w.retried && now.saturating_duration_since(w.started) >= ALLOCATE_RETRY_AFTER {
                w.retried = true;
                out.push(AllocRequest {
                    server: w.server,
                    client_disco: *client_disco,
                    generation: w.generation,
                });
            }
        }
        out.sort_by_key(|r| (r.server.node_key, r.generation));
        out
    }

    /// Drop every request unanswered after [`ALLOCATE_REQUEST_TIMEOUT`].
    fn expire(&mut self, now: Instant) {
        let per_peer = &mut self.work_per_peer;
        self.work.retain(|_, w| {
            let alive = now.saturating_duration_since(w.started) < ALLOCATE_REQUEST_TIMEOUT;
            if !alive {
                tracing::debug!(server = %w.server.node_key, "relay allocation request timed out");
                release(per_peer, &w.peer_disco);
            }
            alive
        });
    }

    /// Match an allocation response to the request it answers (Go
    /// `relayManager.handleRxDiscoMsgRunLoop` and `allocateServerEndpoint`,
    /// `wgengine/magicsock/relaymanager.go:591-610,1084-1097`).
    ///
    /// `server_node` is the node key of the DERP connection the response arrived on, and `sender`
    /// the disco key that sealed it. The response is accepted only when a request to that server
    /// for that pair of keys is in flight, the generation matches, and the sender is the server's
    /// disco key. A mismatching generation leaves the request in flight, as in Go. A response
    /// naming a zero server disco key is dropped (Go
    /// `relayManager.handleNewServerEndpointRunLoop`, `wgengine/magicsock/relaymanager.go:769-779`).
    ///
    /// A request older than [`ALLOCATE_REQUEST_TIMEOUT`] at `now` has timed out even if no
    /// [`poll`](Self::poll) ran since: Go's timer fires on its own (`relaymanager.go:1064-1085`).
    pub fn on_response(
        &mut self,
        server_node: &NodePublicKey,
        sender: &DiscoPublicKey,
        generation: u32,
        endpoint: RelayServerEndpoint,
        now: Instant,
    ) -> Option<Allocated> {
        let [a, b] = endpoint.client_disco;
        let key = (*server_node, sorted_pair(a, b));
        let work = self.work.get(&key)?;
        // Only the matched request's own deadline is checked here, as Go times each request on
        // its own (`relaymanager.go:1066-1085`); sweeping every request per reply would make a
        // burst of replies cost quadratic work. [`poll`](Self::poll) prunes the rest.
        let timed_out = now.saturating_duration_since(work.started) >= ALLOCATE_REQUEST_TIMEOUT;
        if !timed_out && (work.generation != generation || work.server.disco_key != *sender) {
            return None;
        }
        let work = self.work.remove(&key)?;
        if timed_out {
            tracing::debug!(server = %work.server.node_key, "relay allocation request timed out");
            release(&mut self.work_per_peer, &work.peer_disco);
            return None;
        }
        release(&mut self.work_per_peer, &work.peer_disco);
        if endpoint.server_disco == DiscoPublicKey::default() {
            tracing::debug!(
                server = %server_node,
                "ignoring relay server endpoint with zero server disco key",
            );
            return None;
        }
        Some(Allocated {
            peer_disco: work.peer_disco,
            peer_node: work.peer_node,
            server: work.server,
            endpoint,
        })
    }

    /// Drop the requests in flight for `peer` and its discovery time, so discovery can start again
    /// at once under a new disco key (Go `relayManager.stopWork` and the
    /// `lastUDPRelayPathDiscovery` reset, `wgengine/magicsock/endpoint.go:2322-2338`).
    pub fn stop_work(&mut self, peer: &DiscoPublicKey) {
        self.work.retain(|_, w| w.peer_disco != *peer);
        self.work_per_peer.remove(peer);
        self.last_discovery.remove(peer);
    }

    /// Forget everything about peers not in `live`, so the maps cannot grow without bound.
    pub fn retain_peers(&mut self, live: &HashSet<DiscoPublicKey>) {
        self.work.retain(|_, w| live.contains(&w.peer_disco));
        self.work_per_peer.retain(|peer, _| live.contains(peer));
        self.last_discovery.retain(|peer, _| live.contains(peer));
    }

    /// Whether an allocation request for `peer` is in flight.
    pub fn has_work_for(&self, peer: &DiscoPublicKey) -> bool {
        self.work_per_peer.contains_key(peer)
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::{DiscoPrivateKey, NodePrivateKey};

    use super::*;

    fn disco() -> DiscoPublicKey {
        DiscoPrivateKey::random().public_key()
    }

    fn node() -> NodePublicKey {
        NodePrivateKey::random().public_key()
    }

    fn server() -> RelayServer {
        RelayServer {
            node_key: node(),
            disco_key: disco(),
        }
    }

    fn endpoint_for(pair: [DiscoPublicKey; 2]) -> RelayServerEndpoint {
        RelayServerEndpoint {
            server_disco: disco(),
            client_disco: pair,
            lamport_id: 1,
            vni: 7,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            addr_ports: vec!["192.0.2.1:7".parse().unwrap()],
        }
    }

    const UNTRUSTED: PeerPathState = PeerPathState {
        trusted_direct: false,
        trusted_relay: false,
    };

    #[test]
    fn sorted_pair_orders_by_key_bytes_like_go() {
        let (a, b) = (disco(), disco());
        let pair = sorted_pair(a, b);
        assert_eq!(pair, sorted_pair(b, a));
        assert!(pair[0].to_bytes() < pair[1].to_bytes());
    }

    /// Go `wantUDPRelayPathDiscoveryLocked` (`endpoint.go:965-997`), branch by branch.
    #[test]
    fn want_discovery_follows_go() {
        let mut m = RelayManager::default();
        let peer = disco();
        let t0 = Instant::now();

        // No relay servers: never.
        assert!(!m.want_discovery(&peer, t0, UNTRUSTED));

        m.set_servers([server()]);
        // No trusted path and never discovered: yes.
        assert!(m.want_discovery(&peer, t0, UNTRUSTED));
        // A trusted direct path: no.
        let direct = PeerPathState {
            trusted_direct: true,
            trusted_relay: false,
        };
        assert!(!m.want_discovery(&peer, t0, direct));
        // A trusted relay path and never discovered: no (Go needs a non-zero last discovery).
        let relay = PeerPathState {
            trusted_direct: false,
            trusted_relay: true,
        };
        assert!(!m.want_discovery(&peer, t0, relay));

        m.start_discovery(peer, node(), disco(), t0, false);
        // Within 30s of the last discovery: no, even with no trusted path.
        assert!(!m.want_discovery(&peer, t0 + Duration::from_secs(29), UNTRUSTED));
        // At 30s with no trusted path: yes.
        assert!(m.want_discovery(&peer, t0 + Duration::from_secs(30), UNTRUSTED));
        // At 30s with a trusted relay path: not yet, the upgrade interval is a minute.
        assert!(!m.want_discovery(&peer, t0 + Duration::from_secs(30), relay));
        assert!(m.want_discovery(&peer, t0 + Duration::from_secs(60), relay));
    }

    #[test]
    fn stop_work_drops_the_requests_and_allows_discovery_at_once() {
        let mut m = RelayManager::default();
        m.set_servers([server()]);
        let (us, peer, other) = (disco(), disco(), disco());
        let t0 = Instant::now();
        let asked = m.start_discovery(peer, node(), us, t0, false);
        m.start_discovery(other, node(), us, t0, false);
        assert_eq!(asked.len(), 1);

        m.stop_work(&peer);

        assert!(!m.has_work_for(&peer));
        assert!(m.has_work_for(&other), "another peer's request goes on");
        assert!(m.want_discovery(&peer, t0, UNTRUSTED));
        let req = asked[0];
        assert!(
            m.on_response(
                &req.server.node_key,
                &req.server.disco_key,
                req.generation,
                endpoint_for(req.client_disco),
                t0,
            )
            .is_none(),
            "an answer for the old key is ignored"
        );
    }

    #[test]
    fn start_discovery_asks_every_server_once_with_fresh_generations() {
        let mut m = RelayManager::default();
        let (s1, s2) = (server(), server());
        m.set_servers([s1, s2]);
        let (us, peer, peer_node) = (disco(), disco(), node());
        let t0 = Instant::now();

        let reqs = m.start_discovery(peer, peer_node, us, t0, false);
        assert_eq!(reqs.len(), 2);
        let servers: HashSet<_> = reqs.iter().map(|r| r.server).collect();
        assert_eq!(servers, HashSet::from([s1, s2]));
        for r in &reqs {
            assert_eq!(r.client_disco, sorted_pair(us, peer));
        }
        assert_ne!(reqs[0].generation, reqs[1].generation);
        assert!(m.has_work_for(&peer));

        // Work in flight for this peer: Go's `hasActiveWorkForEndpointRunLoop` sends nothing.
        assert!(m.start_discovery(peer, peer_node, us, t0, false).is_empty());
    }

    #[test]
    fn poll_retries_once_after_three_seconds_and_gives_up_after_ten() {
        let mut m = RelayManager::default();
        m.set_servers([server()]);
        let (us, peer) = (disco(), disco());
        let t0 = Instant::now();
        let first = m.start_discovery(peer, node(), us, t0, false);

        assert!(m.poll(t0 + Duration::from_millis(2999)).is_empty());
        let retry = m.poll(t0 + Duration::from_secs(3));
        assert_eq!(
            retry, first,
            "the retry is the same request, same generation"
        );
        assert!(
            m.poll(t0 + Duration::from_secs(6)).is_empty(),
            "only one retry"
        );
        assert!(m.has_work_for(&peer));
        assert!(m.poll(t0 + Duration::from_secs(10)).is_empty());
        assert!(!m.has_work_for(&peer), "timed out");
    }

    #[test]
    fn on_response_matches_server_pair_generation_and_sender() {
        let mut m = RelayManager::default();
        let s = server();
        m.set_servers([s]);
        let (us, peer, peer_node) = (disco(), disco(), node());
        let t0 = Instant::now();
        let req = m.start_discovery(peer, peer_node, us, t0, false)[0];
        let ep = endpoint_for([peer, us]); // order on the wire does not matter

        // Unknown server node key.
        assert!(
            m.on_response(&node(), &s.disco_key, req.generation, ep.clone(), t0)
                .is_none()
        );
        // Wrong generation: dropped, request stays in flight.
        assert!(
            m.on_response(
                &s.node_key,
                &s.disco_key,
                req.generation + 1,
                ep.clone(),
                t0
            )
            .is_none()
        );
        assert!(m.has_work_for(&peer));
        // Sealed by someone other than the server's disco key.
        assert!(
            m.on_response(&s.node_key, &disco(), req.generation, ep.clone(), t0)
                .is_none()
        );
        // A pair we never asked for.
        assert!(
            m.on_response(
                &s.node_key,
                &s.disco_key,
                req.generation,
                endpoint_for([us, disco()]),
                t0
            )
            .is_none()
        );
        assert!(m.has_work_for(&peer));

        let got = m
            .on_response(&s.node_key, &s.disco_key, req.generation, ep.clone(), t0)
            .expect("the matching response is accepted");
        assert_eq!(
            got,
            Allocated {
                peer_disco: peer,
                peer_node,
                server: s,
                endpoint: ep.clone(),
            }
        );
        assert!(!m.has_work_for(&peer), "the request is done");
        // A duplicate response finds no work.
        assert!(
            m.on_response(&s.node_key, &s.disco_key, req.generation, ep, t0)
                .is_none()
        );
    }

    #[test]
    fn a_zero_server_disco_key_is_dropped() {
        let mut m = RelayManager::default();
        let s = server();
        m.set_servers([s]);
        let (us, peer) = (disco(), disco());
        let t0 = Instant::now();
        let req = m.start_discovery(peer, node(), us, t0, false)[0];
        let mut ep = endpoint_for([us, peer]);
        ep.server_disco = DiscoPublicKey::default();
        assert!(
            m.on_response(&s.node_key, &s.disco_key, req.generation, ep, t0)
                .is_none()
        );
        assert!(!m.has_work_for(&peer));
    }

    /// Go's ten-second allocation timer fires on its own (`relaymanager.go:1064-1085`): a reply
    /// after the deadline is refused even when no `poll` ran in between.
    #[test]
    fn a_reply_after_the_deadline_is_refused_without_a_poll() {
        let mut m = RelayManager::default();
        let s = server();
        m.set_servers([s]);
        let (us, peer) = (disco(), disco());
        let t0 = Instant::now();
        let req = m.start_discovery(peer, node(), us, t0, false)[0];
        let late = t0 + ALLOCATE_REQUEST_TIMEOUT;
        assert!(
            m.on_response(
                &s.node_key,
                &s.disco_key,
                req.generation,
                endpoint_for([us, peer]),
                late
            )
            .is_none()
        );
        assert!(!m.has_work_for(&peer), "the timed-out request is gone");
    }

    /// A reply checks only its own request's deadline: another peer's timed-out request stays
    /// until the next [`RelayManager::poll`], so a burst of replies does no sweep each
    /// (`relaymanager.go:1066-1085`).
    #[test]
    fn a_reply_checks_only_its_own_request_deadline() {
        let mut m = RelayManager::default();
        let s = server();
        m.set_servers([s]);
        let (us, stale, fresh) = (disco(), disco(), disco());
        let t0 = Instant::now();
        m.start_discovery(stale, node(), us, t0, false);
        let t1 = t0 + Duration::from_secs(5);
        let req = m.start_discovery(fresh, node(), us, t1, false)[0];
        let late = t0 + ALLOCATE_REQUEST_TIMEOUT;
        assert!(
            m.on_response(
                &s.node_key,
                &s.disco_key,
                req.generation,
                endpoint_for([us, fresh]),
                late
            )
            .is_some()
        );
        assert!(m.has_work_for(&stale), "no sweep on a reply");
        m.poll(late);
        assert!(!m.has_work_for(&stale), "the tick prunes it");
    }

    /// Go counts bind handshakes as active work for the endpoint too
    /// (`relaymanager.go:166-171,205-208`): a running bind sends no allocation requests, but the
    /// discovery time is still recorded.
    #[test]
    fn a_running_bind_handshake_suppresses_allocation() {
        let mut m = RelayManager::default();
        m.set_servers([server()]);
        let (us, peer) = (disco(), disco());
        let t0 = Instant::now();
        assert!(m.start_discovery(peer, node(), us, t0, true).is_empty());
        assert!(!m.has_work_for(&peer));
        assert!(
            !m.want_discovery(&peer, t0, UNTRUSTED),
            "the 30s floor still applies"
        );
    }

    #[test]
    fn retain_peers_forgets_departed_peers() {
        let mut m = RelayManager::default();
        m.set_servers([server()]);
        let (us, gone, kept) = (disco(), disco(), disco());
        let t0 = Instant::now();
        m.start_discovery(gone, node(), us, t0, false);
        m.start_discovery(kept, node(), us, t0, false);
        m.retain_peers(&HashSet::from([kept]));
        assert!(!m.has_work_for(&gone));
        assert!(m.has_work_for(&kept));
        // The departed peer's discovery time is gone too: a returning peer is discovered at once.
        assert!(m.want_discovery(&gone, t0, UNTRUSTED));
        assert!(!m.want_discovery(&kept, t0, UNTRUSTED));
    }
}

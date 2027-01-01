//! Direct (disco) UDP underlay manager.
//!
//! This actor owns the single [`MagicSock`] that carries WireGuard datagrams directly over
//! UDP to peers' reachable endpoints, discovering and confirming paths with the disco
//! protocol. It mirrors [`crate::multiderp::Multiderp`] but for the direct underlay: it
//! registers one [`DirectTransport`] with the dataplane and bridges packets between that
//! transport and the dataplane's underlay channels.
//!
//! # Anti-leak posture
//!
//! A peer is reported as having a direct path *only* when [`MagicSock::best_addr`] returns
//! `Some` (i.e. a disco pong confirmed the path and its trust has not expired). The route
//! layer upgrades such peers from DERP to direct and auto-downgrades them back to DERP when
//! trust lapses. There is never a silent host-network dial, so the real origin IP cannot leak
//! when direct connectivity is unavailable.

use core::{net::SocketAddr, time::Duration};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use tokio::{sync::Mutex, task::JoinSet};
use ts_capabilityversion::CapabilityVersion;
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_magicsock::{
    BindingVerifier, DirectTransport, MagicSock, PeerCapVersionLookup, SelfEndpoint,
};
use ts_packet::PacketMut;
use ts_transport::{
    BatchRecvIter, Path, PeerId, PeerLookup, UnderlayTransport, UnderlayTransportExt,
    UnderlayTransportId,
};

use crate::{
    Env, Error,
    control_runner::LinkState,
    dataplane::{
        DatapathActivity, DataplaneActor, InstallCookieReplySink, Intake, NewUnderlayTransport,
        PeerActivity, UnderlayFromDataplane, UnderlayToDataplane,
    },
    latest,
    multiderp::{self, Multiderp},
    peer_tracker::{DiscoKeyMatch, PeerDb, PeerState},
};

#[cfg(test)]
mod receive_tests;
mod relay_client;
mod relay_server;
pub use relay_client::StartRelayClient;
pub use relay_server::{
    PeerRelayServerStatus, RelayClientInfo, RelayServerSession, RelayServerStatus,
    SetRelayServerPort, SetRelayServerStaticEndpoints,
};

/// A peer sent us a disco frame sealed under one of its two known disco keys, and it was **not**
/// the key we are currently sending to.
///
/// Published by the disco ingress gate ([`verify_binding`]) and consumed by the peer tracker, which
/// makes that key active (Go [`endpoint.checkAndUpdateDiscoKey`], which compare-and-swaps
/// `endpointDisco.tsmpActive` and then calls `changedActiveDiscoLocked`). Receiving under a key
/// proves the peer holds its private half and is what the peer is really using, so it beats what
/// control last said.
///
/// Only frames that have already passed the disco<->node-key binding check are reported, so this
/// cannot be used by a third party to steer a peer onto a different key. The peer tracker refuses
/// any key that is neither of the peer's two slots regardless.
///
/// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
#[derive(Debug, Clone, Copy)]
pub struct DiscoKeyObserved {
    /// The peer the frame was attributed to.
    pub peer: PeerId,
    /// The sender disco key the frame was sealed under — the peer's currently-inactive key.
    pub key: DiscoPublicKey,
}

/// The channel the disco ingress gate reports an inactive-key sighting on.
///
/// [`verify_binding`] runs inside a synchronous verifier callback on the packet path, so it cannot
/// `await` a bus publish; it hands the sighting to [`run_disco_key_observer`], which does. Sending
/// does not wait. Only the last sighting of each peer waits for the forwarder, as only that one says
/// which key the peer uses now.
type DiscoKeyObserver = latest::Sender<PeerId, DiscoKeyObserved>;

/// Forward inactive-key sightings from the packet path onto the bus for the peer tracker.
///
/// The tracker is the sole owner of the two-slot disco state, so the switch itself — and the
/// republish that makes the direct manager invalidate the path built under the old key — happens
/// there. Duplicates are expected and harmless: several frames can arrive under the old key before
/// the switch lands, and the tracker no-ops once the key is already active.
async fn run_disco_key_observer(
    mut observed: latest::Receiver<PeerId, DiscoKeyObserved>,
    env: Env,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let msg = tokio::select! {
            _ = shutdown.changed() => break,
            msg = observed.recv() => match msg {
                Some(msg) => msg,
                // Every sender is gone: the verifier closure (and so the socket) has been dropped.
                None => break,
            },
        };

        let _order = env.tracker_input_order().await;
        if let Err(e) = env.publish(msg).await {
            tracing::error!(error = %e, "publishing an observed peer disco key");
        }
    }
}

/// Test access to the observer forwarder (`run_disco_key_observer`), over a channel the test
/// feeds, and test-only messages.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Run the real observer forwarder until its channel closes.
    pub(crate) async fn run_observer(
        observed: latest::Receiver<PeerId, DiscoKeyObserved>,
        env: Env,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        run_disco_key_observer(observed, env, shutdown).await;
    }

    /// Keeps the actor busy until the sender is dropped or used, so asks queue behind it, as a
    /// STUN sweep waiting for a socket does after a failed rebind.
    pub(crate) struct Park(pub(crate) tokio::sync::oneshot::Receiver<()>);

    impl Message<Park> for DirectManager {
        type Reply = ();

        async fn handle(&mut self, park: Park, _ctx: &mut Context<Self, Self::Reply>) {
            park.0.await.ok();
        }
    }
}

/// How often to (re)ping candidate endpoints. [`MagicSock::send_pings`] only pings paths that
/// need (re)confirmation, so this interval just bounds how quickly an expired path
/// (`TRUST_DURATION`) is re-confirmed.
///
/// No-flap timing invariant (spans crates): the magicsock best-path refresh lead
/// `REFRESH_BEFORE_EXPIRY` (3.5s) must exceed this interval plus a realistic best-path RTT, so the
/// best is re-pinged and re-confirmed before `TRUST_DURATION` (6.5s) lapses and `best_addr` goes
/// `None`. Raising this interval shrinks that slack; keep it in step with the magicsock `path.rs`
/// constants (which carry the reciprocal note).
const PING_INTERVAL: Duration = Duration::from_secs(2);

/// Bounds for the **randomized** delay between periodic STUN Binding Request sweeps to the derp map's
/// STUN servers (from the one bound underlay socket, to learn our reflexive/public address even
/// before any peer pongs — complementing the pong-harvest path on the same socket without a second
/// egress). Each sweep waits a fresh uniform delay in `[MIN, MAX)`, matching Go magicsock which arms
/// its `periodicReSTUNTimer` with `tstime.RandomDurationBetween(20s, 26s)` per cycle
/// (`magicsock.go`). The jitter — and the sub-30s ceiling — are deliberate: a fixed 30s beat is a
/// traffic-analysis fingerprint, and 30s is a common UDP NAT mapping timeout on Linux, so Go keeps
/// every interval strictly under it. A real `tailscaled` shows a jittered ~23s mean here, not a
/// deterministic 30.0s tick.
const STUN_PROBE_INTERVAL_MIN: Duration = Duration::from_secs(20);
const STUN_PROBE_INTERVAL_MAX: Duration = Duration::from_secs(26);

/// A uniform random delay in `[STUN_PROBE_INTERVAL_MIN, STUN_PROBE_INTERVAL_MAX)`, the analog of Go
/// `tstime.RandomDurationBetween(min, max)` (`min + rand.N(max-min)`): both are uniform over the
/// half-open interval. Uses the non-crypto thread RNG (`rand`), like the other timing jitters in this
/// crate (e.g. the multiderp reconnect backoff) — this is timing jitter, not key material, so it
/// deliberately does not use the ring/crypto RNG.
///
/// `random_range` panics on an empty range, so the bounds must stay ordered `MIN < MAX` (they are
/// distinct compile-time constants today). If these ever become equal or runtime-configurable, guard
/// the `MIN == MAX` case first (Go's `RandomDurationBetween` returns `min` there rather than panicking).
fn stun_probe_delay() -> Duration {
    rand::random_range(STUN_PROBE_INTERVAL_MIN..STUN_PROBE_INTERVAL_MAX)
}

/// How often to re-evaluate our own candidate endpoints and (if changed) advertise them to
/// control. Reflexive addresses accrue asynchronously as disco pongs arrive, so we poll and
/// only publish when the set actually differs from what we last advertised.
const ADVERTISE_INTERVAL: Duration = Duration::from_secs(5);

/// Minimum interval between error-driven socket rebinds (Go v1.106.0 `errRebindInterval`,
/// wgengine/magicsock/magicsock.go:1808).
const ERR_REBIND_INTERVAL: Duration = Duration::from_secs(5);

/// Our magicsock candidate endpoints, published for [`crate::control_runner::ControlRunner`] to
/// forward to the control server so peers can learn where to attempt direct connections.
///
/// All addresses originate from the single bound underlay socket — there is no second egress.
/// The port-mapped endpoint is an address on the LAN gateway that forwards to that socket.
#[derive(Clone, Debug, PartialEq)]
pub struct EndpointAdvertisement {
    /// The endpoints in priority order (portmapped, STUN, STUN4LocalPort, local), each address
    /// once.
    pub endpoints: Arc<Vec<SelfEndpoint>>,
    /// `WorkingUDP` / `MappingVariesByDestIP`, from the reflexive set before de-duplication.
    pub stun: ts_control::StunFacts,
    /// The port-mapping facets, or `None` when no port mapper runs.
    pub port_map: Option<ts_control::PortMapFacets>,
}

impl EndpointAdvertisement {
    /// The advertisement for the socket's current endpoints and these port-mapping facets.
    pub(crate) fn current(sock: &MagicSock, port_map: Option<ts_control::PortMapFacets>) -> Self {
        let (endpoints, reflexive) = sock.self_endpoints_with_stun();
        Self {
            endpoints: Arc::new(endpoints),
            stun: ts_control::StunFacts::from_reflexive(&reflexive),
            port_map,
        }
    }
}

/// The IPv4 bind address for the direct underlay socket (unit tests).
///
/// IPv4-only and ephemeral-port: per the anti-leak rules this socket is the only egress path for
/// the direct underlay, and IPv6 is disabled in our default deployment. The production bind no
/// longer parses this string (it constructs the address from
/// [`Ipv4Addr::UNSPECIFIED`](core::net::Ipv4Addr) and the resolved port in [`bind_underlay_addr`]);
/// the constant is retained as the canonical `0.0.0.0:0` literal the socket tests bind directly.
#[cfg(test)]
const BIND_ADDR: &str = "0.0.0.0:0";

/// Bind a [`MagicSock`] to the given UNSPECIFIED-address family at `listen_port`, falling back to an
/// OS-chosen ephemeral port (`:0`) if `listen_port` is non-zero and already taken.
///
/// The single port-collision fallback the initial bind shares with [`rebind_socket`]'s
/// `Err(_) if prefer_port != 0 => bind(0)`: a pinned [`Config::wireguard_listen_port`] that happens
/// to be taken must not fail bring-up. `listen_port == 0` (ephemeral) needs no fallback — there is
/// nothing more permissive to retry — so its error propagates unchanged. `our_disco` is cloned per
/// attempt because [`MagicSock::bind`] consumes it (it is no longer `Copy`); `our_node_key` is a
/// `Copy` public key.
async fn bind_unspecified_with_fallback(
    ip: core::net::IpAddr,
    listen_port: u16,
    our_disco: &ts_keys::DiscoPrivateKey,
    our_node_key: NodePublicKey,
) -> Result<MagicSock, ts_magicsock::Error> {
    let pinned = SocketAddr::new(ip, listen_port);
    match MagicSock::bind(pinned, our_disco.clone(), our_node_key).await {
        Ok(sock) => Ok(sock),
        // Pinned port taken (or otherwise unbindable): fall back to an ephemeral port so a port
        // collision never takes the node down. Only when a port was actually pinned.
        Err(_) if listen_port != 0 => {
            tracing::warn!(
                %pinned,
                "underlay bind on pinned port failed; falling back to an ephemeral port",
            );
            MagicSock::bind(SocketAddr::new(ip, 0), our_disco.clone(), our_node_key).await
        }
        Err(e) => Err(e),
    }
}

/// The address of the socket that is bound now, if one is.
fn bound_addr(sock: &MagicSock) -> Option<SocketAddr> {
    sock.is_bound().then(|| sock.local_addr().ok()).flatten()
}

fn publish_underlay_addr(env: &Env, addr: Option<SocketAddr>) {
    env.underlay_addr
        .send_if_modified(|held| std::mem::replace(held, addr) != addr);
}

/// Choose the underlay UDP socket and the address it bound to, honoring the (default-off)
/// `enable_ipv6` overlay gate and the (default-ephemeral) `listen_port` pin.
///
/// `listen_port` is [`Config::wireguard_listen_port`](ts_control::Config::wireguard_listen_port)
/// resolved to a `u16` (`0` = OS-chosen ephemeral, today's behavior; non-zero = pin that port with
/// an ephemeral fallback if it is taken — see [`bind_unspecified_with_fallback`]). It governs only
/// the bound port; the bind *family* still follows `enable_ipv6`:
///
/// - `enable_ipv6 == false` (default): bind `0.0.0.0:listen_port` (`0.0.0.0:0` = byte-for-byte the
///   historical IPv4-only ephemeral path). This upholds the sacred IPv4-only invariant of the
///   privacy-proxy deployment.
/// - `enable_ipv6 == true`: attempt a dual-stack bind on `[::]:listen_port` so a single socket
///   serves both native v6 and v4-mapped traffic. **Fail inert, never panic**: if the v6 bind fails
///   (e.g. a host with `net.ipv6.conf.all.disable_ipv6=1`), warn and fall back to the IPv4 bind so
///   the node still comes up — protective if the gate is mis-flagged on a hardened box.
///
/// A successful pinned port carries across a later [`MagicSock::rebind`], which tries it first.
///
/// A socket on `[::]` serves both families: every bind clears `IPV6_V6ONLY` first (see
/// `ts_netns::bind_udp`), so the default of the host does not matter.
async fn bind_underlay_addr(
    enable_ipv6: bool,
    listen_port: u16,
    our_disco: ts_keys::DiscoPrivateKey,
    our_node_key: NodePublicKey,
) -> Result<MagicSock, ts_magicsock::Error> {
    use core::net::{Ipv4Addr, Ipv6Addr};

    // IPv4-only default: the historical family, now honoring the pinned port (`0` = ephemeral, i.e.
    // byte-for-byte the original `0.0.0.0:0`).
    if !enable_ipv6 {
        return bind_unspecified_with_fallback(
            Ipv4Addr::UNSPECIFIED.into(),
            listen_port,
            &our_disco,
            our_node_key,
        )
        .await;
    }

    // Overlay IPv6 enabled: try the dual-stack bind (same port pin + ephemeral fallback) first.
    match bind_unspecified_with_fallback(
        Ipv6Addr::UNSPECIFIED.into(),
        listen_port,
        &our_disco,
        our_node_key,
    )
    .await
    {
        Ok(sock) => Ok(sock),
        Err(e) => {
            // Inert fallback: the host likely has IPv6 disabled at the kernel. Come up IPv4-only
            // (still honoring the pinned port) rather than crash — protective on a hardened proxy
            // box even if the gate is set.
            tracing::warn!(
                error = %e,
                "dual-stack underlay bind failed (host IPv6 disabled?); falling back to IPv4-only",
            );
            bind_unspecified_with_fallback(
                Ipv4Addr::UNSPECIFIED.into(),
                listen_port,
                &our_disco,
                our_node_key,
            )
            .await
        }
    }
}

/// Owns the direct (disco) UDP underlay and bridges it to the dataplane.
///
/// `sock`/`transport_id` are `Option`: if the underlay UDP socket fails to bind at startup the
/// manager stays **inert** (both `None`) rather than panicking, and the runtime continues
/// DERP-only. DERP-only is the anti-leak-safe fallback — there is simply no direct path to offer,
/// so no peer is ever upgraded off DERP and the real origin IP cannot leak.
pub struct DirectManager {
    sock: Option<Arc<MagicSock>>,
    transport_id: Option<UnderlayTransportId>,
    /// The send-only transport that carries the UDP copy of an untrusted path
    /// ([`run_untrusted_copies`]). `None` exactly when `transport_id` is.
    untrusted_transport_id: Option<UnderlayTransportId>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    /// Retained so the `RebindAndReprobe` handler can fetch the current v4 STUN servers
    /// ([`Multiderp::stun_servers_v4`]) and fire an immediate STUN sweep right after the rebind —
    /// the same source the periodic [`run_stun_prober`] uses. Held here (not just cloned into the
    /// prober task) because the on-demand sweep runs inside the actor handler.
    multiderp: ActorRef<Multiderp>,
    /// Where the next STUN sweep resumes in the derp map's v4 server list. Shared with the periodic
    /// [`run_stun_prober`] task so an on-demand sweep and the periodic one advance one rotation
    /// between them rather than both re-probing the same head. The mutex is also what serializes
    /// the two: it is held for a whole round, not just around the cursor read. See
    /// [`probe_stun_servers_once`].
    stun_cursor: Arc<Mutex<usize>>,
    /// Control's `debug-always-stun` node attribute (Go `controlknobs.Knobs.ForceBackgroundSTUN`),
    /// re-read off the self node on every netmap. Shared with the periodic [`run_stun_prober`] task,
    /// which is the only reader: it is the sole override on that sweep's idle stop condition (see
    /// [`should_do_periodic_restun`]). An `AtomicBool` rather than a bus message or an actor `ask`
    /// because the reader is a plain task and the value is one independent bit.
    force_background_stun: Arc<AtomicBool>,
    /// The UDP port to be on, `0` for one that the OS picks (Go magicsock's `Conn.port`):
    /// [`Config::wireguard_listen_port`](ts_control::Config::wireguard_listen_port), or `0` while
    /// control's `randomize-client-port` is on.
    preferred_port: u16,
    /// Which peers have had traffic lately (`Env::peer_activity`). Read by the
    /// [`run_discovery_on_traffic`] task; held here so departed peers can be pruned from it on each
    /// netmap.
    peer_activity: PeerActivity,
    /// The NAT port-mapper driver's handle, when the port mapper runs (see [`crate::portmap`]).
    /// Rebinds invalidate through it synchronously; `re_stun`, the first peer and a lifted
    /// `only-tcp-443` kick it.
    #[cfg(feature = "portmapper")]
    portmap: Option<crate::portmap::PortmapHandle>,
    #[cfg(any(feature = "network-monitor", feature = "tun"))]
    network_monitor: bool,
    /// Where a round of pings sends the peers due a `CallMeMaybe` ([`run_call_me_maybe`]). `None`
    /// exactly when `sock` is.
    discovering: Option<tokio::sync::mpsc::Sender<Vec<DiscoPublicKey>>>,
    /// The latest self node, for the peer-relay allocation client (see [`relay_client`]).
    relay_self: tokio::sync::watch::Sender<Option<Arc<ts_control::Node>>>,
    /// Lifecycle controller for this node's UDP peer-relay server (see [`relay_server`]).
    relay_server: Arc<Mutex<relay_server::RelayServerController>>,
    /// The runtime's shutdown signal, for tasks started after `on_start`.
    shutdown: tokio::sync::watch::Receiver<bool>,
    env: Env,
    /// Whether the last [`LinkState`] had a network, to see it come back.
    network_up: bool,
    /// When a [`DerpRecvError`] last published [`MeasureNow`](crate::derp_latency::MeasureNow),
    /// used to coalesce bursts of DERP errors into one latency re-measure.
    last_derp_error_measure: Option<tokio::time::Instant>,
    tasks: JoinSet<()>,
}

/// Minimum interval between `MeasureNow` publications triggered by `DerpRecvError` bursts.
const DERP_ERROR_MEASURE_COALESCE: Duration = Duration::from_secs(5);

#[kameo::messages]
impl DirectManager {
    /// The id of the single direct underlay transport registered with the dataplane.
    ///
    /// `Some` once the actor has started and the underlay socket bound; `None` if the bind failed
    /// at startup, in which case the route updater stays DERP-only (fail-closed). The `Option`
    /// also satisfies kameo's `Reply` bound (a bare newtype is not a reply).
    #[message]
    pub fn direct_transport_id(&self) -> Option<UnderlayTransportId> {
        self.transport_id
    }

    /// Of the given peers, the current trusted direct UDP endpoint (`MagicSock::best_addr`) for each
    /// that has one — Go's per-peer `CurAddr`. A peer appears in the map only if its disco key is
    /// known and `best_addr` returns `Some` right now (live query — never cached — so trust expiry
    /// downgrades immediately); an absent peer has no trusted direct address (it may still have a
    /// confirmed peer-relay path, see [`peers_with_send_path`](Self::peers_with_send_path)).
    #[message]
    pub fn best_addrs(&self, ids: Vec<PeerId>) -> HashMap<PeerId, SocketAddr> {
        self.peers_where(ids, MagicSock::best_addr)
    }

    /// The current trusted direct endpoint **and its last-measured RTT** for the peer with this
    /// disco key, or `None` if it has no trusted direct address right now (or the underlay is
    /// inert). The latency is the most recent confirming pong's RTT — up to one probe interval
    /// stale, not a fresh on-demand measurement. Keyed by disco (the caller resolves the peer's
    /// disco key from its node) so no `PeerId`↔node-id ambiguity enters here. Backs `Device`'s
    /// direct-path report.
    #[message]
    pub fn direct_path_latency(&self, disco: DiscoPublicKey) -> Option<(SocketAddr, Duration)> {
        self.sock.as_ref()?.best_addr_and_latency(&disco)
    }

    /// Hand out the underlay [`MagicSock`] handle (or `None` if the bind failed / inert DERP-only
    /// mode). This is a cheap synchronous clone so the caller can run an **awaiting** operation —
    /// `MagicSock::ping_now`, which sends a disco ping and awaits the pong for up to a timeout — OFF
    /// this actor's mailbox. Doing the await here (in a `#[message]`) would block the DirectManager
    /// for the whole ping timeout, serializing every other message behind it.
    #[message]
    pub fn sock_handle(&self) -> Option<Arc<MagicSock>> {
        self.sock.clone()
    }

    /// Attribute `from` to `peer` after its WireGuard data from there decrypted (see
    /// [`learn_source`]). Run here so it is serialized with the netmap handler, which reconciles
    /// magicsock and replaces the peer db in one step.
    #[message]
    pub fn learn_source(&self, peer: PeerId, from: SocketAddr) -> bool {
        self.sock
            .as_ref()
            .is_some_and(|sock| learn_source(sock, &self.peer_db, peer, from))
    }

    /// The id of the send-only transport that carries the UDP copy of a peer whose direct or
    /// peer-relay path is untrusted ([`ts_dataplane::DataPlane::udp_mirror_routes`]). `None` exactly when
    /// [`direct_transport_id`](Self::direct_transport_id) is.
    #[message]
    pub fn untrusted_transport_id(&self) -> Option<UnderlayTransportId> {
        self.untrusted_transport_id
    }

    /// Of the given peers, those with no trusted send path but a last confirmed address, direct or
    /// peer relay ([`MagicSock::untrusted_addr`]): Go sends to that address and over DERP
    /// (`endpoint.go:635-652`). Disjoint from [`peers_with_send_path`](Self::peers_with_send_path)
    /// at any one instant; a caller asking both in turn can see a peer move between them.
    #[message]
    pub fn peers_with_untrusted_addr(&self, ids: Vec<PeerId>) -> HashSet<PeerId> {
        self.peers_where(ids, MagicSock::untrusted_addr)
            .into_keys()
            .collect()
    }

    /// Of the given peers, return those the magicsock currently has a trusted send path for: a
    /// trusted direct address or a trusted confirmed peer-relay path ([`MagicSock::has_send_path`],
    /// the predicate `send_wireguard` acts on). A peer is included only if its disco key is known
    /// and the path exists right now (live query — never cached — so trust expiry downgrades
    /// immediately). This is the route updater's readiness input, deliberately wider than
    /// [`best_addrs`](Self::best_addrs).
    #[message]
    pub fn peers_with_send_path(&self, ids: Vec<PeerId>) -> HashSet<PeerId> {
        self.peers_where(ids, |sock, disco| sock.has_send_path(disco).then_some(()))
            .into_keys()
            .collect()
    }

    /// Of the given peers, the trusted confirmed peer-relay path (relay address and VNI,
    /// [`MagicSock::relay_path`]) of each that has one. Feeds Go's `PeerStatus.PeerRelay`, which Go
    /// sets only when it is the path a send uses, so the caller asks only for peers with no trusted
    /// direct address. Live query, never cached.
    #[message]
    pub fn peer_relay_paths(&self, ids: Vec<PeerId>) -> HashMap<PeerId, (SocketAddr, u32)> {
        self.peers_where(ids, MagicSock::relay_path)
    }

    /// Re-bind the underlay UDP socket after a network/link change (the engine half of
    /// `Device::rebind`). Delegates to [`MagicSock::rebind`], which swaps the socket and resets the
    /// stale local mapping (clears reflexive + confirmed best paths, keeps candidates) so peers
    /// re-probe over the new socket and fail closed to DERP meanwhile. No-op (`Ok`) when the underlay
    /// bind failed at startup (DERP-only inert mode — there is no socket to rebind).
    #[message]
    pub async fn rebind(&self) -> Result<(), ts_magicsock::Error> {
        match self.sock.as_ref() {
            Some(sock) => {
                let r = sock.rebind().await;
                self.note_rebind(sock);
                if r.is_ok() {
                    self.notify_derp_rebind().await;
                    if let Err(e) = self.env.publish(crate::derp_latency::MeasureNow).await {
                        tracing::trace!(error = %e, "publishing MeasureNow after rebind");
                    }
                }
                r
            }
            None => {
                self.notify_derp_rebind().await;
                if let Err(e) = self.env.publish(crate::derp_latency::MeasureNow).await {
                    tracing::trace!(error = %e, "publishing MeasureNow after rebind");
                }
                Ok(())
            }
        }
    }

    /// Re-bind the underlay socket AND immediately re-probe connectivity, atomically in the actor —
    /// the auto-recovery path the [`NetmonSupervisor`](crate::netmon::NetmonSupervisor) fires on a
    /// coalesced link change. This is the engine half of "react to a network change": after a Wi-Fi
    /// switch / sleep-wake the old socket's NAT mapping and learned paths are stale, and the bare
    /// [`rebind`](Self::rebind) only swaps the socket then waits out the periodic ping (2s) / STUN
    /// (~23s) timers before anything re-confirms. This message collapses that wait:
    ///
    /// 1. [`MagicSock::rebind`] — swap the socket; clear reflexive + every confirmed best path
    ///    (keeping candidates), so peers fail closed to DERP and re-probe over the new socket.
    /// 2. [`MagicSock::send_pings_and_report`] — re-ping the candidates of every peer with recent traffic
    ///    **now** on the freshly-swapped socket (idle peers are probed when their traffic resumes,
    ///    as after Go's noteConnectivityChange), so a still-reachable active peer re-confirms its
    ///    direct path immediately instead of after up to a full `PING_INTERVAL`.
    /// 3. An immediate STUN sweep to the derp map's v4 STUN servers (same source + gate as the
    ///    periodic [`run_stun_prober`]): re-learn our reflexive/public address on the new socket
    ///    now, rather than waiting out the jittered ~23s timer.
    ///
    /// Doing all three inside the actor handler keeps them ordered against every other message the
    /// actor handles (it processes one at a time). The periodic pinger and prober are *tasks*, not
    /// actor messages, so the mailbox does not order this against them; step 3 takes the shared STUN
    /// cursor lock, which is what serializes it against a periodic sweep already in flight (see
    /// [`probe_stun_servers_once`]).
    ///
    /// A no-op (`Ok`) when the underlay bind failed at startup (DERP-only inert mode — there is no
    /// socket to rebind/probe). The STUN sweep is best-effort and never fails the message: if
    /// multiderp is unavailable or the peer-count gate is closed it is simply skipped (pong-harvest
    /// still re-learns reflexives as the re-ping pongs arrive), mirroring how [`run_stun_prober`]
    /// treats those cases.
    ///
    /// The bare [`rebind`](Self::rebind) message (the `Device::rebind` path) swaps the socket,
    /// checks DERP connections, and publishes `MeasureNow` to re-measure home DERP latency without
    /// running the active peer re-ping or STUN sweep.
    #[message]
    pub async fn rebind_and_reprobe(&self) -> Result<(), ts_magicsock::Error> {
        self.reprobe_after(MagicSock::rebind).await
    }

    /// Move the underlay socket to the port that the self node's `randomize-client-port` calls for,
    /// if it is another than now (Go `userspaceEngine.Reconfig`, `wgengine/userspace.go:840-843,
    /// 891`, and `SetPreferredPort`, `wgengine/magicsock/magicsock.go:2862-2873`). As in Go, a port
    /// that cannot be bound is not tried again by the next map, but by the next rebind.
    async fn follow_client_port(&mut self, self_node: &ts_control::Node) {
        let port = if self_node.has_node_attr(NODE_ATTR_RANDOMIZE_CLIENT_PORT) {
            0
        } else {
            self.env.wireguard_listen_port.unwrap_or(0)
        };
        if std::mem::replace(&mut self.preferred_port, port) == port {
            return;
        }
        tracing::info!(random = port == 0, "control changed the UDP port to use");
        let moved = self
            .reprobe_after(async |sock| sock.rebind_to_port(port).await)
            .await;
        if let Err(e) = moved {
            tracing::warn!(error = %e, "moving the underlay socket to another port failed");
        }
    }

    /// The body of [`rebind_and_reprobe`](Self::rebind_and_reprobe), with `rebind` to swap the
    /// socket.
    async fn reprobe_after(
        &self,
        rebind: impl AsyncFnOnce(&MagicSock) -> Result<(), ts_magicsock::Error>,
    ) -> Result<(), ts_magicsock::Error> {
        let Some(sock) = self.sock.as_ref() else {
            // Inert / DERP-only: no UDP socket to rebind, but active DERP connections still need
            // the post-rebind check.
            self.notify_derp_rebind().await;
            return Ok(());
        };

        // 1. Swap the socket + reset stale local mapping (clears best paths, keeps candidates).
        //    The port mapping is invalidated (or, same network and port, re-installed) before
        //    anything else runs.
        let rebound = rebind(sock).await;
        self.note_rebind(sock);
        rebound?;

        // 2. Check active DERP connections against the default-route interface IPs (or ping them
        //    if interface state is unavailable), matching Go `Conn.Rebind`
        //    (wgengine/magicsock/magicsock.go:4079-4089, derp.go:915-942).
        self.notify_derp_rebind().await;

        // 3. Re-ping candidates now on the new socket (every best is None post-rebind, so this
        //    re-pings every candidate of every active peer under the normal cadence gates; idle
        //    peers wait for traffic). Each peer pinged also gets a CallMeMaybe, as from the
        //    periodic pinger, whose next round is 5 s away once these pings are out. A send error is
        //    non-fatal: that pinger backstops it.
        match sock.send_pings_and_report(discovery_now()).await {
            Ok((_, peers)) => {
                if let Some(discovering) = &self.discovering {
                    queue_call_me_maybe(discovering, peers);
                }
            }
            Err(e) => tracing::trace!(error = %e, "rebind-and-reprobe: re-ping after rebind"),
        }

        // 3. Immediate STUN sweep on the new socket, gated exactly like the periodic prober (skip
        //    while there are no peers — Go's len(peerSet)==0 stop). Best-effort throughout: a stale
        //    derp/multiderp or empty server list just skips this round; pong-harvest from the
        //    re-pings above still re-learns reflexives.
        self.stun_sweep_once(sock).await;

        Ok(())
    }

    /// [`rebind_and_reprobe`](Self::rebind_and_reprobe) for a socket error seen on socket
    /// `generation`, only if that socket is still the bound one. Returns whether it rebound.
    ///
    /// The error loop checks the generation before it asks, but an explicit rebind queued ahead
    /// of this message can replace the socket first. Without this check the stale error would
    /// rebind the new socket and clear every path again. Go ties a write error to the socket that
    /// failed: its write retries on the current socket when that one was replaced
    /// (`wgengine/magicsock/rebinding_conn.go:221-230`). An explicit rebind stays unconditional.
    #[message]
    pub async fn error_rebind(&self, generation: u64) -> Result<bool, ts_magicsock::Error> {
        let Some(sock) = self.sock.as_ref() else {
            return Ok(false);
        };
        if sock.socket_replaced(generation) {
            tracing::trace!(
                req_gen = generation,
                "socket already replaced, skipping error-driven rebind"
            );
            return Ok(false);
        }
        self.rebind_and_reprobe().await.map(|()| true)
    }

    /// Force an immediate STUN/endpoint re-probe **without** rebinding the underlay socket — the
    /// engine half of `Device::re_stun` (Go magicsock's `Conn.ReSTUN`). This is the STUN sweep of
    /// [`rebind_and_reprobe`](Self::rebind_and_reprobe) (step 3) on its own: it does NOT swap the
    /// socket and does NOT re-ping peers, so the existing socket, its NAT mapping, and every learned
    /// path are preserved — it only re-learns our reflexive (public) address right now instead of
    /// waiting out the jittered ~23s periodic [`run_stun_prober`] timer.
    ///
    /// Lighter than [`rebind`](Self::rebind)/[`rebind_and_reprobe`](Self::rebind_and_reprobe): use it
    /// when our public endpoint may have changed (e.g. a NAT rebinding) but the socket itself is
    /// fine. A no-op (`Ok`) when the underlay bind failed at startup (DERP-only inert mode — no
    /// socket to probe from), and the sweep is skipped while a failed rebind left nothing bound.
    /// Best-effort and gated exactly like the periodic prober (skipped while
    /// there are no peers — Go's `len(peerSet)==0` stop): a stale derp/multiderp or empty server list
    /// simply skips this round.
    #[message]
    pub async fn re_stun(&self) -> Result<(), ts_magicsock::Error> {
        let Some(sock) = self.sock.as_ref() else {
            // Inert / DERP-only: no socket to STUN from.
            return Ok(());
        };
        self.stun_sweep_once(sock).await;
        // Go's `ReSTUN` re-runs endpoint determination, which asks the port mapper too.
        #[cfg(feature = "portmapper")]
        if let Some(pm) = &self.portmap {
            pm.kick();
        }
        Ok(())
    }

    /// Tell the port mapper and the host firewall about a rebind, synchronously: the address of
    /// whatever socket is bound now, or that nothing is. A failed rebind does not mean "no socket":
    /// with connected sockets on (`SO_REUSEPORT`) the old socket keeps serving, and its mapping stays
    /// valid.
    fn note_rebind(&self, sock: &MagicSock) {
        let addr = bound_addr(sock);
        #[cfg(feature = "portmapper")]
        if let Some(pm) = &self.portmap {
            pm.note_rebind(addr.map(|a| a.port()));
        }
        publish_underlay_addr(&self.env, addr);
    }

    /// Ask [`Multiderp`] to close DERP connections bound to an IP that left the default-route
    /// interface and ping the rest (Go v1.106.0 `Conn.Rebind` -> `maybeCloseDERPsOnRebind`,
    /// wgengine/magicsock/magicsock.go:4079-4089).
    async fn notify_derp_rebind(&self) {
        #[cfg(any(feature = "network-monitor", feature = "tun"))]
        let local_ips = if self.network_monitor || cfg!(windows) {
            crate::netmon::default_route_ips().await
        } else {
            None
        };
        #[cfg(not(any(feature = "network-monitor", feature = "tun")))]
        let local_ips = None;
        if let Err(e) = self
            .multiderp
            .tell(multiderp::RebindCheck { local_ips })
            .await
        {
            tracing::trace!(error = %e, "notifying multiderp of rebind");
        }
    }

    /// One immediate STUN sweep from the bound socket, gated like the periodic prober (skip while
    /// there are no peers — Go's `len(peerSet)==0` stop). Best-effort: a stale/unavailable multiderp
    /// or an empty v4-STUN-server list just skips this round (pong-harvest still re-learns
    /// reflexives). Shared by [`rebind_and_reprobe`](Self::rebind_and_reprobe) (after the rebind +
    /// re-ping) and [`re_stun`](Self::re_stun) (on its own, no rebind), so the gate + server fetch +
    /// per-server fan-out live in one place.
    async fn stun_sweep_once(&self, sock: &MagicSock) {
        if stun_sweep_should_run(sock.is_bound(), &self.peer_db) {
            stun_sweep(sock, &self.multiderp, &self.stun_cursor, &self.env).await;
        }
    }
}

/// The STUN sweep behind every trigger, periodic or not. While the network is down it does nothing,
/// as Go's `updateNetInfo` (v1.106.0 `wgengine/magicsock/magicsock.go:1046-1053`), and the known
/// addresses stay. The return of the network starts the next one, see
/// `Message<LinkState>` on [`DirectManager`].
async fn stun_sweep(
    sock: &MagicSock,
    multiderp: &ActorRef<Multiderp>,
    cursor: &Mutex<usize>,
    env: &Env,
) {
    // Best-effort: if multiderp is unavailable just ask no server this round (pong-harvest still
    // runs), matching how the other loops treat multiderp send errors.
    let servers = multiderp.ask(multiderp::StunServersV4).await;
    // Only now: the network can go down while multiderp answers.
    if !env.network_up().await {
        return;
    }
    // Expire reflexive addresses at the sweep, as Go's `determineEndpoints` does
    // (`wgengine/magicsock/magicsock.go:1405`). Skipped sweeps expire nothing, so an idle node
    // keeps advertising its last addresses.
    sock.expire_reflexive();
    match servers {
        Ok((servers,)) => probe_stun_servers_once(sock, &servers, cursor).await,
        Err(e) => tracing::trace!(error = %e, "querying stun servers from multiderp"),
    }
}

/// Ask the direct manager for the port mapper's client, when it runs: the runtime releases its
/// router rules on shutdown through it and reads its state for status.
#[cfg(feature = "portmapper")]
#[derive(Debug, Clone, Copy)]
pub struct PortmapClient;

#[cfg(feature = "portmapper")]
impl Message<PortmapClient> for DirectManager {
    type Reply = Option<Arc<dyn ts_portmapper::PortMapper>>;

    async fn handle(
        &mut self,
        _: PortmapClient,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.portmap
            .as_ref()
            .map(crate::portmap::PortmapHandle::mapper)
    }
}

/// The disco<->node-key binding verifier installed on the [`MagicSock`] (see
/// [`ts_magicsock::BindingVerifier`]). A live read of the peer db (it is replaced as netmaps
/// arrive), so revocations take effect immediately.
///
/// - For a disco **Ping** (`claimed_node_key == Some`): returns `true` only if a peer with this
///   disco key exists in the netmap *and* its control-advertised node key equals the claimed one.
///   A peer must not open a direct path under a node key control did not bind to its disco key.
/// - For a **CallMeMaybe**/**CallMeMaybeVia** relayed over DERP (`claimed_node_key == Some`, the
///   node key of the DERP connection it was delivered on — neither message carries one of its
///   own): the same check, so the sealing disco key must be one the netmap gives *that* node. This
///   stops an unknown/spoofed disco key — or a member's key replayed down somebody else's
///   connection — from steering us into host-probing attacker-chosen endpoints.
/// - For a **Pong** (`claimed_node_key == None`, no node key on the wire and no DERP sender to
///   bind to): returns `true` only if the disco key is a current netmap member, which is the most
///   that can be asked of it. It gates only the reflexive-address harvest.
///
/// **Either** of a peer's two known disco keys is accepted — Go
/// [`endpoint.checkAndUpdateDiscoKey`], which every inbound disco comparison in
/// `Conn.handleDiscoMessage` goes through. A peer mid-rotation is still sending under the key it
/// has not switched away from, and refusing that frame costs it its direct path until control
/// catches up. A key belonging to neither slot of any peer is still refused, which is the whole
/// security value of the check.
///
/// When the frame arrived under the peer's *inactive* key — and only after it has passed the
/// binding check above — the sighting is reported on `observed` so the peer tracker can make that
/// key the one we send to (Go's compare-and-swap of `endpointDisco.tsmpActive`). The switch and the
/// path invalidation it triggers both happen there; see [`DiscoKeyObserved`].
///
/// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
fn verify_binding(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    observed: &DiscoKeyObserver,
    disco: &DiscoPublicKey,
    claimed_node_key: Option<&NodePublicKey>,
) -> bool {
    // Resolve and copy out what the decision needs, so the read lock is released before the
    // sighting is reported (the observer channel never blocks, but holding the
    // peer-db lock across an unrelated send is a deadlock shape worth not having).
    let resolved = {
        let db = poisoned_read(peer_db);
        let db = db.as_ref().and_then(|db| db.peer_by_known_disco_key(disco));
        db.map(|(peer, node, matched)| (peer, node.node_key, matched))
    };
    let Some((peer, node_key, matched)) = resolved else {
        return false;
    };

    let bound = match claimed_node_key {
        // Ping (claimed by the frame) or CallMeMaybe{Via} (the node key of the DERP connection it
        // was delivered on): the node key must be exactly the one control bound to this disco key.
        Some(claimed) => node_key == *claimed,
        // Pong: no node key on the frame and no DERP sender to bind to, so membership is all there
        // is — and the disco key resolving to a netmap peer above already proves it.
        None => true,
    };
    if !bound {
        return false;
    }

    if matched == DiscoKeyMatch::Inactive {
        observed.send(peer, DiscoKeyObserved { peer, key: *disco });
    }

    true
}

/// Resolve a peer's advertised capability version (`tailcfg.Node.Cap`) from its node key.
///
/// Backs the [`PeerCapVersionLookup`] the direct manager installs on the magicsock, which is the
/// only route by which `Node.Cap` reaches the disco layer. `None` — no netmap loaded yet, or the
/// node key is not a current peer — is what makes the inbound `CallMeMaybeVia` gate fail closed.
///
/// Deliberately keyed on the **node key**, not the disco key: the gate it feeds runs on the node
/// whose DERP connection delivered the message (Go's `derpNodeSrc`), before that node's disco keys
/// are consulted at all.
fn peer_cap_version_of(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    node_key: &NodePublicKey,
) -> Option<CapabilityVersion> {
    let db = poisoned_read(peer_db);
    let (_, node) = db.as_ref()?.get(node_key)?;
    Some(node.cap)
}

/// Read an [`RwLock`] guarding the peer db, recovering from poisoning rather than propagating the
/// panic. The peer db is a snapshot replaced wholesale on each netmap update with no cross-field
/// invariant a mid-write panic could leave half-applied, so reading the inner value is safe. A
/// single panic while a writer held this lock must not poison it and cascade-kill the pinger, the
/// binding verifier, and the relayed-disco demux — that would take the dataplane down instead of
/// failing closed to DERP.
fn poisoned_read(
    lock: &RwLock<Option<Arc<PeerDb>>>,
) -> std::sync::RwLockReadGuard<'_, Option<Arc<PeerDb>>> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Write-lock counterpart of [`poisoned_read`]. Same rationale: recover the inner snapshot rather
/// than let one panicking writer poison the lock and cascade-kill every reader.
fn poisoned_write(
    lock: &RwLock<Option<Arc<PeerDb>>>,
) -> std::sync::RwLockWriteGuard<'_, Option<Arc<PeerDb>>> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Bidirectional [`PeerId`] <-> [`DiscoPublicKey`] lookup backed by a snapshot of the peer db.
///
/// Uses the owned (`Arc<RwLock<...>>`) form rather than a borrow, because the direct socket
/// lives for the whole runtime and the lookup must outlive any single call.
struct DiscoPeerLookup(Arc<RwLock<Option<Arc<PeerDb>>>>);

impl PeerLookup<PeerId, DiscoPublicKey> for DiscoPeerLookup {
    fn lookup_key(&self, id: PeerId) -> Option<DiscoPublicKey> {
        let db = poisoned_read(&self.0);
        let db = db.as_ref()?;
        let (_, node) = db.get(&id)?;
        node.disco_key
    }
}

impl PeerLookup<DiscoPublicKey, PeerId> for DiscoPeerLookup {
    /// Ingress attribution: accepts **either** of the peer's two known disco keys.
    ///
    /// A path opened by a disco ping under the peer's inactive key attributes its source address to
    /// that key (`MagicSock::add_peer_endpoints` records the sender key of the frame that opened
    /// it), so data arriving over that path resolves through the inactive slot until the active-key
    /// switch lands. Resolving only the active key would drop it.
    ///
    /// No active-key switch is reported from here: this is data attributed by *source address*, not
    /// a disco frame, so it is not the proof-of-possession upstream switches on. That signal comes
    /// from [`verify_binding`] alone, matching Go, which drives `checkAndUpdateDiscoKey` from
    /// `Conn.handleDiscoMessage` and `unambiguousNodeKeyOfPingLocked` only.
    fn lookup_key(&self, key: DiscoPublicKey) -> Option<PeerId> {
        let db = poisoned_read(&self.0);
        let db = db.as_ref()?;
        let (id, ..) = db.peer_by_known_disco_key(&key)?;
        Some(id)
    }
}

/// Bridge packets between the direct transport and the dataplane underlay channels.
///
/// A simplified [`crate::multiderp::run_derp_once`]: no reconnect or home-derp logic, because
/// the single UDP socket is always bound and never needs re-establishment.
///
/// A send that finds no trusted path ([`ts_magicsock::Error::NoPath`]) drops its packets and
/// raises `path_lost`, so the route updater moves the peer back to DERP at once.
///
/// While the dataplane has no room, this does not receive, and it goes on sending ([`Intake`]).
async fn run_direct(
    transport: impl UnderlayTransport<PeerKey = PeerId, Error = ts_magicsock::Error> + Sync,
    mut from_dataplane: UnderlayFromDataplane,
    to_dataplane: UnderlayToDataplane,
    path_lost: Arc<tokio::sync::Notify>,
    mut derp_handoff: Option<DerpHandoffBridge>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    // The WG core is a single owner even without RX batching. With the opt-in RX batching
    // experiment on Linux, keep recvmmsg's syscall saving but publish smaller FIFO messages,
    // allowing decrypt/admission/ACK work to overlap instead of running a whole kernel batch
    // before downstream can progress. Apple hands off the whole batch.
    let handoff_limit = if cfg!(target_os = "linux") && receive_batching_enabled() {
        4
    } else {
        usize::MAX
    };
    let mut intake = Intake::new(to_dataplane);
    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,

            from_direct = intake.read(transport.recv_with_path()) => {
                let Some(from_direct) = from_direct else {
                    tracing::error!("underlay receive channel closed");
                    return;
                };
                for ret in from_direct.batch_iter() {
                    match ret {
                        Ok(((peer_id, path), pkts)) => {
                            let pkts = pkts.into_iter().collect::<Vec<_>>();
                            if !handoff_received(&mut intake, (peer_id, path), pkts, handoff_limit)
                                .await
                            {
                                tracing::error!("underlay receive channel closed");
                                return;
                            }
                        }
                        Err(e) => {
                            tracing::trace!(error = %e, "ignoring undecodable direct packet");
                        }
                    }
                }
            }

            from_net = from_dataplane.recv() => {
                let Some(from_net) = from_net else {
                    tracing::warn!("direct underlay queue closed");
                    break;
                };

                let peer = from_net.0;
                match transport.send([from_net]).await {
                    Ok(()) => {}
                    Err(ts_magicsock::Error::NoPath) => path_lost.notify_one(),
                    Err(e) => tracing::trace!(error = %e, "sending direct packet"),
                }
                if let Some(bridge) = derp_handoff.as_mut() {
                    bridge.forward(peer);
                }
            }
        }
    }
}

/// Send the UDP copies of packets to peers whose last path is untrusted
/// ([`MagicSock::send_wireguard_untrusted`]). The same packets go over DERP, so a copy that finds no
/// address is dropped without asking for a route change, and nothing is ever received here:
/// `_to_dataplane` is held only so the dataplane keeps the transport registered.
async fn run_untrusted_copies(
    sock: Arc<MagicSock>,
    lookup: DiscoPeerLookup,
    mut from_dataplane: UnderlayFromDataplane,
    _to_dataplane: UnderlayToDataplane,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            batch = from_dataplane.recv() => {
                let Some((peer, pkts)) = batch else {
                    tracing::warn!("untrusted-path copy queue closed");
                    break;
                };
                let Some(disco) = PeerLookup::<PeerId, DiscoPublicKey>::lookup_key(&lookup, peer)
                else {
                    continue;
                };
                let pkts: Vec<_> = pkts.into_iter().collect();
                if let Err(e) = sock.send_wireguard_untrusted(&disco, &pkts).await {
                    tracing::trace!(error = %e, "sending an untrusted-path copy");
                }
            }
        }
    }
}

/// How many cookie replies may wait for the socket before more are dropped. There are some only while
/// this node is under load, and a peer without one asks again.
const COOKIE_REPLY_QUEUE: usize = 1024;

/// Send each cookie reply back on the UDP path that its handshake message came on
/// ([`MagicSock::send_on_path`]). A reply whose path is gone is dropped.
async fn run_cookie_replies(
    sock: Arc<MagicSock>,
    mut replies: tokio::sync::mpsc::Receiver<(Path, PacketMut)>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            reply = replies.recv() => {
                let Some((path, reply)) = reply else {
                    break;
                };
                if let Err(e) = sock.send_on_path(path, reply.as_ref()).await {
                    tracing::trace!(error = %e, "sending a cookie reply");
                }
            }
        }
    }
}

/// How many batches a lapsed send may hand to DERP before more are dropped. Only the sends between
/// a trust lapse and the route change that follows it come here.
const DERP_HANDOFF_QUEUE: usize = 64;

/// Carries the packets a direct send found no trusted path for
/// ([`MagicSock::subscribe_derp_handoff`]) to DERP under the peer that send was for.
///
/// [`run_direct`] sends one peer's batch at a time and awaits it, and magicsock hands a lapsed
/// batch off during that send, so whatever is queued once the send returns is that peer's. Its
/// `PeerId` is kept rather than looked up again from the disco key, which two peers can share or
/// which can change owner meanwhile: Go sends to DERP under the endpoint's own public key
/// (`endpoint.go:1192-1196`).
struct DerpHandoffBridge {
    from_sock: tokio::sync::mpsc::Receiver<(DiscoPublicKey, Vec<ts_packet::PacketMut>)>,
    to_derp: tokio::sync::mpsc::Sender<(PeerId, Vec<ts_packet::PacketMut>)>,
}

impl DerpHandoffBridge {
    /// Pass what the send to `peer` handed off on to DERP. The dataplane leaves out a retried
    /// handshake it already copied to DERP when it routed it direct
    /// ([`send_via_derp`](ts_dataplane::async_tokio::DataPlane::send_via_derp)).
    fn forward(&mut self, peer: PeerId) {
        while let Ok((_, packets)) = self.from_sock.try_recv() {
            if self.to_derp.try_send((peer, packets)).is_err() {
                tracing::debug!(?peer, "DERP hand-off queue full, dropping a lapsed batch");
            }
        }
    }
}

/// How many datagrams from unknown sources wait for decryption before more are dropped. Only the
/// first packets of a roamed peer take this path; once its source is learned they are attributed.
const UNATTRIBUTED_QUEUE: usize = 64;

/// Go's `lazyEndpoint` (`wgengine/magicsock/magicsock.go:1998-2003,4730-4756`): hand WireGuard data
/// from a source no peer owns to the dataplane (`decrypt`), and when it authenticates as exactly
/// one peer, teach magicsock that source for the peer (`learn`). Data that authenticates as nobody
/// teaches nothing; the dataplane still delivers whatever it decrypted.
///
/// This data skips [`UnderlayToDataplane`](crate::dataplane::UnderlayToDataplane), which notes the
/// traffic of attributed peers, so its payloads are noted in `activity` here.
async fn run_unattributed<D, DFut, L, LFut>(
    mut rx: tokio::sync::mpsc::Receiver<(SocketAddr, ts_packet::PacketMut)>,
    decrypt: D,
    learn: L,
    activity: crate::dataplane::PeerActivity,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) where
    D: Fn(Vec<ts_packet::PacketMut>) -> DFut,
    DFut: Future<Output = Vec<PeerId>>,
    L: Fn(PeerId, SocketAddr) -> LFut,
    LFut: Future<Output = ()>,
{
    while !*shutdown.borrow() {
        let (from, packet) = tokio::select! {
            _ = shutdown.changed() => break,
            next = rx.recv() => match next {
                Some(next) => next,
                None => break,
            },
        };
        let has_payload = crate::dataplane::is_wireguard_data(packet.as_ref());
        if let [peer] = decrypt(vec![packet]).await[..] {
            learn(peer, from).await;
            if has_payload {
                activity.note_data(peer);
            }
        }
    }
}

/// Attribute `from` to `peer`, whose WireGuard data from it just decrypted, as the peer db stands
/// now: the peer's disco key must still be in the db and must resolve back to this peer, so a peer
/// the netmap removed while its data was decrypted, or a disco key another peer is elected for,
/// teaches nothing. Go looks the authenticated node key up again under its lock
/// (`lazyEndpoint.FromPeer`, `wgengine/magicsock/magicsock.go:4736-4755`). The caller runs this
/// on the [`DirectManager`], so a netmap update is either wholly before or wholly after it.
fn learn_source(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    peer: PeerId,
    from: SocketAddr,
) -> bool {
    let disco = {
        let db = poisoned_read(peer_db);
        let Some(db) = db.as_ref() else {
            return false;
        };
        let Some(disco) = db.get(&peer).and_then(|(_, node)| node.disco_key) else {
            return false;
        };
        match db.peer_by_known_disco_key(&disco) {
            Some((owner, ..)) if owner == peer => disco,
            _ => return false,
        }
    };
    sock.learn_authenticated_source(disco, from)
}

/// Send over DERP the packets a direct send found no trusted path for ([`DerpHandoffBridge`]).
/// The route updater moves the peer to DERP right after, but Go sends that very packet over DERP
/// too (`endpoint.go:635-652,1189-1200`).
async fn run_derp_handoff<S, SFut>(
    mut rx: tokio::sync::mpsc::Receiver<(PeerId, Vec<ts_packet::PacketMut>)>,
    send: S,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) where
    S: Fn(PeerId, Vec<ts_packet::PacketMut>) -> SFut,
    SFut: Future<Output = ()>,
{
    while !*shutdown.borrow() {
        let (peer, packets) = tokio::select! {
            _ = shutdown.changed() => break,
            next = rx.recv() => match next {
                Some(next) => next,
                None => break,
            },
        };
        send(peer, packets).await;
    }
}

fn receive_batching_enabled() -> bool {
    ts_netstack_smoltcp::netcore::experiment::enabled(
        ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
    )
}

/// Split only downstream work; the kernel/pump batch and its owned buffers stay intact.
/// Per-peer order and channel failure semantics are unchanged.
async fn handoff_received(
    intake: &mut Intake,
    (peer_id, path): (PeerId, Option<ts_transport::Path>),
    packets: Vec<ts_packet::PacketMut>,
    limit: usize,
) -> bool {
    debug_assert!(limit > 0);
    if packets.len() <= limit {
        return intake.push((peer_id, path, packets));
    }
    let mut packets = packets.into_iter();
    loop {
        let chunk = packets.by_ref().take(limit).collect();
        if !intake.push((peer_id, path, chunk)) {
            return false;
        }
        if packets.len() == 0 {
            return true;
        }
        // A chunk also bounds netstack deferred-wake latency. Yield after publishing, never
        // while holding the WG state or an admission lock, and never wait to fill a chunk.
        tokio::task::yield_now().await;
    }
}

/// The instant path discovery is scheduled against: tokio's clock, the one the discovery timers
/// tick on, so a test that pauses it drives the whole schedule. Outside such a test it is
/// `Instant::now()`.
fn discovery_now() -> std::time::Instant {
    tokio::time::Instant::now().into_std()
}

/// Hand the peers a round of pings started discovery for to [`run_call_me_maybe`].
fn queue_call_me_maybe(
    discovering: &tokio::sync::mpsc::Sender<Vec<DiscoPublicKey>>,
    peers: Vec<DiscoPublicKey>,
) {
    // Never wait on the relay side: a late ping lets a path lapse.
    if !peers.is_empty() && discovering.try_send(peers).is_err() {
        tracing::debug!("CallMeMaybe queue full; skipping this round");
    }
}

/// Periodically (re)ping candidate endpoints to confirm and keep direct paths alive. Only peers
/// with recent traffic are pinged; see [`MagicSock::send_pings_at`]. The peers a discovery round
/// started for go to [`run_call_me_maybe`] over `discovering`.
async fn run_pinger(
    sock: Arc<MagicSock>,
    discovering: tokio::sync::mpsc::Sender<Vec<DiscoPublicKey>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(PING_INTERVAL);
    // If a tick is missed (e.g. send_pings ran long under load), space the next tick a full period
    // out rather than firing a burst of catch-up ticks back-to-back.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // A UDP lifetime probe measures an exact silence, so it does not wait for a tick.
    let mut lifetime_due: Option<std::time::Instant> = None;

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep_until(lifetime_due.unwrap_or_else(discovery_now).into()),
                if lifetime_due.is_some() => {}
            _ = interval.tick() => {
                match sock.send_pings_and_report(discovery_now()).await {
                    Ok((_, peers)) => queue_call_me_maybe(&discovering, peers),
                    Err(e) => tracing::trace!(error = %e, "sending disco pings"),
                }
            }
        }
        lifetime_due = match sock.send_lifetime_pings(discovery_now()).await {
            Ok(due) => due,
            Err(e) => {
                tracing::trace!(error = %e, "sending UDP lifetime probes");
                None
            }
        };
    }
}

/// Periodically send active STUN Binding Requests to the derp map's STUN servers, learning our
/// reflexive (public) address even before any peer pongs.
///
/// Leak-safe by construction: every request is emitted from the *one* bound underlay socket (see
/// [`MagicSock::send_stun_request`]) and only FixedAddr-v4 STUN servers are targeted (UseDns
/// nodes are skipped by [`Multiderp::stun_servers_v4`] to avoid a DNS-leak / second egress). This
/// complements — does not replace — the disco pong-harvest reflexive path; if the derp map lists
/// no v4 STUN servers the request list is empty and we simply fall back to pong-harvest.
async fn run_stun_prober(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    multiderp: ActorRef<Multiderp>,
    stun_cursor: Arc<Mutex<usize>>,
    force_background_stun: Arc<AtomicBool>,
    env: Env,
) {
    let mut shutdown = env.shutdown.clone();
    // Re-randomize the delay every cycle (Go re-arms `periodicReSTUNTimer` with a fresh
    // `RandomDurationBetween(20s, 26s)` each time) rather than using a fixed `interval`, so the
    // sweep cadence is jittered and never a deterministic beat. No leading immediate sweep: Go's
    // periodic timer is armed for a future instant too. The first sweep comes from the first peer,
    // see `Message<Arc<PeerState>>` on [`DirectManager`].
    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(stun_probe_delay()) => {
                // Skip the sweep when any of Go's ported stop conditions holds — no peers, or a
                // datapath idle past `SESSION_ACTIVE_TIMEOUT` without control's override (see
                // [`should_do_periodic_restun`]). On-wire-equivalent to Go stopping its periodic
                // timer, and auto-resumes with no netmap change the moment a peer appears or
                // traffic returns.
                if !should_do_periodic_restun(&peer_db, &env.datapath_activity, &force_background_stun) {
                    continue;
                }
                stun_sweep(&sock, &multiderp, &stun_cursor, &env).await;
                if env.network_up().await
                    && let Err(e) = env.publish(crate::derp_latency::MeasureNow).await
                {
                    tracing::trace!(error = %e, "publishing periodic MeasureNow");
                }
            }
        }
    }
}

/// How long the datapath may be idle before the periodic STUN sweep stops — Go magicsock's
/// `sessionActiveTimeout` (45s, `wgengine/magicsock/magicsock.go`).
///
/// Deliberately longer than the ~20-26s sweep cadence, so a node carrying any traffic at all keeps
/// STUNning and only a genuinely quiet datapath goes silent.
const SESSION_ACTIVE_TIMEOUT: Duration = Duration::from_secs(45);

/// Whether the periodic STUN sweep has a peer to keep a path open for — Go magicsock's
/// `len(c.peerSet) == 0` stop condition, on its own.
///
/// Returns `true` only when a netmap is loaded *and* it has at least one peer. STUN exists to keep
/// our NAT mapping open so peers can reach us directly; with no configured peer there is nobody to
/// reach, so the sweep is pure waste — and, more importantly for parity, a real `tailscaled` falls
/// quiet on STUN in that state (Go stops its `periodicReSTUNTimer`). A node that keeps emitting
/// Binding Requests every ~23s with no peer is a visible "no peer traffic but steady STUN"
/// fingerprint.
///
/// This is the arm the **on-demand** sweeps ([`DirectManager::re_stun`],
/// [`DirectManager::rebind_and_reprobe`]) use, and only that arm: Go gates on
/// `shouldDoPeriodicReSTUNLocked` inside `periodicReSTUN` alone, so an explicit `Conn.ReSTUN` after
/// a link change re-probes whatever the datapath has been doing. The periodic sweep's full gate is
/// [`should_do_periodic_restun`], which adds the idle arm on top of this one.
///
/// Factored out of [`run_stun_prober`]'s loop so the gate is unit-testable without the actor/timer
/// machinery, mirroring [`probe_stun_servers_once`]. Uses the same `peer_db` snapshot discipline as
/// [`run_call_me_maybe`] (`poisoned_read`, fail-quiet when no netmap is loaded).
fn stun_probe_should_run(peer_db: &RwLock<Option<Arc<PeerDb>>>) -> bool {
    let db = poisoned_read(peer_db);
    db.as_ref().is_some_and(|db| !db.peers().is_empty())
}

/// Whether an on-demand sweep ([`DirectManager::stun_sweep_once`]) runs: the peer gate of
/// [`stun_probe_should_run`], and a bound socket. After a rebind that bound nothing, a STUN send
/// waits for the next socket, which would hold the actor handler and so block the rebind that
/// could publish one. Go drops writes on its unbound placeholder conn instead of waiting
/// (`wgengine/magicsock/blockforever_conn.go:32-35`).
fn stun_sweep_should_run(bound: bool, peer_db: &RwLock<Option<Arc<PeerDb>>>) -> bool {
    bound && stun_probe_should_run(peer_db)
}

/// Whether the **periodic** STUN sweep should run this round — the fork's
/// `shouldDoPeriodicReSTUNLocked`.
///
/// Go's version has four stop conditions. Two are ported here, and [`stun_sweep`] has a third, for
/// every trigger: `c.networkDown()`.
///
/// 1. **No peers** — [`stun_probe_should_run`], above.
/// 2. **Datapath idle past [`SESSION_ACTIVE_TIMEOUT`]** — `idleFor > sessionActiveTimeout`, where
///    Go's `idleFunc` is the TUN device's `IdleDuration` (wired in `wgengine/userspace.go`). Here it
///    is [`DatapathActivity::idle_duration`], fed by the one overlay->dataplane seam every datapath
///    send crosses. Without this arm a node with peers and no traffic STUNs the derp map's STUN
///    servers every ~23s for its entire life, which is the same "steady STUN with no peer traffic"
///    fingerprint arm 1 exists to avoid — a real `tailscaled` falls quiet 45s after the last packet.
///
/// The idle arm has exactly one override, ported with it: when control sets the `debug-always-stun`
/// node attribute ([`Node::force_background_stun`](ts_control::Node::force_background_stun), Go's
/// `controlknobs.Knobs.ForceBackgroundSTUN`) an idle datapath no longer stops the sweep. It
/// overrides nothing else — arm 1 returns first, so a peerless node stays quiet either way, exactly
/// as in Go. The override exists because the idle stop takes away today's behaviour, and this is
/// control's only way to ask for it back.
///
/// The rest is **not** ported:
///
/// * **Zero private key** (`c.privateKey.IsZero()`, "not running") is structurally impossible in
///   this tree and is recorded here rather than implemented: the underlay socket is bound with a
///   real disco/node key pair before [`run_stun_prober`] is ever spawned (see the
///   [`bind_underlay_addr`] call in `on_start`, whose failure path leaves the manager inert with no
///   prober at all), so there is no state in which this task runs without a key.
/// * **Homeless** (`c.homeless`): this tree has no homeless mode.
fn should_do_periodic_restun(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    activity: &DatapathActivity,
    force_background_stun: &AtomicBool,
) -> bool {
    if !stun_probe_should_run(peer_db) {
        return false;
    }

    if activity.idle_duration() > SESSION_ACTIVE_TIMEOUT {
        // Control asked for the background sweep regardless of idleness (Go's
        // `ForceBackgroundSTUN` knob). `Relaxed`: the flag is a single independent bool written by
        // the actor on each netmap and read here on a ~23s cadence; it orders nothing else.
        return force_background_stun.load(Ordering::Relaxed);
    }

    true
}

/// Send one STUN Binding Request per server for as much of `servers` as the socket will admit this
/// round, resuming from — and advancing — `cursor`.
///
/// The round is sized by [`MagicSock::stun_in_flight_remaining`] rather than by the server list.
/// `send_stun_request` records a transaction id per request and drops anything past its in-flight
/// cap *silently*, so a blind `for server in servers` fan-out over a list longer than that cap
/// emits nothing at all for every entry past it. A real derp map lists well over a cap's worth of
/// FixedAddr-v4 STUN servers (one per server node, across every region), the list order is stable,
/// and a round's sends all land inside the same microsecond — no response can free a slot mid-round
/// — so the blind form probed the same head every sweep and never once reached the tail. `cursor`
/// makes the window rotate: each round resumes where the last stopped, so every server in the list
/// is probed within a few rounds and a head of unreachable servers can no longer mask the rest.
///
/// The per-round volume is unchanged (it was already capped, just by a silent drop instead of by
/// the loop bound). A transient io error still just skips that server for this round rather than
/// aborting the sweep.
///
/// `cursor`'s lock is held for the **whole** round — the budget query, the sends it sizes, and the
/// advance — because two sweeps can run at once: the periodic [`run_stun_prober`] task and
/// [`DirectManager::stun_sweep_once`] inside the actor handler are separate tasks, and the actor
/// mailbox orders actor messages only against each other, not against that task. Reading the cursor
/// and writing it back as two steps let the pair interleave, and both interleavings hurt:
///
/// - Both rounds read the same cursor, so both address the same window and the second round's sends
///   are all silently dropped by the now-full in-flight set — an on-demand `re_stun` that emits
///   nothing while the tail it was meant to reach stays unprobed.
/// - The round that started first advances the cursor, then the round that read the stale cursor
///   stores its own `next` over it and *rewinds* the rotation — by however much the first round had
///   already consumed, and all the way to the head when the first round had consumed the whole
///   budget (the late round then sees budget zero, sends nothing, and parks the cursor back at
///   `start`). Either way it reinstates the tail starvation the cursor exists to prevent.
///
/// Holding the lock across the sends also restores the premise
/// [`MagicSock::stun_in_flight_remaining`] documents: with one round at a time we really are the
/// only inserter between the budget query and the sends, so a round sized by that budget still never
/// trips the fail-safe drop. A sweep that arrives while another is in flight waits, then finds the
/// in-flight set full, sends nothing and leaves the cursor where the first round left it — the
/// pre-existing "an on-demand sweep within `STUN_TX_TTL` of a periodic one is a no-op" behaviour,
/// now reached without corrupting the rotation. The wait is bounded by one round of UDP sends.
///
/// Factored out of [`run_stun_prober`]'s sweep loop so the per-sweep fan-out (including the
/// empty-list no-op when the derp map lists no FixedAddr-v4 STUN servers) is unit-testable without
/// the actor/timer machinery.
async fn probe_stun_servers_once(sock: &MagicSock, servers: &[SocketAddr], cursor: &Mutex<usize>) {
    // Control put this node in TCP-443-only mode: netcheck's UDP arm is not planned at all, so the
    // round emits nothing and the rotation does not move. Go's netcheck does the same at the same
    // altitude — `runProbes` skips `makeProbePlan` entirely when the knob is set, and skips the ICMP
    // latency probes with it, leaving a report built from its HTTPS measurements alone. This tree's
    // netcheck (`ts_netcheck`) is HTTPS-only by construction — it has no STUN and no ICMP arm at all
    // — so the DERP-latency report it produces is already exactly that report, and the sweep here is
    // the whole of the UDP half that has to stop.
    //
    // `send_stun_request` refuses again underneath this (with `Error::OnlyTcp443`), which is Go's
    // shape too: both the plan and the send check the knob. Skipping here as well keeps the refusal
    // out of the per-server error log, so a skipped probe is never mistaken for a failed one.
    if sock.only_tcp_443() {
        return;
    }

    let mut cursor = cursor.lock().await;
    let (window, next) = stun_probe_window(servers, *cursor, sock.stun_in_flight_remaining());
    for s in window {
        if let Err(e) = sock.send_stun_request(s).await {
            tracing::trace!(error = %e, server = %s, "sending stun binding request");
        }
    }
    *cursor = next;
}

/// The servers one sweep round should probe — at most `budget` of them, starting at `cursor` and
/// wrapping — together with the cursor the next round resumes from.
///
/// Pure so the rotation is unit-testable without a socket: `budget` is the caller's live in-flight
/// budget ([`MagicSock::stun_in_flight_remaining`]) and `cursor` the value the previous round
/// returned. `cursor` is taken modulo the list length, so a derp map that shrinks between rounds
/// cannot push it out of range. `budget` is clamped to the list length so no server is probed twice
/// in one round. An empty list yields an empty round and resets the cursor.
fn stun_probe_window(
    servers: &[SocketAddr],
    cursor: usize,
    budget: usize,
) -> (Vec<SocketAddr>, usize) {
    if servers.is_empty() {
        return (Vec::new(), 0);
    }
    let start = cursor % servers.len();
    let take = budget.min(servers.len());
    let window = (0..take)
        .map(|i| servers[(start + i) % servers.len()])
        .collect();
    (window, (start + take) % servers.len())
}

/// Periodically re-evaluate our own candidate endpoints and publish them on the bus when they
/// change, so control can be told where peers may reach us directly. Only republishes on a real
/// change to avoid spamming control with redundant side-band map requests.
///
/// A change is a change in the ordered endpoint list, in the STUN facts or in the port-mapping
/// facets. Go compares endpoints with the order-insensitive `endpointSetsEqual` and the NetInfo
/// facts with `BasicallyEqual`; the STUN group here is sorted so the ordered comparison is stable.
/// The list is published in priority order. A port-mapper state change (`port_map_rx`) wakes the loop at once instead of waiting for
/// the 5 s tick, which stays as the fallback for reflexive addresses learned from pongs.
///
/// Reflexive (STUN-equivalent) endpoints come solely from the disco pong-harvest path on the one
/// bound socket (peers echo our public `src`); we deliberately do **not** run a netcheck-style
/// multi-socket prober for self-endpoint discovery. Such a prober binds its own sockets (including
/// an IPv6 `[::]:0` egress that violates the IPv4-only invariant), so its reflexive mapping would be
/// both a different NAT path and a potential IPv6 leak — which is why the old `ts_netcheck`
/// `StunProber` was removed entirely rather than left dormant in the production binary. Pong-harvest
/// is the leak-safe, parity-correct source for Tier 1.
async fn run_advertiser<F, Fut>(
    sock: Arc<MagicSock>,
    mut port_map_rx: tokio::sync::watch::Receiver<Option<ts_control::PortMapFacets>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    publish: F,
) where
    F: Fn(EndpointAdvertisement) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let mut interval = tokio::time::interval(ADVERTISE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last: Option<EndpointAdvertisement> = None;
    let mut port_map_open = true;

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = interval.tick() => {}
            r = port_map_rx.changed(), if port_map_open => {
                // The driver is gone (port mapper off or stopped): keep the tick only.
                port_map_open = r.is_ok();
            }
        }
        let adv = EndpointAdvertisement::current(&sock, *port_map_rx.borrow_and_update());
        if last.as_ref() == Some(&adv) {
            continue;
        }
        last = Some(adv.clone());
        publish(adv).await;
    }
}

/// Where `CallMeMaybe`s are relayed: [`Multiderp`] in production, a recorder in tests.
trait DiscoRelay: Send + Sync {
    /// The DERP region to reach `node` on when the netmap gave none for it.
    fn region_for_node(
        &self,
        node: NodePublicKey,
    ) -> impl Future<Output = Option<ts_derp::RegionId>> + Send;

    /// Relay the sealed disco `frame` to `peer` through `region`.
    fn send_disco(
        &self,
        peer: NodePublicKey,
        region: ts_derp::RegionId,
        frame: Vec<u8>,
    ) -> impl Future<Output = ()> + Send;
}

impl DiscoRelay for ActorRef<Multiderp> {
    async fn region_for_node(&self, node: NodePublicKey) -> Option<ts_derp::RegionId> {
        // PeerId lookup + region inference both live in multiderp; ask it.
        match self.ask(multiderp::RegionForNode { node }).await {
            Ok(region) => region,
            Err(e) => {
                tracing::trace!(error = %e, "inferring call-me-maybe relay region");
                None
            }
        }
    }

    async fn send_disco(&self, peer: NodePublicKey, region: ts_derp::RegionId, frame: Vec<u8>) {
        if let Err(e) = self
            .tell(multiderp::SendDisco {
                peer,
                region,
                frame,
            })
            .await
        {
            tracing::trace!(error = %e, "relaying call-me-maybe to multiderp");
        }
    }
}

/// Seal a `CallMeMaybe` to `disco` and relay it to `node_key` over DERP.
///
/// The relay region is the peer's netmap home region when control supplied one, else the inferred
/// region from [`Multiderp::region_for_peer`] (an observed route, or our own home region as a last
/// resort) — the same connectivity-floor inference the route updater uses, so a peer whose netmap
/// carried no region can still be prompted to open a direct path (issue #24: without this the
/// WireGuard floor came up over DERP but the direct upgrade was never even attempted for a
/// no-region peer). The frame carries our [`MagicSock::self_endpoints`] — the same set advertised
/// to control — so no host-identifying address beyond that is disclosed.
///
/// Sends nothing while this node knows no endpoint of its own, as Go waits for its first endpoint
/// update (`enqueueCallMeMaybe`, `wgengine/magicsock/magicsock.go:2780-2806`).
async fn send_call_me_maybe(
    sock: &MagicSock,
    relay: &impl DiscoRelay,
    node_key: NodePublicKey,
    disco: DiscoPublicKey,
    netmap_region: Option<ts_derp::RegionId>,
) {
    if sock.self_endpoints().is_empty() {
        return;
    }
    let region = match netmap_region {
        Some(region) => Some(region),
        None => relay.region_for_node(node_key).await,
    };
    let Some(region) = region else {
        // No region from netmap, no observed route, no home region yet: nothing to relay through
        // this round. Recovered on the next cadence once one appears.
        return;
    };

    let frame = match sock.seal_call_me_maybe(&disco) {
        Ok(frame) => frame,
        Err(e) => {
            tracing::trace!(error = %e, "sealing call-me-maybe");
            return;
        }
    };

    relay.send_disco(node_key, region, frame).await;
}

/// How many rounds of peers may wait for [`run_call_me_maybe`]. A round is skipped when it is full.
const CALL_ME_MAYBE_QUEUE: usize = 4;

/// Send a `CallMeMaybe` over DERP to each peer the pinger just started a discovery round for,
/// prompting it to disco-ping our candidate endpoints so a direct path can open.
///
/// This is Go's cadence: `sendDiscoPingsLocked` sends one when it pinged at least one candidate
/// (`wgengine/magicsock/endpoint.go:1428-1464`). So a peer with traffic and no trusted direct path
/// gets one each time its candidates are pinged again (5 s apart at least), one whose direct path
/// is slow gets one a minute, and an idle peer or one with no candidate gets none. As in Go, the
/// frame carries whatever endpoints this node knows: without a reflexive address the peer still
/// learns the local ones, which is enough when only the peer's side can be pinged.
///
/// We only target peers that have a disco key; see [`send_call_me_maybe`] for the relay region.
async fn run_call_me_maybe(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    relay: impl DiscoRelay,
    mut discovering: tokio::sync::mpsc::Receiver<Vec<DiscoPublicKey>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let peers: HashSet<DiscoPublicKey> = tokio::select! {
            _ = shutdown.changed() => break,
            peers = discovering.recv() => match peers {
                Some(peers) => peers.into_iter().collect(),
                None => break,
            },
        };
        // Snapshot the targets under the read lock, then release it before any await. `region` is
        // the netmap home region when control gave one, else `None` to be resolved via the
        // fallback (outside the lock, it's an actor `ask`).
        let targets: Vec<(NodePublicKey, DiscoPublicKey, Option<ts_derp::RegionId>)> = {
            let db = poisoned_read(&peer_db);
            let Some(db) = db.as_ref() else { continue };
            db.peers()
                .values()
                .filter_map(|node| {
                    let disco = node.disco_key.filter(|d| peers.contains(d))?;
                    Some((node.node_key, disco, node.derp_region))
                })
                .collect()
        };
        for (node_key, disco, netmap_region) in targets {
            send_call_me_maybe(&sock, &relay, node_key, disco, netmap_region).await;
        }
    }
}

/// Start path discovery for a peer the moment traffic with it resumes — Go magicsock's
/// `endpoint.send`, which arms the heartbeat (`noteTxActivityExtTriggerLocked`) and, with no
/// trusted direct path, pings the peer's candidates and sends a `CallMeMaybe` straight away
/// (`sendDiscoPingsLocked(now, true)`).
///
/// [`PeerActivity`] reports the traffic. Every underlay feeds it, and so does the tunnel for a packet
/// that is not routed yet. Each such report marks the peer active on the magicsock, which keeps the
/// periodic pinger running for it for the next 45s. The tunnel also reports an answer to a handshake,
/// which marks nobody active. After either report, a peer without a trusted direct path is probed here
/// at once, whether it was idle until now or its path just lapsed, so its packets leave DERP within a
/// round trip rather than after the next pinger tick. The 5 s floor between pings to one candidate
/// bounds this, as in Go.
async fn run_discovery_on_traffic(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    activity: PeerActivity,
    relay: impl DiscoRelay,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let (peers, traffic) = tokio::select! {
            _ = shutdown.changed() => break,
            peers = activity.next() => (peers, true),
            peers = activity.next_answered() => (peers, false),
        };
        for peer in peers {
            discover_path(&sock, &peer_db, &relay, peer, traffic).await;
        }
    }
}

/// One peer's report for [`run_discovery_on_traffic`]. Only `traffic` makes the peer active, and not
/// the answer to a handshake.
///
/// The `CallMeMaybe` goes only when at least one ping went out, as Go's `sendDiscoPingsLocked`
/// requires (`sentAny`, `wgengine/magicsock/endpoint.go:1428-1464`), with whatever endpoints this
/// node knows. Go re-STUNs first when they are older than 27 s
/// (`wgengine/magicsock/magicsock.go:2788-2806`); that is left to the periodic prober here.
async fn discover_path(
    sock: &MagicSock,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    relay: &impl DiscoRelay,
    peer: PeerId,
    traffic: bool,
) {
    let target = {
        let db = poisoned_read(peer_db);
        db.as_ref()
            .and_then(|db| db.get(&peer))
            .and_then(|(_, node)| Some((node.node_key, node.disco_key?, node.derp_region)))
    };
    let Some((node_key, disco, netmap_region)) = target else {
        return;
    };

    let now = discovery_now();
    if traffic {
        sock.note_peer_activity(&disco, now);
    }
    if sock.best_addr(&disco).is_some() {
        // A trusted direct path already exists; the pinger's heartbeat keeps it.
        return;
    }

    let sent = match sock.send_discovery_pings(&disco, now).await {
        Ok(sent) => {
            tracing::trace!(%disco, sent, "traffic without a direct path; path discovery");
            sent
        }
        Err(e) => {
            tracing::debug!(error = %e, %disco, "starting path discovery on traffic");
            0
        }
    };
    if sent > 0 {
        send_call_me_maybe(sock, relay, node_key, disco, netmap_region).await;
    }
}

impl kameo::Actor for DirectManager {
    type Args = (Env, ActorRef<DataplaneActor>, ActorRef<Multiderp>);
    type Error = Error;

    async fn on_start(
        (env, dataplane, multiderp): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        // The self node, for control's `debug-always-stun` knob — the only override on the periodic
        // sweep's idle stop. Peers arrive via `PeerState`; the cap map does not.
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        // A broken DERP connection may mean our network conditions changed (Go v1.106.0
        // `c.ReSTUN("derp-recv-error")`, wgengine/magicsock/derp.go:586-588).
        env.subscribe::<multiderp::DerpRecvError>(&slf).await?;
        env.subscribe::<multiderp::DerpMapChanged>(&slf).await?;
        env.subscribe::<LinkState>(&slf).await?;
        let network_up = env.network_up().await;

        let peer_db: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
        // Off until control says otherwise: the attribute is a debugging escape hatch, and its
        // absence is the quiet (idle-stops-the-sweep) default.
        let force_background_stun = Arc::new(AtomicBool::new(false));
        // One rotation shared by the periodic prober task and the actor's on-demand sweeps, so the
        // two advance through the derp map's STUN servers together instead of each restarting at
        // the head (see `probe_stun_servers_once`).
        let stun_cursor: Arc<Mutex<usize>> = Default::default();
        let mut tasks = JoinSet::new();

        // The disco<->node-key binding verifier: an inbound disco ping must present the node key
        // control bound to its disco key, or `handle_disco` drops it (fail closed). Closed over a
        // live handle to `peer_db` so it tracks netmap changes (revocations take effect at once).
        //
        // A frame that arrives under the peer's *other* known disco key is accepted too, and the
        // sighting is forwarded to the peer tracker over `observed_tx` so that key becomes the one
        // we send to (Go `endpoint.checkAndUpdateDiscoKey`).
        let (observed_tx, observed_rx) = latest::channel();
        tasks.spawn(run_disco_key_observer(
            observed_rx,
            env.clone(),
            env.shutdown.clone(),
        ));

        let verifier_db = peer_db.clone();
        let binding_verifier: BindingVerifier = Arc::new(move |disco, claimed_node_key| {
            verify_binding(&verifier_db, &observed_tx, disco, claimed_node_key)
        });

        // The one netmap fact the inbound `CallMeMaybeVia` gate needs: the sending peer's
        // `Node.Cap`. `MagicSock` holds no netmap, so it cannot evaluate Go's
        // `capVerIsRelayCapable(n.Cap())` itself; this closure is the live read that lets it. A
        // peer that leaves the netmap resolves to `None` and is treated as not relay capable.
        let cap_db = peer_db.clone();
        let peer_cap_version: PeerCapVersionLookup =
            Arc::new(move |node_key| peer_cap_version_of(&cap_db, node_key));

        // Bind the direct underlay UDP socket. A bind failure is transient/environmental (e.g. no
        // ephemeral ports available); rather than panicking the actor we degrade to **DERP-only**
        // and stay inert. DERP-only is the anti-leak-safe fallback (no direct path is ever offered,
        // so the real origin IP can't leak), mirroring the MagicDNS responder's bind-failure
        // posture. The route updater treats a `None` transport id as "stay on DERP" (fail-closed).
        //
        // `enable_ipv6` (default `false`) gates the bind family: IPv4-only `0.0.0.0:0` historically,
        // or a dual-stack `[::]:0` with an inert IPv4 fallback when the overlay opts into IPv6. See
        // [`bind_underlay_addr`].
        let sock = match bind_underlay_addr(
            env.enable_ipv6,
            // The pinned WireGuard/disco port (`Config::wireguard_listen_port`), or `0` for an
            // OS-chosen ephemeral port (today's default). A pinned-but-taken port falls back to
            // ephemeral inside `bind_underlay_addr` so a collision never fails bring-up.
            env.wireguard_listen_port.unwrap_or(0),
            // `.clone()`: the disco private key is no longer `Copy` and `env` is shared (`Arc`),
            // so clone it out for the bind. `node_keys.public` is a `Copy` public key.
            env.keys.disco_keys.private.clone(),
            env.keys.node_keys.public,
        )
        .await
        {
            Ok(sock) => Arc::new(
                sock.with_enable_ipv6(env.enable_ipv6)
                    .with_binding_verifier(binding_verifier)
                    .with_peer_cap_version(peer_cap_version)
                    .with_path_gained(env.send_path_changed.clone()),
            ),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    enable_ipv6 = env.enable_ipv6,
                    "direct underlay udp bind failed; direct manager inert, staying DERP-only",
                );
                return Ok(Self {
                    sock: None,
                    transport_id: None,
                    untrusted_transport_id: None,
                    discovering: None,
                    peer_db,
                    multiderp,
                    stun_cursor,
                    force_background_stun,
                    preferred_port: env.wireguard_listen_port.unwrap_or(0),
                    peer_activity: env.peer_activity.clone(),
                    #[cfg(feature = "portmapper")]
                    portmap: None,
                    #[cfg(any(feature = "network-monitor", feature = "tun"))]
                    network_monitor: env.network_monitor,
                    relay_self: tokio::sync::watch::Sender::new(None),
                    relay_server: Arc::new(Mutex::new(relay_server::RelayServerController::new(
                        env.relay_server_port,
                        env.relay_server_static_endpoints.clone(),
                        env.enable_ipv6,
                        env.relay_server_running.clone(),
                    ))),
                    shutdown: env.shutdown.clone(),
                    env,
                    network_up,
                    last_derp_error_measure: None,
                    tasks,
                });
            }
        };

        publish_underlay_addr(&env, bound_addr(&sock));

        let (transport_id, from_dataplane, to_dataplane) =
            dataplane.ask(NewUnderlayTransport).await?;

        let transport = DirectTransport::new(sock.clone())
            .with_receive_batching(receive_batching_enabled())
            .with_key_lookup(DiscoPeerLookup(peer_db.clone()));

        let (to_derp, derp_rx) = tokio::sync::mpsc::channel(DERP_HANDOFF_QUEUE);
        tasks.spawn(run_direct(
            transport,
            from_dataplane,
            to_dataplane,
            env.send_path_changed.clone(),
            Some(DerpHandoffBridge {
                from_sock: sock.subscribe_derp_handoff(DERP_HANDOFF_QUEUE),
                to_derp,
            }),
            env.shutdown.clone(),
        ));
        tasks.spawn(run_derp_handoff(
            derp_rx,
            {
                let dataplane = dataplane.clone();
                move |peer, packets| {
                    let dataplane = dataplane.clone();
                    async move {
                        if !matches!(
                            dataplane
                                .ask(crate::dataplane::SendViaDerp { peer, packets })
                                .await,
                            Ok(true)
                        ) {
                            tracing::trace!(?peer, "no DERP route for a lapsed batch");
                        }
                    }
                }
            },
            env.shutdown.clone(),
        ));
        let (untrusted_transport_id, untrusted_from_dataplane, untrusted_to_dataplane) =
            dataplane.ask(NewUnderlayTransport).await?;
        tasks.spawn(run_untrusted_copies(
            sock.clone(),
            DiscoPeerLookup(peer_db.clone()),
            untrusted_from_dataplane,
            untrusted_to_dataplane,
            env.shutdown.clone(),
        ));
        let (cookie_replies, cookie_replies_rx) = tokio::sync::mpsc::channel(COOKIE_REPLY_QUEUE);
        dataplane
            .ask(InstallCookieReplySink {
                sink: cookie_replies,
            })
            .await?;
        tasks.spawn(run_cookie_replies(
            sock.clone(),
            cookie_replies_rx,
            env.shutdown.clone(),
        ));
        tasks.spawn(run_unattributed(
            sock.subscribe_unattributed(UNATTRIBUTED_QUEUE),
            {
                let dataplane = dataplane.clone();
                move |packets| {
                    let dataplane = dataplane.clone();
                    async move {
                        dataplane
                            .ask(crate::dataplane::UnattributedInbound { packets })
                            .await
                            .unwrap_or_default()
                    }
                }
            },
            {
                let direct = slf.clone();
                move |peer, from| {
                    let direct = direct.clone();
                    async move {
                        if let Err(e) = direct.ask(LearnSource { peer, from }).await {
                            tracing::trace!(error = %e, "learning an authenticated source");
                        }
                    }
                }
            },
            env.peer_activity.clone(),
            env.shutdown.clone(),
        ));
        let (discovering_tx, discovering_rx) = tokio::sync::mpsc::channel(CALL_ME_MAYBE_QUEUE);
        tasks.spawn(run_pinger(
            sock.clone(),
            discovering_tx.clone(),
            env.shutdown.clone(),
        ));
        tasks.spawn(run_error_rebind_loop(
            sock.clone(),
            slf.clone(),
            env.shutdown.clone(),
        ));
        // The port mapper's facets for the advertiser. Without a port mapper the sender is
        // dropped here and the advertiser keeps its tick only (facets stay `None`).
        let (port_map_tx, port_map_rx) = tokio::sync::watch::channel(None);
        let advertiser_env = env.clone();
        tasks.spawn(run_advertiser(
            sock.clone(),
            port_map_rx,
            env.shutdown.clone(),
            move |adv| {
                let env = advertiser_env.clone();
                async move {
                    if let Err(e) = env.publish(adv).await {
                        tracing::error!(error = %e, "publishing endpoint advertisement");
                    }
                }
            },
        ));
        // Active STUN probing shares the one bound socket; clone the multiderp ref before it is
        // moved into run_call_me_maybe below. `peer_db`, the datapath idleness clock and the
        // `debug-always-stun` flag are cloned in so the prober can evaluate Go's
        // `shouldDoPeriodicReSTUNLocked` stop conditions itself (see `should_do_periodic_restun`).
        tasks.spawn(run_stun_prober(
            sock.clone(),
            peer_db.clone(),
            multiderp.clone(),
            stun_cursor.clone(),
            force_background_stun.clone(),
            env.clone(),
        ));

        // Hand the bound socket to multiderp so a peer's `CallMeMaybe` relayed to us over DERP is
        // demuxed into the magicsock (and can open a direct path) instead of being forwarded to the
        // dataplane as junk. Best-effort: if multiderp has stopped we stay relay-blind for inbound
        // CallMeMaybe but everything else is unaffected.
        if let Err(e) = multiderp
            .tell(multiderp::SetDirectSock { sock: sock.clone() })
            .await
        {
            tracing::warn!(error = %e, "could not install direct socket on multiderp");
        }

        // Path discovery is driven by traffic: start it the moment a peer that was idle has
        // traffic again, and keep it running (the pinger above, the CallMeMaybe sender below) while
        // the peer stays active.
        tasks.spawn(run_discovery_on_traffic(
            sock.clone(),
            peer_db.clone(),
            env.peer_activity.clone(),
            multiderp.clone(),
            env.shutdown.clone(),
        ));

        // Clone for the struct field (the on-demand STUN sweep in `RebindAndReprobe` needs it)
        // before `run_call_me_maybe` consumes the original.
        let multiderp_for_field = multiderp.clone();
        tasks.spawn(run_call_me_maybe(
            sock.clone(),
            peer_db.clone(),
            multiderp,
            discovering_rx,
            env.shutdown.clone(),
        ));

        #[cfg(feature = "portmapper")]
        let portmap = env.port_mapper.as_ref().map(|settings| {
            let mapper = match &settings.factory {
                Some(f) => f(),
                None => crate::portmap::system_client(&settings.options),
            };
            let handle = crate::portmap::PortmapHandle::new(mapper);
            let peers_db = peer_db.clone();
            let gate_db = peer_db.clone();
            let activity = env.datapath_activity.clone();
            let force = force_background_stun.clone();
            tasks.spawn(crate::portmap::run_driver(crate::portmap::DriverArgs {
                handle: handle.clone(),
                sock: sock.clone(),
                has_peers: Arc::new(move || stun_probe_should_run(&peers_db)),
                restun_gate: Arc::new(move || {
                    should_do_periodic_restun(&gate_db, &activity, &force)
                }),
                port_map_tx,
                renew_while_idle: settings.options.renew_while_idle,
                restun_delay: stun_probe_delay,
                poll: crate::portmap::POLL_INTERVAL,
                shutdown: env.shutdown.clone(),
            }));
            handle
        });
        #[cfg(not(feature = "portmapper"))]
        drop(port_map_tx);

        let mut relay_server = relay_server::RelayServerController::new(
            env.relay_server_port,
            env.relay_server_static_endpoints.clone(),
            env.enable_ipv6,
            env.relay_server_running.clone(),
        );
        relay_server.reconcile().await;
        let relay_server = Arc::new(Mutex::new(relay_server));

        Ok(Self {
            sock: Some(sock),
            transport_id: Some(transport_id),
            untrusted_transport_id: Some(untrusted_transport_id),
            discovering: Some(discovering_tx),
            peer_db,
            multiderp: multiderp_for_field,
            stun_cursor,
            force_background_stun,
            preferred_port: env.wireguard_listen_port.unwrap_or(0),
            peer_activity: env.peer_activity.clone(),
            #[cfg(feature = "portmapper")]
            portmap,
            #[cfg(any(feature = "network-monitor", feature = "tun"))]
            network_monitor: env.network_monitor,
            relay_self: tokio::sync::watch::Sender::new(None),
            relay_server,
            shutdown: env.shutdown.clone(),
            env,
            network_up,
            last_derp_error_measure: None,
            tasks,
        })
    }

    /// Close the sockets: whoever waits for the end of the runtime may take their ports next.
    async fn on_stop(
        &mut self,
        _: kameo::actor::WeakActorRef<Self>,
        _: kameo::error::ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.tasks.shutdown().await;
        self.relay_server.lock().await.close().await;
        if let Some(sock) = &self.sock {
            sock.close().await;
        }
        Ok(())
    }
}

impl Message<multiderp::DerpRecvError> for DirectManager {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: multiderp::DerpRecvError,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        tracing::debug!(
            region_id = %msg.region,
            "derp receive error; triggering ReSTUN and DERP latency re-measure",
        );
        if let Err(e) = self.re_stun().await {
            tracing::trace!(error = %e, "ReSTUN after derp receive error");
        }
        if self.network_up {
            let now = tokio::time::Instant::now();
            let due = self.last_derp_error_measure.is_none_or(|prev| {
                now.saturating_duration_since(prev) >= DERP_ERROR_MEASURE_COALESCE
            });
            if due {
                self.last_derp_error_measure = Some(now);
                if let Err(e) = self.env.publish(crate::derp_latency::MeasureNow).await {
                    tracing::trace!(error = %e, "publishing MeasureNow after derp receive error");
                }
            }
        }
    }
}

impl Message<multiderp::DerpMapChanged> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, _: multiderp::DerpMapChanged, _ctx: &mut Context<Self, ()>) {
        if let Err(e) = self.re_stun().await {
            tracing::debug!(error = %e, "re-STUN on a new DERP map");
        }
    }
}

/// The network is back: ask the STUN servers at once, because every trigger in between was skipped
/// (Go v1.106.0 `userspaceEngine.linkChange`, wgengine/userspace.go:1218-1234).
impl Message<LinkState> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, msg: LinkState, _ctx: &mut Context<Self, ()>) {
        let was_up = core::mem::replace(&mut self.network_up, msg.up);
        if was_up || !msg.up {
            return;
        }
        if let Some(sock) = &self.sock {
            sock.forget_stun_requests();
        }
        if let Err(e) = self.re_stun().await {
            tracing::debug!(error = %e, "re-STUN on the return of the network");
        }
        if let Err(e) = self.env.publish(crate::derp_latency::MeasureNow).await {
            tracing::trace!(error = %e, "publishing MeasureNow on the return of the network");
        }
    }
}

/// Listen for error-driven rebind requests from [`MagicSock`] and drive
/// [`DirectManager::rebind_and_reprobe`], throttled to at most once per [`ERR_REBIND_INTERVAL`]
/// (Go v1.106.0 `maybeRebind`, wgengine/magicsock/magicsock.go:1686-1700,1808).
async fn run_error_rebind_loop(
    sock: Arc<MagicSock>,
    direct: ActorRef<DirectManager>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let rx = sock.subscribe_rebind_wanted();
    run_error_rebind_with(
        rx,
        move |generation| sock.socket_replaced(generation),
        move |reason, generation| {
            let direct = direct.clone();
            async move {
                match direct.ask(ErrorRebind { generation }).await {
                    Ok(rebound) => rebound,
                    Err(e) => {
                        tracing::warn!(error = %e, reason, "error-driven rebind-and-reprobe failed");
                        true
                    }
                }
            }
        },
        shutdown,
    )
    .await;
}

async fn run_error_rebind_with<F, Fut>(
    mut rebind_rx: tokio::sync::watch::Receiver<Option<ts_magicsock::RebindRequest>>,
    replaced: impl Fn(u64) -> bool,
    mut do_rebind: F,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) where
    F: FnMut(&'static str, u64) -> Fut,
    // Whether a rebind was attempted. `false`: the socket was already replaced, which is no
    // attempt, so it does not start the throttle window.
    Fut: Future<Output = bool>,
{
    let mut last_rebind: Option<tokio::time::Instant> = None;
    while !*shutdown.borrow() {
        let changed = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            changed = rebind_rx.changed() => changed,
        };
        if changed.is_err() {
            break;
        }
        let Some(req) = *rebind_rx.borrow_and_update() else {
            continue;
        };
        if replaced(req.generation) {
            tracing::trace!(
                reason = req.reason,
                req_gen = req.generation,
                "ignoring error-driven rebind for stale socket generation",
            );
            continue;
        }
        let now = tokio::time::Instant::now();
        if let Some(prev) = last_rebind
            && now.saturating_duration_since(prev) < ERR_REBIND_INTERVAL
        {
            tracing::trace!(
                reason = req.reason,
                "not performing error-driven rebind due to throttle",
            );
            continue;
        }
        tracing::info!(
            reason = req.reason,
            "magicsock: performing rebind due to socket error",
        );
        // Go's throttle guards an actual rebind (`maybeRebind`, `magicsock.go:1686-1700`). A
        // request the direct manager skipped because an explicit rebind replaced the socket first
        // must not hold back the new socket's own first error.
        if do_rebind(req.reason, req.generation).await {
            last_rebind = Some(now);
        }
    }
}

/// A peer whose *active* disco key changed between two consecutive peer-db snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiscoKeyRotation {
    node_key: NodePublicKey,
    previous: DiscoPublicKey,
    current: DiscoPublicKey,
}

/// The peers whose active disco key changed from `previous` to `current`.
///
/// The active key is decided in `peer_tracker` — control's netmap key, a TSMP-advertised one, or
/// whichever of the two `EndpointDisco` holds active — and reaches this actor only as the resolved
/// `Node::disco_key` on the published snapshot. Diffing two consecutive snapshots therefore catches
/// every transition, whatever decided it, without a second channel that each new decision site would
/// have to remember to use. Snapshots arrive in order through this actor's mailbox, so the previous
/// one is exactly the state the magicsock was last reconciled against.
///
/// Only a genuine rotation is reported — a peer that had a key and now has a *different* one:
///
/// - A node is matched with the same peer, by `PeerId` and an unchanged node key, mirroring Go's
///   endpoint per node ID and key. A peer that rotated its node key is a new endpoint upstream,
///   and gets no path state carried over here either; nor does a peer whose key another peer
///   shares.
/// - Acquiring a first disco key (`None` -> `Some`) is not a rotation: there is no path state
///   established under an earlier key, and any state that does exist under the new key was
///   confirmed under that key by an inbound ping, so invalidating it would drop a good path.
/// - Losing a key (`Some` -> `None`) is not one either: with no active key the peer has no path
///   state to carry, and `MagicSock::retain_peers` drops the old entry on this same update.
/// - A peer whose old key another peer still holds as its active key does not take the old key's
///   path state with it: the magicsock keeps path state per disco key, and that state now serves
///   the other peer. The rotated peer starts under its new key as a peer with a first key does.
fn disco_key_rotations(previous: Option<&PeerDb>, current: &PeerDb) -> Vec<DiscoKeyRotation> {
    let Some(previous) = previous else {
        // First snapshot: nothing was reconciled before it, so nothing can have rotated.
        return Vec::new();
    };

    current
        .peers()
        .iter()
        .filter_map(|(&id, node)| {
            let current_key = node.disco_key?;
            let (_, was) = previous.get(&id)?;
            if was.node_key != node.node_key {
                return None;
            }
            let previous_key = was.disco_key?;
            if current.has(&previous_key).is_some() {
                return None;
            }
            (previous_key != current_key).then_some(DiscoKeyRotation {
                node_key: node.node_key,
                previous: previous_key,
                current: current_key,
            })
        })
        .collect()
}

/// The underlay endpoints control authorizes for each active disco key in `db`: one list per key,
/// from the row an inbound frame under the key resolves to
/// ([`PeerDb::peer_by_known_disco_key`]).
///
/// The magicsock keeps path state per disco key, and each reconcile of a key prunes the candidates
/// its list leaves out. Two rows can hold one disco key: two control node IDs sharing a node key,
/// or one of them expired, which clears its endpoints. Reconciling each row in turn would let the
/// row written second prune the path of the one the dataplane elects, in hash-map order.
fn netmap_endpoints(db: &PeerDb) -> HashMap<DiscoPublicKey, &[SocketAddr]> {
    let mut endpoints = HashMap::new();
    for disco in db.peers().values().filter_map(|node| node.disco_key) {
        if endpoints.contains_key(&disco) {
            continue;
        }
        if let Some((_, node, _)) = db.peer_by_known_disco_key(&disco) {
            endpoints.insert(disco, node.underlay_addresses.as_slice());
        }
    }
    endpoints
}

/// The node attribute that turns the port mapper's UPnP off (Go `nodecap.DisableUPnP`).
#[cfg(feature = "portmapper")]
const NODE_ATTR_DISABLE_UPNP: &str = "debug-disable-upnp";

/// The node attribute that makes the underlay socket use a random port, also when a fixed one is
/// configured (Go `nodecap.RandomizeClientPort`).
const NODE_ATTR_RANDOMIZE_CLIENT_PORT: &str = "randomize-client-port";

impl Message<Arc<ts_control::StateUpdate>> for DirectManager {
    type Reply = ();

    /// Track the node attributes control aims at this node's UDP underlay, both refreshed from
    /// `nm.SelfNode`'s cap map on every netmap exactly as Go refreshes its `controlknobs.Knobs`:
    ///
    /// * `debug-always-stun` (Go `Knobs.ForceBackgroundSTUN`) — the only override on the periodic
    ///   STUN sweep's idle stop condition.
    /// * `only-tcp-443` (Go `Knobs.OnlyTCP443`, pushed to magicsock by `ipn/ipnlocal`'s
    ///   `b.MagicConn().SetOnlyTCP443`) — this network alarms on anything that is not TCP/443, so
    ///   the socket must stop emitting UDP altogether and every peer rides DERP. Pushed onto the
    ///   [`MagicSock`] here because that is the chokepoint the refusal lives at; when the underlay
    ///   bind failed (`sock == None`) the node is already DERP-only and there is nothing to silence.
    ///   It stops the peer relay server as well ([`relay_server::disabled_by_control`]).
    /// * `randomize-client-port` (Go `Knobs.RandomizeClientPort`) — a random UDP port in place of
    ///   the configured one.
    /// * `debug-disable-upnp` (Go `Knobs.DisableUPnP`) — no UPnP in the port mapper.
    ///
    /// A response that carries no self node leaves the flags alone rather than clearing them:
    /// control sends field-level and peer-only updates on the same stream, and reading "this
    /// response had no self node" as "control withdrew the attribute" would silently flip a knob off
    /// mid-session — for `only-tcp-443` that would put UDP back on a network that alarms on it. A
    /// response that *does* restate the self node without the attribute is control withdrawing it,
    /// and UDP resumes with no restart (Go's `SetOnlyTCP443` is live too).
    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        apply_self_node_knobs(
            msg.node.as_ref(),
            &self.force_background_stun,
            self.sock.as_deref(),
        );
        if let Some(node) = msg.node.as_ref() {
            self.relay_self.send_replace(Some(Arc::new(node.clone())));
            let disabled = relay_server::disabled_by_control(node);
            self.relay_server
                .lock()
                .await
                .set_disable_relay_server(disabled)
                .await;
        }
        // Refresh STUN servers on every DERP map update (even when the update carries no self
        // node, mirroring Go `feature/relayserver/relayserver.go:114-121`).
        if (msg.derp.is_some() || msg.node.is_some())
            && let Ok((stun_servers,)) = self.multiderp.ask(multiderp::StunServersV4).await
        {
            self.relay_server
                .lock()
                .await
                .set_stun_servers(stun_servers);
        }
        // `only-tcp-443` stops the port mapper's LAN sends too, synchronously and deletes
        // included. Go passes `onlyTCP443` as the portmapper's disable-all knob, which blocks
        // only new creates and probes: Go keeps advertising the cached mapping and still releases
        // it on Close.
        #[cfg(feature = "portmapper")]
        if let (Some(node), Some(pm)) = (msg.node.as_ref(), &self.portmap) {
            pm.set_knobs(
                node.has_node_attr(NODE_ATTR_DISABLE_UPNP),
                node.only_tcp_443(),
            );
        }
        if let Some(node) = msg.node.as_ref() {
            self.follow_client_port(node).await;
        }
    }
}

/// Apply the self node's control knobs for the direct underlay — the body of the
/// [`ts_control::StateUpdate`] handler above, free-standing and taking exactly what it reads so the
/// wiring is unit-testable without standing up the actor, the dataplane and the DERP mesh behind
/// it. Same reason [`should_do_periodic_restun`] and [`probe_stun_servers_once`] are free functions
/// here.
///
/// `self_node` is `None` when the response carried no self node, and then **neither** knob moves —
/// see the handler's doc for why that is not the same as control withdrawing an attribute.
/// `sock` is `None` when the underlay bind failed at startup: the node is already DERP-only, so
/// there is no UDP to silence and nothing to push the TCP-443-only flag onto.
fn apply_self_node_knobs(
    self_node: Option<&ts_control::Node>,
    force_background_stun: &AtomicBool,
    sock: Option<&MagicSock>,
) {
    let Some(self_node) = self_node else {
        return;
    };

    let force = self_node.force_background_stun();
    if force_background_stun.swap(force, Ordering::Relaxed) != force {
        tracing::info!(
            force_background_stun = force,
            "control changed the background-STUN override; the periodic sweep's idle stop \
             follows it",
        );
    }

    if let Some(sock) = sock {
        sock.set_only_tcp_443(self_node.only_tcp_443());
        sock.set_probe_udp_lifetime(self_node.probe_udp_lifetime());
        sock.set_peer_mtu(self_node.peer_mtu_enable());
        // Live, like Go: `relayClientEnabled` is recomputed on every netmap and gates incoming
        // `CallMeMaybeVia` offers as well as allocation (`magicsock.go:2473-2479`, `3164-3166`).
        sock.set_relay_client_enabled(relay_client::relay_client_enabled(self_node));
    }
}

/// Disco-ping every candidate of each peer left without a confirmed path by a disco-key
/// rotation, now rather than on the next pinger tick. Returns the number of pings that left the
/// socket (the caller logs it; the count is what the test asserts on).
///
/// This is what keeps a rotation cheap. `PeerPaths::invalidate_disco_path` drops the trust window,
/// so `MagicSock::best_addr` reports no direct path and, absent a confirmed peer-relay path, the
/// route updater moves the peer to DERP until a fresh pong lands. Meanwhile each packet also goes to
/// the retained, untrusted address ([`MagicSock::untrusted_addr`]), as Go's `addrForSendLocked` does
/// (`wgengine/magicsock/endpoint.go:635-652`). That copy may be lost, so the re-confirmation should
/// still be prompt. Without this, nothing re-probes a rotated peer until the next `PING_INTERVAL`
/// tick, so the detour is up to a ping interval *plus* the round trip; with it, the pong is in
/// flight before the netmap handler returns.
///
/// It is the same event-driven trigger a `CallMeMaybe` gets, for the same reason: an event has just
/// told us this peer's path must be re-established now. For a peer whose state was carried over,
/// what it borrows from that trigger is the *immediacy*, not the floor bypass —
/// `invalidate_disco_path` has already cleared every `last_ping`, so nothing is floored. For a peer
/// that reached us under its new key first, nothing cleared those stamps and the bypass does the
/// work, exactly as it does for a `CallMeMaybe`. Rotations are rare and the fan-out is bounded by
/// the peer's candidate set, so the pings stay well inside a stock client's disco volume.
///
/// A send failure is logged and skipped, never retried here: the periodic pinger is still running
/// and will re-probe the peer on its own cadence, so a transient socket error costs the prompt
/// re-confirmation, not the path.
async fn reprobe_rotated_peers(sock: &MagicSock, rotated: &[DiscoPublicKey]) -> usize {
    let mut sent = 0;
    for peer in rotated {
        match sock.send_pings_to_peer_now(peer).await {
            Ok(n) => sent += n,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "re-probing a peer whose disco key changed; it stays on DERP until the \
                     periodic pinger re-confirms a path",
                );
            }
        }
    }
    sent
}

impl DirectManager {
    /// The peers among `ids` whose disco key is known and for which `read` returns `Some`; empty
    /// when the underlay is inert or no netmap has arrived.
    fn peers_where<T>(
        &self,
        ids: Vec<PeerId>,
        read: impl Fn(&MagicSock, &DiscoPublicKey) -> Option<T>,
    ) -> HashMap<PeerId, T> {
        let mut out = HashMap::new();
        let Some(sock) = self.sock.as_ref() else {
            return out;
        };
        let db = poisoned_read(&self.peer_db);
        let Some(db) = db.as_ref() else {
            return out;
        };
        for id in ids {
            let Some(disco) = db.get(&id).and_then(|(_, node)| node.disco_key) else {
                continue;
            };
            if let Some(value) = read(sock, &disco) {
                out.insert(id, value);
            }
        }
        out
    }
}

impl Message<Arc<PeerState>> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        // Reconcile, don't just add: control is authoritative for each peer's underlay endpoints,
        // so an address it stops advertising must be pruned (otherwise a revoked/reassigned addr
        // stays a ping candidate forever and could be re-confirmed as a direct path). Peers that
        // leave the netmap entirely are dropped so both path and attribution maps stay bounded.
        //
        // When the underlay bind failed at startup (`sock == None`) we're inert/DERP-only: there is
        // no socket to reconcile endpoints against, so skip it. We still keep `peer_db` current for
        // any other consumers and so the manager recovers no worse than the route-updater's
        // DERP-only path.
        if let Some(sock) = self.sock.as_ref() {
            // Control's `silent-disco` attribute, off the self node this snapshot was built from.
            // Pushed BEFORE the reconcile below so a peer whose path state is created by that
            // reconcile is created already silent, rather than heartbeating until the next netmap.
            // This is Go's ordering too: `updateNetmapLocked` carries `debugFlagsLocked()` into the
            // `updateFromNode` that creates or refreshes each endpoint.
            sock.set_silent_disco(msg.silent_disco);

            // A peer whose active disco key changed keeps its path state, minus the trust window —
            // Go `endpoint.changedActiveDiscoLocked`. This must run BEFORE the reconcile and prune
            // below: those are keyed by the peer's *current* disco key, so the old key's entry would
            // otherwise be deleted whole by `retain_peers` and the peer would have to rediscover
            // every endpoint from scratch. See `disco_key_rotations` for why the previous snapshot
            // is the signal.
            let rotations = {
                let previous = poisoned_read(&self.peer_db);
                disco_key_rotations(previous.as_deref(), &msg.peers)
            };
            let mut needs_probe = Vec::new();
            for rotation in rotations {
                tracing::info!(
                    node_key = %rotation.node_key,
                    previous = %rotation.previous,
                    current = %rotation.current,
                    "peer disco key changed; dropping the direct path built under the old key",
                );
                if sock.changed_active_disco(&rotation.previous, &rotation.current) {
                    needs_probe.push(rotation.current);
                }
            }

            let mut live = HashSet::new();
            for (disco, endpoints) in netmap_endpoints(&msg.peers) {
                live.insert(disco);
                sock.set_netmap_endpoints(disco, endpoints.iter().copied());
            }
            sock.retain_peers(&live);

            // Re-probe every peer left without a confirmed path, now rather than on the next
            // periodic tick. Deliberately AFTER the reconcile above so the probe targets the
            // candidate set control just authorized: an endpoint this snapshot revoked is already
            // pruned and is not pinged, and one it just added is.
            let pings = reprobe_rotated_peers(sock, &needs_probe).await;
            if pings > 0 {
                tracing::debug!(
                    pings,
                    peers = needs_probe.len(),
                    "re-probing rotated peers now rather than on the next pinger tick",
                );
            }
        }

        // Forget the traffic record of peers that left the netmap.
        self.peer_activity
            .retain(|peer| msg.peers.get(&peer).is_some());

        let had_peers = stun_probe_should_run(&self.peer_db);
        {
            let mut db = poisoned_write(&self.peer_db);
            *db = Some(msg.peers.clone());
        }
        // The first peer is a reason to learn our addresses now: ask the STUN servers and
        // (re)establish the port mapping (Go v1.106.0 `c.ReSTUN("non-zero-peers")`,
        // wgengine/magicsock/magicsock.go:3291,3461). The periodic sweep starts 20 s later.
        if !had_peers
            && stun_probe_should_run(&self.peer_db)
            && let Err(e) = self.re_stun().await
        {
            tracing::debug!(error = %e, "re-STUN on the first peer");
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;

    use ts_control::{Node, StableNodeId, TailnetAddress};
    use ts_keys::{DiscoPrivateKey, NodePrivateKey};

    use super::*;
    use crate::peer_tracker::PeerDb;

    /// A direct underlay whose every send finds no trusted path, as after a peer's relay or
    /// direct trust lapses before the route rebuild that moves it back to DERP.
    struct NoPathTransport;

    impl UnderlayTransport for NoPathTransport {
        type PeerKey = PeerId;
        type Error = ts_magicsock::Error;

        async fn send(
            &self,
            _: impl ts_transport::BatchSendIter<PeerId>,
        ) -> Result<(), ts_magicsock::Error> {
            Err(ts_magicsock::Error::NoPath)
        }

        async fn recv(
            &self,
        ) -> impl ts_transport::BatchRecvIter<PeerId, Error = ts_magicsock::Error> {
            std::future::pending::<
                Vec<Result<(PeerId, Vec<ts_packet::PacketMut>), ts_magicsock::Error>>,
            >()
            .await
        }
    }

    /// A send with no trusted path asks the route updater for a rebuild at once, instead of
    /// leaving the peer on the magicsock route until the next periodic tick.
    #[tokio::test]
    async fn a_send_with_no_path_asks_for_a_route_rebuild() {
        let (from_dataplane, tx) = UnderlayFromDataplane::for_test(PeerActivity::default());
        let (to_dataplane, _rx) = UnderlayToDataplane::for_test(PeerActivity::default());
        let path_lost = Arc::new(tokio::sync::Notify::new());
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_direct(
            NoPathTransport,
            from_dataplane,
            to_dataplane,
            path_lost.clone(),
            None,
            shutdown,
        ));
        tx.send((PeerId(1), vec![ts_packet::PacketMut::from(vec![0u8])]))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), path_lost.notified())
            .await
            .expect("no route rebuild requested");
        task.abort();
    }

    /// The way that data came reaches the data plane, also through the lookup of the peer. If it got
    /// lost, the data plane would take the data for authenticated.
    #[tokio::test]
    async fn received_data_reaches_the_data_plane_with_its_path() {
        use ts_transport::{BatchRecvIter, BatchSendIter, Path, PeerLookup};

        const WAY: Path = Path::PeerRelay {
            relay: SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7777),
            vni: 5,
        };
        type Received<K> = Vec<Result<(K, Vec<ts_packet::PacketMut>), ts_magicsock::Error>>;
        /// Always receives an empty batch of peer 7.
        struct Receiving;
        impl UnderlayTransport for Receiving {
            type PeerKey = u32;
            type Error = ts_magicsock::Error;
            async fn send(&self, _: impl BatchSendIter<u32>) -> Result<(), Self::Error> {
                Ok(())
            }
            async fn recv(&self) -> impl BatchRecvIter<u32, Error = Self::Error> {
                std::future::pending::<Received<u32>>().await
            }
            async fn recv_with_path(
                &self,
            ) -> impl BatchRecvIter<(u32, Option<Path>), Error = Self::Error> {
                tokio::task::yield_now().await;
                let received: Received<_> = vec![Ok(((7, Some(WAY)), vec![]))];
                received
            }
        }
        struct Lookup;
        impl PeerLookup<u32, PeerId> for Lookup {
            fn lookup_key(&self, key: u32) -> Option<PeerId> {
                Some(PeerId(key))
            }
        }
        impl PeerLookup<PeerId, u32> for Lookup {
            fn lookup_key(&self, peer: PeerId) -> Option<u32> {
                Some(peer.0)
            }
        }

        let (from_dataplane, _tx) = UnderlayFromDataplane::for_test(PeerActivity::default());
        let (to_dataplane, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_direct(
            Arc::new(Receiving).with_key_lookup(Lookup),
            from_dataplane,
            to_dataplane,
            Default::default(),
            None,
            shutdown,
        ));
        let received = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        assert_eq!(received.unwrap(), Some((PeerId(7), WAY, vec![])));
        task.abort();
    }

    /// A source is learned only when its data authenticates as exactly one peer, and each
    /// datagram is decrypted on its own.
    #[tokio::test]
    async fn an_unattributed_source_is_learned_only_for_one_authenticated_peer() {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let (learned_tx, mut learned) = tokio::sync::mpsc::unbounded_channel();
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_unattributed(
            rx,
            async |packets: Vec<ts_packet::PacketMut>| {
                assert_eq!(packets.len(), 1);
                match packets[0].as_ref()[0] {
                    1 => vec![PeerId(7)],
                    2 => vec![PeerId(7), PeerId(8)],
                    _ => vec![],
                }
            },
            move |peer, from| {
                learned_tx.send((peer, from)).unwrap();
                async {}
            },
            Default::default(),
            shutdown,
        ));
        let addr = |port| SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), port));
        for (byte, port) in [(0u8, 1), (2, 2), (1, 3)] {
            tx.send((addr(port), ts_packet::PacketMut::from(vec![byte])))
                .await
                .unwrap();
        }
        let got = tokio::time::timeout(Duration::from_secs(5), learned.recv())
            .await
            .unwrap();
        assert_eq!(got, Some((PeerId(7), addr(3))));
        drop(tx);
        task.await.unwrap();
        assert!(learned.try_recv().is_err(), "nothing else was learned");
    }

    /// A payload from an unknown source marks the peer it authenticates as active, so discovery
    /// restarts for an idle peer that roamed. A keepalive from one does not.
    #[tokio::test]
    async fn an_unattributed_payload_counts_as_peer_activity_and_a_keepalive_does_not() {
        for (len, want) in [(33usize, true), (32, false)] {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
            let activity = crate::dataplane::PeerActivity::default();
            let task = tokio::spawn(run_unattributed(
                rx,
                async |_: Vec<ts_packet::PacketMut>| vec![PeerId(7)],
                async |_, _| {},
                activity.clone(),
                shutdown,
            ));
            let mut packet = vec![0u8; len];
            packet[0] = 4;
            let from = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 1));
            tx.send((from, ts_packet::PacketMut::from(packet)))
                .await
                .unwrap();
            drop(tx);
            task.await.unwrap();
            let noted = tokio::time::timeout(Duration::from_millis(100), activity.next()).await;
            assert_eq!(noted.ok(), want.then(|| vec![PeerId(7)]), "{len} bytes");
        }
    }

    /// A decrypted source is attributed only to the peer its disco key resolves to now: not to a
    /// peer that shares the key with the peer the db elects for it, and not to a peer the netmap
    /// removed while its datagram was being decrypted (Go `lazyEndpoint.FromPeer` looks the node
    /// key up again, `magicsock.go:4736-4755`).
    #[tokio::test]
    async fn a_source_is_learned_only_for_the_peer_its_disco_key_resolves_to() {
        let sock = Arc::new(
            MagicSock::bind(
                "127.0.0.1:0".parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        let own = DiscoPrivateKey::random().public_key();
        let shared = DiscoPrivateKey::random().public_key();
        let node = |id: i64, disco| {
            let mut node = node_with_keys(
                disco,
                NodePrivateKey::random().public_key(),
                &format!("n{id}"),
            );
            node.id = id;
            node.addresses = vec![format!("100.64.0.{id}/32").parse().unwrap()];
            node.tailnet_address = TailnetAddress {
                ipv4: format!("100.64.0.{id}/32").parse().unwrap(),
                ipv6: format!("fd7a::{id}/128").parse().unwrap(),
            };
            node
        };
        let mut db = PeerDb::default();
        let alone = db.upsert(&node(1, own));
        let b = db.upsert(&node(2, shared));
        let c = db.upsert(&node(3, shared));
        let (elected, ..) = db.peer_by_known_disco_key(&shared).unwrap();
        let other = if elected == b { c } else { b };
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
        sock.set_netmap_endpoints(own, []);
        sock.set_netmap_endpoints(shared, []);
        let addr = |port| SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), port));

        assert!(
            !learn_source(&sock, &peer_db, other, addr(1)),
            "data from this source would be attributed to the elected peer"
        );
        assert!(learn_source(&sock, &peer_db, elected, addr(2)));

        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let (learned_tx, mut learned) = tokio::sync::mpsc::unbounded_channel();
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_unattributed(
            rx,
            {
                let (sock, peer_db) = (sock.clone(), peer_db.clone());
                move |_packets: Vec<ts_packet::PacketMut>| {
                    // The netmap drops the peer while its datagram is being decrypted.
                    let mut db = PeerDb::clone(poisoned_read(&peer_db).as_ref().unwrap());
                    db.retain(|id, _| id != alone);
                    *poisoned_write(&peer_db) = Some(Arc::new(db));
                    sock.retain_peers(&[shared].into_iter().collect());
                    async move { vec![alone] }
                }
            },
            {
                let (sock, peer_db) = (sock.clone(), peer_db.clone());
                move |peer, from| {
                    learned_tx
                        .send(learn_source(&sock, &peer_db, peer, from))
                        .unwrap();
                    async {}
                }
            },
            Default::default(),
            shutdown,
        ));
        tx.send((addr(3), ts_packet::PacketMut::from(vec![1u8])))
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), learned.recv())
            .await
            .unwrap();
        assert_eq!(got, Some(false), "a removed peer is not learned");
        assert!(!sock.learn_authenticated_source(own, addr(4)));
        drop(tx);
        task.await.unwrap();
    }

    /// The untrusted-path copies go to the peer's last direct address (Go sends an untrusted
    /// `bestAddr` its copy, `endpoint.go:635-652,1150-1158`), and a copy for a peer with no address
    /// asks for no route rebuild: the DERP copy is the one that must arrive.
    #[tokio::test]
    async fn untrusted_copies_go_to_the_last_direct_address() {
        let sock = Arc::new(
            MagicSock::bind(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        let target = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let (lapsed, unknown) = (
            DiscoPrivateKey::random().public_key(),
            DiscoPrivateKey::random().public_key(),
        );
        let mut db = PeerDb::default();
        let lapsed_id = db.upsert(&node_with_keys(
            lapsed,
            NodePrivateKey::random().public_key(),
            "lapsed",
        ));
        let mut unknown_node =
            node_with_keys(unknown, NodePrivateKey::random().public_key(), "unknown");
        unknown_node.id = 2;
        unknown_node.tailnet_address = TailnetAddress {
            ipv4: "100.64.0.10/32".parse().unwrap(),
            ipv6: "fd7a::10/128".parse().unwrap(),
        };
        let unknown_id = db.upsert(&unknown_node);
        sock.confirm_direct_path_for_test(lapsed, target.local_addr().unwrap());
        sock.lapse_direct_trust_for_test(&lapsed);

        let (from_dataplane, tx) = UnderlayFromDataplane::for_test(PeerActivity::default());
        let (to_dataplane, _rx) = UnderlayToDataplane::for_test(PeerActivity::default());
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_untrusted_copies(
            sock,
            DiscoPeerLookup(Arc::new(RwLock::new(Some(Arc::new(db))))),
            from_dataplane,
            to_dataplane,
            shutdown,
        ));
        tx.send((unknown_id, vec![ts_packet::PacketMut::from(&b"none"[..])]))
            .unwrap();
        tx.send((lapsed_id, vec![ts_packet::PacketMut::from(&b"copy"[..])]))
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), target.recv_from(&mut buf))
            .await
            .expect("the copy reaches the last direct address")
            .unwrap();
        assert_eq!(&buf[..n], b"copy");
        assert!(
            !task.is_finished(),
            "a copy with no address does not end the loop"
        );
        task.abort();
    }

    /// The running stack sends a cookie reply for a UDP path to the address in that path, although the
    /// peer has no route at all.
    #[tokio::test]
    async fn a_cookie_reply_leaves_the_socket_on_its_own_path() {
        let stack = crate::key_handoff::tests::Stack::start().await;
        let sock = stack.direct.ask(SockHandle).await.unwrap().expect("bound");
        let source = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let path = Path::Direct(source.local_addr().unwrap());
        let disco = ts_keys::DiscoPrivateKey::random().public_key();
        sock.confirm_direct_path_for_test(disco, source.local_addr().unwrap());

        // Enough initiations from a stranger to put the node under load.
        let mut stranger = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let peer = ts_tunnel::PeerId(1);
        let config = ts_tunnel::PeerConfig {
            key: stack.startup,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
            hybrid: false,
        };
        stranger.upsert_peer(peer, config);
        let mut out = stranger.send([(peer, vec![PacketMut::from(&[0u8; 32][..])])]);
        let init = out.to_peers.remove(&peer).unwrap().remove(0);

        let (_id, _from_dataplane, to_dataplane) =
            stack.dataplane.ask(NewUnderlayTransport).await.unwrap();
        assert!(Intake::new(to_dataplane).push((PeerId(1), Some(path), vec![init; 200])));

        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), source.recv_from(&mut buf))
            .await
            .expect("a cookie reply")
            .unwrap();
        assert_eq!((n, &buf[..4]), (64, &[3u8, 0, 0, 0][..]));
    }

    /// A lapsed batch handed back by magicsock goes to the peer's DERP send, for a known peer only.
    #[tokio::test]
    async fn a_lapsed_batch_is_sent_over_derp() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let (sent_tx, mut sent) = tokio::sync::mpsc::unbounded_channel();
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_derp_handoff(
            rx,
            move |peer, packets: Vec<ts_packet::PacketMut>| {
                sent_tx.send((peer, packets.len())).unwrap();
                async {}
            },
            shutdown,
        ));
        let pkt = || ts_packet::PacketMut::from(&b"p"[..]);
        tx.send((PeerId(3), vec![pkt(), pkt()])).await.unwrap();
        drop(tx);
        task.await.unwrap();
        assert_eq!(sent.try_recv().ok(), Some((PeerId(3), 2)));
        assert!(sent.try_recv().is_err());
    }

    /// A direct underlay standing in for magicsock when a peer's trust has lapsed: every send hands
    /// its packets off to DERP under `disco` and reports no path.
    struct LapsedTransport {
        disco: DiscoPublicKey,
        handoff: tokio::sync::mpsc::Sender<(DiscoPublicKey, Vec<ts_packet::PacketMut>)>,
    }

    impl UnderlayTransport for LapsedTransport {
        type PeerKey = PeerId;
        type Error = ts_magicsock::Error;

        async fn send(
            &self,
            batch: impl ts_transport::BatchSendIter<PeerId>,
        ) -> Result<(), ts_magicsock::Error> {
            for (_, pkts) in batch.batch_iter() {
                self.handoff
                    .try_send((self.disco, pkts.into_iter().collect()))
                    .unwrap();
            }
            Err(ts_magicsock::Error::NoPath)
        }

        async fn recv(
            &self,
        ) -> impl ts_transport::BatchRecvIter<PeerId, Error = ts_magicsock::Error> {
            std::future::pending::<
                Vec<Result<(PeerId, Vec<ts_packet::PacketMut>), ts_magicsock::Error>>,
            >()
            .await
        }
    }

    /// A lapsed batch goes to DERP under the peer it was sent for, even when its disco key is one
    /// the peer db elects for another node: two node keys can share a disco key, and Go sends under
    /// the endpoint's own public key (`endpoint.go:1192-1196`). A retried handshake goes along: only
    /// the dataplane knows whether it already copied it to DERP.
    #[tokio::test]
    async fn a_lapsed_batch_goes_to_derp_under_the_peer_it_was_sent_for() {
        let shared = DiscoPrivateKey::random().public_key();
        let mut db = PeerDb::default();
        let node = |id: i64| {
            let mut node = node_with_keys(
                shared,
                NodePrivateKey::random().public_key(),
                &format!("n{id}"),
            );
            node.id = id;
            node.addresses = vec![format!("100.64.0.{id}/32").parse().unwrap()];
            node.tailnet_address = TailnetAddress {
                ipv4: format!("100.64.0.{id}/32").parse().unwrap(),
                ipv6: format!("fd7a::{id}/128").parse().unwrap(),
            };
            node
        };
        let first = db.upsert(&node(1));
        let second = db.upsert(&node(2));
        let (elected, ..) = db.peer_by_known_disco_key(&shared).unwrap();
        let sent_for = if elected == first { second } else { first };
        let db = Arc::new(RwLock::new(Some(Arc::new(db))));
        assert_ne!(
            PeerLookup::<DiscoPublicKey, PeerId>::lookup_key(&DiscoPeerLookup(db), shared),
            Some(sent_for),
            "a lookup by disco key names the other peer"
        );

        let (handoff_tx, from_sock) = tokio::sync::mpsc::channel(4);
        let (to_derp, mut derp) = tokio::sync::mpsc::channel(4);
        let (from_dataplane, tx) = UnderlayFromDataplane::for_test(PeerActivity::default());
        let (to_dataplane, _rx) = UnderlayToDataplane::for_test(PeerActivity::default());
        let path_lost = Arc::new(tokio::sync::Notify::new());
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_direct(
            LapsedTransport {
                disco: shared,
                handoff: handoff_tx,
            },
            from_dataplane,
            to_dataplane,
            path_lost.clone(),
            Some(DerpHandoffBridge { from_sock, to_derp }),
            shutdown,
        ));
        let mut retry = vec![1u8, 0, 0, 0];
        retry.extend([0u8; 144]);
        retry[3] = 0x80;
        assert!(
            ts_tunnel::is_retry(&retry),
            "the test needs a retry-marked initiation"
        );
        let data = ts_packet::PacketMut::from(vec![4u8; 48]);
        tx.send((
            sent_for,
            vec![ts_packet::PacketMut::from(retry.clone()), data.clone()],
        ))
        .unwrap();
        let (peer, packets) = tokio::time::timeout(Duration::from_secs(5), derp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, sent_for, "the batch keeps the peer it was sent for");
        assert_eq!(
            packets
                .iter()
                .map(|p| p.as_ref().to_vec())
                .collect::<Vec<_>>(),
            vec![retry, data.as_ref().to_vec()],
            "the dataplane decides about the retry"
        );
        task.abort();
    }

    #[tokio::test]
    async fn receive_handoff_bounds_chunks_and_preserves_peer_fifo_and_tails() {
        let path = ts_transport::Path::Direct(([192, 0, 2, 1], 41641).into());
        for limit in [4, usize::MAX] {
            for count in [0, 1, 4, 5, 16, 64, 65] {
                let (tx, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
                let producer = tokio::spawn(async move {
                    let mut tx = Intake::new(tx);
                    for peer in [PeerId(1), PeerId(2)] {
                        let packets = (0..count)
                            .map(|n| ts_packet::PacketMut::from(vec![n as u8]))
                            .collect();
                        assert!(
                            handoff_received(&mut tx, (peer, Some(path)), packets, limit).await
                        );
                    }
                });
                for peer in [PeerId(1), PeerId(2)] {
                    let mut received = Vec::new();
                    loop {
                        let (from, took, packets) = rx.recv().await.unwrap();
                        assert_eq!((from, took), (peer, path));
                        assert!(packets.len() <= limit);
                        assert!(!packets.is_empty() || count == 0);
                        received.extend(packets.into_iter().map(|p| p.as_ref()[0]));
                        if received.len() == count {
                            break;
                        }
                    }
                    assert_eq!(received, (0..count as u8).collect::<Vec<_>>());
                }
                producer.await.unwrap();
                assert!(rx.recv().await.is_none());
            }
        }
    }

    #[tokio::test]
    async fn receive_handoff_yields_between_chunks_and_stops_on_closed_channel() {
        let (tx, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
        let producer = tokio::spawn(async move {
            handoff_received(
                &mut Intake::new(tx),
                (PeerId(1), None),
                (0..16)
                    .map(|n| ts_packet::PacketMut::from(vec![n]))
                    .collect(),
                4,
            )
            .await
        });
        let (_, _, first) = rx.recv().await.unwrap();
        assert_eq!(first.len(), 4);
        // The consumer runs before the whole kernel batch is published, even on one worker.
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        drop(rx);
        assert!(!producer.await.unwrap());
    }

    /// Build a minimal netmap peer with the given disco and node keys.
    pub(super) fn node_with_keys(
        disco: DiscoPublicKey,
        node_key: NodePublicKey,
        stable: &str,
    ) -> Node {
        Node {
            id: 1,
            stable_id: StableNodeId(stable.to_string()),
            hostname: "peer".to_string(),
            user_id: 0,
            tailnet: Some("ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                "100.64.0.9/32".parse().unwrap(),
                "fd7a::9/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: "100.64.0.9/32".parse().unwrap(),
                ipv6: "fd7a::9/128".parse().unwrap(),
            },
            node_key,
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: Some(disco),
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            extra: Default::default(),
        }
    }

    /// The capability lookup the magicsock's inbound `CallMeMaybeVia` gate runs on reports the
    /// peer's netmap `Node.Cap`, and fails closed (`None`) for a node key that is not a current
    /// peer or before any netmap is loaded — which is what makes that gate refuse.
    ///
    /// Keyed on the node key, not the disco key: the gate runs on the node whose DERP connection
    /// delivered the message, before its disco keys are consulted.
    #[test]
    fn peer_cap_version_is_read_off_the_netmap_by_node_key() {
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let stranger = NodePrivateKey::random().public_key();

        let mut node = node_with_keys(disco, node_key, "n1");
        node.cap = CapabilityVersion::V121;
        let db = db_with(node);

        assert_eq!(
            peer_cap_version_of(&db, &node_key),
            Some(CapabilityVersion::V121),
            "a peer's advertised capability version is reported as control sent it"
        );
        assert_eq!(
            peer_cap_version_of(&db, &stranger),
            None,
            "a node key that is not a current peer has no capability version"
        );

        let empty: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
        assert_eq!(
            peer_cap_version_of(&empty, &node_key),
            None,
            "with no netmap loaded the lookup fails closed"
        );
    }

    /// The lookup reports what the **wire** said, decoded the way the map poll decodes it. A peer
    /// control sent without `Cap` (a WireGuard-only peer such as a Mullvad exit node, or a node
    /// from an old control server) is `0` in Go and fails `capVerIsRelayCapable`; it used to read
    /// as this node's own declaration (125) here and pass. `Cap: 120` fails (Go
    /// `TestConn_SetNetworkMap_updateRelayServersSet`) and `Cap: 121` passes (Go
    /// `Test_endpoint_updateFromNodeAfterDiscoKeyChange`).
    #[test]
    fn peer_cap_version_of_a_wire_peer_without_cap_is_not_relay_capable() {
        let cases: [(&str, CapabilityVersion, bool); 4] = [
            ("", CapabilityVersion::ZERO, false),
            (r#", "Cap": 0"#, CapabilityVersion::ZERO, false),
            (r#", "Cap": 120"#, CapabilityVersion::V120, false),
            (r#", "Cap": 121"#, CapabilityVersion::V121, true),
        ];
        for (extra, want_cap, want_relay) in cases {
            let json = format!(
                r#"{{"ID": 1, "Name": "peer.ts.net.", "Addresses": ["100.64.0.9/32"]{extra}}}"#
            );
            let wire: ts_control_serde::Node = serde_json::from_str(&json).unwrap();
            let mut node = Node::from(&wire);
            let node_key = NodePrivateKey::random().public_key();
            node.node_key = node_key;
            node.disco_key = Some(DiscoPrivateKey::random().public_key());
            let db = db_with(node);

            let got = peer_cap_version_of(&db, &node_key);
            assert_eq!(got, Some(want_cap), "wire {extra:?}");
            assert_eq!(
                got.is_some_and(CapabilityVersion::is_relay_capable),
                want_relay,
                "wire {extra:?}"
            );
        }
    }

    fn db_with(node: Node) -> Arc<RwLock<Option<Arc<PeerDb>>>> {
        let mut db = PeerDb::default();
        db.upsert(&node);
        Arc::new(RwLock::new(Some(Arc::new(db))))
    }

    /// A peer db holding `node` under its active disco key plus `inactive` as the peer's other
    /// known key — the mid-rotation state the peer tracker publishes.
    fn db_with_inactive_key(
        node: Node,
        inactive: DiscoPublicKey,
    ) -> Arc<RwLock<Option<Arc<PeerDb>>>> {
        let mut db = PeerDb::default();
        let id = db.upsert(&node);
        db.set_inactive_disco_key(id, Some(inactive));
        Arc::new(RwLock::new(Some(Arc::new(db))))
    }

    /// An observer channel plus its receiver, for driving [`verify_binding`] in tests.
    fn observer() -> (DiscoKeyObserver, latest::Receiver<PeerId, DiscoKeyObserved>) {
        latest::channel()
    }

    /// A Ping whose claimed node key matches the netmap binding is accepted; a mismatched node key
    /// (or unknown disco key, or empty netmap) is rejected. This is the disco<->node-key binding
    /// check that stops a peer opening a direct path under a node key control did not bind to it.
    #[test]
    fn verify_binding_ping_requires_exact_node_key() {
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let other_key = NodePrivateKey::random().public_key();

        let db = db_with(node_with_keys(disco, node_key, "n1"));
        let (tx, mut rx) = observer();

        assert!(
            verify_binding(&db, &tx, &disco, Some(&node_key)),
            "correct disco<->node-key binding must be accepted"
        );
        assert!(
            !verify_binding(&db, &tx, &disco, Some(&other_key)),
            "a claimed node key that is not the bound one must be rejected"
        );

        let unknown_disco = DiscoPrivateKey::random().public_key();
        assert!(
            !verify_binding(&db, &tx, &unknown_disco, Some(&node_key)),
            "a disco key not in the netmap must be rejected"
        );

        let empty: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
        assert!(
            !verify_binding(&empty, &tx, &disco, Some(&node_key)),
            "with no netmap loaded the verifier fails closed"
        );

        assert!(
            rx.try_recv().is_none(),
            "a frame under the peer's ACTIVE key reports no active-key switch"
        );
    }

    /// A Pong carries no node key and arrives with no DERP sender to bind it to (claimed=None):
    /// membership is sufficient. A member disco key is accepted; a stranger disco key is rejected.
    /// This stops a spoofed disco key from steering us into advertising a reflexive address of its
    /// choosing.
    #[test]
    fn verify_binding_pong_is_membership_only() {
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();

        let db = db_with(node_with_keys(disco, node_key, "n1"));
        let (tx, _rx) = observer();

        assert!(
            verify_binding(&db, &tx, &disco, None),
            "a netmap-member disco key must be accepted for a Pong"
        );

        let stranger = DiscoPrivateKey::random().public_key();
        assert!(
            !verify_binding(&db, &tx, &stranger, None),
            "a non-member disco key must be rejected for a Pong"
        );
    }

    /// A peer mid-rotation sends disco under the key it has not switched away from. The frame must
    /// be accepted — refusing it costs the peer its direct path until control catches up — and the
    /// sighting must be reported so the peer tracker makes that key the one we send to (Go
    /// `endpoint.checkAndUpdateDiscoKey`).
    #[test]
    fn verify_binding_accepts_the_peers_inactive_disco_key_and_reports_it() {
        let active = DiscoPrivateKey::random().public_key();
        let inactive = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();

        let db = db_with_inactive_key(node_with_keys(active, node_key, "n1"), inactive);
        let peer = db
            .read()
            .unwrap()
            .as_ref()
            .and_then(|db| db.has(&node_key))
            .expect("the peer is in the db");
        let (tx, mut rx) = observer();

        assert!(
            verify_binding(&db, &tx, &inactive, Some(&node_key)),
            "a ping under the peer's other known disco key must be accepted"
        );
        let seen = rx.try_recv().expect("the sighting is reported");
        assert_eq!(seen.peer, peer);
        assert_eq!(seen.key, inactive);

        // A Pong (no node key on the wire, no DERP sender) resolves the same way.
        assert!(
            verify_binding(&db, &tx, &inactive, None),
            "a Pong under the peer's other known disco key must be accepted"
        );
        assert_eq!(rx.try_recv().expect("reported too").key, inactive);
    }

    /// The refusals that give the two-key check its security value, all against the SAME db that
    /// accepts the inactive key above.
    ///
    /// A third key — one belonging to neither of the peer's two slots — is still refused, and so is
    /// a frame that presents a real inactive key with somebody else's node key. Neither reports a
    /// switch: a refused frame must not be able to move a peer's active key.
    #[test]
    fn verify_binding_refuses_a_key_in_neither_slot() {
        let active = DiscoPrivateKey::random().public_key();
        let inactive = DiscoPrivateKey::random().public_key();
        let third = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let other_node_key = NodePrivateKey::random().public_key();

        let db = db_with_inactive_key(node_with_keys(active, node_key, "n1"), inactive);
        let (tx, mut rx) = observer();

        assert!(
            !verify_binding(&db, &tx, &third, Some(&node_key)),
            "a disco key in neither slot must be refused even for a known node key"
        );
        assert!(
            !verify_binding(&db, &tx, &third, None),
            "and for a Pong, which has no node key to check at all"
        );
        assert!(
            !verify_binding(&db, &tx, &inactive, Some(&other_node_key)),
            "the inactive key is still bound to its own node key"
        );

        assert!(
            rx.try_recv().is_none(),
            "a refused frame must never report an active-key switch"
        );
    }

    /// One probe round to a v4 STUN server emits a well-formed STUN Binding Request from the one
    /// bound underlay socket: 20 bytes, message type `0x0001`, magic cookie `0x2112A442`. This
    /// pins the per-tick fan-out that `run_stun_prober` drives, independent of the interval/actor
    /// machinery.
    #[tokio::test]
    async fn probe_stun_servers_once_sends_binding_request() {
        let sock = Arc::new(
            MagicSock::bind(
                BIND_ADDR.parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );

        // A real local v4 sink so the request is actually delivered and observable.
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server: SocketAddr = sink.local_addr().unwrap();

        let cursor = Mutex::new(0);
        probe_stun_servers_once(&sock, &[server], &cursor).await;

        let mut buf = [0u8; 64];
        let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
            .await
            .expect("a STUN binding request must arrive at the v4 server")
            .unwrap();

        // A STUN Binding Request is 40 bytes: the 20-byte header + SOFTWARE("tailnode") +
        // FINGERPRINT, matching Go net/stun.Request (a bare header is rejected by Tailscale's DERP
        // STUN servers as ErrWrongSoftware). See ts_magicsock::stun::encode_binding_request.
        assert_eq!(
            n, 40,
            "a STUN Binding Request is the 40-byte SOFTWARE+FINGERPRINT form"
        );
        assert_eq!(
            &buf[0..2],
            &0x0001u16.to_be_bytes(),
            "message type must be Binding Request (0x0001)"
        );
        assert_eq!(
            &buf[2..4],
            &0x0014u16.to_be_bytes(),
            "message length must be 0x0014 (the 20 trailing attribute bytes)"
        );
        assert_eq!(
            &buf[4..8],
            &0x2112_A442u32.to_be_bytes(),
            "the STUN magic cookie must be present at bytes[4..8]"
        );
        // SOFTWARE attribute: type 0x8022, len 8, value "tailnode".
        assert_eq!(
            &buf[20..22],
            &0x8022u16.to_be_bytes(),
            "SOFTWARE attribute type"
        );
        assert_eq!(&buf[24..32], b"tailnode", "SOFTWARE value must be tailnode");
        // FINGERPRINT attribute: type 0x8028, len 4.
        assert_eq!(
            &buf[32..34],
            &0x8028u16.to_be_bytes(),
            "FINGERPRINT attribute type"
        );
    }

    /// A server list longer than the socket's in-flight budget must not starve its tail forever.
    ///
    /// This is the regression: `send_stun_request` drops silently once its in-flight set is full, a
    /// real derp map lists far more FixedAddr-v4 STUN servers than that cap, and a round's sends all
    /// land before any response can free a slot — so the old blind `for server in servers` fan-out
    /// probed the same head every sweep and never reached the tail at all. A round must instead stop
    /// at the budget and leave the cursor on the first server it could not reach, so the next round
    /// starts there.
    ///
    /// Asserted through the socket's own budget rather than by receiving the datagrams: the point
    /// under test is where the round stops and resumes, and `stun_in_flight_remaining` is the same
    /// number `send_stun_request` admits against. Which servers a window covers is pinned by
    /// [`stun_probe_window_rotates_across_rounds`]; that a request reaches the wire is pinned by
    /// [`probe_stun_servers_once_sends_binding_request`].
    #[tokio::test]
    async fn probe_stun_servers_once_stops_at_the_in_flight_budget() {
        let sock = Arc::new(
            MagicSock::bind(
                BIND_ADDR.parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );

        // The budget the socket will actually admit this round, read from the production accessor
        // rather than hard-coded: the cap lives in ts_magicsock and is private there.
        let budget = sock.stun_in_flight_remaining();
        assert!(budget > 0, "a fresh socket must admit some requests");

        // A server list deliberately longer than that budget — the shape of a real derp map, and
        // the premise of the bug. Real bound sockets so every `send_to` has a live destination.
        let mut sinks = Vec::new();
        for _ in 0..(budget + 4) {
            sinks.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        }
        let servers: Vec<SocketAddr> = sinks.iter().map(|s| s.local_addr().unwrap()).collect();
        assert!(
            servers.len() > budget,
            "the test needs a server list longer than the in-flight budget"
        );

        let cursor = Mutex::new(0);
        probe_stun_servers_once(&sock, &servers, &cursor).await;

        // The round consumed exactly the budget — it neither stopped short nor ran on into the
        // silent-drop path for the remaining servers.
        assert_eq!(
            sock.stun_in_flight_remaining(),
            0,
            "the round must use the whole in-flight budget"
        );
        assert_eq!(
            *cursor.lock().await,
            budget,
            "the cursor must resume at the first server this round could not reach"
        );

        // A later sweep, whose in-flight set has drained (a real round is ~23s later and
        // STUN_TX_TTL is 5s), picks up at that cursor rather than back at the head — so the tail
        // this round starved is what the next round probes first.
        let (next_round, _) = stun_probe_window(&servers, *cursor.lock().await, budget);
        for starved in &servers[budget..] {
            assert!(
                next_round.contains(starved),
                "{starved} was starved this round and must be probed in the next"
            );
        }
    }

    /// Two sweeps that overlap must leave the rotation one round further on — never rewound.
    ///
    /// The periodic `run_stun_prober` task and the actor's on-demand sweep (`re_stun`,
    /// `rebind_and_reprobe`) are separate tasks sharing one cursor, so they can run at the same
    /// time; the actor mailbox orders actor messages against each other, not against that task.
    /// When a round read the cursor, sent, and wrote the cursor back as three separable steps, the
    /// pair could interleave so that both sized a window off the same cursor and the same in-flight
    /// budget — the second round's sends then hit `send_stun_request`'s silent drop — and so that
    /// the round holding the stale cursor wrote its `next` *after* the other round's, rewinding the
    /// rotation by however much the first round had already consumed (all the way to the head when
    /// the first round had consumed the whole budget) and reinstating the tail starvation the
    /// cursor exists to prevent.
    ///
    /// The invariant is one round at a time: whichever sweep wins spends the whole budget and parks
    /// the cursor past it, and the other finds the in-flight set full, sends nothing, and leaves
    /// the cursor where it was. Two worker threads so the overlap is real parallelism, not two
    /// tasks taking turns on one thread.
    ///
    /// Repeated over fresh state because a single overlapping pair can run effectively
    /// sequentially, and the unserialized shape happens to leave the right answer when it does.
    /// Against that shape (cursor read and written back around the sends rather than held across
    /// them) this catches the rewind on the first or second pair, and both flavours of it — the
    /// full rewind to the head and the partial one. Over `ROUNDS` pairs missing it is very
    /// unlikely, but it is still a probabilistic catch rather than a proof: the invariant itself is
    /// held by construction, by the guard living for the whole of `probe_stun_servers_once`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_stun_sweeps_advance_one_rotation_and_never_rewind() {
        // Overlapping pairs to run. Each is a fresh socket and a fresh cursor; the sinks are
        // shared, so a pair costs one UDP bind and a handful of loopback sends.
        const ROUNDS: usize = 25;

        let budget = MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap()
        .stun_in_flight_remaining();
        assert!(budget > 0, "a fresh socket must admit some requests");

        // A server list longer than one round's budget — the shape of a real derp map, and the only
        // shape where the rotation (and therefore a rewind of it) is observable. Real bound sockets
        // so every `send_to` has a live destination.
        let mut sinks = Vec::new();
        for _ in 0..(budget + 2) {
            sinks.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        }
        let servers: Arc<Vec<SocketAddr>> =
            Arc::new(sinks.iter().map(|s| s.local_addr().unwrap()).collect());

        for round in 0..ROUNDS {
            let sock = Arc::new(
                MagicSock::bind(
                    BIND_ADDR.parse().unwrap(),
                    DiscoPrivateKey::random(),
                    NodePrivateKey::random().public_key(),
                )
                .await
                .unwrap(),
            );
            let cursor: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

            let sweeps: Vec<_> = (0..2)
                .map(|_| {
                    let (sock, servers, cursor) = (sock.clone(), servers.clone(), cursor.clone());
                    tokio::spawn(async move {
                        probe_stun_servers_once(&sock, &servers, &cursor).await;
                    })
                })
                .collect();
            for sweep in sweeps {
                sweep.await.unwrap();
            }

            let parked = *cursor.lock().await;
            // The rewind, in both its shapes: back to the head when the late round read a spent
            // budget, and short by whatever the first round had already sent otherwise.
            assert!(
                parked >= budget,
                "round {round}: the rotation rewound by {} — the late sweep wrote a `next` sized \
                 off the cursor the first sweep had already moved past",
                budget - parked
            );
            assert_eq!(
                parked, budget,
                "round {round}: the two sweeps must advance the rotation exactly one round; \
                 anything past the budget is a window nobody actually probed"
            );
            assert_eq!(
                sock.stun_in_flight_remaining(),
                0,
                "round {round}: the pair must spend one round's budget between them, not size two \
                 rounds off the same budget"
            );

            // The next round therefore picks up the tail this pair could not reach, rather than
            // re-probing the head a third time.
            let (next_round, _) = stun_probe_window(&servers, parked, budget);
            for starved in &servers[budget..] {
                assert!(
                    next_round.contains(starved),
                    "round {round}: {starved} was starved by the overlapping pair and must be \
                     probed next round"
                );
            }
        }
    }

    /// A sweep that arrives while another round owns the cursor waits for it, and while it waits it
    /// spends none of the in-flight budget.
    ///
    /// This is the ordering half of the serialization: a round takes the cursor *before* it queries
    /// `stun_in_flight_remaining`, so a second sweep cannot even size a window — let alone send —
    /// while another round holds the cursor. That the exclusion also spans the sends is not
    /// something this test can observe (a narrow lock would park the spawned sweep at the same first
    /// acquisition); it follows from the guard living for the whole of `probe_stun_servers_once`,
    /// and it is what `MagicSock::stun_in_flight_remaining`'s "we are the only inserter" premise
    /// needs. Held from the test itself rather than by a second sweep so the wait is unambiguous.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stun_sweep_waits_for_the_round_ahead_of_it() {
        let sock = Arc::new(
            MagicSock::bind(
                BIND_ADDR.parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        let budget = sock.stun_in_flight_remaining();

        // A real bound destination so the send has somewhere to go.
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server: SocketAddr = sink.local_addr().unwrap();

        let cursor: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
        // Stand in for a round already in flight (the periodic prober's, say).
        let round_in_flight = cursor.clone().lock_owned().await;

        let sweep = tokio::spawn({
            let (sock, cursor) = (sock.clone(), cursor.clone());
            async move {
                probe_stun_servers_once(&sock, &[server], &cursor).await;
            }
        });

        // Give the spawned sweep every chance to run past the lock, then check it did not: no
        // transaction recorded (so nothing was sent — `send_stun_request` records before it sends)
        // and the round still parked.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !sweep.is_finished(),
            "a sweep must wait for the round in front of it rather than run beside it"
        );
        assert_eq!(
            sock.stun_in_flight_remaining(),
            budget,
            "a waiting sweep must not have spent any of the budget the round ahead of it is sizing \
             against"
        );

        drop(round_in_flight);

        tokio::time::timeout(Duration::from_secs(2), sweep)
            .await
            .expect("the sweep must proceed once the cursor is released")
            .unwrap();
        assert_eq!(
            sock.stun_in_flight_remaining(),
            budget - 1,
            "the released sweep spends exactly its one request"
        );
    }

    /// The rotation itself: successive rounds over a list longer than one round's budget must cover
    /// every server, with no server probed twice inside a round and no gap between rounds.
    #[test]
    fn stun_probe_window_rotates_across_rounds() {
        // RFC 5737 documentation addresses; 20 servers, 16 per round.
        let servers: Vec<SocketAddr> = (1..=20u8)
            .map(|i| SocketAddr::from((Ipv4Addr::new(192, 0, 2, i), 3478)))
            .collect();
        let budget = 16;

        let (round1, next) = stun_probe_window(&servers, 0, budget);
        assert_eq!(round1, servers[..16], "round 1 probes the head of the list");
        assert_eq!(
            next, 16,
            "round 2 resumes at the first server round 1 skipped"
        );

        let (round2, next) = stun_probe_window(&servers, next, budget);
        let expected2: Vec<SocketAddr> = servers[16..]
            .iter()
            .chain(servers[..12].iter())
            .copied()
            .collect();
        assert_eq!(round2, expected2, "round 2 wraps from the cursor");
        assert_eq!(next, 12);

        // The starved tail of round 1 is covered by round 2 — the whole point.
        for s in &servers[16..] {
            assert!(
                round2.contains(s),
                "{s} was starved in round 1 and must be probed in round 2"
            );
        }
        // Two rounds cover every server at least once.
        for s in &servers {
            assert!(
                round1.contains(s) || round2.contains(s),
                "{s} must be probed within two rounds"
            );
        }
    }

    /// Degenerate windows: no servers, and a budget wider than the list. A budget wider than the
    /// list must not probe a server twice in one round (the cap makes the duplicate a silent drop,
    /// which would starve a real server for its sake).
    #[test]
    fn stun_probe_window_handles_short_lists() {
        let (window, next) = stun_probe_window(&[], 7, 16);
        assert!(window.is_empty(), "an empty derp map probes nothing");
        assert_eq!(next, 0, "an empty list resets the cursor");

        let servers: Vec<SocketAddr> = (1..=3u8)
            .map(|i| SocketAddr::from((Ipv4Addr::new(192, 0, 2, i), 3478)))
            .collect();
        let (window, next) = stun_probe_window(&servers, 2, 16);
        assert_eq!(
            window.len(),
            servers.len(),
            "a budget wider than the list probes each server exactly once"
        );
        assert_eq!(window[0], servers[2], "the round starts at the cursor");
        for s in &servers {
            assert_eq!(
                window.iter().filter(|w| *w == s).count(),
                1,
                "{s} must be probed exactly once per round"
            );
        }
        assert_eq!(next, 2, "a full pass leaves the cursor where it started");

        // An out-of-range cursor (the derp map shrank between rounds) is taken modulo the length.
        let (window, _) = stun_probe_window(&servers, 99, 1);
        assert_eq!(window, vec![servers[99 % 3]]);
    }

    /// With `enable_ipv6 == false` (the default) the underlay socket binds the historical IPv4
    /// path: its local address is in the v4 family (`0.0.0.0`). This pins the sacred default — the
    /// privacy-proxy deployment must stay byte-for-byte IPv4-only when the gate is off.
    #[tokio::test]
    async fn bind_underlay_addr_v4_default_is_unchanged() {
        let sock = bind_underlay_addr(
            false,
            0,
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .expect("the IPv4 underlay bind must succeed");

        let local = sock.local_addr().expect("a bound socket has a local addr");
        assert!(
            local.is_ipv4(),
            "with enable_ipv6 == false the underlay must bind the v4 family, got {local}"
        );
        assert_eq!(
            local.ip(),
            "0.0.0.0".parse::<core::net::IpAddr>().unwrap(),
            "the v4 default binds the unspecified v4 address"
        );
    }

    /// A pinned `wireguard_listen_port` (Go `--port`) binds exactly that UDP port when it is free —
    /// the stable-endpoint behavior an operator behind a fixed-pinhole firewall needs. Uses a port
    /// the OS just handed out (then released) to avoid colliding with anything already bound.
    #[tokio::test]
    async fn bind_underlay_addr_pins_requested_port_when_free() {
        // Grab an OS-assigned port, then release it so we can pin it deterministically.
        let probe = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let want = probe.local_addr().unwrap().port();
        drop(probe);

        let sock = bind_underlay_addr(
            false,
            want,
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .expect("pinned-port underlay bind must succeed");

        let local = sock.local_addr().expect("a bound socket has a local addr");
        assert!(local.is_ipv4(), "still the v4 family, got {local}");
        assert_eq!(
            local.port(),
            want,
            "a free pinned port must be bound exactly (got {local})"
        );
    }

    /// A pinned port that is already taken must NOT fail bring-up: the bind falls back to an
    /// OS-chosen ephemeral port (mirroring `rebind_socket`'s `Err(_) if prefer_port != 0 => bind(0)`
    /// fallback), so a port collision can never take the node down. The bound port ends up different
    /// from the (occupied) pinned one.
    #[tokio::test]
    async fn bind_underlay_addr_falls_back_to_ephemeral_when_port_taken() {
        // Occupy a port for the whole test so the pinned bind below must collide.
        let occupier = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let taken = occupier.local_addr().unwrap().port();

        let sock = bind_underlay_addr(
            false,
            taken,
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .expect("a taken pinned port must fall back to ephemeral, never error");

        let local = sock.local_addr().expect("a bound socket has a local addr");
        assert!(local.is_ipv4(), "still the v4 family, got {local}");
        assert_ne!(
            local.port(),
            taken,
            "the occupied port must not be bound; an ephemeral port is used instead"
        );
        assert_ne!(local.port(), 0, "a real ephemeral port must be assigned");
        drop(occupier);
    }

    /// With `enable_ipv6 == true` a dual-stack bind on `[::]:0` is attempted. On a normal dev host
    /// that yields a v6-family socket; if this environment cannot bind v6 at all, the documented
    /// inert fallback returns a v4 socket instead (never a panic, never an error). Either outcome is
    /// acceptable here — the non-flaky guarantee is that a usable socket comes back. The positive
    /// "is v6" assertion is gated on the v6 bind actually succeeding so CI without v6 loopback
    /// doesn't flake.
    #[tokio::test]
    async fn bind_underlay_addr_v6_attempts_dual_stack_or_falls_back() {
        let sock = bind_underlay_addr(
            true,
            0,
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .expect("bind must succeed (dual-stack, else inert IPv4 fallback) and never error");

        let local = sock.local_addr().expect("a bound socket has a local addr");

        // Probe whether this host can bind `[::]:0` at all. If it can, the underlay must have taken
        // the dual-stack (v6-family) path; if it can't, the inert fallback must have produced a v4
        // socket. This keeps the assertion deterministic on both v6-capable and v6-disabled hosts.
        match tokio::net::UdpSocket::bind("[::]:0").await {
            Ok(_) => assert!(
                local.is_ipv6(),
                "on a v6-capable host enable_ipv6 == true must bind the v6 (dual-stack) family, \
                 got {local}"
            ),
            Err(_) => assert!(
                local.is_ipv4(),
                "on a host that cannot bind v6 the inert fallback must yield a v4 socket, got \
                 {local}"
            ),
        }
    }

    /// An empty server list (the derp map lists no FixedAddr-v4 STUN servers) is a no-op: nothing is
    /// sent and we silently fall back to pong-harvest. Probing must not require a STUN server.
    #[tokio::test]
    async fn probe_stun_servers_once_empty_list_is_noop() {
        let sock = Arc::new(
            MagicSock::bind(
                BIND_ADDR.parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );

        // No servers => no sends, no panic, returns promptly, and the cursor stays parked.
        let cursor = Mutex::new(0);
        probe_stun_servers_once(&sock, &[], &cursor).await;
        assert_eq!(*cursor.lock().await, 0);
    }

    /// Control's `only-tcp-443` stops the STUN sweep whole: no Binding Request leaves the socket and
    /// the rotation does not move, so the round is *skipped* rather than spent. Go's netcheck does
    /// the same at the same altitude — it skips `makeProbePlan` entirely under the knob (and the
    /// ICMP probes with it), leaving a report built from its HTTPS measurements alone.
    ///
    /// Asserted through the socket's in-flight budget, the same observable
    /// `probe_stun_servers_once_stops_at_the_in_flight_budget` uses: a request that reached the wire
    /// is one that recorded a transaction. Withdrawing the attribute resumes the sweep with no
    /// restart, which is the live-setter half of the port.
    #[tokio::test]
    async fn only_tcp_443_skips_the_whole_stun_sweep() {
        let sock = Arc::new(
            MagicSock::bind(
                BIND_ADDR.parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );

        // Real bound sinks so every `send_to` has a live destination — the only thing that can stop
        // a request here is the gate.
        let mut sinks = Vec::new();
        for _ in 0..3 {
            sinks.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        }
        let servers: Vec<SocketAddr> = sinks.iter().map(|s| s.local_addr().unwrap()).collect();

        // The budget of a socket with nothing outstanding, read from the production accessor (the
        // cap itself lives in ts_magicsock and is private there). Every recorded request spends one.
        let budget = sock.stun_in_flight_remaining();
        assert!(
            budget > servers.len(),
            "the test needs a budget the whole server list fits inside"
        );

        sock.set_only_tcp_443(true);
        let cursor = Mutex::new(0);
        probe_stun_servers_once(&sock, &servers, &cursor).await;

        assert_eq!(
            sock.stun_in_flight_remaining(),
            budget,
            "under only-tcp-443 no Binding Request may be sent, so no transaction is recorded"
        );
        assert_eq!(
            *cursor.lock().await,
            0,
            "a skipped round must not advance the rotation — the next real round starts here"
        );

        // Control withdraws it on a later netmap: the sweep resumes on the same socket.
        sock.set_only_tcp_443(false);
        probe_stun_servers_once(&sock, &servers, &cursor).await;
        assert_eq!(
            sock.stun_in_flight_remaining(),
            budget - servers.len(),
            "withdrawing the attribute restores STUN with no restart"
        );
        assert_eq!(
            *cursor.lock().await,
            0,
            "the resumed round wrapped the whole (short) list, parking the cursor back at the head"
        );
    }

    /// Control's `only-tcp-443` reaches the underlay socket the way control sends it: as a key on
    /// the **self** node's cap map, read on every netmap by the handler's body
    /// ([`apply_self_node_knobs`]) and pushed onto the [`MagicSock`]. This pins the whole wiring —
    /// the wire key, the accessor and the push — and both directions of it, because Go's
    /// `SetOnlyTCP443` is live: a netmap that restates the self node without the attribute is
    /// control withdrawing it, and UDP must come back with no restart.
    /// The advertiser publishes the priority-ordered list, republishes on a change in
    /// the port-mapping facets alone, not on an unchanged state, and a port-mapper change wakes it
    /// well before the 5 s tick.
    #[tokio::test]
    async fn advertiser_follows_port_map_changes_promptly() {
        let sock = Arc::new(
            MagicSock::bind(
                "127.0.0.1:0".parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        let (pm_tx, pm_rx) = tokio::sync::watch::channel(None);
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(run_advertiser(sock.clone(), pm_rx, shutdown_rx, move |a| {
            let out = out_tx.clone();
            async move {
                out.send(a).ok();
            }
        }));
        let first = out_rx.recv().await.unwrap();
        assert_eq!(first.endpoints.len(), 1);
        assert_eq!(first.port_map, None);
        assert!(!first.stun.working_udp);

        let wait = Duration::from_secs(1);
        let pm: SocketAddr = "203.0.113.7:41641".parse().unwrap();
        let facets = ts_control::PortMapFacets {
            upnp: None,
            pmp: Some(true),
            pcp: Some(true),
            have_port_map: true,
        };
        sock.set_portmapped(Some((
            pm,
            std::time::Instant::now() + Duration::from_secs(60),
        )));
        pm_tx.send_replace(Some(facets));
        let adv = tokio::time::timeout(wait, out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(adv.endpoints[0].addr, pm);
        assert_eq!(
            adv.endpoints[0].ty,
            ts_magicsock::SelfEndpointType::PortMapped
        );
        assert_eq!(adv.port_map, Some(facets));
        // A port mapping alone is not evidence that UDP works.
        assert!(!adv.stun.working_udp);

        // Unchanged: no republish.
        pm_tx.send_replace(Some(facets));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
                .await
                .is_err()
        );
        // Facets only: republished.
        pm_tx.send_replace(Some(ts_control::PortMapFacets {
            pcp: Some(false),
            ..facets
        }));
        let adv = tokio::time::timeout(wait, out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(adv.port_map.unwrap().pcp, Some(false));
        task.abort();
    }

    /// Go `TestLoadCachedNetMap`'s knobs half: a netmap loaded from the cache feeds its self node's
    /// attributes into the control knobs (`UpdateFromNodeAttributes`, `local.go:3414`). Here the
    /// cold start publishes the cached update like a live one, and the knobs this manager owns are
    /// set from its self node.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cached_self_node_sets_the_knobs_on_a_cold_start() {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let dir = std::env::temp_dir().join(format!("ts-rs-cached-knobs-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("scratch dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(ts_control::NETMAP_CACHE_FILE))
            .expect("cache file");
        std::io::Write::write_all(
            &mut file,
            br#"{"Node": {"ID": 1, "StableID": "self-1", "Addresses": ["100.64.0.1/32"],
                "CapMap": {"cache-network-maps": null, "debug-always-stun": null}}}"#,
        )
        .expect("write cached netmap");

        let cached = crate::control_runner::replay_from_disk(&ts_control::NetmapCache::new(&dir))
            .await
            .expect("a cached netmap");
        let force = AtomicBool::new(false);
        apply_self_node_knobs(cached.node.as_ref(), &force, None);
        assert!(
            force.load(Ordering::Relaxed),
            "the cached self node's debug-always-stun reaches the knob"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn only_tcp_443_rides_the_self_node_to_the_underlay_socket() {
        let sock = MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let force = AtomicBool::new(false);

        let mut self_node = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );

        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(
            !sock.only_tcp_443(),
            "a self node without the attribute leaves UDP alone"
        );

        self_node
            .cap_map
            .insert("only-tcp-443".to_string(), Vec::new());
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(
            sock.only_tcp_443(),
            "the only-tcp-443 cap-map key is what silences the underlay socket"
        );

        // A response that carries no self node at all is a field-level or peer-only update, not a
        // withdrawal: reading it as one would put UDP back on a network that alarms on it.
        apply_self_node_knobs(None, &force, Some(&sock));
        assert!(
            sock.only_tcp_443(),
            "a netmap with no self node must leave the flag exactly as it was"
        );

        self_node.cap_map.remove("only-tcp-443");
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(
            !sock.only_tcp_443(),
            "control restating the self node without the attribute restores UDP, with no restart"
        );
    }

    /// `probe-udp-lifetime` turns lifetime probing on and off live (Go `updateNodes` applies it on
    /// every netmap).
    #[tokio::test]
    async fn probe_udp_lifetime_rides_the_self_node_to_the_underlay_socket() {
        let sock = MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let force = AtomicBool::new(false);
        let mut self_node = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(!sock.probe_udp_lifetime(), "off by default");
        self_node
            .cap_map
            .insert("probe-udp-lifetime".to_string(), Vec::new());
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(sock.probe_udp_lifetime());
        self_node.cap_map.remove("probe-udp-lifetime");
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(!sock.probe_udp_lifetime());
    }

    /// `peer-mtu-enable` turns peer path MTU discovery on and off live.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn peer_mtu_enable_rides_the_self_node_to_the_underlay_socket() {
        let sock = MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let force = AtomicBool::new(false);
        let mut self_node = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(!sock.peer_mtu_enabled(), "off by default");
        self_node
            .cap_map
            .insert("peer-mtu-enable".to_string(), Vec::new());
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(sock.peer_mtu_enabled());
        self_node.cap_map.remove("peer-mtu-enable");
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(!sock.peer_mtu_enabled());
    }

    /// `disable-relay-client` turns the socket's peer-relay client off live and back on, with no
    /// restart (Go recomputes `relayClientEnabled` on every netmap, `magicsock.go:3164-3166`).
    #[tokio::test]
    async fn disable_relay_client_rides_the_self_node_to_the_underlay_socket() {
        let sock = MagicSock::bind(
            BIND_ADDR.parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .unwrap();
        let force = AtomicBool::new(false);
        let mut self_node = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );

        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(sock.relay_client_enabled());

        self_node
            .cap_map
            .insert("disable-relay-client".to_string(), Vec::new());
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(
            !sock.relay_client_enabled(),
            "the disable-relay-client attribute turns the relay client off"
        );

        apply_self_node_knobs(None, &force, Some(&sock));
        assert!(
            !sock.relay_client_enabled(),
            "no self node leaves it as it was"
        );

        self_node.cap_map.remove("disable-relay-client");
        apply_self_node_knobs(Some(&self_node), &force, Some(&sock));
        assert!(
            sock.relay_client_enabled(),
            "withdrawing the attribute turns it back on"
        );
    }

    /// The inert (bind-failed, DERP-only) manager has no socket to push the flag onto, and applying
    /// the knobs must still be a harmless no-op rather than a panic — the same posture
    /// [`DirectManager::rebind`] has. The background-STUN knob still lands, as it does not need one.
    #[test]
    fn applying_the_self_node_knobs_without_a_socket_is_a_noop() {
        let force = AtomicBool::new(false);
        let mut self_node = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );
        self_node
            .cap_map
            .insert("only-tcp-443".to_string(), Vec::new());
        self_node
            .cap_map
            .insert("debug-always-stun".to_string(), Vec::new());

        apply_self_node_knobs(Some(&self_node), &force, None);
        assert!(
            force.load(Ordering::Relaxed),
            "the background-STUN knob needs no socket and must still be applied"
        );
    }

    /// The periodic STUN sweep is gated on having at least one peer — Go magicsock's
    /// `shouldDoPeriodicReSTUNLocked` `len(c.peerSet) == 0` stop condition. With no netmap loaded,
    /// or a netmap with zero peers, the gate is closed (no STUN, so no "peerless but steady STUN"
    /// fingerprint); once a peer is present it opens.
    #[test]
    fn stun_probe_gated_on_peer_presence() {
        // No netmap loaded yet → fail-quiet (closed), like `verify_binding`'s empty case.
        let empty: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
        assert!(
            !stun_probe_should_run(&empty),
            "with no netmap loaded the prober must not STUN"
        );

        // A netmap with zero peers → still closed.
        let no_peers: Arc<RwLock<Option<Arc<PeerDb>>>> =
            Arc::new(RwLock::new(Some(Arc::new(PeerDb::default()))));
        assert!(
            !stun_probe_should_run(&no_peers),
            "an empty peer set must not STUN (Go's len(peerSet)==0 stop)"
        );

        // One peer present → open.
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
        assert!(
            stun_probe_should_run(&with_peer),
            "with a peer present the prober resumes STUN"
        );
    }

    /// After a rebind that bound nothing, an on-demand sweep (a minor link change's `ReStun`) must
    /// skip instead of waiting in the actor handler for a socket, which would block the next rebind.
    #[test]
    fn on_demand_stun_sweep_skips_without_a_bound_socket() {
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
        assert!(stun_sweep_should_run(true, &with_peer));
        assert!(!stun_sweep_should_run(false, &with_peer));
        let empty: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
        assert!(!stun_sweep_should_run(true, &empty));
    }

    /// `re_stun` (Go `Conn.ReSTUN`) is the STUN sweep WITHOUT a rebind: its body is exactly the
    /// shared [`DirectManager::stun_sweep_once`] gate — skip while there are no peers (Go's
    /// `len(peerSet)==0` stop), otherwise fetch the v4 STUN servers and probe each. This pins the two
    /// gate decisions `re_stun` makes (the peer-presence gate it shares with the periodic prober, and
    /// the empty-server-list no-op), independent of the actor machinery — the same way the periodic
    /// prober's per-tick fan-out is pinned by [`probe_stun_servers_once_*`]. The inert (no-socket,
    /// DERP-only) path is the `self.sock.is_none()` early-return, structurally identical to
    /// [`DirectManager::rebind`]'s inert no-op.
    #[tokio::test]
    async fn re_stun_sweep_gate_matches_periodic_prober() {
        // No peers (and no netmap) → the sweep is gated closed, so re_stun probes nothing.
        let no_peers: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
        assert!(
            !stun_probe_should_run(&no_peers),
            "re_stun must skip the sweep with no peers, like the periodic prober"
        );

        // With a peer present the gate opens; an empty derp v4-STUN list is then a clean no-op
        // (probing must never require a STUN server — pong-harvest backstops it).
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
        assert!(
            stun_probe_should_run(&with_peer),
            "re_stun sweeps once a peer is present"
        );
        let sock = Arc::new(
            MagicSock::bind(
                BIND_ADDR.parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        // Empty server list (what an unavailable/stale derp map yields) → no sends, returns promptly.
        probe_stun_servers_once(&sock, &[], &Mutex::new(0)).await;
    }

    /// The datapath idle stop condition — Go magicsock's `idleFor > sessionActiveTimeout` arm of
    /// `shouldDoPeriodicReSTUNLocked`, whose `idleFunc` is the TUN device's `IdleDuration`.
    ///
    /// A node with peers but no traffic must fall quiet 45s after the last datapath send instead of
    /// STUNning the derp map's STUN servers every ~23s forever; that is the same "steady STUN with no
    /// peer traffic" fingerprint the peer-count arm exists to avoid. The clock is backdated rather
    /// than slept through, so this pins the threshold and not the scheduler.
    #[test]
    fn periodic_stun_stops_when_the_datapath_has_been_idle_past_the_session_timeout() {
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
        // Control has not set `debug-always-stun`: the idle stop applies.
        let no_override = AtomicBool::new(false);

        // A datapath that just sent → well inside the window, so the sweep runs.
        let busy = DatapathActivity::new();
        assert!(
            should_do_periodic_restun(&with_peer, &busy, &no_override),
            "an active datapath with a peer must keep STUNning"
        );

        // Idle for less than the timeout → still running (the arm is `>`, not `>=`, and 45s is
        // deliberately longer than the ~20-26s sweep cadence).
        let nearly_idle =
            DatapathActivity::idle_for(SESSION_ACTIVE_TIMEOUT - Duration::from_secs(5));
        assert!(
            should_do_periodic_restun(&with_peer, &nearly_idle, &no_override),
            "idle for under sessionActiveTimeout must not stop the sweep"
        );

        // Idle past the timeout → stopped.
        let idle = DatapathActivity::idle_for(SESSION_ACTIVE_TIMEOUT + Duration::from_secs(1));
        assert!(
            !should_do_periodic_restun(&with_peer, &idle, &no_override),
            "a datapath idle past sessionActiveTimeout must stop the periodic sweep"
        );

        // The on-demand sweeps (`re_stun`, `rebind_and_reprobe`) are NOT idle-gated: Go gates only
        // `periodicReSTUN`, so an explicit re-probe after a link change still runs on a quiet node.
        assert!(
            stun_probe_should_run(&with_peer),
            "the on-demand sweep gate must ignore idleness, as Go's Conn.ReSTUN does"
        );
    }

    /// The idle stop's one override — control's `debug-always-stun` node attribute (Go
    /// `controlknobs.Knobs.ForceBackgroundSTUN`). It is what lets control ask for the pre-idle-stop
    /// behaviour back, and it overrides the idle arm ONLY: a peerless node stays quiet with the
    /// attribute set, because Go's peer-count arm returns before the idle arm is reached.
    #[test]
    fn debug_always_stun_overrides_the_idle_stop_and_nothing_else() {
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
        let idle = DatapathActivity::idle_for(SESSION_ACTIVE_TIMEOUT + Duration::from_secs(1));

        let forced = AtomicBool::new(true);
        assert!(
            should_do_periodic_restun(&with_peer, &idle, &forced),
            "debug-always-stun must keep the sweep running on an idle datapath"
        );

        // Same attribute, no peers: still quiet. The override must not resurrect the peer-count arm.
        let no_peers: Arc<RwLock<Option<Arc<PeerDb>>>> = Default::default();
        assert!(
            !should_do_periodic_restun(&no_peers, &idle, &forced),
            "debug-always-stun must not make a peerless node STUN"
        );
    }

    /// The attribute reaches the gate the way control sends it: as a key on the **self** node's cap
    /// map. This pins the wire key (`debug-always-stun`) end-to-end through the accessor the direct
    /// manager reads, so a typo in the literal can't silently disable control's only override.
    #[test]
    fn the_override_is_read_off_the_self_nodes_cap_map() {
        let mut self_node = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );
        assert!(
            !self_node.force_background_stun(),
            "a self node without the attribute leaves the idle stop in force"
        );
        self_node
            .cap_map
            .insert("debug-always-stun".to_string(), vec![]);
        assert!(
            self_node.force_background_stun(),
            "the debug-always-stun cap-map key is what turns the override on"
        );
    }

    /// Traffic resuming re-opens the gate immediately, with no netmap change and no waiting for
    /// control — the property that keeps the idle stop from costing connectivity. The reset goes
    /// through the production seam ([`OverlayToDataplane::try_send`], which records activity on
    /// admission exactly as `send_async` does for the netstack, TUN and forwarder pumps), not
    /// through a test-only poke.
    #[test]
    fn traffic_resuming_restarts_the_sweep_without_a_netmap_change() {
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let with_peer = db_with(node_with_keys(disco, node_key, "n1"));
        let no_override = AtomicBool::new(false);

        let activity = DatapathActivity::idle_for(SESSION_ACTIVE_TIMEOUT + Duration::from_secs(1));
        assert!(
            !should_do_periodic_restun(&with_peer, &activity, &no_override),
            "precondition: the idle datapath has stopped the sweep"
        );

        // One packet out of the datapath, through the real overlay->dataplane send. `_down` is held
        // so the channel stays open and the send actually succeeds.
        let (up, _down) = crate::dataplane::OverlayToDataplane::for_test(activity.clone());
        up.try_send(vec![ts_packet::PacketMut::from(vec![0u8; 20])])
            .expect("the dataplane receiver is still alive and has room");

        assert!(
            should_do_periodic_restun(&with_peer, &activity, &no_override),
            "the sweep must resume on the next tick after traffic returns, with the same netmap"
        );
    }

    /// The periodic STUN delay is a uniform random value in `[20s, 26s)`, matching Go magicsock's
    /// `RandomDurationBetween(20s, 26s)` re-arm — never a fixed 30s beat, and always strictly under
    /// the ~30s UDP-NAT-timeout ceiling. Sampling many draws pins both the bounds and that the value
    /// actually varies (jitter), so a regression to a constant interval is caught.
    #[test]
    fn stun_probe_delay_is_jittered_within_go_bounds() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let d = stun_probe_delay();
            assert!(
                d >= STUN_PROBE_INTERVAL_MIN && d < STUN_PROBE_INTERVAL_MAX,
                "delay {d:?} out of [20s, 26s)"
            );
            assert!(
                d < Duration::from_secs(30),
                "delay {d:?} must stay under the 30s UDP-NAT-timeout ceiling"
            );
            seen.insert(d);
        }
        // 1000 draws across a 6s (≈6e9 ns) range must yield many distinct values — a fixed-interval
        // regression would collapse this to 1.
        assert!(
            seen.len() > 100,
            "expected jittered delays, got only {} distinct value(s)",
            seen.len()
        );
    }

    /// Build a peer db from nodes.
    fn db_of(nodes: impl IntoIterator<Item = Node>) -> PeerDb {
        let mut db = PeerDb::default();
        for node in nodes {
            db.upsert(&node);
        }
        db
    }

    /// Two peers that share a node key each keep their own disco key. Republishing them unchanged
    /// is no rotation, whichever was installed first, and a rotation of either is reported once,
    /// for that peer alone.
    #[test]
    fn a_node_key_two_peers_share_is_no_disco_key_rotation() {
        let node_key = NodePrivateKey::random().public_key();
        let row = |id: i64, disco: DiscoPublicKey| {
            let address = format!("192.0.2.{id}/32")
                .parse::<ipnet::Ipv4Net>()
                .unwrap();
            let address6 = format!("2001:db8::{id}/128")
                .parse::<ipnet::Ipv6Net>()
                .unwrap();
            Node {
                id,
                addresses: vec![address.into(), address6.into()],
                tailnet_address: TailnetAddress {
                    ipv4: address,
                    ipv6: address6,
                },
                ..node_with_keys(disco, node_key, &format!("n{id}"))
            }
        };
        let (high, low) = (
            DiscoPrivateKey::random().public_key(),
            DiscoPrivateKey::random().public_key(),
        );
        for high_first in [true, false] {
            let rows = [row(2, high), row(1, low)];
            let db = db_of(if high_first {
                rows
            } else {
                [rows[1].clone(), rows[0].clone()]
            });
            assert!(disco_key_rotations(Some(&db), &db).is_empty());

            let mut rotated = db.clone();
            let new = DiscoPrivateKey::random().public_key();
            rotated.upsert(&row(1, new));
            assert_eq!(
                disco_key_rotations(Some(&db), &rotated),
                vec![DiscoKeyRotation {
                    node_key,
                    previous: low,
                    current: new,
                }],
            );
        }
    }

    /// Two control node IDs share a node key and a disco key, with different endpoints. The
    /// magicsock gets one endpoint list for the key, the list of the row the dataplane elects,
    /// whichever row was written last. When that row expires locally (its endpoints cleared, its
    /// key broken), the list is the live row's, so the expired row cannot prune the live path.
    #[test]
    fn a_disco_key_two_rows_share_is_reconciled_once_from_the_elected_row() {
        let node_key = NodePrivateKey::random().public_key();
        let disco = DiscoPrivateKey::random().public_key();
        let endpoint =
            |id: i64| -> SocketAddr { format!("198.51.100.{id}:41641").parse().unwrap() };
        let row = |id: i64| Node {
            id,
            underlay_addresses: vec![endpoint(id)],
            ..node_with_keys(disco, node_key, &format!("n{id}"))
        };
        let expire = |db: &mut PeerDb, control_id: i64| {
            let (id, _) = db.get(&control_id).unwrap();
            db.update_view(id, |view| {
                view.expired = true;
                view.node_key = ts_keys::node_public_with_bad_old_prefix(view.node_key);
                view.underlay_addresses.clear();
            });
        };
        let list = |db: &PeerDb| -> Vec<(DiscoPublicKey, Vec<SocketAddr>)> {
            let endpoints = netmap_endpoints(db);
            endpoints
                .into_iter()
                .map(|(d, e)| (d, e.to_vec()))
                .collect()
        };
        for high_first in [true, false] {
            let mut db = db_of(if high_first {
                [row(2), row(1)]
            } else {
                [row(1), row(2)]
            });
            assert_eq!(list(&db), vec![(disco, vec![endpoint(2)])], "{high_first}");

            expire(&mut db, 2);
            assert_eq!(list(&db), vec![(disco, vec![endpoint(1)])], "{high_first}");
        }
    }

    /// Two peers hold one disco key as their active key, and only one of them rotates. The other
    /// still uses the old key, so the old key's path state stays with it: no rotation moves it.
    #[test]
    fn a_disco_key_another_peer_still_uses_is_not_moved() {
        let shared = DiscoPrivateKey::random().public_key();
        let row = |id: i64, disco: DiscoPublicKey| {
            let address = format!("192.0.2.{id}/32")
                .parse::<ipnet::Ipv4Net>()
                .unwrap();
            let address6 = format!("2001:db8::{id}/128")
                .parse::<ipnet::Ipv6Net>()
                .unwrap();
            Node {
                id,
                addresses: vec![address.into(), address6.into()],
                tailnet_address: TailnetAddress {
                    ipv4: address,
                    ipv6: address6,
                },
                ..node_with_keys(
                    disco,
                    NodePrivateKey::random().public_key(),
                    &format!("n{id}"),
                )
            }
        };
        let (a, b) = (row(1, shared), row(2, shared));
        let before = db_of([a.clone(), b]);
        let mut after = before.clone();
        after.upsert(&Node {
            disco_key: Some(DiscoPrivateKey::random().public_key()),
            ..a
        });
        assert!(disco_key_rotations(Some(&before), &after).is_empty());
    }

    /// The signal the disco-path invalidation hangs off: a peer that kept its node key but is now
    /// published under a different disco key has rotated, and its trusted direct path is no longer
    /// backed by anything the peer signs today.
    #[test]
    fn disco_key_rotation_is_detected_across_snapshots() {
        let node_key = NodePrivateKey::random().public_key();
        let old = DiscoPrivateKey::random().public_key();
        let new = DiscoPrivateKey::random().public_key();

        let before = db_of([node_with_keys(old, node_key, "n1")]);
        let after = db_of([node_with_keys(new, node_key, "n1")]);

        assert_eq!(
            disco_key_rotations(Some(&before), &after),
            vec![DiscoKeyRotation {
                node_key,
                previous: old,
                current: new,
            }],
        );

        // Republishing the same snapshot is not a rotation — the reconcile below it runs on every
        // peer state update, so a false positive would drop a healthy path's trust every time.
        assert!(disco_key_rotations(Some(&after), &after).is_empty());
    }

    /// The three non-rotations, each of which would cost a working path if it were treated as one:
    /// a peer that has no previous snapshot, one acquiring its first disco key, and one that rotated
    /// its NODE key (a fresh endpoint upstream, with no path state to carry across).
    #[test]
    fn disco_key_rotations_ignores_non_rotations() {
        let node_key = NodePrivateKey::random().public_key();
        let disco = DiscoPrivateKey::random().public_key();
        let with_key = node_with_keys(disco, node_key, "n1");
        let without_key = Node {
            disco_key: None,
            ..with_key.clone()
        };

        assert!(
            disco_key_rotations(None, &db_of([with_key.clone()])).is_empty(),
            "the first snapshot has nothing to diff against"
        );
        assert!(
            disco_key_rotations(
                Some(&db_of([without_key.clone()])),
                &db_of([with_key.clone()])
            )
            .is_empty(),
            "acquiring a first disco key is not a rotation"
        );
        assert!(
            disco_key_rotations(Some(&db_of([with_key.clone()])), &db_of([without_key])).is_empty(),
            "losing the disco key leaves nothing to carry over"
        );

        let rekeyed = Node {
            node_key: NodePrivateKey::random().public_key(),
            disco_key: Some(DiscoPrivateKey::random().public_key()),
            ..with_key.clone()
        };
        assert!(
            disco_key_rotations(Some(&db_of([with_key])), &db_of([rekeyed])).is_empty(),
            "a node-key rotation is a new endpoint, not a disco-key change on the old one"
        );
    }

    /// Only the peer that rotated is reported: an unrelated peer's confirmed path must not lose its
    /// trust because someone else changed keys.
    #[test]
    fn disco_key_rotations_reports_only_the_peer_that_rotated() {
        let rotator = NodePrivateKey::random().public_key();
        let steady = NodePrivateKey::random().public_key();
        let old = DiscoPrivateKey::random().public_key();
        let new = DiscoPrivateKey::random().public_key();
        let steady_disco = DiscoPrivateKey::random().public_key();

        let before = db_of([
            node_with_keys(old, rotator, "n1"),
            Node {
                id: 2,
                ..node_with_keys(steady_disco, steady, "n2")
            },
        ]);
        let after = db_of([
            node_with_keys(new, rotator, "n1"),
            Node {
                id: 2,
                ..node_with_keys(steady_disco, steady, "n2")
            },
        ]);

        assert_eq!(
            disco_key_rotations(Some(&before), &after),
            vec![DiscoKeyRotation {
                node_key: rotator,
                previous: old,
                current: new,
            }],
        );
    }

    /// A rotated peer is re-probed the moment its path is invalidated, not on the next pinger tick.
    ///
    /// `PeerPaths::invalidate_disco_path` keeps the best address but drops its trust, so the peer
    /// relays over DERP, with a copy to the retained address, until a fresh pong lands. That window
    /// is short only if the pings go out on the rotation rather than up to a `PING_INTERVAL` later.
    ///
    /// The assertion is the count of datagrams that actually left the socket, one per candidate the
    /// rotation carried onto the new key. The candidates are control-advertised (the netmap seam
    /// takes an address as given); a peer-learned loopback address would be dropped by the
    /// `is_learnable_candidate` sanitizer, which is not what this test is about.
    #[tokio::test]
    async fn a_rotated_peer_is_reprobed_immediately() {
        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .expect("the test underlay socket must bind");

        // Two candidates on loopback so the pings have somewhere real to go.
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let advertised = sink.local_addr().unwrap();
        let second = SocketAddr::new(advertised.ip(), advertised.port().wrapping_add(1).max(1));

        let old = DiscoPrivateKey::random().public_key();
        let new = DiscoPrivateKey::random().public_key();
        sock.set_netmap_endpoints(old, [advertised, second]);

        assert!(
            sock.changed_active_disco(&old, &new),
            "precondition: the rotation carried the peer's path state onto the new key"
        );

        let pinged = reprobe_rotated_peers(&sock, &[new]).await;
        assert_eq!(
            pinged, 2,
            "every candidate the rotation carried over is re-probed straight away, so the peer \
             re-confirms a direct path in one round trip instead of waiting out a pinger tick"
        );
    }

    /// The empty and unknown cases are quiet no-ops: nothing to re-probe sends nothing, and a key
    /// with no path state behind it (the peer left the netmap between the rotation and the sweep)
    /// is not an error.
    #[tokio::test]
    async fn reprobing_nothing_sends_nothing() {
        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            DiscoPrivateKey::random(),
            NodePrivateKey::random().public_key(),
        )
        .await
        .expect("the test underlay socket must bind");

        assert_eq!(reprobe_rotated_peers(&sock, &[]).await, 0);
        assert_eq!(
            reprobe_rotated_peers(&sock, &[DiscoPrivateKey::random().public_key()]).await,
            0,
            "a peer with no path state is skipped rather than failing the sweep"
        );
    }

    /// The relay a test's `CallMeMaybe`s go to: records who each one was for.
    #[derive(Clone, Default)]
    struct RecordingRelay(Arc<std::sync::Mutex<Vec<NodePublicKey>>>);

    impl RecordingRelay {
        fn sent_to(&self, node: NodePublicKey) -> usize {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|n| **n == node)
                .count()
        }
    }

    impl DiscoRelay for RecordingRelay {
        async fn region_for_node(&self, _node: NodePublicKey) -> Option<ts_derp::RegionId> {
            Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()))
        }

        async fn send_disco(&self, peer: NodePublicKey, _region: ts_derp::RegionId, _: Vec<u8>) {
            self.0.lock().unwrap().push(peer);
        }
    }

    /// A loopback magicsock that has learned a reflexive address from a loopback STUN responder,
    /// so it has something to offer in a `CallMeMaybe`. Its receive loop keeps running.
    async fn sock_with_reflexive() -> Arc<MagicSock> {
        let allow_all: BindingVerifier = Arc::new(|_, _| true);
        let sock = Arc::new(
            MagicSock::bind(
                "127.0.0.1:0".parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap()
            .with_binding_verifier(allow_all),
        );
        let recv = sock.clone();
        tokio::spawn(async move { while let Ok(Some(_)) = recv.recv_data().await {} });

        let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        probe_stun_servers_once(&sock, &[stun.local_addr().unwrap()], &Mutex::new(0)).await;
        let mut request = [0u8; 64];
        let (_, from) = tokio::time::timeout(Duration::from_secs(2), stun.recv_from(&mut request))
            .await
            .expect("a STUN binding request")
            .unwrap();

        // A Binding Success Response for that transaction with an IPv4 XOR-MAPPED-ADDRESS of
        // 192.0.2.10:41641 (RFC 5389 §15.2: port and address XORed with the magic cookie).
        const COOKIE: u32 = 0x2112_A442;
        let mut response = Vec::new();
        response.extend_from_slice(&0x0101u16.to_be_bytes());
        response.extend_from_slice(&12u16.to_be_bytes());
        response.extend_from_slice(&COOKIE.to_be_bytes());
        response.extend_from_slice(&request[8..20]);
        response.extend_from_slice(&0x0020u16.to_be_bytes());
        response.extend_from_slice(&8u16.to_be_bytes());
        response.extend_from_slice(&[0x00, 0x01]);
        response.extend_from_slice(&(41641u16 ^ (COOKIE >> 16) as u16).to_be_bytes());
        response
            .extend_from_slice(&(u32::from(Ipv4Addr::new(192, 0, 2, 10)) ^ COOKIE).to_be_bytes());
        stun.send_to(&response, from).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while sock.self_endpoints_with_stun().1.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the STUN response taught us a reflexive address");
        sock
    }

    /// A loopback sink for one peer's pings, read without the tokio reactor so a paused clock
    /// cannot hide a datagram that has already arrived.
    fn ping_sink() -> std::net::UdpSocket {
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // A hang guard: `drain` always has something to read.
        sink.set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        sink
    }

    /// How many datagrams were sent to `sink` since it was last drained.
    ///
    /// macOS delivers a loopback datagram some microseconds after the send returns, so a sink that
    /// looks empty can still have one on the way. They arrive in the order they were sent, so the
    /// marker that the sink sends to itself comes last.
    fn drain(sink: &std::net::UdpSocket) -> usize {
        const MARKER: &[u8] = b"end of what was sent";
        sink.send_to(MARKER, sink.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 2048];
        let mut n = 0;
        while sink.recv(&mut buf).map(|len| &buf[..len]).unwrap() != MARKER {
            n += 1;
        }
        n
    }

    /// Go `endpoint.heartbeat` runs only while a session is active (`sessionActiveTimeout`, 45s),
    /// and `CallMeMaybe` is only sent from the discovery it drives. A peer we exchange no traffic
    /// with is never pinged and never sent a `CallMeMaybe`; one whose traffic stopped gets neither
    /// once its 45s are up. Before this, both went on every few seconds for the life of the node.
    #[tokio::test]
    async fn an_idle_peer_gets_no_pings_and_no_call_me_maybe() {
        let sock = sock_with_reflexive().await;
        tokio::time::pause();

        let (idle_sink, quiet_sink) = (ping_sink(), ping_sink());
        let (idle_disco, quiet_disco) = (
            DiscoPrivateKey::random().public_key(),
            DiscoPrivateKey::random().public_key(),
        );
        let (idle_node, quiet_node) = (
            NodePrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
        );
        sock.set_netmap_endpoints(idle_disco, [idle_sink.local_addr().unwrap()]);
        sock.set_netmap_endpoints(quiet_disco, [quiet_sink.local_addr().unwrap()]);
        let db = db_of([
            node_with_keys(idle_disco, idle_node, "idle"),
            Node {
                id: 2,
                ..node_with_keys(quiet_disco, quiet_node, "quiet")
            },
        ]);
        assert_eq!(db.peers().len(), 2, "both peers are installed");
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));

        // The quiet peer had traffic just now; the idle one never has.
        sock.note_peer_activity(&quiet_disco, discovery_now());

        let relay = RecordingRelay::default();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let (discovering_tx, discovering) = tokio::sync::mpsc::channel(CALL_ME_MAYBE_QUEUE);
        let pinger = tokio::spawn(run_pinger(sock.clone(), discovering_tx, stopped.clone()));
        let cmm = tokio::spawn(run_call_me_maybe(
            sock.clone(),
            peer_db,
            relay.clone(),
            discovering,
            stopped,
        ));

        // The quiet peer's session, and a little more.
        tokio::time::sleep(ts_magicsock::SESSION_ACTIVE_TIMEOUT + Duration::from_secs(5)).await;
        assert!(drain(&quiet_sink) > 0, "an active peer is pinged");
        let quiet_cmm = relay.sent_to(quiet_node);
        assert!(quiet_cmm > 0, "an active peer is sent a CallMeMaybe");

        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(
            drain(&quiet_sink),
            0,
            "no pings once the session has been idle for SESSION_ACTIVE_TIMEOUT"
        );
        assert_eq!(
            relay.sent_to(quiet_node),
            quiet_cmm,
            "no CallMeMaybe once the session has been idle for SESSION_ACTIVE_TIMEOUT"
        );
        assert_eq!(
            drain(&idle_sink),
            0,
            "a peer with no traffic is never pinged"
        );
        assert_eq!(
            relay.sent_to(idle_node),
            0,
            "a peer with no traffic is never sent a CallMeMaybe"
        );

        stop.send(true).unwrap();
        pinger.await.unwrap();
        cmm.await.unwrap();
    }

    /// A `CallMeMaybe` goes with the discovery pings and nothing else (Go `sendDiscoPingsLocked`,
    /// `endpoint.go:1428-1464`): each time an unreachable peer's candidates are pinged again, never
    /// to an active peer with no candidate to ping, and also from a node that has learned no
    /// reflexive address.
    #[tokio::test]
    async fn call_me_maybe_goes_with_the_discovery_pings() {
        let sock = Arc::new(
            MagicSock::bind(
                "127.0.0.1:0".parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        tokio::time::pause();
        let sink = ping_sink();
        let (pinged, unknown) = (
            DiscoPrivateKey::random().public_key(),
            DiscoPrivateKey::random().public_key(),
        );
        let (pinged_node, unknown_node) = (
            NodePrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
        );
        sock.set_netmap_endpoints(pinged, [sink.local_addr().unwrap()]);
        let db = db_of([
            node_with_keys(pinged, pinged_node, "pinged"),
            Node {
                id: 2,
                ..node_with_keys(unknown, unknown_node, "unknown")
            },
        ]);
        for disco in [pinged, unknown] {
            sock.note_peer_activity(&disco, discovery_now());
        }

        let relay = RecordingRelay::default();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let (discovering_tx, discovering) = tokio::sync::mpsc::channel(CALL_ME_MAYBE_QUEUE);
        let pinger = tokio::spawn(run_pinger(sock.clone(), discovering_tx, stopped.clone()));
        let cmm = tokio::spawn(run_call_me_maybe(
            sock.clone(),
            Arc::new(RwLock::new(Some(Arc::new(db)))),
            relay.clone(),
            discovering,
            stopped,
        ));
        tokio::time::sleep(Duration::from_secs(31)).await;

        let pings = drain(&sink);
        assert_eq!(pings, 6, "one every third 2 s tick, past the 5 s floor");
        assert_eq!(relay.sent_to(pinged_node), pings);
        assert_eq!(relay.sent_to(unknown_node), 0, "nothing was pinged");

        stop.send(true).unwrap();
        pinger.await.unwrap();
        cmm.await.unwrap();
    }

    /// The pings of a rebind start a discovery round like any other, so their peers get a
    /// `CallMeMaybe` with them (`endpoint.go:1428-1464`). The periodic pinger could send none for
    /// another 5 s, because those pings are too recent to repeat.
    #[tokio::test]
    async fn a_rebind_sends_call_me_maybe_with_its_pings() {
        use kameo::actor::Spawn as _;
        let env = crate::peer_tracker::tka_tests::test_env();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
        let sock = sock_with_reflexive().await;
        let (sink, idle_sink) = (ping_sink(), ping_sink());
        let (active, idle) = (
            DiscoPrivateKey::random().public_key(),
            DiscoPrivateKey::random().public_key(),
        );
        sock.set_netmap_endpoints(active, [sink.local_addr().unwrap()]);
        sock.set_netmap_endpoints(idle, [idle_sink.local_addr().unwrap()]);
        sock.note_peer_activity(&active, discovery_now());

        let (discovering_tx, mut discovering) = tokio::sync::mpsc::channel(CALL_ME_MAYBE_QUEUE);
        let manager = DirectManager {
            sock: Some(sock),
            transport_id: None,
            untrusted_transport_id: None,
            peer_db: Arc::default(),
            multiderp,
            stun_cursor: Arc::default(),
            force_background_stun: Arc::default(),
            preferred_port: 0,
            peer_activity: env.peer_activity.clone(),
            #[cfg(feature = "portmapper")]
            portmap: None,
            #[cfg(any(feature = "network-monitor", feature = "tun"))]
            network_monitor: false,
            discovering: Some(discovering_tx),
            relay_self: tokio::sync::watch::Sender::new(None),
            relay_server: Arc::new(Mutex::new(relay_server::RelayServerController::new(
                env.relay_server_port,
                env.relay_server_static_endpoints.clone(),
                env.enable_ipv6,
                env.relay_server_running.clone(),
            ))),
            shutdown: env.shutdown.clone(),
            env,
            network_up: true,
            last_derp_error_measure: None,
            tasks: JoinSet::new(),
        };
        manager.rebind_and_reprobe().await.unwrap();
        assert_eq!(discovering.try_recv(), Ok(vec![active]));
        assert!(discovering.try_recv().is_err(), "one round");
    }

    /// A map update with `self_node`, or with none.
    fn self_update(self_node: Option<&ts_control::Node>) -> Arc<ts_control::StateUpdate> {
        let map = ts_control::FoldedMap {
            self_node: self_node.cloned().map(Arc::new),
            ..Default::default()
        };
        Arc::new(map.state_update())
    }

    /// `randomize-client-port` puts a random port in place of the configured one while it is on
    /// (Go `wgengine/userspace.go:840-843,891`). A map that changes nothing, or that has no self
    /// node, leaves the socket alone.
    #[tokio::test]
    async fn randomize_client_port_moves_the_socket_off_the_fixed_port_and_back() {
        use kameo::actor::Spawn as _;
        let (mut env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let fixed = ts_test_util::quiet_udp_port();
        env.wireguard_listen_port = Some(fixed);
        let dataplane = DataplaneActor::spawn(env.clone());
        let (_home, home_rx) = tokio::sync::watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane, multiderp));
        let sock = direct.ask(SockHandle).await.unwrap().expect("bound");
        // The firewall hears of the same port.
        let port = || {
            let addr = sock.local_addr().unwrap();
            assert_eq!(*env.underlay_addr.borrow(), Some(addr));
            addr.port()
        };
        assert_eq!(port(), fixed);

        let plain = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );
        let mut random = plain.clone();
        random
            .cap_map
            .insert("randomize-client-port".to_string(), Vec::new());

        direct.ask(self_update(Some(&random))).await.unwrap();
        let moved = port();
        assert_ne!(moved, fixed);
        for same in [None, Some(&random)] {
            direct.ask(self_update(same)).await.unwrap();
            assert_eq!(port(), moved);
        }
        direct.ask(Rebind).await.unwrap();
        assert_eq!(port(), moved, "a rebind keeps the random port");

        direct.ask(self_update(Some(&plain))).await.unwrap();
        assert_eq!(port(), fixed);
    }

    /// A node on a new port learns at once what address it has now: the change runs the checks of
    /// [`rebind_and_reprobe`](DirectManager::rebind_and_reprobe), and the STUN request comes from
    /// the new port.
    #[tokio::test]
    async fn a_changed_client_port_is_looked_up_at_once() {
        let (mut env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        env.wireguard_listen_port = Some(ts_test_util::quiet_udp_port());
        let stun = ping_sink();
        let (direct, _multiderp) = manager_with_peer(&env, &stun, 1).await;
        let sock = direct.ask(SockHandle).await.unwrap().expect("bound");
        let mut node = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );
        node.cap_map
            .insert("randomize-client-port".to_string(), Vec::new());
        direct.ask(self_update(Some(&node))).await.unwrap();

        let moved = sock.local_addr().unwrap().port();
        assert_ne!(Some(moved), env.wireguard_listen_port);
        // The requests have been sent by now. The first periodic one comes after 20 s.
        stun.set_nonblocking(false).unwrap();
        stun.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        while stun.recv_from(&mut [0; 2048]).unwrap().1.port() != moved {}
    }

    /// Without a configured port the socket is on a random one already.
    #[tokio::test]
    async fn randomize_client_port_without_a_fixed_port_changes_nothing() {
        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let stun = ping_sink();
        let (direct, _multiderp) = manager_with_peer(&env, &stun, 1).await;
        let sock = direct.ask(SockHandle).await.unwrap().expect("bound");
        let before = sock.local_addr().unwrap();
        let mut node = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );
        node.cap_map
            .insert("randomize-client-port".to_string(), Vec::new());
        direct.ask(self_update(Some(&node))).await.unwrap();
        assert_eq!(sock.local_addr().unwrap(), before);
    }

    /// `debug-disable-upnp` turns the port mapper's UPnP off, and its withdrawal turns it on again
    /// (Go `Knobs.DisableUPnP`). The mapper hears of changes only.
    #[cfg(feature = "portmapper")]
    #[tokio::test]
    async fn disable_upnp_reaches_the_port_mapper_live() {
        use kameo::actor::Spawn as _;

        use crate::portmap::tests::{Counting, harness_client};

        let (_router, client, _lookup, _clock) = harness_client(Default::default(), true).await;
        let mapper = Arc::new(Counting::new(Arc::new(client)));
        let (mut env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        env.port_mapper = Some(crate::env::PortMapperSettings {
            options: Default::default(),
            factory: Some(Arc::new({
                let mapper = mapper.clone();
                move || mapper.clone() as Arc<dyn ts_portmapper::PortMapper>
            })),
        });
        let dataplane = DataplaneActor::spawn(env.clone());
        let (_home, home_rx) = tokio::sync::watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env, dataplane, multiderp));

        let plain = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "self",
        );
        let mut off = plain.clone();
        off.cap_map
            .insert("debug-disable-upnp".to_string(), Vec::new());
        for (node, heard) in [
            (Some(&plain), &[][..]),
            (Some(&off), &[false]),
            (Some(&off), &[false]),
            (None, &[false]),
            (Some(&plain), &[false, true]),
        ] {
            direct.ask(self_update(node)).await.unwrap();
            assert_eq!(mapper.upnp_calls(), heard);
        }
    }

    /// A map update with one DERP region: `n` nodes whose STUN server is `stun`.
    fn stun_map(stun: &std::net::UdpSocket, n: usize) -> Arc<ts_control::StateUpdate> {
        let port = stun.local_addr().unwrap().port();
        let nodes = (0..n).map(|i| {
            format!(
                r#"{{"Name": "7n{i}", "RegionID": 7, "HostName": "derp.example.com",
                "IPv4": "127.0.0.1", "IPv6": "none", "STUNPort": {port}}}"#
            )
        });
        let nodes = nodes.collect::<Vec<_>>().join(",");
        let map = format!(
            r#"{{"DERPMap": {{"Regions": {{"7": {{"RegionID": 7, "RegionCode": "r",
            "RegionName": "R", "Nodes": [{nodes}]}}}}}}}}"#
        );
        let map = ts_control::FoldedMap::default().with_response(map.as_bytes());
        Arc::new(map.expect("a map").state_update())
    }

    /// A direct manager with one peer, which has just asked the `n` STUN servers of its map, all at
    /// `stun`.
    async fn manager_with_peer(
        env: &Env,
        stun: &std::net::UdpSocket,
        n: usize,
    ) -> (ActorRef<DirectManager>, ActorRef<Multiderp>) {
        use kameo::actor::Spawn as _;
        let dataplane = DataplaneActor::spawn(env.clone());
        let (_home, home_rx) = tokio::sync::watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        multiderp.ask(stun_map(stun, n)).await.unwrap();
        let direct = DirectManager::spawn((env.clone(), dataplane, multiderp.clone()));
        let peer = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "peer",
        );
        let peers = Arc::new(PeerState {
            deletions: HashSet::new(),
            upserts: HashSet::new(),
            peers: Arc::new(db_of([peer])),
            silent_disco: false,
            withdrawn: false,
            self_key: None,
            map: None,
        });
        direct.ask(peers).await.unwrap();
        assert!(drain(stun) > 0, "the first peer starts a sweep");
        (direct, multiderp)
    }

    /// Wait for a STUN request at `stun`. The first periodic one comes after 20 s at the earliest.
    async fn asked_at_once(stun: &std::net::UdpSocket) {
        let asked = async {
            while drain(stun) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let in_time = tokio::time::timeout(Duration::from_secs(10), asked).await;
        in_time.expect("a STUN request before the first periodic one");
    }

    /// While the network is down, no trigger asks a STUN server or expires a known address (Go
    /// v1.106.0 `wgengine/magicsock/magicsock.go:1046-1053`). When it is back, the node asks the
    /// servers of the DERP map it has by then.
    #[tokio::test]
    async fn a_lost_network_stops_stun_and_keeps_the_known_address() {
        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let health = crate::health::HealthTracker::new();
        let (old, new) = (ping_sink(), ping_sink());
        let (direct, multiderp) = manager_with_peer(&env, &old, 1).await;
        let sock = direct.ask(SockHandle).await.unwrap().expect("bound");
        let known: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        sock.note_expiring_reflexive_for_test(known);

        env.report_network(&health, false).await.unwrap();
        direct.ask(ReStun).await.unwrap();
        direct.ask(multiderp::DerpMapChanged).await.unwrap();
        let error = multiderp::DerpRecvError {
            region: ts_derp::RegionId(7.try_into().unwrap()),
        };
        direct.ask(error).await.unwrap();
        assert_eq!(drain(&old), 0, "asked without a network");
        assert!(sock.self_endpoints().iter().any(|e| e.addr == known));

        multiderp.ask(stun_map(&new, 1)).await.unwrap();
        env.report_network(&health, true).await.unwrap();
        asked_at_once(&new).await;
    }

    /// A sweep that has started asks nobody when the network goes down before it knows the servers.
    #[tokio::test]
    async fn a_sweep_stops_when_the_network_goes_down_while_it_looks_up_the_servers() {
        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let health = crate::health::HealthTracker::new();
        let stun = ping_sink();
        let (direct, multiderp) = manager_with_peer(&env, &stun, 1).await;
        let sock = direct.ask(SockHandle).await.unwrap().expect("bound");
        let known: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        sock.note_expiring_reflexive_for_test(known);
        let cursor = Mutex::default();
        // The first poll of the sweep comes first, and ends at the question to multiderp.
        let (reported, ()) = tokio::join!(
            biased;
            async {
                tokio::task::yield_now().await;
                env.report_network(&health, false).await
            },
            stun_sweep(&sock, &multiderp, &cursor, &env),
        );
        reported.unwrap();
        assert_eq!(drain(&stun), 0, "asked without a network");
        assert!(sock.self_endpoints().iter().any(|e| e.addr == known));
    }

    /// The return of the network alone starts a sweep, also when the requests sent just before the
    /// loss filled the in-flight budget and got no answer.
    #[tokio::test]
    async fn the_return_of_the_network_asks_the_stun_servers_at_once() {
        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let health = crate::health::HealthTracker::new();
        let stun = ping_sink();
        let (direct, _multiderp) = manager_with_peer(&env, &stun, 40).await;
        let sock = direct.ask(SockHandle).await.unwrap().expect("bound");
        assert_eq!(sock.stun_in_flight_remaining(), 0, "a full budget");
        for up in [false, true] {
            env.report_network(&health, up).await.unwrap();
        }
        asked_at_once(&stun).await;
    }

    /// The periodic requests stop with the network, and go on when it is back.
    #[tokio::test]
    async fn periodic_stun_waits_for_the_network() {
        use kameo::actor::Spawn as _;
        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let health = crate::health::HealthTracker::new();
        let stun = ping_sink();
        let (_home, home_rx) = tokio::sync::watch::channel(None);
        let multiderp =
            Multiderp::spawn((env.clone(), DataplaneActor::spawn(env.clone()), home_rx));
        multiderp.ask(stun_map(&stun, 1)).await.unwrap();
        let sock = sock_with_reflexive().await;
        let peer = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "peer",
        );
        env.report_network(&health, false).await.unwrap();
        tokio::time::pause();
        let prober = tokio::spawn(run_stun_prober(
            sock,
            db_with(peer),
            multiderp,
            Arc::default(),
            Arc::new(AtomicBool::new(true)),
            env.clone(),
        ));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(drain(&stun), 0, "asked without a network");
        env.report_network(&health, true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(drain(&stun) > 0, "asks again");
        prober.abort();
    }

    /// Go's `endpoint.send` starts discovery on any send without a trusted direct path, not only
    /// on the first one (`endpoint.go:1112-1200`). The pinger does not run here.
    #[tokio::test]
    async fn traffic_restarts_discovery_when_an_active_peers_path_lapsed() {
        let sock = sock_with_reflexive().await;
        tokio::time::pause();
        let sink = ping_sink();
        let addr = sink.local_addr().unwrap();
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        sock.confirm_direct_path_for_test(disco, addr);
        let mut db = PeerDb::default();
        let peer = db.upsert(&node_with_keys(disco, node_key, "peer"));
        let peer_db = RwLock::new(Some(Arc::new(db)));
        let relay = RecordingRelay::default();

        discover_path(&sock, &peer_db, &relay, peer, true).await;
        assert_eq!((drain(&sink), relay.sent_to(node_key)), (0, 0), "direct");

        sock.lapse_direct_trust_for_test(&disco);
        tokio::time::advance(Duration::from_secs(6)).await;
        for _ in 0..2 {
            discover_path(&sock, &peer_db, &relay, peer, true).await;
            assert_eq!(relay.sent_to(node_key), 1, "once per 5 s");
        }
        assert_eq!(drain(&sink), 1);

        tokio::time::advance(Duration::from_secs(5)).await;
        discover_path(&sock, &peer_db, &relay, peer, true).await;
        assert_eq!((drain(&sink), relay.sent_to(node_key)), (1, 2));
    }

    /// The first packet to an idle peer starts discovery at once, as Go's `endpoint.send` does
    /// (`sendDiscoPingsLocked(now, true)`): its candidates are pinged and it is sent a
    /// `CallMeMaybe` without waiting for the periodic pinger or `CallMeMaybe` tick. Neither loop
    /// runs here, so the packet is the only thing that can start it.
    #[tokio::test]
    async fn traffic_to_an_idle_peer_starts_discovery_at_once() {
        let sock = sock_with_reflexive().await;
        tokio::time::pause();

        let sink = ping_sink();
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        sock.set_netmap_endpoints(disco, [sink.local_addr().unwrap()]);
        let mut db = PeerDb::default();
        let peer = db.upsert(&node_with_keys(disco, node_key, "peer"));
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));

        let activity = PeerActivity::default();
        let relay = RecordingRelay::default();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let kicker = tokio::spawn(run_discovery_on_traffic(
            sock.clone(),
            peer_db,
            activity.clone(),
            relay.clone(),
            stopped,
        ));

        // The first data packet for the idle peer, taken by an underlay the way the dataplane hands
        // it over.
        let (mut from_dataplane, dataplane) = UnderlayFromDataplane::for_test(activity);
        let data = ts_packet::PacketMut::from([vec![4u8, 0, 0, 0], vec![0; 60]].concat());
        dataplane.send((peer, vec![data])).unwrap();
        assert_eq!(from_dataplane.recv().await.unwrap().0, peer);

        tokio::time::timeout(Duration::from_millis(100), async {
            while relay.sent_to(node_key) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("traffic to an idle peer must send it a CallMeMaybe at once");
        assert_eq!(relay.sent_to(node_key), 1);
        assert_eq!(
            drain(&sink),
            1,
            "traffic to an idle peer must ping its candidate at once"
        );

        stop.send(true).unwrap();
        kicker.await.unwrap();
    }

    /// An answered handshake starts one round of discovery, since the answer needs a path. It does not
    /// make the peer active, or the keepalives of an idle peer would keep the search going.
    #[tokio::test]
    async fn an_answered_handshake_starts_one_round_of_discovery() {
        let sock = sock_with_reflexive().await;
        tokio::time::pause();

        let sink = ping_sink();
        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        sock.set_netmap_endpoints(disco, [sink.local_addr().unwrap()]);
        let mut db = PeerDb::default();
        let peer = db.upsert(&node_with_keys(disco, node_key, "peer"));
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));

        let activity = PeerActivity::default();
        let relay = RecordingRelay::default();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_discovery_on_traffic(
            sock.clone(),
            peer_db,
            activity.clone(),
            relay.clone(),
            stopped,
        ));
        for _ in 0..3 {
            activity.note_answer(peer);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!((drain(&sink), relay.sent_to(node_key)), (1, 1));
        assert!(!sock.is_peer_active(&disco, discovery_now()));

        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// A peer can send a valid handshake every 20 ms and come from a new address each time. Its answers
    /// start one round of discovery in a second, and not one each.
    #[tokio::test]
    async fn many_answered_handshakes_start_one_round_in_a_second() {
        let sock = sock_with_reflexive().await;
        tokio::time::pause();

        let disco = DiscoPrivateKey::random().public_key();
        let node_key = NodePrivateKey::random().public_key();
        let mut db = PeerDb::default();
        let peer = db.upsert(&node_with_keys(disco, node_key, "peer"));
        let activity = PeerActivity::default();
        let relay = RecordingRelay::default();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_discovery_on_traffic(
            sock.clone(),
            Arc::new(RwLock::new(Some(Arc::new(db)))),
            activity.clone(),
            relay.clone(),
            stopped,
        ));
        let sinks: Vec<_> = (0..75).map(|_| ping_sink()).collect();
        for sink in &sinks {
            sock.set_netmap_endpoints(disco, [sink.local_addr().unwrap()]);
            activity.note_answer(peer);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let pings: usize = sinks.iter().map(drain).sum();
        assert_eq!((pings, relay.sent_to(node_key)), (2, 2), "in 1.5 seconds");

        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// A request the direct manager skips (an explicit rebind replaced the socket first) does not
    /// start the throttle window: the replacement socket's own first error rebinds at once. Go's
    /// throttle guards an actual rebind (`maybeRebind`, `magicsock.go:1686-1700`).
    #[tokio::test(start_paused = true)]
    async fn a_skipped_stale_rebind_does_not_throttle_the_next_one() {
        let (tx, rx) = tokio::sync::watch::channel(None);
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let (calls_tx, mut calls) = tokio::sync::mpsc::unbounded_channel::<u64>();
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let current = generation.clone();
        let task = tokio::spawn(run_error_rebind_with(
            rx,
            move |generation| current.load(std::sync::atomic::Ordering::SeqCst) != generation,
            {
                let generation = generation.clone();
                move |_reason, req_gen| {
                    let calls_tx = calls_tx.clone();
                    let generation = generation.clone();
                    async move {
                        calls_tx.send(req_gen).unwrap();
                        if req_gen == 1 {
                            // An explicit rebind won the race: the manager skips this one.
                            generation.store(2, std::sync::atomic::Ordering::SeqCst);
                            false
                        } else {
                            true
                        }
                    }
                }
            },
            stop_rx,
        ));
        tokio::task::yield_now().await;
        let req = |seq, generation| ts_magicsock::RebindRequest {
            seq,
            generation,
            reason: "broken-pipe",
        };
        tx.send_replace(Some(req(1, 1)));
        assert_eq!(calls.recv().await, Some(1));
        tx.send_replace(Some(req(2, 2)));
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(100), calls.recv())
                .await
                .ok()
                .flatten(),
            Some(2),
            "the new socket's error is not throttled by the skipped one"
        );
        task.abort();
    }

    /// Error-driven rebinds fire at t = 0 s, are throttled just under 5 s, fire again at 5 s,
    /// ignore stale socket generations, and never trigger on `EHOSTUNREACH` (Go v1.106.0
    /// `maybeRebind` / `errRebindInterval`, wgengine/magicsock/magicsock.go:1686-1700,1808).
    #[tokio::test(start_paused = true)]
    async fn error_rebind_throttles_at_5s_and_ignores_stale_generation() {
        let sock = Arc::new(
            MagicSock::bind(
                "127.0.0.1:0".parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        let peer = DiscoPrivateKey::random().public_key();
        let peer_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        sock.confirm_direct_path_for_test(peer, peer_addr);

        let (rebound_tx, mut rebound_rx) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let sock_for_loop = sock.clone();
        let rx = sock.subscribe_rebind_wanted();
        let task = tokio::spawn(run_error_rebind_with(
            rx,
            {
                let sock = sock_for_loop.clone();
                move |generation| sock.socket_replaced(generation)
            },
            move |reason, _generation| {
                let sock = sock_for_loop.clone();
                let rebound_tx = rebound_tx.clone();
                async move {
                    sock.rebind().await.unwrap();
                    let _ = rebound_tx.send(reason);
                    true
                }
            },
            stop_rx,
        ));
        // Let the loop subscribe before injecting errors.
        tokio::task::yield_now().await;

        // EHOSTUNREACH must never trigger a global socket rebind.
        sock.set_injected_write_error_for_test(Some(std::io::ErrorKind::HostUnreachable));
        assert!(sock.send_wireguard(&peer, b"wg").await.is_err());
        tokio::task::yield_now().await;
        assert!(rebound_rx.try_recv().is_err());
        assert_eq!(sock.socket_generation(), 1);

        // t = 0 s: EPERM triggers the first rebind (generation 1 -> 2).
        sock.confirm_direct_path_for_test(peer, peer_addr);
        sock.set_injected_write_error_for_test(Some(std::io::ErrorKind::PermissionDenied));
        assert!(sock.send_wireguard(&peer, b"wg").await.is_err());
        assert_eq!(rebound_rx.recv().await, Some("operation-not-permitted"));
        assert_eq!(sock.socket_generation(), 2);

        // t = 4.999 s (just under 5 s): another EPERM on generation 2 is throttled.
        tokio::time::advance(Duration::from_millis(4999)).await;
        sock.confirm_direct_path_for_test(peer, peer_addr);
        assert!(sock.send_wireguard(&peer, b"wg").await.is_err());
        tokio::task::yield_now().await;
        assert!(rebound_rx.try_recv().is_err());
        assert_eq!(sock.socket_generation(), 2);

        // t = 5.000 s: EPIPE on generation 2 triggers the second rebind (generation 2 -> 3).
        tokio::time::advance(Duration::from_millis(1)).await;
        sock.set_injected_write_error_for_test(Some(std::io::ErrorKind::BrokenPipe));
        assert!(sock.send_wireguard(&peer, b"wg").await.is_err());
        assert_eq!(rebound_rx.recv().await, Some("broken-pipe"));
        assert_eq!(sock.socket_generation(), 3);

        // Stale socket generation is ignored even after the 5 s throttle elapses.
        tokio::time::advance(Duration::from_secs(6)).await;
        let (stale_tx, stale_rx) = tokio::sync::watch::channel(None);
        let (stale_rebound_tx, mut stale_rebound_rx) =
            tokio::sync::mpsc::unbounded_channel::<&'static str>();
        let (stop2_tx, stop2_rx) = tokio::sync::watch::channel(false);
        let stale_task = tokio::spawn(run_error_rebind_with(
            stale_rx,
            |generation| generation != 2,
            move |reason, _generation| {
                let stale_rebound_tx = stale_rebound_tx.clone();
                async move {
                    let _ = stale_rebound_tx.send(reason);
                    true
                }
            },
            stop2_rx,
        ));
        tokio::task::yield_now().await;
        stale_tx.send_replace(Some(ts_magicsock::RebindRequest {
            seq: 1,
            generation: 1,
            reason: "operation-not-permitted",
        }));
        tokio::task::yield_now().await;
        assert!(stale_rebound_rx.try_recv().is_err());

        stop_tx.send(true).unwrap();
        stop2_tx.send(true).unwrap();
        task.await.unwrap();
        stale_task.await.unwrap();
    }

    struct MeasureNowTap(tokio::sync::mpsc::UnboundedSender<()>);

    impl kameo::Actor for MeasureNowTap {
        type Args = tokio::sync::mpsc::UnboundedSender<()>;
        type Error = crate::Error;
        async fn on_start(tx: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(tx))
        }
    }

    impl Message<crate::derp_latency::MeasureNow> for MeasureNowTap {
        type Reply = ();
        async fn handle(
            &mut self,
            _: crate::derp_latency::MeasureNow,
            _ctx: &mut Context<Self, Self::Reply>,
        ) {
            let _ = self.0.send(());
        }
    }

    /// Calling `Rebind` (the `Device::rebind` path) must publish `MeasureNow` on the bus so
    /// home DERP latency is re-measured after a daemon-triggered rebind.
    #[tokio::test]
    async fn rebind_publishes_measure_now_on_bus() {
        use kameo::actor::Spawn as _;
        tokio::time::pause();
        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let dataplane = DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane, multiderp));

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let tap = MeasureNowTap::spawn(tx);
        env.subscribe::<crate::derp_latency::MeasureNow>(&tap)
            .await
            .unwrap();

        direct.ask(Rebind).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("Rebind must publish MeasureNow on the bus")
            .expect("tap channel open");

        shutdown_tx.send(true).unwrap();
    }

    /// `DerpRecvError` must publish a coalesced `MeasureNow` on the bus, and the periodic
    /// `run_stun_prober` loop must also publish `MeasureNow` while peers are active and the
    /// network is up.
    #[tokio::test]
    async fn derp_recv_error_and_periodic_prober_publish_measure_now() {
        use kameo::actor::Spawn as _;
        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let dataplane = DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane, multiderp.clone()));

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let tap = MeasureNowTap::spawn(tx);
        env.subscribe::<crate::derp_latency::MeasureNow>(&tap)
            .await
            .unwrap();

        tokio::time::pause();
        let rid = ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap());
        direct
            .ask(multiderp::DerpRecvError { region: rid })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("first DerpRecvError must publish MeasureNow")
            .expect("tap open");

        // A second error within the coalescing window must not emit a duplicate MeasureNow.
        direct
            .ask(multiderp::DerpRecvError { region: rid })
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            rx.try_recv().is_err(),
            "burst DerpRecvError must be coalesced"
        );

        // After the coalescing window elapses, another DerpRecvError publishes MeasureNow again.
        tokio::time::advance(Duration::from_secs(6)).await;
        direct
            .ask(multiderp::DerpRecvError { region: rid })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("DerpRecvError after coalescing window must publish MeasureNow")
            .expect("tap open");

        // Periodic prober publishes MeasureNow when peers are active and network is up.
        let sock = Arc::new(
            MagicSock::bind(
                "127.0.0.1:0".parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        let peer = node_with_keys(
            DiscoPrivateKey::random().public_key(),
            NodePrivateKey::random().public_key(),
            "peer",
        );
        let prober = tokio::spawn(run_stun_prober(
            sock,
            db_with(peer),
            multiderp,
            Arc::default(),
            Arc::new(AtomicBool::new(true)),
            env.clone(),
        ));
        tokio::time::sleep(Duration::from_secs(30)).await;
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("periodic prober must publish MeasureNow while peers are active")
            .expect("tap open");

        shutdown_tx.send(true).unwrap();
        prober.await.unwrap();
    }

    /// Returning from network-down (`LinkState { up: true }`) must publish `MeasureNow` on the
    /// bus, while going down or receiving a duplicate `up: true` must not.
    #[tokio::test]
    async fn link_state_up_publishes_measure_now() {
        use kameo::actor::Spawn as _;
        let (env, _shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let dataplane = DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = tokio::sync::watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane, multiderp));

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let tap = MeasureNowTap::spawn(tx);
        env.subscribe::<crate::derp_latency::MeasureNow>(&tap)
            .await
            .unwrap();

        // Going down must not publish MeasureNow.
        direct
            .ask(crate::control_runner::LinkState { up: false })
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            rx.try_recv().is_err(),
            "link down must not publish MeasureNow"
        );

        // Coming back up must publish MeasureNow.
        direct
            .ask(crate::control_runner::LinkState { up: true })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("link up after down must publish MeasureNow")
            .expect("tap open");

        // Duplicate up must not publish a second MeasureNow.
        direct
            .ask(crate::control_runner::LinkState { up: true })
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            rx.try_recv().is_err(),
            "duplicate link up must not publish MeasureNow"
        );
    }
}

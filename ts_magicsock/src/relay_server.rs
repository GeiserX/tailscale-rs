//! UDP peer-relay server (Go `net/udprelay/server.go`, `net/udprelay/endpoint`,
//! `net/udprelay/status`).
//!
//! A node configured with a relay server port can relay Geneve-encapsulated disco and WireGuard
//! UDP datagrams between two tailnet peers behind hard NATs.
//!
//! # Security properties (untrusted open-internet ingress)
//!
//! This server binds a public UDP port and receives arbitrary datagrams from the open internet:
//!
//! - **Zero panics**: every packet is bounds-checked and parsed fallibly; truncated, malformed, or
//!   unexpected frames are silently dropped.
//! - **Bounded memory**: concurrent endpoints are capped globally by
//!   [`RelayServerConfig::max_endpoints`] (default [`DEFAULT_MAX_ENDPOINTS`]) and per requesting
//!   node key by [`RelayServerConfig::max_endpoints_per_peer`] (default
//!   [`DEFAULT_MAX_ENDPOINTS_PER_PEER`]), expired endpoints are reclaimed by periodic garbage
//!   collection, and each socket reader reuses one fixed 64 KiB receive buffer with zero per-packet
//!   heap allocation on the data-forwarding path.
//! - **No X25519 DoS or lock contention on junk control packets**: both clients' X25519 shared
//!   secrets ([`DiscoShared`]) are precomputed once at allocation time. On a control packet, the
//!   unauthenticated header sender key is compared against the two pre-allocated client keys before
//!   any decryption, and all symmetric crypto + BLAKE2s MAC work runs outside the global state lock.
//! - **No unauthenticated reflection or third-party forwarding**:
//!   1. Endpoints are allocated only out-of-band (over DERP, gated on netmap membership, disco
//!      key binding, and `tailscale.com/cap/relay` in the runtime) and bound to a specific pair
//!      of client disco public keys.
//!   2. Every bind-handshake message (`BindUDPRelayEndpoint` / `Answer`) is authenticated with
//!      NaCl `crypto_box` under one of the two pre-allocated client disco keys; an unauthenticated
//!      sender gets zero bytes back.
//!   3. `BindUDPRelayEndpointChallenge` carries a keyed BLAKE2s-256 MAC over
//!      `(vni, generation, remote_key, src_addr_port)` under a server secret rotated every two
//!      minutes, and is the same size as the request (no amplification). A client cannot bind an
//!      address unless it proves return-routability by echoing that MAC from the same source
//!      `ip:port`.
//!   4. Non-control packets are forwarded *only* once both peers have completed the 3-way bind
//!      handshake, and *only* between their two bound addresses.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex},
    time::Instant,
};

use blake2::{Blake2sMac256, digest::Mac};
use rand::Rng;
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::{
    net::UdpSocket,
    sync::{Notify, mpsc, watch},
    task::JoinSet,
};
use ts_disco_protocol::DiscoShared;
use ts_keys::{DiscoPrivateKey, DiscoPublicKey, NodePublicKey};
use ts_packet::geneve::{GENEVE_PROTOCOL_DISCO, GeneveHeader};

use crate::{
    disco::{self, Inbound, RelayHandshakeCommon},
    local_addrs::{local_addresses, system_interface_addrs},
    relay::RelayServerEndpoint,
    relay_manager::sorted_pair,
    sock::tune_socket_buffers,
    stun::{self, StunTxId},
};

/// Default lifetime of an allocated endpoint before both clients complete the 3-way bind
/// handshake (Go `defaultBindLifetime`, `net/udprelay/server.go:57`).
pub const DEFAULT_BIND_LIFETIME: Duration = Duration::from_secs(30);

/// Default idle lifetime of a bound endpoint lacking bidirectional data flow (Go
/// `defaultSteadyStateLifetime`, `net/udprelay/server.go:58`).
pub const DEFAULT_STEADY_STATE_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// Default retry-after duration returned in [`RelayServerError::NotReady`] (Go
/// `endpoint.ServerRetryAfter`, `net/udprelay/endpoint/endpoint.go:18`).
pub const SERVER_RETRY_AFTER: Duration = Duration::from_secs(3);

/// Interval between rotations of the BLAKE2s-256 MAC secret used for bind-handshake challenges
/// (Go `macSecretRotationInterval`, `net/udprelay/server.go:97`).
const MAC_SECRET_ROTATION_INTERVAL: Duration = Duration::from_secs(2 * 60);

/// Minimum valid 24-bit Geneve VNI (Go `minVNI`, `net/udprelay/server.go:100`).
pub const MIN_VNI: u32 = 1;

/// Maximum valid 24-bit Geneve VNI (Go `maxVNI`, `net/udprelay/server.go:101`).
pub const MAX_VNI: u32 = (1 << 24) - 1;

/// Total number of allocatable VNIs (`1..=0xFF_FF_FF`, Go `totalPossibleVNI`,
/// `net/udprelay/server.go:102`).
pub const TOTAL_POSSIBLE_VNI: usize = (MAX_VNI - MIN_VNI + 1) as usize;

/// Default maximum number of concurrently allocated relay endpoints globally.
pub const DEFAULT_MAX_ENDPOINTS: usize = 4096;

/// Default maximum number of concurrently allocated relay endpoints per requesting peer node key,
/// preventing a single authorized peer from exhausting the global endpoint table.
pub const DEFAULT_MAX_ENDPOINTS_PER_PEER: usize = 256;

/// Maximum number of in-flight STUN transactions tracked per discovery cycle.
const MAX_IN_FLIGHT_STUN: usize = 64;

/// Maximum time each discovery cycle waits for STUN replies before publishing the cycle's
/// candidate list. Exits early as soon as every sent probe has answered.
const STUN_COLLECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Staggered retransmit offsets within [`STUN_COLLECT_TIMEOUT`] for STUN servers that have not
/// replied yet (mirroring Go `net/netcheck/netcheck.go:501-538, 569-571`).
const STUN_RETRANSMIT_OFFSETS: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_millis(600),
    Duration::from_millis(1_200),
];

/// Maximum backoff delay between consecutive non-fatal UDP `recv_from` errors so a repeating
/// transient error (e.g. `WSAECONNRESET`) cannot spin the CPU.
const NONFATAL_RECV_MAX_BACKOFF: Duration = Duration::from_millis(50);

/// Randomized STUN discovery interval bounds, mirroring Go `net/udprelay/server.go:520`
/// (`tstime.RandomDurationBetween(20s, 26s)`).
const ADDR_DISCOVERY_MIN: Duration = Duration::from_secs(20);
const ADDR_DISCOVERY_MAX: Duration = Duration::from_secs(26);

/// Size of the fixed UDP receive buffer per socket reader loop.
const RECV_BUF_SIZE: usize = 65_536;

/// Errors returned by [`UdpRelayServer`] construction and endpoint allocation.
#[derive(Debug, Error)]
pub enum RelayServerError {
    /// The relay server has been closed (Go `udprelay.ErrServerClosed`,
    /// `net/udprelay/server.go:921`).
    #[error("relay server closed")]
    Closed,
    /// The relay server has no candidate `addr:port`s yet (Go `udprelay.ErrServerNotReady`,
    /// `net/udprelay/server.go:925`).
    #[error("relay server not ready, retry after {retry_after:?}")]
    NotReady {
        /// Suggested delay before retrying allocation.
        retry_after: Duration,
    },
    /// One of the requested client disco keys is all-zero (Go `net/udprelay/server.go:976-982`).
    #[error("zero client disco key")]
    ZeroClientDisco,
    /// One of the requested client disco keys equals the server's own disco key (Go
    /// `net/udprelay/server.go:988-990`).
    #[error("client disco key equals server disco key")]
    ClientEqualsServer,
    /// The configured global concurrent endpoint cap has been reached.
    #[error("relay endpoint limit reached")]
    EndpointLimitReached,
    /// The configured per-requesting-peer concurrent endpoint cap has been reached.
    #[error("per-peer relay endpoint limit reached")]
    PeerEndpointLimitReached,
    /// Every VNI in `MIN_VNI..=MAX_VNI` is currently in use (Go `net/udprelay/server.go:952`).
    #[error("VNI pool exhausted")]
    VniPoolExhausted,
    /// Failed to bind the IPv4 relay UDP socket.
    #[error("binding relay server UDP socket: {0}")]
    Bind(#[from] io::Error),
}

/// Configuration for [`UdpRelayServer`].
#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    /// UDP port to bind (`0` lets the OS pick an ephemeral port).
    pub port: u16,
    /// When `true`, disable dynamic local/STUN candidate discovery and advertise only addresses
    /// set via [`UdpRelayServer::set_static_addr_ports`] (Go `onlyStaticAddrPorts`,
    /// `net/udprelay/server.go:379`).
    pub only_static_addr_ports: bool,
    /// Lifetime of an unbound endpoint before GC expires it.
    pub bind_lifetime: Duration,
    /// Idle lifetime of a bound endpoint lacking bidirectional traffic before GC expires it.
    pub steady_state_lifetime: Duration,
    /// Maximum concurrent allocated endpoints globally (clamped to `1..=TOTAL_POSSIBLE_VNI`).
    pub max_endpoints: usize,
    /// Maximum concurrent allocated endpoints per requesting peer node key (clamped to
    /// `1..=max_endpoints`).
    pub max_endpoints_per_peer: usize,
    /// Also attempt to bind an IPv6 UDP socket (`[::]:<port>`). Failure to bind IPv6 is
    /// non-fatal, mirroring Go `net/udprelay/server.go:654-658`.
    ///
    /// Note: IPv6 relay listening is enabled only when this option is `true`, and dynamic STUN
    /// discovery is IPv4-only (there is no IPv6 STUN; IPv6 candidates come from local interface
    /// addresses and [`UdpRelayServer::set_static_addr_ports`]).
    pub enable_ipv6: bool,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            port: 0,
            only_static_addr_ports: false,
            bind_lifetime: DEFAULT_BIND_LIFETIME,
            steady_state_lifetime: DEFAULT_STEADY_STATE_LIFETIME,
            max_endpoints: DEFAULT_MAX_ENDPOINTS,
            max_endpoints_per_peer: DEFAULT_MAX_ENDPOINTS_PER_PEER,
            enable_ipv6: false,
        }
    }
}

/// Status snapshot for a single peer-relay client leg (Go `net/udprelay/status.ClientInfo`,
/// `net/udprelay/status/status.go:25-51`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayClientInfo {
    /// Bound underlay `ip:port`, or `None` if the client has not completed the bind handshake.
    pub endpoint: Option<SocketAddr>,
    /// Short string representation of the client's disco public key (`d:<16 hex chars>`, matching
    /// Go `key.DiscoPublic.ShortString()`, `types/key/disco.go:161`).
    pub short_disco: String,
    /// Number of data packets received from this client after binding (forwarded to the peer).
    pub packets_tx: u64,
    /// Total bytes received from this client after binding (forwarded to the peer).
    pub bytes_tx: u64,
}

/// Status snapshot for one active peer-relay session (Go `net/udprelay/status.ServerSession`,
/// `net/udprelay/status/status.go:53-70`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayServerSession {
    /// Geneve 24-bit Virtual Network Identifier for this session.
    pub vni: u32,
    /// One of the two participating clients.
    pub client1: RelayClientInfo,
    /// The other participating client.
    pub client2: RelayClientInfo,
}

/// Status snapshot of the peer-relay server (Go `net/udprelay/status.ServerStatus`,
/// `net/udprelay/status/status.go:12-23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayServerStatus {
    /// Configured UDP port (`None` when the relay server is not running; `Some(0)` when configured
    /// to pick a random unused port).
    pub udp_port: Option<u16>,
    /// Currently tracked relay sessions.
    pub sessions: Vec<RelayServerSession>,
}

/// Format a [`DiscoPublicKey`] as Go's `key.DiscoPublic.ShortString()` (`d:<first 8 bytes hex>`,
/// `types/key/disco.go:161`).
pub(crate) fn short_disco_string(key: &DiscoPublicKey) -> String {
    let bytes = key.to_bytes();
    let mut out = String::with_capacity(2 + 16);
    out.push_str("d:");
    for b in &bytes[..8] {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4, matching Go's
/// `netaddr.Unmap` (`net/udprelay/server.go:548`).
pub(crate) fn unmap_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        v4 => v4,
    }
}

/// Constant-time 32-byte equality check.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Compute the keyed BLAKE2s-256 bind-handshake MAC, byte-for-byte matching Go's
/// `blakeMACFromBindMsg` (`net/udprelay/server.go:118-137`).
///
/// Input layout:
/// `vni (u32 BE) || generation (u32 BE) || remote_key (32 B) || ip (4 or 16 B) || port (u16 LE)`
fn blake_mac_from_bind_msg(
    blake_key: &[u8; 32],
    src: SocketAddr,
    vni: u32,
    generation: u32,
    remote_key: &DiscoPublicKey,
) -> [u8; 32] {
    let src = unmap_socket_addr(src);
    let mut input = Vec::with_capacity(4 + 4 + 32 + 18);
    input.extend_from_slice(&vni.to_be_bytes());
    input.extend_from_slice(&generation.to_be_bytes());
    input.extend_from_slice(&remote_key.to_bytes());
    match src.ip() {
        IpAddr::V4(v4) => input.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => input.extend_from_slice(&v6.octets()),
    }
    // Go's `netip.AddrPort.AppendBinary` writes the port in little-endian.
    input.extend_from_slice(&src.port().to_le_bytes());

    let mut mac = Blake2sMac256::new_from_slice(blake_key)
        .expect("32-byte key is always valid for Blake2sMac256");
    mac.update(&input);
    mac.finalize().into_bytes().into()
}

/// Snapshot of the fields needed to perform bind-handshake crypto outside the global state lock.
struct ControlCryptoContext {
    vni: u32,
    /// Allocation `lamport_id` captured when this crypto context was prepared, verified again at
    /// write-back so a reused VNI can never match a stale in-flight handshake.
    lamport_id: u64,
    sender_idx: usize,
    other_key: DiscoPublicKey,
    server_pub: DiscoPublicKey,
    shared: Arc<DiscoShared>,
    mac_secrets: Vec<[u8; 32]>,
}

/// Internal per-endpoint state (Go `serverEndpoint`, `net/udprelay/server.go:106-123`).
struct ServerEndpointEntry {
    client_disco: [DiscoPublicKey; 2],
    /// Precomputed X25519+HSalsa20 shared secrets with `client_disco[0]` and `[1]` (Go
    /// `server.go:113, 1028`).
    shared_secrets: [Arc<DiscoShared>; 2],
    /// Requesting peer's node key, if known, for per-peer endpoint limiting.
    owner: Option<NodePublicKey>,
    lamport_id: u64,
    vni: u32,
    allocated_at: Instant,
    closed: bool,
    in_progress_generation: [u32; 2],
    bound_addr_ports: [Option<SocketAddr>; 2],
    last_seen: [Option<Instant>; 2],
    packets_rx: [u64; 2],
    bytes_rx: [u64; 2],
}

impl ServerEndpointEntry {
    fn is_bound(&self) -> bool {
        self.bound_addr_ports[0].is_some() && self.bound_addr_ports[1].is_some()
    }

    fn is_expired(
        &self,
        now: Instant,
        bind_lifetime: Duration,
        steady_state_lifetime: Duration,
    ) -> bool {
        if !self.is_bound() {
            return now.saturating_duration_since(self.allocated_at) > bind_lifetime;
        }
        let stale = |seen: Option<Instant>| match seen {
            Some(t) => now.saturating_duration_since(t) > steady_state_lifetime,
            None => true,
        };
        stale(self.last_seen[0]) || stale(self.last_seen[1])
    }

    fn to_session_status(&self) -> RelayServerSession {
        let info = |i: usize| RelayClientInfo {
            endpoint: self.bound_addr_ports[i],
            short_disco: short_disco_string(&self.client_disco[i]),
            packets_tx: self.packets_rx[i],
            bytes_tx: self.bytes_rx[i],
        };
        RelayServerSession {
            vni: self.vni,
            client1: info(0),
            client2: info(1),
        }
    }
}

/// What the UDP read loop should do after processing a datagram.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PacketAction {
    /// Drop the datagram silently (send nothing).
    Drop,
    /// Send a freshly-constructed control reply (bind challenge) to `to`.
    Reply { to: SocketAddr, bytes: Vec<u8> },
    /// Forward the original received datagram slice unchanged to `to`.
    ForwardData { to: SocketAddr },
}

/// Pure synchronous state machine for [`UdpRelayServer`].
///
/// Separated from sockets and wall-clock timers so every protocol rule (Geneve framing, MAC
/// verification and rotation, VNI allocation/wraparound, expiry/GC, and endpoint caps) can be
/// tested deterministically without sleeps or real sockets.
pub(crate) struct RelayServerState {
    server_disco: DiscoPrivateKey,
    server_disco_public: DiscoPublicKey,
    bind_lifetime: Duration,
    steady_state_lifetime: Duration,
    max_endpoints: usize,
    max_endpoints_per_peer: usize,
    configured_port: u16,

    /// `[0]` is the newest secret; up to 2 secrets are retained across rotation (Go
    /// `Server.macSecrets`, `net/udprelay/server.go:80`).
    mac_secrets: Vec<[u8; 32]>,
    mac_secret_rotated_at: Option<Instant>,

    static_addr_ports: Vec<SocketAddr>,
    dynamic_addr_ports: Vec<SocketAddr>,
    closed: bool,
    lamport_id: u64,
    next_vni: u32,

    endpoints_by_vni: HashMap<u32, ServerEndpointEntry>,
    vni_by_disco_pair: HashMap<[DiscoPublicKey; 2], u32>,
    endpoints_per_peer: HashMap<NodePublicKey, usize>,
}

impl RelayServerState {
    pub(crate) fn new(server_disco: DiscoPrivateKey, config: &RelayServerConfig) -> Self {
        let server_disco_public = server_disco.public_key();
        let max_endpoints = config.max_endpoints.clamp(1, TOTAL_POSSIBLE_VNI);
        let max_endpoints_per_peer = config.max_endpoints_per_peer.clamp(1, max_endpoints);
        Self {
            server_disco,
            server_disco_public,
            bind_lifetime: config.bind_lifetime,
            steady_state_lifetime: config.steady_state_lifetime,
            max_endpoints,
            max_endpoints_per_peer,
            configured_port: config.port,
            mac_secrets: Vec::with_capacity(2),
            mac_secret_rotated_at: None,
            static_addr_ports: Vec::new(),
            dynamic_addr_ports: Vec::new(),
            closed: false,
            lamport_id: 0,
            next_vni: MIN_VNI,
            endpoints_by_vni: HashMap::new(),
            vni_by_disco_pair: HashMap::new(),
            endpoints_per_peer: HashMap::new(),
        }
    }

    pub(crate) fn disco_public(&self) -> DiscoPublicKey {
        self.server_disco_public
    }

    pub(crate) fn set_static_addr_ports(&mut self, addr_ports: Vec<SocketAddr>) {
        self.static_addr_ports = addr_ports;
    }

    pub(crate) fn set_dynamic_addr_ports(&mut self, addr_ports: Vec<SocketAddr>) {
        self.dynamic_addr_ports = addr_ports;
    }

    fn all_addr_ports(&self) -> Vec<SocketAddr> {
        let mut out =
            Vec::with_capacity(self.static_addr_ports.len() + self.dynamic_addr_ports.len());
        let mut seen = HashSet::new();
        for &ap in self
            .static_addr_ports
            .iter()
            .chain(self.dynamic_addr_ports.iter())
        {
            if seen.insert(ap) {
                out.push(ap);
            }
        }
        out
    }

    /// Rotate the BLAKE2s MAC secret when uninitialized or older than
    /// [`MAC_SECRET_ROTATION_INTERVAL`] (Go `maybeRotateMACSecretLocked`,
    /// `net/udprelay/server.go:808-826`).
    fn maybe_rotate_mac_secret(&mut self, now: Instant) {
        if let Some(rotated_at) = self.mac_secret_rotated_at
            && now.saturating_duration_since(rotated_at) < MAC_SECRET_ROTATION_INTERVAL
        {
            return;
        }
        let mut fresh = [0u8; 32];
        rand::rng().fill_bytes(&mut fresh);
        match self.mac_secrets.len() {
            0 => self.mac_secrets.push(fresh),
            1 => {
                let prev = self.mac_secrets[0];
                self.mac_secrets[0] = fresh;
                self.mac_secrets.push(prev);
            }
            _ => {
                self.mac_secrets[1] = self.mac_secrets[0];
                self.mac_secrets[0] = fresh;
            }
        }
        self.mac_secret_rotated_at = Some(now);
    }

    /// Select the next unused 24-bit VNI using RFC 6056 linear scan (Go `getNextVNILocked`,
    /// `net/udprelay/server.go:938-953`).
    fn next_free_vni(&mut self) -> Result<u32, RelayServerError> {
        for _ in 0..TOTAL_POSSIBLE_VNI {
            let vni = self.next_vni;
            self.next_vni = if vni >= MAX_VNI { MIN_VNI } else { vni + 1 };
            if !self.endpoints_by_vni.contains_key(&vni) {
                return Ok(vni);
            }
        }
        Err(RelayServerError::VniPoolExhausted)
    }

    /// Allocate or return an existing relay endpoint for `(disco_a, disco_b)` (Go
    /// `Server.AllocateEndpoint`, `net/udprelay/server.go:969-1044`), optionally enforcing the
    /// per-peer cap for `owner`.
    pub(crate) fn allocate_endpoint(
        &mut self,
        owner: Option<NodePublicKey>,
        disco_a: DiscoPublicKey,
        disco_b: DiscoPublicKey,
        now: Instant,
    ) -> Result<RelayServerEndpoint, RelayServerError> {
        if self.closed {
            return Err(RelayServerError::Closed);
        }
        if disco_a.to_bytes() == [0u8; 32] || disco_b.to_bytes() == [0u8; 32] {
            return Err(RelayServerError::ZeroClientDisco);
        }
        let addr_ports = self.all_addr_ports();
        if addr_ports.is_empty() {
            return Err(RelayServerError::NotReady {
                retry_after: SERVER_RETRY_AFTER,
            });
        }
        if disco_a == self.server_disco_public || disco_b == self.server_disco_public {
            return Err(RelayServerError::ClientEqualsServer);
        }

        let pair = sorted_pair(disco_a, disco_b);
        if let Some(&vni) = self.vni_by_disco_pair.get(&pair)
            && let Some(ep) = self.endpoints_by_vni.get(&vni)
        {
            return Ok(RelayServerEndpoint {
                server_disco: self.server_disco_public,
                client_disco: ep.client_disco,
                lamport_id: ep.lamport_id,
                vni: ep.vni,
                bind_lifetime: self.bind_lifetime,
                steady_state_lifetime: self.steady_state_lifetime,
                addr_ports,
            });
        }

        if let Some(nk) = owner
            && self.endpoints_per_peer.get(&nk).copied().unwrap_or(0) >= self.max_endpoints_per_peer
        {
            return Err(RelayServerError::PeerEndpointLimitReached);
        }

        if self.endpoints_by_vni.len() >= self.max_endpoints {
            return Err(RelayServerError::EndpointLimitReached);
        }

        let vni = self.next_free_vni()?;
        self.lamport_id = self.lamport_id.saturating_add(1);
        let lamport_id = self.lamport_id;

        // Precompute both X25519+HSalsa20 shared secrets once at allocation time
        // (Go `net/udprelay/server.go:1028-1029`).
        let shared_secrets = [
            Arc::new(DiscoShared::new(&self.server_disco, &pair[0])),
            Arc::new(DiscoShared::new(&self.server_disco, &pair[1])),
        ];

        let entry = ServerEndpointEntry {
            client_disco: pair,
            shared_secrets,
            owner,
            lamport_id,
            vni,
            allocated_at: now,
            closed: false,
            in_progress_generation: [0, 0],
            bound_addr_ports: [None, None],
            last_seen: [None, None],
            packets_rx: [0, 0],
            bytes_rx: [0, 0],
        };
        if let Some(nk) = owner {
            *self.endpoints_per_peer.entry(nk).or_default() += 1;
        }
        self.vni_by_disco_pair.insert(pair, vni);
        self.endpoints_by_vni.insert(vni, entry);

        tracing::debug!(
            vni,
            lamport_id,
            disco0 = %short_disco_string(&pair[0]),
            disco1 = %short_disco_string(&pair[1]),
            "allocated peer relay endpoint",
        );

        Ok(RelayServerEndpoint {
            server_disco: self.server_disco_public,
            client_disco: pair,
            lamport_id,
            vni,
            bind_lifetime: self.bind_lifetime,
            steady_state_lifetime: self.steady_state_lifetime,
            addr_ports,
        })
    }

    /// Look up the precomputed crypto context for a control packet whose unauthenticated disco
    /// header names `sender`. Returns `None` without doing any crypto if the server is closed,
    /// `vni` is unknown, or `sender` is not one of the two pre-allocated clients (Go
    /// `net/udprelay/server.go:240-255`).
    fn prepare_control_crypto(
        &mut self,
        vni: u32,
        sender: DiscoPublicKey,
        now: Instant,
    ) -> Option<ControlCryptoContext> {
        if self.closed {
            return None;
        }
        let ep = self.endpoints_by_vni.get(&vni)?;
        if ep.closed {
            return None;
        }
        let sender_idx = if sender == ep.client_disco[0] {
            0
        } else if sender == ep.client_disco[1] {
            1
        } else {
            return None;
        };
        let lamport_id = ep.lamport_id;
        let other_key = ep.client_disco[1 - sender_idx];
        let shared = ep.shared_secrets[sender_idx].clone();
        self.maybe_rotate_mac_secret(now);
        Some(ControlCryptoContext {
            vni,
            lamport_id,
            sender_idx,
            other_key,
            server_pub: self.server_disco_public,
            shared,
            mac_secrets: self.mac_secrets.clone(),
        })
    }

    /// Commit `in_progress_generation` after a `BindUDPRelayEndpoint` has been decrypted and
    /// challenged outside the lock. Returns `false` if the endpoint was closed, removed, or its
    /// VNI was reused under a different `lamport_id` meanwhile.
    fn record_in_progress_generation(
        &mut self,
        vni: u32,
        lamport_id: u64,
        sender_idx: usize,
        generation: u32,
    ) -> bool {
        if self.closed {
            return false;
        }
        let Some(ep) = self.endpoints_by_vni.get_mut(&vni) else {
            return false;
        };
        if ep.closed || ep.lamport_id != lamport_id {
            return false;
        }
        ep.in_progress_generation[sender_idx] = generation;
        true
    }

    /// Commit a completed bind handshake after a `BindUDPRelayEndpointAnswer` MAC has been
    /// verified outside the lock.
    fn complete_bind(
        &mut self,
        vni: u32,
        lamport_id: u64,
        sender_idx: usize,
        generation: u32,
        from: SocketAddr,
        now: Instant,
    ) {
        if self.closed {
            return;
        }
        let Some(ep) = self.endpoints_by_vni.get_mut(&vni) else {
            return;
        };
        if ep.closed || ep.lamport_id != lamport_id {
            return;
        }
        let in_prog = ep.in_progress_generation[sender_idx];
        if in_prog == 0 || in_prog != generation {
            return;
        }
        ep.bound_addr_ports[sender_idx] = Some(from);
        ep.last_seen[sender_idx] = Some(now);
        ep.in_progress_generation[sender_idx] = 0;
    }

    /// Fast-path data packet forwarding under the state lock (no crypto, no heap allocation).
    fn handle_data_packet(
        &mut self,
        vni: u32,
        from: SocketAddr,
        pkt_len: usize,
        now: Instant,
    ) -> PacketAction {
        if self.closed {
            return PacketAction::Drop;
        }
        let Some(ep) = self.endpoints_by_vni.get_mut(&vni) else {
            return PacketAction::Drop;
        };
        if ep.closed || !ep.is_bound() {
            return PacketAction::Drop;
        }
        if ep.bound_addr_ports[0] == Some(from) {
            ep.last_seen[0] = Some(now);
            ep.packets_rx[0] = ep.packets_rx[0].saturating_add(1);
            ep.bytes_rx[0] = ep.bytes_rx[0].saturating_add(pkt_len as u64);
            let to = ep.bound_addr_ports[1].expect("is_bound guarantees both legs");
            PacketAction::ForwardData { to }
        } else if ep.bound_addr_ports[1] == Some(from) {
            ep.last_seen[1] = Some(now);
            ep.packets_rx[1] = ep.packets_rx[1].saturating_add(1);
            ep.bytes_rx[1] = ep.bytes_rx[1].saturating_add(pkt_len as u64);
            let to = ep.bound_addr_ports[0].expect("is_bound guarantees both legs");
            PacketAction::ForwardData { to }
        } else {
            PacketAction::Drop
        }
    }

    /// Expire and remove all endpoints past their bind or steady-state lifetime (Go
    /// `Server.endpointGC`, `net/udprelay/server.go:708-720`). Returns the number removed.
    pub(crate) fn gc(&mut self, now: Instant) -> usize {
        let bind_lt = self.bind_lifetime;
        let steady_lt = self.steady_state_lifetime;
        let mut expired: Vec<(u32, [DiscoPublicKey; 2], Option<NodePublicKey>)> = Vec::new();
        for (&vni, ep) in &mut self.endpoints_by_vni {
            if ep.is_expired(now, bind_lt, steady_lt) {
                ep.closed = true;
                expired.push((vni, ep.client_disco, ep.owner));
            }
        }
        let count = expired.len();
        for (vni, pair, owner) in expired {
            self.endpoints_by_vni.remove(&vni);
            self.vni_by_disco_pair.remove(&pair);
            if let Some(nk) = owner
                && let Some(n) = self.endpoints_per_peer.get_mut(&nk)
            {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.endpoints_per_peer.remove(&nk);
                }
            }
        }
        count
    }

    /// Snapshot of active sessions (Go `Server.GetSessions`, `net/udprelay/server.go:1066-1082`).
    pub(crate) fn sessions(&self) -> Vec<RelayServerSession> {
        if self.closed {
            return Vec::new();
        }
        let mut out: Vec<RelayServerSession> = self
            .endpoints_by_vni
            .values()
            .filter(|ep| !ep.closed)
            .map(ServerEndpointEntry::to_session_status)
            .collect();
        out.sort_by_key(|s| s.vni);
        out
    }

    /// Snapshot of server status (Go `extension.serverStatus`, `feature/relayserver/relayserver.go:258-271`).
    pub(crate) fn status(&self) -> RelayServerStatus {
        if self.closed {
            return RelayServerStatus {
                udp_port: None,
                sessions: Vec::new(),
            };
        }
        RelayServerStatus {
            udp_port: Some(self.configured_port),
            sessions: self.sessions(),
        }
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
        self.endpoints_by_vni.clear();
        self.vni_by_disco_pair.clear();
        self.endpoints_per_peer.clear();
    }

    #[cfg(test)]
    pub(crate) fn endpoint_count(&self) -> usize {
        self.endpoints_by_vni.len()
    }
}

/// Outcome of running bind-handshake symmetric crypto + MAC verification outside the global lock.
enum ControlOutcome {
    Drop,
    Challenge { generation: u32, bytes: Vec<u8> },
    AnswerVerified { generation: u32 },
}

/// Execute all symmetric `crypto_box` and BLAKE2s-256 MAC operations for a control packet
/// **without** holding the global [`RelayServerState`] lock.
fn process_control_crypto(
    ctx: &ControlCryptoContext,
    from: SocketAddr,
    payload: &mut [u8],
) -> ControlOutcome {
    let Ok(inbound) = disco::open_with_shared(&ctx.shared, payload) else {
        return ControlOutcome::Drop;
    };
    match inbound {
        Inbound::BindUdpRelayEndpoint { common, .. } => {
            if common.vni != ctx.vni || common.remote_key != ctx.other_key || common.generation == 0
            {
                return ControlOutcome::Drop;
            }
            let challenge = blake_mac_from_bind_msg(
                &ctx.mac_secrets[0],
                from,
                ctx.vni,
                common.generation,
                &ctx.other_key,
            );
            let reply_common = RelayHandshakeCommon {
                vni: ctx.vni,
                generation: common.generation,
                remote_key: ctx.other_key,
                challenge,
            };
            let Ok(sealed) = disco::seal_relay_bind_challenge_with_shared(
                ctx.server_pub,
                &ctx.shared,
                reply_common,
            ) else {
                return ControlOutcome::Drop;
            };
            let bytes = disco::geneve_encap_disco(ctx.vni, true, &sealed);
            ControlOutcome::Challenge {
                generation: common.generation,
                bytes,
            }
        }
        Inbound::BindUdpRelayEndpointAnswer { common, .. } => {
            if common.vni != ctx.vni || common.remote_key != ctx.other_key {
                return ControlOutcome::Drop;
            }
            let mac_ok = ctx.mac_secrets.iter().any(|secret| {
                let expected = blake_mac_from_bind_msg(
                    secret,
                    from,
                    common.vni,
                    common.generation,
                    &common.remote_key,
                );
                ct_eq_32(&expected, &common.challenge)
            });
            if mac_ok {
                ControlOutcome::AnswerVerified {
                    generation: common.generation,
                }
            } else {
                ControlOutcome::Drop
            }
        }
        _ => ControlOutcome::Drop,
    }
}

/// Commit a control packet's crypto outcome back into `state`, returning `PacketAction::Reply`
/// only if the write-back succeeded (matching `vni` and `lamport_id`).
fn commit_control_outcome(
    state: &Mutex<RelayServerState>,
    ctx: &ControlCryptoContext,
    outcome: ControlOutcome,
    from: SocketAddr,
    now: Instant,
) -> PacketAction {
    match outcome {
        ControlOutcome::Drop => PacketAction::Drop,
        ControlOutcome::Challenge { generation, bytes } => {
            let ok = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                guard.record_in_progress_generation(
                    ctx.vni,
                    ctx.lamport_id,
                    ctx.sender_idx,
                    generation,
                )
            };
            if ok {
                PacketAction::Reply { to: from, bytes }
            } else {
                PacketAction::Drop
            }
        }
        ControlOutcome::AnswerVerified { generation } => {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.complete_bind(
                ctx.vni,
                ctx.lamport_id,
                ctx.sender_idx,
                generation,
                from,
                now,
            );
            PacketAction::Drop
        }
    }
}

/// Process one UDP datagram against the shared `state` lock, releasing the lock before any
/// symmetric crypto or MAC computation (Go `net/udprelay/server.go:773-799`).
fn handle_packet_concurrent(
    state: &Mutex<RelayServerState>,
    from: SocketAddr,
    buf: &mut [u8],
    now: Instant,
) -> PacketAction {
    if buf.is_empty() {
        return PacketAction::Drop;
    }
    let from = unmap_socket_addr(from);
    let Ok((gh, payload_off)) = GeneveHeader::parse(buf) else {
        return PacketAction::Drop;
    };

    if gh.control {
        if gh.protocol != GENEVE_PROTOCOL_DISCO {
            return PacketAction::Drop;
        }
        let payload = &mut buf[payload_off..];
        // Compare unauthenticated header sender key against pre-allocated clients before any
        // decryption, so a stranger's junk packet performs zero crypto.
        let Some(sender) = disco::peek_sender(payload) else {
            return PacketAction::Drop;
        };
        let ctx = {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.prepare_control_crypto(gh.vni, sender, now)
        };
        let Some(ctx) = ctx else {
            return PacketAction::Drop;
        };
        // All decryption, BLAKE2s MAC, and challenge sealing run with the global lock unlocked.
        let outcome = process_control_crypto(&ctx, from, payload);
        commit_control_outcome(state, &ctx, outcome, from, now)
    } else {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.handle_data_packet(gh.vni, from, buf.len(), now)
    }
}

/// Active STUN probe cycle: maps pending transaction IDs to the server index in this cycle's
/// server list and forwards parsed reflexive answers over `tx`. Replaced wholesale at the start of
/// every discovery cycle so stale addresses expire promptly.
struct StunCycle {
    tx: mpsc::Sender<(usize, SocketAddr)>,
    in_flight: HashMap<StunTxId, usize>,
}

/// Keep what `sock` sends out of the TUN interface, so that relay traffic does not go into this
/// node's own exit node or an accepted subnet (Go `trySetSOMark`, `net/udprelay/server.go:600-619`,
/// for Linux). `addr` is the address the socket is bound to. On an error the socket stays as it is.
///
/// On Windows this binds the socket to the interface of the default route, so it must be done again
/// when that can have changed.
fn keep_out_of_tun(sock: &socket2::SockRef<'_>, addr: SocketAddr) -> io::Result<()> {
    #[cfg(any(target_os = "linux", windows, test))]
    return ts_netns::apply_underlay_bypass(sock, addr);
    #[cfg(not(any(target_os = "linux", windows, test)))]
    {
        let _ = (sock, addr);
        Ok(())
    }
}

/// Bind a non-blocking UDP socket on `addr`, kept out of the TUN interface, with 7 MiB buffer
/// tuning (mirroring Go `net/udprelay/server.go:577-684`).
fn bind_relay_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        // Mirror Go (`net/udprelay/server.go:906`): separate v4 and v6 sockets, no dual-stack.
        drop(sock.set_only_v6(true));
    }
    sock.set_nonblocking(true)?;
    if let Err(error) = keep_out_of_tun(&socket2::SockRef::from(&sock), addr) {
        tracing::warn!(%error, %addr, "peer relay traffic can go into the tunnel");
    }
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    let tokio_sock = UdpSocket::from_std(std_sock)?;
    tune_socket_buffers(&tokio_sock);
    Ok(tokio_sock)
}

/// An asynchronous UDP peer-relay server (Go `net/udprelay.Server`).
///
/// Call [`close`](Self::close) to stop all background tasks and wait for the sockets to be
/// released before re-binding the same port. Dropping also aborts background tasks synchronously.
pub struct UdpRelayServer {
    state: Arc<Mutex<RelayServerState>>,
    uc4: Mutex<Option<Arc<UdpSocket>>>,
    uc4_addr: SocketAddr,
    uc4_port: u16,
    uc6: Mutex<Option<Arc<UdpSocket>>>,
    uc6_addr: Option<SocketAddr>,
    uc6_port: u16,
    /// Active STUN discovery cycle shared with the IPv4 packet reader.
    stun_cycle: Arc<Mutex<Option<StunCycle>>>,
    /// STUN server addresses (from the DERP map) probed during dynamic candidate discovery.
    stun_servers: Arc<Mutex<Vec<SocketAddr>>>,
    /// Wakes `addr_discovery_loop` immediately when STUN servers are installed or updated.
    stun_notify: Arc<Notify>,
    /// Counts completed discovery cycles (test-only, to observe when the loop is parked).
    #[cfg(test)]
    discovery_cycles_rx: watch::Receiver<usize>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Mutex<JoinSet<()>>,
}

impl UdpRelayServer {
    /// Start a new UDP peer-relay server listening on `config.port` (Go `udprelay.NewServer`,
    /// `net/udprelay/server.go:379-440`).
    pub async fn bind(config: RelayServerConfig) -> Result<Self, RelayServerError> {
        let server_disco = DiscoPrivateKey::random();
        Self::bind_with_key(server_disco, config).await
    }

    /// Start a new UDP peer-relay server with a specific disco private key.
    pub async fn bind_with_key(
        server_disco: DiscoPrivateKey,
        config: RelayServerConfig,
    ) -> Result<Self, RelayServerError> {
        let uc4 = Arc::new(bind_relay_socket(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            config.port,
        ))?);
        let uc4_addr = uc4.local_addr()?;
        let uc4_port = uc4_addr.port();

        let (uc6, uc6_addr, uc6_port) = if config.enable_ipv6 {
            match bind_relay_socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                if config.port != 0 {
                    config.port
                } else {
                    uc4_port
                },
            )) {
                Ok(s) => {
                    let a = s.local_addr()?;
                    (Some(Arc::new(s)), Some(a), a.port())
                }
                Err(e) => {
                    tracing::debug!(error = %e, "relay server: ignoring IPv6 bind failure");
                    (None, None, 0)
                }
            }
        } else {
            (None, None, 0)
        };

        let state = Arc::new(Mutex::new(RelayServerState::new(server_disco, &config)));
        let stun_cycle = Arc::new(Mutex::new(None));
        let stun_servers = Arc::new(Mutex::new(Vec::new()));
        let stun_notify = Arc::new(Notify::new());
        let (discovery_cycles_tx, discovery_cycles_rx) = watch::channel(0usize);
        #[cfg(not(test))]
        drop(discovery_cycles_rx);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();

        // Populate initial local interface candidates synchronously when dynamic discovery is on,
        // so an immediate `allocate_endpoint` does not have to wait for the async task to schedule.
        if !config.only_static_addr_ports {
            let local = discover_local_addr_ports(uc4_port, uc6_port);
            if !local.is_empty() {
                state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .set_dynamic_addr_ports(local);
            }
        }

        // IPv4 packet reader loop.
        tasks.spawn(packet_read_loop(
            uc4.clone(),
            uc6.clone(),
            true,
            state.clone(),
            stun_cycle.clone(),
            shutdown_tx.clone(),
            shutdown_rx.clone(),
        ));

        // Optional IPv6 packet reader loop.
        if let Some(ref uc6_sock) = uc6 {
            tasks.spawn(packet_read_loop(
                uc6_sock.clone(),
                Some(uc4.clone()),
                false,
                state.clone(),
                stun_cycle.clone(),
                shutdown_tx.clone(),
                shutdown_rx.clone(),
            ));
        }

        // Periodic endpoint GC loop (Go `endpointGCLoop`, `net/udprelay/server.go:722-734`).
        tasks.spawn(endpoint_gc_loop(
            state.clone(),
            config.bind_lifetime,
            shutdown_rx.clone(),
        ));

        // Dynamic candidate address discovery loop (Go `addrDiscoveryLoop`,
        // `net/udprelay/server.go:460-532`).
        if !config.only_static_addr_ports {
            tasks.spawn(addr_discovery_loop(
                uc4.clone(),
                uc6.clone(),
                uc4_port,
                uc6_port,
                state.clone(),
                stun_cycle.clone(),
                stun_servers.clone(),
                stun_notify.clone(),
                discovery_cycles_tx,
                shutdown_rx,
            ));
        }

        tracing::info!(
            udp4_port = uc4_port,
            udp6_port = uc6_port,
            "peer relay server listening",
        );

        Ok(Self {
            state,
            uc4: Mutex::new(Some(uc4)),
            uc4_addr,
            uc4_port,
            uc6: Mutex::new(uc6),
            uc6_addr,
            uc6_port,
            stun_cycle,
            stun_servers,
            stun_notify,
            #[cfg(test)]
            discovery_cycles_rx,
            shutdown_tx,
            tasks: Mutex::new(tasks),
        })
    }

    /// The server's disco public key (constant for the lifetime of this server).
    pub fn disco_public(&self) -> DiscoPublicKey {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disco_public()
    }

    /// Bound IPv4 UDP port (always non-zero).
    pub fn port_v4(&self) -> u16 {
        self.uc4_port
    }

    /// Bound IPv6 UDP port, or `0` if IPv6 is not bound.
    pub fn port_v6(&self) -> u16 {
        self.uc6_port
    }

    /// Local IPv4 socket address.
    pub fn local_addr_v4(&self) -> io::Result<SocketAddr> {
        Ok(self.uc4_addr)
    }

    /// Local IPv6 socket address, if IPv6 was bound.
    pub fn local_addr_v6(&self) -> Option<io::Result<SocketAddr>> {
        self.uc6_addr.map(Ok)
    }

    /// Set the static candidate `addr:port`s advertised by this server (Go
    /// `Server.SetStaticAddrPorts`, `net/udprelay/server.go:1104-1109`).
    pub fn set_static_addr_ports(&self, addr_ports: Vec<SocketAddr>) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_static_addr_ports(addr_ports);
    }

    /// Set the STUN server addresses (derived from the DERP map) used for dynamic candidate
    /// discovery, waking the discovery loop immediately so public addresses are learned promptly.
    pub fn set_stun_servers(&self, servers: Vec<SocketAddr>) {
        let changed = {
            let mut guard = self.stun_servers.lock().unwrap_or_else(|e| e.into_inner());
            if *guard == servers {
                false
            } else {
                *guard = servers;
                true
            }
        };
        if changed {
            self.stun_notify.notify_one();
        }
    }

    /// Allocate (or return an existing) relay endpoint for `(disco_a, disco_b)` (Go
    /// `Server.AllocateEndpoint`, `net/udprelay/server.go:969-1044`).
    pub fn allocate_endpoint(
        &self,
        disco_a: DiscoPublicKey,
        disco_b: DiscoPublicKey,
    ) -> Result<RelayServerEndpoint, RelayServerError> {
        self.allocate_endpoint_for(None, disco_a, disco_b)
    }

    /// Allocate (or return an existing) relay endpoint on behalf of `owner`, enforcing both the
    /// per-peer cap (`max_endpoints_per_peer`) and the global cap (`max_endpoints`).
    pub fn allocate_endpoint_for(
        &self,
        owner: Option<NodePublicKey>,
        disco_a: DiscoPublicKey,
        disco_b: DiscoPublicKey,
    ) -> Result<RelayServerEndpoint, RelayServerError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allocate_endpoint(owner, disco_a, disco_b, Instant::now())
    }

    /// Return a snapshot of active relay sessions (Go `Server.GetSessions`,
    /// `net/udprelay/server.go:1066-1082`).
    pub fn sessions(&self) -> Vec<RelayServerSession> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions()
    }

    /// Return a snapshot of server status including configured port and active sessions.
    pub fn status(&self) -> RelayServerStatus {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status()
    }

    /// Close the server, wait for all background tasks to exit, and release the bound UDP sockets
    /// so the port can be re-bound immediately (Go `Server.Close`, `net/udprelay/server.go:687-706`).
    pub async fn close(&self) {
        let mut tasks = self.close_begin();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    /// Synchronous shutdown helper for [`Drop`]: signals shutdown, clears state, drops held socket
    /// clones, and aborts background tasks.
    fn close_begin(&self) -> JoinSet<()> {
        let _ = self.shutdown_tx.send(true);
        self.state.lock().unwrap_or_else(|e| e.into_inner()).close();
        *self.stun_cycle.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.uc4.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.uc6.lock().unwrap_or_else(|e| e.into_inner()) = None;
        std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Drop for UdpRelayServer {
    fn drop(&mut self) {
        let mut tasks = self.close_begin();
        tasks.abort_all();
    }
}

/// Discover local interface candidate addresses with the server's bound ports (Go
/// `netmon.LocalAddresses`, `net/udprelay/server.go:469-484`).
fn discover_local_addr_ports(uc4_port: u16, uc6_port: u16) -> Vec<SocketAddr> {
    let Ok(ifaces) = system_interface_addrs() else {
        return Vec::new();
    };
    local_addresses(&ifaces)
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(_) if uc4_port != 0 => Some(SocketAddr::new(ip, uc4_port)),
            IpAddr::V6(_) if uc6_port != 0 => Some(SocketAddr::new(ip, uc6_port)),
            _ => None,
        })
        .collect()
}

/// Build the cycle's dynamic candidate list from local interface addresses and this cycle's
/// STUN-observed IPv4 addresses, adding `(v4_stun[0].ip(), uc4_port)` when STUN observes mapping
/// varying across destinations (Go `net/udprelay/server.go:524-534`).
fn combine_dynamic_candidates(
    local: Vec<SocketAddr>,
    v4_stun_addrs: &[SocketAddr],
    uc4_port: u16,
) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(local.len() + v4_stun_addrs.len() + 1);
    let mut seen = HashSet::new();
    for ap in local {
        if seen.insert(ap) {
            out.push(ap);
        }
    }
    for &ap in v4_stun_addrs {
        if seen.insert(ap) {
            out.push(ap);
        }
    }
    // If multiple STUN servers observed different mapped ports (hard NAT / mapping varies by dest
    // IP) and we have a non-zero local port, also advertise `(public_ip, uc4_port)` in case the
    // operator configured a static port forward on their router (Go `net/udprelay/server.go:524-534`).
    if uc4_port != 0 && v4_stun_addrs.len() >= 2 {
        let first_port = v4_stun_addrs[0].port();
        let mapping_varies = v4_stun_addrs.iter().any(|a| a.port() != first_port);
        if mapping_varies {
            let static_mapped = SocketAddr::new(v4_stun_addrs[0].ip(), uc4_port);
            if seen.insert(static_mapped) {
                out.push(static_mapped);
            }
        }
    }
    out
}

/// Returns `true` for raw OS error codes representing a transient network/connection reset
/// (Unix `ENETRESET` / `ECONNRESET`, Windows `WSAENETRESET` 10052 / `WSAECONNRESET` 10054).
fn is_net_reset_raw(err: &io::Error) -> bool {
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(unix)]
    {
        code == libc::ENETRESET || code == libc::ECONNRESET
    }
    #[cfg(windows)]
    {
        // WSAENETRESET = 10052, WSAECONNRESET = 10054 (Go `net/sockopts/sockopts_windows.go:21`).
        code == 10052 || code == 10054
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = code;
        false
    }
}

/// Errors from UDP `recv_from` that reflect transient per-peer ICMP feedback (such as Windows
/// `WSAECONNRESET` when a previous `send_to` hit an unreachable port, Go `net/udprelay/server.go:613`,
/// `net/sockopts/sockopts_windows.go:21`) and must not tear down the relay server for all peers.
fn is_nonfatal_recv_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    ) || is_net_reset_raw(err)
}

/// Exponential backoff for consecutive non-fatal `recv_from` errors (none on the first, then
/// 1 ms doubling up to [`NONFATAL_RECV_MAX_BACKOFF`]) so repeating errors never busy-loop.
fn nonfatal_recv_backoff(consecutive: u32) -> Option<Duration> {
    let shift = consecutive.checked_sub(2)?.min(6);
    Some(Duration::from_millis(1 << shift).min(NONFATAL_RECV_MAX_BACKOFF))
}

/// Close the server on a fatal socket read error, marking state closed and notifying all tasks
/// to exit (Go `net/udprelay/server.go:829-839`).
fn close_on_read_error(
    state: &Mutex<RelayServerState>,
    stun_cycle: &Mutex<Option<StunCycle>>,
    shutdown_tx: &watch::Sender<bool>,
) {
    state.lock().unwrap_or_else(|e| e.into_inner()).close();
    *stun_cycle.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let _ = shutdown_tx.send(true);
}

/// Abstract datagram receiver for [`packet_read_loop_with`]: [`Arc<UdpSocket>`] in production,
/// injectable error/datagram queue in unit tests.
trait PacketRecv {
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}

impl PacketRecv for Arc<UdpSocket> {
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from(buf).await
    }
}

/// UDP receive loop for one bound socket (IPv4 or IPv6), forwarding data packets and answering
/// bind-handshake challenges (Go `Server.packetReadLoop`, `net/udprelay/server.go:828-919`).
async fn packet_read_loop(
    read_sock: Arc<UdpSocket>,
    other_sock: Option<Arc<UdpSocket>>,
    read_sock_is_v4: bool,
    state: Arc<Mutex<RelayServerState>>,
    stun_cycle: Arc<Mutex<Option<StunCycle>>>,
    shutdown_tx: watch::Sender<bool>,
    shutdown: watch::Receiver<bool>,
) {
    let send_sock = read_sock.clone();
    packet_read_loop_with(
        read_sock,
        send_sock,
        other_sock,
        read_sock_is_v4,
        state,
        stun_cycle,
        shutdown_tx,
        shutdown,
    )
    .await;
}

/// Generic body of [`packet_read_loop`] accepting any [`PacketRecv`].
///
/// Transient per-peer errors ([`is_nonfatal_recv_error`]) are logged and retried with bounded
/// backoff; any fatal error closes the server (Go `net/udprelay/server.go:829-839`).
async fn packet_read_loop_with<R: PacketRecv>(
    mut receiver: R,
    send_sock: Arc<UdpSocket>,
    other_sock: Option<Arc<UdpSocket>>,
    read_sock_is_v4: bool,
    state: Arc<Mutex<RelayServerState>>,
    stun_cycle: Arc<Mutex<Option<StunCycle>>>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; RECV_BUF_SIZE];
    let mut consecutive_nonfatal: u32 = 0;
    while !*shutdown.borrow() {
        let recv = tokio::select! {
            _ = shutdown.changed() => break,
            res = receiver.recv(&mut buf) => res,
        };
        let (n, from) = match recv {
            Ok(pair) => {
                consecutive_nonfatal = 0;
                pair
            }
            Err(e) if is_nonfatal_recv_error(&e) => {
                consecutive_nonfatal = consecutive_nonfatal.saturating_add(1);
                if consecutive_nonfatal.is_power_of_two() {
                    tracing::debug!(
                        error = %e,
                        consecutive = consecutive_nonfatal,
                        "peer relay server ignoring non-fatal recv_from error"
                    );
                }
                if let Some(delay) = nonfatal_recv_backoff(consecutive_nonfatal) {
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        () = tokio::time::sleep(delay) => {}
                    }
                }
                continue;
            }
            Err(e) => {
                if !*shutdown.borrow() {
                    tracing::warn!(error = %e, "peer relay server recv_from error; closing server");
                    close_on_read_error(&state, &stun_cycle, &shutdown_tx);
                }
                break;
            }
        };
        if n == 0 {
            continue;
        }
        let pkt = &mut buf[..n];

        // Check for a STUN Binding Success Response to one of our own STUN probes before
        // Geneve parsing (Go `net/udprelay/server.go:774-780`). Unsolicited STUN packets
        // do not match any active transaction ID and are dropped with zero bytes sent.
        if stun::looks_like_stun_success(pkt) {
            let mut tx_id: StunTxId = [0u8; 12];
            tx_id.copy_from_slice(&pkt[8..20]);
            let matched = {
                let mut guard = stun_cycle.lock().unwrap_or_else(|e| e.into_inner());
                guard.as_mut().and_then(|cycle| {
                    cycle
                        .in_flight
                        .remove(&tx_id)
                        .map(|idx| (idx, cycle.tx.clone()))
                })
            };
            if let Some((server_idx, tx)) = matched
                && let Some(mapped) = stun::parse_binding_response(pkt, tx_id)
            {
                let _ = tx.try_send((server_idx, SocketAddr::V4(mapped)));
            }
            continue;
        }

        let action = handle_packet_concurrent(&state, from, pkt, Instant::now());

        match action {
            PacketAction::Drop => {}
            PacketAction::Reply { to, bytes } => {
                send_on_matching_af(
                    &send_sock,
                    other_sock.as_deref(),
                    read_sock_is_v4,
                    &bytes,
                    to,
                )
                .await;
            }
            PacketAction::ForwardData { to } => {
                send_on_matching_af(&send_sock, other_sock.as_deref(), read_sock_is_v4, pkt, to)
                    .await;
            }
        }
    }
}

/// Send `bytes` to `to` using whichever socket matches `to`'s address family (Go
/// `net/udprelay/server.go:903-911`).
async fn send_on_matching_af(
    read_sock: &UdpSocket,
    other_sock: Option<&UdpSocket>,
    read_sock_is_v4: bool,
    bytes: &[u8],
    to: SocketAddr,
) {
    let sock = if to.is_ipv4() == read_sock_is_v4 {
        read_sock
    } else if let Some(other) = other_sock {
        other
    } else {
        tracing::debug!(%to, "peer relay server: no socket bound for destination address family");
        return;
    };
    if let Err(e) = sock.send_to(bytes, to).await {
        tracing::trace!(%to, error = %e, "peer relay server send_to error");
    }
}

/// Periodically expire idle/unbound endpoints (Go `Server.endpointGCLoop`,
/// `net/udprelay/server.go:722-734`).
async fn endpoint_gc_loop(
    state: Arc<Mutex<RelayServerState>>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let period = interval.max(Duration::from_millis(50));
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick fires immediately; skip it so we wait one full period.
    ticker.tick().await;
    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = ticker.tick() => {
                let removed = state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .gc(Instant::now());
                if removed > 0 {
                    tracing::debug!(removed, "peer relay server GC expired endpoints");
                }
            }
        }
    }
}

/// The STUN servers of one discovery cycle: at most 8, starting at `next`, which moves on so that
/// later cycles reach the servers after the first 8.
fn next_stun_servers(all: &[SocketAddr], next: &mut usize) -> Vec<SocketAddr> {
    let v4: Vec<SocketAddr> = all.iter().copied().filter(SocketAddr::is_ipv4).collect();
    let count = v4.len().min(MAX_IN_FLIGHT_STUN.min(8));
    let start = *next % v4.len().max(1);
    *next = start + count;
    v4.iter().cycle().skip(start).take(count).copied().collect()
}

/// Periodically refresh dynamic candidate addresses (local interface addresses + STUN reflexive
/// addresses from our own bound UDP socket, mirroring Go `Server.addrDiscoveryLoop`,
/// `net/udprelay/server.go:460-532`).
///
/// Each cycle replaces the previous cycle's STUN-learned addresses wholesale so stale public
/// addresses expire, retransmits to silent STUN servers within [`STUN_COLLECT_TIMEOUT`] (Go
/// `net/netcheck/netcheck.go:501-538, 569-571`), exits early once every server answers, and wakes
/// immediately when [`UdpRelayServer::set_stun_servers`] supplies new STUN servers.
async fn addr_discovery_loop(
    uc4: Arc<UdpSocket>,
    uc6: Option<Arc<UdpSocket>>,
    uc4_port: u16,
    uc6_port: u16,
    state: Arc<Mutex<RelayServerState>>,
    stun_cycle: Arc<Mutex<Option<StunCycle>>>,
    stun_servers: Arc<Mutex<Vec<SocketAddr>>>,
    stun_notify: Arc<Notify>,
    discovery_cycles_tx: watch::Sender<usize>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut next_server = 0usize;
    while !*shutdown.borrow() {
        for sock in [Some(&uc4), uc6.as_ref()].into_iter().flatten() {
            let done = sock
                .local_addr()
                .and_then(|addr| keep_out_of_tun(&socket2::SockRef::from(&**sock), addr));
            if let Err(error) = done {
                tracing::debug!(%error, "peer relay traffic can go into the tunnel");
            }
        }
        let servers = next_stun_servers(
            &stun_servers.lock().unwrap_or_else(|e| e.into_inner()),
            &mut next_server,
        );

        let mut v4_stun_addrs = Vec::new();
        if !servers.is_empty() {
            let (tx, mut rx) =
                mpsc::channel((servers.len() * (STUN_RETRANSMIT_OFFSETS.len() + 1)).max(1));
            *stun_cycle.lock().unwrap_or_else(|e| e.into_inner()) = Some(StunCycle {
                tx,
                in_flight: HashMap::with_capacity(servers.len() * 4),
            });

            let mut answered = vec![false; servers.len()];
            let mut answered_count = 0usize;
            let cycle_start = tokio::time::Instant::now();
            let deadline = cycle_start + STUN_COLLECT_TIMEOUT;

            // Helper closure-style send of one STUN probe to every silent server.
            let send_to_silent = |answered: &[bool]| -> Vec<(SocketAddr, Vec<u8>)> {
                let mut to_send = Vec::new();
                let mut guard = stun_cycle.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cycle) = guard.as_mut() {
                    for (idx, &stun_addr) in servers.iter().enumerate() {
                        if answered[idx] || cycle.in_flight.len() >= MAX_IN_FLIGHT_STUN {
                            continue;
                        }
                        let mut tx_id: StunTxId = [0u8; 12];
                        rand::rng().fill_bytes(&mut tx_id);
                        cycle.in_flight.insert(tx_id, idx);
                        to_send.push((stun_addr, stun::encode_binding_request(tx_id)));
                    }
                }
                to_send
            };

            // Initial STUN wave.
            for (stun_addr, req) in send_to_silent(&answered) {
                drop(uc4.send_to(&req, stun_addr).await);
            }

            let mut next_retransmit_idx = 0usize;
            while answered_count < servers.len() {
                let next_wake =
                    if let Some(&offset) = STUN_RETRANSMIT_OFFSETS.get(next_retransmit_idx) {
                        (cycle_start + offset).min(deadline)
                    } else {
                        deadline
                    };
                tokio::select! {
                    _ = shutdown.changed() => break,
                    () = tokio::time::sleep_until(next_wake) => {
                        if tokio::time::Instant::now() >= deadline {
                            break;
                        }
                        next_retransmit_idx += 1;
                        for (stun_addr, req) in send_to_silent(&answered) {
                            drop(uc4.send_to(&req, stun_addr).await);
                        }
                    }
                    maybe = rx.recv() => match maybe {
                        Some((idx, addr)) => {
                            if let Some(slot) = answered.get_mut(idx) && !*slot {
                                *slot = true;
                                answered_count += 1;
                                v4_stun_addrs.push(addr);
                            }
                        }
                        None => break,
                    },
                }
            }

            *stun_cycle.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }

        if *shutdown.borrow() {
            break;
        }

        let local = discover_local_addr_ports(uc4_port, uc6_port);
        let candidates = combine_dynamic_candidates(local, &v4_stun_addrs, uc4_port);
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_dynamic_addr_ports(candidates);

        discovery_cycles_tx.send_modify(|c| *c = c.saturating_add(1));

        let delay = rand::random_range(ADDR_DISCOVERY_MIN..ADDR_DISCOVERY_MAX);
        tokio::select! {
            _ = shutdown.changed() => break,
            () = stun_notify.notified() => {}
            () = tokio::time::sleep(delay) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::NodePrivateKey;
    use ts_packet::geneve::GENEVE_PROTOCOL_WIREGUARD;

    use super::*;
    use crate::{DerpSource, MagicSock};

    fn test_config() -> RelayServerConfig {
        RelayServerConfig {
            port: 0,
            only_static_addr_ports: true,
            bind_lifetime: Duration::from_secs(30),
            steady_state_lifetime: Duration::from_secs(300),
            max_endpoints: 64,
            max_endpoints_per_peer: 16,
            enable_ipv6: false,
        }
    }

    fn make_state(cfg: &RelayServerConfig) -> (Mutex<RelayServerState>, DiscoPrivateKey) {
        let server_key = DiscoPrivateKey::random();
        let mut st = RelayServerState::new(server_key.clone(), cfg);
        st.set_static_addr_ports(vec!["127.0.0.1:41641".parse().unwrap()]);
        (Mutex::new(st), server_key)
    }

    fn seal_bind_pkt(
        client: &DiscoPrivateKey,
        server: &DiscoPublicKey,
        vni: u32,
        generation: u32,
        remote_key: DiscoPublicKey,
    ) -> Vec<u8> {
        let sealed = disco::seal_relay_bind(
            client,
            server,
            RelayHandshakeCommon {
                vni,
                generation,
                remote_key,
                challenge: [0u8; 32],
            },
        )
        .unwrap();
        disco::geneve_encap_disco(vni, true, &sealed)
    }

    fn seal_answer_pkt(
        client: &DiscoPrivateKey,
        server: &DiscoPublicKey,
        common: RelayHandshakeCommon,
    ) -> Vec<u8> {
        let sealed = disco::seal_relay_bind_answer(client, server, common).unwrap();
        disco::geneve_encap_disco(common.vni, true, &sealed)
    }

    fn open_challenge(client: &DiscoPrivateKey, mut pkt: Vec<u8>) -> RelayHandshakeCommon {
        let (gh, off) = GeneveHeader::parse(&pkt).unwrap();
        assert!(gh.control);
        assert_eq!(gh.protocol, GENEVE_PROTOCOL_DISCO);
        match disco::open(client, &mut pkt[off..]).unwrap() {
            Inbound::BindUdpRelayEndpointChallenge { common, .. } => common,
            other => panic!("expected challenge, got {other:?}"),
        }
    }

    fn complete_handshake(
        st: &Mutex<RelayServerState>,
        client: &DiscoPrivateKey,
        remote: DiscoPublicKey,
        server_pub: DiscoPublicKey,
        vni: u32,
        generation: u32,
        from: SocketAddr,
        now: Instant,
    ) {
        let mut bind = seal_bind_pkt(client, &server_pub, vni, generation, remote);
        let PacketAction::Reply { to, bytes } = handle_packet_concurrent(st, from, &mut bind, now)
        else {
            panic!("expected challenge reply");
        };
        assert_eq!(to, from);
        let common = open_challenge(client, bytes);
        assert_eq!(common.vni, vni);
        assert_eq!(common.generation, generation);
        assert_eq!(common.remote_key, remote);

        let mut ans = seal_answer_pkt(client, &server_pub, common);
        assert_eq!(
            handle_packet_concurrent(st, from, &mut ans, now),
            PacketAction::Drop
        );
    }

    /// Encode a minimal STUN Binding Success Response with an IPv4 XOR-MAPPED-ADDRESS attribute
    /// (matching `ts_magicsock::stun::parse_binding_response`).
    fn encode_stun_success_v4(tx_id: StunTxId, mapped: SocketAddrV4) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + 12);
        out.extend_from_slice(&stun::BINDING_SUCCESS.to_be_bytes());
        out.extend_from_slice(&12u16.to_be_bytes()); // attr header (4) + value (8)
        out.extend_from_slice(&stun::MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(&tx_id);
        // XOR-MAPPED-ADDRESS (0x0020), len 8
        out.extend_from_slice(&0x0020u16.to_be_bytes());
        out.extend_from_slice(&8u16.to_be_bytes());
        out.push(0); // reserved
        out.push(1); // IPv4
        let xport = mapped.port() ^ ((stun::MAGIC_COOKIE >> 16) as u16);
        out.extend_from_slice(&xport.to_be_bytes());
        let xip = u32::from(*mapped.ip()) ^ stun::MAGIC_COOKIE;
        out.extend_from_slice(&xip.to_be_bytes());
        out
    }

    #[test]
    fn allocate_deduplicates_and_validates_inputs() {
        let cfg = test_config();
        let server_key = DiscoPrivateKey::random();
        let mut st = RelayServerState::new(server_key.clone(), &cfg);
        let now = Instant::now();
        let a = DiscoPrivateKey::random().public_key();
        let b = DiscoPrivateKey::random().public_key();

        // No static or dynamic addr:ports -> NotReady.
        assert!(matches!(
            st.allocate_endpoint(None, a, b, now),
            Err(RelayServerError::NotReady { .. })
        ));

        st.set_static_addr_ports(vec!["127.0.0.1:41641".parse().unwrap()]);

        // Zero disco key rejected.
        let zero = DiscoPublicKey::from([0u8; 32]);
        assert!(matches!(
            st.allocate_endpoint(None, zero, b, now),
            Err(RelayServerError::ZeroClientDisco)
        ));
        assert!(matches!(
            st.allocate_endpoint(None, a, zero, now),
            Err(RelayServerError::ZeroClientDisco)
        ));

        // Client key equal to server key rejected.
        assert!(matches!(
            st.allocate_endpoint(None, server_key.public_key(), b, now),
            Err(RelayServerError::ClientEqualsServer)
        ));

        // Normal allocation and order-independent deduplication.
        let ep1 = st.allocate_endpoint(None, a, b, now).unwrap();
        let ep2 = st.allocate_endpoint(None, b, a, now).unwrap();
        assert_eq!(ep1, ep2);
        assert_eq!(ep1.vni, MIN_VNI);
        assert_eq!(ep1.lamport_id, 1);
        assert_eq!(st.endpoint_count(), 1);
    }

    #[test]
    fn wrong_mac_and_spoofed_source_ip_do_not_bind() {
        let cfg = test_config();
        let (st, server_key) = make_state(&cfg);
        let now = Instant::now();
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let ep = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), now)
            .unwrap();
        let addr_a: SocketAddr = "198.51.100.1:10001".parse().unwrap();
        let addr_spoof_ip: SocketAddr = "198.51.100.2:10001".parse().unwrap();
        let addr_spoof_port: SocketAddr = "198.51.100.1:10002".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.3:10002".parse().unwrap();

        // Bind B normally.
        complete_handshake(
            &st,
            &b,
            a.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_b,
            now,
        );

        // Start A's handshake from addr_a.
        let mut bind_a = seal_bind_pkt(&a, &server_key.public_key(), ep.vni, 1, b.public_key());
        let PacketAction::Reply { bytes, .. } =
            handle_packet_concurrent(&st, addr_a, &mut bind_a, now)
        else {
            panic!("expected challenge");
        };
        let challenge = open_challenge(&a, bytes);

        // 1. Tampered MAC must be rejected.
        let mut bad_mac = challenge;
        bad_mac.challenge[0] ^= 0xff;
        let mut ans_bad = seal_answer_pkt(&a, &server_key.public_key(), bad_mac);
        assert_eq!(
            handle_packet_concurrent(&st, addr_a, &mut ans_bad, now),
            PacketAction::Drop
        );

        // 2. Valid MAC sent from a different source IP must be rejected.
        let mut ans_spoof_ip = seal_answer_pkt(&a, &server_key.public_key(), challenge);
        assert_eq!(
            handle_packet_concurrent(&st, addr_spoof_ip, &mut ans_spoof_ip, now),
            PacketAction::Drop
        );

        // 3. Valid MAC sent from the same IP but a different source port must be rejected.
        let mut ans_spoof_port = seal_answer_pkt(&a, &server_key.public_key(), challenge);
        assert_eq!(
            handle_packet_concurrent(&st, addr_spoof_port, &mut ans_spoof_port, now),
            PacketAction::Drop
        );

        // A is still unbound, so data packets from A or B must not forward.
        let mut data = disco::geneve_encap_wireguard(ep.vni, b"secret");
        assert_eq!(
            handle_packet_concurrent(&st, addr_a, &mut data, now),
            PacketAction::Drop
        );
        assert_eq!(
            handle_packet_concurrent(&st, addr_b, &mut data, now),
            PacketAction::Drop
        );
    }

    /// Even with a valid MAC computed for `generation = 99`, an Answer whose generation does not
    /// match `in_progress_generation` (`1`) must be rejected.
    #[test]
    fn answer_rejects_mismatched_generation_even_with_valid_mac() {
        let cfg = test_config();
        let (st, server_key) = make_state(&cfg);
        let now = Instant::now();
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let ep = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), now)
            .unwrap();
        let addr_a: SocketAddr = "198.51.100.1:10001".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.2:10002".parse().unwrap();

        complete_handshake(
            &st,
            &b,
            a.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_b,
            now,
        );

        // Start A's handshake with generation 1 (initializes mac_secrets[0]).
        let mut bind_a = seal_bind_pkt(&a, &server_key.public_key(), ep.vni, 1, b.public_key());
        let PacketAction::Reply { .. } = handle_packet_concurrent(&st, addr_a, &mut bind_a, now)
        else {
            panic!("expected challenge");
        };

        // Construct a valid MAC for generation 99 under the server's active secret.
        let valid_mac_gen99 = blake_mac_from_bind_msg(
            &st.lock().unwrap().mac_secrets[0],
            addr_a,
            ep.vni,
            99,
            &b.public_key(),
        );
        let forged_gen99 = RelayHandshakeCommon {
            vni: ep.vni,
            generation: 99,
            remote_key: b.public_key(),
            challenge: valid_mac_gen99,
        };
        let mut ans = seal_answer_pkt(&a, &server_key.public_key(), forged_gen99);
        assert_eq!(
            handle_packet_concurrent(&st, addr_a, &mut ans, now),
            PacketAction::Drop
        );

        // A must remain unbound.
        let mut data = disco::geneve_encap_wireguard(ep.vni, b"nope");
        assert_eq!(
            handle_packet_concurrent(&st, addr_a, &mut data, now),
            PacketAction::Drop
        );
    }

    /// Completing a bind resets `in_progress_generation` to 0 so a second Answer with the same
    /// generation (even with a valid MAC for a new address) cannot re-bind without a new Bind.
    #[test]
    fn completed_bind_resets_in_progress_generation() {
        let cfg = test_config();
        let (st, server_key) = make_state(&cfg);
        let now = Instant::now();
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let ep = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), now)
            .unwrap();
        let addr_a1: SocketAddr = "198.51.100.1:10001".parse().unwrap();
        let addr_a2: SocketAddr = "198.51.100.9:10001".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.2:10002".parse().unwrap();

        complete_handshake(
            &st,
            &a,
            b.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_a1,
            now,
        );
        complete_handshake(
            &st,
            &b,
            a.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_b,
            now,
        );

        // Without sending a new Bind, send an Answer from addr_a2 with generation 1 and a valid
        // MAC for addr_a2. Because in_progress_generation was reset to 0, this must not re-bind.
        let mac_a2 = blake_mac_from_bind_msg(
            &st.lock().unwrap().mac_secrets[0],
            addr_a2,
            ep.vni,
            1,
            &b.public_key(),
        );
        let ans_a2 = RelayHandshakeCommon {
            vni: ep.vni,
            generation: 1,
            remote_key: b.public_key(),
            challenge: mac_a2,
        };
        let mut ans = seal_answer_pkt(&a, &server_key.public_key(), ans_a2);
        handle_packet_concurrent(&st, addr_a2, &mut ans, now);

        // Traffic from addr_a2 must still be dropped; addr_a1 stays bound.
        let mut data_a2 = disco::geneve_encap_wireguard(ep.vni, b"from-a2");
        assert_eq!(
            handle_packet_concurrent(&st, addr_a2, &mut data_a2, now),
            PacketAction::Drop
        );
        let mut data_a1 = disco::geneve_encap_wireguard(ep.vni, b"from-a1");
        assert_eq!(
            handle_packet_concurrent(&st, addr_a1, &mut data_a1, now),
            PacketAction::ForwardData { to: addr_b }
        );
    }

    #[test]
    fn mac_secret_rotation_changes_challenge_accepts_previous_and_evicts_old_same_addr() {
        let cfg = test_config();
        let (st, server_key) = make_state(&cfg);
        let t0 = Instant::now();
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let ep = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), t0)
            .unwrap();
        let addr_a: SocketAddr = "198.51.100.1:10001".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.2:10002".parse().unwrap();

        complete_handshake(
            &st,
            &b,
            a.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_b,
            t0,
        );

        // Challenge issued at t0 (secret S0).
        let mut bind1 = seal_bind_pkt(&a, &server_key.public_key(), ep.vni, 1, b.public_key());
        let PacketAction::Reply { bytes, .. } =
            handle_packet_concurrent(&st, addr_a, &mut bind1, t0)
        else {
            panic!("expected challenge");
        };
        let c1 = open_challenge(&a, bytes);

        // After 1 rotation (t0 + 2m + 1s): the MAC secret rotated, so a challenge for the exact
        // same inputs produces a DIFFERENT MAC.
        let t1 = t0 + MAC_SECRET_ROTATION_INTERVAL + Duration::from_secs(1);
        let mut bind1_rot = seal_bind_pkt(&a, &server_key.public_key(), ep.vni, 1, b.public_key());
        let PacketAction::Reply { bytes, .. } =
            handle_packet_concurrent(&st, addr_a, &mut bind1_rot, t1)
        else {
            panic!("expected challenge after rotation");
        };
        let c1_after_rot = open_challenge(&a, bytes);
        assert_ne!(
            c1.challenge, c1_after_rot.challenge,
            "rotating the MAC secret must produce a new challenge"
        );

        // S0 is still in mac_secrets[1], so c1 from the same addr_a is still accepted.
        let mut ans1 = seal_answer_pkt(&a, &server_key.public_key(), c1);
        handle_packet_concurrent(&st, addr_a, &mut ans1, t1);
        let mut data = disco::geneve_encap_wireguard(ep.vni, b"ok");
        assert_eq!(
            handle_packet_concurrent(&st, addr_a, &mut data, t1),
            PacketAction::ForwardData { to: addr_b }
        );

        // Now start a fresh endpoint so A is unbound; issue challenge c2 at t1 (secret S1), then
        // rotate twice (t2, t3) so S1 is evicted, and answer with c2 from the EXACT SAME addr_a.
        let c = DiscoPrivateKey::random();
        let ep2 = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), c.public_key(), t1)
            .unwrap();
        complete_handshake(
            &st,
            &c,
            a.public_key(),
            server_key.public_key(),
            ep2.vni,
            1,
            addr_b,
            t1,
        );
        let mut bind2 = seal_bind_pkt(&a, &server_key.public_key(), ep2.vni, 2, c.public_key());
        let PacketAction::Reply { bytes, .. } =
            handle_packet_concurrent(&st, addr_a, &mut bind2, t1)
        else {
            panic!("expected challenge");
        };
        let c2 = open_challenge(&a, bytes);

        let t2 = t1 + MAC_SECRET_ROTATION_INTERVAL + Duration::from_secs(1);
        st.lock().unwrap().maybe_rotate_mac_secret(t2);
        let t3 = t2 + MAC_SECRET_ROTATION_INTERVAL + Duration::from_secs(1);
        st.lock().unwrap().maybe_rotate_mac_secret(t3);

        // Answer from the SAME addr_a using evicted S1 must be rejected.
        let mut ans2 = seal_answer_pkt(&a, &server_key.public_key(), c2);
        handle_packet_concurrent(&st, addr_a, &mut ans2, t3);
        let mut data2 = disco::geneve_encap_wireguard(ep2.vni, b"evicted");
        assert_eq!(
            handle_packet_concurrent(&st, addr_a, &mut data2, t3),
            PacketAction::Drop,
            "evicted MAC secret must be rejected even from the exact same source address"
        );
    }

    #[test]
    fn unknown_vni_malformed_and_unauthenticated_packets_drop_without_panic() {
        let cfg = test_config();
        let (st, server_key) = make_state(&cfg);
        let now = Instant::now();
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let stranger = DiscoPrivateKey::random();
        let ep = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), now)
            .unwrap();
        let addr_a: SocketAddr = "198.51.100.1:10001".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.2:10002".parse().unwrap();
        let addr_stranger: SocketAddr = "198.51.100.99:9999".parse().unwrap();

        complete_handshake(
            &st,
            &a,
            b.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_a,
            now,
        );
        complete_handshake(
            &st,
            &b,
            a.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_b,
            now,
        );

        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0u8; 3],
            vec![0x40, 0x80, 0x7A, 0x11, 0, 0, 1, 0], // bad version
            vec![0x01, 0x80, 0x7A, 0x11, 0, 0, 1, 0], // non-zero opt len
            disco::geneve_encap_wireguard(ep.vni + 100, b"unknown vni"),
            disco::geneve_encap(ep.vni, GENEVE_PROTOCOL_WIREGUARD, true, b"ctrl wg"),
            disco::geneve_encap_disco(ep.vni, true, b"not disco"),
            seal_bind_pkt(
                &stranger,
                &server_key.public_key(),
                ep.vni,
                1,
                b.public_key(),
            ),
            seal_bind_pkt(&a, &server_key.public_key(), ep.vni, 0, b.public_key()),
            seal_bind_pkt(
                &a,
                &server_key.public_key(),
                ep.vni,
                2,
                stranger.public_key(),
            ),
            disco::geneve_encap_wireguard(ep.vni, b"injected data"),
        ];

        for mut pkt in cases {
            assert_eq!(
                handle_packet_concurrent(&st, addr_stranger, &mut pkt, now),
                PacketAction::Drop
            );
        }
    }

    #[test]
    fn expiry_and_gc_reclaim_unbound_and_idle_endpoints() {
        let cfg = test_config();
        let (st, server_key) = make_state(&cfg);
        let t0 = Instant::now();
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let c = DiscoPrivateKey::random();

        let ep1 = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), t0)
            .unwrap();
        let ep2 = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), c.public_key(), t0)
            .unwrap();
        let addr_a: SocketAddr = "198.51.100.1:10001".parse().unwrap();
        let addr_c: SocketAddr = "198.51.100.3:10003".parse().unwrap();
        complete_handshake(
            &st,
            &a,
            c.public_key(),
            server_key.public_key(),
            ep2.vni,
            1,
            addr_a,
            t0,
        );
        complete_handshake(
            &st,
            &c,
            a.public_key(),
            server_key.public_key(),
            ep2.vni,
            1,
            addr_c,
            t0,
        );

        assert_eq!(st.lock().unwrap().gc(t0 + cfg.bind_lifetime), 0);
        assert_eq!(
            st.lock()
                .unwrap()
                .gc(t0 + cfg.bind_lifetime + Duration::from_secs(1)),
            1
        );
        assert_eq!(st.lock().unwrap().endpoint_count(), 1);
        assert_eq!(st.lock().unwrap().sessions()[0].vni, ep2.vni);

        let mut pkt = disco::geneve_encap_wireguard(ep2.vni, b"one-way");
        assert_eq!(
            handle_packet_concurrent(&st, addr_a, &mut pkt, t0 + Duration::from_secs(200)),
            PacketAction::ForwardData { to: addr_c }
        );
        assert_eq!(st.lock().unwrap().gc(t0 + cfg.steady_state_lifetime), 0);
        assert_eq!(
            st.lock()
                .unwrap()
                .gc(t0 + cfg.steady_state_lifetime + Duration::from_secs(1)),
            1
        );
        assert_eq!(st.lock().unwrap().endpoint_count(), 0);
        let mut stale = disco::geneve_encap_wireguard(ep1.vni, b"stale");
        assert_eq!(
            handle_packet_concurrent(
                &st,
                addr_a,
                &mut stale,
                t0 + cfg.steady_state_lifetime + Duration::from_secs(2)
            ),
            PacketAction::Drop
        );
    }

    #[test]
    fn endpoint_limit_global_and_per_peer_bound_memory_and_recover_after_gc() {
        let mut cfg = test_config();
        cfg.max_endpoints = 3;
        cfg.max_endpoints_per_peer = 2;
        let (st, _) = make_state(&cfg);
        let t0 = Instant::now();

        let peer1 = NodePrivateKey::random().public_key();
        let peer2 = NodePrivateKey::random().public_key();
        let k1 = DiscoPrivateKey::random().public_key();
        let k2 = DiscoPrivateKey::random().public_key();
        let k3 = DiscoPrivateKey::random().public_key();
        let k4 = DiscoPrivateKey::random().public_key();
        let k5 = DiscoPrivateKey::random().public_key();

        let ep1 = st
            .lock()
            .unwrap()
            .allocate_endpoint(Some(peer1), k1, k2, t0)
            .unwrap();
        let _ep2 = st
            .lock()
            .unwrap()
            .allocate_endpoint(Some(peer1), k1, k3, t0)
            .unwrap();

        // Duplicate pair still succeeds even at the per-peer limit.
        assert_eq!(
            st.lock()
                .unwrap()
                .allocate_endpoint(Some(peer1), k2, k1, t0)
                .unwrap()
                .vni,
            ep1.vni
        );

        // Third distinct pair by peer1 hits the per-peer cap (2), not the global cap (3).
        assert!(matches!(
            st.lock()
                .unwrap()
                .allocate_endpoint(Some(peer1), k1, k4, t0),
            Err(RelayServerError::PeerEndpointLimitReached)
        ));

        // Another peer (peer2) can still allocate into the remaining global slot.
        let _ep3 = st
            .lock()
            .unwrap()
            .allocate_endpoint(Some(peer2), k2, k4, t0)
            .unwrap();

        // Now global cap (3) is reached for peer2 too.
        assert!(matches!(
            st.lock()
                .unwrap()
                .allocate_endpoint(Some(peer2), k2, k5, t0),
            Err(RelayServerError::EndpointLimitReached)
        ));

        // After GC reclaims expired endpoints, both per-peer and global counts reset.
        assert_eq!(
            st.lock()
                .unwrap()
                .gc(t0 + cfg.bind_lifetime + Duration::from_secs(1)),
            3
        );
        assert!(
            st.lock()
                .unwrap()
                .allocate_endpoint(
                    Some(peer1),
                    k1,
                    k4,
                    t0 + cfg.bind_lifetime + Duration::from_secs(2)
                )
                .is_ok()
        );
    }

    #[test]
    fn sessions_snapshot_reports_packet_and_byte_counters() {
        let cfg = test_config();
        let (st, server_key) = make_state(&cfg);
        let now = Instant::now();
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let ep = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), now)
            .unwrap();
        let addr_a: SocketAddr = "198.51.100.1:10001".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.2:10002".parse().unwrap();

        complete_handshake(
            &st,
            &a,
            b.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_a,
            now,
        );
        complete_handshake(
            &st,
            &b,
            a.public_key(),
            server_key.public_key(),
            ep.vni,
            1,
            addr_b,
            now,
        );

        let mut pkt = disco::geneve_encap_wireguard(ep.vni, b"hello-relay");
        let expected_len = pkt.len() as u64;
        assert_eq!(
            handle_packet_concurrent(&st, addr_a, &mut pkt, now),
            PacketAction::ForwardData { to: addr_b }
        );

        let sessions = st.lock().unwrap().sessions();
        assert_eq!(sessions.len(), 1);
        let s = &sessions[0];
        assert_eq!(s.vni, ep.vni);
        let a_info = if s.client1.endpoint == Some(addr_a) {
            &s.client1
        } else {
            &s.client2
        };
        assert_eq!(a_info.packets_tx, 1);
        assert_eq!(a_info.bytes_tx, expected_len);
        assert_eq!(a_info.short_disco, short_disco_string(&a.public_key()));
    }

    #[test]
    fn vni_wraps_around_and_skips_in_use_entries() {
        let cfg = test_config();
        let (st, _) = make_state(&cfg);
        let now = Instant::now();
        let k0 = DiscoPrivateKey::random().public_key();
        let k1 = DiscoPrivateKey::random().public_key();
        let k2 = DiscoPrivateKey::random().public_key();
        let k3 = DiscoPrivateKey::random().public_key();

        let first = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, k0, k1, now)
            .unwrap();
        assert_eq!(first.vni, MIN_VNI);

        st.lock().unwrap().next_vni = MAX_VNI;
        let at_max = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, k0, k2, now)
            .unwrap();
        assert_eq!(at_max.vni, MAX_VNI);

        let wrapped = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, k0, k3, now)
            .unwrap();
        assert_eq!(wrapped.vni, MIN_VNI + 1);
    }

    #[test]
    fn closed_server_rejects_allocations_and_clears_status() {
        let cfg = test_config();
        let (st, _) = make_state(&cfg);
        let now = Instant::now();
        let a = DiscoPrivateKey::random().public_key();
        let b = DiscoPrivateKey::random().public_key();
        let _ep = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a, b, now)
            .unwrap();
        assert_eq!(st.lock().unwrap().status().udp_port, Some(0));
        assert_eq!(st.lock().unwrap().status().sessions.len(), 1);

        st.lock().unwrap().close();
        assert_eq!(st.lock().unwrap().status().udp_port, None);
        assert!(st.lock().unwrap().status().sessions.is_empty());
        assert!(matches!(
            st.lock().unwrap().allocate_endpoint(None, a, b, now),
            Err(RelayServerError::Closed)
        ));
    }

    /// Hard-NAT static port-forward candidate: when two STUN servers report different mapped ports
    /// for the same public IP, `(public_ip, uc4_port)` is also advertised (Go `server.go:524-534`).
    #[test]
    fn combine_dynamic_candidates_adds_local_port_on_hard_nat() {
        let s1: SocketAddr = "203.0.113.10:50001".parse().unwrap();
        let s2: SocketAddr = "203.0.113.10:50002".parse().unwrap();
        let got = combine_dynamic_candidates(vec![], &[s1, s2], 40000);
        assert!(got.contains(&s1));
        assert!(got.contains(&s2));
        assert!(
            got.contains(&"203.0.113.10:40000".parse().unwrap()),
            "hard NAT must also advertise public IP with local relay port"
        );

        // When both STUN servers observe the same mapped port, no extra port is synthesized.
        let same = combine_dynamic_candidates(vec![], &[s1, s1], 40000);
        assert!(!same.contains(&"203.0.113.10:40000".parse().unwrap()));
    }

    /// STUN discovery:
    /// 1. Unsolicited STUN response with wrong tx_id is ignored (never learned).
    /// 2. Setting STUN servers wakes the discovery loop promptly and publishes the matched
    ///    reflexive address in the same cycle (not 20+ seconds later).
    /// 3. Replacing STUN servers replaces the whole learned list (old public IP expires).
    #[tokio::test]
    async fn stun_discovery_matches_txid_wakes_immediately_and_replaces_stale_addrs() {
        let server = UdpRelayServer::bind(RelayServerConfig {
            port: 0,
            only_static_addr_ports: false,
            ..Default::default()
        })
        .await
        .unwrap();
        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port_v4());

        // 1. Send an unsolicited STUN response with a random tx_id before any STUN server is set.
        let bogus_addr: SocketAddrV4 = "203.0.113.99:9999".parse().unwrap();
        let sender_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bogus_pkt = encode_stun_success_v4([0xAB; 12], bogus_addr);
        sender_sock.send_to(&bogus_pkt, server_addr).await.unwrap();

        // 2. Stand up fake STUN server #1 returning 203.0.113.10:51001.
        let stun1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun1_addr = stun1.local_addr().unwrap();
        let mapped1: SocketAddrV4 = "203.0.113.10:51001".parse().unwrap();
        let stun1_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = stun1.recv_from(&mut buf).await.unwrap();
            assert!(n >= 20);
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&buf[8..20]);
            let resp = encode_stun_success_v4(tx_id, mapped1);
            stun1.send_to(&resp, from).await.unwrap();
        });

        server.set_stun_servers(vec![stun1_addr]);
        stun1_task.await.unwrap();

        // Poll briefly (well under 2s) until mapped1 is published.
        let a = DiscoPrivateKey::random().public_key();
        let b = DiscoPrivateKey::random().public_key();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(ep) = server.allocate_endpoint(a, b)
                && ep.addr_ports.contains(&SocketAddr::V4(mapped1))
            {
                assert!(
                    !ep.addr_ports.contains(&SocketAddr::V4(bogus_addr)),
                    "unsolicited STUN response with unmatched tx_id must not be learned"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for STUN reflexive address to publish"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // 3. Switch to fake STUN server #2 returning 203.0.113.20:52002: mapped1 must expire and
        //    be replaced by mapped2.
        let stun2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun2_addr = stun2.local_addr().unwrap();
        let mapped2: SocketAddrV4 = "203.0.113.20:52002".parse().unwrap();
        let stun2_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = stun2.recv_from(&mut buf).await.unwrap();
            assert!(n >= 20);
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&buf[8..20]);
            let resp = encode_stun_success_v4(tx_id, mapped2);
            stun2.send_to(&resp, from).await.unwrap();
        });

        server.set_stun_servers(vec![stun2_addr]);
        stun2_task.await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(ep) = server.allocate_endpoint(a, b)
                && ep.addr_ports.contains(&SocketAddr::V4(mapped2))
            {
                assert!(
                    !ep.addr_ports.contains(&SocketAddr::V4(mapped1)),
                    "previous cycle's STUN address must be replaced, not retained forever"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for new STUN reflexive address to replace old one"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        server.close().await;
    }

    /// Rapid close-and-rebind on the exact same port must succeed every time on a single-thread
    /// runtime because `close().await` waits for all tasks to release the socket.
    #[tokio::test(flavor = "current_thread")]
    async fn close_releases_port_immediately_on_single_thread_runtime() {
        let first = UdpRelayServer::bind(RelayServerConfig {
            port: 0,
            only_static_addr_ports: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let port = first.port_v4();
        first.close().await;

        for _ in 0..20 {
            let srv = UdpRelayServer::bind(RelayServerConfig {
                port,
                only_static_addr_ports: true,
                ..Default::default()
            })
            .await
            .expect("re-binding same port right after close().await must succeed");
            assert_eq!(srv.port_v4(), port);
            srv.close().await;
        }
    }

    /// A transient `ConnectionReset` (e.g. Windows `WSAECONNRESET`) in the real receive loop must
    /// not close the relay server and must allow subsequent packets to be processed; a fatal read
    /// error (`BrokenPipe`) closes the server so status reports `udp_port: None` and allocations
    /// return `Err(RelayServerError::Closed)` (Go `server.go:613, 829-839`).
    #[tokio::test]
    async fn read_loop_ignores_nonfatal_connreset_and_closes_on_fatal_error() {
        struct QueueRecv(std::collections::VecDeque<io::Result<(Vec<u8>, SocketAddr)>>);
        impl PacketRecv for QueueRecv {
            async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
                match self.0.pop_front() {
                    Some(Ok((pkt, addr))) => {
                        buf[..pkt.len()].copy_from_slice(&pkt);
                        Ok((pkt.len(), addr))
                    }
                    Some(Err(e)) => Err(e),
                    None => std::future::pending().await,
                }
            }
        }

        let cfg = test_config();
        let server_key = DiscoPrivateKey::random();
        let mut st = RelayServerState::new(server_key.clone(), &cfg);
        st.set_static_addr_ports(vec!["127.0.0.1:41641".parse().unwrap()]);
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let ep = st
            .allocate_endpoint(None, a.public_key(), b.public_key(), Instant::now())
            .unwrap();
        let state = Arc::new(Mutex::new(st));
        let stun_cycle = Arc::new(Mutex::new(None));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let send_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        let bind_pkt = seal_bind_pkt(&a, &server_key.public_key(), ep.vni, 1, b.public_key());
        let mut queue = std::collections::VecDeque::new();
        // Inject two consecutive ConnectionReset errors (non-fatal), then a real Bind packet,
        // then a fatal BrokenPipe error.
        queue.push_back(Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "simulated WSAECONNRESET",
        )));
        queue.push_back(Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "simulated WSAECONNRESET #2",
        )));
        queue.push_back(Ok((bind_pkt, client_addr)));
        queue.push_back(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "simulated fatal read error",
        )));

        packet_read_loop_with(
            QueueRecv(queue),
            send_sock,
            None,
            true,
            state.clone(),
            stun_cycle,
            shutdown_tx,
            shutdown_rx,
        )
        .await;

        // The Bind packet that arrived *after* the two ConnectionReset errors must have produced a
        // real challenge reply sent to `client_sock`.
        let mut reply_buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            client_sock.recv_from(&mut reply_buf),
        )
        .await
        .expect("expected challenge reply after non-fatal ConnectionReset")
        .unwrap();
        let challenge = open_challenge(&a, reply_buf[..n].to_vec());
        assert_eq!(challenge.vni, ep.vni);

        // The subsequent fatal BrokenPipe error must have closed the server.
        let guard = state.lock().unwrap();
        assert_eq!(guard.status().udp_port, None);
        assert!(guard.status().sessions.is_empty());
        drop(guard);
        assert!(matches!(
            state.lock().unwrap().allocate_endpoint(
                None,
                a.public_key(),
                b.public_key(),
                Instant::now()
            ),
            Err(RelayServerError::Closed)
        ));
    }

    /// Reusing a VNI after GC increments `lamport_id`; a stale `ControlCryptoContext` from the
    /// prior allocation must be refused at write-back (sending no reply on Challenge, and not
    /// binding on Answer).
    #[test]
    fn reused_vni_rejects_stale_lamport_id_and_refused_writeback_sends_no_reply() {
        let cfg = test_config();
        let (st, _server_key) = make_state(&cfg);
        let t0 = Instant::now();
        let a = DiscoPrivateKey::random();
        let b = DiscoPrivateKey::random();
        let addr_a: SocketAddr = "198.51.100.1:10001".parse().unwrap();

        // Allocation #1 gets VNI 1, lamport_id 1.
        let ep1 = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), t0)
            .unwrap();
        assert_eq!(ep1.vni, MIN_VNI);
        assert_eq!(ep1.lamport_id, 1);

        // Prepare a control crypto context for allocation #1 (lamport_id = 1).
        let stale_ctx = st
            .lock()
            .unwrap()
            .prepare_control_crypto(ep1.vni, a.public_key(), t0)
            .expect("ctx for ep1");

        // Expire allocation #1 via GC and reset next_vni so allocation #2 reuses the exact same
        // VNI with lamport_id = 2 for the same pair.
        let t1 = t0 + cfg.bind_lifetime + Duration::from_secs(1);
        assert_eq!(st.lock().unwrap().gc(t1), 1);
        st.lock().unwrap().next_vni = ep1.vni;
        let ep2 = st
            .lock()
            .unwrap()
            .allocate_endpoint(None, a.public_key(), b.public_key(), t1)
            .unwrap();
        assert_eq!(ep2.vni, ep1.vni);
        assert_eq!(ep2.lamport_id, 2);

        // 1. Committing a Challenge with stale_ctx (lamport_id = 1) must be refused and return
        //    PacketAction::Drop (no reply sent!).
        let action = commit_control_outcome(
            &st,
            &stale_ctx,
            ControlOutcome::Challenge {
                generation: 7,
                bytes: vec![1, 2, 3],
            },
            addr_a,
            t1,
        );
        assert_eq!(
            action,
            PacketAction::Drop,
            "refused write-back must send no reply"
        );

        // 2. Start a valid handshake on ep2 (lamport_id = 2) so in_progress_generation is 7, then
        //    attempt to complete_bind with stale_ctx (lamport_id = 1): must be refused!
        assert!(st.lock().unwrap().record_in_progress_generation(
            ep2.vni,
            ep2.lamport_id,
            stale_ctx.sender_idx,
            7
        ));
        commit_control_outcome(
            &st,
            &stale_ctx,
            ControlOutcome::AnswerVerified { generation: 7 },
            addr_a,
            t1,
        );
        let sessions = st.lock().unwrap().sessions();
        assert_eq!(sessions[0].client1.endpoint, None);
        assert_eq!(sessions[0].client2.endpoint, None);
    }

    /// Both sockets stay out of the tunnel, and follow a default route that changes later.
    #[tokio::test]
    async fn the_relay_sockets_are_kept_out_of_the_tunnel() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        let _guard = ts_netns::test_hooks::install_bypass_hook(move |addr| {
            seen.lock().unwrap().push(addr);
            Ok(())
        })
        .await;
        let server = UdpRelayServer::bind(RelayServerConfig {
            enable_ipv6: true,
            ..Default::default()
        })
        .await
        .unwrap();
        // Other tests bind relay sockets at the same time, but not at these ports. The IPv6 socket asks
        // for the port that the IPv4 one got, so that port comes once before the bind already.
        let mut ports = vec![(true, server.port_v4(), 1)];
        if server.port_v6() != 0 {
            let before = usize::from(server.port_v6() == server.port_v4());
            ports.push((false, server.port_v6(), before + 1));
        }
        let count = |v4: bool, port: u16| {
            let calls = calls.lock().unwrap();
            let is_it = |addr: &&SocketAddr| addr.is_ipv4() == v4 && addr.port() == port;
            calls.iter().filter(is_it).count()
        };
        assert!(count(true, 0) > 0, "before the bind");
        tokio::time::timeout(Duration::from_secs(5), async {
            while ports
                .iter()
                .any(|&(v4, port, times)| count(v4, port) < times)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("each discovery cycle does it again for both sockets");
        server.close().await;
    }

    /// With one STUN server that drops the first two probes, staggered retransmission within the
    /// 2 s window still learns the public address in the same cycle.
    #[test]
    fn discovery_cycles_take_turns_through_all_stun_servers() {
        let all: Vec<SocketAddr> = (1..=10)
            .map(|n| SocketAddr::from(([192, 0, 2, n], 3478)))
            .chain(["[2001:db8::1]:3478".parse().unwrap()])
            .collect();
        let mut next = 0;
        assert_eq!(next_stun_servers(&all, &mut next), all[..8]);
        let second = next_stun_servers(&all, &mut next);
        assert_eq!(second[..2], all[8..10]);
        assert_eq!(second[2..], all[..6]);
        assert_eq!(next_stun_servers(&all[..3], &mut next).len(), 3);
        assert!(next_stun_servers(&all[10..], &mut next).is_empty());
    }

    #[tokio::test]
    async fn stun_discovery_retransmits_when_first_probe_is_lost() {
        let server = UdpRelayServer::bind(RelayServerConfig {
            port: 0,
            only_static_addr_ports: false,
            ..Default::default()
        })
        .await
        .unwrap();

        let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = stun_sock.local_addr().unwrap();
        let mapped: SocketAddrV4 = "203.0.113.77:54321".parse().unwrap();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // Drop first 2 probes, answer the 3rd.
            for attempt in 0..3 {
                let (n, from) = stun_sock.recv_from(&mut buf).await.unwrap();
                assert!(n >= 20);
                if attempt == 2 {
                    let mut tx_id = [0u8; 12];
                    tx_id.copy_from_slice(&buf[8..20]);
                    let resp = encode_stun_success_v4(tx_id, mapped);
                    stun_sock.send_to(&resp, from).await.unwrap();
                }
            }
        });

        server.set_stun_servers(vec![stun_addr]);
        tokio::time::timeout(Duration::from_secs(3), stun_task)
            .await
            .expect("STUN server should receive retransmitted probes within 2 s")
            .unwrap();

        let a = DiscoPrivateKey::random().public_key();
        let b = DiscoPrivateKey::random().public_key();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(ep) = server.allocate_endpoint(a, b)
                && ep.addr_ports.contains(&SocketAddr::V4(mapped))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for retransmitted STUN address"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        server.close().await;
    }

    /// Setting STUN servers after the initial discovery cycle has already finished and parked in
    /// its 20–26 s sleep must wake the loop immediately (well under 1 s).
    #[tokio::test]
    async fn stun_discovery_wakes_sleeping_loop_when_servers_arrive() {
        let server = UdpRelayServer::bind(RelayServerConfig {
            port: 0,
            only_static_addr_ports: false,
            ..Default::default()
        })
        .await
        .unwrap();

        // Wait until the initial empty discovery cycle has completed and the loop is parked.
        let mut cycles = server.discovery_cycles_rx.clone();
        tokio::time::timeout(Duration::from_secs(2), async {
            while *cycles.borrow() < 1 {
                cycles.changed().await.unwrap();
            }
        })
        .await
        .expect("initial discovery cycle should finish promptly");

        let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = stun_sock.local_addr().unwrap();
        server.set_stun_servers(vec![stun_addr]);

        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), stun_sock.recv_from(&mut buf))
            .await
            .expect("sleeping discovery loop must wake immediately on set_stun_servers")
            .unwrap();
        assert!(n >= 20);
        server.close().await;
    }

    /// End-to-end loopback test: two real [`MagicSock`] relay clients complete the 3-way bind
    /// handshake, exchange relayed disco Ping/Pong, and relay WireGuard datagrams bidirectionally
    /// through a real [`UdpRelayServer`] over loopback UDP sockets.
    #[tokio::test]
    async fn end_to_end_relays_traffic_between_two_magicsock_clients_over_loopback() {
        let server = UdpRelayServer::bind(RelayServerConfig {
            port: 0,
            only_static_addr_ports: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port_v4());
        server.set_static_addr_ports(vec![server_addr]);

        let disco_a = DiscoPrivateKey::random();
        let disco_b = DiscoPrivateKey::random();
        let node_a = NodePrivateKey::random().public_key();
        let node_b = NodePrivateKey::random().public_key();
        let disco_a_pub = disco_a.public_key();
        let disco_b_pub = disco_b.public_key();

        let sock_a = MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_a.clone(), node_a)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(move |dk, nk| {
                *dk == disco_b_pub && nk.is_none_or(|n| *n == node_b)
            }))
            .with_peer_cap_version(Arc::new(move |_| {
                ts_capabilityversion::CapabilityVersion::new(121)
            }));
        let sock_b = MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco_b.clone(), node_b)
            .await
            .unwrap()
            .with_binding_verifier(Arc::new(move |dk, nk| {
                *dk == disco_a_pub && nk.is_none_or(|n| *n == node_a)
            }))
            .with_peer_cap_version(Arc::new(move |_| {
                ts_capabilityversion::CapabilityVersion::new(121)
            }));

        sock_a.allow_loopback_relay();
        sock_b.allow_loopback_relay();

        let endpoint = server.allocate_endpoint(disco_a_pub, disco_b_pub).unwrap();
        assert_eq!(endpoint.addr_ports, vec![server_addr]);

        let mut cmm_for_a =
            disco::seal_call_me_maybe_via(&disco_b, &disco_a_pub, &endpoint).unwrap();
        let mut cmm_for_b =
            disco::seal_call_me_maybe_via(&disco_a, &disco_b_pub, &endpoint).unwrap();
        sock_a
            .handle_relayed_disco(
                &mut cmm_for_a,
                DerpSource {
                    node_key: node_b,
                    region_id: 1,
                },
            )
            .await;
        sock_b
            .handle_relayed_disco(
                &mut cmm_for_b,
                DerpSource {
                    node_key: node_a,
                    region_id: 1,
                },
            )
            .await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while sock_a.relay_path(&disco_b_pub).is_none() || sock_b.relay_path(&disco_a_pub).is_none()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for both MagicSock clients to confirm relay path"
            );
            tokio::select! {
                _ = sock_a.recv_data_batch() => {}
                _ = sock_b.recv_data_batch() => {}
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }

        assert_eq!(
            sock_a.relay_path(&disco_b_pub),
            Some((server_addr, endpoint.vni))
        );
        assert_eq!(
            sock_b.relay_path(&disco_a_pub),
            Some((server_addr, endpoint.vni))
        );

        let msg_ab = b"\x04\x00\x00\x00hello-from-a-via-relay";
        sock_a.send_wireguard(&disco_b_pub, msg_ab).await.unwrap();
        let rx_b = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let batch = sock_b.recv_data_batch().await.unwrap();
                for pkt in batch {
                    if pkt.from_disco == disco_a_pub {
                        return pkt.data;
                    }
                }
            }
        })
        .await
        .expect("B did not receive relayed datagram from A");
        assert_eq!(rx_b.as_ref(), msg_ab);

        let msg_ba = b"\x04\x00\x00\x00hello-from-b-via-relay";
        sock_b.send_wireguard(&disco_a_pub, msg_ba).await.unwrap();
        let rx_a = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let batch = sock_a.recv_data_batch().await.unwrap();
                for pkt in batch {
                    if pkt.from_disco == disco_b_pub {
                        return pkt.data;
                    }
                }
            }
        })
        .await
        .expect("A did not receive relayed datagram from B");
        assert_eq!(rx_a.as_ref(), msg_ba);

        let status = server.status();
        assert_eq!(status.udp_port, Some(0));
        assert_eq!(status.sessions.len(), 1);
        let sess = &status.sessions[0];
        assert_eq!(sess.vni, endpoint.vni);
        assert!(sess.client1.endpoint.is_some());
        assert!(sess.client2.endpoint.is_some());
        assert!(sess.client1.packets_tx >= 1);
        assert!(sess.client2.packets_tx >= 1);

        server.close().await;
    }
}

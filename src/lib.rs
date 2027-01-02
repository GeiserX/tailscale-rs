//! A work-in-progress [Tailscale](https://tailscale.com/blog/how-tailscale-works) library.
//!
//! `tailscale` allows Rust programs to connect to a tailnet and exchange traffic with peers over
//! TCP and UDP. It can communicate with other `tailscale`-based peers, `tailscaled` (the Tailscale
//! Go client), `tsnet`, and `libtailscale` via public DERP servers.
//!
//! <div class="warning">
//! `tailscale` is unstable and insecure.
//!
//! We welcome enthusiasm and interest, but please **do not** build production software using these
//! libraries or rely on it for data privacy until we have a chance to batten down some hatches and
//! complete a third-party audit.
//!
//! See the [Caveats section](#caveats) for more details.
//! </div>
//!
//! For language bindings, see the following crates:
//!
//! - C: [ts_ffi](https://docs.rs/ts_ffi)
//! - Python: [ts_python](https://docs.rs/ts_python)
//! - Elixir: [ts_elixir](https://docs.rs/ts_elixir)
//!
//! For instructions on how to run tests, lints, etc., see [CONTRIBUTING.md]. For the high-level
//! architecture and repository layout, see [ARCHITECTURE.md].
//!
//! ## Code Sample
//!
//! A simple UDP client that periodically sends messages to a tailnet peer at `100.64.0.1:5678`:
//!
//! ```no_run
//! # use std::{
//! #     time::Duration,
//! #     net::Ipv4Addr,
//! #     error::Error,
//! # };
//! #
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn Error>> {
//! // Open a new connection to the tailnet
//! let dev = tailscale::Device::new(
//!     &tailscale::Config::default_with_key_file("tsrs_keys.json").await?,
//!     Some("YOUR_AUTH_KEY_HERE".to_owned()),
//! ).await?;
//!
//! // Bind a UDP socket on our tailnet IP, port 1234
//! let sock = dev.udp_bind((dev.ipv4_addr().await?, 1234).into()).await?;
//!
//! // Send a packet containing "hello, world!" to 100.64.0.1:5678 once per second
//! loop {
//!     sock.send_to((Ipv4Addr::new(100, 64, 0, 1), 5678).into(), b"hello, world!").await?;
//!     tokio::time::sleep(Duration::from_secs(1)).await;
//! }
//! # }
//! ```
//!
//! Additional examples of using the `tailscale` crate can be found in the [`examples/`] directory.
//!
//! ## Using `tailscale`
//!
//! To use this crate or the language bindings, you will need to set the `TS_RS_EXPERIMENT` env var
//! to `this_is_unstable_software`. We'll remove this requirement after a third-party code/cryptography
//! audit and any necessary fixes.
//!
//! Under the hood, we use Tokio for our async runtime. You must also use Tokio, any kind and most
//! configurations of Tokio runtimes should work, but there must be one available when you call any
//! async API functions. The easiest way to do this is to use `#[tokio::main]`, see the
//! [Tokio docs](https://docs.rs/tokio) for more information. In the future, we would like to limit
//! our reliance on Tokio so that there are alternatives for users of other async runtimes.
//!
//! ## Caveats
//!
//! This software is still a work-in-progress! We are providing it in the open at this stage out of
//! a belief in open-source and to see where the community runs with it, but please be aware of a
//! few important considerations:
//!
//! - This implementation contains unaudited cryptography and hasn't undergone a comprehensive
//!   security analysis. Conservatively, assume there could be a critical security hole meaning
//!   anything you send or receive could be in the clear on the public Internet.
//! - There are no compatibility guarantees at the moment. This is early-days software - we may
//!   break dependent code in order to get things right.
//! - Direct peer-to-peer connections via NAT traversal are implemented (STUN-discovered endpoints
//!   and Disco, with `CallMeMaybe` hole-punching over DERP), with DERP relays as the fallback when
//!   no direct path is available. Hard/symmetric NATs get the same single fixed-local-port candidate
//!   (`EndpointSTUN4LocalPort`) Go Tailscale uses; behind a NAT with no static port mapping a flow
//!   may still stay relayed through DERP, which caps its throughput. (Upstream Go does **not** do a
//!   "256-port birthday-paradox spray" — that is a common misconception; the single-candidate guess
//!   is the actual behavior, and this fork matches it.)
//!
//! ## Feature Flags
//!
//! - `axum`: enables the `axum` module, which enables you to run an `axum` HTTP server on top
//!   of a [`netstack::TcpListener`].
//! - `tsnet`: enables the `tsnet` module — a Go-idiomatic `tsnet.Server`-shaped facade over
//!   [`Device`] and [`Config`]. Set fields, then call `up`/`listen`/`dial`/`loopback`/`close`/…, and
//!   the wrapped [`Device`] is built and started lazily on the first call (Go's "fields may be
//!   changed until the first method call"). A thin ergonomics layer only — same engine, same typed
//!   returns. See the [`tsnet` module docs] for the full Go `tsnet.Server` → Rust API mapping.
//!
//! ## Platform Support
//!
//! `tailscale` currently supports the following platforms:
//!
//! - Linux (x86_64 and ARM64)
//! - macOS (ARM64)
//!
//! ## Component crates
//!
//! The following crates are part of the tailscale-rs project and are dependencies of this one. For
//! many tasks, just this crate should be sufficient and these other crates are an implementation detail.
//! There are other crates too, see [ARCHITECTURE.md]
//! or the [GitHub repo](https://github.com/tailscale/tailscale-rs).
//!
//! - [ts_runtime](https://docs.rs/ts_runtime): for each API-level `Device`, the runtime uses an actor
//!   architecture to manage the lifecycle of the control client, data plane components, netstack, etc.
//!   A message bus passes updates and communications between these top-level actors.
//! - [ts_netcheck](https://docs.rs/ts_netcheck): checks network availability and reports latency to
//!   DERP servers in different regions.
//! - [ts_netstack_smoltcp](https://docs.rs/ts_netstack_smoltcp): a [smoltcp](https://docs.rs/smoltcp)-based
//!   network stack that processes Layer 3+ packets to/from the overlay network.
//! - [ts_control](https://docs.rs/ts_control): control plane client that handles registration,
//!   authorization/authentication, configuration, and streaming updates.
//! - [ts_dataplane](https://docs.rs/ts_dataplane): wires all the individual data plane functions together,
//!   flowing inbound and outbound packets through the components in the correct order.
//! - [ts_tunnel](https://docs.rs/ts_tunnel): a partial implementation of the WireGuard specification
//!   that protects all data plane traffic, and is interoperable with other WireGuard clients, including Tailscale clients.
//! - [ts_cli_util](https://docs.rs/ts_cli_util): helpers for writing command line tools and initializing
//!   logging, used in examples.
//! - [ts_disco_protocol](https://docs.rs/ts_disco_protocol): incomplete implementation of Tailscale's
//!   discovery protocol (disco).
//!
//! [ARCHITECTURE.md]: https://github.com/tailscale/tailscale-rs/blob/main/ARCHITECTURE.md
//! [CONTRIBUTING.md]: https://github.com/tailscale/tailscale-rs/blob/main/CONTRIBUTING.md
//! [`examples/`]: https://github.com/tailscale/tailscale-rs/blob/main/examples/README.md
//! [open an issue]: https://github.com/tailscale/tailscale-rs/issues
//! [`axum` HTTP server]: https://docs.rs/axum/latest/axum/
//! [`tsnet` module docs]: https://docs.rs/geiserx_tailscale/latest/tailscale/tsnet/

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

#[doc(inline)]
pub use config::Config;
#[doc(inline)]
pub use error::{Error, InternalErrorKind};
// Re-exported so a downstream crate depending only on `tailscale` can name the auth-key secret type
// for [`Device::new_with_secret`] without taking a separate, version-pinned dependency on `secrecy`
// (which would risk a `SecretString`-type mismatch if the two `secrecy` majors diverged). Callers
// pass `tailscale::SecretString`; `secrecy` is a pure-Rust wrapper (no aws-lc/openssl/ring).
pub use secrecy::SecretString;
#[doc(inline)]
pub use ts_control::ExitNodeSelector;
#[doc(inline)]
pub use ts_control::Node as NodeInfo;
#[doc(inline)]
pub use ts_control::{AuthKind as LoginEvent, LoginFlags};
#[doc(inline)]
pub use ts_runtime::control_runner::{LoginError, LoginProgress};
// Re-exported so an embedder authorising an inbound connection on `WhoIs::user_profile` can name
// the profile type — and match on its `groups` — through the `tailscale` facade alone, without
// taking a direct dependency on `ts_control`.
/// The version control offers, from [`Device::watch_client_version`] (Go `tailcfg.ClientVersion`).
#[doc(inline)]
pub use ts_control::ClientVersion;
/// A user's id in the tailnet (Go `tailcfg.UserID`), the key of [`Device::user_profile`].
pub use ts_control::UserId;
#[doc(inline)]
pub use ts_control::UserProfile;
#[doc(inline)]
pub use ts_control::tls::{CertifiedKey, TlsAcceptor, TlsStream};
#[doc(inline)]
pub use ts_control::{
    CertError, ConfigError, MISSING_CERT_RPC, ServeConfig, ServeState, ServeTarget,
};
/// The netmap DNS configuration returned by [`Device::dns_config`] (Go `netmap.NetworkMap.DNS`).
#[doc(inline)]
pub use ts_control::{DnsConfig, DnsRecord, DnsResolver, ExtraRecord};
/// The host facts returned by [`Device::host_info`] (Go `hostinfo.New()`).
#[doc(inline)]
pub use ts_control::{EnvType, HostInfoData};
#[doc(inline)]
pub use ts_control::{ExitProxyConfig, ExitProxyScheme};
/// The Go-shaped sub-types of [`ServeState`] (Go `ipn.TCPPortHandler`, `ipn.WebServerConfig`, …).
#[doc(inline)]
pub use ts_control::{
    HostPort, HttpHandler, ServeConfigError, ServiceConfig, TcpPortHandler, WebServerConfig,
};
pub use ts_control::{
    IdTokenError, LogoutError, ServiceError, ServiceMode, SetDnsError, SetDnsInternalErrorKind,
    SshAccept, SshAction, SshConnIdentity, SshDecision, SshDenyReason, SshPolicy, SshPrincipal,
    SshRequestedUser, SshRule, StableNodeId, StableTailnetId,
};
// Re-exported so the application data-path transport can be selected through the `tailscale`
// facade alone: `Config::transport_mode` is `TransportMode` (default `Netstack`; `Tun(TunConfig {
// name, mtu })` for a real kernel TUN interface). Both are `pub` in `ts_control` but were not
// reachable through this facade, forcing downstream crates to depend on `ts_control` directly just
// to name them.
/// What [`Device::cert_status`] reports for a domain (Go `tailcfg.C2NTLSCertInfo`).
#[cfg(feature = "acme")]
#[doc(inline)]
pub use ts_control::TlsCertInfo;
/// Client audit log wire types, RPC error, and timeout (Go `tailcfg.AuditLogRequest`).
#[doc(inline)]
pub use ts_control::{
    AUDIT_LOG_TIMEOUT, AUDIT_NODE_DISCONNECT, AuditLogError, AuditLogInternalErrorKind,
    AuditLogRequest, ClientAuditAction,
};
pub use ts_control::{
    AppConnectorRouteInfo, LinuxNetfilter, NetfilterMode, ProgramInfo, TransportMode, TunConfig,
};
/// The DERP map returned by [`Device::derp_map`] (Go `tailcfg.DERPMap`), with the types of its
/// fields.
#[doc(inline)]
pub use ts_control::{
    DerpHomeParams, DerpIpUsage, DerpRegionId, DerpStunPort, FoldedDerpMap, GoDerpNode,
    GoDerpRegion,
};
#[doc(inline)]
pub use ts_control::{PingResult, PingType};
/// The answer and the error of [`Device::web_client_init`] and [`Device::web_client_wait`].
#[doc(inline)]
pub use ts_control::{WebClientAuthResponse, WebClientError, WebClientInternalErrorKind};
use ts_netstack_smoltcp::{CreateSocket, netcore::Channel};
/// Persistent per-profile client audit log queue and disconnect policy (Go `ipn/auditlog/`).
#[doc(inline)]
pub use ts_runtime::audit_log::{
    AuditLogEntry, AuditLogStore, AuditLogTransport, AuditLogger, AuditLoggerError,
    AuditLoggerOpts, AuditStorageError, AuditTransaction, DEFAULT_AUDIT_LOG_FILENAME,
    DEFAULT_BACKOFF_MAX, DEFAULT_BACKOFF_MIN, DEFAULT_BACKOFF_MULTIPLIER, DEFAULT_RETRY_LIMIT,
    DisconnectPolicy, DisconnectPolicyError, FileAuditLogStore, MemoryAuditLogStore,
    check_disconnect_policy, delete_audit_records,
};
#[doc(inline)]
pub use ts_runtime::fallback_tcp::{
    FallbackConnFuture, FallbackConnHandler, FallbackDecision, FallbackTcpHandle,
};
#[doc(inline)]
pub use ts_runtime::health;
use ts_runtime::peer_tracker::PeerRefresh;
/// The route-reachability report of [`Device::route_check`] (Go `routecheck.Report`).
#[doc(inline)]
pub use ts_runtime::routecheck::{ReachableRouter, RouteCheckReport};
#[doc(inline)]
pub use ts_runtime::taildrop::WaitingFile;
#[doc(inline)]
pub use ts_runtime::{
    AppConnectorRouteSnapshot, BackendState, BindParseError, DeviceState, DnsQueryResult,
    EngineStatus, ExitNodeSuggestion, FileTarget, FullNetcheckReport, HealthState,
    IpnBusResumeHandle, IpnBusWatcher, Location, NetcheckReport, NetcheckReportConfig,
    NetcheckReportError, Notify, NotifyWatchOpt, PeerPatch, PeerState, PeerTraffic,
    PeerWireGuardState, PingError, PortMapFacets, PortMapProbeResult, PortMapStatus,
    ProbeBindConfig, RegionLatency, RegistrationError, RelayClientInfo, RelayServerSession,
    RelayServerStatus, SessionProtocol, Severity, Status, StatusNode, TaildropTargetStatus,
    TailnetStatus, TkaLogEntry, TkaWriteError, UnhealthyState, UnhealthyStateAction, WarnableCode,
    WatchError, WhoIs, WhoIsProto,
};
#[cfg(feature = "tun")]
#[doc(inline)]
pub use ts_runtime::{HostNetError, clean_up_dns};
/// The interactive-login URL type returned by [`Device::pop_browser_url`].
#[doc(inline)]
pub use url::Url;

#[cfg(feature = "axum")]
pub mod axum;
pub mod config;
mod dial;
mod error;
#[cfg(feature = "hyper")]
pub mod http;
mod loopback;
#[cfg(feature = "ssh")]
pub mod ssh;
mod state_file;
#[cfg(feature = "tsnet")]
pub mod tsnet;

#[doc(inline)]
pub use dial::{ConnectedUdpSocket, DialConn};
#[doc(inline)]
pub use loopback::LoopbackHandle;

/// How a program connects to a tailnet and communicates with peers.
///
/// The `Device` connects to the control plane, registers itself with the tailnet, and communicates
/// with tailnet peers. Its tailnet identity is determined by the key state provided at
/// construction-time.
pub struct Device {
    runtime: ts_runtime::Runtime,
    /// Authority allowed in an SSH check URL.
    #[cfg(feature = "ssh")]
    control_server_url: url::Url,
    /// Command channel to the netstack with the sockets of this process. In TUN transport mode it
    /// shares the node's addresses with the kernel.
    channel: Channel,
    /// Whether the node uses its tailnet IPv6 address (`Config::enable_ipv6`, and always in TUN
    /// mode). Captured at construction; used by [`Device::listen_service`] to decide whether an
    /// IPv6 VIP-service address is bindable (the netstack only accepts IPv6 overlay addresses when
    /// this is set).
    enable_ipv6: bool,
    /// The stored Serve config + its live per-port accept loops (`tsnet`'s `Get/SetServeConfig` +
    /// serving runtime). Built lazily on the first [`Device::set_serve_config`] (it needs this
    /// node's overlay IPv4, only known after registration). Held here so its accept loops abort when
    /// the `Device` drops; `None` (empty config) until the first `set`.
    serve: std::sync::Mutex<Option<ts_runtime::serve::ServeManager>>,
    /// The live Funnel ingress managers, one per port (`tsnet`'s `ListenFunnel` data path), built on
    /// [`Device::listen_funnel`](crate::Device::listen_funnel). Held here so its TLS-termination pump and the installed peerAPI
    /// ingress sink stay alive until the receiver closes or the `Device` drops. Empty until the first `listen_funnel`.
    funnel: ts_runtime::funnel::FunnelSlot,
    /// The listeners of [`Device::listen_tls_streams`](crate::Device::listen_tls_streams), one per port.
    tls: ts_runtime::funnel::FunnelSlot,
    /// Whether an earlier run stored the node key after control accepted it. The engine itself
    /// always has a key, so only [`tsnet::Server`], which loads it, can tell.
    #[cfg(feature = "tsnet")]
    stored_node_key: bool,
}

/// Map a [`ts_runtime::taildrop::TaildropError`] to the device-facing [`Error`]. `Error` is a
/// `Copy` enum with no payload, so the I/O detail string is dropped, but the *kind* is preserved so
/// a caller can still distinguish the actionable cases: an invalid name →
/// [`InternalErrorKind::BadRequest`], an in-progress conflict → [`InternalErrorKind::AlreadyExists`],
/// a missing file → [`InternalErrorKind::NotFound`], and any other filesystem failure →
/// [`InternalErrorKind::Io`].
fn taildrop_err(e: ts_runtime::taildrop::TaildropError) -> Error {
    use ts_runtime::taildrop::TaildropError;
    match e {
        TaildropError::InvalidFileName => Error::Internal(InternalErrorKind::BadRequest),
        TaildropError::FileExists | TaildropError::Busy => {
            Error::Internal(InternalErrorKind::AlreadyExists)
        }
        TaildropError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
            Error::Internal(InternalErrorKind::NotFound)
        }
        TaildropError::Io(_) => Error::Internal(InternalErrorKind::Io),
    }
}

// Go returns ErrNoTaildrop when the manager is unavailable (feature/taildrop/retrieve.go:65-68).
async fn await_taildrop_files(
    store: Option<&ts_runtime::taildrop::TaildropStore>,
) -> Result<Vec<WaitingFile>, Error> {
    store
        .ok_or(Error::Internal(InternalErrorKind::BadRequest))?
        .await_waiting_files()
        .await
        .map_err(|_| Error::Internal(InternalErrorKind::Actor))
}

/// Map a [`ts_runtime::taildrop_send::TaildropSendError`] (the Taildrop *sender*) to the
/// device-facing [`Error`]. The send-side conflict/forbidden/unexpected-status cases all reduce to
/// `BadRequest` (the peer refused the transfer for a request-level reason), a dial failure or
/// timeout to `Timeout`, an invalid name to `BadRequest`, and any stream I/O failure to `Io`.
fn taildrop_send_err(e: ts_runtime::taildrop_send::TaildropSendError) -> Error {
    use ts_runtime::taildrop_send::TaildropSendError;
    match e {
        TaildropSendError::Connect | TaildropSendError::Timeout => Error::Timeout,
        TaildropSendError::InvalidName
        | TaildropSendError::Forbidden
        | TaildropSendError::Conflict
        | TaildropSendError::UnexpectedStatus(_) => Error::Internal(InternalErrorKind::BadRequest),
        TaildropSendError::Io => Error::Internal(InternalErrorKind::Io),
    }
}

/// Resolve the peerAPI destination for a Taildrop send, preferring the peer tracker's current
/// record over the caller-held `snapshot`.
///
/// Split out of [`Device::send_file`] so the decision is testable without a live device. The two
/// refusals are the ones `send_file` documents:
///
/// - an [`expired`][ts_control::Node::expired] peer is refused with [`Error::PeerKeyExpired`], the
///   reason rather than a generic bad request — Go `LocalBackend.pingPeerAPI` answers "peer's node
///   key has expired" here. Checked before `peerapi_addr`, which also refuses an expired peer but
///   can only say `None`; being able to name the cause is why an expired peer is kept in the netmap
///   instead of dropped from it.
/// - the destination comes only from the peer's own node record, and is asserted to be a Tailscale
///   CGNAT address before it is dialed, so a malformed record cannot steer the PUT at a non-tailnet
///   host.
///
/// `refresh` is what the peer tracker knows now ([`ts_runtime::peer_tracker::RefreshPeer`]): the
/// row with the snapshot's control node id, else the row with its stable id (the same node can live
/// on under a new control node id, at a new address, and control may since have given the old
/// address to another peer). The tracker decides this in one step, so the lookups and the netmap
/// check cannot see two different netmaps.
///
/// [`PeerRefresh::Withdrawn`] means a live map or a cache replay under the boot key arrived
/// without the peer. Control may have given its address to another node. The upload checks
/// neither node id nor node key, so dialing the snapshot could hand the file to that node; the send
/// is refused with [`InternalErrorKind::NotFound`], as Go answers a send to a peer missing from its
/// netmap with "node not found" (`feature/taildrop/localapi.go:108-117`). A cache replay under
/// another key leaves the peer set unknown ([`PeerRefresh::NoNetmap`]) until a live map arrives.
/// In that case the snapshot is all there is, and the CGNAT assertion still bounds the send.
fn taildrop_dst(
    snapshot: &NodeInfo,
    refresh: &PeerRefresh,
    self_has_v4: bool,
    self_has_v6: bool,
) -> Result<SocketAddr, Error> {
    let peer = match refresh {
        PeerRefresh::Current(current) => current.as_ref(),
        PeerRefresh::Withdrawn => return Err(Error::Internal(InternalErrorKind::NotFound)),
        PeerRefresh::NoNetmap => snapshot,
    };

    if peer.expired {
        return Err(Error::PeerKeyExpired);
    }

    let dst = peer
        .peerapi_addr_for(self_has_v4, self_has_v6)
        .ok_or(Error::Internal(InternalErrorKind::BadRequest))?;
    if !ts_control::is_tailscale_ip(dst.ip()) {
        return Err(Error::Internal(InternalErrorKind::BadRequest));
    }

    Ok(dst)
}

/// Resolve the effective auth key at the [`Device::new`] boundary: an explicit `auth_key` argument
/// takes precedence over [`Config::auth_key`].
pub(crate) fn effective_device_auth_key(
    config: &Config,
    auth_key: Option<String>,
) -> Option<String> {
    auth_key.or_else(|| config.auth_key.clone())
}

/// Resolve the effective registration auth key from `auth_key` plus the config's
/// workload-identity-federation (WIF) / OAuth-client fields.
///
/// With the `identity-federation` feature enabled, an OAuth client secret (`tskey-client-…`) or a
/// `client_id` + (`id_token` | `audience`) is exchanged for a Tailscale auth key against the SaaS
/// admin API before registration (Go `tsnet.Server`'s `resolveAuthKey`). Without the feature this is
/// a pure pass-through: `auth_key` is returned unchanged and the WIF config fields are ignored, so
/// the default build is byte-identical to before.
#[cfg(feature = "identity-federation")]
async fn resolve_auth_key(
    config: &Config,
    auth_key: Option<String>,
) -> Result<Option<String>, Error> {
    let wif = ts_control::WifConfig {
        auth_key,
        client_id: config.client_id.clone(),
        client_secret: config.client_secret.clone(),
        id_token: config.id_token.clone(),
        audience: config.audience.clone(),
        tags: config.requested_tags.clone(),
        auth_exchange_attempts: config.auth_exchange_attempts,
    };
    ts_control::resolve_auth_key(&wif, &config.control_server_url)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "resolving auth key via workload-identity federation");
            Error::Internal(InternalErrorKind::BadRequest)
        })
}

/// Pass-through when the `identity-federation` feature is disabled: the auth key is used as-is and
/// the WIF config fields have no effect (matching Go, where the federation path is compiled out
/// unless its optional feature is linked).
#[cfg(not(feature = "identity-federation"))]
async fn resolve_auth_key(
    _config: &Config,
    auth_key: Option<String>,
) -> Result<Option<String>, Error> {
    Ok(auth_key)
}

impl Device {
    /// Create a device from the given [`Config`] and auth key.
    ///
    /// Internally, this will spawn multiple asynchronous actors onto a Tokio runtime.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use tailscale::*;
    /// let dev = Device::new(
    ///     &Config::default_with_key_file("tsrs_keys.json").await?,
    ///     Some("MY_AUTH_KEY".to_string()),
    /// ).await?;
    /// # Ok(()) }
    /// ```
    pub async fn new(config: &Config, auth_key: Option<String>) -> Result<Self, Error> {
        Self::new_with_login(config, auth_key, LoginFlags::default()).await
    }

    /// Like [`new`](Self::new), with the flags of the first login.
    ///
    /// With [`LoginFlags::INTERACTIVE`] a node that logged in before logs in again with a new node key
    /// at once, also if its old key is still good (Go `tailscale up --force-reauth`). It stays the same
    /// machine. There is one registration for one login, so an auth key that works only once is enough.
    /// Without an auth key the device shows a login URL.
    ///
    /// - [`watch_key_state`](Self::watch_key_state) holds the old node key until control has accepted
    ///   the new one. After a refusal the old key still works: start again with [`new`](Self::new).
    /// - Store the new key as soon as it is there. If the program ends before that, the next start has
    ///   only the old key, which control no longer takes: the node needs one more login, and an auth key
    ///   that works only once is spent by then. It stays the same machine.
    /// - While Tailnet Lock is on, or its stored state cannot be read, the device sends nothing and
    ///   reports [`RegistrationError::TailnetLocked`], unless the auth key is signed for the lock.
    /// - Use it for one start that a person asked for. A program that starts every time like this gets a
    ///   new node key every time.
    /// - Use it only for a node that logged in before, and [`new`](Self::new) for a new one. The device
    ///   cannot tell whether control knows its node key, and names it as the old key in any case.
    ///   Headscale 0.28.0 adds a new node as usual then. Other control servers were not tried.
    pub async fn new_with_login(
        config: &Config,
        auth_key: Option<String>,
        login: LoginFlags,
    ) -> Result<Self, Error> {
        check_magic_env()?;
        config.validate()?;

        // Resolve the effective registration auth key. The explicit `auth_key` argument wins; if it
        // is `None`, fall back to `config.auth_key` (Go `tsnet.Server.AuthKey`). When the
        // `identity-federation` feature is enabled, the resolved key is further passed through the
        // WIF / OAuth-client bootstrap, which exchanges an OAuth client secret (`tskey-client-…`) or
        // an IdP-issued OIDC token for a Tailscale auth key before registration (SaaS-only).
        let auth_key = effective_device_auth_key(config, auth_key);
        let auth_key = resolve_auth_key(config, auth_key).await?;

        let keys = (&config.key_state).into();
        let rt =
            ts_runtime::Runtime::spawn_with_login(config.into(), auth_key, keys, login).await?;
        // If `channel()` fails, or if `Device::new` is cancelled while
        // awaiting `channel()`, shut the runtime down explicitly so any registration control
        // accepted in that window is not abandoned without a clean shutdown.
        let (rt, channel) = finish_runtime_channel(
            rt,
            async |rt: &ts_runtime::Runtime| rt.channel().await,
            async |rt: ts_runtime::Runtime| {
                rt.graceful_shutdown(Some(Duration::from_secs(5))).await;
            },
        )
        .await?;

        Ok(Self {
            enable_ipv6: rt.tailnet_ipv6(),
            runtime: rt,
            #[cfg(feature = "ssh")]
            control_server_url: config.control_server_url.clone(),
            channel,
            serve: std::sync::Mutex::new(None),
            funnel: Default::default(),
            tls: Default::default(),
            #[cfg(feature = "tsnet")]
            stored_node_key: false,
        })
    }

    /// Create a device from the given [`Config`] and a [`SecretString`] auth key.
    ///
    /// This is a back-compat-preserving convenience over [`new`](Self::new) for callers that already
    /// hold the registration auth key as a [`secrecy::SecretString`] (e.g. a daemon that keeps the
    /// pre-auth key wrapped end-to-end). It lets the caller avoid materializing a plain `String` at
    /// the engine boundary: the secret is exposed only on the last inch, immediately before being
    /// handed to [`new`](Self::new).
    ///
    /// # Honesty about the plaintext window
    ///
    /// This closes the *caller's* boundary, **not** the engine's internal handling. The engine still
    /// resolves the auth key to a plain `String` internally for registration (the plaintext `String`
    /// window inside the engine is identical to calling [`new`](Self::new) directly) — this method
    /// does not make the engine itself secret-clean. If you call [`new`](Self::new) you create that
    /// `String` yourself; if you call this you do not, but the engine creates one either way.
    ///
    /// Passing `None` is equivalent to `new(config, None)` (falls back to `config.auth_key`).
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use tailscale::*;
    /// let dev = Device::new_with_secret(
    ///     &Config::default_with_key_file("tsrs_keys.json").await?,
    ///     Some(SecretString::from("MY_AUTH_KEY")),
    /// ).await?;
    /// # Ok(()) }
    /// ```
    pub async fn new_with_secret(
        config: &Config,
        auth_key: Option<SecretString>,
    ) -> Result<Self, Error> {
        use secrecy::ExposeSecret as _;

        // Expose the secret on the last inch and delegate to `new`, so the spawn/registration path
        // is shared verbatim (no duplicated runtime-spawn logic) and the engine-internal plaintext
        // window is byte-for-byte identical to a direct `new` call.
        let plain = auth_key.map(|s| s.expose_secret().to_string());
        Self::new(config, plain).await
    }

    /// Get this [`Device`]'s IPv4 tailnet address.
    ///
    /// Waits for the first netmap while the node comes up. Fails with [`Error::NotConnected`] when
    /// that needs a login, an admin's approval or a registration that keeps failing.
    pub async fn ipv4_addr(&self) -> Result<Ipv4Addr, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::Ipv4)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::NotConnected)
    }

    /// Get this [`Device`]'s IPv6 tailnet address.
    ///
    /// Waits for the first netmap while the node comes up. Fails with [`Error::NotConnected`] when
    /// that needs a login, an admin's approval or a registration that keeps failing.
    pub async fn ipv6_addr(&self) -> Result<Ipv6Addr, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::Ipv6)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::NotConnected)
    }

    /// This node's tailnet IPv4 and (when provisioned) IPv6 addresses as a pair — the Rust analog of
    /// Go `tsnet.Server.TailscaleIPs() (ip4, ip6 netip.Addr)`.
    ///
    /// Reads the self node's assigned addresses (the same source Go splits by family). In netstack
    /// mode the IPv6 half is `None` unless [`Config::enable_ipv6`](crate::config::Config) is set. It
    /// is also `None` when no v6 address is assigned — the Rust shape for Go returning the zero
    /// `netip.Addr` in that case (Go's IPv6-absent sentinel). Errors until the first netmap is
    /// received (no self node yet), matching Go returning invalid addresses before the node has
    /// joined.
    pub async fn tailscale_ips(&self) -> Result<(Ipv4Addr, Option<Ipv6Addr>), Error> {
        let me = self.self_node().await?;
        Ok(tailscale_ips_from_node(&me, self.enable_ipv6))
    }

    /// Bind a UDP socket to the specified [`SocketAddr`].
    ///
    /// In TUN transport mode the socket shares the node's addresses with the kernel, as
    /// [`tcp_listen`](Self::tcp_listen) describes. A datagram that is larger than the tunnel's MTU
    /// arrives in fragments and is dropped.
    pub async fn udp_bind(&self, socket_addr: SocketAddr) -> Result<netstack::UdpSocket, Error> {
        self.until_stop(async { Ok(self.channel.udp_bind(socket_addr).await?) })
            .await
    }

    /// Bind a TCP listener to the specified [`SocketAddr`].
    ///
    /// It listens on the tailnet only, and never opens a socket of the host. An unspecified address
    /// means all tailnet addresses of this node.
    ///
    /// In TUN transport mode the kernel has the node's addresses too. While the listener is open,
    /// connections from peers to its port come here, even when a program on the host listens on the
    /// same port. All other ports stay with the kernel (Go v1.106.0
    /// `wgengine/netstack/netstack.go:1375-1413`). Programs on this host cannot connect to the
    /// listener: the kernel keeps their connections to the node's own addresses.
    pub async fn tcp_listen(
        &self,
        socket_addr: SocketAddr,
    ) -> Result<netstack::TcpListener, Error> {
        self.until_stop(async { Ok(self.channel.tcp_listen(socket_addr).await?) })
            .await
    }

    /// Register a fallback TCP handler (like `tsnet`'s `RegisterFallbackTCPHandler`).
    ///
    /// The callback is consulted for every inbound TCP flow that matches **no** explicit
    /// [`Device::tcp_listen`] listener, with the flow's `(src, dst)` addresses. It returns
    /// `(handler, intercept)`:
    /// - `(_, false)` — decline; the next registered callback is tried.
    /// - `(Some(h), true)` — claim the flow; `h` is handed the accepted [`netstack::TcpStream`].
    /// - `(None, true)` — claim and reject the flow (the connection is closed).
    ///
    /// Multiple handlers may be registered; they are consulted in registration order and the first
    /// to intercept wins. The returned [`FallbackTcpHandle`] deregisters the handler when dropped.
    ///
    /// Handlers serve flows over the overlay netstack only — never a host socket — and a flow no
    /// handler claims is closed (fail-closed), never direct-dialed.
    ///
    /// Returns an error in TUN transport mode, where the kernel gets every flow that no listener
    /// matches.
    pub fn register_fallback_tcp_handler<F>(&self, cb: F) -> Result<FallbackTcpHandle, Error>
    where
        F: Fn(SocketAddr, SocketAddr) -> FallbackDecision + Send + Sync + 'static,
    {
        self.runtime
            .register_fallback_tcp_handler(std::sync::Arc::new(cb))
            .map_err(Into::into)
    }

    /// Look up a tailnet node (peer first, then self) by MagicDNS name.
    async fn node_by_name(&self, name: &str) -> Result<Option<NodeInfo>, Error> {
        if let Some(peer) = self.peer_by_name(name).await? {
            return Ok(Some(peer));
        }

        // tsnet's dnsMap also resolves our own name; fall back to self when no peer matches.
        let me = self.self_node().await?;
        if me.matches_name(name) {
            return Ok(Some(me));
        }

        Ok(None)
    }

    /// Resolve a tailnet peer (or this node) by MagicDNS name to its tailnet IPv4 address.
    ///
    /// This is an in-process lookup against the netmap we already hold — like `tsnet`'s in-memory
    /// `dnsMap`, it does not query any DNS server (there is no `100.100.100.100` resolver). The
    /// `name` may be a bare hostname or a fully-qualified MagicDNS name, with or without a trailing
    /// dot, in any case (matching is case-insensitive). Returns `Ok(None)` if no tailnet node has
    /// that name, or if the matching node has no IPv4 address (e.g. an IPv6-only peer).
    ///
    /// Only MagicDNS names are resolved; names outside the tailnet are not looked up here, so the
    /// caller's system resolver remains responsible for them. For family-aware IPv4/IPv6 dialing,
    /// use [`Device::dial`], [`Device::dial_tcp`], or [`Device::dial_udp`].
    pub async fn resolve(&self, name: &str) -> Result<Option<Ipv4Addr>, Error> {
        let Some(node) = self.node_by_name(name).await? else {
            return Ok(None);
        };
        Ok(select_node_ipv4(&node))
    }

    /// Run a real DNS query through the tailnet's MagicDNS responder (the `100.100.100.100`
    /// forward path), returning the raw response, RCODE, and resolver(s) consulted — the analogue of
    /// Go `LocalClient.QueryDNS`.
    ///
    /// Unlike [`resolve`](Self::resolve) (an in-memory netmap lookup that answers only MagicDNS
    /// A-records), this issues an actual query of any `qtype` and runs it through the live
    /// responder: an authoritative tailnet name is answered locally, anything else is forwarded to
    /// the configured split-DNS / recursive upstreams (or delegated to the active exit node's DoH).
    /// The response is returned as raw bytes (matching Go's `QueryDNS`). For A and AAAA queries,
    /// [`DnsQueryResult::first_address`] extracts the first usable address.
    ///
    /// `qtype` is the raw RFC 1035 TYPE value (`1`=A, `28`=AAAA, `12`=PTR, `16`=TXT, `33`=SRV,
    /// `65`=HTTPS/SVCB, …). Anti-leak is inherited from the responder: a tailnet-suffix name never
    /// egresses, and recursive forwards delegate to the exit node when one is active. Which IPv6
    /// upstreams need `enable_ipv6` depends on the transport mode: see `docs/caveats.md`.
    ///
    /// TUN transport mode has the same answers, with one exception. On a Linux host that cannot split
    /// DNS, the node can ask the DNS servers of the host for a name outside the tailnet. See "TUN mode:
    /// listeners of the program" in `docs/caveats.md`.
    pub async fn query_dns(&self, name: &str, qtype: u16) -> Result<DnsQueryResult, Error> {
        self.runtime
            .query_dns(name, qtype)
            .await
            .map_err(Into::into)
    }

    /// Connect to a tailnet peer by MagicDNS name and port over TCP.
    ///
    /// Looks up the peer or self in the netmap. Prefers IPv4 when both nodes have it,
    /// otherwise uses IPv6 when enabled and assigned on both sides.
    pub async fn connect_by_name(
        &self,
        name: &str,
        port: u16,
    ) -> Result<netstack::TcpStream, Error> {
        let peer = self
            .node_by_name(name)
            .await?
            .ok_or(Error::Internal(InternalErrorKind::BadRequest))?;
        let ips = self.tailscale_ips().await?;
        let addr = select_connect_ip(&peer, ips)?;
        self.tcp_connect((addr, port).into()).await
    }

    /// Resolve a `host:port` string to a tailnet [`SocketAddr`], honoring the family forced by a
    /// `network` suffix (`tcp4`/`udp4` → IPv4, `tcp6`/`udp6` → IPv6, `tcp`/`udp` → IPv4 preferred
    /// with IPv6 fallback when `enable_ipv6` is set). The host may be an IP literal (parsed
    /// directly, unmapping IPv4-mapped IPv6 `::ffff:a.b.c.d`) or a name resolved through the netmap
    /// and tailnet DNS. Unspecified remotes (`0.0.0.0`/`[::]`) and port `0` are rejected at dial time.
    /// Shared by [`Device::resolve_dial`], [`Device::dial`], [`Device::dial_tcp`], and
    /// [`Device::dial_udp`]. A `…6` network, or any v6 destination, requires `Config::enable_ipv6`
    /// and otherwise returns [`InternalErrorKind::BadRequest`] (a clean typed error rather than a
    /// downstream actor error).
    async fn resolve_dial_addr(
        &self,
        network: dial::Network,
        addr: &str,
    ) -> Result<SocketAddr, Error> {
        let me = self.self_node().await?;
        let (lookup_family, lookup_ipv6) = dns_lookup_family(
            network.family,
            tailscale_ips_from_node(&me, self.enable_ipv6),
        );
        resolve_dial_addr_with(
            network,
            addr,
            self.enable_ipv6,
            (lookup_family, lookup_ipv6),
            async |host| self.node_by_name(host).await,
            async |host| {
                // Go v1.106.0 tsnet/dns.go:44-65,84-94. Respect the live DNS policy
                // even for local records. Never use the host resolver on a miss.
                if !self.accept_dns() {
                    return Ok(None);
                }
                let Some(cfg) = self.dns_config().await?.filter(|cfg| cfg.magic_dns) else {
                    return Ok(None);
                };
                dial::lookup_dns(
                    host,
                    lookup_family,
                    lookup_ipv6,
                    &cfg,
                    me.tailnet.as_deref(),
                    async |name, qtype| {
                        let res = self.runtime.query_dns_tcp(&name, qtype).await?;
                        if let Some(ip) = res.first_address(&name, qtype) {
                            Ok(dial::DnsLookupOutcome::Address(ip))
                        } else if res.kept_local() {
                            Ok(dial::DnsLookupOutcome::LocalNoForward)
                        } else {
                            Ok(dial::DnsLookupOutcome::Miss)
                        }
                    },
                )
                .await
            },
        )
        .await
    }

    /// Pick this node's local source IP for a destination (or unspecified bind) of the requested
    /// address family, routing through [`Device::tailscale_ips`] so `enable_ipv6` and unspecified
    /// placeholders (`0.0.0.0`/`::`) are enforced before touching the netstack.
    async fn local_ip_for_family(&self, want_ipv6: bool) -> Result<IpAddr, Error> {
        let ips = self.tailscale_ips().await?;
        select_local_ip(ips, want_ipv6)
    }

    /// Bind an ephemeral local UDP socket on this node's tailnet address of the same family as
    /// `remote` and wrap it as a [`ConnectedUdpSocket`] (Go `tsnet/tsnet.go:984-995`).
    async fn udp_connect(&self, remote: SocketAddr) -> Result<ConnectedUdpSocket, Error> {
        let local_ip = self.local_ip_for_family(remote.is_ipv6()).await?;
        let sock = self
            .until_stop(async { Ok(self.channel.udp_bind((local_ip, 0).into()).await?) })
            .await?;
        Ok(ConnectedUdpSocket::new(sock, remote))
    }

    /// Look up the address that [`Device::dial`] would connect to, without a connect.
    ///
    /// `network` and `addr` are as for [`Device::dial`], and the same rules choose the address. Use
    /// it to check an address before the connect, for example to refuse some of them. Then connect
    /// to the returned address: a second lookup of the name can give another one.
    ///
    /// It does not check that this node can reach the address, or that somebody answers there.
    ///
    /// # Errors
    /// [`InternalErrorKind::BadRequest`] for an unsupported `network`, a malformed/portless `addr`,
    /// an unspecified remote or port `0`, an unresolvable name, or a v6 destination while IPv6 is
    /// disabled; otherwise the error of the lookup.
    pub async fn resolve_dial(&self, network: &str, addr: &str) -> Result<SocketAddr, Error> {
        self.resolve_dial_addr(dial::parse_network(network)?, addr)
            .await
    }

    /// Connect to a tailnet address over TCP or UDP, the Rust analog of Go
    /// `tsnet.Server.Dial(ctx, network, address)`.
    ///
    /// `network` is one of `"tcp"`, `"tcp4"`, `"tcp6"`, `"udp"`, `"udp4"`, `"udp6"`; `addr` is a
    /// `host:port` string where `host` is a DNS name, an IPv4 literal, or a bracketed IPv6
    /// literal (`[2001:db8::1]:443`). Names try the netmap, then extra records and the tailnet's
    /// DNS search and forwarding policy. These can lead to the DNS servers of the host only in TUN
    /// mode on some Linux hosts (see [`Device::query_dns`]). Returns a [`DialConn`] whose arm matches
    /// the transport. Use [`Device::dial_tcp`] when you want the TCP stream directly.
    ///
    /// Differences from Go (documented for parity): ports must be **numeric** (Go's `LookupPort`
    /// also resolves named ports like `"http"`; this fork avoids a services-file dependency), and
    /// `…6`/v6 destinations require `Config::enable_ipv6` (the tailnet is IPv4-only by default).
    ///
    /// # Errors
    /// [`InternalErrorKind::BadRequest`] for an unsupported `network`, a malformed/portless `addr`,
    /// an unspecified remote or port `0`, an unresolvable name, or a v6 destination while IPv6 is
    /// disabled or unassigned; otherwise the transport's own connect error.
    pub async fn dial(&self, network: &str, addr: &str) -> Result<DialConn, Error> {
        let net = dial::parse_network(network)?;
        let remote = self.resolve_dial_addr(net, addr).await?;

        match net.transport {
            dial::Transport::Tcp => Ok(DialConn::Tcp(self.tcp_connect(remote).await?)),
            dial::Transport::Udp => Ok(DialConn::Udp(self.udp_connect(remote).await?)),
        }
    }

    /// Connect to a tailnet address over TCP, returning the stream directly — the common case of
    /// [`Device::dial`] for `"tcp"`. `addr` is a `host:port` string (DNS name or IP literal).
    /// This is the building block for HTTP-over-tailnet: an embedder's `hyper`/`reqwest` client can
    /// route requests by calling `dial_tcp(&format!("{host}:{port}"))` from its connector, mirroring
    /// how Go `tsnet.Server.HTTPClient` sets `http.Transport.DialContext = Server.Dial`.
    ///
    /// # Errors
    /// As [`Device::dial`] for the `"tcp"` network.
    pub async fn dial_tcp(&self, addr: &str) -> Result<netstack::TcpStream, Error> {
        let remote = self
            .resolve_dial_addr(
                dial::Network {
                    transport: dial::Transport::Tcp,
                    family: dial::Family::Any,
                },
                addr,
            )
            .await?;
        self.tcp_connect(remote).await
    }

    /// Connect to a tailnet address over UDP, returning a connected socket directly — the `"udp"`
    /// sibling of [`dial_tcp`](Device::dial_tcp) and the common case of [`Device::dial`] for
    /// `"udp"`. `addr` is a `host:port` string (DNS name or IP literal).
    ///
    /// Returns a [`ConnectedUdpSocket`] (`send`/`recv` against a fixed peer), the connected
    /// UDP-`net.Conn` shape Go's `tsnet.Server.Dial("udp", …)` returns — as opposed to
    /// [`listen_packet`](Device::listen_packet), which yields an unconnected `net.PacketConn`. An
    /// ephemeral local UDP socket is bound on this node's tailnet address of the same family as the
    /// resolved remote (a v4 local socket cannot send to a v6 peer).
    ///
    /// # Errors
    /// As [`Device::dial`] for the `"udp"` network (name resolution, or the IPv4-only /
    /// `enable_ipv6` family invariant).
    pub async fn dial_udp(&self, addr: &str) -> Result<ConnectedUdpSocket, Error> {
        let remote = self
            .resolve_dial_addr(
                dial::Network {
                    transport: dial::Transport::Udp,
                    family: dial::Family::Any,
                },
                addr,
            )
            .await?;
        self.udp_connect(remote).await
    }

    /// Bind a UDP socket from a `host:port` string, the Rust analog of Go
    /// `tsnet.Server.ListenPacket(network, addr)`.
    ///
    /// `network` is one of `"udp"`, `"udp4"`, `"udp6"`; `addr` must be a **valid IP literal**
    /// `host:port` (Go's `ListenPacket` rejects a name or empty host — unlike `Listen`). An
    /// unspecified host (`0.0.0.0`/`[::]`) binds on this node's tailnet address. Returns the
    /// unconnected [`netstack::UdpSocket`] (a `net.PacketConn`).
    ///
    /// # Errors
    /// [`InternalErrorKind::BadRequest`] for a non-UDP/unsupported `network`, a malformed addr, a
    /// non-IP host, a family mismatch, or a v6 bind while IPv6 is disabled or unassigned.
    pub async fn listen_packet(
        &self,
        network: &str,
        addr: &str,
    ) -> Result<netstack::UdpSocket, Error> {
        let bind_addr =
            resolve_listen_packet_addr_with(network, addr, self.enable_ipv6, async |want_ipv6| {
                self.local_ip_for_family(want_ipv6).await
            })
            .await?;
        self.udp_bind(bind_addr).await
    }

    /// Connect to a TCP socket at the remote address.
    pub async fn tcp_connect(&self, remote: SocketAddr) -> Result<netstack::TcpStream, Error> {
        // As in Go v1.106.0 tsnet/tsnet.go:972-982, pick this node's source IP via
        // `tailscale_ips()` (enforcing `enable_ipv6` and rejecting unspecified placeholders) and
        // let the stack reserve an available source port.
        let ip = self.local_ip_for_family(remote.is_ipv6()).await?;
        self.until_stop(async { Ok(self.channel.tcp_connect((ip, 0).into(), remote).await?) })
            .await
    }

    /// Start a SOCKS5 proxy on a host loopback address that dials into the tailnet (Go
    /// `tsnet.Server.Loopback`, SOCKS5 half).
    ///
    /// Binds a TCP listener on `127.0.0.1:0` (host loopback only — never an external interface) and
    /// serves SOCKS5 (RFC 1928) with required username/password auth (RFC 1929): username `tsnet`,
    /// password = the returned `proxy_cred`. Each `CONNECT` is dialed INTO the overlay via
    /// [`Device::connect_by_name`] / [`Device::tcp_connect`] and spliced to the accepted host socket, so
    /// a non-Rust host process can reach tailnet peers through the proxy. Returns the bound address, the
    /// proxy credential, and a [`LoopbackHandle`] whose drop stops the listener.
    ///
    /// Anti-leak: the listener is loopback-only and every connection egresses over the overlay, never a
    /// host socket — the host's real origin IP is never used to reach the destination. Unlike Go, the
    /// LocalAPI HTTP surface is not served (this fork exposes status/whois/id-token natively on
    /// `Device`); only the SOCKS5 proxy is provided.
    ///
    /// It starts before the first netmap too, and every connection fails until the node has one.
    pub async fn loopback(&self) -> Result<(std::net::SocketAddr, String, LoopbackHandle), Error> {
        loopback::start(self.overlay_dialer().await?).await
    }

    /// Give SOCKS5 and HTTP a live view of local addresses without borrowing the device.
    /// Go v1.106.0 `tsnet/tsnet.go:454-459,553-558,972-978`.
    async fn overlay_dialer(&self) -> Result<loopback::OverlayDialer, Error> {
        let channel = self.channel.clone();
        let me = self
            .runtime
            .control
            .ask(ts_runtime::control_runner::WatchSelfNode)
            .await
            .map_err(ts_runtime::Error::from)?;
        let peer_tracker = self.runtime.peer_tracker.clone();
        let resolve: loopback::Resolver = std::sync::Arc::new(move |name: String| {
            let peer_tracker = peer_tracker.clone();
            Box::pin(async move {
                let pt = peer_tracker
                    .upgrade()
                    .ok_or(Error::Internal(InternalErrorKind::Actor))?;
                let peer = pt
                    .ask(ts_runtime::peer_tracker::PeerByName { name })
                    .await
                    .map_err(ts_runtime::Error::from)?;
                Ok(peer)
            })
        });

        Ok(loopback::OverlayDialer::new(
            channel,
            me,
            self.enable_ipv6,
            resolve,
        ))
    }

    /// Build a [`hyper`-compatible connector](crate::http::TailnetConnector) that routes outbound HTTP
    /// requests over the tailnet — the analog of Go `tsnet.Server.HTTPClient`, whose mechanism is
    /// simply `http.Transport{DialContext: s.Dial}`.
    ///
    /// Hand the returned connector to `hyper_util::client::legacy::Client::builder(...).build(conn)`;
    /// the connector dials MagicDNS names and IP literals over the overlay (default port 80).
    /// It rejects HTTPS because it supplies a plaintext stream. See the module docs for TLS.
    ///
    /// Available only with the **`hyper`** crate feature.
    ///
    /// # Errors
    /// Fails if the runtime has shut down.
    #[cfg(feature = "hyper")]
    pub async fn http_connector(&self) -> Result<crate::http::TailnetConnector, Error> {
        Ok(crate::http::TailnetConnector::new(
            self.overlay_dialer().await?,
        ))
    }

    /// Get our node info. Waits and fails like [`ipv4_addr`](Self::ipv4_addr).
    pub async fn self_node(&self) -> Result<NodeInfo, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::SelfNode)
            .await
            .map_err(ts_runtime::Error::from)?
            .ok_or(Error::NotConnected)
    }

    /// The host facts this node advertises to control in every register and map request: Go
    /// `hostinfo.New()`, which `tailscale debug hostinfo` prints. They are the client version, the
    /// OS and its version, the arch and machine, the Linux distro, the model of the device, and the
    /// desktop, container, cloud and managed-environment detection.
    ///
    /// The engine detects them the same way for each request it sends, so this is what control
    /// sees. The node's own Hostinfo fields (hostname, routes, services) come from the [`Config`]
    /// and the runtime setters.
    ///
    /// ```no_run
    /// # fn show(device: &tailscale::Device) {
    /// let host = device.host_info();
    /// println!("{} {} ({})", host.os, host.os_version, host.ipn_version);
    /// # }
    /// ```
    pub fn host_info(&self) -> HostInfoData {
        HostInfoData::detect()
    }

    /// The DNS names this node can obtain TLS certificates for — Go `tsnet.Server.CertDomains()`.
    ///
    /// These are the `CertDomains` control pushed in the netmap DNS config: the names a TLS-serving
    /// consumer (e.g. a `ListenTLS`/`GetCertificate`-style caller) should request a cert for. Returns
    /// an empty `Vec` before control has sent the first netmap of this run, also if one is stored, or when
    /// control granted none — mirroring Go returning a clone of `nm.DNS.CertDomains` (empty/`nil` when
    /// absent).
    pub async fn cert_domains(&self) -> Result<Vec<String>, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::CertDomains)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// The DNS configuration control pushed in the latest netmap — Go `tsnet`'s view of
    /// `netmap.NetworkMap.DNS` (what `tailscale dns status` reports).
    ///
    /// Returns the full [`DnsConfig`] — MagicDNS on/off, search domains, global + fallback resolvers,
    /// split-DNS routes, extra records, cert domains — or `None` before the first netmap / when
    /// control has sent no DNS config. A superset of [`cert_domains`](Device::cert_domains), which
    /// remains a separate narrower accessor for the TLS-cert use. Mirrors Go reading a clone of
    /// `nm.DNS` (absent ⇒ `None`).
    pub async fn dns_config(&self) -> Result<Option<DnsConfig>, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::DnsConfig)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// The URL control last asked this node to open in a browser (`MapResponse.PopBrowserURL`), or
    /// `None` if control has never sent one.
    ///
    /// This is the interactive-login / consent URL an embedder driving a non-authkey (interactive)
    /// login must surface to the user — the Rust analog of Go `ipn` delivering `BrowseToURL` through
    /// the notification bus. A daemon polls this after starting an interactive login to obtain the
    /// auth URL to present.
    ///
    /// **Sticky semantics** (Go `controlclient`'s `sess.lastPopBrowserURL`): once control sends a
    /// URL it remains the returned value until control sends a *different* non-empty one — it is
    /// **never cleared back to `None`** (control sends `PopBrowserURL` empty on nearly every netmap
    /// tick; those empty updates are ignored, not treated as "clear"). So a non-`None` result does
    /// **not** signal "control is asking *right now*" vs. "already handled" — it is the last URL
    /// seen this session. A consumer that acts on it should de-duplicate on the URL value rather than
    /// re-acting on every poll. For a push stream of *new* consent URLs (rather than polling this
    /// sticky value), subscribe to [`watch_ipn_bus`](Self::watch_ipn_bus) and react to
    /// [`Notify::browse_to_url`](crate::Notify::browse_to_url).
    pub async fn pop_browser_url(&self) -> Result<Option<Url>, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::PopBrowserUrl)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// This node's latest network-conditions report — the Rust analog of Go's `netcheck.Report` as
    /// `tailscale netcheck` surfaces it.
    ///
    /// Returns the [`NetcheckReport`]: the preferred (lowest-latency) DERP region and the per-region
    /// latency map this node last measured. Empty (default) before the first measurement. This is
    /// the DERP-latency part only. [`last_netcheck_report`](Self::last_netcheck_report) and
    /// [`run_netcheck`](Self::run_netcheck) give the full report, with UDP, IPv6 and port mapping.
    pub async fn netcheck(&self) -> Result<NetcheckReport, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::Netcheck)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Suggest a reasonably good exit node to use, based on this node's current netmap, recent
    /// DERP latency, location, or traffic steering scores — Go `tailscale exit-node suggest` /
    /// `LocalBackend.SuggestExitNode`.
    ///
    /// Returns the suggested exit node's stable id, name, and optional [`Location`] as an
    /// [`ExitNodeSuggestion`]; engage it by passing the id to
    /// [`Config::exit_node`](crate::config::Config) /
    /// [`Device::set_exit_node`](crate::Device::set_exit_node) as a stable-id selector.
    ///
    /// When the tailnet grants the `traffic-steering` capability on this node, eligible exit nodes
    /// are ranked by `Location.priority` with rendezvous hashing tiebreaks (using the cached
    /// routecheck report when client-side reachability is enabled). Otherwise, DERP-homed exit
    /// nodes are ranked by the lowest recent DERP region latency (with stickiness for the previous
    /// suggestion), and region-less exit nodes (such as Mullvad) are ranked by geographic distance
    /// from the preferred DERP region (100 km allowance) and highest `Location.priority`.
    ///
    /// Outcomes (mirroring Go):
    /// - `Ok(Some(suggestion))` — a node was suggested.
    /// - `Ok(None)` — no eligible candidate (no suggestion); **not** an error.
    /// - `Err(`[`Error::NoPreferredDerp`]`)` — no netmap, DERP map, or preferred DERP yet.
    pub async fn suggest_exit_node(&self) -> Result<Option<ExitNodeSuggestion>, Error> {
        // The runtime returns the actor-gather outcome (outer) wrapping the algorithm outcome
        // (inner: `Ok(None)` empty, or the `NoPreferredDerp` domain error). Flatten both into the
        // device-facing `Error`.
        self.runtime.suggest_exit_node().await?.map_err(Into::into)
    }

    /// Suggest an exit node using the stable IDs permitted by `AllowedSuggestedExitNodes`.
    ///
    /// `None` allows every eligible peer, as in [`suggest_exit_node`](Self::suggest_exit_node).
    /// An empty set permits none. The picker filters peers before ranking them, so it can
    /// suggest the best permitted alternative even if the previous choice is now excluded.
    ///
    /// Both methods share the previous suggestion. The policy applies only to this call.
    pub async fn suggest_exit_node_allowed(
        &self,
        allowed: Option<&std::collections::HashSet<StableNodeId>>,
    ) -> Result<Option<ExitNodeSuggestion>, Error> {
        self.runtime
            .suggest_exit_node_allowed(allowed)
            .await?
            .map_err(Into::into)
    }

    /// This node's key-expiry instant as Unix seconds (`Node.KeyExpiry` in Go), or `Ok(None)` if
    /// the key never expires.
    ///
    /// Like Go, this fork is **reactive** about key expiry — it reports it rather than rotating the
    /// node key in the background. A caller can schedule re-authentication around this time; on
    /// expiry, re-create the [`Device`] (which re-registers), supplying a fresh node key + the prior
    /// `old_node_key` to rotate, or the same key to refresh.
    pub async fn self_key_expiry_unix(&self) -> Result<Option<i64>, Error> {
        Ok(self.self_node().await?.key_expiry_unix())
    }

    /// Whether this node's key has expired as of now (`!KeyExpiry.IsZero() && KeyExpiry.Before(now)`
    /// in Go). A key with no expiry is never expired. See [`Device::self_key_expiry_unix`] for the
    /// reactive-rotation note.
    pub async fn self_key_expired(&self) -> Result<bool, Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            // An unreadable clock (pre-epoch) is treated as the far future so a time-limited key
            // looks expired — fail-safe toward prompting re-auth rather than trusting a stale key.
            .unwrap_or(i64::MAX);
        Ok(self.self_node().await?.key_expired_at_unix(now))
    }

    /// Fetch the current Tailscale SSH policy pushed by control, if any.
    ///
    /// Returns `Ok(None)` when control has not sent an SSH policy, or after a logout. The SSH server treats an absent
    /// or empty policy as **deny-all** (fail-closed). Used by the SSH auth path
    /// ([`SshPolicy::evaluate`][ts_control::SshPolicy::evaluate]) to authorize incoming
    /// connections.
    pub async fn ssh_policy(&self) -> Result<Option<ts_control::SshPolicy>, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::CurrentSshPolicy)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Subscribe to the policy that [`ssh_policy`](Self::ssh_policy) reads.
    #[cfg(feature = "ssh")]
    pub(crate) async fn watch_ssh_policy(
        &self,
    ) -> Result<tokio::sync::watch::Receiver<Option<ts_control::SshPolicy>>, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::WatchSshPolicy)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Look up a peer by name.
    ///
    /// Waits for the first netmap while the node comes up. Fails with [`Error::NotConnected`] while
    /// control refuses this node's credentials.
    pub async fn peer_by_name(&self, name: &str) -> Result<Option<NodeInfo>, Error> {
        self.runtime
            .lookup(ts_runtime::peer_tracker::PeerByName {
                name: name.to_string(),
            })
            .await
            .map_err(Into::into)
    }

    /// Look up a peer by ip. Waits and fails like [`peer_by_name`](Self::peer_by_name).
    pub async fn peer_by_tailnet_ip(&self, ip: IpAddr) -> Result<Option<NodeInfo>, Error> {
        self.runtime
            .lookup(ts_runtime::peer_tracker::PeerByTailnetIp { ip })
            .await
            .map_err(Into::into)
    }

    /// Re-read a caller-held [`NodeInfo`] snapshot from the peer tracker in one step
    /// ([`ts_runtime::peer_tracker::RefreshPeer`]): its row by control node id, else by stable id,
    /// else whether a netmap has arrived. See [`Device::send_file`]. Unlike
    /// [`Device::peer_by_name`] this never waits for the first netmap: the caller has a snapshot to
    /// fall back on.
    async fn refresh_peer(&self, peer: &NodeInfo) -> Result<PeerRefresh, Error> {
        let pt = self
            .runtime
            .peer_tracker
            .upgrade()
            .ok_or(Error::Internal(InternalErrorKind::Actor))?;

        pt.ask(ts_runtime::peer_tracker::RefreshPeer::from(peer))
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Look up the peer(s) with the most-specific route matches for `ip`.
    ///
    /// This reports which peers *advertise* a route covering `ip`, independent of this device's
    /// `accept_routes` setting — analogous to the Go client's informational `PrimaryRoutes`. It is
    /// not a reachability oracle: with `accept_routes` off, the dataplane will not actually route
    /// to (or accept return traffic from) advertised subnet routes even if this returns a peer.
    ///
    /// Waits and fails like [`peer_by_name`](Self::peer_by_name).
    pub async fn peers_with_route(&self, ip: IpAddr) -> Result<Vec<NodeInfo>, Error> {
        self.runtime
            .lookup(ts_runtime::peer_tracker::PeerByAcceptedRoute { ip })
            .await
            .map_err(Into::into)
    }

    /// List the Taildrop files this device has fully received and not yet consumed (Go LocalAPI
    /// `WaitingFiles`).
    ///
    /// Returns the files waiting under the configured `taildrop_dir`, sorted by name. Returns an
    /// empty list when Taildrop is disabled (`Config::taildrop_dir` unset) — fail-closed, never an
    /// error for the disabled case. A filesystem error while listing surfaces as
    /// [`InternalErrorKind::Actor`].
    pub fn taildrop_waiting_files(&self) -> Result<Vec<WaitingFile>, Error> {
        let Some(store) = self.runtime.taildrop_store() else {
            return Ok(Vec::new());
        };
        store
            .waiting_files()
            .map_err(|_| Error::Internal(InternalErrorKind::Actor))
    }

    /// Wait until this device has at least one fully-received Taildrop file, then return the
    /// waiting files, sorted by name (Go `AwaitWaitingFiles`, `feature/taildrop/ext.go:293-328`,
    /// which serves LocalAPI `GET /localapi/v0/files/?waitsec=N`).
    ///
    /// Returns at once when a file is already waiting; otherwise it wakes when a transfer
    /// completes. A partial (unfinished) transfer never ends the wait. There is no built-in
    /// deadline: bound it by dropping the future, for example with `tokio::time::timeout` or in a
    /// `select!` against a client disconnect. Dropping it at any point is safe.
    ///
    /// Returns [`InternalErrorKind::BadRequest`] at once when Taildrop is disabled
    /// (`Config::taildrop_dir` unset or the store failed to initialize), and
    /// [`InternalErrorKind::Actor`] for a filesystem error while listing or when the device stops.
    pub async fn taildrop_await_waiting_files(&self) -> Result<Vec<WaitingFile>, Error> {
        let store = self.runtime.taildrop_store();
        self.until_stop(await_taildrop_files(store.as_deref()))
            .await
    }

    /// Open a received Taildrop file by name for reading, returning the handle and its size (Go
    /// LocalAPI `OpenFile`).
    ///
    /// The `name` is validated (path-traversal-safe) inside the store before any path is built.
    /// Returns [`InternalErrorKind::BadRequest`] when Taildrop is disabled or the name is invalid,
    /// and [`InternalErrorKind::Actor`] for a filesystem error (e.g. the file does not exist).
    pub fn taildrop_open_file(&self, name: &str) -> Result<(std::fs::File, u64), Error> {
        let store = self
            .runtime
            .taildrop_store()
            .ok_or(Error::Internal(InternalErrorKind::BadRequest))?;
        store.open_file(name).map_err(taildrop_err)
    }

    /// Delete a received Taildrop file by name (Go LocalAPI `DeleteFile`).
    ///
    /// The `name` is validated (path-traversal-safe) inside the store before any path is built.
    /// Returns [`InternalErrorKind::BadRequest`] when Taildrop is disabled or the name is invalid,
    /// and [`InternalErrorKind::Actor`] for a filesystem error (e.g. the file does not exist).
    pub fn taildrop_delete_file(&self, name: &str) -> Result<(), Error> {
        let store = self
            .runtime
            .taildrop_store()
            .ok_or(Error::Internal(InternalErrorKind::BadRequest))?;
        store.delete_file(name).map_err(taildrop_err)
    }

    /// Send a local file to a tailnet `peer` via Taildrop (Go `PushFile` / `tailscale file cp`).
    ///
    /// Pushes `content_length` bytes from `reader` to the peer's peerAPI as
    /// `PUT /v0/put/<name>` over the overlay netstack — the sending counterpart to the receive store
    /// surfaced by [`Device::taildrop_waiting_files`]. The transfer rides the encrypted WireGuard
    /// overlay, never a host socket. The body is streamed from offset 0 (no resume).
    ///
    /// The destination is derived **solely from `peer`'s own node record**
    /// ([`NodeInfo::peerapi_addr`][ts_control::Node::peerapi_addr]): its advertised tailnet IPv4 and
    /// `peerapi4` port. The caller obtains `peer` from [`Device::peer_by_name`] /
    /// [`Device::peer_by_tailnet_ip`], so it is always a current netmap peer — a raw control-supplied
    /// or attacker-chosen address can never be targeted. As defense in depth, the resolved address is
    /// additionally asserted to be a Tailscale CGNAT IP before dialing.
    ///
    /// `peer` is a **snapshot**: every lookup on this device hands out a clone, and a caller may
    /// have held it since before the last netmap. So the peer is re-read from the peer tracker by
    /// control node [`id`][ts_control::Node::id] first, then by
    /// [`stable_id`][ts_control::Node::stable_id] when that row is gone, and everything below — the
    /// expiry refusal and the destination — is decided on that current record. When the tracker
    /// knows neither, the snapshot is used only if no netmap has arrived yet; after one, the peer
    /// has been withdrawn and the send is refused. The tracker answers all of this in one message.
    ///
    /// Returns [`InternalErrorKind::NotFound`] when a received netmap no longer has the peer (Go
    /// answers "node not found"); [`Error::PeerKeyExpired`] when control has expired the peer's
    /// node key (Go refuses a peerAPI dial to such a peer with the same message);
    /// [`InternalErrorKind::BadRequest`] when the peer advertises no IPv4 peerAPI (so it
    /// cannot receive files), when the name is invalid, when this node is already sending the same
    /// name to the peer, or when the peer refuses the transfer (`403`/`409`/unexpected status);
    /// [`Error::Timeout`] on a dial failure or timeout; and [`InternalErrorKind::Io`] on a
    /// mid-transfer stream error.
    pub async fn send_file<R>(
        &self,
        peer: &NodeInfo,
        name: &str,
        content_length: u64,
        reader: R,
    ) -> Result<(), Error>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        // Re-read the peer before anything is decided from it. `peer` is whatever the caller kept
        // from an earlier lookup, and a node's key expiry can pass with no netmap in between — the
        // peer tracker's own timer flags it. Deciding on the snapshot would miss that entirely and
        // dial a peer whose key this node has already broken, reporting the failed dial as a
        // timeout rather than the reason.
        // The row by control node id first, so a stable id two rows share cannot answer the other
        // row. When that row is gone, the node may live on under a new control node id at a new
        // address; the stable id finds it there instead of the old address. With neither, a netmap
        // withdrew the peer, unless none has arrived yet. One tracker message decides all three.
        let own = self.tailscale_ips().await?;
        let _claim = ts_runtime::taildrop_send::SendClaim::new(own, &peer.stable_id, name)
            .map_err(taildrop_send_err)?;
        let (self_v4, self_v6) = own;
        let self_v4 = (!self_v4.is_unspecified()).then_some(self_v4);
        let dst = taildrop_dst(
            peer,
            &self.refresh_peer(peer).await?,
            self_v4.is_some(),
            self_v6.is_some(),
        )?;
        let self_ip = match dst.ip() {
            IpAddr::V4(_) => IpAddr::V4(self_v4.ok_or(Error::Internal(InternalErrorKind::Actor))?),
            IpAddr::V6(_) => IpAddr::V6(self_v6.ok_or(Error::Internal(InternalErrorKind::Actor))?),
        };

        self.until_stop(async {
            ts_runtime::taildrop_send::send_file(
                &self.channel,
                self_ip,
                dst,
                name,
                content_length,
                reader,
            )
            .await
            .map_err(taildrop_send_err)
        })
        .await
    }

    /// List the tailnet peers this node can Taildrop a file *to* — the Rust analog of Go's LocalAPI
    /// `FileTargets`.
    ///
    /// Each [`FileTarget`] pairs a peer's node record with the `http://ip:port` base of its peerAPI;
    /// pass `target.node` straight to [`Device::send_file`]. A peer qualifies when it advertises a
    /// reachable IPv4 peerAPI **and** is either owned by the same user as this node **or** granted
    /// the `https://tailscale.com/cap/file-sharing-target` peer capability by the packet filter, from
    /// any of its addresses — mirroring upstream's send-path filter. The list is
    /// gated on this node holding the file-sharing capability (control grants it when the admin
    /// enables Taildrop); absent that, the result is empty (fail-closed, not an error). Sorted by the
    /// peer's MagicDNS name. Targets are listed regardless of online state (matching upstream — an
    /// offline target's [`send_file`](Device::send_file) simply times out). Empty before the first
    /// netmap.
    pub async fn file_targets(&self) -> Result<Vec<FileTarget>, Error> {
        self.runtime.file_targets().await.map_err(Into::into)
    }

    /// Begin a debug packet capture, streaming a pcap of every packet crossing the dataplane to
    /// `writer` (Go `tsnet.Server.CapturePcap`).
    ///
    /// Installs a capture hook on the running dataplane: from now until [`Device::stop_capture`] is
    /// called (or another capture replaces this one), a copy of every plaintext IP packet on the
    /// datapath — outbound (pre-encrypt) and inbound (post-decrypt) — is framed and written to
    /// `writer`. The 24-byte pcap global header is written immediately on success.
    ///
    /// The format is byte-faithful classic pcap with Tailscale's `LINKTYPE_USER0` + 4-byte path
    /// preamble per record (see [`ts_runtime::capture`]); a resulting file opens in Wireshark, and
    /// with Tailscale's `ts-dissector.lua` the direction/path of each packet decodes.
    ///
    /// The hook runs **inline on the single-threaded dataplane step**, so `writer` must not block for
    /// long — a slow writer back-pressures the datapath. Records are **not** flushed per packet (that
    /// would be a syscall on every packet on the dataplane thread); buffered bytes are flushed when
    /// the writer is dropped on [`Device::stop_capture`]. Wrap `writer` in a [`std::io::BufWriter`] if
    /// you want buffering. A write error is swallowed per-packet (the capture silently drops that
    /// record) rather than tearing down the datapath; call [`Device::stop_capture`] to end it. Returns
    /// an error only if the dataplane actor is unreachable or the initial global-header write fails.
    pub async fn capture_pcap<W>(&self, writer: W) -> Result<(), Error>
    where
        W: std::io::Write + Send + 'static,
    {
        let sink = std::sync::Arc::new(std::sync::Mutex::new(
            ts_runtime::capture::PcapSink::new(writer)
                .map_err(|_| Error::Internal(InternalErrorKind::Io))?,
        ));
        let hook: ts_runtime::CaptureHook = std::sync::Arc::new(move |path, pkt: &[u8]| {
            if let Ok(mut sink) = sink.lock() {
                // A per-packet write failure (e.g. a closed pipe) silently drops that record rather
                // than tearing down the datapath; the caller ends capture via `stop_capture`.
                drop(sink.log_packet(path.code(), pkt));
            }
        });
        self.runtime.install_capture(Some(hook)).await?;
        Ok(())
    }

    /// Stop a debug packet capture started by [`Device::capture_pcap`] (Go `ClearCaptureSink`).
    ///
    /// Clears the dataplane capture hook; the writer is dropped (its remaining buffered bytes are
    /// flushed by its own `Drop`). Idempotent — clearing when no capture is installed is a no-op.
    /// Returns an error only if the dataplane actor is unreachable.
    pub async fn stop_capture(&self) -> Result<(), Error> {
        self.runtime.install_capture(None).await?;
        Ok(())
    }

    /// Snapshot of this device and its tailnet peers (like `tailscale status`).
    ///
    /// Combines what this node is doing ([`Status::state`]) with its own entry, its peers, its
    /// tailnet and the users in it. Go's byte counts and last-handshake times are not tracked here.
    ///
    /// Answers at once in every [`DeviceState`]. Before the first netmap there is no self node in
    /// it. While a person has to log in, [`DeviceState::auth_url`] has the URL to visit.
    pub async fn status(&self) -> Result<Status, Error> {
        self.runtime.status().await.map_err(Into::into)
    }

    /// The NAT port mapper's state: the NetInfo facets sent to control (with Go's netcheck
    /// `portmap=` summary) and the current mapping, if any. `None` when the port mapper does not
    /// run (`Config::disable_port_mapper`, `TS_DISABLE_PORTMAPPER`, or a build without the
    /// `portmapper` feature).
    pub fn port_map_status(&self) -> Option<PortMapStatus> {
        self.runtime.port_map_status()
    }

    /// Fetch the current Tailnet Lock (TKA) status pushed by control, if any.
    ///
    /// Returns `Ok(None)` when control has sent no `TKAInfo` (tailnet lock not in use, or no change
    /// observed yet). The returned [`TkaStatus`][ts_control::TkaStatus] carries the authority head
    /// (a base32 `AUMHash`, decode with [`tka::AumHash::from_base32`][ts_tka::AumHash::from_base32])
    /// and the disablement signal. Signature verification of a peer's node-key signature against the
    /// authority is performed with the [`tka`] module's [`tka::Authority`].
    pub async fn tka_status(&self) -> Result<Option<ts_control::TkaStatus>, Error> {
        self.runtime
            .control
            .ask(ts_runtime::control_runner::CurrentTkaStatus)
            .await
            .map_err(ts_runtime::Error::from)
            .map_err(Into::into)
    }

    /// Read the Tailnet Lock update-chain history — the Rust analog of Go
    /// `LocalClient.NetworkLockLog`.
    ///
    /// Returns up to `limit` [`TkaLogEntry`] rows of the AUM chain **head-first** (newest first,
    /// walking back toward the genesis), read **locally** from this node's synced + verified chain —
    /// a pure read with no control round-trip. The list is empty when no lock is synced (lock not in
    /// use, or control hasn't pushed a chain yet). Each entry carries the AUM's chain-link hash, its
    /// change kind (`"add-key"` / `"remove-key"` / `"checkpoint"` / …), the ids of the keys that
    /// signed it, and the raw CBOR (Go `NetworkLockUpdate.Raw`) for a faithful full decode.
    pub async fn tka_log(&self, limit: usize) -> Result<Vec<TkaLogEntry>, Error> {
        self.runtime.tka_log(limit).await.map_err(Into::into)
    }

    /// Sign a peer's `node_key` with this node's network-lock key and submit the signature to
    /// control — the Rust analog of Go `LocalClient.NetworkLockSign` for the Direct case.
    ///
    /// Builds a `Direct` [`NodeKeySignature`][ts_tka::NodeKeySignature] authorizing `node_key`, signed
    /// by this node's network-lock private key, and POSTs it to `/machine/tka/sign`. The signing node
    /// must itself be trusted under the current authority for control to accept the signature.
    ///
    /// **This only *submits* the signature; it does not mutate this node's local
    /// [`Authority`][ts_tka::Authority].** The local trusted-key state advances solely through the
    /// verified netmap-driven sync path (every applied AUM passes
    /// [`VerifiedAumChain::verify`][ts_tka::VerifiedAumChain::verify]), so a successful `tka_sign` is
    /// reflected locally on the next sync — the active fail-closed enforcement posture is unchanged.
    ///
    /// # Errors
    /// [`ts_control::TkaSyncError::Unsupported`] if control has no TKA endpoint (no lock / control too
    /// old), [`ts_control::TkaSyncError::NetworkError`] on a transient failure, or a coarse
    /// `Internal` for other RPC failures.
    pub async fn tka_sign(
        &self,
        node_key: &ts_keys::NodePublicKey,
    ) -> Result<(), ts_control::TkaSyncError> {
        self.runtime.tka_sign(node_key.to_bytes()).await
    }

    /// Disable Tailnet Lock by presenting the `disablement_secret` to control — the Rust analog of
    /// Go `LocalClient.NetworkLockDisable`.
    ///
    /// Targets this node's current authority head (from the cached [`tka_status`](Device::tka_status));
    /// the `disablement_secret` is the operator-held capability (one of the lock's
    /// `DisablementValues`) that authorizes turning the lock off. Control verifies the secret against
    /// the authority's disablement set and, if valid, disables the lock for the tailnet.
    ///
    /// **Submit-only:** this POSTs the disablement; it does not mutate this node's local
    /// [`Authority`][ts_tka::Authority]. The disablement is reflected locally through the existing
    /// verified netmap-driven sync — which then clears enforcement to admit-all. The active
    /// fail-closed enforcement posture (until that sync lands) is unchanged.
    ///
    /// # Errors
    /// [`ts_control::TkaSyncError::Unsupported`] when there is no known TKA head to disable (lock not
    /// in use / control hasn't pushed a status) or control has no TKA endpoint;
    /// [`ts_control::TkaSyncError::NetworkError`] on a transient failure; a coarse `Internal` for
    /// other RPC failures (incl. control rejecting an invalid secret).
    pub async fn tka_disable(
        &self,
        disablement_secret: Vec<u8>,
    ) -> Result<(), ts_control::TkaSyncError> {
        self.runtime.tka_disable(disablement_secret).await
    }

    /// Forcibly disable Tailnet Lock locally and denylist the current authority's StateID so
    /// subsequent syncs refuse to re-bootstrap the same lock (Go `TailnetLockForceLocalDisable`,
    /// `ipn/ipnlocal/tailnet-lock.go:811-835`).
    ///
    /// Records `"{state_id1}:{state_id2}"` in [`PersistState::disallowed_tka_state_ids`](ts_keys::PersistState::disallowed_tka_state_ids)
    /// (published via [`watch_key_state`](Device::watch_key_state) so the embedder persists it),
    /// removes the local chain from storage, and clears enforcement. The node keeps its keys and its
    /// address.
    ///
    /// This works on a device that reports [`RegistrationError::TailnetLocked`], and the login of its
    /// start then goes on by itself. If a [`login`](Device::login) was refused before, call it again.
    /// [`LoginError::Starting`] then means that the login of the start is still going on, and that no
    /// other is needed. A stored chain that cannot be read is removed too. It has no StateID to record, so
    /// a later sync may take the same lock again.
    ///
    /// Save the state from [`watch_key_state`](Device::watch_key_state) after this call. Without the new
    /// state, the node may take the same lock again after a restart.
    ///
    /// # Errors
    /// [`std::io::ErrorKind::NotFound`] when Tailnet Lock is not active on this node;
    /// another [`std::io::Error`] if removing the stored chain fails.
    pub async fn tka_force_local_disable(&self) -> Result<(), std::io::Error> {
        self.runtime.tka_force_local_disable().await
    }

    /// Initialize Tailnet Lock for this tailnet with this node as the sole initial trusted key — the
    /// Rust analog of Go `LocalClient.NetworkLockInit` for the single-key case.
    ///
    /// Builds and signs a genesis Checkpoint AUM trusting this node's network-lock key and
    /// gated by `disablement_secret` (only its Argon2i [`disablement_value`][ts_tka::disablement_value]
    /// digest is placed in the genesis; the raw secret is **never** sent to control), then drives
    /// control's two-phase `/machine/tka/init/{begin,finish}`, signing every node listed in
    /// `NeedSignatures` (including any `RotationPubkey`).
    ///
    /// For custom initial trusted key sets, multiple disablement values, or opting in to a
    /// separate support disablement secret (`SupportDisablement`), use
    /// [`tka_init_with_keys`](Device::tka_init_with_keys).
    ///
    /// **Submit-only:** this creates the lock at control and does not seed this node's local
    /// [`Authority`][ts_tka::Authority]; the lock is reflected locally through the verified
    /// netmap-driven sync.
    pub async fn tka_init(
        &self,
        disablement_secret: Vec<u8>,
    ) -> Result<(), ts_control::TkaSyncError> {
        self.runtime.tka_init(disablement_secret).await
    }

    /// Initialize Tailnet Lock with custom `trusted_keys`, `disablement_values`, and optional
    /// `support_disablement` — the full Rust analog of Go `LocalBackend.TailnetLockInit`
    /// (`ipn/ipnlocal/tailnet-lock.go:705-768`).
    ///
    /// `trusted_keys` must include this node's network-lock key. Each entry in `disablement_values`
    /// is a 32-byte [`ts_tka::disablement_value`] digest. Every node returned by control in
    /// `NeedSignatures` is signed (with its `RotationPubkey`, if any) before calling `init/finish`.
    pub async fn tka_init_with_keys(
        &self,
        trusted_keys: Vec<ts_tka::AumKey>,
        disablement_values: Vec<Vec<u8>>,
        support_disablement: Vec<u8>,
    ) -> Result<(), TkaWriteError> {
        self.runtime
            .tka_init_with_keys(trusted_keys, disablement_values, support_disablement)
            .await
    }

    /// Sign a peer's `node_key` with an optional Ed25519 `rotation_pubkey` and submit the
    /// signature to `/machine/tka/sign` — the full Rust analog of Go `LocalBackend.TailnetLockSign`
    /// (`ipn/ipnlocal/tailnet-lock.go:844-890`).
    ///
    /// Requires Tailnet Lock to be active and this node's network-lock key to be trusted. A
    /// `rotation_pubkey` that is not empty must have 32 bytes.
    pub async fn tka_sign_with_rotation(
        &self,
        node_key: &ts_keys::NodePublicKey,
        rotation_pubkey: Option<&[u8]>,
    ) -> Result<(), TkaWriteError> {
        self.runtime
            .tka_sign_with_rotation(
                node_key.to_bytes(),
                rotation_pubkey.map(ToOwned::to_owned).unwrap_or_default(),
            )
            .await
    }

    /// Add and/or remove trusted signing keys in Tailnet Lock — the Rust analog of Go
    /// `LocalBackend.TailnetLockModify` (`ipn/ipnlocal/tailnet-lock.go:898-975`).
    ///
    /// Builds signed `AddKey`/`RemoveKey` AUMs (plus a periodic `Checkpoint` every 50 updates)
    /// via [`ts_tka::UpdateBuilder`], submits them to `/machine/tka/sync/send` with
    /// `interactive: true`, and verifies that control's resulting head matches the last submitted
    /// AUM.
    pub async fn tka_modify(
        &self,
        add_keys: Vec<ts_tka::AumKey>,
        remove_key_ids: Vec<Vec<u8>>,
    ) -> Result<(), TkaWriteError> {
        self.runtime.tka_modify(add_keys, remove_key_ids).await
    }

    /// Add one or more trusted signing keys to Tailnet Lock (convenience wrapper over
    /// [`tka_modify`](Device::tka_modify), backing `tnet lock add`).
    pub async fn tka_add_keys(&self, keys: Vec<ts_tka::AumKey>) -> Result<(), TkaWriteError> {
        self.tka_modify(keys, Vec::new()).await
    }

    /// Remove one or more trusted signing keys from Tailnet Lock by their key IDs (convenience
    /// wrapper over [`tka_modify`](Device::tka_modify), backing `tnet lock remove`).
    ///
    /// To re-sign affected nodes before removal (`--re-sign`), call
    /// [`tka_affected_sigs`](Device::tka_affected_sigs) and
    /// [`tka_sign_with_rotation`](Device::tka_sign_with_rotation) first, on a node whose own key
    /// stays trusted. A signature made with a key that is being removed is accepted, but it becomes
    /// invalid with the removal (Go refuses this in its CLI, v1.106.0
    /// `cmd/tailscale/cli/tailnet-lock.go:353-364`).
    pub async fn tka_remove_keys(&self, key_ids: Vec<Vec<u8>>) -> Result<(), TkaWriteError> {
        self.tka_modify(Vec::new(), key_ids).await
    }

    /// Query control for all node-key signatures that would be invalidated by removing `key_id`,
    /// verifying each returned signature locally against the active authority — the Rust analog
    /// of Go `LocalBackend.TailnetLockAffectedSigs` (`ipn/ipnlocal/tailnet-lock.go:1063-1117`).
    ///
    /// Returns raw CBOR-marshaled [`ts_tka::NodeKeySignature`] blobs. Decode each with
    /// [`ts_tka::decode_node_key_signature`], extract the node key via
    /// [`ts_tka::NodeKeySignature::node_public_key`] and rotation key via
    /// [`ts_tka::NodeKeySignature::unverified_wrapping_public`], then re-sign with
    /// [`tka_sign_with_rotation`](Device::tka_sign_with_rotation).
    pub async fn tka_affected_sigs(&self, key_id: Vec<u8>) -> Result<Vec<Vec<u8>>, TkaWriteError> {
        self.runtime.tka_affected_sigs(key_id).await
    }

    /// Wrap `preauth_key` with a Tailnet Lock credential signature signed by `tka_key` — the Rust
    /// analog of Go `LocalBackend.TailnetLockWrapPreauthKey`
    /// (`ipn/ipnlocal/tailnet-lock.go:1234-1258`).
    ///
    /// Requires Tailnet Lock to be active. Does not add `tka_key` to the authority; for the full
    /// `tailscale lock sign <auth-key>` flow, use [`tka_sign_auth_key`](Device::tka_sign_auth_key).
    pub async fn tka_wrap_preauth_key(
        &self,
        preauth_key: &str,
        tka_key: &ts_keys::NetworkLockPrivateKey,
    ) -> Result<String, TkaWriteError> {
        self.runtime
            .tka_wrap_preauth_key(preauth_key.to_owned(), tka_key.clone())
            .await
    }

    /// Sign and wrap a pre-auth key for unattended bringup in a locked tailnet — the Rust analog
    /// of Go `tailscale lock sign <auth-key>` (`cmd/tailscale/cli/tailnet-lock.go:747-798`).
    ///
    /// Generates a fresh ephemeral Tailnet Lock key with Go's pre-auth-key metadata (`purpose`,
    /// `wrapper_stableid`, `wrapper_createtime`, and `authkey_stableid` when present), wraps
    /// `preauth_key` with a credential signature signed by that key, adds the key to the authority
    /// via [`tka_modify`](Device::tka_modify), and returns the `<authkey>--TL<sig>-<priv>` string.
    pub async fn tka_sign_auth_key(&self, preauth_key: &str) -> Result<String, TkaWriteError> {
        self.runtime.tka_sign_auth_key(preauth_key.to_owned()).await
    }

    /// Generate and sign a retroactive-revocation recovery AUM revoking `remove_key_ids` — the
    /// Rust analog of Go `LocalBackend.TailnetLockGenerateRecoveryAUM`
    /// (`ipn/ipnlocal/tailnet-lock.go:1129-1155`, `tnet lock revoke-keys <key>...`).
    ///
    /// Returns the canonical CBOR bytes of the signed recovery AUM. Pass `fork_from: None` to
    /// automatically walk back to the latest ancestor before the compromised keys were trusted.
    pub async fn tka_generate_recovery_aum(
        &self,
        remove_key_ids: Vec<Vec<u8>>,
        fork_from: Option<ts_tka::AumHash>,
    ) -> Result<Vec<u8>, TkaWriteError> {
        self.runtime
            .tka_generate_recovery_aum(remove_key_ids, fork_from)
            .await
    }

    /// Co-sign an existing recovery AUM with this node's network-lock key — the Rust analog of
    /// Go `LocalBackend.TailnetLockCosignRecoveryAUM` (`ipn/ipnlocal/tailnet-lock.go:1167-1194`,
    /// `tnet lock revoke-keys --cosign <blob>`).
    ///
    /// Returns the updated canonical CBOR bytes of the recovery AUM. Errors with
    /// [`TkaWriteError::AlreadySigned`] if this node has already signed it.
    pub async fn tka_cosign_recovery_aum(
        &self,
        recovery_aum: &[u8],
    ) -> Result<Vec<u8>, TkaWriteError> {
        self.runtime
            .tka_cosign_recovery_aum(recovery_aum.to_vec())
            .await
    }

    /// Submit a co-signed recovery AUM to control — the Rust analog of Go
    /// `LocalBackend.TailnetLockSubmitRecoveryAUM` (`ipn/ipnlocal/tailnet-lock.go:1201-1219`,
    /// `tnet lock revoke-keys --finish <blob>`).
    pub async fn tka_submit_recovery_aum(&self, recovery_aum: &[u8]) -> Result<(), TkaWriteError> {
        self.runtime
            .tka_submit_recovery_aum(recovery_aum.to_vec())
            .await
    }

    /// Request an OIDC **ID token** from control for this node, scoped to `audience` (workload-
    /// identity federation, like `tailscale`'s `id-token` LocalAPI).
    ///
    /// Returns a signed JWT whose `sub` claim is this node's MagicDNS name and whose `aud` claim is
    /// `audience`, suitable for presenting to a third-party relying party (e.g. AWS/GCP
    /// workload-identity federation). The node is the token *subject*, not the authenticator — this
    /// is token issuance over the Noise transport (`POST /machine/id-token`), not a login path.
    /// Requires the control plane to support capability version ≥ 30.
    pub async fn fetch_id_token(&self, audience: &str) -> Result<String, ts_control::IdTokenError> {
        self.runtime.fetch_id_token(audience.to_string()).await
    }

    /// Submit a client audit log record over Noise (`POST /machine/audit-log`, Go
    /// `controlclient.Direct.sendAuditLog`, `control/controlclient/direct.go:1930-1962`).
    ///
    /// The record goes to the tailnet that the node is logged in to when the request starts. To name the
    /// node, use [`send_audit_log_as`](Self::send_audit_log_as).
    ///
    /// Daemons that want durable per-profile queuing and exponential-backoff retries can wrap either
    /// in an [`AuditLogger`] backed by [`FileAuditLogStore`], and gate disconnects with
    /// [`check_disconnect_policy`].
    pub async fn send_audit_log(
        &self,
        action: ClientAuditAction,
        details: impl Into<String>,
        timestamp: Option<std::time::SystemTime>,
    ) -> Result<(), AuditLogError> {
        self.runtime
            .send_audit_log(action, details.into(), timestamp)
            .await
    }

    /// As [`send_audit_log`](Self::send_audit_log), but only while `node_key` is the key of this node.
    ///
    /// A login can move the node to another tailnet while a record waits. With the node key from the time
    /// of the event, the record never goes to the admins of that other tailnet. If the key differs when the
    /// request starts, nothing is sent, and the result is the retryable [`AuditLogError::NoNodeKey`].
    ///
    /// The key also changes when it is renewed in the same tailnet. Then call this with the new key.
    pub async fn send_audit_log_as(
        &self,
        node_key: ts_keys::NodePublicKey,
        action: ClientAuditAction,
        details: impl Into<String>,
        timestamp: Option<std::time::SystemTime>,
    ) -> Result<(), AuditLogError> {
        self.runtime
            .send_audit_log_as(node_key, action, details.into(), timestamp)
            .await
    }

    /// Ask control to create a new web-client browser-session auth URL for `src` managing this
    /// node (`POST /machine/webclient/init/{src}/to/{dst}`, Go
    /// `ipn/ipnlocal/web_client.go:155-207`, `client/web/auth.go`).
    ///
    /// Returns [`ts_control::WebClientAuthResponse`] containing the auth URL and session ID.
    /// Neither the URL nor the session ID is ever logged.
    pub async fn web_client_init(
        &self,
        src: ts_control::NodeId,
    ) -> Result<ts_control::WebClientAuthResponse, ts_control::WebClientError> {
        self.runtime.web_client_init(src).await
    }

    /// Wait on control for an existing web-client browser-session auth request `id` to complete
    /// (`POST /machine/webclient/wait/{src}/to/{dst}/{id}`, Go
    /// `ipn/ipnlocal/web_client.go:169-207`, `client/web/auth.go`).
    ///
    /// Bounded by `timeout` (pass [`core::time::Duration::ZERO`] for
    /// [`ts_control::DEFAULT_WEB_CLIENT_WAIT_TIMEOUT`]; values above
    /// [`ts_control::MAX_WEB_CLIENT_WAIT_TIMEOUT`] are clamped). Neither `id` nor the auth URL is
    /// ever logged.
    pub async fn web_client_wait(
        &self,
        src: ts_control::NodeId,
        id: &str,
        timeout: core::time::Duration,
    ) -> Result<ts_control::WebClientAuthResponse, ts_control::WebClientError> {
        self.runtime
            .web_client_wait(src, id.to_string(), timeout)
            .await
    }

    /// Publish a `TXT` DNS record for this node into the tailnet's `ts.net` zone via control's
    /// `/machine/set-dns` RPC — the Rust analog of Go `tailscale.com/client/tailscale`'s
    /// `LocalClient.SetDNS(ctx, name, value)`.
    ///
    /// `name` is the full record name (e.g. `_acme-challenge.host.tailnet.ts.net`) and `value` is
    /// the record value (e.g. the base64url DNS-01 digest). Like Go's `SetDNS`, this publishes a
    /// `TXT` record specifically — its canonical use is satisfying an ACME DNS-01 challenge so a CA
    /// can verify control of a `*.ts.net` name. Issuance over the Noise transport (`POST
    /// /machine/set-dns`), not a login path.
    pub async fn set_dns(&self, name: &str, value: &str) -> Result<(), ts_control::SetDnsError> {
        self.runtime
            .set_dns(name.to_string(), value.to_string())
            .await
    }

    /// Request interactive reauthentication on this device, as in Go
    /// `ipn/ipnlocal/local.go:4999-5042`. Reuse a pending URL younger than
    /// 6 days and 23 hours or request a fresh node key. A live tunnel keeps
    /// using its committed key until the replacement is accepted.
    ///
    /// Read the current [`LoginProgress`] value first, then await changes.
    /// A resumed [`LoginEvent::Url`] may already be available. See [`Self::login`]
    /// for completion and cancellation. During initial registration the
    /// existing prompt is in [`Self::watch_state`] and this returns [`LoginError::Starting`]. Once
    /// that registration was refused, this starts a new login in its place.
    pub async fn start_login_interactive(&self) -> Result<LoginProgress, LoginError> {
        self.runtime.login(LoginFlags::INTERACTIVE, true).await
    }

    /// Replace the current login goal (Go `control/controlclient/auto.go:835-852`).
    /// Default flags reuse the committed key unless it expired. [`LoginFlags::INTERACTIVE`]
    /// requests a new key even with a live key or a pending prompt. The configured
    /// auth key and ephemeral setting still apply. Tailnet Lock prevents unsigned rotation.
    ///
    /// Success here means submission. The returned watch holds the latest [`LoginEvent`]
    /// for this goal. [`LoginEvent::Failed`] is transient. [`LoginEvent::Succeeded`] and
    /// [`LoginEvent::Rejected`] are final. Closure without a final event means the goal
    /// was replaced or the device logged out or stopped. Dropping the watch leaves the
    /// login running. Persist accepted keys through [`Self::watch_key_state`].
    pub async fn login(&self, flags: LoginFlags) -> Result<LoginProgress, LoginError> {
        self.runtime.login(flags, false).await
    }

    /// Log this node out of the tailnet — deregister it from the control plane (the equivalent of
    /// Go `tsnet`'s `LocalClient.Logout`).
    ///
    /// Re-`POST`s `/machine/register` with the node key control last accepted and a past expiry,
    /// which the control plane honors by **expiring the node now**: it drops out of every peer's
    /// netmap and must re-register (re-authenticate) to rejoin.
    ///
    /// This is primarily for **non-ephemeral** nodes. An ephemeral node is garbage-collected by
    /// control shortly after it disconnects, but a persistent node lingers in the tailnet
    /// (visible to peers, counting against the machine limit) for up to ~24h after the process exits
    /// unless explicitly logged out. Call this before [`shutdown`](Self::shutdown) to deregister
    /// immediately. Calling it on an ephemeral node simply brings the GC forward; it is idempotent,
    /// so logging out an already-gone node is not an error.
    ///
    /// Once the control client accepts the logout, it stops this device's map poll, whether or
    /// not control acknowledges the expiry. If the client's command queue is full, the call
    /// returns [`LogoutError::NetworkError`] before it sends anything: the map poll keeps
    /// running, and control is not asked to expire the key. So an error does not confirm that
    /// control deregistered the node, with one exception: after [`LogoutError::CacheClearFailed`]
    /// the node is deregistered, but its saved network map is still on disk. Call this again then,
    /// to remove the map. Follow the last call with [`shutdown`](Self::shutdown) whatever
    /// it returns. It does not tear down the local datapath itself, and it does not delete or
    /// rotate the on-disk node key — re-registering with the same key (a fresh
    /// [`Device::new`]) is the re-login path.
    pub async fn logout(&self) -> Result<(), ts_control::LogoutError> {
        self.runtime.logout().await
    }

    /// Snapshot this node's client metrics in Prometheus text exposition format.
    ///
    /// Mirrors Go Tailscale's `clientmetric` registry: process-global counters/gauges incremented
    /// on the datapath hot loops (e.g. `magicsock_send_udp`, `magicsock_recv_data_bytes_udp`),
    /// rendered as `# TYPE <name> <kind>\n<name> <value>\n` per metric, sorted by name. (Go `tsnet`
    /// exposes no metrics method of its own, so this is the fork's clean public surface.) The
    /// registry is process-global, so the output covers every `Device` in the process.
    pub fn metrics(&self) -> String {
        ts_metrics::write_prometheus()
    }

    /// What the WireGuard engine counts: bytes each way, the peers a handshake completed with, and
    /// the live DERP connections (Go `ipn.EngineStatus`, `ipn/backend.go:64-70`).
    ///
    /// A snapshot. For Go's `NotifyWatchEngineUpdates` feed, call it every 2 s for as long as
    /// someone watches, as Go does (`ipn/ipnlocal/local.go:4239-4252`). [`status`](Self::status) has
    /// the same counts per peer.
    pub async fn engine_status(&self) -> Result<EngineStatus, Error> {
        self.runtime.engine_status().await.map_err(Into::into)
    }

    /// Map a tailnet source `addr` to the node that owns its IP (like `tsnet`'s `WhoIs`).
    ///
    /// Returns `Ok(None)` if no tailnet node owns that address. A peer owns it only if, whichever
    /// routes and exit node this node uses, no other peer may send from it.
    ///
    /// A backend behind a `TCPForward` port of [`Device::set_serve_config`] sees its connections
    /// come from this host. Pass the source `ip:port` it sees, while the connection is open, and
    /// the answer is the peer that opened it, as with Go's proxy mapper. The port only matters for
    /// that lookup: a tailnet IP resolves whatever its port is. An address that matches nothing
    /// can take 360 ms to answer; port 0 skips the lookup. Use [`Device::whois_proto`] when you know
    /// the protocol.
    ///
    /// If the backend is not on a loopback address, for example at a LAN address of this host, the
    /// `ip:port` it sees is one that a peer can also send from: the exit node in use, or a subnet
    /// router whose accepted routes cover it. A connection of that peer then gets the name of the one
    /// that the forward is for. Give no rights by this lookup there, or use a loopback address.
    ///
    /// The other way round, that peer gets the same name in an app that accepts tailnet connections
    /// itself and looks up their source here. So pass port 0 for a connection that your own tailnet
    /// listener accepted: then the forwards are not looked at.
    ///
    /// This is how an application authorises an inbound tailnet connection by who opened it. The
    /// result carries the owning user's whole profile ([`WhoIs::user_profile`]), including the
    /// group membership control reported ([`WhoIs::user_groups`]) — the one owner attribute the
    /// node cannot re-derive from the rest of the netmap.
    pub async fn whois(&self, addr: SocketAddr) -> Result<Option<WhoIs>, Error> {
        self.runtime.whois(addr).await.map_err(Into::into)
    }

    /// Like [`Device::whois`], for the source address of a TCP connection or a UDP socket (like
    /// `tsnet`'s `LocalClient.WhoIsProto`). Both can use one local port for different peers, so this
    /// only looks up a forwarded connection of the protocol `proto`. An address that matches
    /// nothing can take 180 ms to answer.
    pub async fn whois_proto(
        &self,
        proto: WhoIsProto,
        addr: SocketAddr,
    ) -> Result<Option<WhoIs>, Error> {
        self.runtime
            .whois_proto(proto, addr)
            .await
            .map_err(Into::into)
    }

    /// Map a node key to the node, a peer or this node, that holds it (like `tsnet`'s
    /// `LocalClient.WhoIsNodeKey`). The answer has the same shape as [`Device::whois`]. Returns
    /// `Ok(None)` if no node in the current map holds `key`.
    pub async fn whois_node_key(
        &self,
        key: ts_keys::NodePublicKey,
    ) -> Result<Option<WhoIs>, Error> {
        self.runtime.whois_node_key(key).await.map_err(Into::into)
    }

    /// Change the selected exit node at runtime, without recreating the [`Device`] — the equivalent
    /// of Go `tsnet`'s `LocalClient.EditPrefs(ExitNodeID/ExitNodeIP)`.
    ///
    /// The peer may be named by stable node ID, tailnet IP, or MagicDNS name via
    /// [`ExitNodeSelector`] (a bare IP or name parses with `selector.parse()`); this is the same
    /// selector type as [`Config::exit_node`](crate::Config::exit_node), so the construction-time
    /// and runtime paths are identical. Passing `None` clears the exit node — internet-bound traffic
    /// is then dropped (fail-closed) unless this node egresses directly.
    ///
    /// The change is applied immediately: the new selector is re-resolved against the live peer set
    /// and the outbound route + inbound source filter are recomputed at once. A selector for a peer
    /// not yet in the netmap simply takes effect once that peer appears.
    ///
    /// The packets of open connections go to the new exit node too. It does not know these connections,
    /// so expect them to break.
    ///
    /// # Errors
    ///
    /// In TUN mode, selecting an exit node verifies that exit routes are installed in the host
    /// before returning `Ok`, and adds those that another program deleted. If the host refuses to
    /// install them (and no exit node was in use before), the previous selection is restored
    /// and this returns
    /// [`InternalErrorKind::HostRoutesFailed`]. Before
    /// the first network map, and while the tunnel is withdrawn (for example, after the node key
    /// expires), selecting an exit node stores the preference and returns `Ok` with no exit routes
    /// installed until the tunnel is up. On macOS, a route of another program for the same
    /// destination counts as installed.
    ///
    /// An exit node that is already in use can lose IPv6 later, for example when IPv6 comes up on an
    /// interface without IPv6 policy routing. Selecting another one then still returns `Ok`, and the
    /// router health in [`Device::status`](Self::status) says that IPv6 goes around the exit node.
    /// On Windows, selecting another one fails while the adapter does not have the node's tailnet IPv4
    /// address.
    /// Clearing an exit node (`None`) returns `Ok` even if the host keeps old routes;
    /// check [`Device::status`](Self::status) health warnings for route cleanup failures.
    ///
    /// If the call is dropped before it returns, the previous selection comes back at once and the
    /// routes of the host follow shortly after.
    pub async fn set_exit_node(&self, exit_node: Option<ExitNodeSelector>) -> Result<(), Error> {
        self.runtime
            .set_exit_node(exit_node)
            .await
            .map_err(Into::into)
    }

    /// The currently-selected exit node, or `None` if none is selected.
    pub fn exit_node(&self) -> Option<ExitNodeSelector> {
        self.runtime.exit_node()
    }

    /// Update all three Linux TUN firewall preferences together. Success
    /// means the update was published. Host apply errors appear in router health.
    pub async fn set_linux_netfilter(&self, prefs: LinuxNetfilter) -> Result<(), Error> {
        self.runtime
            .set_linux_netfilter(prefs)
            .await
            .map_err(Into::into)
    }

    /// The requested Linux TUN firewall preferences.
    pub fn linux_netfilter(&self) -> LinuxNetfilter {
        self.runtime.linux_netfilter()
    }

    /// Toggle whether local LAN subnets remain directly reachable while an exit node is configured
    /// (`--exit-node-allow-lan-access` / Go `Prefs.ExitNodeAllowLANAccess`), without recreating
    /// the [`Device`].
    ///
    /// `Ok` means the preference is stored and republished to the runtime; an error means the
    /// republish failed and the previous preference is kept. It does not confirm the host routes:
    /// in TUN mode they are applied right after. If the host refuses a required route, the error
    /// is logged, the previous host routes stay, and the next update tries again, as for every
    /// other route change. Individual LAN routes (`allow = false`) and Linux throw routes
    /// (`allow = true`) are best effort: if the host refuses one, it is logged and skipped
    /// without failing the rest of the apply, so a refused LAN route leaves that subnet local.
    pub async fn set_exit_node_allow_lan_access(&self, allow: bool) -> Result<(), Error> {
        self.runtime
            .set_exit_node_allow_lan_access(allow)
            .await
            .map_err(Into::into)
    }

    /// The LAN-access preference last set with
    /// [`set_exit_node_allow_lan_access`](Self::set_exit_node_allow_lan_access). It reports the
    /// preference, not whether the host routes currently match it.
    pub fn exit_node_allow_lan_access(&self) -> bool {
        self.runtime.exit_node_allow_lan_access()
    }

    /// Toggle whether this node accepts peer-advertised subnet routes at runtime, without recreating
    /// the [`Device`] — the equivalent of Go `tsnet`'s `LocalClient.EditPrefs(RouteAll)` /
    /// `tailscale set --accept-routes`.
    ///
    /// This is a purely **local** preference: unlike [`set_advertise_routes`](Self::set_advertise_routes)
    /// it is never reported to control, so it only changes which peer-advertised subnet routes *this*
    /// node installs. The change is applied immediately — the outbound route table and the inbound
    /// source filter are recomputed together against the live peer set, so turning it on installs (and
    /// accepts traffic from) newly-accepted subnets and turning it off removes them from both in
    /// lock-step. A peer's own tailnet address is always reachable regardless; the exit-node default
    /// route is governed by [`set_exit_node`](Self::set_exit_node), not this flag.
    ///
    /// Open connections are not closed, but each packet takes the routes of the moment: a connection
    /// to a subnet can change its path, or stop working when the subnet's route goes away. In TUN mode
    /// the routes of the host change too.
    pub async fn set_accept_routes(&self, accept: bool) -> Result<(), Error> {
        self.runtime
            .set_accept_routes(accept)
            .await
            .map_err(Into::into)
    }

    /// Whether this node currently accepts peer-advertised subnet routes (`--accept-routes`).
    pub fn accept_routes(&self) -> bool {
        self.runtime.accept_routes()
    }

    /// Update [`Config::exit_node_dns`] for new redirected DNS flows and peerAPI DoH requests.
    /// Use a trusted, operator-selected resolver. Host lookups remain disabled with an exit
    /// proxy or without exit egress. `None` restores the default refusal of private DNS
    /// destinations. PeerAPI DoH requests then go to the DNS server of this host, or to the tailnet
    /// resolvers if the host has none. Existing sockets, host DNS settings and the control
    /// connection are unaffected.
    pub fn set_exit_node_dns(&self, resolver: Option<SocketAddr>) {
        self.runtime.set_exit_node_dns(resolver);
    }

    /// Toggle whether this node accepts the tailnet's DNS configuration at runtime, without
    /// recreating the [`Device`] — the equivalent of Go `tsnet`'s `LocalClient.EditPrefs(CorpDNS)` /
    /// `tailscale set --accept-dns`.
    ///
    /// Like [`set_accept_routes`](Self::set_accept_routes) this is a purely **local** preference,
    /// never reported to control. When `false`, the MagicDNS responder ignores the control-pushed DNS
    /// configuration and answers every query `REFUSED` (mirroring Go applying an empty `dns.Config`
    /// when `CorpDNS` is off), so the node can join the tailnet for connectivity without taking over
    /// its DNS. The change is applied immediately to the netstack responder. Flipping it back to `true`
    /// restores serving from the still-current config (the config is only gated at the read site, never
    /// destroyed), so the OFF→ON restore is automatic. The peerAPI DoH server answers the peers of an
    /// exit node either way, as in Go.
    ///
    /// In TUN mode the in-datapath responder honors this setting immediately, and the DNS settings
    /// of the host are removed or installed again to match.
    /// The IPv4 service route to `100.100.100.100/32` stays in place either way.
    pub async fn set_accept_dns(&self, accept: bool) -> Result<(), Error> {
        self.runtime
            .set_accept_dns(accept)
            .await
            .map_err(Into::into)
    }

    /// Whether this node currently accepts the tailnet's DNS configuration (`--accept-dns` / `CorpDNS`).
    pub fn accept_dns(&self) -> bool {
        self.runtime.accept_dns()
    }

    /// Turn the update-check preference ([`Config::auto_update_check`]) on or off on the running
    /// device (Go `EditPrefs` with `AutoUpdate.Check`). [`Status::client_version`] and the
    /// `update-available` warnings of [`health`](Self::health) follow it at once; no updater runs
    /// here. Control can read it back in the node's preferences. The value at the next start comes
    /// from the configuration again.
    pub fn set_auto_update_check(&self, check: bool) {
        self.runtime.set_auto_update_check(check);
    }

    /// Whether the update-check preference is on.
    pub fn auto_update_check(&self) -> bool {
        self.runtime.auto_update_check()
    }

    /// Change the subnet routes this node advertises at runtime — Go `tailscale set
    /// --advertise-routes`. This is the runtime equivalent of
    /// [`Config::advertise_routes`](crate::Config::advertise_routes): the node re-advertises the
    /// prefixes to control (so it is granted the subnet-router role for them) AND starts forwarding
    /// them on the data path, applied together so the two never disagree.
    ///
    /// Duplicates and prefixes that are never forwarded are dropped, as for the configuration. So are
    /// the default routes `0.0.0.0/0` and `::/0`, which Go accepts here: the call succeeds without them,
    /// and only a warning in the log says so. To offer an exit node, call
    /// [`set_advertise_exit_node`](Self::set_advertise_exit_node), which this call does not change. Open forwarded flows that no advertised route covers any more
    /// end at once, also while control cannot be reached. A TCP connection is reset.
    pub async fn set_advertise_routes(&self, routes: Vec<ipnet::IpNet>) -> Result<(), Error> {
        self.runtime
            .set_advertise_routes(routes)
            .await
            .map_err(Into::into)
    }

    /// Advertise (or stop advertising) this node as an **exit node** at runtime — Go `tailscale set
    /// --advertise-exit-node`. The runtime equivalent of
    /// [`Config::advertise_exit_node`](crate::Config::advertise_exit_node): when `enable` it adds the
    /// `0.0.0.0/0` + `::/0` default routes to what this node advertises, when `false` it removes
    /// them.
    ///
    /// Composes with [`set_advertise_routes`](Device::set_advertise_routes): the explicit subnet
    /// routes and the exit-node advertisement are independent — toggling one preserves the other.
    /// Advertising an exit node only makes this node *eligible*; control + the peer still decide
    /// whether to route through it. With `false`, the open flows of peers to the internet end at once,
    /// also while control cannot be reached. A TCP connection is reset.
    pub async fn set_advertise_exit_node(&self, enable: bool) -> Result<(), Error> {
        self.runtime
            .set_advertise_exit_node(enable)
            .await
            .map_err(Into::into)
    }

    /// Change this node's hostname at runtime — Go `tailscale set --hostname`. Re-reports
    /// `Hostinfo.Hostname` to control on the live connection (no rebuild, no reconnect); control
    /// reflects the new name in the netmap (it drives the node's MagicDNS name / `tailscale status`
    /// display). Hostname is display metadata, so there is no data-path effect. The new value also
    /// persists across a later re-registration.
    pub async fn set_hostname(&self, hostname: String) -> Result<(), Error> {
        self.runtime
            .set_hostname(hostname)
            .await
            .map_err(Into::into)
    }

    /// Set or clear the peer-relay server's UDP port at runtime (Go
    /// `tailscale set --relay-server-port`). Starts, restarts, or stops the local UDP relay server
    /// and pushes `Hostinfo.PeerRelay` to control.
    pub async fn set_relay_server_port(&self, port: Option<u16>) -> Result<(), Error> {
        self.runtime
            .set_relay_server_port(port)
            .await
            .map_err(Into::into)
    }

    /// Update the static `ip:port` candidate endpoints advertised by the peer-relay server at
    /// runtime (Go `tailscale set --relay-server-static-endpoints`).
    pub async fn set_relay_server_static_endpoints(
        &self,
        endpoints: Vec<SocketAddr>,
    ) -> Result<(), Error> {
        self.runtime
            .set_relay_server_static_endpoints(endpoints)
            .await
            .map_err(Into::into)
    }

    /// Return the current peer-relay server status and active sessions, backing the daemon's
    /// `debug peer-relay-sessions` endpoint (Go `feature/relayserver/relayserver.go:44-63`).
    pub async fn peer_relay_server_status(&self) -> Result<RelayServerStatus, Error> {
        self.runtime
            .peer_relay_server_status()
            .await
            .map_err(Into::into)
    }

    /// Return the live App Connector route state (`Control`, `Domains`, `Wildcards`) when this
    /// node is running with [`Config::advertise_app_connector`](crate::Config::advertise_app_connector)
    /// enabled, or `None` otherwise (Go `LocalBackend.ReadRouteInfo`, `ipn/localapi/localapi.go:1951`).
    pub fn app_connector_route_info(&self) -> Option<AppConnectorRouteInfo> {
        self.runtime.app_connector_route_info()
    }

    /// Watch updates to the App Connector's route state and control's `store-appc-routes`
    /// persistence knob (`None` when `advertise_app_connector` is `false`).
    pub fn watch_app_connector_routes(
        &self,
    ) -> Option<tokio::sync::watch::Receiver<AppConnectorRouteSnapshot>> {
        self.runtime.watch_app_connector_routes()
    }

    /// Return all routes currently advertised by this node (user subnet routes, exit-node default
    /// routes when enabled, and live App Connector routes).
    pub fn advertised_routes(&self) -> Vec<ipnet::IpNet> {
        self.runtime.advertised_routes()
    }

    /// Re-bind the underlay UDP socket after a **network/link change** — Wi-Fi switch, sleep/wake,
    /// or any event that invalidates the device's local address/NAT mapping. This is the Rust
    /// analog of Go magicsock's `Conn.Rebind()`.
    ///
    /// The embedder decides *when* to call this, unless [`Config::network_monitor`](crate::Config)
    /// is on. When the network is lost or comes back, also report it with
    /// [`set_network_up`](Self::set_network_up). `rebind` is the engine half that does the socket work:
    /// - Re-binds the underlay UDP socket, preferring the same local port (so the advertised
    ///   endpoint stays stable) and falling back to an ephemeral port. The IPv4-only-by-default
    ///   invariant is preserved.
    /// - Invalidates the now-stale local mapping: learned reflexive (STUN) addresses and every
    ///   peer's *confirmed* direct path are cleared, while candidate endpoints are kept — so peers
    ///   are re-probed over the new socket and **relay over DERP (never a direct host dial) until a
    ///   path re-confirms**. Endpoint discovery re-runs on its normal cadence.
    /// - Leaves peers, control, the netmap, disco keys, and DERP connections untouched; existing
    ///   WireGuard sessions survive (they ride whatever underlay carries them).
    ///
    /// A no-op if the underlay socket failed to bind at startup (the device is DERP-only). Existing
    /// connectivity is preserved on a re-bind error (the old socket is kept; the error is returned).
    pub async fn rebind(&self) -> Result<(), Error> {
        self.runtime.rebind().await.map_err(Into::into)
    }

    /// Tell the device whether the host has any usable network, for a program that watches the
    /// network itself. A program that never calls this is not affected: the network counts as up.
    ///
    /// Call it with `false` when the last interface goes down. The control client then pauses, no
    /// DERP relay is dialed, and [`health_state`](Self::health_state) shows `network-status` after
    /// 5 seconds. A wrong `false` cuts the node off from control and from every relay. Call it with
    /// `true` when a network is back, then [`rebind`](Self::rebind). Go does the same on each link
    /// change (`wgengine/userspace.go:1165-1235`).
    ///
    /// Only one side reports. With [`Config::network_monitor`](crate::Config) on, and always in TUN
    /// mode on Windows, that is the built-in monitor: this call then changes nothing and fails with
    /// [`InternalErrorKind::NetworkMonitorActive`]. It works in builds without the
    /// `network-monitor` feature.
    pub async fn set_network_up(&self, up: bool) -> Result<(), Error> {
        self.runtime.set_network_up(up).await.map_err(Into::into)
    }

    /// Force an immediate STUN re-probe / endpoint re-derivation **without** rebinding the underlay
    /// socket — the Rust analog of Go magicsock's `Conn.ReSTUN("debug")` (what `tailscale debug
    /// restun` triggers).
    ///
    /// Unlike [`rebind`](Self::rebind), this does **not** swap the socket or disturb any learned
    /// path: it keeps the existing UDP socket and its NAT mapping and only re-runs the STUN sweep
    /// now (re-learning this node's reflexive/public address) instead of waiting out the periodic
    /// (~23s, jittered) prober. Use it when this node's public endpoint may have changed (e.g. a NAT
    /// rebinding) but the socket itself is still fine — it is strictly lighter than a rebind.
    ///
    /// Peers, control, the netmap, disco keys, and DERP are untouched, and there is **no control
    /// round-trip**. A no-op if the underlay socket failed to bind at startup (the device is
    /// DERP-only) or while no peer is configured (matching the periodic prober's gate).
    pub async fn re_stun(&self) -> Result<(), Error> {
        self.runtime.re_stun().await.map_err(Into::into)
    }

    /// The stable id of the selected exit node present in the netmap, or `None` if no exit node is
    /// configured or the selector matches no current peer (the equivalent of Go `tsnet`'s
    /// `Status.ExitNodeStatus.ID`, `ipn/ipnlocal/local.go:1592-1599`).
    ///
    /// This differs from [`exit_node`](Self::exit_node), which returns the *configured* selector:
    /// it is `None` when no exit node is configured or the selector matches no current peer. It
    /// stays `Some` whenever the matched exit peer is in the netmap — including while it advertises
    /// no `/0`, is expired, unreachable (no disco key and no home DERP), or withheld due to a
    /// duplicate node key; internet-bound traffic is dropped (fail-closed) until the peer is usable.
    /// Match the id against [`Status::peers`](crate::Status::peers) (via [`status`](Self::status))
    /// and inspect [`StatusNode::expired`] / [`StatusNode::online`] to see whether the peer is
    /// currently usable.
    pub fn active_exit_node(&self) -> Option<ts_control::StableNodeId> {
        self.runtime.active_exit_node()
    }

    /// Watch for netmap changes: the returned receiver's value is the current set of peer
    /// [`StatusNode`]s and updates on every netmap change. This is the narrow peer-only view; for
    /// the unified Go-`WatchIPNBus` feed (peers + device-state + login URL in one stream) use
    /// [`watch_ipn_bus`](Self::watch_ipn_bus).
    pub async fn watch_netmap(
        &self,
    ) -> Result<tokio::sync::watch::Receiver<Vec<StatusNode>>, Error> {
        self.runtime.watch_netmap().await.map_err(Into::into)
    }

    /// The current device connection-[`DeviceState`] (`Connecting` / `Running` / `NeedsLogin` /
    /// `Expired` / `Failed`).
    pub fn device_state(&self) -> DeviceState {
        self.runtime.device_state()
    }

    /// Visible health warning texts (Go `health.Tracker.Strings`, `health/health.go:999-1046`).
    ///
    /// Non-blocking: reads the engine's health tracker directly without awaiting the control actor,
    /// so it works in every [`DeviceState`] including before registration completes.
    pub fn health(&self) -> Vec<String> {
        self.runtime.health()
    }

    /// Structured snapshot of all visible, non-dependency-suppressed health warnings
    /// (Go `health.Tracker.CurrentState`, `health/state.go:123-170`).
    ///
    /// Serializes to Go's `health.State` JSON shape (`{"Warnings": ...}`). Non-blocking.
    pub fn health_state(&self) -> HealthState {
        self.runtime.health_state()
    }

    /// Watch the health state (Go `health.Tracker.RegisterWatcher`, the source of
    /// `Notify.Health`, `ipn/backend.go:512-515`).
    ///
    /// The receiver holds [`health_state`](Self::health_state) and changes on every change of it.
    /// That includes the changes no event causes, which a reader of
    /// [`health_state`](Self::health_state) would only see by polling: a warning that turns visible
    /// when its delay ends, such as `not-in-map-poll` 10 s + 8 min after the map poll stopped
    /// (Go publishes these from a timer, `health/health.go:441-456`). Only a changed state is sent.
    /// Non-blocking.
    ///
    /// Publishing runs on the Tokio runtime of the first call. If that runtime shuts down while the
    /// device lives on, the receivers see the channel close: call this again from a live runtime.
    pub fn watch_health(&self) -> tokio::sync::watch::Receiver<HealthState> {
        self.runtime.watch_health()
    }

    /// Watch the Tailscale version control offers this node (Go `Notify.ClientVersion`,
    /// `ipn/ipnlocal/local.go:4738-4749`; LocalAPI `update/check`).
    ///
    /// The receiver holds the last version control sent, so `borrow()` answers "what is it now":
    /// `None` until control sends the first, and never `None` again, since a map without one, a
    /// reconnect or a logout keeps the last. It changes every time control sends a version, also
    /// when it is the same one again.
    ///
    /// It holds the latest version only and is not a queue: when two versions arrive before the
    /// caller looks, the caller sees one change and the second version.
    ///
    /// Go tells a bus watcher about a version only while `Prefs.AutoUpdate.Check` is on. This
    /// receiver does not look at [`auto_update_check`](Self::auto_update_check); [`Status::client_version`] and the
    /// `update-available` warnings of [`health`](Self::health) do.
    pub fn watch_client_version(&self) -> tokio::sync::watch::Receiver<Option<ClientVersion>> {
        self.runtime.watch_client_version()
    }

    /// The profile of user `id` from the current netmap: login name, display name, profile
    /// picture and groups (Go `LocalBackend.UserProfile`, `ipn/ipnlocal/local.go:1894-1896`;
    /// LocalAPI `user-profile`, `ipn/localapi/localapi.go:1217-1241`).
    ///
    /// `Ok(None)` before the first netmap, for user id 0 (a tagged node has no user) and for a user
    /// control sent no profile for; Go answers those with 404 "no user with that UserID". The ids
    /// are the ones a [`NodeInfo`] and a [`WhoIs`] carry.
    pub async fn user_profile(&self, id: UserId) -> Result<Option<UserProfile>, Error> {
        self.runtime.user_profile(id).await.map_err(Into::into)
    }

    /// The DERP map of the current netmap, with every region and node field control sent (Go
    /// `LocalBackend.DERPMap`, `ipn/ipnlocal/local.go:8256-8258`; LocalAPI `derpmap`,
    /// `ipn/localapi/localapi.go:1117-1126`). Each [`GoDerpNode`] carries the node's IPv4 and
    /// `CanPort80`, which captive-portal detection probes (`net/captivedetection/endpoints.go`).
    ///
    /// `Ok(None)` before the first netmap and after a logout, where Go encodes `null`. A netmap
    /// replayed from the cache at startup counts, as in Go (`ipn/ipnlocal/local.go:3413-3428`).
    pub async fn derp_map(&self) -> Result<Option<std::sync::Arc<FoldedDerpMap>>, Error> {
        self.runtime.derp_map().await.map_err(Into::into)
    }

    /// The state of the cached TLS certificate for `domain`, without fetching or issuing one (Go
    /// `LocalBackend.CertStatus`; LocalAPI `cert-status/<domain>`, `ipn/localapi/cert.go:26-46`).
    /// **`acme` feature only**, as Go registers `cert-status` only in builds with ACME.
    ///
    /// It covers only certificates used in this run: one that is only stored in `Config::cert_dir` reads
    /// `missing`. A domain never fetched reads `missing` too, an expired certificate `expired`, and a valid one
    /// carries its `not_before`/`not_after`. An invalid-looking domain is reported in
    /// [`TlsCertInfo::error`], as Go reports it. [`TlsCertInfo::to_go_json`] writes Go's JSON.
    /// Non-blocking: it reads the cache the listeners and c2n `/tls-cert-status` read.
    #[cfg(feature = "acme")]
    pub fn cert_status(&self, domain: &str) -> TlsCertInfo {
        self.runtime.cert_status(domain)
    }

    /// Whether control has reported this node as removed and no subsequent netmap has cleared it
    /// (Go `ipn/ipnlocal/local.go:1912-1934,1954-1958,2002`).
    ///
    /// Non-blocking. Remains `true` even while [`device_state`](Self::device_state) transitions to
    /// [`DeviceState::NeedsLogin`] with a fresh interactive login URL.
    pub fn is_node_removed(&self) -> bool {
        self.runtime.is_node_removed()
    }

    /// Watch the device connection-[`DeviceState`], reacting push-style to control connection
    /// transitions instead of polling [`status`](Self::status).
    ///
    /// Returns a [`tokio::sync::watch::Receiver`]; await its
    /// [`changed`](tokio::sync::watch::Receiver::changed) to be woken on each transition. The
    /// initial value is the current state.
    pub fn watch_state(&self) -> tokio::sync::watch::Receiver<DeviceState> {
        self.runtime.watch_state()
    }

    /// Watch the node's identity as control last accepted it, for the embedder to persist.
    ///
    /// The initial value is the keys the device started with. Each time control accepts another node
    /// key (a re-authentication after expiry), or clears the rotation anchor, the new
    /// [`PersistState`](ts_keys::PersistState) is published, so a restart can register with the key control holds instead of
    /// the one on disk. Await [`changed`](tokio::sync::watch::Receiver::changed), then write
    /// [`borrow_and_update`](tokio::sync::watch::Receiver::borrow_and_update) without holding the
    /// borrow across I/O. A rotation published before the first `changed` is not lost, and after
    /// shutdown the last value is still delivered. The device never waits on the write.
    ///
    /// `tsnet::Server` (the `tsnet` feature) does this for its `dir` and `store`. A plain [`Device`]
    /// built from [`Config::default_with_key_file`] should persist changes with
    /// [`config::save_key_file`] so it restarts with the latest identity.
    /// The value holds private keys: store it owner-only and never log it.
    pub fn watch_key_state(&self) -> tokio::sync::watch::Receiver<ts_keys::PersistState> {
        self.runtime.watch_key_state()
    }

    /// Subscribe to the unified IPN notification bus (Go `ipn`'s `WatchIPNBus`).
    ///
    /// Returns an [`IpnBusWatcher`]; await [`next`](IpnBusWatcher::next) to receive [`Notify`]
    /// events that merge device-[`DeviceState`] transitions (with the interactive-login URL surfaced
    /// as [`Notify::browse_to_url`]) and netmap peer-set changes into one feed — the single stream a
    /// consumer porting from Go's `WatchNotifications` expects, instead of composing
    /// [`watch_state`](Self::watch_state) and [`watch_netmap`](Self::watch_netmap) by hand. `mask`
    /// ([`NotifyWatchOpt`]) front-loads the current state as an initial snapshot on subscribe
    /// (`INITIAL_STATE` / `INITIAL_NETMAP`), mirroring Go's `NotifyInitialState` /
    /// `NotifyInitialNetMap`. `PEER_WIREGUARD_STATE` adds the WireGuard session state of peers in
    /// [`Notify::peer_state`]. A full queue ends the watch and discards stale notifications.
    /// Use [`recv`](IpnBusWatcher::recv) to distinguish lag from shutdown. In either case,
    /// [`next`](IpnBusWatcher::next) returns `None`.
    pub async fn watch_ipn_bus(&self, mask: NotifyWatchOpt) -> Result<IpnBusWatcher, Error> {
        self.runtime.watch_ipn_bus(mask).await.map_err(Into::into)
    }

    /// Wait until the device finishes registering, returning a typed outcome — the clean
    /// replacement for polling [`ipv4_addr`](Self::ipv4_addr) in a loop.
    ///
    /// Resolves `Ok(())` once the device is [`DeviceState::Running`]. On a non-running outcome it
    /// returns a typed [`RegistrationError`]:
    /// - [`AuthRejected`](RegistrationError::AuthRejected) — bad/expired/unknown auth key;
    ///   **permanent** (re-pair).
    /// - [`NeedsLogin`](RegistrationError::NeedsLogin) — interactive authorization required;
    ///   **not permanent** (the runtime keeps retrying and reaches `Running` once the user
    ///   authorizes). Auth-key callers treat this as failure; interactive callers should ignore it
    ///   and drive the flow via [`watch_state`](Self::watch_state).
    /// - [`NodeRemoved`](RegistrationError::NodeRemoved) — control removed the node.
    ///   The runner keeps retrying. Watch for a new map via [`watch_state`](Self::watch_state).
    /// - [`NetworkUnreachable`](RegistrationError::NetworkUnreachable) — **transient**: the runtime
    ///   keeps registering with backoff and reaches `Running` once control can be reached.
    /// - [`Control`](RegistrationError::Control): control answered with an error, for example an
    ///   HTTP 500. **Transient** like the one above.
    /// - [`KeyExpired`](RegistrationError::KeyExpired): control refused the start-up key as expired,
    ///   and the new one too; **permanent**.
    /// - [`TailnetLocked`](RegistrationError::TailnetLocked): the start-up key expired, and Tailnet
    ///   Lock needs a signature for a new one; **permanent**. The error's own documentation names
    ///   the ways out.
    /// - [`LoggedOut`](RegistrationError::LoggedOut): [`logout`](Self::logout) was called before
    ///   control had authorized the node; **permanent**. Only a new device logs in again.
    /// - [`Timeout`](RegistrationError::Timeout) — no settled state within `timeout` (`None` waits
    ///   indefinitely).
    ///
    /// Use [`RegistrationError::is_permanent`] to branch "re-pair" vs. "retry / drive login".
    pub async fn wait_until_running(
        &self,
        timeout: Option<Duration>,
    ) -> Result<(), RegistrationError> {
        self.runtime.wait_until_running(timeout).await
    }

    /// Ping a tailnet peer over the overlay with an ICMPv4 or ICMPv6 echo, returning the
    /// round-trip time (like `tailscale ping --icmp`).
    ///
    /// The echo is injected directly into the dataplane from this device's own tailnet address of
    /// the matching IP family — never a host socket — so it works in both userspace netstack mode
    /// and TUN mode, and over both IPv4 and IPv6.
    ///
    /// The [`PingError`] says why there is no reply. [`ping_typed`](Self::ping_typed) gives the same
    /// reasons, except that it reports Go's own answers, such as an address that no peer holds, in
    /// [`PingResult::err`].
    pub async fn ping(&self, dst: IpAddr, timeout: Duration) -> Result<Duration, PingError> {
        self.runtime.ping_icmp(dst, timeout).await
    }

    /// The current **direct path** to the peer at tailnet IP `dst`: its confirmed direct UDP
    /// endpoint and that path's last-measured round-trip latency, or `None` when the peer has no
    /// trusted direct path right now (its traffic goes over a confirmed peer relay, see
    /// [`StatusNode::peer_relay`], or over DERP), the peer is unknown, or it has no disco key.
    ///
    /// This is the direct-path analog of Go's `tailscale ping`/`PeerStatus` connectivity: a present
    /// result means packets reach the peer directly at the returned address, with roughly the
    /// returned RTT. The latency is a live snapshot taken from the most recent disco ping/pong that
    /// confirmed the path (up to one probe interval stale) — not a fresh on-demand round-trip. Unlike
    /// [`ping`](Device::ping) (an ICMP echo over the netstack), this reports the *underlay* path the
    /// data plane actually uses, distinguishing a direct connection from a relayed one.
    pub async fn direct_path(&self, dst: IpAddr) -> Result<Option<(SocketAddr, Duration)>, Error> {
        self.runtime.direct_path(dst).await.map_err(Into::into)
    }

    /// Ping `dst` with `ping_type` (`Disco`, `Tsmp`, `Icmp`, or `PeerApi`), returning the full
    /// Go-parity [`PingResult`] (`ipn/ipnlocal/local.go:5046-5081`).
    ///
    /// For `PingType::Disco`, a peer without a trusted direct path is pinged over DERP as well as
    /// any direct candidates, reporting [`PingResult::derp_region_id`] and
    /// [`PingResult::derp_region_code`] when DERP answers first.
    pub async fn ping_typed(
        &self,
        dst: IpAddr,
        ping_type: PingType,
        timeout: Duration,
    ) -> Result<PingResult, PingError> {
        self.runtime.ping(dst, ping_type, timeout).await
    }

    /// Send a disco ping to the peer at tailnet IP `dst` **now** and await the pong — a fresh,
    /// on-demand round-trip measurement (Go's `tailscale ping`, `PingType::Disco`). Returns the
    /// endpoint that answered and the measured RTT, or `None` if no pong arrives within `timeout`
    /// (or the peer is unknown / has no candidate direct path).
    ///
    /// Unlike [`direct_path`](Device::direct_path) — which reports the *last periodic probe's* RTT
    /// from cache — this actively sends a ping and waits for the reply, so the latency is current. A
    /// `None` here means "no direct path confirmed within the timeout" (the peer may still be
    /// reachable over a peer relay or DERP). Unlike [`ping`](Device::ping) (an ICMP echo over the
    /// netstack), this measures the disco/underlay path the data plane uses for direct connections.
    pub async fn ping_disco(
        &self,
        dst: IpAddr,
        timeout: Duration,
    ) -> Result<Option<(SocketAddr, Duration)>, Error> {
        self.runtime
            .ping_disco(dst, timeout)
            .await
            .map_err(Into::into)
    }

    /// The cached reachability report for routers that share a prefix (Go `tailscale routecheck`,
    /// LocalAPI `POST routecheck`, `feature/routecheck/localapi.go`; report type Go
    /// `routecheck.Report`, `net/routecheck/report.go`).
    ///
    /// `None` until a report exists, which Go answers with `204` ("report unavailable"). A
    /// background refresh keeps the report current while control enables routecheck on this node
    /// (both `client-side-reachability` attributes, or `TS_DEBUG_FORCE_CLIENT_SIDE_REACHABILITY_ROUTECHECK`);
    /// [`route_check_probe`](Self::route_check_probe) makes one on demand.
    /// [`RouteCheckReport::routable_prefixes`] is the table the CLI prints.
    pub fn route_check(&self) -> Option<std::sync::Arc<RouteCheckReport>> {
        self.runtime.route_check()
    }

    /// Probe now and return the fresh report (Go `routecheck --probe`, LocalAPI
    /// `routecheck?probe=true`, `routecheck.Client.Refresh`): every router of a prefix that more
    /// than one peer routes gets a disco ping, at most 5 at once, each bounded by `timeout`
    /// (default 5 s, at most 60 s, as Go clamps it). A newer cached report is returned instead, as
    /// Go never replaces a newer report. `Ok(None)` before a netmap or without a tailnet address.
    pub async fn route_check_probe(
        &self,
        timeout: Option<Duration>,
    ) -> Result<Option<std::sync::Arc<RouteCheckReport>>, Error> {
        self.runtime
            .route_check_probe(timeout)
            .await
            .map_err(Into::into)
    }

    /// Obtain a TLS certificate for a node's MagicDNS `name` (like `tsnet`'s `GetCertificate`).
    ///
    /// **Fail-closed without the `acme` feature.** By default this fork has no client-side ACME
    /// engine wired in, so this returns [`ts_control::CertError::Unimplemented`] (after a
    /// tailnet-name check) — it NEVER self-signs and NEVER returns a placeholder certificate
    /// ([`ts_control::MISSING_CERT_RPC`] names what is missing).
    ///
    /// **With the `acme` feature** this instead drives the client-side ACME DNS-01 engine to issue a
    /// real Let's Encrypt certificate for `name`, publishing the challenge TXT via the node's
    /// `POST /machine/set-dns` RPC (routed through the control runner). SaaS-only: a self-hosted
    /// control plane may 501 on set-dns, surfaced as [`ts_control::CertError::Acme`].
    #[cfg(not(feature = "acme"))]
    pub async fn get_certificate(&self, name: &str) -> Result<CertifiedKey, ts_control::CertError> {
        ts_control::get_certificate(name).await
    }

    /// See the no-`acme` variant for the contract; with `acme` this issues a real cert via the
    /// runtime's ACME engine (`Device → Runtime → ControlRunner → issue_certificate_via_setdns`).
    #[cfg(feature = "acme")]
    pub async fn get_certificate(&self, name: &str) -> Result<CertifiedKey, ts_control::CertError> {
        self.runtime.get_certificate(name.to_string()).await
    }

    /// Issue a real Let's Encrypt certificate for a node's MagicDNS `name` and return the **PEM
    /// pair** `(cert_chain_pem, key_pem)` — the analog of Go's `LocalClient.CertPairWithValidity`,
    /// for writing the daemon's on-disk `.crt` + `.key` (`tnet cert`). **`acme` feature only.**
    ///
    /// This drives the same client-side ACME DNS-01 issuance as [`Device::get_certificate`] (one
    /// order, the challenge TXT published via the node's `POST /machine/set-dns` RPC, routed through
    /// the runtime → control runner); it differs only in returning the raw leaf+chain PEM and the
    /// leaf private-key PEM instead of the opaque [`CertifiedKey`]. The second tuple element is
    /// **secret key material**: it is never logged anywhere on this path — persist it to a `0600`
    /// file and never trace it.
    ///
    /// **`min_validity`.** Matches Go's `CertPairWithValidity` (`feature/acme/cert.go:175-181`):
    /// reuses the cached certificate when it has at least `min_validity` of its lifetime
    /// remaining, or renews synchronously otherwise. When `min_validity` is `None` (or zero),
    /// returns the cached valid certificate and triggers background renewal if it is past the time that
    /// the CA named for it, or past 2/3 of its lifetime if the CA named none.
    ///
    /// Fail-closed: returns a [`ts_control::CertError`] (never a self-signed or partial pair) on any
    /// ACME/HTTP failure. SaaS-only: a self-hosted control plane may 501 on set-dns, surfaced as
    /// [`ts_control::CertError::Acme`].
    /// While the CA limits how much it issues, a call that needs a new certificate returns
    /// [`ts_control::CertError::RateLimited`] with the time to wait.
    #[cfg(feature = "acme")]
    pub async fn cert_pair(
        &self,
        name: &str,
        min_validity: Option<Duration>,
    ) -> Result<(String, String), ts_control::CertError> {
        self.runtime.cert_pair(name.to_string(), min_validity).await
    }

    /// Build a [`TlsAcceptor`] terminating TLS for `cfg.name` on the overlay (like `tsnet`'s
    /// `ListenTLS`).
    ///
    /// With the `acme` feature, obtains (or reuses from cache) a real Let's Encrypt cert and
    /// backs the acceptor with a dynamic [`ts_control::DomainCertResolver`], so background
    /// renewals, at the time that the CA names or at 2/3 of lifetime, take effect for new handshakes
    /// without restarting the listener (matching Go `tsnet/tsnet.go:1515` `GetCertificate`). Handshakes fail, as in Go, while control
    /// does not let this node hold a certificate for `cfg.name`: it must be one of the
    /// [`cert_domains`](Self::cert_domains), or the wildcard of one if the node may use wildcards.
    ///
    /// Without `acme` (or when issuance is unavailable), surfaces the same fail-closed
    /// [`ts_control::CertError`] rather than ever serving a self-signed cert or downgrading to
    /// plaintext. Terminate accepted overlay streams with [`ts_control::accept_tls`].
    ///
    /// It does not wait for the node: with `acme`, it fails with
    /// [`ts_control::CertError::NoNetmap`] before the first network map, which
    /// [`self_node`](Self::self_node) waits for. The map that the node restores from
    /// [`ts_control::Config::netmap_cache_dir`] counts too, if the node key in it is the current one
    /// and has not expired. With that map alone, only a certificate that is stored in
    /// [`ts_control::Config::cert_dir`] is served, and no order starts.
    /// `tsnet::Server::listen_tls` waits by itself.
    pub async fn listen_tls(
        &self,
        cfg: &ts_control::ServeConfig,
    ) -> Result<TlsAcceptor, ts_control::CertError> {
        cfg.validate()?;
        #[cfg(feature = "acme")]
        {
            let resolver = self.runtime.listen_tls_resolver(cfg.name.clone()).await?;
            ts_control::tls_acceptor_with_resolver(resolver)
        }
        #[cfg(not(feature = "acme"))]
        {
            let cert = self.get_certificate(&cfg.name).await?;
            ts_control::tls_acceptor(cert)
        }
    }

    /// The currently-stored Serve config (like `tsnet`'s `GetServeConfig`).
    ///
    /// Returns the config last passed to [`Device::set_serve_config`], or the empty
    /// [`ts_control::ServeState`] (Go's `{}`) if none was ever set. Pure read — does not touch the
    /// network.
    pub fn get_serve_config(&self) -> ts_control::ServeState {
        match &*self.serve.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(mgr) => mgr.get(),
            None => ts_control::ServeState::default(),
        }
    }

    /// Replace this node's Serve config and (re)bind its tailnet ports (like `tsnet`'s
    /// `SetServeConfig`, REPLACE semantics).
    ///
    /// `state` is a Go-shaped `ipn.ServeConfig` and becomes the **whole** config (full-replace
    /// reconcile: every previously-bound serve port's accept loop is torn down and the new config's
    /// ports are bound from scratch). Each port binds an overlay listener on this node's tailnet
    /// IPv4:
    /// - an `HTTPS` port terminates TLS with the certificate for its `Web` entry's host and routes
    ///   each request by mount point to a `Proxy` backend (a local host socket) or a `Redirect`;
    /// - a `TCPForward` port forwards the **raw** (non-TLS) stream to a local host backend, which
    ///   can ask [`Device::whois`] who is calling.
    ///
    /// **Refusals.** First Go's own `validateServeConfigUpdate` checks against the stored config
    /// (notably: a port that stays configured may not change its serve type in one update). Then
    /// anything this runtime cannot yet serve the way Go would — plain HTTP, `TerminateTLS`,
    /// `Text`, file serving, Services, Funnel and the rest listed on
    /// [`ts_control::ServeState::serve_plan`] — is refused rather than served differently. Every
    /// refusal is `InternalErrorKind::BadRequest`, with the reason logged.
    ///
    /// **Fail-closed.** Every TLS-terminating port's acceptor is obtained up-front via
    /// [`Device::listen_tls`] (the ACME-aware cert path); if any cert cannot be issued the whole
    /// call fails and **nothing is bound** — a TLS port never downgrades to plaintext.
    ///
    /// **Anti-leak.** Listeners bind the overlay netstack only (never a host socket). The
    /// `Proxy`/`TCPForward` backend dial is a local host socket to the embedder's own backend (like
    /// Go's reverse-proxy to `127.0.0.1`), intentionally NOT routed through the exit-egress
    /// forwarder. A backend dial failure drops that connection; it never falls back.
    ///
    /// In TUN transport mode peers reach the served ports, but programs on this host do not (see
    /// [`tcp_listen`](Self::tcp_listen)). Go serves them too.
    ///
    /// The previous config's accept loops are told to stop before this returns, and close their
    /// listeners shortly after. Funnel and TLS listeners wait for that. The returned
    /// [`ServeAcceptedReceiver`](ts_runtime::serve::ServeAcceptedReceiver) is the runtime's
    /// in-process hand-back channel; Go's config has no hand-back handler, so for a config set here
    /// it never yields a connection — use [`Device::listen_tls`] to accept TLS streams yourself.
    pub async fn set_serve_config(
        &self,
        state: ts_control::ServeState,
    ) -> Result<ts_runtime::serve::ServeAcceptedReceiver, Error> {
        self.set_serve_config_inner(state, std::future::ready(()), None)
            .await
    }

    /// Inner implementation of [`set_serve_config`](Self::set_serve_config). `after_precheck` runs
    /// between the pre-certificate Funnel conflict check and the certificate/bind phase (a no-op
    /// in production; used by tests to exercise the post-certificate re-check window).
    pub(crate) async fn set_serve_config_inner(
        &self,
        state: ts_control::ServeState,
        after_precheck: impl std::future::Future<Output = ()>,
        self_ipv4_override: Option<Ipv4Addr>,
    ) -> Result<ts_runtime::serve::ServeAcceptedReceiver, Error> {
        fn refuse(e: ts_control::ServeConfigError) -> Error {
            tracing::warn!(error = %e, "refusing serve config");
            Error::Internal(InternalErrorKind::BadRequest)
        }

        // Go checks the update against the stored config before it stores anything; checking
        // here too means a refused update never requests a certificate.
        ts_control::validate_serve_config_update(&self.get_serve_config(), &state)
            .map_err(refuse)?;
        let plan = state.serve_plan().map_err(refuse)?;

        // Refuse ports already held on the tailnet by a TLS listener or a Funnel listener without
        // `funnel_only`, and the other way round where these start, so that neither listener silently receives nothing.
        for &port in plan.keys() {
            if self.has_tls_port(port) {
                tracing::warn!(
                    port,
                    "refusing serve config: a Funnel or TLS listener has the port"
                );
                return Err(Error::Internal(InternalErrorKind::BadRequest));
            }
        }

        after_precheck.await;

        // Fail-closed: build every TLS-terminating port's acceptor up-front via the ACME-aware cert
        // path. If any cert can't be issued, return before binding anything (no plaintext downgrade).
        let mut resolved = std::collections::BTreeMap::new();
        for (port, planned) in plan {
            let acceptor = match planned.cert_name {
                Some(name) => {
                    let cfg = ts_control::ServeConfig {
                        name,
                        port,
                        target: planned.target.clone(),
                    };
                    Some(self.listen_tls(&cfg).await.map_err(|e| {
                        tracing::warn!(error = %e, port, "refusing serve config: no certificate");
                        // Cert issuance is fail-closed in this fork; surface as a request error
                        // rather than ever binding a plaintext TLS port.
                        Error::Internal(InternalErrorKind::BadRequest)
                    })?)
                }
                None => None,
            };
            resolved.insert(
                port,
                ts_runtime::serve::ResolvedPort {
                    target: planned.target,
                    acceptor,
                },
            );
        }

        // The manager binds the OVERLAY netstack on this node's own tailnet IPv4.
        let self_ipv4 = match self_ipv4_override {
            Some(ip) => ip,
            None => self.ipv4_addr().await?,
        };
        let channel = self.channel.clone();
        let ports: Vec<u16> = resolved.keys().copied().collect();

        loop {
            // A listener that was just dropped can still have its tailnet socket open, and the bind of
            // Serve would fail.
            let closed = async {
                self.funnel.closed(&ports).await;
                self.tls.closed(&ports).await;
                Ok(())
            };
            // Not without a way out: see `listen_until_stop`.
            self.until_stop(closed).await?;
            {
                let mut slot = self.serve.lock().unwrap_or_else(|e| e.into_inner());
                // Another `set_serve_config` may have stored a config while certificates were being
                // issued; Go holds its lock across the whole update, so re-check against what is
                // stored now, under the lock that the store happens under.
                let stored = slot.as_ref().map(|mgr| mgr.get()).unwrap_or_default();
                ts_control::validate_serve_config_update(&stored, &state).map_err(refuse)?;
                // Re-check after certificate issuance in case another listener claimed the port in the
                // meantime.
                for &port in &ports {
                    if self.has_tls_port(port) {
                        tracing::warn!(
                            port,
                            "refusing serve config: a Funnel or TLS listener has the port"
                        );
                        return Err(Error::Internal(InternalErrorKind::BadRequest));
                    }
                }
                if !self.funnel.is_closing(&ports) && !self.tls.is_closing(&ports) {
                    let mgr = slot.get_or_insert_with(|| {
                        ts_runtime::serve::ServeManager::new(channel, self_ipv4)
                            .with_whois(&self.runtime)
                    });
                    return Ok(mgr.set(state, resolved));
                }
            }
        }
    }

    /// Expose a tailnet TLS service to the public internet via Tailscale Funnel (like `tsnet`'s
    /// `ListenFunnel`), returning a [`FunnelAcceptedReceiver`](ts_runtime::funnel::FunnelAcceptedReceiver)
    /// that delivers each TLS-terminated public connection.
    ///
    /// **Two fail-closed gates, then the live ingress listener.** First the node-attribute gate is
    /// fully enforced from this node's own capability map (mirroring Go `ipn.NodeCanFunnel` +
    /// `ipn.CheckFunnelPort`): the tailnet admin must have enabled HTTPS and granted the `funnel`
    /// node attribute, and `cfg.port` must be in the set the `funnel-ports` capability allows —
    /// otherwise this returns [`ts_control::FunnelError::NotAllowed`] /
    /// [`ts_control::FunnelError::PortNotAllowed`] before touching any cert or network. Then the
    /// node's `*.ts.net` certificate is obtained via the ACME-aware [`Device::get_certificate`] (the
    /// Funnel hostname *is* the node's MagicDNS name, so its DNS-01 cert matches); fail-closed on
    /// [`ts_control::FunnelError::Cert`] — no self-signed or plaintext fallback.
    ///
    /// On success a [`FunnelManager`](ts_runtime::funnel::FunnelManager) is registered: its ingress
    /// sink is installed into the runtime's peerAPI `/v0/ingress` slot (making that route live without
    /// restarting the peerAPI server), and the `HostInfo.IngressEnabled` map-request signal is set so
    /// control routes Funnel traffic to this node. Public Funnel bytes arrive as a relay POST to
    /// `/v0/ingress`, are membership-gated + `101`-hijacked into a raw stream, TLS-terminated by the
    /// manager, and delivered over the returned receiver.
    ///
    /// **Where the relay comes from.** The public ingress **relay + DNS mapping** that feed
    /// `/v0/ingress` are Tailscale infrastructure ([`ts_control::MISSING_FUNNEL_RELAY`]), provisioned
    /// automatically against real Tailscale SaaS with a Funnel-enabled ACL; against a self-hosted
    /// control plane no relay exists, so the listener is correct but never fed.
    ///
    /// Anti-leak: Funnel TLS terminates only on the overlay netstack (the hijacked ingress stream
    /// arrives on the overlay peerAPI listener), never a host socket; there is no self-signed or
    /// plaintext fallback. Dropping the `Device` tears every listener down.
    ///
    /// **Several ports.** Listeners on different ports (443, 8443 and 10000 are the ones Funnel
    /// allows) serve at the same time, each with its own receiver. A port whose listener is open, or
    /// still being set up, fails with [`ts_control::FunnelError::Listen`] (Go: `listener already
    /// open`). Drop the receiver first to listen on the port again.
    ///
    /// **One name.** Only public connections for exactly `cfg.name` and `cfg.port` are delivered, so
    /// `cfg.name` must be this node's own Funnel hostname.
    ///
    /// **Tailnet connections too.** Unless `opts.funnel_only` is set, this also binds `cfg.port` on
    /// the tailnet (every tailnet address, like a bare `":port"` listen) and delivers those
    /// connections, TLS-terminated with the same certificate, over the same receiver; their
    /// [`target`](ts_runtime::funnel::FunnelAccepted::target) is the local overlay address and
    /// [`src`](ts_runtime::funnel::FunnelAccepted::src) the peer's (Go `ListenFunnel` listens with
    /// `listenOnBoth` unless `FunnelOnly`). A port already bound by another listener fails with
    /// [`ts_control::FunnelError::Listen`].
    ///
    /// **Public connections need the PeerAPI**, so set [`Config::peerapi_port`]. Without it only
    /// tailnet connections arrive, and `opts.funnel_only` fails with
    /// [`ts_control::FunnelError::Listen`].
    ///
    /// **Turning Funnel off.** Drop the returned receiver (Go: close the `ListenFunnel` listener).
    /// When the pump observes the close it removes the port's `/v0/ingress` route, clears
    /// `HostInfo.IngressEnabled` if it was the last one, and pushes a Hostinfo update to control right away. Calling
    /// `listen_funnel` again turns it back on.
    pub async fn listen_funnel(
        &self,
        cfg: &ts_control::ServeConfig,
        opts: ts_control::FunnelOptions,
    ) -> Result<ts_runtime::funnel::FunnelAcceptedReceiver, ts_control::FunnelError> {
        let me = self.funnel_node().await?;
        self.listen_funnel_on(&me, cfg, opts, None).await
    }

    /// [`listen_funnel`](Self::listen_funnel) with a TLS acceptor of your own (Go `ListenFunnel` with
    /// `FunnelTLSConfig`, `tsnet/tsnet.go:1550-1568`), for example one that requires client
    /// certificates.
    ///
    /// `acceptor` must bring its own certificate: the node's `*.ts.net` one is neither requested nor
    /// used. Unless `opts.funnel_only` is set, it also terminates the connections that arrive over
    /// the tailnet. The access gate and everything else are the same.
    pub async fn listen_funnel_with_tls(
        &self,
        cfg: &ts_control::ServeConfig,
        opts: ts_control::FunnelOptions,
        acceptor: TlsAcceptor,
    ) -> Result<ts_runtime::funnel::FunnelAcceptedReceiver, ts_control::FunnelError> {
        let me = self.funnel_node().await?;
        self.listen_funnel_on(&me, cfg, opts, Some(acceptor)).await
    }

    /// The self node Funnel access is checked against. Without one, access is denied.
    pub(crate) async fn funnel_node(&self) -> Result<NodeInfo, ts_control::FunnelError> {
        self.self_node()
            .await
            .map_err(|_| ts_control::FunnelError::NotAllowed)
    }

    /// Listen as `me`, with the node's own certificate unless there is an `acceptor`.
    pub(crate) async fn listen_funnel_on(
        &self,
        me: &NodeInfo,
        cfg: &ts_control::ServeConfig,
        opts: ts_control::FunnelOptions,
        acceptor: Option<TlsAcceptor>,
    ) -> Result<ts_runtime::funnel::FunnelAcceptedReceiver, ts_control::FunnelError> {
        self.listen_funnel_on_inner(me, cfg, opts, acceptor, std::future::ready(()))
            .await
    }

    /// Inner implementation of [`listen_funnel_on`](Self::listen_funnel_on). `after_reserve` runs
    /// between reserving the Funnel port and binding the tailnet socket (a no-op in production;
    /// used by tests to exercise the post-certificate Serve conflict re-check).
    pub(crate) async fn listen_funnel_on_inner(
        &self,
        me: &NodeInfo,
        cfg: &ts_control::ServeConfig,
        opts: ts_control::FunnelOptions,
        acceptor: Option<TlsAcceptor>,
        after_reserve: impl std::future::Future<Output = ()>,
    ) -> Result<ts_runtime::funnel::FunnelAcceptedReceiver, ts_control::FunnelError> {
        // Gate 1 (fail-closed, no network): node-attribute + funnel-port access from our cap map.
        cfg.validate()?;
        if opts.funnel_only && !self.runtime.serves_peerapi() {
            return Err(ts_control::FunnelError::Listen {
                port: cfg.port,
                detail: "public connections need the PeerAPI: set `peerapi_port`".to_owned(),
            });
        }
        ts_control::funnel_access(me, cfg.port)?;

        // Refuse a port already configured in the stored Serve config when serving the tailnet
        // (`!opts.funnel_only`), so that neither listener silently receives nothing. `funnel_only`
        // serves only public ingress and does not bind the tailnet port.
        if !opts.funnel_only && self.get_serve_config().has_tcp_port(cfg.port) {
            return Err(ts_control::FunnelError::Listen {
                port: cfg.port,
                detail: "port already used by serve config".to_owned(),
            });
        }

        // Before the certificate: a refused call orders none.
        let Some(reservation) = self.funnel.reserve_tailnet(cfg.port, !opts.funnel_only) else {
            return Err(ts_control::FunnelError::Listen {
                port: cfg.port,
                detail: "listener already open".to_owned(),
            });
        };
        // After the reservation, so that of two calls at the same time one sees the other.
        if !opts.funnel_only && self.tls.has_tailnet_port(cfg.port) {
            return Err(ts_control::FunnelError::Listen {
                port: cfg.port,
                detail: "listener already open".to_owned(),
            });
        }

        after_reserve.await;

        // Gate 2 (fail-closed): unless the caller brought an acceptor, obtain the node's `*.ts.net`
        // cert via the ACME-aware path and build a dynamically-renewing one. A cert failure surfaces
        // as FunnelError::Cert — never a plaintext listener.
        let acceptor = match acceptor {
            Some(acceptor) => acceptor,
            None => self
                .listen_tls(cfg)
                .await
                .map_err(ts_control::FunnelError::Cert)?,
        };

        // Without `funnel_only` the listener also serves the tailnet (Go `listenOnBoth`,
        // `tsnet/tsnet.go:1605-1615`), bound on the wildcard as `listen` does for a bare
        // `":port"`. A port held by anything else fails like Go's `listener already open`
        // (`tsnet/tsnet.go:2239-2242`).
        let tailnet = (!opts.funnel_only).then_some(|| self.bind_tls_port(cfg.port));
        let name = cfg.name.trim_end_matches('.').to_ascii_lowercase();
        let listen = reservation.listen(tailnet, || {
            ts_runtime::funnel::FunnelManager::advertise_with_control(
                format!("{name}:{}", cfg.port),
                acceptor,
                self.runtime.funnel_ingress_slot(),
                self.runtime.ingress_active_flag(),
                self.runtime.control_handle(),
            )
        });
        self.listen_until_stop(cfg.port, listen).await
    }

    /// Accept TLS connections from the tailnet on `cfg.port` with the certificate of `cfg.name` (Go
    /// `tsnet.Server.ListenTLS`). `cfg.target` has no effect here.
    ///
    /// Unlike with [`listen_tls`](Self::listen_tls), which returns only the acceptor, this device
    /// binds the port and does the handshakes, a limited number at once and each with a time limit.
    /// Dropping the receiver closes the port. The receiver ends when the device shuts down.
    ///
    /// # Errors
    ///
    /// [`Cert`](ts_control::FunnelError::Cert) without a certificate, and
    /// [`Listen`](ts_control::FunnelError::Listen) if the Serve config or another listener has the
    /// port. [`set_serve_config`](Self::set_serve_config) refuses the port as long as this one is open.
    pub async fn listen_tls_streams(
        &self,
        cfg: &ts_control::ServeConfig,
    ) -> Result<ts_runtime::funnel::FunnelAcceptedReceiver, ts_control::FunnelError> {
        self.listen_tls_streams_inner(cfg, None).await
    }

    /// Like [`listen_tls_streams`](Self::listen_tls_streams), with the node's own certificate unless
    /// there is an `acceptor`.
    pub(crate) async fn listen_tls_streams_inner(
        &self,
        cfg: &ts_control::ServeConfig,
        acceptor: Option<TlsAcceptor>,
    ) -> Result<ts_runtime::funnel::FunnelAcceptedReceiver, ts_control::FunnelError> {
        cfg.validate()?;
        let taken = |detail: &str| ts_control::FunnelError::Listen {
            port: cfg.port,
            detail: detail.to_owned(),
        };
        // Before the certificate: a refused call orders none.
        if self.get_serve_config().has_tcp_port(cfg.port) {
            return Err(taken("port already used by serve config"));
        }
        let reservation = self
            .tls
            .reserve_tailnet(cfg.port, true)
            .ok_or_else(|| taken("listener already open"))?;
        // After the reservation, as in `listen_funnel`.
        if self.funnel.has_tailnet_port(cfg.port) {
            return Err(taken("listener already open"));
        }
        let acceptor = match acceptor {
            Some(acceptor) => acceptor,
            None => self
                .listen_tls(cfg)
                .await
                .map_err(ts_control::FunnelError::Cert)?,
        };
        let listen = reservation.listen_tls(self.bind_tls_port(cfg.port), acceptor);
        self.listen_until_stop(cfg.port, listen).await
    }

    /// `listen`, or an error when the device stops first. It waits until earlier listeners have closed
    /// their sockets, which they do in tasks of the runtime that opened them. If that one no longer
    /// runs, only the stop ends the wait.
    async fn listen_until_stop<T>(
        &self,
        port: u16,
        listen: impl Future<Output = Result<T, ts_control::FunnelError>>,
    ) -> Result<T, ts_control::FunnelError> {
        let answer = self.runtime.until_stop(listen).await;
        answer.unwrap_or_else(|| {
            let detail = Error::Internal(InternalErrorKind::Actor).to_string();
            Err(ts_control::FunnelError::Listen { port, detail })
        })
    }

    /// Whether a Funnel or TLS listener has `port` in the tailnet, or is about to.
    fn has_tls_port(&self, port: u16) -> bool {
        self.funnel.has_tailnet_port(port) || self.tls.has_tailnet_port(port)
    }

    /// Bind `port` for a Funnel or TLS listener that has reserved it, in
    /// [`listen_until_stop`](Self::listen_until_stop).
    async fn bind_tls_port(
        &self,
        port: u16,
    ) -> Result<netstack::TcpListener, ts_control::FunnelError> {
        let failed = |detail: String| ts_control::FunnelError::Listen { port, detail };
        // Again, because a Serve config can have claimed the port while the certificate was fetched.
        if self.get_serve_config().has_tcp_port(port) {
            return Err(failed("port already used by serve config".to_owned()));
        }
        // One of the other kind that was just dropped can still have its socket open.
        self.funnel.closed(&[port]).await;
        self.tls.closed(&[port]).await;
        // So can a Serve config that was just replaced.
        let earlier = {
            let serve = self.serve.lock().unwrap_or_else(|e| e.into_inner());
            serve.as_ref().map(|serve| serve.earlier_closed())
        };
        if let Some(earlier) = earlier {
            earlier.await;
        }
        self.tcp_listen(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .await
            .map_err(|e| failed(e.to_string()))
    }

    /// Host a Tailscale **VIP service** (`svc:<label>`) by binding an overlay listener on the
    /// service's control-assigned virtual IP (like `tsnet`'s `ListenService`).
    ///
    /// **Fail-closed.** Mirrors Go `tsnet.Server.ListenService`'s preconditions, enforced from this
    /// node's own netmap state ([`ts_control::resolve_service_listen`]): the `name` must be a valid
    /// `svc:<dns-label>`, the port must not be 0, and this node must be **tagged** (Go
    /// `ErrUntaggedServiceHost`). A failed precondition returns a typed
    /// [`ts_control::ServiceError`] before anything is advertised or bound.
    ///
    /// When they hold, this first advertises `(name, mode.port())` in the node's VIP services (Go
    /// `advertiseService` plus `ServeConfig.Services[name].TCP`, `tsnet/tsnet.go:1983-2067`,
    /// `ipn/ipnlocal/serve.go:529-559`) and queues a non-streaming Hostinfo map update carrying the
    /// new `ServicesHash`, sent as soon as a control map stream is live (Go
    /// `maybeSentHostinfoIfChangedLocked` / `maybeUpdateHostinfoServicesHashLocked`,
    /// `ipn/ipnlocal/local.go:8048-8066`, `ipn/ipnlocal/serve.go:1884-1891`). Control fetches
    /// c2n `/vip-services` when `ServicesHash` changes and assigns the service a VIP (the
    /// `service-host` node capability, [`ts_control::Node::service_addresses`]), so this then
    /// **waits** for that VIP when it is not there yet. It has no deadline: wrap the call in a
    /// timeout if you need one. To host several ports of one service, start the `listen_service`
    /// calls concurrently, because control may wait for all of a service's ports before it assigns
    /// the VIP. Once the VIP is known, this binds a [`tcp_listen`][Device::tcp_listen] on the VIP
    /// and port over the **overlay netstack** (never a host socket) and returns the listener.
    ///
    /// Dropping the listener, or the future before it resolves, withdraws its port (and the
    /// service when it was the last listener for it; Go `ServiceListener.Close`,
    /// `tsnet/tsnet.go:1836-1936`) and queues another non-streaming Hostinfo map update with the
    /// updated `ServicesHash`. A second listener on the same service and port while the first is
    /// live is refused (`tsnet/tsnet.go:2017-2023`) without sending an update.
    ///
    /// The `Tun`/L3 service mode is unsupported (a TODO in upstream tsnet); only TCP/HTTP modes
    /// (which bind the same VIP:port at the listen layer) are offered. Returns an error in TUN
    /// transport mode, before anything is advertised and without waiting for a VIP (Go
    /// v1.106.0 has the same gap, `tsnet/tsnet.go:1970`).
    pub async fn listen_service(
        &self,
        name: &str,
        mode: ts_control::ServiceMode,
    ) -> Result<netstack::TcpListener, ts_control::ServiceError> {
        // In TUN mode nothing brings packets for a VIP to the netstack: fail before advertising the
        // service, so the call neither publishes a port it can never serve nor waits for a VIP.
        if self.runtime.tun_mode() {
            let error = Error::Internal(InternalErrorKind::UnsupportedInTunMode);
            return Err(ts_control::ServiceError::Listen(error.to_string()));
        }
        let mut self_node = self
            .runtime
            .control
            .ask(ts_runtime::control_runner::WatchSelfNode)
            .await
            .map_err(|e| ts_control::ServiceError::Listen(e.to_string()))?;
        let (listen_addr, guard) = ts_control::advertise_and_resolve_service_listen(
            &mut self_node,
            &self.runtime.hosted_services(),
            name,
            mode,
            self.enable_ipv6,
        )
        .await?;
        let listener = self
            .until_stop(async { Ok(self.channel.tcp_listen(listen_addr).await?) })
            .await
            .map_err(|e| ts_control::ServiceError::Listen(e.to_string()))?;
        Ok(listener.with_on_drop(move || drop(guard)))
    }

    /// `call`, or [`InternalErrorKind::Actor`] when the device stops first or has stopped.
    ///
    /// Not an `async fn`, for the reason in [`ts_runtime::Runtime::until_stop`].
    fn until_stop<T>(
        &self,
        call: impl Future<Output = Result<T, Error>>,
    ) -> impl Future<Output = Result<T, Error>> {
        let answer = self.runtime.until_stop(call);
        async move {
            let answer = answer.await;
            answer.unwrap_or(Err(Error::Internal(InternalErrorKind::Actor)))
        }
    }

    /// Stop this device now, also while other callers still hold it, for example in an
    /// [`Arc`](std::sync::Arc).
    ///
    /// It returns at once. A registration in progress is dropped, requests to control end, and the
    /// rest of the device shuts down in the background: calls that wait return an error, and the
    /// state directory becomes free for a new device. Use [`stopped`](Self::stopped) to wait for
    /// the end, or [`shutdown`](Self::shutdown) when you own the device again. Dropping the last
    /// handle before the end cuts the shutdown short, and the newest netmap may then be missing
    /// from the cache.
    pub fn stop(&self) {
        self.runtime.stop();
        // Their sockets are not enough: a Funnel listener for public connections only has none.
        self.funnel.close_all();
        self.tls.close_all();
    }

    /// Wait until the device has ended after a [`stop`](Self::stop), also while other callers still
    /// hold it.
    ///
    /// `true` also means that its sockets are closed: a new device can bind the same ports. Returns
    /// `false` if that takes longer than `timeout`. The shutdown then goes on in the
    /// background, and you can wait again. `None` waits without a limit. It does not stop the
    /// device itself.
    pub async fn stopped(&self, timeout: Option<Duration>) -> bool {
        self.runtime.stopped(timeout).await
    }

    /// Attempt to gracefully shut down this device's runtime.
    ///
    /// Reports whether the device was fully shut down before the timeout. It is still shut
    /// down if it timed out, just more violently and with potential resource leaks.
    ///
    /// In TUN mode, `true` also means that the removal of the host's routes, firewall rules and DNS
    /// settings has ended. After a timeout it goes on in the background, and it is cut off if the
    /// process ends first. It is short unless a host program hangs or is slow: on Linux it takes about
    /// 41 seconds if all of them hang, and on macOS it can wait 30 seconds for another process. See "After a node
    /// stops" and "DNS settings that stay after a node stops" in `docs/caveats.md`.
    ///
    /// If `timeout` is `None`, then shutdown will never time-out.
    pub async fn shutdown(self, timeout: Option<Duration>) -> bool {
        self.runtime.graceful_shutdown(timeout).await
    }
}

/// Ensures a spawned runtime still gets an explicit graceful shutdown if `Device::new` is
/// cancelled (dropped) between `Runtime::spawn` and `rt.channel()` completing.
struct ShutdownOnDrop<R, S, F>
where
    S: FnOnce(R) -> F,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    state: Option<(R, S)>,
}

impl<R, S, F> Drop for ShutdownOnDrop<R, S, F>
where
    S: FnOnce(R) -> F,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    fn drop(&mut self) {
        if let Some((rt, shutdown)) = self.state.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(shutdown(rt));
        }
    }
}

/// Complete `rt.channel()` after `Runtime::spawn`, shutting the runtime down explicitly both when
/// `channel()` returns an error and when the future is cancelled while pending.
async fn finish_runtime_channel<R, C, E, SF, S>(
    rt: R,
    channel: impl AsyncFnOnce(&R) -> Result<C, E>,
    shutdown: S,
) -> Result<(R, C), E>
where
    SF: std::future::Future<Output = ()> + Send + 'static,
    S: FnOnce(R) -> SF,
{
    let mut guard = ShutdownOnDrop {
        state: Some((rt, shutdown)),
    };
    let res = {
        let (rt, _) = guard
            .state
            .as_ref()
            .expect("runtime present before handoff");
        channel(rt).await
    };
    match res {
        Ok(c) => {
            let (rt, _) = guard.state.take().expect("runtime present before handoff");
            Ok((rt, c))
        }
        Err(e) => {
            if let Some((rt, shutdown)) = guard.state.take() {
                shutdown(rt).await;
            }
            Err(e)
        }
    }
}

/// Command-channel-driven userspace network stack.
///
/// This is an opinionated wrapper around [smoltcp](https://docs.rs/smoltcp) that provides an
/// easier-to-integrate, more-portable API.
pub mod netstack {
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::Error;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netcore::InternalErrorKind;
    #[doc(inline)]
    pub use ts_netstack_smoltcp::netsock::{TcpListener, TcpStream, UdpSocket};
}

/// Geneve (RFC 8926) framing for Tailscale **peer-relay** traffic. A peer that advertises
/// [`NodeInfo::is_peer_relay`] runs a UDP relay server; relayed disco + WireGuard frames are
/// Geneve-encapsulated with a VNI. This module exposes the header codec.
///
/// The relay *client* path is implemented: a peer's `CallMeMaybeVia` starts a bind handshake with
/// the relay server it names, and once that completes the relay endpoint carries WireGuard data
/// instead of the peer falling back to DERP (`ts_magicsock`'s relay module). This node does not
/// *serve* as a relay, and does not request endpoint allocations of its own — a relay-capable peer
/// allocates on our behalf and tells us with a `CallMeMaybeVia`.
pub mod geneve {
    #[doc(inline)]
    pub use ts_packet::geneve::{
        GENEVE_FIXED_HEADER_LEN, GENEVE_PROTOCOL_DISCO, GENEVE_PROTOCOL_WIREGUARD, GeneveError,
        GeneveHeader,
    };
}

/// Tailnet Lock (TKA) verification: the [`tka::Authority`] checks a peer's node-key signature
/// against the trusted-key state, mirroring Go's `tka` package. Pair with [`Device::tka_status`]
/// (the control-pushed head/disablement signal).
pub mod tka {
    #[doc(inline)]
    pub use ts_tka::{
        AumHash, AumKind, Authority, Key, KeyKind, NodeKeySignature, SigKind, State, TkaError,
        aum_hash,
    };
}

/// Tailscale cryptographic key types.
pub mod keys {
    #[doc(inline)]
    pub use ts_keys::{
        DiscoKeyPair, DiscoPrivateKey, DiscoPublicKey, MachineKeyPair, MachinePrivateKey,
        MachinePublicKey, NetworkLockKeyPair, NetworkLockPrivateKey, NetworkLockPublicKey,
        NodeKeyPair, NodePrivateKey, NodePublicKey, NodeState, PersistState,
    };
}

const ENV_MAGIC_VAR: &str = "TS_RS_EXPERIMENT";
const ENV_MAGIC_VALUE: &str = "this_is_unstable_software";

fn check_magic_env() -> Result<(), Error> {
    if std::env::var(ENV_MAGIC_VAR).as_deref() != Ok(ENV_MAGIC_VALUE) {
        let warning = format!(
            "
check failed: set {ENV_MAGIC_VAR}={ENV_MAGIC_VALUE} to acknowledge that tailscale-rs is early-days
experimental software containing bugs, unvalidated cryptography, and no stability or compatibility
guarantees.
            "
        );

        eprintln!("{}", warning.trim());

        return Err(Error::UnstableEnvVar);
    };

    Ok(())
}

fn tailscale_ips_from_node(me: &NodeInfo, enable_ipv6: bool) -> (Ipv4Addr, Option<Ipv6Addr>) {
    let v4 = me.tailnet_address.ipv4.addr();
    let v6 = me.tailnet_address.ipv6.addr();
    // The decoder synthesizes the unspecified `::` placeholder on an IPv4-only tailnet; surface
    // a real v6 only when IPv6 is enabled AND a non-placeholder address was assigned.
    let v6 = (enable_ipv6 && !v6.is_unspecified()).then_some(v6);
    (v4, v6)
}

/// Extract a node's real IPv4 tailnet address, ignoring the synthesized `0.0.0.0` placeholder
/// (`ts_control/src/node.rs:1319`) for IPv6-only nodes.
fn select_node_ipv4(node: &NodeInfo) -> Option<Ipv4Addr> {
    let v4 = node.tailnet_address.ipv4.addr();
    (!v4.is_unspecified()).then_some(v4)
}

/// Select the best tailnet IP from `node` for the requested dial `family`, honoring `enable_ipv6`
/// and ignoring synthesized unspecified placeholders (`0.0.0.0` / `::`).
///
/// Mirrors Go v1.106.0 `ipn/ipnlocal/resolve.go:114-143` (`nodeAddrForNetwork`):
/// - `Family::V4` (`tcp4`/`udp4`): IPv4 only.
/// - `Family::V6` (`tcp6`/`udp6`): IPv6 only (requires `enable_ipv6`).
/// - `Family::Any` (`tcp`/`udp`): prefers IPv4, falls back to IPv6 when `enable_ipv6` is set.
fn select_node_ip(node: &NodeInfo, family: dial::Family, enable_ipv6: bool) -> Option<IpAddr> {
    let v4 = select_node_ipv4(node).map(IpAddr::V4);
    let v6 = node.tailnet_address.ipv6.addr();
    let v6 = (enable_ipv6 && !v6.is_unspecified()).then_some(IpAddr::V6(v6));

    match family {
        dial::Family::V4 => v4,
        dial::Family::V6 => v6,
        dial::Family::Any => v4.or(v6),
    }
}

/// As in Go v1.106.0 `ipn/ipnlocal/resolve.go:114-143`, prefer IPv4. On an
/// IPv6-only local node only a peer's IPv6 address can have a matching source.
fn select_connect_ip(peer: &NodeInfo, ips: (Ipv4Addr, Option<Ipv6Addr>)) -> Result<IpAddr, Error> {
    let family = if ips.0.is_unspecified() {
        dial::Family::V6
    } else {
        dial::Family::Any
    };
    select_node_ip(peer, family, ips.1.is_some())
        .ok_or(Error::Internal(InternalErrorKind::BadRequest))
}

/// Select the DNS lookup family and IPv6 availability from the requested dial family and this
/// node's local tailnet addresses. For `Family::Any` on an IPv6-only node, request IPv6 so a
/// dual-stack DNS name does not return an unusable IPv4 address; preserve explicit `Family::V4`
/// (`tcp4`/`udp4`) so connecting without a local IPv4 source still fails as requested.
fn dns_lookup_family(
    family: dial::Family,
    ips: (Ipv4Addr, Option<Ipv6Addr>),
) -> (dial::Family, bool) {
    let dns_family = if family == dial::Family::Any && ips.0.is_unspecified() {
        dial::Family::V6
    } else {
        family
    };
    (dns_family, ips.1.is_some())
}

/// Select this node's local source IP for a destination or unspecified bind of the requested
/// family, mirroring Go v1.106.0 `tsnet/tsnet.go:976-977,988-989` (`s.TailscaleIPs()`).
///
/// Rejects unspecified placeholders (`0.0.0.0` / `::`) and rejects IPv6 when disabled or
/// unassigned, returning [`InternalErrorKind::BadRequest`] before touching the netstack.
fn select_local_ip(ips: (Ipv4Addr, Option<Ipv6Addr>), want_ipv6: bool) -> Result<IpAddr, Error> {
    if want_ipv6 {
        ips.1
            .filter(|ip| !ip.is_unspecified())
            .map(IpAddr::V6)
            .ok_or(Error::Internal(InternalErrorKind::BadRequest))
    } else {
        (!ips.0.is_unspecified())
            .then_some(IpAddr::V4(ips.0))
            .ok_or(Error::Internal(InternalErrorKind::BadRequest))
    }
}

/// Resolve literals, then peers/self, then tailnet DNS. Keep a known peer with no
/// usable address local so its short name cannot escape to an upstream.
/// Go v1.106.0 `net/tsdial/tsdial.go:421-470`, `ipn/ipnlocal/resolve.go:59-76,114-143`
/// and `tsnet/dns_lookup.go:37-57`.
async fn resolve_dial_addr_with(
    network: dial::Network,
    addr: &str,
    enable_ipv6: bool,
    (lookup_family, lookup_ipv6): (dial::Family, bool),
    lookup_node: impl AsyncFnOnce(&str) -> Result<Option<NodeInfo>, Error>,
    lookup_dns: impl AsyncFnOnce(&str) -> Result<Option<IpAddr>, Error>,
) -> Result<SocketAddr, Error> {
    let (host, port) = dial::split_host_port(addr)?;
    if port == 0 {
        return Err(Error::Internal(InternalErrorKind::BadRequest));
    }

    let host = host.trim();
    if host.is_empty() {
        return Err(Error::Internal(InternalErrorKind::BadRequest));
    }

    if network.family == dial::Family::V6 && !enable_ipv6 {
        return Err(Error::Internal(InternalErrorKind::BadRequest));
    }

    // Parse IP literals directly, unmapping IPv4-mapped IPv6 (`::ffff:a.b.c.d` -> `a.b.c.d`)
    // before checking family (Go v1.106.0 `tsnet/dns_lookup.go:51-57`).
    let literal = host.strip_suffix('.').unwrap_or(host);
    let ip: IpAddr = if let Ok(ip) = literal.parse::<IpAddr>() {
        ip.to_canonical()
    } else {
        match lookup_node(host).await? {
            Some(node) => select_node_ip(&node, lookup_family, lookup_ipv6),
            None => lookup_dns(host).await?,
        }
        .ok_or(Error::Internal(InternalErrorKind::BadRequest))?
    };

    if ip.is_unspecified() {
        return Err(Error::Internal(InternalErrorKind::BadRequest));
    }

    dial::check_family(network.family, ip)?;

    if ip.is_ipv6() && !enable_ipv6 {
        return Err(Error::Internal(InternalErrorKind::BadRequest));
    }

    Ok((ip, port).into())
}

/// Resolve a `listen_packet` `host:port` string to the concrete bind [`SocketAddr`].
async fn resolve_listen_packet_addr_with<F, Fut>(
    network: &str,
    addr: &str,
    enable_ipv6: bool,
    local_ip: F,
) -> Result<SocketAddr, Error>
where
    F: FnOnce(bool) -> Fut,
    Fut: core::future::Future<Output = Result<IpAddr, Error>>,
{
    let net = dial::parse_network(network)?;
    if net.transport != dial::Transport::Udp {
        return Err(Error::Internal(InternalErrorKind::BadRequest));
    }
    let (host, port) = dial::split_host_port(addr)?;

    // ListenPacket requires a valid IP host (Go rejects a name here).
    let trimmed = host.trim();
    let ip: IpAddr = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .parse::<IpAddr>()
        .map_err(|_| Error::Internal(InternalErrorKind::BadRequest))?
        .to_canonical();
    dial::check_family(net.family, ip)?;

    // A v6 bind (whether an explicit literal or an unspecified `[::]`) requires IPv6 to be
    // provisioned — enforce the gate for BOTH cases.
    if ip.is_ipv6() && !enable_ipv6 {
        return Err(Error::Internal(InternalErrorKind::BadRequest));
    }

    // An unspecified bind host (`0.0.0.0` / `[::]`) means "this node's tailnet address" — of the
    // SAME family as the requested address.
    let bind_ip: IpAddr = if ip.is_unspecified() {
        local_ip(ip.is_ipv6()).await?
    } else {
        ip
    };

    Ok((bind_ip, port).into())
}

impl Device {
    /// Snapshot of the latest full network-conditions report (Go v1.106.0
    /// `net/netcheck/netcheck.go:91-131` `Report` via `MagicConn.GetLastNetcheckReport`).
    ///
    /// Non-blocking: returns `None` before the first netcheck completes. Includes UDP/IPv4/IPv6
    /// STUN reachability, `os_has_ipv6`, `mapping_varies_by_dest_ip`, `upnp`/`pmp`/`pcp` flags,
    /// `preferred_derp`, per-family region latencies, `global_v4`/`global_v6`, and
    /// `captive_portal`.
    pub fn last_netcheck_report(&self) -> Option<FullNetcheckReport> {
        self.runtime.last_netcheck_report()
    }

    /// Live prefer-IPv6 signal derived from the latest netcheck report (Go v1.106.0
    /// `wgengine/magicsock/derp.go:1070-1075` `derpAddrFamSelector.PreferIPv6`).
    pub fn prefer_ipv6(&self) -> bool {
        self.runtime.prefer_ipv6()
    }

    /// Run an on-demand full netcheck against this device's cached DERP map.
    ///
    /// Supports binding the probe socket to a specific IP address and/or UDP port via
    /// [`NetcheckReportConfig::bind`] (Go v1.106.0 `cmd/tailscale/cli/netcheck.go:57-58`
    /// `--bind-address` / `--bind-port`). Returns `Err(NetcheckReportError::NoDerpMap)` if the
    /// device has not yet received a DERP map from control.
    pub async fn run_netcheck(
        &self,
        config: NetcheckReportConfig,
    ) -> Result<FullNetcheckReport, NetcheckReportError> {
        self.runtime.run_netcheck(config).await
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret as _;

    use super::*;

    // A program that depends only on this crate can name the function and its error.
    #[cfg(feature = "tun")]
    const _: fn() -> Result<(), crate::HostNetError> = crate::clean_up_dns;

    // `Device::new`/`new_with_secret` cannot be unit-tested end-to-end without a live control
    // server (registration). The only behavioral difference `new_with_secret` introduces over `new`
    // is exposing the `SecretString` to a plain `String` on the last inch; everything after is the
    // shared `new` path. So we assert that equivalence at the auth-key-resolution level: the secret
    // path must resolve to the exact same key the plain path feeds into `resolve_auth_key`.
    const SAMPLE_KEY: &str = "tskey-auth-EXAMPLE-NOTAREALKEY";

    // The mapping `new_with_secret` applies (`Option<SecretString>` -> `Option<String>`) must be a
    // byte-for-byte round-trip, so the spawn arg is identical to a direct `new(config, Some(..))`.
    #[test]
    fn secret_exposes_to_identical_string() {
        let plain = Some(SAMPLE_KEY.to_string());
        let from_secret =
            Some(SecretString::from(SAMPLE_KEY)).map(|s| s.expose_secret().to_string());
        assert_eq!(from_secret, plain);

        // `None` must pass through unchanged (so it falls back to `config.auth_key` exactly as `new`).
        let none_secret: Option<SecretString> = None;
        assert_eq!(
            none_secret.map(|s| s.expose_secret().to_string()),
            None::<String>
        );
    }

    #[test]
    fn taildrop_wait_without_a_store_fails_on_first_poll() {
        let wait = std::pin::pin!(await_taildrop_files(None));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            wait.poll(&mut cx),
            std::task::Poll::Ready(Err(Error::Internal(InternalErrorKind::BadRequest)))
        ));
    }

    /// A program holds the future of a send on its own stack, or inside the future of a connection.
    /// The transfer takes about 64 KiB, so it must not be part of that future. The limit is the size
    /// from which `clippy::large_futures` warns.
    #[test]
    fn send_file_future_leaves_the_transfer_on_the_heap() {
        fn size<A, F: Future>(_: impl FnOnce(A) -> F) -> usize {
            size_of::<F>()
        }
        let send = size(|(device, peer): (&'static Device, &'static NodeInfo)| {
            device.send_file(peer, "file", 0, tokio::io::empty())
        });
        assert!(send < 16 * 1024, "{send} bytes");
    }

    /// `Device::new` checks the experimental opt-in before it validates the config, so this test
    /// re-runs itself in a child process that has the opt-in set. The parent test process keeps
    /// its own environment untouched, since other tests run in parallel with it.
    #[test]
    fn device_new_rejects_an_app_connector_without_a_peerapi_port_before_control() {
        const CHILD: &str = "TS_RS_TEST_APP_CONNECTOR_CHILD";
        if std::env::var_os(CHILD).is_some() {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(app_connector_rejected_before_control());
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::device_new_rejects_an_app_connector_without_a_peerapi_port_before_control",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env(ENV_MAGIC_VAR, ENV_MAGIC_VALUE)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "child test failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "child test did not run:\n{stdout}"
        );
    }

    async fn app_connector_rejected_before_control() {
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = control.local_addr().unwrap();
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = connections.clone();
        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _)) = control.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });

        let config = Config {
            control_server_url: format!("http://{addr}").parse().unwrap(),
            allow_http_key_fetch: true,
            advertise_app_connector: true,
            ..Default::default()
        };
        let res = Device::new(&config, None).await;
        tokio::task::yield_now().await;
        accept_task.abort();

        let err = match res {
            Ok(_) => panic!("Device::new must reject advertise_app_connector = true"),
            Err(err) => err,
        };
        assert_eq!(
            err,
            Error::InvalidConfig(ConfigError::AppConnectorUnsupported)
        );
        assert!(
            err.to_string().contains("advertise_app_connector"),
            "error should be actionable: {err}"
        );
        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "control was never dialled"
        );
    }

    #[test]
    fn app_connector_config_passes_validation_into_control_config() {
        let missing_peerapi = Config {
            advertise_app_connector: true,
            ..Default::default()
        };
        assert_eq!(
            missing_peerapi.validate(),
            Err(ts_control::ConfigError::AppConnectorUnsupported)
        );
        let config = Config {
            advertise_app_connector: true,
            peerapi_port: Some(41234),
            ..Default::default()
        };
        assert_eq!(config.validate(), Ok(()));
        let control: ts_control::Config = (&config).into();
        assert!(control.advertise_app_connector);
    }

    /// A minimal peer record with a usable IPv4 peerAPI — the shape [`Device::peer_by_name`] and
    /// [`Device::file_targets`] hand a caller, and which the caller may then hold for a while.
    fn peer_snapshot() -> NodeInfo {
        NodeInfo {
            id: 1,
            stable_id: ts_control::StableNodeId("nPeEr1".to_string()),
            hostname: "peer".to_string(),
            user_id: 0,
            tailnet: Some("ts.net".to_string()),
            tags: Vec::new(),
            addresses: vec!["100.64.0.9/32".parse().unwrap()],
            tailnet_address: ts_control::TailnetAddress {
                ipv4: "100.64.0.9/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::9/128".parse().unwrap(),
            },
            node_key: [1u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: Some(true),
            last_seen: None,
            key_signature: Vec::new(),
            machine_key: None,
            disco_key: None,
            unsigned_peer_api_only: false,
            accepted_routes: Vec::new(),
            underlay_addresses: Vec::new(),
            ssh_host_keys: Vec::new(),
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: Some(8080),
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: Vec::new(),
            stable_tailnet_id: None,
            peer_relay: false,
            service_vips: Default::default(),
            extra: Default::default(),
        }
    }

    // The stale-snapshot case `send_file` re-reads the peer for. A caller can hold a `NodeInfo` from
    // before the peer's node key expired — the peer tracker's own timer flags a peer with no netmap
    // in between — and that snapshot still says `expired: false` and still yields a peerAPI address.
    // Deciding on it dials a peer whose key this node has already broken and reports the dial
    // failure (`Error::Timeout`) instead of the reason.
    #[test]
    fn taildrop_dst_refuses_a_peer_the_tracker_has_since_expired() {
        let snapshot = peer_snapshot();

        // What the snapshot alone says — i.e. what the send used to be decided on.
        assert_eq!(
            taildrop_dst(&snapshot, &PeerRefresh::NoNetmap, true, false),
            Ok("100.64.0.9:8080".parse().unwrap()),
            "the retained snapshot looks perfectly sendable"
        );

        // What the peer tracker says now.
        let mut current = peer_snapshot();
        current.expired = true;
        assert_eq!(
            taildrop_dst(
                &snapshot,
                &PeerRefresh::Current(Box::new(current)),
                true,
                false
            ),
            Err(Error::PeerKeyExpired),
            "the current record decides, and it names the reason"
        );
    }

    // The destination follows the current record too, not just the refusal: a peer that moved its
    // peerAPI port (or its tailnet address) since the snapshot was taken must be dialed where it is
    // now.
    #[test]
    fn taildrop_dst_uses_the_current_records_address() {
        let snapshot = peer_snapshot();
        let mut current = peer_snapshot();
        current.peerapi_port = Some(9099);

        assert_eq!(
            taildrop_dst(
                &snapshot,
                &PeerRefresh::Current(Box::new(current)),
                true,
                false
            ),
            Ok("100.64.0.9:9099".parse().unwrap())
        );
    }

    // No netmap yet leaves the snapshot as the only thing to go on — the
    // pre-existing behaviour, still bounded by the CGNAT assertion.
    #[test]
    fn taildrop_dst_falls_back_to_the_snapshot() {
        let snapshot = peer_snapshot();

        assert_eq!(
            taildrop_dst(&snapshot, &PeerRefresh::NoNetmap, true, false),
            Ok("100.64.0.9:8080".parse().unwrap())
        );

        let mut off_tailnet = peer_snapshot();
        off_tailnet.tailnet_address.ipv4 = "192.0.2.9/32".parse().unwrap();
        assert_eq!(
            taildrop_dst(&off_tailnet, &PeerRefresh::NoNetmap, true, false),
            Err(Error::Internal(InternalErrorKind::BadRequest)),
            "a record pointing off the tailnet is refused rather than dialed"
        );
    }

    #[test]
    fn taildrop_dst_supports_ipv6_only_peer_when_self_has_v6() {
        let mut v6_peer = peer_snapshot();
        v6_peer.peerapi_port = None;
        v6_peer.extra.peerapi6_port = Some(4242);
        v6_peer.tailnet_address.ipv6 = "fd7a:115c:a1e0::9/128".parse().unwrap();

        assert_eq!(
            taildrop_dst(&v6_peer, &PeerRefresh::NoNetmap, true, false),
            Err(Error::Internal(InternalErrorKind::BadRequest)),
            "v4-only self cannot dial v6-only peerAPI"
        );
        assert_eq!(
            taildrop_dst(&v6_peer, &PeerRefresh::NoNetmap, true, true),
            Ok("[fd7a:115c:a1e0::9]:4242".parse().unwrap()),
            "dual-stack self resolves v6-only peerAPI"
        );
    }

    // CodeRabbit on #765: the snapshot is control node ID 1 at 100.64.0.9. A later map withdraws
    // row 1 and carries the same node (same stable ID) as row 2 at 100.64.0.2. Control may have
    // given .9 to another peer, and the upload checks neither node ID nor node key, so dialing the
    // snapshot's address could hand the file to that peer. The send follows the stable ID to row 2.
    #[test]
    fn taildrop_dst_follows_a_withdrawn_row_to_its_stable_id() {
        let snapshot = peer_snapshot();
        let mut moved = peer_snapshot();
        moved.id = 2;
        moved.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();

        assert_eq!(
            taildrop_dst(
                &snapshot,
                &PeerRefresh::Current(Box::new(moved)),
                true,
                false
            ),
            Ok("100.64.0.2:8080".parse().unwrap()),
            "the node's current row decides, not the withdrawn row's old address"
        );
    }

    // #774: a received netmap withdrew the peer: no row has its control node ID or its stable ID.
    // Control may have given the snapshot's address to another node, and the upload checks neither
    // node ID nor node key, so the send must refuse rather than dial it. Go answers a send to a peer
    // missing from its netmap with "node not found" (`feature/taildrop/localapi.go:116`).
    #[test]
    fn taildrop_dst_refuses_a_peer_a_received_netmap_withdrew() {
        let snapshot = peer_snapshot();

        assert_eq!(
            taildrop_dst(&snapshot, &PeerRefresh::Withdrawn, true, false),
            Err(Error::Internal(InternalErrorKind::NotFound)),
            "after a netmap, a missing row means the peer is gone, not unknown"
        );
        assert_eq!(
            taildrop_dst(&snapshot, &PeerRefresh::NoNetmap, true, false),
            Ok("100.64.0.9:8080".parse().unwrap()),
            "before the first netmap the snapshot is still all there is"
        );
    }

    // End-to-end equivalence at the resolve layer: feeding the exposed secret through
    // `resolve_auth_key` yields the same `Option<String>` as feeding the plain string — i.e. both
    // constructors reach the same spawn argument, without registering against a control server.
    #[tokio::test]
    async fn new_with_secret_resolves_same_as_new() {
        let config = Config::default();

        let via_plain = resolve_auth_key(&config, Some(SAMPLE_KEY.to_string()))
            .await
            .expect("plain auth key resolves");

        let exposed = Some(SecretString::from(SAMPLE_KEY)).map(|s| s.expose_secret().to_string());
        let via_secret = resolve_auth_key(&config, exposed)
            .await
            .expect("secret-derived auth key resolves");

        assert_eq!(via_plain, via_secret);
        // Without the `identity-federation` feature `resolve_auth_key` is a pass-through, so the
        // resolved key is the input verbatim; assert that too to pin the default-build behavior.
        #[cfg(not(feature = "identity-federation"))]
        assert_eq!(via_secret, Some(SAMPLE_KEY.to_string()));
    }

    fn node_with_addrs(hostname: &str, v4: Ipv4Addr, v6: Ipv6Addr) -> NodeInfo {
        let mut node = peer_snapshot();
        node.hostname = hostname.to_string();
        node.tailnet_address = ts_control::TailnetAddress {
            ipv4: ipnet::Ipv4Net::new(v4, 32).unwrap(),
            ipv6: ipnet::Ipv6Net::new(v6, 128).unwrap(),
        };
        let mut addrs = Vec::new();
        if !v4.is_unspecified() {
            addrs.push(ipnet::IpNet::V4(node.tailnet_address.ipv4));
        }
        if !v6.is_unspecified() {
            addrs.push(ipnet::IpNet::V6(node.tailnet_address.ipv6));
        }
        node.addresses = addrs;
        node
    }

    pub(super) fn dual_stack_peer() -> NodeInfo {
        node_with_addrs(
            "peer1",
            Ipv4Addr::new(100, 64, 0, 2),
            "fd7a:115c:a1e0::2".parse().unwrap(),
        )
    }

    pub(super) fn v6_only_peer() -> NodeInfo {
        // Mirrors ts_control/src/node.rs:1319 synthesizing 0.0.0.0/32 when no v4 is on the wire.
        node_with_addrs(
            "v6only",
            Ipv4Addr::UNSPECIFIED,
            "fd7a:115c:a1e0::3".parse().unwrap(),
        )
    }

    fn v4_only_peer() -> NodeInfo {
        // Mirrors ts_control/src/node.rs:1327 synthesizing ::/128 when no v6 is on the wire.
        node_with_addrs(
            "v4only",
            Ipv4Addr::new(100, 64, 0, 4),
            Ipv6Addr::UNSPECIFIED,
        )
    }

    #[test]
    fn connect_by_name_requires_a_shared_address_family() {
        let dual = dual_stack_peer();
        let v6 = v6_only_peer();
        let ips = tailscale_ips_from_node(&dual, true);
        assert_eq!(select_connect_ip(&dual, ips), Ok(ips.0.into()));
        assert_eq!(
            select_connect_ip(&v6, ips),
            Ok(v6.tailnet_address.ipv6.addr().into())
        );
        assert!(select_connect_ip(&v6, tailscale_ips_from_node(&dual, false)).is_err());
        let only_v6 = tailscale_ips_from_node(&v6, true);
        assert_eq!(
            select_connect_ip(&dual, only_v6),
            Ok(dual.tailnet_address.ipv6.addr().into())
        );
        assert!(select_connect_ip(&v4_only_peer(), only_v6).is_err());
    }

    #[tokio::test]
    async fn dns_lookup_family_uses_ipv6_for_any_on_ipv6_only_node() {
        let dual = dual_stack_peer();
        let v6 = v6_only_peer();
        let v4_only = v4_only_peer();

        let only_v6 = tailscale_ips_from_node(&v6, true);
        assert_eq!(
            dns_lookup_family(dial::Family::Any, only_v6),
            (dial::Family::V6, true)
        );
        // Explicit tcp4/udp4 stays V4 so the missing local IPv4 source is still rejected.
        assert_eq!(
            dns_lookup_family(dial::Family::V4, only_v6),
            (dial::Family::V4, true)
        );
        assert_eq!(
            dns_lookup_family(dial::Family::V6, only_v6),
            (dial::Family::V6, true)
        );

        let dual_ips = tailscale_ips_from_node(&dual, true);
        assert_eq!(
            dns_lookup_family(dial::Family::Any, dual_ips),
            (dial::Family::Any, true)
        );

        let v4_ips = tailscale_ips_from_node(&v4_only, true);
        assert_eq!(
            dns_lookup_family(dial::Family::Any, v4_ips),
            (dial::Family::Any, false)
        );

        // End-to-end with lookup_dns on a dual-stack extra record: an IPv6-only node with
        // Family::Any must select the AAAA record instead of the unusable A record.
        let rec_v4: IpAddr = "192.0.2.7".parse().unwrap();
        let rec_v6: IpAddr = "2001:db8::7".parse().unwrap();
        let cfg = DnsConfig {
            extra_records: vec![
                ExtraRecord {
                    name: "svc.test".into(),
                    addr: rec_v4,
                },
                ExtraRecord {
                    name: "svc.test".into(),
                    addr: rec_v6,
                },
            ],
            ..Default::default()
        };
        let (family, enable_ipv6) = dns_lookup_family(dial::Family::Any, only_v6);
        let picked = dial::lookup_dns("svc.test", family, enable_ipv6, &cfg, None, async |_, _| {
            panic!("exact extra record must not query upstream")
        })
        .await;
        assert_eq!(picked, Ok(Some(rec_v6)));
    }

    /// A program can dial inside `tokio::spawn`, which needs a future that is `Send`. The compiler
    /// checks this: with a future that is not `Send`, the function does not build.
    #[test]
    fn dial_futures_are_send() {
        fn send(_: impl Send) {}
        fn check(dev: &Device, addr: &str) {
            send(dev.dial("tcp", addr));
            send(dev.dial_tcp(addr));
            send(dev.dial_udp(addr));
            send(dev.resolve_dial("tcp", addr));
        }
        let _ = check;
    }

    #[tokio::test]
    async fn resolve_dial_addr_named_dual_stack_peer_respects_family() {
        let peer = dual_stack_peer();

        // tcp6 / udp6 with enable_ipv6 = true -> IPv6 (Go v1.106.0 ipn/ipnlocal/resolve.go:127-129).
        for net_str in ["tcp6", "udp6"] {
            let net = dial::parse_network(net_str).unwrap();
            let peer_clone = peer.clone();
            let resolved =
                resolve_without_dns(net, "peer1:443", true, async |_| Ok(Some(peer_clone))).await;
            assert_eq!(
                resolved,
                Ok("[fd7a:115c:a1e0::2]:443".parse().unwrap()),
                "{net_str} should resolve dual-stack peer to IPv6"
            );
        }

        // tcp / udp / tcp4 / udp4 -> IPv4 preferred (Go v1.106.0 ipn/ipnlocal/resolve.go:124-126,130-133).
        for net_str in ["tcp", "udp", "tcp4", "udp4"] {
            let net = dial::parse_network(net_str).unwrap();
            let peer_clone = peer.clone();
            let resolved =
                resolve_without_dns(net, "peer1:443", true, async |_| Ok(Some(peer_clone))).await;
            assert_eq!(
                resolved,
                Ok("100.64.0.2:443".parse().unwrap()),
                "{net_str} should prefer IPv4 on dual-stack peer"
            );
        }

        // tcp6 / udp6 with enable_ipv6 = false -> BadRequest without touching node lookup.
        for net_str in ["tcp6", "udp6"] {
            let net = dial::parse_network(net_str).unwrap();
            let resolved = resolve_without_dns(net, "peer1:443", false, async |_| {
                panic!("v6 dial with enable_ipv6=false should fail before node lookup");
            })
            .await;
            assert_eq!(
                resolved,
                Err(Error::Internal(InternalErrorKind::BadRequest)),
                "{net_str} with enable_ipv6=false must fail BadRequest"
            );
        }
    }

    #[tokio::test]
    async fn resolve_dial_addr_v6_only_peer_never_resolves_to_unspecified_v4() {
        let peer = v6_only_peer();

        // select_node_ipv4 (Device::resolve) must return None, never Some(0.0.0.0).
        assert_eq!(select_node_ipv4(&peer), None);

        // tcp / udp with enable_ipv6 = true -> falls back to IPv6 (Go v1.106.0 ipn/ipnlocal/resolve.go:134-141).
        for net_str in ["tcp", "udp", "tcp6", "udp6"] {
            let net = dial::parse_network(net_str).unwrap();
            let peer_clone = peer.clone();
            let resolved =
                resolve_without_dns(net, "v6only:443", true, async |_| Ok(Some(peer_clone))).await;
            assert_eq!(
                resolved,
                Ok("[fd7a:115c:a1e0::3]:443".parse().unwrap()),
                "{net_str} on v6-only peer with enable_ipv6=true should resolve to IPv6"
            );
        }

        // tcp4 / udp4 (any enable_ipv6) and tcp / udp with enable_ipv6 = false -> BadRequest.
        for (net_str, v6_enabled) in [
            ("tcp4", true),
            ("udp4", true),
            ("tcp4", false),
            ("udp4", false),
            ("tcp", false),
            ("udp", false),
        ] {
            let net = dial::parse_network(net_str).unwrap();
            let peer_clone = peer.clone();
            let resolved = resolve_without_dns(net, "v6only:443", v6_enabled, async |_| {
                Ok(Some(peer_clone))
            })
            .await;
            assert_eq!(
                resolved,
                Err(Error::Internal(InternalErrorKind::BadRequest)),
                "{net_str} (enable_ipv6={v6_enabled}) on v6-only peer must fail BadRequest, not 0.0.0.0"
            );
        }
    }

    #[tokio::test]
    async fn resolve_dial_addr_v4_only_peer_never_resolves_to_unspecified_v6() {
        let peer = v4_only_peer();

        for net_str in ["tcp6", "udp6"] {
            let net = dial::parse_network(net_str).unwrap();
            let peer_clone = peer.clone();
            let resolved =
                resolve_without_dns(net, "v4only:443", true, async |_| Ok(Some(peer_clone))).await;
            assert_eq!(
                resolved,
                Err(Error::Internal(InternalErrorKind::BadRequest)),
                "{net_str} on v4-only peer must fail BadRequest, not [::]"
            );
        }
    }

    #[tokio::test]
    async fn resolve_dial_addr_unmaps_ipv4_mapped_v6_literals() {
        // Go v1.106.0 tsnet/dns_lookup.go:51-57: unmap ::ffff:a.b.c.d before family check.
        for (net_str, v6_enabled) in [
            ("tcp", false),
            ("tcp", true),
            ("tcp4", false),
            ("tcp4", true),
            ("udp", false),
            ("udp4", true),
        ] {
            let net = dial::parse_network(net_str).unwrap();
            let resolved =
                resolve_without_dns(net, "[::ffff:100.64.0.1]:443", v6_enabled, async |_| {
                    panic!("literal should not trigger node lookup")
                })
                .await;
            assert_eq!(
                resolved,
                Ok("100.64.0.1:443".parse().unwrap()),
                "{net_str} (enable_ipv6={v6_enabled}) should unmap ::ffff:100.64.0.1"
            );
        }

        for net_str in ["tcp6", "udp6"] {
            let net = dial::parse_network(net_str).unwrap();
            let resolved = resolve_without_dns(net, "[::ffff:100.64.0.1]:443", true, async |_| {
                panic!("literal should not trigger node lookup")
            })
            .await;
            assert_eq!(
                resolved,
                Err(Error::Internal(InternalErrorKind::BadRequest)),
                "{net_str} must reject unmapped IPv4 literal ::ffff:100.64.0.1"
            );
        }

        // Trailing dot and surrounding whitespace on literal hosts (Go tsnet/dns_lookup.go:37,51).
        let net = dial::parse_network("tcp4").unwrap();
        let resolved = resolve_without_dns(net, " 100.64.0.1. :443", false, async |_| {
            panic!("literal should not trigger node lookup")
        })
        .await;
        assert_eq!(resolved, Ok("100.64.0.1:443".parse().unwrap()));
    }

    #[tokio::test]
    async fn resolve_dial_addr_rejects_unspecified_remotes_and_port_zero() {
        for (net_str, addr) in [
            ("udp", "0.0.0.0:80"),
            ("udp4", "0.0.0.0:80"),
            ("udp", "[::]:80"),
            ("udp6", "[::]:80"),
            ("udp", "[::ffff:0.0.0.0]:80"),
            ("udp", "100.64.0.2:0"),
            ("tcp", "0.0.0.0:80"),
            ("tcp", "100.64.0.2:0"),
            ("tcp6", "[fd7a:115c:a1e0::2]:0"),
            ("tcp", " :80"),
        ] {
            let net = dial::parse_network(net_str).unwrap();
            let resolved = resolve_without_dns(net, addr, true, async |_| {
                panic!("literal should not trigger node lookup")
            })
            .await;
            assert_eq!(
                resolved,
                Err(Error::Internal(InternalErrorKind::BadRequest)),
                "{net_str} {addr} must be rejected at dial time"
            );
        }
    }

    async fn resolve_without_dns(
        network: dial::Network,
        addr: &str,
        enable_ipv6: bool,
        lookup_node: impl AsyncFnOnce(&str) -> Result<Option<NodeInfo>, Error>,
    ) -> Result<SocketAddr, Error> {
        resolve_dial_addr_with(
            network,
            addr,
            enable_ipv6,
            (network.family, enable_ipv6),
            lookup_node,
            async |_| panic!("literals and known peers must not trigger DNS"),
        )
        .await
    }

    #[tokio::test]
    async fn resolve_dial_addr_ipv6_only_self_selects_ipv6_for_dual_stack_peer() {
        let peer = dual_stack_peer();
        let me = v6_only_peer();
        let local_ips = tailscale_ips_from_node(&me, true);

        let tcp_any = dial::parse_network("tcp").unwrap();
        let family = dns_lookup_family(tcp_any.family, local_ips);
        let remote = resolve_dial_addr_with(
            tcp_any,
            "dual:443",
            true,
            family,
            async |_| Ok(Some(peer.clone())),
            async |_| panic!("known peer must not query DNS"),
        )
        .await
        .unwrap();
        assert_eq!(remote, (peer.tailnet_address.ipv6.addr(), 443).into());
        assert!(select_local_ip(local_ips, remote.is_ipv6()).is_ok());

        // Explicit tcp4 still resolves IPv4 so local source selection rejects the missing IPv4.
        let tcp4 = dial::parse_network("tcp4").unwrap();
        let family4 = dns_lookup_family(tcp4.family, local_ips);
        let remote4 = resolve_dial_addr_with(
            tcp4,
            "dual:443",
            true,
            family4,
            async |_| Ok(Some(peer.clone())),
            async |_| panic!("known peer must not query DNS"),
        )
        .await
        .unwrap();
        assert_eq!(remote4, (peer.tailnet_address.ipv4.addr(), 443).into());
        assert!(select_local_ip(local_ips, remote4.is_ipv6()).is_err());
    }

    #[tokio::test]
    async fn resolve_dial_addr_uses_tailnet_dns_only_on_miss() {
        let net = dial::parse_network("udp6").unwrap();
        let remote = resolve_dial_addr_with(
            net,
            "db.example.:5432",
            true,
            (net.family, true),
            async |_| Ok(None),
            async |host| {
                assert_eq!(host, "db.example.");
                Ok(Some("2001:db8::42".parse().unwrap()))
            },
        )
        .await;
        assert_eq!(remote, Ok("[2001:db8::42]:5432".parse().unwrap()));
        for ip in [
            None,
            Some("::".parse().unwrap()),
            Some("192.0.2.1".parse().unwrap()),
        ] {
            let result = resolve_dial_addr_with(
                net,
                "db.example.:5432",
                true,
                (net.family, true),
                async |_| Ok(None),
                async |_| Ok(ip),
            )
            .await;
            assert_eq!(result, Err(Error::Internal(InternalErrorKind::BadRequest)));
        }
    }

    #[test]
    fn select_local_ip_enforces_enable_ipv6_and_rejects_placeholders() {
        let dual_self = dual_stack_peer();
        let v4_only_self = v4_only_peer();
        let v6_only_self = v6_only_peer();

        // Direct tcp_connect(v6_remote) with enable_ipv6 = false on a dual-stack self node must
        // fail BadRequest instead of handing an unconfigured v6 source IP to netstack.
        assert_eq!(
            select_local_ip(tailscale_ips_from_node(&dual_self, false), true),
            Err(Error::Internal(InternalErrorKind::BadRequest))
        );
        assert_eq!(
            select_local_ip(tailscale_ips_from_node(&dual_self, false), false),
            Ok(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)))
        );

        // Self node with synthesized `::` placeholder and enable_ipv6 = true must fail BadRequest
        // for v6 dials/binds instead of binding wildcard `::`.
        assert_eq!(
            select_local_ip(tailscale_ips_from_node(&v4_only_self, true), true),
            Err(Error::Internal(InternalErrorKind::BadRequest))
        );
        assert_eq!(
            select_local_ip(tailscale_ips_from_node(&v4_only_self, true), false),
            Ok(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 4)))
        );

        // Self node with synthesized `0.0.0.0` placeholder must fail BadRequest for v4 dials/binds.
        assert_eq!(
            select_local_ip(tailscale_ips_from_node(&v6_only_self, true), false),
            Err(Error::Internal(InternalErrorKind::BadRequest))
        );
        assert_eq!(
            select_local_ip(tailscale_ips_from_node(&v6_only_self, true), true),
            Ok(IpAddr::V6("fd7a:115c:a1e0::3".parse().unwrap()))
        );

        // Dual-stack self with enable_ipv6 = true serves both families.
        assert_eq!(
            select_local_ip(tailscale_ips_from_node(&dual_self, true), true),
            Ok(IpAddr::V6("fd7a:115c:a1e0::2".parse().unwrap()))
        );
    }

    #[tokio::test]
    async fn resolve_listen_packet_addr_enforces_local_family_and_unmapping() {
        let v4_only_self = v4_only_peer();
        let dual_self = dual_stack_peer();

        // udp6 [::]:0 on an IPv4-only self node with enable_ipv6 = true must fail BadRequest,
        // never bind wildcard `::`.
        let res = resolve_listen_packet_addr_with("udp6", "[::]:0", true, async |want_v6| {
            select_local_ip(tailscale_ips_from_node(&v4_only_self, true), want_v6)
        })
        .await;
        assert_eq!(res, Err(Error::Internal(InternalErrorKind::BadRequest)));

        // udp6 [::]:0 on a dual-stack self node with enable_ipv6 = true resolves to self's v6.
        let res = resolve_listen_packet_addr_with("udp6", "[::]:5353", true, async |want_v6| {
            select_local_ip(tailscale_ips_from_node(&dual_self, true), want_v6)
        })
        .await;
        assert_eq!(res, Ok("[fd7a:115c:a1e0::2]:5353".parse().unwrap()));

        // udp6 [::]:0 with enable_ipv6 = false fails BadRequest before querying local IP.
        let res = resolve_listen_packet_addr_with("udp6", "[::]:0", false, async |_| {
            panic!("should fail before local_ip lookup")
        })
        .await;
        assert_eq!(res, Err(Error::Internal(InternalErrorKind::BadRequest)));

        // IPv4-mapped IPv6 literal is unmapped before family check.
        let res = resolve_listen_packet_addr_with(
            "udp4",
            "[::ffff:100.64.0.2]:5353",
            false,
            async |_| panic!("explicit IP should not query local_ip"),
        )
        .await;
        assert_eq!(res, Ok("100.64.0.2:5353".parse().unwrap()));

        let res =
            resolve_listen_packet_addr_with("udp6", "[::ffff:100.64.0.2]:5353", true, async |_| {
                panic!("should reject unmapped v4 on udp6")
            })
            .await;
        assert_eq!(res, Err(Error::Internal(InternalErrorKind::BadRequest)));
    }

    #[tokio::test]
    async fn finish_runtime_channel_shuts_down_on_error_and_cancellation() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        // A channel error shuts down explicitly before returning Err.
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let res: Result<((), ()), &'static str> =
            finish_runtime_channel((), async |_: &()| Err("channel boom"), {
                let shutdowns = shutdowns.clone();
                async move |()| {
                    shutdowns.fetch_add(1, Ordering::SeqCst);
                }
            })
            .await;
        assert_eq!(res, Err("channel boom"));
        assert_eq!(shutdowns.load(Ordering::SeqCst), 1);

        // Cancellation between Runtime::spawn and rt.channel() triggers graceful shutdown via Drop.
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        {
            let fut = finish_runtime_channel(
                (),
                async move |_: &()| {
                    let _ = entered_tx.send(());
                    std::future::pending::<Result<(), &'static str>>().await
                },
                async move |()| {
                    let _ = done_tx.send(());
                },
            );
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("pending channel future must not resolve"),
                _ = entered_rx => {}
            }
        }
        tokio::time::timeout(Duration::from_secs(1), done_rx)
            .await
            .expect("drop must spawn shutdown")
            .expect("shutdown task must complete");
    }
}

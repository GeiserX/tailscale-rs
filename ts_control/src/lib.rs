#![doc = include_str!("../README.md")]

extern crate alloc;

/// Package version of `ts_control` as reported by cargo.
// TODO(npry): this is used to populate Hostinfo.ipn_version, which requests "long format":
//  attach build info and whatever else that entails
#[cfg_attr(not(feature = "async_tokio"), expect(dead_code))]
const PKG_VERSION: &str = if let Some(version) = option_env!("CARGO_PKG_VERSION") {
    version
} else {
    ""
};

/// Maximum size of a control-plane RPC response body read into memory.
///
/// The control server is the identity trust root, but a buggy/compromised/MITM'd-past-Noise server
/// must not be able to OOM the client by answering a small request with an unbounded streamed body.
/// Every control RPC response (register, key-fetch, id-token, set-dns, logout, WIF) carries a small
/// JSON payload, so 1 MiB is comfortably generous; reads use
/// [`ResponseExt::collect_bytes_limited`](ts_http_util::ResponseExt::collect_bytes_limited) with this
/// cap so the allocation is bounded *during* the read. (TKA-sync keeps its own larger 10 MiB bound;
/// ACME its own 256 KiB bound — those payloads are differently sized.)
#[cfg_attr(not(feature = "async_tokio"), expect(dead_code))]
pub(crate) const MAX_CONTROL_RESPONSE: usize = 1024 * 1024;

/// Client-side ACME (Let's Encrypt) DNS-01 cert issuance engine (`acme` feature, SaaS-only).
#[cfg(feature = "acme")]
pub mod acme;
#[cfg(feature = "async_tokio")]
mod cert;
#[cfg(feature = "async_tokio")]
mod cert_cache;
#[cfg(feature = "acme")]
mod cert_store;
mod client_version;
mod config;
#[cfg(feature = "async_tokio")]
mod control_dialer;
mod derp;
mod dial_plan;
mod dns;
mod expiry;
mod hostinfo;
#[cfg_attr(not(feature = "async_tokio"), expect(dead_code))]
mod map_request_builder;
mod net_facets;
mod node;
mod pinger;
// For the key file in the `tailscale` crate too.
#[cfg(feature = "async_tokio")]
#[doc(hidden)]
pub mod private_file;
mod rate_limit;
#[cfg(feature = "async_tokio")]
mod serve;
mod service;
mod ssh_policy;
mod ssh_servers;
mod tka;
#[cfg(feature = "async_tokio")]
mod tokio;
#[cfg(feature = "async_tokio")]
pub mod view;
#[cfg(feature = "identity-federation")]
pub mod wif;
// For the key file in the `tailscale` crate and the profile directory in `ts_runtime`.
#[cfg(windows)]
#[doc(hidden)]
pub mod windows_acl;
#[cfg(all(windows, feature = "async_tokio"))]
#[doc(hidden)]
pub mod windows_cache_dir;

use std::fmt;

#[cfg(feature = "async_tokio")]
pub use cert::{
    CertError, MISSING_CERT_RPC, certified_key_from_pem, get_certificate, is_tailnet_name,
};
#[cfg(feature = "acme")]
pub use cert::{
    DNS_SETTLE, PublishTxt, SetDnsPublisher, issue_cert_pair_via_setdns,
    issue_certificate_via_setdns, renew_cert_pair_via_setdns,
};
#[cfg(feature = "acme")]
pub use cert_cache::cert_renewal_id;
#[cfg(feature = "async_tokio")]
pub use cert_cache::{
    CERT_REFRESH_INTERVAL, CachedCertStatus, CertBundle, CertCache, CertClock, CertIssuer,
    CertRenewalHandle, CertValidity, DomainCertResolver, INITIAL_RETRY_BACKOFF, MAX_RETRY_BACKOFF,
    RenewalInfo, SystemClock, parse_cert_validity, retry_backoff_delay,
};
pub use client_version::ClientVersion;
#[doc(inline)]
pub use config::{
    AppConnectorRouteInfo, C2nState, Config, ConfigError, DEFAULT_CONTROL_SERVER,
    DEFAULT_PERSISTENT_KEEPALIVE, ExitProxyConfig, ExitProxyScheme, LinuxNetfilter, LocalApi,
    NetfilterMode, PortMapperOptions, ProgramInfo, TransportMode, TunConfig, exit_node_routes,
    filter_advertise_routes, is_never_forwarded, services_hash,
};
#[cfg(feature = "async_tokio")]
pub use control_dialer::{ControlDialer, TcpDialer, complete_connection};
pub use derp::{Map as DerpMap, Region as DerpRegion, convert_derp_map};
pub use dial_plan::{DialCandidate, DialMode, DialPlan};
pub use dns::{DnsConfig, DnsRecord, ExtraRecord, Resolver as DnsResolver, ResolverTransport};
pub use expiry::{
    CLOCK_SKEW_EXPIRY_FLOOR_SECS, EXPIRY_TIMER_SLACK_SECS, ExpiryManager,
    FLAG_EXPIRED_PEERS_EPOCH_UNIX, FlaggedPeer, MIN_CLOCK_DELTA_SECS, PEER_KEY_EXPIRED,
    flag_expired_peers_epoch,
};
pub use hostinfo::{HostInfoData, PACKAGE_TSNET, TAILSCALE_VERSION};
pub use net_facets::{Ipv6Facts, PortMapFacets, StunFacts};
pub use node::{
    ExitNodeSelector, HostFacts, Id as NodeId, Location, NODE_ATTR_DISABLE_HYBRID_HANDSHAKES,
    NODE_ATTR_LOG_UPLOAD_AUTH, Node, NodeCapMap, NodeExtra, PeerChange, StableId as StableNodeId,
    StableTailnetId, TailnetAddress, UserProfile, is_4via6, is_tailscale_ip, validate_service_name,
};
pub use pinger::{PingResult, PingType, Pinger};
pub use rate_limit::{MAX_RETRY_WINDOW, RateLimitError};
#[cfg(feature = "async_tokio")]
pub use serve::{
    FunnelError, FunnelOptions, HostPort, HttpHandler, MISSING_FUNNEL_RELAY, PlannedPort,
    ServeConfig, ServeConfigError, ServeState, ServeTarget, ServiceConfig, TcpPortHandler,
    WebServerConfig, accept_tls, expand_proxy_arg, funnel_access, listen_funnel, listen_tls,
    parse_redirect_with_code, tls_acceptor, tls_acceptor_with_resolver,
    validate_serve_config_update,
};
#[cfg(feature = "async_tokio")]
pub use service::advertise_and_resolve_service_listen;
pub use service::{
    HostedServiceGuard, HostedServices, ServiceError, ServiceMode, resolve_service_listen,
    service_fqdn, service_port_ranges,
};
pub use ssh_policy::{
    SshAccept, SshAction, SshConnIdentity, SshDecision, SshDenyReason, SshPolicy, SshPrincipal,
    SshRecorderFailureAction, SshRequestedUser, SshRule,
};
pub use ssh_servers::{SshServerGuard, SshServers};
pub use tka::TkaStatus;
#[cfg(feature = "acme")]
pub use tokio::TlsCertInfo;
/// The field types of a [`GoDerpNode`] and [`GoDerpRegion`] (Go `tailcfg.DERPNode.IPv4`/`IPv6`,
/// `STUNPort` and `RegionID`), so a consumer of [`FoldedDerpMap`] can read every field.
pub use ts_control_serde::{DerpIpUsage, DerpStunPort};
pub use ts_control_serde::{
    Endpoint, EndpointType, EnvType, NODE_ATTR_SUGGEST_EXIT_NODE, NODE_ATTR_TRAFFIC_STEERING,
    TkaBootstrapRequest, TkaBootstrapResponse, TkaDisableRequest, TkaDisableResponse,
    TkaInitBeginRequest, TkaInitBeginResponse, TkaInitFinishRequest, TkaInitFinishResponse,
    TkaSignInfo, TkaSignaturesUsingKeyRequest, TkaSignaturesUsingKeyResponse,
    TkaSubmitSignatureRequest, TkaSubmitSignatureResponse, TkaSyncOfferRequest,
    TkaSyncOfferResponse, TkaSyncSendRequest, TkaSyncSendResponse, UserId, WebClientAuthResponse,
};
pub use ts_derp::RegionId as DerpRegionId;
#[cfg(feature = "async_tokio")]
pub use view::{DisplayNames, NetmapView};
#[cfg(feature = "identity-federation")]
pub use wif::{WifConfig, WifError, resolve_auth_key};

/// Re-exported TLS types from the `tokio-rustls`/`ring` stack used by `cert`/`serve`, so
/// embedders can name [`get_certificate`]/[`listen_tls`] return types without taking their own
/// direct `tokio-rustls` dependency (and risking a second, mismatched crypto provider).
#[cfg(feature = "async_tokio")]
pub mod tls {
    pub use tokio_rustls::{
        TlsAcceptor,
        rustls::{server::ResolvesServerCert, sign::CertifiedKey},
        server::TlsStream,
    };
}

// Unstable benchmark seam for `benches/netmap_decode.rs`.
#[cfg(feature = "async_tokio")]
#[doc(hidden)]
pub use crate::tokio::NetmapFrameDecoder;
// For the LocalAPI server of the `tailscale` crate.
#[cfg(feature = "async_tokio")]
#[doc(hidden)]
pub use crate::tokio::unescape_path;
#[cfg(feature = "async_tokio")]
pub use crate::tokio::{
    AUDIT_LOG_TIMEOUT, AsyncControlClient, AuditLogError, AuditLogInternalErrorKind, AuthFailure,
    AuthKind, AuthOutcome, ControlHandle, ControlKnobs, ControlTimeSample,
    DEFAULT_WEB_CLIENT_WAIT_TIMEOUT, DerpHomeParams, DisplayMessage, Epoch, FilterChunk,
    FilterUpdate, FoldCursor, FoldedDerpMap, FoldedMap, GoDerpNode, GoDerpRegion, IdTokenError,
    LoginFlags, LoginGen, LoginPermit, LogoutError, LogoutInternalErrorKind,
    MAX_WEB_CLIENT_WAIT_TIMEOUT, MapChange, MapPollState, MapUpdate, NETMAP_CACHE_FILE,
    NODE_ATTR_CACHE_NETWORK_MAPS, NODE_ATTR_DISABLE_CACHE_NETWORK_MAPS, NetmapCache,
    NetmapCacheAck, NetmapCacheWriter, PacketFilterRules, PeerMap, PeerUpdate, Persist, SessionId,
    SessionOpen, SetDnsError, SetDnsInternalErrorKind, Sideband, SshActionClient, StateUpdate,
    Status, StatusError, StatusReceiver, StatusSource, SubmitError, TAILNET_LOCK_DEMAND,
    TAILNET_LOCK_REFUSAL, TKA_CHAIN_CACHE_FILE, TKA_CHAIN_LOCK_FILE, TkaSyncError,
    TkaSyncInternalErrorKind, WEB_CLIENT_INIT_TIMEOUT, WebClientError, WebClientInternalErrorKind,
    clamp_web_client_wait_timeout, fetch_id_token, fetch_ssh_action, logout,
    netmap_caching_enabled, resolve_peer_overlap, send_audit_log, set_dns, signs_new_node_key,
    tka_affected_sigs, tka_bootstrap, tka_disable, tka_init_begin, tka_init_finish,
    tka_submit_signature, tka_sync_offer, tka_sync_send, wait_retry_after, web_client_init,
    web_client_wait,
};
pub use ts_control_serde::{AUDIT_NODE_DISCONNECT, AuditLogRequest, ClientAuditAction};

/// An error which occurred while connecting to the control server or control plane.
#[derive(Debug, thiserror::Error, Clone, Eq, PartialEq)]
pub enum Error {
    /// A machine was not authorized by control to join tailnet; authorize via the supplied URL.
    ///
    /// Whoever has the URL can approve this node, so the text of the error does not show it.
    #[error("machine was not authorized by control to join tailnet; a person has to authorize it")]
    MachineNotAuthorized(url::Url),

    /// A machine is not yet authorized and control offered **no** interactive auth URL — it is
    /// awaiting admin approval on an approval-gated tailnet. **Transient and recoverable**: the node
    /// holds a valid key and must poll-and-retry registration until an admin approves, then it comes
    /// up with no re-registration (Go's `ipn.State::NeedsMachineAuth` → `Starting` auto-transition).
    /// Distinct from [`Internal`](Self::Internal)`(MachineAuthorization, _)` so the control runner can
    /// tell "awaiting approval" (poll) apart from a hard internal failure (stop), and from
    /// [`MachineNotAuthorized`](Self::MachineNotAuthorized) which carries a URL for interactive login.
    #[error("machine awaiting admin approval to join tailnet (no interactive auth URL)")]
    NeedsMachineAuth,

    /// The caller supplied an invalid or unsupported configuration.
    #[error("invalid configuration: {0}")]
    InvalidConfig(#[from] ConfigError),

    /// The user supplied an invalid URL.
    #[error("invalid URL: {}", origin(.0))]
    InvalidUrl(url::Url),

    /// Control rejected registration with a specific reason (e.g. a bad/expired/unknown auth key).
    /// The string is control's verbatim `RegisterResponse.Error` message.
    #[error("control rejected registration: {0}")]
    Registration(String),

    /// Control rate-limited a register or map request: HTTP 429, or 503 with a `Retry-After`
    /// (Go `rateLimitError`, capability versions 137 and 147). The retry loops wait
    /// [`RateLimitError::wait`] before the next attempt instead of their own backoff, so the client
    /// does not ask again inside the delay control asked for.
    #[error(transparent)]
    RateLimited(#[from] RateLimitError),

    /// Some kind of networking error.
    ///
    /// These might be addressed by retrying, or might be an unresolvable error.
    ///
    /// [`Operation`] is intended to be informational, rather then inspected during handling.
    #[error("a networking error occurred in {0}")]
    NetworkError(Operation),

    /// An internal error that users of the library are not expected to handle.
    ///
    /// [`InternalErrorKind`] and [`Operation`] are intended to be informational, rather then
    /// inspected during handling.
    #[error("{0} error in {1}")]
    Internal(InternalErrorKind, Operation),
}

/// `url` without anything that can be a secret, for a log line or an error text: its scheme, host
/// and port. A user name, a password, a path and a query stay out.
pub(crate) fn origin(url: &url::Url) -> String {
    url.origin().ascii_serialization()
}

impl Error {
    /// This error's text for a log line, without the text that control sent. Control chooses that
    /// text, and it can quote a login URL.
    pub fn for_log(&self) -> String {
        match self {
            Self::Registration(_) => "control rejected registration".into(),
            Self::RateLimited(rle) => format!("rate limited (retry after {:?})", rle.retry_after),
            error => error.to_string(),
        }
    }

    #[cfg_attr(not(feature = "async_tokio"), expect(dead_code))]
    pub(crate) fn io_error(err: std::io::Error, op: Operation) -> Self {
        if crate::is_network_error(&err) {
            Error::NetworkError(op)
        } else {
            Error::Internal(InternalErrorKind::Io, op)
        }
    }
}

/// What kind of internal error has occurred.
///
/// This is intended to be useful for reporting a crash to an end user, rather than being handled.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InternalErrorKind {
    /// An error in URL parsing.
    Url,
    /// An unsuccessful HTTP request or upgrade.
    Http,
    /// Control answered with this HTTP status, for example 500.
    HttpStatus(u16),
    /// The map poll returned 404 (Go control/controlclient/direct.go:1221-1223).
    NodeRemoved,
    /// An error in serialization or deserialization.
    SerDe,
    /// An error in I/O.
    Io,
    /// An invalid message format.
    MessageFormat,
    /// An error parsing a string as UTF8.
    Utf8,
    /// Noise framework handshake.
    NoiseHandshake,
    /// Tailscale challenge packet.
    Challenge,
    /// The user's machine was not authorized to register with a Tailnet and there is no URL for
    /// the user to authorize at.
    MachineAuthorization,
    /// Control answered a login with `NodeKeyExpired` and the client may not make another node key.
    NodeKeyExpired,
    /// Signing or decoding a Tailnet Lock credential during registration failed (e.g. a wrapped
    /// pre-signed auth key with an unusable credential key or non-credential signature).
    TailnetLock,
}

impl fmt::Display for InternalErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InternalErrorKind::Url => write!(f, "URL parsing error"),
            InternalErrorKind::Http => write!(f, "unsuccessful HTTP request or upgrade"),
            InternalErrorKind::HttpStatus(status) => write!(f, "HTTP status {status}"),
            InternalErrorKind::NodeRemoved => write!(f, "node removed by control"),
            InternalErrorKind::SerDe => write!(f, "serialization/deserialization error"),
            InternalErrorKind::Io => write!(f, "I/O error"),
            InternalErrorKind::MessageFormat => write!(f, "message format error"),
            InternalErrorKind::Utf8 => write!(f, "invalid UTF8"),
            InternalErrorKind::NoiseHandshake => write!(f, "error in Noise handshake"),
            InternalErrorKind::Challenge => write!(f, "error with Tailscale challenge packet"),
            InternalErrorKind::MachineAuthorization => {
                write!(f, "machine not authorized to register with Tailnet")
            }
            InternalErrorKind::NodeKeyExpired => write!(f, "node key expired"),
            InternalErrorKind::TailnetLock => write!(f, "tailnet-lock signature error"),
        }
    }
}

/// The phase of connecting the control plane to a Tailnet in which an error occurs.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    /// Requesting a net map.
    MapRequest,
    /// Connecting to a control server.
    ConnectToControlServer,
    /// Registering the user's device with a Tailnet.
    Registration,
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operation::MapRequest => write!(f, "net map request"),
            Operation::ConnectToControlServer => write!(f, "connection to control server"),
            Operation::Registration => write!(f, "registration"),
        }
    }
}

impl From<ts_http_util::Error> for Error {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "http error");

        if http_error_is_recoverable(error) {
            Error::NetworkError(Operation::ConnectToControlServer)
        } else {
            Error::Internal(InternalErrorKind::Http, Operation::ConnectToControlServer)
        }
    }
}

/// Returns true if the input io error should be classed as a network error.
fn is_network_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        err.kind(),
        ConnectionRefused
            | ConnectionReset
            | HostUnreachable
            | NetworkUnreachable
            | ConnectionAborted
            | NotConnected
            | TimedOut
            | AddrNotAvailable
            | Interrupted
            | NetworkDown
    )
}

/// Returns true if the error is likely to be a transient network error.
fn http_error_is_recoverable(error: ts_http_util::Error) -> bool {
    match error {
        ts_http_util::Error::Io => true,
        ts_http_util::Error::InvalidInput
        // A TCP timeout (recoverable) should get classed as an IO error, so any other kind of
        // timeout is probably not.
        | ts_http_util::Error::Timeout
        | ts_http_util::Error::InvalidResponse
        // A peer that streamed an over-cap body is an attack/misconfig signal, not a transient
        // blip — terminal, do not retry.
        | ts_http_util::Error::BodyTooLarge => false,
        // In the future, this might be recoverable with a reset.
        ts_http_util::Error::ConnectionClosed => false,
    }
}

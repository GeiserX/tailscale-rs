//! A Go-idiomatic [`tsnet.Server`](https://pkg.go.dev/tailscale.com/tsnet#Server)-shaped facade over
//! [`Device`] and [`Config`], behind the `tsnet` cargo feature.
//!
//! # Why this exists
//!
//! The fork's native embedding surface is [`Device`] + [`Config`]: you build a `Config`, then
//! `Device::new(&config, auth_key).await`. That is idiomatic Rust (construct-from-config, typed
//! errors) and is a documented *superset* of Go `tsnet` (see `docs/TSNET_PARITY.md`). But a large
//! body of existing code — and muscle memory — is written against Go's shape:
//!
//! ```go
//! srv := &tsnet.Server{Hostname: "web", AuthKey: key}
//! ln, _ := srv.Listen("tcp", ":80")
//! defer srv.Close()
//! ```
//!
//! [`Server`] is a **thin, Go-shaped ergonomics layer** over the existing engine. It changes *nothing*
//! about the dataplane, control, or netstack: it maps a set of Go-`tsnet.Server`-parity fields onto
//! [`Config`], defers construction of the wrapped [`Device`] until the first method call (Go's
//! "fields may be changed until the first method call"), and forwards every call straight to the
//! [`Device`] it wraps. It is deliberately **not** a re-implementation and **not** a new crate.
//!
//! # What stays Rust-native (on purpose)
//!
//! "Go-idiomatic" here means the **lifecycle model and method names** (settable fields, lazy
//! `start`, `up`/`close`, `Listen`/`Dial`/`Loopback`/`ListenFunnel`/`ListenService`), *not* Go's
//! return types. A thin facade must not re-wrap the engine's types into `net.Conn`/`net.Listener`
//! trait objects — that would be a translation layer, not a facade, and would throw away the fork's
//! typed returns. So:
//!
//! * inbound/outbound connections keep their engine types ([`DialConn`](crate::DialConn),
//!   [`netstack::TcpListener`], …);
//! * specialized calls keep the fork's **typed** errors ([`ServiceError`],
//!   [`FunnelError`](ts_control::FunnelError)) — carried unchanged as a variant of a thin wrapper
//!   ([`ListenFunnelError`] / [`ListenServiceError`]) whose other variant keeps a lazy-start failure
//!   distinct from the engine's typed error (so a node that never registered is never misreported as
//!   an access denial); the plain *lifecycle* path — a single opaque `error` in Go — unifies into
//!   [`Error`];
//! * addresses are accepted as Go-style `network, addr` **strings** (`"tcp"`, `":80"`) for
//!   familiarity, and parsed to the typed [`SocketAddr`] the engine wants.
//!
//! See `docs/TSNET_FACADE_DESIGN.md` for the full rationale, the field-by-field mapping table, and
//! the state-root (`Dir`/`Store`) design over [`Config::key_state`](crate::Config::key_state).
//!
//! # Go `tsnet.Server` → `tsnet::Server`, at a glance
//!
//! Construct with [`Server::new`], set the public fields where Go sets struct fields, then call a
//! method — which lazily builds and starts the wrapped [`Device`]. Method names are Go's (in Rust
//! snake_case); return types stay the fork's typed values (see *What stays Rust-native*, above). Each
//! item's own rustdoc names its Go equivalent; the full field-by-field mapping with verdicts lives in
//! `docs/TSNET_FACADE_DESIGN.md`, and the authoritative parity matrix in `docs/TSNET_PARITY.md`.
//!
//! ## Fields — set before the first method call
//!
//! | Go `tsnet.Server` field | Field on [`Server`] |
//! |---|---|
//! | `Hostname` | [`Server::hostname`] |
//! | `AuthKey` | [`Server::auth_key`] |
//! | `ControlURL` | [`Server::control_url`] |
//! | `Ephemeral` | [`Server::ephemeral`] |
//! | `AdvertiseTags` | [`Server::advertise_tags`] |
//! | `Port` | [`Server::port`] |
//! | `Tailnet` | [`Server::tailnet`] |
//! | `Dir` | [`Server::dir`] |
//! | `Store` | [`Server::store`] (a [`StateStore`]) |
//! | `Tun` | [`Server::tun`] |
//! | `RunWebClient` | [`Server::run_web_client`] |
//! | `ClientID` / `ClientSecret` / `IDToken` / `Audience` | [`Server::client_id`] / [`Server::client_secret`] / [`Server::id_token`] / [`Server::audience`] |
//! | *(no Go field — fork escape hatch to [`Config`])* | [`Server::configure`] |
//!
//! ## Methods — each lazily starts the node on first use
//!
//! | Go `tsnet.Server` | Method | Returns |
//! |---|---|---|
//! | `Start()` | [`Server::start`] | `()` |
//! | `Up(ctx)` | [`Server::up`] | [`Status`] |
//! | `Dial(ctx, network, addr)` | [`Server::dial`] | [`DialConn`](crate::DialConn) |
//! | *(TCP fast path)* | [`Server::dial_tcp`] | [`netstack::TcpStream`] |
//! | *(UDP fast path)* | [`Server::dial_udp`] | [`ConnectedUdpSocket`](crate::ConnectedUdpSocket) |
//! | `Listen(network, addr)` | [`Server::listen`] | [`netstack::TcpListener`] |
//! | `ListenPacket(network, addr)` | [`Server::listen_packet`] | [`netstack::UdpSocket`] |
//! | `ListenFunnel(…)` | [`Server::listen_funnel`] | a Funnel accept receiver |
//! | `ListenService(name, mode)` | [`Server::listen_service`] | [`ServiceListener`] |
//! | `RegisterFallbackTCPHandler(cb)` | [`Server::register_fallback_tcp_handler`] | [`FallbackTcpHandle`](crate::FallbackTcpHandle) |
//! | `CapturePcap(ctx, …)` | [`Server::capture_pcap`] / [`Server::stop_capture`] | `()` |
//! | `Loopback()` | [`Server::loopback`] | [`Loopback`] |
//! | `LocalClient()` | [`Server::local_client`] | [`LocalClient`] |
//! | `HTTPClient()` | `Server::http_client` (feature `hyper`) | a `hyper` client |
//! | `TailscaleIPs()` | [`Server::tailscale_ips`] | `(Ipv4Addr, Option<Ipv6Addr>)` |
//! | `CertDomains()` | [`Server::cert_domains`] | `Vec<String>` |
//! | `LocalClient().Status` | [`Server::status`] | [`Status`] |
//! | `LocalClient().Logout` | [`Server::logout`] | `()` |
//! | `Close()` | [`Server::close`] | `bool` (shut down cleanly within the timeout?) |
//! | `Sys()` / full `LocalClient()` | [`Server::device`] | [`Device`] reference — the whole engine surface |
//!
//! Lifecycle errors unify into the Go-shaped [`Error`]; the specialized Funnel/Service calls keep
//! their fork-typed errors while distinguishing a lazy-start failure from the engine error
//! ([`Server::listen_funnel`] → [`ListenFunnelError`] over [`ts_control::FunnelError`],
//! [`Server::listen_service`] → [`ListenServiceError`] over [`ServiceError`]).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OnceCell, watch};
use tokio::task::AbortHandle;
use ts_keys::PersistState;
use ts_runtime::control_runner::NodeKeyHeld;

use crate::config::Config;
use crate::netstack;
use crate::{Device, RegistrationError, ServiceError, ServiceMode, StableTailnetId, Status};

mod ipnstate;

// ---------------------------------------------------------------------------------------------
// State store — the `Dir` / `Store` design (Go `ipn.StateStore` + `FileStore`), over `key_state`.
// ---------------------------------------------------------------------------------------------

/// Default on-disk state file name under [`Server::dir`] (Go persists node state to
/// `Dir/tailscaled.state`; this fork persists only node **identity keys**, see the module docs and
/// `docs/TSNET_FACADE_DESIGN.md` §"State root").
pub const STATE_FILE: &str = "tailscale-rs.state";

/// The well-known key under which the node identity blob ([`PersistState`]) is stored in a
/// [`StateStore`] (Go stores the machine key + profile under fixed keys in the `StateStore`).
pub const STATE_KEY: &str = "_tailscale-rs/persist";

/// Subdirectory of [`Server::dir`] the cold-start netmap cache lives in (Go caches a profile's
/// netmap under a `netmap-cache` directory of its own). Held apart from the identity state file so
/// dropping the cache — which control can ask for at any time — cannot reach the node's keys.
pub const NETMAP_CACHE_DIR: &str = "netmap-cache";

/// Subdirectory of [`Server::dir`] for the TLS certificates and the ACME account key, as in Go
/// ([`Config::cert_dir`](crate::Config::cert_dir)).
pub const CERT_DIR: &str = "certs";

/// A pluggable key/value state store — the Rust analog of Go's `ipn.StateStore`
/// ([`Server::store`]).
///
/// **Scope (be honest).** Unlike Go — which persists the *full* node state (prefs + netmap +
/// machine key) — this fork's engine only persists node **identity keys**. So a [`StateStore`] here
/// round-trips exactly one value: the [`PersistState`] identity blob under [`STATE_KEY`]. The trait
/// is intentionally the general KV shape so it stays forward-compatible: when the engine grows
/// prefs/netmap persistence, more keys slot in with no caller change. See the design doc.
pub trait StateStore: Send + Sync {
    /// Read the value for `id`, or `Ok(None)` if it has never been written.
    fn read_state(&self, id: &str) -> std::io::Result<Option<Vec<u8>>>;
    /// Durably write `value` for `id`.
    fn write_state(&self, id: &str, value: &[u8]) -> std::io::Result<()>;

    /// Whether the store encrypts what it writes (Go `ipn.EncryptedStateStore`). The server tells
    /// control (`Hostinfo.StateEncrypted`).
    fn is_encrypted(&self) -> bool {
        false
    }

    /// The fixed absolute identity path for a file-backed store. By default the server
    /// identifies a store by its shared `Arc` allocation.
    fn identity_path(&self) -> std::io::Result<Option<&std::path::Path>> {
        Ok(None)
    }
}

/// An on-disk JSON [`StateStore`] rooted at a single file (Go `store.FileStore`).
///
/// Prefer setting [`Server::dir`] for the standard on-disk identity — that path reuses the engine's
/// own key-file format and migration ([`Config::default_with_key_file`]). Use an explicit
/// `FileStore`/custom [`StateStore`] only for a non-default location or a bespoke backend.
pub struct FileStore {
    path: PathBuf,
    resolved: std::sync::OnceLock<PathBuf>,
}

impl FileStore {
    /// A file store writing to `dir/`[`STATE_FILE`].
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::at(dir.into().join(STATE_FILE))
    }

    /// A file store writing to an exact file path.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            resolved: std::sync::OnceLock::new(),
        }
    }

    // Bind a relative path on first use, so the asynchronous writer always updates
    // the same file the server read at boot, even if the working directory changes.
    fn path(&self) -> std::io::Result<&std::path::Path> {
        if let Some(path) = self.resolved.get() {
            return Ok(path);
        }
        let path = std::path::absolute(&self.path)?;
        Ok(self.resolved.get_or_init(|| path))
    }
}

impl StateStore for FileStore {
    fn identity_path(&self) -> std::io::Result<Option<&std::path::Path>> {
        self.path().map(Some)
    }

    fn read_state(&self, _id: &str) -> std::io::Result<Option<Vec<u8>>> {
        #[cfg(windows)]
        crate::state_file::restrict_existing_key_file(self.path()?);
        match std::fs::read(self.path()?) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Replace the file atomically as in Go's `FileStore.WriteState`. Unix files use mode
    /// `0600`. On Windows only the current user and Administrators can open the file.
    fn write_state(&self, _id: &str, value: &[u8]) -> std::io::Result<()> {
        let path = self.path()?;
        if let Some(parent) = path.parent() {
            crate::state_file::mk_state_dir(parent)?;
        }
        crate::state_file::write_atomic(path, value)
    }
}

/// An in-memory [`StateStore`] (Go `mem.Store`): identity is regenerated every run and never
/// persisted. An [`ephemeral`](Server::ephemeral) server with neither [`Server::dir`] nor
/// [`Server::store`] behaves like this; a persistent one defaults to a state directory instead.
#[derive(Default)]
pub struct MemStore {
    inner: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
}

impl StateStore for MemStore {
    fn read_state(&self, id: &str) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned())
    }

    fn write_state(&self, id: &str, value: &[u8]) -> std::io::Result<()> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), value.to_vec());
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Errors — unify only the *lifecycle* path (Go's single opaque `error`); preserve typed errors
// on the specialized calls (Funnel/Service), matching the engine.
// ---------------------------------------------------------------------------------------------

/// The unified error for [`Server`]'s lifecycle surface (`start`/`up`/`dial`/`listen`/…).
///
/// Go returns a single opaque `error` everywhere; this fork returns *typed* errors. [`Error`] is the
/// Go-shaped unification for the lifecycle path only — the specialized calls that already carry rich
/// typed errors keep them, wrapped so a lazy-start failure stays distinct from the engine error:
/// [`Server::listen_funnel`] → [`ListenFunnelError`] (over [`ts_control::FunnelError`]),
/// [`Server::listen_service`] → [`ListenServiceError`] (over [`ServiceError`]).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The wrapped [`Device`]/engine returned an error.
    #[error("device error: {0}")]
    Device(#[from] crate::Error),

    /// Registration did not reach `Running` (Go `Up` failure). Carries the typed, actionable reason
    /// (permanent vs transient vs needs-login) — richer than Go's status blob.
    #[error("registration error: {0}")]
    Registration(#[from] RegistrationError),

    /// [`Server::control_url`] was set but is not a valid URL.
    #[error("invalid control URL: {0}")]
    InvalidControlUrl(url::ParseError),

    /// A Go-style `network, addr` string could not be parsed into a [`SocketAddr`].
    #[error("invalid address {addr:?}: {source}")]
    InvalidAddr {
        /// The offending address string.
        addr: String,
        /// The parse failure.
        source: std::net::AddrParseError,
    },

    /// A family-pinned listen `network` (`"tcp4"`/`"tcp6"`) was given an explicit host literal of the
    /// *other* address family — e.g. [`Server::listen`]`("tcp4", "[::1]:80")`. Go's `net.Listen`
    /// rejects the same mismatch (`tcp4` binds only IPv4 addresses, `tcp6` only IPv6). A bare
    /// `":port"` never trips this: it is filled with the family's own wildcard host first.
    #[error(
        "address {addr:?} is not an {want} address (required by the family-pinned listen network)"
    )]
    AddrFamilyMismatch {
        /// The offending address string, whose family differs from the network's.
        addr: String,
        /// The address family the `…4`/`…6` network required: `"IPv4"` (`tcp4`) or `"IPv6"` (`tcp6`).
        want: &'static str,
    },

    /// A Go-style dial `network` string was not one of the supported
    /// `"tcp"`/`"tcp4"`/`"tcp6"`/`"udp"`/`"udp4"`/`"udp6"` (Go's `Dial` likewise rejects an unknown
    /// network). Reported by [`Server::dial`] at the facade boundary, *before* the device is started.
    #[error("unsupported network {network:?} (want tcp, tcp4, tcp6, udp, udp4, or udp6)")]
    UnsupportedNetwork {
        /// The offending `network` string.
        network: String,
    },

    /// The Go-style `network` string was not one the call accepts. [`Server::listen`] takes a stream
    /// network (`"tcp"`, `"tcp4"`, `"tcp6"`); [`Server::listen_packet`] a packet network (`"udp"`,
    /// `"udp4"`, `"udp6"`). An unknown string, or the wrong transport for the call (e.g. `"udp"`
    /// passed to `listen`), lands here — mirroring Go's `net.Listen`/`net.ListenPacket` rejecting a
    /// bad network with `net.UnknownNetworkError`.
    #[error("invalid or unsupported network {network:?}")]
    InvalidNetwork {
        /// The offending network string.
        network: String,
    },

    /// The [`StateStore`] backing [`Server::dir`]/[`Server::store`] failed an I/O operation.
    #[error("state store I/O error: {0}")]
    Store(std::io::Error),

    /// The persisted node identity could not be (de)serialized.
    #[error("node identity (de)serialization error: {0}")]
    State(serde_json::Error),

    /// A [`Server::logout`] call failed.
    #[error("logout error: {0}")]
    Logout(#[from] crate::LogoutError),

    /// An environment variable holds a value that is not a Go boolean (`strconv.ParseBool`), where
    /// Go's `envknob` ends the process.
    #[error("invalid boolean environment variable {name}={value:?}")]
    InvalidEnv {
        /// The variable's name.
        name: &'static str,
        /// The value found.
        value: String,
    },

    /// The login that `TSNET_FORCE_LOGIN` asks for could not be started.
    #[error("forced login error: {0}")]
    ForceLogin(crate::LoginError),

    /// The node is up, but not in the tailnet that [`Server::tailnet`] asks for (Go `checkTailnet`).
    #[error("node is in tailnet {:?}; want tailnet {:?}", .got.0, .want.0)]
    WrongTailnet {
        /// The tailnet the node is in.
        got: StableTailnetId,
        /// The value of [`Server::tailnet`].
        want: StableTailnetId,
    },

    /// [`Server::tailnet`] is set, but the control server does not say which tailnet the node is in
    /// (Go `checkTailnet`).
    #[error("control server did not report a tailnet ID; want tailnet {:?}", .want.0)]
    UnknownTailnet {
        /// The value of [`Server::tailnet`].
        want: StableTailnetId,
    },

    /// The loopback proxy / in-process LocalAPI HTTP server hit an I/O error (binding its
    /// `127.0.0.1` listener, or a [`LocalClient`] request to it).
    #[error("loopback I/O error: {0}")]
    Loopback(std::io::Error),
}

// ---------------------------------------------------------------------------------------------
// Funnel / Service first-class types.
// ---------------------------------------------------------------------------------------------

/// Options for [`Server::listen_funnel`] — the Rust analog of Go's variadic `...FunnelOption`
/// (`FunnelOnly`, `FunnelTLSConfig`).
///
/// Go models funnel knobs as option functions; the Rust-idiomatic shape is one options value with
/// Go-named constructors. Build it with [`FunnelOptions::funnel_only`] / [`FunnelOptions::with_tls`]
/// or struct-literal syntax.
#[derive(Default)]
pub struct FunnelOptions {
    /// Reject tailnet-internal connections, serving *only* public Funnel ingress (Go `FunnelOnly()`).
    pub funnel_only: bool,

    /// Bring-your-own TLS termination (Go `FunnelTLSConfig(*tls.Config)`), for example to require
    /// client certificates. `None` (the default) terminates with the node's own `*.ts.net`
    /// certificate.
    ///
    /// The acceptor must bring its own certificate; the node's is then neither requested nor used.
    /// Unless [`funnel_only`](Self::funnel_only) is set, it also terminates the connections that
    /// arrive over the tailnet.
    pub tls: Option<crate::TlsAcceptor>,
}

impl FunnelOptions {
    /// Go `FunnelOnly()` — serve only public Funnel ingress.
    pub fn funnel_only() -> Self {
        Self {
            funnel_only: true,
            ..Default::default()
        }
    }

    /// Go `FunnelTLSConfig(conf)` — supply the TLS acceptor to terminate connections with. See
    /// [`tls`](Self::tls).
    pub fn with_tls(mut self, acceptor: crate::TlsAcceptor) -> Self {
        self.tls = Some(acceptor);
        self
    }

    /// Listen on `dev`, whose self node is `me`, with these options.
    async fn listen(
        mut self,
        dev: &Device,
        me: &crate::NodeInfo,
        cfg: &crate::ServeConfig,
    ) -> Result<ts_runtime::funnel::FunnelAcceptedReceiver, ts_control::FunnelError> {
        let tls = self.tls.take();
        dev.listen_funnel_on(me, cfg, self.into(), tls).await
    }
}

/// Keeps `funnel_only` only: the engine options have no TLS field. [`Server::listen_funnel`] passes
/// [`FunnelOptions::tls`] separately, to
/// [`Device::listen_funnel_with_tls`](crate::Device::listen_funnel_with_tls).
impl From<FunnelOptions> for ts_control::FunnelOptions {
    fn from(o: FunnelOptions) -> Self {
        ts_control::FunnelOptions {
            funnel_only: o.funnel_only,
        }
    }
}

/// Why [`Server::listen_funnel`] failed — a **lifecycle/start** failure kept distinct from the
/// engine's typed Funnel error.
///
/// The wrapper lazily starts the node before it can funnel, so two very different failures are
/// possible: the node never came up (bad config, registration/`Up` failure — a *lifecycle* error),
/// or the node is up but the fail-closed Funnel gate denied the request (missing `funnel`/`https`
/// node attributes, a disallowed port, or a certificate failure). Collapsing the former into
/// [`ts_control::FunnelError::NotAllowed`] would misreport a startup failure as an *access denial* —
/// telling the operator to fix their tailnet ACLs when the node simply never registered. This enum
/// keeps them apart and preserves the real underlying cause on either path.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ListenFunnelError {
    /// The node could not be lazily built or brought up — a lifecycle failure, *not* a Funnel
    /// denial. Carries the real underlying [`Error`] (e.g. [`Error::InvalidControlUrl`], a
    /// [`Error::Registration`], or a device build error) so the true cause is never lost.
    #[error("failed to start the node before listening on funnel: {0}")]
    Start(#[from] Error),

    /// The node is up, but the engine's fail-closed Funnel path returned a typed
    /// [`ts_control::FunnelError`] — the node-attribute/port access gate
    /// ([`NotAllowed`](ts_control::FunnelError::NotAllowed) /
    /// [`PortNotAllowed`](ts_control::FunnelError::PortNotAllowed)) or certificate assembly
    /// ([`Cert`](ts_control::FunnelError::Cert)). Passed through unchanged.
    #[error(transparent)]
    Funnel(#[from] ts_control::FunnelError),
}

/// Why [`Server::listen_service`] failed — a **lifecycle/start** failure kept distinct from the
/// engine's typed VIP-service error.
///
/// As with [`ListenFunnelError`], the wrapper must lazily start the node first, so a startup failure
/// (bad config, registration/`Up` failure) is a *lifecycle* error — not the same thing as the
/// engine's [`ServiceError`] (invalid name, untagged host, no assigned VIP, or a listener bind
/// failure). Collapsing a start failure into [`ServiceError::Listen`] would misreport it as a
/// bind failure; this enum keeps the two apart and preserves the real underlying cause.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ListenServiceError {
    /// The node could not be lazily built or brought up — a lifecycle failure, *not* a listener
    /// bind failure. Carries the real underlying [`Error`] so the true cause is never lost.
    #[error("failed to start the node before listening on service: {0}")]
    Start(#[from] Error),

    /// The node is up, but the engine's fail-closed VIP-service path returned a typed
    /// [`ServiceError`] (invalid name, [`UntaggedHost`](ServiceError::UntaggedHost),
    /// [`NoAssignedVip`](ServiceError::NoAssignedVip), or a genuine
    /// [`Listen`](ServiceError::Listen) bind failure). Passed through unchanged.
    #[error(transparent)]
    Service(#[from] ServiceError),
}

/// A listener for a hosted Tailscale VIP service, the Rust analog of Go's `*tsnet.ServiceListener`
/// (a `net.Listener` plus the service's `FQDN`).
///
/// Deref-forwards to the underlying overlay [`netstack::TcpListener`] so you can `.accept()` on it;
/// [`ServiceListener::fqdn`] adds the resolved fully-qualified service name.
pub struct ServiceListener {
    inner: netstack::TcpListener,
    fqdn: String,
}

impl ServiceListener {
    /// The fully-qualified domain name of the hosted service (Go `ServiceListener.FQDN`).
    pub fn fqdn(&self) -> &str {
        &self.fqdn
    }

    /// Consume the wrapper, yielding the underlying overlay listener.
    pub fn into_inner(self) -> netstack::TcpListener {
        self.inner
    }
}

impl std::ops::Deref for ServiceListener {
    type Target = netstack::TcpListener;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// The result of [`Server::loopback`] — the full Go `Loopback() (addr, proxyCred, localAPICred,
/// err)` surface: **both** credentials, and an in-process LocalAPI HTTP server actually running.
///
/// # Go parity, and the one honest delta
///
/// Go serves the SOCKS5 proxy *and* the LocalAPI on a **single** muxed loopback listener. This fork
/// runs two `127.0.0.1` listeners instead — [`address`](Self::address) for the SOCKS5 proxy
/// ([`proxy_cred`](Self::proxy_cred)) and [`local_api_address`](Self::local_api_address) for the
/// LocalAPI HTTP server ([`local_api_cred`](Self::local_api_cred)) — because the SOCKS5 half is the
/// engine's own [`Device::loopback`](crate::Device::loopback) and the LocalAPI half is layered on
/// top without re-implementing (or first-byte-demuxing) the proven proxy path. The observable
/// contract is identical: a SOCKS5 proxy gated by `proxy_cred`, and a LocalAPI gated by
/// `local_api_cred`. This delta is surfaced, not faked (see `docs/TSNET_FACADE_DESIGN.md` §11).
///
/// # Lifecycle
///
/// Like Go's `s.loopbackListener`, both listeners live for the [`Server`]'s lifetime and are torn
/// down by [`Server::close`] — [`Server::loopback`] is idempotent and returns the same addresses and
/// credentials on every call. There is no per-result handle to drop.
#[derive(Clone)]
#[non_exhaustive]
pub struct Loopback {
    /// The bound `127.0.0.1:<port>` address of the SOCKS5 proxy (Go's `addr`, SOCKS5 half).
    pub address: SocketAddr,
    /// The SOCKS5 proxy credential (Go's `proxyCred`; username is fixed to `"tsnet"`).
    pub proxy_cred: String,
    /// The bound `127.0.0.1:<port>` address of the in-process LocalAPI HTTP server.
    pub local_api_address: SocketAddr,
    /// The LocalAPI credential (Go's `localAPICred`): the HTTP Basic-auth **password** the LocalAPI
    /// server requires (any username is accepted, matching Go). Reach it with [`LocalClient`].
    pub local_api_cred: String,
}

impl std::fmt::Debug for Loopback {
    /// Redacts both credentials — `proxy_cred` and `local_api_cred` are secrets and must never reach
    /// `{:?}`/`tracing` output. Field *names* are preserved so the shape is still legible.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Loopback")
            .field("address", &self.address)
            .field("proxy_cred", &"<redacted>")
            .field("local_api_address", &self.local_api_address)
            .field("local_api_cred", &"<redacted>")
            .finish()
    }
}

/// A minimal client for the in-process LocalAPI HTTP server started alongside the loopback proxy —
/// the Rust analog of what Go's `tsnet.Server.LocalClient()` returns (a `*local.Client` wired to the
/// node's own LocalAPI).
///
/// Obtain one with [`Server::local_client`]. It authenticates every request with the loopback's
/// `local_api_cred` (HTTP Basic auth, empty username) and speaks plain HTTP to `127.0.0.1`, so it is
/// dependency-free (no `hyper`) and needs only the `tsnet` feature.
///
/// The fork's [`Status`] is not a `serde` type, so [`status`](Self::status) returns
/// the server's raw JSON bytes rather than a deserialized struct; for typed status prefer
/// [`Server::status`] (the in-process path). For arbitrary endpoints use [`get`](Self::get).
#[derive(Clone)]
pub struct LocalClient {
    address: SocketAddr,
    cred: String,
}

impl std::fmt::Debug for LocalClient {
    /// Redacts `cred` — the LocalAPI Basic-auth password is a secret and must never reach
    /// `{:?}`/`tracing` output. Field *names* are preserved so the shape is still legible.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalClient")
            .field("address", &self.address)
            .field("cred", &"<redacted>")
            .finish()
    }
}

impl LocalClient {
    /// The `127.0.0.1:<port>` address of the LocalAPI HTTP server this client talks to.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The LocalAPI credential (HTTP Basic-auth password) this client sends.
    pub fn credential(&self) -> &str {
        &self.cred
    }

    /// `GET /localapi/v0/status` — the node + peer status as the JSON of Go's
    /// `ipnstate.Status` (Go `LocalClient().Status`, over the loopback). Errors if the server answers non-`200`.
    pub async fn status(&self) -> Result<Vec<u8>, Error> {
        match self.get("/localapi/v0/status").await? {
            (200, body) => Ok(body),
            (code, _) => Err(Error::Loopback(std::io::Error::other(format!(
                "localapi /status returned HTTP {code}"
            )))),
        }
    }

    /// Perform an authenticated `GET` against an arbitrary LocalAPI `path` (e.g.
    /// `"/localapi/v0/status"`), returning `(http_status_code, body_bytes)`.
    ///
    /// The facade's in-process server implements only `GET /localapi/v0/status` (unlike Go's full
    /// `localapi.Handler`); any other path returns HTTP `404`. Every request also automatically
    /// carries Go's `Sec-Tailscale: localapi` anti-DNS-rebinding header alongside the credential.
    pub async fn get(&self, path: &str) -> Result<(u16, Vec<u8>), Error> {
        localapi_client_get(self.address, &self.cred, path)
            .await
            .map_err(Error::Loopback)
    }
}

/// How to run the application overlay over a real kernel TUN interface (Go `Server.Tun`).
#[derive(Clone, Debug, Default)]
pub struct TunSpec {
    /// The desired interface name (`None` lets the OS pick, e.g. `utunN`).
    pub name: Option<String>,
    /// The interface MTU (`None` uses the transport default).
    pub mtu: Option<u16>,
}

// ---------------------------------------------------------------------------------------------
// Server — the facade.
// ---------------------------------------------------------------------------------------------

/// A hook to customize the derived [`Config`] after the field mapping and before the device is
/// built — the escape hatch to fork capabilities with no Go `tsnet` field. See [`Server::configure`].
pub type ConfigureHook = Box<dyn Fn(&mut Config) + Send + Sync>;

/// An embedded Tailscale node, shaped like Go's `tsnet.Server`.
///
/// Set the public fields (they map onto [`Config`]; see the table in `docs/TSNET_FACADE_DESIGN.md`),
/// then call any method — the wrapped [`Device`] is constructed lazily on the **first** method call
/// (Go: "fields may be changed until the first method call"). In Rust this ordering is enforced by
/// the borrow checker: methods borrow `&self`, so you cannot mutate a field after the first call.
///
/// For fork capabilities beyond Go `tsnet` parity (accept-routes, exit nodes, residential-proxy exit
/// egress, …), reach the underlying [`Config`] with [`Server::configure`], or drop to the full
/// engine surface with [`Server::device`].
#[derive(Default)]
pub struct Server {
    /// Hostname to present to control (Go `Hostname`) → [`Config::requested_hostname`]. When
    /// `None` or empty, defaults to the lowercased executable basename with any trailing `.exe`
    /// stripped (Go `tsnet/tsnet.go:844-872`).
    pub hostname: Option<String>,

    /// Auth key to register with (Go `AuthKey`) → [`Config::auth_key`], which [`Device::new`] uses.
    /// `None` or empty falls back to `TS_AUTHKEY`, then `TS_AUTH_KEY`; an empty variable counts as
    /// unset (Go `tsnet/tsnet.go:795-803`).
    pub auth_key: Option<String>,

    /// Coordination server URL (Go `ControlURL`) → [`Config::control_server_url`]. Falls back to
    /// `TS_CONTROL_URL` (Go `tsnet/tsnet.go:805-810`), then the fork's default control server.
    pub control_url: Option<String>,

    /// Register as an ephemeral node (Go `Ephemeral`) → [`Config::ephemeral`]. **Defaults to
    /// `false`** to match Go (note: bare [`Config::default`] defaults this to `true`).
    pub ephemeral: bool,

    /// ACL tags to advertise (Go `AdvertiseTags`) → [`Config::requested_tags`].
    pub advertise_tags: Vec<String>,

    /// WireGuard/peer-to-peer UDP port pin (Go `Port`) → [`Config::wireguard_listen_port`].
    pub port: Option<u16>,

    /// Run the node web client (Go `RunWebClient`) → [`Config::run_web_client`]. *Partial:* the pref
    /// is carried but no embedded web client runs (see `docs/TSNET_PARITY.md`).
    pub run_web_client: bool,

    /// OAuth/WIF client id (Go `ClientID`) → [`Config::client_id`]. Falls back to `TS_CLIENT_ID`
    /// (Go `tsnet/tsnet.go:819-824`).
    pub client_id: Option<String>,
    /// OAuth client secret (Go `ClientSecret`) → [`Config::client_secret`]. Falls back to
    /// `TS_CLIENT_SECRET` (Go `tsnet/tsnet.go:812-817`).
    pub client_secret: Option<String>,
    /// IdP-issued OIDC token (Go `IDToken`) → [`Config::id_token`]. Falls back to `TS_ID_TOKEN`
    /// (Go `tsnet/tsnet.go:826-831`).
    pub id_token: Option<String>,
    /// Audience for a requested ID token (Go `Audience`) → [`Config::audience`]. Falls back to
    /// `TS_AUDIENCE` (Go `tsnet/tsnet.go:833-838`).
    pub audience: Option<String>,

    /// The only tailnet this server may join, by its stable ID (Go `Tailnet`) → [`Config::tailnet`]
    /// with `required:` in front. The control server then refuses a login to another tailnet.
    ///
    /// [`Server::up`], and the listen calls that wait for the node to be up, also return an error if
    /// the node is already in another tailnet, as with an older state directory, or if the control
    /// server does not say which one it is in. `None` or an empty ID allows every tailnet.
    pub tailnet: Option<StableTailnetId>,

    /// State directory (Go `Dir`). Persists node **identity keys** to `dir/`[`STATE_FILE`] via the
    /// engine's key-file format. Absent `store`, this is the standard on-disk identity. When unset
    /// on a persistent node with no `store`, it defaults to Go's `UserConfigDir/tsnet-<prog>`
    /// (for example `~/.config/tsnet-myapp` on Linux), created with mode `0700`.
    /// Use a private directory. On Windows the key file is private in any directory, but others who can
    /// write to the directory can delete or replace it.
    pub dir: Option<PathBuf>,

    /// A pluggable state store (Go `Store`). Takes precedence over [`Server::dir`]. `None` + no
    /// `dir` ⇒ the default state directory, or a fresh in-memory identity every run for an
    /// [`ephemeral`](Server::ephemeral) node.
    pub store: Option<Arc<dyn StateStore>>,

    /// Run over a real kernel TUN interface instead of the userspace netstack (Go `Tun`) →
    /// [`Config::use_tun`].
    pub tun: Option<TunSpec>,

    /// Optional hook to reach the full [`Config`] (fork supersets) after the field mapping and
    /// before [`Device::new`]. Set via [`Server::configure`].
    configure: Option<ConfigureHook>,

    /// The wrapped device, built once on first use. Held in an [`Arc`] so the in-process LocalAPI
    /// HTTP server (spawned by [`Server::loopback`]) can hold a [`Weak`] handle to it without
    /// blocking [`Server::close`] from reclaiming and gracefully shutting the device down.
    device: OnceCell<Arc<Device>>,

    /// The running loopback SOCKS5 proxy + in-process LocalAPI HTTP server, started once on the
    /// first [`Server::loopback`]/[`Server::local_client`] and torn down on [`Server::close`]
    /// (mirrors Go's `s.loopbackListener` living for the server's lifetime).
    loopback_rt: OnceCell<LoopbackRt>,

    /// The task that commits each node key control accepts to `dir` or `store`, spawned with the
    /// device. [`Server::close`] drains it.
    key_writer: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,

    /// The login `TSNET_FORCE_LOGIN` asked for, until [`Server::up`] has reported its result.
    forced_login: std::sync::Mutex<Option<ForcedLogin>>,
}

/// The variable that asks for a new login on a stored identity (Go `tsnet/tsnet.go:1046`).
const FORCE_LOGIN_VAR: &str = "TSNET_FORCE_LOGIN";

/// How far the login `TSNET_FORCE_LOGIN` asked for has come.
#[derive(Clone)]
enum ForcedLoginState {
    /// Waiting for start-up, for control or for an admin. Registration tries again by itself while
    /// control cannot be reached or its answer says nothing about the login.
    Pending,
    /// Waiting for a person to visit this URL.
    Url(url::Url),
    /// Logged in, or start-up already was the login.
    Done,
    /// It could not be started.
    NotStarted(crate::LoginError),
    /// Control rejected it, with its reason. The node keeps the key it had.
    Rejected(String),
}

/// The task driving a forced login, and what it reports.
struct ForcedLogin {
    task: tokio::task::JoinHandle<()>,
    state: watch::Receiver<ForcedLoginState>,
}

impl ForcedLogin {
    fn spawn(device: &Arc<Device>) -> Self {
        let (tx, state) = watch::channel(ForcedLoginState::Pending);
        // Weak, so the task never keeps a closing device alive.
        let weak = Arc::downgrade(device);
        let start = async move || match weak.upgrade() {
            Some(device) => device.start_login_interactive().await,
            None => Err(crate::LoginError::Closed),
        };
        let task = tokio::spawn(force_login(device.watch_state(), start, tx));
        Self { task, state }
    }
}

/// Whether `got`, the tailnet the node is in, is `want`.
fn in_tailnet(got: Option<StableTailnetId>, want: &StableTailnetId) -> Result<(), Error> {
    let want = want.clone();
    match got {
        None => Err(Error::UnknownTailnet { want }),
        Some(got) if got != want => Err(Error::WrongTailnet { got, want }),
        Some(_) => Ok(()),
    }
}

/// Wait until `device` runs and has its first network map. A registration error ends the wait only
/// if it is permanent or `ends` says so, because the device tries again after every other one.
async fn wait_until_up(
    device: &Device,
    ends: impl Fn(&RegistrationError) -> bool,
) -> Result<(), Error> {
    let mut state = device.watch_state();
    loop {
        state.borrow_and_update();
        let reason: Error = match device.wait_until_running(None).await {
            // The network map, with the node's addresses, comes a moment after the login.
            Ok(()) => match device.self_node().await {
                Ok(_) => return Ok(()),
                Err(e) => e.into(),
            },
            Err(e) if e.is_permanent() || ends(&e) => return Err(e.into()),
            Err(e) => e.into(),
        };
        if state.changed().await.is_err() {
            return Err(reason);
        }
    }
}

/// Log in again once the device is up on a stored identity (Go `tsnet/tsnet.go:1045-1049`, which
/// calls `StartLoginInteractive` whatever the state when `TSNET_FORCE_LOGIN` is set).
///
/// Go starts its backend without registering, so that call is the only login. Here the device
/// registers as it starts. When control answers that with a login of its own (a URL, an approval, a
/// rejection, an automatic re-login), that is the login asked for, and a second one would only
/// replace its prompt or spend an auth key twice.
async fn force_login(
    mut device: watch::Receiver<crate::DeviceState>,
    start: impl AsyncFn() -> Result<crate::LoginProgress, crate::LoginError>,
    out: watch::Sender<ForcedLoginState>,
) {
    use crate::{DeviceState, LoginError, LoginEvent};

    loop {
        match &*device.borrow_and_update() {
            // Control has not answered the login yet, so nothing has logged in.
            DeviceState::Connecting
            | DeviceState::Failed(
                RegistrationError::NetworkUnreachable | RegistrationError::Control(_),
            ) => {}
            DeviceState::Running | DeviceState::Expired | DeviceState::NodeRemoved => break,
            _ => {
                out.send_replace(ForcedLoginState::Done);
                return;
            }
        }
        if device.changed().await.is_err() {
            return;
        }
    }
    let mut progress = loop {
        match start().await {
            Ok(progress) => break progress,
            // The runner is a moment behind the state it published, or its queue is full.
            Err(LoginError::Starting | LoginError::Busy) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => {
                tracing::warn!(%error, "TSNET_FORCE_LOGIN: could not start the login");
                out.send_replace(ForcedLoginState::NotStarted(error));
                return;
            }
        }
    };
    loop {
        let event = progress.borrow_and_update().clone();
        let (state, last) = match event {
            Some(LoginEvent::Url(url)) => {
                // Not the URL itself: whoever visits it decides who owns the node, and this log can
                // be uploaded. `Server::up` returns it, as Go sends it to the user's own log only.
                tracing::info!("TSNET_FORCE_LOGIN: the login waits for a person");
                (ForcedLoginState::Url(url), false)
            }
            Some(LoginEvent::Succeeded) => {
                // The state still tells of the old key until the first netmap for the new one.
                let old_key =
                    |s: &DeviceState| matches!(s, DeviceState::Expired | DeviceState::NodeRemoved);
                if device.wait_for(|state| !old_key(state)).await.is_err() {
                    return;
                }
                (ForcedLoginState::Done, true)
            }
            Some(LoginEvent::Rejected(reason)) => (ForcedLoginState::Rejected(reason), true),
            _ => (ForcedLoginState::Pending, false),
        };
        out.send_replace(state);
        if last {
            return;
        }
        if progress.changed().await.is_err() {
            // Another login or a logout replaced this one; it has its own watch.
            out.send_replace(ForcedLoginState::Done);
            return;
        }
    }
}

/// Go `strconv.ParseBool`, which `envknob` reads its variables with. Unset or empty is `false`.
fn env_bool(name: &'static str, get_env: impl Fn(&str) -> Option<String>) -> Result<bool, Error> {
    let Some(value) = get_env(name) else {
        return Ok(false);
    };
    match value.as_str() {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "" | "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(Error::InvalidEnv { name, value }),
    }
}

// Go v1.106.0 tsnet/tsnet.go:241-250 requires distinct state directories. Its
// ipn/store/stores.go:200-226 locks a single FileStore. Here a timed-out close can
// leave an independent writer behind, so reserve the destination before the boot read.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
enum KeyId {
    File(PathBuf),
    Store(usize),
}

static OWNED_KEYS: std::sync::Mutex<std::collections::BTreeSet<KeyId>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

struct KeyLease(KeyId);

impl KeyLease {
    fn acquire(id: KeyId) -> Result<Arc<Self>, Error> {
        let mut owned = OWNED_KEYS.lock().unwrap_or_else(|e| e.into_inner());
        if !owned.insert(id.clone()) {
            return Err(Error::Store(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "another tsnet server still owns this identity",
            )));
        }
        Ok(Arc::new(Self(id)))
    }

    // Both load (creation/migration) and save can start blocking writes inside config.
    // Drive them independently of the caller's task, even if its runtime shuts down.
    // Waiting on the same blocking pool here could deadlock a single-threaded pool.
    async fn file_io<T: Send + 'static>(
        self: Arc<Self>,
        op: impl Future<Output = Result<T, crate::Error>> + Send + 'static,
    ) -> Result<T, Error> {
        let runtime = tokio::runtime::Handle::current();
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let result = runtime.block_on(op);
                drop(self);
                drop(tx.send(result));
            })
            .map_err(Error::Store)?;
        Ok(rx
            .await
            .map_err(|e| Error::Store(std::io::Error::other(e)))??)
    }
}

impl Drop for KeyLease {
    fn drop(&mut self) {
        OWNED_KEYS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// Where the identity is committed: resolved once, so the boot read and every later write use the
/// same place even if the working directory changes.
enum KeyDest {
    Store(Arc<dyn StateStore>, Arc<KeyLease>),
    File(PathBuf, Arc<KeyLease>),
}

impl KeyDest {
    /// Whether an identity from an earlier run is stored here.
    fn holds_identity(&self) -> Result<bool, Error> {
        match self {
            KeyDest::File(path, _) => path.try_exists(),
            KeyDest::Store(store, _) => store.read_state(STATE_KEY).map(|v| v.is_some()),
        }
        .map_err(Error::Store)
    }

    /// Whether the identity stored here is one control accepted and no logout deleted. An identity
    /// file exists from the first start on, so its existence does not say so. One that an earlier
    /// version wrote does not say either way: it counts from its next netmap on.
    fn node_key_held(&self) -> Result<bool, Error> {
        /// Beside the keys, in both formats of [`KeyDest::write`].
        #[derive(serde::Deserialize)]
        struct Held {
            #[serde(default)]
            node_key_held: bool,
        }
        let bytes = match self {
            KeyDest::File(path, _) => match std::fs::read(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                read => read.map(Some),
            },
            KeyDest::Store(store, _) => store.read_state(STATE_KEY),
        }
        .map_err(Error::Store)?;
        // The load of the keys judges a file that does not parse.
        Ok(bytes
            .and_then(|bytes| serde_json::from_slice::<Held>(&bytes).ok())
            .is_some_and(|held| held.node_key_held))
    }

    /// Write `state` in the format the boot path reads from this destination, with whether the node
    /// key counts as held. The keys stay after a logout, to log in again with.
    async fn write(&self, state: PersistState, node_key_held: bool) -> Result<(), Error> {
        match self {
            KeyDest::File(path, lease) => {
                lease
                    .clone()
                    .file_io(crate::config::save_key_file_held(
                        path.clone(),
                        state,
                        node_key_held,
                    ))
                    .await
            }
            KeyDest::Store(store, lease) => {
                #[derive(serde::Serialize)]
                struct Blob {
                    #[serde(flatten)]
                    keys: PersistState,
                    node_key_held: bool,
                }
                let blob = Blob {
                    keys: state,
                    node_key_held,
                };
                let bytes = serde_json::to_vec(&blob).map_err(Error::State)?;
                let store = store.clone();
                let lease = lease.clone();
                tokio::task::spawn_blocking(move || {
                    // Aborting the async writer cannot cancel an admitted blocking write.
                    let _lease = lease;
                    store.write_state(STATE_KEY, &bytes)
                })
                .await
                .map_err(|e| Error::Store(std::io::Error::other(e)))?
                .map_err(Error::Store)
            }
        }
    }

    /// Commit each value of `keys` and of `held` until their senders are gone, then the last unseen
    /// ones. `stored` is what the destination says until `held` has a value. One task, so an older
    /// value never lands after a newer one; a failed write is logged and the next value retries, as
    /// Go only logs a failed `SetPrefs`.
    fn spawn_writer(
        self,
        mut keys: tokio::sync::watch::Receiver<PersistState>,
        mut held: tokio::sync::watch::Receiver<Option<NodeKeyHeld>>,
        mut stored: bool,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (mut keys_open, mut held_open) = (true, true);
            let mut unsaved = false;
            while keys_open || held_open {
                let open = tokio::select! {
                    changed = keys.changed(), if keys_open => {
                        keys_open = changed.is_ok();
                        unsaved |= keys_open;
                        keys_open
                    }
                    changed = held.changed(), if held_open => {
                        held_open = changed.is_ok();
                        held_open
                    }
                };
                if !open {
                    continue;
                }
                let now = held.borrow_and_update().map_or(stored, NodeKeyHeld::held);
                if !unsaved && now == stored {
                    continue;
                }
                let state = keys.borrow_and_update().clone();
                let written = self.write(state, now).await;
                unsaved = written.is_err();
                if written.is_ok() {
                    stored = now;
                }
                if let Err(e) = written {
                    // The kind only: a custom store's error text is its own and could carry the value.
                    let kind = if let Error::Store(io) = &e {
                        Some(io.kind())
                    } else {
                        None
                    };
                    tracing::warn!(
                        ?kind,
                        "committing the node key failed; the next change retries"
                    );
                }
            }
        })
    }
}

/// Derive the Go `tsnet` default program name from an executable path:
/// `strings.TrimSuffix(strings.ToLower(filepath.Base(exe)), ".exe")` (Go `tsnet/tsnet.go:867`).
///
/// `None` when nothing is left (a bare `.exe`, or a path with no file name). Go would then send an
/// empty hostname and let the backend use the OS hostname; `None` gives the same result here.
fn prog_name_from_exe(exe: &std::path::Path) -> Option<String> {
    let base = exe.file_name()?.to_string_lossy().to_lowercase();
    let prog = base.strip_suffix(".exe").unwrap_or(&base);
    (!prog.is_empty()).then(|| prog.to_owned())
}

/// The hostname for an unset or empty [`Server::hostname`] (Go `tsnet/tsnet.go:844-872`).
///
/// Go falls back to `"tsnet"` when `os.Executable` fails on js, wasip1, iOS and macOS, and fails
/// `Start` on other systems, because it also needs the path for its default state directory. This
/// facade falls back to `"tsnet"` everywhere instead of refusing to start, so the default state
/// directory is then `tsnet-tsnet`, as on the Go systems that fall back.
fn default_prog_name() -> Option<String> {
    match std::env::current_exe() {
        Ok(exe) => prog_name_from_exe(&exe),
        Err(_) => Some("tsnet".to_owned()),
    }
}

/// Go `os.UserConfigDir`: `%AppData%` on Windows, `$HOME/Library/Application Support` on Apple
/// systems, else an absolute `$XDG_CONFIG_HOME` or `$HOME/.config`. `None` where Go returns an
/// error.
fn user_config_dir(get_env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if cfg!(windows) {
        get_env("AppData").map(PathBuf::from)
    } else if cfg!(any(target_os = "macos", target_os = "ios")) {
        get_env("HOME").map(|home| PathBuf::from(home).join("Library/Application Support"))
    } else {
        match get_env("XDG_CONFIG_HOME").map(PathBuf::from) {
            Some(xdg) => xdg.is_absolute().then_some(xdg),
            None => get_env("HOME").map(|home| PathBuf::from(home).join(".config")),
        }
    }
}

impl Server {
    /// A new server with Go-default fields (not ephemeral, default control server, state under
    /// the default directory, see [`Server::dir`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a hook to customize the derived [`Config`] just before the device is built — the
    /// escape hatch to fork capabilities that have no Go `tsnet` field. Ignored if the server has
    /// already started.
    ///
    /// If the hook replaces the machine, network-lock, node or ACME account key, the server runs with
    /// that identity but leaves subsequent rotations out of the original store or file.
    /// Use [`Device::watch_key_state`] to persist a substituted identity explicitly.
    pub fn configure<F>(&mut self, f: F) -> &mut Self
    where
        F: Fn(&mut Config) + Send + Sync + 'static,
    {
        self.configure = Some(Box::new(f));
        self
    }

    /// The state root the server persists under: [`Server::dir`], else Go's default
    /// `UserConfigDir/tsnet-<prog>` (`tsnet/tsnet.go:874-888`). `None` with an explicit
    /// [`Server::store`] (which holds the identity itself) or for an [`ephemeral`](Server::ephemeral)
    /// node. Go also defaults the directory for ephemeral nodes; here they keep a fresh in-memory
    /// identity, since control removes them anyway and several can then run in one process.
    fn state_root(
        &self,
        get_env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Option<PathBuf>, Error> {
        if let Some(dir) = &self.dir {
            return Ok(Some(dir.clone()));
        }
        if self.store.is_some() || self.ephemeral {
            return Ok(None);
        }
        let config = user_config_dir(get_env).ok_or_else(|| {
            Error::Store(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no user config directory for the default tsnet state; set Server::dir",
            ))
        })?;
        let prog = default_prog_name().unwrap_or_default();
        Ok(Some(config.join(format!("tsnet-{prog}"))))
    }

    /// Resolve the node identity [`PersistState`] from the configured store/dir, or `None` for an
    /// ephemeral in-memory identity.
    async fn resolve_key_state(&self) -> Result<Option<PersistState>, Error> {
        // Explicit custom store: round-trip the identity blob under STATE_KEY.
        if let Some(store) = &self.store {
            return match store.read_state(STATE_KEY).map_err(Error::Store)? {
                Some(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(Error::State)?)),
                None => {
                    let fresh = PersistState::default();
                    let bytes = serde_json::to_vec(&fresh).map_err(Error::State)?;
                    store.write_state(STATE_KEY, &bytes).map_err(Error::Store)?;
                    Ok(Some(fresh))
                }
            };
        }
        // No store: `dir` is handled by reusing the engine key-file path in `build_config`.
        Ok(None)
    }

    /// Map the Go-`tsnet.Server`-parity fields onto a fresh [`Config`].
    #[cfg(test)]
    async fn build_config(&self) -> Result<Config, Error> {
        Ok(self.build_config_at(self.key_dest()?).await?.0)
    }

    /// Map the Go-`tsnet.Server`-parity fields onto a fresh [`Config`] using an injected env lookup.
    #[cfg(test)]
    async fn build_config_with_env(
        &self,
        get_env: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, Error> {
        Ok(self
            .build_config_at_with_env(self.key_dest()?, self.dir.as_deref(), get_env)
            .await?
            .0)
    }

    /// Resolve a field with an env fallback, treating empty strings as unset (Go `tsnet/tsnet.go:795-838`).
    fn field_or_env(
        field: &Option<String>,
        var: &str,
        get_env: &impl Fn(&str) -> Option<String>,
    ) -> Option<String> {
        field
            .as_deref()
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .or_else(|| get_env(var).filter(|v| !v.is_empty()))
    }

    /// Resolve `AuthKey` -> `TS_AUTHKEY` -> `TS_AUTH_KEY` (Go `tsnet/tsnet.go:795-803`).
    fn resolve_auth_key(&self, get_env: &impl Fn(&str) -> Option<String>) -> Option<String> {
        Self::field_or_env(&self.auth_key, crate::config::AUTHKEY_PRIMARY_VAR, get_env)
            .or_else(|| get_env(crate::config::AUTHKEY_VAR).filter(|v| !v.is_empty()))
    }

    /// The identity destination: the store, else `dir/`[`STATE_FILE`] made absolute.
    #[cfg(test)]
    fn key_dest(&self) -> Result<Option<KeyDest>, Error> {
        self.key_dest_in(self.dir.as_deref())
    }

    /// [`Server::key_dest`] with `root` standing in for [`Server::dir`].
    fn key_dest_in(&self, root: Option<&std::path::Path>) -> Result<Option<KeyDest>, Error> {
        Ok(match (&self.store, root) {
            (Some(store), _) => {
                let id = match store.identity_path().map_err(Error::Store)? {
                    Some(path) => KeyId::File(path.to_owned()),
                    None => KeyId::Store(Arc::as_ptr(store).cast::<()>() as usize),
                };
                Some(KeyDest::Store(store.clone(), KeyLease::acquire(id)?))
            }
            (None, Some(dir)) => {
                let path = std::path::absolute(dir.join(STATE_FILE)).map_err(Error::Store)?;
                let lease = KeyLease::acquire(KeyId::File(path.clone()))?;
                Some(KeyDest::File(path, lease))
            }
            _ => None,
        })
    }

    /// [`Server::build_config`] over the identity destination `dest`.
    #[cfg(test)]
    async fn build_config_at(
        &self,
        dest: Option<KeyDest>,
    ) -> Result<(Config, Option<KeyDest>), Error> {
        self.build_config_at_with_env(dest, self.dir.as_deref(), crate::config::non_empty_env)
            .await
    }

    /// [`Server::build_config_at`] with an injectable environment lookup (for deterministic tests).
    async fn build_config_at_with_env(
        &self,
        mut dest: Option<KeyDest>,
        root: Option<&std::path::Path>,
        get_env: impl Fn(&str) -> Option<String>,
    ) -> Result<(Config, Option<KeyDest>), Error> {
        // Base: reuse the engine's own key-file load-or-init when a `dir` is set and no custom store
        // is in play; otherwise start from `Config::default` and overlay any resolved identity.
        let mut config = match &dest {
            Some(KeyDest::File(path, lease)) => {
                lease
                    .clone()
                    .file_io(Config::default_with_key_file(path.clone()))
                    .await?
            }
            _ => {
                let mut c = Config::default();
                if let Some(ks) = self.resolve_key_state().await? {
                    c.key_state = ks;
                }
                c
            }
        };

        // Ephemeral defaults to Go's `false` here even though bare `Config::default` is `true`.
        config.ephemeral = self.ephemeral;
        // Empty hostname defaults to the lowercased executable basename (Go `tsnet/tsnet.go:844-872`).
        config.requested_hostname = match self.hostname.as_deref().filter(|h| !h.is_empty()) {
            Some(h) => Some(h.to_owned()),
            None => default_prog_name(),
        };
        config.requested_tags = self.advertise_tags.clone();
        config.tailnet = self
            .required_tailnet()
            .map(|id| format!("required:{}", id.0));
        // A state directory has plain files.
        let is_encrypted = self
            .store
            .as_ref()
            .is_some_and(|store| store.is_encrypted());
        config.program.state_encrypted = Some(is_encrypted);
        config.wireguard_listen_port = self.port;
        config.run_web_client = self.run_web_client;
        config.auth_key = self.resolve_auth_key(&get_env);
        config.client_id =
            Self::field_or_env(&self.client_id, crate::config::CLIENT_ID_VAR, &get_env);
        config.client_secret = Self::field_or_env(
            &self.client_secret,
            crate::config::CLIENT_SECRET_VAR,
            &get_env,
        );
        config.id_token = Self::field_or_env(&self.id_token, crate::config::ID_TOKEN_VAR, &get_env);
        config.audience = Self::field_or_env(&self.audience, crate::config::AUDIENCE_VAR, &get_env);

        // Cold-start netmap cache (Go `nodecap.CacheNetworkMaps`): a state directory is what makes
        // persistence possible, exactly as Go gates its cache on the profile having a writable
        // directory. It stays inert until control grants the attribute, so setting it here costs a
        // node whose tailnet never asks for caching nothing at all — no file is ever created.
        // Its own subdirectory, not `dir` itself, so discarding the cache can never touch the
        // identity keys sharing that root.
        // Reuse the absolute root reserved before boot I/O, even across a chdir.
        // An explicit store leaves the cache rooted independently at the state root.
        if let Some(dir) = root {
            config.netmap_cache_dir = Some(match &dest {
                Some(KeyDest::File(path, _)) => path.with_file_name(NETMAP_CACHE_DIR),
                _ => std::path::absolute(dir.join(NETMAP_CACHE_DIR)).map_err(Error::Store)?,
            });
            config.cert_dir = Some(match &dest {
                Some(KeyDest::File(path, _)) => path.with_file_name(CERT_DIR),
                _ => std::path::absolute(dir.join(CERT_DIR)).map_err(Error::Store)?,
            });
        }

        if let Some(raw) =
            Self::field_or_env(&self.control_url, crate::config::CONTROL_URL_VAR, &get_env)
        {
            config.control_server_url = raw.parse().map_err(Error::InvalidControlUrl)?;
        }
        if let Some(tun) = &self.tun {
            config = config.use_tun(tun.name.clone(), tun.mtu);
        }
        if let Some(hook) = &self.configure {
            // Write-back persists the entire identity, including the ACME account.
            // Compare before startup so genuine rotations after startup still persist.
            let identity = |keys: &PersistState| {
                (
                    keys.machine_key.public_key(),
                    keys.network_lock_key.public_key(),
                    keys.node_key.public_key(),
                    keys.acme_account_key.clone(),
                )
            };
            let loaded = dest.as_ref().map(|_| identity(&config.key_state));
            hook(&mut config);
            if loaded.is_some_and(|keys| keys != identity(&config.key_state)) {
                dest = None;
            }
        }
        Ok((config, dest))
    }

    /// Build + start the wrapped device from the current fields.
    async fn build_and_start(&self) -> Result<Arc<Device>, Error> {
        let force_login = env_bool(FORCE_LOGIN_VAR, crate::config::non_empty_env)?;
        // Report a bad control URL before the default state directory is created.
        let default_root = self.dir.is_none() && self.store.is_none() && !self.ephemeral;
        if default_root
            && let Some(raw) = Self::field_or_env(
                &self.control_url,
                crate::config::CONTROL_URL_VAR,
                &crate::config::non_empty_env,
            )
        {
            raw.parse::<url::Url>().map_err(Error::InvalidControlUrl)?;
        }
        let root = self.state_root(&crate::config::non_empty_env)?;
        if let Some(root) = root.as_deref().filter(|_| self.dir.is_none()) {
            crate::state_file::mk_state_dir(root).map_err(Error::Store)?;
        }
        let dest = self.key_dest_in(root.as_deref())?;
        let stored = dest.as_ref().map(KeyDest::holds_identity).transpose()? == Some(true);
        let held = dest.as_ref().map(KeyDest::node_key_held).transpose()? == Some(true);
        let (mut config, dest) = self
            .build_config_at_with_env(dest, root.as_deref(), crate::config::non_empty_env)
            .await?;

        // Install this facade's LocalAPI as the target of control's c2n `/remoteapi/localapi/*`
        // proxy, so the route table the loopback listener serves is the one control reaches. The
        // hook has to be on the `Config` that builds the device, but its backend needs the built
        // device — so it goes in empty and is attached the instant `Device::new` returns. Registering
        // it is not the same as enabling it: the proxy stays refused until the local machine opts in
        // with `Config::remote_config` (Go `Prefs.RemoteConfig`), which the `configure` hook above
        // may have just set. Nor does it advertise `Hostinfo.RemoteConfig`: see `C2nLocalApi`.
        let c2n_local_api = Arc::new(C2nLocalApi::default());
        config.c2n_local_api = Some(c2n_local_api.clone());

        let mut device = Device::new(&config, self.device_auth_key()).await?;
        // A hook that replaced the identity left the stored one, and what it says, behind.
        device.stored_node_key = held && dest.is_some();
        let device = Arc::new(device);
        c2n_local_api.attach(&device);
        if let Some(dest) = dest {
            // A new identity has no login to repeat: registering it is the login.
            if force_login && stored {
                *self.forced_login.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(ForcedLogin::spawn(&device));
            }
            let writer = dest.spawn_writer(
                device.watch_key_state(),
                device.runtime.watch_node_key_held(),
                held,
            );
            *self.key_writer.lock().unwrap_or_else(|e| e.into_inner()) = Some(writer);
        }
        Ok(device)
    }

    /// The explicit `auth_key` argument [`Self::build_and_start`] passes to [`Device::new`].
    ///
    /// Always `None`. `config.auth_key` already holds the resolved key: the field, else
    /// `TS_AUTHKEY`, else `TS_AUTH_KEY`, empty values skipped (Go `getAuthKey`,
    /// `tsnet/tsnet.go:795-803`), and then whatever the `configure` hook set. [`Device::new`] lets
    /// an explicit argument win, so passing the raw field would let `Some("")` override the
    /// environment and register with an empty key.
    fn device_auth_key(&self) -> Option<String> {
        None
    }

    /// Get the wrapped device (as the shared [`Arc`]), starting it on first call (Go's lazy
    /// `Start`).
    async fn started(&self) -> Result<&Arc<Device>, Error> {
        self.device.get_or_try_init(|| self.build_and_start()).await
    }

    /// Connect to the tailnet (Go `Start`). Idempotent — subsequent calls are no-ops.
    ///
    /// A server reserves its identity before reading it. While another server or draining
    /// writer owns it, startup returns [`Error::Store`] with [`std::io::ErrorKind::WouldBlock`].
    /// Retry once the old writer finishes. This covers equal absolute paths (`dir` and
    /// [`FileStore`]) and clones of one custom store `Arc` in this process. Callers must
    /// coordinate filesystem aliases, separate store wrappers and other processes.
    pub async fn start(&self) -> Result<(), Error> {
        self.started().await.map(|_| ())
    }

    /// Connect and wait until the node is `Running` and has its first network map, returning its
    /// status with its addresses (Go `Up`). `timeout` `None` waits forever.
    ///
    /// Like Go (`tsnet/tsnet.go:602-664`), it goes on waiting while control cannot be reached or
    /// answers with an error that says nothing about the login, because the node tries again by
    /// itself. It ends with an error when control refuses the login or the device stops. It also ends
    /// with [`RegistrationError::NeedsLogin`] when a person has to visit a URL. Go writes that URL to
    /// the user's log and waits; here the caller shows it and calls this again.
    ///
    /// # Forcing a login
    ///
    /// With the environment variable `TSNET_FORCE_LOGIN` set to a true value (`1`, `true`), a server
    /// that starts on a stored identity logs in again with a new node key, using the auth key if
    /// there is one (Go `tsnet/tsnet.go:1045-1049`). This then waits for that login too: a URL to
    /// visit is [`RegistrationError::NeedsLogin`], and a rejection is reported once, as
    /// [`RegistrationError::AuthRejected`], while the node stays up on the key it had. An identity
    /// that only [`Server::configure`] supplies is not logged in again. Any value Go's
    /// `strconv.ParseBool` refuses is [`Error::InvalidEnv`].
    pub async fn up(&self, timeout: Option<Duration>) -> Result<Status, Error> {
        let dev = self.started().await?;
        let up = async {
            self.forced_login_result().await?;
            let needs_person =
                |e: &RegistrationError| matches!(e, RegistrationError::NeedsLogin(_));
            wait_until_up(dev, needs_person).await?;
            self.check_tailnet(dev).await?;
            Ok::<_, Error>(dev.status().await?)
        };
        match timeout.and_then(|t| tokio::time::Instant::now().checked_add(t)) {
            None => up.await,
            Some(at) => tokio::time::timeout_at(at, up)
                .await
                .map_err(|_| RegistrationError::Timeout)?,
        }
    }

    /// The device once the node is up, starting it if needed. The listen calls that need a netmap
    /// wait here, as Go's call `s.Up` (`tsnet/tsnet.go:1494-1508`, `:1624-1628`, `:1973-1977`).
    ///
    /// Unlike [`up`](Self::up) and like Go, it goes on waiting while a person has to log in or
    /// control cannot be reached. It ends with an error when control refuses the login for good or
    /// the device stops.
    async fn running(&self) -> Result<&Arc<Device>, Error> {
        let device = self.started().await?;
        wait_until_up(device, |_| false).await?;
        self.check_tailnet(device).await?;
        Ok(device)
    }

    /// The tailnet this server is limited to; an empty ID is none.
    fn required_tailnet(&self) -> Option<&StableTailnetId> {
        self.tailnet.as_ref().filter(|id| !id.0.is_empty())
    }

    /// An error if [`Server::tailnet`] is set and the running node is not in it (Go `checkTailnet`,
    /// `tsnet/tsnet.go:680-697`).
    async fn check_tailnet(&self, device: &Device) -> Result<(), Error> {
        let Some(want) = self.required_tailnet() else {
            return Ok(());
        };
        in_tailnet(device.self_node().await?.stable_tailnet_id, want)
    }

    /// Wait for the login `TSNET_FORCE_LOGIN` asked for, if any, to finish or to need a person.
    async fn forced_login_result(&self) -> Result<(), Error> {
        let forced = || self.forced_login.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut state) = forced().as_ref().map(|f| f.state.clone()) else {
            return Ok(());
        };
        // The task drops its sender only after a final state, or because the device stopped, which
        // `wait_until_running` then reports.
        let state = state
            .wait_for(|s| !matches!(s, ForcedLoginState::Pending))
            .await
            .map_or(ForcedLoginState::Done, |s| s.clone());
        let result = match state {
            ForcedLoginState::Url(url) => return Err(RegistrationError::NeedsLogin(url).into()),
            ForcedLoginState::Pending | ForcedLoginState::Done => Ok(()),
            ForcedLoginState::NotStarted(error) => Err(Error::ForceLogin(error)),
            ForcedLoginState::Rejected(reason) => {
                Err(RegistrationError::AuthRejected(reason).into())
            }
        };
        *forced() = None;
        result
    }

    /// The wrapped [`Device`] (Go `LocalClient`-and-more), starting it if needed. The escape hatch to
    /// the full engine surface (`whois`, `ping`, `set_*` prefs, taildrop, TKA, …).
    pub async fn device(&self) -> Result<&Device, Error> {
        Ok(&**self.started().await?)
    }

    /// Dial a tailnet address over TCP or UDP (Go `Dial(ctx, network, address)`), returning the
    /// tsnet-shaped [`DialConn`](crate::DialConn) whose arm matches the transport.
    ///
    /// `network` is one of `"tcp"`, `"tcp4"`, `"tcp6"`, `"udp"`, `"udp4"`, `"udp6"`; `addr` is a
    /// `host:port` string — a MagicDNS name or an IP literal (bracketed for IPv6,
    /// `[2001:db8::1]:443`). The network string is parsed at the facade boundary, so an unsupported
    /// network is a typed [`Error::UnsupportedNetwork`] reported **before** the device is started
    /// (fail-fast, no network I/O). For the common case, [`Server::dial_tcp`] / [`Server::dial_udp`]
    /// hand back the transport's stream / socket directly.
    ///
    /// Routing: the unsuffixed `"tcp"`/`"udp"` forward to the transport-specific typed accessors
    /// [`Device::dial_tcp`](crate::Device::dial_tcp) / [`Device::dial_udp`](crate::Device::dial_udp)
    /// (for `Family::Any` these *are* [`Device::dial`](crate::Device::dial)'s arms); the family-pinned
    /// `…4`/`…6` forms forward to [`Device::dial`], which enforces the v4/v6 constraint that the
    /// family-agnostic sub-calls do not.
    pub async fn dial(&self, network: &str, addr: &str) -> Result<crate::DialConn, Error> {
        // Parse the Go-style network string first: an unknown network is a typed facade error that
        // never starts the device (Go's `Dial` also rejects unknown networks up front).
        let net = parse_network(network).map_err(|_| Error::UnsupportedNetwork {
            network: network.to_string(),
        })?;
        let dev = self.started().await?;
        Ok(match (net.transport, net.family) {
            // Unsuffixed tcp/udp: the family follows the resolved address, so these are exactly the
            // transport-specific typed Device calls — route over them and wrap into `DialConn`.
            (Transport::Tcp, Family::Any) => crate::DialConn::Tcp(dev.dial_tcp(addr).await?),
            (Transport::Udp, Family::Any) => crate::DialConn::Udp(dev.dial_udp(addr).await?),
            // Family-pinned (tcp4/tcp6/udp4/udp6): forward the whole network string so the engine
            // enforces the v4/v6 family that the family-agnostic sub-calls above would ignore.
            _ => dev.dial(network, addr).await?,
        })
    }

    /// Dial a tailnet TCP address, yielding the overlay stream directly — the common case of
    /// [`Server::dial`] for `"tcp"`. This is the building block for HTTP-over-tailnet: a `hyper`/
    /// `reqwest` connector dials with `dial_tcp(&format!("{host}:{port}"))`, mirroring Go
    /// `tsnet.Server.HTTPClient`.
    pub async fn dial_tcp(&self, addr: &str) -> Result<netstack::TcpStream, Error> {
        Ok(self.started().await?.dial_tcp(addr).await?)
    }

    /// Dial a tailnet UDP address, yielding the connected overlay socket directly — the `"udp"`
    /// sibling of [`Server::dial_tcp`] and the common case of [`Server::dial`] for `"udp"`.
    ///
    /// Returns a [`ConnectedUdpSocket`](crate::ConnectedUdpSocket) (`send`/`recv` against a fixed
    /// peer) — the connected-`net.Conn` shape Go's `Dial("udp", …)` returns, as opposed to
    /// [`Server::listen_packet`]'s unconnected packet socket.
    pub async fn dial_udp(&self, addr: &str) -> Result<crate::ConnectedUdpSocket, Error> {
        Ok(self.started().await?.dial_udp(addr).await?)
    }

    /// Listen for inbound TCP on the tailnet (Go `Listen`).
    ///
    /// `network` is a **stream** network — `"tcp"`, `"tcp4"`, or `"tcp6"`; a `"udp*"` or unknown
    /// value is [`Error::InvalidNetwork`] (Go's `net.Listen` likewise rejects a packet network).
    /// `addr` may be a bare `":80"` — the wildcard host, `0.0.0.0` for `tcp`/`tcp4` and `[::]` for
    /// `tcp6` — or a full `"100.x.y.z:80"`. Returns the std::net-style overlay
    /// [`netstack::TcpListener`] (backed by `ts_netstack_smoltcp`): `.accept()` it for inbound
    /// streams, exactly as Go `.Accept()`s the returned `net.Listener`.
    pub async fn listen(&self, network: &str, addr: &str) -> Result<netstack::TcpListener, Error> {
        let net = parse_network(network)?;
        if net.transport != Transport::Tcp {
            return Err(Error::InvalidNetwork {
                network: network.to_string(),
            });
        }
        let sa = parse_listen_addr(addr, net.family)?;
        Ok(self.started().await?.tcp_listen(sa).await?)
    }

    /// Listen for inbound UDP on the tailnet (Go `ListenPacket`).
    ///
    /// `network` is a **packet** network — `"udp"`, `"udp4"`, or `"udp6"`; a `"tcp*"` or unknown
    /// value is [`Error::InvalidNetwork`]. `addr` is a `host:port` **IP literal** (a bare `":0"` is
    /// filled with the family's wildcard host); like Go's `ListenPacket`, a MagicDNS name is **not**
    /// accepted — and neither does [`Server::listen`] accept one (both bind by IP literal; only
    /// [`Server::dial`] resolves MagicDNS names). An unspecified host binds this node's tailnet
    /// address. Returns the std::net-style overlay [`netstack::UdpSocket`] (backed by
    /// `ts_netstack_smoltcp`), a `net.PacketConn` analog (`recv_from`/`send_to`).
    pub async fn listen_packet(
        &self,
        network: &str,
        addr: &str,
    ) -> Result<netstack::UdpSocket, Error> {
        let net = parse_network(network)?;
        if net.transport != Transport::Udp {
            return Err(Error::InvalidNetwork {
                network: network.to_string(),
            });
        }
        // Fill a bare `":0"` with the family wildcard, then let the engine do the family-aware bind
        // (unspecified host ⇒ this node's tailnet address, IPv6 gating, name rejection).
        let addr = normalize_listen_addr(addr, net.family);
        Ok(self.started().await?.listen_packet(network, &addr).await?)
    }

    /// Expose a tailnet TLS service to the public internet via Tailscale Funnel (Go `ListenFunnel`).
    ///
    /// A thin wrapper over [`Device::listen_funnel`](crate::Device::listen_funnel): it lazily starts
    /// the node, waits until it is up (see [`listen_tls`](Self::listen_tls)), converts
    /// [`FunnelOptions`] into the engine's [`ts_control::FunnelOptions`] serve config, and hands
    /// `cfg` (the MagicDNS name + tailnet port) straight through. With [`FunnelOptions::tls`] set it
    /// calls
    /// [`Device::listen_funnel_with_tls`](crate::Device::listen_funnel_with_tls). On success it
    /// yields the engine's [`FunnelAcceptedReceiver`](ts_runtime::funnel::FunnelAcceptedReceiver).
    ///
    /// Errors are a [`ListenFunnelError`], which keeps a **lifecycle/start** failure
    /// ([`Start`](ListenFunnelError::Start)) distinct from the engine's typed Funnel error
    /// ([`Funnel`](ListenFunnelError::Funnel)): a node that never registered surfaces as a startup
    /// failure carrying its real cause, never misdiagnosed as a Funnel access denial.
    pub async fn listen_funnel(
        &self,
        cfg: &crate::ServeConfig,
        opts: FunnelOptions,
    ) -> Result<ts_runtime::funnel::FunnelAcceptedReceiver, ListenFunnelError> {
        // `?` maps a failure to start or to log in (`Error`) to `ListenFunnelError::Start`,
        // preserving the real cause — it is NOT flattened to `FunnelError::NotAllowed` (an access
        // denial).
        let dev = self.running().await?;
        // `?` maps the engine's typed `FunnelError` to `ListenFunnelError::Funnel`, unchanged.
        let me = dev.funnel_node().await?;
        Ok(opts.listen(dev, &me, cfg).await?)
    }

    /// Host a Tailscale VIP service (Go `ListenService`), returning a Go-shaped [`ServiceListener`]
    /// (overlay listener + resolved FQDN).
    ///
    /// A thin wrapper over [`Device::listen_service`](crate::Device::listen_service): it lazily
    /// starts the node, waits until it is up (see [`listen_tls`](Self::listen_tls)), passes `name` +
    /// the [`ServiceMode`] serve config straight through, and pairs the returned overlay listener
    /// with the node's resolved service FQDN.
    ///
    /// Errors are a [`ListenServiceError`], which keeps a **lifecycle/start** failure
    /// ([`Start`](ListenServiceError::Start)) distinct from the engine's typed [`ServiceError`]
    /// ([`Service`](ListenServiceError::Service), whose `UntaggedHost` == Go
    /// `ErrUntaggedServiceHost`): a node that never registered surfaces as a startup failure
    /// carrying its real cause, never misdiagnosed as a listener bind failure.
    pub async fn listen_service(
        &self,
        name: &str,
        mode: ServiceMode,
    ) -> Result<ServiceListener, ListenServiceError> {
        // `?` maps a failure to start or to log in (`Error`) to `ListenServiceError::Start`,
        // preserving the real cause — it is NOT flattened to `ServiceError::Listen` (a bind
        // failure).
        let dev = self.running().await?;
        let inner = dev.listen_service(name, mode).await?;
        let fqdn = dev
            .self_node()
            .await
            .map(|n| ts_control::service_fqdn(&n, name))
            .unwrap_or_default();
        Ok(ServiceListener { inner, fqdn })
    }

    /// Start (once) the loopback surface and return its addresses + both credentials (Go
    /// `Loopback() (addr, proxyCred, localAPICred, err)`).
    ///
    /// Brings up two things, living for the [`Server`]'s lifetime (torn down by [`Server::close`]):
    ///
    /// * a **SOCKS5 proxy** onto the tailnet (the engine's [`Device::loopback`](crate::Device::loopback)),
    ///   authenticated with [`Loopback::proxy_cred`]; and
    /// * an **in-process LocalAPI HTTP server** authenticated with the separate
    ///   [`Loopback::local_api_cred`] (HTTP Basic-auth password), serving `GET
    ///   /localapi/v0/status`.
    ///
    /// Idempotent: repeated calls return the same addresses and credentials. See [`Loopback`] for
    /// the one honest delta from Go (two `127.0.0.1` listeners rather than one muxed listener).
    pub async fn loopback(&self) -> Result<Loopback, Error> {
        let rt = self.ensure_loopback().await?;
        Ok(Loopback {
            address: rt.socks_address,
            proxy_cred: rt.proxy_cred.clone(),
            local_api_address: rt.local_api_address,
            local_api_cred: rt.local_api_cred.clone(),
        })
    }

    /// A [`LocalClient`] for this node's in-process LocalAPI HTTP server (Go
    /// `tsnet.Server.LocalClient()`), starting the loopback surface if needed.
    ///
    /// The returned client authenticates with the loopback's `local_api_cred` and speaks plain HTTP
    /// to `127.0.0.1` (no `hyper` dependency). For typed status prefer the in-process [`Server::status`];
    /// the `LocalClient` is the Go-shaped path that actually round-trips through the LocalAPI server.
    pub async fn local_client(&self) -> Result<LocalClient, Error> {
        let rt = self.ensure_loopback().await?;
        Ok(LocalClient {
            address: rt.local_api_address,
            cred: rt.local_api_cred.clone(),
        })
    }

    /// Start (once) and cache the loopback runtime: the engine SOCKS5 proxy plus a facade-owned
    /// in-process LocalAPI HTTP server on its own `127.0.0.1` listener.
    async fn ensure_loopback(&self) -> Result<&LoopbackRt, Error> {
        // Capture the device Arc first (outside the closure) so we can downgrade it to a `Weak` for
        // the LocalAPI backend — the server must not keep the device alive past `Server::close`.
        let device = self.started().await?.clone();
        self.loopback_rt
            .get_or_try_init(|| build_loopback_rt(device))
            .await
    }

    /// A `hyper` HTTP client whose every request egresses over the tailnet (Go
    /// `tsnet.Server.HTTPClient()`), built over [`Device::http_connector`](crate::Device::http_connector).
    ///
    /// The exact analog of Go's `&http.Client{Transport: &http.Transport{DialContext: s.Dial}}`: a
    /// pooled [`hyper_util`] client wired to the tailnet connector, with TLS/redirects/pooling left
    /// to the client (the connector is plaintext — see [`TailnetConnector`](crate::http::TailnetConnector)
    /// for wrapping it in TLS). `B` is your request body type (e.g. `String`, or
    /// `http_body_util::Full<Bytes>`).
    ///
    /// Available only with the **`hyper`** crate feature (as in the engine).
    #[cfg(feature = "hyper")]
    pub async fn http_client<B>(
        &self,
    ) -> Result<hyper_util::client::legacy::Client<crate::http::TailnetConnector, B>, Error>
    where
        B: hyper::body::Body + Send + 'static,
        B::Data: Send,
    {
        let connector = self.started().await?.http_connector().await?;
        Ok(
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(connector),
        )
    }

    /// This node's tailnet addresses (Go `TailscaleIPs`). The tuple shape mirrors
    /// [`Device::tailscale_ips`](crate::Device::tailscale_ips) verbatim (v6 is `None` on an
    /// IPv4-only tailnet).
    pub async fn tailscale_ips(
        &self,
    ) -> Result<(std::net::Ipv4Addr, Option<std::net::Ipv6Addr>), Error> {
        Ok(self.started().await?.tailscale_ips().await?)
    }

    /// Build a [`TlsAcceptor`](crate::TlsAcceptor) that terminates TLS for `cfg.name` on the tailnet
    /// overlay using this node's own certificate (Go `tsnet.Server.ListenTLS`'s cert path).
    ///
    /// A thin delegation to [`Device::listen_tls`](crate::Device::listen_tls). The serve config is
    /// validated at the facade boundary **first** — a non-tailnet `cfg.name` or a zero `cfg.port` is a
    /// typed [`ts_control::CertError`] returned *before* the lazy device start, so a misconfiguration
    /// never touches the network (fail-fast, exactly as [`Server::dial`]/[`Server::listen`] reject a
    /// bad network/address up front). The certificate is then acquired through
    /// [`ts_control::tls`] via the node's ACME-aware cert path.
    ///
    /// **It waits until the node is up**, like Go's, because only the network map says which names
    /// the node can get a certificate for. While a person has to log in, it goes on waiting: show
    /// them the URL from [`Device::watch_state`](crate::Device::watch_state). It fails with
    /// [`ts_control::CertError::Io`] when control refuses the login for good or the device stops.
    /// [`Device::listen_tls`](crate::Device::listen_tls) does not wait.
    ///
    /// **`acme` feature.** Issuance is fail-closed: with the **`acme`** feature this issues a real
    /// Let's Encrypt certificate (DNS-01, published via the node's `set-dns` RPC — SaaS-only); without
    /// it (the default) it surfaces [`ts_control::CertError::Unimplemented`] rather than ever serving a
    /// self-signed cert or downgrading to plaintext. Either way the acceptor is **ring-only**
    /// ([`ts_control::tls_acceptor`] pins the `ring` provider — no aws-lc/openssl).
    ///
    /// This keeps the fork's typed [`ts_control::CertError`] (matching [`Device::listen_tls`]), not the
    /// unified lifecycle [`Error`] — the cert path is a specialized, typed surface (design doc §7).
    /// Like Go's `ListenTLS`, terminate accepted overlay streams (from a [`Server::listen`] listener)
    /// with [`ts_control::accept_tls`], reusing the one acceptor across connections.
    pub async fn listen_tls(
        &self,
        cfg: &crate::ServeConfig,
    ) -> Result<crate::TlsAcceptor, ts_control::CertError> {
        // Fail-fast at the facade boundary: reject a bad serve config (non-tailnet name / zero port)
        // before the lazy device start, so a misconfiguration never reaches the network. The wrapped
        // `Device::listen_tls` validates again internally (idempotent) — this only surfaces the
        // identical typed error earlier, matching the dial/listen "reject before starting" contract.
        cfg.validate()?;
        self.running()
            .await
            .map_err(start_failed_cert)?
            .listen_tls(cfg)
            .await
    }

    /// Issue a real Let's Encrypt certificate for this node's MagicDNS `name` and return the **PEM
    /// pair** `(cert_chain_pem, key_pem)` — the analog of Go `LocalClient().CertPair` /
    /// `CertPairWithValidity`, for writing an on-disk `.crt` + `.key`. A thin delegation to
    /// [`Device::cert_pair`](crate::Device::cert_pair); **`acme` feature only** (the wrapped engine
    /// method is itself `acme`-gated).
    ///
    /// The `name` is checked at the facade boundary first — a non-tailnet (`*.ts.net`) name is
    /// [`ts_control::CertError::NotTailnetName`] before any device start (anti-leak: this fork never
    /// mints certs for off-tailnet names). `min_validity` honors Go's `CertPairWithValidity`
    /// semantics (`feature/acme/cert.go:175-181`): returns the cached pair when it has at least
    /// `min_validity` left, or renews synchronously otherwise (see [`Device::cert_pair`]). The
    /// second tuple element is **secret key material** — persist it to a `0600` file and never log
    /// it. Fail-closed and ring-only, like [`Server::listen_tls`]. Unlike that call, and like Go's
    /// `CertPair`, it does not wait for the node: call [`Server::up`] first. Before the first network map
    /// it fails with [`ts_control::CertError::NoNetmap`], unless the stored map of the last run has the name
    /// and the state directory has a certificate for it.
    #[cfg(feature = "acme")]
    pub async fn cert_pair(
        &self,
        name: &str,
        min_validity: Option<Duration>,
    ) -> Result<(String, String), ts_control::CertError> {
        // Anti-leak name check up front (matches the wrapped engine method), before the device start.
        if !ts_control::is_tailnet_name(name) {
            return Err(ts_control::CertError::NotTailnetName(name.to_string()));
        }
        self.started()
            .await
            .map_err(start_failed_cert)?
            .cert_pair(name, min_validity)
            .await
    }

    /// The DNS names this node may obtain TLS certificates for (Go `tsnet.Server.CertDomains`).
    ///
    /// A thin delegation to [`Device::cert_domains`](crate::Device::cert_domains): the `CertDomains`
    /// control pushed in the netmap DNS config — the names to request a cert for via
    /// [`Server::listen_tls`] (or, with `acme`, `cert_pair`). Empty before control has sent the first netmap of
    /// this run, also if one is stored, or when control granted none (Go returns a clone of
    /// `nm.DNS.CertDomains`). Unlike the cert-*issuance* calls this only reads netmap state, so it returns the
    /// unified lifecycle [`Error`].
    pub async fn cert_domains(&self) -> Result<Vec<String>, Error> {
        Ok(self.started().await?.cert_domains().await?)
    }

    /// Register a fallback TCP handler for inbound flows that match no explicit listener
    /// (Go `tsnet.Server.RegisterFallbackTCPHandler`, `tsnet/tsnet.go:1526-1535`).
    ///
    /// Lazily starts the server if it has not been started yet and delegates to
    /// [`Device::register_fallback_tcp_handler`](crate::Device::register_fallback_tcp_handler).
    /// Go only records the callback and works before `Start`; here the handler table lives on the
    /// running device, so registering starts the node, as [`Server::listen`] does.
    /// Drop the returned [`FallbackTcpHandle`](crate::FallbackTcpHandle) to deregister the
    /// callback.
    pub async fn register_fallback_tcp_handler<F>(
        &self,
        cb: F,
    ) -> Result<crate::FallbackTcpHandle, Error>
    where
        F: Fn(SocketAddr, SocketAddr) -> crate::FallbackDecision + Send + Sync + 'static,
    {
        Ok(self.started().await?.register_fallback_tcp_handler(cb)?)
    }

    /// Stream a debug pcap of packets crossing the dataplane to `writer`
    /// (Go `tsnet.Server.CapturePcap`, `tsnet/tsnet.go:2340-2359`).
    ///
    /// Lazily starts the server if it has not been started yet and delegates to
    /// [`Device::capture_pcap`](crate::Device::capture_pcap). Call [`Server::stop_capture`] to
    /// stop streaming and drop `writer`.
    pub async fn capture_pcap<W>(&self, writer: W) -> Result<(), Error>
    where
        W: std::io::Write + Send + 'static,
    {
        Ok(self.started().await?.capture_pcap(writer).await?)
    }

    /// Stop a debug packet capture started by [`Server::capture_pcap`]. Go has no counterpart: its
    /// capture runs until the process exits.
    ///
    /// Delegates to [`Device::stop_capture`](crate::Device::stop_capture). Idempotent: calling on
    /// a never-started server is a no-op and does not start the server.
    pub async fn stop_capture(&self) -> Result<(), Error> {
        if let Some(dev) = self.device.get() {
            dev.stop_capture().await?;
        }
        Ok(())
    }

    // --- folded LocalClient surface (Go `LocalClient().X`); the rest live on `Device`) ---

    /// Node + peer status (Go `LocalClient().Status`).
    pub async fn status(&self) -> Result<Status, Error> {
        Ok(self.started().await?.status().await?)
    }

    /// Log this node out (Go `LocalClient().Logout`).
    pub async fn logout(&self) -> Result<(), Error> {
        self.started().await?.logout().await?;
        Ok(())
    }

    /// Stop the server (Go `Close`). Consumes `self`; returns whether shutdown completed within
    /// `timeout` (`None` = wait forever). A never-started server closes cleanly.
    ///
    /// Tears down the loopback surface first (aborting the SOCKS5 and LocalAPI accept loops), then
    /// gracefully shuts the wrapped device down. The LocalAPI server holds only a [`Weak`] to the
    /// device, so this reclaims the sole strong reference for the graceful shutdown.
    ///
    /// The shutdown and the identity writer's drain share the one `timeout`. `true` means the device
    /// shut down and the writer handled the latest identity the device published: intermediate
    /// rotations may have been coalesced, and a write that failed was only logged. On `false` a write
    /// still pending may finish later. The writer keeps the identity reserved until it drains
    /// (see [`Server::start`]). A logout keeps the
    /// stored keys and only marks the node key as no longer held.
    pub async fn close(self, timeout: Option<Duration>) -> bool {
        // Abort the SOCKS5 + LocalAPI accept loops (and drop their `Weak` device refs) before
        // reclaiming the device by value.
        drop(self.loopback_rt);
        // Likewise the forced login, which may be holding the device for a call into it.
        let forced = self.forced_login.into_inner();
        if let Some(forced) = forced.unwrap_or_else(|e| e.into_inner()) {
            forced.task.abort();
            forced.task.await.ok();
        }
        let device = self.device.into_inner();
        let shutdown = async move {
            match device {
                None => true,
                Some(arc) => match Arc::into_inner(arc) {
                    Some(dev) => dev.shutdown(timeout).await,
                    // A LocalAPI request raced `close` and briefly holds the last strong ref; it is
                    // released the instant that request returns, and the device tears down then — we
                    // just could not reclaim it by value for a graceful shutdown.
                    None => false,
                },
            }
        };
        let writer = self.key_writer.into_inner();
        close_within(timeout, shutdown, writer.unwrap_or_else(|e| e.into_inner())).await
    }
}

/// Run `shutdown`, then wait for the identity `writer` to drain, both within the one `timeout`
/// measured from now. A writer is only waited for after a completed shutdown: the runner, and with
/// it the last sender, is gone then, so the writer ends once it has handled the last unseen value.
async fn close_within(
    timeout: Option<Duration>,
    shutdown: impl std::future::Future<Output = bool>,
    writer: Option<tokio::task::JoinHandle<()>>,
) -> bool {
    let deadline = timeout.and_then(|t| tokio::time::Instant::now().checked_add(t));
    let stopped = shutdown.await;
    let Some(writer) = writer.filter(|_| stopped) else {
        return stopped;
    };
    match deadline {
        None => writer.await.is_ok(),
        Some(at) => tokio::time::timeout_at(at, writer)
            .await
            .is_ok_and(|r| r.is_ok()),
    }
}

/// Map a facade lazy-start failure into the cert surface's typed error. The cert calls
/// ([`Server::listen_tls`], `cert_pair`) return [`ts_control::CertError`] — not the unified
/// [`Error`] — to preserve the specialized typed surface (design doc §7), so a device that fails to
/// start is surfaced as a [`ts_control::CertError::Io`] carrying the underlying reason rather than
/// swallowed. (The start error only fires for an already-validated config.)
fn start_failed_cert(e: Error) -> ts_control::CertError {
    ts_control::CertError::Io(std::io::Error::other(format!(
        "server failed to start: {e}"
    )))
}

// ---------------------------------------------------------------------------------------------
// Go-style `network` / `addr` string parsing — the `"tcp"`/`"udp"` + `":80"` surface.
//
// The facade owns this (like every string→typed step): it turns Go's loose `net.Listen`/
// `net.ListenPacket` strings into the typed values the engine wants and into the facade's *own*
// typed [`Error`], rather than leaking the engine's opaque `BadRequest`. The accepted network set
// mirrors the engine's own [`Device::dial`](crate::Device::dial) so `listen`/`listen_packet`
// accept exactly what `dial` does.
// ---------------------------------------------------------------------------------------------

/// The transport a Go `network` string selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
}

/// The address family a Go `network` suffix forces (`…4`/`…6`), or [`Family::Any`] for the bare
/// `"tcp"`/`"udp"`. It picks the wildcard host a bare `":port"` binds on (v4 vs v6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Any,
    V4,
    V6,
}

/// A parsed Go `network` string: its transport and address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Network {
    transport: Transport,
    family: Family,
}

/// Parse a Go-style `network` string (the first argument of `net.Listen`/`net.ListenPacket`) into a
/// typed [`Network`]. Accepts exactly the tsnet set — `"tcp"`, `"tcp4"`, `"tcp6"`, `"udp"`,
/// `"udp4"`, `"udp6"` — matching the engine's own [`Device::dial`](crate::Device::dial); anything
/// else (including the empty string) is [`Error::InvalidNetwork`].
fn parse_network(network: &str) -> Result<Network, Error> {
    let (transport, family) = match network {
        "tcp" => (Transport::Tcp, Family::Any),
        "tcp4" => (Transport::Tcp, Family::V4),
        "tcp6" => (Transport::Tcp, Family::V6),
        "udp" => (Transport::Udp, Family::Any),
        "udp4" => (Transport::Udp, Family::V4),
        "udp6" => (Transport::Udp, Family::V6),
        _ => {
            return Err(Error::InvalidNetwork {
                network: network.to_string(),
            });
        }
    };
    Ok(Network { transport, family })
}

/// Normalize a Go-style listen `addr`: a bare `":port"` gets the wildcard host for `family`
/// (`0.0.0.0` for v4/any, `[::]` for v6 — matching Go's `net.Listen("tcp6", ":80")` ⇒ `[::]:80`).
/// An `addr` with an explicit host (an IP literal or a name) is returned unchanged.
fn normalize_listen_addr(addr: &str, family: Family) -> String {
    if addr.starts_with(':') {
        match family {
            Family::V6 => format!("[::]{addr}"),
            Family::Any | Family::V4 => format!("0.0.0.0{addr}"),
        }
    } else {
        addr.to_string()
    }
}

/// Parse a Go-style listen `addr` into a [`SocketAddr`], filling a bare `":port"` with the family's
/// wildcard host (see [`normalize_listen_addr`]). A family-pinned `family` (`V4`/`V6`, i.e. a
/// `tcp4`/`tcp6` network) additionally rejects an explicit host literal of the *other* family —
/// `parse_listen_addr("[::1]:80", Family::V4)` is [`Error::AddrFamilyMismatch`], exactly as Go's
/// `net.Listen("tcp4", "[::1]:80")` errors — while `Family::Any` accepts either.
fn parse_listen_addr(addr: &str, family: Family) -> Result<SocketAddr, Error> {
    let sa: SocketAddr = normalize_listen_addr(addr, family)
        .parse()
        .map_err(|source| Error::InvalidAddr {
            addr: addr.to_string(),
            source,
        })?;
    // A `…4`/`…6` network pins the family: reject an explicit host literal that parsed to the other
    // family. A bare `":port"` already got the matching wildcard from `normalize_listen_addr`, so it
    // never reaches here; `Family::Any` (bare `tcp`/`udp`) follows the address and accepts either.
    let mismatch = match family {
        Family::Any => None,
        Family::V4 => (!sa.is_ipv4()).then_some("IPv4"),
        Family::V6 => (!sa.is_ipv6()).then_some("IPv6"),
    };
    match mismatch {
        Some(want) => Err(Error::AddrFamilyMismatch {
            addr: addr.to_string(),
            want,
        }),
        None => Ok(sa),
    }
}

// ---------------------------------------------------------------------------------------------
// Loopback runtime: the engine SOCKS5 proxy + the facade's in-process LocalAPI HTTP server.
// ---------------------------------------------------------------------------------------------

/// The running loopback surface, cached on [`Server`] and torn down on [`Server::close`].
struct LoopbackRt {
    socks_address: SocketAddr,
    proxy_cred: String,
    local_api_address: SocketAddr,
    local_api_cred: String,
    /// Aborts the engine SOCKS5 accept loop on drop (RAII).
    _socks_handle: crate::LoopbackHandle,
    /// Aborts the in-process LocalAPI accept loop on drop (via the [`Drop`] impl below).
    localapi_task: AbortHandle,
}

impl Drop for LoopbackRt {
    fn drop(&mut self) {
        // Stop accepting new LocalAPI connections. In-flight requests hold only a `Weak<Device>` and
        // finish on their own. (`_socks_handle` aborts the SOCKS5 loop via its own `Drop`.)
        self.localapi_task.abort();
    }
}

/// The target of control's c2n `/remoteapi/localapi/*` proxy: this facade's LocalAPI routes,
/// reachable over the control connection instead of over the loopback listener (Go
/// `feature/remoteconfig`'s `handleC2NRemoteAPI`, which builds a `localapi.Handler` over the same
/// `LocalBackend` the loopback one serves).
///
/// Installed on [`Config::c2n_local_api`](crate::Config::c2n_local_api) by
/// [`Server::build_and_start`], which is *before* the device exists — so the backend is filled in by
/// [`attach`](Self::attach) the moment [`Device::new`] returns. Like the loopback server it holds a
/// [`Weak`], so an in-flight c2n request never blocks [`Server::close`] from reclaiming the device.
///
/// One state answers without reaching a route at all: before `attach`. `Device::new` starts the
/// control runner, so a c2n ping that arrives before it returns finds no backend and answers
/// `503 device unavailable` rather than pretending the endpoint does not exist. Once attached, a
/// device that has since been reclaimed is the *backend's* failure and surfaces as the LocalAPI's
/// own `500`, exactly as it does for a loopback request.
///
/// It does not declare [`supports_remote_config`](ts_control::LocalApi::supports_remote_config), so
/// the node never advertises `Hostinfo.RemoteConfig`, as Go's `tsnet` (which does not link
/// `feature/remoteconfig`) never does. It serves no prefs route, it can answer `503` before
/// `attach`, and its status waits for the self node, which the map poll publishes only after the
/// c2n answer.
#[derive(Default)]
struct C2nLocalApi {
    /// The LocalAPI status backend, set once by [`attach`](Self::attach).
    status: std::sync::OnceLock<localapi::StatusFn>,
}

impl C2nLocalApi {
    /// Point this hook at the built device. Called once; a second call is ignored.
    fn attach(&self, device: &Arc<Device>) {
        let _already_attached = self.status.set(device_status_fn(Arc::downgrade(device)));
    }
}

impl ts_control::LocalApi for C2nLocalApi {
    fn serve<'a>(
        &'a self,
        method: &'a str,
        target: &'a str,
        _body: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = String> + Send + 'a>> {
        Box::pin(async move {
            let resp = match self.status.get() {
                Some(status) => localapi::route(method, target, status).await,
                None => localapi::response(
                    503,
                    "Service Unavailable",
                    "text/plain",
                    b"device unavailable",
                    &[],
                ),
            };
            String::from_utf8_lossy(&resp).into_owned()
        })
    }
}

/// A LocalAPI status backend over a [`Weak`] device handle: upgrade for just long enough to read
/// status, and report the shutdown as an error rather than keeping the device alive. Shared by the
/// loopback LocalAPI server and the c2n proxy so both serve the same status.
fn device_status_fn(weak: Weak<Device>) -> localapi::StatusFn {
    Arc::new(move || {
        let weak = weak.clone();
        Box::pin(async move {
            match weak.upgrade() {
                Some(dev) => dev
                    .status()
                    .await
                    .map(|s| {
                        let held = *dev.runtime.watch_node_key_held().borrow();
                        ipnstate::status_json(
                            &s,
                            held.map_or(dev.stored_node_key, NodeKeyHeld::held),
                            dev.runtime.in_map_poll(),
                        )
                    })
                    .map_err(|e| e.to_string()),
                None => Err("device has shut down".to_string()),
            }
        })
    })
}

/// Build the loopback runtime: start the engine SOCKS5 proxy, bind a second `127.0.0.1` listener for
/// the LocalAPI, mint a *separate* credential, and spawn the in-process LocalAPI HTTP server backed
/// by a [`Weak`] handle to `device`.
async fn build_loopback_rt(device: Arc<Device>) -> Result<LoopbackRt, Error> {
    // SOCKS5 half — the engine's own loopback (address + proxy_cred + RAII handle), unchanged.
    let (socks_address, proxy_cred, socks_handle) = device.loopback().await?;

    // LocalAPI half — a facade-owned HTTP server on its own host-loopback listener.
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(Error::Loopback)?;
    let local_api_address = listener.local_addr().map_err(Error::Loopback)?;
    let local_api_cred = gen_cred();

    // Backend: a `Weak<Device>` so the spawned server never blocks `Server::close` from reclaiming
    // the device by value. Each request upgrades it just long enough to read status.
    let status = device_status_fn(Arc::downgrade(&device));

    let task = tokio::spawn(localapi::serve(listener, local_api_cred.clone(), status));

    Ok(LoopbackRt {
        socks_address,
        proxy_cred,
        local_api_address,
        local_api_cred,
        _socks_handle: socks_handle,
        localapi_task: task.abort_handle(),
    })
}

/// Generate a 16-byte random credential rendered as 32 lowercase-hex chars (Go uses
/// `hex.EncodeToString(crand[16])`; no new dependency — reuses `rand`, like the SOCKS5 half).
fn gen_cred() -> String {
    let bytes: [u8; 16] = rand::random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Find the first occurrence of `needle` in `hay` (splits an HTTP head from its body — no dep).
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Parse an HTTP/1.x response into `(status_code, body_bytes)`. Used by [`LocalClient`].
fn parse_response(resp: &[u8]) -> Option<(u16, Vec<u8>)> {
    let head_end = find_subslice(resp, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&resp[..head_end]).ok()?;
    let status_line = head.split("\r\n").next()?;
    // "HTTP/1.1 200 OK" — the status code is the second whitespace-separated token.
    let code: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    Some((code, resp[head_end + 4..].to_vec()))
}

/// Perform an authenticated LocalAPI `GET` over plain HTTP to `127.0.0.1` (dependency-free client).
async fn localapi_client_get(
    addr: SocketAddr,
    cred: &str,
    path: &str,
) -> std::io::Result<(u16, Vec<u8>)> {
    let mut sock = TcpStream::connect(addr).await?;
    // HTTP Basic auth with an empty username (Go ignores the username; the password is the cred).
    let auth = STANDARD.encode(format!(":{cred}"));
    // Send Go's anti-DNS-rebinding header (`Sec-Tailscale: localapi`) the server now requires in
    // addition to Basic auth — a browser rebinding attack cannot set this custom header.
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Tailscale: localapi\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(req.as_bytes()).await?;
    // The server replies with `Connection: close`, so reading to EOF yields the whole response.
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).await?;
    parse_response(&resp).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed HTTP response")
    })
}

/// The in-process LocalAPI HTTP server (Go's `localapi.Handler` served on the loopback). A minimal,
/// dependency-free HTTP/1.1 server: the crate's `hyper` is HTTP/2-**client**-only, so this hand-rolls
/// request framing exactly as the SOCKS5 half hand-rolls its own protocol in `src/loopback.rs`.
///
/// **Scope (vs Go).** Unlike Go's full `localapi.Handler` (dozens of endpoints), this serves the one
/// route the facade needs — `GET /localapi/v0/status` — and returns `404` for every other
/// path/method. Every request must additionally carry Go's `Sec-Tailscale: localapi` request header
/// (anti-DNS-rebinding) on top of the Basic-auth credential, or it is rejected `403` before auth.
mod localapi {
    use super::{Duration, STANDARD, TcpListener, TcpStream, find_subslice};
    use base64::Engine as _;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::sync::Semaphore;

    /// Upper bound on the buffered HTTP request head (request line + headers). LocalAPI requests are
    /// tiny; a client that floods the head is rejected rather than buffered unbounded.
    const MAX_HEAD: usize = 8 * 1024;
    /// Deadline for reading a full request head and writing the response.
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
    /// Cap on concurrent LocalAPI connections (loopback-only, but bounded for hygiene).
    const MAX_CONCURRENT: usize = 64;
    /// Go's anti-DNS-rebinding request header. Every LocalAPI request must carry
    /// `Sec-Tailscale: localapi` in addition to the Basic-auth credential: a browser steered at the
    /// loopback listener by a rebinding attack cannot set this custom header cross-origin (it is not
    /// CORS-safelisted, so `fetch` may send it only after a preflight this server never approves), so
    /// requiring it keeps browser-driven callers out even if they learn the port and credential.
    const SEC_TAILSCALE_HEADER: &str = "Sec-Tailscale";
    /// The one accepted value of [`SEC_TAILSCALE_HEADER`] (Go compares `== "localapi"`).
    const SEC_TAILSCALE_VALUE: &str = "localapi";

    /// A cloneable, `'static` async backend for `GET /localapi/v0/status`: returns the JSON body
    /// bytes, or an error string mapped to HTTP 500. Boxed so tests can inject a mock backend
    /// without a live [`Device`](crate::Device).
    pub(super) type StatusFn = Arc<
        dyn Fn() -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>> + Send + Sync,
    >;

    /// Serve the LocalAPI on `listener` until the task is aborted (by [`super::LoopbackRt`]'s drop).
    pub(super) async fn serve(listener: TcpListener, cred: String, status: StatusFn) {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT));
        loop {
            // Back-pressure at the cap: acquire before accepting.
            let permit = match sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };
            let (sock, _peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(error = %e, "loopback LocalAPI accept failed; stopping accept loop");
                    return;
                }
            };
            let cred = cred.clone();
            let status = status.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match tokio::time::timeout(REQUEST_TIMEOUT, handle(sock, &cred, &status)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::debug!(error = %e, "loopback LocalAPI connection ended"),
                    Err(_) => tracing::debug!("loopback LocalAPI request timed out"),
                }
            });
        }
    }

    /// Serve one LocalAPI connection: read the head, authenticate, route, respond, close.
    async fn handle(mut sock: TcpStream, cred: &str, status: &StatusFn) -> std::io::Result<()> {
        // Read up to the end of the header block (CRLF CRLF), capped.
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        let head_len = loop {
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > MAX_HEAD {
                let r = response(
                    431,
                    "Request Header Fields Too Large",
                    "text/plain",
                    b"header too large",
                    &[],
                );
                sock.write_all(&r).await?;
                return Ok(());
            }
            let n = sock.read(&mut chunk).await?;
            if n == 0 {
                return Ok(()); // client closed before sending a full head
            }
            buf.extend_from_slice(&chunk[..n]);
        };

        let Some((method, target, password, sec_tailscale)) = parse_head(&buf[..head_len]) else {
            let r = response(400, "Bad Request", "text/plain", b"bad request", &[]);
            sock.write_all(&r).await?;
            return Ok(());
        };

        // Anti-DNS-rebinding gate (Go's `Sec-Tailscale: localapi`), checked *before* the credential:
        // block browser-driven (rebinding) callers even when they know the port + cred, since they
        // cannot set this custom header. See [`SEC_TAILSCALE_HEADER`].
        if sec_tailscale.as_deref() != Some(SEC_TAILSCALE_VALUE) {
            let r = response(
                403,
                "Forbidden",
                "text/plain",
                b"missing 'Sec-Tailscale: localapi' header",
                &[],
            );
            sock.write_all(&r).await?;
            return Ok(());
        }

        // Auth: the Basic-auth password must equal the cred (any username, matching Go).
        if !password.as_deref().is_some_and(|p| cred_ok(p, cred)) {
            let r = response(
                401,
                "Unauthorized",
                "text/plain",
                b"unauthorized",
                &[("WWW-Authenticate", "Basic realm=\"tailscale localapi\"")],
            );
            sock.write_all(&r).await?;
            return Ok(());
        }

        let resp = route(&method, &target, status).await;
        sock.write_all(&resp).await?;
        Ok(())
    }

    /// Route one *already authorized* LocalAPI request to its complete HTTP/1.1 response.
    ///
    /// Split out of [`handle`] because this server has two front doors onto the same routes: the
    /// loopback listener (which authorizes with the anti-DNS-rebinding header plus the Basic-auth
    /// credential before getting here) and control's c2n `/remoteapi/localapi/*` proxy (authorized
    /// by the [`Config::remote_config`](crate::Config::remote_config) pref, checked in
    /// `ts_control`'s c2n responder). Neither gate belongs to the routing, and Go likewise builds
    /// the proxied handler with no `RequiredPassword` — so the auth lives in the callers and the
    /// route table is shared.
    ///
    /// `target` is a request target, so it may carry a query string; the query is ignored, as none
    /// of the one route this facade serves reads it (Go's `localapi.Handler` also dispatches on
    /// `URL.Path` alone). `URL.Path` is decoded, so an escaped form of the path is the same route,
    /// and a bad escape gets the 400 of Go's `net/http`.
    pub(super) async fn route(method: &str, target: &str, status: &StatusFn) -> Vec<u8> {
        let path = target.split('?').next().unwrap_or(target);
        let Some(path) = ts_control::unescape_path(path) else {
            return response(400, "Bad Request", "text/plain", b"400 Bad Request", &[]);
        };
        match (method, path.as_str()) {
            ("GET", "/localapi/v0/status") => match status().await {
                Ok(body) => response(200, "OK", "application/json", &body, &[]),
                Err(_) => response(
                    500,
                    "Internal Server Error",
                    "text/plain",
                    b"status error",
                    &[],
                ),
            },
            _ => response(404, "Not Found", "text/plain", b"not found", &[]),
        }
    }

    /// Parse an HTTP request head into `(method, request_target, basic_auth_password,
    /// sec_tailscale)`. `None` when the request line is malformed. `sec_tailscale` carries the
    /// `Sec-Tailscale` request-header value (Go's anti-DNS-rebinding token), or `None` when absent.
    pub(super) fn parse_head(
        head: &[u8],
    ) -> Option<(String, String, Option<String>, Option<String>)> {
        let text = std::str::from_utf8(head).ok()?;
        let mut lines = text.split("\r\n");
        let mut request_line = lines.next()?.split(' ');
        let method = request_line.next()?.to_string();
        let target = request_line.next()?.to_string();
        request_line.next()?; // require the HTTP-version token
        let mut password = None;
        let mut sec_tailscale = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if name.eq_ignore_ascii_case("authorization") {
                password = basic_auth_password(value.trim());
            } else if name.eq_ignore_ascii_case(SEC_TAILSCALE_HEADER) {
                sec_tailscale = Some(value.trim().to_string());
            }
        }
        Some((method, target, password, sec_tailscale))
    }

    /// Decode `Basic <base64(user:pass)>` into the password (Go ignores the username). `None` if the
    /// header is not Basic auth or is malformed.
    pub(super) fn basic_auth_password(value: &str) -> Option<String> {
        // The auth scheme is case-insensitive (RFC 7617; Go's `r.BasicAuth` uses `EqualFold`), so
        // `Basic`/`basic`/`BASIC`/… all authenticate.
        let (scheme, b64) = value.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = STANDARD.decode(b64.trim()).ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        // "user:pass" — the username (before the first colon) is ignored; a header with no colon at
        // all is malformed Basic auth and yields no password (→ 401).
        decoded
            .split_once(':')
            .map(|(_user, pass)| pass.to_string())
    }

    /// Constant-time credential comparison (don't leak the cred via early-exit timing).
    pub(super) fn cred_ok(provided: &str, expected: &str) -> bool {
        let (a, b) = (provided.as_bytes(), expected.as_bytes());
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    /// Build a complete HTTP/1.1 response with `Connection: close`.
    pub(super) fn response(
        code: u16,
        reason: &str,
        content_type: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
    ) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in extra_headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- the `network` string parser (`"tcp"`/`"udp"` + family suffix) ---

    #[test]
    fn parse_network_accepts_the_tsnet_set() {
        // Exactly Go's net.Listen/net.ListenPacket set — and the engine's own Device::dial set.
        assert_eq!(
            parse_network("tcp").unwrap(),
            Network {
                transport: Transport::Tcp,
                family: Family::Any
            }
        );
        assert_eq!(parse_network("tcp4").unwrap().family, Family::V4);
        assert_eq!(parse_network("tcp6").unwrap().family, Family::V6);
        assert_eq!(parse_network("udp").unwrap().transport, Transport::Udp);
        assert_eq!(parse_network("udp4").unwrap().family, Family::V4);
        assert_eq!(parse_network("udp6").unwrap().family, Family::V6);
    }

    #[test]
    fn parse_network_rejects_unknown_strings() {
        // Unknown transports, bad suffixes, the empty string, wrong case, and stray whitespace all
        // fail as the typed InvalidNetwork (never a silent default).
        for n in ["", "tcp5", "sctp", "unix", "TCP", "udp7", "ip", "tcp ", "0"] {
            assert!(
                matches!(parse_network(n), Err(Error::InvalidNetwork { network }) if network == n),
                "network {n:?} must be rejected as InvalidNetwork carrying the offending value"
            );
        }
    }

    // --- the listen-address parser (`":80"` ⇒ family wildcard, or a full `ip:port`) ---

    #[test]
    fn parse_colon_port_is_family_aware_wildcard() {
        // A bare ":port" binds the wildcard host of the network's family.
        let v4 = parse_listen_addr(":8080", Family::Any).unwrap();
        assert!(v4.ip().is_unspecified() && v4.is_ipv4());
        assert_eq!(v4.port(), 8080);
        assert!(parse_listen_addr(":80", Family::V4).unwrap().is_ipv4());

        // ...and `tcp6`/`udp6` bind the v6 wildcard `[::]` (Go `net.Listen("tcp6", ":80")`).
        let v6 = parse_listen_addr(":80", Family::V6).unwrap();
        assert!(v6.ip().is_unspecified() && v6.is_ipv6());
        assert_eq!(v6.port(), 80);
    }

    #[test]
    fn parse_full_addr_is_used_verbatim() {
        let sa = parse_listen_addr("100.64.0.1:443", Family::Any).unwrap();
        assert_eq!(sa.port(), 443);
        assert_eq!(sa.ip().to_string(), "100.64.0.1");
    }

    #[test]
    fn parse_bad_addr_is_typed_error() {
        let err = parse_listen_addr("not-an-addr", Family::Any).unwrap_err();
        assert!(matches!(err, Error::InvalidAddr { .. }));
    }

    #[test]
    fn parse_listen_addr_enforces_the_pinned_family_on_explicit_hosts() {
        // A `tcp4`/`tcp6` network pins the family: an explicit host literal of the *other* family is
        // rejected, exactly as Go `net.Listen("tcp4", "[::1]:80")` errors (this is the case a bare
        // ":port" — filled with the matching wildcard — never reaches).
        assert!(
            matches!(
                parse_listen_addr("[::1]:80", Family::V4),
                Err(Error::AddrFamilyMismatch { want: "IPv4", ref addr }) if addr == "[::1]:80"
            ),
            "a v6 literal under tcp4 must be AddrFamilyMismatch(IPv4)"
        );
        assert!(
            matches!(
                parse_listen_addr("127.0.0.1:80", Family::V6),
                Err(Error::AddrFamilyMismatch { want: "IPv6", .. })
            ),
            "a v4 literal under tcp6 must be AddrFamilyMismatch(IPv6)"
        );
        // The matching family passes through unchanged...
        assert!(matches!(
            parse_listen_addr("[::1]:80", Family::V6),
            Ok(SocketAddr::V6(_))
        ));
        assert!(matches!(
            parse_listen_addr("127.0.0.1:80", Family::V4),
            Ok(SocketAddr::V4(_))
        ));
        // ...and the family-agnostic bare `tcp`/`udp` (Any) follows the address, accepting either.
        assert!(
            parse_listen_addr("[::1]:80", Family::Any)
                .unwrap()
                .is_ipv6()
        );
        assert!(
            parse_listen_addr("127.0.0.1:80", Family::Any)
                .unwrap()
                .is_ipv4()
        );
    }

    #[test]
    fn normalize_listen_addr_only_fills_a_bare_port() {
        // A bare ":port" is filled with the family wildcard; an explicit host is left untouched
        // (including a name, which the engine's ListenPacket then rejects — the facade doesn't
        // pre-judge it).
        assert_eq!(normalize_listen_addr(":0", Family::Any), "0.0.0.0:0");
        assert_eq!(normalize_listen_addr(":0", Family::V4), "0.0.0.0:0");
        assert_eq!(normalize_listen_addr(":0", Family::V6), "[::]:0");
        assert_eq!(normalize_listen_addr("0.0.0.0:0", Family::V4), "0.0.0.0:0");
        assert_eq!(normalize_listen_addr("[::]:53", Family::V6), "[::]:53");
        assert_eq!(normalize_listen_addr("host:53", Family::Any), "host:53");
    }

    // --- the parser is *wired into* listen()/listen_packet(): a wrong-transport or unknown network,
    //     and a bad address, are rejected up front — before the lazy Device::new / any network I/O,
    //     which is what makes these hermetic (they never reach `started()`). ---

    #[tokio::test]
    async fn listen_rejects_a_non_tcp_network_before_starting() {
        let s = Server::new();
        assert!(matches!(
            s.listen("udp", ":80").await,
            Err(Error::InvalidNetwork { network }) if network == "udp"
        ));
        assert!(matches!(
            s.listen("sctp", ":80").await,
            Err(Error::InvalidNetwork { .. })
        ));
    }

    #[tokio::test]
    async fn listen_reports_a_bad_addr_before_starting() {
        let s = Server::new();
        assert!(matches!(
            s.listen("tcp", "not-an-addr").await,
            Err(Error::InvalidAddr { .. })
        ));
    }

    #[tokio::test]
    async fn listen_rejects_a_family_mismatched_explicit_host_before_starting() {
        // `listen("tcp4", "[::1]:80")` must fail like Go `net.Listen` — enforced at the facade
        // boundary, before the lazy `Device::new` / any network I/O (hermetic: never reaches
        // `started()`). This is the family check for an *explicit* host literal, not just ":port".
        let s = Server::new();
        assert!(matches!(
            s.listen("tcp4", "[::1]:80").await,
            Err(Error::AddrFamilyMismatch { want: "IPv4", .. })
        ));
        assert!(matches!(
            s.listen("tcp6", "127.0.0.1:80").await,
            Err(Error::AddrFamilyMismatch { want: "IPv6", .. })
        ));
    }

    #[tokio::test]
    async fn listen_packet_rejects_a_non_udp_network_before_starting() {
        let s = Server::new();
        assert!(matches!(
            s.listen_packet("tcp", "0.0.0.0:0").await,
            Err(Error::InvalidNetwork { network }) if network == "tcp"
        ));
        assert!(matches!(
            s.listen_packet("nope", "0.0.0.0:0").await,
            Err(Error::InvalidNetwork { .. })
        ));
    }

    // --- listen_tls()/cert_pair(): the serve config / cert name is validated at the facade boundary,
    //     so a non-tailnet name or a zero port is the typed CertError rejected up front — before the
    //     lazy Device::new / any cert issuance / any network I/O (hermetic: never reaches `started()`).
    //     This holds with or without the `acme` feature; real ACME issuance needs a live SaaS tailnet
    //     and is out of scope for a unit test. ---

    #[tokio::test]
    async fn listen_tls_rejects_a_non_tailnet_name_before_starting() {
        let s = Server::new();
        let cfg = ts_control::ServeConfig {
            name: "example.com".into(), // not a `*.ts.net` tailnet name (anti-leak)
            port: 443,
            target: ts_control::ServeTarget::Accept,
        };
        assert!(matches!(
            s.listen_tls(&cfg).await,
            Err(ts_control::CertError::NotTailnetName(n)) if n == "example.com"
        ));
    }

    #[tokio::test]
    async fn listen_tls_rejects_a_zero_port_before_starting() {
        let s = Server::new();
        let cfg = ts_control::ServeConfig {
            name: "host.tailnet.ts.net".into(), // a valid tailnet name...
            port: 0, // ...but port 0 is rejected by ServeConfig::validate
            target: ts_control::ServeTarget::Accept,
        };
        assert!(matches!(
            s.listen_tls(&cfg).await,
            Err(ts_control::CertError::Acme(_))
        ));
    }

    #[test]
    fn start_failure_maps_to_a_typed_cert_io_error() {
        // A lazy-start failure on the cert path is surfaced (not swallowed) as CertError::Io carrying
        // the underlying reason — exercised directly on the mapper, since a real start needs a live
        // tailnet. This is why listen_tls/cert_pair keep the typed CertError rather than the unified
        // lifecycle Error (design doc §7).
        let e = start_failed_cert(Error::Store(std::io::Error::other("boom")));
        assert!(matches!(e, ts_control::CertError::Io(_)));
        let msg = e.to_string();
        assert!(msg.contains("server failed to start"), "got {msg:?}");
        assert!(
            msg.contains("boom"),
            "underlying reason must be preserved, got {msg:?}"
        );
    }

    #[cfg(feature = "acme")]
    #[tokio::test]
    async fn cert_pair_rejects_a_non_tailnet_name_before_starting() {
        // The `acme`-gated PEM-pair path applies the same anti-leak name check at the facade boundary,
        // before the device is started. (Compiled + linted under `--features "tsnet acme"`.)
        let s = Server::new();
        assert!(matches!(
            s.cert_pair("example.com", None).await,
            Err(ts_control::CertError::NotTailnetName(n)) if n == "example.com"
        ));
    }

    #[test]
    fn server_default_is_go_shaped() {
        // Go's zero-value Server is not ephemeral and has no explicit Dir or Store.
        let s = Server::new();
        assert!(!s.ephemeral);
        assert!(s.dir.is_none());
        assert!(s.store.is_none());
        assert!(s.hostname.is_none());
    }

    fn env_of(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }

    #[test]
    fn a_persistent_server_defaults_to_the_go_state_dir() {
        let env = env_of(&[
            ("HOME", "/home/u"),
            ("AppData", r"C:\Users\u\AppData\Roaming"),
        ]);
        let config = if cfg!(windows) {
            PathBuf::from(r"C:\Users\u\AppData\Roaming")
        } else if cfg!(any(target_os = "macos", target_os = "ios")) {
            PathBuf::from("/home/u/Library/Application Support")
        } else {
            PathBuf::from("/home/u/.config")
        };
        let prog = default_prog_name().unwrap_or_default();
        assert_eq!(
            Server::new().state_root(&env).unwrap(),
            Some(config.join(format!("tsnet-{prog}")))
        );
    }

    /// The certificates are in the default state directory too. The home directory here is a scratch folder.
    #[tokio::test]
    async fn the_default_state_dir_has_the_certificates() {
        let home = scratch_dir("default-certs");
        std::fs::create_dir_all(&home).unwrap();
        let path = home.to_str().unwrap();
        let vars = [("HOME", path), ("AppData", path)];
        let env = env_of(&vars);
        let srv = Server::new();
        let root = srv.state_root(&env).unwrap().unwrap();
        assert!(root.starts_with(&home), "{root:?}");
        crate::state_file::mk_state_dir(&root).unwrap();
        let dest = srv.key_dest_in(Some(&root)).unwrap();
        let built = srv.build_config_at_with_env(dest, Some(&root), &env).await;
        assert_eq!(built.unwrap().0.cert_dir, Some(root.join(CERT_DIR)));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn explicit_state_ephemeral_nodes_and_stores_skip_the_default_dir() {
        let env = env_of(&[("HOME", "/home/u"), ("AppData", r"C:\x")]);
        let mut srv = Server::new();
        srv.dir = Some(PathBuf::from("/srv/state"));
        assert_eq!(
            srv.state_root(&env).unwrap(),
            Some(PathBuf::from("/srv/state"))
        );

        let mut srv = Server::new();
        srv.ephemeral = true;
        assert_eq!(srv.state_root(&env).unwrap(), None);

        let mut srv = Server::new();
        srv.store = Some(Arc::new(MemStore::default()));
        assert_eq!(srv.state_root(&env).unwrap(), None);
    }

    #[test]
    fn no_user_config_dir_fails_like_go() {
        let err = Server::new().state_root(&env_of(&[])).unwrap_err();
        assert!(matches!(err, Error::Store(e) if e.kind() == std::io::ErrorKind::NotFound));
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
    #[test]
    fn xdg_config_home_wins_only_when_absolute() {
        let prog = default_prog_name().unwrap_or_default();
        let env = env_of(&[("XDG_CONFIG_HOME", "/xdg"), ("HOME", "/home/u")]);
        assert_eq!(
            Server::new().state_root(&env).unwrap(),
            Some(PathBuf::from(format!("/xdg/tsnet-{prog}")))
        );
        // Go: "path in $XDG_CONFIG_HOME is relative" is an error, not a fallback to $HOME.
        let env = env_of(&[("XDG_CONFIG_HOME", "rel"), ("HOME", "/home/u")]);
        assert!(Server::new().state_root(&env).is_err());
    }

    #[test]
    fn mem_store_round_trips() {
        let store = MemStore::default();
        assert!(store.read_state(STATE_KEY).unwrap().is_none());
        store.write_state(STATE_KEY, b"blob").unwrap();
        assert_eq!(
            store.read_state(STATE_KEY).unwrap().as_deref(),
            Some(&b"blob"[..])
        );
    }

    // --- TSNET_FORCE_LOGIN ---

    use crate::{DeviceState, LoginError, LoginEvent};

    type Progress = watch::Sender<Option<LoginEvent>>;

    /// Run [`force_login`] from `state`. `answers` are the errors `start` gives before it succeeds.
    /// Returns the device state, the submitted logins and what the task reports.
    fn forced(
        state: DeviceState,
        answers: Vec<LoginError>,
    ) -> (
        watch::Sender<DeviceState>,
        tokio::sync::mpsc::UnboundedReceiver<Progress>,
        ForcedLogin,
    ) {
        let (device, rx) = watch::channel(state);
        let (submitted, logins) = tokio::sync::mpsc::unbounded_channel();
        let answers = std::sync::Mutex::new(answers.into_iter());
        let start = async move || match answers.lock().unwrap().next() {
            Some(error) => Err(error),
            None => {
                let (tx, rx) = watch::channel(None);
                submitted.send(tx).unwrap();
                Ok(rx)
            }
        };
        let (tx, state) = watch::channel(ForcedLoginState::Pending);
        let task = tokio::spawn(force_login(rx, start, tx));
        (device, logins, ForcedLogin { task, state })
    }

    fn login_url() -> url::Url {
        "https://login.example.com/a/1".parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_forced_login_waits_for_start_up_then_reports_its_url_and_success() {
        let (device, mut logins, login) = forced(DeviceState::Connecting, vec![]);
        let mut srv = Server::new();
        srv.forced_login = std::sync::Mutex::new(Some(login));
        assert!(
            tokio::time::timeout(Duration::from_secs(60), logins.recv())
                .await
                .is_err(),
            "no login before the device has registered"
        );
        device.send_replace(DeviceState::Running);
        let login = logins.recv().await.expect("a login once the device is up");
        login.send_replace(Some(LoginEvent::Url(login_url())));
        // A person has to act, on every call until they have.
        for _ in 0..2 {
            assert!(matches!(
                srv.forced_login_result().await,
                Err(Error::Registration(RegistrationError::NeedsLogin(u))) if u == login_url()
            ));
        }
        login.send_replace(Some(LoginEvent::Succeeded));
        drop(login);
        assert!(logins.recv().await.is_none(), "one login only");
        assert!(srv.forced_login_result().await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_forced_login_is_not_repeated_when_start_up_is_the_login() {
        for state in [
            DeviceState::NeedsLogin(login_url()),
            DeviceState::NeedsMachineAuth,
            DeviceState::Reauthenticating,
            DeviceState::Failed(RegistrationError::AuthRejected("bad key".into())),
        ] {
            let (device, mut logins, login) = forced(state, vec![]);
            login.task.await.unwrap();
            device.send_replace(DeviceState::Running);
            assert!(logins.recv().await.is_none());
            assert!(matches!(*login.state.borrow(), ForcedLoginState::Done));
        }
    }

    /// A start without a network, or with an HTTP error from control, is not a login: the login still
    /// comes once control answers. Until then `Server::up` goes on waiting, as it does without a
    /// forced login.
    #[tokio::test(start_paused = true)]
    async fn a_forced_login_survives_a_start_without_an_answer() {
        for reason in [
            RegistrationError::NetworkUnreachable,
            RegistrationError::Control("HTTP status 500".into()),
        ] {
            let (device, mut logins, login) = forced(DeviceState::Failed(reason.clone()), vec![]);
            let mut srv = Server::new();
            srv.forced_login = std::sync::Mutex::new(Some(login));
            for _ in 0..2 {
                let early =
                    tokio::time::timeout(Duration::from_secs(60), srv.forced_login_result()).await;
                assert!(early.is_err(), "{reason:?} is not an answer to the login");
            }
            assert!(
                logins.try_recv().is_err(),
                "no login before control answers"
            );
            device.send_replace(DeviceState::Running);
            let login = logins.recv().await.expect("a login once the device is up");
            login.send_replace(Some(LoginEvent::Succeeded));
            srv.forced_login_result().await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_forced_login_logs_in_a_node_whose_key_control_no_longer_takes() {
        for state in [DeviceState::Expired, DeviceState::NodeRemoved] {
            let (_device, mut logins, _login) =
                forced(state, vec![LoginError::Starting, LoginError::Busy]);
            assert!(logins.recv().await.is_some());
        }
    }

    /// The login of a node with an expired key succeeds before the netmap for its new key arrives.
    /// Until then the device still reports the old key, which `Server::up` must not return.
    #[tokio::test(start_paused = true)]
    async fn a_forced_login_is_done_once_the_old_key_is_forgotten() {
        for state in [DeviceState::Expired, DeviceState::NodeRemoved] {
            let (device, mut logins, login) = forced(state, vec![]);
            let mut srv = Server::new();
            srv.forced_login = std::sync::Mutex::new(Some(login));
            let login = logins.recv().await.unwrap();
            login.send_replace(Some(LoginEvent::Succeeded));
            let early =
                tokio::time::timeout(Duration::from_secs(60), srv.forced_login_result()).await;
            assert!(early.is_err(), "done with the old key: {early:?}");
            device.send_replace(DeviceState::Running);
            srv.forced_login_result().await.unwrap();
        }
    }

    /// The URL lets its visitor claim the node, so it never reaches the diagnostic log.
    #[test]
    fn a_forced_login_does_not_log_its_url() {
        #[derive(Clone, Default)]
        struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        // One thread, so the task logs to this subscriber.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (_device, mut logins, mut login) = forced(DeviceState::Running, vec![]);
            let submitted = logins.recv().await.unwrap();
            submitted.send_replace(Some(LoginEvent::Url(login_url())));
            login
                .state
                .wait_for(|s| matches!(s, ForcedLoginState::Url(_)))
                .await
                .unwrap();
        });
        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("waits for a person"), "{log}");
        assert!(!log.contains("login.example.com"), "{log}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_forced_login_is_reported_once() {
        let (_device, mut logins, login) = forced(DeviceState::Running, vec![]);
        let mut srv = Server::new();
        srv.forced_login = std::sync::Mutex::new(Some(login));
        let login = logins.recv().await.unwrap();
        login.send_replace(Some(LoginEvent::Rejected("spent key".into())));
        assert!(matches!(
            srv.forced_login_result().await,
            Err(Error::Registration(RegistrationError::AuthRejected(r))) if r == "spent key"
        ));
        assert!(srv.forced_login_result().await.is_ok());

        let (_device, _logins, login) =
            forced(DeviceState::Running, vec![LoginError::TailnetLocked]);
        srv.forced_login = std::sync::Mutex::new(Some(login));
        assert!(matches!(
            srv.forced_login_result().await,
            Err(Error::ForceLogin(LoginError::TailnetLocked))
        ));
        assert!(srv.forced_login_result().await.is_ok());
    }

    #[test]
    fn env_bool_reads_go_booleans() {
        let read = |value: Option<&str>| env_bool("X", |_| value.map(str::to_owned));
        for yes in ["1", "t", "T", "TRUE", "true", "True"] {
            assert!(read(Some(yes)).unwrap(), "{yes}");
        }
        for no in ["", "0", "f", "F", "FALSE", "false", "False"] {
            assert!(!read(Some(no)).unwrap(), "{no}");
        }
        assert!(!read(None).unwrap());
        assert!(matches!(
            read(Some("yes")),
            Err(Error::InvalidEnv { name: "X", value }) if value == "yes"
        ));
    }

    #[test]
    fn funnel_options_map_to_engine() {
        let engine: ts_control::FunnelOptions = FunnelOptions::funnel_only().into();
        assert!(engine.funnel_only);
    }

    #[test]
    fn funnel_options_default_maps_to_non_funnel_only() {
        // The zero-value options serve both public Funnel and tailnet-internal ingress (Go's default
        // when neither `FunnelOnly()` nor a TLS override is passed).
        let engine: ts_control::FunnelOptions = FunnelOptions::default().into();
        assert!(!engine.funnel_only);
    }

    // --- listen_funnel / listen_service: the wrapper's lifecycle-vs-typed error split ---
    //
    // A *successful* funnel/service listen needs a live tailnet + Funnel-enabled ACL (kept in
    // integration/e2e). The hermetic, unit-testable contribution of the facade is the error split:
    // the wrapper must lazily start the node first, and a start failure must surface as a lifecycle
    // `Start` error carrying the real cause — never collapsed into the engine's access/bind error.
    // These lock that contract using the same no-network idiom as the dial/start tests: a bad
    // `control_url` fails fast at config build (`InvalidControlUrl`) before any I/O.

    /// A `ServeConfig` whose contents are irrelevant here: the lazy start fails before it is ever
    /// read. Valid-shaped so the call type-checks (`Accept` = hand the stream back, like `ListenTLS`).
    pub(super) fn dummy_serve_config() -> crate::ServeConfig {
        crate::ServeConfig {
            name: "node.example.ts.net".into(),
            port: 443,
            target: crate::ServeTarget::Accept,
        }
    }

    #[tokio::test]
    async fn register_fallback_tcp_handler_fails_fast_on_bad_config() {
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        let err = s
            .register_fallback_tcp_handler(|_src, _dst| (None, false))
            .await
            .err()
            .expect("bad control_url must fail lazy start");
        assert!(matches!(err, Error::InvalidControlUrl(_)), "{err:?}");
    }

    #[tokio::test]
    async fn capture_pcap_fails_fast_on_bad_config() {
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        let err = s
            .capture_pcap(Vec::new())
            .await
            .expect_err("bad control_url must fail lazy start");
        assert!(matches!(err, Error::InvalidControlUrl(_)), "{err:?}");
    }

    #[tokio::test]
    async fn stop_capture_on_never_started_server_is_noop() {
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        s.stop_capture()
            .await
            .expect("stop_capture on a never-started server must be an idempotent no-op");
    }

    #[tokio::test]
    async fn listen_funnel_reports_a_start_failure_not_a_funnel_denial() {
        // Regression for the skeleton's lossy `.map_err(|_| FunnelError::NotAllowed)`: a node that
        // never registered must NOT be reported as lacking the "funnel"/"https" attributes. It must
        // surface as `ListenFunnelError::Start` carrying the real `InvalidControlUrl` cause.
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        let cfg = dummy_serve_config();
        // Bind by-ref so the Display/source asserts can touch the error without needing the Ok type
        // (`FunnelAcceptedReceiver`) to be `Debug`.
        let res = s.listen_funnel(&cfg, FunnelOptions::default()).await;
        match &res {
            Err(e @ ListenFunnelError::Start(Error::InvalidControlUrl(_))) => {
                // Non-lossy: the wrapper's message embeds the real cause and its source() chains to it.
                assert!(
                    e.to_string().contains("invalid control URL"),
                    "start error dropped its underlying cause from Display: {e}"
                );
                assert!(
                    std::error::Error::source(e).is_some(),
                    "start error must expose the underlying Error as its source"
                );
            }
            Err(ListenFunnelError::Start(e)) => panic!("start failed with the wrong cause: {e:?}"),
            Err(ListenFunnelError::Funnel(f)) => {
                panic!("a startup failure was misdiagnosed as a Funnel error: {f:?}")
            }
            Ok(_) => panic!("a bad control_url must not yield a live funnel listener"),
        }
    }

    #[tokio::test]
    async fn listen_service_reports_a_start_failure_not_a_bind_error() {
        // Regression sibling for the skeleton's `ServiceError::Listen("server failed to start: …")`:
        // a lazy-start failure must be a lifecycle `Start` error, not the engine's *bind* failure.
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        let res = s
            .listen_service("svc:web", ServiceMode::Tcp { port: 80 })
            .await;
        match &res {
            Err(e @ ListenServiceError::Start(Error::InvalidControlUrl(_))) => {
                assert!(
                    e.to_string().contains("invalid control URL"),
                    "start error dropped its underlying cause from Display: {e}"
                );
                assert!(
                    std::error::Error::source(e).is_some(),
                    "start error must expose the underlying Error as its source"
                );
            }
            Err(ListenServiceError::Start(e)) => panic!("start failed with the wrong cause: {e:?}"),
            Err(ListenServiceError::Service(se)) => {
                panic!("a startup failure was misdiagnosed as a ServiceError: {se:?}")
            }
            Ok(_) => panic!("a bad control_url must not yield a live service listener"),
        }
    }

    #[test]
    fn listen_funnel_error_carries_the_engine_funnel_error_unchanged() {
        // The fix adds a `Start` path WITHOUT swallowing the engine's typed error: a genuine access
        // denial still arrives fully typed via the `Funnel` variant (the `?`/`From` passthrough).
        let e: ListenFunnelError = ts_control::FunnelError::PortNotAllowed(8443).into();
        assert!(
            matches!(
                e,
                ListenFunnelError::Funnel(ts_control::FunnelError::PortNotAllowed(8443))
            ),
            "engine FunnelError must pass through as ListenFunnelError::Funnel, unchanged"
        );
    }

    #[test]
    fn listen_service_error_carries_the_engine_service_error_unchanged() {
        let e: ListenServiceError = ServiceError::UntaggedHost.into();
        assert!(
            matches!(e, ListenServiceError::Service(ServiceError::UntaggedHost)),
            "engine ServiceError must pass through as ListenServiceError::Service, unchanged"
        );
    }

    /// The ID goes to control as a requirement; an empty one, as Go's zero value, is none.
    #[tokio::test]
    async fn a_required_tailnet_goes_into_the_config() {
        let id = |id: &str| Some(StableTailnetId(id.to_owned()));
        for (tailnet, want) in [
            (None, None),
            (id(""), None),
            (id("tn1"), Some("required:tn1")),
        ] {
            let mut srv = Server::new();
            srv.ephemeral = true;
            srv.tailnet = tailnet;
            assert_eq!(srv.build_config().await.unwrap().tailnet.as_deref(), want);
        }
    }

    /// Go `TestCheckTailnet`: the wrong tailnet and an unknown one are both errors.
    #[test]
    fn only_the_required_tailnet_will_do() {
        let id = |id: &str| StableTailnetId(id.to_owned());
        assert!(in_tailnet(Some(id("tn1")), &id("tn1")).is_ok());
        let error = |got| in_tailnet(got, &id("tn1")).unwrap_err().to_string();
        assert_eq!(
            error(Some(id("tn2"))),
            r#"node is in tailnet "tn2"; want tailnet "tn1""#
        );
        assert_eq!(
            error(None),
            r#"control server did not report a tailnet ID; want tailnet "tn1""#
        );
    }

    #[test]
    fn documented_construction_idiom_compiles() {
        // Mirrors docs/TSNET_FACADE_DESIGN.md §13: `Server::new()` + per-field assignment on the
        // public fields (the private lazy-state fields do not block this), plus the `configure`
        // escape hatch and a custom `store`. If this compiles, the documented idiom is valid.
        let mut srv = Server::new();
        srv.hostname = Some("web".into());
        srv.auth_key = Some("tskey-xxxx".into());
        srv.dir = Some("/var/lib/web".into());
        srv.ephemeral = false;
        srv.advertise_tags = vec!["tag:web".into()];
        srv.port = Some(41641);
        srv.configure(|c| c.accept_routes = true);
        srv.store = Some(Arc::new(MemStore::default()));
        assert_eq!(srv.hostname.as_deref(), Some("web"));
        assert!(!srv.ephemeral);
        assert!(srv.store.is_some());
        assert!(srv.configure.is_some());
    }

    // Compile-time assertion: a shared server must be usable across tasks (Arc<Server> + Send/Sync),
    // which requires the wrapped Device to be Send + Sync.
    fn _assert_send_sync<T: Send + Sync>() {}
    #[allow(dead_code)]
    fn _server_is_send_sync() {
        _assert_send_sync::<Server>();
    }

    // -----------------------------------------------------------------------------------------
    // Config surface: the Go-named `Server` fields → `Config` mapping (docs/TSNET_FACADE_DESIGN.md
    // §5) and the `Dir`/`Store` state-root shim over `Config::key_state` (§8). These exercise the
    // private async `build_config` directly (same-module access), so the field translation and the
    // identity round-trip are *asserted*, not merely compiled.
    // -----------------------------------------------------------------------------------------

    /// A unique, empty scratch dir for an on-disk state test. The facade adds **no** `tempfile`
    /// dependency (the zero-new-dep constraint), so this rolls its own: namespaced by pid + a
    /// per-test label (concurrent test binaries never collide) and wiped up front so a stale run
    /// can't mask a bug.
    fn scratch_dir(label: &str) -> PathBuf {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("tsnet-rs-test-{pid}-{label}"));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    #[tokio::test]
    async fn build_config_maps_every_go_field_onto_config() {
        // Every Go-parity field set to a non-default; assert build_config copies each onto the
        // matching Config field — the §5 mapping table, row by row.
        let mut srv = Server::new();
        srv.hostname = Some("web".into());
        srv.auth_key = Some("tskey-auth-xxxx".into());
        srv.control_url = Some("https://control.example.com".into());
        srv.ephemeral = false;
        srv.advertise_tags = vec!["tag:web".into(), "tag:prod".into()];
        srv.port = Some(41641);
        srv.run_web_client = true;
        srv.client_id = Some("cid".into());
        srv.client_secret = Some("csecret".into());
        srv.id_token = Some("idtok".into());
        srv.audience = Some("aud".into());

        let cfg = srv.build_config().await.unwrap();

        assert_eq!(cfg.requested_hostname.as_deref(), Some("web"));
        assert_eq!(cfg.auth_key.as_deref(), Some("tskey-auth-xxxx"));
        assert_eq!(cfg.control_server_url.scheme(), "https");
        assert_eq!(
            cfg.control_server_url.host_str(),
            Some("control.example.com")
        );
        assert_eq!(
            cfg.requested_tags,
            vec!["tag:web".to_string(), "tag:prod".to_string()]
        );
        assert_eq!(cfg.wireguard_listen_port, Some(41641));
        assert!(cfg.run_web_client);
        assert_eq!(cfg.client_id.as_deref(), Some("cid"));
        assert_eq!(cfg.client_secret.as_deref(), Some("csecret"));
        assert_eq!(cfg.id_token.as_deref(), Some("idtok"));
        assert_eq!(cfg.audience.as_deref(), Some("aud"));
        // Tun unset ⇒ the default userspace netstack transport is preserved.
        assert_eq!(cfg.transport_mode, crate::TransportMode::Netstack);
    }

    #[tokio::test]
    async fn build_config_maps_go_zero_value_defaults() {
        // The complement of `build_config_maps_every_go_field_onto_config`: a Go zero-value `Server`
        // (no fields set) must map to the matching `Config` *defaults* — the None/empty passthrough
        // direction of the §5 table — never a stale or invented value. (`ephemeral` has its own
        // Go-parity override, asserted separately in `build_config_forces_go_default_ephemeral`.)
        let cfg = Server::new().build_config_with_env(|_| None).await.unwrap();
        assert_eq!(
            cfg.requested_hostname.as_deref(),
            default_prog_name().as_deref(),
            "unset hostname defaults to program name (Go tsnet/tsnet.go:844-872)"
        );
        assert!(cfg.requested_tags.is_empty(), "no advertise_tags ⇒ empty");
        assert!(cfg.wireguard_listen_port.is_none(), "unset port ⇒ None");
        assert!(!cfg.run_web_client, "run_web_client defaults off");
        assert!(cfg.auth_key.is_none(), "unset auth_key ⇒ None");
        assert!(
            cfg.client_id.is_none() && cfg.client_secret.is_none(),
            "unset OAuth/WIF client fields ⇒ None"
        );
        assert!(
            cfg.id_token.is_none() && cfg.audience.is_none(),
            "unset id_token/audience ⇒ None"
        );
        // No `tun` requested ⇒ the default userspace netstack transport.
        assert_eq!(cfg.transport_mode, crate::TransportMode::Netstack);
    }

    #[tokio::test]
    async fn build_config_defaults_empty_hostname_to_program_name() {
        let exe = std::env::current_exe().unwrap();
        let expected = exe
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap()
            .to_lowercase();
        let expected = expected.strip_suffix(".exe").unwrap_or(&expected);

        let cfg = Server::new().build_config().await.unwrap();
        assert_eq!(
            cfg.requested_hostname.as_deref(),
            Some(expected),
            "unset hostname must default to program name (Go tsnet/tsnet.go:844-872)"
        );

        let mut empty = Server::new();
        empty.hostname = Some(String::new());
        let cfg = empty.build_config().await.unwrap();
        assert_eq!(
            cfg.requested_hostname.as_deref(),
            Some(expected),
            "empty hostname must also default to program name"
        );
    }

    #[test]
    fn prog_name_from_exe_lowercases_and_strips_exe_suffix() {
        let prog = |p: &str| prog_name_from_exe(std::path::Path::new(p));
        assert_eq!(prog("/usr/local/bin/MyApp").as_deref(), Some("myapp"));
        // Go lowercases first, then trims, so an upper-case `.EXE` goes too.
        assert_eq!(prog("/opt/MyService.EXE").as_deref(), Some("myservice"));
        assert_eq!(prog("/opt/tool.exe").as_deref(), Some("tool"));
        // Only one trailing `.exe` goes, and only at the end (Go `strings.TrimSuffix`).
        assert_eq!(prog("/opt/a.exe.exe").as_deref(), Some("a.exe"));
        assert_eq!(prog("/opt/exe.sh").as_deref(), Some("exe.sh"));
        // Go sends the name as is: no client-side sanitizing.
        assert_eq!(prog("/opt/my_tool-1.2").as_deref(), Some("my_tool-1.2"));
        // Nothing left: no hostname, so the engine uses the OS hostname as Go's backend does.
        assert_eq!(prog("/opt/.exe"), None);
        assert_eq!(prog(""), None);
    }

    #[tokio::test]
    async fn build_config_forces_go_default_ephemeral() {
        // Go's zero-value Server is a *persistent* node, yet a bare Config::default() is ephemeral.
        // build_config must force Go's default by always writing config.ephemeral = self.ephemeral.
        assert!(
            Config::default().ephemeral,
            "precondition: a bare Config defaults to ephemeral=true"
        );
        let cfg = Server::new().build_config_with_env(|_| None).await.unwrap();
        assert!(
            !cfg.ephemeral,
            "a default tsnet::Server maps to a non-ephemeral Config (Go parity)"
        );

        // …and an explicit opt-in is honored.
        let mut srv = Server::new();
        srv.ephemeral = true;
        assert!(srv.build_config_with_env(|_| None).await.unwrap().ephemeral);
    }

    #[tokio::test]
    async fn build_config_none_control_url_keeps_engine_default() {
        let cfg = Server::new().build_config_with_env(|_| None).await.unwrap();
        assert_eq!(cfg.control_server_url, Config::default().control_server_url);
    }

    #[tokio::test]
    async fn empty_server_auth_key_passes_resolved_env_key_to_device_boundary() {
        let mut srv = Server::new();
        srv.auth_key = Some(String::new());
        let cfg = srv
            .build_config_with_env(|k| (k == "TS_AUTHKEY").then(|| "tskey-from-env".to_owned()))
            .await
            .unwrap();
        // `build_and_start` passes `device_auth_key()` to `Device::new`, which lets an explicit
        // argument win over `config.auth_key`. Registration must get the resolved env key, not the
        // raw `Server.auth_key` (`Some("")`).
        assert_eq!(
            crate::effective_device_auth_key(&cfg, srv.device_auth_key()).as_deref(),
            Some("tskey-from-env")
        );
        assert_eq!(
            crate::effective_device_auth_key(&cfg, srv.auth_key.clone()).as_deref(),
            Some("")
        );
    }

    #[test]
    fn build_config_reads_go_env_fallbacks() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "tsnet::tests::build_config_reads_go_env_fallbacks_child",
                "--nocapture",
            ])
            .env("TS_AUTHKEY", "tskey-from-env")
            .env("TS_AUTH_KEY", "tskey-legacy-env")
            .env("TS_CONTROL_URL", "https://headscale.example.com")
            .env("TS_CLIENT_ID", "cid-env")
            .env("TS_CLIENT_SECRET", "csecret-env")
            .env("TS_ID_TOKEN", "idtok-env")
            .env("TS_AUDIENCE", "aud-env")
            .output()
            .unwrap();
        let report = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "{report}");
        assert!(
            report.contains("test result: ok. 1 passed; 0 failed"),
            "{report}"
        );
    }

    #[tokio::test]
    #[ignore]
    async fn build_config_reads_go_env_fallbacks_child() {
        let cfg = Server::new().build_config().await.unwrap();
        assert_eq!(cfg.auth_key.as_deref(), Some("tskey-from-env"));
        assert_eq!(
            cfg.control_server_url.as_str(),
            "https://headscale.example.com/"
        );
        assert_eq!(cfg.client_id.as_deref(), Some("cid-env"));
        assert_eq!(cfg.client_secret.as_deref(), Some("csecret-env"));
        assert_eq!(cfg.id_token.as_deref(), Some("idtok-env"));
        assert_eq!(cfg.audience.as_deref(), Some("aud-env"));
    }

    #[tokio::test]
    async fn build_config_env_precedence_and_empty_handling() {
        let env = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |k: &str| map.get(k).cloned()
        };

        // Explicit fields beat env vars.
        let mut srv = Server::new();
        srv.auth_key = Some("tskey-field".into());
        srv.control_url = Some("https://field.example.com".into());
        srv.client_id = Some("cid-field".into());
        srv.client_secret = Some("csecret-field".into());
        srv.id_token = Some("idtok-field".into());
        srv.audience = Some("aud-field".into());
        let cfg = srv
            .build_config_with_env(env(&[
                ("TS_AUTHKEY", "tskey-env"),
                ("TS_AUTH_KEY", "tskey-legacy"),
                ("TS_CONTROL_URL", "https://env.example.com"),
                ("TS_CLIENT_ID", "cid-env"),
                ("TS_CLIENT_SECRET", "csecret-env"),
                ("TS_ID_TOKEN", "idtok-env"),
                ("TS_AUDIENCE", "aud-env"),
            ]))
            .await
            .unwrap();
        assert_eq!(cfg.auth_key.as_deref(), Some("tskey-field"));
        assert_eq!(
            cfg.control_server_url.as_str(),
            "https://field.example.com/"
        );
        assert_eq!(cfg.client_id.as_deref(), Some("cid-field"));
        assert_eq!(cfg.client_secret.as_deref(), Some("csecret-field"));
        assert_eq!(cfg.id_token.as_deref(), Some("idtok-field"));
        assert_eq!(cfg.audience.as_deref(), Some("aud-field"));

        // Empty field and empty TS_AUTHKEY fall through to TS_AUTH_KEY.
        let mut srv = Server::new();
        srv.auth_key = Some(String::new());
        srv.control_url = Some(String::new());
        let cfg = srv
            .build_config_with_env(env(&[
                ("TS_AUTHKEY", ""),
                ("TS_AUTH_KEY", "tskey-legacy"),
                ("TS_CONTROL_URL", ""),
                ("TS_CLIENT_ID", ""),
            ]))
            .await
            .unwrap();
        assert_eq!(cfg.auth_key.as_deref(), Some("tskey-legacy"));
        assert_eq!(cfg.control_server_url, Config::default().control_server_url);
        assert_eq!(cfg.client_id, None);

        // Invalid TS_CONTROL_URL returns InvalidControlUrl.
        let err = Server::new()
            .build_config_with_env(env(&[("TS_CONTROL_URL", "not a url")]))
            .await
            .err()
            .expect("invalid TS_CONTROL_URL must fail");
        assert!(matches!(err, Error::InvalidControlUrl(_)), "{err:?}");
    }

    #[cfg(feature = "identity-federation")]
    #[tokio::test]
    async fn explicit_auth_key_ignores_ambient_ts_client_id() {
        let mut srv = Server::new();
        srv.auth_key = Some("tskey-auth-explicit".into());
        let cfg = srv
            .build_config_with_env(|k| (k == "TS_CLIENT_ID").then(|| "cid-env".to_owned()))
            .await
            .unwrap();
        let auth_key = crate::effective_device_auth_key(&cfg, srv.device_auth_key());
        let resolved = crate::resolve_auth_key(&cfg, auth_key)
            .await
            .expect("explicit auth key must take precedence over ambient TS_CLIENT_ID");
        assert_eq!(resolved.as_deref(), Some("tskey-auth-explicit"));
    }

    #[tokio::test]
    async fn build_config_rejects_a_bad_control_url() {
        let mut srv = Server::new();
        srv.control_url = Some("not a url".into());
        // `Config` isn't `Debug`, so match on the result rather than `unwrap_err()`.
        assert!(matches!(
            srv.build_config().await,
            Err(Error::InvalidControlUrl(_))
        ));
    }

    #[tokio::test]
    async fn build_config_tun_selects_kernel_tun_transport() {
        let mut srv = Server::new();
        srv.tun = Some(TunSpec {
            name: Some("tailscale0".into()),
            mtu: Some(1280),
        });
        let cfg = srv.build_config().await.unwrap();
        assert_eq!(
            cfg.transport_mode,
            crate::TransportMode::Tun(crate::TunConfig {
                name: Some("tailscale0".into()),
                mtu: Some(1280),
            })
        );
    }

    #[tokio::test]
    async fn build_config_runs_configure_hook_after_mapping() {
        // The escape hatch reaches fork-superset Config knobs that have no Go tsnet field, and runs
        // after the field mapping — so both the hook's writes and the mapped fields are present.
        let mut srv = Server::new();
        srv.hostname = Some("exit".into());
        srv.configure(|c| {
            c.advertise_exit_node = true;
            c.accept_routes = true;
        });
        let cfg = srv.build_config().await.unwrap();
        assert!(cfg.advertise_exit_node);
        assert!(cfg.accept_routes);
        assert_eq!(cfg.requested_hostname.as_deref(), Some("exit"));
    }

    #[test]
    fn file_store_round_trips_on_disk() {
        // The on-disk StateStore (Go store.FileStore): write-then-read, and a fresh store over the
        // same dir still sees the value (identity survives a process restart).
        let dir = scratch_dir("filestore");
        let store = FileStore::new(dir.clone());
        assert!(
            store.read_state(STATE_KEY).unwrap().is_none(),
            "never-written ⇒ None (a missing file is not an error)"
        );
        store.write_state(STATE_KEY, b"identity-blob").unwrap();
        assert!(
            dir.join(STATE_FILE).exists(),
            "FileStore::new persists under dir/STATE_FILE"
        );
        assert_eq!(
            store.read_state(STATE_KEY).unwrap().as_deref(),
            Some(&b"identity-blob"[..])
        );
        assert_eq!(
            FileStore::new(dir.clone())
                .read_state(STATE_KEY)
                .unwrap()
                .as_deref(),
            Some(&b"identity-blob"[..]),
            "a fresh FileStore over the same dir reloads the persisted value"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go's `FileStore` creates its directory `0700` and writes the state file `0600` by replacing
    /// it with a temporary file: a reader holding the old file still sees all of it, and no stray
    /// temporary file is left next to the state file.
    #[cfg(unix)]
    #[test]
    fn file_store_writes_owner_only_and_replaces_atomically() {
        use std::{
            io::Read as _,
            os::unix::fs::{MetadataExt as _, PermissionsExt as _},
        };
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        let dir = scratch_dir("filestore-atomic");
        let store = FileStore::new(dir.clone());
        let path = dir.join(STATE_FILE);
        store.write_state(STATE_KEY, b"old-identity").unwrap();
        assert_eq!(mode(&dir), 0o700, "a fresh state dir is owner-only");
        assert_eq!(mode(&path), 0o600, "the state file is owner-only");

        let mut old_file = std::fs::File::open(&path).unwrap();
        let old_inode = old_file.metadata().unwrap().ino();
        store.write_state(STATE_KEY, b"new").unwrap();

        let mut seen = Vec::new();
        old_file.read_to_end(&mut seen).unwrap();
        assert_eq!(seen, b"old-identity", "the old file was rewritten in place");
        assert_ne!(std::fs::metadata(&path).unwrap().ino(), old_inode);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(mode(&path), 0o600);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [STATE_FILE], "no temporary file may be left behind");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn file_store_at_writes_the_exact_path() {
        let dir = scratch_dir("filestore-at");
        let path = dir.join("custom.state");
        FileStore::at(path.clone())
            .write_state(STATE_KEY, b"x")
            .unwrap();
        assert!(
            path.exists(),
            "FileStore::at writes to the exact path given"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn dir_roots_the_netmap_cache_and_no_dir_leaves_it_off() {
        // `Dir` is what makes the cold-start netmap cache possible (Go gates its cache on the
        // profile having a writable directory). It lands in a subdirectory of its own so control
        // asking the node to drop its cache can never reach the identity state file next to it —
        // and a node with no `Dir` gets no cache at all, which is the conformant default.
        let dir = scratch_dir("netmap-cache-root");

        let mut srv = Server::new();
        srv.dir = Some(dir.clone());
        let cfg = srv.build_config().await.unwrap();
        assert_eq!(
            cfg.netmap_cache_dir.as_deref(),
            Some(dir.join(NETMAP_CACHE_DIR).as_path()),
            "Dir roots the netmap cache at dir/NETMAP_CACHE_DIR"
        );
        assert_ne!(
            cfg.netmap_cache_dir.as_deref(),
            Some(dir.as_path()),
            "the cache must not share a directory with the identity state file"
        );
        assert!(
            !dir.join(NETMAP_CACHE_DIR).exists(),
            "configuring the cache must not create it: nothing is written until control grants \
             the attribute"
        );
        assert_eq!(cfg.cert_dir, Some(dir.join(CERT_DIR)));
        assert!(!dir.join(CERT_DIR).exists(), "made with the first order");

        let cfg = Server::new().build_config().await.unwrap();
        assert_eq!(cfg.cert_dir, None);
        assert_eq!(
            cfg.netmap_cache_dir, None,
            "with no Dir there is no storage, so no netmap is ever cached"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn dir_persists_node_identity_across_builds() {
        // The headline `Dir` shim over Config::key_state (§8): a Dir-rooted node writes the engine
        // key file once and reloads the SAME identity on the next boot, instead of re-minting.
        let dir = scratch_dir("dir-state-root");

        let mut srv = Server::new();
        srv.dir = Some(dir.clone());
        let cfg1 = srv.build_config().await.unwrap();
        assert!(
            dir.join(STATE_FILE).exists(),
            "Dir persists identity to dir/STATE_FILE via the engine key-file format"
        );

        let mut srv2 = Server::new();
        srv2.dir = Some(dir.clone());
        let cfg2 = srv2.build_config().await.unwrap();
        assert_eq!(
            serde_json::to_vec(&cfg1.key_state).unwrap(),
            serde_json::to_vec(&cfg2.key_state).unwrap(),
            "a Dir-rooted node reloads a stable identity rather than re-minting each boot"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn custom_store_round_trips_identity_through_build_config() {
        // A custom StateStore is the pluggable backend (Go ipn.StateStore): build_config mints and
        // writes the identity blob under STATE_KEY, and a second server on the same store reloads it.
        let store: Arc<dyn StateStore> = Arc::new(MemStore::default());

        let mut srv = Server::new();
        srv.store = Some(store.clone());
        let cfg1 = srv.build_config().await.unwrap();
        assert!(
            store.read_state(STATE_KEY).unwrap().is_some(),
            "the store now holds the minted identity blob"
        );

        let mut srv2 = Server::new();
        srv2.store = Some(store.clone());
        let cfg2 = srv2.build_config().await.unwrap();
        assert_eq!(
            serde_json::to_vec(&cfg1.key_state).unwrap(),
            serde_json::to_vec(&cfg2.key_state).unwrap(),
            "a shared store yields a stable identity across servers"
        );
    }

    #[tokio::test]
    async fn store_takes_precedence_over_dir() {
        // §8 resolution order: an explicit `store` wins over `dir`. The identity lands in the store
        // and the Dir key file is never written.
        let dir = scratch_dir("store-precedence");
        let store: Arc<dyn StateStore> = Arc::new(MemStore::default());

        let mut srv = Server::new();
        srv.dir = Some(dir.clone());
        srv.store = Some(store.clone());
        srv.build_config().await.unwrap();

        assert!(store.read_state(STATE_KEY).unwrap().is_some());
        assert!(
            !dir.join(STATE_FILE).exists(),
            "store must take precedence over dir (design §8)"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // --- focused lifecycle tests: start / up / close over
    //     Device::new → wait_until_running → status → shutdown ---
    //
    // The *successful* round-trip needs a live control server, so it stays in integration/e2e. The
    // hermetic, unit-testable half of the lifecycle is its fail-fast and no-op behavior: the lazy
    // build shared by `start`/`up` runs `build_config` *before* `Device::new`, so a bad config is
    // reported without any network I/O; and `close` on a server whose `OnceCell` never initialized
    // is a clean no-op. (The field→`Config` mapping itself is covered by the tests above.)

    #[tokio::test]
    async fn close_on_never_started_server_is_clean() {
        // Go `Close()` before any method call: the `OnceCell` is empty, so there is no `Device` to
        // `shutdown` and it reports success immediately (the `None => true` arm) — for both an
        // unbounded and a finite timeout.
        assert!(Server::new().close(None).await);
        assert!(Server::new().close(Some(Duration::from_millis(1))).await);
    }

    #[tokio::test]
    async fn start_fails_fast_on_bad_config_before_touching_the_network() {
        // `start` maps the fields onto a `Config` and only then calls `Device::new`; a bad
        // `control_url` fails in that mapping, so it surfaces as the typed `InvalidControlUrl` with
        // no network I/O — never a hang, never a panic. (`Config`/`Status` aren't `Debug`, so match
        // on the result rather than `unwrap`.)
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        assert!(matches!(s.start().await, Err(Error::InvalidControlUrl(_))));
    }

    #[tokio::test]
    async fn up_fails_fast_on_bad_config() {
        // `up` shares the same lazy-build entrypoint as `start`, so it fails fast on a bad config
        // instead of blocking in `wait_until_running`.
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        assert!(matches!(s.up(None).await, Err(Error::InvalidControlUrl(_))));
    }

    #[tokio::test]
    async fn close_is_clean_after_a_failed_start() {
        // A failed lazy start leaves the `OnceCell` uninitialized (`get_or_try_init` stores nothing
        // on error), so a subsequent `close` still finds no `Device` and returns cleanly.
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        assert!(matches!(s.start().await, Err(Error::InvalidControlUrl(_))));
        assert!(s.close(None).await);
    }

    // -----------------------------------------------------------------------------------------
    // Dial surface: Go-style `network`-string parsing + fail-fast, over
    // Device::dial / dial_tcp / dial_udp.
    //
    // A *successful* dial establishes an overlay connection, so it needs a live tailnet (kept in
    // integration/e2e). The hermetic, unit-testable half is the facade's own contribution: it
    // parses the `network` string BEFORE starting the device, so an unsupported network is a typed
    // `UnsupportedNetwork` with no network I/O, and a supported one only then proceeds to the lazy
    // start (which a bad `Config` still fails fast, never hangs). These assert that ordering — and
    // that the typed accessors `dial_tcp`/`dial_udp` are wired to the engine.
    // -----------------------------------------------------------------------------------------

    #[tokio::test]
    async fn dial_rejects_unsupported_network_fail_fast() {
        // Every non-tsnet network string is a typed facade error, echoing the offending value, and
        // returns WITHOUT starting the device: a default `Server` has no control server, so if this
        // touched the network it would block — returning at all proves the parse is up front.
        for n in [
            "", "TCP", "tcp5", "sctp", "unix", "ip", "udplite", "tcp ", " udp",
        ] {
            match Server::new().dial(n, "host:80").await {
                Err(Error::UnsupportedNetwork { network }) => assert_eq!(network, n),
                Err(e) => panic!("dial({n:?}) should be UnsupportedNetwork, got Err({e:?})"),
                Ok(_) => panic!("dial({n:?}) should be UnsupportedNetwork, got Ok(conn)"),
            }
        }
    }

    #[tokio::test]
    async fn dial_accepts_every_tsnet_network_then_reaches_lazy_start() {
        // The six supported networks all pass the facade parse and proceed to the lazy start; with a
        // bad control_url that start fails fast at `build_config` (InvalidControlUrl) — never a hang,
        // and never UnsupportedNetwork. This proves both that the tsnet set is accepted and that the
        // parse precedes the device build. (The `addr` is a realistic per-network example but is not
        // reached here — the bad config surfaces before any address resolution; `addr` parsing is
        // covered by the `dial` module's own `split_host_port` tests.)
        for (n, addr) in [
            ("tcp", "host:80"),
            ("tcp4", "1.2.3.4:80"),
            ("tcp6", "[2001:db8::1]:80"),
            ("udp", "host:53"),
            ("udp4", "1.2.3.4:53"),
            ("udp6", "[2001:db8::1]:53"),
        ] {
            let mut s = Server::new();
            s.control_url = Some("not a url".into());
            assert!(
                matches!(s.dial(n, addr).await, Err(Error::InvalidControlUrl(_))),
                "dial({n:?}, {addr:?}) with a bad control_url should fail fast at config build"
            );
        }
    }

    #[tokio::test]
    async fn dial_parses_network_before_touching_config() {
        // Ordering: an unsupported network is reported even when the control_url is ALSO invalid,
        // because the network parse happens before the lazy start that would surface the bad URL.
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        match s.dial("sctp", "host:80").await {
            Err(Error::UnsupportedNetwork { network }) => assert_eq!(network, "sctp"),
            Err(e) => panic!("network parse must precede config build, got Err({e:?})"),
            Ok(_) => panic!("network parse must precede config build, got Ok(conn)"),
        }
    }

    #[tokio::test]
    async fn dial_tcp_and_dial_udp_fail_fast_on_bad_config() {
        // The direct typed accessors (dial_tcp → TcpStream, dial_udp → ConnectedUdpSocket) go
        // straight to the lazy start, so a bad `Config` fails them fast too — exercising that both
        // are wired to the engine and share the fail-fast contract (never a hang).
        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        assert!(matches!(
            s.dial_tcp("host:80").await,
            Err(Error::InvalidControlUrl(_))
        ));

        let mut s = Server::new();
        s.control_url = Some("not a url".into());
        assert!(matches!(
            s.dial_udp("host:80").await,
            Err(Error::InvalidControlUrl(_))
        ));
    }

    // -----------------------------------------------------------------------------------------
    // Loopback dual-credential + in-process LocalAPI HTTP server (the headline gap this closes).
    // These are hermetic: the HTTP framing/auth/routing are pure functions, and the server is
    // exercised end-to-end over a real `127.0.0.1` socket with a *mock* status backend — no live
    // `Device`/tailnet needed. (The successful in-process `Server::loopback` round-trip needs a
    // running control server and stays in integration/e2e.)
    // -----------------------------------------------------------------------------------------

    /// A mock status backend returning a fixed JSON body — the stand-in for `Device::status`.
    fn mock_status(body: &'static [u8]) -> localapi::StatusFn {
        Arc::new(move || Box::pin(async move { Ok(body.to_vec()) }))
    }

    /// Control's c2n `/remoteapi/localapi/*` proxy reaches this facade's LocalAPI through
    /// [`C2nLocalApi`], which serves the *same* route table as the loopback listener — Go's
    /// `handleC2NRemoteAPI` likewise builds its `localapi.Handler` over the same backend.
    ///
    /// The backend is injected into the slot [`C2nLocalApi::attach`] fills (that call needs a live
    /// `Arc<Device>`, which a hermetic test cannot build; all it does is wrap the device in
    /// [`device_status_fn`]). The proxy is authorized upstream, in `ts_control`'s c2n responder, so
    /// there is deliberately no credential or `Sec-Tailscale` gate here: the paths that reach
    /// `serve` have already passed the `Config::remote_config` check.
    #[tokio::test]
    async fn c2n_local_api_serves_the_same_routes_as_the_loopback_server() {
        use ts_control::LocalApi as _;

        let hook = C2nLocalApi::default();
        assert!(hook.status.set(mock_status(br#"{"ok":true}"#)).is_ok());

        let served = hook.serve("GET", "/localapi/v0/status", "").await;
        let (code, body) = parse_response(served.as_bytes()).expect("a full HTTP/1.1 response");
        assert_eq!(code, 200);
        assert_eq!(body, br#"{"ok":true}"#);

        // The query string rides through the proxy (`ts_control` keeps it) and is ignored by the
        // route table, exactly as it is for a loopback request.
        let (code, body) = parse_response(
            hook.serve("GET", "/localapi/v0/status?peers=true", "")
                .await
                .as_bytes(),
        )
        .expect("a full HTTP/1.1 response");
        assert_eq!(code, 200);
        assert_eq!(body, br#"{"ok":true}"#);

        // The path is decoded once. An escaped `?` is part of it, and a bad escape is refused.
        for (target, want) in [
            ("/localapi/v0/st%61tus", 200),
            ("/localapi%2Fv0/status?peers=%zz", 200),
            ("/localapi/v0/st%2561tus", 404),
            ("/localapi/v0/status%3Fpeers=true", 404),
            ("/localapi/v0/status%2", 400),
            ("/localapi/v0/status%zz", 400),
        ] {
            let answer = hook.serve("GET", target, "").await;
            let (code, _) = parse_response(answer.as_bytes()).expect("a full HTTP/1.1 response");
            assert_eq!(code, want, "{target}");
        }

        // Everything else this facade does not serve is a LocalAPI 404 — distinct from the c2n
        // responder's own `400 unknown c2n path`, so control can tell "no such LocalAPI endpoint"
        // apart from "no such c2n route".
        let (code, _) =
            parse_response(hook.serve("GET", "/localapi/v0/prefs", "").await.as_bytes())
                .expect("a full HTTP/1.1 response");
        assert_eq!(code, 404);
        let (code, _) = parse_response(
            hook.serve("POST", "/localapi/v0/status", "")
                .await
                .as_bytes(),
        )
        .expect("a full HTTP/1.1 response");
        assert_eq!(code, 404);
    }

    /// Before [`C2nLocalApi::attach`] there is no backend to route to at all, so the proxy answers
    /// `503` instead of claiming the endpoint does not exist. (A device reclaimed *after* attach is
    /// a backend failure and surfaces as the LocalAPI's own `500`, like any loopback request.)
    #[tokio::test]
    async fn c2n_local_api_reports_503_before_it_is_attached() {
        use ts_control::LocalApi as _;

        let hook = C2nLocalApi::default();
        let (code, body) = parse_response(
            hook.serve("GET", "/localapi/v0/status", "")
                .await
                .as_bytes(),
        )
        .expect("a full HTTP/1.1 response");
        assert_eq!(code, 503);
        assert_eq!(body, b"device unavailable");
    }

    /// Go `tsnet/tsnet_test.go:TestDeps` keeps `feature/remoteconfig` out of `tsnet`, so
    /// `feature.IsRegistered("remoteconfig")` is false there and `applyPrefsToHostinfoLocked` never
    /// sets `Hostinfo.RemoteConfig`, whatever the pref. This facade installs a LocalAPI with only
    /// the status route, so it does not declare remote-management support either: with the pref on
    /// and the hook installed, the control config still does not advertise the field.
    #[test]
    fn facade_local_api_does_not_advertise_remote_config() {
        use ts_control::LocalApi as _;

        let hook = Arc::new(C2nLocalApi::default());
        assert!(!hook.supports_remote_config());
        let config = crate::Config {
            remote_config: true,
            c2n_local_api: Some(hook),
            ..Default::default()
        };
        let control = ts_control::Config::from(&config);
        assert!(control.remote_config && control.local_api.is_some());
        assert!(!control.advertises_remote_config());
    }

    #[test]
    fn gen_cred_is_32_lowercase_hex() {
        let cred = gen_cred();
        assert_eq!(cred.len(), 32, "16 random bytes → 32 hex chars (Go parity)");
        assert!(
            cred.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(gen_cred(), gen_cred(), "credentials are random per call");
    }

    #[test]
    fn find_subslice_locates_header_terminator() {
        assert_eq!(find_subslice(b"ab\r\n\r\ncd", b"\r\n\r\n"), Some(2));
        assert_eq!(find_subslice(b"no terminator", b"\r\n\r\n"), None);
        assert_eq!(find_subslice(b"", b"\r\n\r\n"), None);
    }

    #[test]
    fn parse_response_extracts_code_and_body() {
        let (code, body) =
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, b"hi");
        assert_eq!(parse_response(b"garbage without terminator"), None);
    }

    #[test]
    fn parse_head_reads_method_target_auth_and_sec_tailscale() {
        // "user:pass" base64 = dXNlcjpwYXNz
        let head = b"GET /localapi/v0/status HTTP/1.1\r\nHost: x\r\nSec-Tailscale: localapi\r\nAuthorization: Basic dXNlcjpwYXNz\r\nAccept: */*";
        let (method, target, password, sec_tailscale) = localapi::parse_head(head).unwrap();
        assert_eq!(method, "GET");
        assert_eq!(target, "/localapi/v0/status");
        assert_eq!(password.as_deref(), Some("pass"));
        assert_eq!(
            sec_tailscale.as_deref(),
            Some("localapi"),
            "captures the anti-rebinding header"
        );

        // A head *without* the header parses fine with `sec_tailscale = None` (the handler then 403s).
        let no_hdr =
            b"GET /localapi/v0/status HTTP/1.1\r\nHost: x\r\nAuthorization: Basic dXNlcjpwYXNz";
        let (_, _, _, sec_tailscale) = localapi::parse_head(no_hdr).unwrap();
        assert_eq!(sec_tailscale, None);
    }

    #[test]
    fn parse_head_rejects_malformed_request_line() {
        assert!(localapi::parse_head(b"GET-only-one-token").is_none());
        assert!(
            localapi::parse_head(b"GET /x").is_none(),
            "needs a version token"
        );
    }

    #[test]
    fn basic_auth_password_ignores_username() {
        // Go authenticates on the password only; the username is ignored.
        // base64("anyuser:the-cred") and base64(":the-cred") both yield "the-cred".
        let with_user = STANDARD.encode("anyuser:the-cred");
        let no_user = STANDARD.encode(":the-cred");
        assert_eq!(
            localapi::basic_auth_password(&format!("Basic {with_user}")).as_deref(),
            Some("the-cred")
        );
        assert_eq!(
            localapi::basic_auth_password(&format!("Basic {no_user}")).as_deref(),
            Some("the-cred")
        );
        // The auth scheme is case-insensitive (RFC 7617 / Go `EqualFold`).
        assert_eq!(
            localapi::basic_auth_password(&format!("bAsIc {with_user}")).as_deref(),
            Some("the-cred")
        );
        // A non-Basic scheme, no scheme, or garbage base64 is not accepted.
        assert!(localapi::basic_auth_password("Bearer xyz").is_none());
        assert!(localapi::basic_auth_password("Basic !!!not-base64").is_none());
        assert!(localapi::basic_auth_password("no-space-token").is_none());
    }

    #[test]
    fn cred_ok_matches_only_exact_credentials() {
        assert!(localapi::cred_ok("abc123", "abc123"));
        assert!(!localapi::cred_ok("abc123", "abc124"));
        assert!(
            !localapi::cred_ok("abc", "abc123"),
            "length mismatch is a mismatch"
        );
        assert!(!localapi::cred_ok("", "x"));
    }

    #[tokio::test]
    async fn localapi_server_authenticates_and_routes_over_real_socket() {
        // Bind the real in-process LocalAPI server on 127.0.0.1 with a mock status backend, then
        // drive it with the dependency-free client — exercising accept → parse → auth → route →
        // respond end-to-end.
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let cred = "s3cr3t-cred".to_string();
        let task = tokio::spawn(localapi::serve(
            listener,
            cred.clone(),
            mock_status(br#"{"ok":true}"#),
        ));

        // Correct credential → 200 + the backend's JSON body.
        let (code, body) = localapi_client_get(addr, &cred, "/localapi/v0/status")
            .await
            .unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, br#"{"ok":true}"#);

        // Authenticated but unknown path → 404.
        let (code, _) = localapi_client_get(addr, &cred, "/localapi/v0/nope")
            .await
            .unwrap();
        assert_eq!(code, 404);

        // Wrong credential (the client still sends the Sec-Tailscale header) → 401.
        let (code, _) = localapi_client_get(addr, "wrong-cred", "/localapi/v0/status")
            .await
            .unwrap();
        assert_eq!(code, 401);

        // Missing Authorization header, but *with* the required Sec-Tailscale header → 401.
        {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut sock = TcpStream::connect(addr).await.unwrap();
            sock.write_all(
                b"GET /localapi/v0/status HTTP/1.1\r\nHost: x\r\nSec-Tailscale: localapi\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp = Vec::new();
            sock.read_to_end(&mut resp).await.unwrap();
            assert_eq!(parse_response(&resp).unwrap().0, 401);
        }

        // Anti-DNS-rebinding: a *valid* credential but NO `Sec-Tailscale` header is rejected 403,
        // before auth is even considered (Go's browser-rebinding guard).
        {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let auth = STANDARD.encode(format!(":{cred}"));
            let mut sock = TcpStream::connect(addr).await.unwrap();
            sock.write_all(
                format!(
                    "GET /localapi/v0/status HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut resp = Vec::new();
            sock.read_to_end(&mut resp).await.unwrap();
            assert_eq!(
                parse_response(&resp).unwrap().0,
                403,
                "no Sec-Tailscale header → 403 even with a valid credential"
            );
        }

        task.abort();
    }

    #[tokio::test]
    async fn local_client_round_trips_through_the_localapi_server() {
        // `LocalClient` is what `Server::local_client()` hands back: point one at a running server
        // and assert its accessors + `status()`/`get()` round-trip through real HTTP.
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let cred = "local-api-cred".to_string();
        let task = tokio::spawn(localapi::serve(
            listener,
            cred.clone(),
            mock_status(br#"{"Self":{},"Peer":null}"#),
        ));

        let client = LocalClient {
            address: addr,
            cred: cred.clone(),
        };
        assert_eq!(client.address(), addr);
        assert_eq!(client.credential(), cred);

        let body = client.status().await.unwrap();
        assert_eq!(body, br#"{"Self":{},"Peer":null}"#);

        let (code, _) = client.get("/localapi/v0/status").await.unwrap();
        assert_eq!(code, 200);

        // A wrong-credential client sees the 401 surfaced as an error from `status()`.
        let bad = LocalClient {
            address: addr,
            cred: "nope".to_string(),
        };
        assert!(matches!(bad.status().await, Err(Error::Loopback(_))));

        task.abort();
    }

    #[test]
    fn loopback_result_carries_both_distinct_credentials() {
        // Shape assertion: the `Loopback` result exposes both Go credentials + both addresses, and
        // `Clone`/`Debug` derive (so it can be logged/stored). Distinctness of the two creds is the
        // point of this task.
        let lb = Loopback {
            address: "127.0.0.1:1080".parse().unwrap(),
            proxy_cred: "proxy".to_string(),
            local_api_address: "127.0.0.1:1081".parse().unwrap(),
            local_api_cred: "localapi".to_string(),
        };
        let cloned = lb.clone();
        assert_ne!(cloned.proxy_cred, cloned.local_api_cred);
        assert_ne!(cloned.address, cloned.local_api_address);
        assert!(format!("{cloned:?}").contains("local_api_cred"));
    }
}

/// The identity a node commits when control accepts another node key, and the restart that
/// reads it back. No network: the writer is driven by a test-owned key-state channel, as the
/// runner drives the device's.
#[cfg(test)]
mod key_commit_tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::watch;
    use ts_keys::NodeKeyPair;

    use super::*;

    /// A store that records every write attempt. The first `fail` attempts return an error; the
    /// first attempt blocks until `gate` is signalled, when one is set.
    #[derive(Default)]
    struct RecordingStore {
        inner: MemStore,
        /// The node public key of each attempt, in order, failed ones included.
        attempts: Mutex<Vec<ts_keys::NodePublicKey>>,
        fail: AtomicUsize,
        reads: AtomicUsize,
        /// How many writes have started, counted before the gate is waited on.
        entered: AtomicUsize,
        gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl StateStore for RecordingStore {
        fn read_state(&self, id: &str) -> std::io::Result<Option<Vec<u8>>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.read_state(id)
        }

        fn write_state(&self, id: &str, value: &[u8]) -> std::io::Result<()> {
            let state: PersistState = serde_json::from_slice(value).expect("a PersistState");
            self.entered.fetch_add(1, Ordering::SeqCst);
            let gate = self.gate.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.recv().ok();
            }
            self.attempts
                .lock()
                .unwrap()
                .push(state.node_key.public_key());
            if self
                .fail
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(std::io::Error::other("the store is down"));
            }
            self.inner.write_state(id, value)
        }
    }

    impl RecordingStore {
        fn attempts(&self) -> Vec<ts_keys::NodePublicKey> {
            self.attempts.lock().unwrap().clone()
        }
    }

    struct EncryptedStore(MemStore);

    impl StateStore for EncryptedStore {
        fn read_state(&self, id: &str) -> std::io::Result<Option<Vec<u8>>> {
            self.0.read_state(id)
        }

        fn write_state(&self, id: &str, value: &[u8]) -> std::io::Result<()> {
            self.0.write_state(id, value)
        }

        fn is_encrypted(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn the_store_says_whether_the_state_is_encrypted() {
        let stores: [(Option<Arc<dyn StateStore>>, bool); 3] = [
            (None, false),
            (Some(Arc::new(MemStore::default())), false),
            (Some(Arc::new(EncryptedStore(MemStore::default()))), true),
        ];
        for (store, encrypted) in stores {
            let mut server = Server::new();
            server.ephemeral = true;
            server.store = store;
            let config = server.build_config().await.unwrap();
            assert_eq!(config.program.state_encrypted, Some(encrypted));
        }
    }

    /// Whether two keys are equal, compared as serialized. An assertion on this never prints one.
    fn same_key<K: serde::Serialize>(a: &K, b: &K) -> bool {
        serde_json::to_vec(a).unwrap() == serde_json::to_vec(b).unwrap()
    }

    /// `boot` with `pair` as the node key and no anchor.
    fn rotated(boot: &PersistState, pair: &NodeKeyPair) -> PersistState {
        let mut state = boot.clone();
        state.node_key = pair.private.clone();
        state
    }

    /// A run in which control said nothing about the node key.
    fn unheld() -> watch::Receiver<Option<NodeKeyHeld>> {
        watch::channel(None).1
    }

    /// An identity is stored from the first start on, so what says that control accepted its key is
    /// kept beside it, in the file and in a custom store alike. A write of other keys keeps it, and
    /// the keys load as before.
    #[tokio::test]
    async fn the_stored_identity_says_whether_its_node_key_is_held() {
        let dir = scratch("held");
        let mut in_dir = Server::new();
        in_dir.dir = Some(dir.clone());
        let in_store = server_on(&Arc::new(RecordingStore::default()));
        for srv in [in_dir, in_store] {
            let boot = srv.build_config().await.unwrap().key_state;
            let held = || srv.key_dest().unwrap().unwrap().node_key_held().unwrap();
            assert!(!held(), "a new identity");
            for now in [true, false] {
                let dest = srv.key_dest().unwrap().unwrap();
                dest.write(boot.clone(), now).await.unwrap();
                drop(dest);
                assert_eq!(held(), now);

                let k2 = NodeKeyPair::new();
                let (tx, rx) = watch::channel(boot.clone());
                let dest = srv.key_dest().unwrap().unwrap();
                let writer = dest.spawn_writer(rx, unheld(), now);
                tx.send_replace(rotated(&boot, &k2));
                drop(tx);
                writer.await.unwrap();
                assert_eq!(held(), now, "after a rotation");
                let again = srv.build_config().await.unwrap().key_state;
                assert_eq!(again.node_key.public_key(), k2.public);
            }
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    fn server_on(store: &Arc<RecordingStore>) -> Server {
        let mut srv = Server::new();
        let store: Arc<dyn StateStore> = store.clone();
        srv.store = Some(store);
        srv
    }

    fn scratch(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tsnet-rs-key-commit-{}-{label}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    /// Wait until `cond` holds, or fail after 10 s.
    async fn until(what: &str, cond: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    #[tokio::test]
    async fn only_a_hook_that_keeps_the_loaded_keys_preserves_write_back() {
        let store = Arc::new(RecordingStore::default());
        for which in ["machine", "lock", "node", "acme", "unrelated"] {
            let mut srv = server_on(&store);
            srv.configure(move |config| {
                let other = PersistState::default();
                match which {
                    "machine" => config.key_state.machine_key = other.machine_key,
                    "lock" => config.key_state.network_lock_key = other.network_lock_key,
                    "node" => config.key_state.node_key = other.node_key,
                    "acme" => config.key_state.acme_account_key = Some(vec![7; 32].into()),
                    _ => config.accept_routes = true,
                }
            });
            let (_, dest) = srv.build_config_at(srv.key_dest().unwrap()).await.unwrap();
            assert_eq!(dest.is_some(), which == "unrelated", "{which}");
        }
        assert_eq!(store.attempts().len(), 1, "only the creation write");
    }

    /// A boot reads the stored identity and writes nothing; an empty store gets exactly one
    /// write, the created identity. A writer with no published change writes nothing either.
    #[tokio::test]
    async fn boot_writes_only_to_create_the_identity() {
        let store = Arc::new(RecordingStore::default());
        let srv = server_on(&store);
        let boot = srv.build_config().await.unwrap().key_state;
        assert_eq!(store.attempts(), [boot.node_key.public_key()], "creation");
        srv.build_config().await.unwrap();
        assert_eq!(
            store.attempts().len(),
            1,
            "a boot on a stored identity writes nothing"
        );

        let (tx, rx) = watch::channel(boot);
        let writer = srv
            .key_dest()
            .unwrap()
            .unwrap()
            .spawn_writer(rx, unheld(), false);
        drop(tx);
        writer.await.unwrap();
        assert_eq!(store.attempts().len(), 1, "nothing was published");
    }

    /// K2 is published before the writer subscribes and the sender drops
    /// with no further map. The writer, on a clone of the untouched receiver, still commits it,
    /// once, and a second `build_config` on the same store boots K2.
    #[tokio::test]
    async fn a_rotation_published_before_the_writer_subscribed_is_committed_and_reloaded() {
        let store = Arc::new(RecordingStore::default());
        let srv = server_on(&store);
        let boot = srv.build_config().await.unwrap().key_state;
        let k2 = NodeKeyPair::new();

        let (tx, untouched) = watch::channel(boot.clone());
        tx.send_replace(rotated(&boot, &k2));
        let writer =
            srv.key_dest()
                .unwrap()
                .unwrap()
                .spawn_writer(untouched.clone(), unheld(), false);
        drop(tx);
        writer.await.unwrap();

        assert_eq!(store.attempts()[1..], [k2.public], "exactly one write: K2");
        let again = server_on(&store).build_config().await.unwrap();
        assert_eq!(again.key_state.node_key.public_key(), k2.public);
        assert!(
            same_key(&again.key_state.machine_key, &boot.machine_key),
            "the machine key is the boot one"
        );
    }

    /// The key file at the resolved path holds K2 and the boot machine key, in
    /// the format `load_key_file` reads, with mode `0600` on Unix. A second `build_config` boots K2.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_rotation_is_committed_to_the_key_file_and_reloaded() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch("dir");
        let mut srv = Server::new();
        srv.dir = Some(dir.clone());
        let boot = srv.build_config().await.unwrap().key_state;
        let k2 = NodeKeyPair::new();

        let (tx, rx) = watch::channel(boot.clone());
        let writer = srv
            .key_dest()
            .unwrap()
            .unwrap()
            .spawn_writer(rx, unheld(), false);
        tx.send_replace(rotated(&boot, &k2));
        drop(tx);
        writer.await.unwrap();

        let path = dir.join(STATE_FILE);
        // Before the reader, which repairs a wrongly permissive file.
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "owner-only");
        let on_disk = crate::config::load_key_file(&path, Default::default())
            .await
            .unwrap();
        assert_eq!(on_disk.node_key.public_key(), k2.public);
        assert!(same_key(&on_disk.machine_key, &boot.machine_key));
        let again = srv.build_config().await.unwrap();
        assert_eq!(again.key_state.node_key.public_key(), k2.public);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A relative `dir` resolves to one absolute file, the one the boot read and every later
    /// write use, so a change of working directory cannot send K2 elsewhere.
    #[test]
    fn a_relative_dir_resolves_to_an_absolute_key_file() {
        let mut srv = Server::new();
        srv.dir = Some(PathBuf::from("relative-state"));
        let Some(KeyDest::File(path, _lease)) = srv.key_dest().unwrap() else {
            panic!("a dir gives a file destination");
        };
        assert!(path.is_absolute(), "{path:?}");
        assert_eq!(
            path,
            std::env::current_dir()
                .unwrap()
                .join("relative-state")
                .join(STATE_FILE)
        );
    }

    /// K2 then K3 before the writer runs: only K3 is written.
    #[tokio::test]
    async fn only_the_latest_of_two_unseen_rotations_is_written() {
        let store = Arc::new(RecordingStore::default());
        let srv = server_on(&store);
        let boot = srv.build_config().await.unwrap().key_state;
        let (k2, k3) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (tx, rx) = watch::channel(boot.clone());
        tx.send_replace(rotated(&boot, &k2));
        tx.send_replace(rotated(&boot, &k3));
        let writer = srv
            .key_dest()
            .unwrap()
            .unwrap()
            .spawn_writer(rx, unheld(), false);
        drop(tx);
        writer.await.unwrap();
        assert_eq!(store.attempts()[1..], [k3.public]);
    }

    /// A failed write is logged and nothing is committed; the next value retries. The restart
    /// after the successful K3 write boots K3.
    #[tokio::test]
    async fn a_failed_write_commits_nothing_and_the_next_value_lands() {
        let store = Arc::new(RecordingStore::default());
        let srv = server_on(&store);
        let boot = srv.build_config().await.unwrap().key_state;
        let (k2, k3) = (NodeKeyPair::new(), NodeKeyPair::new());
        store.fail.store(1, Ordering::SeqCst);
        let (tx, rx) = watch::channel(boot.clone());
        let writer = srv
            .key_dest()
            .unwrap()
            .unwrap()
            .spawn_writer(rx, unheld(), false);
        tx.send_replace(rotated(&boot, &k2));
        until("the failed K2 attempt", || store.attempts().len() == 2).await;
        let saved = store.read_state(STATE_KEY).unwrap().unwrap();
        let saved: PersistState = serde_json::from_slice(&saved).unwrap();
        assert_eq!(
            saved.node_key.public_key(),
            boot.node_key.public_key(),
            "the failed write left K stored"
        );

        tx.send_replace(rotated(&boot, &k3));
        drop(tx);
        writer.await.unwrap();
        assert_eq!(store.attempts()[1..], [k2.public, k3.public]);
        let restart = server_on(&store).build_config().await.unwrap();
        assert_eq!(restart.key_state.node_key.public_key(), k3.public);
    }

    /// The shutdown and the writer's drain share one budget, on a paused clock: 5 s, a shutdown of
    /// 3 s, and a writer that ends 6 s after the start. It misses the deadline, though it would fit
    /// a fresh 5 s granted after the shutdown (until 8 s). No scheduling delay can move it.
    #[tokio::test(start_paused = true)]
    async fn the_writer_drain_uses_what_the_shutdown_left_of_the_budget() {
        let writer = tokio::spawn(tokio::time::sleep(Duration::from_secs(6)));
        let shutdown = async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            true
        };
        let budget = Some(Duration::from_secs(5));
        assert!(!close_within(budget, shutdown, Some(writer)).await);
    }

    /// A budget too large for the clock means no deadline instead of a panic.
    #[tokio::test]
    async fn a_budget_that_overflows_the_clock_is_no_deadline() {
        assert!(close_within(Some(Duration::MAX), async { true }, None).await);
    }

    /// A server with no device and a writer on `rx`, as `build_and_start` leaves one.
    fn closing(store: &Arc<RecordingStore>, rx: watch::Receiver<PersistState>) -> Server {
        let srv = server_on(store);
        let writer = srv
            .key_dest()
            .unwrap()
            .unwrap()
            .spawn_writer(rx, unheld(), false);
        *srv.key_writer.lock().unwrap() = Some(writer);
        srv
    }

    /// Whether `close` is still pending after one poll.
    async fn pending(close: &mut std::pin::Pin<Box<impl Future<Output = bool>>>) -> bool {
        std::future::poll_fn(|cx| std::task::Poll::Ready(close.as_mut().poll(cx).is_pending()))
            .await
    }

    /// K2 is blocked in the store and K3 is unseen when the runner (the sender) ends. An
    /// unbounded `close` waits for K3 to be written and returns `true`.
    #[tokio::test]
    async fn close_waits_for_the_last_unseen_rotation() {
        let store = Arc::new(RecordingStore::default());
        let boot = server_on(&store).build_config().await.unwrap().key_state;
        let (k2, k3) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (release, gate) = std::sync::mpsc::channel();
        *store.gate.lock().unwrap() = Some(gate);
        let entered = store.entered.load(Ordering::SeqCst);
        let (tx, rx) = watch::channel(boot.clone());
        let srv = closing(&store, rx);
        tx.send_replace(rotated(&boot, &k2));
        until("K2 to reach the store", || {
            store.entered.load(Ordering::SeqCst) > entered
        })
        .await;
        tx.send_replace(rotated(&boot, &k3));
        drop(tx);

        let mut close = Box::pin(srv.close(None));
        assert!(
            pending(&mut close).await,
            "close waits for the blocked write"
        );
        release.send(()).unwrap();
        assert!(close.await);
        assert_eq!(store.attempts()[1..], [k2.public, k3.public]);
    }

    /// A timed-out K2 must finish before a replacement boots and commits K3.
    #[tokio::test]
    async fn close_returns_false_when_the_writer_misses_the_deadline() {
        let store = Arc::new(RecordingStore::default());
        let boot = server_on(&store).build_config().await.unwrap().key_state;
        let (k2, k3) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (release, gate) = std::sync::mpsc::channel();
        *store.gate.lock().unwrap() = Some(gate);
        let entered = store.entered.load(Ordering::SeqCst);
        let (tx, rx) = watch::channel(boot.clone());
        let srv = closing(&store, rx);
        let old = srv
            .key_writer
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .abort_handle();
        tx.send_replace(rotated(&boot, &k2));
        until("K2 to reach the store", || {
            store.entered.load(Ordering::SeqCst) > entered
        })
        .await;
        drop(tx);
        // An outer, real-time bound: a close that dropped the writer's deadline fails here
        // instead of hanging the test.
        let closed = tokio::time::timeout(
            Duration::from_secs(10),
            srv.close(Some(Duration::from_millis(100))),
        )
        .await;
        assert_eq!(closed, Ok(false), "close returned within its budget");

        // A stale boot could commit K3 before the detached writer resumes and overwrites it.
        let mut replacement = server_on(&store);
        replacement.control_url = Some("invalid".into()); // keep a regression offline
        assert!(
            matches!(replacement.start().await, Err(Error::Store(e)) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
        assert_eq!(store.reads.load(Ordering::SeqCst), 1, "no stale boot read");
        server_on(&Arc::new(RecordingStore::default()))
            .build_config()
            .await
            .unwrap();
        release.send(()).unwrap();
        until("the detached writer", || old.is_finished()).await;
        assert_eq!(store.attempts()[1..], [k2.public]);

        replacement.control_url = None;
        let restart = replacement.build_config().await.unwrap().key_state;
        assert_eq!(restart.node_key.public_key(), k2.public);
        let (tx, rx) = watch::channel(restart.clone());
        let writer = replacement
            .key_dest()
            .unwrap()
            .unwrap()
            .spawn_writer(rx, unheld(), false);
        tx.send_replace(rotated(&restart, &k3));
        drop(tx);
        writer.await.unwrap();
        let saved = server_on(&store).build_config().await.unwrap().key_state;
        assert_eq!(saved.node_key.public_key(), k3.public);
    }

    #[tokio::test]
    async fn aborting_the_writer_does_not_release_a_blocked_store() {
        let store = Arc::new(RecordingStore::default());
        let srv = server_on(&store);
        let boot = srv.build_config().await.unwrap().key_state;
        let (release, gate) = std::sync::mpsc::channel();
        *store.gate.lock().unwrap() = Some(gate);
        let (tx, rx) = watch::channel(boot.clone());
        let writer = srv
            .key_dest()
            .unwrap()
            .unwrap()
            .spawn_writer(rx, unheld(), false);
        tx.send_replace(rotated(&boot, &NodeKeyPair::new()));
        until("the blocked write", || {
            store.entered.load(Ordering::SeqCst) == 2
        })
        .await;
        writer.abort();
        assert!(writer.await.unwrap_err().is_cancelled());
        assert!(
            matches!(srv.key_dest(), Err(Error::Store(e)) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
        release.send(()).unwrap();
        until("the blocking write to release ownership", || {
            srv.key_dest().is_ok()
        })
        .await;
        assert_eq!(store.attempts().len(), 2);
    }

    #[tokio::test]
    async fn cancelled_file_io_keeps_the_path_until_the_blocking_call_returns() {
        let mut srv = Server::new();
        srv.dir = Some("cancelled-io".into());
        let Some(KeyDest::File(_, lease)) = srv.key_dest().unwrap() else {
            panic!("expected file destination");
        };
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        let task = tokio::spawn(lease.file_io(async move {
            tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                gate.recv().ok();
            })
            .await
            .unwrap();
            Ok(())
        }));
        started.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(
            matches!(srv.key_dest(), Err(Error::Store(e)) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
        release.send(()).unwrap();
        until("file I/O to release ownership", || srv.key_dest().is_ok()).await;
    }

    #[test]
    fn dir_and_file_stores_reserve_the_same_absolute_path() {
        let dir = PathBuf::from("shared-state");
        let mut srv = Server::new();
        srv.dir = Some(dir.clone());
        let mut file = Server::new();
        file.store = Some(Arc::new(FileStore::new(&dir)));
        let mut exact = Server::new();
        exact.store = Some(Arc::new(FileStore::at(
            std::path::absolute(dir.join(STATE_FILE)).unwrap(),
        )));
        let owner = srv.key_dest().unwrap().unwrap();
        for other in [&srv, &file, &exact] {
            assert!(
                matches!(other.key_dest(), Err(Error::Store(e)) if e.kind() == std::io::ErrorKind::WouldBlock)
            );
        }
        drop(owner);
        let _owner = file.key_dest().unwrap().unwrap();
        assert!(
            matches!(exact.key_dest(), Err(Error::Store(e)) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
    }

    /// The cache the live node wrote: the self node under `self_key` and one peer.
    async fn write_cache(dir: &std::path::Path, self_key: ts_keys::NodePublicKey) {
        let writer = ts_control::NetmapCacheWriter::new(ts_control::NetmapCache::new(dir));
        let frame = r#"{
            "Node": {"ID": 1, "StableID": "self-1", "Addresses": ["100.64.0.1/32"],
                     "Name": "self.example.ts.net.",
                     "Key": "SELF_KEY", "CapMap": {"cache-network-maps": null}},
            "DNSConfig": {"CertDomains": ["self.example.ts.net"]},
            "Peers": [{"ID": 2, "StableID": "peer-2", "Name": "peer-2.example.ts.net.",
                       "Addresses": ["100.64.0.2/32"],
                       "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202"}],
            "DERPMap": {"Regions": {"3": {"RegionID": 3, "RegionCode": "tst", "RegionName": "Test",
                                          "Nodes": []}}}
        }"#
        .replace("SELF_KEY", &self_key.to_string());
        writer
            .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
            .expect("an acknowledgement")
            .installed()
            .await;
    }

    /// Tests that start a real `Device`. The experiment opt-in is an environment variable, and
    /// setting one in this shared test binary is unsound while other threads read the environment.
    /// So `real_device_scenarios_run_in_their_own_process` re-runs the ignored
    /// `real_device_scenarios` as a child whose environment is set before it starts, and nothing
    /// here touches the parent's. The control URL is a loopback listener that accepts connections and
    /// never answers, and the port mapper is off; the cached DERP map has no nodes, so nothing else is dialled.
    mod real_device {
        use ts_netstack_smoltcp::netcore::Channel;

        use super::*;

        /// Printed by the child after its last scenario; the parent requires it.
        const CHILD_DONE: &str = "real_device_scenarios: every scenario finished";

        /// The environment variable naming the scratch directory the parent owns and removes.
        const SCENARIO_DIR: &str = "TSNET_KEY_COMMIT_SCENARIO_DIR";

        #[test]
        fn real_device_scenarios_run_in_their_own_process() {
            // Output goes to files, so a full pipe cannot stall the child, and is read back for
            // the verdict. The child gets a deadline and is killed past it.
            let dir = scratch("real-device-child");
            std::fs::create_dir_all(&dir).unwrap();
            /// Removes the directory on every path out of the test, a panic included.
            struct Remove(PathBuf);
            impl Drop for Remove {
                fn drop(&mut self) {
                    std::fs::remove_dir_all(&self.0).ok();
                }
            }
            let _remove = Remove(dir.clone());
            let file = |name| std::fs::File::create(dir.join(name)).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "tsnet::key_commit_tests::real_device::real_device_scenarios",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
                .env("TS_DISABLE_PORTMAPPER", "1")
                // Control never answers, so a forced login waits: it must not disturb the others.
                .env(FORCE_LOGIN_VAR, "1")
                .env(SCENARIO_DIR, dir.join("scenarios"))
                .stdout(file("stdout"))
                .stderr(file("stderr"))
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break Some(status);
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().ok();
                    child.wait().ok();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            let read = |name| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
            let (stdout, stderr) = (read("stdout"), read("stderr"));
            let report = format!("{stdout}\n{stderr}");
            let status = status.unwrap_or_else(|| panic!("the child ran past 120 s:\n{report}"));
            assert!(status.success(), "{report}");
            // Positive evidence that its one test ran its scenarios to the end: a renamed or
            // filtered-out test would run nothing and still exit 0.
            assert!(
                stdout.contains("test result: ok. 1 passed; 0 failed"),
                "{report}"
            );
            assert!(
                stdout.contains(CHILD_DONE),
                "the scenarios did not finish:\n{report}"
            );
        }

        /// A loopback control URL whose server accepts connections and never answers, so a device
        /// stays registering instead of failing and tearing itself down mid-test.
        fn silent_control() -> String {
            static URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            URL.get_or_init(|| {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                std::thread::spawn(move || {
                    let held: Vec<_> = listener.incoming().flatten().collect();
                    drop(held);
                });
                url
            })
            .clone()
        }

        /// A server on `store` with its cache under `dir`, control silent, the port mapper off.
        fn offline(store: &Arc<RecordingStore>, dir: &std::path::Path) -> Server {
            let mut srv = server_on(store);
            srv.dir = Some(dir.to_path_buf());
            srv.control_url = Some(silent_control());
            srv.auth_key = Some("tskey-auth-test".into());
            srv.configure(|c| c.disable_port_mapper = true);
            srv
        }

        /// The restart: a store holding K2 (the write committed) and a cache written under K2
        /// boots K2 and replays its peer. A store still holding K (the K2 write failed) with the
        /// same cache supplies no peer.
        async fn restart_replays_a_cache_only_under_the_committed_key(dir: &std::path::Path) {
            for committed in [true, false] {
                let store = Arc::new(RecordingStore::default());
                let boot = server_on(&store).build_config().await.unwrap().key_state;
                let k2 = NodeKeyPair::new();
                let stored = if committed {
                    rotated(&boot, &k2)
                } else {
                    boot.clone()
                };
                store
                    .inner
                    .write_state(STATE_KEY, &serde_json::to_vec(&stored).unwrap())
                    .unwrap();
                std::fs::remove_dir_all(dir).ok();
                write_cache(&dir.join(NETMAP_CACHE_DIR), k2.public).await;

                let srv = offline(&store, dir);
                let want = if committed {
                    k2.public
                } else {
                    boot.node_key.public_key()
                };
                let config = srv.build_config().await.unwrap();
                assert_eq!(
                    config.key_state.node_key.public_key(),
                    want,
                    "registration key"
                );
                // Hold the child runtime's only blocking worker so tokio::fs cannot
                // read the cache before we subscribe. Registration only tells us the
                // runner queued the replay, not that the tracker processed it.
                let (ready, occupied) = tokio::sync::oneshot::channel();
                let (release, gate) = tokio::sync::oneshot::channel::<()>();
                let worker = tokio::task::spawn_blocking(move || {
                    ready.send(()).unwrap();
                    let _ = gate.blocking_recv();
                });
                occupied.await.unwrap();
                let dev = srv.device().await.expect("the device starts offline");
                let mut peers = dev.watch_netmap().await.unwrap();
                release.send(()).unwrap();
                worker.await.unwrap();
                // The tracker publishes even when a mismatched key withholds all
                // peers. In that case route lookups wait for a live map.
                tokio::time::timeout(Duration::from_secs(10), peers.changed())
                    .await
                    .expect("the tracker processed the replay")
                    .expect("the tracker is alive");
                assert_eq!(peers.borrow().len(), usize::from(committed));
                // The map does not depend on the key. The runner sets it after the tracker's update.
                let map = tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        if let Some(map) = dev.derp_map().await.unwrap() {
                            return map;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the cached DERP map answers while control is silent");
                assert_eq!(map.go_regions.as_ref().unwrap().len(), 1);
                if committed {
                    let route = std::net::IpAddr::from([100, 64, 0, 2]);
                    assert!(!dev.peers_with_route(route).await.unwrap().is_empty());
                }
                assert!(srv.close(Some(Duration::from_secs(10))).await);
            }
        }

        /// A configure hook may supply its own identity. A later rotation belongs to
        /// that identity, never to the store from which the server originally booted.
        async fn hook_identity_does_not_get_the_store_writer(dir: &std::path::Path) {
            let store = Arc::new(RecordingStore::default());
            let original = server_on(&store).build_config().await.unwrap().key_state;
            let mut srv = offline(&store, dir);
            srv.configure(|config| {
                config.disable_port_mapper = true;
                config.key_state = PersistState::default();
            });
            srv.start().await.expect("the hook identity starts offline");
            assert!(
                srv.key_writer.lock().unwrap().is_none(),
                "no writer for the substituted identity"
            );
            let restored = server_on(&store).build_config().await.unwrap().key_state;
            assert!(same_key(&restored, &original));
            assert!(srv.close(Some(Duration::from_secs(10))).await);
        }

        /// The runner owns every sender of the key-state watch, so `close` ends the writer of a
        /// started device and returns `true` with no key published.
        async fn close_ends_the_writer_of_a_started_device(dir: &std::path::Path) {
            let store = Arc::new(RecordingStore::default());
            let srv = offline(&store, dir);
            srv.start().await.expect("the device starts offline");
            assert!(srv.key_writer.lock().unwrap().is_some(), "a writer runs");
            assert!(srv.close(Some(Duration::from_secs(10))).await);
            assert_eq!(store.attempts().len(), 1, "only the creation write");
        }

        /// A device that cannot be reclaimed (a retained handle) makes `close` return `false`
        /// without waiting for its writer, even with no timeout.
        async fn close_does_not_wait_when_the_device_cannot_be_reclaimed(dir: &std::path::Path) {
            let store = Arc::new(RecordingStore::default());
            let srv = offline(&store, dir);
            let retained = srv
                .started()
                .await
                .expect("the device starts offline")
                .clone();
            let closed = tokio::time::timeout(Duration::from_secs(10), srv.close(None))
                .await
                .expect("close returned");
            assert!(!closed);
            drop(retained);
        }

        /// Two overlay stacks wired to each other, at `a` and `b`. They run until the set is dropped.
        async fn wired_stacks(
            a: std::net::Ipv4Addr,
            b: std::net::Ipv4Addr,
        ) -> (Channel, Channel, tokio::task::JoinSet<()>) {
            use ts_netstack_smoltcp::{HasChannel, netcore::NetstackControl};

            let (mut stack_a, mut stack_b) = ts_netstack_smoltcp::piped_pair(Default::default());
            let (chan_a, chan_b) = (stack_a.command_channel(), stack_b.command_channel());
            let mut stacks = tokio::task::JoinSet::new();
            stacks.spawn(async move {
                let _ = stack_a.run_tokio().await;
            });
            stacks.spawn(async move {
                let _ = stack_b.run_tokio().await;
            });
            chan_a.set_ips([a.into()]).await.unwrap();
            chan_b.set_ips([b.into()]).await.unwrap();
            (chan_a, chan_b, stacks)
        }

        /// The backend of a forwarded port asks the public `Device::whois` who is calling. The
        /// caller is a peer the device knows from its netmap cache.
        async fn whois_names_the_caller_of_a_forwarded_port(dir: &std::path::Path) {
            use ts_netstack_smoltcp::CreateSocket;
            use ts_runtime::serve::{ResolvedPort, ServeManager};

            let store = Arc::new(RecordingStore::default());
            let boot = server_on(&store).build_config().await.unwrap().key_state;
            std::fs::remove_dir_all(dir.join(NETMAP_CACHE_DIR)).ok();
            write_cache(&dir.join(NETMAP_CACHE_DIR), boot.node_key.public_key()).await;
            let mut srv = offline(&store, dir);
            // WhoIs reads the caller's grants too, which needs a registered node unless the shields
            // are up.
            srv.configure(|c| {
                c.disable_port_mapper = true;
                c.block_incoming = true;
            });
            let dev = srv.device().await.expect("the device starts offline");
            let caller = std::net::Ipv4Addr::new(100, 64, 0, 2);
            let peer = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if let Some(who) = dev.whois((caller, 0).into()).await.unwrap() {
                        return who.node.stable_id;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the cached peer is known");

            // This device is offline, so its Serve runs on a stack wired to the caller's.
            let me = std::net::Ipv4Addr::new(100, 64, 0, 1);
            let (srv_stack, cli_stack, _stacks) = wired_stacks(me, caller).await;
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let to = backend.local_addr().unwrap().to_string();
            let manager = ServeManager::new(srv_stack, me).with_whois(&dev.runtime);
            let _accepted = manager.set(
                Default::default(),
                std::collections::BTreeMap::from([(
                    5432,
                    ResolvedPort {
                        target: crate::ServeTarget::TcpForward { to },
                        acceptor: None,
                    },
                )]),
            );
            // The port binds in its own task, so the first dials may be refused.
            let _conn = tokio::time::timeout(Duration::from_secs(10), async {
                for port in 40000.. {
                    let dial = cli_stack.tcp_connect((caller, port).into(), (me, 5432).into());
                    if let Ok(conn) = dial.await {
                        return conn;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                unreachable!()
            })
            .await
            .expect("the serve port accepts");
            let (_inbound, seen) = tokio::time::timeout(Duration::from_secs(10), backend.accept())
                .await
                .expect("the forward dials its backend")
                .unwrap();

            let id = |who: Option<crate::WhoIs>| who.map(|who| who.node.stable_id);
            assert_eq!(id(dev.whois(seen).await.unwrap()), Some(peer.clone()));
            let tcp = dev.whois_proto(crate::WhoIsProto::Tcp, seen).await.unwrap();
            assert_eq!(id(tcp), Some(peer));
            let udp = dev.whois_proto(crate::WhoIsProto::Udp, seen).await.unwrap();
            assert_eq!(id(udp), None, "a UDP socket on that port is someone else");
            assert!(srv.close(Some(Duration::from_secs(10))).await);
        }

        /// `TSNET_FORCE_LOGIN` is set in this child. An identity created by this start is logging in
        /// already, so only one found in the store or directory is logged in again.
        async fn only_a_stored_identity_is_forced_to_log_in(dir: &std::path::Path) {
            let forced = |srv: &Server| srv.forced_login.lock().unwrap().is_some();
            let store = Arc::new(RecordingStore::default());
            for restored in [false, true] {
                let srv = offline(&store, &dir.join("force-store"));
                srv.start().await.expect("the device starts offline");
                assert_eq!(forced(&srv), restored, "store");
                if restored {
                    let up = srv.up(Some(Duration::from_millis(100))).await;
                    assert!(
                        matches!(up, Err(Error::Registration(RegistrationError::Timeout))),
                        "{:?}",
                        up.err()
                    );
                }
                assert!(srv.close(Some(Duration::from_secs(10))).await);
            }
            for restored in [false, true] {
                let mut srv = offline(&store, &dir.join("force-dir"));
                srv.store = None;
                srv.start().await.expect("the device starts offline");
                assert_eq!(forced(&srv), restored, "dir");
                assert!(srv.close(Some(Duration::from_secs(10))).await);
            }
        }

        /// A server with nothing but its directory gives out the certificate that is stored in `certs`, before
        /// control answers.
        #[cfg(feature = "acme")]
        async fn a_server_gives_out_a_certificate_of_its_directory(dir: &std::path::Path) {
            const NAME: &str = "self.example.ts.net";
            let dir = &dir.join("certificates");
            let server = || {
                let mut srv = offline(&Arc::new(RecordingStore::default()), dir);
                srv.store = None;
                srv
            };
            let boot = server().build_config().await.unwrap().key_state;
            write_cache(&dir.join(NETMAP_CACHE_DIR), boot.node_key.public_key()).await;
            let cert = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
            let (chain, key) = (cert.cert.pem(), cert.key_pair.serialize_pem());
            std::fs::create_dir_all(dir.join(CERT_DIR)).unwrap();
            let file = dir.join(CERT_DIR).join(format!("{NAME}.pem"));
            std::fs::write(file, format!("{key}{chain}")).unwrap();

            let srv = server();
            let pair = srv.cert_pair(NAME, None).await;
            assert_eq!(pair.expect("the stored certificate").0, chain);
            assert!(srv.close(Some(Duration::from_secs(10))).await);
        }

        /// The update-check preference starts from the configuration and changes on a live device.
        async fn the_update_check_preference_can_change(dir: &std::path::Path) {
            let store = Arc::new(RecordingStore::default());
            let mut srv = offline(&store, dir);
            srv.configure(|config| {
                config.disable_port_mapper = true;
                config.auto_update_check = true;
            });
            let dev = srv.started().await.expect("the device starts offline");
            assert!(dev.auto_update_check());
            dev.set_auto_update_check(false);
            assert!(!dev.auto_update_check());
            assert!(srv.close(Some(Duration::from_secs(10))).await);
        }

        /// The public host keys of the SSH server on port 22 are advertised for exactly as long as
        /// it runs. A server on another port works, and is not advertised.
        #[cfg(feature = "ssh")]
        async fn a_running_ssh_server_advertises_its_host_keys(dir: &std::path::Path) {
            let store = Arc::new(RecordingStore::default());
            let srv = offline(&store, dir);
            let dev = srv.started().await.expect("the device starts offline");
            let servers = dev.runtime.ssh_servers();
            let config = || {
                let ed25519 = russh::keys::Algorithm::Ed25519;
                let key = russh::keys::PrivateKey::random(&mut rand::rng(), ed25519).unwrap();
                russh::server::Config {
                    keys: vec![key],
                    ..Default::default()
                }
            };
            let any = std::net::Ipv4Addr::UNSPECIFIED;
            let other = dev.tcp_listen((any, 2222).into()).await.unwrap();
            type Shell = crate::ssh::ChannelServer<crate::ssh::ShellHandler>;
            let mut other = Box::pin(dev.clone().serve_ssh_on::<Shell>(config(), other));
            // One poll takes it to its accept loop.
            let polled = tokio::time::timeout(Duration::ZERO, &mut other).await;
            assert!(polled.is_err(), "it serves");
            assert!(!servers.is_running(), "port 2222 is not Tailscale SSH");

            let config = config();
            let expected = crate::ssh::host_key_public_strings(&config);
            let server = tokio::spawn(dev.clone().listen_ssh(config, (any, 22).into()));
            tokio::time::timeout(Duration::from_secs(10), async {
                while !servers.is_running() {
                    assert!(!server.is_finished(), "the server listens");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the server starts");
            assert_eq!(servers.host_keys(), expected);

            server.abort();
            assert!(server.await.unwrap_err().is_cancelled());
            assert!(!servers.is_running());
            let polled = tokio::time::timeout(Duration::ZERO, &mut other).await;
            assert!(polled.is_err(), "the other server still serves");
            drop(other);

            crate::ssh::accepting_ends_the_login_deadline(dev.clone()).await;
            assert!(srv.close(Some(Duration::from_secs(10))).await);
        }

        /// A node that may use Funnel on ports 443 and 8443.
        fn node_with_funnel() -> crate::NodeInfo {
            let mut me = crate::tests::dual_stack_peer();
            for cap in [
                "https",
                "funnel",
                "https://tailscale.com/cap/funnel-ports?ports=443,8443",
            ] {
                me.cap_map.insert(cap.into(), Vec::new());
            }
            me
        }

        /// Public connections come over the PeerAPI. Without one, a listener for them alone is an
        /// error, and one that also serves the tailnet is not.
        #[cfg(feature = "tun")]
        async fn listen_funnel_needs_the_peerapi(dir: &std::path::Path) {
            // Without the netmap that an earlier scenario cached in `dir`: from its self node, a device
            // in TUN mode would create the interface, which fails without root and stops the device.
            let dir = &dir.join("funnel-peerapi");
            for (tun, peerapi_port) in [
                (false, None),
                (false, Some(41641)),
                (true, None),
                (true, Some(41641)),
            ] {
                let store = Arc::new(RecordingStore::default());
                let mut srv = offline(&store, dir);
                srv.tun = tun.then(TunSpec::default);
                srv.configure(move |c| {
                    c.disable_port_mapper = true;
                    c.peerapi_port = peerapi_port;
                });
                let dev = srv.device().await.expect("the device starts offline");
                let me = node_with_funnel();
                let cfg = super::super::tests::dummy_serve_config();
                let listen = async |opts: FunnelOptions| {
                    let listening = opts.with_tls(test_acceptor()).listen(dev, &me, &cfg);
                    tokio::time::timeout(Duration::from_secs(10), listening)
                        .await
                        .expect("at once")
                };
                match (peerapi_port, listen(FunnelOptions::funnel_only()).await) {
                    (Some(_), Ok(listener)) => drop(listener),
                    (None, Err(ts_control::FunnelError::Listen { detail, .. })) => {
                        assert!(detail.contains("`peerapi_port`"), "{detail}");
                        let listener = listen(FunnelOptions::default()).await;
                        drop(listener.expect("listening on the tailnet"));
                    }
                    (_, other) => panic!("{peerapi_port:?}: {:?}", other.err()),
                }
                assert!(srv.close(Some(Duration::from_secs(10))).await);
            }
        }

        /// A caller's acceptor is used in place of the node's certificate, which this node cannot
        /// get: control never answers. The access gate still comes first.
        async fn listen_funnel_uses_the_callers_acceptor(dir: &std::path::Path) {
            use ts_netstack_smoltcp::CreateSocket;

            let store = Arc::new(RecordingStore::default());
            let mut srv = offline(&store, dir);
            // Public connections come over the PeerAPI.
            srv.configure(|c| c.peerapi_port = Some(41641));
            let dev = srv.device().await.expect("the device starts offline");
            let me = node_with_funnel();
            let listen = async |port| {
                let cfg = crate::ServeConfig {
                    port,
                    ..super::super::tests::dummy_serve_config()
                };
                let opts = FunnelOptions::funnel_only().with_tls(test_acceptor());
                tokio::time::timeout(Duration::from_secs(10), opts.listen(dev, &me, &cfg))
                    .await
                    .expect("no certificate is requested")
            };
            let mut listener = listen(443).await.expect("listening");

            // A public client arrives through the relay, as a stream on the overlay.
            let relay = std::net::Ipv4Addr::new(100, 64, 0, 3);
            let node = std::net::Ipv4Addr::new(100, 64, 0, 1);
            let (node_stack, relay_stack, _stacks) = wired_stacks(node, relay).await;
            let ingress = node_stack.tcp_listen((node, 1).into()).await.unwrap();
            let (overlay, client) = tokio::join!(
                ingress.accept(),
                relay_stack.tcp_connect((relay, 40000).into(), (node, 1).into())
            );
            let sink = dev.runtime.funnel_ingress_slot().lock().unwrap()["node.example.ts.net:443"]
                .clone();
            let arrived = ts_runtime::funnel::IngressConn {
                target: "funnel.invalid:443".into(),
                src: "203.0.113.9:5555".into(),
                stream: overlay.unwrap(),
            };
            assert!(sink.try_send(arrived).is_ok());
            // The handshake fails unless the client is shown exactly the caller's certificate.
            let handshake = ts_tls_util::connect_pinned(
                ts_tls_util::ServerName::try_from("funnel.invalid").unwrap(),
                TEST_CERT_SHA256,
                client.unwrap(),
            );
            let (tls, accepted) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(handshake, listener.recv())
            })
            .await
            .expect("the handshake ends");
            tls.expect("the caller's certificate");
            assert_eq!(accepted.expect("a connection").src, "203.0.113.9:5555");

            // The port is taken until its listener closes.
            assert!(matches!(
                listen(443).await,
                Err(ts_control::FunnelError::Listen { port: 443, .. })
            ));
            assert!(!sink.is_closed());
            drop(listener);
            listen(443).await.expect("the port is free again");

            assert!(matches!(
                listen(22).await,
                Err(ts_control::FunnelError::PortNotAllowed(22))
            ));
            assert!(srv.close(Some(Duration::from_secs(10))).await);
        }

        /// Verify multi-port Funnel alongside an existing Serve config on one of the ports:
        /// - Two Funnel ports (443 and 8443) run simultaneously; closing one leaves the other live.
        /// - When Serve already uses port 443, `listen_funnel` without `funnel_only` fails with
        ///   `FunnelError::Listen` ("listener already open"), while `funnel_only` succeeds.
        async fn listen_funnel_respects_serve_config_port_and_runs_multiple_ports(
            dir: &std::path::Path,
        ) {
            let store = Arc::new(RecordingStore::default());
            let mut srv = offline(&store, dir);
            // Public connections come over the PeerAPI.
            srv.configure(|c| c.peerapi_port = Some(41641));
            let dev = srv.device().await.expect("the device starts offline");
            let mut me = crate::tests::dual_stack_peer();
            for cap in [
                "https",
                "funnel",
                "https://tailscale.com/cap/funnel-ports?ports=443,8443,9443",
            ] {
                me.cap_map.insert(cap.into(), Vec::new());
            }

            let listen = async |port: u16, funnel_only: bool| {
                let cfg = crate::ServeConfig {
                    port,
                    ..super::super::tests::dummy_serve_config()
                };
                let opts = if funnel_only {
                    FunnelOptions::funnel_only().with_tls(test_acceptor())
                } else {
                    FunnelOptions::default().with_tls(test_acceptor())
                };
                tokio::time::timeout(Duration::from_secs(10), opts.listen(dev, &me, &cfg))
                    .await
                    .expect("no certificate is requested")
            };

            // 1. Two Funnel ports live side by side; duplicate on 443 is refused; closing 443
            //    keeps 8443 advertised and serving.
            let ln443 = listen(443, true).await.expect("funnel 443");
            let ln8443 = listen(8443, true).await.expect("funnel 8443");
            assert!(matches!(
                listen(443, true).await,
                Err(ts_control::FunnelError::Listen { port: 443, .. })
            ));
            assert!(
                dev.runtime
                    .ingress_active_flag()
                    .load(std::sync::atomic::Ordering::Relaxed)
            );

            drop(ln443);
            tokio::time::timeout(Duration::from_secs(5), async {
                while dev
                    .runtime
                    .funnel_ingress_slot()
                    .lock()
                    .unwrap()
                    .contains_key("node.example.ts.net:443")
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("443 withdrawn");
            assert!(
                dev.runtime
                    .funnel_ingress_slot()
                    .lock()
                    .unwrap()
                    .contains_key("node.example.ts.net:8443")
            );
            assert!(
                dev.runtime
                    .ingress_active_flag()
                    .load(std::sync::atomic::Ordering::Relaxed)
            );
            drop(ln8443);

            // 2. Serve config already using port 443:
            //    - `listen_funnel` with `funnel_only = false` fails with the Serve-conflict detail
            //      before ordering a certificate or binding.
            //    - `listen_funnel` with `funnel_only = true` succeeds on port 443.
            let mut serve_state = ts_control::ServeState::default();
            serve_state.tcp.insert(
                443,
                ts_control::TcpPortHandler {
                    tcp_forward: "127.0.0.1:8080".into(),
                    ..Default::default()
                },
            );
            let mgr = ts_runtime::serve::ServeManager::new(
                dev.channel.clone(),
                std::net::Ipv4Addr::new(100, 64, 0, 1),
            );
            let mut resolved = std::collections::BTreeMap::new();
            resolved.insert(
                443,
                ts_runtime::serve::ResolvedPort {
                    target: ts_control::ServeTarget::TcpForward {
                        to: "127.0.0.1:8080".into(),
                    },
                    acceptor: None,
                },
            );
            let _serve_rx = mgr.set(serve_state, resolved);
            *dev.serve.lock().unwrap() = Some(mgr);

            let err = listen(443, false)
                .await
                .expect_err("tailnet+funnel must fail when serve owns port 443");
            assert!(
                matches!(
                    &err,
                    ts_control::FunnelError::Listen { port: 443, detail }
                        if detail == "port already used by serve config"
                ),
                "expected Serve conflict detail, got: {err:?}"
            );

            let public_only_443 = listen(443, true)
                .await
                .expect("funnel_only succeeds alongside serve on port 443");

            // 3. Mirror order: Funnel with `funnel_only = false` holds port 8443 on the tailnet;
            //    `set_serve_config` targeting 8443 is refused with BadRequest (before waiting for
            //    netmap/certs), while `funnel_only = true` on 443 does not hold a tailnet port.
            let tailnet_8443 = listen(8443, false).await.expect("tailnet+funnel 8443");
            assert!(dev.funnel.has_tailnet_port(8443));
            assert!(!dev.funnel.has_tailnet_port(443));

            let mut conflict_serve = ts_control::ServeState::default();
            conflict_serve.tcp.insert(
                8443,
                ts_control::TcpPortHandler {
                    tcp_forward: "127.0.0.1:9090".into(),
                    ..Default::default()
                },
            );
            let serve_err = dev
                .set_serve_config(conflict_serve)
                .await
                .expect_err("serve config must be refused on port held by tailnet Funnel");
            assert_eq!(
                serve_err,
                crate::Error::Internal(crate::InternalErrorKind::BadRequest)
            );
            assert!(
                !dev.get_serve_config().has_tcp_port(8443),
                "refused serve config must not be stored"
            );

            drop(tailnet_8443);
            assert!(!dev.funnel.has_tailnet_port(8443));
            drop(public_only_443);

            // 4. Post-certificate re-check in `set_serve_config`: port 8443 is free at the
            //    pre-cert check, then Funnel claims 8443 during the cert wait. The re-check
            //    under `self.serve` must refuse the Serve update and leave it unstored.
            let mut raced_serve = ts_control::ServeState::default();
            raced_serve.tcp.insert(
                8443,
                ts_control::TcpPortHandler {
                    tcp_forward: "127.0.0.1:9100".into(),
                    ..Default::default()
                },
            );
            let mut held_reservation = None;
            let post_cert_serve_err = dev
                .set_serve_config_inner(
                    raced_serve,
                    async {
                        held_reservation = dev.funnel.reserve_tailnet(8443, true);
                        assert!(held_reservation.is_some());
                    },
                    Some(std::net::Ipv4Addr::new(100, 64, 0, 1)),
                )
                .await
                .expect_err("post-cert re-check must refuse serve config when Funnel claims port");
            assert_eq!(
                post_cert_serve_err,
                crate::Error::Internal(crate::InternalErrorKind::BadRequest)
            );
            assert!(
                !dev.get_serve_config().has_tcp_port(8443),
                "post-cert refused serve config must not be stored"
            );
            drop(held_reservation);

            // 5. Post-certificate re-check in `listen_funnel_on`: port 8443 is free at the
            //    pre-cert check, then Serve claims 8443 during the cert wait. The re-check
            //    before tailnet bind must refuse with the Serve-conflict detail.
            let cfg_8443 = ts_control::ServeConfig {
                name: "node.example.ts.net".to_owned(),
                port: 8443,
                target: ts_control::ServeTarget::Accept,
            };
            let post_cert_funnel_err = dev
                .listen_funnel_on_inner(
                    &me,
                    &cfg_8443,
                    ts_control::FunnelOptions { funnel_only: false },
                    Some(test_acceptor()),
                    async {
                        let mut mid_serve = ts_control::ServeState::default();
                        mid_serve.tcp.insert(
                            8443,
                            ts_control::TcpPortHandler {
                                tcp_forward: "127.0.0.1:9100".into(),
                                ..Default::default()
                            },
                        );
                        let slot = dev.serve.lock().unwrap();
                        let _rx = slot
                            .as_ref()
                            .unwrap()
                            .set(mid_serve, std::collections::BTreeMap::new());
                    },
                )
                .await
                .expect_err("post-cert re-check must refuse Funnel when Serve claims port");
            assert!(
                matches!(
                    &post_cert_funnel_err,
                    ts_control::FunnelError::Listen { port: 8443, detail }
                        if detail == "port already used by serve config"
                ),
                "expected post-cert Serve conflict detail, got: {post_cert_funnel_err:?}"
            );

            // Clear Serve config so subsequent cleanup is tidy.
            {
                let slot = dev.serve.lock().unwrap();
                let _rx = slot.as_ref().unwrap().set(
                    ts_control::ServeState::default(),
                    std::collections::BTreeMap::new(),
                );
            }

            // 6. Close-then-Serve teardown: dropping a tailnet Funnel listener and immediately
            //    setting Serve on its port drains the closed manager before binding.
            let transient_8443 = listen(8443, false).await.expect("tailnet+funnel 8443");
            drop(transient_8443);
            let mut takeover_serve = ts_control::ServeState::default();
            takeover_serve.tcp.insert(
                8443,
                ts_control::TcpPortHandler {
                    tcp_forward: "127.0.0.1:9090".into(),
                    ..Default::default()
                },
            );
            let _takeover_rx = dev
                .set_serve_config_inner(
                    takeover_serve,
                    std::future::ready(()),
                    Some(std::net::Ipv4Addr::new(100, 64, 0, 1)),
                )
                .await
                .expect("serve config succeeds immediately after Funnel listener drops");
            // Serve binds the port only once the socket of that listener is closed.
            assert!(!dev.funnel.is_closing(&[8443]));
            assert!(dev.get_serve_config().has_tcp_port(8443));

            // 7. A TLS listener and Serve refuse each other's port as well, and Serve takes the port
            //    over from a TLS listener that was just dropped.
            let tls = async |port| {
                let cfg = ts_control::ServeConfig {
                    name: "node.example.ts.net".to_owned(),
                    port,
                    target: ts_control::ServeTarget::Accept,
                };
                dev.listen_tls_streams_inner(&cfg, Some(test_acceptor()))
                    .await
            };
            let serve = async |port| {
                let mut state = ts_control::ServeState::default();
                let handler = ts_control::TcpPortHandler {
                    tcp_forward: "127.0.0.1:9090".into(),
                    ..Default::default()
                };
                state.tcp.insert(port, handler);
                let ip = Some(std::net::Ipv4Addr::new(100, 64, 0, 1));
                dev.set_serve_config_inner(state, std::future::ready(()), ip)
                    .await
            };
            assert!(matches!(
                tls(8443).await,
                Err(ts_control::FunnelError::Listen { port: 8443, .. })
            ));
            let open = tls(9443).await.expect("the port is free");
            assert!(tls(9443).await.is_err() && serve(9443).await.is_err());
            // Funnel sees it too, before it asks for a certificate.
            assert!(matches!(
                listen(9443, false).await,
                Err(ts_control::FunnelError::Listen { port: 9443, detail })
                    if detail == "listener already open"
            ));
            assert!(!dev.get_serve_config().has_tcp_port(9443));
            drop(open);
            let reopened = tls(9443).await.expect("the listener is closed");
            drop(reopened);
            let _serve_rx = serve(9443).await.expect("the listener is closed");
            // The socket closes in a task of its own, so one round proves little.
            for port in 9500..9550 {
                drop(tls(port).await.expect("the port is free"));
                let _serve_rx = serve(port).await.expect("the listener is closed");
                assert!(!dev.tls.is_closing(&[port]));
            }
            // And the other way round: a TLS or Funnel listener binds a port that Serve just gave up.
            for port in 9600..9650 {
                let _serve_rx = serve(port).await.expect("the port is free");
                // Serve binds in a task of its own.
                tokio::time::sleep(Duration::from_millis(5)).await;
                let _serve_rx = serve(9443).await.expect("no listener has the port");
                drop(dev.bind_tls_port(port).await.expect("Serve gave it up"));
            }
            let _serve_rx = serve(9443).await.expect("no listener has the port");
            assert!(dev.get_serve_config().has_tcp_port(9443));

            // 8. If nothing drives the runtime that opened a listener or set the Serve config any more,
            //    those listeners never close. A new one that waits for them still ends when the device
            //    stops.
            let undriven = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let opens = [
                Box::pin(tls(9700)) as std::pin::Pin<Box<dyn Future<Output = _>>>,
                Box::pin(listen(443, false)),
            ];
            for mut open in opens {
                // Only what they spawn goes to the other runtime.
                let open = std::future::poll_fn(|cx| {
                    let _other = undriven.enter();
                    open.as_mut().poll(cx)
                });
                drop(open.await.expect("the port is free"));
            }
            {
                // Without a call that waits: only the spawns go to the other runtime.
                let _other = undriven.enter();
                let serve = dev.serve.lock().unwrap();
                let serve = serve.as_ref().expect("Serve is set up");
                let _serve_rx = serve.set(Default::default(), Default::default());
            }
            // The listeners of the config before still close: they were told to before `set` returned.
            let free = async {
                while dev
                    .tcp_listen((std::net::Ipv4Addr::UNSPECIFIED, 9443).into())
                    .await
                    .is_err()
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let free = tokio::time::timeout(Duration::from_secs(10), free).await;
            free.expect("the old listener closes");
            // The first two wait for a listener of their own kind, the last one for Serve.
            let mut waits = [
                (
                    9700,
                    Box::pin(tls(9700)) as std::pin::Pin<Box<dyn Future<Output = _>>>,
                ),
                (443, Box::pin(listen(443, false))),
                (9701, Box::pin(tls(9701))),
            ];
            for (port, wait) in &mut waits {
                let waits = tokio::time::timeout(Duration::from_millis(100), wait).await;
                assert!(waits.is_err(), "{port} waits");
            }
            dev.stop();
            for (port, wait) in waits {
                let ended = tokio::time::timeout(Duration::from_secs(10), wait).await;
                assert!(
                    matches!(
                        ended.expect("the stop ends the wait"),
                        Err(ts_control::FunnelError::Listen { port: p, .. }) if p == port
                    ),
                    "{port}"
                );
            }
            undriven.shutdown_background();

            assert!(srv.close(Some(Duration::from_secs(10))).await);
        }

        /// SHA-256 of the DER form of the certificate in [`test_acceptor`].
        const TEST_CERT_SHA256: [u8; 32] = [
            0xbc, 0x89, 0x84, 0x60, 0x65, 0x2b, 0x29, 0x78, 0x14, 0x9d, 0x95, 0xe4, 0xff, 0x06,
            0x79, 0xff, 0x39, 0xc6, 0x6b, 0xd6, 0x11, 0xb8, 0x8e, 0x7f, 0x46, 0xd5, 0xb8, 0x51,
            0x9d, 0x23, 0xcd, 0xb0,
        ];

        // Test-only, self-signed funnel.invalid certificate (with DNS SAN funnel.invalid)
        // and PKCS#8 Ed25519 key with an all-zero seed.
        fn test_acceptor() -> crate::TlsAcceptor {
            let cert = b"-----BEGIN CERTIFICATE-----
MIIBJzCB2qADAgECAgEBMAUGAytlcDAZMRcwFQYDVQQDDA5mdW5uZWwuaW52YWxp
ZDAeFw0yNjEyMjUwMjMxMDVaFw0zNjEyMjIwMjMxMDVaMBkxFzAVBgNVBAMMDmZ1
bm5lbC5pbnZhbGlkMCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOm
OsBIoYtZ2imjRzBFMB0GA1UdDgQWBBSMMMl+f9VGDOO5YttM11h57s2KvTAZBgNV
HREEEjAQgg5mdW5uZWwuaW52YWxpZDAJBgNVHRMEAjAAMAUGAytlcANBADUAyRwZ
oQfsp+u1Orht+GRFigmn1i3fGBFsjRv7hlwl4U8f9bjt4cxxtywySuHjk90ztQBa
ptko7czCEvtVqQU=
-----END CERTIFICATE-----";
            let key = b"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-----END PRIVATE KEY-----";
            ts_control::tls_acceptor(ts_control::certified_key_from_pem(cert, key).unwrap())
                .unwrap()
        }

        /// Change the working directory only in this isolated child. A relative FileStore
        /// must commit a rotation to the file it read at boot, even after a directory change.
        async fn relative_file_store_keeps_its_boot_path(dir: &std::path::Path) {
            let original = std::env::current_dir().unwrap();
            let later = dir.join("later");
            std::fs::create_dir_all(&later).unwrap();
            std::env::set_current_dir(dir).unwrap();
            let root = std::env::current_dir().unwrap();
            let mut srv = Server::new();
            srv.dir = Some(PathBuf::from("profile"));
            let dest = srv.key_dest().unwrap();
            std::env::set_current_dir(&later).unwrap();
            let (cfg, _) = srv.build_config_at(dest).await.unwrap();
            assert_eq!(
                cfg.netmap_cache_dir,
                Some(root.join("profile").join(NETMAP_CACHE_DIR))
            );
            assert_eq!(cfg.cert_dir, Some(root.join("profile").join(CERT_DIR)));
            assert!(root.join("profile").join(STATE_FILE).exists());
            std::env::set_current_dir(&root).unwrap();

            srv.store = Some(Arc::new(FileStore::new("state")));
            srv.dir = Some(PathBuf::from("separate"));
            let cfg = srv.build_config().await.unwrap();
            assert_eq!(
                cfg.netmap_cache_dir,
                Some(root.join("separate").join(NETMAP_CACHE_DIR))
            );
            assert_eq!(cfg.cert_dir, Some(root.join("separate").join(CERT_DIR)));
            let boot = cfg.key_state;
            let (tx, rx) = watch::channel(boot.clone());
            let writer = srv
                .key_dest()
                .unwrap()
                .unwrap()
                .spawn_writer(rx, unheld(), false);
            std::env::set_current_dir(&later).unwrap();
            let k2 = NodeKeyPair::new();
            tx.send_replace(rotated(&boot, &k2));
            drop(tx);
            writer.await.unwrap();
            std::env::set_current_dir(original).unwrap();

            assert!(!later.join("state").join(STATE_FILE).exists());
            let mut restart = Server::new();
            restart.store = Some(Arc::new(FileStore::new(dir.join("state"))));
            let reloaded = restart.build_config().await.unwrap().key_state;
            assert_eq!(reloaded.node_key.public_key(), k2.public);
        }

        #[test]
        #[ignore = "run by its parent, in a process with the experiment opt-in"]
        fn real_device_scenarios() {
            let dir = PathBuf::from(std::env::var_os(SCENARIO_DIR).expect("run by its parent"));
            tokio::runtime::Builder::new_multi_thread()
                .max_blocking_threads(1)
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    relative_file_store_keeps_its_boot_path(&dir).await;
                    restart_replays_a_cache_only_under_the_committed_key(&dir).await;
                    hook_identity_does_not_get_the_store_writer(&dir).await;
                    close_ends_the_writer_of_a_started_device(&dir).await;
                    close_does_not_wait_when_the_device_cannot_be_reclaimed(&dir).await;
                    whois_names_the_caller_of_a_forwarded_port(&dir).await;
                    only_a_stored_identity_is_forced_to_log_in(&dir).await;
                    listen_funnel_uses_the_callers_acceptor(&dir).await;
                    #[cfg(feature = "tun")]
                    listen_funnel_needs_the_peerapi(&dir).await;
                    listen_funnel_respects_serve_config_port_and_runs_multiple_ports(&dir).await;
                    #[cfg(feature = "acme")]
                    a_server_gives_out_a_certificate_of_its_directory(&dir).await;
                    the_update_check_preference_can_change(&dir).await;
                    #[cfg(feature = "ssh")]
                    a_running_ssh_server_advertises_its_host_keys(&dir).await;
                });
            println!("{CHILD_DONE}");
        }
    }
}

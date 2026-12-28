use std::{
    collections::HashMap,
    marker::PhantomData,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use russh::{
    Channel, ChannelId, ChannelOpenFailure, Pty, Sig,
    keys::Certificate,
    server::{Auth, ChannelOpenHandle, Handle, Msg, Session, VerifiedPublicKey},
};
use tokio::{
    sync::{mpsc, mpsc::UnboundedSender, watch},
    task::JoinSet,
    time::Instant,
};

use ts_control::{SshAction, SshConnIdentity, SshPolicy, SshRequestedUser};

use crate::{
    Device,
    ssh::{
        SshAccept, SshDecision, SshDenyReason, TailnetServer,
        account::{Accounts, ResolvedUser},
    },
};

type Request = (ChannelId, ChannelEvent);

/// Everything a per-channel handler is told about the connection that opened it.
///
/// Built once per connection by the fail-closed authorization in
/// [`auth_none`][russh::server::Handler::auth_none] and handed to every channel opened on it.
///
/// Only the server makes one.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ChannelContext {
    /// The authorization decision. Its [`local_user`][SshAccept::local_user] is the policy-mapped
    /// identity the session must run as, and its `recorders` / `on_recording_failure` are the
    /// session-recording obligation the handler has to honor.
    pub accept: SshAccept,
    /// The username the client presented (Go's `sshUser`, before the policy's user mapping).
    pub ssh_user: String,
    /// The tailnet address the connection came from.
    pub remote: SocketAddr,
    /// The connecting tailnet peer, when the source address resolved to one.
    pub src_node: Option<crate::NodeInfo>,
    /// The login name of that peer's owner, as control supplies it. For a tagged peer, control
    /// names the user `tagged-devices`.
    pub src_login: String,
    /// Identifier shared by every session multiplexed on this connection, recorded in a session
    /// recording's cast header so the recordings of one connection can be grouped.
    pub conn_id: String,
    /// The local account that the login was judged for, if the handler needs one (Go
    /// `conn.localUser`). A session runs as this one, and nobody looks its name up again to decide it.
    pub(super) account: Option<ResolvedUser>,
    /// Whether the session of this channel still runs. A session that lets something run on when its
    /// client leaves subscribes to it, and is then known to the server until that has ended too.
    pub(super) running: watch::Sender<Running>,
}

/// Handler for a channel session.
pub trait ChannelHandler: Sized {
    /// Error this handler produces.
    type Error: Into<std::io::Error> + std::error::Error;

    /// Whether this handler streams its session to the policy's `recorders`.
    ///
    /// **This is a fail-closed gate, not a hint.** A policy rule with a non-empty `recorders` list
    /// obliges the server to record the session; a handler that leaves this `false` is refused
    /// such a connection outright rather than silently running it un-recorded. Only set it to
    /// `true` in a handler that actually calls
    /// [`SessionRecording`][crate::ssh::recording::SessionRecording].
    const RECORDS_SESSION: bool = false;

    /// Whether this handler enforces [`SshAccept::session_duration_nanos`] by terminating the
    /// session when the deadline elapses (Go `ssh/tailssh/tailssh.go:1464-1472`).
    ///
    /// **This is a fail-closed gate, not a hint.** A policy action with a positive
    /// `sessionDuration` is refused for any handler that leaves this `false`, so a session never
    /// outlives its authorized cap.
    const ENFORCES_SESSION_DURATION: bool = false;

    /// Whether a session runs as the local account that the policy names. A login is then refused,
    /// with the reason, if this host does not have the account (Go `clientAuth`,
    /// `ssh/tailssh/tailssh.go:488-508`). Leave it `false` in a handler that runs in-process.
    const NEEDS_LOCAL_USER: bool = false;

    /// Construct a new per-channel handler.
    ///
    /// `ctx` carries the single fail-closed authorization decision made in
    /// [`auth_none`][russh::server::Handler::auth_none]. Handlers MUST NOT re-evaluate policy or
    /// substitute a different user — the accepted identity is the sole authorization source.
    ///
    /// This is `async` because a handler may have to reach the network before the session may
    /// start: a recorded session dials its recorder here, and a session that must be recorded but
    /// cannot be is refused by returning `Err` — so the shell is never spawned first and recorded
    /// second.
    fn new(
        handle: tokio::runtime::Handle,
        channel_id: ChannelId,
        session: Handle,
        dev: Arc<Device>,
        ctx: &ChannelContext,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Handle an event from the channel.
    fn handle_event(
        &mut self,
        event: &ChannelEvent,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// End the session, because the policy no longer allows it. Nothing follows this.
    ///
    /// The default handles a [`ChannelEvent::Close`]. A handler that lets something run on when its
    /// client leaves has to stop it here.
    ///
    /// Nothing follows a [`ChannelEvent::Close`] either, so a handler that had one is not told of a
    /// revocation after it. [`ShellHandler`][crate::ssh::ShellHandler] does end its shell then.
    fn terminate(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.handle_event(&ChannelEvent::Close)
    }
}

/// Implementation of [`russh::server::Handler`] which provides per-channel session
/// handlers using a parametric [`ChannelHandler`].
///
/// Primary motivation is to support custom console or TUI sessions over tailnet SSH
/// connections.
///
/// # Authentication and authorization
///
/// Incoming connections are gated by the control-pushed Tailscale SSH policy: [`auth_none`]
/// resolves the source IP to a known tailnet peer and evaluates the policy via
/// [`Device::authorize_ssh`][crate::Device::authorize_ssh] (fail-closed — an unknown peer, an
/// absent policy, or a non-matching policy all reject). The `ssh` policy block's accept/reject
/// rules, principal matching, and SSH-user mapping are honored.
///
/// A rule that **demands** session recording (non-empty `recorders`) is honored by handlers that
/// declare [`ChannelHandler::RECORDS_SESSION`] — [`ShellHandler`][crate::ssh::ShellHandler] streams
/// the session to the recorders and applies `onRecordingFailure`. For any other handler the
/// connection is refused **fail-closed** rather than silently run without the recording the
/// policy demanded (see [`auth_none`]).
///
/// A positive session duration is honored by handlers that declare
/// [`ChannelHandler::ENFORCES_SESSION_DURATION`] (such as [`ShellHandler`][crate::ssh::ShellHandler]);
/// other handlers refuse it fail-closed. Negative durations are always refused.
///
/// A "check" rule (`holdAndDelegate`) is held while control decides: the server fetches the next
/// action from control with its [`SshActionFetcher`] and follows it (Go `clientAuth`). A server
/// with no fetcher refuses such a connection fail-closed. When the hold carries a
/// message, clients must support keyboard-interactive authentication. russh 0.65
/// cannot send an auth banner from inside a hold, so the server uses instructions
/// with zero prompts. Holds without a message can complete with none authentication.
///
/// # Methods
///
/// The tailnet has already said who the client is, so the policy alone decides. Some clients never
/// ask for the method "none": a password or a public key of any value gets the same decision (Go
/// `ServerConfig`, `ssh/tailssh/tailssh.go:590-640`). Others cannot handle a login by "none". For
/// them, a username that ends in `+password` makes the server ask for a password after it, and any
/// will do. The suffix is not part of the user that the policy is asked about.
///
/// russh calls the handler for each method, also for those that are not in
/// [`Config::methods`][russh::server::Config::methods]. That list only tells a client what it can
/// try after a method that the server does not know.
///
/// # Messages
///
/// A refused client gets the reason in the same way, with Go's text. A client without
/// keyboard-interactive (`ssh -o BatchMode=yes`, for example) is refused all the same, but sees no
/// reason. The message of an accept action goes to the standard error of the connection's first
/// session, where Go sends it as a banner before the login ends.
///
/// # Revocation
///
/// The policy is asked again when it changes and when the rule that matched expires, for as long as
/// the connection is open (Go `recheckPolicy`, `ssh/tailssh/tailssh.go:1107-1146`). When it no
/// longer gives what the login was granted, every session gets `Access revoked.` on its standard
/// error and a [`ChannelHandler::terminate`], and the connection is closed. As in Go, this check keeps
/// the node and the owner that logged in: a new owner alone does not end a running session. For a
/// rule that maps the user to `"="`, the local account is looked up again: a session ends if its
/// account is gone or has become the superuser's. With a handler that sets
/// [`NEEDS_LOCAL_USER`](ChannelHandler::NEEDS_LOCAL_USER), as [`ShellHandler`](crate::ssh::ShellHandler)
/// does, it ends under every rule if the account is gone or has another name, user ID or group ID.
///
/// This also ends a login shell that runs on after its channel was closed, as in Go. Once the whole
/// connection has ended, the policy is no longer asked, also as in Go (`HandleConn`,
/// `ssh/tailssh/tailssh.go:225-232`): a shell that ignores the hangup then runs until it exits, or
/// until its session duration or a failed recording ends it.
///
/// [`auth_none`]: russh::server::Handler::auth_none
pub struct ChannelServer<H> {
    channel_state: HashMap<ChannelId, ChannelState>,
    remote: SocketAddr,
    dev: Arc<Device>,
    /// The authorization decision and connection facts from the single
    /// [`auth_none`][russh::server::Handler::auth_none] decision, stashed so per-channel handlers
    /// run as the policy-mapped user. `None` until a successful `auth_none`; a channel open with
    /// `None` here fails closed.
    accepted: Option<ChannelContext>,
    /// The initial rule's `SshAccept` (`action0`), latched before any `holdAndDelegate` hop so
    /// policy re-evaluation can compare against the original rule (Go `conn.action0`,
    /// `ssh/tailssh/tailssh.go:487,1219-1238`).
    initial_action: Option<SshAccept>,
    /// Control's final action as sent, before the session inherits `initial_action`'s recording
    /// config (Go `conn.finalAction`, `ssh/tailssh/tailssh.go:520,1212-1232`). Policy rechecks
    /// compare against this, not against [`ChannelContext::accept`].
    final_action: Option<SshAccept>,
    /// The first Unix second at which the rule that matched at login has expired, if it expires
    /// (Go `conn.latchedRule`).
    rule_end: Option<i64>,
    /// Whether the user asked for at login was an account that a rule's `"="` may give.
    may_run_as_itself: bool,
    /// Ends the connection when the policy no longer allows it. Set once the client has logged in.
    revoker: Option<Revoker>,
    /// The policy watch and a revocation in progress. They end with the connection.
    tasks: JoinSet<()>,
    close: Option<Arc<tokio::sync::Notify>>,
    /// Identifier for this connection, shared by every session multiplexed on it.
    conn_id: String,
    /// How a "check" rule's `holdAndDelegate` URL reaches control. `None` refuses check rules.
    delegate: Option<Arc<dyn SshActionFetcher>>,
    local: Option<SocketAddr>,
    held: Option<watch::Sender<bool>>,
    /// The login deadline. Dropped when the client has authenticated, which ends it.
    login: Option<watch::Sender<Instant>>,
    pending: Option<Pending>,
    /// The welcome that the first session shows.
    welcome: String,
    _handler: PhantomSend<H>,
}

/// A username that ends in this logs in with a password after "none" (Go `forcePasswordSuffix`,
/// `ssh/tailssh/tailssh.go:97-102`).
const FORCE_PASSWORD_SUFFIX: &str = "+password";

struct PhantomSend<H>(PhantomData<fn() -> H>);

/// Maximum number of concurrent sessions a single SSH connection may have. Each channel spawns a
/// session handler (e.g. a login shell), so this caps the per-connection resource/process fan-out
/// an authorized-but-hostile peer can induce. A shell that outlives its channel counts until it has
/// ended. SSH clients realistically open one (or a few)
/// sessions per connection, so this is generous for legitimate use.
const MAX_CHANNELS_PER_CONN: usize = 16;

/// Whether a connection with `open_channels` sessions that have not ended has reached the
/// per-connection cap and must refuse the next channel open. Pure boundary predicate extracted from
/// [`Sessions::open`] so the fork-bomb guard's edge can be unit-tested without
/// a live russh [`Session`].
fn at_channel_cap(open_channels: usize) -> bool {
    open_channels >= MAX_CHANNELS_PER_CONN
}

/// Fallback message logged when a session is refused for an action the server cannot honor and the
/// policy supplied no message of its own.
const DEFAULT_UNSUPPORTED_REFUSAL: &str =
    "policy requires a capability this SSH server cannot provide";

/// One delegate fetch's HTTP response from control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshActionResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The response body: a JSON `tailcfg.SSHAction` when the status is 200.
    pub body: Vec<u8>,
}

/// Sends a "check" rule's delegate request to control over the Noise channel, Go
/// `LocalBackend.DoNoiseRequest` as used by `fetchSSHAction` (ssh/tailssh/tailssh.go:1339-1351).
///
/// The server calls [`get`](Self::get) once per attempt and does the retries, the backoff, the
/// timeout and the JSON decoding itself.
pub trait SshActionFetcher: Send + Sync {
    /// The configured control server. The delegate request never uses it to route: like Go, the
    /// target always goes to control over its Noise channel, whatever host the URL names.
    fn control_url(&self) -> &url::Url {
        &ts_control::DEFAULT_CONTROL_SERVER
    }

    /// One `GET` of `target`, a control-relative path and query such as
    /// `/machine/ssh/action/...?...`, on the control Noise channel. The request is a long poll:
    /// control may answer only once the user has approved or denied the connection. A transport
    /// failure is an `Err`; any HTTP answer, whatever its status, is an `Ok`. Implementations
    /// should cap the body size.
    fn get<'a>(
        &'a self,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>>;

    /// Open a per-hold session that reuses a single Noise HTTP/2 connection across retries and
    /// chained `holdAndDelegate` hops (Go `ssh/tailssh/tailssh.go:1339-1374`,
    /// `control/controlclient/direct.go:1806-1815`). Dropping the returned hold closes the
    /// connection when the hold ends or the client disconnects.
    fn open_hold<'a>(&'a self) -> Box<dyn SshActionHold + 'a> {
        Box::new(SingleShotHold(self))
    }
}

/// Per-hold SSH action transport returned by [`SshActionFetcher::open_hold`].
///
/// Reuses one Noise connection for the lifetime of a single `holdAndDelegate` resolution.
pub trait SshActionHold: Send {
    /// Send one `GET` for `target` over this hold's Noise connection.
    fn get<'a>(
        &'a mut self,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>>;
}

struct SingleShotHold<'a, F: SshActionFetcher + ?Sized>(&'a F);

impl<F: SshActionFetcher + ?Sized> SshActionHold for SingleShotHold<'_, F> {
    fn get<'a>(
        &'a mut self,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>> {
        self.0.get(target)
    }
}

impl SshActionHold for ts_control::SshActionClient {
    fn get<'a>(
        &'a mut self,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>> {
        Box::pin(async move {
            let (status, body) = self.fetch(target).await?;
            Ok(SshActionResponse { status, body })
        })
    }
}

impl SshActionFetcher for Device {
    fn control_url(&self) -> &url::Url {
        &self.control_server_url
    }

    fn get<'a>(
        &'a self,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>> {
        Box::pin(async move {
            let (status, body) = self.runtime.fetch_ssh_action(target).await?;
            Ok(SshActionResponse { status, body })
        })
    }

    fn open_hold<'a>(&'a self) -> Box<dyn SshActionHold + 'a> {
        Box::new(DeviceHold {
            device: self,
            client: None,
        })
    }
}

/// The built-in server's hold: one [`ts_control::SshActionClient`], created on the first fetch.
struct DeviceHold<'a> {
    device: &'a Device,
    client: Option<ts_control::SshActionClient>,
}

impl SshActionHold for DeviceHold<'_> {
    fn get<'a>(
        &'a mut self,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>> {
        Box::pin(async move {
            let client = match &mut self.client {
                Some(client) => client,
                none => none.insert(self.device.runtime.ssh_action_client().await?),
            };
            SshActionHold::get(client, target).await
        })
    }
}

/// One delegate fetch, retries included, may take this long (Go `delegateFetchTimeout`,
/// ssh/tailssh/tailssh.go:972-973). Each hold in a chain gets its own budget, as in Go.
const DELEGATE_FETCH_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// The login deadline from the start of a delegate fetch (Go `holdDelegateGrace`,
/// ssh/tailssh/tailssh.go:975-977). It also covers the client's next answer.
const HOLD_LOGIN_GRACE: Duration =
    DELEGATE_FETCH_TIMEOUT.saturating_add(Duration::from_secs(5 * 60));
/// Go `backoff.NewBackoff("fetch-ssh-action", logf, 10*time.Second)`: n² × 10 ms, capped at 10 s,
/// jittered 0.5-1.5× (util/backoff/backoff.go).
const DELEGATE_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const DELEGATE_BACKOFF_MAX: Duration = Duration::from_secs(10);
/// Go logs at most this much of a non-200 delegate response body (ssh/tailssh/tailssh.go:1359).
const DELEGATE_LOG_BODY_MAX: usize = 1 << 10;

/// The connection facts a `holdAndDelegate` URL may name, Go `expandDelegateURLLocked`
/// (ssh/tailssh/tailssh.go:891-907).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DelegateUrlVars {
    /// `$SRC_NODE_IP`: the connecting peer's tailnet address.
    src_node_ip: IpAddr,
    /// `$SRC_NODE_ID`: the connecting peer's integer node id.
    src_node_id: i64,
    /// `$DST_NODE_IP`: this node's tailnet address.
    dst_node_ip: IpAddr,
    /// `$DST_NODE_ID`: this node's integer node id.
    dst_node_id: i64,
    /// `$SSH_USER`: the username the client requested.
    ssh_user: String,
    /// `$LOCAL_USER`: the local user the policy mapped it to.
    local_user: String,
}

/// Expand the `$VARIABLES` in a `holdAndDelegate` URL, Go `expandDelegateURLLocked`
/// (ssh/tailssh/tailssh.go:891-907): one left-to-right pass (Go `strings.NewReplacer`; no key is a
/// prefix of another), IPs and user names query-escaped, node ids as decimal integers.
fn expand_delegate_url(url: &str, vars: &DelegateUrlVars) -> String {
    let pairs: [(&str, String); 6] = [
        ("$SRC_NODE_IP", query_escape(&vars.src_node_ip.to_string())),
        ("$SRC_NODE_ID", vars.src_node_id.to_string()),
        ("$DST_NODE_IP", query_escape(&vars.dst_node_ip.to_string())),
        ("$DST_NODE_ID", vars.dst_node_id.to_string()),
        ("$SSH_USER", query_escape(&vars.ssh_user)),
        ("$LOCAL_USER", query_escape(&vars.local_user)),
    ];
    let mut out = String::with_capacity(url.len());
    let mut rest = url;
    'next: while let Some(ch) = rest.chars().next() {
        for (key, value) in &pairs {
            if let Some(tail) = rest.strip_prefix(key) {
                out.push_str(value);
                rest = tail;
                continue 'next;
            }
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// Go `url.QueryEscape`: keep ASCII letters, digits and `-_.~`, turn a space into `+`, and
/// percent-encode every other byte in upper-case hex.
fn query_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b))
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 0xf)]));
            }
        }
    }
    out
}

/// The control-relative request target (path and query) of an expanded `holdAndDelegate` URL.
///
/// Go's Noise dial always goes to the configured control server and ignores the URL's host
/// (`control/ts2021/client.go:192-195`, `ssh/tailssh/tailssh_test.go:1226`). Accept any `https`
/// host (so Headscale and reverse-proxied control servers that write a different host work),
/// refuse userinfo / `//` paths / backslashes / control characters, and return only the
/// origin-form path and query. The URL's host is never dialed.
///
/// A `.` or `..` path segment is refused too. Go sends the path as written (`url.Parse` keeps dot
/// segments), but the `url` crate would resolve them, so a client-chosen `$SSH_USER` of `..` in a
/// path would move the request to another control endpoint. A leading or trailing space is refused
/// for the same reason: `Url::parse` trims it, which would turn a checked `.. ` into `..`.
fn delegate_target(url: &str) -> Result<String, String> {
    let invalid = || "invalid holdAndDelegate URL".to_owned();
    if url.contains('\\')
        || url.chars().any(char::is_control)
        || url.starts_with(' ')
        || url.ends_with(' ')
    {
        return Err(invalid());
    }
    let (scheme, rest) = url.split_once("://").ok_or_else(invalid)?;
    if !scheme.eq_ignore_ascii_case("https") || rest.starts_with('/') {
        return Err(invalid());
    }
    let raw_path = rest
        .find(['/', '?', '#'])
        .map_or("", |start| &rest[start..]);
    let raw_path = &raw_path[..raw_path.find(['?', '#']).unwrap_or(raw_path.len())];
    if raw_path.split('/').any(is_dot_segment) {
        return Err(invalid());
    }
    let parsed = url::Url::parse(url).map_err(|_| invalid())?;
    if parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path().starts_with("//")
    {
        return Err(invalid());
    }
    Ok(parsed[url::Position::BeforePath..url::Position::AfterQuery].to_owned())
}

/// A path segment the `url` crate resolves as `.` or `..` (WHATWG URL "single-dot" and
/// "double-dot" segments, `%2e` in either case included).
fn is_dot_segment(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase().replace("%2e", ".");
    segment == "." || segment == ".."
}

/// Go backoff delay after `failures` consecutive failures (util/backoff/backoff.go).
fn delegate_backoff(failures: u32) -> Duration {
    let base = DELEGATE_BACKOFF_INITIAL
        .saturating_mul(failures.saturating_mul(failures))
        .min(DELEGATE_BACKOFF_MAX);
    base.mul_f64(0.5 + rand::random::<f64>())
}

/// Fetch the next action from `target` until control serves one, Go `fetchSSHAction`
/// (ssh/tailssh/tailssh.go:1339-1374): a transport error, a non-200 status or a body that is not
/// an `SSHAction` is logged and retried after a backoff. The caller bounds the whole loop and
/// supplies a per-hold [`SshActionHold`] so retries reuse one Noise connection.
async fn fetch_delegated_action(hold: &mut dyn SshActionHold, target: &str) -> SshAction {
    let mut failures: u32 = 0;
    loop {
        let error = match hold.get(target).await {
            Ok(res) if res.status == 200 => match SshAction::from_json(&res.body) {
                Ok(action) => return action,
                Err(e) => format!("invalid next SSHAction JSON: {e}"),
            },
            Ok(res) => {
                let shown = &res.body[..res.body.len().min(DELEGATE_LOG_BODY_MAX)];
                format!(
                    "unexpected status {}: {}",
                    res.status,
                    String::from_utf8_lossy(shown)
                )
            }
            Err(e) => e.to_string(),
        };
        tracing::warn!(error = %error, "ssh: fetching the delegated action; retrying");
        failures = failures.saturating_add(1);
        tokio::time::sleep(delegate_backoff(failures)).await;
    }
}

/// Initial rule's recording obligation (`action0`), preserved across `holdAndDelegate` hops and
/// keyboard-interactive rounds so a delegated accept without `recorders` inherits it (Go
/// `recordingConfig`, `ssh/tailssh/tailssh.go:1630-1644`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct InitialRecording {
    recorders: Vec<SocketAddr>,
    on_recording_failure: Option<ts_control::SshRecorderFailureAction>,
}

impl InitialRecording {
    fn from_accept(accept: &SshAccept) -> Self {
        Self {
            recorders: accept.recorders.clone(),
            on_recording_failure: accept.on_recording_failure.clone(),
        }
    }

    /// Apply Go `recordingConfig(initial, final)` (`ssh/tailssh/tailssh.go:1638-1644`): a
    /// non-empty `final.recorders` overrides both `recorders` and `on_recording_failure`;
    /// otherwise `initial`'s recording config is inherited.
    fn apply_to(&self, final_accept: &mut SshAccept) {
        if !final_accept.recorders.is_empty() {
            return;
        }
        final_accept.recorders = self.recorders.clone();
        final_accept.on_recording_failure = self.on_recording_failure.clone();
    }
}

/// Why a login was refused.
#[derive(Debug)]
struct Refusal {
    /// For the log of this node.
    reason: String,
    /// For the client. It says nothing about this node that the policy does not say already.
    text: String,
}

impl Refusal {
    /// Go `errBanner` (`ssh/tailssh/tailssh.go:419-434`).
    fn new(text: &str, reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            text: format!("tailscale: {text}\n"),
        }
    }

    /// Control did not decide a check.
    fn no_next_action(reason: impl std::fmt::Display) -> Self {
        let text = "failed to fetch next SSH action";
        Self::new(text, format!("{text}: {reason}"))
    }

    /// The policy, or control's answer to a check, says no to a client that asks for `ssh_user`.
    fn denied(reason: &SshDenyReason, ssh_user: &str) -> Self {
        let text = match reason {
            // Go `errDenied` (`ssh/tailssh/tailssh.go:404-417`) sends it as it is.
            SshDenyReason::ExplicitReject { message } => {
                let text = match message.as_str() {
                    "" => "tailscale: access denied",
                    message => message,
                };
                return Self {
                    reason: format!("denied: {reason:?}"),
                    text: text.to_owned(),
                };
            }
            SshDenyReason::NoUserMapping => {
                format!("tailnet policy does not permit you to SSH as user {ssh_user:?}")
            }
            SshDenyReason::NoRuleMatched => {
                "tailnet policy does not permit you to SSH to this node".to_owned()
            }
        };
        Self::new(&text, format!("denied: {reason:?}"))
    }
}

/// Fetch until there is a terminal action or new instructions to show.
/// Each hop gets its own fetch timeout and moves the `login` deadline, as in Go
/// ssh/tailssh/tailssh.go:510-553.
///
/// The terminal action is returned as control sent it (Go `conn.finalAction`,
/// `ssh/tailssh/tailssh.go:520`); `ChannelServer::finish_auth` applies the initial rule's
/// recording config to the session's copy.
async fn resolve_hold(
    mut held: SshAccept,
    vars: &DelegateUrlVars,
    fetcher: &dyn SshActionFetcher,
    login: Option<&watch::Sender<Instant>>,
    client_gone: impl Future<Output = ()>,
) -> Result<SshAccept, Refusal> {
    tokio::pin!(client_gone);
    let mut hold = fetcher.open_hold();
    loop {
        if let Some(login) = login {
            login.send_replace(Instant::now() + HOLD_LOGIN_GRACE);
        }
        let url = expand_delegate_url(&held.hold_and_delegate, vars);
        let target = delegate_target(&url).map_err(Refusal::no_next_action)?;
        let fetched = tokio::select! {
            biased;
            () = &mut client_gone => {
                let gone = "client disconnected while the connection was held";
                return Err(Refusal::no_next_action(gone));
            }
            fetched = tokio::time::timeout(
                DELEGATE_FETCH_TIMEOUT,
                fetch_delegated_action(&mut *hold, &target),
            ) => fetched,
        };
        let action = fetched.map_err(|_| {
            Refusal::no_next_action(format_args!(
                "no answer from control within {} minutes",
                DELEGATE_FETCH_TIMEOUT.as_secs() / 60
            ))
        })?;
        match held.after_delegate(&action) {
            SshDecision::Accept(next) if next.hold_and_delegate.is_empty() => {
                return Ok(next);
            }
            SshDecision::Accept(next) if !next.message.is_empty() => {
                return Ok(next);
            }
            SshDecision::Accept(next) => held = next,
            SshDecision::Deny(reason) => {
                return Err(Refusal::denied(&reason, &vars.ssh_user));
            }
        }
    }
}

// russh 0.65 sends its one-shot banner before it knows the user, and
// only keyboard-interactive can send instructions during authentication.
// Ask for no input. The empty reply only resumes polling, never admits a user.
fn instructions(message: &str) -> Auth {
    Auth::Partial {
        name: "".into(),
        instructions: message.to_owned().into(),
        prompts: Vec::new().into(),
    }
}

/// Refuse the request, and name the methods that can go on.
fn go_on_with(methods: &[russh::MethodKind]) -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(methods.into()),
        partial_success: false,
    }
}

/// One try of a client to log in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Attempt {
    /// The username as the client sent it.
    user: String,
    /// It began with "none" and [`FORCE_PASSWORD_SUFFIX`], so a password has to end it.
    then_password: bool,
}

impl Attempt {
    fn new(user: &str, method: russh::MethodKind) -> Self {
        Self {
            user: user.to_owned(),
            then_password: method == russh::MethodKind::None
                && user.ends_with(FORCE_PASSWORD_SUFFIX),
        }
    }

    /// The user that the client asks for (Go `setInfo`, `ssh/tailssh/tailssh.go:791-800`).
    fn ssh_user(&self) -> &str {
        self.user
            .strip_suffix(FORCE_PASSWORD_SUFFIX)
            .unwrap_or(&self.user)
    }
}

/// A login that waits for the client: to show it a text, or for its password.
struct Pending {
    attempt: Attempt,
    /// The text is out. The client answers with nothing, which only says that it has it.
    awaiting_reply: bool,
    then: Then,
}

/// What comes next in a [`Pending`] login.
enum Then {
    /// Let the client in with any password. The policy has accepted it.
    Password,
    /// Ask control. The text is the message of the held action.
    Check {
        context: Box<ChannelContext>,
        initial_action: Box<SshAccept>,
    },
    /// Refuse the login. The text says why.
    Refuse { text: String },
}

impl Pending {
    fn matches(&self, user: &str, reply: bool) -> bool {
        self.attempt.user == user && self.awaiting_reply == reply
    }

    /// Show the text, or ask the client for the one method that can show it or go on.
    fn offer(attempt: Attempt, then: Then, interactive: bool) -> (Self, Auth) {
        let text = match &then {
            Then::Password => None,
            Then::Check { context, .. } => Some(&context.accept.message),
            Then::Refuse { text } => Some(text),
        };
        let auth = match text {
            // What the client did so far counts, and one step is left.
            None => Auth::Reject {
                proceed_with_methods: Some((&[russh::MethodKind::Password][..]).into()),
                partial_success: true,
            },
            Some(text) if interactive => instructions(text),
            Some(_) => go_on_with(&[russh::MethodKind::KeyboardInteractive]),
        };
        let pending = Self {
            attempt,
            awaiting_reply: interactive && text.is_some(),
            then,
        };
        (pending, auth)
    }
}

/// Effective recording configuration for a connection (Go `recordingConfig`,
/// `ssh/tailssh/tailssh.go:1638-1644`).
fn effective_recording<'a>(
    initial: &'a SshAccept,
    final_accept: &'a SshAccept,
) -> (
    &'a [SocketAddr],
    Option<&'a ts_control::SshRecorderFailureAction>,
) {
    if !final_accept.recorders.is_empty() {
        (
            &final_accept.recorders,
            final_accept.on_recording_failure.as_ref(),
        )
    } else {
        (&initial.recorders, initial.on_recording_failure.as_ref())
    }
}

/// Multiset comparison of recorder lists (order-independent, duplicate-count-preserving),
/// matching Go `recordersChanged` (`ssh/tailssh/tailssh.go:1260-1275`).
fn recorders_changed(old: &[SocketAddr], fresh: &[SocketAddr]) -> bool {
    if old.len() != fresh.len() {
        return true;
    }
    let mut counts: HashMap<SocketAddr, usize> = HashMap::with_capacity(old.len());
    for &r in old {
        *counts.entry(r).or_insert(0) += 1;
    }
    for &r in fresh {
        match counts.get_mut(&r) {
            Some(c) if *c > 0 => *c -= 1,
            _ => return true,
        }
    }
    false
}

/// Compare recording-failure actions in both directions; `None` is equivalent to an empty action
/// (Go `recFailureChanged`, `ssh/tailssh/tailssh.go:1288-1297`).
fn rec_failure_changed(
    old: Option<&ts_control::SshRecorderFailureAction>,
    fresh: Option<&ts_control::SshRecorderFailureAction>,
) -> bool {
    let empty = ts_control::SshRecorderFailureAction::default();
    old.unwrap_or(&empty) != fresh.unwrap_or(&empty)
}

/// Report whether `fresh` is a shorter session duration cap than `old`. Zero/absent means
/// uncapped (the maximum). Mirrors Go `durShorter` (`ssh/tailssh/tailssh.go:1301-1309`).
fn dur_shorter(fresh: Option<i64>, old: Option<i64>) -> bool {
    let fresh = fresh.unwrap_or(0);
    let old = old.unwrap_or(0);
    if fresh == 0 {
        return false;
    }
    if old == 0 {
        return true;
    }
    fresh < old
}

/// `*`/`?` glob matcher for `acceptEnv` patterns, Go `matchAcceptEnvPattern`
/// (ssh/tailssh/accept_env.go:142-178): byte-wise, and a `*` is a backtrack point even where the
/// target holds a literal `*`.
fn match_accept_env_pattern(pattern: &str, name: &str) -> bool {
    let (p, s) = (pattern.as_bytes(), name.as_bytes());
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, si));
            pi += 1;
        } else if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            si = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Report whether `fresh` accepts strictly fewer env var patterns than `old` (Go
/// `acceptEnvNarrowed`, `ssh/tailssh/tailssh.go:1317-1337`).
fn accept_env_narrowed(old: &[String], fresh: &[String]) -> bool {
    for o in old {
        if fresh.iter().any(|f| f == o) {
            continue;
        }
        if o == "*" || o.contains(['*', '?']) {
            return true;
        }
        if !fresh.iter().any(|f| match_accept_env_pattern(f, o)) {
            return true;
        }
    }
    false
}

/// Report whether re-evaluating the current SSH policy revokes or narrows the latched grant
/// (Go `materialPolicyChange`, `ssh/tailssh/tailssh.go:1148-1255`).
///
/// Returns `Some(reason)` when the connection or channel must be refused, and `None` when the
/// grant remains valid. `rule_expired` says that the rule that matched at login has expired.
fn material_policy_change(
    initial: &SshAccept,
    final_accept: &SshAccept,
    fresh: &SshDecision,
    rule_expired: bool,
) -> Option<String> {
    let fresh = match fresh {
        SshDecision::Accept(a) => a,
        SshDecision::Deny(reason) => {
            return Some(format!("policy evaluation denied: {reason:?}"));
        }
    };
    if fresh.local_user != final_accept.local_user {
        return Some(format!(
            "local user changed from {:?} to {:?}",
            final_accept.local_user, fresh.local_user
        ));
    }
    if accept_env_narrowed(&final_accept.accept_env, &fresh.accept_env) {
        return Some("accept-env pattern removed".to_owned());
    }
    let (old_recs, old_fail) = effective_recording(initial, final_accept);
    let (fresh_recs, fresh_fail) = if !fresh.hold_and_delegate.is_empty() {
        // An accept rule that expired is not an edit of the policy: control ends a check's approval
        // that way, and only new connections are checked again (Go tailssh.go:1221-1229).
        if initial.hold_and_delegate.is_empty() && !rule_expired {
            return Some("rule changed from Accept to HoldAndDelegate".to_owned());
        }
        effective_recording(fresh, final_accept)
    } else {
        effective_recording(fresh, fresh)
    };
    if recorders_changed(old_recs, fresh_recs) {
        return Some("session recording obligation changed".to_owned());
    }
    if rec_failure_changed(old_fail, fresh_fail) {
        return Some("recording-failure policy changed".to_owned());
    }
    if !fresh.hold_and_delegate.is_empty() {
        return None;
    }
    if final_accept.allow_local_port_forwarding && !fresh.allow_local_port_forwarding {
        return Some("local port forwarding revoked".to_owned());
    }
    if final_accept.allow_remote_port_forwarding && !fresh.allow_remote_port_forwarding {
        return Some("remote port forwarding revoked".to_owned());
    }
    if final_accept.allow_agent_forwarding && !fresh.allow_agent_forwarding {
        return Some("agent forwarding revoked".to_owned());
    }
    if dur_shorter(
        fresh.session_duration_nanos,
        final_accept.session_duration_nanos,
    ) {
        return Some("session duration cap shortened".to_owned());
    }
    None
}

/// What a connection was granted at login, and to whom.
struct Grant {
    id: SshConnIdentity,
    ssh_user: String,
    may_run_as_itself: bool,
    /// The account of the sessions, if they need one: see [`ChannelHandler::NEEDS_LOCAL_USER`].
    account: Option<ResolvedUser>,
    accounts: Accounts,
    initial: SshAccept,
    final_accept: SshAccept,
    rule_end: Option<i64>,
}

/// Why the account of `accept` is no longer the one that it was at login, or `None` if it is.
async fn account_change(
    accounts: Accounts,
    accept: &SshAccept,
    at_login: Option<&ResolvedUser>,
) -> Option<String> {
    accounts.changed_since(&accept.local_user, at_login?).await
}

/// Whether the rule that ends at `rule_end` has expired.
fn rule_expired(rule_end: Option<i64>, now: i64) -> bool {
    rule_end.is_some_and(|end| end <= now)
}

/// Returns at the second `rule_end`, or never if there is none.
async fn rule_ends(rule_end: Option<i64>) {
    let Some(end) = rule_end.and_then(|end| u64::try_from(end).ok()) else {
        return std::future::pending().await;
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let left = Duration::from_secs(end).saturating_sub(now.unwrap_or_default());
    tokio::time::sleep(left).await;
}

/// Judge `grant` now, on every change of `policy` and when the matching rule expires (Go
/// `OnPolicyChange` and `armRuleExpiryLocked`, `ssh/tailssh/tailssh.go:269-283,1034-1059`). Returns
/// why the grant no longer holds, or `None` when the policy has no sender left.
///
/// The first judgement covers a change since the login was decided (Go `AuthLogCallback`,
/// `ssh/tailssh/tailssh.go:573-579`).
///
/// The policy never waits for the account database: it is judged with the last known answer, and again
/// when the new one is there.
async fn grant_revoked(
    grant: &Grant,
    mut policy: watch::Receiver<Option<SshPolicy>>,
) -> Option<String> {
    let ask = async || {
        let known = Some(grant.may_run_as_itself);
        tokio::join!(
            grant.accounts.may_run_as_itself(&grant.ssh_user, known),
            account_change(grant.accounts, &grant.final_accept, grant.account.as_ref()),
        )
    };
    let mut may_run_as_itself = grant.may_run_as_itself;
    let mut answer = std::pin::pin!(ask());
    let mut asking = true;
    // A question under way goes on when something changes, so that many changes cannot keep it from its
    // answer. Another one follows it.
    let mut ask_again = false;
    loop {
        let requested = SshRequestedUser {
            name: &grant.ssh_user,
            may_run_as_itself,
        };
        let now = crate::ssh::now_unix_secs();
        let (fresh, rule_end) = match &*policy.borrow_and_update() {
            Some(policy) => policy.evaluate_with_end_at_unix(&grant.id, requested, now),
            None => return Some("no SSH policy".to_owned()),
        };
        let expired = rule_expired(grant.rule_end, now);
        let change = material_policy_change(&grant.initial, &grant.final_accept, &fresh, expired);
        if change.is_some() {
            return change;
        }
        if ask_again && !asking {
            answer.set(ask());
            (asking, ask_again) = (true, false);
        }
        tokio::select! {
            biased;
            changed = policy.changed() => {
                changed.ok()?;
                ask_again = true;
            }
            () = rule_ends(rule_end) => ask_again = true,
            (may, change) = &mut answer, if asking => {
                if change.is_some() {
                    return change;
                }
                may_run_as_itself = may;
                asking = false;
            }
        }
    }
}

/// What a session's user reads when its access is revoked (Go `revokeConn` and
/// `killProcessOnContextDone`, `ssh/tailssh/tailssh.go:1097-1101,1402-1406`).
const ACCESS_REVOKED: &[u8] = b"\r\n\r\nAccess revoked.\r\n\r\n\r\n";

/// The SSH data type of standard error (RFC 4254 section 5.2).
const STDERR: u32 = 1;

/// Whether a session still runs, and if not, why it ends. A later value is a stronger reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Running {
    Yes,
    /// The client is gone or has closed the channel.
    Closed,
    /// The policy no longer allows the session.
    Revoked,
}

impl Running {
    /// End a session. A stronger reason than `why` stays.
    pub(super) fn end(state: &watch::Sender<Self>, why: Self) {
        state.send_if_modified(|now| {
            let stronger = why > *now;
            if stronger {
                *now = why;
            }
            stronger
        });
    }
}

/// The sessions of a connection that have not ended. A session is one of them from the open of its
/// channel until the channel is closed and all that it left running has ended, so that a revocation
/// reaches it and [`MAX_CHANNELS_PER_CONN`] counts it.
#[derive(Clone)]
struct Sessions(Arc<std::sync::Mutex<Option<OpenSessions>>>);

type OpenSessions = Vec<(ChannelId, watch::Sender<Running>)>;

impl Sessions {
    fn new() -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(Vec::new()))))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<OpenSessions>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Add a session, unless there are too many or access is revoked.
    fn open(&self, channel: ChannelId) -> Result<watch::Sender<Running>, ChannelOpenFailure> {
        let mut sessions = self.lock();
        let Some(sessions) = &mut *sessions else {
            return Err(ChannelOpenFailure::AdministrativelyProhibited);
        };
        if at_channel_cap(sessions.len()) {
            return Err(ChannelOpenFailure::ResourceShortage);
        }
        let running = watch::Sender::new(Running::Yes);
        sessions.push((channel, running.clone()));
        Ok(running)
    }

    /// Wait until nobody watches `running` any more, which is the end of the session, and remove it.
    async fn forget_ended(&self, running: &watch::Sender<Running>) {
        running.closed().await;
        if let Some(sessions) = &mut *self.lock() {
            sessions.retain(|(_, session)| !session.same_channel(running));
        }
    }

    /// Take all sessions, and let no other one open. `None` if that was done before.
    fn revoke(&self) -> Option<OpenSessions> {
        self.lock().take()
    }
}

/// Ends a connection and its sessions (Go `revokeConn`, `ssh/tailssh/tailssh.go:1088-1105`).
#[derive(Clone)]
struct Revoker {
    session: Handle,
    sessions: Sessions,
    close: Option<Arc<tokio::sync::Notify>>,
}

impl Revoker {
    /// End every session, tell its user, and close the connection. A client that does not read
    /// delays only the close, by at most [`REVOKED_GRACE`](crate::ssh::REVOKED_GRACE).
    ///
    /// The deadline runs on a task of its own. russh drops the handler and this future with the
    /// session, and the last bytes can still wait for the client after that.
    async fn revoke(self) {
        let Some(sessions) = self.sessions.revoke() else {
            return;
        };
        if let Some(close) = self.close.clone() {
            tokio::spawn(async move {
                tokio::time::sleep(crate::ssh::REVOKED_GRACE).await;
                close.notify_one();
            });
        }
        // No await in this loop gives way to another task, so the end of the connection cannot come
        // between two sessions and keep the rest from its end.
        let mut notices = JoinSet::new();
        for (id, running) in sessions {
            // Nobody reads a notice on a closed channel.
            let open = *running.borrow() == Running::Yes;
            if open {
                let session = self.session.clone();
                let mut notice = Box::pin(async move {
                    drop(
                        session
                            .extended_data(id, STDERR, ACCESS_REVOKED.to_vec())
                            .await,
                    );
                });
                // A session that ends closes its channel, so the notice goes first if it can. It must
                // not hold the end up.
                let sent = std::future::poll_fn(|cx| Poll::Ready(notice.as_mut().poll(cx))).await;
                if sent.is_pending() {
                    notices.spawn(notice);
                }
            }
            Running::end(&running, Running::Revoked);
        }
        while notices.join_next().await.is_some() {}
        let reason = russh::Disconnect::ByApplication;
        let text = "Access revoked.".to_owned();
        drop(self.session.disconnect(reason, text, String::new()).await);
    }

    fn close_now(&self) {
        if let Some(close) = &self.close {
            close.notify_one();
        }
    }
}

/// The fail-closed gate for policy actions this server cannot honor, extracted as a pure predicate
/// so it can be unit-tested without a live russh [`Session`]/[`Device`] (mirrors
/// [`at_channel_cap`]).
///
/// Returns `Some(message)` when the accepted session must be **refused**:
///
/// * a negative duration is always invalid, and a positive duration requires per-session
///   termination (Go `ssh/tailssh/tailssh.go:1464-1472`) — refused when `handler_enforces_duration`
///   is `false`;
/// * the accept still carries a `holdAndDelegate` URL — a held decision that was never resolved
///   (resolution clears it, so this only trips when the server could not ask control); or
/// * the rule demands session recording and `handler_records` is `false`, i.e. the configured
///   [`ChannelHandler`] does not stream its session anywhere. Running it would be exactly the
///   silent un-recorded session the policy forbade.
///
/// An otherwise supported rule with a recording-capable handler returns `None`: the session is
/// admitted here and the recorder is dialed by the handler, which then applies Go's
/// `onRecordingFailure` semantics (fail-open unless `rejectSessionWithMessage` is set).
///
/// The message is the policy's `onRecordingFailure.rejectSessionWithMessage` when it has one, else
/// [`DEFAULT_UNSUPPORTED_REFUSAL`].
fn unsupported_action_refusal(
    accept: &SshAccept,
    handler_records: bool,
    handler_enforces_duration: bool,
) -> Option<String> {
    let duration = accept.session_duration_nanos.unwrap_or_default();
    let duration_unsupported = duration < 0 || (duration > 0 && !handler_enforces_duration);
    let unsupported = duration_unsupported
        || !accept.hold_and_delegate.is_empty()
        || (!accept.recorders.is_empty() && !handler_records);
    if !unsupported {
        return None;
    }
    let failure = accept.on_recording_failure.as_ref();
    let message = failure
        .map(|f| f.reject_session_with_message.as_str())
        .filter(|message| !message.is_empty());
    Some(message.unwrap_or(DEFAULT_UNSUPPORTED_REFUSAL).to_owned())
}

#[derive(thiserror::Error, Debug, Copy, Clone, PartialEq, Eq)]
#[error("no such channel")]
struct NoChannel;

/// State of a channel in [`ChannelServer`].
struct ChannelState {
    channel: ChannelId,
    tx: UnboundedSender<Request>,
    /// Out-of-band shutdown signal separate from `tx` so dropping the channel cancels pending
    /// initialization or any blocked in-flight event immediately without waiting for queued events
    /// to drain.
    shutdown: watch::Sender<Running>,
    /// Keeps the session known for as long as its channel is open, also when it has ended by itself.
    _open: watch::Receiver<Running>,
    joinset: JoinSet<()>,
}

/// Dropping a channel's state, on a channel close or when the connection ends, signals shutdown
/// out-of-band so the worker cancels pending init or any blocked in-flight event, delivers
/// [`ChannelEvent::Close`] if the handler already started, and returns instead of being aborted.
///
/// An aborted task never sees the close, so its session (a shell, say) would outlive the
/// connection. Go ends every session when its connection goes away: the session context is
/// canceled separately from the data streams and cancels both startup and running I/O
/// (ssh/tailssh/tailssh.go:1090-1105, 1380-1408, 1525-1543; sessmonitor.go:83-85).
impl Drop for ChannelState {
    fn drop(&mut self) {
        Running::end(&self.shutdown, Running::Closed);
        // The task observes shutdown immediately, cancels pending init or in-flight work, runs
        // Close cleanup if initialized, and returns.
        self.joinset.detach_all();
    }
}

trait EventHandler: Send {
    type Error: Into<std::io::Error> + Send;

    fn handle_event(
        &mut self,
        event: &ChannelEvent,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn terminate(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.handle_event(&ChannelEvent::Close)
    }
}

struct HandlerAdapter<H>(H);

impl<H> EventHandler for HandlerAdapter<H>
where
    H: ChannelHandler + Send,
    H::Error: Send,
{
    type Error = H::Error;

    fn handle_event(
        &mut self,
        event: &ChannelEvent,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.handle_event(event)
    }

    fn terminate(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.terminate()
    }
}

/// Wait for the end of the session, and return why it ends.
async fn wait_shutdown(rx: &mut watch::Receiver<Running>) -> Running {
    match rx.wait_for(|now| *now != Running::Yes).await {
        Ok(why) => *why,
        Err(_) => Running::Closed,
    }
}

/// Tell the handler that its session ends.
async fn end_handler<H: EventHandler>(handler: &mut H, channel_id: ChannelId, why: Running) {
    let ended = match why {
        Running::Revoked => handler.terminate().await,
        Running::Yes | Running::Closed => handler.handle_event(&ChannelEvent::Close).await,
    };
    if let Err(e) = ended {
        let e = e.into();
        tracing::error!(error = %e, %channel_id, "handling close");
    }
}

async fn run_channel_worker<H, InitFut, CloseFut>(
    channel_id: ChannelId,
    mut rx: mpsc::UnboundedReceiver<Request>,
    mut shutdown_rx: watch::Receiver<Running>,
    init: InitFut,
    close_channel: impl FnOnce() -> CloseFut,
) where
    H: EventHandler,
    InitFut: Future<Output = Result<H, H::Error>>,
    CloseFut: Future<Output = ()>,
{
    let mut handler = tokio::select! {
        biased;
        _ = wait_shutdown(&mut shutdown_rx) => {
            tracing::debug!(?channel_id, "channel closed during handler init");
            return;
        }
        res = init => match res {
            Ok(handler) => handler,
            Err(e) => {
                let e = e.into();
                tracing::error!(error = %e, %channel_id, "spawning channel handler");
                close_channel().await;
                return;
            }
        }
    };

    loop {
        let evt = tokio::select! {
            biased;
            why = wait_shutdown(&mut shutdown_rx) => {
                end_handler(&mut handler, channel_id, why).await;
                break;
            }
            next = rx.recv() => match next {
                Some((_channel, evt)) => evt,
                None => break,
            }
        };

        let result = tokio::select! {
            biased;
            why = wait_shutdown(&mut shutdown_rx) => {
                end_handler(&mut handler, channel_id, why).await;
                break;
            }
            res = handler.handle_event(&evt) => res,
        };

        if let Err(e) = result {
            let e = e.into();
            tracing::error!(error = %e, %channel_id, ?evt, "handling event");
            // End the session before closing the channel, so that a shell gets its hangup. Go does the
            // same when its stdin copy fails: it cancels the session and closes the terminal, and does
            // not kill the process (ssh/tailssh/tailssh.go:1556-1561, process_unix.go:112-125). The
            // access can be revoked by now, and that is the stronger reason: it also kills.
            let why = *shutdown_rx.borrow();
            end_handler(&mut handler, channel_id, why).await;
            close_channel().await;
            break;
        }
    }

    tracing::debug!(?channel_id, "closed");
}

impl ChannelState {
    #[cfg(test)]
    fn spawn_worker<H, InitFut, CloseFut>(
        channel_id: ChannelId,
        init: InitFut,
        close_channel: impl FnOnce() -> CloseFut + Send + 'static,
    ) -> Self
    where
        H: EventHandler + 'static,
        InitFut: Future<Output = Result<H, H::Error>> + Send + 'static,
        CloseFut: Future<Output = ()> + Send + 'static,
    {
        let (tx, rx) = mpsc::unbounded_channel::<Request>();
        let (shutdown, shutdown_rx) = watch::channel(Running::Yes);
        let mut joinset = JoinSet::new();
        joinset.spawn(run_channel_worker(
            channel_id,
            rx,
            shutdown_rx,
            init,
            close_channel,
        ));
        Self {
            channel: channel_id,
            tx,
            _open: shutdown.subscribe(),
            shutdown,
            joinset,
        }
    }

    fn send(&self, event: ChannelEvent) {
        if self.tx.send((self.channel, event)).is_err() {
            tracing::error!(channel = %self.channel, "failed to send event");
        }
    }
}

impl<H> ChannelServer<H> {
    fn get_channel(
        &mut self,
        id: ChannelId,
    ) -> Result<&mut ChannelState, Box<dyn std::error::Error + Send + Sync + 'static>> {
        self.channel_state.get_mut(&id).ok_or(Box::new(NoChannel))
    }
}

impl<H> TailnetServer for ChannelServer<H> {
    fn new_client(dev: Arc<Device>, addr: SocketAddr) -> Self {
        Self {
            channel_state: Default::default(),
            delegate: Some(dev.clone()),
            dev,
            remote: addr,
            accepted: None,
            initial_action: None,
            final_action: None,
            rule_end: None,
            may_run_as_itself: false,
            revoker: None,
            tasks: JoinSet::new(),
            close: None,
            conn_id: crate::ssh::new_conn_id(crate::ssh::now_unix_secs()),
            local: None,
            held: None,
            login: None,
            pending: None,
            welcome: String::new(),
            _handler: PhantomSend(PhantomData),
        }
    }

    fn set_transport(&mut self, local: SocketAddr, held: watch::Sender<bool>) {
        self.local = Some(local);
        self.held = Some(held);
    }

    fn set_login_deadline(&mut self, deadline: watch::Sender<Instant>) {
        self.login = Some(deadline);
    }

    fn set_close(&mut self, close: Arc<tokio::sync::Notify>) {
        self.close = Some(close);
    }
}

/// An event that may be generated by a channel connected to a [`ChannelServer`].
#[derive(Debug, Clone)]
pub enum ChannelEvent {
    /// Data was received over the channel.
    Data(Vec<u8>),
    /// A resize event occurred.
    Resize {
        /// The new width of the tty.
        width: u16,
        /// The new height of the tty.
        height: u16,
    },
    /// A signal was sent over the channel.
    Signal(Sig),
    /// The channel was closed.
    Close,
    /// The channel received EOF.
    Eof,
}

impl<H: ChannelHandler> ChannelServer<H> {
    /// Wait for the client's next request. It gets a text by keyboard-interactive, now if this
    /// request is that already.
    fn offer(&mut self, attempt: Attempt, then: Then, interactive: bool) -> Auth {
        let (pending, auth) = Pending::offer(attempt, then, interactive);
        self.pending = Some(pending);
        auth
    }

    /// Refuse a login, and tell the client why.
    fn refuse(&mut self, attempt: Attempt, refusal: Refusal, interactive: bool) -> Auth {
        let Refusal { reason, text } = refusal;
        tracing::warn!(remote = %self.remote, %reason, "ssh: refusing the login");
        self.offer(attempt, Then::Refuse { text }, interactive)
    }

    /// The client is in, so its login deadline ends.
    fn let_in(&mut self) -> Auth {
        self.login = None;
        Auth::Accept
    }

    async fn poll_check(
        &self,
        ctx: &ChannelContext,
        held: &watch::Sender<bool>,
    ) -> Result<SshAccept, Refusal> {
        let missing = |what: &str| Refusal::no_next_action(format_args!("missing {what}"));
        let fetcher = self.delegate.as_deref();
        let fetcher = fetcher.ok_or_else(|| missing("control fetcher"))?;
        let src = ctx.src_node.as_ref();
        let src = src.ok_or_else(|| missing("source node"))?;
        let me = tokio::select! {
            biased;
            () = held.closed() => {
                return Err(Refusal::no_next_action("client disconnected before the check"));
            }
            node = self.dev.self_node() => node.map_err(Refusal::no_next_action)?,
        };
        let local = self.local.ok_or_else(|| missing("local SSH endpoint"))?;
        let vars = DelegateUrlVars {
            src_node_ip: ctx.remote.ip(),
            src_node_id: src.id,
            dst_node_ip: local.ip(),
            dst_node_id: me.id,
            ssh_user: ctx.ssh_user.clone(),
            local_user: ctx.accept.local_user.clone(),
        };
        let login = self.login.as_ref();
        resolve_hold(ctx.accept.clone(), &vars, fetcher, login, held.closed()).await
    }

    /// Re-evaluate the current SSH policy against the latched grant (Go `recheckPolicy`,
    /// `ssh/tailssh/tailssh.go:573-579,1107-1146`). Fails closed on lookup error or material
    /// policy narrowing/revocation.
    async fn recheck_policy(
        &self,
        initial: &SshAccept,
        final_action: &SshAccept,
        ctx: &ChannelContext,
    ) -> Result<(), String> {
        let fresh = self
            .dev
            .ssh_decision(self.remote, &ctx.ssh_user, Some(self.may_run_as_itself))
            .await
            .map_err(|e| format!("policy lookup failed: {e}"))?;
        let expired = rule_expired(self.rule_end, crate::ssh::now_unix_secs());
        let change = match material_policy_change(initial, final_action, &fresh.decision, expired) {
            None => {
                let accounts = Accounts::for_client();
                account_change(accounts, final_action, ctx.account.as_ref()).await
            }
            change => change,
        };
        change.map_or(Ok(()), Err)
    }

    /// Judge a login as `user` by `method` (Go `clientAuth`, `ssh/tailssh/tailssh.go:446-555`).
    async fn log_in(&mut self, user: &str, method: russh::MethodKind) -> std::io::Result<Auth> {
        // Nothing that an earlier attempt was given counts for this one.
        self.pending = None;
        self.accepted = None;
        self.initial_action = None;
        self.final_action = None;
        let attempt = Attempt::new(user, method);
        let user = attempt.ssh_user();
        let judged = match self.dev.ssh_decision(self.remote, user, None).await {
            Ok(judged) => judged,
            Err(error) => {
                let refusal = Refusal::new(
                    "failed to evaluate tailnet policy",
                    format!("lookup: {error}"),
                );
                return Ok(self.refuse(attempt, refusal, false));
            }
        };
        if judged.src_node.is_none() {
            let refusal = Refusal::new("failed to get connection info", "unknown source node");
            return Ok(self.refuse(attempt, refusal, false));
        }
        self.rule_end = judged.rule_end;
        self.may_run_as_itself = judged.may_run_as_itself;
        let accept = match judged.decision {
            SshDecision::Accept(accept) => accept,
            SshDecision::Deny(reason) => {
                let refusal = Refusal::denied(&reason, user);
                return Ok(self.refuse(attempt, refusal, false));
            }
        };
        let mut account = None;
        if H::NEEDS_LOCAL_USER {
            match Accounts::for_login().resolve(&accept.local_user).await {
                Ok(user) => account = Some(user),
                Err(error) => {
                    // The same text for every cause, so it does not tell which users exist.
                    let text = format!("failed to look up local user {:?} ", accept.local_user);
                    let refusal = Refusal::new(&text, error.to_string());
                    return Ok(self.refuse(attempt, refusal, false));
                }
            }
        }
        let initial_action = accept.clone();
        let ctx = ChannelContext {
            accept,
            ssh_user: user.to_owned(),
            remote: self.remote,
            src_node: judged.src_node,
            src_login: judged.src_login,
            conn_id: self.conn_id.clone(),
            account,
            // Each session gets its own.
            running: watch::Sender::new(Running::Yes),
        };
        if !ctx.accept.hold_and_delegate.is_empty() && !ctx.accept.message.is_empty() {
            let check = Then::Check {
                context: Box::new(ctx),
                initial_action: Box::new(initial_action),
            };
            return Ok(self.offer(attempt, check, false));
        }
        self.finish_auth(attempt, ctx, initial_action, false).await
    }

    /// Follow the action of `ctx` to its end. `interactive` says that the request is
    /// keyboard-interactive.
    async fn finish_auth(
        &mut self,
        attempt: Attempt,
        mut ctx: ChannelContext,
        initial_action: SshAccept,
        interactive: bool,
    ) -> std::io::Result<Auth> {
        let was_held = !ctx.accept.hold_and_delegate.is_empty();
        if was_held {
            let Some(held) = &self.held else {
                let refusal = Refusal::no_next_action("missing transport");
                return Ok(self.refuse(attempt, refusal, interactive));
            };
            held.send_replace(true);
            let result = self.poll_check(&ctx, held).await;
            // On disconnect or overflow, stop russh instead of letting it
            // process queued auth attempts (Go tailssh.go:1074-1085).
            if held.send(false).is_err() {
                return Err(std::io::ErrorKind::ConnectionAborted.into());
            }
            match result {
                Ok(next) => ctx.accept = next,
                Err(refusal) => return Ok(self.refuse(attempt, refusal, interactive)),
            }
            if !ctx.accept.hold_and_delegate.is_empty() {
                let check = Then::Check {
                    context: Box::new(ctx),
                    initial_action: Box::new(initial_action),
                };
                return Ok(self.offer(attempt, check, interactive));
            }
        }
        // Control's final action as sent (Go `conn.finalAction`); rechecks compare against it.
        let final_action = ctx.accept.clone();
        if was_held {
            // The session inherits the initial rule's recording config when control's accept
            // names no recorders (Go `recordingConfig`, `ssh/tailssh/tailssh.go:1630-1644`).
            InitialRecording::from_accept(&initial_action).apply_to(&mut ctx.accept);
        }
        // Cover policy changes that arrived while the connection was held (Go
        // `ssh/tailssh/tailssh.go:573-579`).
        if was_held
            && let Err(reason) = self
                .recheck_policy(&initial_action, &final_action, &ctx)
                .await
        {
            let reason = format!("policy changed during held check: {reason}");
            let refusal = Refusal::new("access revoked", reason);
            return Ok(self.refuse(attempt, refusal, interactive));
        }
        // Gate the final action, including any recording obligation or duration cap inherited or
        // added by control.
        if let Some(message) = unsupported_action_refusal(
            &ctx.accept,
            H::RECORDS_SESSION,
            H::ENFORCES_SESSION_DURATION,
        ) {
            let reason = "the policy requires an unsupported capability";
            let refusal = Refusal::new(&message, reason);
            return Ok(self.refuse(attempt, refusal, interactive));
        }
        tracing::debug!(local_user = %ctx.accept.local_user, "ssh: policy accepted connection");
        self.welcome = ctx.accept.message.clone();
        self.initial_action = Some(initial_action);
        self.final_action = Some(final_action);
        self.accepted = Some(ctx);
        if attempt.then_password {
            return Ok(self.offer(attempt, Then::Password, interactive));
        }
        Ok(self.let_in())
    }
}

impl<H> russh::server::Handler for ChannelServer<H>
where
    H: ChannelHandler + Send,
    H::Error: Send,
{
    type Error = Box<dyn std::error::Error + Send + Sync + 'static>;

    #[tracing::instrument(skip_all, fields(user = %user, remote = ?self.remote))]
    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        Ok(self.log_in(user, russh::MethodKind::None).await?)
    }

    #[tracing::instrument(skip_all, fields(user = %user, remote = ?self.remote))]
    async fn auth_password(&mut self, user: &str, _: &str) -> Result<Auth, Self::Error> {
        if let Some(pending) = self.pending.take()
            && matches!(pending.then, Then::Password)
            && pending.attempt.user == user
        {
            return Ok(self.let_in());
        }
        Ok(self.log_in(user, russh::MethodKind::Password).await?)
    }

    #[tracing::instrument(skip_all, fields(user = %user, remote = ?self.remote))]
    async fn auth_publickey(
        &mut self,
        user: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.log_in(user, russh::MethodKind::PublicKey).await?)
    }

    #[tracing::instrument(skip_all, fields(user = %user, remote = ?self.remote))]
    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        _: &Certificate,
    ) -> Result<Auth, Self::Error> {
        Ok(self.log_in(user, russh::MethodKind::PublicKey).await?)
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(pending) = self.pending.take() else {
            return Ok(Auth::reject());
        };
        if !pending.matches(user, response.is_some()) {
            return Ok(Auth::reject());
        }
        let Pending { attempt, then, .. } = pending;
        let Some(mut answers) = response else {
            return Ok(self.offer(attempt, then, true));
        };
        if answers.next().is_some() {
            return Ok(Auth::reject());
        }
        match then {
            Then::Check {
                context,
                initial_action,
            } => Ok(self
                .finish_auth(attempt, *context, *initial_action, true)
                .await?),
            // No method is left, so the client gives up.
            Then::Refuse { .. } => Ok(go_on_with(&[])),
            Then::Password => Ok(Auth::reject()),
        }
    }

    /// Watch the grant for as long as the connection is open.
    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        let (Some(ctx), Some(initial), Some(final_accept)) =
            (&self.accepted, &self.initial_action, &self.final_action)
        else {
            return Err("ssh: logged in with no accepted identity".into());
        };
        let src = ctx.src_node.as_ref().ok_or("ssh: missing source node")?;
        let grant = Grant {
            id: SshConnIdentity {
                stable_id: src.stable_id.0.clone(),
                src_ip: self.remote.ip().to_canonical(),
                user_login: Some(ctx.src_login.clone()),
            },
            ssh_user: ctx.ssh_user.clone(),
            may_run_as_itself: self.may_run_as_itself,
            account: ctx.account.clone(),
            accounts: Accounts::for_client(),
            initial: initial.clone(),
            final_accept: final_accept.clone(),
            rule_end: self.rule_end,
        };
        let policy = self.dev.watch_ssh_policy().await?;
        let revoker = Revoker {
            session: session.handle(),
            sessions: Sessions::new(),
            close: self.close.clone(),
        };
        self.revoker = Some(revoker.clone());
        let remote = self.remote;
        self.tasks.spawn(async move {
            match grant_revoked(&grant, policy).await {
                Some(reason) => {
                    tracing::warn!(
                        %remote,
                        %reason,
                        "ssh: session no longer valid per new SSH policy; closing connection"
                    );
                    revoker.revoke().await;
                }
                // The device is gone.
                None => revoker.close_now(),
            }
        });
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        tracing::debug!(channel = ?channel.id(), "new session");

        // Fail closed: a channel open must be preceded by a successful `auth_none` that stashed
        // the accepted identity. If it is somehow absent, refuse to open the channel rather than
        // run a handler with no authorized user.
        let (Some(mut ctx), Some(initial_action), Some(final_action), Some(revoker)) = (
            self.accepted.clone(),
            self.initial_action.as_ref(),
            self.final_action.as_ref(),
            self.revoker.clone(),
        ) else {
            tracing::error!(
                channel = ?channel.id(),
                "ssh: channel open with no accepted identity; refusing"
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };

        // Re-evaluate the current SSH policy before opening a new session on this connection
        // (Go `handleSessionPostSSHAuth`, ssh/tailssh/tailssh.go:850-861). A revoked or narrowed
        // grant revokes the whole connection, as Go `revokeConn` does (tailssh.go:1090-1105).
        if let Err(reason) = self
            .recheck_policy(initial_action, final_action, &ctx)
            .await
        {
            tracing::warn!(
                channel = ?channel.id(),
                %reason,
                "ssh: session no longer valid per new SSH policy; closing connection"
            );
            self.accepted = None;
            self.initial_action = None;
            self.final_action = None;
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            // On a task: russh sends the notices only after this returns. It is not one of `tasks`, which
            // can end with the connection before they have started.
            tokio::spawn(revoker.revoke());
            return Ok(());
        }

        // Bound the number of concurrent channels (each opens a session/handler — e.g. a login
        // shell). Without this an authorized-but-hostile peer could open unbounded channels on one
        // connection and fork-bomb the host with session handlers. Past the cap, refuse new channels.
        let shutdown = match revoker.sessions.open(channel.id()) {
            Ok(running) => running,
            Err(reason) => {
                tracing::warn!(
                    channel = ?channel.id(),
                    ?reason,
                    cap = MAX_CHANNELS_PER_CONN,
                    "ssh: access is revoked or the connection has too many sessions; refusing new channel"
                );
                reply.reject(reason).await;
                return Ok(());
            }
        };
        ctx.running = shutdown.clone();
        let (tx, rx) = mpsc::unbounded_channel::<Request>();
        let shutdown_rx = shutdown.subscribe();
        let open = shutdown.subscribe();
        let mut joinset = JoinSet::new();

        // `accept()` is what confirms the channel. No `channel_success` here: until the accept is
        // processed the channel is still inside the pending open (held by `reply`), never in the
        // session's channel map, so a pre-accept `channel_success` is a silent no-op — and would
        // hit its `assert!(channel.confirmed)` if russh ever registered the channel earlier.
        //
        // It goes first, so nothing that the session writes can overtake it.
        reply.accept().await;

        let (channel_id, session_handle) = (channel.id(), session.handle());
        let close_handle = session_handle.clone();
        let dev = self.dev.clone();
        let welcome = std::mem::take(&mut self.welcome);
        let (sessions, running) = (revoker.sessions, shutdown.clone());

        joinset.spawn(async move {
            let rt = tokio::runtime::Handle::current();
            run_channel_worker(
                channel_id,
                rx,
                shutdown_rx,
                async move {
                    if !welcome.is_empty() {
                        let text = welcome.replace("\r\n", "\n").replace('\n', "\r\n");
                        // A failure means that the client is gone, which ends the session anyway.
                        drop(session_handle.extended_data(channel_id, STDERR, text).await);
                    }
                    H::new(rt, channel_id, session_handle, dev, &ctx)
                        .await
                        .map(HandlerAdapter)
                },
                async move || {
                    if close_handle.close(channel_id).await.is_err() {
                        tracing::error!("failed closing channel after handler error");
                    }
                },
            )
            .await;
            // A shell can outlive its channel.
            sessions.forget_ended(&running).await;
        });

        self.channel_state.insert(
            channel.id(),
            ChannelState {
                channel: channel.id(),
                tx,
                shutdown,
                _open: open,
                joinset,
            },
        );

        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        tracing::trace!(?channel, "session closed");

        // Dropping the state delivers the close to the handler.
        self.channel_state.remove(&channel).ok_or(NoChannel)?;

        session.channel_success(channel)?;

        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.get_channel(channel)?
            .send(ChannelEvent::Signal(signal));
        session.channel_success(channel)?;

        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.get_channel(channel)?
            .send(ChannelEvent::Data(data.into()));

        session.channel_success(channel)?;

        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.get_channel(channel)?.send(ChannelEvent::Eof);
        session.channel_success(channel)?;

        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _: u32,
        _: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.get_channel(channel)?.send(ChannelEvent::Resize {
            width: col_width as _,
            height: row_height as _,
        });

        session.channel_success(channel)?;

        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        col_width: u32,
        row_height: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.get_channel(channel)?.send(ChannelEvent::Resize {
            width: col_width as _,
            height: row_height as _,
        });

        session.channel_success(channel)?;

        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        collections::VecDeque,
        future::Future,
        net::IpAddr,
        pin::Pin,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };

    use tokio::task::JoinSet;

    use super::{
        DEFAULT_UNSUPPORTED_REFUSAL, DELEGATE_FETCH_TIMEOUT, DelegateUrlVars, InitialRecording,
        MAX_CHANNELS_PER_CONN, Revoker, SshActionFetcher, SshActionResponse, at_channel_cap,
        delegate_target, expand_delegate_url, unsupported_action_refusal,
    };
    use crate::ssh::{SshAccept, account::Accounts};

    /// A transport that stops taking bytes when it is told to.
    struct Stalling {
        io: tokio::io::DuplexStream,
        stalled: Arc<AtomicBool>,
    }

    impl tokio::io::AsyncRead for Stalling {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for Stalling {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.stalled.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    /// Accepts every client, then stops its transport and revokes its access.
    struct RevokedAtLogin {
        stalled: Arc<AtomicBool>,
        close: Option<Arc<tokio::sync::Notify>>,
        tasks: JoinSet<()>,
    }

    impl crate::ssh::TailnetServer for RevokedAtLogin {
        fn new_client(_: Arc<crate::Device>, _: std::net::SocketAddr) -> Self {
            unreachable!("the test builds it")
        }

        fn set_close(&mut self, close: Arc<tokio::sync::Notify>) {
            self.close = Some(close);
        }
    }

    impl russh::server::Handler for RevokedAtLogin {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn auth_succeeded(
            &mut self,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.stalled.store(true, Ordering::SeqCst);
            let revoker = Revoker {
                session: session.handle(),
                sessions: super::Sessions::new(),
                close: self.close.clone(),
            };
            self.tasks.spawn(revoker.revoke());
            Ok(())
        }
    }

    struct AnyHost;

    impl russh::client::Handler for AnyHost {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// The connection of a client whose access is revoked closes on time, also when russh has ended
    /// its session and only the last bytes still wait for the client.
    #[tokio::test(start_paused = true)]
    async fn a_revoked_connection_closes_on_time_while_its_last_bytes_wait() {
        let ed25519 = russh::keys::Algorithm::Ed25519;
        let config = Arc::new(russh::server::Config {
            keys: vec![russh::keys::PrivateKey::random(&mut rand::rng(), ed25519).unwrap()],
            ..Default::default()
        });
        let stalled = Arc::new(AtomicBool::new(false));
        let handler = RevokedAtLogin {
            stalled: stalled.clone(),
            close: None,
            tasks: JoinSet::new(),
        };
        let (near, far) = tokio::io::duplex(64 * 1024);
        let transport = Stalling {
            io: far,
            stalled: stalled.clone(),
        };
        let addr: std::net::SocketAddr = "100.64.0.1:22".parse().unwrap();
        let limiter = crate::ssh::PeerLimiter::held_checks();
        let permit = crate::ssh::PeerLimiter::logins().try_acquire(addr.ip());
        let serving = crate::ssh::serve_conn(
            config,
            transport,
            addr,
            addr,
            handler,
            limiter,
            permit.unwrap(),
            crate::ssh::LOGIN_GRACE,
        );
        let serving = tokio::spawn(serving);
        let mut client = russh::client::connect_stream(Default::default(), near, AnyHost)
            .await
            .expect("the key exchange works");
        let start = tokio::time::Instant::now();
        let login = tokio::spawn(async move { client.authenticate_none("guest").await });
        while !stalled.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // russh ends its session once the client has hung up. That drops the handler.
        login.abort();
        serving.await.unwrap();
        assert_eq!(start.elapsed(), crate::ssh::REVOKED_GRACE);
    }

    async fn resolve_hold(
        held: SshAccept,
        vars: &DelegateUrlVars,
        fetcher: &dyn SshActionFetcher,
        client_gone: impl Future<Output = ()>,
    ) -> Result<SshAccept, String> {
        let initial = InitialRecording::from_accept(&held);
        resolve_hold_with_initial(held, &initial, vars, fetcher, client_gone).await
    }

    /// Resolve a hold and give a terminal accept the initial rule's recording config, as
    /// `finish_auth` does for the session.
    async fn resolve_hold_with_initial(
        held: SshAccept,
        initial: &InitialRecording,
        vars: &DelegateUrlVars,
        fetcher: &dyn SshActionFetcher,
        client_gone: impl Future<Output = ()>,
    ) -> Result<SshAccept, String> {
        let mut next = super::resolve_hold(held, vars, fetcher, None, client_gone)
            .await
            .map_err(|refusal| refusal.reason)?;
        if next.hold_and_delegate.is_empty() {
            initial.apply_to(&mut next);
        }
        Ok(next)
    }

    /// A fake control: each `get` takes the next scripted answer; once the script is empty it
    /// never answers, as a long poll that control has not decided yet.
    #[derive(Default)]
    struct FakeControl {
        script: Mutex<VecDeque<std::io::Result<SshActionResponse>>>,
        targets: Mutex<Vec<String>>,
    }

    impl FakeControl {
        fn new(script: Vec<std::io::Result<SshActionResponse>>) -> Self {
            Self {
                script: Mutex::new(script.into()),
                targets: Mutex::default(),
            }
        }

        fn targets(&self) -> Vec<String> {
            self.targets.lock().unwrap().clone()
        }
    }

    impl SshActionFetcher for FakeControl {
        fn get<'a>(
            &'a self,
            target: &'a str,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>> {
            self.targets.lock().unwrap().push(target.to_string());
            let next = self.script.lock().unwrap().pop_front();
            Box::pin(async move {
                match next {
                    Some(answer) => answer,
                    None => std::future::pending().await,
                }
            })
        }
    }

    fn ok(body: &str) -> std::io::Result<SshActionResponse> {
        Ok(SshActionResponse {
            status: 200,
            body: body.as_bytes().to_vec(),
        })
    }

    /// A login as `user` by the method "none".
    fn attempt(user: &str) -> super::Attempt {
        super::Attempt::new(user, russh::MethodKind::None)
    }

    fn vars() -> DelegateUrlVars {
        DelegateUrlVars {
            src_node_ip: "100.64.0.1".parse().unwrap(),
            src_node_id: 7,
            dst_node_ip: "100.64.0.2".parse().unwrap(),
            dst_node_id: 9,
            ssh_user: "alice".to_string(),
            local_user: "ubuntu".to_string(),
        }
    }

    /// The login deadline ends when the client is accepted, not before. `dev` is a started device.
    #[cfg(feature = "tsnet")]
    pub(crate) async fn accepting_ends_the_login_deadline(dev: std::sync::Arc<crate::Device>) {
        use super::{Auth, ChannelContext, ChannelServer};
        use crate::ssh::{ShellHandler, TailnetServer as _};

        let remote = "100.64.0.2:1234".parse().unwrap();
        let mut server = ChannelServer::<ShellHandler>::new_client(dev, remote);
        let start = tokio::time::Instant::now();
        let (login, deadline) = tokio::sync::watch::channel(start);
        server.set_login_deadline(login);
        let (transport, held_rx) = tokio::sync::watch::channel(false);
        server.set_transport("100.64.0.1:22".parse().unwrap(), transport);
        let accept = accept(&[], "", "");
        let ctx = ChannelContext {
            accept: accept.clone(),
            ssh_user: "alice".to_owned(),
            remote,
            src_node: None,
            src_login: String::new(),
            conn_id: String::new(),
            account: None,
            running: super::watch::Sender::new(super::Running::Yes),
        };
        // A check first waits for this node, which has no netmap. That wait does not move the
        // deadline, and ends with the connection.
        let check = ChannelContext {
            accept: held(FIRST),
            src_node: Some(crate::tests::dual_stack_peer()),
            ..ctx.clone()
        };
        {
            let waiting = server.finish_auth(attempt("alice"), check, held(FIRST), false);
            tokio::pin!(waiting);
            let polled = tokio::time::timeout(Duration::ZERO, &mut waiting).await;
            assert!(polled.is_err(), "it waits");
            drop(held_rx);
            assert!(waiting.await.is_err());
        }
        assert_eq!(*deadline.borrow(), start);
        assert!(deadline.has_changed().is_ok(), "the deadline still counts");

        let auth = server
            .finish_auth(attempt("alice"), ctx, accept, false)
            .await
            .unwrap();
        assert!(matches!(auth, Auth::Accept));
        assert!(deadline.has_changed().is_err(), "the sender is gone");
    }

    /// A check rule's held accept, as policy evaluation produces it.
    fn held(url: &str) -> SshAccept {
        SshAccept {
            hold_and_delegate: url.to_string(),
            message: "visit the check URL".to_string(),
            local_user: "ubuntu".to_string(),
            ..accept(&[], "", "")
        }
    }

    const FIRST: &str = "https://unused/machine/ssh/action/from/$SRC_NODE_ID/to/$DST_NODE_ID?ssh_user=$SSH_USER&local_user=$LOCAL_USER&src=$SRC_NODE_IP";
    const FIRST_TARGET: &str =
        "/machine/ssh/action/from/7/to/9?ssh_user=alice&local_user=ubuntu&src=100.64.0.1";

    #[test]
    fn device_can_fetch_ssh_actions() {
        fn assert_fetcher<T: SshActionFetcher>() {}
        assert_fetcher::<crate::Device>();
    }

    #[tokio::test(start_paused = true)]
    async fn disconnect_while_russh_is_not_reading_ends_the_hold() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut peer, conn) = tokio::io::duplex(1024);
        let (held_tx, rx) = tokio::sync::watch::channel(true);
        let (mut stream, pump, _output) = crate::ssh::read_ahead(
            conn,
            rx,
            vars().src_node_ip,
            crate::ssh::PeerLimiter::held_checks(),
        );
        let control = FakeControl::default();
        let vars = vars();
        let hold = resolve_hold(held(FIRST), &vars, &control, held_tx.closed());
        tokio::pin!(hold);
        tokio::select! {
            biased;
            result = &mut hold => panic!("unexpected early result: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(control.targets(), [FIRST_TARGET]);
        peer.write_all(b"queued").await.unwrap();
        drop(peer);
        let ((), result) = tokio::join!(pump, hold);
        assert!(result.unwrap_err().contains("client disconnected"));
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"queued");
        assert_eq!(control.targets().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn held_check_ends_when_read_ahead_overflows() {
        use tokio::io::AsyncWriteExt as _;
        let (mut peer, conn) = tokio::io::duplex(64 * 1024);
        let (held_tx, rx) = tokio::sync::watch::channel(true);
        let (_stream, pump, _output) = crate::ssh::read_ahead(
            conn,
            rx,
            vars().src_node_ip,
            crate::ssh::PeerLimiter::held_checks(),
        );
        let control = FakeControl::default();
        let vars = vars();
        let hold = resolve_hold(held(FIRST), &vars, &control, held_tx.closed());
        let overflow = async {
            peer.write_all(&[0; 64 * 1024]).await.unwrap();
            drop(peer);
            pump.await;
        };
        let start = tokio::time::Instant::now();
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            tokio::join!(biased; hold, overflow)
        })
        .await
        .expect("a full buffer must not stall the hold");
        assert!(result.unwrap_err().contains("client disconnected"));
        assert_eq!(control.targets(), [FIRST_TARGET]);
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }

    #[test]
    fn approval_instructions_do_not_prompt_for_input() {
        let message = "# Tailscale SSH requires an additional check.\nhttps://example.org/approve";
        let russh::server::Auth::Partial {
            instructions,
            prompts,
            ..
        } = super::instructions(message)
        else {
            panic!("missing instructions")
        };
        assert_eq!(instructions, message);
        assert!(prompts.is_empty());
    }

    /// A text goes to the user it is for, first as an offer of keyboard-interactive, then as
    /// instructions.
    #[test]
    fn a_pending_text_is_bound_to_its_user_and_round() {
        use super::{Auth, Pending, Then};

        let refuse = || Then::Refuse {
            text: "no".to_owned(),
        };
        let (pending, auth) = Pending::offer(attempt("alice"), refuse(), false);
        let Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        } = auth
        else {
            panic!("none must offer keyboard-interactive");
        };
        assert_eq!(&*methods, &[russh::MethodKind::KeyboardInteractive]);
        assert!(pending.matches("alice", false));
        assert!(!pending.matches("bob", false));
        assert!(!pending.matches("alice", true));
        let (pending, auth) = Pending::offer(attempt("alice"), refuse(), true);
        let Auth::Partial { instructions, .. } = auth else {
            panic!("no text");
        };
        assert_eq!(instructions, "no");
        assert!(pending.matches("alice", true));
        assert!(!pending.matches("bob", true));
        assert!(!pending.matches("alice", false));
    }

    /// Only "none" and the suffix together ask for a password after it.
    #[test]
    fn a_password_suffix_is_not_part_of_the_user() {
        use russh::MethodKind::{None, Password, PublicKey};

        for (user, method, ssh_user, then_password) in [
            ("bob", None, "bob", false),
            ("bob+password", None, "bob", true),
            ("bob+password", Password, "bob", false),
            ("bob+password", PublicKey, "bob", false),
            ("bob+password+password", None, "bob+password", true),
            ("+password", None, "", true),
            ("bob+passwords", None, "bob+passwords", false),
        ] {
            let attempt = super::Attempt::new(user, method);
            assert_eq!(attempt.ssh_user(), ssh_user, "{user}");
            assert_eq!(attempt.then_password, then_password, "{user} {method:?}");
        }
    }

    /// What a refused client reads (Go `ssh/tailssh/tailssh.go:408-434,476-486,526,551`).
    #[tokio::test(start_paused = true)]
    async fn a_refusal_has_the_text_of_go() {
        use super::Refusal;
        use crate::ssh::SshDenyReason;

        let explicit = |message: &str| SshDenyReason::ExplicitReject {
            message: message.to_owned(),
        };
        for (reason, want) in [
            (
                SshDenyReason::NoUserMapping,
                "tailscale: tailnet policy does not permit you to SSH as user \"bob\"\n",
            ),
            (
                SshDenyReason::NoRuleMatched,
                "tailscale: tailnet policy does not permit you to SSH to this node\n",
            ),
            (explicit(""), "tailscale: access denied"),
            (explicit("not you"), "not you"),
        ] {
            assert_eq!(Refusal::denied(&reason, "bob").text, want);
        }

        for (answer, want) in [
            (Some(r#"{"reject":true}"#), "tailscale: access denied"),
            (Some(r#"{"reject":true,"message":"ask us"}"#), "ask us"),
            (
                Some("{}"),
                "tailscale: reached Action that had neither Accept, Reject, nor HoldAndDelegate\n",
            ),
            (None, "tailscale: failed to fetch next SSH action\n"),
        ] {
            let control = FakeControl::new(answer.map(ok).into_iter().collect());
            let gone = std::future::pending();
            let refusal = super::resolve_hold(held(FIRST), &vars(), &control, None, gone).await;
            assert_eq!(refusal.expect_err("refused").text, want);
        }
    }

    /// Control approves: the hold ends in an accept built from the delegated action, and the
    /// request went to control's path with the URL's variables expanded.
    #[tokio::test(start_paused = true)]
    async fn check_approve_accepts_with_the_delegated_action() {
        let control = FakeControl::new(vec![ok(
            r#"{"accept":true,"allowAgentForwarding":true,"sessionDuration":1000}"#,
        )]);
        let got = resolve_hold(held(FIRST), &vars(), &control, std::future::pending())
            .await
            .expect("approved");
        assert_eq!(got.local_user, "ubuntu");
        assert!(got.hold_and_delegate.is_empty());
        assert!(got.allow_agent_forwarding);
        assert_eq!(got.session_duration_nanos, Some(1000));
        assert_eq!(control.targets(), vec![FIRST_TARGET.to_string()]);
    }

    #[tokio::test(start_paused = true)]
    async fn delegated_session_limit_is_gated_on_handler_support_and_sign() {
        for (body, refused_when_enforced, refused_when_not_enforced) in [
            (
                r#"{"accept":true,"sessionDuration":60000000000}"#,
                false,
                true,
            ),
            (r#"{"accept":true,"sessionDuration":-1}"#, true, true),
            (r#"{"accept":true,"sessionDuration":0}"#, false, false),
            (r#"{"accept":true}"#, false, false),
        ] {
            let control = FakeControl::new(vec![ok(body)]);
            let action = resolve_hold(held(FIRST), &vars(), &control, std::future::pending())
                .await
                .unwrap();
            for records in [false, true] {
                assert_eq!(
                    unsupported_action_refusal(&action, records, true).is_some(),
                    refused_when_enforced,
                    "body={body} enforces=true"
                );
                assert_eq!(
                    unsupported_action_refusal(&action, records, false).is_some(),
                    refused_when_not_enforced,
                    "body={body} enforces=false"
                );
            }
        }
    }

    /// Control rejects: the connection is refused with control's message.
    #[tokio::test(start_paused = true)]
    async fn check_reject_refuses() {
        let control = FakeControl::new(vec![ok(r#"{"reject":true,"message":"denied by admin"}"#)]);
        let err = resolve_hold(held(FIRST), &vars(), &control, std::future::pending())
            .await
            .expect_err("rejected");
        assert!(err.contains("denied by admin"), "{err}");
    }

    /// Control answers with another hold: the server fetches the next URL (expanded again) and
    /// follows that answer. Go loops until Accept, Reject or a malformed action.
    #[tokio::test(start_paused = true)]
    async fn check_chained_hold_follows_the_next_url() {
        let control = FakeControl::new(vec![
            ok(
                r#"{"holdAndDelegate":"https://unused/machine/ssh/action/2/$LOCAL_USER","message":"still waiting"}"#,
            ),
            ok(r#"{"accept":true}"#),
        ]);
        let next = resolve_hold(held(FIRST), &vars(), &control, std::future::pending())
            .await
            .expect("second hold has instructions");
        assert_eq!(next.message, "still waiting");
        assert_eq!(control.targets(), [FIRST_TARGET]);
        let got = resolve_hold(next, &vars(), &control, std::future::pending())
            .await
            .expect("approved on the second hold");
        assert!(got.hold_and_delegate.is_empty());
        assert_eq!(
            control.targets(),
            vec![
                FIRST_TARGET.to_string(),
                "/machine/ssh/action/2/ubuntu".to_string()
            ]
        );
    }

    /// An action with neither accept, reject nor hold ends the hold refused (Go
    /// ssh/tailssh/tailssh.go:550-552).
    #[tokio::test(start_paused = true)]
    async fn check_malformed_action_refuses() {
        let control = FakeControl::new(vec![ok(r#"{"message":"hi"}"#)]);
        let err = resolve_hold(held(FIRST), &vars(), &control, std::future::pending())
            .await
            .expect_err("malformed");
        assert!(
            err.contains("neither Accept, Reject, nor HoldAndDelegate"),
            "{err}"
        );
    }

    /// A transport error, a non-200 status and a body that is not an action are retried, as Go's
    /// `fetchSSHAction` does, until control serves an action.
    #[tokio::test(start_paused = true)]
    async fn check_fetch_failures_are_retried() {
        let control = FakeControl::new(vec![
            Err(std::io::Error::other("noise channel down")),
            Ok(SshActionResponse {
                status: 502,
                body: b"bad gateway".to_vec(),
            }),
            ok("not json"),
            ok("[]"),
            ok(r#"{"accept":true}"#),
        ]);
        resolve_hold(held(FIRST), &vars(), &control, std::future::pending())
            .await
            .expect("approved after retries");
        assert_eq!(control.targets().len(), 5);
    }

    /// Each fetch gives the login 35 more minutes, which also cover the client's answer to the
    /// next instructions.
    #[tokio::test(start_paused = true)]
    async fn each_check_fetch_moves_the_login_deadline() {
        let long = Duration::from_secs(35 * 60);
        let control = FakeControl::new(vec![
            ok(r#"{"holdAndDelegate":"https://unused/machine/ssh/action/2","message":"again"}"#),
            ok(r#"{"accept":true}"#),
        ]);
        let start = tokio::time::Instant::now();
        let (login, deadline) = tokio::sync::watch::channel(start + crate::ssh::LOGIN_GRACE);
        let vars = vars();
        let mut accept = held(FIRST);
        for (round, held_again) in [(0, true), (1, false)] {
            assert_eq!(control.targets().len(), round);
            let gone = std::future::pending();
            accept = super::resolve_hold(accept, &vars, &control, Some(&login), gone)
                .await
                .unwrap();
            assert_eq!(!accept.hold_and_delegate.is_empty(), held_again);
            assert_eq!(*deadline.borrow(), tokio::time::Instant::now() + long);
            // The client takes three minutes to answer.
            tokio::time::advance(Duration::from_secs(3 * 60)).await;
        }
    }

    /// The client leaving while held ends the hold at once (Go cancels the fetch through the
    /// connection's `preAuthCtx`, ssh/tailssh/tailssh.go:541-551).
    #[tokio::test(start_paused = true)]
    async fn check_client_cancellation_ends_the_hold() {
        let control = FakeControl::new(vec![]);
        let (gone_tx, gone_rx) = tokio::sync::oneshot::channel::<()>();
        let start = tokio::time::Instant::now();
        let vars = vars();
        let hold = resolve_hold(held(FIRST), &vars, &control, async {
            let _ = gone_rx.await;
        });
        tokio::pin!(hold);
        // Still held after a minute of waiting on control.
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(60), &mut hold)
                .await
                .is_err()
        );
        drop(gone_tx);
        let err = hold.await.expect_err("client went away");
        assert!(err.contains("client disconnected"), "{err}");
        assert!(start.elapsed() < DELEGATE_FETCH_TIMEOUT);
    }

    /// Control never answers: the hold ends refused after Go's 30-minute fetch timeout.
    #[tokio::test(start_paused = true)]
    async fn check_times_out_after_the_fetch_timeout() {
        let control = FakeControl::new(vec![]);
        let start = tokio::time::Instant::now();
        let err = resolve_hold(held(FIRST), &vars(), &control, std::future::pending())
            .await
            .expect_err("timed out");
        assert!(err.contains("no answer from control"), "{err}");
        assert_eq!(start.elapsed(), DELEGATE_FETCH_TIMEOUT);
    }

    /// Only `https` URLs are followed, and only their path and query go to control. Anything else
    /// is refused before any request is made.
    #[tokio::test(start_paused = true)]
    async fn check_bad_url_is_refused_without_a_request() {
        for bad in [
            "http://unused/machine/ssh/action/1",
            "/machine/ssh/action/1",
            "not a url",
            "file:///etc/passwd",
            "https:unused/x",
            "https:///unused/x",
            "https://user@unused/x",
            "https://unused//other.example/x",
            "https://unused/x\\y",
            "https://unused/x\n",
        ] {
            let control = FakeControl::new(vec![ok(r#"{"accept":true}"#)]);
            let err = resolve_hold(held(bad), &vars(), &control, std::future::pending())
                .await
                .expect_err(bad);
            assert!(
                err.starts_with("failed to fetch next SSH action"),
                "{bad}: {err}"
            );
            assert!(control.targets().is_empty(), "{bad} must not be fetched");
        }
        // A bad URL served by control in a chained hold is refused the same way.
        let control = FakeControl::new(vec![ok(r#"{"holdAndDelegate":"http://unused/x"}"#)]);
        resolve_hold(held(FIRST), &vars(), &control, std::future::pending())
            .await
            .expect_err("chained non-https URL");
        assert_eq!(control.targets().len(), 1);
    }

    /// A client picks `$SSH_USER`. Query escaping keeps `..` as is, so in a path it must not
    /// move the request to another control endpoint: the hold is refused with no request.
    #[tokio::test(start_paused = true)]
    async fn check_client_dot_user_in_path_is_refused_without_a_request() {
        let control = FakeControl::new(vec![ok(r#"{"accept":true}"#)]);
        let vars = DelegateUrlVars {
            ssh_user: "..".to_string(),
            ..vars()
        };
        let err = resolve_hold(
            held("https://unused/machine/ssh/action/$SSH_USER/x"),
            &vars,
            &control,
            std::future::pending(),
        )
        .await
        .expect_err("dot user in a path");
        assert!(err.starts_with("failed to fetch next SSH action"), "{err}");
        assert!(control.targets().is_empty());
    }

    #[test]
    fn delegate_target_keeps_only_path_and_query_for_any_https_host() {
        assert_eq!(
            delegate_target("https://control.example:8443/machine/x?a=1#frag").unwrap(),
            "/machine/x?a=1"
        );
        // A Headscale or aliased control server may write a different HTTPS host; only the path
        // and query are forwarded over the existing control Noise connection (Go
        // control/ts2021/client.go:192-195).
        assert_eq!(
            delegate_target("https://headscale-internal.example/machine/x?k=v").unwrap(),
            "/machine/x?k=v"
        );
        assert_eq!(
            delegate_target("https://unused/machine/x").unwrap(),
            "/machine/x"
        );
        assert!(delegate_target("http://control.example/machine/x").is_err());
        assert!(delegate_target("https://user:pass@control.example/machine/x").is_err());
        assert!(delegate_target("https://control.example//other.example/x").is_err());
        // Dot segments would be resolved by the `url` crate and move the request elsewhere.
        for dots in [
            "https://unused/machine/ssh/../../key",
            "https://unused/machine/./x",
            "https://unused/a/%2e%2E/b",
            "https://unused/a/.%2e?q=1",
            "https://unused/a/..",
            "https://unused/a/.. ",
            "https://unused/a/. ",
            " https://unused/a",
        ] {
            assert!(delegate_target(dots).is_err(), "{dots}");
        }
        // A dot inside a segment, or in the query, is ordinary.
        assert_eq!(
            delegate_target("https://unused/a/..b/c.d?u=..").unwrap(),
            "/a/..b/c.d?u=.."
        );
        // An encoded space is kept as written and is not a dot segment.
        assert_eq!(
            delegate_target("https://unused/a/..%20").unwrap(),
            "/a/..%20"
        );
    }

    /// Go `expandDelegateURLLocked` + `url.QueryEscape`: IPv6 colons and odd user names are
    /// escaped, node ids are decimal, and an expanded value is never expanded again.
    #[test]
    fn expand_delegate_url_matches_go() {
        let v = DelegateUrlVars {
            src_node_ip: "fd7a:115c:a1e0::1".parse::<IpAddr>().unwrap(),
            src_node_id: -3,
            dst_node_ip: "100.64.0.2".parse().unwrap(),
            dst_node_id: 9,
            ssh_user: "a b+$LOCAL_USER~é".to_string(),
            local_user: "root".to_string(),
        };
        assert_eq!(
            expand_delegate_url(
                "https://unused/x?s=$SRC_NODE_IP&i=$SRC_NODE_ID&d=$DST_NODE_IP&n=$DST_NODE_ID&u=$SSH_USER&l=$LOCAL_USER&$OTHER",
                &v
            ),
            "https://unused/x?s=fd7a%3A115c%3Aa1e0%3A%3A1&i=-3&d=100.64.0.2&n=9&u=a+b%2B%24LOCAL_USER~%C3%A9&l=root&$OTHER"
        );
    }

    /// The per-connection channel cap (fork-bomb guard) refuses at and beyond `MAX_CHANNELS_PER_CONN`
    /// and allows below it. Pins the exact boundary: a `>=`→`>` flip would let `MAX_CHANNELS_PER_CONN`
    /// open channels become `MAX_CHANNELS_PER_CONN + 1`, failing the `== cap` assertion below.
    #[test]
    fn channel_cap_boundary_is_inclusive() {
        // Below the cap: still allowed.
        assert!(!at_channel_cap(MAX_CHANNELS_PER_CONN - 1));
        assert!(!at_channel_cap(15));
        // At the cap: refuse the next open (the channel that would make it 17).
        assert!(at_channel_cap(MAX_CHANNELS_PER_CONN));
        assert!(at_channel_cap(16));
        // Above the cap (defensive): still refused.
        assert!(at_channel_cap(17));
        // The const itself is the documented value.
        assert_eq!(MAX_CHANNELS_PER_CONN, 16);
    }

    /// An accept carrying `recorders`, a `holdAndDelegate` URL, and a refusal message — the three
    /// inputs the gate reads.
    fn accept(recorders: &[&str], hold_and_delegate: &str, refusal_message: &str) -> SshAccept {
        SshAccept {
            local_user: "root".to_string(),
            accept_env: Vec::new(),
            session_duration_nanos: None,
            allow_agent_forwarding: false,
            allow_local_port_forwarding: false,
            allow_remote_port_forwarding: false,
            recorders: recorders.iter().map(|r| r.parse().unwrap()).collect(),
            on_recording_failure: (!refusal_message.is_empty()).then(|| {
                ts_control::SshRecorderFailureAction {
                    reject_session_with_message: refusal_message.to_string(),
                    ..Default::default()
                }
            }),
            hold_and_delegate: hold_and_delegate.to_string(),
            message: String::new(),
        }
    }

    /// A rule demanding recording is admitted for a handler that records (the transport then
    /// applies `onRecordingFailure`), and REFUSED for one that does not — otherwise the session
    /// would run un-recorded, which is the bypass the policy forbids.
    #[test]
    fn recording_demand_is_gated_on_handler_support() {
        let a = accept(&["192.0.2.10:8080"], "", "recording required by policy");
        assert_eq!(
            unsupported_action_refusal(&a, true, false),
            None,
            "a recording-capable handler must be allowed to start and record the session"
        );
        assert_eq!(
            unsupported_action_refusal(&a, false, false),
            Some("recording required by policy".to_string()),
            "a handler that cannot record must not run a session the policy says to record"
        );
    }

    /// An accept that still carries `holdAndDelegate` was never resolved with control (the server
    /// has no delegate fetcher), so it is refused whatever the handler can do.
    #[test]
    fn hold_and_delegate_is_refused_for_every_handler() {
        let a = accept(&[], "https://control.example/ssh/action/xyz", "");
        for handler_records in [true, false] {
            for enforces_duration in [true, false] {
                assert_eq!(
                    unsupported_action_refusal(&a, handler_records, enforces_duration),
                    Some(DEFAULT_UNSUPPORTED_REFUSAL.to_string()),
                    "holdAndDelegate must be refused (handler_records={handler_records})"
                );
            }
        }
    }

    /// Regression guard for the common path: a plain accept is NOT refused, so the gate is a no-op
    /// and the session proceeds.
    #[test]
    fn normal_accept_is_not_refused() {
        assert_eq!(
            unsupported_action_refusal(&accept(&[], "", ""), false, false),
            None
        );
        // Even a stray non-empty message never forces a refusal when nothing is demanded.
        assert_eq!(
            unsupported_action_refusal(&accept(&[], "", "ignored"), false, false),
            None
        );
    }

    /// Go `recordingConfig(action0, finalAction)` (`ssh/tailssh/tailssh.go:1630-1644`):
    /// when the initial check rule demands session recording and control's delegated accept omits
    /// `recorders`, the final accept must inherit the initial rule's recorders and failure policy
    /// rather than silently dropping them.
    #[tokio::test(start_paused = true)]
    async fn check_approve_inherits_initial_recording_config_when_delegated_omits_recorders() {
        let mut initial_hold = held(FIRST);
        initial_hold.recorders = vec!["192.0.2.10:8080".parse().unwrap()];
        initial_hold.on_recording_failure = Some(ts_control::SshRecorderFailureAction {
            reject_session_with_message: "recording required by initial rule".to_string(),
            terminate_session_with_message: "recording lost".to_string(),
            notify_url: "https://control.example/notify".to_string(),
        });

        let control = FakeControl::new(vec![ok(r#"{"accept":true}"#)]);
        let got = resolve_hold(initial_hold, &vars(), &control, std::future::pending())
            .await
            .expect("approved");

        assert_eq!(got.recorders, vec!["192.0.2.10:8080".parse().unwrap()]);
        let orf = got
            .on_recording_failure
            .as_ref()
            .expect("initial onRecordingFailure must be inherited");
        assert_eq!(
            orf.reject_session_with_message,
            "recording required by initial rule"
        );
        assert_eq!(orf.terminate_session_with_message, "recording lost");
        assert_eq!(orf.notify_url, "https://control.example/notify");
        assert_eq!(
            unsupported_action_refusal(&got, false, false),
            Some("recording required by initial rule".to_string()),
            "a non-recording handler must still refuse with the inherited message"
        );
        assert_eq!(unsupported_action_refusal(&got, true, false), None);
    }

    /// Across chained holds (including keyboard-interactive rounds that carry a second hold
    /// message without repeating `recorders`), `action0`'s recording config survives to the final
    /// accept (Go `ssh/tailssh/tailssh.go:1630-1644`).
    #[tokio::test(start_paused = true)]
    async fn check_chained_hold_preserves_initial_recording_config_across_rounds() {
        let mut initial_hold = held(FIRST);
        initial_hold.recorders = vec!["192.0.2.10:8080".parse().unwrap()];
        initial_hold.on_recording_failure = Some(ts_control::SshRecorderFailureAction {
            reject_session_with_message: "must record".to_string(),
            ..Default::default()
        });
        let initial_recording = InitialRecording::from_accept(&initial_hold);

        let control = FakeControl::new(vec![
            ok(
                r#"{"holdAndDelegate":"https://unused/machine/ssh/action/2","message":"approve again"}"#,
            ),
            ok(r#"{"holdAndDelegate":"https://unused/machine/ssh/action/3"}"#),
            ok(r#"{"accept":true}"#),
        ]);

        // Round 1 stops to display the second hold's instructions (without overwriting them).
        let round2 = resolve_hold_with_initial(
            initial_hold.clone(),
            &initial_recording,
            &vars(),
            &control,
            std::future::pending(),
        )
        .await
        .expect("second hold with instructions");
        assert_eq!(round2.message, "approve again");
        assert!(round2.recorders.is_empty());

        // The initial action (and thus its recording config) goes through the keyboard-interactive
        // exchange.
        let ctx = super::ChannelContext {
            accept: round2,
            ssh_user: "alice".to_owned(),
            remote: "192.0.2.1:1234".parse().unwrap(),
            src_node: None,
            src_login: String::new(),
            conn_id: String::new(),
            account: None,
            running: super::watch::Sender::new(super::Running::Yes),
        };
        let check = super::Then::Check {
            context: Box::new(ctx),
            initial_action: Box::new(initial_hold),
        };
        let (pending, _) = super::Pending::offer(attempt("alice"), check, true);
        let super::Then::Check {
            context,
            initial_action,
        } = pending.then
        else {
            unreachable!()
        };

        // Round 2 follows the message-free third hold to the final accept and restores action0's
        // recording config.
        let round2_initial_recording = InitialRecording::from_accept(&initial_action);
        let final_accept = resolve_hold_with_initial(
            context.accept,
            &round2_initial_recording,
            &vars(),
            &control,
            std::future::pending(),
        )
        .await
        .expect("approved on third hop");

        assert_eq!(
            final_accept.recorders,
            vec!["192.0.2.10:8080".parse().unwrap()]
        );
        assert_eq!(
            final_accept
                .on_recording_failure
                .as_ref()
                .map(|f| f.reject_session_with_message.as_str()),
            Some("must record")
        );
    }

    /// When control's final accept supplies a non-empty `recorders` list, it overrides both
    /// `recorders` and `onRecordingFailure` from the initial rule (Go
    /// `ssh/tailssh/tailssh.go:1640-1642`).
    #[tokio::test(start_paused = true)]
    async fn check_approve_with_delegated_recorders_overrides_initial_recording_config() {
        let mut initial_hold = held(FIRST);
        initial_hold.recorders = vec!["192.0.2.10:8080".parse().unwrap()];
        initial_hold.on_recording_failure = Some(ts_control::SshRecorderFailureAction {
            reject_session_with_message: "initial reject".to_string(),
            ..Default::default()
        });

        let control = FakeControl::new(vec![ok(
            r#"{"accept":true,"recorders":["192.0.2.20:9000"]}"#,
        )]);
        let got = resolve_hold(initial_hold, &vars(), &control, std::future::pending())
            .await
            .expect("approved");

        assert_eq!(got.recorders, vec!["192.0.2.20:9000".parse().unwrap()]);
        assert_eq!(
            got.on_recording_failure, None,
            "a delegated recorder override replaces initial onRecordingFailure too"
        );
    }

    /// A policy recheck compares the fresh rule against control's final action as control sent
    /// it (Go `conn.finalAction`, `ssh/tailssh/tailssh.go:520,1212-1232`), not against the copy
    /// that inherited the hold rule's recording config. A hold rule whose recorders change must
    /// revoke a connection whose delegated accept named no recorders of its own.
    #[tokio::test(start_paused = true)]
    async fn recheck_sees_hold_rule_recording_change_after_inherited_approval() {
        use super::{SshDecision, material_policy_change};

        let mut initial_hold = held(FIRST);
        initial_hold.recorders = vec!["192.0.2.10:8080".parse().unwrap()];
        let control = FakeControl::new(vec![ok(r#"{"accept":true}"#)]);
        let final_action = super::resolve_hold(
            initial_hold.clone(),
            &vars(),
            &control,
            None,
            std::future::pending(),
        )
        .await
        .expect("approved");
        assert!(
            final_action.recorders.is_empty(),
            "control's accept as sent"
        );

        let mut fresh_hold = initial_hold.clone();
        fresh_hold.recorders = vec!["192.0.2.99:8080".parse().unwrap()];
        assert!(
            material_policy_change(
                &initial_hold,
                &final_action,
                &SshDecision::Accept(fresh_hold),
                false
            )
            .is_some(),
            "a changed hold-rule recorder must revoke an approval that inherited it"
        );
        assert_eq!(
            material_policy_change(
                &initial_hold,
                &final_action,
                &SshDecision::Accept(initial_hold.clone()),
                false
            ),
            None,
            "an unchanged hold rule keeps the approval"
        );
    }

    /// Dropping a channel's state (a close, or the connection ending) hands the handler a close
    /// and lets it act on it, rather than aborting it with the session still running.
    #[tokio::test]
    async fn dropped_channel_state_delivers_close_to_the_handler() {
        use russh::keys::ssh_encoding::Decode as _;
        use tokio::sync::oneshot;

        struct RecordingHandler {
            eof_seen: Option<oneshot::Sender<()>>,
            done: Option<oneshot::Sender<Vec<String>>>,
            seen: Vec<String>,
        }

        impl super::EventHandler for RecordingHandler {
            type Error = std::io::Error;

            async fn handle_event(
                &mut self,
                event: &super::ChannelEvent,
            ) -> Result<(), Self::Error> {
                // A handler's close does real work (killing a shell) before it returns.
                tokio::task::yield_now().await;
                self.seen.push(format!("{event:?}"));
                match event {
                    super::ChannelEvent::Eof => {
                        if let Some(tx) = self.eof_seen.take() {
                            let _ = tx.send(());
                        }
                    }
                    super::ChannelEvent::Close => {
                        if let Some(tx) = self.done.take() {
                            drop(tx.send(std::mem::take(&mut self.seen)));
                        }
                    }
                    _ => {}
                }
                Ok(())
            }
        }

        let channel = russh::ChannelId::decode(&mut &[0u8, 0, 0, 7][..]).unwrap();
        let (eof_tx, eof_rx) = oneshot::channel();
        let (seen_tx, seen_rx) = oneshot::channel();
        let state = super::ChannelState::spawn_worker(
            channel,
            async move {
                Ok(RecordingHandler {
                    eof_seen: Some(eof_tx),
                    done: Some(seen_tx),
                    seen: Vec::new(),
                })
            },
            async || {},
        );
        state.send(super::ChannelEvent::Eof);
        eof_rx.await.expect("Eof must be processed before drop");
        drop(state);
        let seen = tokio::time::timeout(std::time::Duration::from_secs(5), seen_rx)
            .await
            .expect("the handler must run to completion")
            .expect("the handler must not be aborted");
        assert_eq!(seen, ["Eof", "Close"]);
    }

    /// A session that loses its access is told so, also when its connection closes right after.
    #[tokio::test]
    async fn a_revoked_channel_terminates_its_handler() {
        use russh::keys::ssh_encoding::Decode as _;
        use tokio::sync::mpsc;

        struct Ending(mpsc::UnboundedSender<&'static str>);

        impl super::EventHandler for Ending {
            type Error = std::io::Error;

            async fn handle_event(
                &mut self,
                event: &super::ChannelEvent,
            ) -> Result<(), Self::Error> {
                if matches!(event, super::ChannelEvent::Close) {
                    let _ = self.0.send("closed");
                }
                Ok(())
            }

            async fn terminate(&mut self) -> Result<(), Self::Error> {
                let _ = self.0.send("terminated");
                Ok(())
            }
        }

        for (revoked, want) in [(true, "terminated"), (false, "closed")] {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let channel = russh::ChannelId::decode(&mut &[0u8, 0, 0, 7][..]).unwrap();
            let init = async move { Ok(Ending(tx)) };
            let state = super::ChannelState::spawn_worker(channel, init, async || {});
            // Let the handler start.
            tokio::task::yield_now().await;
            if revoked {
                super::Running::end(&state.shutdown, super::Running::Revoked);
            }
            drop(state);
            let told = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
            assert_eq!(told.expect("in time"), Some(want));
            assert_eq!(rx.recv().await, None, "told once");
        }
    }

    /// A handler that fails an event at the moment its access is revoked is told of the revocation, not
    /// of a client that left.
    #[tokio::test]
    async fn a_failed_event_does_not_hide_a_revocation() {
        use russh::keys::ssh_encoding::Decode as _;
        use tokio::sync::{mpsc, watch};

        struct Failing {
            running: watch::Receiver<Option<watch::Sender<super::Running>>>,
            told: mpsc::UnboundedSender<&'static str>,
        }

        impl super::EventHandler for Failing {
            type Error = std::io::Error;

            async fn handle_event(
                &mut self,
                event: &super::ChannelEvent,
            ) -> Result<(), Self::Error> {
                if matches!(event, super::ChannelEvent::Close) {
                    let _ = self.told.send("closed");
                    return Ok(());
                }
                let running = self.running.borrow().clone().unwrap();
                super::Running::end(&running, super::Running::Revoked);
                Err(std::io::Error::other("pty write failed"))
            }

            async fn terminate(&mut self) -> Result<(), Self::Error> {
                let _ = self.told.send("terminated");
                Ok(())
            }
        }

        let (told, mut rx) = mpsc::unbounded_channel();
        let (give, running) = watch::channel(None);
        let channel = russh::ChannelId::decode(&mut &[0u8, 0, 0, 7][..]).unwrap();
        let init = async move { Ok(Failing { running, told }) };
        let state = super::ChannelState::spawn_worker(channel, init, async || {});
        give.send(Some(state.shutdown.clone())).unwrap();
        state.send(super::ChannelEvent::Data(b"x".to_vec()));
        let told = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        assert_eq!(told.expect("in time"), Some("terminated"));
        assert_eq!(rx.recv().await, None, "told once");
    }

    /// A session whose channel is closed counts, and hears of a revocation, for as long as its shell
    /// runs. Then it is forgotten, so many sessions one after the other do not add up.
    #[tokio::test]
    async fn a_closed_channel_is_known_until_its_shell_has_ended() {
        use super::{Running, Sessions};
        use russh::keys::ssh_encoding::Decode as _;

        let sessions = Sessions::new();
        // The same number each time: it can come again, and only the session itself counts.
        let channel = russh::ChannelId::decode(&mut &[0u8, 0, 0, 7][..]).unwrap();
        let known = |sessions: &Sessions| sessions.lock().as_ref().unwrap().len();

        let left = sessions.open(channel).unwrap();
        let mut shell = left.subscribe();
        Running::end(&left, Running::Closed);
        for _ in 0..3 * MAX_CHANNELS_PER_CONN {
            let running = sessions.open(channel).unwrap();
            let shell = running.subscribe();
            let forgotten = sessions.forget_ended(&running);
            tokio::pin!(forgotten);
            let soon = Duration::from_millis(1);
            let early = tokio::time::timeout(soon, &mut forgotten).await;
            early.expect_err("its shell runs");
            assert_eq!(known(&sessions), 2);
            drop(shell);
            forgotten.await;
            assert_eq!(known(&sessions), 1);
        }

        let more: Vec<_> = (1..MAX_CHANNELS_PER_CONN)
            .map(|_| sessions.open(channel).unwrap())
            .collect();
        let full = sessions.open(channel).map(drop);
        assert_eq!(full, Err(russh::ChannelOpenFailure::ResourceShortage));
        drop(more);

        for (_, running) in sessions.revoke().expect("the first time") {
            Running::end(&running, Running::Revoked);
            // A close that comes later does not take it back.
            Running::end(&running, Running::Closed);
        }
        assert_eq!(*shell.borrow_and_update(), Running::Revoked);
        assert!(sessions.revoke().is_none());
        let late = sessions.open(channel).map(drop);
        assert_eq!(
            late,
            Err(russh::ChannelOpenFailure::AdministrativelyProhibited)
        );
    }

    /// A revocation reaches every session at once, so the end of the connection cannot come between
    /// them.
    #[tokio::test]
    async fn a_revocation_reaches_all_sessions_before_it_waits() {
        use super::{Running, Sessions};
        use russh::keys::ssh_encoding::Decode as _;
        use tokio::sync::oneshot;

        struct RevokeOnce(Option<oneshot::Sender<Vec<Running>>>);

        impl russh::server::Handler for RevokeOnce {
            type Error = russh::Error;

            async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
                Ok(russh::server::Auth::Accept)
            }

            async fn auth_succeeded(
                &mut self,
                session: &mut russh::server::Session,
            ) -> Result<(), Self::Error> {
                let sessions = Sessions::new();
                let all: Vec<_> = (0..MAX_CHANNELS_PER_CONN as u8)
                    .map(|id| {
                        let id = russh::ChannelId::decode(&mut &[0u8, 0, 0, id][..]).unwrap();
                        sessions.open(id).unwrap()
                    })
                    .collect();
                Running::end(&all[1], Running::Closed);
                let revoker = Revoker {
                    session: session.handle(),
                    sessions,
                    close: None,
                };
                let mut revoked = Box::pin(revoker.revoke());
                std::future::poll_fn(|cx| Poll::Ready(revoked.as_mut().poll(cx).is_ready())).await;
                drop(revoked);
                let states = all.iter().map(|running| *running.borrow()).collect();
                self.0.take().unwrap().send(states).unwrap();
                Ok(())
            }
        }

        let ed25519 = russh::keys::Algorithm::Ed25519;
        let config = Arc::new(russh::server::Config {
            keys: vec![russh::keys::PrivateKey::random(&mut rand::rng(), ed25519).unwrap()],
            ..Default::default()
        });
        let (tx, rx) = oneshot::channel();
        let (near, far) = tokio::io::duplex(64 * 1024);
        let serving = tokio::spawn(async move {
            let session = russh::server::run_stream(config, far, RevokeOnce(Some(tx))).await;
            drop(session.unwrap().await);
        });
        let mut client = russh::client::connect_stream(Default::default(), near, AnyHost)
            .await
            .expect("the key exchange works");
        client.authenticate_none("guest").await.unwrap();
        let states = tokio::time::timeout(Duration::from_secs(5), rx).await;
        let states = states.expect("in time").unwrap();
        assert_eq!(states, [Running::Revoked; MAX_CHANNELS_PER_CONN]);
        serving.abort();
    }

    /// A handler that fails an event gets a Close before the channel is closed, so the session it
    /// runs ends with the channel instead of outliving it.
    #[tokio::test]
    async fn failed_event_delivers_close_before_closing_the_channel() {
        use std::sync::{Arc, Mutex};

        use russh::keys::ssh_encoding::Decode as _;

        struct FailingHandler(Arc<Mutex<Vec<String>>>);

        impl super::EventHandler for FailingHandler {
            type Error = std::io::Error;

            async fn handle_event(
                &mut self,
                event: &super::ChannelEvent,
            ) -> Result<(), Self::Error> {
                self.0.lock().unwrap().push(format!("{event:?}"));
                match event {
                    super::ChannelEvent::Data(_) => Err(std::io::Error::other("pty write failed")),
                    _ => Ok(()),
                }
            }
        }

        let log = Arc::new(Mutex::new(Vec::new()));
        let channel = russh::ChannelId::decode(&mut &[0u8, 0, 0, 10][..]).unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let handler_log = log.clone();
        let close_log = log.clone();
        let state = super::ChannelState::spawn_worker(
            channel,
            async move { Ok(FailingHandler(handler_log)) },
            async move || {
                close_log.lock().unwrap().push("channel closed".to_owned());
                let _ = closed_tx.send(());
            },
        );
        state.send(super::ChannelEvent::Data(b"x".to_vec()));
        tokio::time::timeout(std::time::Duration::from_secs(5), closed_rx)
            .await
            .expect("the failed event closes the channel")
            .expect("close_channel runs");
        assert_eq!(
            *log.lock().unwrap(),
            ["Data([120])", "Close", "channel closed"],
            "the handler sees Close before the channel is closed"
        );
        drop(state);
    }

    #[tokio::test]
    async fn dropped_channel_state_interrupts_blocked_event_and_delivers_close() {
        use russh::keys::ssh_encoding::Decode as _;
        use tokio::sync::oneshot;

        struct BlockingHandler {
            entered: Option<oneshot::Sender<()>>,
            closed: Option<oneshot::Sender<()>>,
        }

        impl super::EventHandler for BlockingHandler {
            type Error = std::io::Error;

            async fn handle_event(
                &mut self,
                event: &super::ChannelEvent,
            ) -> Result<(), Self::Error> {
                match event {
                    super::ChannelEvent::Data(_) => {
                        if let Some(tx) = self.entered.take() {
                            let _ = tx.send(());
                        }
                        std::future::pending::<()>().await;
                        Ok(())
                    }
                    super::ChannelEvent::Close => {
                        if let Some(tx) = self.closed.take() {
                            let _ = tx.send(());
                        }
                        Ok(())
                    }
                    _ => Ok(()),
                }
            }
        }

        let channel = russh::ChannelId::decode(&mut &[0u8, 0, 0, 8][..]).unwrap();
        let (entered_tx, entered_rx) = oneshot::channel();
        let (closed_tx, closed_rx) = oneshot::channel();
        let state = super::ChannelState::spawn_worker(
            channel,
            async move {
                Ok(BlockingHandler {
                    entered: Some(entered_tx),
                    closed: Some(closed_tx),
                })
            },
            async || {},
        );
        state.send(super::ChannelEvent::Data(b"blocked".to_vec()));
        entered_rx.await.expect("handler must enter blocked Data");
        drop(state);

        tokio::time::timeout(std::time::Duration::from_millis(200), closed_rx)
            .await
            .expect("shutdown must interrupt blocked event and deliver Close")
            .expect("handler must deliver Close");
    }

    #[tokio::test]
    async fn dropped_channel_state_cancels_pending_init_before_spawn() {
        use russh::keys::ssh_encoding::Decode as _;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::sync::oneshot;

        struct DummyHandler;

        impl super::EventHandler for DummyHandler {
            type Error = std::io::Error;

            async fn handle_event(
                &mut self,
                _event: &super::ChannelEvent,
            ) -> Result<(), Self::Error> {
                Ok(())
            }
        }

        let channel = russh::ChannelId::decode(&mut &[0u8, 0, 0, 9][..]).unwrap();
        let (started_tx, started_rx) = oneshot::channel();
        let (gate_tx, gate_rx) = oneshot::channel::<()>();
        let spawned = Arc::new(AtomicBool::new(false));
        let spawned_bg = spawned.clone();

        let state = super::ChannelState::spawn_worker(
            channel,
            async move {
                let _ = started_tx.send(());
                let _ = gate_rx.await;
                spawned_bg.store(true, Ordering::SeqCst);
                Ok(DummyHandler)
            },
            async || {},
        );

        started_rx.await.expect("init must start");
        drop(state);
        tokio::task::yield_now().await;
        let _ = gate_tx.send(());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert!(
            !spawned.load(Ordering::SeqCst),
            "pending init must be cancelled on drop before spawning the shell"
        );
    }

    #[test]
    fn material_policy_change_detects_revocation_and_narrowing() {
        use super::{SshDecision, material_policy_change};
        use crate::ssh::SshDenyReason;

        let base = accept(&[], "", "");
        assert_eq!(
            material_policy_change(&base, &base, &SshDecision::Accept(base.clone()), false),
            None
        );

        // Policy denied -> material.
        assert!(
            material_policy_change(
                &base,
                &base,
                &SshDecision::Deny(SshDenyReason::NoRuleMatched),
                false
            )
            .is_some()
        );

        // Local user changed -> material.
        let mut other_user = base.clone();
        other_user.local_user = "ubuntu".to_string();
        assert!(
            material_policy_change(&base, &base, &SshDecision::Accept(other_user), false).is_some()
        );

        // Accept changed to HoldAndDelegate -> material.
        let fresh_hold = accept(&[], "https://unused/check", "");
        assert!(
            material_policy_change(&base, &base, &SshDecision::Accept(fresh_hold), false).is_some()
        );

        // Forwarding revoked -> material; newly granted -> non-material.
        let mut with_fwd = base.clone();
        with_fwd.allow_agent_forwarding = true;
        assert!(
            material_policy_change(
                &with_fwd,
                &with_fwd,
                &SshDecision::Accept(base.clone()),
                false
            )
            .is_some()
        );
        assert_eq!(
            material_policy_change(&base, &base, &SshDecision::Accept(with_fwd), false),
            None
        );

        // Session duration shortened or newly capped -> material; lengthened or uncapped -> ok.
        let mut cap_60 = base.clone();
        cap_60.session_duration_nanos = Some(60_000_000_000);
        let mut cap_30 = base.clone();
        cap_30.session_duration_nanos = Some(30_000_000_000);
        assert!(
            material_policy_change(&base, &base, &SshDecision::Accept(cap_60.clone()), false)
                .is_some()
        );
        assert!(
            material_policy_change(&cap_60, &cap_60, &SshDecision::Accept(cap_30), false).is_some()
        );
        assert_eq!(
            material_policy_change(&cap_60, &cap_60, &SshDecision::Accept(base.clone()), false),
            None
        );
    }

    /// Go `matchAcceptEnvPattern` cases (ssh/tailssh/accept_env.go:142-178).
    #[test]
    fn accept_env_pattern_matches_go() {
        use super::match_accept_env_pattern as m;
        assert!(m("FOO_*", "FOO_1"));
        assert!(m("*", ""));
        assert!(m("F?O", "FOO"));
        assert!(!m("F?O", "FO"));
        assert!(
            m("*a", "*ba"),
            "a '*' is a backtrack point even over a literal '*'"
        );
        assert!(m("a*b*c", "aXbYbZc"));
        assert!(!m("a*b", "aXc"));
        assert!(!m("?", "\u{e9}"), "'?' matches one byte, as in Go");
    }

    #[test]
    fn material_policy_change_checks_accept_env_and_recording_multiset() {
        use super::{SshDecision, material_policy_change};

        // acceptEnv widening (FOO_1 -> FOO_*) is non-material; removing a literal or wildcard is
        // material (Go ssh/tailssh/tailssh.go:1317-1337).
        let mut old_env = accept(&[], "", "");
        old_env.accept_env = vec!["FOO_1".to_string()];
        let mut widened_env = accept(&[], "", "");
        widened_env.accept_env = vec!["FOO_*".to_string()];
        assert_eq!(
            material_policy_change(
                &old_env,
                &old_env,
                &SshDecision::Accept(widened_env.clone()),
                false
            ),
            None
        );
        // Removing a wildcard pattern is material even if a literal remains.
        assert!(
            material_policy_change(
                &widened_env,
                &widened_env,
                &SshDecision::Accept(old_env.clone()),
                false
            )
            .is_some()
        );

        // Reordered recorder list is non-material; changed count or failure action is material
        // (Go ssh/tailssh/tailssh.go:1260-1297).
        let rec_ab = accept(&["192.0.2.10:80", "192.0.2.11:80"], "", "");
        let rec_ba = accept(&["192.0.2.11:80", "192.0.2.10:80"], "", "");
        let rec_aa = accept(&["192.0.2.10:80", "192.0.2.10:80"], "", "");
        assert_eq!(
            material_policy_change(&rec_ab, &rec_ab, &SshDecision::Accept(rec_ba), false),
            None
        );
        assert!(
            material_policy_change(&rec_ab, &rec_ab, &SshDecision::Accept(rec_aa), false).is_some()
        );

        // None and empty default SSHRecorderFailureAction are equivalent.
        let mut rec_empty_fail = rec_ab.clone();
        rec_empty_fail.on_recording_failure = Some(ts_control::SshRecorderFailureAction::default());
        assert_eq!(
            material_policy_change(
                &rec_ab,
                &rec_ab,
                &SshDecision::Accept(rec_empty_fail),
                false
            ),
            None
        );
        let mut rec_reject_fail = rec_ab.clone();
        rec_reject_fail.on_recording_failure = Some(ts_control::SshRecorderFailureAction {
            reject_session_with_message: "must record".to_string(),
            ..Default::default()
        });
        assert!(
            material_policy_change(
                &rec_ab,
                &rec_ab,
                &SshDecision::Accept(rec_reject_fail),
                false
            )
            .is_some()
        );
    }

    #[test]
    fn material_policy_change_preserves_delegated_hold_grant_unless_recording_changes() {
        use super::{SshDecision, material_policy_change};

        let initial_hold = accept(&["192.0.2.10:80"], "https://unused/check", "");
        let final_accept = accept(&[], "", "");
        let same_hold = accept(&["192.0.2.10:80"], "https://unused/check", "");
        assert_eq!(
            material_policy_change(
                &initial_hold,
                &final_accept,
                &SshDecision::Accept(same_hold),
                false
            ),
            None
        );

        let changed_hold = accept(&["192.0.2.99:80"], "https://unused/check", "");
        assert!(
            material_policy_change(
                &initial_hold,
                &final_accept,
                &SshDecision::Accept(changed_hold),
                false
            )
            .is_some()
        );
    }

    /// `resolve_hold` must open a single `SshActionHold` for the whole hold (retries plus chained
    /// `holdAndDelegate` hops), matching Go `ssh/tailssh/tailssh.go:1339-1374`.
    #[tokio::test(start_paused = true)]
    async fn resolve_hold_reuses_one_hold_session_across_retries_and_hops() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        use super::SshActionHold;

        struct CountingFetcher {
            opens: Arc<AtomicUsize>,
            calls: Arc<AtomicUsize>,
        }

        struct CountingHold {
            calls: Arc<AtomicUsize>,
        }

        impl SshActionHold for CountingHold {
            fn get<'a>(
                &'a mut self,
                target: &'a str,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>>
            {
                let calls = self.calls.clone();
                let target = target.to_owned();
                Box::pin(async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    let resp = match (n, target.as_str()) {
                        (0, "/machine/ssh/action/1") => SshActionResponse {
                            status: 503,
                            body: b"retry".to_vec(),
                        },
                        (1, "/machine/ssh/action/1") => SshActionResponse {
                            status: 200,
                            body: br#"{"holdAndDelegate":"https://control.example/machine/ssh/action/2"}"#
                                .to_vec(),
                        },
                        (2, "/machine/ssh/action/2") => SshActionResponse {
                            status: 200,
                            body: br#"{"accept":true}"#.to_vec(),
                        },
                        other => panic!("unexpected call {other:?}"),
                    };
                    Ok(resp)
                })
            }
        }

        impl SshActionFetcher for CountingFetcher {
            fn get<'a>(
                &'a self,
                _target: &'a str,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<SshActionResponse>> + Send + 'a>>
            {
                panic!("resolve_hold must use open_hold() rather than single-shot get()")
            }

            fn open_hold<'a>(&'a self) -> Box<dyn SshActionHold + 'a> {
                self.opens.fetch_add(1, Ordering::SeqCst);
                Box::new(CountingHold {
                    calls: self.calls.clone(),
                })
            }
        }

        let opens = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let fetcher = CountingFetcher {
            opens: opens.clone(),
            calls: calls.clone(),
        };
        let held = accept(&[], "https://control.example/machine/ssh/action/1", "");
        let vars = DelegateUrlVars {
            src_node_ip: "100.64.0.1".parse().unwrap(),
            src_node_id: 1,
            dst_node_ip: "100.64.0.2".parse().unwrap(),
            dst_node_id: 2,
            ssh_user: "alice".to_owned(),
            local_user: "alice".to_owned(),
        };
        let final_accept = resolve_hold(held, &vars, &fetcher, std::future::pending())
            .await
            .unwrap();
        assert!(final_accept.hold_and_delegate.is_empty());
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    /// The policy is asked again at once, so a change during the login counts, and when the rule
    /// that matched expires. An approval that expires into a check keeps its sessions, as in Go.
    #[tokio::test]
    async fn a_grant_ends_with_its_rule_unless_it_becomes_a_check() {
        use tokio::sync::watch;
        use ts_control::{SshAction, SshPolicy, SshPrincipal, SshRule};

        let rule = |action, expires: Option<i64>| SshRule {
            rule_expires: expires.and_then(|at| chrono::DateTime::from_timestamp(at, 0)),
            principals: vec![SshPrincipal {
                user_login: "user@example.com".to_owned(),
                ..Default::default()
            }],
            ssh_users: [("alice".to_owned(), "ubuntu".to_owned())].into(),
            action: Some(action),
            accept_env: vec![],
        };
        let accept = || SshAction {
            accept: true,
            ..Default::default()
        };
        let check = || SshAction {
            hold_and_delegate: FIRST.to_owned(),
            ..Default::default()
        };
        let policy = |rules| Some(SshPolicy { rules });
        let id = ts_control::SshConnIdentity {
            stable_id: "n1".to_owned(),
            src_ip: "100.64.0.1".parse().unwrap(),
            user_login: Some("user@example.com".to_owned()),
        };
        // Log in under `policy`, as `auth_none` does.
        let grant = |policy: &Option<SshPolicy>| {
            let now = crate::ssh::now_unix_secs();
            let policy = policy.as_ref().unwrap();
            let alice = ts_control::SshRequestedUser {
                name: "alice",
                may_run_as_itself: true,
            };
            let (decision, rule_end) = policy.evaluate_with_end_at_unix(&id, alice, now);
            let super::SshDecision::Accept(accept) = decision else {
                panic!("not let in: {decision:?}");
            };
            super::Grant {
                id: id.clone(),
                ssh_user: "alice".to_owned(),
                may_run_as_itself: true,
                account: None,
                accounts: Accounts::for_client(),
                initial: accept.clone(),
                final_accept: accept,
                rule_end,
            }
        };
        let limit = Duration::from_secs(4);

        // Revoked between the decision and the watch.
        let before = grant(&policy(vec![rule(accept(), None)]));
        for now in [None, policy(vec![]), policy(vec![rule(check(), None)])] {
            let (_tx, rx) = watch::channel(now);
            let ended = tokio::time::timeout(limit, super::grant_revoked(&before, rx)).await;
            ended.expect("judged at once").expect("a reason");
        }

        let soon = Some(crate::ssh::now_unix_secs() + 1);
        let alone = policy(vec![rule(accept(), soon)]);
        let then_check = policy(vec![rule(accept(), soon), rule(check(), None)]);
        let (expires, stays) = (grant(&alone), grant(&then_check));
        let (_alone, alone) = watch::channel(alone);
        let (edit, then_check) = watch::channel(then_check);
        let stays = super::grant_revoked(&stays, then_check);
        tokio::pin!(stays);
        let (expired, still) = tokio::join!(
            tokio::time::timeout(limit, super::grant_revoked(&expires, alone)),
            tokio::time::timeout(limit, &mut stays),
        );
        expired.expect("the rule expires").expect("a reason");
        assert!(still.is_err(), "the approval expired into a check");

        // It is still watched, and it ends when nobody can change the policy any more.
        edit.send(policy(vec![rule(check(), None)])).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut stays)
                .await
                .is_err()
        );
        drop(edit);
        assert_eq!(stays.await, None);
    }
    /// A session that a rule's `"="` gave ends when its account is gone or is the superuser's.
    #[tokio::test]
    async fn an_identity_mapped_grant_ends_with_its_account() {
        use ts_control::{SshAction, SshPolicy, SshPrincipal, SshRule};

        let policy = SshPolicy {
            rules: vec![SshRule {
                rule_expires: None,
                principals: vec![SshPrincipal {
                    any: true,
                    ..Default::default()
                }],
                ssh_users: [("*".to_owned(), "=".to_owned())].into(),
                action: Some(SshAction {
                    accept: true,
                    ..Default::default()
                }),
                accept_env: vec![],
            }],
        };
        let me = nix::unistd::User::from_uid(nix::unistd::Uid::current());
        let me = me.unwrap().unwrap();
        let users = [
            ("no-such-user-xyz".to_owned(), true),
            ("root".to_owned(), true),
            (me.name, me.uid.is_root()),
        ];
        for (user, ends) in users {
            let accept = SshAccept {
                local_user: user.clone(),
                ..accept(&[], "", "")
            };
            let grant = super::Grant {
                id: ts_control::SshConnIdentity {
                    stable_id: "n1".to_owned(),
                    src_ip: "100.64.0.1".parse().unwrap(),
                    user_login: None,
                },
                ssh_user: user.clone(),
                may_run_as_itself: true,
                account: None,
                accounts: Accounts::for_client(),
                initial: accept.clone(),
                final_accept: accept,
                rule_end: None,
            };
            let (_policy, watched) = tokio::sync::watch::channel(Some(policy.clone()));
            let judged = super::grant_revoked(&grant, watched);
            let judged = tokio::time::timeout(Duration::from_secs(2), judged).await;
            assert_eq!(judged.is_ok(), ends, "{user}: {judged:?}");
        }
    }

    /// A session that a rule gave to a fixed user ends when that user is not the account of the login
    /// any more.
    #[tokio::test]
    async fn a_grant_for_a_fixed_user_ends_when_its_account_changes() {
        use nix::unistd::{Gid, Uid};
        use ts_control::{SshAction, SshPolicy, SshPrincipal, SshRule};

        let uid = Uid::current().to_string();
        let me = Accounts::for_login().resolve(&uid).await.unwrap();
        let policy = SshPolicy {
            rules: vec![SshRule {
                rule_expires: None,
                principals: vec![SshPrincipal {
                    any: true,
                    ..Default::default()
                }],
                ssh_users: [("visitor".to_owned(), me.name.clone())].into(),
                action: Some(SshAction {
                    accept: true,
                    ..Default::default()
                }),
                accept_env: vec![],
            }],
        };
        let (mut uid, mut gid) = (me.clone(), me.clone());
        uid.uid = Uid::from_raw(me.uid.as_raw() + 1);
        gid.gid = Gid::from_raw(me.gid.as_raw() + 1);
        for (at_login, ends) in [(me.clone(), false), (uid, true), (gid, true)] {
            let accept = SshAccept {
                local_user: me.name.clone(),
                ..accept(&[], "", "")
            };
            let grant = super::Grant {
                id: ts_control::SshConnIdentity {
                    stable_id: "n1".to_owned(),
                    src_ip: "100.64.0.1".parse().unwrap(),
                    user_login: None,
                },
                ssh_user: "visitor".to_owned(),
                may_run_as_itself: false,
                account: Some(at_login.clone()),
                accounts: Accounts::for_client(),
                initial: accept.clone(),
                final_accept: accept,
                rule_end: None,
            };
            let (_policy, watched) = tokio::sync::watch::channel(Some(policy.clone()));
            let judged = super::grant_revoked(&grant, watched);
            let judged = tokio::time::timeout(Duration::from_secs(2), judged).await;
            assert_eq!(judged.is_ok(), ends, "{at_login:?}: {judged:?}");
        }
    }

    /// A login by a rule that maps every user to `"="`, and its policy. `ends` is the end of the rule.
    fn identity_grant(
        accounts: Accounts,
        ends: Option<i64>,
    ) -> (super::Grant, Option<ts_control::SshPolicy>) {
        use ts_control::{SshAction, SshPolicy, SshPrincipal, SshRule};

        let policy = SshPolicy {
            rules: vec![SshRule {
                rule_expires: ends.and_then(|at| chrono::DateTime::from_timestamp(at, 0)),
                principals: vec![SshPrincipal {
                    any: true,
                    ..Default::default()
                }],
                ssh_users: [("*".to_owned(), "=".to_owned())].into(),
                action: Some(SshAction {
                    accept: true,
                    ..Default::default()
                }),
                accept_env: vec![],
            }],
        };
        let accept = SshAccept {
            local_user: "alice".to_owned(),
            ..accept(&[], "", "")
        };
        let grant = super::Grant {
            id: ts_control::SshConnIdentity {
                stable_id: "n1".to_owned(),
                src_ip: "100.64.0.1".parse().unwrap(),
                user_login: None,
            },
            ssh_user: "alice".to_owned(),
            may_run_as_itself: true,
            account: None,
            accounts,
            initial: accept.clone(),
            final_accept: accept,
            rule_end: ends,
        };
        (grant, Some(policy))
    }

    /// An account database that is slow to answer holds up no end that the policy asks for: neither a
    /// change of the policy nor the end of a rule.
    #[tokio::test]
    async fn a_slow_account_lookup_does_not_hold_up_the_policy() {
        let slow = || {
            Accounts::that(|_| {
                std::thread::sleep(Duration::from_secs(4));
                Err(std::io::Error::other("no answer"))
            })
        };
        let early = Duration::from_secs(3);

        let (grant, policy) = identity_grant(slow(), None);
        let (edit, watched) = tokio::sync::watch::channel(policy);
        let judged = super::grant_revoked(&grant, watched);
        tokio::pin!(judged);
        let first = tokio::time::timeout(Duration::from_millis(200), &mut judged).await;
        assert!(first.is_err(), "the policy still allows it: {first:?}");
        let start = std::time::Instant::now();
        edit.send(None).unwrap();
        assert!(judged.await.is_some());
        assert!(start.elapsed() < Duration::from_secs(1), "at once");

        let soon = crate::ssh::now_unix_secs() + 2;
        let (grant, policy) = identity_grant(slow(), Some(soon));
        let (_policy, watched) = tokio::sync::watch::channel(policy);
        let judged = tokio::time::timeout(early, super::grant_revoked(&grant, watched)).await;
        judged.expect("the rule ends on time").expect("a reason");
        assert!(crate::ssh::now_unix_secs() >= soon, "not before its end");
    }

    /// The account still counts while the policy changes again and again.
    #[tokio::test]
    async fn policy_changes_do_not_hold_up_an_account_lookup() {
        let gone = Accounts::that(|_| {
            std::thread::sleep(Duration::from_millis(500));
            Ok(None)
        });
        let (grant, policy) = identity_grant(gone, None);
        let (edit, watched) = tokio::sync::watch::channel(policy.clone());
        let changes = async {
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                edit.send(policy.clone()).unwrap();
            }
        };
        let judged = async {
            tokio::select! {
                judged = super::grant_revoked(&grant, watched) => judged,
                () = changes => unreachable!(),
            }
        };
        let judged = tokio::time::timeout(Duration::from_secs(3), judged).await;
        judged.expect("its answer comes").expect("a reason");
    }
}

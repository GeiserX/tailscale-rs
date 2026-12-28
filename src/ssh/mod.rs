//! Support for tailnet-native, in-process SSH servers.
//!
//! # Overview
//!
//! This module (`tailscale::ssh`) holds helpers for running SSH servers on the tailnet
//! using [`russh`]. They delegate their functionality to the [`Handler`] trait, which is
//! `russh`'s notion of a _connection_ handler, i.e. a single incoming TCP connection gets
//! a single instance of [`Handler`].
//!
//! ## Channels
//!
//! SSH has a nested notion of channels, which are multiplexed over a single connection.
//! The terminal session you open over a normal machine-to-machine ssh connection runs in a
//! channel, and in principle, you can have multiple channels open on the same connection.
//!
//! The `channel_server` module provides a [`ChannelServer`] type that separates out the
//! per-channel handler logic from `russh`'s monolithic [`Handler`]. Channel handler logic
//! is supported here by [`ChannelHandler`], which is passed into [`ChannelServer`] and
//! processes a [`ChannelEvent`] stream for each channel that's opened.
//!
//! ## Terminal applications
//!
//! Support for building per-channel terminal application is provided by [`RatatuiTerm`],
//! which implements [`ChannelHandler`] to drive a
//! [`ratatui::Terminal`][::ratatui::Terminal]. The user provides an implementation of
//! [`RatatuiApp`] that consumes input data and supports draws to the screen, and the
//! [`RatatuiTerm`] drives it automatically.
//!
//! ## Environment
//!
//! These variables have the names and the values of Go. A duration looks like `90s` or `1h30m`, and
//! the first two also take a bare number of seconds.
//!
//! | Variable | Effect | Default |
//! | --- | --- | --- |
//! | `TS_SSH_LOGIN_GRACE_TIME` | How long a client may take to log in | 120 s |
//! | `TS_SSH_IDLE_TIMEOUT` | Closes a connection with no traffic for this long. `0` never does | no limit, or `inactivity_timeout` of the server's config: see below |
//! | `TS_SSH_DISABLE_PTY` | If true, [`ShellHandler`] starts no session, because each has a terminal | false |
//! | `TS_SSH_IO_DRAIN_TIMEOUT` | How long the output of a session may go on after its shell has exited | 30 s |
//! | `TS_SSH_HUP_ESCALATION` | How long a session that has to end may take before it is killed | 5 s |
//!
//! An `inactivity_timeout` of 10 minutes is the default of [`russh`], so the servers take it as not
//! set, and a quiet session stays open, as in Go. Any other value counts. For a limit of 10 minutes,
//! set `TS_SSH_IDLE_TIMEOUT`. A client that is gone is still noticed: the tailnet's TCP stack probes a
//! quiet connection each minute, and closes it after 2 minutes with no answer.
//!
//! ## Limits
//!
//! | Limit | One more | Log |
//! | --- | --- | --- |
//! | 64 connections to a server | It waits without an answer until another one ends | nothing |
//! | 32 connections that have not logged in, from all peers | It is closed at once, with no message | debug |
//! | 8 connections that have not logged in, from one peer | It is closed at once, with no message | debug |
//! | 16 sessions of one connection | It is refused with the reason "resource shortage", and the connection stays open | warning |
//!
//! ## Groups of a login shell
//!
//! [`ShellHandler`] reads the groups of the user at each start of a shell. A new shell is refused if the
//! account database does not answer, or if the name is another account by now. Shells that are already
//! running go on. Go reads the groups once, at the login, and keeps them for the whole connection
//! (`ssh/tailssh/tailssh.go:493-505`).

pub extern crate russh;

use std::{
    collections::HashMap,
    fmt::Debug,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use tokio::time::Instant;

/// The port of Tailscale SSH (Go `ipn/ipnlocal/netstack.go:47`).
const TAILSCALE_SSH_PORT: u16 = 22;

/// Upper bound on concurrent SSH connections served by [`Device::serve_ssh`]. The accept loop
/// back-pressures past this cap (defense-in-depth beside the per-connection channel cap).
const MAX_SSH_CONNECTIONS: usize = 64;

/// Upper bound on concurrent SSH connections held in `holdAndDelegate` across all peers.
///
/// A held check can stay open for up to 30 minutes per hop (Go `delegateFetchTimeout`,
/// `ssh/tailssh/tailssh.go:972-973`). Bounding held checks to a fraction of
/// [`MAX_SSH_CONNECTIONS`] prevents check-mode peers from starving other SSH connections.
const MAX_HELD_CHECKS: usize = 16;

/// Upper bound on concurrent `holdAndDelegate` checks from a single peer, over all of its addresses.
const MAX_HELD_CHECKS_PER_PEER: usize = 4;

/// How long a connection may take to authenticate (Go `loginGraceTime`'s default,
/// `ssh/tailssh/listen.go:225-234`). `TS_SSH_LOGIN_GRACE_TIME` changes it. Without it, a peer that never logs in keeps one of the
/// [`MAX_SSH_CONNECTIONS`] slots for as long as it likes.
const LOGIN_GRACE: std::time::Duration = std::time::Duration::from_secs(120);

/// The idle limit of a connection: `setting` (`TS_SSH_IDLE_TIMEOUT`) if there is one, or else that of
/// the server's config, unless it is only `russh`'s default. Go has no limit then (`sshIdleTimeout`,
/// `ssh/tailssh/listen.go:215-223`).
fn idle_limit(
    setting: Option<Option<std::time::Duration>>,
    config: &russh::server::Config,
) -> Option<std::time::Duration> {
    let unset = russh::server::Config::default().inactivity_timeout;
    let configured = config.inactivity_timeout;
    setting.unwrap_or(if configured == unset {
        None
    } else {
        configured
    })
}

/// How long a connection whose access was revoked may take to deliver the notice. Its sessions are
/// ended before that.
const REVOKED_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long the last bytes of an ended session may take to reach the client.
const FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Upper bound on the connections of a single peer that have not logged in. Without it, one peer
/// could keep all [`MAX_SSH_CONNECTIONS`] slots from everybody else. We found no limit on connections in
/// Go's SSH server code (`ssh/tailssh/tailssh.go:205-236`).
///
/// A held check counts too, so this is more than [`MAX_HELD_CHECKS_PER_PEER`].
const MAX_LOGINS_PER_PEER: usize = 8;

/// Upper bound on the connections of all peers together that have not logged in. It is below
/// [`MAX_SSH_CONNECTIONS`], so they never take the places of all connections, and one that is too
/// many is closed at once and does not wait for a place.
const MAX_LOGINS: usize = MAX_SSH_CONNECTIONS / 2;

/// Bounds how much of something all peers together and each peer may hold, so that no peer can
/// take all of [`MAX_SSH_CONNECTIONS`].
#[derive(Debug)]
pub(crate) struct PeerLimiter {
    max_total: usize,
    max_per_peer: usize,
    state: Mutex<PeerLimiterState>,
}

#[derive(Debug, Default)]
struct PeerLimiterState {
    total: usize,
    per_peer: HashMap<IpAddr, usize>,
}

pub(crate) struct PeerPermit {
    limiter: Arc<PeerLimiter>,
    /// The address that stands for the peer.
    peer_ip: IpAddr,
}

impl PeerLimiter {
    pub(crate) fn new(max_total: usize, max_per_peer: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_peer,
            state: Mutex::new(PeerLimiterState::default()),
        })
    }

    /// The limits of `holdAndDelegate` checks.
    pub(crate) fn held_checks() -> Arc<Self> {
        Self::new(MAX_HELD_CHECKS, MAX_HELD_CHECKS_PER_PEER)
    }

    /// The limits of connections that have not logged in.
    pub(crate) fn logins() -> Arc<Self> {
        Self::new(MAX_LOGINS, MAX_LOGINS_PER_PEER)
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Option<PeerPermit> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let peer_count = state.per_peer.get(&peer_ip).copied().unwrap_or(0);
        if state.total >= self.max_total || peer_count >= self.max_per_peer {
            return None;
        }
        state.total += 1;
        *state.per_peer.entry(peer_ip).or_insert(0) += 1;
        Some(PeerPermit {
            limiter: self.clone(),
            peer_ip,
        })
    }
}

impl Drop for PeerPermit {
    fn drop(&mut self) {
        let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_peer.get_mut(&self.peer_ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_peer.remove(&self.peer_ip);
            }
        }
    }
}

use russh::server::Handler;
pub use ts_control::{SshAccept, SshDecision, SshDenyReason, SshPolicy, SshRecorderFailureAction};
use ts_control::{SshConnIdentity, SshRequestedUser};

mod account;
mod channel_server;
mod channel_write;
mod knobs;
mod ratatui;
pub mod recording;
mod shell;

#[cfg(all(test, feature = "tsnet"))]
pub(crate) use channel_server::tests::accepting_ends_the_login_deadline;
pub use channel_server::{
    ChannelContext, ChannelEvent, ChannelHandler, ChannelServer, SshActionFetcher, SshActionHold,
    SshActionResponse,
};
pub use ratatui::{RatatuiApp, RatatuiEnv, RatatuiTerm};
pub use shell::ShellHandler;

/// Format the SSH server's configured host keys as trimmed OpenSSH public-key strings for
/// `HostInfo.sshHostKeys`, without their comments, mirroring Go `getHostKeyPublicStrings`
/// (`ssh/tailssh/hostkeys.go:43-53`, `ipn/ipnlocal/local.go:7087-7100`).
pub fn host_key_public_strings(config: &russh::server::Config) -> Vec<String> {
    config
        .keys
        .iter()
        .filter_map(|key| {
            // The comment is a local label, often a person or a machine. Go marshals only the key.
            let mut key = key.public_key().clone();
            key.set_comment("");
            match key.to_openssh() {
                Ok(encoded) => {
                    let trimmed = encoded.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                }
                Err(error) => {
                    tracing::warn!(%error, "ssh: skipping host key that failed OpenSSH encoding");
                    None
                }
            }
        })
        .collect()
}

impl crate::Device {
    /// Authorize an incoming Tailscale SSH connection from `remote` requesting local user
    /// `requested_user`, against the control-pushed SSH policy.
    ///
    /// **Fail-closed.** This is the Rust analogue of Go `tailssh`'s policy evaluation. It:
    /// 1. resolves `remote`'s IP to the tailnet node that holds it and to that node's owner. An
    ///    unknown source is denied, and so is a node whose owner's profile control has not sent
    ///    (Go `LocalBackend.WhoIs`, `ipn/ipnlocal/local.go:1847-1854`);
    /// 2. fetches the current [`SshPolicy`][ts_control::SshPolicy] — **no policy means deny-all**;
    /// 3. evaluates the policy (first-match-wins, default-deny) against the peer's identity. A rule
    ///    that maps the user to `"="` applies only if `requested_user` is an account of this host
    ///    and not the superuser's (Go `mapLocalUser`, `ssh/tailssh/tailssh.go:1749-1772`).
    ///
    /// Returns the [`SshDecision`]. Callers MUST reject the connection on any
    /// [`SshDecision::Deny`]. Any lookup error is surfaced as `Err` and must also be treated as a
    /// rejection by the caller — the connection is never allowed on the error path.
    ///
    /// A `userLogin` principal matches the login name of the user control names as the node's owner.
    /// As in Go (`ssh/tailssh/tailssh.go:1790-1807`), tags change nothing here: control gives a
    /// tagged node an owner that is not a person, `tagged-devices`.
    pub async fn authorize_ssh(
        &self,
        remote: SocketAddr,
        requested_user: &str,
    ) -> Result<SshDecision, crate::Error> {
        self.ssh_decision(remote, requested_user, None)
            .await
            .map(|judged| judged.decision)
    }

    /// The [`share_of`] the peer at `remote`.
    async fn ssh_share_of(&self, remote: SocketAddr) -> IpAddr {
        let whois = ts_runtime::peer_tracker::Whois { addr: remote };
        let who = self.runtime.lookup(whois).await.ok().flatten();
        share_of(who.as_ref().map(|who| &who.node.tailnet_address))
    }

    /// Judge a login from `remote`. The peer and its owner are those the policy was asked about.
    ///
    /// `known` is [`Judged::may_run_as_itself`] of the login, when this checks it again.
    async fn ssh_decision(
        &self,
        remote: SocketAddr,
        requested_user: &str,
        known: Option<bool>,
    ) -> Result<Judged, crate::Error> {
        // One answer of the peer tracker, so the node and its owner come from the same netmap.
        let who = self
            .runtime
            .lookup(ts_runtime::peer_tracker::Whois { addr: remote })
            .await?;
        let Some(who) = who else {
            tracing::warn!(remote = %remote, "ssh: source IP does not match a known tailnet node");
            return Ok(Judged::unknown());
        };
        let Some(owner) = who.user_profile else {
            tracing::warn!(remote = %remote, "ssh: control sent no profile for the node's owner");
            return Ok(Judged::unknown());
        };
        let peer = who.node;

        let Some(policy) = self.ssh_policy().await? else {
            tracing::warn!(remote = %remote, "ssh: no SSH policy pushed by control; deny-all");
            return Ok(Judged {
                src_node: Some(peer),
                src_login: owner.login_name,
                ..Judged::unknown()
            });
        };

        let id = SshConnIdentity {
            stable_id: peer.stable_id.0.clone(),
            src_ip: remote.ip().to_canonical(),
            user_login: Some(owner.login_name.clone()),
        };

        let accounts = match known {
            Some(_) => account::Accounts::for_client(),
            None => account::Accounts::for_login(),
        };
        let requested = SshRequestedUser {
            name: requested_user,
            may_run_as_itself: accounts.may_run_as_itself(requested_user, known).await,
        };
        let (decision, rule_end) =
            policy.evaluate_with_end_at_unix(&id, requested, now_unix_secs());
        Ok(Judged {
            decision,
            rule_end,
            may_run_as_itself: requested.may_run_as_itself,
            src_node: Some(peer),
            src_login: owner.login_name,
        })
    }
}

/// What the SSH policy says about a login, and the peer it comes from.
struct Judged {
    decision: SshDecision,
    /// The first Unix second at which the rule that decided has expired, if it expires.
    rule_end: Option<i64>,
    /// Whether the requested user is an account that a rule's `"="` may give.
    may_run_as_itself: bool,
    /// `None` if the source is no node of the tailnet, or one with no owner.
    src_node: Option<crate::NodeInfo>,
    /// The login name of the peer's owner.
    src_login: String,
}

impl Judged {
    /// Denied, because nobody knows where it comes from.
    fn unknown() -> Self {
        Self {
            decision: SshDecision::Deny(SshDenyReason::NoRuleMatched),
            rule_end: None,
            may_run_as_itself: false,
            src_node: None,
            src_login: String::new(),
        }
    }
}

/// Current wall-clock time as Unix seconds, derived from [`std::time::SystemTime`].
///
/// The root crate does not depend on `chrono`, and the workspace pins it without the `clock`
/// feature anyway, so policy evaluation takes a Unix timestamp instead of a `DateTime`. An
/// unreadable clock (time before the Unix epoch) is clamped to [`i64::MAX`] so SSH-rule expiry
/// **fails closed**: a broken clock makes every time-limited rule look already-expired (deny)
/// rather than perpetually-live.
pub(crate) fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(i64::MAX)
}

/// Format `unix_secs` as ISO 8601 basic date-time in UTC (`20060102T150405`), Go
/// `tstime.BasicDateTTime`.
///
/// Hand-rolled rather than pulled from `chrono`: the root crate deliberately has no `chrono`
/// dependency (see [`now_unix_secs`]), and this is the only place it would be needed. The
/// days-to-civil-date conversion is Howard Hinnant's `civil_from_days`, the same algorithm Go's
/// `time` package uses, valid for any year in the proleptic Gregorian calendar.
pub(crate) fn basic_date_t_time(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    )
}

/// Convert days since the Unix epoch to a `(year, month, day)` civil date.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Shift the epoch to 0000-03-01 so leap days land at the end of the 400-year era.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A fresh SSH connection identifier, shared by every session multiplexed on the connection.
///
/// Mirrors Go `tailssh`'s `conn.connID`
/// (`fmt.Sprintf("ssh-conn-%s-%02x", now.UTC().Format(tstime.BasicDateTTime), randBytes(5))`); it
/// is the `connectionID` recorded in every session's cast header, so an operator can group the
/// recordings of one multiplexed connection.
pub(crate) fn new_conn_id(now_unix: i64) -> String {
    let rand: [u8; 5] = rand::random();
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    format!("ssh-conn-{}-{hex}", basic_date_t_time(now_unix))
}

/// Trait to construct a new [`Handler`] from a Tailscale [`Device`][crate::Device] and
/// the address of a connecting client.
///
/// Rephrasing of [`russh::server::Server`] that includes the Tailscale device as an
/// argument and skips the support for off-tailnet IP and Unix sockets.
pub trait TailnetServer {
    /// Construct a new handler.
    fn new_client(dev: Arc<crate::Device>, addr: SocketAddr) -> Self;

    /// Set the sender to true only while holding authentication for control. Its receiver closes
    /// on EOF, a read error, or a read-ahead overflow during that hold.
    fn set_transport(&mut self, _local: SocketAddr, _held: tokio::sync::watch::Sender<bool>) {}

    /// Retain the sender to have the connection closed when it does not authenticate within 120
    /// seconds, or `TS_SSH_LOGIN_GRACE_TIME`, as Go does (`ssh/tailssh/listen.go:225-234`). It holds the deadline: send another
    /// one to move it, and drop the sender once the client has authenticated.
    ///
    /// The deadline closes the connection, but it cannot cancel a [`Handler`] method that is still
    /// running, and the connection counts against the server's limit until that method returns. So a
    /// method that waits for something also has to end when the client is gone: see
    /// [`set_transport`](Self::set_transport).
    ///
    /// The server also takes the end of the sender as the login. A peer may have only 8 connections
    /// that have not logged in, and more are closed at once.
    ///
    /// The default drops it at once, so the connection has no deadline, and the server cannot tell
    /// when the client logs in. All connections of a peer to such a server count, for as long as they
    /// are open. Retain the sender to let a peer have more.
    fn set_login_deadline(&mut self, _deadline: tokio::sync::watch::Sender<Instant>) {}

    /// Notify `close` to close the connection at once, also when the client reads nothing.
    fn set_close(&mut self, _close: Arc<tokio::sync::Notify>) {}
}

/// The address that stands for a peer in a [`PeerLimiter`]: one for each node, whichever of its
/// addresses it uses. All sources that are no node have one together, because a subnet router can
/// send from as many of them as it likes.
fn share_of(node: Option<&ts_control::TailnetAddress>) -> IpAddr {
    let Some(address) = node else {
        return std::net::Ipv4Addr::UNSPECIFIED.into();
    };
    // A tailnet without IPv4 leaves it unspecified.
    match address.ipv4.addr() {
        v4 if v4.is_unspecified() => address.ipv6.addr().into(),
        v4 => v4.into(),
    }
}

/// Returns once `deadline` has passed, and never if its sender is dropped first. That is the login,
/// and gives up `permit`.
async fn login_expired(
    mut deadline: tokio::sync::watch::Receiver<Instant>,
    permit: &mut Option<PeerPermit>,
) {
    loop {
        let at = *deadline.borrow_and_update();
        tokio::select! {
            biased;
            changed = deadline.changed() => {
                if changed.is_err() {
                    *permit = None;
                    std::future::pending::<()>().await;
                }
            }
            () = tokio::time::sleep_until(at) => return,
        }
    }
}

// russh awaits auth callbacks inside its read loop. Keep reading a bounded
// amount independently so EOF (including a queued disconnect packet) can
// cancel a pending check. The first future returned is the input pump, the
// second the output pump. They alone own `conn`: dropping both closes it.
// While held, also enforce the global and per-peer held-check slot caps so a
// peer matching a check rule cannot exhaust `MAX_SSH_CONNECTIONS`.
fn read_ahead<T>(
    conn: T,
    mut held: tokio::sync::watch::Receiver<bool>,
    peer_ip: IpAddr,
    held_limiter: Arc<PeerLimiter>,
) -> (
    impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    impl Future<Output = ()>,
    impl Future<Output = ()>,
)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let (input, mut output) = tokio::io::split(conn);
    let mut input = BufReader::new(input);
    let (reader, mut writer) = tokio::io::duplex(16 * 1024);
    let (near_output, mut far_output) = tokio::io::duplex(16 * 1024);
    let pump = async move {
        let mut hold_permit: Option<PeerPermit> = None;
        if *held.borrow_and_update() {
            match held_limiter.try_acquire(peer_ip) {
                Some(permit) => hold_permit = Some(permit),
                None => {
                    tracing::warn!(%peer_ip, "ssh: held check slot limit reached; refusing hold");
                    drop(held);
                    return;
                }
            }
        }
        loop {
            let data = tokio::select! {
                biased;
                changed = held.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    if *held.borrow_and_update() {
                        if hold_permit.is_none() {
                            match held_limiter.try_acquire(peer_ip) {
                                Some(permit) => hold_permit = Some(permit),
                                None => {
                                    tracing::warn!(
                                        %peer_ip,
                                        "ssh: held check slot limit reached; refusing hold"
                                    );
                                    break;
                                }
                            }
                        }
                    } else {
                        hold_permit = None;
                    }
                    continue;
                }
                res = input.fill_buf() => match res {
                    Ok([]) => break,
                    Ok(data) => data,
                    Err(error) => {
                        tracing::debug!(%error, "ssh: read-ahead stopped");
                        break;
                    }
                }
            };
            // During a hold russh cannot drain the duplex. If a write
            // blocks, cancel the check even if the hold began after the
            // write stalled. Otherwise keep normal stream backpressure.
            tokio::select! {
                biased;
                written = writer.write(data) => match written {
                    Ok(0) | Err(_) => break,
                    Ok(n) => input.consume(n),
                },
                Ok(_) = held.wait_for(|holding| *holding) => break,
            }
        }
        drop(hold_permit);
        drop(held);
    };
    let output = async move {
        let copied = tokio::io::copy(&mut far_output, &mut output).await;
        if let Err(error) = copied.and(output.shutdown().await) {
            tracing::debug!(%error, "ssh: writing to the client stopped");
        }
    };
    (tokio::io::join(reader, near_output), pump, output)
}

/// Run one session to its end, and return what ended it early.
async fn run_session<H, T>(
    config: Arc<russh::server::Config>,
    conn: T,
    handler: H,
) -> Result<(), H::Error>
where
    H: Handler + Send + 'static,
    H::Error: Debug,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    russh::server::run_stream(config, conn, handler)
        .await?
        .await
}

/// Serve one accepted connection until it ends, or until its login deadline passes.
///
/// This future owns `conn`, so its end, its cancellation included, closes the connection. russh
/// runs a session in a task of its own, which gets only the near ends of [`read_ahead`]'s pipes.
///
/// The deadline closes the connection at once, but this ends only when that task has: russh gives no
/// way to abort it while it waits for the handler. So the caller's limit on connections also limits
/// the tasks, even with a handler that never returns.
///
/// `login_permit` is the connection's part of its peer's share of logins. It is given back at the
/// login, or else at the end. A handler that keeps no deadline never says that its client has logged
/// in, so its connections keep theirs.
async fn serve_conn<H, T>(
    config: Arc<russh::server::Config>,
    conn: T,
    peer: SocketAddr,
    local: SocketAddr,
    mut handler: H,
    held_limiter: Arc<PeerLimiter>,
    login_permit: PeerPermit,
    login_grace: std::time::Duration,
) where
    H: TailnetServer + Handler + Send + 'static,
    H::Error: Debug,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // This sender lives as long as the connection, so a handler may drop its own.
    let (held, rx) = tokio::sync::watch::channel(false);
    handler.set_transport(local, held.clone());
    let (login, deadline) = tokio::sync::watch::channel(Instant::now() + login_grace);
    handler.set_login_deadline(login);
    let share = login_permit.peer_ip;
    let (mut until_login, _until_end) = match deadline.has_changed() {
        Ok(_) => (Some(login_permit), None),
        Err(_) => (None, Some(login_permit)),
    };
    let close = Arc::new(tokio::sync::Notify::new());
    handler.set_close(close.clone());

    let (stream, input, output) = read_ahead(conn, rx, share, held_limiter);
    let session = run_session(config, stream, handler);
    tokio::pin!(session);
    let mut ended = None;
    {
        let session = async {
            tokio::pin!(output);
            tokio::select! {
                result = &mut session => {
                    // Kept outside: the connection can be closed during the flush.
                    ended = Some(result);
                    // What russh wrote last still has to reach the client.
                    drop(tokio::time::timeout(FLUSH_TIMEOUT, output).await);
                }
                () = &mut output => ended = Some(session.as_mut().await),
            }
        };
        // On EOF, let russh drain any queued bytes.
        let input = async {
            input.await;
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = session => {}
            () = input => {}
            () = close.notified() => {}
            () = login_expired(deadline, &mut until_login) => {
                tracing::info!(
                    %peer,
                    "ssh: login grace period expired before authentication; closing"
                );
            }
        }
        // Both directions of the connection are dropped here, which closes it.
    }
    match ended {
        Some(Ok(())) => {}
        Some(Err(error)) => tracing::error!(?error, "running ssh session"),
        // Its error only says that the connection is gone.
        None => drop(session.await),
    }
}

impl crate::Device {
    /// Serve an ssh service on the given TCP address.
    ///
    /// This is a minimal helper that just wires up the relevant pieces. All the
    /// authentication and actual SSH server logic must be implemented by the caller in
    /// the `TailnetServer` (`H`) and configured by `config`.
    ///
    /// While a server on port 22 runs, the public host keys of `config` are in this node's Hostinfo,
    /// so a peer's `tailscale ssh` can check them (Go `ipn/ipnlocal/local.go:7087-7100`). Dropping
    /// the future stops the server and withdraws them. A server on another port is not advertised:
    /// peers take the advertised keys as those of the node's port 22.
    ///
    /// An `inactivity_timeout` of 10 minutes in `config` counts as not set, because it is the default of
    /// [`russh`]. See "Environment" in the [module docs](crate::ssh#environment).
    pub async fn serve_ssh<H>(
        self: Arc<Self>,
        config: russh::server::Config,
        listen_addr: SocketAddr,
    ) -> Result<(), crate::Error>
    where
        H: TailnetServer + Handler + Send + 'static,
        H::Error: Debug,
    {
        let listener = self.tcp_listen(listen_addr).await?;
        self.serve_ssh_on::<H>(config, listener).await
    }

    /// [`serve_ssh`](Self::serve_ssh) on a listener that is bound already, for the C binding, which
    /// reports a failed bind to its caller before the server runs. Not a stable API.
    #[doc(hidden)]
    pub async fn serve_ssh_on<H>(
        self: Arc<Self>,
        mut config: russh::server::Config,
        listener: crate::netstack::TcpListener,
    ) -> Result<(), crate::Error>
    where
        H: TailnetServer + Handler + Send + 'static,
        H::Error: Debug,
    {
        config.inactivity_timeout = idle_limit(knobs::idle_timeout(), &config);
        let login_grace = knobs::login_grace();
        let config = Arc::new(config);
        // Control tells the peers these host keys for as long as this future runs. A peer files
        // them under the node's name without a port (Go `cmd/tailscale/cli/ssh.go:178-193`), so
        // only the server on Tailscale SSH's own port counts.
        let _advertised = (listener.local_addr().port() == TAILSCALE_SSH_PORT).then(|| {
            self.runtime
                .ssh_servers()
                .register(host_key_public_strings(&config))
        });

        tracing::info!(listen_addr = %listener.local_addr(), "ssh server listening");

        // Bound concurrent connections (back-pressure: acquire a permit *before* accepting so the
        // loop stops pulling connections off the listener once at the cap). Per-connection sessions
        // are held in a `JoinSet` owned by this future rather than detached via bare `tokio::spawn`,
        // so dropping the `serve_ssh` future (the caller's cancellation model) both stops accepting
        // and aborts in-flight sessions instead of leaking them.
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_SSH_CONNECTIONS));
        let held_limiter = PeerLimiter::held_checks();
        let logins = PeerLimiter::logins();
        let mut sessions = tokio::task::JoinSet::new();

        loop {
            // Reap finished sessions opportunistically so the `JoinSet` does not grow unbounded.
            while sessions.try_join_next().is_some() {}

            // The semaphore is never closed in this loop; if it somehow is, stop accepting.
            let Ok(permit) = sem.clone().acquire_owned().await else {
                return Ok(());
            };
            let conn = listener.accept().await?;
            let remote = conn.remote_addr();
            let local = conn.local_addr();
            let handler = H::new_client(self.clone(), remote);
            let config = config.clone();
            let held_limiter = held_limiter.clone();
            let logins = logins.clone();
            let device = self.clone();

            sessions.spawn(async move {
                // Hold the permit for the connection's lifetime; dropping it on task end frees the
                // slot for the next accept.
                let _permit = permit;
                let Some(login_permit) = logins.try_acquire(device.ssh_share_of(remote).await)
                else {
                    // Off by default: the peer decides how often this happens.
                    tracing::debug!(%remote, "ssh: too many logins in progress");
                    return;
                };
                serve_conn(
                    config,
                    conn,
                    remote,
                    local,
                    handler,
                    held_limiter,
                    login_permit,
                    login_grace,
                )
                .await;
            });
        }
    }

    /// Run a turnkey Tailscale SSH server on `listen_addr` (tailnet overlay) that grants authorized
    /// connections an interactive login shell as their policy-mapped local user.
    ///
    /// Authorization is the control-pushed SSH policy (see [`Device::authorize_ssh`]) — fail-closed:
    /// unknown source, no policy, no matching rule, or any error rejects. The accepted connection's
    /// `local_user` is resolved against the local passwd database and the login shell is spawned in
    /// a PTY **after dropping privileges** to that user's uid/gid (the daemon must run as root to do
    /// so; if it cannot, the session fails closed). Mirrors Go `tailssh`'s incubator shell path.
    ///
    /// Only the interactive login-shell path is implemented: `pty-req` → `<shell> -l`,
    /// `window-change` → `TIOCSWINSZ`, and an `exit-status` on shell exit. The exec form
    /// (`<shell> -c <cmd>`) is **not** supported because [`ChannelEvent`] does not surface an SSH
    /// `exec` request in this fork's channel abstraction.
    ///
    /// An `inactivity_timeout` of 10 minutes in `config` counts as not set, because it is the default of
    /// [`russh`]. See "Environment" in the [module docs](crate::ssh#environment).
    ///
    /// [`Device::authorize_ssh`]: crate::Device::authorize_ssh
    pub async fn listen_ssh(
        self: Arc<Self>,
        config: russh::server::Config,
        listen_addr: SocketAddr,
    ) -> Result<(), crate::Error> {
        self.serve_ssh::<ChannelServer<ShellHandler>>(config, listen_addr)
            .await
    }

    /// Serve an SSH TUI service on the given TCP address.
    ///
    /// Wrapper around [`serve_ssh`][crate::Device::serve_ssh] to specifically use
    /// [`ChannelServer`] around a [`RatatuiTerm`] using `App`.
    ///
    /// An `inactivity_timeout` of 10 minutes in `config` counts as not set, because it is the default of
    /// [`russh`]. See "Environment" in the [module docs](crate::ssh#environment).
    pub async fn serve_ssh_tui<App>(
        self: Arc<Self>,
        config: russh::server::Config,
        listen_addr: SocketAddr,
    ) -> Result<(), crate::Error>
    where
        App: RatatuiApp + Default + Send + 'static,
    {
        self.serve_ssh::<ChannelServer<RatatuiTerm<App>>>(config, listen_addr)
            .await
    }
}

#[cfg(all(test, feature = "ssh"))]
mod tests {
    use super::{basic_date_t_time, new_conn_id};

    #[tokio::test(start_paused = true)]
    async fn read_ahead_resumes_after_a_hold_without_losing_data() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let data = vec![42; 64 * 1024];
        let (mut peer, conn) = tokio::io::duplex(data.len());
        let (held, rx) = tokio::sync::watch::channel(true);
        let peer_ip: std::net::IpAddr = "100.64.0.1".parse().unwrap();
        let (mut stream, pump, _output) =
            super::read_ahead(conn, rx, peer_ip, super::PeerLimiter::held_checks());
        held.send(false).unwrap();
        peer.write_all(&data).await.unwrap();
        drop(peer);
        tokio::pin!(pump);
        tokio::select! {
            biased;
            () = &mut pump => panic!("must backpressure after authentication"),
            () = std::future::ready(()) => {}
        }
        let mut received = Vec::new();
        let ((), n) = tokio::join!(pump, stream.read_to_end(&mut received));
        assert_eq!(n.unwrap(), data.len());
        assert_eq!(received, data);
    }

    /// The login deadline can be moved, and ends with its sender.
    #[tokio::test(start_paused = true)]
    async fn the_login_deadline_moves_and_ends_with_its_sender() {
        use std::time::Duration;

        use tokio::time::Instant;

        let start = Instant::now();
        let (login, deadline) = tokio::sync::watch::channel(start + super::LOGIN_GRACE);
        let peer = "100.64.0.1".parse().unwrap();
        let limiter = super::PeerLimiter::new(1, 1);
        let mut permit = limiter.try_acquire(peer);
        let moved = {
            let expired = super::login_expired(deadline.clone(), &mut permit);
            tokio::pin!(expired);
            let early = super::LOGIN_GRACE - Duration::from_secs(1);
            assert!(tokio::time::timeout(early, &mut expired).await.is_err());
            let moved = Instant::now() + Duration::from_secs(35 * 60);
            login.send_replace(moved);
            expired.await;
            moved
        };
        assert_eq!(Instant::now(), moved);

        login.send_replace(Instant::now() + super::LOGIN_GRACE);
        assert!(limiter.try_acquire(peer).is_none(), "it did not log in");
        let expired = super::login_expired(deadline, &mut permit);
        drop(login);
        let long = Duration::from_secs(24 * 60 * 60);
        assert!(tokio::time::timeout(long, expired).await.is_err());
        assert!(limiter.try_acquire(peer).is_some(), "it logged in");
    }

    /// What a [`Lenient`] server does with a login.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Login {
        /// Accepts it.
        Accept,
        /// Holds it until the client is gone, as a check rule does.
        Hold,
        /// Never returns, whatever happens to the client.
        Hang,
    }

    /// Accepts every client that logs in, or keeps it waiting.
    struct Lenient {
        login: Login,
        deadline: Option<tokio::sync::watch::Sender<tokio::time::Instant>>,
        held: Option<tokio::sync::watch::Sender<bool>>,
        with_transport: bool,
        with_deadline: bool,
        /// Close the connection before it starts.
        with_close: bool,
    }

    impl super::TailnetServer for Lenient {
        fn new_client(_: std::sync::Arc<crate::Device>, _: std::net::SocketAddr) -> Self {
            unreachable!("the tests build it")
        }

        fn set_transport(
            &mut self,
            _: std::net::SocketAddr,
            held: tokio::sync::watch::Sender<bool>,
        ) {
            self.held = self.with_transport.then_some(held);
        }

        fn set_login_deadline(
            &mut self,
            deadline: tokio::sync::watch::Sender<tokio::time::Instant>,
        ) {
            self.deadline = self.with_deadline.then_some(deadline);
        }

        fn set_close(&mut self, close: std::sync::Arc<tokio::sync::Notify>) {
            if self.with_close {
                close.notify_one();
            }
        }
    }

    impl russh::server::Handler for Lenient {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
            match self.login {
                Login::Accept => {}
                Login::Hold => {
                    let held = self.held.as_ref().expect("a hold needs the transport");
                    held.send_replace(true);
                    held.closed().await;
                    return Err(russh::Error::Disconnect);
                }
                Login::Hang => std::future::pending().await,
            }
            self.deadline = None;
            Ok(russh::server::Auth::Accept)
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

    /// Serve one client over a pipe that holds `pipe` bytes, and return the client's end.
    fn serve_lenient(
        handler: Lenient,
        pipe: usize,
        logins: &std::sync::Arc<super::PeerLimiter>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        let ed25519 = russh::keys::Algorithm::Ed25519;
        let mut config = russh::server::Config {
            keys: vec![russh::keys::PrivateKey::random(&mut rand::rng(), ed25519).unwrap()],
            ..Default::default()
        };
        config.inactivity_timeout = super::idle_limit(None, &config);
        let config = std::sync::Arc::new(config);
        let (near, far) = tokio::io::duplex(pipe);
        let addr: std::net::SocketAddr = "100.64.0.1:22".parse().unwrap();
        let limiter = super::PeerLimiter::held_checks();
        let permit = logins.try_acquire(addr.ip()).expect("a free login");
        let serving = super::serve_conn(
            config,
            far,
            addr,
            addr,
            handler,
            limiter,
            permit,
            super::LOGIN_GRACE,
        );
        (near, tokio::spawn(serving))
    }

    /// Only a limit that somebody chose counts. `russh`'s own default does not.
    #[test]
    fn a_quiet_connection_has_no_limit_by_default() {
        let minutes = |n: u64| Some(std::time::Duration::from_secs(n * 60));
        let mut config = russh::server::Config::default();
        assert_eq!(config.inactivity_timeout, minutes(10), "the docs say so");
        assert_eq!(super::idle_limit(None, &config), None);
        assert_eq!(super::idle_limit(Some(minutes(10)), &config), minutes(10));
        config.inactivity_timeout = minutes(5);
        assert_eq!(super::idle_limit(None, &config), minutes(5));
        assert_eq!(super::idle_limit(Some(None), &config), None);
        config.inactivity_timeout = None;
        assert_eq!(super::idle_limit(None, &config), None);
    }

    /// The server closes the connection of a client that has not logged in when its deadline
    /// passes, whatever the handler is doing. One that has logged in stays, and so does one whose
    /// handler does not take the deadline.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_log_in_is_cut_off() {
        use std::time::Duration;

        const HOUR: Duration = Duration::from_secs(60 * 60);
        for (with_transport, with_deadline, login, cut_off) in [
            (true, true, None, true),
            (false, true, None, true),
            (true, true, Some(Login::Hold), true),
            (true, true, Some(Login::Hang), true),
            (false, true, Some(Login::Hang), true),
            (true, true, Some(Login::Accept), false),
            (false, true, Some(Login::Accept), false),
            (true, false, None, false),
            (false, false, None, false),
        ] {
            let case = format!("transport {with_transport}, deadline {with_deadline}, {login:?}");
            let start = tokio::time::Instant::now();
            let handler = Lenient {
                login: login.unwrap_or(Login::Accept),
                deadline: None,
                held: None,
                with_transport,
                with_deadline,
                with_close: false,
            };
            let logins = super::PeerLimiter::new(1, 1);
            let (near, serving) = serve_lenient(handler, 64 * 1024, &logins);
            let mut client = russh::client::connect_stream(Default::default(), near, AnyHost)
                .await
                .expect("the key exchange works");
            if login.is_some() {
                let answer = tokio::time::timeout(HOUR, client.authenticate_none("root")).await;
                let answer = answer.unwrap_or_else(|_| panic!("no answer in an hour: {case}"));
                assert_eq!(answer.is_ok_and(|a| a.success()), !cut_off, "{case}");
            }
            let closed = tokio::time::timeout(HOUR, async {
                while !client.is_closed() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .is_ok();
            assert_eq!(closed, cut_off, "{case}");
            // A handler that never returns keeps russh's task, and so its slot.
            let ended = cut_off && login != Some(Login::Hang);
            assert_eq!(serving.is_finished(), ended, "{case}");
            // Its peer may start another login once this one is over. That is when it has succeeded,
            // if the handler tells, and else when the connection has ended.
            let peer = "100.64.0.1".parse().unwrap();
            let over = ended || (with_deadline && login == Some(Login::Accept));
            assert_eq!(logins.try_acquire(peer).is_some(), over, "{case}");
            if cut_off {
                assert_eq!(
                    start.elapsed().as_secs(),
                    super::LOGIN_GRACE.as_secs(),
                    "{case}"
                );
            }
        }
    }

    /// The deadline also closes a connection on which russh waits to write, because the client
    /// reads nothing.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_is_cut_off() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let handler = |with_close| Lenient {
            login: Login::Accept,
            deadline: None,
            held: None,
            with_transport: false,
            with_deadline: true,
            with_close,
        };
        let start = tokio::time::Instant::now();
        // At once when the handler says so.
        let (_near, serving) = serve_lenient(handler(true), 64, &super::PeerLimiter::logins());
        serving.await.unwrap();
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);

        let (mut near, serving) = serve_lenient(handler(false), 64, &super::PeerLimiter::logins());
        near.write_all(b"SSH-2.0-silent\r\n").await.unwrap();
        serving.await.unwrap();
        assert_eq!(start.elapsed(), super::LOGIN_GRACE);
        // The server's end is gone: what it had written, then the end.
        let mut rest = Vec::new();
        let read = near.read_to_end(&mut rest);
        let read = tokio::time::timeout(super::LOGIN_GRACE, read).await;
        read.expect("the connection is closed").unwrap();
        assert_eq!(rest.len(), 64);
        assert!(near.write_all(b"x").await.is_err());
    }

    /// Nodes have a share each, with or without an IPv4 address, and strangers have one together.
    #[test]
    fn each_node_has_one_share() {
        let node = |v4: &str, v6: &str| ts_control::TailnetAddress {
            ipv4: v4.parse().unwrap(),
            ipv6: v6.parse().unwrap(),
        };
        for (node, want) in [
            (
                Some(node("100.64.0.1/32", "fd7a:115c:a1e0::1/128")),
                "100.64.0.1",
            ),
            (
                Some(node("0.0.0.0/32", "fd7a:115c:a1e0::1/128")),
                "fd7a:115c:a1e0::1",
            ),
            (None, "0.0.0.0"),
        ] {
            let want: std::net::IpAddr = want.parse().unwrap();
            assert_eq!(super::share_of(node.as_ref()), want);
        }
    }

    #[test]
    fn held_check_limiter_enforces_per_peer_and_global_caps() {
        let limiter = super::PeerLimiter::new(3, 2);
        let peer_a: std::net::IpAddr = "100.64.0.1".parse().unwrap();
        let peer_b: std::net::IpAddr = "100.64.0.2".parse().unwrap();

        let a1 = limiter.try_acquire(peer_a).expect("peer A slot 1");
        let a2 = limiter.try_acquire(peer_a).expect("peer A slot 2");
        assert!(
            limiter.try_acquire(peer_a).is_none(),
            "peer A must be capped at max_per_peer=2"
        );

        let b1 = limiter.try_acquire(peer_b).expect("peer B slot 1");
        assert!(
            limiter.try_acquire(peer_b).is_none(),
            "global cap max_total=3 must stop peer B's second hold"
        );

        drop(a1);
        let b2 = limiter
            .try_acquire(peer_b)
            .expect("dropping a permit must free both global and per-peer capacity");
        drop((a2, b1, b2));

        let state = limiter.state.lock().unwrap();
        assert_eq!(state.total, 0);
        assert!(
            state.per_peer.is_empty(),
            "peer entries must be cleaned up when their count returns to zero"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn read_ahead_cancels_excess_held_check_and_releases_slot_when_hold_ends() {
        let limiter = super::PeerLimiter::new(2, 1);
        let peer_ip: std::net::IpAddr = "100.64.0.1".parse().unwrap();

        // First connection enters a hold and acquires the single per-peer slot.
        let (_peer1, conn1) = tokio::io::duplex(1024);
        let (held1, rx1) = tokio::sync::watch::channel(false);
        let (_stream1, pump1, _output1) = super::read_ahead(conn1, rx1, peer_ip, limiter.clone());
        let pump1_task = tokio::spawn(pump1);
        held1.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(!held1.is_closed(), "first hold must be admitted");

        // Second connection from the same peer exceeds the per-peer cap: pump exits and closes
        // `held2` immediately so `resolve_hold` aborts without holding a connection slot.
        let (_peer2, conn2) = tokio::io::duplex(1024);
        let (held2, rx2) = tokio::sync::watch::channel(false);
        let (_stream2, pump2, _output2) = super::read_ahead(conn2, rx2, peer_ip, limiter.clone());
        let pump2_task = tokio::spawn(pump2);
        held2.send(true).unwrap();
        pump2_task.await.unwrap();
        assert!(
            held2.is_closed(),
            "excess held check must be cancelled immediately"
        );

        // Ending the first hold releases the slot while the connection stays open.
        held1.send(false).unwrap();
        tokio::task::yield_now().await;
        assert!(
            !held1.is_closed(),
            "ending the hold must keep the established session open"
        );
        let _permit = limiter
            .try_acquire(peer_ip)
            .expect("ending the hold must release the held-check slot");

        drop(held1);
        pump1_task.await.unwrap();
    }

    /// The connection id's timestamp is ISO 8601 basic format in UTC, Go
    /// `tstime.BasicDateTTime`.
    #[test]
    fn basic_date_t_time_formats_utc() {
        // 2023-11-14T22:13:20Z, the round number 1_700_000_000.
        assert_eq!(basic_date_t_time(1_700_000_000), "20231114T221320");
        // The epoch itself, and the day before it (a negative timestamp must not wrap).
        assert_eq!(basic_date_t_time(0), "19700101T000000");
        assert_eq!(basic_date_t_time(-1), "19691231T235959");
        // A leap day, where an off-by-one in the civil-date conversion would show.
        assert_eq!(basic_date_t_time(1_709_164_800), "20240229T000000");
        // A century year that IS a leap year (2000 is divisible by 400) has a 29 February.
        assert_eq!(basic_date_t_time(951_782_400), "20000229T000000");
        // One that is NOT (1900) does not: 59 days after 1900-01-01 is 1 March, not 29 February.
        assert_eq!(basic_date_t_time(-2_203_891_200), "19000301T000000");
    }

    /// The connection id has Go's shape: the `ssh-conn-` prefix, a basic-format timestamp, and 5
    /// random bytes in hex. Two connections never share one.
    #[test]
    fn conn_id_is_prefixed_timestamped_and_unique() {
        let id = new_conn_id(1_700_000_000);
        assert!(id.starts_with("ssh-conn-20231114T221320-"), "{id}");
        let suffix = id.rsplit('-').next().expect("suffix");
        assert_eq!(suffix.len(), 10, "5 random bytes as hex: {id}");
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()), "{id}");
        assert_ne!(
            new_conn_id(1_700_000_000),
            new_conn_id(1_700_000_000),
            "each connection must be distinguishable in the recordings"
        );
    }

    /// `host_key_public_strings` formats configured SSH host keys as trimmed OpenSSH public-key
    /// strings, matching Go `getHostKeyPublicStrings` (`ssh/tailssh/hostkeys.go:43-53`).
    #[test]
    fn host_key_public_strings_formats_openssh_keys() {
        let empty = russh::server::Config::default();
        assert!(super::host_key_public_strings(&empty).is_empty());

        let key =
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap();
        let config = russh::server::Config {
            keys: vec![key],
            ..Default::default()
        };
        let keys = super::host_key_public_strings(&config);
        assert_eq!(keys.len(), 1);
        assert!(
            keys[0].starts_with("ssh-ed25519 "),
            "expected OpenSSH ed25519 key, got {:?}",
            keys[0]
        );
        assert!(
            !keys[0].ends_with('\n'),
            "key must be trimmed: {:?}",
            keys[0]
        );

        let mut labelled = config;
        labelled.keys[0].set_comment("alice on her laptop");
        assert_eq!(
            super::host_key_public_strings(&labelled),
            keys,
            "the comment stays private"
        );
    }
}

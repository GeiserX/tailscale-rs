//! A turnkey login-shell [`ChannelHandler`] for Tailscale SSH.
//!
//! [`ShellHandler`] runs the policy-mapped local user's login shell inside a PTY, faithfully
//! mirroring the interactive subset of Go `tailssh`'s incubator path: a `pty-req` allocates the
//! PTY and starts the login shell (`<shell> -l`), `window-change` resizes it, and the child's exit
//! code is reported back as an `exit-status`.
//!
//! # Security
//!
//! This handler **spawns a real login shell and drops privileges** to the authorized user. Several
//! invariants keep it fail-closed:
//!
//! * The local user comes **only** from the [`SshAccept`][crate::ssh::SshAccept] produced by the single fail-closed
//!   authorization decision in [`auth_none`][russh::server::Handler::auth_none]. The handler never
//!   re-evaluates policy nor falls back to a configured default user.
//! * If the user cannot be resolved against the local passwd database, [`ShellHandler::new`]
//!   returns `Err` and the channel is closed — **a shell is never spawned for an unknown user**.
//! * Privileges are dropped in the child's `pre_exec` in the exact order
//!   supplementary-groups → `setgid` → `setuid` (uid **last**, because after `setuid` the process
//!   can no longer change its gid). Any failure aborts the `exec`, so the shell never runs with the
//!   wrong or elevated identity. This requires the daemon to run as root; if it does not, the
//!   `setuid`/`setgid` calls fail and the spawn fails closed.
//! * The child environment is built from scratch (`HOME`/`USER`/`SHELL`/`PATH`/`TERM`) rather than
//!   inherited, so the daemon's environment (which may carry secrets) never leaks into the shell.
//! * When the matched policy rule demands **session recording**, the recorder is dialed and the
//!   cast header written *before* the shell is spawned, so a session that must be recorded but
//!   cannot be is never started. See [`recording`][crate::ssh::recording] for the transport and
//!   for Go's fail-open / fail-closed rules around it.

use std::{
    future::Future,
    path::PathBuf,
    sync::{Arc, PoisonError},
    time::Duration,
};

use nix::unistd::{Gid, Uid, User};
use pty_process::{OwnedWritePty, Size};
use russh::{ChannelId, Sig, server::Handle};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
};

use crate::{
    Device,
    ssh::{
        ChannelContext, ChannelEvent, ChannelHandler,
        recording::{CastHeader, RecordingRejected, SessionRecording, TailnetDialer},
    },
};

/// Default shell used when a resolved user has no shell set in the passwd database.
const DEFAULT_SHELL: &str = "/bin/sh";

/// Default `PATH` for the spawned login shell. The login shell itself (`-l`) will typically
/// re-derive `PATH` from system/user profiles; this is a safe minimal baseline.
const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// The resolved local-user facts needed to spawn and privilege-drop into a login shell.
///
/// Captured up front in [`ShellHandler::new`] so the security-critical values are fixed at
/// authorization time and not re-resolved later.
#[derive(Debug, Clone)]
struct ResolvedUser {
    /// Unix login name.
    name: String,
    /// Numeric user id to `setuid` to.
    uid: Uid,
    /// Numeric primary group id to `setgid` to.
    gid: Gid,
    /// Home directory (used as the shell's working directory and `$HOME`).
    home: PathBuf,
    /// Login shell to exec (falls back to [`DEFAULT_SHELL`] if the passwd entry is empty).
    shell: PathBuf,
}

/// Resolve `local_user` against the local passwd database.
///
/// **Fail-closed:** a missing entry ([`Ok(None)`]) or a lookup error both yield `Err`, so callers
/// never proceed to spawn a shell for an unresolved user. An empty shell field is normalized to
/// [`DEFAULT_SHELL`].
fn resolve_user(local_user: &str) -> std::io::Result<ResolvedUser> {
    match User::from_name(local_user) {
        Ok(Some(user)) => {
            let shell = if user.shell.as_os_str().is_empty() {
                PathBuf::from(DEFAULT_SHELL)
            } else {
                user.shell
            };
            Ok(ResolvedUser {
                name: user.name,
                uid: user.uid,
                gid: user.gid,
                home: user.dir,
                shell,
            })
        }
        Ok(None) => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("ssh: local user {local_user:?} not found in passwd database"),
        )),
        Err(e) => Err(std::io::Error::other(format!(
            "ssh: resolving local user {local_user:?} failed: {e}"
        ))),
    }
}

/// Build the minimal, non-inherited environment for the login shell as `(key, value)` pairs.
///
/// Only `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, and `TERM` are set; nothing is inherited from
/// the daemon, so its environment (potentially holding secrets) never leaks to the shell.
fn build_env(user: &ResolvedUser) -> Vec<(String, String)> {
    vec![
        ("HOME".to_string(), user.home.to_string_lossy().into_owned()),
        ("USER".to_string(), user.name.clone()),
        ("LOGNAME".to_string(), user.name.clone()),
        (
            "SHELL".to_string(),
            user.shell.to_string_lossy().into_owned(),
        ),
        ("PATH".to_string(), DEFAULT_PATH.to_string()),
        ("TERM".to_string(), DEFAULT_TERM.to_string()),
    ]
}

/// The login-shell flag (`-l`) passed to the user's shell to start it as a login shell, mirroring
/// Go `tailssh`'s interactive path.
const LOGIN_SHELL_ARG: &str = "-l";

/// `TERM` for the spawned shell, and the value recorded in a session recording's cast header. Go
/// falls back to the same `xterm-256color` when the client sends no `TERM`.
const DEFAULT_TERM: &str = "xterm-256color";

/// Exit status reported when a session is refused because the recording policy could not be
/// satisfied.
///
/// Go uses 254 for exactly this and documents why: 1 is overloaded, 127 is "command not found",
/// 130 is Ctrl-C, and 255 means "ssh itself failed", so 254 is the one code in the reserved >128
/// region an operator can alert on unambiguously.
const RECORDING_DENIED_EXIT_CODE: u32 = 254;

/// The cast header for this session (Go `startNewRecording`'s `sessionrecording.CastHeader`).
///
/// `width`/`height` are left at zero, the value Go writes for a session with no PTY request. This
/// fork's channel abstraction creates the session handler at channel-open, which is *before* the
/// client's `pty-req` arrives (it is delivered later as a [`ChannelEvent::Resize`]), so the
/// terminal size is not yet known when the header has to be written. The size is still applied to
/// the PTY itself when the resize event arrives; only the header's advisory dimensions are absent.
fn session_cast_header(ctx: &ChannelContext, user: &ResolvedUser) -> CastHeader {
    let mut header = CastHeader::new(crate::ssh::now_unix_secs(), DEFAULT_TERM);
    header.ssh_user = ctx.ssh_user.clone();
    header.local_user = user.name.clone();
    header.connection_id = ctx.conn_id.clone();

    if let Some(node) = &ctx.src_node {
        set_src_node(
            &mut header,
            node.fqdn(false),
            node.stable_id.0.clone(),
            &node.tags,
            node.user_id,
            &ctx.src_login,
        );
    }

    header
}

/// Record the originating node in `header`.
///
/// Go records the *owner* of an untagged node and the *tags* of a tagged one, never both
/// (`ssh/tailssh/tailssh.go:1978-1983`).
fn set_src_node(
    header: &mut CastHeader,
    fqdn: String,
    stable_id: String,
    tags: &[String],
    user_id: i64,
    login: &str,
) {
    header.src_node = fqdn;
    header.src_node_id = stable_id;
    if tags.is_empty() {
        header.src_node_user = login.to_owned();
        header.src_node_user_id = user_id;
    } else {
        header.src_node_tags = tags.to_vec();
    }
}

/// The three client-visible steps of a refused session, behind a trait so the rule that *every*
/// step is attempted can be tested without a live SSH connection.
///
/// Production is [`ChannelRefusal`] over russh's [`Handle`]. Each method reports only whether the
/// step reached the client, because that is all the refusal path can do about it.
trait RefusalSink {
    /// The channel number, for logs. (russh's `ChannelId` displays as exactly this.)
    fn channel(&self) -> u32;

    /// Write the refusal message to the client.
    fn send_message(&self, message: String) -> impl Future<Output = bool> + Send;

    /// Report the refusal exit status.
    fn send_exit_status(&self, status: u32) -> impl Future<Output = bool> + Send;

    /// Close the channel.
    fn close(&self) -> impl Future<Output = bool> + Send;
}

/// The production [`RefusalSink`]: one channel of a live russh session.
struct ChannelRefusal<'a> {
    /// The session the refused channel belongs to.
    session: &'a Handle,
    /// The refused channel.
    channel_id: ChannelId,
}

impl RefusalSink for ChannelRefusal<'_> {
    fn channel(&self) -> u32 {
        self.channel_id.number()
    }

    async fn send_message(&self, message: String) -> bool {
        self.session
            .data(self.channel_id, message.into_bytes())
            .await
            .is_ok()
    }

    async fn send_exit_status(&self, status: u32) -> bool {
        self.session
            .exit_status_request(self.channel_id, status)
            .await
            .is_ok()
    }

    async fn close(&self) -> bool {
        self.session.close(self.channel_id).await.is_ok()
    }
}

/// Tell the client why its session is refused, then close the channel.
///
/// Reached only when the policy set `onRecordingFailure.rejectSessionWithMessage` and no recorder
/// would take the recording.
///
/// The three steps are independent: a failure to write the message does not skip the exit status,
/// and neither skips the close. Go's refusal path has the same shape — it writes the message with
/// `fmt.Fprintf`, discards that write's error, and calls `ss.Exit` unconditionally — so an
/// operator alerting on the refusal exit status still sees it when the client has stopped reading
/// its output.
async fn reject_session<S: RefusalSink>(sink: &S, rejected: RecordingRejected) {
    let channel_id = sink.channel();
    tracing::warn!(
        %channel_id,
        error = %rejected.cause,
        message = %rejected.message,
        "ssh: session refused: session recording could not be started"
    );
    let message_sent = sink.send_message(format!("{}\r\n", rejected.message)).await;
    let status_sent = sink.send_exit_status(RECORDING_DENIED_EXIT_CODE).await;
    let closed = sink.close().await;
    if !(message_sent && status_sent && closed) {
        tracing::debug!(
            %channel_id,
            message_sent,
            status_sent,
            closed,
            "ssh: client gone before the refusal reached it"
        );
    }
}

/// Convert `SshAccept::session_duration_nanos` into an optional positive [`Duration`].
///
/// Zero or `None` means unlimited (Go `ssh/tailssh/tailssh.go:1464`). Negative values are refused
/// fail-closed as defense-in-depth beside `unsupported_action_refusal`.
fn session_duration(nanos: Option<i64>) -> std::io::Result<Option<Duration>> {
    match nanos {
        None | Some(0) => Ok(None),
        Some(n) if n > 0 => Ok(Some(Duration::from_nanos(n as u64))),
        Some(n) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("ssh: negative session duration ({n} ns)"),
        )),
    }
}

/// Format a positive duration in Go's `time.Duration.String()` style for the session timeout
/// message (Go `ssh/tailssh/tailssh.go:1467`: `fmt.Sprintf("Session timeout of %v elapsed.", d)`).
fn format_session_timeout_message(d: Duration) -> String {
    let total_secs = d.as_secs();
    let subsec_nanos = d.subsec_nanos();
    let formatted = if total_secs == 0 {
        if subsec_nanos >= 1_000_000 {
            format!("{}ms", subsec_nanos / 1_000_000)
        } else if subsec_nanos >= 1_000 {
            format!("{}µs", subsec_nanos / 1_000)
        } else {
            format!("{subsec_nanos}ns")
        }
    } else {
        let hours = total_secs / 3600;
        let mins = (total_secs % 3600) / 60;
        let secs = total_secs % 60;
        let frac = if subsec_nanos == 0 {
            String::new()
        } else {
            let s = format!("{subsec_nanos:09}");
            format!(".{}", s.trim_end_matches('0'))
        };
        if hours > 0 {
            format!("{hours}h{mins}m{secs}{frac}s")
        } else if mins > 0 {
            format!("{mins}m{secs}{frac}s")
        } else {
            format!("{secs}{frac}s")
        }
    };
    format!("Session timeout of {formatted} elapsed.")
}

/// How long the last output of an ended session, or its termination notice, may wait for a client
/// or a recorder that does not read, Go `defaultIODrainTimeout` (ssh/tailssh/tailssh.go:86).
const TERMINATION_NOTICE_TIMEOUT: Duration = Duration::from_secs(30);

/// Run the session's output pump until it ends, the recording watcher says terminate, or the
/// policy's `sessionDuration` elapses. Returns the message to end the session with, if any.
///
/// The termination signals race the whole pump, not just its PTY read: a client that stops
/// reading blocks the pump on its full window, and must not keep its shell past the cap that way
/// (Go arms the timer independently of the session I/O, ssh/tailssh/tailssh.go:1464-1472).
async fn run_until_ended(
    output: impl Future<Output = Option<String>>,
    terminate: Option<oneshot::Receiver<String>>,
    max_duration: Option<Duration>,
) -> Option<String> {
    let terminate = async {
        match terminate {
            Some(rx) => match rx.await {
                Ok(message) => message,
                // The watcher went away without a verdict: nothing to enforce.
                Err(_) => std::future::pending().await,
            },
            None => std::future::pending().await,
        }
    };
    let deadline = async {
        match max_duration {
            Some(d) => {
                tokio::time::sleep(d).await;
                format_session_timeout_message(d)
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        message = terminate => Some(message),
        message = deadline => Some(message),
        ended = output => ended,
    }
}

/// Signal the shell's process group and leader with `SIGKILL`.
///
/// `pty_process::Command::spawn` calls `setsid()`, so the shell's PID is its process group ID.
/// Signaling the process group terminates child processes in the shell's group too, matching Go
/// `killGroup(c.pgid, unix.SIGKILL)` (`ssh/tailssh/monitor.go:84-86, 584-588`).
fn kill_shell_group(pid: u32) {
    let raw = pid as nix::libc::pid_t;
    if let Err(e) = nix::sys::signal::killpg(
        nix::unistd::Pid::from_raw(raw),
        nix::sys::signal::Signal::SIGKILL,
    ) && e != nix::errno::Errno::ESRCH
    {
        tracing::debug!(error = %e, "ssh: failed to kill shell process group");
    }
    if let Err(e) = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(raw),
        nix::sys::signal::Signal::SIGKILL,
    ) && e != nix::errno::Errno::ESRCH
    {
        tracing::debug!(error = %e, "ssh: failed to kill shell");
    }
}

/// PID of the live shell, cleared in the same critical section that reaps it.
///
/// A bare PID read and then signaled races the reaper: once `waitpid` has run, the kernel may hand
/// the PID (and, with no members left, the process group ID) to an unrelated process. Every signal
/// site therefore holds the lock across its `kill`, and [`ChildPid::reap`] holds it across the
/// `waitpid` inside `Child::wait`'s poll and clears the PID before releasing it. Go keeps the same
/// invariant by leaving the leader unreaped while it may still be signaled
/// (`ssh/tailssh/monitor.go:68-71`). The lock is never held across an `.await`, so `Close` and
/// `Signal` still never wait on the child's exit.
#[derive(Debug)]
struct ChildPid(std::sync::Mutex<u32>);

impl ChildPid {
    fn new(pid: u32) -> Self {
        Self(std::sync::Mutex::new(pid))
    }

    /// Run `f` with the PID while the child is unreaped; do nothing once it has been reaped.
    fn with_live(&self, f: impl FnOnce(u32)) {
        let pid = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if *pid != 0 {
            f(*pid);
        }
    }

    /// Wait for the child to exit, reaping it and clearing the PID under the lock.
    async fn reap(
        &self,
        child: &mut tokio::process::Child,
    ) -> std::io::Result<std::process::ExitStatus> {
        let mut wait = std::pin::pin!(child.wait());
        std::future::poll_fn(|cx| {
            let mut pid = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let polled = wait.as_mut().poll(cx);
            if polled.is_ready() {
                *pid = 0;
            }
            polled
        })
        .await
    }

    #[cfg(test)]
    fn get(&self) -> u32 {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Run the session's output pump and wait for the child to exit under the same termination
/// supervisor (`max_duration` and recording `terminate` signal).
///
/// If the PTY output ends or errors while the child is still running, both the deadline and the
/// recording verdict remain active until `child.wait()` completes (Go
/// `ssh/tailssh/tailssh.go:1464-1472, 1544-1587`). The child is reaped through [`ChildPid::reap`],
/// so concurrent signal/close paths never signal a recycled PID.
///
/// `closed` resolves when the channel is closed. That kills the shell and reaps it without waiting
/// for `output`, which can stay blocked: a process that left the shell's group can hold the PTY
/// open, and a recorder can stop reading. The output still pending then gets
/// [`TERMINATION_NOTICE_TIMEOUT`] to drain (Go `ssh/tailssh/tailssh.go:1606-1620`).
async fn supervise_session<NoticeFut>(
    child: &mut tokio::process::Child,
    child_pid: &ChildPid,
    output: impl Future<Output = Option<String>>,
    terminate: Option<oneshot::Receiver<String>>,
    closed: oneshot::Receiver<()>,
    max_duration: Option<Duration>,
    notice: impl FnOnce(String) -> NoticeFut,
) -> std::io::Result<std::process::ExitStatus>
where
    NoticeFut: Future<Output = ()>,
{
    let mut output = std::pin::pin!(output);
    let mut output_ended = false;
    let mut exit_status: Option<std::io::Result<std::process::ExitStatus>> = None;
    let mut channel_closed = false;
    let ended = {
        let work = async {
            let message = output.as_mut().await;
            output_ended = true;
            if message.is_some() {
                return message;
            }
            exit_status = Some(child_pid.reap(child).await);
            None
        };
        tokio::select! {
            biased;
            ended = run_until_ended(work, terminate, max_duration) => ended,
            // A dropped sender says the same: the channel's handler is gone.
            _ = closed => {
                channel_closed = true;
                None
            }
        }
    };

    if let Some(message) = ended {
        end_session(child, notice(message)).await;
    }
    if channel_closed {
        child_pid.with_live(kill_shell_group);
    }

    let status = match exit_status {
        Some(status) => status,
        None => child_pid.reap(child).await,
    };
    if channel_closed && !output_ended {
        let drained = tokio::time::timeout(TERMINATION_NOTICE_TIMEOUT, output).await;
        if drained.is_err() {
            tracing::debug!("ssh: the output of a closed session did not drain in time");
        }
    }
    status
}

/// Kill the shell and its process group, then tell the client why with `notice`.
///
/// Reached when a recording upload fails under `onRecordingFailure.terminateSessionWithMessage`,
/// or when the session's `sessionDuration` cap elapses (Go `ssh/tailssh/tailssh.go:1464-1472`).
/// The kill comes first: the notice may block on a client that does not read, and Go registers
/// the termination before it writes to the client (`killProcessOnContextDone`).
async fn end_session(child: &mut tokio::process::Child, notice: impl Future<Output = ()>) {
    if let Some(pid) = child.id() {
        kill_shell_group(pid);
    }
    if let Err(e) = child.start_kill() {
        tracing::debug!(error = %e, "ssh: failed to kill shell");
    }
    notice.await;
}

/// Write the termination `message` to the client, giving up after
/// [`TERMINATION_NOTICE_TIMEOUT`].
async fn termination_notice(session: &Handle, channel_id: ChannelId, message: &str) {
    let data = session.data(channel_id, format!("\r\n{message}\r\n").into_bytes());
    if !matches!(
        tokio::time::timeout(TERMINATION_NOTICE_TIMEOUT, data).await,
        Ok(Ok(()))
    ) {
        tracing::debug!(%channel_id, "ssh: the termination notice did not reach the client");
    }
}

/// One privilege-drop operation, in the order it must be applied.
///
/// This is a pure, comparable representation of the security-critical drop sequence so the
/// ordering invariant (uid **last**) can be unit-tested without root or a real fork. The plan is
/// built before the fork (allocates) and applied step-by-step inside the `pre_exec` closure (no
/// alloc, async-signal-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivDropStep {
    /// Set supplementary groups from the user's group membership (Linux; absent on Apple).
    /// Carries the primary `gid` because `initgroups` needs it; storing it here keeps the
    /// executor free of any pre-fork lookups.
    InitGroups(Gid),
    /// Set the real/effective/saved group id.
    SetGid(Gid),
    /// Set the real/effective/saved user id. MUST be last.
    SetUid(Uid),
}

/// Build the privilege-drop plan in the sacred order: supplementary groups, then setgid, then
/// setuid LAST (uid-last so the process cannot re-raise its gid after dropping uid). This is a
/// pure function so the ordering invariant can be unit-tested without root or a real fork.
///
/// `with_initgroups` is `false` on Apple targets (where `nix` has no `initgroups`), matching the
/// `#[cfg(not(target_vendor = "apple"))]` gating of the real call; on Apple the plan is just
/// `[SetGid, SetUid]`.
fn priv_drop_plan(uid: Uid, gid: Gid, with_initgroups: bool) -> Vec<PrivDropStep> {
    let mut plan = Vec::with_capacity(3);
    if with_initgroups {
        plan.push(PrivDropStep::InitGroups(gid));
    }
    plan.push(PrivDropStep::SetGid(gid));
    plan.push(PrivDropStep::SetUid(uid));
    plan
}

/// Apply a single privilege-drop step via the corresponding `nix`/libc wrapper.
///
/// Runs post-fork inside `pre_exec`, so it must stay async-signal-safe: it only calls the libc
/// wrappers and allocates nothing. `user_cname` is the login name needed by `initgroups`; it is
/// `Some` only on platforms where an [`PrivDropStep::InitGroups`] step is present.
fn apply_priv_drop_step(
    step: &PrivDropStep,
    user_cname: Option<&std::ffi::CStr>,
) -> std::io::Result<()> {
    match step {
        PrivDropStep::InitGroups(gid) => {
            // `initgroups` is configured out of `nix` on Apple targets, and `priv_drop_plan`
            // never emits this step there, so the call is gated to match.
            #[cfg(not(target_vendor = "apple"))]
            {
                let cname = user_cname.ok_or_else(|| {
                    std::io::Error::other("ssh: initgroups step without user name")
                })?;
                nix::unistd::initgroups(cname, *gid)
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
            }
            #[cfg(target_vendor = "apple")]
            {
                let _ = (gid, user_cname);
            }
        }
        PrivDropStep::SetGid(gid) => {
            nix::unistd::setgid(*gid).map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
        }
        PrivDropStep::SetUid(uid) => {
            nix::unistd::setuid(*uid).map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
        }
    }
    Ok(())
}

/// A turnkey [`ChannelHandler`] that runs the authorized user's login shell in a PTY.
///
/// Construct one indirectly via [`Device::listen_ssh`][crate::Device::listen_ssh]; it is not meant
/// to be created by hand.
pub struct ShellHandler {
    /// The russh channel this shell is bound to.
    channel_id: ChannelId,
    /// The owned write half of the PTY master; client input is written here, and window-resize
    /// `TIOCSWINSZ` ioctls are issued through it. Shared with `eof_repeater` once input has ended.
    pty_write: SharedPtyWriter,
    /// PID of the spawned child shell while it is unreaped, shared with the output-pump task.
    /// Not a shared `Mutex<Child>`, so `Close`/`Signal` never block on an unbounded
    /// `child.wait().await`.
    child_pid: Arc<ChildPid>,
    /// Dropped to tell the output pump that the channel is closed, so the end of this handler tells
    /// it too.
    open: Option<oneshot::Sender<()>>,
    /// Whether the client's input is still open, and where it left the shell's input line.
    stdin: StdinState,
    /// Keeps the shell's input at end-of-file once the client's input has ended. See
    /// [`end_input`].
    eof_repeater: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ShellHandler {
    fn drop(&mut self) {
        if let Some(task) = self.eof_repeater.take() {
            task.abort();
        }
    }
}

/// The write half of the PTY master, shared by the handler and [`repeat_eof`].
type SharedPtyWriter = Arc<tokio::sync::Mutex<OwnedWritePty>>;

/// The terminal's end-of-file character (`VEOF`, Ctrl-D), as every POSIX `stty sane` sets it.
const VEOF: u8 = 0x04;

/// The wait before end-of-file is delivered a second time; it doubles up to [`EOF_REPEAT_MAX`].
const EOF_REPEAT_INITIAL: Duration = Duration::from_millis(100);
/// The longest wait between two end-of-file deliveries.
const EOF_REPEAT_MAX: Duration = Duration::from_secs(2);

/// End the shell's input: write `eof`, then keep the terminal at end-of-file until the shell exits.
///
/// End-of-file on a pipe is permanent, and every reader sees it. On a terminal one `VEOF` reaches
/// one reader. In `cat`, then EOF, the `cat` takes it and the shell would wait for input for ever.
/// A shell that switches the terminal out of line mode after the `VEOF` arrived loses it too.
async fn end_input(
    pty: &SharedPtyWriter,
    child: &Arc<ChildPid>,
    eof: &[u8],
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    write_pty(pty, eof).await?;
    Ok(tokio::spawn(repeat_eof(pty.clone(), child.clone())))
}

/// Deliver `VEOF` again and again until the shell has exited. It never signals the shell, so a
/// command that does not read its input runs to its end.
async fn repeat_eof(pty: SharedPtyWriter, child: Arc<ChildPid>) {
    let mut wait = EOF_REPEAT_INITIAL;
    loop {
        tokio::time::sleep(wait).await;
        let mut live = false;
        child.with_live(|_| live = true);
        if !live {
            return;
        }
        // A full input queue blocks the write. Give up on this one, so a resize can take the lock.
        if let Ok(Err(e)) = tokio::time::timeout(wait, write_pty(&pty, &[VEOF])).await {
            tracing::debug!(error = %e, "ssh: stopped repeating end-of-file");
            return;
        }
        wait = (wait * 2).min(EOF_REPEAT_MAX);
    }
}

async fn write_pty(pty: &SharedPtyWriter, bytes: &[u8]) -> std::io::Result<()> {
    let mut pty = pty.lock().await;
    pty.write_all(bytes).await?;
    pty.flush().await
}

/// Client input as the shell's pty sees it.
///
/// Go keeps the process running when the client's stdin ends: it closes its stdin writer and
/// waits for the process (ssh/tailssh/tailssh.go:1551-1561). A client that does not request a pty
/// gets pipes there, so the shell reads end-of-file and exits once it has run its input, which is
/// what `echo cmd | ssh host` depends on. This server always gives the shell a pty, so it delivers
/// that end-of-file the way a terminal does: with `VEOF` at the start of a line, repeated by
/// [`end_input`] because a terminal does not stay at end-of-file.
#[derive(Debug)]
struct StdinState {
    open: bool,
    /// Whether the last byte forwarded ended a line, so `VEOF` reads as end-of-file. Inside a line
    /// it does not: line mode only hands the partial line to the reader, and a shell's line editor
    /// ignores it.
    at_line_start: bool,
}

impl StdinState {
    fn new() -> Self {
        Self {
            open: true,
            at_line_start: true,
        }
    }

    /// Whether to forward `bytes` to the pty. Data after EOF breaks the SSH protocol, and is
    /// dropped.
    fn on_data(&mut self, bytes: &[u8]) -> bool {
        if !self.open {
            return false;
        }
        if let Some(&last) = bytes.last() {
            self.at_line_start = matches!(last, b'\n' | b'\r');
        }
        true
    }

    /// The bytes that make the shell read end-of-file, or nothing on a repeated EOF. An unfinished
    /// last line is ended first, so the shell runs it, as it runs one from a pipe.
    fn on_eof(&mut self) -> &'static [u8] {
        if !std::mem::replace(&mut self.open, false) {
            return &[];
        }
        if self.at_line_start {
            &[VEOF]
        } else {
            &[b'\n', VEOF]
        }
    }
}

impl ShellHandler {
    /// Forward the numeric POSIX signal `signum` to the child shell, best-effort.
    fn signal_child(&self, signum: i32) {
        let Ok(signal) = nix::sys::signal::Signal::try_from(signum) else {
            tracing::debug!(signum, "ssh: unmapped signal; not forwarding");
            return;
        };
        self.child_pid.with_live(|pid| {
            if let Err(e) =
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as nix::libc::pid_t), signal)
            {
                tracing::debug!(error = %e, signum, "ssh: failed forwarding signal to shell");
            }
        });
    }

    /// Kill the child shell and its process group, best-effort. Used on channel close/EOF.
    fn kill_child(&self) {
        self.child_pid.with_live(kill_shell_group);
    }
}

/// Map a russh [`Sig`] to its POSIX signal number for forwarding to the child.
fn sig_to_signum(sig: &Sig) -> Option<i32> {
    Some(match sig {
        Sig::HUP => nix::libc::SIGHUP,
        Sig::INT => nix::libc::SIGINT,
        Sig::QUIT => nix::libc::SIGQUIT,
        Sig::KILL => nix::libc::SIGKILL,
        Sig::TERM => nix::libc::SIGTERM,
        _ => return None,
    })
}

impl ChannelHandler for ShellHandler {
    type Error = std::io::Error;

    // This handler streams its PTY output to the policy's `recorders`, so `ChannelServer` may
    // admit a connection whose rule demands recording; see `SessionRecording` for what happens
    // when the recorders cannot be reached.
    const RECORDS_SESSION: bool = true;

    // This handler arms a per-session timer for `SshAccept::session_duration_nanos` and kills the
    // shell process group when it elapses (Go `ssh/tailssh/tailssh.go:1464-1472`).
    const ENFORCES_SESSION_DURATION: bool = true;

    async fn new(
        rt: tokio::runtime::Handle,
        channel_id: ChannelId,
        session: Handle,
        dev: Arc<Device>,
        ctx: &ChannelContext,
    ) -> Result<Self, Self::Error> {
        let accept = &ctx.accept;
        let max_duration = session_duration(accept.session_duration_nanos)?;
        // SECURITY: the identity comes solely from the fail-closed `auth_none` decision.
        let user = resolve_user(&accept.local_user)?;
        let env = build_env(&user);

        // SECURITY: start the recording BEFORE the shell exists. Go does the same (the session
        // handler calls `startNewRecording` and only then `launchProcess`), and the ordering is
        // what makes a fail-closed policy mean anything: a session that must be recorded is never
        // spawned first and recorded second.
        let recording = if accept.recorders.is_empty() {
            None
        } else {
            let header = session_cast_header(ctx, &user);
            match SessionRecording::start(
                &accept.recorders,
                accept.on_recording_failure.as_ref(),
                &header,
                &TailnetDialer::new(dev),
            )
            .await
            {
                Ok(rec) => rec,
                Err(rejected) => {
                    // The policy set `rejectSessionWithMessage`: show it and refuse. The channel
                    // is closed by the caller on `Err`, so the message is written first.
                    reject_session(
                        &ChannelRefusal {
                            session: &session,
                            channel_id,
                        },
                        rejected,
                    )
                    .await;
                    return Err(std::io::Error::other("ssh: session recording refused"));
                }
            }
        };

        // Allocate the PTY master/subordinate pair.
        let (pty, pts) = pty_process::open().map_err(std::io::Error::other)?;

        // Build the privilege-drop plan BEFORE the fork (this allocates a Vec). Inside the
        // `pre_exec` closure we only iterate + call the syscalls (no alloc, async-signal-safe).
        //
        // `initgroups` is unavailable on Apple targets in `nix`; it is the production (Linux)
        // path. macOS dev builds still compile and drop the primary gid + uid (no InitGroups step,
        // so `user_cname` is not needed there).
        #[cfg(not(target_vendor = "apple"))]
        let with_initgroups = true;
        #[cfg(target_vendor = "apple")]
        let with_initgroups = false;
        let plan = priv_drop_plan(user.uid, user.gid, with_initgroups);
        // The login name needed by `initgroups`; only present on the platforms that have that step.
        #[cfg(not(target_vendor = "apple"))]
        let user_cname = std::ffi::CString::new(user.name.clone())
            .map_err(|e| std::io::Error::other(format!("ssh: user name has NUL byte: {e}")))?;

        let mut cmd = pty_process::Command::new(&user.shell);
        cmd = cmd.arg(LOGIN_SHELL_ARG).current_dir(&user.home).env_clear();
        for (k, v) in env {
            cmd = cmd.env(k, v);
        }

        // SECURITY: privilege drop runs in the child between fork and exec. Order is sacred:
        // (1) supplementary groups, (2) setgid, (3) setuid LAST. setuid is last because once the
        // uid is dropped the process can no longer change its gid. Any failure aborts the exec, so
        // the shell never runs with the wrong or elevated identity. The ordered `plan` was built
        // pre-fork (see `priv_drop_plan`); here we only iterate it and apply each step in order —
        // behavior is identical to the previous inline initgroups→setgid→setuid sequence.
        //
        // Safety: the closure only calls async-signal-safe libc wrappers (initgroups/setgid/
        // setuid) via `apply_priv_drop_step` and allocates nothing; it is sound to run post-fork.
        cmd = unsafe {
            cmd.pre_exec(move || {
                #[cfg(not(target_vendor = "apple"))]
                let user_cname = Some(user_cname.as_c_str());
                #[cfg(target_vendor = "apple")]
                let user_cname: Option<&std::ffi::CStr> = None;
                for step in &plan {
                    apply_priv_drop_step(step, user_cname)?;
                }
                Ok(())
            })
        };

        let mut child = cmd.spawn(pts).map_err(std::io::Error::other)?;

        let (mut pty_read, pty_write) = pty.into_split();
        let child_pid = Arc::new(ChildPid::new(child.id().unwrap_or(0)));

        // Pump PTY output → SSH channel data, then report the child's exit status. Runs on the
        // shared tokio runtime so it lives independently of `handle_event` calls.
        let pump_child_pid = child_pid.clone();
        let (open, closed) = oneshot::channel();
        rt.spawn(async move {
            let mut buf = [0u8; 16 * 1024];
            let mut recording = recording;
            // Fires with the message to show the client when the recorder upload failed and the
            // policy says terminate (Go's `TerminateSessionWithMessage`).
            let terminate = recording.as_mut().and_then(|r| r.take_terminate());
            let status = supervise_session(
                &mut child,
                &pump_child_pid,
                async {
                    loop {
                        match pty_read.read(&mut buf).await {
                            Ok(0) => return None,
                            Ok(n) => {
                                // Only output is recorded, and it is recorded *before* it reaches
                                // the client. Go deliberately does not record input, which may
                                // carry passwords.
                                if let Some(rec) = recording.as_mut()
                                    && let Err(message) = rec.record_output(&buf[..n]).await
                                {
                                    return Some(message);
                                }
                                if session.data(channel_id, buf[..n].to_vec()).await.is_err() {
                                    tracing::debug!(%channel_id, "ssh: client gone; stopping shell pump");
                                    return None;
                                }
                            }
                            Err(e) => {
                                tracing::debug!(error = %e, %channel_id, "ssh: pty read error");
                                return None;
                            }
                        }
                    }
                },
                terminate,
                closed,
                max_duration,
                |message| {
                    let session = session.clone();
                    async move {
                        tracing::warn!(%channel_id, message, "ssh: terminating session");
                        termination_notice(&session, channel_id, &message).await;
                    }
                },
            )
            .await;

            // Release the recording before bounded channel cleanup sends so a stalled client
            // cannot keep the recording open indefinitely.
            drop(recording);

            // Report exit status and close the channel within a bounded deadline so a client that
            // stops reading cannot block the pump task forever (Go `ssh/tailssh/tailssh.go:86,
            // 1606-1617`).
            let cleanup = async {
                match status {
                    Ok(status) => {
                        // A signal-killed shell has `code() == None`; reporting that as
                        // `exit-status 0` would lie to the client (success). russh's
                        // `exit_signal_request` needs a `Sig` name mapped from the raw signal
                        // number — awkward — so we take the simpler, still-correct path: convey
                        // signal death as the conventional `128 + signal` non-zero status (what a
                        // POSIX shell reports), never a bogus 0.
                        use std::os::unix::process::ExitStatusExt as _;
                        let code = status
                            .code()
                            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
                            as u32;
                        if session.exit_status_request(channel_id, code).await.is_err() {
                            tracing::debug!(%channel_id, "ssh: failed sending exit-status");
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, %channel_id, "ssh: waiting on shell child");
                    }
                }
                if session.close(channel_id).await.is_err() {
                    tracing::trace!(%channel_id, "ssh: channel already closed");
                }
            };
            if tokio::time::timeout(TERMINATION_NOTICE_TIMEOUT, cleanup)
                .await
                .is_err()
            {
                tracing::debug!(%channel_id, "ssh: timed out sending channel cleanup frames");
            }
        });

        Ok(Self {
            channel_id,
            pty_write: Arc::new(tokio::sync::Mutex::new(pty_write)),
            child_pid,
            open: Some(open),
            stdin: StdinState::new(),
            eof_repeater: None,
        })
    }

    async fn handle_event(&mut self, event: &ChannelEvent) -> Result<(), Self::Error> {
        match event {
            ChannelEvent::Data(bytes) => {
                if self.stdin.on_data(bytes) {
                    write_pty(&self.pty_write, bytes).await?;
                } else {
                    tracing::debug!(channel_id = %self.channel_id, "ssh: data after EOF dropped");
                }
            }
            ChannelEvent::Resize { width, height } => {
                // `pty-req` initial size and later `window-change` both arrive here. Issue
                // TIOCSWINSZ via pty-process' resize (rows, cols).
                let resized = self
                    .pty_write
                    .lock()
                    .await
                    .resize(Size::new(*height, *width));
                if let Err(e) = resized {
                    tracing::debug!(error = %e, channel_id = %self.channel_id, "ssh: pty resize");
                }
            }
            ChannelEvent::Signal(sig) => {
                if let Some(signum) = sig_to_signum(sig) {
                    self.signal_child(signum);
                } else {
                    tracing::debug!(?sig, "ssh: unhandled signal; not forwarding");
                }
            }
            ChannelEvent::Eof => {
                // The shell keeps running and ends on its own once it reads end-of-file, as in Go.
                // A channel close still kills it.
                let eof = self.stdin.on_eof();
                if !eof.is_empty() {
                    tracing::debug!(channel_id = %self.channel_id, "ssh: client input ended");
                    self.eof_repeater =
                        Some(end_input(&self.pty_write, &self.child_pid, eof).await?);
                }
            }
            ChannelEvent::Close => {
                tracing::debug!(channel_id = %self.channel_id, "ssh: closing shell");
                self.kill_child();
                self.open = None;
            }
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "ssh"))]
mod tests {
    use super::*;

    fn fake_user() -> ResolvedUser {
        ResolvedUser {
            name: "alice".to_string(),
            uid: Uid::from_raw(1000),
            gid: Gid::from_raw(1000),
            home: PathBuf::from("/home/alice"),
            shell: PathBuf::from("/bin/bash"),
        }
    }

    #[test]
    fn env_is_minimal_and_correct() {
        let env = build_env(&fake_user());
        let get = |k: &str| {
            env.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };

        assert_eq!(get("HOME"), Some("/home/alice"));
        assert_eq!(get("USER"), Some("alice"));
        assert_eq!(get("LOGNAME"), Some("alice"));
        assert_eq!(get("SHELL"), Some("/bin/bash"));
        assert_eq!(get("TERM"), Some("xterm-256color"));
        assert_eq!(get("PATH"), Some(DEFAULT_PATH));
        // No daemon environment leaks through: only the six known keys are present.
        assert_eq!(env.len(), 6);
    }

    #[test]
    fn resolve_unknown_user_fails_closed() {
        // A username that cannot exist in any passwd database must yield Err, never a shell.
        let err = resolve_user("definitely-not-a-real-user-xyz")
            .expect_err("bogus user must fail closed");
        assert!(matches!(
            err.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::Other
        ));
    }

    #[test]
    fn login_shell_uses_dash_l() {
        // The interactive path always starts a login shell with `-l`. The exec form
        // (`<shell> -c <cmd>`) is documented as unsupported because `ChannelEvent` carries no
        // exec request; see the module note in `Device::listen_ssh`.
        assert_eq!(LOGIN_SHELL_ARG, "-l");
    }

    #[test]
    fn priv_drop_plan_orders_uid_last() {
        let uid = Uid::from_raw(1000);
        let gid = Gid::from_raw(1000);
        // Linux production path includes the supplementary-groups step first.
        let plan = priv_drop_plan(uid, gid, true);
        assert_eq!(
            plan,
            vec![
                PrivDropStep::InitGroups(gid),
                PrivDropStep::SetGid(gid),
                PrivDropStep::SetUid(uid),
            ],
            "drop sequence must be initgroups → setgid → setuid"
        );
        // setuid MUST be last — fails loudly if anyone reorders.
        assert_eq!(plan.last(), Some(&PrivDropStep::SetUid(uid)));
    }

    #[test]
    fn priv_drop_plan_apple_skips_initgroups() {
        let uid = Uid::from_raw(1000);
        let gid = Gid::from_raw(1000);
        // Apple path: `initgroups` is unavailable, so no InitGroups step — but still uid-last.
        let plan = priv_drop_plan(uid, gid, false);
        assert_eq!(
            plan,
            vec![PrivDropStep::SetGid(gid), PrivDropStep::SetUid(uid)],
        );
        assert!(!plan.contains(&PrivDropStep::InitGroups(gid)));
        assert_eq!(plan.last(), Some(&PrivDropStep::SetUid(uid)));
    }

    #[test]
    fn priv_drop_setgid_before_setuid() {
        let uid = Uid::from_raw(1000);
        let gid = Gid::from_raw(1000);
        // The sacred invariant expressed directly: gid is dropped before uid, on every platform.
        for with_initgroups in [true, false] {
            let plan = priv_drop_plan(uid, gid, with_initgroups);
            let setgid_idx = plan
                .iter()
                .position(|s| *s == PrivDropStep::SetGid(gid))
                .expect("plan must set gid");
            let setuid_idx = plan
                .iter()
                .position(|s| *s == PrivDropStep::SetUid(uid))
                .expect("plan must set uid");
            assert!(
                setgid_idx < setuid_idx,
                "setgid must precede setuid (with_initgroups={with_initgroups})"
            );
        }
    }

    /// A [`ChannelContext`] with no resolved peer, carrying the facts the cast header needs.
    fn ctx() -> ChannelContext {
        ChannelContext {
            accept: crate::ssh::SshAccept {
                local_user: "ubuntu".to_string(),
                accept_env: Vec::new(),
                session_duration_nanos: None,
                allow_agent_forwarding: false,
                allow_local_port_forwarding: false,
                allow_remote_port_forwarding: false,
                recorders: Vec::new(),
                on_recording_failure: None,
                hold_and_delegate: String::new(),
                recording_refusal_message: String::new(),
            },
            ssh_user: "operator".to_string(),
            remote: "100.64.0.7:52344".parse().unwrap(),
            src_node: None,
            src_login: String::new(),
            conn_id: "ssh-conn-20231114T221320-0011223344".to_string(),
        }
    }

    /// The cast header identifies the session: the username the client asked for, the local user
    /// it was mapped to, the connection it belongs to, and the terminal type.
    #[test]
    fn cast_header_describes_the_session() {
        let header = session_cast_header(&ctx(), &fake_user());
        assert_eq!(
            header.ssh_user, "operator",
            "the username the client presented"
        );
        assert_eq!(
            header.local_user,
            fake_user().name,
            "the local user the policy mapped it to"
        );
        assert_eq!(header.connection_id, "ssh-conn-20231114T221320-0011223344");
        assert_eq!(
            header.env.get("TERM").map(String::as_str),
            Some(DEFAULT_TERM)
        );
        // No PTY size is known when the handler is built; see `session_cast_header`.
        assert_eq!((header.width, header.height), (0, 0));
        // With no resolved peer nothing about the source node is invented.
        assert!(header.src_node.is_empty());
        assert!(header.src_node_id.is_empty());
        assert_eq!(header.src_node_user_id, 0);
        assert!(header.src_node_tags.is_empty());
    }

    /// An untagged node contributes its owner; a tagged node contributes its tags. Never both,
    /// which is Go's rule.
    #[test]
    fn src_node_records_owner_or_tags_never_both() {
        let mut untagged = CastHeader::new(0, DEFAULT_TERM);
        set_src_node(
            &mut untagged,
            "laptop.tail-scale.ts.net".to_string(),
            "nodeid-abc".to_string(),
            &[],
            42,
            "user@example.com",
        );
        assert_eq!(untagged.src_node, "laptop.tail-scale.ts.net");
        assert_eq!(untagged.src_node_id, "nodeid-abc");
        assert_eq!(untagged.src_node_user_id, 42);
        assert_eq!(untagged.src_node_user, "user@example.com");
        assert!(untagged.src_node_tags.is_empty());

        let mut tagged = CastHeader::new(0, DEFAULT_TERM);
        set_src_node(
            &mut tagged,
            "ci.tail-scale.ts.net".to_string(),
            "nodeid-def".to_string(),
            &["tag:ci".to_string()],
            42,
            "tagged-devices",
        );
        assert_eq!(tagged.src_node_tags, vec!["tag:ci".to_string()]);
        assert_eq!(
            tagged.src_node_user_id, 0,
            "a tagged node has no human owner to record"
        );
        assert_eq!(tagged.src_node_user, "");
    }

    /// The refusal exit status is the one Go reserves for a denied recording-required session.
    #[test]
    fn recording_refusal_uses_the_reserved_exit_code() {
        assert_eq!(RECORDING_DENIED_EXIT_CODE, 254);
    }

    /// A [`RefusalSink`] that records the steps it was asked to perform, and can be told to fail
    /// the message write so the independence of the later steps is observable.
    #[derive(Default)]
    struct FakeRefusal {
        /// When set, `send_message` reports the write as not having reached the client.
        message_fails: bool,
        /// Every step attempted, in order.
        steps: std::sync::Mutex<Vec<String>>,
    }

    impl FakeRefusal {
        fn steps(&self) -> Vec<String> {
            self.steps.lock().expect("steps mutex").clone()
        }
    }

    impl RefusalSink for FakeRefusal {
        fn channel(&self) -> u32 {
            7
        }

        async fn send_message(&self, message: String) -> bool {
            self.steps
                .lock()
                .expect("steps mutex")
                .push(format!("message:{message:?}"));
            !self.message_fails
        }

        async fn send_exit_status(&self, status: u32) -> bool {
            self.steps
                .lock()
                .expect("steps mutex")
                .push(format!("exit-status:{status}"));
            true
        }

        async fn close(&self) -> bool {
            self.steps.lock().expect("steps mutex").push("close".into());
            true
        }
    }

    fn rejection() -> RecordingRejected {
        RecordingRejected {
            message: "this session must be recorded".to_string(),
            cause: crate::ssh::recording::RecorderError::NoRecorders,
        }
    }

    /// The happy path: the policy's message reaches the client CRLF-terminated, then the reserved
    /// exit status, then the close.
    #[tokio::test]
    async fn refusal_writes_message_then_exit_status_then_close() {
        let sink = FakeRefusal::default();
        reject_session(&sink, rejection()).await;
        assert_eq!(
            sink.steps(),
            vec![
                "message:\"this session must be recorded\\r\\n\"".to_string(),
                "exit-status:254".to_string(),
                "close".to_string(),
            ],
        );
    }

    /// A client that has stopped reading must still be sent the refusal exit status and have its
    /// channel closed. The message write failing is not a reason to skip either — an operator
    /// alerting on exit 254 would otherwise never see the refusal.
    #[tokio::test]
    async fn refusal_sends_exit_status_even_when_the_message_write_fails() {
        let sink = FakeRefusal {
            message_fails: true,
            ..FakeRefusal::default()
        };
        reject_session(&sink, rejection()).await;
        assert_eq!(
            sink.steps(),
            vec![
                "message:\"this session must be recorded\\r\\n\"".to_string(),
                "exit-status:254".to_string(),
                "close".to_string(),
            ],
            "a failed message write must not short-circuit the exit status or the close",
        );
    }

    #[test]
    fn empty_shell_falls_back_to_default() {
        // Mirror resolve_user's normalization of an empty passwd shell field.
        let mut u = fake_user();
        u.shell = PathBuf::from("");
        let shell = if u.shell.as_os_str().is_empty() {
            PathBuf::from(DEFAULT_SHELL)
        } else {
            u.shell.clone()
        };
        assert_eq!(shell, PathBuf::from(DEFAULT_SHELL));
    }

    /// A client that stops reading blocks the output pump on its full window. The session cap
    /// still fires on time (Go arms the timer apart from the session I/O,
    /// ssh/tailssh/tailssh.go:1464-1472).
    #[tokio::test(start_paused = true)]
    async fn session_cap_fires_while_output_is_blocked() {
        let start = tokio::time::Instant::now();
        let ended =
            run_until_ended(std::future::pending(), None, Some(Duration::from_secs(90))).await;
        assert_eq!(ended.as_deref(), Some("Session timeout of 1m30s elapsed."));
        assert_eq!(start.elapsed(), Duration::from_secs(90));
    }

    /// The recording watcher's terminate message also ends a blocked pump; a watcher that goes
    /// away without one does not; and with no cap the pump's own end is the session's end.
    #[tokio::test(start_paused = true)]
    async fn terminate_message_ends_a_blocked_pump_and_a_silent_watcher_does_not() {
        let (tx, rx) = oneshot::channel();
        tx.send("recording lost".to_string()).unwrap();
        let ended = run_until_ended(std::future::pending(), Some(rx), None).await;
        assert_eq!(ended.as_deref(), Some("recording lost"));

        let (tx, rx) = oneshot::channel::<String>();
        drop(tx);
        let ended = run_until_ended(async { None }, Some(rx), None).await;
        assert_eq!(ended, None, "the pump ended on its own");

        let (tx, rx) = oneshot::channel::<String>();
        drop(tx);
        let blocked = run_until_ended(std::future::pending(), Some(rx), None);
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), blocked)
                .await
                .is_err(),
            "no cap and no verdict: the session runs on"
        );
    }

    /// EOF stops client input and never kills the shell. `VEOF` ends input at a line start, a line
    /// end comes first inside a line, a repeated EOF sends nothing, and data after EOF is dropped.
    #[test]
    fn stdin_eof_sends_veof_and_drops_later_data() {
        let mut stdin = StdinState::new();
        assert_eq!(stdin.on_eof(), &[VEOF], "nothing typed: one VEOF");
        assert_eq!(stdin.on_eof(), &[] as &[u8], "a repeated EOF sends nothing");
        assert!(!stdin.on_data(b"late\n"), "data after EOF is dropped");

        let mut stdin = StdinState::new();
        assert!(stdin.on_data(b"echo hi\n"));
        assert_eq!(stdin.on_eof(), &[VEOF]);

        let mut stdin = StdinState::new();
        assert!(stdin.on_data(b"echo hi"));
        assert!(stdin.on_data(b""), "an empty write keeps the line state");
        assert_eq!(
            stdin.on_eof(),
            b"\n\x04",
            "inside a line: end the line, then EOF"
        );
    }

    /// Feed `input` and then EOF to a real shell on a real pty, and return what it printed once it
    /// has exited by itself.
    async fn run_shell_to_eof(input: &[u8]) -> String {
        let (pty, pts) = pty_process::open().expect("open pty");
        let mut child = pty_process::Command::new("/bin/sh")
            .env_clear()
            .env("PATH", DEFAULT_PATH)
            .env("PS1", "$ ")
            .kill_on_drop(true)
            .spawn(pts)
            .expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("sh is running")));
        let (mut pty_read, pty_write) = pty.into_split();
        let pty_write = Arc::new(tokio::sync::Mutex::new(pty_write));

        // Read all along, so a shell that prints never blocks on a full pty.
        let output = tokio::spawn(async move {
            let mut out = Vec::new();
            let mut buf = [0u8; 1024];
            while let Ok(n) = pty_read.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            String::from_utf8_lossy(&out).into_owned()
        });

        let mut stdin = StdinState::new();
        assert!(stdin.on_data(input));
        write_pty(&pty_write, input).await.unwrap();
        let repeater = end_input(&pty_write, &child_pid, stdin.on_eof())
            .await
            .unwrap();

        let status = tokio::time::timeout(Duration::from_secs(20), child_pid.reap(&mut child))
            .await
            .expect("the shell exits on its own after end-of-file")
            .expect("wait for sh");
        assert!(status.success(), "sh exited with {status:?}");
        tokio::time::timeout(Duration::from_secs(10), repeater)
            .await
            .expect("end-of-file is not repeated once the shell is gone")
            .unwrap();
        drop(pty_write);
        tokio::time::timeout(Duration::from_secs(10), output)
            .await
            .expect("the pty closes with the shell")
            .unwrap()
    }

    /// `echo cmd | ssh host`: the shell runs the piped command, reads end-of-file from the pty and
    /// exits by itself, as it does over Go's pipes (ssh/tailssh/tailssh.go:1551-1561). Before, EOF
    /// killed the shell, so the command could be lost. A last line without a newline runs too.
    #[tokio::test]
    async fn a_shell_runs_its_input_and_exits_after_eof() {
        // The echoed input holds the unexpanded command, so "ran-42" appears only if it ran.
        for input in ["echo ran-$((40 + 2))\n", "echo ran-$((40 + 2))"] {
            let out = run_shell_to_eof(input.as_bytes()).await;
            assert!(out.contains("ran-42"), "{input:?} ran: {out:?}");
        }
    }

    /// A command that reads its input to end-of-file does not take the shell's end-of-file away:
    /// over a pipe both see it.
    #[tokio::test]
    async fn a_shell_exits_after_eof_when_a_command_read_the_first_one() {
        let out = run_shell_to_eof(b"cat; cat; echo ran-$((40 + 2))\n").await;
        assert!(out.contains("ran-42"), "both `cat`s ended: {out:?}");
        run_shell_to_eof(b"cat\n").await;
    }

    /// The shell's process group is killed before the notice is written, so a client that never
    /// reads cannot keep it alive by stalling the notice.
    #[tokio::test]
    async fn end_session_kills_the_process_group_before_the_notice() {
        use tokio::io::AsyncBufReadExt as _;

        let mut cmd = tokio::process::Command::new("/bin/sh");
        // Own process group; only the background `sleep` keeps stdout open after the parent shell
        // closes fd 1, so pipe EOF proves the background child died independently of zombie
        // reaping, and reading "ready\n" synchronizes on child startup.
        cmd.args(["-c", "(echo ready; exec sleep 1000) & exec 1>&-; wait"])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn().expect("spawn sh");
        let pgid = child.id().expect("pid") as nix::libc::pid_t;
        let stdout = child.stdout.take().expect("piped stdout");
        let mut reader = tokio::io::BufReader::new(stdout);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .expect("background child must report ready")
            .expect("read ready line");
        assert_eq!(line, "ready\n");

        struct KillGroup(nix::libc::pid_t);
        impl Drop for KillGroup {
            fn drop(&mut self) {
                let _ = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(self.0),
                    nix::sys::signal::Signal::SIGKILL,
                );
            }
        }
        let _cleanup = KillGroup(pgid);
        let mut notice_ran = false;
        let notice = async {
            // The notice runs only after the kill: the background child's pipe write end closes as
            // soon as the kernel kills it (even before reaping).
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).await.expect("read to eof");
            notice_ran = true;
        };
        tokio::time::timeout(Duration::from_secs(10), end_session(&mut child, notice))
            .await
            .expect("the kill must not wait on the notice");
        assert!(notice_ran);
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("shell must have been killed")
            .expect("wait");
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
    }

    /// Even if the PTY output pump returns `None` (EOF or read error) while the child is still
    /// running, the session deadline must remain active and kill the child.
    #[tokio::test]
    async fn supervise_session_keeps_deadline_active_after_pty_ends() {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", "exec sleep 1000"])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn().expect("spawn sh");
        let child_pid = ChildPid::new(child.id().expect("pid"));
        let (_open, closed) = oneshot::channel();
        let status = tokio::time::timeout(
            Duration::from_millis(500),
            supervise_session(
                &mut child,
                &child_pid,
                async { None },
                None,
                closed,
                Some(Duration::from_millis(50)),
                async |_msg| {},
            ),
        )
        .await
        .expect("deadline must kill child even after PTY output ended")
        .expect("wait");
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
        assert_eq!(child_pid.get(), 0);
    }

    /// Signaling/killing via `child_pid` must work while `supervise_session` is awaiting
    /// `child.wait()` (no mutex held across the wait).
    #[tokio::test]
    async fn supervise_session_allows_close_kill_during_wait() {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", "exec sleep 1000"])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn().expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let killer_pid = child_pid.clone();
        let (_open, closed) = oneshot::channel();
        let killer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let pid = killer_pid.get();
            assert_ne!(pid, 0);
            killer_pid.with_live(kill_shell_group);
        });
        let status = tokio::time::timeout(
            Duration::from_secs(2),
            supervise_session(
                &mut child,
                &child_pid,
                async { None },
                None,
                closed,
                None,
                async |_msg| {},
            ),
        )
        .await
        .expect("close kill must not deadlock on wait")
        .expect("wait");
        killer.await.expect("killer task");
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
        assert_eq!(child_pid.get(), 0);
    }

    /// A closed channel ends its shell and its recording, whatever blocks the output: a process
    /// that left the shell's group holds the PTY open, and the recorder has stopped reading.
    #[tokio::test]
    async fn a_closed_channel_ends_a_session_whose_output_is_blocked() {
        use crate::ssh::recording::tests::recorder_that_stalls;

        for dropped in [false, true] {
            let (pty, pts) = pty_process::open().expect("open pty");
            // `pty_process` starts it in a session of its own, so the shell's group is not its.
            let _holder = pty_process::Command::new("/bin/sh")
                .args(["-c", "while :; do echo line; done"])
                .kill_on_drop(true)
                .spawn(pts)
                .expect("spawn the process that holds the pty");
            let mut child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "exec sleep 1000"])
                .process_group(0)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .expect("spawn the shell");
            let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
            let (mut recording, mut recorder) = recorder_that_stalls().await;
            let (open, closed) = oneshot::channel();
            let (blocked_tx, mut blocked) = tokio::sync::watch::channel(0_usize);

            let pid = child_pid.clone();
            let session = tokio::spawn(async move {
                let (mut pty_read, _pty_write) = pty.into_split();
                let output = async {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = pty_read.read(&mut buf).await {
                        blocked_tx.send_modify(|reads| *reads += 1);
                        recording.record_output(&buf[..n]).await.unwrap();
                    }
                    None
                };
                let status =
                    supervise_session(&mut child, &pid, output, None, closed, None, async |_| {})
                        .await;
                drop(recording);
                status
            });
            tokio::time::timeout(Duration::from_secs(10), blocked.changed())
                .await
                .expect("the pty has output")
                .unwrap();
            // The output is blocked once it stops moving.
            let still = Duration::from_millis(300);
            while tokio::time::timeout(still, blocked.changed()).await.is_ok() {}
            assert_ne!(child_pid.get(), 0, "the shell runs");

            if dropped {
                drop(open);
            } else {
                open.send(()).unwrap();
            }
            tokio::time::timeout(Duration::from_secs(10), async {
                while child_pid.get() != 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the shell is reaped without waiting for its output");

            // Only timers are left from here on.
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let status = tokio::time::timeout(TERMINATION_NOTICE_TIMEOUT * 2, session)
                .await
                .expect("the drain is bounded")
                .unwrap()
                .expect("wait");
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
            assert!(start.elapsed() <= TERMINATION_NOTICE_TIMEOUT + Duration::from_secs(1));
            // The recorder never reads, and still loses its connection.
            tokio::time::timeout(TERMINATION_NOTICE_TIMEOUT * 2, async {
                while recorder.write_all(b"x").await.is_ok() {}
            })
            .await
            .expect("the recording is released");
            tokio::time::resume();
        }
    }

    /// The end of a channel reaches the output pump, by its event or by the end of its handler.
    #[tokio::test]
    async fn a_shell_handler_tells_its_pump_that_the_channel_closed() {
        use russh::keys::ssh_encoding::Decode as _;

        for event in [true, false] {
            let (pty, _pts) = pty_process::open().expect("open pty");
            let (_pty_read, pty_write) = pty.into_split();
            let (open, mut closed) = oneshot::channel();
            let mut handler = ShellHandler {
                channel_id: russh::ChannelId::decode(&mut &[0u8, 0, 0, 1][..]).unwrap(),
                pty_write: Arc::new(tokio::sync::Mutex::new(pty_write)),
                child_pid: Arc::new(ChildPid::new(0)),
                open: Some(open),
                stdin: StdinState::new(),
                eof_repeater: None,
            };
            assert_eq!(
                closed.try_recv(),
                Err(oneshot::error::TryRecvError::Empty),
                "the channel is open"
            );
            if event {
                handler.handle_event(&ChannelEvent::Close).await.unwrap();
            } else {
                drop(handler);
            }
            assert_eq!(
                closed.try_recv(),
                Err(oneshot::error::TryRecvError::Closed),
                "by its event: {event}"
            );
        }
    }

    /// The output that is ready when a channel closes still reaches the recording.
    #[tokio::test]
    async fn a_closed_channel_drains_the_output_that_is_ready() {
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "exec sleep 1000"])
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let (open, closed) = oneshot::channel::<()>();
        drop(open);
        let (pid, mut drained) = (child_pid.clone(), false);
        let output = async {
            while pid.get() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drained = true;
            None
        };
        let session = supervise_session(
            &mut child,
            &child_pid,
            output,
            None,
            closed,
            None,
            async |_| {},
        );
        tokio::time::timeout(Duration::from_secs(10), session)
            .await
            .expect("the drain ends with the output")
            .expect("wait");
        assert!(drained);
    }

    /// A signal site that holds the PID must finish before the reaper can `waitpid` the child, so
    /// a PID read for `Close`/`Signal` can never name a process the kernel has already recycled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn child_pid_is_not_reaped_while_a_signal_site_holds_it() {
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let reaper_pid = child_pid.clone();
        let (held_tx, held_rx) = oneshot::channel::<()>();
        let reaper = tokio::spawn(async move {
            held_rx.await.expect("signal site holds the pid");
            reaper_pid.reap(&mut child).await
        });
        child_pid.with_live(|pid| {
            let _ = held_tx.send(());
            // Long enough for the child to exit and the reaper to try to reap it.
            std::thread::sleep(Duration::from_millis(300));
            // Still unreaped (at worst a zombie), so this PID is still the child's.
            assert!(
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as nix::libc::pid_t), None)
                    .is_ok(),
                "the child was reaped while a signal site held its pid"
            );
        });
        let status = tokio::time::timeout(Duration::from_secs(10), reaper)
            .await
            .expect("reap must finish once the signal site releases the pid")
            .expect("reaper task")
            .expect("wait");
        assert!(status.success());
        assert_eq!(child_pid.get(), 0);
    }

    #[test]
    fn shell_handler_opts_in_to_session_duration_enforcement() {
        const { assert!(ShellHandler::ENFORCES_SESSION_DURATION) };
    }

    #[test]
    fn session_duration_accepts_positive_unlimited_and_rejects_negative() {
        assert_eq!(session_duration(None).unwrap(), None);
        assert_eq!(session_duration(Some(0)).unwrap(), None);
        assert_eq!(
            session_duration(Some(5_000_000_000)).unwrap(),
            Some(Duration::from_secs(5))
        );
        let err = session_duration(Some(-1)).expect_err("negative duration must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn session_timeout_message_matches_go_format() {
        assert_eq!(
            format_session_timeout_message(Duration::from_secs(3600)),
            "Session timeout of 1h0m0s elapsed."
        );
        assert_eq!(
            format_session_timeout_message(Duration::from_secs(90)),
            "Session timeout of 1m30s elapsed."
        );
        assert_eq!(
            format_session_timeout_message(Duration::from_millis(1500)),
            "Session timeout of 1.5s elapsed."
        );
        assert_eq!(
            format_session_timeout_message(Duration::from_millis(250)),
            "Session timeout of 250ms elapsed."
        );
    }
}

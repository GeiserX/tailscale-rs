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
//! * The login looks the user up in the local passwd database, and is refused if that fails. Every
//!   shell of the connection runs as the account that was found then. [`ShellHandler::new`] returns
//!   `Err` without one — **a shell is never spawned for an unknown user**.
//! * Privileges are dropped in the child's `pre_exec` in the exact order `setgroups` → `setgid` →
//!   `setuid` (uid **last**, because after `setuid` the process can no longer change its groups or its
//!   gid), and then checked. The groups are the user's own, read before the fork, so none of the
//!   daemon's stay. Any failure aborts the `exec`, so the shell never runs with the wrong or elevated
//!   identity. This requires the daemon to run as root. If it does not, only a session of its own user
//!   can start.
//! * The child environment is built from scratch (`HOME`/`USER`/`SHELL`/`PATH`/`TERM`) rather than
//!   inherited, so the daemon's environment (which may carry secrets) never leaks into the shell.
//! * When the matched policy rule demands **session recording**, the recorder is dialed and the
//!   cast header written *before* the shell is spawned, so a session that must be recorded but
//!   cannot be is never started. See [`recording`][crate::ssh::recording] for the transport and
//!   for Go's fail-open / fail-closed rules around it.

use std::{
    future::Future,
    process::ExitStatus,
    sync::{Arc, PoisonError},
    time::Duration,
};

use nix::sys::signal::Signal;
use pty_process::{OwnedWritePty, Size};
use russh::{ChannelId, Sig, server::Handle};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{oneshot, watch},
};

use crate::{
    Device,
    ssh::{
        ChannelContext, ChannelEvent, ChannelHandler,
        account::{Accounts, ResolvedUser},
        channel_server::Running,
        knobs,
        recording::{CastHeader, RecordingRejected, SessionRecording, TailnetDialer},
    },
};

/// Default `PATH` for the spawned login shell. The login shell itself (`-l`) will typically
/// re-derive `PATH` from system/user profiles; this is a safe minimal baseline.
const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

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

/// How long the output of a session may go on after its shell has exited: a process that it left
/// behind can hold the terminal open (Go `defaultIODrainTimeout`, `ssh/tailssh/tailssh.go:84`).
pub(super) const IO_DRAIN: Duration = Duration::from_secs(30);

/// How long a session that has to end may take after its hangup, before it is killed (Go
/// `defaultHupEscalation`, `ssh/tailssh/tailssh.go:85`).
pub(super) const HUP_ESCALATION: Duration = Duration::from_secs(5);

/// How long the output that is ready when the client leaves may take to reach the recording.
const CLOSED_DRAIN: Duration = Duration::from_millis(250);

/// The time limits of a session.
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// The policy's `sessionDuration`, if it has one.
    max_duration: Option<Duration>,
    /// See [`IO_DRAIN`].
    io_drain: Duration,
    /// See [`HUP_ESCALATION`].
    hup_escalation: Duration,
}

/// How long the termination notice, or the last frames of a session, may wait for a client that does
/// not read.
const TERMINATION_NOTICE_TIMEOUT: Duration = Duration::from_secs(30);

/// Wait until the session must end, whatever it does: the recording watcher says so, the policy's
/// `sessionDuration` is over, or the client's access is revoked. Returns the message for the client, if
/// there is one: who revokes the access tells the client itself.
///
/// This goes on for as long as the shell runs, also when the output is blocked, has ended, or has lost
/// its client. In Go, a session whose connection has ended is cancelled already, and a later end does
/// nothing (`cancelWithTermination`, `ssh/tailssh/tailssh.go:946-955`). So there such a shell has no
/// cap any more, and a recording that fails under a policy with a termination message does not end it.
/// Here both still do.
async fn mandated_end(
    terminate: Option<oneshot::Receiver<String>>,
    max_duration: Option<Duration>,
    mut running: watch::Receiver<Running>,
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
    let revoked = async {
        if running
            .wait_for(|now| *now == Running::Revoked)
            .await
            .is_err()
        {
            // Nobody is left who could revoke it.
            std::future::pending().await
        }
    };
    tokio::select! {
        biased;
        () = revoked => None,
        message = terminate => Some(message),
        message = deadline => Some(message),
    }
}

/// Send `signal` to the shell's process group.
///
/// `pty_process::Command::spawn` calls `setsid()`, so the shell's PID is its process group ID. The
/// signal also reaches the processes that the shell started in its group (Go `killGroup`,
/// `ssh/tailssh/monitor.go:584-588`).
fn signal_shell_group(pid: u32, signal: Signal) {
    let group = nix::unistd::Pid::from_raw(pid as nix::libc::pid_t);
    if let Err(e) = nix::sys::signal::killpg(group, signal)
        && e != nix::errno::Errno::ESRCH
    {
        tracing::debug!(error = %e, %signal, "ssh: failed to signal the shell's process group");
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
    async fn reap(&self, child: &mut tokio::process::Child) -> std::io::Result<ExitStatus> {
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

    /// Wait for the child to exit, and leave it unreaped, so its process group ID stays its own.
    /// This never returns once [`reap`](Self::reap) has it.
    async fn exited(&self) -> std::io::Result<ExitStatus> {
        /// `tokio` can only wait for a child by reaping it.
        const POLL: Duration = Duration::from_millis(20);
        // Before the first look, so no exit is missed.
        let mut exits = child_exits();
        loop {
            if let Some(status) = self.unreaped_status()? {
                return Ok(status);
            }
            match &mut exits {
                Some(exits) => drop(exits.recv().await),
                None => tokio::time::sleep(POLL).await,
            }
        }
    }

    /// Whether the child still runs. If this cannot be told, it does not.
    fn is_running(&self) -> bool {
        let mut live = false;
        self.with_live(|_| live = true);
        live && matches!(self.unreaped_status(), Ok(None))
    }

    /// The exit status of the child, if it has exited and is unreaped.
    fn unreaped_status(&self) -> std::io::Result<Option<ExitStatus>> {
        use std::os::unix::process::ExitStatusExt as _;

        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};

        let mut found = Ok(None);
        self.with_live(|pid| {
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
            if let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
                found = waitid(WaitId::Pid(pid), options);
            }
        });
        Ok(found?.map(|found| {
            // The encoding of `wait`: a signal in the low byte, or else an exit code above it.
            let code = || (found.exit_status().unwrap_or(0) & 0xff) << 8;
            let raw = found.terminating_signal().unwrap_or_else(code);
            ExitStatus::from_raw(raw)
        }))
    }

    #[cfg(test)]
    fn get(&self) -> u32 {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Tells when a child of this process has exited, whichever it is. `None` if this process cannot hear of
/// it: a daemon can start with the signal blocked.
fn child_exits() -> Option<tokio::signal::unix::Signal> {
    let blocked = nix::sys::signal::SigSet::thread_get_mask();
    if blocked.is_ok_and(|blocked| blocked.contains(Signal::SIGCHLD)) {
        return None;
    }
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).ok()
}

/// Why a session ends.
enum End {
    /// Its shell exited.
    Exited,
    /// It must end now. The client reads the message, if there is one.
    Mandated(Option<String>),
    /// The client is gone, or has closed the channel.
    ClientLeft,
}

/// Run a session until its shell has exited, and return how it did.
///
/// Whatever happens to the client and to the output, [`mandated_end`] can end the session until then: it
/// hangs up the shell's process group, and kills it after [`Limits::hup_escalation`]. Once the shell has
/// exited, `output` gets at most [`Limits::io_drain`] to end (Go `ssh/tailssh/tailssh.go:1606-1620`).
/// The shell is reaped only after that, so an end that comes in this time still reaches what the shell
/// left in its group. Go reaps it at once, and then has no group to signal (`ssh/tailssh/monitor.go`).
///
/// `output` must own the terminal that it reads from. Dropping it closes the terminal, once the handler
/// has let go of its half too, and the kernel then hangs the session up.
///
/// A client that leaves does no more to its session than that: no signal is sent, so what the user made
/// immune to a hangup runs on (Go `killProcessOnContextDone` and `hangupProcess`,
/// `ssh/tailssh/tailssh.go:1378-1408`, `ssh/tailssh/process_unix.go:126-159`). It gets no `notice`.
async fn supervise_session<NoticeFut>(
    mut child: tokio::process::Child,
    child_pid: &Arc<ChildPid>,
    output: impl Future<Output = Option<String>>,
    terminate: Option<oneshot::Receiver<String>>,
    mut running: watch::Receiver<Running>,
    limits: Limits,
    notice: impl FnOnce(String) -> NoticeFut,
) -> std::io::Result<ExitStatus>
where
    NoticeFut: Future<Output = ()>,
{
    let mandated = mandated_end(terminate, limits.max_duration, running.clone());
    let mut mandated = std::pin::pin!(mandated);
    // `None` once it has ended or is dropped.
    let mut output = Some(Box::pin(output));
    let mut end = {
        let work = async {
            let mut exited = std::pin::pin!(child_pid.exited());
            let reading = async {
                let message = output.as_mut()?.await;
                output = None;
                message
            };
            let mut reading = std::pin::pin!(reading);
            let message = tokio::select! {
                biased;
                message = &mut reading => {
                    if message.is_none() {
                        drop(exited.await);
                    }
                    message
                }
                _ = &mut exited => {
                    let drained = tokio::time::timeout(limits.io_drain, reading).await;
                    drained.unwrap_or_else(|_| {
                        tracing::debug!("ssh: the output did not end with its shell; closing");
                        None
                    })
                }
            };
            message.map_or(End::Exited, |message| End::Mandated(Some(message)))
        };
        tokio::select! {
            biased;
            message = &mut mandated => End::Mandated(message),
            end = work => end,
            // An error says that the handler of the channel is gone.
            _ = running.wait_for(|now| *now != Running::Yes) => End::ClientLeft,
        }
    };

    let client_left = matches!(end, End::ClientLeft);
    if client_left {
        let hung_up = async {
            if let Some(mut output) = output.take() {
                // What is ready still belongs in the recording. The client gets none of it.
                let drained = tokio::time::timeout(CLOSED_DRAIN, output.as_mut()).await;
                if let Ok(Some(message)) = drained {
                    return End::Mandated(Some(message));
                }
            }
            drop(child_pid.exited().await);
            End::Exited
        };
        end = tokio::select! {
            biased;
            message = &mut mandated => End::Mandated(message),
            end = hung_up => end,
        };
    }

    let End::Mandated(message) = end else {
        drop(output);
        return child_pid.reap(&mut child).await;
    };
    child_pid.with_live(|pid| signal_shell_group(pid, Signal::SIGHUP));
    drop(output);
    // On a task of its own. The notice can block on a client that does not read, and must not delay the
    // kill. The session ends with its shell, and what the shell leaves in its group still has its time to
    // clean up, and its kill. The shell stays unreaped until then, so its group ID cannot belong to
    // somebody else.
    let kill_at = tokio::time::Instant::now() + limits.hup_escalation;
    let left = child_pid.clone();
    let killed = tokio::spawn(async move {
        tokio::time::sleep_until(kill_at).await;
        left.with_live(|pid| signal_shell_group(pid, Signal::SIGKILL));
        left.reap(&mut child).await
    });
    let exit = async {
        tokio::select! {
            status = child_pid.exited() => status,
            status = killed => status.map_err(std::io::Error::other)?,
        }
    };
    let notice = async {
        if let Some(message) = message
            && !client_left
        {
            notice(message).await;
        }
    };
    let (status, ()) = tokio::join!(exit, notice);
    status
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

/// A turnkey [`ChannelHandler`] that runs the authorized user's login shell in a PTY.
///
/// Construct one indirectly via [`Device::listen_ssh`][crate::Device::listen_ssh]; it is not meant
/// to be created by hand.
pub struct ShellHandler {
    /// The russh channel this shell is bound to.
    channel_id: ChannelId,
    /// The owned write half of the PTY master; client input is written here, and window-resize
    /// `TIOCSWINSZ` ioctls are issued through it. Shared with `eof_repeater` once input has ended.
    /// `None` once the session ends: the terminal stays open for as long as this is.
    pty_write: Option<SharedPtyWriter>,
    /// PID of the spawned child shell while it is unreaped, shared with the output-pump task.
    /// Not a shared `Mutex<Child>`, so `Close`/`Signal` never block on an unbounded
    /// `child.wait().await`.
    child_pid: Arc<ChildPid>,
    /// Tells the output pump that the client is gone, or that the session must end.
    running: watch::Sender<Running>,
    /// Whether the client's input is still open, and where it left the shell's input line.
    stdin: StdinState,
    /// Keeps the shell's input at end-of-file once the client's input has ended. See
    /// [`end_input`].
    eof_repeater: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ShellHandler {
    fn drop(&mut self) {
        Running::end(&self.running, Running::Closed);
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
        if !child.is_running() {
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

    /// Let go of the terminal, so the output pump can close it.
    fn release_terminal(&mut self) {
        if let Some(task) = self.eof_repeater.take() {
            task.abort();
        }
        self.pty_write = None;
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

/// The signals that end a session or its programs. A daemon can have them ignored, for example under
/// `nohup`, and an exec keeps that.
const ENDING_SIGNALS: [Signal; 5] = [
    Signal::SIGHUP,
    Signal::SIGINT,
    Signal::SIGQUIT,
    Signal::SIGTERM,
    Signal::SIGPIPE,
];

/// Give this process the default actions of [`ENDING_SIGNALS`], and block no signal. It is for a
/// child between fork and exec: async-signal-safe, and the daemon keeps its own settings.
fn reset_signals() -> std::io::Result<()> {
    use nix::sys::signal::{SigHandler, SigSet, signal};

    for ending in ENDING_SIGNALS {
        // SAFETY: the default action is no function of this process, so no code can run at a time
        // when it must not.
        unsafe { signal(ending, SigHandler::SigDfl) }?;
    }
    Ok(SigSet::empty().thread_set_mask()?)
}

/// Who the session of `ctx` runs as: the account that the login was judged for. The name of the policy
/// can belong to another account by now, so it is not looked up again.
fn session_user(ctx: &ChannelContext) -> std::io::Result<&ResolvedUser> {
    let missing = || std::io::Error::other("ssh: the login has no local account");
    ctx.account.as_ref().ok_or_else(missing)
}

/// Start the login shell of `user`, the account of `name` at the login, in a terminal of its own.
async fn start_shell(
    name: &str,
    user: &ResolvedUser,
    env: impl IntoIterator<Item = (String, String)>,
) -> std::io::Result<(pty_process::Pty, tokio::process::Child)> {
    let (pty, pts) = pty_process::open().map_err(std::io::Error::other)?;

    // Before the fork, because this reads the account database, which can also block. The groups are
    // those of now. If the name is no longer the account of the login, there is no shell.
    let drop_privileges = Accounts::for_login().priv_drop(name, user).await?;

    // The child enters this directory while it is still root. `PrivDrop` goes on to the home.
    let cmd = pty_process::Command::new(&user.shell)
        .arg(LOGIN_SHELL_ARG)
        .current_dir("/")
        .env_clear()
        .envs(env);

    // SECURITY: the child becomes the user between fork and exec. If any step fails, there is no
    // exec, so the shell never runs with the daemon's identity or groups.
    //
    // SAFETY: `reset_signals` and `PrivDrop::apply` make system calls only and do not allocate, so
    // they may run in the child of a process with several threads.
    let cmd = unsafe {
        cmd.pre_exec(move || {
            reset_signals()?;
            drop_privileges.apply()
        })
    };

    let child = cmd.spawn(pts).map_err(std::io::Error::other)?;
    Ok((pty, child))
}

impl ChannelHandler for ShellHandler {
    type Error = std::io::Error;

    // This handler streams its PTY output to the policy's `recorders`, so `ChannelServer` may
    // admit a connection whose rule demands recording; see `SessionRecording` for what happens
    // when the recorders cannot be reached.
    const RECORDS_SESSION: bool = true;

    // This handler arms a per-session timer for `SshAccept::session_duration_nanos` and ends the
    // shell's process group when it elapses (Go `ssh/tailssh/tailssh.go:1464-1472`).
    const ENFORCES_SESSION_DURATION: bool = true;

    const NEEDS_LOCAL_USER: bool = true;

    async fn new(
        rt: tokio::runtime::Handle,
        channel_id: ChannelId,
        session: Handle,
        dev: Arc<Device>,
        ctx: &ChannelContext,
    ) -> Result<Self, Self::Error> {
        let accept = &ctx.accept;
        let limits = Limits {
            max_duration: session_duration(accept.session_duration_nanos)?,
            io_drain: knobs::io_drain(),
            hup_escalation: knobs::hup_escalation(),
        };
        if knobs::pty_disabled() {
            // Go fails the start of the shell with this status (`ssh/tailssh/tailssh.go:1506-1525`).
            let _ = session.exit_status_request(channel_id, 1).await;
            return Err(std::io::Error::other(
                "ssh: TS_SSH_DISABLE_PTY is set, and a shell needs a terminal",
            ));
        }
        // SECURITY: the identity comes solely from the fail-closed `auth_none` decision.
        let user = session_user(ctx)?;
        let env = build_env(user);

        // SECURITY: start the recording BEFORE the shell exists. Go does the same (the session
        // handler calls `startNewRecording` and only then `launchProcess`), and the ordering is
        // what makes a fail-closed policy mean anything: a session that must be recorded is never
        // spawned first and recorded second.
        let recording = if accept.recorders.is_empty() {
            None
        } else {
            let header = session_cast_header(ctx, user);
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

        let (pty, child) = start_shell(&accept.local_user, user, env).await?;
        let (pty_read, pty_write) = pty.into_split();
        let child_pid = Arc::new(ChildPid::new(child.id().unwrap_or(0)));

        // Pump PTY output → SSH channel data, then report the child's exit status. Runs on the
        // shared tokio runtime so it lives independently of `handle_event` calls.
        let pump_child_pid = child_pid.clone();
        let running = ctx.running.clone();
        let pump_running = running.subscribe();
        rt.spawn(async move {
            let mut recording = recording;
            // Fires with the message to show the client when the recorder upload failed and the
            // policy says terminate (Go's `TerminateSessionWithMessage`).
            let terminate = recording.as_mut().and_then(|r| r.take_terminate());
            // It owns the terminal, which is closed with it. The recording lasts as long as the shell:
            // its watcher takes the end of it for the end of the session, and then a recorder that
            // fails no longer ends the shell (Go closes it after the process has ended, too).
            let output = {
                let session = session.clone();
                let (mut pty_read, mut recording) = (pty_read, recording.as_mut());
                async move {
                    let mut buf = [0u8; 16 * 1024];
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
                }
            };
            let status = supervise_session(
                child,
                &pump_child_pid,
                output,
                terminate,
                pump_running,
                limits,
                |message| {
                    let session = session.clone();
                    async move {
                        tracing::warn!(%channel_id, message, "ssh: terminating session");
                        termination_notice(&session, channel_id, &message).await;
                    }
                },
            )
            .await;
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
            pty_write: Some(Arc::new(tokio::sync::Mutex::new(pty_write))),
            child_pid,
            running,
            stdin: StdinState::new(),
            eof_repeater: None,
        })
    }

    async fn handle_event(&mut self, event: &ChannelEvent) -> Result<(), Self::Error> {
        match event {
            ChannelEvent::Data(bytes) => {
                if let Some(pty) = &self.pty_write
                    && self.stdin.on_data(bytes)
                {
                    write_pty(pty, bytes).await?;
                } else {
                    tracing::debug!(channel_id = %self.channel_id, "ssh: data after EOF dropped");
                }
            }
            ChannelEvent::Resize { width, height } => {
                // `pty-req` initial size and later `window-change` both arrive here. Issue
                // TIOCSWINSZ via pty-process' resize (rows, cols).
                if let Some(pty) = &self.pty_write
                    && let Err(e) = pty.lock().await.resize(Size::new(*height, *width))
                {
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
                let eof = self.stdin.on_eof();
                if let Some(pty) = &self.pty_write
                    && !eof.is_empty()
                {
                    tracing::debug!(channel_id = %self.channel_id, "ssh: client input ended");
                    self.eof_repeater = Some(end_input(pty, &self.child_pid, eof).await?);
                }
            }
            ChannelEvent::Close => {
                tracing::debug!(channel_id = %self.channel_id, "ssh: closing the terminal");
                self.release_terminal();
                Running::end(&self.running, Running::Closed);
            }
        }
        Ok(())
    }

    async fn terminate(&mut self) -> Result<(), Self::Error> {
        self.release_terminal();
        Running::end(&self.running, Running::Revoked);
        Ok(())
    }
}

#[cfg(all(test, feature = "ssh"))]
mod tests {
    use std::path::PathBuf;

    use nix::unistd::{Gid, Uid};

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
    fn login_shell_uses_dash_l() {
        // The interactive path always starts a login shell with `-l`. The exec form
        // (`<shell> -c <cmd>`) is documented as unsupported because `ChannelEvent` carries no
        // exec request; see the module note in `Device::listen_ssh`.
        assert_eq!(LOGIN_SHELL_ARG, "-l");
    }

    /// Short limits, and no `sessionDuration`.
    const LIMITS: Limits = Limits {
        max_duration: None,
        io_drain: Duration::from_millis(300),
        hup_escalation: Duration::from_millis(300),
    };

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
                message: String::new(),
            },
            ssh_user: "operator".to_string(),
            remote: "100.64.0.7:52344".parse().unwrap(),
            src_node: None,
            src_login: String::new(),
            conn_id: "ssh-conn-20231114T221320-0011223344".to_string(),
            account: Some(fake_user()),
            running: watch::Sender::new(Running::Yes),
        }
    }

    /// A shell runs as the account of the login, whoever has the policy's name by now. Without an
    /// account there is no shell.
    #[tokio::test]
    async fn a_shell_runs_as_the_account_of_the_login() {
        let me = me_in("/").await;
        for name in ["root", "no-such-user-xyz"] {
            let mut ctx = ctx();
            ctx.accept.local_user = name.to_owned();
            ctx.account = Some(me.clone());
            let user = session_user(&ctx).unwrap();
            assert_eq!(user, &me, "{name}");
            let (seen, status) = login_shell_of(user, "echo uid:$(id -u).; exit 3\n").await;
            assert!(seen.contains(&format!("uid:{}.", me.uid)), "{seen}");
            assert_eq!(status.code(), Some(3));
            ctx.account = None;
            session_user(&ctx).expect_err("no account");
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

    /// A client that stops reading blocks the output pump on its full window. The session cap
    /// still fires on time (Go arms the timer apart from the session I/O,
    /// ssh/tailssh/tailssh.go:1464-1472).
    #[tokio::test(start_paused = true)]
    async fn the_session_cap_fires_on_time() {
        let start = tokio::time::Instant::now();
        let (_running, watched) = watch::channel(Running::Yes);
        let ended = mandated_end(None, Some(Duration::from_secs(90)), watched).await;
        assert_eq!(ended.as_deref(), Some("Session timeout of 1m30s elapsed."));
        assert_eq!(start.elapsed(), Duration::from_secs(90));
    }

    /// The recording watcher's message ends a session, and so does a revocation, which has none. A
    /// watcher or a server that goes away does not end it, and neither does a client that leaves.
    #[tokio::test(start_paused = true)]
    async fn a_verdict_or_a_revocation_ends_a_session_and_silence_does_not() {
        let (tx, rx) = oneshot::channel();
        tx.send("recording lost".to_string()).unwrap();
        let (running, watched) = watch::channel(Running::Yes);
        let ended = mandated_end(Some(rx), None, watched.clone()).await;
        assert_eq!(ended.as_deref(), Some("recording lost"));

        let (tx, rx) = oneshot::channel::<String>();
        drop(tx);
        let day = Duration::from_secs(24 * 3600);
        let mut silent = std::pin::pin!(mandated_end(Some(rx), None, watched.clone()));
        tokio::time::timeout(day, &mut silent)
            .await
            .expect_err("no verdict");
        Running::end(&running, Running::Closed);
        tokio::time::timeout(day, &mut silent)
            .await
            .expect_err("only the client left");
        Running::end(&running, Running::Revoked);
        assert_eq!(silent.await, None);

        let (running, watched) = watch::channel(Running::Yes);
        drop(running);
        let ended = tokio::time::timeout(day, mandated_end(None, None, watched)).await;
        ended.expect_err("nobody can revoke it");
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
        let mut child = sh_in_pty([])
            .env_clear()
            .env("PATH", DEFAULT_PATH)
            .env("PS1", "$ ")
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

    /// `/bin/sh` with the arguments `args`, for a terminal, with the signals of a session.
    fn sh_in_pty<const N: usize>(args: [&str; N]) -> pty_process::Command {
        let cmd = pty_process::Command::new("/bin/sh")
            .args(args)
            .kill_on_drop(true);
        // SAFETY: `reset_signals` is async-signal-safe.
        unsafe { cmd.pre_exec(reset_signals) }
    }

    /// `/bin/sh -c script` in a process group of its own, with the signals of a session.
    fn sh(script: &str) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", script])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        // SAFETY: `reset_signals` is async-signal-safe.
        unsafe { cmd.pre_exec(reset_signals) };
        cmd
    }

    /// Run `script` in the login shell of `user`, and return what its terminal showed and how it
    /// ended.
    async fn login_shell_of(user: &ResolvedUser, script: &str) -> (String, ExitStatus) {
        let (mut pty, mut child) = start_shell(&user.name, user, build_env(user))
            .await
            .unwrap();
        pty.write_all(script.as_bytes()).await.unwrap();
        let mut seen = Vec::new();
        let mut buf = [0u8; 1024];
        let ended = async {
            while let Ok(n @ 1..) = pty.read(&mut buf).await {
                seen.extend_from_slice(&buf[..n]);
            }
            child.wait().await.unwrap()
        };
        let status = tokio::time::timeout(Duration::from_secs(20), ended)
            .await
            .expect("the shell ends");
        (String::from_utf8_lossy(&seen).into_owned(), status)
    }

    /// This user, with a plain shell that reads no settings from the home.
    async fn me_in(home: &str) -> ResolvedUser {
        ResolvedUser {
            home: home.into(),
            shell: "/bin/sh".into(),
            ..Accounts::for_login()
                .resolve(&nix::unistd::Uid::current().to_string())
                .await
                .unwrap()
        }
    }

    /// An account whose home is missing still gets its shell, as in Go
    /// (`ssh/tailssh/incubator.go:894-899`).
    #[tokio::test]
    async fn a_shell_starts_without_a_home() {
        for (home, want) in [("/usr", "at:/usr."), ("/no-such-home", "at:/.")] {
            // The terminal echoes the line, so the line does not hold what it prints.
            let script = "echo at:$(pwd -P).; exit 3\n";
            let (seen, status) = login_shell_of(&me_in(home).await, script).await;
            assert_eq!(status.code(), Some(3), "{home}: {seen}");
            assert!(seen.contains(want), "{home}: {seen}");
        }
    }

    /// A daemon that ignores or blocks signals, for example under `nohup`, does not pass that on. The
    /// settings count for a whole process, so the test runs itself again.
    #[test]
    fn a_shell_gets_the_default_signals() {
        use nix::sys::signal::{SigHandler, SigSet, signal};

        const CHILD: &str = "TS_RS_TEST_SSH_SIGNALS_CHILD";
        let Ok(setting) = std::env::var(CHILD) else {
            for setting in ["ignored", "blocked"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "ssh::shell::tests::a_shell_gets_the_default_signals",
                        "--nocapture",
                    ])
                    .env(CHILD, setting)
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let passed = output.status.success() && stdout.contains("1 passed");
                assert!(passed, "{setting}: {stdout}\n{stderr}");
            }
            return;
        };
        // On this thread, which also starts the shell: the mask belongs to it.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        if setting == "blocked" {
            ENDING_SIGNALS
                .into_iter()
                .collect::<SigSet>()
                .thread_block()
                .unwrap();
        } else {
            for ending in ENDING_SIGNALS {
                // SAFETY: to ignore a signal runs no code.
                unsafe { signal(ending, SigHandler::SigIgn) }.unwrap();
            }
        }
        // Each `sh` sends itself one signal, and prints its name if it is still there after it. One
        // on each line, because a shell gives up a line whose program was interrupted.
        let mut script = "ulimit -c 0\n".to_owned();
        for ending in ENDING_SIGNALS {
            let name = ending.as_str().trim_start_matches("SIG");
            script += &format!("/bin/sh -c 'kill -{name} $$; echo survived:$0' {name}\n");
        }
        script += "echo ran-$((40 + 2)); exit 3\n";
        let shell = async { login_shell_of(&me_in("/").await, &script).await };
        let (seen, status) = runtime.block_on(shell);
        assert!(seen.contains("ran-42"), "{seen}");
        for ending in ENDING_SIGNALS {
            let name = ending.as_str().trim_start_matches("SIG");
            assert!(!seen.contains(&format!("survived:{name}")), "{seen}");
        }
        assert_eq!(status.code(), Some(3), "{seen}");
    }

    /// Run `script` in a shell with a terminal of its own, wait until it prints "ready", and run
    /// `end` when it has. Returns the exit status of the session.
    async fn session_of(
        script: &str,
        limits: Limits,
        notice: impl Future<Output = ()>,
        end: impl FnOnce(watch::Sender<Running>),
    ) -> ExitStatus {
        let (pty, pts) = pty_process::open().expect("open pty");
        let child = sh_in_pty(["-c", script]).spawn(pts).expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let (mut pty_read, pty_write) = pty.into_split();
        drop(pty_write);
        let (open, closed) = watch::channel(Running::Yes);
        let mut open = Some((open, end));
        let output = async move {
            let mut seen = Vec::new();
            let mut buf = [0u8; 256];
            while let Ok(n @ 1..) = pty_read.read(&mut buf).await {
                seen.extend_from_slice(&buf[..n]);
                if seen.windows(5).any(|w| w == b"ready")
                    && let Some((open, end)) = open.take()
                {
                    end(open);
                }
            }
            None
        };
        let session = supervise_session(
            child,
            &child_pid,
            output,
            None,
            closed,
            limits,
            async |_| notice.await,
        );
        tokio::time::timeout(Duration::from_secs(20), session)
            .await
            .expect("the session ends")
            .expect("wait")
    }

    /// A script that does `on_hup` when it is hung up, and runs on until then.
    fn until_hup(on_hup: &str) -> String {
        format!("trap '{on_hup}' HUP; echo ready; while :; do sleep 0.05; done")
    }

    /// A client that leaves closes the terminal, and nothing more: the shell gets a hangup from the
    /// kernel and ends by itself, or runs on if it does not want to (Go `hangupProcess`,
    /// `ssh/tailssh/process_unix.go:126-159`).
    #[tokio::test]
    async fn a_client_that_leaves_hangs_up_and_does_not_kill() {
        use std::os::unix::process::ExitStatusExt as _;

        let hung_up = session_of(&until_hup("exit 7"), LIMITS, async {}, drop).await;
        assert_eq!(hung_up.code(), Some(7), "its trap ran: {hung_up:?}");

        // Longer than every limit.
        let immune = "trap '' HUP; echo ready; sleep 1; exit 8";
        let ran_on = session_of(immune, LIMITS, async {}, drop).await;
        assert_eq!(ran_on.code(), Some(8), "it was killed: {ran_on:?}");

        let plain = session_of("echo ready; exec sleep 1000", LIMITS, async {}, drop).await;
        assert_eq!(plain.signal(), Some(nix::libc::SIGHUP));
    }

    /// A session that must end gets a hangup, and is killed when it has not ended in time, also
    /// while its client does not read the notice (Go `beginTermination`,
    /// `ssh/tailssh/monitor.go:75-87`).
    #[tokio::test]
    async fn a_session_that_must_end_is_hung_up_then_killed() {
        use std::os::unix::process::ExitStatusExt as _;

        let revoke = |open: watch::Sender<Running>| Running::end(&open, Running::Revoked);
        let hung_up = session_of(&until_hup("exit 7"), LIMITS, async {}, revoke).await;
        assert_eq!(hung_up.code(), Some(7), "its trap ran: {hung_up:?}");

        let start = std::time::Instant::now();
        let immune = "trap '' HUP; echo ready; while :; do sleep 0.05; done";
        let killed = session_of(immune, LIMITS, async {}, revoke).await;
        assert_eq!(killed.signal(), Some(nix::libc::SIGKILL));
        assert!(start.elapsed() >= LIMITS.hup_escalation, "it had its time");

        // The cap has a notice, and this one reaches the client only once the shell's process
        // group is dead: `sleep` keeps the pipe open until then.
        let (mut held, holder) = std::io::pipe().unwrap();
        let child = sh("trap '' HUP; sleep 1000 & wait; sleep 1000")
            .stdout(holder)
            .spawn()
            .expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let (_open, closed) = watch::channel(Running::Yes);
        let limits = Limits {
            max_duration: Some(Duration::from_millis(300)),
            ..LIMITS
        };
        let mut told = None;
        let session = supervise_session(
            child,
            &child_pid,
            std::future::pending(),
            None,
            closed,
            limits,
            async |message| {
                let read = move || std::io::Read::read_to_end(&mut held, &mut Vec::new());
                let dead = tokio::task::spawn_blocking(read).await.unwrap();
                assert_eq!(dead.unwrap(), 0);
                told = Some(message);
            },
        );
        let killed = tokio::time::timeout(Duration::from_secs(10), session)
            .await
            .expect("the kill does not wait for the notice")
            .expect("wait");
        assert_eq!(killed.signal(), Some(nix::libc::SIGKILL));
        assert_eq!(told.as_deref(), Some("Session timeout of 300ms elapsed."));
    }

    /// A session that must end is over as soon as its shell has exited, and does not wait for the kill.
    /// What the shell left in its process group has its time to clean up, and is killed after it.
    #[tokio::test]
    async fn a_session_that_must_end_ends_with_its_shell() {
        // The pipe is open for as long as a process of the group runs.
        let (mut held, holder) = std::io::pipe().unwrap();
        // The last word goes out half way through the time that the group has.
        let script = "(trap '' HUP; sleep 1.5; echo cleaned-up; exec sleep 1000) & \
                      trap 'exit 7' HUP; while :; do sleep 0.05; done";
        let child = sh(script).stdout(holder).spawn().expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let (_open, closed) = watch::channel(Running::Yes);
        let limits = Limits {
            max_duration: Some(Duration::from_millis(300)),
            hup_escalation: Duration::from_secs(3),
            ..LIMITS
        };
        let start = std::time::Instant::now();
        let output = std::future::pending();
        let session = supervise_session(
            child,
            &child_pid,
            output,
            None,
            closed,
            limits,
            async |_| {},
        );
        let status = session.await.expect("wait");
        assert_eq!(status.code(), Some(7), "its trap ran: {status:?}");
        assert!(start.elapsed() < limits.hup_escalation, "it did not wait");

        let read = move || {
            let mut said = String::new();
            std::io::Read::read_to_string(&mut held, &mut said).map(|_| said)
        };
        let said = tokio::task::spawn_blocking(read);
        let said = tokio::time::timeout(Duration::from_secs(10), said)
            .await
            .expect("the rest of the group is killed");
        assert_eq!(said.unwrap().unwrap(), "cleaned-up\n");
    }

    /// Every limit reaches a shell whose client left long ago, also one that ignores the hangup: the cap,
    /// a recording that fails, and a revocation. Nobody is there to read a notice.
    #[tokio::test]
    async fn a_session_that_must_end_ends_without_its_client_too() {
        use std::os::unix::process::ExitStatusExt as _;

        #[derive(Debug, Clone, Copy, PartialEq)]
        enum By {
            Cap,
            Recording,
            Revocation,
        }
        let one = async |by: By| {
            let child = sh("trap '' HUP; while :; do sleep 0.05; done").spawn();
            let child = child.expect("spawn sh");
            let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
            let (running, watched) = watch::channel(Running::Yes);
            let (verdict, terminate) = oneshot::channel();
            let left_for = Duration::from_millis(1500);
            let limits = Limits {
                max_duration: (by == By::Cap).then_some(left_for),
                ..LIMITS
            };
            let start = std::time::Instant::now();
            let session = supervise_session(
                child,
                &child_pid,
                std::future::pending(),
                Some(terminate),
                watched,
                limits,
                async |message| panic!("{by:?}: nobody reads {message:?}"),
            );
            let end = async {
                Running::end(&running, Running::Closed);
                tokio::time::sleep(left_for).await;
                assert!(child_pid.is_running(), "{by:?}: it runs on until then");
                match by {
                    By::Cap => {}
                    By::Recording => verdict.send("lost".to_owned()).unwrap(),
                    By::Revocation => Running::end(&running, Running::Revoked),
                }
            };
            let both = async { tokio::join!(session, end).0 };
            let status = tokio::time::timeout(Duration::from_secs(15), both).await;
            let status = status.unwrap_or_else(|_| panic!("{by:?}: it never ended"));
            assert_eq!(status.unwrap().signal(), Some(nix::libc::SIGKILL), "{by:?}");
            assert!(
                start.elapsed() >= left_for + LIMITS.hup_escalation,
                "{by:?}"
            );
        };
        tokio::join!(one(By::Cap), one(By::Recording), one(By::Revocation));
    }

    /// An end that comes while the output of an exited shell drains still reaches what the shell left in
    /// its process group.
    #[tokio::test]
    async fn a_session_that_must_end_while_it_drains_ends_its_group() {
        // The pipe is open for as long as a process of the group runs.
        let (held, holder) = std::io::pipe().unwrap();
        let child = sh("(trap '' HUP; exec sleep 1000) & exit 3")
            .stdout(holder)
            .spawn()
            .expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let (running, watched) = watch::channel(Running::Yes);
        let limits = Limits {
            io_drain: Duration::from_secs(60),
            ..LIMITS
        };
        let session = supervise_session(
            child,
            &child_pid,
            std::future::pending(),
            None,
            watched,
            limits,
            async |_| {},
        );
        let end = async {
            while child_pid.is_running() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Well into the drain.
            tokio::time::sleep(Duration::from_millis(300)).await;
            Running::end(&running, Running::Revoked);
        };
        let both = async { tokio::join!(session, end).0 };
        let status = tokio::time::timeout(Duration::from_secs(10), both).await;
        let status = status.expect("it does not wait for the output");
        assert_eq!(status.expect("wait").code(), Some(3), "its own status");
        let mut held = tokio::net::unix::pipe::Receiver::from_owned_fd(held.into()).unwrap();
        let mut buf = [0];
        let read = tokio::time::timeout(Duration::from_secs(10), held.read(&mut buf));
        assert_eq!(read.await.expect("the group is killed").unwrap(), 0);
    }

    /// An idle session waits for its shell without a timer, and hears of the exit at once. The clock of
    /// this test moves only when a timer is all that is left to wait for.
    #[tokio::test(start_paused = true)]
    async fn a_session_waits_for_its_shell_without_a_timer() {
        let mut child = sh("sleep 0.3; exit 3").spawn().expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let start = tokio::time::Instant::now();
        let status = child_pid.exited().await.expect("wait");
        assert_eq!(status.code(), Some(3));
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_ne!(child_pid.get(), 0, "it is not reaped");
        // It is an error if somebody else has reaped it, and not a wait for ever.
        child.wait().await.unwrap();
        child_pid.exited().await.expect_err("no such child");
    }

    /// A process that the shell left behind can hold the terminal open. The session waits for its
    /// output for a limited time (Go `ssh/tailssh/tailssh.go:1602-1618`).
    #[tokio::test]
    async fn the_output_ends_soon_after_the_shell() {
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "exit 3"])
            .spawn()
            .expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let (_open, closed) = watch::channel(Running::Yes);
        let output = std::future::pending();
        let session = supervise_session(
            child,
            &child_pid,
            output,
            None,
            closed,
            LIMITS,
            async |_| {},
        );
        let status = tokio::time::timeout(Duration::from_secs(10), session)
            .await
            .expect("the wait for output is limited")
            .expect("wait");
        assert_eq!(status.code(), Some(3), "the status of the shell");
    }

    /// Even if the PTY output pump returns `None` (EOF or read error) while the child is still
    /// running, the session deadline must remain active and end the child.
    #[tokio::test]
    async fn supervise_session_keeps_deadline_active_after_pty_ends() {
        let child = sh("exec sleep 1000").spawn().expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let (_open, closed) = watch::channel(Running::Yes);
        let status = tokio::time::timeout(
            Duration::from_secs(10),
            supervise_session(
                child,
                &child_pid,
                async { None },
                None,
                closed,
                Limits {
                    max_duration: Some(Duration::from_millis(50)),
                    ..LIMITS
                },
                async |_msg| {},
            ),
        )
        .await
        .expect("deadline must end child even after PTY output ended")
        .expect("wait");
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(nix::libc::SIGHUP));
        assert_ne!(child_pid.get(), 0, "its group still has its time");
        tokio::time::timeout(Duration::from_secs(10), async {
            while child_pid.get() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("it is reaped after that");
    }

    /// Signaling/killing via `child_pid` must work while `supervise_session` is awaiting
    /// `child.wait()` (no mutex held across the wait).
    #[tokio::test]
    async fn supervise_session_allows_close_kill_during_wait() {
        let child = sh("exec sleep 1000").spawn().expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let killer_pid = child_pid.clone();
        let (_open, closed) = watch::channel(Running::Yes);
        let killer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let pid = killer_pid.get();
            assert_ne!(pid, 0);
            killer_pid.with_live(|pid| signal_shell_group(pid, Signal::SIGKILL));
        });
        let status = tokio::time::timeout(
            Duration::from_secs(2),
            supervise_session(
                child,
                &child_pid,
                async { None },
                None,
                closed,
                LIMITS,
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

    /// The end of a channel releases the terminal and the recording, whatever blocks the output: a
    /// process that left the shell's group writes all the time, and the recorder has stopped reading.
    #[tokio::test]
    async fn a_closed_channel_releases_a_blocked_output() {
        use crate::ssh::recording::tests::recorder_that_stalls;

        for revoked in [false, true] {
            let (pty, pts) = pty_process::open().expect("open pty");
            // `pty_process` starts it in a session of its own, so the shell's group is not its.
            let mut holder = sh_in_pty(["-c", "while :; do echo line; done"])
                .spawn(pts)
                .expect("spawn the process that holds the pty");
            // It runs until the test lets go of its input.
            let child = sh("read -r _; exit 0")
                .stdin(std::process::Stdio::piped())
                .spawn();
            let mut child = child.expect("spawn the shell");
            let input = child.stdin.take();
            let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
            let (mut recording, mut recorder) = recorder_that_stalls().await;
            let (open, closed) = watch::channel(Running::Yes);
            let (blocked_tx, mut blocked) = tokio::sync::watch::channel(0_usize);

            let (mut pty_read, _) = pty.into_split();
            let output = async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = pty_read.read(&mut buf).await {
                    blocked_tx.send_modify(|reads| *reads += 1);
                    recording.record_output(&buf[..n]).await.unwrap();
                }
                None
            };
            let session = tokio::spawn(async move {
                supervise_session(
                    child,
                    &child_pid,
                    output,
                    None,
                    closed,
                    LIMITS,
                    async |_| {},
                )
                .await
            });
            tokio::time::timeout(Duration::from_secs(10), blocked.changed())
                .await
                .expect("the pty has output")
                .unwrap();
            // The output is blocked once it stops moving.
            let still = Duration::from_millis(300);
            while let Ok(moved) = tokio::time::timeout(still, blocked.changed()).await {
                moved.expect("the session goes on");
            }

            if revoked {
                Running::end(&open, Running::Revoked);
            } else {
                Running::end(&open, Running::Closed);
            }
            tokio::time::timeout(Duration::from_secs(10), holder.wait())
                .await
                .expect("the terminal is closed, which hangs up its session")
                .expect("wait");
            // This shell has no terminal, so only a session that must end stops it.
            if !revoked {
                drop(input);
            }
            let status = tokio::time::timeout(Duration::from_secs(10), session)
                .await
                .expect("the session ends with its shell")
                .unwrap()
                .expect("wait");
            assert_eq!(status.success(), !revoked, "{status:?}");
            // The recorder never reads, and still loses its connection. Only timers are left here.
            tokio::time::pause();
            tokio::time::timeout(Duration::from_secs(60), async {
                while recorder.write_all(b"x").await.is_ok() {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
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

        #[derive(Debug, Clone, Copy, PartialEq)]
        enum By {
            Close,
            Drop,
            Terminate,
        }
        for by in [By::Close, By::Drop, By::Terminate] {
            let (pty, _pts) = pty_process::open().expect("open pty");
            let (_pty_read, pty_write) = pty.into_split();
            let (running, watched) = watch::channel(Running::Yes);
            let mut handler = ShellHandler {
                channel_id: russh::ChannelId::decode(&mut &[0u8, 0, 0, 1][..]).unwrap(),
                pty_write: Some(Arc::new(tokio::sync::Mutex::new(pty_write))),
                child_pid: Arc::new(ChildPid::new(0)),
                running,
                stdin: StdinState::new(),
                eof_repeater: None,
            };
            assert_eq!(*watched.borrow(), Running::Yes);
            let terminal = Arc::downgrade(handler.pty_write.as_ref().unwrap());
            let mut kept = None;
            match by {
                By::Close => {
                    handler.handle_event(&ChannelEvent::Close).await.unwrap();
                    kept = Some(handler);
                }
                By::Drop => drop(handler),
                By::Terminate => {
                    handler.terminate().await.unwrap();
                    kept = Some(handler);
                }
            }
            let want = match by {
                By::Close | By::Drop => Running::Closed,
                By::Terminate => Running::Revoked,
            };
            assert_eq!(*watched.borrow(), want, "{by:?}");
            assert!(terminal.upgrade().is_none(), "{by:?}: it let go of it");
            drop(kept);
        }
    }

    /// The output that is ready when a channel closes still reaches the recording.
    #[tokio::test]
    async fn a_closed_channel_drains_the_output_that_is_ready() {
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn sh");
        let child_pid = Arc::new(ChildPid::new(child.id().expect("pid")));
        let (open, closed) = watch::channel(Running::Yes);
        drop(open);
        let mut drained = false;
        let output = async {
            // Not ready at the first poll, when the channel is found closed.
            tokio::time::sleep(Duration::from_millis(10)).await;
            drained = true;
            None
        };
        let session = supervise_session(
            child,
            &child_pid,
            output,
            None,
            closed,
            LIMITS,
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

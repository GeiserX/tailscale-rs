//! Programs with a time limit. A program that hangs must not stop the node with it.

use std::{
    cell::RefCell,
    env,
    ffi::{OsStr, OsString},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

/// For one program. `iptables` waits up to 5 s for its lock by itself.
pub(crate) const LIMIT: Duration = Duration::from_secs(10);

/// The text, after the name of the program, of the error for a program that is not installed.
pub(crate) const MISSING: &str = "is in no absolute directory of PATH";

/// For all programs of one change of the DNS settings together. Go allows 1 s (v1.106.8
/// `net/dns/manager_linux.go:39-44`), but it only sends messages, and here a program starts for each.
pub(crate) const DNS_LIMIT: Duration = Duration::from_secs(5);

/// For a program that has to undo a change whose time is over.
pub(crate) const UNDO_LIMIT: Duration = Duration::from_secs(1);

/// For one program after another one hung, and for all that is left to do with the one that did, in the
/// same change of the host ([`change`]). Each route takes a program of its own, so with 10 s for each a
/// change could take hours.
pub(crate) const REST_LIMIT: Duration = Duration::from_secs(5);

/// One [`change`] of the host.
struct Change {
    rest: Duration,
    /// The programs that hung, and until when each can still run.
    hung: Vec<(OsString, Instant)>,
}

thread_local! {
    static CHANGE: RefCell<Option<Change>> = const { RefCell::new(None) };
}

/// Make one change of the host with `work`, which runs its programs with [`output`] on this thread.
///
/// As long as they end in time, a change can take as long as it needs. A program that hung has only
/// `rest` for all of its other calls together, also to undo what was done. Then it does not start again,
/// and each call fails with [`ErrorKind::TimedOut`] at once. The other programs go on, because a firewall
/// that hangs must not keep the routes of an exit node out. They have at most `rest` for each call.
pub(crate) fn change<T>(rest: Duration, work: impl FnOnce() -> T) -> T {
    struct Before(Option<Change>);
    impl Drop for Before {
        fn drop(&mut self) {
            CHANGE.set(self.0.take());
        }
    }
    let hung = Vec::new();
    let _before = Before(CHANGE.replace(Some(Change { rest, hung })));
    work()
}

impl Change {
    fn limit(&self, program: &OsStr, limit: Duration) -> Duration {
        let own = self.hung.iter().find(|(name, _)| name == program);
        match own {
            Some((_, end)) => limit.min(end.saturating_duration_since(Instant::now())),
            None if self.hung.is_empty() => limit,
            None => limit.min(self.rest),
        }
    }

    fn hangs(&mut self, program: &OsStr) {
        if !self.hung.iter().any(|(name, _)| name == program) {
            let end = Instant::now() + self.rest;
            self.hung.push((program.to_owned(), end));
        }
    }
}

/// Whether a program hung in this [`change`]. Then a listing that failed does not say that there is
/// nothing.
#[cfg(target_os = "linux")]
pub(crate) fn hung() -> bool {
    CHANGE.with_borrow(|change| change.as_ref().is_some_and(|c| !c.hung.is_empty()))
}

/// Run `command` with `input` and return what it printed. After `limit`, kill it and fail with
/// [`ErrorKind::TimedOut`]. The program comes from an absolute directory, see [`absolute`].
///
/// A bare name keeps only its arguments, directory and environment. Any other option of the command
/// is lost then, such as `creation_flags`, so give the full path with one.
///
/// On Windows it has no input, and what it prints is lost.
pub(crate) fn output(command: &mut Command, input: &str, limit: Duration) -> io::Result<Output> {
    let name = command.get_program().to_owned();
    let limit = CHANGE.with_borrow(|change| match change {
        Some(change) => change.limit(&name, limit),
        None => limit,
    });
    let end = Instant::now() + limit;
    let program = name.to_string_lossy();
    let late = io::Error::new(
        ErrorKind::TimedOut,
        format!("{program} did not end in time"),
    );
    if limit.is_zero() {
        return Err(late);
    }
    let printed = || match cfg!(unix) {
        true => Stdio::piped(),
        false => Stdio::null(),
    };
    let mut found;
    let command = if Path::new(command.get_program()).is_absolute() {
        command
    } else {
        found = absolute(command)?;
        &mut found
    };
    let mut child = command
        .stdin(match input {
            "" => Stdio::null(),
            _ => Stdio::piped(),
        })
        .stdout(printed())
        .stderr(printed())
        .spawn()?;
    let result = finish(&mut child, input, end);
    if !matches!(&result, Ok(Some(_))) {
        child.kill().ok();
        // Not here: a program can be in a system call that it cannot leave yet.
        thread::Builder::new().spawn(move || child.wait()).ok();
    }
    if matches!(&result, Ok(None)) {
        CHANGE.with_borrow_mut(|change| {
            if let Some(change) = change {
                change.hangs(&name);
            }
        });
    }
    result?.ok_or(late)
}

/// `command`, which has no absolute path, with the path of its program. Go does not take a program from a relative directory in
/// `PATH` either (v1.106.8 uses `os/exec`, `ErrDot`).
fn absolute(command: &Command) -> io::Result<Command> {
    let program = Path::new(command.get_program());
    let found = if program.components().count() == 1 {
        // The system looks there without a `PATH`.
        let path = env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
        let dirs = env::split_paths(&path).filter(|dir| dir.is_absolute());
        dirs.map(|dir| dir.join(program))
            .find(|file| is_program(file))
    } else {
        None
    };
    let found: PathBuf = found.ok_or_else(|| {
        let program = program.display();
        let why = format!("{program} {MISSING}");
        io::Error::new(ErrorKind::NotFound, why)
    })?;
    let mut all = Command::new(found);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::arg0(&mut all, program);
    all.args(command.get_args());
    if let Some(dir) = command.get_current_dir() {
        all.current_dir(dir);
    }
    for (key, value) in command.get_envs() {
        match value {
            Some(value) => all.env(key, value),
            None => all.env_remove(key),
        };
    }
    Ok(all)
}

fn is_program(file: &Path) -> bool {
    let Ok(meta) = file.metadata() else {
        return false;
    };
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o111 == 0 {
        return false;
    }
    meta.is_file()
}

/// The output of `child`, or `None` if it does not end before `end`.
///
/// It can leave another process behind that keeps the pipes open, as a hook of `resolvconf` does that
/// starts a service. Only the end of `child` counts, and no thread waits for the other process.
#[cfg(unix)]
fn finish(child: &mut Child, input: &str, end: Instant) -> io::Result<Option<Output>> {
    use std::{io::Write as _, os::fd::AsFd as _};

    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    /// For what a process that is still there prints after the end of the program.
    const REST: Duration = Duration::from_millis(50);

    let (mut stdin, mut stdout, mut stderr) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let fds = [
        stdin.as_ref().map(|pipe| pipe.as_fd()),
        stdout.as_ref().map(|pipe| pipe.as_fd()),
        stderr.as_ref().map(|pipe| pipe.as_fd()),
    ];
    for pipe in fds.into_iter().flatten() {
        rustix::io::ioctl_fionbio(pipe, true)?;
    }
    let mut input = input.as_bytes();
    let mut written = Ok(());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut exited = None;
    loop {
        // Before the pipes: all that the program printed is in there when it has ended.
        if exited.is_none() {
            let status = child.try_wait()?;
            exited = status.map(|status| (status, Instant::now() + REST));
        }
        while let Some(pipe) = &mut stdin {
            match pipe.write(input) {
                Ok(count) => input = &input[count..],
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    written = Err(e);
                    stdin = None;
                }
            }
            if input.is_empty() {
                stdin = None;
            }
        }
        read(&mut stdout, &mut out)?;
        read(&mut stderr, &mut err)?;
        let now = Instant::now();
        let open = stdout.is_some() || stderr.is_some();
        match exited {
            Some((status, rest)) if !open || now >= rest => {
                // A program that fails can end before it reads everything, and its own error says more.
                if status.success() {
                    written?;
                }
                return Ok(Some(Output {
                    status,
                    stdout: out,
                    stderr: err,
                }));
            }
            None if now >= end => return Ok(None),
            _ => {}
        }
        let mut fds = Vec::new();
        fds.extend(stdin.as_ref().map(|p| PollFd::new(p, PollFlags::OUT)));
        fds.extend(stdout.as_ref().map(|p| PollFd::new(p, PollFlags::IN)));
        fds.extend(stderr.as_ref().map(|p| PollFd::new(p, PollFlags::IN)));
        // The end of the program itself wakes nobody.
        let pause = Timespec {
            tv_sec: 0,
            tv_nsec: if open { 5_000_000 } else { 1_000_000 },
        };
        match poll(&mut fds, Some(&pause)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Read what is in the pipe now, and drop it at its end. Not more than a pipe can hold, because another
/// process can fill it all the time.
#[cfg(unix)]
fn read(pipe: &mut Option<impl io::Read>, all: &mut Vec<u8>) -> io::Result<()> {
    let mut part = vec![0; 1 << 16];
    for _ in 0..16 {
        let Some(from) = pipe else {
            break;
        };
        match from.read(&mut part) {
            Ok(0) => *pipe = None,
            Ok(count) => all.extend_from_slice(&part[..count]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn finish(child: &mut Child, _: &str, end: Instant) -> io::Result<Option<Output>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(Output {
                status,
                stdout: Vec::new(),
                stderr: Vec::new(),
            }));
        }
        if Instant::now() >= end {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

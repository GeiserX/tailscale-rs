//! Whether a Linux host runs a desktop (`Hostinfo.Desktop`, Go `desktop`, `hostinfo/hostinfo.go`).

use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

/// For all calls of `loginctl` together, as in Go.
const LOGIND_LIMIT: Duration = Duration::from_millis(100);

/// A desktop can start later than the node does, so an answer is final only after this time.
const SETTLE: Duration = Duration::from_secs(60);

/// What systemd gives a service for itself. `loginctl` must not report to systemd in its name (Go
/// `EnvironWithoutSystemdServiceVars`).
const SERVICE_VARS: [&str; 8] = [
    "NOTIFY_SOCKET",
    "WATCHDOG_PID",
    "WATCHDOG_USEC",
    "LISTEN_FDS",
    "LISTEN_PID",
    "LISTEN_FDNAMES",
    "INVOCATION_ID",
    "JOURNAL_STREAM",
];

struct Answer {
    desktop: Option<bool>,
    is_final: bool,
}

static ANSWER: Mutex<Answer> = Mutex::new(Answer {
    desktop: None,
    is_final: false,
});

fn answer() -> MutexGuard<'static, Answer> {
    ANSWER.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The last answer of [`probe`].
pub(super) fn known() -> Option<bool> {
    answer().desktop
}

/// Look for a desktop. This starts programs, so call it where a thread may block.
pub(super) fn probe() {
    static FIRST: LazyLock<Instant> = LazyLock::new(Instant::now);
    let first = *FIRST;
    if answer().is_final {
        return;
    }
    let end = Instant::now() + LOGIND_LIMIT;
    let desktop = has_session(|args| loginctl(args, end))
        || std::fs::read("/proc/net/unix")
            .is_ok_and(|sockets| has_socket(&String::from_utf8_lossy(&sockets)));
    *answer() = Answer {
        desktop: Some(desktop),
        is_final: first.elapsed() > SETTLE,
    };
}

/// Whether a session of logind has a screen (Go `systemdLogindFindDesktop`).
fn has_session(loginctl: impl Fn(&[&str]) -> Option<String>) -> bool {
    #[derive(serde::Deserialize)]
    struct Session {
        session: String,
    }

    let sessions = loginctl(&["list-sessions", "--json=short"])
        .and_then(|json| serde_json::from_str::<Vec<Session>>(&json).ok())
        .unwrap_or_default();
    sessions.iter().any(|Session { session }| {
        let kind = loginctl(&["show-session", session, "--property=Type", "--value"]);
        kind.is_some_and(|kind| {
            matches!(
                kind.trim().to_ascii_lowercase().as_str(),
                "wayland" | "x11" | "mir"
            )
        })
    })
}

/// Whether `/proc/net/unix` lists the socket of a display server.
fn has_socket(sockets: &str) -> bool {
    [".X11-unix", "/wayland-", "mir_socket", "gamescope-"]
        .iter()
        .any(|name| sockets.contains(name))
}

/// What `loginctl` prints, if it ends well before `end`.
fn loginctl(args: &[&str], end: Instant) -> Option<String> {
    let mut command = Command::new(find_program("loginctl")?);
    for var in SERVICE_VARS {
        command.env_remove(var);
    }
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let status = loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(1)),
            Ok(status) => break status,
            Err(_) => break None,
        }
    };
    let Some(status) = status else {
        child.kill().ok();
        // Not here: a program can be in a system call that it cannot leave yet.
        thread::Builder::new().spawn(move || child.wait()).ok();
        return None;
    };
    let mut printed = String::new();
    child.stdout?.read_to_string(&mut printed).ok()?;
    status.success().then_some(printed)
}

/// Go takes no program from a relative directory in `PATH` either (`os/exec`, `ErrDot`).
fn find_program(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|file| Path::is_file(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A logind with `types` as its sessions, in Go's `TestSystemdLogindFindDesktop` too.
    fn logind(types: &'static [&'static str]) -> impl Fn(&[&str]) -> Option<String> {
        move |args| match args {
            ["list-sessions", "--json=short"] => {
                let sessions = (0..types.len()).map(|n| format!(r#"{{"session":"{n}","uid":1}}"#));
                Some(format!("[{}]", sessions.collect::<Vec<_>>().join(",")))
            }
            ["show-session", id, "--property=Type", "--value"] => {
                match types[id.parse::<usize>().ok()?] {
                    "fails" => None,
                    kind => Some(format!("{kind}\n")),
                }
            }
            _ => panic!("loginctl {args:?}"),
        }
    }

    #[test]
    fn a_session_with_a_screen_is_a_desktop() {
        assert!(has_session(logind(&["tty", "wayland"])));
        assert!(has_session(logind(&["X11"])));
        assert!(has_session(logind(&["fails", "mir"])));
        assert!(!has_session(logind(&["tty", "unspecified"])));
        assert!(!has_session(logind(&[])));
        assert!(!has_session(|_| None));
        assert!(!has_session(|_| Some("no JSON".into())));
    }

    #[test]
    fn the_socket_of_a_display_server_is_a_desktop() {
        let line = "0000000000000000: 00000002 00000000 00010000 0001 01 23456 ";
        for name in [
            "@/tmp/.X11-unix/X0",
            "/run/user/1000/wayland-0",
            "/run/mir_socket",
            "/run/user/1000/gamescope-0",
        ] {
            assert!(
                has_socket(&format!("{line}/run/a\n{line}{name}\n")),
                "{name}"
            );
        }
        assert!(!has_socket(&format!("{line}/run/dbus/system_bus_socket\n")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_probe_leaves_an_answer() {
        probe();
        assert!(known().is_some());
    }
}

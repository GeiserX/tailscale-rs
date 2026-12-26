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
    if Instant::now() >= end {
        return None;
    }
    run_program(&find_program("loginctl")?, args, end)
}

fn run_program(program: &Path, args: &[&str], end: Instant) -> Option<String> {
    let mut command = Command::new(program);
    for var in SERVICE_VARS {
        command.env_remove(var);
    }
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    run_program_with(end, || command.spawn().ok())
}

fn run_program_with(
    end: Instant,
    spawn: impl FnOnce() -> Option<std::process::Child>,
) -> Option<String> {
    if Instant::now() >= end {
        return None;
    }
    let mut child = spawn()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let Ok(reader) = thread::Builder::new().spawn(move || {
        let mut printed = String::new();
        let res = stdout.read_to_string(&mut printed).map(|_| printed);
        drop(tx.send(res));
    }) else {
        drop(child.kill());
        drop(thread::Builder::new().spawn(move || drop(child.wait())));
        return None;
    };
    let status = loop {
        match child.try_wait() {
            Ok(None) => {
                let Some(remaining) = end.checked_duration_since(Instant::now()) else {
                    break None;
                };
                thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Ok(status) => break status,
            Err(_) => break None,
        }
    };
    let Some(status) = status else {
        drop(child.kill());
        // Not here: a program can be in a system call that it cannot leave yet.
        // Reap the child and join the reader thread on a cleanup thread so neither leaks.
        drop(thread::Builder::new().spawn(move || {
            drop(child.wait());
            drop(reader.join());
        }));
        return None;
    };
    let remaining = end
        .checked_duration_since(Instant::now())
        .unwrap_or_default();
    let result = match rx.recv_timeout(remaining) {
        Ok(res) => {
            drop(reader.join());
            res.ok()
        }
        Err(_) => {
            // A grandchild could still hold stdout open; join the reader asynchronously.
            drop(thread::Builder::new().spawn(move || drop(reader.join())));
            None
        }
    };
    status.success().then_some(result).flatten()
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

    #[cfg(unix)]
    struct TempDir(PathBuf);

    #[cfg(unix)]
    impl TempDir {
        fn new(tag: &str) -> Self {
            use core::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "ts-rs-desktop-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write_script(&self, name: &str, body: &str) -> PathBuf {
            use std::os::unix::fs::PermissionsExt;
            let path = self.0.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        }
    }

    #[cfg(unix)]
    impl Drop for TempDir {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    #[cfg(unix)]
    #[test]
    fn large_logind_response_is_drained_before_wait() {
        let dir = TempDir::new("large");
        let payload_path = dir.0.join("sessions.json");
        let prefix = r#"[{"session":"1","pad":""#;
        let suffix = "\"}]";
        let pad_len = 524_288 - prefix.len() - suffix.len();
        let mut payload = String::with_capacity(524_288);
        payload.push_str(prefix);
        payload.extend(std::iter::repeat_n('x', pad_len));
        payload.push_str(suffix);
        assert_eq!(payload.len(), 524_288);
        std::fs::write(&payload_path, &payload).unwrap();

        let script = dir.write_script(
            "loginctl",
            &format!("#!/bin/sh\ncat '{}'\n", payload_path.display()),
        );
        let output = run_program(
            &script,
            &["list-sessions", "--json=short"],
            Instant::now() + Duration::from_secs(2),
        );
        assert_eq!(output.as_ref().map(String::len), Some(524_288));
        let sessions: Vec<serde_json::Value> = serde_json::from_str(&output.unwrap()).unwrap();
        assert_eq!(sessions[0]["session"], "1");
    }

    #[cfg(unix)]
    #[test]
    fn expired_budget_starts_no_more_commands() {
        let dir = TempDir::new("budget");
        let script = dir.write_script("loginctl", "#!/bin/sh\necho tty\n");
        let mut spawned = false;
        let out = run_program_with(Instant::now() + Duration::from_secs(2), || {
            spawned = true;
            Command::new(&script)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()
        });
        assert!(spawned, "fixture must spawn within budget");
        assert_eq!(out.as_deref(), Some("tty\n"));

        spawned = false;
        let out = run_program_with(Instant::now() - Duration::from_secs(1), || {
            spawned = true;
            Command::new(&script)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()
        });
        assert!(out.is_none());
        assert!(!spawned, "spawned loginctl after expired deadline");
    }
}

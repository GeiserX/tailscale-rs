//! The time limit for programs. Not in the unit tests: a program that starts there can hold the lock
//! files of the tests beside it for a moment.
#![cfg(unix)]

#[allow(dead_code)]
#[path = "../src/process.rs"]
mod process;

use std::{
    io::ErrorKind,
    process::Command,
    time::{Duration, Instant},
};

const LONG: Duration = Duration::from_secs(30);

fn shell(script: &str) -> Command {
    let mut command = Command::new("sh");
    command.args(["-c", script]);
    command
}

#[test]
fn a_program_can_read_and_print_more_than_a_pipe_holds() {
    let input = "0123456789abcde\n".repeat(20_000);
    let out = process::output(&mut shell("tee /dev/stderr; exit 3"), &input, LONG).unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout == input.as_bytes() && out.stderr == input.as_bytes());

    let missing = process::output(&mut Command::new("/no/such/program"), "", LONG).unwrap_err();
    assert_eq!(missing.kind(), ErrorKind::NotFound);
}

#[test]
fn a_program_that_hangs_is_killed() {
    let pid_file = std::env::temp_dir().join(format!("ts-hang-{}", std::process::id()));
    let start = Instant::now();
    // It also leaves its input alone.
    let mut hang = shell("echo $$ > \"$0\"; exec sleep 60");
    let error = process::output(
        hang.arg(&pid_file),
        &"x".repeat(200_000),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "sh did not end in time");
    assert!(start.elapsed() < LONG);

    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let pid = pid.trim();
    std::fs::remove_file(&pid_file).unwrap();
    // A process that is dead and not reaped still takes signals.
    let there = || {
        let mut kill = shell(&format!("kill -0 {pid} 2>/dev/null"));
        kill.status().unwrap().success()
    };
    while there() {
        assert!(start.elapsed() < LONG, "{pid} is still there");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A hook of `resolvconf` can start a service, which keeps the output of the hook.
#[test]
fn a_process_that_a_program_leaves_behind_does_not_count() {
    for code in [0, 3] {
        let start = Instant::now();
        let mut leaves = shell(&format!(
            "sleep 20 & echo $!; head -c 60000 /dev/zero >&2; exit {code}"
        ));
        let out = process::output(&mut leaves, "", Duration::from_secs(10)).unwrap();
        assert!(start.elapsed() < Duration::from_secs(9));
        assert_eq!(out.status.code(), Some(code));
        assert_eq!(out.stderr.len(), 60_000);
        let pid = String::from_utf8(out.stdout).unwrap();
        // It is still there.
        assert!(shell(&format!("kill {pid}")).status().unwrap().success());
    }
    // Also if that process prints all the time.
    let mut noisy = shell("(i=0; while [ $i -lt 200000 ]; do echo x; i=$((i+1)); done) & exit 0");
    let out = process::output(&mut noisy, "", Duration::from_secs(1)).unwrap();
    assert!(out.status.success());
}

/// In a process of its own, because the directory and `PATH` are those of the whole process.
#[test]
fn programs_come_only_from_absolute_directories() {
    const ASKED: &str = "TS_TEST_PROGRAM";
    if let Some(name) = std::env::var_os(ASKED) {
        let found = match process::output(&mut Command::new(name), "", LONG) {
            Ok(out) => String::from_utf8(out.stdout).unwrap(),
            Err(e) => format!("{:?}\n", e.kind()),
        };
        eprint!("found {found}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("ts-path-{}", std::process::id()));
    let absolute = dir.join("absolute");
    for (place, text) in [
        ("", "here"),
        ("relative", "relative"),
        ("absolute", "right"),
    ] {
        let file = dir.join(place).join("ts-tool");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, format!("#!/bin/sh\necho {text}\n")).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&file, mode).unwrap();
    }
    // No program, so the search goes on.
    std::fs::create_dir_all(dir.join("dir/ts-tool")).unwrap();
    std::fs::create_dir_all(dir.join("text")).unwrap();
    std::fs::write(dir.join("text/ts-tool"), "").unwrap();
    let (skipped, text) = (dir.join("dir"), dir.join("text"));
    let all = format!(
        "relative:.::{}:{}:{}",
        skipped.display(),
        text.display(),
        absolute.display()
    );
    for (path, name, expected) in [
        ("relative:.::", "ts-tool", "NotFound"),
        (&*all, "ts-tool", "right"),
        (&*all, "relative/ts-tool", "NotFound"),
        (&*all, "./ts-tool", "NotFound"),
    ] {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "programs_come_only_from_absolute_directories"])
            .arg("--nocapture")
            .current_dir(&dir)
            .env("PATH", path)
            .env(ASKED, name)
            .output()
            .unwrap();
        let printed = String::from_utf8(out.stderr).unwrap();
        assert!(
            printed.contains(&format!("found {expected}\n")),
            "{path} {name}: {printed}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Such as the flag on Windows that keeps a console window from opening.
#[test]
fn a_command_with_a_full_path_keeps_all_its_options() {
    let mut command = Command::new("/bin/sh");
    std::os::unix::process::CommandExt::arg0(&mut command, "other-name");
    let out = process::output(command.args(["-c", "echo $0"]), "", LONG).unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "other-name\n");
}

#[test]
fn nothing_starts_when_the_time_is_over() {
    let error = process::output(&mut Command::new("/no/such/program"), "", Duration::ZERO);
    assert_eq!(error.unwrap_err().kind(), ErrorKind::TimedOut);
}

/// A change with many calls that all hang ends soon. Without that, each would take its whole limit. A
/// program that works still does its part, also when the time of the other one is over.
#[test]
fn a_program_that_hung_has_a_short_time_for_the_rest() {
    let start = Instant::now();
    let hang = |limit| process::output(&mut shell("exec sleep 60"), "", limit);
    let other = |time: &str| process::output(Command::new("sleep").arg(time), "", LONG);
    let (rest, quick) = (Duration::from_secs(1), Duration::from_millis(200));
    process::change(rest, || {
        // Slow is not hung.
        for _ in 0..3 {
            let out = process::output(&mut shell("sleep 0.5"), "", LONG).unwrap();
            assert!(out.status.success());
        }
        assert!(start.elapsed() > rest, "more than the time after a hang");
        assert_eq!(hang(quick).unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(process::output(&mut shell("exit 0"), "", LONG).is_ok());
        for _ in 0..20 {
            assert_eq!(hang(LONG).unwrap_err().kind(), ErrorKind::TimedOut);
        }
        assert!(process::output(&mut shell("exit 0"), "", LONG).is_err());
        for _ in 0..3 {
            assert!(other("0.4").is_ok(), "not the one that hung");
        }
        let one = Instant::now();
        assert_eq!(other("60").unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(one.elapsed() < LONG / 2, "at most `rest` for each call");
    });
    assert!(start.elapsed() < LONG);
    // The next change starts afresh.
    process::change(rest, || {
        assert!(process::output(&mut shell("sleep 0.5"), "", LONG).is_ok());
    });
}

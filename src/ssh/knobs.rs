//! The settings of the SSH server that come from the environment, with the names and values of Go
//! (`ssh/tailssh/tailssh.go:56-95`, `ssh/tailssh/listen.go:209-246`).
//!
//! Go does not start with a value that it cannot read in three of them. A library cannot do that, so a
//! warning says what is used in its place.

use std::time::Duration;

/// How long a connection may take to log in (`TS_SSH_LOGIN_GRACE_TIME`).
pub(super) fn login_grace() -> Duration {
    login_grace_of(var("TS_SSH_LOGIN_GRACE_TIME").as_deref())
}

/// How long a connection may be idle (`TS_SSH_IDLE_TIMEOUT`). The outer `None` means that it is not
/// set, and the inner one that there is no limit.
pub(super) fn idle_timeout() -> Option<Option<Duration>> {
    idle_timeout_of(&var("TS_SSH_IDLE_TIMEOUT")?)
}

/// Whether no session may have a terminal (`TS_SSH_DISABLE_PTY`).
pub(super) fn pty_disabled() -> bool {
    var("TS_SSH_DISABLE_PTY").is_some_and(|value| pty_disabled_by(&value))
}

/// How long the output of a session may go on after its shell has exited
/// (`TS_SSH_IO_DRAIN_TIMEOUT`).
pub(super) fn io_drain() -> Duration {
    let name = "TS_SSH_IO_DRAIN_TIMEOUT";
    positive_or(name, var(name).as_deref(), super::shell::IO_DRAIN)
}

/// How long a session that is told to end may take before it is killed (`TS_SSH_HUP_ESCALATION`).
pub(super) fn hup_escalation() -> Duration {
    let name = "TS_SSH_HUP_ESCALATION";
    positive_or(name, var(name).as_deref(), super::shell::HUP_ESCALATION)
}

/// The value of a variable that is set and not empty.
fn var(name: &str) -> Option<String> {
    let value = std::env::var_os(name)?.to_string_lossy().into_owned();
    (!value.is_empty()).then_some(value)
}

fn login_grace_of(value: Option<&str>) -> Duration {
    let Some(value) = value else {
        return super::LOGIN_GRACE;
    };
    match duration_or_seconds(value) {
        Some(nanos) if nanos > 0 => Duration::from_nanos(nanos.unsigned_abs()),
        _ => {
            tracing::warn!(
                value,
                "ssh: no limit in TS_SSH_LOGIN_GRACE_TIME; using 120 s"
            );
            super::LOGIN_GRACE
        }
    }
}

fn idle_timeout_of(value: &str) -> Option<Option<Duration>> {
    let Some(nanos) = duration_or_seconds(value) else {
        tracing::warn!(
            value,
            "ssh: ignoring TS_SSH_IDLE_TIMEOUT, which is no duration"
        );
        return None;
    };
    Some((nanos > 0).then(|| Duration::from_nanos(nanos.unsigned_abs())))
}

/// Go `strconv.ParseBool`. A value that is neither counts as true: somebody wanted to forbid it.
fn pty_disabled_by(value: &str) -> bool {
    match value {
        "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
        "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
        _ => {
            tracing::warn!(
                value,
                "ssh: TS_SSH_DISABLE_PTY is no boolean; terminals are off"
            );
            true
        }
    }
}

/// Go `knobDuration` (`ssh/tailssh/tailssh.go:88-95`).
fn positive_or(name: &str, value: Option<&str>, default: Duration) -> Duration {
    let Some(value) = value else {
        return default;
    };
    match duration(value) {
        Some(nanos) if nanos > 0 => Duration::from_nanos(nanos.unsigned_abs()),
        Some(_) => default,
        None => {
            tracing::warn!(name, value, ?default, "ssh: no duration; using the default");
            default
        }
    }
}

/// Go `parseDurationOrSeconds` (`ssh/tailssh/listen.go:236-246`), in nanoseconds.
fn duration_or_seconds(value: &str) -> Option<i64> {
    match value.parse::<i64>() {
        Ok(seconds) => seconds.checked_mul(1_000_000_000),
        Err(_) => duration(value),
    }
}

/// Go `time.ParseDuration`, in nanoseconds: `90s`, `1h30m`, `1.5s`, `-1ms`, `0`.
fn duration(value: &str) -> Option<i64> {
    let (sign, mut rest) = match value.as_bytes().first()? {
        b'-' => (-1, &value[1..]),
        b'+' => (1, &value[1..]),
        _ => (1, value),
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: i128 = 0;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (number, tail) = rest.split_at(end);
        let end = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, tail) = tail.split_at(end);
        rest = tail;
        let unit: i128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if (whole.is_empty() && fraction.is_empty()) || fraction.contains('.') {
            return None;
        }
        if !whole.is_empty() {
            total = total.checked_add(whole.parse::<i128>().ok()?.checked_mul(unit)?)?;
        }
        // What is smaller than a nanosecond is cut, and 18 digits are more than that for every unit.
        let fraction = &fraction[..fraction.len().min(18)];
        if !fraction.is_empty() {
            let scale = 10_i128.pow(fraction.len() as u32);
            total = total.checked_add(fraction.parse::<i128>().ok()? * unit / scale)?;
        }
    }
    i64::try_from(total * sign).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duration_reads_as_in_go() {
        for (value, want) in [
            ("0", Some(0)),
            ("-0", Some(0)),
            ("90s", Some(90_000_000_000)),
            ("1h30m", Some(5_400_000_000_000)),
            ("+1.5s", Some(1_500_000_000)),
            (".5s", Some(500_000_000)),
            ("1.s", Some(1_000_000_000)),
            ("-250ms", Some(-250_000_000)),
            ("3µs2ns", Some(3_002)),
            ("0.33333333333333333333h", Some(1_199_999_999_999)),
            ("2562047h", Some(9_223_369_200_000_000_000)),
            ("2562048h", None),
            // The most that is counted in, with a fraction after it.
            ("170141183460469231731687303715884105727ns", None),
            ("170141183460469231731687303715884105727.5us", None),
            ("170141183460469231731687303715884105727ns0.5us", None),
            ("", None),
            ("-", None),
            ("90", None),
            (".s", None),
            ("1..5s", None),
            ("1.2.3s", None),
            ("5 s", None),
            ("s", None),
            ("1d", None),
        ] {
            assert_eq!(duration(value), want, "{value:?}");
        }
    }

    #[test]
    fn a_setting_falls_back_to_its_default() {
        let seconds = Duration::from_secs;
        for (value, want) in [
            (None, seconds(120)),
            (Some("1"), seconds(1)),
            (Some("90s"), seconds(90)),
            (Some("0"), seconds(120)),
            (Some("-5"), seconds(120)),
            (Some("soon"), seconds(120)),
        ] {
            assert_eq!(login_grace_of(value), want, "{value:?}");
        }
        for (value, want) in [
            ("300", Some(Some(seconds(300)))),
            ("5m", Some(Some(seconds(300)))),
            ("0", Some(None)),
            ("-1s", Some(None)),
            ("soon", None),
        ] {
            assert_eq!(idle_timeout_of(value), want, "{value:?}");
        }
        for (value, want) in [
            (None, seconds(5)),
            (Some("2s"), seconds(2)),
            (Some("0"), seconds(5)),
            (Some("-1s"), seconds(5)),
            // Only the two settings above take a bare number of seconds.
            (Some("2"), seconds(5)),
        ] {
            assert_eq!(positive_or("X", value, seconds(5)), want, "{value:?}");
        }
        for (value, want) in [("1", true), ("true", true), ("yes", true), ("0", false)] {
            assert_eq!(pty_disabled_by(value), want, "{value:?}");
        }
    }
}

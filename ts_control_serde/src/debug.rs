use core::time::Duration;

use serde::Deserialize;

/// Deprecated. A miscellaneous set of declarative debug config changes and imperative debug
/// commands sent from the control server to a Tailscale node. They've since been mostly
/// migrated to node attributes in [`Node::capabilities`][crate::Node::capabilities] for
/// the declarative things and control-to-node (c2n) requests for the imperative things.
/// Not much remains here; don't add more.
#[derive(Default, Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Debug {
    /// Requests that this Tailscale node sleep for the provided number of seconds.
    ///
    /// The node can (and should) limit the maximum time, such as 5 minutes. This exists as a
    /// safety measure to slow down spinning Tailscale nodes, in case we introduce a bug in the
    /// state machine.
    ///
    /// Decoded the way Go converts it (`control/controlclient/direct.go:1415`,
    /// `time.Duration(debug.SleepSeconds * float64(time.Second))`, then `sleep > 0`): zero,
    /// negative or `null` mean no sleep, and a value too large for a [`Duration`] saturates to
    /// [`Duration::MAX`] for the caller to cap. None of them rejects the whole `MapResponse`.
    #[serde(deserialize_with = "sleep_seconds")]
    pub sleep_seconds: Duration,

    /// Disables the `logtail` package in the Go client; ignored by the Rust client. Primarily
    /// used by self-hosted control planes.
    #[serde(deserialize_with = "crate::util::null_to_default")]
    pub disable_log_tail: bool,

    /// If populated, indicates that this Tailscale node's process should exit with the given
    /// return code. This is a safety measure in case a node is crash-looping or in an unsafe
    /// state and we need to remotely shut it down.
    pub exit: Option<i64>,
}

/// Go-lenient `SleepSeconds`: any number decodes, and only a positive one asks for a sleep.
fn sleep_seconds<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let secs = Option::<f64>::deserialize(d)?.unwrap_or(0.0);
    if secs.is_nan() || secs <= 0.0 {
        return Ok(Duration::ZERO);
    }
    Ok(Duration::try_from_secs_f64(secs).unwrap_or(Duration::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sleep(json: &str) -> Duration {
        serde_json::from_str::<Debug>(json).unwrap().sleep_seconds
    }

    /// Go ignores a non-positive `SleepSeconds` (`direct.go:1415`); it must not fail the decode,
    /// which would drop the whole map response.
    #[test]
    fn sleep_seconds_decodes_like_go() {
        assert_eq!(sleep(r#"{}"#), Duration::ZERO);
        assert_eq!(sleep(r#"{"SleepSeconds":null}"#), Duration::ZERO);
        assert_eq!(sleep(r#"{"SleepSeconds":0}"#), Duration::ZERO);
        assert_eq!(sleep(r#"{"SleepSeconds":-5}"#), Duration::ZERO);
        assert_eq!(
            sleep(r#"{"SleepSeconds":2.5}"#),
            Duration::from_millis(2_500)
        );
        assert_eq!(sleep(r#"{"SleepSeconds":1e300}"#), Duration::MAX);
    }
}

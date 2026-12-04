//! Control's request to slow down (capability versions 137 and 147).
//!
//! Control answers a `/machine/` request with HTTP 429, or with 503 plus a `Retry-After` header,
//! when it wants the client to wait before trying again. Go turns that response into a
//! `rateLimitError` (`control/controlclient/direct.go`), and its retry loops wait the requested
//! delay, capped at `maxRetryWindow`, instead of their own backoff (`control/controlclient/auto.go`).

use core::time::Duration;

/// The longest control can make the client wait before it retries a request, however long its
/// `Retry-After` asks for. Go `maxRetryWindow` (`control/controlclient/auto.go`).
///
/// The cap applies where the client waits ([`RateLimitError::wait`]), not where the header is
/// parsed: a parsed delay of up to an hour is kept as it is, as in Go.
pub const MAX_RETRY_WINDOW: Duration = Duration::from_secs(5 * 60);

/// The most characters of control's message that [`RateLimitError`]'s `Display` shows.
const DISPLAYED_MSG_CHARS: usize = 256;

/// Control rate-limited a request. Go `rateLimitError`.
///
/// `Display` reads like Go's `Error()`, but shows the message escaped (`\n`, `\r` and other
/// control characters as Rust escapes) and cut to its first 256 characters, because the message is
/// control's response body, up to a mebibyte, and every rate-limit warning logs it. A body cannot
/// then add lines to a log or fill it. [`msg`](Self::msg) keeps the whole trimmed body.
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[error("rate limited: {} (retry after {retry_after:?})", DisplayMsg(.msg))]
pub struct RateLimitError {
    /// The response body, with surrounding whitespace trimmed.
    pub msg: String,
    /// The delay control asked for in `Retry-After`, or a random 5 to 10 s when the header was
    /// missing, unparseable, not positive, or longer than an hour.
    pub retry_after: Duration,
}

impl RateLimitError {
    /// A rate limit with the given delay and message.
    pub fn new(retry_after: Duration, msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            retry_after,
        }
    }

    /// How long to wait before the next attempt: [`retry_after`](Self::retry_after), capped at
    /// [`MAX_RETRY_WINDOW`]. Go `waitRetryAfter`.
    pub fn wait(&self) -> Duration {
        self.retry_after.min(MAX_RETRY_WINDOW)
    }
}

/// Shows a [`RateLimitError`] message escaped and cut to [`DISPLAYED_MSG_CHARS`] characters, with
/// a note of how many bytes were cut.
struct DisplayMsg<'a>(&'a str);

impl core::fmt::Display for DisplayMsg<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let cut = self
            .0
            .char_indices()
            .nth(DISPLAYED_MSG_CHARS)
            .map_or(self.0.len(), |(at, _)| at);
        write!(f, "{}", self.0[..cut].escape_debug())?;
        if cut < self.0.len() {
            write!(f, "... ({} more bytes)", self.0.len() - cut)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message shows escaped, so it cannot start a new log line, and cut to 256 characters, so
    /// a large body does not fill the log. The error keeps the whole message.
    #[test]
    fn display_escapes_and_bounds_the_message() {
        let rle = |msg: &str| RateLimitError::new(Duration::from_secs(5), msg);
        assert_eq!(
            rle("slow down").to_string(),
            "rate limited: slow down (retry after 5s)"
        );
        assert_eq!(
            rle("").to_string(),
            "rate limited:  (retry after 5s)",
            "Go's empty-body case"
        );
        let forged = rle("slow down\nERROR fabricated\r\u{1b}[31m\u{0}");
        assert_eq!(
            forged.to_string(),
            r"rate limited: slow down\nERROR fabricated\r\u{1b}[31m\0 (retry after 5s)"
        );
        assert!(!forged.to_string().contains(['\n', '\r', '\u{1b}', '\u{0}']));
        assert_eq!(forged.msg, "slow down\nERROR fabricated\r\u{1b}[31m\u{0}");

        // Exactly the limit is shown whole; past it, in characters rather than bytes.
        let at_limit = "é".repeat(DISPLAYED_MSG_CHARS);
        assert_eq!(
            rle(&at_limit).to_string(),
            format!("rate limited: {at_limit} (retry after 5s)")
        );
        let big = "é".repeat(crate::MAX_CONTROL_RESPONSE / 2);
        let shown = rle(&big).to_string();
        assert_eq!(
            shown,
            format!(
                "rate limited: {at_limit}... ({} more bytes) (retry after 5s)",
                big.len() - at_limit.len()
            )
        );
        assert_eq!(rle(&big).msg, big);
    }
}

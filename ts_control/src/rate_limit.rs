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

/// Control rate-limited a request. Go `rateLimitError`.
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[error("rate limited: {msg} (retry after {retry_after:?})")]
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

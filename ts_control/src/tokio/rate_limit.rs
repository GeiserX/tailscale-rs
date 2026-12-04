//! Reading control's rate-limit responses, and waiting them out (capability versions 137 and 147).
//! Go: `isRateLimitedResponse` and `parseRateLimitError` in `control/controlclient/direct.go`,
//! `waitRetryAfter` in `control/controlclient/auto.go`.

use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use ts_http_util::{Response, ResponseExt};

use crate::RateLimitError;

const RETRY_AFTER: &str = "retry-after";

/// The longest `Retry-After` that is taken as given. A longer one, like a missing or unusable one,
/// becomes the random 5 to 10 s fallback, as in Go `parseRateLimitError`.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// Whether a non-200 control response is a rate limit rather than a failure for the local backoff:
/// 429 always, and 503 only when it carries a non-empty `Retry-After`. Go `isRateLimitedResponse`.
pub(crate) fn is_rate_limited_response<B>(res: &Response<B>) -> bool {
    match res.status().as_u16() {
        429 => true,
        503 => res
            .headers()
            .get(RETRY_AFTER)
            .is_some_and(|value| !value.is_empty()),
        _ => false,
    }
}

/// Read a rate-limited response into a [`RateLimitError`]: the trimmed body and the
/// `Retry-After` delay. Go `parseRateLimitError`. The body is read up to
/// [`MAX_CONTROL_RESPONSE`](crate::MAX_CONTROL_RESPONSE); a body that cannot be read leaves the
/// message empty, and the response still counts as a rate limit.
pub(crate) async fn parse_rate_limit_error<B>(res: Response<B>) -> RateLimitError
where
    Response<B>: ResponseExt,
{
    let retry_after = res
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = res
        .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
        .await
        .unwrap_or_default();
    rate_limit_error(&body, retry_after.as_deref(), SystemTime::now())
}

/// [`parse_rate_limit_error`] on a body and `Retry-After` value already read, with `now` given so
/// an HTTP-date can be tested.
fn rate_limit_error(body: &[u8], retry_after: Option<&str>, now: SystemTime) -> RateLimitError {
    RateLimitError {
        msg: String::from_utf8_lossy(body).trim().to_owned(),
        retry_after: parse_retry_after(retry_after, now),
    }
}

/// A `Retry-After` value as a delay: whole seconds, or an HTTP-date (the three forms Go
/// `http.ParseTime` takes), measured from `now`. A missing or unparseable value, or a delay that is
/// not positive or is longer than an hour, becomes a random 5 to 10 s, as in Go.
fn parse_retry_after(value: Option<&str>, now: SystemTime) -> Duration {
    let parsed = value.and_then(|value| {
        let value = value.trim();
        if let Ok(secs) = value.parse::<i64>() {
            return u64::try_from(secs).ok().map(Duration::from_secs);
        }
        let when = UNIX_EPOCH + Duration::from_secs(u64::try_from(parse_http_date(value)?).ok()?);
        when.duration_since(now).ok()
    });
    match parsed {
        Some(delay) if !delay.is_zero() && delay <= MAX_RETRY_AFTER => delay,
        _ => fallback_retry_after(),
    }
}

/// Go's fallback delay: `5*time.Second + rand.N(5*time.Second)`.
fn fallback_retry_after() -> Duration {
    use rand::RngExt as _;
    Duration::from_secs(5) + Duration::from_nanos(rand::rng().random_range(0..5_000_000_000))
}

/// An HTTP-date in any of the three forms Go `http.ParseTime` accepts, as Unix seconds:
/// IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`), RFC 850 (`Sunday, 06-Nov-94 08:49:37 GMT`) and
/// asctime (`Sun Nov  6 08:49:37 1994`). Like Go's `time.Parse`, the weekday is checked for
/// syntax only and not against the date.
fn parse_http_date(value: &str) -> Option<i64> {
    const SHORT_DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const LONG_DAYS: [&str; 7] = [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ];
    let (format, rest) = if let Some((day, rest)) = value.split_once(", ") {
        if SHORT_DAYS.contains(&day) {
            ("%d %b %Y %H:%M:%S GMT", rest)
        } else if LONG_DAYS.contains(&day) {
            ("%d-%b-%y %H:%M:%S GMT", rest)
        } else {
            return None;
        }
    } else {
        let (day, rest) = value.split_once(' ')?;
        if !SHORT_DAYS.contains(&day) {
            return None;
        }
        ("%b %e %H:%M:%S %Y", rest)
    };
    let when = chrono::NaiveDateTime::parse_from_str(rest, format).ok()?;
    Some(when.and_utc().timestamp())
}

/// Wait out a rate limit before the next attempt: [`RateLimitError::wait`], which caps the delay
/// at [`MAX_RETRY_WINDOW`](crate::MAX_RETRY_WINDOW). Go `waitRetryAfter`.
///
/// Go also returns early when its context is cancelled. Here the caller cancels by dropping the
/// future, which ends the wait at once: dropping the [`AsyncControlClient`](super::AsyncControlClient)
/// aborts its poll loop, and stopping the runtime drops its start-up.
///
/// Returns the delay it waited.
pub async fn wait_retry_after(routine: &str, rle: &RateLimitError) -> Duration {
    let wait = rle.wait();
    tracing::warn!(routine, error = %rle, ?wait, "control rate-limited the request; waiting before the next attempt");
    tokio::time::sleep(wait).await;
    wait
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body_util::Full;
    use tokio::time::Instant;

    use super::*;

    const FALLBACK_MIN: Duration = Duration::from_secs(5);
    const FALLBACK_MAX: Duration = Duration::from_secs(10);

    fn response(status: u16, retry_after: Option<&str>, body: &str) -> Response<Full<Bytes>> {
        let mut builder = Response::builder().status(status);
        if let Some(retry_after) = retry_after {
            builder = builder.header("Retry-After", retry_after);
        }
        builder
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap()
    }

    fn is_fallback(delay: Duration) -> bool {
        (FALLBACK_MIN..FALLBACK_MAX).contains(&delay)
    }

    /// Go `TestIsRateLimitedResponse`, case for case, plus a 503 whose `Retry-After` is empty
    /// (Go's `Header.Get(...) != ""`).
    #[test]
    fn is_rate_limited_response_matches_go() {
        for (name, status, retry_after, want) in [
            ("429-no-header", 429, None, true),
            ("429-with-header", 429, Some("30"), true),
            ("503-with-header", 503, Some("30"), true),
            ("503-no-header", 503, None, false),
            ("500-with-header", 500, Some("30"), false),
            ("200", 200, None, false),
            ("503-empty-header", 503, Some(""), false),
        ] {
            assert_eq!(
                is_rate_limited_response(&response(status, retry_after, "")),
                want,
                "{name}"
            );
        }
    }

    /// Go `TestParseRateLimitError`, its five cases case for case, read from a response the way
    /// the send sites read it.
    #[tokio::test]
    async fn parse_rate_limit_error_matches_go() {
        for (name, body, retry_after, want_msg, want_min, want_max) in [
            (
                "retry-after-seconds",
                "too many requests",
                Some("30"),
                "too many requests",
                Duration::from_secs(30),
                Duration::from_secs(30),
            ),
            (
                "no-retry-after-header",
                "slow down",
                None,
                "slow down",
                FALLBACK_MIN,
                FALLBACK_MAX,
            ),
            (
                "unparseable-retry-after",
                "rate limited",
                Some("not-a-number"),
                "rate limited",
                FALLBACK_MIN,
                FALLBACK_MAX,
            ),
            (
                "empty-body",
                "",
                Some("5"),
                "",
                Duration::from_secs(5),
                Duration::from_secs(5),
            ),
            (
                "body-with-whitespace",
                "  too many requests  \n",
                Some("10"),
                "too many requests",
                Duration::from_secs(10),
                Duration::from_secs(10),
            ),
        ] {
            let rle = parse_rate_limit_error(response(429, retry_after, body)).await;
            assert_eq!(rle.msg, want_msg, "{name}");
            assert!(
                (want_min..=want_max).contains(&rle.retry_after),
                "{name}: retry_after = {:?}, want {want_min:?}..={want_max:?}",
                rle.retry_after
            );
            assert!(rle.to_string().contains("rate limited"), "{name}: {rle}");
        }
    }

    /// Go `parseRateLimitError` takes an HTTP-date as the time until it, and replaces a delay that
    /// is not positive or is over an hour with the 5 to 10 s fallback. Go's test has no case for
    /// these, so they are extra here: an hour is kept and a second more is not, and each of the
    /// three `http.ParseTime` forms is read.
    #[test]
    fn retry_after_bounds_and_http_dates() {
        // 1994-11-06T08:49:37Z, the date in RFC 9110's examples.
        let date = UNIX_EPOCH + Duration::from_secs(784_111_777);
        let now = date - Duration::from_secs(90);
        for value in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            // The weekday is not checked against the date, as in Go's `time.Parse`.
            "Mon, 06 Nov 1994 08:49:37 GMT",
        ] {
            assert_eq!(
                parse_retry_after(Some(value), now),
                Duration::from_secs(90),
                "{value}"
            );
        }
        let at = |secs| parse_retry_after(Some(secs), now);
        assert_eq!(at("3600"), Duration::from_secs(3600));
        assert_eq!(at("1"), Duration::from_secs(1));
        for value in [
            "0",
            "-5",
            "3601",
            "",
            // In the past.
            "Sun, 06 Nov 1994 08:47:00 GMT",
            // More than an hour ahead.
            "Sun, 06 Nov 1994 10:49:37 GMT",
            // Not GMT.
            "Sun, 06 Nov 1994 08:49:37 +0000",
            "Funday, 06-Nov-94 08:49:37 GMT",
        ] {
            let delay = at(value);
            assert!(is_fallback(delay), "{value:?}: {delay:?}");
        }
    }

    /// Go `TestRateLimitErrorIsError`: a rate limit is an error type its callers can recover from
    /// an error value. In Rust that is the `ts_control::Error::RateLimited` variant, and a downcast
    /// from a boxed error.
    #[test]
    fn rate_limit_error_is_error() {
        let rle = RateLimitError::new(Duration::from_secs(5), "test");
        let boxed: Box<dyn core::error::Error> = Box::new(rle.clone());
        let target = boxed
            .downcast_ref::<RateLimitError>()
            .expect("downcasts to RateLimitError");
        assert_eq!(target.retry_after, Duration::from_secs(5));

        let crate::Error::RateLimited(target) = crate::Error::from(rle) else {
            panic!("a RateLimitError converts to Error::RateLimited");
        };
        assert_eq!(target.retry_after, Duration::from_secs(5));
    }

    /// Go `TestWaitRetryAfter`, case for case, on the paused clock as Go's runs in `synctest`.
    /// Go cancels the wait through its context; here the caller drops the wait, so the
    /// cancellation case aborts the task that waits, after which nothing runs.
    #[tokio::test(start_paused = true)]
    async fn wait_retry_after_matches_go() {
        let minute = Duration::from_secs(60);

        // returns_on_context_cancellation
        let start = Instant::now();
        let retried = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = tokio::spawn({
            let retried = retried.clone();
            async move {
                wait_retry_after("test", &RateLimitError::new(minute, "")).await;
                retried.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(start.elapsed(), Duration::from_secs(1));
        assert!(!retried.load(std::sync::atomic::Ordering::SeqCst));

        // returns_on_specified_retry_time
        let start = Instant::now();
        let waited = wait_retry_after("test", &RateLimitError::new(minute, "")).await;
        assert_eq!((start.elapsed(), waited), (minute, minute));

        // does_not_exceed_max_wait_time
        let start = Instant::now();
        let waited = wait_retry_after(
            "test",
            &RateLimitError::new(crate::MAX_RETRY_WINDOW + Duration::from_nanos(1), ""),
        )
        .await;
        assert_eq!(
            (start.elapsed(), waited),
            (crate::MAX_RETRY_WINDOW, crate::MAX_RETRY_WINDOW)
        );
    }
}

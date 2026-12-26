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

/// Maximum time to wait for a rate-limited response body after headers arrive so a slow or stalled
/// body cannot drop the `Retry-After` cooldown.
const RATE_LIMIT_BODY_TIMEOUT: Duration = Duration::from_secs(2);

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
    let now = SystemTime::now();
    let retry_after = res
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = tokio::time::timeout(
        RATE_LIMIT_BODY_TIMEOUT,
        res.collect_bytes_limited(crate::MAX_CONTROL_RESPONSE),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default();
    rate_limit_error(&body, retry_after.as_deref(), now)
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
/// not positive or is longer than an hour, becomes a random 5 to 10 s, as in Go. The value is not
/// trimmed, as Go's `strconv.Atoi` does not trim it.
fn parse_retry_after(value: Option<&str>, now: SystemTime) -> Duration {
    let parsed = value.and_then(|value| {
        if let Ok(secs) = value.parse::<i64>() {
            return u64::try_from(secs).ok().map(Duration::from_secs);
        }
        parse_http_date(value)?.duration_since(now).ok()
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

/// An HTTP-date as the instant it names: the first of `http.TimeFormat`
/// (`Mon, 02 Jan 2006 15:04:05 GMT`), `time.RFC850` (`Monday, 02-Jan-06 15:04:05 GMT`) and
/// `time.ANSIC` (`Mon Jan _2 15:04:05 2006`) that parses, the three forms Go `http.ParseTime`
/// tries. Control sends whole seconds in practice, and a date this does not read takes the 5 to
/// 10 s fallback, so the corners of Go's `time.Parse` (fractions, zone names other than `GMT`)
/// are not followed.
pub(crate) fn parse_http_date(value: &str) -> Option<SystemTime> {
    const FORMATS: [&str; 3] = [
        "%a, %d %b %Y %H:%M:%S GMT",
        "%A, %d-%b-%y %H:%M:%S GMT",
        "%a %b %e %H:%M:%S %Y",
    ];
    let when = FORMATS
        .iter()
        .find_map(|format| chrono::NaiveDateTime::parse_from_str(value, format).ok())?
        .and_utc();
    let secs = u64::try_from(when.timestamp()).ok()?;
    Some(UNIX_EPOCH + Duration::new(secs, when.timestamp_subsec_nanos()))
}

/// Wait out a rate limit before the next attempt: [`RateLimitError::wait`], which caps the delay
/// at [`MAX_RETRY_WINDOW`](crate::MAX_RETRY_WINDOW), or until `cancelled` completes, whichever
/// comes first. Go `waitRetryAfter`, with `cancelled` in the place of its context.
///
/// Returns `true` if the whole delay passed and `false` if the wait was cancelled, so a caller can
/// stop rather than try again. A cancellation that is ready when the delay ends wins, so a caller
/// never tries again after it was told to stop.
pub async fn wait_retry_after(
    cancelled: impl Future<Output = ()>,
    routine: &str,
    rle: &RateLimitError,
) -> bool {
    let wait = rle.wait();
    tracing::warn!(
        routine,
        retry_after = ?rle.retry_after,
        ?wait,
        "control rate-limited the request; waiting before the next attempt"
    );
    tokio::select! {
        biased;
        () = cancelled => false,
        () = tokio::time::sleep(wait) => true,
    }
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
    /// these, so they are extra here: an hour is kept and a second more is not.
    #[test]
    fn retry_after_bounds() {
        // 1994-11-06T08:49:37Z, the date in RFC 9110's examples.
        let date = UNIX_EPOCH + Duration::from_secs(784_111_777);
        let now = date - Duration::from_secs(90);
        let at = |value| parse_retry_after(Some(value), now);
        assert_eq!(at("Sun, 06 Nov 1994 08:49:37 GMT"), Duration::from_secs(90));
        assert_eq!(at("3600"), Duration::from_secs(3600));
        assert_eq!(at("+30"), Duration::from_secs(30));
        assert_eq!(at("1"), Duration::from_secs(1));
        for value in [
            "0",
            "-5",
            "3601",
            "",
            // `strconv.Atoi` does not trim.
            " 30",
            // In the past.
            "Sun, 06 Nov 1994 08:47:00 GMT",
            // More than an hour ahead.
            "Sun, 06 Nov 1994 10:49:37 GMT",
        ] {
            let delay = at(value);
            assert!(is_fallback(delay), "{value:?}: {delay:?}");
        }
    }

    /// Go `net/http` `TestParseTime`, all six `parseTimeTests` rows, in order. `None` is Go's
    /// error.
    #[test]
    fn http_dates_parse_like_go() {
        let rfc_9110_example = Some(UNIX_EPOCH + Duration::from_secs(784_111_777));
        for (value, want) in [
            ("", None),
            ("invalid", None),
            ("1994-11-06T08:49:37Z00:00", None),
            ("Sun, 06 Nov 1994 08:49:37 GMT", rfc_9110_example),
            ("Sunday, 06-Nov-94 08:49:37 GMT", rfc_9110_example),
            ("Sun Nov  6 08:49:37 1994", rfc_9110_example),
        ] {
            assert_eq!(parse_http_date(value), want, "{value:?}");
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
    /// The cancellation future stands in for Go's context.
    #[tokio::test(start_paused = true)]
    async fn wait_retry_after_matches_go() {
        let minute = Duration::from_secs(60);
        for (name, retry_after, cancel_after, want, want_full) in [
            (
                "returns_on_context_cancellation",
                minute,
                Some(Duration::from_secs(1)),
                Duration::from_secs(1),
                false,
            ),
            (
                "returns_on_specified_retry_time",
                minute,
                None,
                minute,
                true,
            ),
            (
                "does_not_exceed_max_wait_time",
                crate::MAX_RETRY_WINDOW + Duration::from_nanos(1),
                None,
                crate::MAX_RETRY_WINDOW,
                true,
            ),
        ] {
            let cancelled = async move {
                match cancel_after {
                    Some(after) => tokio::time::sleep(after).await,
                    None => core::future::pending().await,
                }
            };
            let start = Instant::now();
            let full =
                wait_retry_after(cancelled, "test", &RateLimitError::new(retry_after, "")).await;
            assert_eq!((start.elapsed(), full), (want, want_full), "{name}");
        }
    }

    /// A cancellation ready when the delay ends wins every time, so a caller told to stop never
    /// tries again. Both futures here end at the same instant.
    #[tokio::test(start_paused = true)]
    async fn cancellation_wins_when_the_delay_ends_with_it() {
        let wait = Duration::from_secs(30);
        for _ in 0..64 {
            let cancelled = tokio::time::sleep(wait);
            assert!(!wait_retry_after(cancelled, "test", &RateLimitError::new(wait, "")).await);
        }
    }
}

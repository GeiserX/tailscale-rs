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
/// not positive or is longer than an hour, becomes a random 5 to 10 s, as in Go. The value is not
/// trimmed, as Go's `strconv.Atoi` does not trim it.
fn parse_retry_after(value: Option<&str>, now: SystemTime) -> Duration {
    let parsed = value.and_then(|value| {
        if let Ok(secs) = value.parse::<i64>() {
            return u64::try_from(secs).ok().map(Duration::from_secs);
        }
        let (secs, nanos) = parse_http_date(value)?;
        let when = UNIX_EPOCH + Duration::new(u64::try_from(secs).ok()?, nanos);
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

/// An HTTP-date as Unix seconds and nanoseconds, read as Go `http.ParseTime` reads it: the first
/// of `http.TimeFormat` (`Mon, 02 Jan 2006 15:04:05 GMT`), `time.RFC850`
/// (`Monday, 02-Jan-06 15:04:05 MST`) and `time.ANSIC` (`Mon Jan _2 15:04:05 2006`) that
/// `time.Parse` accepts.
///
/// This follows `time.Parse`: day and month names match in any case, and the weekday is not
/// checked against the date; a space in the layout matches one or more spaces; `02`, `04` and `05`
/// need two digits while `15` and `_2` take one or two; a fraction may follow the seconds; a
/// two-digit year is 1969-2068; the date must exist; nothing may follow. The RFC 850 zone is any
/// name Go's `parseTimeZone` accepts, and, as in Go, it does not move the time: Go treats an
/// unknown zone as offset 0, `GMT+3` included. The one difference is that Go applies the offset of
/// its machine's own local zone when the name matches it; here every name reads as offset 0.
fn parse_http_date(value: &str) -> Option<(i64, u32)> {
    use Item::*;
    const IMF_FIXDATE: &[Item] = &[
        ShortDay,
        Lit(","),
        Space,
        Day2,
        Space,
        Month,
        Space,
        Year4,
        Space,
        Hour,
        Lit(":"),
        Min,
        Lit(":"),
        Sec,
        Space,
        Lit("GMT"),
    ];
    const RFC_850: &[Item] = &[
        LongDay,
        Lit(","),
        Space,
        Day2,
        Lit("-"),
        Month,
        Lit("-"),
        Year2,
        Space,
        Hour,
        Lit(":"),
        Min,
        Lit(":"),
        Sec,
        Space,
        Zone,
    ];
    const ANSIC: &[Item] = &[
        ShortDay,
        Space,
        Month,
        Space,
        DayUnder,
        Space,
        Hour,
        Lit(":"),
        Min,
        Lit(":"),
        Sec,
        Space,
        Year4,
    ];
    [IMF_FIXDATE, RFC_850, ANSIC]
        .into_iter()
        .find_map(|layout| parse_layout(value, layout))
}

/// One element of a Go time layout, as far as [`parse_http_date`]'s three layouts need.
#[derive(Clone, Copy)]
enum Item {
    Lit(&'static str),
    Space,
    ShortDay,
    LongDay,
    Month,
    Day2,
    DayUnder,
    Year4,
    Year2,
    Hour,
    Min,
    Sec,
    Zone,
}

fn parse_layout(mut value: &str, layout: &[Item]) -> Option<(i64, u32)> {
    use Item::*;
    const SHORT_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const LONG_DAYS: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Go `lookup`: the first name that is a case-insensitive prefix of the value.
    fn name(value: &mut &str, names: &[&str]) -> Option<usize> {
        let index = names.iter().position(|name| {
            value
                .get(..name.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(name))
        })?;
        *value = &value[names[index].len()..];
        Some(index)
    }
    // Go `getnum`: one or two digits, exactly two when `fixed`.
    fn num(value: &mut &str, fixed: bool) -> Option<u32> {
        let digits = value.bytes().take(2).take_while(u8::is_ascii_digit).count();
        if digits == 0 || (fixed && digits < 2) {
            return None;
        }
        let n = value[..digits].parse().ok()?;
        *value = &value[digits..];
        Some(n)
    }
    fn digits(value: &mut &str, len: usize) -> Option<i32> {
        let head = value.get(..len)?;
        if !head.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *value = &value[len..];
        head.parse().ok()
    }

    let (mut year, mut month, mut day) = (0, 0, 0);
    let (mut hour, mut min, mut sec, mut nanos) = (0, 0, 0, 0);
    for item in layout {
        match *item {
            Lit(lit) => value = value.strip_prefix(lit)?,
            // Go `skip`: a layout space needs at least one space and takes them all.
            Space => {
                if !value.starts_with(' ') {
                    return None;
                }
                value = value.trim_start_matches(' ');
            }
            ShortDay => drop(name(&mut value, &SHORT_DAYS)?),
            LongDay => drop(name(&mut value, &LONG_DAYS)?),
            Month => month = name(&mut value, &MONTHS)? as u32 + 1,
            Day2 => day = num(&mut value, true)?,
            DayUnder => {
                value = value.strip_prefix(' ').unwrap_or(value);
                day = num(&mut value, false)?;
            }
            Year4 => year = digits(&mut value, 4)?,
            Year2 => {
                let yy = digits(&mut value, 2)?;
                year = if yy >= 69 { 1900 + yy } else { 2000 + yy };
            }
            Hour => hour = num(&mut value, false)?,
            Min => min = num(&mut value, true)?,
            Sec => {
                sec = num(&mut value, true)?;
                // A fraction the layout does not name is still read (Go `stdSecond`).
                let bytes = value.as_bytes();
                if bytes.len() >= 2 && matches!(bytes[0], b'.' | b',') && bytes[1].is_ascii_digit()
                {
                    let n = 1 + bytes[1..].iter().take_while(|b| b.is_ascii_digit()).count();
                    let mut fraction = value[1..n].to_owned();
                    fraction.truncate(9);
                    while fraction.len() < 9 {
                        fraction.push('0');
                    }
                    nanos = fraction.parse().ok()?;
                    value = &value[n..];
                }
            }
            Zone => value = &value[go_time_zone_len(value)?..],
        }
    }
    if !value.is_empty() || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    let date = chrono::NaiveDate::from_ymd_opt(year, month, day)?;
    let when = date.and_hms_opt(hour, min, sec)?.and_utc();
    Some((when.timestamp(), nanos))
}

/// The length of the zone name at the start of `value`, if Go `time.parseTimeZone` (or the `UTC`
/// case before it in `time.Parse`) accepts one there.
fn go_time_zone_len(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    // `+hh` / `-hh` with an hour of at most 23 (Go `parseSignedOffset`).
    let signed_offset = |rest: &[u8]| -> Option<usize> {
        let (&sign, rest) = rest.split_first()?;
        if sign != b'+' && sign != b'-' {
            return None;
        }
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let hours: u64 = core::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
        (hours <= 23).then_some(1 + digits)
    };
    if value.starts_with("UTC") {
        return Some(3);
    }
    if bytes.len() < 3 {
        return None;
    }
    if value.starts_with("ChST") || value.starts_with("MeST") {
        return Some(4);
    }
    if value.starts_with("GMT") {
        return Some(3 + signed_offset(&bytes[3..]).unwrap_or(0));
    }
    if bytes[0] == b'+' || bytes[0] == b'-' {
        return signed_offset(bytes);
    }
    match bytes
        .iter()
        .take(6)
        .take_while(|b| b.is_ascii_uppercase())
        .count()
    {
        3 => Some(3),
        4 if bytes[3] == b'T' || value.starts_with("WITA") => Some(4),
        5 if bytes[4] == b'T' => Some(5),
        _ => None,
    }
}

/// Wait out a rate limit before the next attempt: [`RateLimitError::wait`], which caps the delay
/// at [`MAX_RETRY_WINDOW`](crate::MAX_RETRY_WINDOW), or until `cancelled` completes, whichever
/// comes first. Go `waitRetryAfter`, with `cancelled` in the place of its context.
///
/// Returns `true` if the whole delay passed and `false` if the wait was cancelled, so a caller can
/// stop rather than try again.
pub async fn wait_retry_after(
    cancelled: impl Future<Output = ()>,
    routine: &str,
    rle: &RateLimitError,
) -> bool {
    let wait = rle.wait();
    tracing::warn!(
        routine,
        error = %rle,
        ?wait,
        "control rate-limited the request; waiting before the next attempt"
    );
    tokio::select! {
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
        assert_eq!(
            at("Sun, 06 Nov 1994 08:49:37.25 GMT"),
            Duration::from_millis(90_250)
        );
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

    /// `parse_http_date` against Go 1.27's `http.ParseTime` on the same inputs (run with
    /// `TZ=UTC`, so no zone name is the local one). `None` is Go's error. The first six rows are
    /// Go's own `TestParseTime` cases; the other 36 cover the date language beyond them.
    #[test]
    fn http_dates_parse_as_go_parses_them() {
        const RFC_9110_EXAMPLE: Option<(i64, u32)> = Some((784_111_777, 0));
        for (value, want) in [
            // Go `net/http` `TestParseTime`, all six `parseTimeTests` rows, in order.
            ("", None),
            ("invalid", None),
            ("1994-11-06T08:49:37Z00:00", None),
            ("Sun, 06 Nov 1994 08:49:37 GMT", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 GMT", RFC_9110_EXAMPLE),
            ("Sun Nov  6 08:49:37 1994", RFC_9110_EXAMPLE),
            // Weekday syntax only, names in any case, runs of spaces, a one-digit hour.
            ("Mon, 06 Nov 1994 08:49:37 GMT", RFC_9110_EXAMPLE),
            ("sun, 06 nov 1994 08:49:37 GMT", RFC_9110_EXAMPLE),
            ("SUN, 06 NOV 1994 08:49:37 GMT", RFC_9110_EXAMPLE),
            ("Sun,   06 Nov 1994 8:49:37 GMT", RFC_9110_EXAMPLE),
            (
                "Sun, 06 Nov 1994 08:49:37.5 GMT",
                Some((784_111_777, 500_000_000)),
            ),
            ("Sun, 06 Nov 1994 08:49:37 gmt", None),
            ("Sun, 6 Nov 1994 08:49:37 GMT", None),
            ("Sun, 06 Nov 1994 08:49:37 +0000", None),
            ("Sun, 06 Nov 1994 08:49:37 UTC", None),
            ("Sun, 31 Nov 1994 08:49:37 GMT", None),
            ("Sun, 06 Nov 1994 24:49:37 GMT", None),
            ("Sun, 06 Nov 1994 08:60:37 GMT", None),
            ("Sun, 06 Nov 1994 08:49:37 GMT ", None),
            ("Sun, 06 Nov 94 08:49:37 GMT", None),
            // RFC 850: any zone name Go accepts, and it does not move the time.
            ("Sunday, 06-Nov-94 08:49:37 UTC", RFC_9110_EXAMPLE),
            ("sunday, 06-nov-94 08:49:37 PST", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 GMT+3", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 GMT-11", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 GMT+24", None),
            ("Sunday, 06-Nov-94 08:49:37 CEST", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 ABCDE", None),
            ("Sunday, 06-Nov-94 08:49:37 ABCDT", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 WITA", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 ChST", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 +03", RFC_9110_EXAMPLE),
            ("Sunday, 06-Nov-94 08:49:37 Pst", None),
            ("Sunday, 06-Nov-94 08:49:37 XY", None),
            ("Funday, 06-Nov-94 08:49:37 GMT", None),
            // Two-digit years are 1969-2068, and the date must exist.
            ("Wednesday, 01-Jan-69 00:00:00 GMT", Some((-31_536_000, 0))),
            (
                "Wednesday, 01-Jan-68 00:00:00 GMT",
                Some((3_092_601_600, 0)),
            ),
            ("Wednesday, 29-Feb-00 00:00:00 GMT", Some((951_782_400, 0))),
            ("Wednesday, 29-Feb-01 00:00:00 GMT", None),
            // asctime.
            ("Sun Nov 6 08:49:37 1994", RFC_9110_EXAMPLE),
            ("Sun Nov 06 08:49:37 1994", RFC_9110_EXAMPLE),
            ("sun nov  6 08:49:37 1994", RFC_9110_EXAMPLE),
            ("Sun Nov  6 08:49:37 1994 GMT", None),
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
}

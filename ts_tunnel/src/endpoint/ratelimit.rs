//! The handshake rate limit of an endpoint under load (wireguard-go `ratelimiter`).

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use super::source::LimitKey;

/// The time that earns one handshake message: 20 a second (wireguard-go `packetsPerSecond`,
/// `packetCost`).
const COST: Duration = Duration::from_millis(50);

/// The most time a source can save up: a burst of 5 messages (wireguard-go `packetsBurstable`,
/// `maxTokens`).
const MAX_TOKENS: Duration = COST.saturating_mul(5);

/// The shortest time between two cleanups of the table (wireguard-go's one-second ticker).
const CLEANUP: Duration = Duration::from_secs(1);

/// The same while the table is full and a new source needs a place. A cleanup looks at each entry, so
/// a full table must not cost one for each message.
const CLEANUP_WHEN_FULL: Duration = Duration::from_millis(100);

/// The most sources in the table. An entry takes less than 100 bytes, so this is under 2 MB. The
/// handshakes of this many sources at once are far more than a node can process.
const MAX_SOURCES: usize = 16384;

/// Token buckets for handshake messages, one for each source ([`LimitKey`]).
///
/// The endpoint asks only after the message proved with its `mac2` that its sender receives what we
/// send to that source. So a flood from forged sources adds no entry, and it cannot spend the
/// tokens of the source it pretends to be.
#[derive(Default)]
pub(super) struct RateLimiter {
    buckets: HashMap<LimitKey, Bucket>,
    last_cleanup: Option<Instant>,
}

struct Bucket {
    last: Instant,
    tokens: Duration,
}

impl Bucket {
    /// The tokens with those earned since the last message.
    fn tokens_at(&self, now: Instant) -> Duration {
        let earned = now.saturating_duration_since(self.last);
        self.tokens.saturating_add(earned).min(MAX_TOKENS)
    }
}

impl RateLimiter {
    /// Whether one more handshake message from `source` may be processed at `now` (wireguard-go
    /// `Ratelimiter.Allow`). A new source has to wait while the table is full, which Go does not
    /// limit.
    pub(super) fn allow(&mut self, source: LimitKey, now: Instant) -> bool {
        self.clean_up(now, CLEANUP);
        if self.buckets.len() >= MAX_SOURCES && !self.buckets.contains_key(&source) {
            self.clean_up(now, CLEANUP_WHEN_FULL);
        }
        let Some(bucket) = self.buckets.get_mut(&source) else {
            if self.buckets.len() >= MAX_SOURCES {
                return false;
            }
            let tokens = MAX_TOKENS - COST;
            self.buckets.insert(source, Bucket { last: now, tokens });
            return true;
        };
        bucket.tokens = bucket.tokens_at(now);
        bucket.last = now;
        // Strictly more than the cost, as in Go.
        let allowed = bucket.tokens > COST;
        if allowed {
            bucket.tokens -= COST;
        }
        allowed
    }

    /// Drop the sources whose bucket is full again, if the last cleanup is at least `interval` ago. A
    /// new source starts with a full bucket, so nothing is lost with them.
    ///
    /// Go does this on a ticker that runs while the table has entries, and it keeps each source for a
    /// second after its last message. Here the next message does it.
    fn clean_up(&mut self, now: Instant, interval: Duration) {
        if self
            .last_cleanup
            .is_some_and(|last| now.saturating_duration_since(last) < interval)
        {
            return;
        }
        self.last_cleanup = Some(now);
        self.buckets
            .retain(|_, bucket| bucket.tokens_at(now) < MAX_TOKENS);
    }

    /// Test seam: how many sources have a bucket.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PeerId;

    fn source(peer: u32) -> LimitKey {
        LimitKey::Peer(ts_transport::UnderlayTransportId(1), PeerId(peer))
    }

    /// Port of wireguard-go `TestRatelimiter` (`ratelimiter/ratelimiter_test.go`): the same waits
    /// and answers, for several sources that do not affect each other.
    #[test]
    fn matches_the_go_sequence() {
        let ms = Duration::from_millis;
        let mut steps = vec![(ms(0), true); 5]; // the burst
        steps.extend([
            (ms(0), false),  // after the burst
            (ms(50), true),  // tokens for one message
            (ms(0), false),  // not refilled enough
            (ms(100), true), // tokens for two messages
            (ms(0), true),   // the second one
            (ms(0), false),  // after the two
        ]);
        let mut limiter = RateLimiter::default();
        let mut now = Instant::now();
        // Go's clock moves 1 ns in each step before it asks, because the comparison is strict.
        for (i, (wait, allowed)) in steps.into_iter().enumerate() {
            now += wait + Duration::from_nanos(1);
            for peer in 0..10 {
                assert_eq!(limiter.allow(source(peer), now), allowed, "step {i}");
            }
        }
    }

    /// Over a long flood a source gets its burst and then 20 messages a second.
    #[test]
    fn a_flood_gets_the_configured_rate() {
        let mut limiter = RateLimiter::default();
        let start = Instant::now();
        let allowed = (0..10_000)
            .filter(|ms| limiter.allow(source(1), start + Duration::from_millis(*ms)))
            .count();
        assert!((195..=205).contains(&allowed), "{allowed} in 10 seconds");
    }

    /// A source leaves the table when its bucket is full again, and not before.
    #[test]
    fn sources_with_a_full_bucket_are_dropped() {
        let mut limiter = RateLimiter::default();
        let start = Instant::now();
        for peer in 0..1000 {
            assert!(limiter.allow(source(peer), start));
        }
        assert_eq!(limiter.len(), 1000);
        // Source 1 uses up its burst shortly before the next cleanup.
        let before = start + CLEANUP - COST;
        while limiter.allow(source(1), before) {}
        assert_eq!(limiter.len(), 1000, "no cleanup yet");
        // The cleanup drops the others, and source 1 keeps what it has: one token, not a burst.
        let after = start + CLEANUP;
        assert!(limiter.allow(source(1), after));
        assert!(!limiter.allow(source(1), after));
        assert_eq!(limiter.len(), 1);
    }

    /// The table does not grow past its limit. The sources in it keep their rate, and a new one gets
    /// its turn when others leave.
    #[test]
    fn the_table_is_bounded() {
        let mut limiter = RateLimiter::default();
        let start = Instant::now();
        let max = u32::try_from(MAX_SOURCES).unwrap();
        let allowed = (0..max * 2).filter(|peer| limiter.allow(source(*peer), start));
        assert_eq!(allowed.count(), MAX_SOURCES);
        assert_eq!(limiter.len(), MAX_SOURCES);
        assert!(limiter.allow(source(1), start));
        assert!(!limiter.allow(source(max), start));
        assert!(limiter.allow(source(max), start + CLEANUP * 2));
        assert_eq!(limiter.len(), 1);
    }

    /// A full table makes room for a new source as soon as buckets in it are full again, before the
    /// regular cleanup. While there are none it looks for them only once in 100 ms.
    #[test]
    fn a_full_table_makes_room_for_a_new_source() {
        let ms = Duration::from_millis;
        let mut limiter = RateLimiter::default();
        let start = Instant::now();
        let max = u32::try_from(MAX_SOURCES).unwrap();
        assert!(limiter.allow(source(0), start));
        // Half of the sources use one token, and the others two. That takes 50 and 100 ms to earn.
        for peer in 1..max {
            assert!(limiter.allow(source(peer), start + ms(60)));
            assert!(peer % 2 == 0 || limiter.allow(source(peer), start + ms(60)));
        }
        assert_eq!(limiter.len(), MAX_SOURCES);

        assert!(limiter.allow(source(max), start + ms(100)), "source 0 went");
        assert_eq!(limiter.len(), MAX_SOURCES);
        // From 110 ms on there would be room, but the last cleanup is too recent.
        for at in [110, 150, 199] {
            assert!(!limiter.allow(source(max + 1), start + ms(at)), "{at} ms");
            assert!(limiter.allow(source(1), start + ms(at)), "a known source");
        }
        assert_eq!(limiter.len(), MAX_SOURCES);
        assert!(limiter.allow(source(max + 1), start + ms(200)));
        assert_eq!(limiter.len(), 2, "source 1 and the new one");
    }
}

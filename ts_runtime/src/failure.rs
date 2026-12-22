//! How an actor publishes a failure for [`HealthTracker`](crate::health::HealthTracker) to report.

use std::time::Instant;

use chrono::{DateTime, Utc};
use tokio::sync::watch;

use crate::health::{HealthClock, SystemClock};

/// A failure as the actor that hit it publishes it. It reads as its error text.
///
/// The start time travels with it because a reader of a watch cell sees only the latest value: with
/// a recovery and a new failure between two reads, the new failure would look like the old one.
/// Go has no such gap, as its producers call the tracker directly (`health/health.go:402-469`).
#[derive(Debug, Clone)]
pub struct Failure {
    pub(crate) error: String,
    pub(crate) since_mono: Instant,
    pub(crate) since_wall: DateTime<Utc>,
}

impl std::ops::Deref for Failure {
    type Target = str;

    fn deref(&self) -> &str {
        &self.error
    }
}

/// The failure an actor is in now, `None` while healthy.
pub(crate) type FailureRx = watch::Receiver<Option<Failure>>;
/// The writing half of [`FailureRx`]. Write it with [`publish_failure`].
pub(crate) type FailureTx = watch::Sender<Option<Failure>>;

/// Publish the outcome of an attempt. A failure right after a failure keeps the start time of the
/// first one (Go `health/health.go:416-421`), and one after a success starts anew.
pub(crate) fn publish_failure(tx: &FailureTx, error: Option<String>) {
    publish_failure_at(tx, error, &SystemClock);
}

pub(crate) fn publish_failure_at(tx: &FailureTx, error: Option<String>, clock: &dyn HealthClock) {
    tx.send_modify(|current| {
        let (since_mono, since_wall) = current.as_ref().map_or_else(
            || (clock.now(), clock.wall()),
            |failure| (failure.since_mono, failure.since_wall),
        );
        *current = error.map(|error| Failure {
            error,
            since_mono,
            since_wall,
        });
    });
}

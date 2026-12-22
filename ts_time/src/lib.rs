#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub use std::time::{Duration, Instant};
use std::{
    cmp::min,
    sync::{Arc, Mutex, Weak},
};

/// A range of time between two [`Instant`]s.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TimeRange {
    start: Instant,
    end: Instant,
}

impl TimeRange {
    /// Return a time range spanning from `start` to `end` inclusive.
    ///
    /// # Panics
    ///
    /// If `start > end`.
    pub fn new(start: Instant, end: Instant) -> Self {
        assert!(start <= end);
        Self { start, end }
    }

    /// Return a time range centered on `t`, with `plus_minus` time on either side.
    ///
    /// If `t` can't add or subtract `plus_minus`, the respective end of the range is
    /// clamped to `t` instead.
    pub fn new_around(t: Instant, plus_minus: Duration) -> Self {
        Self::new(
            t.checked_sub(plus_minus).unwrap_or(t),
            t.checked_add(plus_minus).unwrap_or(t),
        )
    }

    /// The first [`Instant`] that the interval covers.
    pub fn start(&self) -> Instant {
        self.start
    }

    /// The last [`Instant`] that the interval covers.
    pub fn end(&self) -> Instant {
        self.end
    }

    /// Reports whether the time range contains `t`.
    ///
    /// A time range contains `t` if `self.start() <= t <= self.end()`.
    pub fn contains(&self, t: Instant) -> bool {
        t >= self.start && t <= self.end
    }
}

impl From<TimeRange> for Duration {
    fn from(t: TimeRange) -> Duration {
        t.end - t.start
    }
}

#[derive(Debug)]
struct FutureEvent<E> {
    when: TimeRange,
    what: E,
}

/// What a [`Scheduler`] and its [`Handle`]s share.
#[derive(Debug)]
struct Queue<E> {
    /// The events, sorted by descending start (see [`Scheduler::queue`]).
    events: Vec<Arc<FutureEvent<E>>>,
    /// The next dispatch range, kept until an event that can change it is added or removed, so that
    /// a caller which asks after every packet does not walk overlapping events each time.
    next: Option<TimeRange>,
    /// How often the range was computed.
    #[cfg(test)]
    scans: usize,
}

impl<E> Default for Queue<E> {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            next: None,
            #[cfg(test)]
            scans: 0,
        }
    }
}

impl<E> Queue<E> {
    /// An event with this start is added or removed. The next range covers exactly the events that
    /// start by its end, so a later event does not change it.
    fn changed(&mut self, start: Instant) {
        if self.next.is_some_and(|next| start <= next.end) {
            self.next = None;
        }
    }

    /// The range [`Scheduler::next_dispatch_range`] returns.
    fn next(&mut self) -> Option<TimeRange> {
        if self.next.is_none() {
            self.next = self.scan();
            #[cfg(test)]
            {
                self.scans += 1;
            }
        }
        self.next
    }

    fn scan(&self) -> Option<TimeRange> {
        let TimeRange { start, mut end } = self.events.last()?.when;
        for e in self.events.iter().rev().skip(1) {
            if e.when.start > end {
                break;
            }
            end = min(end, e.when.end);
        }
        Some(TimeRange::new(start, end))
    }
}

/// A scheduler for future events.
///
/// The scheduler does not dispatch events itself, rather it provides the facilities needed for the
/// caller to efficiently dispatch events in as few wakeups as possible.
#[derive(Debug)]
pub struct Scheduler<E> {
    // Currently scheduled timers, sorted by descending start of their time range.
    //
    // The ordering is the reverse of the intuitive one so that dispatching of events can be
    // implemented by truncating the Vec's tail.
    //
    // Invariant: each FutureEvent is referenced from a few places only: one Arc in this Vec,
    // one Weak in the Handle for the event, and a temporary upgraded Arc during the execution of
    // Handle's methods. This invariant is relied upon by SchedulerInner, which accounts for all
    // these potential references prior to unwrapping Arc::get_mut and Arc::into_inner.
    // Additional rogue references would invalidate this accounting and cause runtime panics.
    //
    // Every strong reference other than the one in this Vec exists only while this Mutex is held:
    // `dispatch` unwraps the events it takes out before unlocking, and a Handle upgrades its Weak
    // only under the lock. A Handle on another thread therefore never holds a strong reference
    // while `dispatch` unwraps.
    queue: Arc<Mutex<Queue<E>>>,
}

impl<E> Default for Scheduler<E> {
    fn default() -> Self {
        Self {
            queue: Default::default(),
        }
    }
}

impl<E> Scheduler<E> {
    /// Returns the index of the first element of events whose start time is less than or
    /// equal to `t`, or events.len() if no such element exists.
    ///
    /// `events` must be sorted by descending event start time.
    fn partition_point(events: &[Arc<FutureEvent<E>>], t: Instant) -> usize {
        events.partition_point(|e| e.when.start > t)
    }

    fn find(events: &[Arc<FutureEvent<E>>], event: &Arc<FutureEvent<E>>) -> Option<usize> {
        let idx = Scheduler::partition_point(events, event.when.start);
        for (i, other) in events[idx..].iter().enumerate() {
            if other.when.start != event.when.start {
                return None;
            }
            if Arc::ptr_eq(event, other) {
                return Some(idx + i);
            }
        }
        None
    }

    /// Schedule an event to occur at a future point in time.
    ///
    /// Returns a [`Handle`] which may be used to cancel or reschedule the event. The caller need
    /// not retain the Handle if cancellation and rescheduling are not required.
    pub fn add(&mut self, when: TimeRange, what: E) -> Handle<E> {
        let event = Arc::new(FutureEvent { when, what });
        let weak_event = Arc::downgrade(&event);
        let mut queue = self.queue.lock().unwrap();
        let idx = Scheduler::partition_point(&queue.events, when.start);
        queue.events.insert(idx, event);
        queue.changed(when.start);
        Handle {
            queue: Arc::downgrade(&self.queue),
            event: weak_event,
        }
    }

    /// Cancel all pending events, leaving the scheduler idle.
    pub fn clear(&mut self) {
        let mut queue = self.queue.lock().unwrap();
        queue.next = None;
        queue.events.clear();
    }

    /// Removes events that are due to happen at or before `now` from the scheduler's queue,
    /// returning an iterator over the removed events.
    ///
    /// All due events are removed before this returns, so cancelling one of them while iterating
    /// is a no-op. If the iterator is dropped before being fully consumed, it drops the remaining
    /// removed events.
    pub fn dispatch(&mut self, now: Instant) -> impl Iterator<Item = E> + use<E> {
        self.take_due(now, |event| Arc::into_inner(event).unwrap().what)
            .into_iter()
    }

    /// Like [`Scheduler::dispatch`], but each removed event comes with its [`EventId`].
    ///
    /// The id says which scheduling produced the event: [`Handle::refers_to`] is true only for
    /// the handle [`Scheduler::add`] returned for it, or a handle [`Handle::reschedule`] returned
    /// for that one in turn. A caller that keeps the handle of the event it currently expects can
    /// tell that event from one it has since cancelled or replaced, even when both were removed
    /// in the same call: cancelling an event this call has already removed does not stop it.
    pub fn dispatch_with_ids(
        &mut self,
        now: Instant,
    ) -> impl Iterator<Item = (EventId<E>, E)> + use<E> {
        self.take_due(now, |event| {
            let id = EventId(Arc::downgrade(&event));
            (id, Arc::into_inner(event).unwrap().what)
        })
        .into_iter()
    }

    /// Removes the events due at or before `now` and returns them in dispatch order, each
    /// unwrapped by `unwrap` while the lock is held.
    ///
    /// `unwrap` receives the queue's reference, which is the only strong reference to the event:
    /// see the invariant on `queue`. A Handle upgrades its Weak only while holding the lock,
    /// which we hold, so that Arc doesn't exist, and a Weak (the Handle's, or one `unwrap` makes)
    /// does not block `Arc::into_inner`. Thus, into_inner always succeeds. It runs before the
    /// lock is released: a Handle on another thread that upgraded after the unlock would
    /// otherwise make it fail.
    fn take_due<T>(
        &mut self,
        now: Instant,
        unwrap: impl FnMut(Arc<FutureEvent<E>>) -> T,
    ) -> Vec<T> {
        let mut queue = self.queue.lock().unwrap();
        let idx = Scheduler::partition_point(&queue.events, now);
        if idx < queue.events.len() {
            queue.next = None;
        }
        queue.events.drain(idx..).rev().map(unwrap).collect()
    }

    /// Returns the next time range in which [`Scheduler::dispatch`] should next be called to
    /// dispatch events.
    ///
    /// [`Scheduler::dispatch`] should be called at some point in the returned [`TimeRange`] to
    /// dispatch events on time.
    ///
    /// Calling `dispatch` closer to the end of the range is more efficient and results in more
    /// events being available. Calling `dispatch` before the returned range is inefficient
    /// but otherwise harmless.
    ///
    /// The returned range may lie entirely in the past, if overdue events exists. The caller is
    /// expected to call [`Scheduler::dispatch`] as soon as possible in that case.
    ///
    /// This method is intended to be used to plumb this Scheduler's event dispatch into another
    /// Scheduler.
    pub fn next_dispatch_range(&self) -> Option<TimeRange> {
        self.queue.lock().unwrap().next()
    }

    /// Returns the next time at which [`Scheduler::dispatch`] should next be called to dispatch
    /// events.
    ///
    /// This is the same as [`Scheduler::next_dispatch_range`], but only returns the [`Instant`]
    /// corresponding to the end of the feasible time range.
    ///
    /// Calling `dispatch` before the returned time is inefficient but otherwise harmless.
    ///
    /// The returned time may be in the past, if overdue events exists. The caller is
    /// expected to call [`Scheduler::dispatch`] as soon as possible in that case.
    ///
    /// This method is intended to be used to plumb this Scheduler into an external timer facility
    /// (e.g. `std::thread::sleep`, `tokio::time::sleep`), to trigger event dispatching at the
    /// appropriate time.
    pub fn next_dispatch(&self) -> Option<Instant> {
        Some(self.next_dispatch_range()?.end)
    }

    /// Assert that the scheduler's internal state is consistent.
    ///
    /// # Panics
    ///
    /// If the scheduler's internal invariants are violated.
    #[cfg(test)]
    fn assert_consistent(&self) {
        let mut queue = self.queue.lock().unwrap();
        assert!(
            queue
                .events
                .is_sorted_by(|a, b| a.when.start >= b.when.start)
        );
        assert_eq!(queue.next(), queue.scan(), "the kept range is current");
    }
}

/// The identity of one scheduled event, as [`Scheduler::dispatch_with_ids`] returns it.
///
/// It keeps the event's allocation (not its value) alive, so no event scheduled while it exists
/// can share its identity: comparing it with a [`Handle`] is exact for as long as either lives.
pub struct EventId<E>(Weak<FutureEvent<E>>);

impl<E> std::fmt::Debug for EventId<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("EventId").field(&self.0.as_ptr()).finish()
    }
}

/// A handle for a scheduled future event, allowing the holder to reschedule or cancel the event.
///
/// The handle may outlive the event it relates to. Calling methods on such a lapsed Handle is safe.
///
/// Handles that aren't needed for cancellation or rescheduling can be dropped without impacting
/// the related event.
pub struct Handle<E> {
    queue: Weak<Mutex<Queue<E>>>,
    event: Weak<FutureEvent<E>>,
}

impl<E> Handle<E> {
    /// Whether `id` identifies this handle's event, the one [`Scheduler::add`] (or
    /// [`Handle::reschedule`]) returned this handle for.
    ///
    /// It compares identities only: it takes no lock and no strong reference, and it does not say
    /// whether the event is still queued. Both sides keep the event's allocation alive, so two
    /// different events never compare equal.
    pub fn refers_to(&self, id: &EventId<E>) -> bool {
        Weak::ptr_eq(&self.event, &id.0)
    }

    /// Attempts to cancel the event.
    ///
    /// If the event hasn't yet occurred when cancel is called, it is canceled and will not be
    /// returned by [`Scheduler::dispatch`]. Cancelling an event that has already been dispatched
    /// is a no-op.
    pub fn cancel(self) {
        // An event nothing holds strongly is gone for good: return without locking, so that a
        // payload's `Drop` running under the lock (in `Scheduler::clear`) may cancel a lapsed
        // handle. The upgrade below handles an event that goes away after this check.
        if self.event.strong_count() == 0 {
            return;
        }
        let Some(queue) = self.queue.upgrade() else {
            return;
        };
        let what = {
            // Upgrade only under the lock (see the invariant on [`Scheduler::queue`]).
            let mut queue = queue.lock().unwrap();
            let Some(event) = self.event.upgrade() else {
                return;
            };
            let Some(idx) = Scheduler::find(&queue.events, &event) else {
                return;
            };
            let removed = queue.events.remove(idx);
            queue.changed(removed.when.start);
            drop(event);
            // Invariant: `removed` is now the event's only strong reference, so this succeeds.
            Arc::into_inner(removed).unwrap().what
        };
        // Dropped after unlocking: the payload's `Drop` may use this scheduler, or panic,
        // without deadlocking on or poisoning the lock.
        drop(what);
    }

    /// Attempts to reschedule the event to a new time range.
    ///
    /// Returns an updated Handle if rescheduling succeeds, or None if the event has already
    /// been dispatched.
    pub fn reschedule(self, when: TimeRange) -> Option<Handle<E>> {
        let queue = self.queue.upgrade()?;
        let mut queue = queue.lock().unwrap();
        let mut event = self.event.upgrade()?;
        drop(self.event);
        let idx = Scheduler::find(&queue.events, &event)?;
        drop(queue.events.remove(idx));
        queue.changed(event.when.start);
        // Invariant: At most 3 refs to the event exist (see doc on SchedulerInner struct).
        // We dropped the Handle's Weak and events's Arc above, leaving `event` as the sole Arc
        // for this event. Thus, get_mut always succeeds.
        Arc::get_mut(&mut event).unwrap().when = when;
        let weak = Arc::downgrade(&event);

        let idx = Scheduler::partition_point(&queue.events, when.start);
        queue.events.insert(idx, event);
        queue.changed(when.start);
        drop(queue);

        Some(Handle {
            queue: self.queue,
            event: weak,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, fmt::Debug, hash::Hash};

    use super::*;

    #[derive(Copy, Clone, Eq, PartialEq, Debug, Hash)]
    enum Event {
        Foo,
        Bar(usize),
    }

    fn check_next<E: Debug + Eq + Hash>(
        sched: &mut Scheduler<E>,
        want_next: TimeRange,
        want_events: Vec<E>,
    ) {
        // Pending events are only sorted according to their range's start time, so when multiple
        // events have the same start time the exact order in which they're returned is dependent
        // on insertion order. We don't care about the relative ordering of such events, so just
        // toss everything into a set and check that the right set of events was dispatched.
        let want_events: HashSet<E> = HashSet::from_iter(want_events);

        let next = sched.next_dispatch_range();
        assert_eq!(next, Some(want_next));
        let next = sched.next_dispatch();
        assert_eq!(next, Some(want_next.end));
        let next = next.unwrap();

        let events = sched.dispatch(next).collect::<HashSet<E>>();
        assert_eq!(events, want_events);
    }

    fn check_empty<E>(sched: &mut Scheduler<E>) {
        assert_eq!(sched.next_dispatch(), None);
        assert_eq!(sched.next_dispatch_range(), None);
    }

    /// Asking for the next range walks the overlapping events once, and again only after a change
    /// that can move it: many idle timers that end together cost nothing for each packet.
    #[test]
    fn the_next_range_is_computed_only_when_it_can_move() {
        let datum = Instant::now();
        let at = |ms: u64| datum + Duration::from_millis(ms);
        let mut sched = Scheduler::default();
        for i in 0..1000 {
            sched.add(TimeRange::new(at(i), at(i + 1000)), i);
        }
        let scans = |sched: &Scheduler<u64>| sched.queue.lock().unwrap().scans;
        let idle = Some(TimeRange::new(at(0), at(1000)));
        for _ in 0..100 {
            assert_eq!(sched.next_dispatch_range(), idle);
            // Nothing is due, and a timer after the range comes, moves and goes.
            assert_eq!(sched.dispatch(datum - Duration::from_secs(1)).count(), 0);
            let later = sched.add(TimeRange::new(at(1001), at(1002)), 0);
            let later = later.reschedule(TimeRange::new(at(2000), at(2001)));
            later.unwrap().cancel();
        }
        assert_eq!(scans(&sched), 1);

        // A timer that is inside the range moves it when it comes and when it goes.
        let inside = sched.add(TimeRange::new(at(5), at(10)), 0);
        let moved = Some(TimeRange::new(at(0), at(10)));
        assert_eq!(sched.next_dispatch_range(), moved);
        inside.cancel();
        assert_eq!(sched.next_dispatch_range(), idle);
        assert_eq!(scans(&sched), 3);
    }

    /// Cancels each handle from another thread as soon as the dispatching thread hands it over,
    /// so the cancel overlaps `dispatch` taking the same event out. `dispatch` takes each due
    /// event out with `Arc::into_inner`, which fails (and panics the dispatcher) while another
    /// thread holds a strong reference to it.
    #[test]
    fn cancel_does_not_race_dispatch() {
        let (tx, rx) = std::sync::mpsc::channel::<Handle<u64>>();
        // Spins rather than blocks, to cancel each handle as soon as it arrives.
        let canceller = std::thread::spawn(move || {
            loop {
                match rx.try_recv() {
                    Ok(handle) => handle.cancel(),
                    Err(std::sync::mpsc::TryRecvError::Empty) => std::hint::spin_loop(),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                }
            }
        });
        let datum = Instant::now();
        let mut sched = Scheduler::default();
        for i in 0..200_000u64 {
            tx.send(sched.add(TimeRange::new(datum, datum), i)).unwrap();
            // Dispatched or cancelled first, either way at most once.
            assert!(sched.dispatch(datum).all(|e| e == i));
        }
        drop(tx);
        canceller.join().unwrap();
    }

    /// The same for `reschedule` from another thread.
    #[test]
    fn reschedule_does_not_race_dispatch() {
        let (tx, rx) = std::sync::mpsc::channel::<Handle<u64>>();
        let rescheduler = std::thread::spawn(move || {
            loop {
                match rx.try_recv() {
                    Ok(handle) => {
                        let datum = Instant::now();
                        drop(handle.reschedule(TimeRange::new(datum, datum)));
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => std::hint::spin_loop(),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                }
            }
        });
        let datum = Instant::now();
        let mut sched = Scheduler::default();
        let mut seen = 0u64;
        for i in 0..200_000u64 {
            tx.send(sched.add(TimeRange::new(datum, datum), i)).unwrap();
            // A rescheduled event lands at a later start and is collected by a later dispatch.
            seen += sched.dispatch(Instant::now()).count() as u64;
        }
        drop(tx);
        rescheduler.join().unwrap();
        seen += sched
            .dispatch(Instant::now() + Duration::from_secs(1))
            .count() as u64;
        assert_eq!(seen, 200_000);
    }

    /// A payload whose `Drop` uses the scheduler it was queued in.
    enum Payload {
        Plain,
        Cancel(Option<Handle<Payload>>),
        Panic,
    }

    impl Drop for Payload {
        fn drop(&mut self) {
            match self {
                Payload::Plain => {}
                Payload::Cancel(handle) => handle.take().unwrap().cancel(),
                Payload::Panic => panic!("payload dropped"),
            }
        }
    }

    /// Runs `f` on another thread, failing if it does not return within a few seconds (a
    /// deadlocked `f` is left behind).
    fn returns(f: impl FnOnce() + Send + 'static) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            tx.send(()).unwrap();
        });
        let done = rx.recv_timeout(Duration::from_secs(5));
        assert_eq!(done, Ok(()), "scheduler operation did not return");
    }

    /// Cancelling drops the payload after unlocking, so its `Drop` may cancel another event.
    #[test]
    fn a_cancelled_payload_may_cancel_another_event() {
        returns(|| {
            let datum = Instant::now();
            let mut sched = Scheduler::default();
            let other = sched.add(TimeRange::new(datum, datum), Payload::Plain);
            sched
                .add(TimeRange::new(datum, datum), Payload::Cancel(Some(other)))
                .cancel();
            assert_eq!(sched.dispatch(datum).count(), 0);
        });
    }

    /// `clear` drops payloads under the lock; cancelling a lapsed handle from one does not lock.
    #[test]
    fn a_cleared_payload_may_cancel_a_lapsed_handle() {
        returns(|| {
            let datum = Instant::now();
            let mut sched = Scheduler::default();
            let lapsed = sched.add(TimeRange::new(datum, datum), Payload::Plain);
            assert_eq!(sched.dispatch(datum).count(), 1);
            sched.add(TimeRange::new(datum, datum), Payload::Cancel(Some(lapsed)));
            sched.clear();
            assert_eq!(sched.next_dispatch(), None);
        });
    }

    /// A payload that panics when cancelled does not poison the scheduler.
    #[test]
    fn a_panicking_cancelled_payload_does_not_poison_the_scheduler() {
        let datum = Instant::now();
        let mut sched = Scheduler::default();
        let survivor = sched.add(TimeRange::new(datum, datum), Payload::Plain);
        let panicking = sched.add(TimeRange::new(datum, datum), Payload::Panic);
        let cancel = std::panic::AssertUnwindSafe(|| panicking.cancel());
        assert!(std::panic::catch_unwind(cancel).is_err());
        survivor.cancel();
        assert_eq!(sched.dispatch(datum).count(), 0);
    }

    /// An id names exactly one scheduling: not another event with the same start in the same
    /// batch, not an event scheduled after the old handle was dropped (whose allocation the
    /// allocator could otherwise hand out again), and it survives a reschedule.
    #[test]
    fn an_event_id_identifies_only_its_own_event() {
        let datum = Instant::now();
        let mut sched = Scheduler::default();
        let first = sched.add(TimeRange::new(datum, datum), 1u64);
        let second = sched.add(TimeRange::new(datum, datum), 2u64);
        let later = datum + Duration::from_secs(1);
        let moved = sched
            .add(TimeRange::new(later, later), 3u64)
            .reschedule(TimeRange::new(datum, datum))
            .unwrap();

        let batch: Vec<_> = sched.dispatch_with_ids(datum).collect();
        assert_eq!(batch.len(), 3);
        for (id, value) in &batch {
            assert_eq!(first.refers_to(id), *value == 1);
            assert_eq!(second.refers_to(id), *value == 2);
            assert_eq!(moved.refers_to(id), *value == 3);
        }

        // Cancelling a removed event does not take it back, and dropping its handle frees no
        // identity while the id lives.
        first.cancel();
        drop(second);
        let fresh: Vec<_> = (0..1_000u64)
            .map(|i| sched.add(TimeRange::new(datum, datum), 10 + i))
            .collect();
        for handle in &fresh {
            assert!(batch.iter().all(|(id, _)| !handle.refers_to(id)));
        }
        let next: Vec<_> = sched.dispatch_with_ids(datum).collect();
        assert_eq!(next.len(), fresh.len());
        for (handle, (id, value)) in fresh.iter().zip(&next) {
            assert!(handle.refers_to(id), "{value}");
            assert!(!moved.refers_to(id));
        }
    }

    #[test]
    fn test_basic() {
        let datum = Instant::now();
        let mut sched = Scheduler::default();
        sched.add(TimeRange::new(datum, datum), Event::Foo);
        check_next(&mut sched, TimeRange::new(datum, datum), vec![Event::Foo]);
        check_empty(&mut sched);
    }

    #[test]
    fn test_many() {
        let datum = Instant::now();
        let mut sched = Scheduler::default();
        let ranges: Vec<(u64, u64)> = vec![(1, 9), (2, 8), (3, 7), (4, 6), (5, 5), (2, 4)];
        // Event ranges:
        //
        // <-------> (1,9)
        //  <----->  (2,8)
        //   <--->   (3,7)
        //    <->    (4,6)
        //     x     (5,5)
        //  <->      (2,4)
        //
        for (i, (start, end)) in ranges.iter().enumerate() {
            let start = datum + Duration::from_secs(*start);
            let end = datum + Duration::from_secs(*end);
            let range = TimeRange::new(start, end);
            sched.add(range, Event::Bar(i));
        }
        // First wakeup at 4, all events except (5,5).
        check_next(
            &mut sched,
            TimeRange::new(
                datum + Duration::from_secs(1),
                datum + Duration::from_secs(4),
            ),
            vec![
                Event::Bar(0),
                Event::Bar(1),
                Event::Bar(2),
                Event::Bar(3),
                Event::Bar(5),
            ],
        );
        // Final dispatch at 5, only (5,5).
        check_next(
            &mut sched,
            TimeRange::new(
                datum + Duration::from_secs(5),
                datum + Duration::from_secs(5),
            ),
            vec![Event::Bar(4)],
        );
        check_empty(&mut sched);
    }
}

#[cfg(test)]
mod proptests {
    use std::{cmp::max, fmt::Debug, sync::LazyLock};

    use proptest::{collection::vec, prelude::*};

    use super::*;

    static DATUM: LazyLock<Instant> = LazyLock::new(Instant::now);

    prop_compose! {
        fn arb_timerange()(start in 1..u16::MAX, duration in any::<u16>()) -> (Duration, Duration) {
            let start = Duration::from_millis(start as u64);
            let end = start+Duration::from_millis(duration as u64);
            (start, end)
        }
    }

    #[derive(Copy, Clone, Debug)]
    enum Action {
        /// Run a dispatch cycle, checking invariants on produced events
        Dispatch,
        /// Schedule a new event for the given time range.
        Add((Duration, Duration)),
        /// Cancel a previously added event. The f64 must be in 0..1, and is rescaled to the total
        /// number of scheduled events so far in the run, so will try to cancel a uniformly sampled
        /// prior event (which may have already been canceled).
        Cancel(f64),
        /// Reschedule a previously added event. The f64 is rescaled as with Cancel.
        Reschedule((f64, (Duration, Duration))),
    }

    /// Convert a random 0-1 float value into an index in the range 0..max.
    ///
    /// Used below to distribute cancellations and reschedules over previously created events.
    fn sample(v: f64, max: usize) -> usize {
        (max as f64 * v.clamp(0f64, 1f64)).floor() as usize
    }

    fn arb_scheduler_action() -> impl Strategy<Value = Action> {
        prop_oneof![
            Just(Action::Dispatch),
            arb_timerange().prop_map(Action::Add),
            (0f64..1f64).prop_map(Action::Cancel),
            ((0f64..1f64), arb_timerange()).prop_map(Action::Reschedule),
        ]
    }

    struct Event {
        id: usize,
        range: Mutex<TimeRange>,
    }

    impl Event {
        fn new(id: usize, start: Duration, end: Duration) -> Self {
            let range = Mutex::new(TimeRange::new(*DATUM + start, *DATUM + end));
            Self { id, range }
        }

        fn update(&mut self, start: Duration, end: Duration) {
            let mut range = self.range.lock().unwrap();
            *range = TimeRange::new(*DATUM + start, *DATUM + end);
        }
    }

    impl Debug for Event {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let (start, end) = {
                let range = self.range.lock().unwrap();
                (range.start, range.end)
            };
            f.debug_struct("ReschedulableEvent")
                .field("id", &self.id)
                .field("start", &(start - *DATUM))
                .field("end", &(end - *DATUM))
                .finish()
        }
    }

    proptest! {
        #[test]
        fn test_events(times in vec(arb_timerange(), 1..100)) {
            let mut sched = Scheduler::default();
            for (start, end) in &times {
                let tr = TimeRange::new(*DATUM+*start, *DATUM+*end);
                sched.add(tr, (start, end, tr));
                sched.assert_consistent();
            }

            let mut total_seen = 0;
            let mut last_time = *DATUM;
            while let Some(next) = sched.next_dispatch() {
                // Invariant: dispatch time always moves forward.
                assert!(next > last_time, "next={:?}, last={:?}", next-*DATUM, last_time-*DATUM);
                last_time = next;

                for (start, end, tr) in sched.dispatch(next) {
                    total_seen += 1;
                    // Invariant: all events dispatch within their requested time range.
                    // Note this is only true in this test because we schedule all events upfront,
                    // all the events are scheduled for a future time.
                    assert!(tr.contains(next), "range=({:?}, {:?}), next={:?}", start, end, next-*DATUM);
                }
                sched.assert_consistent();
            }

            // Invariant: the scheduler doesn't forget events.
            assert_eq!(total_seen, times.len());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]
        #[test]
        fn test_event_handles(actions in vec(arb_scheduler_action(), 1..100)) {
            let mut sched: Scheduler<usize> = Scheduler::default();
            let mut events: Vec<Option<Event >> = Vec::new();
            let mut handles: Vec<Option<Handle<usize>>> = Vec::new();
            let mut now = *DATUM;
            let mut total_scheduled = 0;
            let mut total_canceled = 0;
            let mut total_dispatched = 0;
            println!("\nSTART, now=0s");
            for action in actions {
                sched.assert_consistent();
                match action {
                    Action::Dispatch => {
                        let Some(next) = sched.next_dispatch() else {
                            println!("Dispatch (no scheduled events)");
                            continue;
                        };
                        // Due to reschedules, next may be in the past.
                        now = max(next, now);
                        println!("Dispatch, now={:?}", now-*DATUM);

                        for idx in sched.dispatch(now) {
                            if let Some(event) = events[idx].take() {
                                println!("  {:?}", event);
                                total_dispatched += 1;
                                let tr = event.range.lock().unwrap();
                                // Invariant: events dispatch within their requested time range, or
                                // are being dispatched late in the case of events (re)scheduled
                                // in the past.
                                assert!(tr.contains(now) || now > tr.end());
                            } else {
                                panic!("dispatched canceled event {}", idx);
                            }
                        }
                    }
                    Action::Add((start, end)) => {
                        let val = Event::new(events.len(), start, end);
                        println!("Add {:?}", val);
                        let tr = {
                            let range = val.range.lock().unwrap();
                            *range
                        };
                        let handle = sched.add(tr, val.id);
                        events.push(Some(val));
                        handles.push(Some(handle));
                        total_scheduled += 1;
                    }
                    Action::Cancel(idx) => {
                        if events.is_empty() {
                            println!("Cancel() (no events yet)");
                            continue;
                        }
                        let idx = sample(idx, events.len());
                        if let Some(handle) = handles[idx].take() {
                            println!("Cancel({})", idx);
                            handle.cancel();
                            events[idx] = None;
                            total_canceled += 1;
                        } else {
                            println!("Cancel({}) (already canceled)", idx);
                        };
                    }
                    Action::Reschedule((idx, (start, end))) => {
                        if events.is_empty() {
                            println!("Reschedule() (no events yet)");
                            continue;
                        }
                        let idx = sample(idx, events.len());
                        if let Some(event) = &mut events[idx] {
                            event.update(start, end);
                            let tr = {
                                *event.range.lock().unwrap()
                            };
                            println!("Reschedule({}) event={:?}", idx, event);
                            handles[idx] = handles[idx].take().and_then(|handle| handle.reschedule(tr));
                        } else {
                            println!("Reschedule({}) (no such event)", idx);
                        }
                    }
                }
            }
            let total_pending: usize = events.iter().map(|x| if x.is_some() { 1 } else {0}).sum();
            assert_eq!(total_scheduled, events.len());
            assert!(total_dispatched <= total_scheduled);
            assert!(total_canceled <= total_scheduled);
            assert!(total_pending <= total_scheduled);
            // Cancellations can cause double-counting, when cancelling an already dispatched event.
            // So, best we can do is bracket the values.
            let definitely_alive = total_pending+total_dispatched;
            assert!(definitely_alive <= total_scheduled);
            assert!(definitely_alive+total_canceled >= total_scheduled);
        }
    }
}

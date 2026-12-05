//! The control client's ordered status stream: Go's `controlclient.Status` and the queue
//! `Auto.sendStatus` feeds (`control/controlclient/status.go`, `auto.go`), plus the values Go
//! publishes outside that queue (control time and consent URLs).

use alloc::{collections::VecDeque, sync::Arc};
use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};

use chrono::{DateTime, Utc};
use tokio::sync::{mpsc, watch};
use url::Url;

use crate::{Error, NetmapCacheAck, StateUpdate};

/// The backend's client identity, Go's `b.cc`: bumped on logout (and, later, on profile change,
/// client replacement and shutdown). The client stamps it on every status it produces, and the
/// consumer drops a status from another epoch before it has any effect.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Epoch(u64);

impl Epoch {
    /// The epoch a backend starts in.
    pub const fn initial() -> Self {
        Self(1)
    }

    /// The epoch after this one.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

/// Where a status came from. Go: `c == b.cc` for a live client, `c == nil` for the cached
/// netmap that `startLocked` replays.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StatusSource {
    /// The live control client.
    Client,
    /// The netmap cache.
    Cache,
}

/// One login goal (Go `Auto.loginGoal`). Allocated by whoever submits the goal, after its
/// command slot is reserved ([`ControlHandle::try_reserve_login`]), from a process-wide counter.
/// Equality only: Go asks whether a goal is still the current one (`c.loginGoal == goal`,
/// `auto.go:420`), never whether it is newer.
///
/// [`ControlHandle::try_reserve_login`]: super::ControlHandle::try_reserve_login
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct LoginGen(NonZeroU64);

impl LoginGen {
    /// A login generation no other goal in this process has.
    #[allow(
        clippy::new_without_default,
        reason = "each call allocates a new generation"
    )]
    pub fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        Self(NonZeroU64::new(n).expect("the login generation counter does not wrap"))
    }
}

/// A logical map session. It changes exactly when control does not resume the session the client
/// asked for, and stays the same across a reconnect that control resumed.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SessionId(u64);

impl SessionId {
    pub(super) const fn new(n: u64) -> Self {
        Self(n)
    }
}

/// The position of a non-keep-alive map response in its session: 1, 2, 3, ... with no gaps.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct FoldCursor {
    /// The session the response belongs to.
    pub session: SessionId,
    /// The response's position in it, from 1.
    pub n: u64,
}

/// How a map poll's first response related to the session the client asked to resume.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SessionOpen {
    /// Control opened a new session: everything before is replaced.
    Fresh,
    /// Control resumed the session the client asked for.
    Resumed,
    /// Not the first response of its map poll.
    Continuing,
}

/// A map response as the status stream carries it.
#[derive(Clone, Debug)]
pub struct MapUpdate {
    /// Its place in the map session.
    pub cursor: FoldCursor,
    /// Whether it opened its map poll, and how.
    pub open: SessionOpen,
    /// What it changes.
    pub change: MapChange,
}

impl MapUpdate {
    /// The acknowledgement the consumer sends once it has installed this update, so the netmap
    /// cache is written from the installed netmap. It rides on the decoded frame until the
    /// client folds the map.
    pub fn cache_ack(&self) -> Option<&NetmapCacheAck> {
        match &self.change {
            MapChange::Frame(frame) => frame.netmap_cache.as_ref(),
        }
    }
}

/// What a [`MapUpdate`] changes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum MapChange {
    /// One decoded map response, a delta: later responses can omit what it changed, so every
    /// one is delivered. The client's folded map replaces this.
    Frame(Arc<StateUpdate>),
}

/// The node identity that travels with a map (Go `persist.PersistView`), public halves only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Persist {
    /// The node key the client is registered with.
    pub node_key: ts_keys::NodePublicKey,
    /// The node key a rotation replaced, until control accepts the new one.
    pub old_node_key: Option<ts_keys::NodePublicKey>,
}

impl Persist {
    pub(super) const fn new(
        node_key: ts_keys::NodePublicKey,
        old_node_key: Option<ts_keys::NodePublicKey>,
    ) -> Self {
        Self {
            node_key,
            old_node_key,
        }
    }
}

/// A login result (Go's `authRoutine` reports), tagged with the goal it belongs to.
#[derive(Clone, Debug)]
pub struct AuthOutcome {
    /// The login goal the register ran under.
    pub login_gen: LoginGen,
    /// What happened.
    pub kind: AuthKind,
}

/// What a register reported.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum AuthKind {
    /// Visit this URL to finish logging in (Go `authRoutine-url`). The goal stays.
    Url(Url),
    /// The login finished (Go `authRoutine-success`), reported only while the goal was current.
    Succeeded,
    /// The machine awaits an admin's approval and control offered no URL. The goal stays and the
    /// client retries; `logged_in` stays false. Go learns this from the next map's
    /// `MachineStatus`; the register path reports it first.
    NeedsMachineApproval,
    /// Control rejected the credential, with its reason. The goal is cleared.
    Rejected(String),
    /// A transient failure, rate limits included. The goal stays and the client backs off.
    Failed(AuthFailure),
}

/// A transient login failure.
#[derive(Clone, Debug)]
pub struct AuthFailure {
    /// The error.
    pub error: Arc<Error>,
    /// How many adjacent failures with the same message this one stands for (at least 1).
    pub repeats: u32,
}

/// A map-poll failure.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum StatusError {
    /// Control no longer knows this node (Go `ErrNodeRemoved`).
    #[error("node removed by control")]
    NodeRemoved,
    /// The map poll failed; the client reconnects. Informational, as in Go.
    #[error("map poll: {0}")]
    Poll(Arc<Error>),
}

/// One update from the control client (Go `controlclient.Status`), tagged with where and when it
/// was produced.
#[derive(Clone, Debug)]
pub struct Status {
    /// Where the status came from.
    pub source: StatusSource,
    /// The epoch it was produced under.
    pub epoch: Epoch,
    /// A login result. Go's `URL`, and its `Err` for a failed login.
    pub auth: Option<AuthOutcome>,
    /// A map-poll failure. Go's `Err` for everything but a failed login.
    pub err: Option<StatusError>,
    /// No login is in progress: Go `Status.LoggedIn`, raw `loggedIn && loginGoal == nil`.
    pub logged_in: bool,
    /// Go `Auto.AuthCantContinue`, sampled when the status was produced.
    pub auth_cant_continue: bool,
    /// The current map poll has delivered a map response.
    pub in_map_poll: bool,
    /// A map response, only while logged in and in the map poll.
    pub map: Option<MapUpdate>,
    /// Only with `map`, as in Go.
    pub persist: Option<Persist>,
}

impl Status {
    fn auth_is_url_or_err(&self) -> bool {
        matches!(
            self.auth.as_ref().map(|a| &a.kind),
            Some(
                AuthKind::Url(_)
                    | AuthKind::Rejected(_)
                    | AuthKind::Failed(_)
                    | AuthKind::NeedsMachineApproval
            )
        )
    }

    fn url(&self) -> Option<&Url> {
        match self.auth.as_ref().map(|a| &a.kind) {
            Some(AuthKind::Url(url)) => Some(url),
            _ => None,
        }
    }
}

impl PartialEq for AuthKind {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Url(a), Self::Url(b)) => a == b,
            (Self::Succeeded, Self::Succeeded)
            | (Self::NeedsMachineApproval, Self::NeedsMachineApproval) => true,
            (Self::Rejected(a), Self::Rejected(b)) => a == b,
            // Go compares errors as interfaces: the same error value.
            (Self::Failed(a), Self::Failed(b)) => Arc::ptr_eq(&a.error, &b.error),
            _ => false,
        }
    }
}

impl PartialEq for StatusError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NodeRemoved, Self::NodeRemoved) => true,
            (Self::Poll(a), Self::Poll(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl PartialEq for Status {
    /// Go `Status.Equal`: its field list and nothing else. The destructuring is exhaustive, so a
    /// new field fails to compile until it is decided here (Go's `TestStatusEqual` checks the same
    /// with reflection). `source` and `epoch` compare through `map`; `auth_cant_continue` is not
    /// compared. Maps compare by `(source, epoch, cursor)` where Go uses `reflect.DeepEqual`.
    fn eq(&self, other: &Self) -> bool {
        let Self {
            source,
            epoch,
            auth,
            err,
            logged_in,
            auth_cant_continue: _,
            in_map_poll,
            map,
            persist,
        } = self;
        let same_auth = match (auth, &other.auth) {
            (Some(a), Some(b)) => a.login_gen == b.login_gen && a.kind == b.kind,
            (a, b) => a.is_none() && b.is_none(),
        };
        let same_map = match (map, &other.map) {
            (Some(a), Some(b)) => {
                (*source, *epoch, a.cursor) == (other.source, other.epoch, b.cursor)
            }
            (a, b) => a.is_none() && b.is_none(),
        };
        same_auth
            && *err == other.err
            && *logged_in == other.logged_in
            && *in_map_poll == other.in_map_poll
            && *persist == other.persist
            && same_map
    }
}

/// Go `canSkipStatus`: whether `s1` can be skipped, knowing `s2` was queued after it. `s1` and `s2`
/// being the same queued status (Go's `s1 == s2`) is pointer identity here.
///
/// The client does not apply it yet: a map status carries a delta, which a later status does not
/// repeat. It decides supersession once the client folds the map.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "applied once the client folds the map")
)]
pub(crate) fn can_skip_status(s1: &Status, s2: Option<&Status>) -> bool {
    let Some(s2) = s2 else {
        return false;
    };
    if core::ptr::eq(s1, s2) {
        return false;
    }
    if s1.err.is_some() || s1.auth_is_url_or_err() {
        return false;
    }
    if s1.persist != s2.persist
        || s1.logged_in != s2.logged_in
        || s1.in_map_poll != s2.in_map_poll
        || s1.url() != s2.url()
    {
        return false;
    }
    s1.map.is_some() && s2.map.is_some()
}

/// The latest control time (`MapResponse.ControlTime`), with the local time its frame was
/// received, so queueing before the consumer does not skew the offset.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ControlTimeSample {
    /// The epoch the sample was produced under.
    pub epoch: Epoch,
    /// Control's clock.
    pub control: DateTime<Utc>,
    /// This host's clock when the frame arrived.
    pub local_at_receive: DateTime<Utc>,
}

/// The receiving half of the status stream.
#[derive(Debug)]
pub struct StatusReceiver(pub(super) mpsc::Receiver<Status>);

impl StatusReceiver {
    /// The next status, or `None` once the client has stopped and every status was read.
    pub async fn recv(&mut self) -> Option<Status> {
        self.0.recv().await
    }

    /// The statuses as a stream.
    pub fn into_stream(self) -> impl futures_util::Stream<Item = Status> + Send + Sync + use<> {
        tokio_stream::wrappers::ReceiverStream::new(self.0)
    }
}

/// Values the client publishes from inside the map poll, keep-alives included, outside the status
/// stream, as Go does (`direct.go:1307-1332`). There is no order between these and statuses.
#[derive(Debug)]
pub struct Sideband {
    /// The latest control time.
    pub control_time: watch::Receiver<Option<ControlTimeSample>>,
    /// Each consent URL (`MapResponse.PopBrowserURL`) that differs from the one before it, in
    /// arrival order, with the epoch it arrived in. A full queue drops the new URL.
    pub consent_urls: mpsc::Receiver<(Epoch, Url)>,
}

/// How many consent URLs the sideband queue holds.
pub(super) const CONSENT_URL_QUEUE: usize = 4;

/// The status stream's channel capacity.
pub(super) const STATUS_CHANNEL: usize = 32;

/// How many statuses the client holds for a slow consumer before it pauses its producers. Only
/// the map attempt produces while the client runs, so the bound is reached right after a status
/// is queued, never in the middle of a frame read or a registration. A command can still add one
/// status past it (a login's "map poll stopped"); repeated ones collapse into it.
pub(super) const OUTBOX_BOUND: usize = 64;

/// The client's statuses not yet handed to the channel, in production order (Go's
/// `observerQueue`). A status is never reordered; only the rules in [`push`](Self::push),
/// [`purge_auth`](Self::purge_auth) and [`clear`](Self::clear) replace or remove one.
#[derive(Debug, Default)]
pub(super) struct Outbox {
    queue: VecDeque<Status>,
}

impl Outbox {
    pub(super) fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    /// At the bound the client pauses its status producers until a status is delivered.
    pub(super) fn at_bound(&self) -> bool {
        self.queue.len() >= OUTBOX_BOUND
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.queue.len()
    }

    pub(super) fn pop(&mut self) -> Option<Status> {
        self.queue.pop_front()
    }

    /// Queue `st` behind everything held. A status without a login result or a map replaces an
    /// adjacent one of the same kind; two adjacent transient failures of the same goal with the
    /// same message become one with a repeat count. Maps and other login results are never
    /// replaced.
    pub(super) fn push(&mut self, st: Status) {
        if let Some(last) = self.queue.back_mut() {
            match (kind(last), kind(&st)) {
                (Kind::Facts, Kind::Facts)
                | (Kind::Poll, Kind::Poll)
                | (Kind::NodeRemoved, Kind::NodeRemoved) => {
                    *last = st;
                    return;
                }
                (Kind::Failed, Kind::Failed) => {
                    if let (Some(a), Some(b)) = (&mut last.auth, &st.auth)
                        && let (AuthKind::Failed(fa), AuthKind::Failed(fb)) = (&mut a.kind, &b.kind)
                        && a.login_gen == b.login_gen
                        && fa.error.to_string() == fb.error.to_string()
                    {
                        fa.repeats = fa.repeats.saturating_add(fb.repeats);
                        return;
                    }
                }
                _ => {}
            }
        }
        self.queue.push_back(st);
    }

    /// Remove every held login result whose goal is not `current`: a goal change makes them
    /// obsolete before they are delivered.
    pub(super) fn purge_auth(&mut self, current: Option<LoginGen>) {
        self.queue.retain(|st| {
            st.auth
                .as_ref()
                .is_none_or(|a| Some(a.login_gen) == current)
        });
    }

    /// Drop everything held (logout).
    pub(super) fn clear(&mut self) {
        self.queue.clear();
    }
}

#[derive(Eq, PartialEq)]
enum Kind {
    Facts,
    Poll,
    NodeRemoved,
    Failed,
    Other,
}

fn kind(st: &Status) -> Kind {
    match (&st.auth, &st.err, &st.map) {
        (None, None, None) => Kind::Facts,
        (None, Some(StatusError::Poll(_)), None) => Kind::Poll,
        (None, Some(StatusError::NodeRemoved), None) => Kind::NodeRemoved,
        (
            Some(AuthOutcome {
                kind: AuthKind::Failed(_),
                ..
            }),
            None,
            None,
        ) => Kind::Failed,
        _ => Kind::Other,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(crate) fn status() -> Status {
        Status {
            source: StatusSource::Client,
            epoch: Epoch::initial(),
            auth: None,
            err: None,
            logged_in: false,
            auth_cant_continue: false,
            in_map_poll: false,
            map: None,
            persist: None,
        }
    }

    fn with_map(st: Status, n: u64) -> Status {
        Status {
            map: Some(MapUpdate {
                cursor: FoldCursor {
                    session: SessionId(1),
                    n,
                },
                open: SessionOpen::Continuing,
                change: MapChange::Frame(Arc::new(
                    crate::tokio::map_stream::state_update_from_frame(b"{}").unwrap(),
                )),
            }),
            ..st
        }
    }

    fn persist() -> Persist {
        Persist {
            node_key: ts_keys::NodePrivateKey::random().public_key(),
            old_node_key: None,
        }
    }

    /// Go `TestStatusEqual`: the five rows, then two maps. Go's nil `*Status` is `None` here.
    /// The exhaustive destructuring in `eq` stands in for Go's reflection check of the field list.
    #[test]
    fn status_equal() {
        let eq = |a: Option<&Status>, b: Option<&Status>| match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        let logged_in = Status {
            logged_in: true,
            persist: Some(persist()),
            ..status()
        };
        let rows: [(Option<&Status>, Option<&Status>, bool); 5] = [
            (Some(&status()), None, false),
            (None, Some(&status()), false),
            (None, None, true),
            (Some(&status()), Some(&status()), true),
            (Some(&status()), Some(&logged_in), false),
        ];
        for (i, (a, b, want)) in rows.into_iter().enumerate() {
            assert_eq!(eq(a, b), want, "row {i}");
        }
        // Maps compare by where they sit in the stream, not by content.
        assert_eq!(with_map(status(), 1), with_map(status(), 1));
        assert_ne!(with_map(status(), 1), with_map(status(), 2));
        assert_ne!(
            with_map(status(), 1),
            Status {
                epoch: Epoch::initial().next(),
                ..with_map(status(), 1)
            }
        );
        // Errors compare as Go's interfaces do: the same value.
        let e = Arc::new(Error::NetworkError(crate::Operation::MapRequest));
        let poll = |e: &Arc<Error>| Status {
            err: Some(StatusError::Poll(e.clone())),
            ..status()
        };
        assert_eq!(poll(&e), poll(&e));
        assert_ne!(
            poll(&e),
            poll(&Arc::new(Error::NetworkError(crate::Operation::MapRequest)))
        );
    }

    /// Go `TestCanSkipStatus`, row for row. Go's `io.EOF` is a transient login failure and its
    /// `URL: "foo"` a login URL; Go's distinct `nm1`/`nm2` are two map updates.
    #[test]
    fn can_skip_status_matches_go() {
        let st = status();
        let nm1 = |st: Status| with_map(st, 1);
        let nm2 = |st: Status| with_map(st, 2);
        let login_gen = LoginGen::next();
        let eof = AuthOutcome {
            login_gen,
            kind: AuthKind::Failed(AuthFailure {
                error: Arc::new(Error::NetworkError(crate::Operation::MapRequest)),
                repeats: 1,
            }),
        };
        let url = AuthOutcome {
            login_gen,
            kind: AuthKind::Url("https://login.example/foo".parse().unwrap()),
        };
        let common = persist();
        let rows: Vec<(&str, Status, Option<Status>, bool)> = vec![
            ("nil-s2", st.clone(), None, false),
            (
                "s1-error",
                nm1(Status {
                    auth: Some(eof),
                    ..status()
                }),
                Some(nm2(status())),
                false,
            ),
            (
                "s1-url",
                nm1(Status {
                    auth: Some(url),
                    ..status()
                }),
                Some(nm2(status())),
                false,
            ),
            (
                "s1-persist-diff",
                nm1(Status {
                    persist: Some(persist()),
                    ..status()
                }),
                Some(nm2(status())),
                false,
            ),
            (
                "s1-login-finished-diff",
                nm1(Status {
                    logged_in: true,
                    persist: Some(persist()),
                    ..status()
                }),
                Some(nm2(status())),
                false,
            ),
            (
                "s1-login-finished",
                nm1(Status {
                    logged_in: true,
                    persist: Some(persist()),
                    ..status()
                }),
                Some(nm2(status())),
                false,
            ),
            (
                "s1-synced-diff",
                nm1(Status {
                    in_map_poll: true,
                    logged_in: true,
                    persist: Some(persist()),
                    ..status()
                }),
                Some(nm2(status())),
                false,
            ),
            ("s1-no-netmap1", status(), Some(nm2(status())), false),
            ("s1-no-netmap2", nm1(status()), Some(status()), false),
            (
                "skip",
                nm1(Status {
                    logged_in: true,
                    in_map_poll: true,
                    persist: Some(common),
                    ..status()
                }),
                Some(nm2(Status {
                    logged_in: true,
                    in_map_poll: true,
                    persist: Some(common),
                    ..status()
                })),
                true,
            ),
        ];
        for (name, s1, s2, want) in &rows {
            assert_eq!(can_skip_status(s1, s2.as_ref()), *want, "{name}");
        }
        // Only `in_map_poll` differs: not skippable.
        let polling = |in_map_poll| {
            nm1(Status {
                logged_in: true,
                in_map_poll,
                persist: Some(common),
                ..status()
            })
        };
        assert!(!can_skip_status(&polling(true), Some(&polling(false))));
        // A later login URL is not skipped over.
        let later_url = Status {
            auth: Some(AuthOutcome {
                login_gen,
                kind: AuthKind::Url("https://login.example/later".parse().unwrap()),
            }),
            ..polling(true)
        };
        assert!(!can_skip_status(&polling(true), Some(&later_url)));
        // Go's "equal" row: the same queued status is never skipped, even when it would be
        // skippable against an equal one.
        let skippable = nm1(Status {
            logged_in: true,
            in_map_poll: true,
            persist: Some(common),
            ..status()
        });
        assert!(can_skip_status(&skippable, Some(&skippable.clone())));
        assert!(!can_skip_status(&skippable, Some(&skippable)), "equal");
    }

    fn failed(login_gen: LoginGen, msg: Error) -> Status {
        Status {
            auth: Some(AuthOutcome {
                login_gen,
                kind: AuthKind::Failed(AuthFailure {
                    error: Arc::new(msg),
                    repeats: 1,
                }),
            }),
            ..status()
        }
    }

    /// Filling up to the bound drops nothing: a URL followed by a transient failure of the same
    /// goal, queued behind maps, both stay, in order, and the bound is then reached.
    #[test]
    fn a_url_survives_a_later_failure_at_capacity() {
        let mut outbox = Outbox::default();
        for n in 1..=OUTBOX_BOUND as u64 - 2 {
            outbox.push(with_map(status(), n));
        }
        let goal = LoginGen::next();
        outbox.push(Status {
            auth: Some(AuthOutcome {
                login_gen: goal,
                kind: AuthKind::Url("https://login.example/a".parse().unwrap()),
            }),
            ..status()
        });
        outbox.push(failed(
            goal,
            Error::NetworkError(crate::Operation::Registration),
        ));
        assert!(outbox.at_bound(), "the producer pauses now");
        let got: Vec<Status> = core::iter::from_fn(|| outbox.pop()).collect();
        assert_eq!(got.len(), OUTBOX_BOUND);
        assert!(matches!(
            got[OUTBOX_BOUND - 2].auth.as_ref().map(|a| &a.kind),
            Some(AuthKind::Url(_))
        ));
        assert!(matches!(
            got[OUTBOX_BOUND - 1].auth.as_ref().map(|a| &a.kind),
            Some(AuthKind::Failed(_))
        ));
    }

    /// The outbox keeps every map and login result in order; only facts, poll errors and repeated
    /// transient failures of one goal collapse, and a goal change purges obsolete login results.
    #[test]
    fn outbox_supersession_rules() {
        let mut outbox = Outbox::default();
        let (a, b) = (LoginGen::next(), LoginGen::next());
        let poll = || Status {
            err: Some(StatusError::Poll(Arc::new(Error::NetworkError(
                crate::Operation::MapRequest,
            )))),
            ..status()
        };
        outbox.push(with_map(status(), 1));
        outbox.push(status());
        outbox.push(Status {
            in_map_poll: true,
            ..status()
        });
        outbox.push(poll());
        outbox.push(poll());
        outbox.push(failed(
            a,
            Error::NetworkError(crate::Operation::Registration),
        ));
        outbox.push(failed(
            a,
            Error::NetworkError(crate::Operation::Registration),
        ));
        outbox.push(failed(
            b,
            Error::NetworkError(crate::Operation::Registration),
        ));
        outbox.push(with_map(status(), 2));
        outbox.push(with_map(status(), 3));
        assert_eq!(outbox.len(), 7);

        outbox.purge_auth(Some(b));
        let got: Vec<Status> = core::iter::from_fn(|| outbox.pop()).collect();
        assert_eq!(got.len(), 6);
        assert_eq!(got[0].map.as_ref().unwrap().cursor.n, 1);
        assert!(got[1].in_map_poll, "the later facts replaced the earlier");
        assert!(got[2].err.is_some());
        let Some(AuthKind::Failed(f)) = got[3].auth.as_ref().map(|a| &a.kind) else {
            panic!("{:?}", got[3]);
        };
        assert_eq!((got[3].auth.as_ref().unwrap().login_gen, f.repeats), (b, 1));
        assert_eq!(got[4].map.as_ref().unwrap().cursor.n, 2);
        assert_eq!(got[5].map.as_ref().unwrap().cursor.n, 3);

        // Two transient failures of one goal with the same message become one.
        outbox.push(failed(
            a,
            Error::NetworkError(crate::Operation::Registration),
        ));
        outbox.push(failed(
            a,
            Error::NetworkError(crate::Operation::Registration),
        ));
        let Some(AuthKind::Failed(f)) = outbox.pop().and_then(|st| st.auth).map(|a| a.kind) else {
            panic!();
        };
        assert_eq!(f.repeats, 2);
        assert!(!outbox.has_pending());
    }
}

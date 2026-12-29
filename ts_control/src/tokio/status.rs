//! The control client's ordered status stream: Go's `controlclient.Status` and the queue
//! `Auto.sendStatus` feeds (`control/controlclient/status.go`, `auto.go`), plus the values Go
//! publishes outside that queue (control time, consent URLs and the client version).

use alloc::{collections::VecDeque, sync::Arc};
use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};

use chrono::{DateTime, Utc};
use tokio::sync::{mpsc, watch};
use url::Url;

use super::fold::FoldedMap;
use crate::{ClientVersion, Error, NetmapCacheAck};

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
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SessionId(u64);

impl SessionId {
    pub(super) const fn new(n: u64) -> Self {
        Self(n)
    }
}

/// The position of a non-keep-alive map response in its session: 1, 2, 3, ... with no gaps.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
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

impl SessionOpen {
    /// How strongly a status says the session began: `Fresh`, then `Resumed`, then
    /// `Continuing`. A status that replaces earlier ones keeps the strongest of them.
    fn strength(self) -> u8 {
        match self {
            Self::Fresh => 2,
            Self::Resumed => 1,
            Self::Continuing => 0,
        }
    }
}

/// A map response as the status stream carries it.
#[derive(Clone, Debug)]
pub struct MapUpdate {
    /// Its place in the map session: the last response folded into it.
    pub cursor: FoldCursor,
    /// What it changes.
    pub change: MapChange,
    /// The acknowledgement the consumer sends once it has installed this update, so the netmap
    /// cache is written from the installed netmap: the newest response's, when the update stands
    /// for several. Attached until the cache writes from the installed netmap itself.
    pub cache_ack: Option<NetmapCacheAck>,
}

impl MapUpdate {
    /// See [`MapUpdate::cache_ack`].
    pub fn cache_ack(&self) -> Option<&NetmapCacheAck> {
        self.cache_ack.as_ref()
    }

    /// Whether the update opened its map poll, and how.
    pub fn open(&self) -> SessionOpen {
        match &self.change {
            MapChange::Rebuild { open, .. } => *open,
        }
    }
}

/// What a [`MapUpdate`] changes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum MapChange {
    /// The whole folded map (Go `UpdateFullNetmap`). The first map status of every map poll says
    /// how the session opened, so the consumer learns where a session begins.
    Rebuild {
        /// How the map poll opened, or `Continuing`.
        open: SessionOpen,
        /// The folded map.
        map: Arc<FoldedMap>,
    },
}

/// The node identity that travels with a map (Go `persist.PersistView`).
///
/// It carries the private node key, as Go's `Persist.PrivateNodeKey` does. Equality compares the
/// public halves only, and `Debug` redacts the private half.
///
/// The node key is read from the key pair, so `Persist` holds no second copy that could disagree
/// with it:
///
/// ```
/// # use std::sync::Arc;
/// let pair = Arc::new(ts_keys::NodeKeyPair::new());
/// let persist = ts_control::Persist::new(pair.clone(), None);
/// assert_eq!(persist.node_key(), pair.public);
/// assert_eq!(persist.private().public, pair.public);
/// ```
///
/// and neither half can be replaced on its own:
///
/// ```compile_fail
/// # use std::sync::Arc;
/// let mut persist = ts_control::Persist::new(Arc::new(ts_keys::NodeKeyPair::new()), None);
/// persist.node_key = ts_keys::NodeKeyPair::new().public;
/// ```
///
/// The pair is taken as given: `Persist` does not check that its public half derives from its
/// private half. A pair from [`NodeKeyPair::new`](ts_keys::NodeKeyPair::new) always does.
#[derive(Clone)]
#[non_exhaustive]
pub struct Persist {
    /// The key pair the client is registered with. Its public half is the node key.
    private: Arc<ts_keys::NodeKeyPair>,
    /// The node key a rotation replaced, until control accepts the new one.
    pub old_node_key: Option<ts_keys::NodePublicKey>,
}

impl PartialEq for Persist {
    fn eq(&self, other: &Self) -> bool {
        self.node_key() == other.node_key() && self.old_node_key == other.old_node_key
    }
}

impl Eq for Persist {}

impl core::fmt::Debug for Persist {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Persist")
            .field("node_key", &self.node_key())
            .field("private", &"<redacted>")
            .field("old_node_key", &self.old_node_key)
            .finish()
    }
}

impl Persist {
    /// The identity of the key pair `private`, with the key a rotation replaced, if any.
    pub fn new(
        private: Arc<ts_keys::NodeKeyPair>,
        old_node_key: Option<ts_keys::NodePublicKey>,
    ) -> Self {
        Self {
            private,
            old_node_key,
        }
    }

    /// The node key the client is registered with: the public half of [`private`](Self::private).
    pub fn node_key(&self) -> ts_keys::NodePublicKey {
        self.private.public
    }

    /// The key pair behind [`node_key`](Self::node_key) (Go `Persist.PrivateNodeKey`).
    pub fn private(&self) -> &Arc<ts_keys::NodeKeyPair> {
        &self.private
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
    /// Control no longer knows the last [`Url`](Self::Url) (HTTP 410): it was used or it ran out.
    /// The goal stays, and the client registers again without it.
    UrlGone,
    /// The login finished (Go `authRoutine-success`), reported only while the goal was current.
    Succeeded,
    /// The machine awaits an admin's approval and control offered no URL. The goal stays and the
    /// client retries; `logged_in` stays false. Go learns this from the next map's
    /// `MachineStatus`; the register path reports it first.
    NeedsMachineApproval,
    /// Control rejected the credential, with its reason. The goal is cleared, except the one of the
    /// client's first registration ([`AsyncControlClient::start`](crate::AsyncControlClient::start)),
    /// which stays: the client backs off and tries again.
    Rejected(String),
    /// The register failed. The goal stays and the client backs off. Most failures can clear by
    /// themselves, a rate limit or a lost connection for example. An expired node key
    /// ([`InternalErrorKind::NodeKeyExpired`](crate::InternalErrorKind::NodeKeyExpired)) does not.
    Failed(AuthFailure),
}

/// A login failure that leaves the goal in place.
#[derive(Clone, Debug)]
pub struct AuthFailure {
    /// The error.
    pub error: Arc<Error>,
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
    /// With `map`, as in Go, and with the success of a login that gave the node a new key.
    pub persist: Option<Persist>,
}

impl Status {
    fn auth_is_url_or_err(&self) -> bool {
        matches!(
            self.auth.as_ref().map(|a| &a.kind),
            Some(
                AuthKind::Url(_)
                    | AuthKind::UrlGone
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
            | (Self::UrlGone, Self::UrlGone)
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
    /// The last `MapResponse.ClientVersion`. A response without one leaves it as it is.
    pub client_version: watch::Receiver<Option<ClientVersion>>,
}

/// How many consent URLs the sideband queue holds.
pub(super) const CONSENT_URL_QUEUE: usize = 4;

/// The status stream's channel capacity.
pub(super) const STATUS_CHANNEL: usize = 32;

/// How many statuses the client holds for a slow consumer before it pauses its producers. The
/// map and login each produce at most one status per turn, so the bound is reached right after
/// a status is queued, never in the middle of a frame read or registration. A command can add one
/// status past it (a login's "map poll stopped"); a later login adds none, since the attempt
/// it would stop is gone.
///
/// Go's map poll waits for its consumer too: it hands each delta to the observer and waits up
/// to 2 s for it (`UpdateNetmapDelta`, `auto.go:491-526`), and only then falls back to a full
/// netmap (`map.go:214-240`), which its queue holds without a bound and `canSkipStatus`
/// collapses. Here every map status is the whole folded netmap, which [`Outbox::push`] collapses
/// as `canSkipStatus` does, and the poll pauses at [`SNAPSHOT_BOUND`] held maps, with no time
/// limit, rather than hold them without a bound.
pub(super) const OUTBOX_BOUND: usize = 64;

/// How many map statuses (each a folded-map snapshot) the client holds before it pauses its
/// status producers.
pub(super) const SNAPSHOT_BOUND: usize = 4;

/// The client's statuses not yet handed to the channel, in production order (Go's
/// `observerQueue`). A status is never reordered or replaced; only
/// [`purge_auth`](Self::purge_auth) and [`clear`](Self::clear) remove one.
#[derive(Debug, Default)]
pub(super) struct Outbox {
    queue: VecDeque<Status>,
    /// Keep every map status (Go `DisableSkipStatusQueue`, from control's node attribute).
    pub(super) keep_maps: bool,
}

impl Outbox {
    pub(super) fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    /// At either bound the client pauses its status producers until a status is delivered.
    pub(super) fn at_bound(&self) -> bool {
        let (held, maps) = self.occupancy();
        held >= OUTBOX_BOUND || maps >= SNAPSHOT_BOUND
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.queue.len()
    }

    /// The envelopes held, and how many of them carry a map snapshot (the two bounds).
    pub(super) fn occupancy(&self) -> (usize, usize) {
        (
            self.queue.len(),
            self.queue.iter().filter(|st| st.map.is_some()).count(),
        )
    }

    pub(super) fn pop(&mut self) -> Option<Status> {
        self.queue.pop_front()
    }

    /// Queue `st` behind everything held. A map replaces an adjacent map that Go's
    /// [`can_skip_status`] lets it skip (`auto.go:797-835`), unless
    /// [`keep_maps`](Self::keep_maps): the later map is the newer fold, and it keeps the strongest
    /// opening of the two, so it owes the consumer the rebuild the skipped one would have been,
    /// and its netmap-cache acknowledgement stands for the skipped one's frames too
    /// ([`NetmapCacheAck::absorb`]), or the cache writer would take the merge for a missed update.
    /// Nothing else is replaced: Go's `canSkipStatus` never skips a status with an error or a URL,
    /// or one without a netmap.
    pub(super) fn push(&mut self, mut st: Status) {
        if let Some(last) = self.queue.back_mut()
            && !self.keep_maps
            && can_skip_status(last, Some(&st))
        {
            let (Some(old), Some(new)) = (&last.map, &mut st.map) else {
                unreachable!("can_skip_status holds only for two maps");
            };
            let (MapChange::Rebuild { open: was, .. }, MapChange::Rebuild { open, .. }) =
                (&old.change, &mut new.change);
            if was.strength() > open.strength() {
                *open = *was;
            }
            if let (Some(earlier), Some(ack)) = (&old.cache_ack, &mut new.cache_ack) {
                ack.absorb(earlier);
            }
            *last = st;
            return;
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

    pub(crate) fn with_map(st: Status, n: u64) -> Status {
        let cursor = FoldCursor {
            session: SessionId(1),
            n,
        };
        Status {
            map: Some(MapUpdate {
                cursor,
                change: MapChange::Rebuild {
                    open: SessionOpen::Continuing,
                    map: Arc::new(FoldedMap {
                        cursor,
                        ..FoldedMap::default()
                    }),
                },
                cache_ack: None,
            }),
            ..st
        }
    }

    fn persist() -> Persist {
        Persist::new(Arc::new(ts_keys::NodeKeyPair::new()), None)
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
                    persist: Some(common.clone()),
                    ..status()
                }),
                Some(nm2(Status {
                    logged_in: true,
                    in_map_poll: true,
                    persist: Some(common.clone()),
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
                persist: Some(common.clone()),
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
            persist: Some(common.clone()),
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
                }),
            }),
            ..status()
        }
    }

    /// Filling up to the bound drops nothing: a URL followed by a transient failure of the same
    /// goal, queued behind other goals' URLs, both stay, in order, and the bound is then reached.
    #[test]
    fn a_url_survives_a_later_failure_at_capacity() {
        let mut outbox = Outbox::default();
        for n in 1..=OUTBOX_BOUND as u64 - 2 {
            outbox.push(Status {
                auth: Some(AuthOutcome {
                    login_gen: LoginGen::next(),
                    kind: AuthKind::Url(format!("https://login.example/{n}").parse().unwrap()),
                }),
                ..status()
            });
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

    /// The outbox keeps every status in order: facts, poll errors and repeated transient failures
    /// all reach the consumer, as Go's `canSkipStatus` never skips them. Only a map that a later
    /// map may skip is replaced, and a goal change purges obsolete login results.
    #[test]
    fn outbox_keeps_every_status_in_order() {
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
        outbox.push(failed(
            b,
            Error::NetworkError(crate::Operation::Registration),
        ));
        outbox.push(with_map(status(), 2));
        outbox.push(with_map(status(), 3));
        assert_eq!(outbox.len(), 10, "map 3 skips map 2");

        outbox.purge_auth(Some(b));
        let got: Vec<Status> = core::iter::from_fn(|| outbox.pop()).collect();
        assert_eq!(got.len(), 8);
        assert_eq!(got[0].map.as_ref().unwrap().cursor.n, 1);
        assert!(!got[1].in_map_poll, "the earlier facts stay");
        assert!(got[2].in_map_poll);
        assert!(
            got[3].err.is_some() && got[4].err.is_some(),
            "both poll errors"
        );
        for st in &got[5..7] {
            assert!(
                matches!(st.auth.as_ref(), Some(AuthOutcome { login_gen, kind: AuthKind::Failed(_) }) if *login_gen == b),
                "{st:?}"
            );
        }
        assert_eq!(got[7].map.as_ref().unwrap().cursor.n, 3);
    }

    /// Go `canSkipStatus` applied at the outbox: a map that a later one may skip is replaced by it,
    /// keeping the strongest session opening (an owed rebuild), unless control set
    /// `disable-skip-status-queue`; maps separated by a facts change are both kept, and at four held
    /// maps the producers pause.
    #[test]
    fn skippable_maps_become_one_owed_rebuild() {
        let opened = |st: Status, open| {
            let mut st = st;
            if let Some(MapChange::Rebuild { open: o, .. }) = st.map.as_mut().map(|m| &mut m.change)
            {
                *o = open;
            }
            st
        };
        let mut outbox = Outbox::default();
        outbox.push(opened(with_map(status(), 1), SessionOpen::Fresh));
        outbox.push(with_map(status(), 2));
        assert_eq!(outbox.len(), 1);
        let owed = outbox.pop().unwrap().map.unwrap();
        assert_eq!((owed.cursor.n, owed.open()), (2, SessionOpen::Fresh));

        outbox.keep_maps = true;
        outbox.push(with_map(status(), 3));
        outbox.push(with_map(status(), 4));
        assert_eq!(outbox.len(), 2, "disable-skip-status-queue keeps both");

        outbox.keep_maps = false;
        let polling = |n| {
            with_map(
                Status {
                    in_map_poll: true,
                    ..status()
                },
                n,
            )
        };
        outbox.push(polling(5));
        outbox.push(with_map(status(), 6));
        assert_eq!(outbox.len(), 4, "a facts change is never skipped over");
        assert!(outbox.at_bound(), "four held snapshots pause the producers");
    }

    /// Review 88 M10 (design F2a-4): the owed rebuild carries the newer map's own facts, not the
    /// skipped one's. `auth_cant_continue` is a fact Go's `canSkipStatus` does not compare, so two
    /// maps that differ in it merge, and the newer value wins while the earlier, stronger opening
    /// survives. A login, poll or persist change between them keeps both maps.
    #[test]
    fn an_owed_rebuild_takes_the_newer_facts_and_the_stronger_opening() {
        let opened = |mut st: Status, open| {
            if let Some(MapChange::Rebuild { open: o, .. }) = st.map.as_mut().map(|m| &mut m.change)
            {
                *o = open;
            }
            st
        };
        let mut outbox = Outbox::default();
        outbox.push(opened(with_map(status(), 1), SessionOpen::Fresh));
        outbox.push(with_map(
            Status {
                auth_cant_continue: true,
                ..status()
            },
            2,
        ));
        assert_eq!(outbox.len(), 1);
        let owed = outbox.pop().unwrap();
        assert!(owed.auth_cant_continue, "the newer facts win");
        let map = owed.map.unwrap();
        assert_eq!((map.cursor.n, map.open()), (2, SessionOpen::Fresh));

        let persist = persist();
        for (name, changed) in [
            (
                "logged_in",
                Status {
                    logged_in: !status().logged_in,
                    ..status()
                },
            ),
            (
                "in_map_poll",
                Status {
                    in_map_poll: !status().in_map_poll,
                    ..status()
                },
            ),
            (
                "persist",
                Status {
                    persist: Some(persist),
                    ..status()
                },
            ),
        ] {
            let mut outbox = Outbox::default();
            outbox.push(with_map(status(), 1));
            outbox.push(with_map(changed, 2));
            assert_eq!(outbox.len(), 2, "a {name} change is a barrier");
        }
    }
}

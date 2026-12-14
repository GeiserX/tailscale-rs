//! The backend's lifecycle state: the control epoch, the login goal whose results are accepted,
//! the start-up phase, the auth URL, the self node's expiry verdict and the automatic re-auth
//! attempts, and the one writer of the [`DeviceState`] cell.
//!
//! [`Backend`] is a plain synchronous struct hosted by the
//! [`ControlRunner`](crate::control_runner::ControlRunner), as Go's `LocalBackend` is a struct
//! under `b.mu` called from the control client's status callback (`ipn/ipnlocal/local.go`).
//! Every change goes through one method per event, and the method publishes [`Backend::project`]
//! with one write mode per event: `send_replace` for the start-up approval, the start-up failure
//! and the start of the client (each notifies even when the value is unchanged),
//! `send_if_modified` for a start-up URL, a login URL and a self node, and nothing for the other
//! events, which change no published field. Nothing decides from the cell's value: a decision
//! reads this struct. The events log under the runner's tracing target.

use tokio::sync::watch;
use ts_control::{Epoch, LoginFlags, LoginGen, Status, SubmitError};

use crate::{
    DeviceState, RegistrationError,
    control_runner::{
        ExpiryAction, LOG_TARGET, MAX_REAUTH_ATTEMPTS, ReauthState, accepts, reauth_circuit_step,
    },
};

/// What a start-up registration attempt reported before the control client exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartupEvent {
    /// Control asks for interactive authorization at this URL (the registration loop keeps the
    /// first URL of a follow-up attempt).
    Url(url::Url),
    /// The node is registered but waits for an admin's approval, with no URL to open.
    Approval,
    /// Registration or the session bring-up failed; the runner stops.
    Failed(RegistrationError),
}

/// Where the runner is in bringing up its control client.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// Registering; the last thing the registration loop reported, if anything.
    Registering(Option<Registering>),
    /// The client is started and reports through statuses.
    Registered,
    /// Start-up failed for good.
    Failed(RegistrationError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Registering {
    Url(url::Url),
    Approval,
}

/// The result of [`Backend::logout`].
#[derive(Debug)]
pub(crate) enum LogoutStep<F> {
    /// The client took the logout; it resolves `F`. The epoch moved.
    Submitted(F),
    /// The client's command queue is full: nothing changed, the caller may try again.
    Busy,
    /// The client's run loop has ended. The epoch moved; `rotated` says whether a login with a
    /// new node key was submitted, so the start-up key is not the one to expire.
    Closed { rotated: bool },
}

#[cfg(test)]
thread_local! {
    /// Every value a backend on this thread wrote to its state cell, in order. A `watch` receiver
    /// sees only the latest value, so a test that must prove a state was never published reads
    /// this instead. Tests run on a current-thread runtime, so the runner's writes land here.
    pub(crate) static PUBLISHED: std::cell::RefCell<Vec<DeviceState>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The backend's lifecycle state and the sole writer of the [`DeviceState`] cell.
pub(crate) struct Backend {
    /// The device-state cell. Nothing else writes it (the runner's `Params` holds a sender only to
    /// close the cell where it always closed).
    state: watch::Sender<DeviceState>,
    /// The epoch cell the sideband reader and the peer tracker read.
    epoch_cell: watch::Sender<Epoch>,
    /// Go `b.cc`: the client stamps it on every status, and a status from another epoch is
    /// dropped before it has any effect. A logout moves to the next one.
    epoch: Epoch,
    /// The login goal whose results are accepted: the one submitted last. `None` after a logout.
    current_login: Option<LoginGen>,
    /// A login with a new node key was submitted, so the client may hold a key this backend does
    /// not know.
    rotated: bool,
    phase: Phase,
    /// The last login URL accepted for the current goal that no self node has superseded since.
    auth_url: Option<url::Url>,
    /// Go ipn/ipnlocal/local.go:1954-1958,2002,7278-7284. A map 404 can
    /// arrive before the first self node and survives registration retries.
    node_removed: bool,
    /// The device state the last self node resolved to.
    verdict: Option<ReauthState>,
    /// Consecutive automatic re-auth attempts that have not recovered the node (see
    /// [`reauth_circuit_step`]).
    reauth_attempts: u32,
    /// Structured health tracker updated on node removal and recovery
    /// (Go `ipn/ipnlocal/local.go:1924-1934`).
    health: crate::health::HealthTracker,
}

impl Backend {
    /// A backend in its start-up phase. `state` must hold [`DeviceState::Connecting`], the value
    /// [`project`](Self::project) gives before anything happened; nothing is published here.
    pub(crate) fn new(
        state: watch::Sender<DeviceState>,
        epoch_cell: watch::Sender<Epoch>,
        health: crate::health::HealthTracker,
    ) -> Self {
        Self {
            state,
            epoch_cell,
            epoch: Epoch::initial(),
            current_login: None,
            rotated: false,
            phase: Phase::Registering(None),
            auth_url: None,
            node_removed: false,
            verdict: None,
            reauth_attempts: 0,
            health,
        }
    }

    /// The device state this backend's fields describe. The cell holds this value after every
    /// method returns.
    pub(crate) fn project(&self) -> DeviceState {
        match &self.phase {
            Phase::Failed(reason) => DeviceState::Failed(reason.clone()),
            Phase::Registering(None) => DeviceState::Connecting,
            Phase::Registering(Some(Registering::Url(url))) => DeviceState::NeedsLogin(url.clone()),
            Phase::Registering(Some(Registering::Approval)) => DeviceState::NeedsMachineAuth,
            Phase::Registered if self.node_removed => match &self.auth_url {
                Some(url) => DeviceState::NeedsLogin(url.clone()),
                None => DeviceState::NodeRemoved,
            },
            Phase::Registered => match (self.verdict, &self.auth_url) {
                // A URL does not override an automatic re-auth in flight: on a headless auth-key
                // node nobody can visit it.
                (Some(ReauthState::Reauthenticating), _) => DeviceState::Reauthenticating,
                (_, Some(url)) => DeviceState::NeedsLogin(url.clone()),
                (Some(ReauthState::Expired), None) => DeviceState::Expired,
                (Some(ReauthState::Running) | None, None) => DeviceState::Running,
            },
        }
    }

    /// Whether the tunnel is blocked: the self key expired, an automatic re-auth is under way, or
    /// control removed the node (Go `NeedsLogin` by `keyExpired` or `nodeRemoved`,
    /// `ipn/ipnlocal/local.go:7277-7284`, `:7311-7314`). A login URL alone does not block.
    pub(crate) fn blocked(&self) -> bool {
        matches!(
            self.verdict,
            Some(ReauthState::Expired | ReauthState::Reauthenticating)
        ) || self.node_removed
    }

    /// The goal whose results are accepted.
    #[cfg(test)]
    pub(crate) fn current_login(&self) -> Option<LoginGen> {
        self.current_login
    }

    /// The current epoch.
    pub(crate) fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// A receiver of the epoch cell.
    pub(crate) fn subscribe_epoch(&self) -> watch::Receiver<Epoch> {
        self.epoch_cell.subscribe()
    }

    /// Publish the projection, waking watchers whatever the cell held.
    fn publish_replace(&self) {
        let next = self.project();
        #[cfg(test)]
        PUBLISHED.with_borrow_mut(|sent| sent.push(next.clone()));
        self.state.send_replace(next);
    }

    /// Publish the projection if it differs from the cell's value; returns whether it did.
    fn publish_if_modified(&self) -> bool {
        let next = self.project();
        self.state.send_if_modified(|current| {
            if *current == next {
                false
            } else {
                #[cfg(test)]
                PUBLISHED.with_borrow_mut(|sent| sent.push(next.clone()));
                *current = next;
                true
            }
        })
    }

    /// What the start-up registration reported.
    pub(crate) fn on_startup(&mut self, event: StartupEvent) {
        match event {
            StartupEvent::Url(url) => {
                // Control re-affirms the same URL on every long-poll timeout; a repeated value
                // must not re-notify the bus, which would reopen the link.
                self.phase = Phase::Registering(Some(Registering::Url(url)));
                self.publish_if_modified();
            }
            StartupEvent::Approval => {
                self.phase = Phase::Registering(Some(Registering::Approval));
                self.publish_replace();
            }
            StartupEvent::Failed(reason) => {
                self.phase = Phase::Failed(reason);
                self.publish_replace();
            }
        }
    }

    /// The control client is started under `epoch` and the goal `login_gen`: the node is up
    /// until a status says otherwise. Publishes the state, then the epoch.
    pub(crate) fn on_registered(&mut self, epoch: Epoch, login_gen: LoginGen) {
        self.phase = Phase::Registered;
        self.epoch = epoch;
        self.current_login = Some(login_gen);
        self.publish_replace();
        self.epoch_cell.send_replace(epoch);
    }

    /// Whether `st` is accepted: produced in the current epoch and, for a login result,
    /// under the current goal.
    pub(crate) fn accepts(&self, st: &Status) -> bool {
        accepts(st, self.epoch, self.current_login)
    }

    /// Control asks to authorize this machine again, for the current goal.
    pub(crate) fn on_auth_url(&mut self, url: url::Url) {
        self.auth_url = Some(url);
        self.publish_if_modified();
    }

    /// Only an accepted map-poll 404 signals removal. Repeating the same error
    /// does not wake watchers, and other errors do not clear the warning.
    /// Returns true on entry so the runner can request a full projection.
    pub(crate) fn on_poll_error(&mut self, error: &ts_control::StatusError) -> bool {
        if self.node_removed || !matches!(error, ts_control::StatusError::NodeRemoved) {
            return false;
        }
        self.node_removed = true;
        self.health.set_node_removed(true);
        // Discard an old prompt, but let a new interactive login show its URL.
        self.auth_url = None;
        self.publish_if_modified();
        true
    }

    /// A self node whose expiry resolves to `action`. Runs one step of the bounded re-auth
    /// circuit breaker and publishes the result; returns whether to start the automatic re-auth
    /// now (only on entry to the re-auth), which the caller does with
    /// [`submit_login`](Self::submit_login) after this returns.
    pub(crate) fn on_self_node(&mut self, action: ExpiryAction) -> bool {
        self.node_removed = false;
        self.health.set_node_removed(false);
        self.auth_url = None;
        self.judge_self(action)
    }

    /// A map for the expired old key arrived while an automatic rotation to a trial key is still
    /// pending. Clear any prior `node_removed` marker (the map proves the node still exists)
    /// without advancing `reauth_attempts`, clearing `auth_url`, or replacing the pending rotation.
    pub(crate) fn on_old_key_expired_map(&mut self) {
        self.node_removed = false;
        self.health.set_node_removed(false);
        self.publish_if_modified();
    }

    /// The self node's expiry has come due with no new map: judge it as [`on_self_node`] does, but
    /// only a control map says the node exists, so a removal stays, and a login URL stays too.
    pub(crate) fn on_self_expiry(&mut self, action: ExpiryAction) -> bool {
        self.judge_self(action)
    }

    fn judge_self(&mut self, action: ExpiryAction) -> bool {
        let already_reauthing = self.verdict == Some(ReauthState::Reauthenticating);
        let step = reauth_circuit_step(action, already_reauthing, self.reauth_attempts);
        self.reauth_attempts = step.attempts;
        if step.next == ReauthState::Expired
            && action == ExpiryAction::Reauthenticate
            && already_reauthing
        {
            tracing::warn!(
                target: LOG_TARGET,
                attempts = step.attempts,
                "automatic re-auth did not recover the node after {MAX_REAUTH_ATTEMPTS} attempts \
                 (auth key likely one-shot / consumed); falling back to terminal Expired"
            );
        }
        self.verdict = Some(step.next);
        // The login follows the verdict, not the projection, which a removal masks.
        self.publish_if_modified();
        step.fire_reauth
    }

    /// Submit a login goal (Go `Auto.Login`), prepare-and-send: `reserve` is the client's
    /// reserved command slot, or why there is none. With a slot, allocate the goal's generation,
    /// record it as the one whose results are accepted, then send; no result can arrive before
    /// its goal is recorded. Without one the current goal stays. Returns whether a goal was sent.
    pub(crate) fn submit_login<S>(
        &mut self,
        reserve: Result<S, SubmitError>,
        flags: LoginFlags,
    ) -> bool
    where
        S: FnOnce(LoginGen, LoginFlags),
    {
        match reserve {
            Ok(send) => {
                let login_gen = LoginGen::next();
                self.current_login = Some(login_gen);
                self.rotated |= flags.new_node_key;
                send(login_gen, flags);
                true
            }
            Err(SubmitError::Busy) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "control client command queue full; the current login goal stays"
                );
                false
            }
            Err(SubmitError::Closed) => {
                tracing::debug!(target: LOG_TARGET, "control client stopped; not logging in");
                false
            }
        }
    }

    /// Log out: `submit` hands the logout under the next epoch to the client. Unless the
    /// queue is full, the epoch moves (the cell first) and no login goal is current any more.
    /// The device state does not change.
    pub(crate) fn logout<F>(
        &mut self,
        submit: impl FnOnce(Epoch) -> Result<F, SubmitError>,
    ) -> LogoutStep<F> {
        let next = self.epoch.next();
        match submit(next) {
            Ok(done) => {
                self.enter_epoch(next);
                LogoutStep::Submitted(done)
            }
            Err(SubmitError::Busy) => LogoutStep::Busy,
            Err(SubmitError::Closed) => {
                self.enter_epoch(next);
                LogoutStep::Closed {
                    rotated: self.rotated,
                }
            }
        }
    }

    fn enter_epoch(&mut self, epoch: Epoch) {
        self.epoch = epoch;
        self.epoch_cell.send_replace(epoch);
        self.current_login = None;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use ts_control::{AuthKind, AuthOutcome, StatusError, StatusSource};

    use super::*;

    fn url(s: &str) -> url::Url {
        s.parse().unwrap()
    }

    /// A backend over fresh cells, plus a receiver of each, both marked seen.
    fn backend() -> (
        Backend,
        watch::Receiver<DeviceState>,
        watch::Receiver<Epoch>,
    ) {
        let (state, state_rx) = watch::channel(DeviceState::Connecting);
        let (epoch, epoch_rx) = watch::channel(Epoch::initial());
        (
            Backend::new(state, epoch, crate::health::HealthTracker::new()),
            state_rx,
            epoch_rx,
        )
    }

    /// A registered backend whose cells' current values are marked seen.
    fn registered() -> (
        Backend,
        watch::Receiver<DeviceState>,
        watch::Receiver<Epoch>,
        LoginGen,
    ) {
        let (mut b, mut rx, mut erx) = backend();
        let goal = LoginGen::next();
        b.on_registered(Epoch::initial(), goal);
        rx.mark_unchanged();
        erx.mark_unchanged();
        (b, rx, erx, goal)
    }

    /// The value now, and whether it was published since the last call; marks it seen.
    fn take(rx: &mut watch::Receiver<DeviceState>) -> (DeviceState, bool) {
        let changed = rx.has_changed().unwrap();
        (rx.borrow_and_update().clone(), changed)
    }

    fn assert_quiet(rx: &mut watch::Receiver<DeviceState>, b: &Backend) {
        assert_eq!(take(rx), (b.project(), false));
    }

    /// The login goals a slot would have sent.
    type Sent = RefCell<Vec<(LoginGen, LoginFlags)>>;

    fn slot(sent: &Sent) -> Result<impl FnOnce(LoginGen, LoginFlags) + '_, SubmitError> {
        Ok(move |login_gen, flags| sent.borrow_mut().push((login_gen, flags)))
    }

    const NEW_KEY: LoginFlags = LoginFlags { new_node_key: true };

    fn status(epoch: Epoch, auth: Option<LoginGen>) -> Status {
        Status {
            source: StatusSource::Client,
            epoch,
            auth: auth.map(|login_gen| AuthOutcome {
                login_gen,
                kind: AuthKind::Succeeded,
            }),
            err: None,
            logged_in: true,
            auth_cant_continue: false,
            in_map_poll: true,
            map: None,
            persist: None,
        }
    }

    #[test]
    fn a_new_backend_projects_the_cells_initial_value() {
        let (b, mut rx, _) = backend();
        assert_eq!(b.project(), DeviceState::Connecting);
        assert_quiet(&mut rx, &b);
    }

    /// A start-up URL publishes `NeedsLogin` once; control re-affirming the same URL on each
    /// long-poll does not notify again, a different URL does.
    #[test]
    fn a_startup_url_notifies_only_when_it_changes() {
        let (mut b, mut rx, _) = backend();
        let (u1, u2) = (
            url("https://login.example/1"),
            url("https://login.example/2"),
        );
        b.on_startup(StartupEvent::Url(u1.clone()));
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(u1.clone()), true));
        b.on_startup(StartupEvent::Url(u1));
        assert_quiet(&mut rx, &b);
        b.on_startup(StartupEvent::Url(u2.clone()));
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(u2), true));
    }

    /// Every no-URL approval reply notifies, also with an unchanged value (`send_replace`); a
    /// URL after it replaces it.
    #[test]
    fn each_approval_reply_notifies() {
        let (mut b, mut rx, _) = backend();
        b.on_startup(StartupEvent::Approval);
        assert_eq!(take(&mut rx), (DeviceState::NeedsMachineAuth, true));
        b.on_startup(StartupEvent::Approval);
        assert_eq!(take(&mut rx), (DeviceState::NeedsMachineAuth, true));
        let u = url("https://login.example/1");
        b.on_startup(StartupEvent::Url(u.clone()));
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(u), true));
        b.on_startup(StartupEvent::Approval);
        assert_eq!(take(&mut rx), (DeviceState::NeedsMachineAuth, true));
    }

    /// A start-up failure publishes `Failed` with its reason, from any start-up state.
    #[test]
    fn a_startup_failure_publishes_failed() {
        let (mut b, mut rx, _) = backend();
        b.on_startup(StartupEvent::Url(url("https://login.example/1")));
        rx.mark_unchanged();
        b.on_startup(StartupEvent::Failed(RegistrationError::NetworkUnreachable));
        assert_eq!(
            take(&mut rx),
            (
                DeviceState::Failed(RegistrationError::NetworkUnreachable),
                true
            )
        );
    }

    /// The started client publishes `Running` (also after a URL or an approval wait), then
    /// the epoch, each with a notification; the goal it was started under is the accepted one.
    #[test]
    fn a_started_client_publishes_running_then_the_epoch() {
        for before in [
            None,
            Some(StartupEvent::Url(url("https://login.example/1"))),
            Some(StartupEvent::Approval),
        ] {
            let (mut b, mut rx, mut erx) = backend();
            if let Some(event) = before {
                b.on_startup(event);
                rx.mark_unchanged();
            }
            let goal = LoginGen::next();
            b.on_registered(Epoch::initial(), goal);
            assert_eq!(take(&mut rx), (DeviceState::Running, true));
            assert!(erx.has_changed().unwrap(), "the epoch is published");
            assert_eq!(*erx.borrow_and_update(), Epoch::initial());
            assert!(b.accepts(&status(Epoch::initial(), Some(goal))));
        }
    }

    /// A status of another epoch, or a login result of another goal, is not accepted, and
    /// checking it changes and publishes nothing.
    #[test]
    fn stale_statuses_are_not_accepted() {
        let (b, mut rx, _, goal) = registered();
        let epoch = Epoch::initial();
        assert!(b.accepts(&status(epoch, None)));
        assert!(b.accepts(&status(epoch, Some(goal))));
        assert!(!b.accepts(&status(epoch, Some(LoginGen::next()))));
        assert!(!b.accepts(&status(epoch.next(), None)));
        assert_quiet(&mut rx, &b);
    }

    #[tokio::test]
    async fn removal_survives_poll_errors_until_a_self_node_replaces_it() {
        let (mut b, mut rx, _, _) = registered();
        let poll = StatusError::Poll(std::sync::Arc::new(ts_control::Error::NetworkError(
            ts_control::Operation::MapRequest,
        )));
        b.on_poll_error(&poll);
        assert_quiet(&mut rx, &b);
        b.on_poll_error(&StatusError::NodeRemoved);
        assert_eq!(take(&mut rx), (DeviceState::NodeRemoved, true));
        b.on_poll_error(&StatusError::NodeRemoved);
        b.on_poll_error(&poll);
        assert_quiet(&mut rx, &b);
        assert_eq!(
            crate::device_state::wait_for_running(rx.clone(), None).await,
            Err(RegistrationError::NodeRemoved)
        );
        let login = url("https://login.example/recover");
        b.on_auth_url(login.clone());
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(login), true));
        assert!(!b.on_self_node(ExpiryAction::Running));
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
        b.on_poll_error(&StatusError::NodeRemoved);
        assert_eq!(take(&mut rx), (DeviceState::NodeRemoved, true));
        assert!(!b.on_self_node(ExpiryAction::Expired));
        assert_eq!(take(&mut rx), (DeviceState::Expired, true));
    }

    /// `node-removed` stays unhealthy in the health tracker even when `DeviceState` transitions
    /// from `NodeRemoved` to `NeedsLogin(url)` (Go `ipn/ipnlocal/local.go:1912-1934,2002`), and
    /// clears only on a subsequent self node.
    #[test]
    fn node_removed_health_survives_auth_url_and_clears_on_self_node() {
        let (state, mut rx) = watch::channel(DeviceState::Connecting);
        let (epoch, _) = watch::channel(Epoch::initial());
        let health = crate::health::HealthTracker::new();
        let mut b = Backend::new(state, epoch, health.clone());
        b.on_registered(Epoch::initial(), LoginGen::next());
        rx.mark_unchanged();

        assert!(!health.is_unhealthy(crate::health::codes::NODE_REMOVED));
        b.on_poll_error(&StatusError::NodeRemoved);
        assert_eq!(take(&mut rx), (DeviceState::NodeRemoved, true));
        assert!(health.is_unhealthy(crate::health::codes::NODE_REMOVED));
        assert!(
            health
                .current_state()
                .warnings
                .contains_key(crate::health::codes::NODE_REMOVED)
        );

        let login = url("https://login.example/recover");
        b.on_auth_url(login.clone());
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(login), true));
        assert!(
            health.is_unhealthy(crate::health::codes::NODE_REMOVED),
            "node-removed warning must survive NeedsLogin(url)"
        );
        assert!(
            health
                .current_state()
                .warnings
                .contains_key(crate::health::codes::NODE_REMOVED)
        );

        assert!(!b.on_self_node(ExpiryAction::Running));
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
        assert!(!health.is_unhealthy(crate::health::codes::NODE_REMOVED));
        assert!(health.current_state().warnings.is_empty());
    }

    /// A login URL publishes `NeedsLogin`; the same URL again does not notify, a new one
    /// does, from `Running` and from `Expired`.
    #[test]
    fn a_login_url_needs_login_and_notifies_only_on_change() {
        let (mut b, mut rx, ..) = registered();
        let (u1, u2) = (
            url("https://login.example/1"),
            url("https://login.example/2"),
        );
        b.on_auth_url(u1.clone());
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(u1.clone()), true));
        b.on_auth_url(u1);
        assert_quiet(&mut rx, &b);
        b.on_auth_url(u2.clone());
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(u2.clone()), true));

        assert!(!b.on_self_node(ExpiryAction::Expired));
        assert_eq!(take(&mut rx), (DeviceState::Expired, true));
        b.on_auth_url(u2.clone());
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(u2), true));
    }

    /// A URL does not downgrade an automatic re-auth in flight, and does not notify. Leaving
    /// `Reauthenticating` for `NeedsLogin` would show a `browse_to_url` nobody can follow on a
    /// headless node, and would arm a second node-key rotation that loses the `OldNodeKey` anchor.
    #[test]
    fn a_login_url_leaves_reauthenticating_alone() {
        let (mut b, mut rx, ..) = registered();
        assert!(b.on_self_node(ExpiryAction::Reauthenticate));
        assert_eq!(take(&mut rx), (DeviceState::Reauthenticating, true));
        b.on_auth_url(url("https://login.example/1"));
        assert_quiet(&mut rx, &b);
        assert_eq!(b.project(), DeviceState::Reauthenticating);
    }

    /// A good self node keeps `Running` without a notification and clears a login URL with
    /// one; an expired one is `Expired` when no re-auth is allowed.
    #[test]
    fn a_self_node_supersedes_the_url() {
        let (mut b, mut rx, ..) = registered();
        assert!(!b.on_self_node(ExpiryAction::Running));
        assert_quiet(&mut rx, &b);
        b.on_auth_url(url("https://login.example/1"));
        rx.mark_unchanged();
        assert!(!b.on_self_node(ExpiryAction::Running));
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
        assert!(!b.on_self_node(ExpiryAction::Expired));
        assert_eq!(take(&mut rx), (DeviceState::Expired, true));
        assert!(!b.on_self_node(ExpiryAction::Expired));
        assert_quiet(&mut rx, &b);
        assert!(!b.on_self_node(ExpiryAction::Running));
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
    }

    /// The breaker. Entry publishes `Reauthenticating` and fires once; two more expired
    /// self nodes count without notifying and the third trips to `Expired`; the next expired self
    /// node starts a new episode and fires again; a good one recovers.
    #[test]
    fn the_breaker_fires_on_entry_counts_trips_and_refires() {
        let (mut b, mut rx, ..) = registered();
        let sent = Sent::default();
        assert!(b.on_self_node(ExpiryAction::Reauthenticate));
        assert_eq!(take(&mut rx), (DeviceState::Reauthenticating, true));
        for _ in 1..MAX_REAUTH_ATTEMPTS - 1 {
            assert!(!b.on_self_node(ExpiryAction::Reauthenticate));
            assert_quiet(&mut rx, &b);
        }
        assert!(!b.on_self_node(ExpiryAction::Reauthenticate));
        assert_eq!(take(&mut rx), (DeviceState::Expired, true));
        assert!(
            b.on_self_node(ExpiryAction::Reauthenticate),
            "a new episode"
        );
        assert_eq!(take(&mut rx), (DeviceState::Reauthenticating, true));
        b.submit_login(slot(&sent), NEW_KEY);
        assert_eq!(sent.borrow().len(), 1);
        assert!(!b.on_self_node(ExpiryAction::Running));
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
        assert!(
            b.on_self_node(ExpiryAction::Reauthenticate),
            "counter reset"
        );
    }

    /// The re-auth state is published before the login is submitted, and the submitted goal
    /// becomes the accepted one.
    #[test]
    fn the_reauth_login_follows_the_published_state() {
        let (mut b, rx, _, old) = registered();
        let sent = Sent::default();
        assert!(b.on_self_node(ExpiryAction::Reauthenticate));
        let observed = RefCell::new(None);
        b.submit_login(
            Ok(|login_gen, flags| {
                *observed.borrow_mut() = Some(rx.borrow().clone());
                sent.borrow_mut().push((login_gen, flags));
            }),
            NEW_KEY,
        );
        assert_eq!(
            observed.into_inner(),
            Some(DeviceState::Reauthenticating),
            "published before the send"
        );
        let (goal, flags) = sent.borrow()[0];
        assert_eq!(flags, NEW_KEY);
        assert!(b.accepts(&status(Epoch::initial(), Some(goal))));
        assert!(!b.accepts(&status(Epoch::initial(), Some(old))));
        // The rotation is remembered for a logout on a closed client.
        assert!(matches!(
            b.logout(|_| Err::<(), _>(SubmitError::Closed)),
            LogoutStep::Closed { rotated: true }
        ));
    }

    /// A login with a full or a closed queue: nothing is sent, the goal and the rotation stay, and
    /// the state and attempts the self node recorded stay (the next expired self node counts, not
    /// re-fires).
    #[test]
    fn a_full_or_closed_queue_keeps_the_goal() {
        for refused in [SubmitError::Busy, SubmitError::Closed] {
            let (mut b, mut rx, _, goal) = registered();
            assert!(b.on_self_node(ExpiryAction::Reauthenticate));
            rx.mark_unchanged();
            b.submit_login(Err::<fn(LoginGen, LoginFlags), _>(refused), NEW_KEY);
            assert!(b.accepts(&status(Epoch::initial(), Some(goal))));
            assert_quiet(&mut rx, &b);
            assert_eq!(b.project(), DeviceState::Reauthenticating);
            assert!(!b.on_self_node(ExpiryAction::Reauthenticate), "counted");
            assert!(matches!(
                b.logout(|_| Err::<(), _>(SubmitError::Closed)),
                LogoutStep::Closed { rotated: false }
            ));
        }
    }

    /// A logout with a full queue: no epoch change, the goal stays, nothing published.
    #[test]
    fn a_busy_logout_changes_nothing() {
        let (mut b, mut rx, erx, goal) = registered();
        let mut asked = None;
        let step = b.logout(|epoch| {
            asked = Some(epoch);
            Err::<(), _>(SubmitError::Busy)
        });
        assert!(matches!(step, LogoutStep::Busy));
        assert_eq!(asked, Some(Epoch::initial().next()));
        assert_eq!(b.epoch(), Epoch::initial());
        assert!(!erx.has_changed().unwrap());
        assert!(b.accepts(&status(Epoch::initial(), Some(goal))));
        assert_quiet(&mut rx, &b);
    }

    /// A logout submitted or closed: the epoch moves (the cell notified), no goal is accepted
    /// any more, statuses of the old epoch are dropped, and the device state is not published.
    #[test]
    fn a_logout_moves_the_epoch_and_keeps_the_state() {
        for closed in [false, true] {
            let (mut b, mut rx, mut erx, goal) = registered();
            let step = b.logout(|epoch| {
                if closed {
                    Err(SubmitError::Closed)
                } else {
                    Ok(epoch)
                }
            });
            let next = Epoch::initial().next();
            match step {
                LogoutStep::Submitted(epoch) => assert!(!closed && epoch == next),
                LogoutStep::Closed { rotated } => assert!(closed && !rotated),
                LogoutStep::Busy => panic!("not busy"),
            }
            assert!(erx.has_changed().unwrap());
            assert_eq!(*erx.borrow_and_update(), next);
            assert_eq!(b.epoch(), next);
            assert!(!b.accepts(&status(Epoch::initial(), None)));
            assert!(!b.accepts(&status(next, Some(goal))));
            assert!(b.accepts(&status(next, None)));
            assert_quiet(&mut rx, &b);
            assert_eq!(b.project(), DeviceState::Running);
        }
    }

    /// The start-up script URL → approval → started client: three notifications, in order, then
    /// the epoch.
    #[test]
    fn url_then_approval_then_running() {
        let (mut b, mut rx, mut erx) = backend();
        let u = url("https://login.example/1");
        let mut seen = Vec::new();
        b.on_startup(StartupEvent::Url(u.clone()));
        seen.push(take(&mut rx));
        b.on_startup(StartupEvent::Approval);
        seen.push(take(&mut rx));
        assert!(
            !erx.has_changed().unwrap(),
            "no epoch before the client starts"
        );
        b.on_registered(Epoch::initial(), LoginGen::next());
        seen.push(take(&mut rx));
        assert_eq!(
            seen,
            [
                (DeviceState::NeedsLogin(u), true),
                (DeviceState::NeedsMachineAuth, true),
                (DeviceState::Running, true),
            ]
        );
        assert!(erx.has_changed().unwrap());
        assert_eq!(*erx.borrow_and_update(), Epoch::initial());
    }

    /// A start-up failure and the start of the client publish with `send_replace`: they notify
    /// even when the cell already holds the value (written here behind the backend's back, since
    /// no reachable sequence repeats it).
    #[test]
    fn failure_and_start_notify_even_when_the_value_is_unchanged() {
        let reason = RegistrationError::NetworkUnreachable;
        for (alien, event) in [
            (
                DeviceState::Failed(reason.clone()),
                Some(StartupEvent::Failed(reason)),
            ),
            (DeviceState::Running, None),
        ] {
            let (state, mut rx) = watch::channel(DeviceState::Connecting);
            let (epoch, _) = watch::channel(Epoch::initial());
            let mut b = Backend::new(state.clone(), epoch, crate::health::HealthTracker::new());
            state.send_replace(alien.clone());
            rx.mark_unchanged();
            match event {
                Some(event) => b.on_startup(event),
                None => b.on_registered(Epoch::initial(), LoginGen::next()),
            }
            assert_eq!(take(&mut rx), (alien, true));
        }
    }

    /// Decisions read the backend, never the cell: a value written into the cell behind the
    /// backend's back changes no decision and is overwritten by the next publication.
    #[test]
    fn decisions_do_not_read_the_cell() {
        let (state, mut rx) = watch::channel(DeviceState::Connecting);
        let (epoch, _) = watch::channel(Epoch::initial());
        let mut b = Backend::new(state.clone(), epoch, crate::health::HealthTracker::new());
        b.on_registered(Epoch::initial(), LoginGen::next());
        assert!(b.on_self_node(ExpiryAction::Reauthenticate));

        state.send_replace(DeviceState::Running);
        assert!(
            !b.on_self_node(ExpiryAction::Reauthenticate),
            "the episode is counted, not started again, whatever the cell says"
        );
        assert_eq!(*rx.borrow_and_update(), DeviceState::Reauthenticating);

        state.send_replace(DeviceState::Running);
        b.on_auth_url(url("https://login.example/1"));
        assert_eq!(
            *rx.borrow_and_update(),
            DeviceState::Reauthenticating,
            "an episode in flight hides the URL, whatever the cell says"
        );

        // A trip after the alien write: the third expired self node of the episode.
        assert!(!b.on_self_node(ExpiryAction::Reauthenticate));
        assert_eq!(*rx.borrow_and_update(), DeviceState::Expired);
    }

    /// The tunnel is blocked while the self key is expired, an automatic re-auth is under way or
    /// control removed the node (Go `NeedsLogin` by `keyExpired` or `nodeRemoved`, `local.go:7277-7284`,
    /// `:7311-7314`). A URL alone, a live key and a start-up wait do not block.
    #[test]
    fn blocked_follows_the_verdict_and_the_removal_not_the_url() {
        let (mut b, _rx, _erx) = backend();
        assert!(!b.blocked(), "before a client");
        b.on_startup(StartupEvent::Url(url("https://login.example/1")));
        assert!(!b.blocked(), "a start-up URL");
        b.on_registered(Epoch::initial(), LoginGen::next());
        assert!(!b.blocked());

        b.on_self_node(ExpiryAction::Expired);
        assert!(b.blocked(), "expired");
        b.on_self_node(ExpiryAction::Running);
        assert!(!b.blocked(), "extended");
        b.on_auth_url(url("https://login.example/2"));
        assert!(!b.blocked(), "a URL on a live key");
        assert!(b.on_self_node(ExpiryAction::Reauthenticate));
        assert!(b.blocked(), "re-authenticating");
        b.on_self_node(ExpiryAction::Running);

        b.on_poll_error(&StatusError::NodeRemoved);
        assert!(b.blocked(), "removed, whatever the key says");
        b.on_auth_url(url("https://login.example/3"));
        assert!(b.blocked(), "a URL over a removal");
        b.on_self_node(ExpiryAction::Running);
        assert!(!b.blocked(), "only a map clears the removal");
    }

    /// The self timer's verdict is not a control map: a removal stays, a URL stays, and an expired
    /// key blocks as a map's would, once.
    #[test]
    fn a_timer_verdict_keeps_the_removal_and_the_url() {
        let (mut b, mut rx, _, _) = registered();
        b.on_poll_error(&StatusError::NodeRemoved);
        assert!(!b.on_self_expiry(ExpiryAction::Running));
        assert!(b.blocked(), "the removal outlives a live verdict");
        assert_eq!(take(&mut rx).0, DeviceState::NodeRemoved);

        let (mut b, mut rx, _, _) = registered();
        let u = url("https://login.example/1");
        b.on_auth_url(u.clone());
        assert!(!b.on_self_expiry(ExpiryAction::Expired));
        assert!(b.blocked());
        assert_eq!(
            take(&mut rx).0,
            DeviceState::NeedsLogin(u.clone()),
            "the URL is still shown"
        );
        b.on_self_node(ExpiryAction::Expired);
        assert_eq!(
            take(&mut rx).0,
            DeviceState::Expired,
            "a map supersedes the URL"
        );

        let (mut b, _, _, _) = registered();
        assert!(
            b.on_self_expiry(ExpiryAction::Reauthenticate),
            "one rotating login"
        );
        assert!(b.blocked());
        assert!(
            !b.on_self_expiry(ExpiryAction::Reauthenticate),
            "counted, not repeated"
        );
    }

    /// A logout keeps the verdict and the removal (the tunnel stays withdrawn until a map decides).
    /// A removal masks the projected state, but the timer's re-auth entry still submits its login:
    /// the attempt it counted is not lost to the mask.
    #[test]
    fn a_timer_reauth_under_a_removal_still_asks_for_its_login() {
        let (mut b, mut rx, _, _) = registered();
        b.on_poll_error(&StatusError::NodeRemoved);
        assert_eq!(take(&mut rx).0, DeviceState::NodeRemoved);
        assert!(b.on_self_expiry(ExpiryAction::Reauthenticate));
        assert!(
            !b.on_self_expiry(ExpiryAction::Reauthenticate),
            "one login per episode"
        );
        assert!(b.blocked());
    }

    /// A verdict taken before registration is what registration publishes: the node never shows as
    /// running first.
    #[test]
    fn a_verdict_taken_before_registration_is_published_with_it() {
        let (mut b, mut rx, _) = backend();
        assert!(!b.on_self_expiry(ExpiryAction::Expired));
        assert_eq!(take(&mut rx), (DeviceState::Connecting, false));
        b.on_registered(Epoch::initial(), LoginGen::next());
        assert_eq!(take(&mut rx), (DeviceState::Expired, true));
        assert!(b.blocked());
    }

    #[test]
    fn a_logout_keeps_the_block() {
        let (mut b, _rx, _erx, _) = registered();
        b.on_poll_error(&StatusError::NodeRemoved);
        let LogoutStep::Closed { .. } = b.logout::<()>(|_| Err(SubmitError::Closed)) else {
            panic!("the client is gone");
        };
        assert!(b.blocked());
        b.on_self_node(ExpiryAction::Expired);
        let LogoutStep::Closed { .. } = b.logout::<()>(|_| Err(SubmitError::Closed)) else {
            panic!("the client is gone");
        };
        assert!(b.blocked());
    }

    #[test]
    fn on_old_key_expired_map_clears_health_node_removed() {
        let (mut b, _rx, _erx, _) = registered();
        b.on_poll_error(&StatusError::NodeRemoved);
        assert!(b.health.is_unhealthy(crate::health::codes::NODE_REMOVED));
        b.on_old_key_expired_map();
        assert!(
            !b.health.is_unhealthy(crate::health::codes::NODE_REMOVED),
            "expired old-key map proves the node still exists and must clear NODE_REMOVED health"
        );
    }
}

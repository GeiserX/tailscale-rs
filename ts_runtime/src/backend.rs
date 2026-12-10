//! The backend's lifecycle state: the control epoch, the login goal whose results are accepted,
//! the start-up phase, the auth URL, the self node's expiry verdict and the automatic re-auth
//! attempts, and the one writer of the [`DeviceState`] cell.
//!
//! [`Backend`] is a plain synchronous struct hosted by the
//! [`ControlRunner`](crate::control_runner::ControlRunner), as Go's `LocalBackend` is a struct
//! under `b.mu` called from the control client's status callback (`ipn/ipnlocal/local.go`).
//! Every change goes through one method per event, and the method publishes [`Backend::project`]
//! where the runner wrote the cell before this struct existed, with the same write mode:
//! `send_replace` for the start-up approval, the start-up failure and the start of the client
//! (each notifies even when the value is unchanged), `send_if_modified` for a start-up URL, a
//! login URL and a self node, and nothing for the other events, which change no published field.
//! Nothing decides from the cell's value: a decision reads this struct. The events log under the
//! runner's tracing target, as they did before this struct existed.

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
    /// The device state the last self node resolved to.
    verdict: Option<ReauthState>,
    /// Consecutive automatic re-auth attempts that have not recovered the node (see
    /// [`reauth_circuit_step`]).
    reauth_attempts: u32,
}

impl Backend {
    /// A backend in its start-up phase. `state` must hold [`DeviceState::Connecting`], the value
    /// [`project`](Self::project) gives before anything happened; nothing is published here.
    pub(crate) fn new(state: watch::Sender<DeviceState>, epoch_cell: watch::Sender<Epoch>) -> Self {
        Self {
            state,
            epoch_cell,
            epoch: Epoch::initial(),
            current_login: None,
            rotated: false,
            phase: Phase::Registering(None),
            auth_url: None,
            verdict: None,
            reauth_attempts: 0,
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
        self.state.send_replace(self.project());
    }

    /// Publish the projection if it differs from the cell's value; returns whether it did.
    fn publish_if_modified(&self) -> bool {
        let next = self.project();
        self.state.send_if_modified(|current| {
            if *current == next {
                false
            } else {
                *current = next;
                true
            }
        })
    }

    /// What the start-up registration reported (B1–B3).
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

    /// The control client is started under `epoch` and the goal `login_gen` (B4): the node is up
    /// until a status says otherwise. Publishes the state, then the epoch.
    pub(crate) fn on_registered(&mut self, epoch: Epoch, login_gen: LoginGen) {
        self.phase = Phase::Registered;
        self.epoch = epoch;
        self.current_login = Some(login_gen);
        self.publish_replace();
        self.epoch_cell.send_replace(epoch);
    }

    /// Whether `st` is accepted (B5): produced in the current epoch and, for a login result,
    /// under the current goal.
    pub(crate) fn accepts(&self, st: &Status) -> bool {
        accepts(st, self.epoch, self.current_login)
    }

    /// Control asks to authorize this machine again, for the current goal (B6).
    pub(crate) fn on_auth_url(&mut self, url: url::Url) {
        self.auth_url = Some(url);
        self.publish_if_modified();
    }

    /// A self node whose expiry resolves to `action` (B7). Runs one step of the bounded re-auth
    /// circuit breaker and publishes the result; returns whether to start the automatic re-auth
    /// now (only when the state changed into it), which the caller does with
    /// [`submit_login`](Self::submit_login) after this returns.
    pub(crate) fn on_self_node(&mut self, action: ExpiryAction) -> bool {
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
        self.auth_url = None;
        let changed = self.publish_if_modified();
        changed && step.fire_reauth
    }

    /// Submit a login goal (B8, Go `Auto.Login`), prepare-and-send: `reserve` is the client's
    /// reserved command slot, or why there is none. With a slot, allocate the goal's generation,
    /// record it as the one whose results are accepted, then send; no result can arrive before
    /// its goal is recorded. Without one the current goal stays.
    pub(crate) fn submit_login<S>(&mut self, reserve: Result<S, SubmitError>, flags: LoginFlags)
    where
        S: FnOnce(LoginGen, LoginFlags),
    {
        match reserve {
            Ok(send) => {
                let login_gen = LoginGen::next();
                self.current_login = Some(login_gen);
                self.rotated |= flags.new_node_key;
                send(login_gen, flags);
            }
            Err(SubmitError::Busy) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "control client command queue full; the current login goal stays"
                );
            }
            Err(SubmitError::Closed) => {
                tracing::debug!(target: LOG_TARGET, "control client stopped; not logging in");
            }
        }
    }

    /// Log out (B9): `submit` hands the logout under the next epoch to the client. Unless the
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

    use ts_control::{AuthKind, AuthOutcome, StatusSource};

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
        (Backend::new(state, epoch), state_rx, epoch_rx)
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

    /// B1: a start-up URL publishes `NeedsLogin` once; control re-affirming the same URL on each
    /// long-poll does not notify again, a different URL does.
    #[test]
    fn b1_a_startup_url_notifies_only_when_it_changes() {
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

    /// B2: every no-URL approval reply notifies, also with an unchanged value, as the start-up
    /// loop's `send_replace` did; a URL after it replaces it.
    #[test]
    fn b2_each_approval_reply_notifies() {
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

    /// B3: a start-up failure publishes `Failed` with its reason, from any start-up state.
    #[test]
    fn b3_a_startup_failure_publishes_failed() {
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

    /// B4: the started client publishes `Running` (also after a URL or an approval wait), then
    /// the epoch, each with a notification; the goal it was started under is the accepted one.
    #[test]
    fn b4_a_started_client_publishes_running_then_the_epoch() {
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

    /// B5: a status of another epoch, or a login result of another goal, is not accepted, and
    /// checking it changes and publishes nothing.
    #[test]
    fn b5_stale_statuses_are_not_accepted() {
        let (b, mut rx, _, goal) = registered();
        let epoch = Epoch::initial();
        assert!(b.accepts(&status(epoch, None)));
        assert!(b.accepts(&status(epoch, Some(goal))));
        assert!(!b.accepts(&status(epoch, Some(LoginGen::next()))));
        assert!(!b.accepts(&status(epoch.next(), None)));
        assert_quiet(&mut rx, &b);
    }

    /// B6: a login URL publishes `NeedsLogin`; the same URL again does not notify, a new one
    /// does, from `Running` and from `Expired`.
    #[test]
    fn b6_a_login_url_needs_login_and_notifies_only_on_change() {
        let (mut b, mut rx, _, _) = registered();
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

    /// B6: a URL does not downgrade an automatic re-auth in flight, and does not notify.
    #[test]
    fn b6_a_login_url_leaves_reauthenticating_alone() {
        let (mut b, mut rx, _, _) = registered();
        assert!(b.on_self_node(ExpiryAction::Reauthenticate));
        assert_eq!(take(&mut rx), (DeviceState::Reauthenticating, true));
        b.on_auth_url(url("https://login.example/1"));
        assert_quiet(&mut rx, &b);
        assert_eq!(b.project(), DeviceState::Reauthenticating);
    }

    /// B7: a good self node keeps `Running` without a notification and clears a login URL with
    /// one; an expired one is `Expired` when no re-auth is allowed.
    #[test]
    fn b7_a_self_node_supersedes_the_url() {
        let (mut b, mut rx, _, _) = registered();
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

    /// B7 + B8: the breaker. Entry publishes `Reauthenticating` and fires once; two more expired
    /// self nodes count without notifying and the third trips to `Expired`; the next expired self
    /// node starts a new episode and fires again (kept as on `main`); a good one recovers.
    #[test]
    fn b7_the_breaker_fires_on_entry_counts_trips_and_refires() {
        let (mut b, mut rx, _, _) = registered();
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

    /// B7 then B8: the state is published before the login is submitted, and the submitted goal
    /// becomes the accepted one.
    #[test]
    fn b8_the_reauth_login_follows_the_published_state() {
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

    /// B8 with a full or a closed queue: nothing is sent, the goal and the rotation stay, and the
    /// state and attempts B7 recorded stay (the next expired self node counts, not re-fires).
    #[test]
    fn b8_a_full_or_closed_queue_keeps_the_goal() {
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

    /// B9 with a full queue: no epoch change, the goal stays, nothing published.
    #[test]
    fn b9_a_busy_logout_changes_nothing() {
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

    /// B9 submitted or closed: the epoch moves (the cell notified), no goal is accepted any more,
    /// statuses of the old epoch are dropped, and the device state is not published.
    #[test]
    fn b9_a_logout_moves_the_epoch_and_keeps_the_state() {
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
    fn b1_b2_b4_url_then_approval_then_running() {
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

    /// B3 and B4 publish with `send_replace`: they notify even when the cell already holds the
    /// value (written here behind the backend's back, since no reachable sequence repeats it).
    #[test]
    fn b3_b4_notify_even_when_the_value_is_unchanged() {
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
            let mut b = Backend::new(state.clone(), epoch);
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
        let mut b = Backend::new(state.clone(), epoch);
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
}

/// The login-URL projection's contract, moved here with the helper it tested
/// (`control_runner::project_login_url`, deleted): the same tests, now driving [`Backend`].
#[cfg(test)]
mod login_url_projection_tests {
    use tokio::sync::watch;
    use ts_control::{Epoch, LoginGen};

    use super::{Backend, StartupEvent};
    use crate::{DeviceState, control_runner::ExpiryAction};

    fn url(s: &str) -> url::Url {
        s.parse().unwrap()
    }

    /// A started backend whose cell holds `Running`, and the cell's receiver.
    fn running() -> (Backend, watch::Receiver<DeviceState>) {
        let (tx, rx) = watch::channel(DeviceState::Connecting);
        let (epoch, _) = watch::channel(Epoch::initial());
        let mut b = Backend::new(tx, epoch);
        b.on_registered(Epoch::initial(), LoginGen::next());
        assert_eq!(*rx.borrow(), DeviceState::Running);
        (b, rx)
    }

    /// The bridge maps a surfaced re-auth URL onto `DeviceState::NeedsLogin(url)` — the fix's core:
    /// a mid-session `MachineNotAuthorized` (forwarded by the control client as a URL) becomes
    /// the "needs login" state the IPN bus turns into `browse_to_url`.
    #[test]
    fn bridge_maps_auth_url_to_needs_login() {
        let u = url("https://login.example/auth");
        let (mut b, rx) = running();

        b.on_auth_url(u.clone());

        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u));
    }

    /// No URL never drives a transition — the recovery to `Running` is the netmap self-node
    /// handler's job. A status without a URL reaches no URL method; checking whether it is
    /// accepted leaves the state untouched.
    #[test]
    fn bridge_none_leaves_state_unchanged() {
        let (b, mut rx) = running();
        rx.mark_unchanged();

        assert!(b.accepts(&ts_control::Status {
            source: ts_control::StatusSource::Client,
            epoch: Epoch::initial(),
            auth: None,
            err: None,
            logged_in: true,
            auth_cant_continue: false,
            in_map_poll: true,
            map: None,
            persist: None,
        }));

        assert!(!rx.has_changed().unwrap());
        assert_eq!(*rx.borrow(), DeviceState::Running);
    }

    /// Re-surfacing the same URL across retries does not re-fire the watch (`send_if_modified`
    /// dedupe against the published value), so a stuck re-auth does not thrash subscribers.
    #[test]
    fn bridge_same_url_does_not_refire() {
        let u = url("https://login.example/auth");
        let (mut b, mut rx) = running();
        rx.mark_unchanged();

        b.on_auth_url(u.clone()); // first: fires
        assert!(rx.has_changed().unwrap(), "first NeedsLogin fires");
        rx.mark_unchanged();
        b.on_auth_url(u); // same URL: deduped
        assert!(
            !rx.has_changed().unwrap(),
            "the same re-auth URL must not re-fire the state watch"
        );
    }

    /// A genuinely different re-auth URL after a prior one fires again (the dedupe tracks changes,
    /// it does not pin the first URL forever).
    #[test]
    fn bridge_new_url_after_prior_fires() {
        let a = url("https://login.example/a");
        let bu = url("https://login.example/b");
        let (mut b, rx) = running();

        b.on_auth_url(a);
        b.on_auth_url(bu.clone());

        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(bu));
    }

    /// End-to-end of the *clear* contract: after the bridge sets `NeedsLogin`, the netmap self-node
    /// path (the next good self node) flips back to `Running`. This pins that the bridge does NOT
    /// need a `None`-clear arm — recovery is owned elsewhere.
    #[test]
    fn running_netmap_clears_needs_login() {
        let u = url("https://login.example/auth");
        let (mut b, rx) = running();

        b.on_auth_url(u.clone());
        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u));

        // The self-node handler's recovery transition (next good netmap self-node → Running).
        assert!(!b.on_self_node(ExpiryAction::Running));
        assert_eq!(*rx.borrow(), DeviceState::Running);
    }

    /// The bridge must NOT clobber an in-flight automatic re-auth. While the backend is
    /// `Reauthenticating`, an auth URL surfaced by the rotated re-register must leave the state
    /// UNTOUCHED: flipping to `NeedsLogin` would surface a misleading `browse_to_url` on a headless
    /// node and, by leaving `Reauthenticating`, re-arm a second node-key rotation that loses the
    /// original `OldNodeKey` anchor. The auto-reauth path owns the state until it recovers to
    /// `Running` or trips to `Expired`.
    #[test]
    fn bridge_does_not_clobber_reauthenticating() {
        let u = url("https://login.example/auth");
        let (mut b, rx) = running();
        assert!(b.on_self_node(ExpiryAction::Reauthenticate));
        assert_eq!(*rx.borrow(), DeviceState::Reauthenticating);

        b.on_auth_url(u);

        assert_eq!(
            *rx.borrow(),
            DeviceState::Reauthenticating,
            "a surfaced auth URL must not downgrade an in-flight auto-reauth to NeedsLogin"
        );
    }

    /// The no-clobber guard is scoped to `Reauthenticating` only. From `Running` and `Expired` a
    /// surfaced URL still drives `NeedsLogin`, so an ordinary interactive re-auth is unaffected.
    /// Before the client is started (`Connecting`) URLs come from the start-up registration, which
    /// drives `NeedsLogin` too.
    #[test]
    fn bridge_still_sets_needs_login_from_non_reauthenticating() {
        let u = url("https://login.example/auth");
        for expired in [false, true] {
            let (mut b, rx) = running();
            if expired {
                b.on_self_node(ExpiryAction::Expired);
                assert_eq!(*rx.borrow(), DeviceState::Expired);
            }
            b.on_auth_url(u.clone());
            assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u.clone()));
        }

        let (tx, rx) = watch::channel(DeviceState::Connecting);
        let (epoch, _) = watch::channel(Epoch::initial());
        let mut b = Backend::new(tx, epoch);
        b.on_startup(StartupEvent::Url(u.clone()));
        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u));
    }
}

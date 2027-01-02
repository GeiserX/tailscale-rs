//! The backend's lifecycle state: the control epoch, the login goal whose results are accepted,
//! the start-up phase, the auth URL and the self node's expiry. The backend is
//! the only writer of the [`DeviceState`] cell.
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
use ts_control::{AuthKind, Epoch, LoginFlags, LoginGen, Status, SubmitError};

use crate::{
    DeviceState, RegistrationError,
    control_runner::{LOG_TARGET, LoginProgress, accepts, plain_text},
};

/// What the client's first registration reported before it succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartupEvent {
    /// Control asks for interactive authorization at this URL.
    Url(url::Url),
    /// The URL is used up: control asks for nothing until the client has registered again.
    UrlGone,
    /// The node is registered but waits for an admin's approval, with no URL to open.
    Approval,
    /// Registration failed; the client backs off and tries again.
    Failed(RegistrationError),
}

/// Where the client's first registration is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// Registering; the last thing the registration loop reported, if anything.
    Registering(Option<Registering>),
    /// Control authorized the node.
    Registered,
    /// The last start-up attempt failed and the next one is pending, or a logout ended them.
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
    /// The run loop ended. The epoch moved. If `rotated`, a login may have
    /// replaced the start-up key, so expiring it directly is unsafe.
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

/// A single automatic login is allowed between two live self maps. An expired
/// replacement key or a rejection cannot start another rotation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expiry {
    Live,
    Expired,
    Pending(ts_keys::NodePublicKey),
    Spent,
}

/// The automatic login of an ephemeral node that control removed: one between two network maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Relogin {
    /// No map came since the last one, or the node may not log in by itself.
    Spent,
    /// A map with a live key came, so a removal may start one.
    Ready,
    /// The removal came. The login waits for its turn.
    Waiting,
    /// The client has the login, and control has not answered it. The poll with the old key can go on.
    Sent(OldKey),
    /// Control took the login. The next map shows the node.
    Accepted,
}

/// What control said last about the old key while the automatic login is on its way. It decides what
/// stands if that login fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OldKey {
    /// Control removed the node.
    Removed,
    /// A map showed the node again, with a live key.
    Live,
    /// The node is there again, but its key has expired.
    Expired,
}

const NEEDS_A_PERSON: &str = "needs a person to log it in again";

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
    /// The goal is still the one of the start. The client repeats it after a refusal, and only it.
    start_goal: bool,
    /// Any submitted login can regenerate the key, even on an unflagged request.
    rotated: bool,
    phase: Phase,
    /// Whether control has sent a network map with this node. Until then a registered node is still
    /// connecting: Go reports `Starting` and `Running` only with a netmap (`nextStateLocked`,
    /// `ipn/ipnlocal/local.go:7251-7332`).
    mapped: bool,
    /// Whether the last map said that an admin approved this node. An admin can take that back. As
    /// in Go (`nextStateLocked`, v1.106.8 `ipn/ipnlocal/local.go:7392-7433`), a removal and an
    /// expired key come first.
    authorized: bool,
    /// Record the first receipt of each distinct URL (Go ipn/ipnlocal/local.go:4637-4640).
    auth_url: Option<(url::Url, tokio::time::Instant)>,
    /// One sender per explicit goal. Dropping it signals replacement or logout.
    login_events: Option<watch::Sender<Option<AuthKind>>>,
    /// Control accepted the explicit login, and no map came since. What is known of an expiry or a
    /// removal is from before that login.
    accepted: bool,
    /// Control called the new key of the login under way expired too. The client goes on trying, but
    /// nothing says that it can succeed.
    new_key_expired: bool,
    /// Go ipn/ipnlocal/local.go:1954-1958,2002,7278-7284. A map 404 can
    /// arrive before the first self node and survives registration retries.
    node_removed: bool,
    /// While this login runs, the removal blocks nothing and [`node_removed`](Self::node_removed) is
    /// off: the host keeps its routes and DNS servers, so nothing goes around an exit node.
    relogin: Relogin,
    expiry: Expiry,
    /// `Running` stays out of the cell until [`release_running`](Self::release_running) gets this number.
    running_hold: Option<u64>,
    /// How many holds there were.
    running_holds: u64,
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
            start_goal: false,
            rotated: false,
            phase: Phase::Registering(None),
            mapped: false,
            authorized: true,
            auth_url: None,
            login_events: None,
            accepted: false,
            new_key_expired: false,
            node_removed: false,
            relogin: Relogin::Spent,
            expiry: Expiry::Live,
            running_hold: None,
            running_holds: 0,
            health,
        }
    }

    /// The device state this backend's fields describe. The cell holds this value after every
    /// method returns, except for a `Running` that is [held](Self::hold_running).
    pub(crate) fn project(&self) -> DeviceState {
        match &self.phase {
            Phase::Failed(reason) => DeviceState::Failed(reason.clone()),
            Phase::Registering(None) => DeviceState::Connecting,
            Phase::Registering(Some(Registering::Url(url))) => DeviceState::NeedsLogin(url.clone()),
            Phase::Registering(Some(Registering::Approval)) => DeviceState::NeedsMachineAuth,
            Phase::Registered if self.relogin_needed() => DeviceState::Reauthenticating,
            Phase::Registered if self.node_removed => match &self.auth_url {
                Some((url, _)) => DeviceState::NeedsLogin(url.clone()),
                None if self.renewing() => DeviceState::Reauthenticating,
                None => DeviceState::NodeRemoved,
            },
            Phase::Registered => match (self.expiry, self.shown_url()) {
                // A URL does not override an automatic re-auth in flight: on a headless auth-key
                // node nobody can visit it.
                (Expiry::Pending(_), _) if !self.new_key_expired => DeviceState::Reauthenticating,
                (_, Some(url)) => DeviceState::NeedsLogin(url.clone()),
                (Expiry::Expired | Expiry::Spent, None) if self.renewing() => {
                    DeviceState::Reauthenticating
                }
                (Expiry::Expired | Expiry::Pending(_) | Expiry::Spent, None) => {
                    DeviceState::Expired
                }
                (Expiry::Live, None) if !self.mapped => DeviceState::Connecting,
                (Expiry::Live, None) if !self.authorized => DeviceState::NeedsMachineAuth,
                (Expiry::Live, None) => DeviceState::Running,
            },
        }
    }

    /// The login URL to show. The automatic login can get one while the old key is live again. Nobody
    /// has to open that one, so it shows only to a program that logs in.
    fn shown_url(&self) -> Option<&url::Url> {
        let hidden = self.relogin == Relogin::Sent(OldKey::Live) && self.login_events.is_none();
        self.auth_url
            .as_ref()
            .filter(|_| !hidden)
            .map(|(url, _)| url)
    }

    /// Whether a login that the program started is under way, or control took it and the map that
    /// shows its effect is still to come. Go's `tsnet.Server.Up` waits through both
    /// (v1.106.8 `tsnet/tsnet.go:622-631`), so neither may show as a settled state. A login whose new
    /// key control calls expired too is not under way in this sense.
    fn renewing(&self) -> bool {
        (self.login_events.is_some() && !self.new_key_expired) || self.accepted
    }

    /// Whether the tunnel is blocked: the self key expired, an automatic re-auth is under way, or
    /// control removed the node (Go `NeedsLogin` by `keyExpired` or `nodeRemoved`,
    /// `ipn/ipnlocal/local.go:7277-7284`, `:7311-7314`). A login URL alone does not block.
    pub(crate) fn blocked(&self) -> bool {
        self.expiry != Expiry::Live || self.node_removed
    }

    /// The goal whose results are accepted.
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

    /// Until [`release_running`](Self::release_running), a node that gets to `Running` keeps the state
    /// that it shows. For a map whose addresses are on their way to the netstack: a program that sees
    /// `Running` may dial and listen at once. A node that shows `Running` already goes on doing so.
    pub(crate) fn hold_running(&mut self) {
        if *self.state.borrow() != DeviceState::Running {
            self.running_holds += 1;
            self.running_hold = Some(self.running_holds);
        }
    }

    /// The number of the last hold, if it still stands.
    pub(crate) fn running_hold(&self) -> Option<u64> {
        self.running_hold
    }

    /// End the hold `number`. An earlier one says nothing about the map of a later one.
    pub(crate) fn release_running(&mut self, number: u64) {
        if self.running_hold == Some(number) {
            self.running_hold = None;
            self.publish_if_modified();
        }
    }

    fn holds_back(&self, next: &DeviceState) -> bool {
        self.running_hold.is_some() && *next == DeviceState::Running
    }

    /// Publish the projection, waking watchers whatever the cell held.
    fn publish_replace(&self) {
        let next = self.project();
        if self.holds_back(&next) {
            return;
        }
        #[cfg(test)]
        PUBLISHED.with_borrow_mut(|sent| sent.push(next.clone()));
        self.state.send_replace(next);
    }

    /// Publish the projection if it differs from the cell's value; returns whether it did.
    fn publish_if_modified(&self) -> bool {
        let next = self.project();
        if self.holds_back(&next) {
            return false;
        }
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
            StartupEvent::UrlGone => {
                if !self.refused() {
                    self.phase = Phase::Registering(None);
                    self.publish_if_modified();
                }
            }
            StartupEvent::Approval => {
                self.phase = Phase::Registering(Some(Registering::Approval));
                self.publish_replace();
            }
            StartupEvent::Failed(reason) => {
                // Registration retries after a failure, so the same reason can repeat on every
                // attempt; watchers hear of it once.
                if reason.is_permanent() || !self.refused() {
                    self.phase = Phase::Failed(reason);
                    self.publish_if_modified();
                }
            }
        }
    }

    /// Whether the last answer control gave about this node's credentials refused them. A network or
    /// HTTP error, or a login URL that ran out, says nothing about them, so the refusal stands.
    pub(crate) fn refused(&self) -> bool {
        matches!(&self.phase, Phase::Failed(reason) if reason.is_permanent())
    }

    /// Whether that refusal was about the node key itself, so that no login with it can succeed.
    pub(crate) fn key_refused(&self) -> bool {
        use RegistrationError::{KeyExpired, TailnetLocked};
        matches!(&self.phase, Phase::Failed(KeyExpired | TailnetLocked))
    }

    /// The control client is started under `epoch` and registers for the goal `login_gen`.
    pub(crate) fn on_started(&mut self, epoch: Epoch, login_gen: LoginGen) {
        self.epoch = epoch;
        self.current_login = Some(login_gen);
        self.start_goal = true;
        self.epoch_cell.send_replace(epoch);
    }

    /// The first registration carries a new node key, so control may hold another key than the one
    /// this device started with ([`LogoutStep::Closed`]).
    pub(crate) fn on_new_key_sent(&mut self) {
        self.rotated = true;
    }

    /// Whether the client's first registration has not succeeded yet.
    pub(crate) fn registering(&self) -> bool {
        !matches!(self.phase, Phase::Registered)
    }

    /// Control took a new node key at the first registration: an expiry known so far is the old
    /// key's. The report of that registration publishes the change.
    pub(crate) fn on_first_new_key(&mut self) {
        self.expiry = Expiry::Live;
    }

    /// Whether the client goes on by itself with the login that it was started with.
    pub(crate) fn repeats_start(&self) -> bool {
        self.registering() && self.start_goal
    }

    /// The stored Tailnet Lock is gone. If it held the first registration back, that goes on with its
    /// next try, so the refusal is over. A login that took its place has ended with the refusal, so the
    /// program has to log in again.
    pub(crate) fn on_lock_removed(&mut self) {
        if self.repeats_start()
            && matches!(&self.phase, Phase::Failed(RegistrationError::TailnetLocked))
        {
            self.phase = Phase::Registering(None);
            self.publish_if_modified();
        }
    }

    /// The first registration succeeded: the node is up with the first map that names it
    /// ([`on_self_node`](Self::on_self_node)), until a status says otherwise.
    pub(crate) fn on_registered(&mut self) {
        self.phase = Phase::Registered;
        self.publish_replace();
    }

    /// Whether `st` is accepted: produced in the current epoch and, for a login result,
    /// under the current goal.
    pub(crate) fn accepts(&self, st: &Status) -> bool {
        accepts(st, self.epoch, self.current_login)
    }

    /// Control asks to authorize this machine again, for the current goal.
    pub(crate) fn on_auth_url(&mut self, url: url::Url) {
        self.take_url(url);
        self.publish_if_modified();
    }

    fn take_url(&mut self, url: url::Url) {
        if self.auth_url.as_ref().is_none_or(|(old, _)| *old != url) {
            self.auth_url = Some((url, tokio::time::Instant::now()));
        }
    }

    /// Go StartLoginInteractiveAs (ipn/ipnlocal/local.go:5021-5042).
    /// Re-emit a usable prompt without cancelling its follow-up or generating a key.
    pub(crate) fn resume_login(&mut self) -> Option<LoginProgress> {
        let (url, since) = self.auth_url.as_ref()?;
        if since.elapsed() >= core::time::Duration::from_secs(167 * 3600) {
            return None;
        }
        let event = AuthKind::Url(url.clone());
        self.take_over_auto_login();
        let events = self
            .login_events
            .get_or_insert_with(|| watch::Sender::new(None));
        events.send_replace(Some(event));
        let rx = events.subscribe();
        self.publish_replace();
        Some(rx)
    }

    fn take_over_auto_login(&mut self) {
        if matches!(self.expiry, Expiry::Pending(_) | Expiry::Expired) {
            self.expiry = Expiry::Spent;
        }
    }

    /// Only called after reserving and submitting the goal. A failed submission
    /// leaves both the pending URL and its subscribers intact.
    pub(crate) fn watch_login(&mut self) -> LoginProgress {
        self.take_over_auto_login();
        if self.relogging_in() {
            // The login of the program takes the place of the automatic one.
            self.on_relogin_sent();
        }
        self.auth_url = None;
        let (tx, rx) = watch::channel(None);
        self.login_events = Some(tx);
        self.accepted = false;
        self.new_key_expired = false;
        if self.refused() {
            // The new login takes the place of the first registration that was refused.
            self.phase = Phase::Registering(None);
        }
        self.publish_if_modified();
        rx
    }

    /// Accepted results only. Committed-key maps while a URL is pending are
    /// not a completed login (Go ipn/ipnlocal/local.go:2045-2048).
    pub(crate) fn login_event(&mut self, kind: &AuthKind) {
        match kind {
            AuthKind::Failed(failure) => {
                // Another failure, such as one of the network, says nothing about the key.
                self.new_key_expired |=
                    RegistrationError::from(&*failure.error) == RegistrationError::KeyExpired;
            }
            _ => self.new_key_expired = false,
        }
        let terminal = matches!(kind, AuthKind::Succeeded | AuthKind::Rejected(_));
        if terminal || matches!(kind, AuthKind::NeedsMachineApproval | AuthKind::UrlGone) {
            self.auth_url = None;
        }
        if matches!(kind, AuthKind::NeedsMachineApproval) {
            // The client gets no map until an admin approves the node, so no map can say this. The
            // next one tells whether the approval is there.
            self.authorized = false;
        }
        if terminal && let Some(events) = self.login_events.take() {
            // The committed key may have expired during the explicit
            // login. Do not let a queued old map start another rotation.
            self.take_over_auto_login();
            self.accepted = matches!(kind, AuthKind::Succeeded);
            // The state first, so that whoever sees the end of the login sees its state too.
            self.publish_if_modified();
            events.send_replace(Some(kind.clone()));
            return;
        }
        self.publish_if_modified();
        if let Some(events) = &self.login_events {
            events.send_replace(Some(kind.clone()));
        }
    }

    /// Whether the automatic login after a removal is under way.
    fn relogging_in(&self) -> bool {
        matches!(
            self.relogin,
            Relogin::Waiting | Relogin::Sent(_) | Relogin::Accepted
        )
    }

    /// Whether the node has no live key while that login is under way.
    fn relogin_needed(&self) -> bool {
        self.relogging_in() && self.relogin != Relogin::Sent(OldKey::Live)
    }

    /// Whether `error` is a removal that the one automatic login may answer.
    pub(crate) fn can_log_in_again(&self, error: &ts_control::StatusError) -> bool {
        matches!(error, ts_control::StatusError::NodeRemoved)
            && self.relogin == Relogin::Ready
            && self.current_login.is_some()
            && self.login_events.is_none()
            && !self.blocked()
    }

    /// Control removed the node, and it is going to log in again by itself.
    pub(crate) fn on_removed_for_now(&mut self) {
        self.relogin = Relogin::Waiting;
        self.auth_url = None;
        self.publish_if_modified();
    }

    /// Whether the login of [`on_removed_for_now`](Self::on_removed_for_now) still waits for its
    /// turn.
    pub(crate) fn awaits_relogin(&self) -> bool {
        self.relogin == Relogin::Waiting
    }

    /// The client has that login, or the one of the program that replaces it.
    pub(crate) fn on_relogin_sent(&mut self) {
        if !matches!(self.relogin, Relogin::Sent(_)) {
            self.relogin = Relogin::Sent(OldKey::Removed);
        }
    }

    /// Control has not answered yet, or the login waits: say that the node was removed. Only an
    /// answer uses the login up, because a removal shows just when a lost network comes back.
    pub(crate) fn on_relogin_delayed(&mut self) {
        if self.relogging_in()
            && !matches!(self.relogin, Relogin::Sent(OldKey::Live | OldKey::Expired))
        {
            self.health.set_node_removed_while("is logging in again");
        }
    }

    /// That login cannot bring the node back by itself. What control said last about the old key
    /// stands. If that is the removal, the node says `why`.
    pub(crate) fn on_relogin_over(&mut self, why: &str) {
        match self.relogin {
            Relogin::Ready | Relogin::Spent => {}
            Relogin::Sent(OldKey::Live) => {
                self.relogin = Relogin::Ready;
                self.auth_url = None;
                self.publish_if_modified();
            }
            Relogin::Sent(OldKey::Expired) => {
                self.relogin = Relogin::Spent;
                // This login was the one that an expiry may start.
                self.expiry = Expiry::Spent;
                self.publish_if_modified();
            }
            Relogin::Waiting | Relogin::Sent(OldKey::Removed) | Relogin::Accepted => {
                self.withdraw_relogin(why);
            }
        }
    }

    /// While the login is on its way, control said this about the old key. A login that waits for a
    /// person does not hold the tunnel up, so without a live key it is over.
    fn set_old_key(&mut self, old: OldKey) {
        self.relogin = Relogin::Sent(old);
        if old != OldKey::Live && self.auth_url.is_some() {
            self.on_relogin_over(NEEDS_A_PERSON);
        }
        self.publish_if_modified();
    }

    /// The node has no key that it can use, whatever control said about the old one: the removal
    /// stands, for this reason.
    fn withdraw_relogin(&mut self, why: &str) {
        self.relogin = Relogin::Spent;
        self.accepted = false;
        self.node_removed = true;
        self.health.set_node_removed_while(why);
        self.publish_if_modified();
    }

    /// Take an answer to that login.
    pub(crate) fn on_relogin_answer(&mut self, kind: &AuthKind) {
        if !matches!(self.relogin, Relogin::Sent(_)) {
            return;
        }
        match kind {
            AuthKind::Succeeded => {
                self.relogin = Relogin::Accepted;
                self.publish_if_modified();
            }
            AuthKind::Rejected(reason) => self.on_relogin_over(&format!(
                "could not log in again with its auth key ({}). Log in to reconnect",
                plain_text(reason)
            )),
            // While the old key is live, the node does not need that person. The client keeps the
            // login, in case the old key ends.
            AuthKind::Url(_) if self.relogin == Relogin::Sent(OldKey::Live) => {}
            AuthKind::Url(url) => {
                // With the URL, so that nobody sees the node as removed or expired in between.
                self.take_url(url.clone());
                self.on_relogin_over(NEEDS_A_PERSON);
            }
            // Control took the new key, so the old one is over also if it was live.
            AuthKind::NeedsMachineApproval => {
                self.auth_url = None;
                self.withdraw_relogin("logged in again, and an admin has to approve it");
            }
            AuthKind::Failed(failure)
                if RegistrationError::from(&*failure.error) == RegistrationError::KeyExpired =>
            {
                // Control did not take the new key. But the client goes on with that one and no longer
                // polls with the old one.
                self.auth_url = None;
                self.withdraw_relogin("could not log in again, because control calls its new key expired. Log in to reconnect");
            }
            AuthKind::Failed(_) => self.on_relogin_delayed(),
            _ => {}
        }
    }

    /// Only an accepted map-poll 404 signals removal. Repeating the same error
    /// does not wake watchers, and other errors do not clear the warning.
    /// Returns true on entry so the runner can request a full projection.
    pub(crate) fn on_poll_error(&mut self, error: &ts_control::StatusError) -> bool {
        if !matches!(error, ts_control::StatusError::NodeRemoved) {
            self.on_relogin_delayed();
            return false;
        }
        match self.relogin {
            // Of a poll with the old key.
            Relogin::Waiting | Relogin::Sent(OldKey::Removed) => return false,
            // A map came in between.
            Relogin::Sent(OldKey::Live | OldKey::Expired) => {
                self.set_old_key(OldKey::Removed);
                return true;
            }
            Relogin::Accepted => {
                self.on_relogin_over("logged in again, and was removed again. Log in to reconnect");
                return true;
            }
            Relogin::Ready | Relogin::Spent => self.relogin = Relogin::Spent,
        }
        // Control does not know the node after its login either.
        self.accepted = false;
        if self.node_removed {
            self.publish_if_modified();
            return false;
        }
        self.node_removed = true;
        self.health.set_node_removed(true);
        // Discard an old prompt, but let a new interactive login show its URL.
        self.auth_url = None;
        self.publish_if_modified();
        true
    }

    /// Only a live map clears removal (Go ipn/ipnlocal/local.go:1995-2002).
    /// Pass the key when expired. Old-key maps during a login cannot replace
    /// that goal or spend another attempt (control/controlclient/direct.go:717-722).
    pub(crate) fn on_self_node(
        &mut self,
        expired: Option<ts_keys::NodePublicKey>,
        authorized: bool,
    ) {
        self.mapped = true;
        self.authorized = authorized;
        self.accepted = false;
        self.node_removed = false;
        self.health.set_node_removed(false);
        // The client ends the poll with the old key before it reports that control took the new one,
        // so this map is of the old key. It neither ends the login nor starts another.
        if matches!(self.relogin, Relogin::Sent(_)) {
            self.set_old_key(match expired {
                None => OldKey::Live,
                Some(_) => OldKey::Expired,
            });
            return;
        }
        self.relogin = match expired {
            None => Relogin::Ready,
            Some(_) => Relogin::Spent,
        };
        if self.login_events.is_none()
            && !matches!(self.expiry, Expiry::Pending(key) if expired == Some(key))
        {
            self.auth_url = None;
        }
        self.expiry = match (expired, self.expiry) {
            (None, _) => Expiry::Live,
            (Some(_), Expiry::Live) => Expiry::Expired,
            (Some(key), Expiry::Pending(old)) if key != old => Expiry::Spent,
            (_, previous) => previous,
        };
        self.publish_if_modified();
    }

    /// A clock verdict cannot clear a removal or an outstanding URL. It is about the old key, so it
    /// never ends the login after a removal.
    pub(crate) fn on_self_expiry(&mut self) {
        if self.relogin == Relogin::Sent(OldKey::Live) {
            self.set_old_key(OldKey::Expired);
        } else if !self.relogging_in() && self.expiry == Expiry::Live {
            self.expiry = Expiry::Expired;
        }
        self.publish_if_modified();
    }

    /// Follow the published state, including the removal and URL precedence.
    /// Logout retires the goal even if the last state still reads Expired.
    pub(crate) fn can_auto_login(&self) -> bool {
        self.current_login.is_some()
            && self.login_events.is_none()
            && self.expiry == Expiry::Expired
            && self.project() == DeviceState::Expired
    }

    pub(crate) fn on_auto_login(&mut self, key: ts_keys::NodePublicKey) {
        self.expiry = Expiry::Pending(key);
        self.new_key_expired = false;
        self.publish_if_modified();
    }

    pub(crate) fn on_login_rejected(&mut self) {
        if matches!(self.expiry, Expiry::Pending(_)) {
            self.expiry = Expiry::Spent;
            self.auth_url = None;
            self.publish_if_modified();
        }
    }

    /// Submit a login goal (Go `Auto.Login`), prepare-and-send: `reserve` is the client's
    /// reserved command slot, or why there is none. With a slot, allocate the goal's generation,
    /// record it as the one whose results are accepted, then send; no result can arrive before
    /// its goal is recorded. Without one the current goal stays.
    pub(crate) fn submit_login<S>(
        &mut self,
        reserve: Result<S, SubmitError>,
        flags: LoginFlags,
    ) -> Result<(), SubmitError>
    where
        S: FnOnce(LoginGen, LoginFlags),
    {
        match reserve {
            Ok(send) => {
                let login_gen = LoginGen::next();
                self.current_login = Some(login_gen);
                self.start_goal = false;
                // Even an unflagged login may regenerate after NodeKeyExpired
                // (Go control/controlclient/direct.go:536-547).
                self.rotated = true;
                send(login_gen, flags);
                Ok(())
            }
            Err(SubmitError::Busy) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "control client command queue full; the current login goal stays"
                );
                Err(SubmitError::Busy)
            }
            Err(SubmitError::Closed) => {
                tracing::debug!(target: LOG_TARGET, "control client stopped; not logging in");
                Err(SubmitError::Closed)
            }
        }
    }

    /// Log out: `submit` hands the logout under the next epoch to the client. Unless the
    /// queue is full, the epoch moves (the cell first) and no login goal is current any more.
    /// The first registration has failed for good then: nothing registers this device again, so
    /// whoever waits for it is told. Whoever waits for a later login sees the state without it.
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
        self.login_events = None;
        self.accepted = false;
        self.on_relogin_over("logged out while it was logging in again");
        // The automatic login has ended too.
        if matches!(self.expiry, Expiry::Pending(_)) {
            self.expiry = Expiry::Spent;
        }
        if self.registering() {
            self.phase = Phase::Failed(RegistrationError::LoggedOut);
        }
        self.publish_if_modified();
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
        b.on_started(Epoch::initial(), goal);
        b.on_registered();
        b.on_self_node(None, true);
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

    fn expired_key() -> ts_keys::NodePublicKey {
        ts_keys::NodePrivateKey::random().public_key()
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

    /// A new login, or the removal of the stored lock, ends the refusal of the first registration: a
    /// wait after it does not end with the old answer.
    #[test]
    fn a_new_try_ends_the_refusal_of_the_first_registration() {
        for reason in [
            RegistrationError::AuthRejected("spent key".into()),
            RegistrationError::KeyExpired,
            RegistrationError::TailnetLocked,
        ] {
            let locked = reason == RegistrationError::TailnetLocked;
            let refused = DeviceState::Failed(reason.clone());
            let (mut b, mut rx, _) = backend();
            b.on_started(Epoch::initial(), LoginGen::next());
            b.on_startup(StartupEvent::Failed(reason.clone()));
            assert_eq!(take(&mut rx), (refused.clone(), true));
            b.on_lock_removed();
            let after = if locked {
                DeviceState::Connecting
            } else {
                refused.clone()
            };
            assert_eq!(take(&mut rx), (after, locked));

            b.on_startup(StartupEvent::Failed(reason));
            assert_eq!(take(&mut rx).0, refused);
            drop(b.watch_login());
            assert_eq!(take(&mut rx), (DeviceState::Connecting, true));
            assert!(b.registering() && !b.refused());
        }
    }

    /// A login that took the place of the first registration ends with its refusal, and nothing repeats
    /// it. So the refusal stays without the lock, and the program can log in again.
    #[test]
    fn a_refused_login_stays_refused_when_the_lock_goes() {
        let (mut b, _rx, _) = backend();
        b.on_started(Epoch::initial(), LoginGen::next());
        assert!(b.repeats_start());
        b.submit_login(Ok(|_, _| ()), LoginFlags::default())
            .unwrap();
        b.on_startup(StartupEvent::Failed(RegistrationError::TailnetLocked));
        b.on_lock_removed();
        assert!(b.refused());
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

    /// A used-up URL is withdrawn at once, so nobody is sent to it, and the next failure shows.
    #[test]
    fn a_used_up_url_is_withdrawn() {
        let visit = url("https://login.example/1");
        let (mut b, mut rx, _) = backend();
        b.on_startup(StartupEvent::Url(visit.clone()));
        rx.mark_unchanged();
        b.on_startup(StartupEvent::UrlGone);
        assert_eq!(take(&mut rx), (DeviceState::Connecting, true));

        let (mut b, mut rx, ..) = registered();
        b.on_auth_url(visit);
        let progress = b.watch_login();
        b.on_auth_url(url("https://login.example/2"));
        rx.mark_unchanged();
        b.login_event(&AuthKind::UrlGone);
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
        assert_eq!(*progress.borrow(), Some(AuthKind::UrlGone));
        assert!(b.resume_login().is_none(), "no prompt to show again");
        assert!(progress.has_changed().is_ok(), "the login goes on");
    }

    /// A logout ends a first registration for good, whatever it last reported, and tells whoever
    /// waits for it without a limit.
    #[tokio::test]
    async fn a_logout_fails_the_first_registration() {
        for before in [
            None,
            Some(StartupEvent::Url(url("https://login.example/1"))),
            Some(StartupEvent::Approval),
            Some(StartupEvent::Failed(RegistrationError::NetworkUnreachable)),
        ] {
            let (mut b, mut rx, _) = backend();
            b.on_started(Epoch::initial(), LoginGen::next());
            if let Some(event) = before {
                b.on_startup(event);
            }
            rx.mark_unchanged();
            let step = b.logout(Ok::<_, SubmitError>);
            assert!(matches!(step, LogoutStep::Submitted(_)));
            let failed = DeviceState::Failed(RegistrationError::LoggedOut);
            assert_eq!(take(&mut rx), (failed, true));
            assert_eq!(
                crate::device_state::wait_for_running(rx, None).await,
                Err(RegistrationError::LoggedOut)
            );
        }
    }

    /// The first registration publishes `Connecting`, whatever was shown before it, and the first
    /// map that names this node publishes `Running`. A poll error in between does not. The goal the
    /// client was started under is the accepted one.
    #[test]
    fn a_registered_node_runs_with_its_first_map() {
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
            b.on_started(Epoch::initial(), goal);
            b.on_registered();
            assert_eq!(take(&mut rx), (DeviceState::Connecting, true));
            b.on_poll_error(&StatusError::Poll(std::sync::Arc::new(
                ts_control::Error::NetworkError(ts_control::Operation::MapRequest),
            )));
            assert_quiet(&mut rx, &b);
            b.on_self_node(None, true);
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
        b.on_self_node(None, true);
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
        b.on_poll_error(&StatusError::NodeRemoved);
        assert_eq!(take(&mut rx), (DeviceState::NodeRemoved, true));
        b.on_self_node(Some(expired_key()), true);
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
        b.on_started(Epoch::initial(), LoginGen::next());
        b.on_registered();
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

        b.on_self_node(None, true);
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

        b.on_self_node(Some(expired_key()), true);
        assert_eq!(take(&mut rx), (DeviceState::Expired, true));
        b.on_auth_url(u2.clone());
        assert_eq!(take(&mut rx), (DeviceState::NeedsLogin(u2), true));
    }

    #[test]
    fn completed_login_has_no_prompt_to_resume() {
        for result in [
            AuthKind::Succeeded,
            AuthKind::NeedsMachineApproval,
            AuthKind::Rejected("denied".into()),
        ] {
            let (mut b, ..) = registered();
            b.on_auth_url(url("https://login.example/prompt"));
            b.login_event(&result);
            assert!(b.resume_login().is_none());
        }
    }

    /// A URL does not downgrade an automatic re-auth in flight, and does not notify. Leaving
    /// `Reauthenticating` for `NeedsLogin` would show a `browse_to_url` nobody can follow on a
    /// headless node, and would arm a second node-key rotation that loses the `OldNodeKey` anchor.
    #[test]
    fn a_login_url_leaves_reauthenticating_alone() {
        let (mut b, mut rx, ..) = registered();
        b.on_self_expiry();
        b.on_auto_login(expired_key());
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
        b.on_self_node(None, true);
        assert_quiet(&mut rx, &b);
        b.on_auth_url(url("https://login.example/1"));
        rx.mark_unchanged();
        b.on_self_node(None, true);
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
        b.on_self_node(Some(expired_key()), true);
        assert_eq!(take(&mut rx), (DeviceState::Expired, true));
        b.on_self_node(Some(expired_key()), true);
        assert_quiet(&mut rx, &b);
        b.on_self_node(None, true);
        assert_eq!(take(&mut rx), (DeviceState::Running, true));
    }

    #[test]
    fn rejection_spends_one_login_until_a_live_map() {
        let (mut b, mut rx, ..) = registered();
        let key = expired_key();
        b.on_self_node(Some(key), true);
        assert!(b.can_auto_login());
        b.on_auto_login(key);
        assert_eq!(take(&mut rx).0, DeviceState::Reauthenticating);
        b.on_login_rejected();
        assert_eq!(take(&mut rx).0, DeviceState::Expired);
        b.on_self_node(Some(key), true);
        assert!(!b.can_auto_login());
        b.on_self_node(None, true);
        b.on_self_expiry();
        assert!(b.can_auto_login());
    }

    /// The re-auth state is published before the login is submitted, and the submitted goal
    /// becomes the accepted one.
    #[test]
    fn the_reauth_login_follows_the_published_state() {
        let (mut b, rx, _, old) = registered();
        let sent = Sent::default();
        b.on_self_expiry();
        assert!(b.can_auto_login());
        let observed = RefCell::new(None);
        b.submit_login(
            Ok(|login_gen, flags| {
                *observed.borrow_mut() = Some(rx.borrow().clone());
                sent.borrow_mut().push((login_gen, flags));
            }),
            NEW_KEY,
        )
        .unwrap();
        assert_eq!(
            observed.into_inner(),
            Some(DeviceState::Expired),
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

    /// A start with a new node key can have changed the key at control before its result is here. So a
    /// logout after the client ended does not claim to expire it.
    #[test]
    fn a_logout_after_a_start_with_a_new_key_knows_of_it() {
        let (mut b, _rx, _, _) = registered();
        b.on_new_key_sent();
        assert!(matches!(
            b.logout(|_| Err::<(), _>(SubmitError::Closed)),
            LogoutStep::Closed { rotated: true }
        ));
    }

    /// A full or closed queue leaves the original goal and expiry intact.
    #[test]
    fn a_full_or_closed_queue_keeps_the_goal() {
        for refused in [SubmitError::Busy, SubmitError::Closed] {
            let (mut b, mut rx, _, goal) = registered();
            b.on_self_expiry();
            rx.mark_unchanged();
            assert_eq!(
                b.submit_login(Err::<fn(LoginGen, LoginFlags), _>(refused), NEW_KEY),
                Err(refused)
            );
            assert!(b.accepts(&status(Epoch::initial(), Some(goal))));
            assert_quiet(&mut rx, &b);
            assert_eq!(b.project(), DeviceState::Expired);
            assert!(b.can_auto_login());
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

    /// The start-up script URL → approval → registered → first map: four notifications, in order.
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
        b.on_started(Epoch::initial(), LoginGen::next());
        b.on_registered();
        seen.push(take(&mut rx));
        b.on_self_node(None, true);
        seen.push(take(&mut rx));
        assert_eq!(
            seen,
            [
                (DeviceState::NeedsLogin(u), true),
                (DeviceState::NeedsMachineAuth, true),
                (DeviceState::Connecting, true),
                (DeviceState::Running, true),
            ]
        );
        assert!(erx.has_changed().unwrap());
        assert_eq!(*erx.borrow_and_update(), Epoch::initial());
    }

    /// A login that the program started ends the settled states `Expired` and `NodeRemoved`, so a wait
    /// for the node does not end with what was true before that login. It lasts until the first map
    /// after the login. A refusal or a new answer of control settles the state again.
    #[tokio::test]
    async fn a_wait_after_an_explicit_login_does_not_see_the_state_before_it() {
        let removed = StatusError::NodeRemoved;
        for by_removal in [false, true] {
            let settle = |b: &mut Backend| {
                if by_removal {
                    b.on_poll_error(&removed);
                } else {
                    b.on_self_node(Some(expired_key()), true);
                }
            };
            let old = if by_removal {
                (DeviceState::NodeRemoved, RegistrationError::NodeRemoved)
            } else {
                (DeviceState::Expired, RegistrationError::KeyExpired)
            };
            let (mut b, rx, _erx) = backend();
            b.on_started(Epoch::initial(), LoginGen::next());
            b.on_registered();
            settle(&mut b);
            let state = || rx.borrow().clone();
            let wait = || {
                use futures::FutureExt as _;
                crate::device_state::wait_for_running(rx.clone(), None).now_or_never()
            };
            assert_eq!(state(), old.0);
            assert_eq!(wait(), Some(Err(old.1.clone())));

            // Refused: the state is settled again when the program hears of it.
            let progress = b.watch_login();
            assert_eq!(state(), DeviceState::Reauthenticating);
            assert_eq!(wait(), None);
            b.login_event(&AuthKind::Rejected("spent key".into()));
            assert!(matches!(&*progress.borrow(), Some(AuthKind::Rejected(_))));
            assert_eq!(state(), old.0);

            // A person has to visit a URL: the wait says so.
            let progress = b.watch_login();
            b.on_auth_url(url("https://login.example/1"));
            assert!(matches!(
                wait(),
                Some(Err(RegistrationError::NeedsLogin(_)))
            ));
            assert!(b.blocked());

            // Accepted, but the next map still says the old thing, then a login that helps.
            b.login_event(&AuthKind::Succeeded);
            assert_eq!(*progress.borrow(), Some(AuthKind::Succeeded));
            assert_eq!(wait(), None);
            assert!(b.blocked(), "the tunnel waits for the map");
            settle(&mut b);
            assert_eq!(state(), old.0);
            drop(b.watch_login());
            b.login_event(&AuthKind::Succeeded);
            assert_eq!(wait(), None);
            b.on_self_node(None, true);
            assert_eq!(wait(), Some(Ok(())));
            assert!(!b.blocked());
        }
    }

    /// A wait for a login goes on only while something can still end it: the login itself, a person, an
    /// admin or the next map. `auto` is the login that the node starts by itself.
    #[tokio::test]
    async fn a_wait_for_a_login_ends_when_nothing_can_end_it() {
        use ts_control::{Error, InternalErrorKind, Operation};
        let failed = |error| {
            let error = std::sync::Arc::new(error);
            AuthKind::Failed(ts_control::AuthFailure { error })
        };
        let network = || failed(Error::NetworkError(Operation::Registration));
        let key_expired = || {
            failed(Error::Internal(
                InternalErrorKind::NodeKeyExpired,
                Operation::Registration,
            ))
        };
        let expired = Some(Err(RegistrationError::KeyExpired));

        for auto in [false, true] {
            let login = |b: &mut Backend| {
                if auto {
                    b.on_auto_login(expired_key());
                } else {
                    drop(b.watch_login());
                }
            };
            let node = || {
                let (mut b, rx, _erx, _) = registered();
                b.on_self_node(Some(expired_key()), true);
                (b, rx)
            };
            let wait = |rx: &watch::Receiver<DeviceState>| {
                use futures::FutureExt as _;
                crate::device_state::wait_for_running(rx.clone(), None).now_or_never()
            };

            // Control calls the new key expired too. The client goes on, so a later try can help.
            let (mut b, rx) = node();
            login(&mut b);
            b.login_event(&network());
            assert_eq!(wait(&rx), None, "auto {auto}");
            b.login_event(&key_expired());
            assert_eq!(wait(&rx), expired, "auto {auto}");
            b.login_event(&network());
            assert_eq!(wait(&rx), expired, "auto {auto}");
            b.login_event(&AuthKind::Succeeded);
            assert_eq!(wait(&rx), None, "auto {auto}");
            b.on_self_node(None, true);
            assert_eq!(wait(&rx), Some(Ok(())), "auto {auto}");

            // Another login begins anew.
            let (mut b, rx) = node();
            login(&mut b);
            b.login_event(&key_expired());
            drop(b.watch_login());
            assert_eq!(wait(&rx), None, "auto {auto}");

            // An admin, a new URL and a map after a lost connection can still come.
            for kind in [AuthKind::NeedsMachineApproval, AuthKind::UrlGone] {
                b.login_event(&kind);
                assert_eq!(wait(&rx), None, "auto {auto} {kind:?}");
            }
            b.login_event(&AuthKind::Succeeded);
            let lost = std::sync::Arc::new(Error::NetworkError(Operation::MapRequest));
            b.on_poll_error(&StatusError::Poll(lost));
            assert_eq!(wait(&rx), None, "auto {auto}");
            b.on_self_node(None, true);
            assert_eq!(wait(&rx), Some(Ok(())), "auto {auto}");

            // A logout ends the login, before and after control took it.
            for accepted in [false, true] {
                let (mut b, rx) = node();
                login(&mut b);
                if accepted {
                    b.login_event(&AuthKind::Succeeded);
                }
                assert_eq!(wait(&rx), None, "auto {auto} {accepted}");
                assert!(matches!(b.logout(|_| Ok(())), LogoutStep::Submitted(())));
                assert_eq!(wait(&rx), expired, "auto {auto} {accepted}");
                assert!(b.blocked());
            }
        }
    }

    /// The first registration publishes with `send_replace`: it notifies even when the cell already
    /// holds the value.
    #[test]
    fn start_notifies_even_when_the_value_is_unchanged() {
        let (mut b, mut rx, _erx) = backend();
        b.on_started(Epoch::initial(), LoginGen::next());
        b.on_registered();
        assert_eq!(take(&mut rx), (DeviceState::Connecting, true));
    }

    /// Registration retries after a failure, so the same failure repeats on every attempt while
    /// control stays unreachable. Watchers hear of it once; a different reason notifies.
    #[test]
    fn a_repeated_startup_failure_notifies_once() {
        let (mut b, mut rx, _) = backend();
        b.on_startup(StartupEvent::Failed(RegistrationError::NetworkUnreachable));
        assert_eq!(
            take(&mut rx),
            (
                DeviceState::Failed(RegistrationError::NetworkUnreachable),
                true
            )
        );
        b.on_startup(StartupEvent::Failed(RegistrationError::NetworkUnreachable));
        assert!(!rx.has_changed().unwrap());
        let rejected = RegistrationError::AuthRejected("invalid key".into());
        b.on_startup(StartupEvent::Failed(rejected.clone()));
        assert_eq!(take(&mut rx), (DeviceState::Failed(rejected), true));
    }

    /// A refusal of the key stays while the next tries fail for a reason that says nothing about the
    /// key. An answer to the login, another refusal and a logout replace it.
    #[test]
    fn a_refusal_stays_until_control_answers_the_login() {
        let refused = || RegistrationError::AuthRejected("invalid key".into());
        let visit = url("https://login.example/1");
        let answers = [
            (
                StartupEvent::Url(visit.clone()),
                DeviceState::NeedsLogin(visit),
            ),
            (StartupEvent::Approval, DeviceState::NeedsMachineAuth),
            (
                StartupEvent::Failed(RegistrationError::KeyExpired),
                DeviceState::Failed(RegistrationError::KeyExpired),
            ),
        ];
        for (event, state) in answers {
            let (mut b, mut rx, _) = backend();
            b.on_startup(StartupEvent::Failed(refused()));
            assert_eq!(take(&mut rx), (DeviceState::Failed(refused()), true));
            for silent in [
                StartupEvent::Failed(RegistrationError::NetworkUnreachable),
                StartupEvent::Failed(RegistrationError::Control("HTTP status 500".into())),
                StartupEvent::UrlGone,
            ] {
                b.on_startup(silent.clone());
                assert!(!rx.has_changed().unwrap(), "{silent:?}");
                assert_eq!(b.project(), DeviceState::Failed(refused()), "{silent:?}");
            }
            b.on_startup(event);
            assert_eq!(take(&mut rx), (state, true));
        }

        let (mut b, _rx, _) = backend();
        b.on_startup(StartupEvent::Failed(refused()));
        assert!(matches!(b.logout(|_| Ok(())), LogoutStep::Submitted(())));
        assert_eq!(
            b.project(),
            DeviceState::Failed(RegistrationError::LoggedOut)
        );
    }

    /// Decisions read the backend, never the cell: a value written into the cell behind the
    /// backend's back changes no decision and is overwritten by the next publication.
    #[test]
    fn decisions_do_not_read_the_cell() {
        let (state, mut rx) = watch::channel(DeviceState::Connecting);
        let (epoch, _) = watch::channel(Epoch::initial());
        let mut b = Backend::new(state.clone(), epoch, crate::health::HealthTracker::new());
        b.on_started(Epoch::initial(), LoginGen::next());
        b.on_registered();
        b.on_self_expiry();
        b.on_auto_login(expired_key());

        state.send_replace(DeviceState::Running);
        b.on_self_expiry();
        assert_eq!(*rx.borrow_and_update(), DeviceState::Reauthenticating);

        state.send_replace(DeviceState::Running);
        b.on_auth_url(url("https://login.example/1"));
        assert_eq!(
            *rx.borrow_and_update(),
            DeviceState::Reauthenticating,
            "an episode in flight hides the URL, whatever the cell says"
        );

        b.on_login_rejected();
        assert_eq!(*rx.borrow_and_update(), DeviceState::Expired);
    }

    /// A node that runs logs in, and control wants an admin to approve it again. The client polls no
    /// map until then, so the answer to the login has to change the state.
    #[test]
    fn a_login_that_waits_for_approval_is_not_running() {
        let (mut b, mut rx, _, _) = registered();
        b.on_self_node(None, true);
        assert_eq!(take(&mut rx).0, DeviceState::Running);
        let _progress = b.watch_login();
        b.login_event(&AuthKind::NeedsMachineApproval);
        assert_eq!(take(&mut rx).0, DeviceState::NeedsMachineAuth);
        b.login_event(&AuthKind::Succeeded);
        b.on_self_node(None, true);
        assert_eq!(take(&mut rx).0, DeviceState::Running);

        // Control refuses the login after that. The next map judges the key that the node has now.
        for approved in [true, false] {
            let _progress = b.watch_login();
            b.login_event(&AuthKind::NeedsMachineApproval);
            b.login_event(&AuthKind::Rejected("no".into()));
            b.on_self_node(None, approved);
            let want = match approved {
                true => DeviceState::Running,
                false => DeviceState::NeedsMachineAuth,
            };
            assert_eq!(take(&mut rx).0, want);
        }
    }

    /// A login that control refuses, or that gets no answer, says nothing about the approval. The old
    /// key still works, and so does the node.
    #[test]
    fn a_login_that_fails_leaves_the_node_running() {
        let network = AuthKind::Failed(ts_control::AuthFailure {
            error: std::sync::Arc::new(ts_control::Error::NetworkError(
                ts_control::Operation::Registration,
            )),
        });
        for end in [network, AuthKind::Rejected("no".into()), AuthKind::UrlGone] {
            let (mut b, mut rx, _, _) = registered();
            b.on_self_node(None, true);
            let _progress = b.watch_login();
            b.login_event(&end);
            assert_eq!(take(&mut rx).0, DeviceState::Running, "{end:?}");
        }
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
        b.on_started(Epoch::initial(), LoginGen::next());
        b.on_registered();
        assert!(!b.blocked());

        b.on_self_node(Some(expired_key()), true);
        assert!(b.blocked(), "expired");
        b.on_self_node(None, true);
        assert!(!b.blocked(), "extended");
        b.on_auth_url(url("https://login.example/2"));
        assert!(!b.blocked(), "a URL on a live key");
        b.on_self_expiry();
        b.on_auto_login(expired_key());
        assert!(b.blocked(), "re-authenticating");
        b.on_self_node(None, true);

        b.on_poll_error(&StatusError::NodeRemoved);
        assert!(b.blocked(), "removed, whatever the key says");
        b.on_auth_url(url("https://login.example/3"));
        assert!(b.blocked(), "a URL over a removal");
        b.on_self_node(None, true);
        assert!(!b.blocked(), "only a map clears the removal");
    }

    /// The self timer's verdict is not a control map: a removal stays, a URL stays, and an expired
    /// key blocks as a map's would, once.
    #[test]
    fn a_timer_verdict_keeps_the_removal_and_the_url() {
        let (mut b, mut rx, _, _) = registered();
        b.on_poll_error(&StatusError::NodeRemoved);
        assert!(b.blocked(), "the removal blocks");
        assert_eq!(take(&mut rx).0, DeviceState::NodeRemoved);

        let (mut b, mut rx, _, _) = registered();
        let u = url("https://login.example/1");
        b.on_auth_url(u.clone());
        b.on_self_expiry();
        assert!(b.blocked());
        assert_eq!(
            take(&mut rx).0,
            DeviceState::NeedsLogin(u.clone()),
            "the URL is still shown"
        );
        b.on_self_node(Some(expired_key()), true);
        assert_eq!(
            take(&mut rx).0,
            DeviceState::Expired,
            "a map supersedes the URL"
        );
    }

    /// Go ipn/ipnlocal/local.go:1954-1958,7278-7284. A timer cannot undo removal.
    #[test]
    fn expiry_under_removal_never_asks_for_login() {
        let (mut b, mut rx, _, _) = registered();
        b.on_poll_error(&StatusError::NodeRemoved);
        assert_eq!(take(&mut rx).0, DeviceState::NodeRemoved);
        b.on_self_expiry();
        assert_quiet(&mut rx, &b);
        assert!(!b.can_auto_login());
        assert!(b.blocked());
    }

    /// A verdict taken before registration is what registration publishes: the node never shows as
    /// running first.
    #[test]
    fn a_verdict_taken_before_registration_is_published_with_it() {
        let (mut b, mut rx, _) = backend();
        b.on_self_expiry();
        assert_eq!(take(&mut rx), (DeviceState::Connecting, false));
        b.on_started(Epoch::initial(), LoginGen::next());
        b.on_registered();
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
        b.on_self_node(Some(expired_key()), true);
        let LogoutStep::Closed { .. } = b.logout::<()>(|_| Err(SubmitError::Closed)) else {
            panic!("the client is gone");
        };
        assert!(b.blocked());
    }

    /// What ends the login after a removal, or answers it, is published at once, also while the old
    /// key is live again.
    #[test]
    fn the_login_after_a_removal_publishes_each_step() {
        let on_its_way = || {
            let (mut b, rx, erx, login) = registered();
            b.on_self_node(None, true);
            b.on_removed_for_now();
            b.on_relogin_sent();
            b.on_self_node(None, true);
            assert_eq!(*rx.borrow(), DeviceState::Running);
            (b, rx, (erx, login))
        };
        let (mut b, rx, _keep) = on_its_way();
        let _progress = b.watch_login();
        let u = url("https://login.example/1");
        b.on_auth_url(u.clone());
        assert_eq!(*rx.borrow(), DeviceState::NeedsLogin(u));
        b.on_relogin_over("has ended");
        assert_eq!(*rx.borrow(), DeviceState::Running);

        let (mut b, rx, _keep) = on_its_way();
        b.on_relogin_answer(&AuthKind::Succeeded);
        assert_eq!(*rx.borrow(), DeviceState::Reauthenticating);
    }

    #[test]
    fn on_old_key_expired_map_clears_health_node_removed() {
        let (mut b, _rx, _erx, _) = registered();
        b.on_poll_error(&StatusError::NodeRemoved);
        assert!(b.health.is_unhealthy(crate::health::codes::NODE_REMOVED));
        b.on_self_node(Some(expired_key()), true);
        assert!(
            !b.health.is_unhealthy(crate::health::codes::NODE_REMOVED),
            "expired old-key map proves the node still exists and must clear NODE_REMOVED health"
        );
    }
}

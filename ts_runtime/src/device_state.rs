//! Device connection-state tracking: a push-style view of where a [`Runtime`](crate::Runtime) is in
//! its control-plane lifecycle, plus a typed registration outcome.
//!
//! Mirrors the part of Go `tsnet`/`ipn`'s state machine an embedder actually reacts to: is the node
//! still coming up, running, waiting for interactive login, expired, or did registration hard-fail?
//! The [`ControlRunner`](crate::control_runner::ControlRunner) publishes transitions into a
//! `watch` cell so an embedder can `await` them ([`Runtime::watch_state`](crate::Runtime::watch_state))
//! instead of polling [`status`](crate::Runtime::status), and
//! [`Runtime::wait_until_running`](crate::Runtime::wait_until_running) is a one-shot convenience
//! built on the same cell.

/// The control-plane lifecycle state of a device.
///
/// Published by the control runner as it brings the node up and maintains the netmap stream. A
/// consumer watches this to drive UI ("connecting…", "needs login", "expired") and to distinguish a
/// permanent failure from a transient one without inspecting logs.
///
/// `#[non_exhaustive]`: more lifecycle states may be added (as `Reauthenticating` was), so an
/// embedder matching on this must include a wildcard arm and treat an unknown state conservatively
/// (e.g. as "still coming up") rather than failing to compile on a fork upgrade. (Same-crate matches
/// are unaffected — `#[non_exhaustive]` only forces the wildcard on out-of-crate consumers.)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceState {
    /// The runtime has spawned and is registering / establishing the control session. The initial
    /// state of every device.
    #[default]
    Connecting,
    /// Registered and the netmap stream is live — the node is up.
    Running,
    /// Control requires interactive authentication (no usable auth key): the node is waiting for a
    /// human to authorize it at the carried URL. Transient — registration retries until authorized.
    NeedsLogin(url::Url),
    /// The node is registered with a valid key but awaiting **admin approval** on an approval-gated
    /// tailnet, and control offered **no** interactive auth URL (so, unlike
    /// [`NeedsLogin`](Self::NeedsLogin), there is nothing for a human to open — an admin must
    /// approve the node out of band). **Transient** — treated like [`Connecting`](Self::Connecting)
    /// by the waiters ([`wait_until_running`](crate::Runtime::wait_until_running) keeps waiting,
    /// never settling on it); the runtime polls registration and, once an admin approves,
    /// auto-transitions to [`Running`](Self::Running) with no re-registration (Go's
    /// `ipn.State::NeedsMachineAuth` → `Starting`). No `browse_to_url` is derived from it (there is
    /// no URL). A node that runs gets here too when an admin takes its approval back.
    NeedsMachineAuth,
    /// The node key expired, or control removed the node, and a login is in progress: one that the
    /// program started with `Device::login`, until the first netmap after it, or the automatic one
    /// with the stored auth key after an expiry, or after the removal of an ephemeral node.
    /// **Transient** — treated like [`Connecting`](Self::Connecting) by the waiters
    /// ([`wait_until_running`](crate::Runtime::wait_until_running) keeps waiting, never settling on
    /// it), and the next good self-node flips the state back to [`Running`](Self::Running). No
    /// `browse_to_url` is derived from it: a login that needs a person shows as
    /// [`NeedsLogin`](Self::NeedsLogin).
    ///
    /// The automatic login after an expiry needs a retained auth key and `Config::reauth_on_expiry`
    /// (off by default), and an auth key that is signed for the lock while Tailnet Lock is
    /// enforced. Without them the node shows [`Expired`](Self::Expired). One login is submitted per
    /// expiry, after withdrawal. The login after a removal needs an ephemeral node, an auth key,
    /// signed for the lock in the same case, and a node key that was still valid. Without them the
    /// node shows [`NodeRemoved`](Self::NodeRemoved). The tunnel stays up while this login runs.
    ///
    /// The node also shows [`Expired`](Self::Expired) when control calls the new key expired too, and
    /// after a logout. After the first of the two, the login goes on and can still succeed.
    Reauthenticating,
    /// The node key has expired (control reported the self-node's key expiry is in the past). The
    /// node must re-authenticate to continue. Surfaced from the netmap self-node, not registration.
    Expired,
    /// Control removed this node (HTTP 404 on the map poll). The node does not log in by itself: an
    /// ephemeral node with an auth key does, one time, and is
    /// [`Reauthenticating`](Self::Reauthenticating) meanwhile. It gets here when that login does
    /// not help. The node keeps asking for a netmap, and a new one with a self node supersedes the
    /// removal. Newer versions of Headscale say that the key expired instead
    /// ([`Expired`](Self::Expired)).
    NodeRemoved,
    /// The last registration attempt failed; this carries the typed reason. The control runner
    /// backs off and registers again, as Go `authRoutine` does, so a later attempt can still reach
    /// [`Running`](Self::Running). [`RegistrationError::is_permanent`] tells a reason that needs new
    /// credentials (a bad, expired or unknown auth key) from one that may clear by itself (control
    /// unreachable). The wait between two tries grows until it is 15 to 45 s, and a program that
    /// has no other key can stop the device. A reason that needs new credentials stays here while
    /// the next tries fail for another reason, until control gives the login a new answer. Only a logout during the registration
    /// ([`RegistrationError::LoggedOut`]) and an invalid local configuration end the retries.
    Failed(RegistrationError),
}

impl DeviceState {
    /// Whether no netmap can come until something else happens first: a person logs in, an admin
    /// approves the node, or a failing registration succeeds.
    pub(crate) fn is_stalled(&self) -> bool {
        matches!(
            self,
            Self::NeedsLogin(_) | Self::NeedsMachineAuth | Self::Failed(_)
        )
    }

    /// Whether control refused this node's credentials during the first registration, or a logout
    /// ended it.
    pub(crate) fn is_refused(&self) -> bool {
        matches!(self, Self::Failed(reason) if reason.is_permanent())
    }

    /// The URL control wants a person to visit, if it is waiting for that.
    pub fn auth_url(&self) -> Option<&url::Url> {
        match self {
            Self::NeedsLogin(url) => Some(url),
            _ => None,
        }
    }
}

/// A typed registration outcome, distinguishing a **permanent** failure (don't retry — tell the
/// user) from a **transient** one (worth retrying).
///
/// This is the error surfaced by [`Runtime::wait_until_running`](crate::Runtime::wait_until_running),
/// replacing the previous "poll `ipv4_addr` until a deadline and report a generic timeout" workaround
/// with an actionable reason.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationError {
    /// Control removed the node. The runner can recover on a later map.
    #[error("node removed from the tailnet")]
    NodeRemoved,

    /// Control rejected registration with a permanent reason — typically a bad, expired, or unknown
    /// auth key. The string is control's verbatim reason. **Permanent**: re-pairing (a new auth
    /// key) is required; retrying with the same key will not succeed.
    #[error("authentication rejected by control: {0}")]
    AuthRejected(String),

    /// The node key has expired. **Permanent** until re-authentication: log in with `Device::login`.
    ///
    /// A device that starts with an expired key logs in by itself, with a new node key: with its auth
    /// key, or at a login URL. It reports this error at its start only when control refuses the new
    /// key as expired too.
    #[error("node key expired; re-authentication required")]
    KeyExpired,

    /// The node needs a new node key to log in, and Tailnet Lock is on for this node, or its stored
    /// lock state cannot be read. The new key would be unsigned, so it is not sent. **Permanent**
    /// until one of these:
    ///
    /// - The device gets an auth key that is signed for Tailnet Lock.
    /// - The tailnet no longer uses the lock, and the program calls
    ///   `Device::tka_force_local_disable`. That removes the stored lock state of this node. The node
    ///   keeps its machine key and its address, and the login of the start goes on by itself. If a
    ///   `Device::login` was refused before, call it again. `LoginError::Starting` then means that the
    ///   login of the start is still going on. Save the state from `Device::watch_key_state` afterwards,
    ///   or the node may take the same lock again after a restart.
    ///
    /// Control can also ask for the signature itself. Then switching the lock off on this node does not
    /// help, and the login needs a signed auth key.
    #[error("{}", ts_control::TAILNET_LOCK_REFUSAL)]
    TailnetLocked,

    /// Interactive authorization is required: control offered an auth URL (no usable auth key).
    /// **Actionable but not permanent** — direct the user to the URL; the runtime keeps retrying
    /// registration and will reach `Running` once the user authorizes (so this is *not*
    /// [`is_permanent`](Self::is_permanent)). A caller using an auth key should not hit this; a
    /// caller doing interactive auth should drive it via
    /// [`watch_state`](crate::Runtime::watch_state) rather than treating this as a hard failure.
    ///
    /// Whoever has the URL can approve this node, so the text of the error does not show it.
    #[error("interactive login required")]
    NeedsLogin(url::Url),

    /// The control plane was unreachable (network/transport error). **Transient**: retrying later
    /// may succeed.
    #[error("control plane unreachable")]
    NetworkUnreachable,

    /// Control answered registration with an error that says nothing about the credentials, for
    /// example an HTTP 500, or with an answer this node could not use. **Transient**: the runtime
    /// tries again, as Go does after every registration error (`control/controlclient/auto.go:356-375`).
    #[error("registration failed: {0}")]
    Control(String),

    /// The device was logged out before control had authorized it. **Permanent**: this device does
    /// not register again. A new one is the way to log in.
    #[error("logged out while registering")]
    LoggedOut,

    /// No settled state was reached before the caller's timeout elapsed. **Indeterminate**:
    /// registration may still be in flight (e.g. slow control plane); the caller may retry the wait.
    #[error("timed out waiting for the device to finish registering")]
    Timeout,
}

impl RegistrationError {
    /// Whether this outcome is **permanent** — re-pairing / new credentials are required and
    /// retrying as-is will not succeed (`AuthRejected`, `KeyExpired`, `TailnetLocked`, `LoggedOut`).
    /// Everything else is not permanent. A retry may succeed after `NetworkUnreachable` or `Timeout`. A new map can
    /// clear `NodeRemoved`, and authorizing the offered URL can resolve `NeedsLogin`.
    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            RegistrationError::AuthRejected(_)
                | RegistrationError::KeyExpired
                | RegistrationError::TailnetLocked
                | RegistrationError::LoggedOut
        )
    }

    /// Why a login was rejected: by this node for Tailnet Lock, or by control.
    pub(crate) fn rejected(reason: String) -> Self {
        if [
            ts_control::TAILNET_LOCK_REFUSAL,
            ts_control::TAILNET_LOCK_DEMAND,
        ]
        .contains(&&*reason)
        {
            Self::TailnetLocked
        } else {
            Self::AuthRejected(reason)
        }
    }
}

/// Map a control-layer [`ts_control::Error`] from the registration path into a typed
/// [`RegistrationError`]. Used by the control runner when its `check_auth` loop hard-fails.
impl From<&ts_control::Error> for RegistrationError {
    fn from(e: &ts_control::Error) -> Self {
        match e {
            ts_control::Error::MachineNotAuthorized(u) => RegistrationError::NeedsLogin(u.clone()),
            ts_control::Error::Registration(reason) => RegistrationError::rejected(reason.clone()),
            ts_control::Error::NetworkError(_) => RegistrationError::NetworkUnreachable,
            // Keep the public conversion consistent with the map poll and the waiter.
            ts_control::Error::Internal(
                ts_control::InternalErrorKind::NodeRemoved,
                ts_control::Operation::MapRequest,
            ) => RegistrationError::NodeRemoved,
            // A 429 rate-limit is **transient** — control is asking us to wait, not rejecting us —
            // so it must NOT become a permanent `AuthRejected`. The control runner's `check_auth`
            // loop already intercepts `RateLimited` and sleeps the server delay before this mapping
            // is reached; classifying it as `NetworkUnreachable` here keeps any other caller of this
            // conversion on the correct (non-permanent, retry-may-succeed) branch.
            ts_control::Error::RateLimited(_) => RegistrationError::NetworkUnreachable,
            // "Awaiting admin approval, no URL" is **transient** — the node holds a valid key and the
            // runtime polls until an admin approves, then comes up (Go `NeedsMachineAuth → Starting`),
            // so it must NOT become a permanent `AuthRejected`. The control runner's `check_auth` and
            // `connect` loops already intercept `NeedsMachineAuth` and poll before this mapping is
            // reached; classifying it as `NetworkUnreachable` here keeps any other caller of this
            // conversion on the correct (non-permanent, retry-may-succeed) branch.
            ts_control::Error::NeedsMachineAuth => RegistrationError::NetworkUnreachable,
            ts_control::Error::Internal(ts_control::InternalErrorKind::NodeKeyExpired, _) => {
                RegistrationError::KeyExpired
            }
            // The auth key carries a Tailnet Lock credential that cannot sign: another key is needed.
            ts_control::Error::Internal(ts_control::InternalErrorKind::TailnetLock, _) => {
                RegistrationError::AuthRejected(e.to_string())
            }
            // Nothing here judges the credentials, so none of it is a rejection.
            other => RegistrationError::Control(other.to_string()),
        }
    }
}

/// Wait on a [`DeviceState`] `watch` channel until it settles, mapping the settled state to the
/// typed [`wait_until_running`](crate::Runtime::wait_until_running) result.
///
/// Factored out of [`Runtime::wait_until_running`](crate::Runtime) so the (non-trivial) loop — the
/// see-then-await ordering, the per-state mapping, sender-drop handling, and the timeout — is
/// unit-testable against a plain `watch::channel` without standing up a runtime.
pub(crate) async fn wait_for_running(
    mut rx: tokio::sync::watch::Receiver<DeviceState>,
    timeout: Option<core::time::Duration>,
) -> Result<(), RegistrationError> {
    let wait = async {
        loop {
            // Evaluate the current value, then await a change. `borrow_and_update` marks the current
            // value seen so a transition isn't missed between this check and `changed()`.
            let settled = match &*rx.borrow_and_update() {
                DeviceState::Running => Some(Ok(())),
                DeviceState::Failed(e) => Some(Err(e.clone())),
                DeviceState::NodeRemoved => Some(Err(RegistrationError::NodeRemoved)),
                DeviceState::Expired => Some(Err(RegistrationError::KeyExpired)),
                DeviceState::NeedsLogin(u) => Some(Err(RegistrationError::NeedsLogin(u.clone()))),
                // Transient, like `Connecting`: keep waiting rather than settling. `Reauthenticating`
                // — an auto-reauth is in flight and the next good self-node flips back to `Running`.
                // `NeedsMachineAuth` — awaiting admin approval (no URL); the runtime polls and
                // auto-transitions to `Running` once approved (Go `NeedsMachineAuth → Starting`).
                DeviceState::Connecting
                | DeviceState::Reauthenticating
                | DeviceState::NeedsMachineAuth => None,
            };
            if let Some(result) = settled {
                return result;
            }
            // Not settled yet — wait for the next transition. If the sender is dropped (runtime
            // tearing down), treat it as unreachable rather than hanging forever.
            if rx.changed().await.is_err() {
                return Err(RegistrationError::NetworkUnreachable);
            }
        }
    };

    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, wait)
            .await
            .unwrap_or(Err(RegistrationError::Timeout)),
        None => wait.await,
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use tokio::sync::watch;

    use super::*;

    /// The login URL lets whoever has it approve the node, so the text of the error leaves it out.
    #[test]
    fn the_text_of_a_login_error_has_no_url() {
        let error = RegistrationError::NeedsLogin("https://login.example/x".parse().unwrap());
        assert_eq!(error.to_string(), "interactive login required");
    }

    #[test]
    fn permanence_classification() {
        // Permanent: re-pairing / new credentials required.
        assert!(RegistrationError::AuthRejected("bad key".into()).is_permanent());
        assert!(RegistrationError::KeyExpired.is_permanent());
        assert!(RegistrationError::LoggedOut.is_permanent());
        // Not permanent: NeedsLogin recovers once the user authorizes (runtime keeps retrying);
        // network/timeout are transient.
        assert!(
            !RegistrationError::NeedsLogin("https://login.example/x".parse().unwrap())
                .is_permanent()
        );
        assert!(!RegistrationError::NodeRemoved.is_permanent());
        assert!(!RegistrationError::NetworkUnreachable.is_permanent());
        assert!(!RegistrationError::Timeout.is_permanent());
        assert!(!RegistrationError::Control("HTTP status 500".into()).is_permanent());
    }

    #[test]
    fn maps_control_error_variants() {
        let url: url::Url = "https://login.example/a".parse().unwrap();
        assert_eq!(
            RegistrationError::from(&ts_control::Error::MachineNotAuthorized(url.clone())),
            RegistrationError::NeedsLogin(url)
        );
        assert_eq!(
            RegistrationError::from(&ts_control::Error::Registration("bad auth key".into())),
            RegistrationError::AuthRejected("bad auth key".into())
        );
        assert_eq!(
            RegistrationError::from(&ts_control::Error::NetworkError(
                ts_control::Operation::Registration
            )),
            RegistrationError::NetworkUnreachable
        );
        assert_eq!(
            RegistrationError::from(&ts_control::Error::Internal(
                ts_control::InternalErrorKind::NodeRemoved,
                ts_control::Operation::MapRequest,
            )),
            RegistrationError::NodeRemoved
        );
        // Only a judgement of the credentials is permanent.
        let internal = |kind| {
            let operation = ts_control::Operation::Registration;
            RegistrationError::from(&ts_control::Error::Internal(kind, operation))
        };
        assert_eq!(
            internal(ts_control::InternalErrorKind::HttpStatus(500)),
            RegistrationError::Control("HTTP status 500 error in registration".into())
        );
        assert!(!internal(ts_control::InternalErrorKind::SerDe).is_permanent());
        assert_eq!(
            internal(ts_control::InternalErrorKind::NodeKeyExpired),
            RegistrationError::KeyExpired
        );
        assert!(internal(ts_control::InternalErrorKind::TailnetLock).is_permanent());
        // A 429 rate-limit is TRANSIENT and must map to a non-permanent state, never the
        // `AuthRejected` catch-all (which would wrongly stop the runtime). This pins the explicit
        // arm: if a refactor drops it and lets `RateLimited` fall into `other => AuthRejected`, this
        // assertion fails.
        let rl = RegistrationError::from(&ts_control::Error::RateLimited(
            ts_control::RateLimitError::new(Duration::from_secs(30), "slow down"),
        ));
        assert_eq!(rl, RegistrationError::NetworkUnreachable);
        assert!(
            !rl.is_permanent(),
            "a rate-limit must be a transient (non-permanent) failure"
        );
        // "Awaiting admin approval, no URL" (tsr-dvu) is TRANSIENT and must map to a non-permanent
        // state, never the `AuthRejected` catch-all (which would wrongly mark an approval-gated node
        // as a hard failure). Pins the explicit arm: if a refactor drops it and lets `NeedsMachineAuth`
        // fall into `other => AuthRejected`, this fails.
        let nma = RegistrationError::from(&ts_control::Error::NeedsMachineAuth);
        assert_eq!(nma, RegistrationError::NetworkUnreachable);
        assert!(
            !nma.is_permanent(),
            "awaiting admin approval must be a transient (non-permanent) failure"
        );
    }

    // --- wait_for_running loop ---

    /// An already-`Running` cell resolves `Ok(())` immediately (the initial `borrow_and_update`
    /// sees it without waiting for a transition).
    #[tokio::test]
    async fn wait_resolves_when_already_running() {
        let (_tx, rx) = watch::channel(DeviceState::Running);
        assert_eq!(
            wait_for_running(rx, Some(Duration::from_secs(1))).await,
            Ok(())
        );
    }

    /// A transition `Connecting → Running` published from another task is observed (no missed
    /// wakeup) and resolves `Ok(())`.
    #[tokio::test]
    async fn wait_resolves_on_transition_to_running() {
        let (tx, rx) = watch::channel(DeviceState::Connecting);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            tx.send_replace(DeviceState::Running);
        });
        assert_eq!(
            wait_for_running(rx, Some(Duration::from_secs(1))).await,
            Ok(())
        );
    }

    /// Each settled non-running state maps to its typed error.
    #[tokio::test]
    async fn wait_maps_each_settled_failure() {
        for (state, expected) in [
            (
                DeviceState::Failed(RegistrationError::AuthRejected("bad".into())),
                RegistrationError::AuthRejected("bad".into()),
            ),
            (DeviceState::NodeRemoved, RegistrationError::NodeRemoved),
            (DeviceState::Expired, RegistrationError::KeyExpired),
            (
                DeviceState::NeedsLogin("https://login.example/x".parse().unwrap()),
                RegistrationError::NeedsLogin("https://login.example/x".parse().unwrap()),
            ),
        ] {
            let (_tx, rx) = watch::channel(state);
            assert_eq!(
                wait_for_running(rx, Some(Duration::from_secs(1))).await,
                Err(expected)
            );
        }
    }

    /// A cell stuck at `Connecting` past the timeout yields `Timeout`.
    #[tokio::test]
    async fn wait_times_out_while_connecting() {
        let (_tx, rx) = watch::channel(DeviceState::Connecting);
        assert_eq!(
            wait_for_running(rx, Some(Duration::from_millis(30))).await,
            Err(RegistrationError::Timeout)
        );
    }

    /// `Reauthenticating` is transient (a waiter never settles on it): a waiter must NOT resolve on
    /// it — like `Connecting`, it times out rather than resolving to a terminal error, because the
    /// next good self-node flips the state back to `Running`. This is the behavioral guard that an
    /// in-flight auto-reauth never surfaces as a permanent failure.
    #[tokio::test]
    async fn wait_does_not_settle_on_reauthenticating() {
        let (_tx, rx) = watch::channel(DeviceState::Reauthenticating);
        assert_eq!(
            wait_for_running(rx, Some(Duration::from_millis(30))).await,
            Err(RegistrationError::Timeout),
            "Reauthenticating is transient — a waiter keeps waiting, it does not settle"
        );
    }

    /// The full auto-reauth recovery as a waiter sees it: `Reauthenticating` (in flight) → `Running`
    /// (the next good self-node) resolves `Ok(())`. Proves the transient state is observed and then
    /// recovered, never surfaced as a failure.
    #[tokio::test]
    async fn wait_resolves_on_reauthenticating_then_running() {
        let (tx, rx) = watch::channel(DeviceState::Reauthenticating);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            tx.send_replace(DeviceState::Running);
        });
        assert_eq!(
            wait_for_running(rx, Some(Duration::from_secs(1))).await,
            Ok(())
        );
    }

    /// `NeedsMachineAuth` is transient (a waiter never settles on it): like `Connecting`, it times
    /// out rather than resolving to a terminal error, because the runtime polls registration and the
    /// next good self-node flips the state back to `Running` once an admin approves. This is the
    /// behavioral guard for tsr-dvu: an approval-gated node awaiting admin approval never surfaces as
    /// a permanent failure (the bug was it dying terminally instead of polling).
    #[tokio::test]
    async fn wait_does_not_settle_on_needs_machine_auth() {
        let (_tx, rx) = watch::channel(DeviceState::NeedsMachineAuth);
        assert_eq!(
            wait_for_running(rx, Some(Duration::from_millis(30))).await,
            Err(RegistrationError::Timeout),
            "NeedsMachineAuth is transient — a waiter keeps waiting, it does not settle"
        );
    }

    /// The full await-approval recovery as a waiter sees it: `NeedsMachineAuth` (awaiting admin
    /// approval) → `Running` (the admin approved; `check_auth` returned `Ok`, the netmap self-node
    /// arrived) resolves `Ok(())`. Proves the transient state is observed and then recovered with no
    /// re-registration — Go's `NeedsMachineAuth → Starting → Running` auto-transition.
    #[tokio::test]
    async fn wait_resolves_on_needs_machine_auth_then_running() {
        let (tx, rx) = watch::channel(DeviceState::NeedsMachineAuth);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            tx.send_replace(DeviceState::Running);
        });
        assert_eq!(
            wait_for_running(rx, Some(Duration::from_secs(1))).await,
            Ok(())
        );
    }

    /// If the sender is dropped while still `Connecting`, the wait ends as `NetworkUnreachable`
    /// rather than hanging forever.
    #[tokio::test]
    async fn wait_sender_dropped_is_network_unreachable() {
        let (tx, rx) = watch::channel(DeviceState::Connecting);
        drop(tx);
        assert_eq!(
            wait_for_running(rx, Some(Duration::from_secs(1))).await,
            Err(RegistrationError::NetworkUnreachable)
        );
    }
}

//! Owned domain model + evaluation engine for Tailscale SSH policy.
//!
//! Control pushes an [`ts_control_serde::SSHPolicy`] down the netmap
//! ([`MapResponse::ssh_policy`][ts_control_serde::MapResponse::ssh_policy]). This module converts
//! the borrowed wire view into an owned [`SshPolicy`] and provides [`SshPolicy::evaluate`], a
//! faithful reimplementation of the Go client's `evalSSHPolicy` / `matchRule` / `mapLocalUser`
//! decision flow (`ssh/tailssh/tailssh.go`). An incoming SSH connection is allowed **only** when a
//! rule matches; the engine is **default-deny**.
//!
//! ## Go decision flow mirrored here
//!
//! `evalSSHPolicy` walks the rules in order and returns the outcome of the **first** rule that
//! matches (`matchRule` returns `Ok`). `matchRule`:
//! 1. requires a non-nil [`SshAction`] (a rule with no action never matches),
//! 2. rejects expired rules (`RuleExpires.Before(now)`),
//! 3. requires that **some** principal matches the connection identity, and
//! 4. for non-reject actions, requires a non-empty local-user mapping (else the rule is skipped
//!    with a "user match" failure — Go's `errUserMatch`).
//!
//! If no rule matches, the connection is denied. Go distinguishes a plain no-match
//! ([`SshDenyReason::NoRuleMatched`]) from "principals matched but no user mapping applied"
//! ([`SshDenyReason::NoUserMapping`]); both deny, the distinction is kept for diagnostics.
//!
//! ## `SSHUsers` map semantics (verbatim Go)
//!
//! [`SshRule::ssh_users`] maps a **requested** SSH username to the **local** user the session runs
//! as. Lookup is the requested user, falling back to the wildcard key `"*"`. A value of `"="` means
//! "use the requested username as-is", but only for a local account that exists and is not the
//! superuser ([`SshRequestedUser::may_run_as_itself`]); otherwise the rule does not apply. An
//! **empty-string** value means the rule does **not** apply to that user (no mapping → skip the
//! rule).

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use core::net::{IpAddr, SocketAddr};

use chrono::{DateTime, Utc};

/// The wildcard SSH-user key: matches any requested username.
const WILDCARD_USER: &str = "*";
/// The "use the requested username as-is" SSH-user mapping value.
const IDENTITY_MAP: &str = "=";

/// An owned Tailscale SSH policy. Mirrors `tailcfg.SSHPolicy`.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct SshPolicy {
    /// Rules evaluated in order; the first matching rule decides the connection.
    pub rules: Vec<SshRule>,
}

/// A single SSH policy rule. Mirrors `tailcfg.SSHRule`.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct SshRule {
    /// If set, the rule no longer matches once `now` is at/after this time.
    pub rule_expires: Option<DateTime<Utc>>,
    /// Principals; the rule matches a connection if **any** of these match it.
    pub principals: Vec<SshPrincipal>,
    /// Requested-SSH-user → local-user mapping. See module docs for `"*"` / `"="` / empty semantics.
    pub ssh_users: BTreeMap<String, String>,
    /// The action to take when this rule matches. `None` means the rule never matches.
    pub action: Option<SshAction>,
    /// Allowlist of environment variable names the client may forward.
    pub accept_env: Vec<String>,
}

/// A principal an [`SshRule`] matches against. Mirrors `tailcfg.SSHPrincipal`. A principal matches
/// if [`any`](SshPrincipal::any) is set, or any populated field matches the connection identity.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct SshPrincipal {
    /// Match a specific node by its stable node id.
    pub node: String,
    /// Match a node by one of its Tailscale IPs (parsed from this string).
    pub node_ip: String,
    /// Match a node owned by a particular user login (email-ish).
    pub user_login: String,
    /// Match any source.
    pub any: bool,
}

/// The action taken when a rule matches. Mirrors `tailcfg.SSHAction`.
///
/// Recording (`recorders` / `on_recording_failure`) and the interactive `hold_and_delegate`
/// control round-trip are carried through from the wire so the server can enforce them. Recording
/// is implemented by `tailscale::ssh::recording`; `hold_and_delegate` is resolved by
/// `tailscale::ssh` through [`SshAccept::after_delegate`] when the server has a delegate fetcher, and
/// refused fail-closed when it has none.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct SshAction {
    /// Optional message shown to the user.
    pub message: String,
    /// Reject the connection.
    pub reject: bool,
    /// Accept the connection.
    pub accept: bool,
    /// Max session duration in **nanoseconds** (`None`/`0` = unlimited).
    pub session_duration_nanos: Option<i64>,
    /// Allow SSH agent forwarding.
    pub allow_agent_forwarding: bool,
    /// Allow local port forwarding.
    pub allow_local_port_forwarding: bool,
    /// Allow remote port forwarding.
    pub allow_remote_port_forwarding: bool,
    /// Session recorders (`ip:port`) this session must be streamed to. A **non-empty** list means
    /// the policy *demands* recording; mirrors `tailcfg.SSHAction.Recorders`.
    pub recorders: Vec<SocketAddr>,
    /// What to do when recording cannot be performed; mirrors `tailcfg.SSHAction.OnRecordingFailure`.
    /// `None` is Go's "ignore recording failures" (fail-open).
    pub on_recording_failure: Option<SshRecorderFailureAction>,
    /// If non-empty, the rule wants the final decision delegated to this URL over a control
    /// round-trip (Go `HoldAndDelegate`, "check" mode): the server holds the connection, fetches
    /// the next [`SshAction`] from control over Noise, and follows it with
    /// [`SshAccept::after_delegate`]. Mirrors
    /// `tailcfg.SSHAction.HoldAndDelegate`.
    pub hold_and_delegate: String,
}

/// What to do when session recording fails for an [`SshAction`] that has recorders configured.
/// Mirrors `tailcfg.SSHRecorderFailureAction`.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct SshRecorderFailureAction {
    /// If non-empty, refuse the session with this message when recording cannot start. This is
    /// Go's explicit **fail-closed** signal (`RejectSessionWithMessage`).
    pub reject_session_with_message: String,
    /// If non-empty, terminate an in-progress session with this message when recording fails.
    pub terminate_session_with_message: String,
    /// If non-empty, a URL to notify out-of-band when recording fails.
    pub notify_url: String,
}

/// The identity of an incoming SSH connection, resolved from the connecting peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConnIdentity {
    /// The connecting node's stable node id.
    pub stable_id: String,
    /// The connection's tailnet source IP.
    pub src_ip: IpAddr,
    /// The login/email of the user that owns the connecting node, if known. `None` means no
    /// `userLogin` principal can match — fail-closed.
    pub user_login: Option<String>,
}

/// The user an SSH client asks to log in as, and whether a rule's `"="` may map it to itself.
///
/// The policy cannot tell on its own: control sends `"="` for every user except root
/// (`autogroup:nonroot`), and only the local account database knows which names are root's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshRequestedUser<'a> {
    /// The username the client asks for.
    pub name: &'a str,
    /// Set this only if `name` is a local account that exists and is **not** the superuser, by name
    /// or by user ID (Go `mapLocalUser`, `ssh/tailssh/tailssh.go:1749-1772`). When in doubt, leave
    /// it `false`: a rule that maps to `"="` is then skipped.
    pub may_run_as_itself: bool,
}

/// The outcome of evaluating an [`SshPolicy`] against a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshDecision {
    /// A rule matched with an accept action; allow the connection.
    Accept(SshAccept),
    /// The connection is denied. The server denies in every case; the reason aids logging.
    Deny(SshDenyReason),
}

/// Details of an accepted SSH connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAccept {
    /// The resolved local Unix user to run the session as.
    pub local_user: String,
    /// Environment variable names the client may forward.
    pub accept_env: Vec<String>,
    /// Max session duration in nanoseconds (`None`/`0` = unlimited).
    pub session_duration_nanos: Option<i64>,
    /// Whether SSH agent forwarding is permitted.
    pub allow_agent_forwarding: bool,
    /// Whether local port forwarding is permitted.
    pub allow_local_port_forwarding: bool,
    /// Whether remote port forwarding is permitted.
    pub allow_remote_port_forwarding: bool,
    /// The session recorders (`ip:port`) the matched rule demands this session be streamed to.
    /// Empty for the common no-recording case.
    ///
    /// A non-empty list obliges the server to record: `tailscale::ssh` dials these in order and
    /// streams the session to the first one that accepts it.
    pub recorders: Vec<SocketAddr>,
    /// What the server must do when recording cannot be started or its upload fails; mirrors
    /// `tailcfg.SSHAction.OnRecordingFailure`. `None` is Go's fail-open default.
    pub on_recording_failure: Option<SshRecorderFailureAction>,
    /// The `holdAndDelegate` URL the matched rule carries, or empty. **Non-empty means the
    /// decision is not final**: the server must hold the connection and resolve it with
    /// [`SshAccept::after_delegate`] (Go "check" mode), or refuse it when it cannot reach control. It
    /// is never set together with an accepting action: Go accepts those at once. The common case
    /// leaves it empty.
    pub hold_and_delegate: String,
    /// While held, the check instructions from control. Otherwise the message to
    /// surface when the session must be refused for an action the server cannot
    /// honor: the policy's `on_recording_failure.reject_session_with_message` when set (Go's
    /// explicit fail-closed message), else the action `message`, else empty (the caller
    /// substitutes a default).
    pub recording_refusal_message: String,
}

/// Why a connection was denied. Mirrors Go's `rejected` / `rejectedUser` results plus an explicit
/// reject action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshDenyReason {
    /// A rule matched with an explicit reject action (carries its message).
    ExplicitReject {
        /// The action's message, if any.
        message: String,
    },
    /// No rule matched the connection (Go `rejected`). Default-deny.
    NoRuleMatched,
    /// A rule's principals matched but no SSH-user mapping applied (Go `rejectedUser`).
    NoUserMapping,
}

/// Internal per-rule match failure, mirroring Go's `matchRule` error set. Only `UserMatch` is
/// surfaced (to distinguish [`SshDenyReason::NoUserMapping`]); the rest just skip the rule.
enum RuleSkip {
    /// Rule has no action, is expired, or no principal matched.
    NoMatch,
    /// Principals matched but the user-map produced no local user (Go `errUserMatch`).
    UserMatch,
}

impl SshPolicy {
    /// Build the owned policy from the borrowed wire view parsed off the netmap.
    pub fn from_serde(p: &ts_control_serde::SSHPolicy<'_>) -> Self {
        SshPolicy {
            rules: p.rules.iter().map(SshRule::from_serde).collect(),
        }
    }

    /// Evaluate this policy as of a wall-clock time given in **Unix seconds**.
    ///
    /// Convenience wrapper over [`evaluate`](Self::evaluate) for callers that cannot construct a
    /// `chrono::DateTime<Utc>` (the workspace pins `chrono` without its `clock` feature, so
    /// `Utc::now()` is unavailable outside crates that carry chrono). An out-of-range timestamp is
    /// clamped to the Unix epoch — for rule-expiry that at worst treats a rule as already-expired
    /// (fail-closed).
    pub fn evaluate_at_unix(
        &self,
        id: &SshConnIdentity,
        requested: SshRequestedUser<'_>,
        now_unix_secs: i64,
    ) -> SshDecision {
        self.evaluate_with_end_at_unix(id, requested, now_unix_secs)
            .0
    }

    /// [`evaluate_at_unix`](Self::evaluate_at_unix), and the first Unix second at which the rule
    /// that decided has expired. `None` when it does not expire, or when no rule matched.
    pub fn evaluate_with_end_at_unix(
        &self,
        id: &SshConnIdentity,
        requested: SshRequestedUser<'_>,
        now_unix_secs: i64,
    ) -> (SshDecision, Option<i64>) {
        // An out-of-`DateTime`-range timestamp (e.g. the `i64::MAX` a caller uses to signal an
        // unreadable clock) clamps to the far future so time-limited rules look expired — deny,
        // fail-closed. Do NOT clamp to the epoch (`unwrap_or_default`), which would make every
        // future-dated rule look live (fail-open).
        let now = DateTime::from_timestamp(now_unix_secs, 0).unwrap_or(DateTime::<Utc>::MAX_UTC);
        let (decision, rule) = self.first_match(id, requested, now);
        // A rule still matches at its expiry (Go `ruleExpired`).
        let end = rule.and_then(|r| r.rule_expires);
        (decision, end.map(|t| t.timestamp().saturating_add(1)))
    }

    /// Evaluate this policy against an incoming connection requesting `requested`, as of
    /// `now`. Returns the first matching rule's outcome, or a default-deny.
    ///
    /// This is the Rust analogue of Go `evalSSHPolicy`: first-match-wins over the ordered rules,
    /// default-deny when nothing matches.
    pub fn evaluate(
        &self,
        id: &SshConnIdentity,
        requested: SshRequestedUser<'_>,
        now: DateTime<Utc>,
    ) -> SshDecision {
        self.first_match(id, requested, now).0
    }

    /// The decision, and the rule that made it.
    fn first_match(
        &self,
        id: &SshConnIdentity,
        requested: SshRequestedUser<'_>,
        now: DateTime<Utc>,
    ) -> (SshDecision, Option<&SshRule>) {
        let mut failed_on_user = false;

        for rule in &self.rules {
            match rule.try_match(id, requested, now) {
                Ok(decision) => return (decision, Some(rule)),
                Err(RuleSkip::UserMatch) => failed_on_user = true,
                Err(RuleSkip::NoMatch) => {}
            }
        }

        let reason = if failed_on_user {
            SshDenyReason::NoUserMapping
        } else {
            SshDenyReason::NoRuleMatched
        };
        (SshDecision::Deny(reason), None)
    }
}

impl SshRule {
    fn from_serde(r: &ts_control_serde::SSHRule<'_>) -> Self {
        SshRule {
            rule_expires: r.rule_expires,
            principals: r.principals.iter().map(SshPrincipal::from_serde).collect(),
            ssh_users: r
                .ssh_users
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            action: r.action.as_ref().map(SshAction::from_serde),
            accept_env: r.accept_env.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// Mirror of Go `matchRule`: validate action/expiry/principals/user-mapping in order.
    fn try_match(
        &self,
        id: &SshConnIdentity,
        requested: SshRequestedUser<'_>,
        now: DateTime<Utc>,
    ) -> Result<SshDecision, RuleSkip> {
        // A rule with no action never matches (Go `errNilAction`).
        let action = self.action.as_ref().ok_or(RuleSkip::NoMatch)?;

        // Expired rules never match (Go `ruleExpired`: nil never expires).
        if self.is_expired(now) {
            return Err(RuleSkip::NoMatch);
        }

        // Some principal must match the connection identity (Go `anyPrincipalMatches`).
        if !self.principals.iter().any(|p| p.matches(id)) {
            return Err(RuleSkip::NoMatch);
        }

        // An explicit reject short-circuits before user mapping (Go skips the user requirement for
        // reject actions).
        if action.reject {
            return Ok(SshDecision::Deny(SshDenyReason::ExplicitReject {
                message: action.message.clone(),
            }));
        }

        // Non-reject rules require a non-empty local-user mapping (Go `errUserMatch` otherwise).
        let local_user = map_local_user(&self.ssh_users, requested).ok_or(RuleSkip::UserMatch)?;

        // Go `clientAuth` (ssh/tailssh/tailssh.go:510-553) tests Accept, then Reject, then
        // HoldAndDelegate. Reject was handled above.
        Ok(accept_or_hold(action, local_user, self.accept_env.clone()))
    }

    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        match self.rule_expires {
            None => false,
            Some(expiry) => expiry < now,
        }
    }
}

impl SshPrincipal {
    fn from_serde(p: &ts_control_serde::SSHPrincipal<'_>) -> Self {
        SshPrincipal {
            node: p.node.0.to_string(),
            node_ip: p.node_ip.to_string(),
            user_login: p.user_login.to_string(),
            any: p.any,
        }
    }

    /// Mirror of Go `principalMatchesTailscaleIdentity`: `Any`, or any populated field matching the
    /// connection identity. Empty principal fields never match (so an all-empty principal that is
    /// not `any` matches nothing — fail-closed).
    fn matches(&self, id: &SshConnIdentity) -> bool {
        if self.any {
            return true;
        }
        if !self.node.is_empty() && self.node == id.stable_id {
            return true;
        }
        if !self.node_ip.is_empty()
            && self
                .node_ip
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip == id.src_ip)
        {
            return true;
        }
        if !self.user_login.is_empty()
            && id
                .user_login
                .as_deref()
                .is_some_and(|login| login == self.user_login)
        {
            return true;
        }
        false
    }
}

impl SshAction {
    /// Decode the JSON `tailcfg.SSHAction` that control serves from a `holdAndDelegate` URL (Go
    /// `fetchSSHAction`, ssh/tailssh/tailssh.go:1367-1373).
    pub fn from_json(body: &[u8]) -> Result<Self, serde_json::Error> {
        let json: serde_json::Value = serde_json::from_slice(body)?;
        // serde also accepts positional arrays for structs. Go decodes into
        // a named SSHAction and retries invalid bodies (tailssh.go:1365-1373).
        if !json.is_object() {
            return Err(serde::de::Error::custom("expected an SSHAction object"));
        }
        let wire: ts_control_serde::SSHAction<'_> = serde::Deserialize::deserialize(&json)?;
        Ok(Self::from_serde(&wire))
    }

    fn from_serde(a: &ts_control_serde::SSHAction<'_>) -> Self {
        SshAction {
            message: a.message.to_string(),
            reject: a.reject,
            accept: a.accept,
            // Go marshals 0 as omitted; treat 0 as "no limit" too.
            session_duration_nanos: a.session_duration.filter(|d| *d != 0),
            allow_agent_forwarding: a.allow_agent_forwarding,
            allow_local_port_forwarding: a.allow_local_port_forwarding,
            allow_remote_port_forwarding: a.allow_remote_port_forwarding,
            // SECURITY: carry the recording/delegate intent into the domain. Previously these were
            // parsed off the wire but DROPPED here, silently downgrading a "record-or-refuse" rule
            // to a plain accept (the tsr-0h2 bypass). The server gate now refuses such sessions.
            recorders: a.recorders.clone(),
            on_recording_failure: a
                .on_recording_failure
                .as_ref()
                .map(SshRecorderFailureAction::from_serde),
            hold_and_delegate: a.hold_and_delegate.to_string(),
        }
    }

    /// The message to surface when a session this action describes must be refused because the
    /// server cannot honor it. Prefers the policy's explicit fail-closed message
    /// (`on_recording_failure.reject_session_with_message`), then the action `message`, else empty
    /// (the server substitutes a sensible default). Empty strings are skipped so a present-but-blank
    /// field does not mask a useful fallback.
    fn recording_refusal_message(&self) -> String {
        if let Some(orf) = &self.on_recording_failure
            && !orf.reject_session_with_message.is_empty()
        {
            return orf.reject_session_with_message.clone();
        }
        self.message.clone()
    }
}

impl SshRecorderFailureAction {
    fn from_serde(f: &ts_control_serde::SSHRecorderFailureAction<'_>) -> Self {
        SshRecorderFailureAction {
            reject_session_with_message: f.reject_session_with_message.to_string(),
            terminate_session_with_message: f.terminate_session_with_message.to_string(),
            notify_url: f.notify_url.to_string(),
        }
    }
}

impl SshAccept {
    /// Follow `delegated`, the action control served from this held accept's
    /// [`hold_and_delegate`](Self::hold_and_delegate) URL: one turn of Go `clientAuth`'s action
    /// loop (ssh/tailssh/tailssh.go:510-553), which tests `Accept`, then `Reject`, then
    /// `HoldAndDelegate`.
    ///
    /// * Accept: an [`SshDecision::Accept`] with an empty `hold_and_delegate`. It keeps this
    ///   accept's local user and `acceptEnv` and takes everything else (session duration,
    ///   forwarding, recorders) from `delegated`, as Go's `finalAction` does.
    /// * Reject: [`SshDenyReason::ExplicitReject`] with the delegated message.
    /// * Another hold: an [`SshDecision::Accept`] whose `hold_and_delegate` is the next URL and
    ///   whose `recording_refusal_message` carries the delegated message, to be held again.
    /// * Neither: [`SshDenyReason::ExplicitReject`] with Go's malformed-action message.
    pub fn after_delegate(&self, delegated: &SshAction) -> SshDecision {
        if !delegated.accept && delegated.reject {
            return SshDecision::Deny(SshDenyReason::ExplicitReject {
                message: delegated.message.clone(),
            });
        }
        accept_or_hold(delegated, self.local_user.clone(), self.accept_env.clone())
    }
}

/// Go's banner for an action with neither `Accept`, `Reject` nor `HoldAndDelegate`
/// (ssh/tailssh/tailssh.go:551).
const MALFORMED_ACTION: &str =
    "reached Action that had neither Accept, Reject, nor HoldAndDelegate";

/// The non-reject half of Go `clientAuth`'s action loop (ssh/tailssh/tailssh.go:510-553): accept
/// (Accept wins over HoldAndDelegate), hold, or refuse an action that is neither.
fn accept_or_hold(action: &SshAction, local_user: String, accept_env: Vec<String>) -> SshDecision {
    if !action.accept && action.hold_and_delegate.is_empty() {
        return SshDecision::Deny(SshDenyReason::ExplicitReject {
            message: MALFORMED_ACTION.to_string(),
        });
    }
    let hold_and_delegate = if action.accept {
        String::new()
    } else {
        action.hold_and_delegate.clone()
    };
    // SECURITY: an accept that demands recording carries its recorders and its
    // `on_recording_failure`, so the server records the session (and applies Go's fail-open /
    // fail-closed rules) instead of silently downgrading to a plain accept.
    SshDecision::Accept(SshAccept {
        local_user,
        accept_env,
        session_duration_nanos: action.session_duration_nanos,
        allow_agent_forwarding: action.allow_agent_forwarding,
        allow_local_port_forwarding: action.allow_local_port_forwarding,
        allow_remote_port_forwarding: action.allow_remote_port_forwarding,
        recorders: action.recorders.clone(),
        on_recording_failure: action.on_recording_failure.clone(),
        // Go displays the hold action's Message before fetching the final
        // action. A recorder error on the hold must not hide the approval URL.
        recording_refusal_message: if hold_and_delegate.is_empty() {
            action.recording_refusal_message()
        } else {
            action.message.clone()
        },
        hold_and_delegate,
    })
}

/// Mirror of Go `mapLocalUser` (`ssh/tailssh/tailssh.go:1749-1772`): look up the requested user,
/// falling back to the `"*"` wildcard. A `"="` value maps to the requested user verbatim, unless that
/// is the superuser or nobody. `None` means that the rule does not apply to this user.
fn map_local_user(
    ssh_users: &BTreeMap<String, String>,
    requested: SshRequestedUser<'_>,
) -> Option<String> {
    let mapped = ssh_users
        .get(requested.name)
        .or_else(|| ssh_users.get(WILDCARD_USER))?;

    match mapped.as_str() {
        "" => None,
        IDENTITY_MAP => requested
            .may_run_as_itself
            .then(|| requested.name.to_string()),
        _ => Some(mapped.clone()),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    // A fixed "now" for evaluation; chrono's `clock` feature (Utc::now) isn't enabled here.
    fn now() -> DateTime<Utc> {
        "2026-06-05T00:00:00Z".parse().unwrap()
    }

    fn id(stable_id: &str, src: &str, login: Option<&str>) -> SshConnIdentity {
        SshConnIdentity {
            stable_id: stable_id.to_string(),
            src_ip: ip(src),
            user_login: login.map(|s| s.to_string()),
        }
    }

    /// A client asks for `name`, which is a local account and only root's if it is `root`.
    fn asks(name: &str) -> SshRequestedUser<'_> {
        SshRequestedUser {
            name,
            may_run_as_itself: name != "root",
        }
    }

    fn accept_rule(principals: Vec<SshPrincipal>, ssh_users: &[(&str, &str)]) -> SshRule {
        SshRule {
            rule_expires: None,
            principals,
            ssh_users: ssh_users
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            action: Some(SshAction {
                accept: true,
                ..Default::default()
            }),
            accept_env: vec![],
        }
    }

    fn any_principal() -> SshPrincipal {
        SshPrincipal {
            any: true,
            ..Default::default()
        }
    }

    #[test]
    fn empty_policy_denies() {
        let pol = SshPolicy::default();
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("root"), now());
        assert_eq!(d, SshDecision::Deny(SshDenyReason::NoRuleMatched));
    }

    #[test]
    fn any_principal_with_wildcard_user_accepts_identity_map() {
        let pol = SshPolicy {
            rules: vec![accept_rule(vec![any_principal()], &[("*", "=")])],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("ubuntu"), now());
        match d {
            SshDecision::Accept(a) => assert_eq!(a.local_user, "ubuntu"),
            other => panic!("expected accept, got {other:?}"),
        }
    }

    /// `autogroup:nonroot` arrives as `"="`. It never gives root, or a user that does not exist, and
    /// the rules after it are still tried. Only `"="` asks about the account.
    #[test]
    fn identity_map_skips_a_user_that_may_not_run_as_itself() {
        let nonroot = accept_rule(vec![any_principal()], &[("*", "=")]);
        let named = accept_rule(vec![any_principal()], &[("toor", "="), ("*", "deploy")]);
        let id = id("n1", "100.64.0.1", None);
        for (name, may_run_as_itself, rules, want) in [
            ("alice", true, vec![nonroot.clone()], Some("alice")),
            ("root", false, vec![nonroot.clone()], None),
            ("toor", false, vec![nonroot.clone()], None),
            ("toor", false, vec![named.clone()], None),
            (
                "nobody-here",
                false,
                vec![nonroot, named.clone()],
                Some("deploy"),
            ),
            ("root", false, vec![named], Some("deploy")),
        ] {
            let requested = SshRequestedUser {
                name,
                may_run_as_itself,
            };
            match (SshPolicy { rules }.evaluate(&id, requested, now()), want) {
                (SshDecision::Accept(a), Some(want)) => assert_eq!(a.local_user, want, "{name}"),
                (SshDecision::Deny(reason), None) => {
                    assert_eq!(reason, SshDenyReason::NoUserMapping, "{name}");
                }
                (got, want) => panic!("{name}: got {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn wildcard_user_with_fixed_local_user() {
        let pol = SshPolicy {
            rules: vec![accept_rule(vec![any_principal()], &[("*", "deploy")])],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("anything"), now());
        match d {
            SshDecision::Accept(a) => assert_eq!(a.local_user, "deploy"),
            other => panic!("expected accept, got {other:?}"),
        }
    }

    #[test]
    fn empty_string_user_value_denies_as_no_user_mapping() {
        // An empty-string mapping means the rule does NOT apply to that user. Since principals
        // matched but no user mapping applied, the final deny reason is NoUserMapping.
        let pol = SshPolicy {
            rules: vec![accept_rule(vec![any_principal()], &[("root", "")])],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("root"), now());
        assert_eq!(d, SshDecision::Deny(SshDenyReason::NoUserMapping));
    }

    #[test]
    fn no_matching_user_key_falls_through_to_no_user_mapping() {
        // Requested "root" with only a non-wildcard "alice" entry: no mapping, principals matched.
        let pol = SshPolicy {
            rules: vec![accept_rule(vec![any_principal()], &[("alice", "alice")])],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("root"), now());
        assert_eq!(d, SshDecision::Deny(SshDenyReason::NoUserMapping));
    }

    #[test]
    fn specific_user_key_preferred_over_wildcard() {
        let pol = SshPolicy {
            rules: vec![accept_rule(
                vec![any_principal()],
                &[("root", "rootlocal"), ("*", "nobody")],
            )],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("root"), now());
        match d {
            SshDecision::Accept(a) => assert_eq!(a.local_user, "rootlocal"),
            other => panic!("expected accept, got {other:?}"),
        }
    }

    #[test]
    fn principal_matches_by_stable_id() {
        let pol = SshPolicy {
            rules: vec![accept_rule(
                vec![SshPrincipal {
                    node: "nABC".to_string(),
                    ..Default::default()
                }],
                &[("*", "=")],
            )],
        };
        let yes = pol.evaluate(&id("nABC", "100.64.0.9", None), asks("u"), now());
        assert!(matches!(yes, SshDecision::Accept(_)));
        let no = pol.evaluate(&id("nXYZ", "100.64.0.9", None), asks("u"), now());
        assert_eq!(no, SshDecision::Deny(SshDenyReason::NoRuleMatched));
    }

    #[test]
    fn principal_matches_by_node_ip() {
        let pol = SshPolicy {
            rules: vec![accept_rule(
                vec![SshPrincipal {
                    node_ip: "100.64.0.7".to_string(),
                    ..Default::default()
                }],
                &[("*", "=")],
            )],
        };
        let yes = pol.evaluate(&id("n1", "100.64.0.7", None), asks("u"), now());
        assert!(matches!(yes, SshDecision::Accept(_)));
        let no = pol.evaluate(&id("n1", "100.64.0.8", None), asks("u"), now());
        assert_eq!(no, SshDecision::Deny(SshDenyReason::NoRuleMatched));
    }

    #[test]
    fn principal_matches_by_user_login() {
        let pol = SshPolicy {
            rules: vec![accept_rule(
                vec![SshPrincipal {
                    user_login: "alice@example.com".to_string(),
                    ..Default::default()
                }],
                &[("*", "=")],
            )],
        };
        let yes = pol.evaluate(
            &id("n1", "100.64.0.1", Some("alice@example.com")),
            asks("u"),
            now(),
        );
        assert!(matches!(yes, SshDecision::Accept(_)));
        // Unknown login (None) can never match a userLogin principal — fail-closed.
        let no = pol.evaluate(&id("n1", "100.64.0.1", None), asks("u"), now());
        assert_eq!(no, SshDecision::Deny(SshDenyReason::NoRuleMatched));
    }

    #[test]
    fn all_empty_non_any_principal_matches_nothing() {
        let pol = SshPolicy {
            rules: vec![accept_rule(vec![SshPrincipal::default()], &[("*", "=")])],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", Some("a@b")), asks("u"), now());
        assert_eq!(d, SshDecision::Deny(SshDenyReason::NoRuleMatched));
    }

    #[test]
    fn explicit_reject_short_circuits_before_user_mapping() {
        // Reject rule with NO ssh_users mapping still rejects (user mapping is skipped for reject).
        let pol = SshPolicy {
            rules: vec![SshRule {
                principals: vec![any_principal()],
                action: Some(SshAction {
                    reject: true,
                    message: "go away".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("root"), now());
        assert_eq!(
            d,
            SshDecision::Deny(SshDenyReason::ExplicitReject {
                message: "go away".to_string()
            })
        );
    }

    #[test]
    fn first_matching_rule_wins() {
        // A reject rule before an accept rule wins.
        let pol = SshPolicy {
            rules: vec![
                SshRule {
                    principals: vec![any_principal()],
                    action: Some(SshAction {
                        reject: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                accept_rule(vec![any_principal()], &[("*", "=")]),
            ],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("root"), now());
        assert!(matches!(
            d,
            SshDecision::Deny(SshDenyReason::ExplicitReject { .. })
        ));
    }

    #[test]
    fn rule_with_no_action_is_skipped() {
        let pol = SshPolicy {
            rules: vec![
                SshRule {
                    principals: vec![any_principal()],
                    action: None,
                    ..Default::default()
                },
                accept_rule(vec![any_principal()], &[("*", "=")]),
            ],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("alice"), now());
        assert!(matches!(d, SshDecision::Accept(_)));
    }

    #[test]
    fn expired_rule_is_skipped() {
        let past = "2000-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let pol = SshPolicy {
            rules: vec![SshRule {
                rule_expires: Some(past),
                ..accept_rule(vec![any_principal()], &[("*", "=")])
            }],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("root"), now());
        assert_eq!(d, SshDecision::Deny(SshDenyReason::NoRuleMatched));
    }

    #[test]
    fn unexpired_rule_still_matches() {
        let future = "2999-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let pol = SshPolicy {
            rules: vec![SshRule {
                rule_expires: Some(future),
                ..accept_rule(vec![any_principal()], &[("*", "=")])
            }],
        };
        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("alice"), now());
        assert!(matches!(d, SshDecision::Accept(_)));
    }

    #[test]
    fn evaluate_at_unix_far_future_expires_time_limited_rules() {
        // A broken clock surfaces as i64::MAX seconds; a time-limited rule must then look expired
        // (deny) rather than perpetually-live — fail-closed expiry.
        let future = "2999-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let pol = SshPolicy {
            rules: vec![SshRule {
                rule_expires: Some(future),
                ..accept_rule(vec![any_principal()], &[("*", "=")])
            }],
        };
        let d = pol.evaluate_at_unix(&id("n1", "100.64.0.1", None), asks("root"), i64::MAX);
        assert_eq!(d, SshDecision::Deny(SshDenyReason::NoRuleMatched));
    }

    #[test]
    fn session_duration_zero_is_unlimited() {
        let serde_action = ts_control_serde::SSHAction {
            accept: true,
            session_duration: Some(0),
            ..Default::default()
        };
        assert_eq!(
            SshAction::from_serde(&serde_action).session_duration_nanos,
            None
        );
    }

    #[test]
    fn from_serde_round_trips_a_policy() {
        let wire = r#"{
            "rules": [
                {
                    "principals": [{ "any": true }],
                    "sshUsers": { "*": "=" },
                    "action": { "accept": true, "allowAgentForwarding": true }
                }
            ]
        }"#;
        let serde_pol: ts_control_serde::SSHPolicy = serde_json::from_str(wire).unwrap();
        let pol = SshPolicy::from_serde(&serde_pol);

        let d = pol.evaluate(&id("n1", "100.64.0.1", None), asks("ubuntu"), now());
        match d {
            SshDecision::Accept(a) => {
                assert_eq!(a.local_user, "ubuntu");
                assert!(a.allow_agent_forwarding);
            }
            other => panic!("expected accept, got {other:?}"),
        }
    }

    // ---- recording / hold-and-delegate are carried, not dropped ----

    /// A rule that demands recording carries its recorders (and its failure action) into the
    /// accept, which is what obliges the server to stream the session to them.
    #[test]
    fn recorders_are_carried_into_the_accept() {
        let recorder: SocketAddr = "1.2.3.4:5678".parse().unwrap();
        let pol = SshPolicy {
            rules: vec![SshRule {
                action: Some(SshAction {
                    accept: true,
                    recorders: vec![recorder],
                    on_recording_failure: Some(SshRecorderFailureAction {
                        terminate_session_with_message: "recorder gone".to_string(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..accept_rule(vec![any_principal()], &[("*", "=")])
            }],
        };
        match pol.evaluate(&id("n1", "100.64.0.1", None), asks("alice"), now()) {
            SshDecision::Accept(a) => {
                assert_eq!(a.recorders, vec![recorder]);
                assert_eq!(
                    a.on_recording_failure
                        .as_ref()
                        .map(|f| f.terminate_session_with_message.as_str()),
                    Some("recorder gone"),
                    "the failure action must reach the server that has to apply it"
                );
                assert!(
                    a.hold_and_delegate.is_empty(),
                    "recording alone must not trip the fail-closed delegate gate"
                );
            }
            other => panic!("expected accept, got {other:?}"),
        }
    }

    /// Regression guard for the common case: a normal accept rule carries no recorders, no failure
    /// action and no delegate, so neither the recorder transport nor the fail-closed gate is armed.
    #[test]
    fn plain_accept_carries_no_recording_obligation() {
        let pol = SshPolicy {
            rules: vec![accept_rule(vec![any_principal()], &[("*", "=")])],
        };
        match pol.evaluate(&id("n1", "100.64.0.1", None), asks("alice"), now()) {
            SshDecision::Accept(a) => {
                assert!(a.recorders.is_empty());
                assert!(a.on_recording_failure.is_none());
                assert!(a.hold_and_delegate.is_empty());
                assert!(a.recording_refusal_message.is_empty());
            }
            other => panic!("expected accept, got {other:?}"),
        }
    }

    /// A check-mode rule (`holdAndDelegate` without `accept`) evaluates to a held accept: the URL
    /// and the hold message are carried so the server can hold the connection and ask control.
    #[test]
    fn hold_and_delegate_is_carried_as_a_held_accept() {
        let pol = SshPolicy {
            rules: vec![SshRule {
                action: Some(SshAction {
                    message: "check required".to_string(),
                    on_recording_failure: Some(SshRecorderFailureAction {
                        reject_session_with_message: "recording failed".to_string(),
                        ..Default::default()
                    }),
                    hold_and_delegate: "https://unused/machine/ssh/action/xyz".to_string(),
                    ..Default::default()
                }),
                ..accept_rule(vec![any_principal()], &[("alice", "ubuntu")])
            }],
        };
        match pol.evaluate(&id("n1", "100.64.0.1", None), asks("alice"), now()) {
            SshDecision::Accept(a) => {
                assert_eq!(a.hold_and_delegate, "https://unused/machine/ssh/action/xyz");
                assert_eq!(a.local_user, "ubuntu");
                assert_eq!(a.recording_refusal_message, "check required");
            }
            other => panic!("expected a held accept, got {other:?}"),
        }
    }

    fn held() -> SshAccept {
        SshAccept {
            local_user: "ubuntu".to_string(),
            accept_env: vec!["LANG".to_string()],
            session_duration_nanos: None,
            allow_agent_forwarding: false,
            allow_local_port_forwarding: false,
            allow_remote_port_forwarding: false,
            recorders: vec![],
            on_recording_failure: None,
            hold_and_delegate: "https://unused/machine/ssh/action/1".to_string(),
            recording_refusal_message: String::new(),
        }
    }

    /// An approving delegated action ends the hold. The accept keeps the held rule's local user
    /// and `acceptEnv` (Go sets them before the loop, ssh/tailssh/tailssh.go:489-507) and takes
    /// the rest from the delegated action (Go `c.finalAction = action`).
    #[test]
    fn after_delegate_accept_merges_final_action() {
        let recorder: SocketAddr = "100.64.0.9:80".parse().unwrap();
        let next = held().after_delegate(&SshAction {
            accept: true,
            reject: true,
            hold_and_delegate: "https://unused/ignored".to_string(),
            session_duration_nanos: Some(60_000_000_000),
            allow_agent_forwarding: true,
            recorders: vec![recorder],
            ..Default::default()
        });
        match next {
            SshDecision::Accept(a) => {
                assert_eq!(a.local_user, "ubuntu");
                assert_eq!(a.accept_env, vec!["LANG".to_string()]);
                assert!(
                    a.hold_and_delegate.is_empty(),
                    "accept wins over reject and hold"
                );
                assert_eq!(a.session_duration_nanos, Some(60_000_000_000));
                assert!(a.allow_agent_forwarding);
                assert_eq!(a.recorders, vec![recorder]);
            }
            other => panic!("expected accept, got {other:?}"),
        }
    }

    /// A rejecting delegated action denies with its message; another hold carries the next URL
    /// and message; an action with none of the three is refused as malformed.
    #[test]
    fn after_delegate_reject_hold_and_malformed() {
        assert_eq!(
            held().after_delegate(&SshAction {
                reject: true,
                message: "denied by admin".to_string(),
                ..Default::default()
            }),
            SshDecision::Deny(SshDenyReason::ExplicitReject {
                message: "denied by admin".to_string()
            })
        );
        match held().after_delegate(&SshAction {
            message: "still waiting".to_string(),
            hold_and_delegate: "https://unused/machine/ssh/action/2".to_string(),
            ..Default::default()
        }) {
            SshDecision::Accept(a) => {
                assert_eq!(a.hold_and_delegate, "https://unused/machine/ssh/action/2");
                assert_eq!(a.recording_refusal_message, "still waiting");
                assert_eq!(a.local_user, "ubuntu");
            }
            other => panic!("expected another hold, got {other:?}"),
        }
        assert_eq!(
            held().after_delegate(&SshAction::default()),
            SshDecision::Deny(SshDenyReason::ExplicitReject {
                message: MALFORMED_ACTION.to_string()
            })
        );
    }

    #[test]
    fn from_json_rejects_non_object_actions() {
        for body in ["[]", "[true]", "null", "false", "42", r#""action""#] {
            assert!(SshAction::from_json(body.as_bytes()).is_err(), "{body}");
        }
    }

    // Go encoding/json escapes '&' in a query as \u0026 by default.
    #[test]
    fn from_json_decodes_go_escaped_check_url() {
        let a = SshAction::from_json(
            br#"{"holdAndDelegate":"https://unused/x?a=1\u0026b=2","message":"Check\nURL"}"#,
        )
        .unwrap();
        assert_eq!(a.hold_and_delegate, "https://unused/x?a=1&b=2");
        assert_eq!(a.message, "Check\nURL");
    }

    /// The delegated action is control's `tailcfg.SSHAction` JSON (camelCase keys).
    #[test]
    fn from_json_decodes_a_delegated_action() {
        let a = SshAction::from_json(
            br#"{"accept":true,"message":"ok \u00e9","sessionDuration":5,"holdAndDelegate":"https://unused/x"}"#,
        )
        .unwrap();
        assert!(a.accept);
        assert_eq!(a.message, "ok \u{e9}");
        assert_eq!(a.session_duration_nanos, Some(5));
        assert_eq!(a.hold_and_delegate, "https://unused/x");
        assert!(SshAction::from_json(b"not json").is_err());
    }

    /// Go `clientAuth` (ssh/tailssh/tailssh.go:510-519) tests `Accept` before `HoldAndDelegate`, so
    /// an action carrying both is accepted at once and never held.
    #[test]
    fn accept_wins_over_hold_and_delegate() {
        let pol = SshPolicy {
            rules: vec![SshRule {
                action: Some(SshAction {
                    accept: true,
                    hold_and_delegate: "https://unused/machine/ssh/action/xyz".to_string(),
                    ..Default::default()
                }),
                ..accept_rule(vec![any_principal()], &[("*", "=")])
            }],
        };
        match pol.evaluate(&id("n1", "100.64.0.1", None), asks("alice"), now()) {
            SshDecision::Accept(a) => assert!(
                a.hold_and_delegate.is_empty(),
                "an accepting action must not be held"
            ),
            other => panic!("expected accept, got {other:?}"),
        }
    }

    /// An action with neither `Accept`, `Reject` nor `HoldAndDelegate` is malformed and Go refuses
    /// it (ssh/tailssh/tailssh.go:550-552). It must never become an accept.
    #[test]
    fn action_without_accept_reject_or_hold_is_denied() {
        let pol = SshPolicy {
            rules: vec![SshRule {
                action: Some(SshAction {
                    message: "hello".to_string(),
                    ..Default::default()
                }),
                ..accept_rule(vec![any_principal()], &[("*", "=")])
            }],
        };
        assert!(
            matches!(
                pol.evaluate(&id("n1", "100.64.0.1", None), asks("root"), now()),
                SshDecision::Deny(_)
            ),
            "a malformed action must be denied, not accepted"
        );
    }

    /// `from_serde` must carry `recorders` and `onRecordingFailure` into the domain (the fields
    /// were previously parsed off the wire but DROPPED — the tsr-0h2 bypass). The refusal message
    /// prefers `RejectSessionWithMessage`. NB: the `onRecordingFailure` sub-object's fields are
    /// PascalCase on the wire (Go declares them with empty-name `json:",omitempty"` tags), so this
    /// fixture uses control's real PascalCase keys.
    #[test]
    fn from_serde_carries_recorders_and_on_recording_failure() {
        let wire = r#"{
            "rules": [
                {
                    "principals": [{ "any": true }],
                    "sshUsers": { "*": "=" },
                    "action": {
                        "accept": true,
                        "recorders": ["1.2.3.4:5678", "5.6.7.8:9000"],
                        "onRecordingFailure": {
                            "RejectSessionWithMessage": "recording required by policy",
                            "NotifyURL": "https://example.com/notify"
                        }
                    }
                }
            ]
        }"#;
        let serde_pol: ts_control_serde::SSHPolicy = serde_json::from_str(wire).unwrap();
        let pol = SshPolicy::from_serde(&serde_pol);

        // The domain action retained the recording fields.
        let action = pol.rules[0].action.as_ref().unwrap();
        assert_eq!(
            action.recorders,
            vec![
                "1.2.3.4:5678".parse::<SocketAddr>().unwrap(),
                "5.6.7.8:9000".parse::<SocketAddr>().unwrap(),
            ]
        );
        let orf = action.on_recording_failure.as_ref().unwrap();
        assert_eq!(
            orf.reject_session_with_message,
            "recording required by policy"
        );
        assert_eq!(orf.notify_url, "https://example.com/notify");

        // And evaluation surfaces both to the server: the recorders it must stream to and the
        // explicit fail-closed message to use if it cannot.
        match pol.evaluate(&id("n1", "100.64.0.1", None), asks("alice"), now()) {
            SshDecision::Accept(a) => {
                assert_eq!(a.recorders.len(), 2);
                assert_eq!(
                    a.on_recording_failure
                        .as_ref()
                        .map(|f| f.reject_session_with_message.as_str()),
                    Some("recording required by policy"),
                );
                assert_eq!(a.recording_refusal_message, "recording required by policy");
            }
            other => panic!("expected accept, got {other:?}"),
        }
    }

    /// Refusal-message precedence: with no `RejectSessionWithMessage`, fall back to the action
    /// `message`.
    #[test]
    fn recording_refusal_message_falls_back_to_action_message() {
        let action = SshAction {
            accept: true,
            message: "see your admin".to_string(),
            recorders: vec!["1.2.3.4:5678".parse().unwrap()],
            ..Default::default()
        };
        assert_eq!(action.recording_refusal_message(), "see your admin");

        // An empty RejectSessionWithMessage must NOT mask the action message fallback.
        let action = SshAction {
            on_recording_failure: Some(SshRecorderFailureAction::default()),
            ..action
        };
        assert_eq!(action.recording_refusal_message(), "see your admin");
    }
}

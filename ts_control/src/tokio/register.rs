use std::fmt;

use bytes::Bytes;
use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::{
    HostInfo, MarshaledSignature, RegisterAuth, RegisterRequest, RegisterResponse,
};
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use url::Url;

use super::client::CarriedNodeState;

const LOAD_BALANCER_HEADER_KEY: &str = "Ts-Lb";

#[derive(Debug, thiserror::Error, Clone, Eq, PartialEq)]
pub enum RegistrationError {
    #[error("machine was not authorized by control to join tailnet")]
    MachineNotAuthorized(Option<Url>),

    /// Control rejected registration with a specific reason (the RegisterResponse `Error` field),
    /// e.g. "invalid key: API key does not exist". This takes precedence over any auth URL.
    #[error("control rejected registration: {0}")]
    Rejected(String),

    /// Control rate-limited registration: HTTP 429, or 503 with a `Retry-After` (Go
    /// `isRateLimitedResponse`). The caller waits [`RateLimitError::wait`](crate::RateLimitError::wait)
    /// before registering again, instead of its own backoff.
    #[error("node registration rate limited; will retry after {:?}", .0.retry_after)]
    RateLimited(crate::RateLimitError),

    /// Control returned HTTP 410 Gone for a follow-up authorization URL (consumed or expired).
    /// The caller clears only the follow-up URL and retries with the same trial key.
    #[error("follow-up authorization URL is gone (HTTP 410)")]
    FollowupGone,

    #[error("Network error")]
    NetworkError,

    #[error("error during registration: {0}")]
    Internal(InternalErrorKind),
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum InternalErrorKind {
    Url,
    SerDe,
    Utf8,
    Http,
    /// Control answered with this HTTP status.
    HttpStatus(u16),
    NodeKeyExpired,
    Tka,
}

impl fmt::Display for InternalErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InternalErrorKind::Url => write!(f, "URL parsing error"),
            InternalErrorKind::SerDe => write!(f, "serialization/deserialization error"),
            InternalErrorKind::Utf8 => write!(f, "invalid UTF8"),
            InternalErrorKind::Http => write!(f, "unsuccessful HTTP request or upgrade"),
            InternalErrorKind::HttpStatus(status) => write!(f, "HTTP status {status}"),
            InternalErrorKind::NodeKeyExpired => write!(f, "node key expired"),
            InternalErrorKind::Tka => write!(f, "tailnet-lock signature error"),
        }
    }
}

impl From<url::ParseError> for RegistrationError {
    fn from(error: url::ParseError) -> Self {
        tracing::error!(%error, "bad URL");
        RegistrationError::Internal(InternalErrorKind::Url)
    }
}

impl From<serde_json::Error> for RegistrationError {
    fn from(error: serde_json::Error) -> Self {
        // The error's text can quote the response, which can hold a login URL.
        tracing::error!(
            kind = ?error.classify(),
            line = error.line(),
            column = error.column(),
            "serialization/deserialization error in registration"
        );
        RegistrationError::Internal(InternalErrorKind::SerDe)
    }
}

impl From<ts_http_util::Error> for RegistrationError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "http error sending registration request");

        if crate::http_error_is_recoverable(error) {
            RegistrationError::NetworkError
        } else {
            RegistrationError::Internal(InternalErrorKind::Http)
        }
    }
}

impl From<core::str::Utf8Error> for RegistrationError {
    fn from(error: core::str::Utf8Error) -> Self {
        tracing::error!(%error, "utf8 error in registration response");
        RegistrationError::Internal(InternalErrorKind::Utf8)
    }
}

impl From<RegistrationError> for crate::Error {
    fn from(e: RegistrationError) -> Self {
        match e {
            RegistrationError::MachineNotAuthorized(Some(u)) => {
                crate::Error::MachineNotAuthorized(u)
            }
            // "Not authorized, no URL, no error" = awaiting admin approval on an approval-gated
            // tailnet (a TRANSIENT state — the node holds a valid key and must poll until approved,
            // then comes up with no re-registration; Go's `NeedsMachineAuth`). Surface it as the
            // distinct `NeedsMachineAuth` so the control runner polls instead of stopping, rather
            // than collapsing it into the generic `Internal(MachineAuthorization, _)` (which the
            // runner treats as a hard failure → terminal `Failed`).
            RegistrationError::MachineNotAuthorized(None) => crate::Error::NeedsMachineAuth,
            RegistrationError::Rejected(msg) => crate::Error::Registration(msg),
            RegistrationError::RateLimited(rle) => crate::Error::RateLimited(rle),
            RegistrationError::FollowupGone => crate::Error::Internal(
                crate::InternalErrorKind::Http,
                crate::Operation::Registration,
            ),
            RegistrationError::Internal(k) => {
                crate::Error::Internal(k.into(), crate::Operation::Registration)
            }
            RegistrationError::NetworkError => {
                crate::Error::NetworkError(crate::Operation::Registration)
            }
        }
    }
}

impl From<InternalErrorKind> for crate::InternalErrorKind {
    fn from(e: InternalErrorKind) -> Self {
        match e {
            InternalErrorKind::Url => crate::InternalErrorKind::Url,
            InternalErrorKind::SerDe => crate::InternalErrorKind::SerDe,
            InternalErrorKind::Utf8 => crate::InternalErrorKind::Utf8,
            InternalErrorKind::Http => crate::InternalErrorKind::Http,
            InternalErrorKind::HttpStatus(status) => crate::InternalErrorKind::HttpStatus(status),
            InternalErrorKind::NodeKeyExpired => crate::InternalErrorKind::NodeKeyExpired,
            InternalErrorKind::Tka => crate::InternalErrorKind::TailnetLock,
        }
    }
}

/// Why this node sends no new node key while Tailnet Lock is on, or may be: it cannot sign one with
/// the signature of the old key yet, and its peers would refuse an unsigned one. Reported as the
/// reason of an [`AuthKind::Rejected`](crate::AuthKind::Rejected).
pub const TAILNET_LOCK_REFUSAL: &str = "this login needs a new node key, and Tailnet Lock is on or \
     its stored state cannot be read: use an auth key that is signed for Tailnet Lock, or switch the \
     lock off on this node if the tailnet no longer uses it";

/// Like [`TAILNET_LOCK_REFUSAL`], but control asked for the signature. This stays true when the lock is
/// off on this node only.
pub const TAILNET_LOCK_DEMAND: &str = "control asks for a Tailnet Lock signature of the new node key: \
     use an auth key that is signed for Tailnet Lock";

/// Classify a parsed [`RegisterResponse`] into success or a typed [`RegistrationError`].
///
/// A nonempty `Error` overrides all other fields (Go v1.106.0,
/// `control/controlclient/direct.go:857-859`). Otherwise an auth URL means an interactive login,
/// authorized or not: Go returns it either way and `authRoutine` follows it
/// (`direct.go:885-905`). Without one, an unauthorized machine waits for admin approval.
fn classify_register_response(resp: &RegisterResponse) -> Result<(), RegistrationError> {
    if !resp.error.is_empty() {
        return Err(RegistrationError::Rejected(resp.error.to_string()));
    }
    if !resp.auth_url.is_empty() {
        return Err(RegistrationError::MachineNotAuthorized(Some(
            resp.auth_url.parse()?,
        )));
    }
    if !resp.machine_authorized {
        return Err(RegistrationError::MachineNotAuthorized(None));
    }
    Ok(())
}

/// What control answered to a submitted login's registration, in Go's order of precedence
/// (`direct.go:857-899`). An `Error` is [`RegistrationError::Rejected`], not an answer.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum LoginAnswer {
    /// Control wants the node-key signature re-signed for the new key (a non-empty
    /// `NodeKeySignature`; empty or null is none).
    Demand,
    /// `NodeKeyExpired`: the key sent is no good.
    Expired,
    /// An interactive login is pending at this URL, authorized or not.
    Url(Url),
    /// Control answered with no error, demand, expiry or URL.
    Commit { authorized: bool },
}

impl LoginAnswer {
    /// The answer as the result of a registration that cannot go on by itself: it makes no other
    /// node key and re-signs none.
    fn into_result(self) -> Result<(), RegistrationError> {
        match self {
            Self::Demand => Err(RegistrationError::Rejected(TAILNET_LOCK_DEMAND.into())),
            Self::Expired => Err(RegistrationError::Internal(
                InternalErrorKind::NodeKeyExpired,
            )),
            Self::Url(url) => Err(RegistrationError::MachineNotAuthorized(Some(url))),
            Self::Commit { authorized: false } => {
                Err(RegistrationError::MachineNotAuthorized(None))
            }
            Self::Commit { authorized: true } => Ok(()),
        }
    }
}

/// Classify a submitted login's response (Go `doLogin`, `direct.go:857-899`): an `Error`, then a
/// signature demand, then `NodeKeyExpired`, then an `AuthURL`, else a commit.
fn classify_login(resp: &RegisterResponse) -> Result<LoginAnswer, RegistrationError> {
    if !resp.error.is_empty() {
        return Err(RegistrationError::Rejected(resp.error.to_string()));
    }
    if !resp.node_key_signature.is_empty() {
        return Ok(LoginAnswer::Demand);
    }
    if resp.node_key_expired {
        return Ok(LoginAnswer::Expired);
    }
    if !resp.auth_url.is_empty() {
        return Ok(LoginAnswer::Url(resp.auth_url.parse()?));
    }
    Ok(LoginAnswer::Commit {
        authorized: resp.machine_authorized,
    })
}

/// The Hostinfo of a register request. The routes, hostname and NetInfo are the node's current
/// ones from `carried`, like every map request's, so the re-register on a reconnect does not revert
/// a runtime change at control (Go `doLogin` builds it with the same `hostInfoLocked`).
pub(super) fn register_hostinfo<'a>(
    config: &'a crate::Config,
    carried: &'a CarriedNodeState,
    client_name: &'a str,
    host: &'a crate::hostinfo::HostInfoData,
    services_hash: &'a str,
    ssh_host_keys: &'a [String],
) -> HostInfo<'a> {
    let ingress_enabled = carried.current_ingress_enabled(config);
    HostInfo {
        hostname: carried
            .current_hostname(config)
            .map(std::borrow::Cow::Borrowed),
        app: client_name.into(),
        ipn_version: host.ipn_version.as_str().into(),
        os: host.os.as_str().into(),
        os_version: host.os_version.as_str().into(),
        go_arch: host.go_arch.as_str().into(),
        go_version: host.go_version.as_str().into(),
        machine: host.machine.as_str().into(),
        distro: host.distro.as_str().into(),
        distro_version: host.distro_version.as_str().into(),
        distro_code_name: host.distro_code_name.as_str().into(),
        container: host.container,
        env: host.env,
        cloud: host.cloud.as_str().into(),
        package: crate::hostinfo::PACKAGE_TSNET.into(),
        userspace: Some(true),
        routable_ips: {
            let routes = carried.current_routes(config);
            (!routes.is_empty()).then_some(routes)
        },
        request_tags: {
            let tags: Vec<_> = config.tags.iter().map(Into::into).collect();
            (!tags.is_empty()).then_some(tags)
        },
        services: {
            let services = config.advertised_services();
            (!services.is_empty()).then_some(services)
        },
        // Funnel signals (Go `ipn/ipnlocal/serve.go:1893-1913`): `IngressEnabled` advertises a
        // live Funnel listener; when true, `WireIngress` is omitted because control already knows
        // DNS records are needed.
        wire_ingress: config.wire_ingress && !ingress_enabled,
        ingress_enabled,
        peer_relay: carried.current_peer_relay(config),
        // Go `ipn/ipnlocal/local.go:3303,6305` sets `Hostinfo.AppConnector` unconditionally
        // (explicit `true`/`false`, never omitted).
        app_connector: Some(config.advertise_app_connector),
        // Auto-update-apply advertise (Go `Prefs.AutoUpdate.Apply` -> `hi.AllowsUpdate`): the node
        // accepts admin-console remote update triggers. This fork runs no updater; advertise only.
        allows_update: config.auto_update_apply == Some(true),
        // Go `hi.RemoteConfig` (capability version 142): the pref and a registered
        // `/remoteapi/localapi/*` handler, which here is an installed LocalAPI.
        remote_config: config.advertises_remote_config(),
        // Advertise-side VIP services hash (empty when no services are advertised).
        services_hash: services_hash.into(),
        // The host keys of the SSH servers now running (Go `ipn/ipnlocal/local.go:7087-7100`).
        ssh_host_keys: (!ssh_host_keys.is_empty())
            .then(|| ssh_host_keys.iter().map(Into::into).collect()),
        // The node's current NetInfo, as every map request carries it (Go `hostInfoLocked`,
        // `control/controlclient/direct.go:577-580`, sent by `doLogin` at `:651`). Control keeps
        // the home DERP region and NAT facts from the first contact, and a re-register on a
        // reconnect does not blank them.
        net_info: carried.net_info(),
        ..Default::default()
    }
}

/// Register `node_keystate`'s node key with control, as a reconnect does. An expired key or a
/// signature demand is no error: the map poll that follows shows the self node with its expiry, and
/// a login can then replace the key. A non-empty `node_key_signature` goes out as
/// `RegisterRequest.NodeKeySignature`, which writes it as Go's `encoding/json` writes a `[]byte`
/// (Go `doLogin`, `direct.go:771`); an empty one is left out.
#[allow(clippy::too_many_arguments)]
pub async fn register(
    config: &crate::Config,
    carried: &CarriedNodeState,
    control_url: &Url,
    auth_key: Option<&str>,
    followup: Option<&Url>,
    node_keystate: &ts_keys::NodeState,
    node_key_signature: &[u8],
    http2_conn: &Http2<BytesBody>,
) -> Result<(), RegistrationError> {
    register_with(
        config,
        carried,
        control_url,
        auth_key,
        followup,
        node_keystate,
        node_key_signature,
        http2_conn,
        classify_register_response,
    )
    .await
}

/// Register the node once, before a client loop runs. An expired key and a signature demand are
/// errors here, where [`register`] leaves them to the map poll that follows it.
pub(super) async fn register_once(
    config: &crate::Config,
    auth_key: Option<&str>,
    followup: Option<&Url>,
    node_keystate: &ts_keys::NodeState,
    http2_conn: &Http2<BytesBody>,
) -> Result<(), RegistrationError> {
    register_login(
        config,
        &CarriedNodeState::default(),
        &config.server_url,
        auth_key,
        followup,
        node_keystate,
        http2_conn,
    )
    .await?
    .into_result()
}

/// [`register`] for a submitted login: the answer is classified in Go's order, so the caller can
/// tell a pending URL, an expiry and a signature demand from a commit.
pub(super) async fn register_login(
    config: &crate::Config,
    carried: &CarriedNodeState,
    control_url: &Url,
    auth_key: Option<&str>,
    followup: Option<&Url>,
    node_keystate: &ts_keys::NodeState,
    http2_conn: &Http2<BytesBody>,
) -> Result<LoginAnswer, RegistrationError> {
    register_with(
        config,
        carried,
        control_url,
        auth_key,
        followup,
        node_keystate,
        &[],
        http2_conn,
        classify_login,
    )
    .await
}

#[tracing::instrument(skip_all, fields(control_url = %crate::origin(control_url)))]
#[allow(clippy::too_many_arguments)]
async fn register_with<T>(
    config: &crate::Config,
    carried: &CarriedNodeState,
    control_url: &Url,
    auth_key: Option<&str>,
    followup: Option<&Url>,
    node_keystate: &ts_keys::NodeState,
    node_key_signature: &[u8],
    http2_conn: &Http2<BytesBody>,
    classify: impl FnOnce(&RegisterResponse) -> Result<T, RegistrationError>,
) -> Result<T, RegistrationError> {
    let node_public_key = node_keystate.node_keys.public;
    let network_lock_public_key = node_keystate.network_lock_keys.public;

    if node_keystate.old_node_key.is_some() {
        tracing::debug!("re-registering with OldNodeKey set (node-key rotation)");
    }

    // Advertise-side VIP services: register with the same `HostInfo.ServicesHash` the map request
    // sends, so control's view is consistent from the first contact. Empty advertise set -> empty
    // hash -> field omitted (unchanged registration).
    let advertised_vip_services = config.advertised_vip_services();
    let services_hash = crate::services_hash(&advertised_vip_services);
    let ssh_host_keys = config.ssh_servers.host_keys();

    // Host-environment facts (OS / version / arch / machine / a Tailscale-shaped IPNVersion), so the
    // advertised Hostinfo matches a genuine Tailscale/tsnet node rather than an empty shell. Bound
    // before the request so its owned strings outlive the borrowing `HostInfo`.
    let host = crate::hostinfo::HostInfoData::detect();
    let client_name = config.format_client_name();

    // Unwrap a Tailnet Lock pre-signed auth key (`<key>--TL<sig>-<priv>`, Go `doLogin`,
    // `control/controlclient/direct.go:650,742-754,782-786`). Where Go `tka.DecodeWrappedAuthkey`
    // gives up (no delimiter, bad base64, bad signature; `tka/sig.go:473-494`) we log and send the
    // original auth key as-is, as Go does. A private key Go would fail to sign with (it panics in
    // `ed25519.Sign`) is refused here, before anything reaches control.
    let (effective_auth_key, wrapped) = match auth_key {
        Some(raw) => match ts_tka::decode_wrapped_authkey(raw) {
            Ok(Some(wrapped)) => (
                (!wrapped.auth_key.is_empty()).then_some(wrapped.auth_key),
                Some(wrapped),
            ),
            Ok(None) => (Some(raw), None),
            Err(error) if error.falls_back_to_raw() => {
                tracing::warn!(
                    %error,
                    "decoding wrapped auth-key failed; sending auth key unchanged"
                );
                (Some(raw), None)
            }
            Err(error) => {
                tracing::error!(%error, "wrapped auth-key carries an unusable credential key");
                return Err(RegistrationError::Internal(InternalErrorKind::Tka));
            }
        },
        None => (None, None),
    };

    // An explicit re-signed `node_key_signature` takes precedence over a wrapped auth-key
    // credential, matching Go `direct.go:742-754` (`if !oldNodeKey && OldNodeKeySignature ... else
    // if isWrapped`).
    let credential_sig;
    let effective_nks: &[u8] = if !node_key_signature.is_empty() {
        node_key_signature
    } else if let Some(wrapped) = wrapped {
        credential_sig = ts_tka::sign_by_credential(
            &wrapped.signing_key,
            &wrapped.sig,
            &node_public_key.to_bytes(),
        )
        .map_err(|error| {
            tracing::error!(
                %error,
                "signing node key with wrapped auth-key credential failed"
            );
            RegistrationError::Internal(InternalErrorKind::Tka)
        })?;
        &credential_sig
    } else {
        &[]
    };

    let register_req = RegisterRequest {
        version: CapabilityVersion::CURRENT,
        node_key: node_public_key,
        old_node_key: node_keystate.old_node_key,
        hostinfo: register_hostinfo(
            config,
            carried,
            &client_name,
            &host,
            &services_hash,
            &ssh_host_keys,
        ),
        nl_key: Some(network_lock_public_key),
        auth: effective_auth_key.map(RegisterAuth::from),
        // When set, control long-polls this registration until the AuthURL is visited, instead of
        // returning a fresh AuthURL each call. This is what makes an interactive login URL stable.
        followup: followup.cloned(),
        ephemeral: config.ephemeral,
        node_key_signature: effective_nks,
        tailnet: config.register_tailnet(),
        ..Default::default()
    };

    let body = if cfg!(debug_assertions) {
        serde_json::to_string_pretty(&register_req)?
    } else {
        serde_json::to_string(&register_req)?
    };

    let register_url = control_url.join("machine/register")?;
    if tracing::enabled!(tracing::Level::TRACE) {
        // The auth key is a secret (and a malformed wrapped one still carries the credential's
        // private key), and the follow-up URL lets its holder approve this node, so the traced
        // copy of the body leaves both out. Go logs no part of the key (`direct.go:777-779`).
        let redacted = RegisterRequest {
            auth: register_req
                .auth
                .as_ref()
                .map(|_| RegisterAuth::from(REDACTED)),
            followup: None,
            ..register_req.clone()
        };
        let body = serde_json::to_string(&redacted)?;
        tracing::trace!(
            followup = followup.is_some(),
            %body,
            "sending registration request"
        );
    }

    let response = http2_conn
        .post(
            &register_url,
            [(
                LOAD_BALANCER_HEADER_KEY.parse().unwrap(),
                node_public_key.to_string().parse().unwrap(),
            )],
            Bytes::from(body).into(),
        )
        .await?;

    let status = response.status();

    tracing::debug!(%status, "received registration response");

    // A rate limit (429, or 503 with a `Retry-After`) is a typed error carrying control's delay and
    // message, so the caller waits that long instead of its own backoff. Checked before the generic
    // non-2xx arm, as Go `doLogin` does (`control/controlclient/direct.go`).
    if super::rate_limit::is_rate_limited_response(&response) {
        let mut rle = super::rate_limit::parse_rate_limit_error(response).await;
        rle.msg = scrub(rle.msg, auth_key, followup);
        tracing::warn!(%status, retry_after = ?rle.retry_after, "control rate-limited registration");
        return Err(RegistrationError::RateLimited(rle));
    }

    if !status.is_success() {
        // The status decides, so the error does not wait for a body that may never end. The body
        // is not logged: it can quote the auth key.
        if followup.is_some() && status.as_u16() == 410 {
            tracing::info!("follow-up auth path gone (approved or expired); clearing URL to retry");
            return Err(RegistrationError::FollowupGone);
        }
        tracing::error!(%status, "registration failed");

        return Err(RegistrationError::Internal(InternalErrorKind::HttpStatus(
            status.as_u16(),
        )));
    }

    let body = response
        .collect_bytes_limited(crate::MAX_CONTROL_RESPONSE)
        .await?;
    let body = core::str::from_utf8(&body)?;

    let register_resp: RegisterResponse = serde_json::from_str(body)?;

    classify(&register_resp).map_err(|error| match error {
        RegistrationError::Rejected(reason) => {
            let offered = register_resp.auth_url.parse().ok();
            let reason = scrub(reason, auth_key, followup);
            RegistrationError::Rejected(scrub(reason, None, offered.as_ref()))
        }
        error => error,
    })
}

/// What stands for a secret in a log line or a message.
const REDACTED: &str = "<redacted>";

/// `message` from control without `auth_key` and without `login_url`, which control can quote in
/// it: the message goes to the caller. A wrapped key `<key>--TL<signature>-<private key>` is
/// removed whole and in its parts, since control gets only the first. The URL is removed whole, and
/// its path alone too, because the path is what approves the node.
fn scrub(message: String, auth_key: Option<&str>, login_url: Option<&Url>) -> String {
    let raw = auth_key.unwrap_or_default();
    let (key, credential) = raw.split_once("--TL").unwrap_or((raw, ""));
    let private = credential
        .rsplit_once('-')
        .map_or("", |(_, private)| private);
    let url = login_url.map_or("", Url::as_str);
    let path = login_url.map_or("", |url| &url[url::Position::BeforePath..]);
    let path = if path == "/" { "" } else { path };
    [raw, key, credential, private, url, path]
        .into_iter()
        .filter(|secret| !secret.is_empty())
        .fold(message, |message, secret| message.replace(secret, REDACTED))
}

/// `old_signature` re-signed for `keys`' node key with its tailnet-lock key (Go `tka.ResignNKS`, as
/// `doLogin` calls it, `direct.go:742-746`). A failure is logged and gives no signature, so the
/// node registers without one, as Go does.
///
/// Go re-signs only when the node has an old node key and control sent a signature to re-sign
/// (`!oldNodeKey.IsZero() && opt.OldNodeKeySignature != nil`, `direct.go:742`); otherwise it sends
/// none and logs nothing. Go sets that signature only from a non-empty response field
/// (`direct.go:860-861`), so an empty `old_signature` here is Go's nil.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called once the register loop answers control's re-sign request, which needs \
                  the engine to take a rotated private node key first"
    )
)]
pub(super) fn resign(keys: &ts_keys::NodeState, old_signature: &[u8]) -> MarshaledSignature {
    if keys.old_node_key.is_none() || old_signature.is_empty() {
        return MarshaledSignature::new();
    }
    ts_tka::resign_nks(
        &keys.network_lock_keys.private.signing_key(),
        &keys.node_keys.public.to_bytes(),
        old_signature,
    )
    .unwrap_or_else(|error| {
        tracing::warn!(%error, "failed re-signing the node-key signature; registering without one");
        MarshaledSignature::new()
    })
}

/// Literal wrapped auth key from Go `tka/sig_test.go:479`.
#[cfg(test)]
pub(super) const GO_WRAPPED_AUTH_KEY: &str = "tskey-auth-k7UagY1CNTRL-ZZZZZ--TLpAEDA1ggnXuw4/fWnNWUwcoOjLemhOvml1juMl5lhLmY5sBUsj8EWEAfL2gdeD9g8VDw5tgcxCiHGlEb67BgU2DlFzZApi4LheLJraA+pYjTGChVhpZz1iyiBPD+U2qxDQAbM3+WFY0EBlggxmVqG53Hu0Rg+KmHJFMlUhfgzo+AQP6+Kk9GzvJJOs4-k36RdoSFqaoARfQo0UncHAV0t3YTqrkD5r/z2jTrE43GZWobnce7RGD4qYckUyVSF+DOj4BA/r4qT0bO8kk6zg";

#[cfg(test)]
mod tests {
    use super::*;

    /// Go `TestRegisterRateLimited`, against a fake control on 127.0.0.1: the first register gets
    /// `429`, `Retry-After: 30` and "try again later", which is a rate limit with that delay and
    /// message; the second succeeds; control saw exactly two attempts. Run also with a `503` that
    /// carries a `Retry-After` (a rate limit too, since 147) and one without (still the generic
    /// failure), which Go covers for the map request only.
    #[tokio::test]
    async fn register_rate_limited_matches_go() {
        use core::{
            sync::atomic::{AtomicUsize, Ordering},
            time::Duration,
        };
        use std::sync::Arc;

        use crate::tokio::fake_control::{FakeControl, Rejection, connect_loopback_with};

        for (name, status, retry_after, body, want) in [
            (
                "429-with-header",
                429,
                Some("30"),
                "try again later",
                Some(Duration::from_secs(30)),
            ),
            (
                "503-with-header",
                503,
                Some("45"),
                "slow down",
                Some(Duration::from_secs(45)),
            ),
            ("503-no-header", 503, None, "slow down", None),
        ] {
            let attempts = Arc::new(AtomicUsize::new(0));
            let control = FakeControl {
                reject: Some(Arc::new({
                    let attempts = attempts.clone();
                    move |path: &str, _: &serde_json::Value| {
                        (path == "/machine/register"
                            && attempts.fetch_add(1, Ordering::SeqCst) == 0)
                            .then_some(Rejection {
                                status,
                                retry_after,
                                body,
                            })
                    }
                })),
                ..Default::default()
            };
            let (h2_client, _received) = connect_loopback_with(control).await;
            let config = crate::Config::default();
            let node_keys = ts_keys::NodeState::generate();
            let control_url: Url = "http://127.0.0.1/".parse().unwrap();
            let carried = CarriedNodeState::default();
            let try_login = || {
                register(
                    &config,
                    &carried,
                    &control_url,
                    None,
                    None,
                    &node_keys,
                    &[],
                    &h2_client,
                )
            };

            let err = try_login().await.expect_err(name);
            match want {
                Some(retry_after) => {
                    let RegistrationError::RateLimited(rle) = &err else {
                        panic!("{name}: want a rate limit, got {err:?}");
                    };
                    assert_eq!(rle.retry_after, retry_after, "{name}");
                    assert_eq!(rle.msg, body, "{name}");
                    assert_eq!(
                        crate::Error::from(err.clone()),
                        crate::Error::RateLimited(rle.clone()),
                        "{name}"
                    );
                }
                None => assert_eq!(
                    err,
                    RegistrationError::Internal(InternalErrorKind::HttpStatus(status)),
                    "{name}"
                ),
            }

            try_login()
                .await
                .unwrap_or_else(|e| panic!("{name}: register after the rejection: {e:?}"));
            assert_eq!(attempts.load(Ordering::SeqCst), 2, "{name}");
        }
    }

    /// The register exchange of Go's `doLoginOrRegen` when control asks for a re-signed signature,
    /// as `tailscale.com` v1.106.0 makes it (`tests/vectors/gen/register_resign`).
    struct GoResign {
        json: serde_json::Value,
    }

    impl GoResign {
        fn load() -> Self {
            Self {
                json: serde_json::from_str(include_str!("../../testdata/register_resign.json"))
                    .expect("the fixture is JSON"),
            }
        }

        fn text(&self, field: &str) -> &str {
            self.json[field].as_str().expect(field)
        }

        fn bytes(&self, field: &str) -> Vec<u8> {
            let hex = self.text(field);
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect(field))
                .collect()
        }

        fn seed(&self, field: &str) -> [u8; 32] {
            self.bytes(field).try_into().expect("a 32-byte seed")
        }

        /// The node's keys with the node key from the seed `node_key_seed`, its tailnet-lock key,
        /// and the old node key as the rotation anchor.
        fn keys(&self, node_key_seed: &str) -> ts_keys::NodeState {
            let old: ts_keys::NodeKeyPair =
                ts_keys::NodePrivateKey::from(self.seed("old_node_key_seed_hex")).into();
            ts_keys::NodeState {
                node_keys: ts_keys::NodePrivateKey::from(self.seed(node_key_seed)).into(),
                network_lock_keys: ts_keys::NetworkLockPrivateKey::from(
                    self.seed("node_lock_key_seed_hex"),
                )
                .into(),
                old_node_key: Some(old.public),
                ..ts_keys::NodeState::generate()
            }
        }
    }

    /// Go's register responses, with and without a signature to re-sign, parse. The field holds
    /// the bytes of Go's base64 text, and none for Go's `null`. How a response with a signature is classified
    /// is left out on purpose: Go answers it with a re-sign (`mustRegen`, `direct.go:860-861`),
    /// which nothing here does yet, so a test would only pin the gap.
    #[test]
    fn gos_register_responses_parse() {
        let go = GoResign::load();
        for field in ["resign_response", "plain_response"] {
            let body = go.text(field);
            let wire: serde_json::Value = serde_json::from_str(body).unwrap();
            let resp: RegisterResponse = serde_json::from_str(body).expect(field);
            // A node's `KeySignature` is the same bytes, and is written as Go writes them.
            let node = ts_control_serde::Node {
                key_signature: resp.node_key_signature,
                ..Default::default()
            };
            let node = serde_json::to_value(&node).unwrap();
            assert_eq!(
                node.get("KeySignature").and_then(|sig| sig.as_str()),
                wire["NodeKeySignature"].as_str(),
                "{field}"
            );
        }
        let signed: serde_json::Value = serde_json::from_str(go.text("resign_response")).unwrap();
        assert!(signed["NodeKeySignature"].is_string(), "{signed}");
    }

    /// `resign` makes Go's `ResignNKS` bytes from the node's keys (row S1): the tailnet-lock key and
    /// the node public key reach `ts_tka` in Go's form. A signature that already names the node key
    /// is sent verbatim (S2), and one that does not decode gives none, so the register goes out
    /// unsigned, as Go's does (S3).
    #[test]
    fn resign_matches_go_and_falls_back_to_none() {
        let go = GoResign::load();
        let keys = go.keys("new_node_key_seed_hex");
        assert_eq!(keys.node_keys.public.to_string(), go.text("new_node_key"));
        assert_eq!(
            keys.old_node_key.map(|k| k.to_string()).as_deref(),
            Some(go.text("old_node_key"))
        );
        let old = go.bytes("old_signature_hex");
        assert_eq!(resign(&keys, &old), go.bytes("resigned_hex"));

        assert_eq!(resign(&go.keys("old_node_key_seed_hex"), &old), old);

        assert_eq!(resign(&keys, &[0x01]), MarshaledSignature::new());
    }

    /// Go's gate (`direct.go:742`): with no old node key, or no signature from control, `doLogin`
    /// does not call `ResignNKS`, logs nothing and the register goes out unsigned.
    #[test]
    #[tracing_test::traced_test]
    fn resign_needs_an_old_node_key_and_a_signature() {
        let go = GoResign::load();
        let old = go.bytes("old_signature_hex");
        let mut keys = go.keys("new_node_key_seed_hex");
        assert_eq!(resign(&keys, &[]), MarshaledSignature::new());
        keys.old_node_key = None;
        assert_eq!(resign(&keys, &old), MarshaledSignature::new());
        assert!(!logs_contain("failed re-signing"));
    }

    /// A register sends its signature as Go's `RegisterRequest` carries it (row Q2): the fields Go
    /// sets on the re-signed register have Go's values on the wire, and a signature whose base64
    /// ends in padding is padded as Go pads it. Without one, the field is left out, as on every
    /// register today (Q1).
    #[tokio::test]
    async fn register_sends_the_signature_as_go_does() {
        let go = GoResign::load();
        let resigned: serde_json::Value =
            serde_json::from_str(go.text("resigned_request")).unwrap();
        let old = go.bytes("old_signature_hex");
        let mut cases = vec![(go.bytes("resigned_hex"), resigned.clone())];
        for (cut, request) in (1..).zip(go.json["padded_requests"].as_array().unwrap()) {
            let request = serde_json::from_str(request.as_str().unwrap()).unwrap();
            cases.push((old[..old.len() - cut].to_vec(), request));
        }
        // No signature: the field is left out. Go writes `"NodeKeySignature":null` there (no
        // `omitempty`, `tailcfg.go:1375`); control decodes an absent field and `null` as the same
        // nil `[]byte`.
        cases.push((Vec::new(), serde_json::json!({})));

        let keys = go.keys("new_node_key_seed_hex");
        let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
        let control_url: Url = "http://127.0.0.1/".parse().unwrap();
        for (signature, want) in cases {
            register(
                &crate::Config::default(),
                &CarriedNodeState::default(),
                &control_url,
                None,
                None,
                &keys,
                &signature,
                &h2_client,
            )
            .await
            .expect("the fake control accepts the registration");
            let (path, json, _) = received.try_recv().expect("a register request");
            assert_eq!(path, "/machine/register");
            for field in ["NodeKey", "OldNodeKey", "NLKey"] {
                assert_eq!(json[field], resigned[field], "{field}");
            }
            assert_eq!(
                json.get("NodeKeySignature"),
                want.get("NodeKeySignature"),
                "{} signature bytes",
                signature.len()
            );
        }
    }

    /// A minimal-but-valid `RegisterResponse` wire body. The `MachineAuthorized`/`AuthURL`/`Error`
    /// fields are interpolated so each test can mirror a real control response shape.
    fn register_response_json(machine_authorized: bool, auth_url: &str, error: &str) -> String {
        format!(
            r#"{{
                "User": {{ "ID": 1 }},
                "Login": {{ "ID": 2, "Provider": "", "LoginName": "" }},
                "NodeKeyExpired": false,
                "MachineAuthorized": {machine_authorized},
                "AuthURL": "{auth_url}",
                "Error": "{error}"
            }}"#
        )
    }

    /// A hard rejection (no auth URL) with a populated `Error` must surface control's verbatim
    /// reason as `RegistrationError::Rejected`, not a generic error (tsr-kqj).
    #[test]
    fn rejection_with_error_surfaces_reason() {
        let body = register_response_json(false, "", "invalid key: API key does not exist");
        let resp: RegisterResponse = serde_json::from_str(&body).unwrap();

        let err = classify_register_response(&resp).unwrap_err();
        assert_eq!(
            err,
            RegistrationError::Rejected("invalid key: API key does not exist".to_string())
        );
    }

    /// Go v1.106.0 returns Error before considering any other response field
    /// (control/controlclient/direct.go:857-859).
    #[test]
    fn registration_error_takes_precedence() {
        let go = GoResign::load();
        let reason = "  rejected \"node\"\n";
        for field in ["plain_response", "resign_response"] {
            let mut wire: serde_json::Value = serde_json::from_str(go.text(field)).unwrap();
            wire["Error"] = reason.into();
            for authorized in [false, true] {
                wire["MachineAuthorized"] = authorized.into();
                for expired in [false, true] {
                    wire["NodeKeyExpired"] = expired.into();
                    for url in ["", "https://login.example.com/a/abc123", "bad url"] {
                        wire["AuthURL"] = url.into();
                        let body = wire.to_string();
                        let resp: RegisterResponse = serde_json::from_str(&body).unwrap();
                        assert_eq!(
                            classify_register_response(&resp),
                            Err(RegistrationError::Rejected(reason.to_owned())),
                            "{field}, authorized={authorized}, expired={expired}, url={url:?}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn registration_error_stops_after_one_post() {
        use crate::tokio::fake_control::{FakeControl, Rejection, connect_with};

        let control = FakeControl {
            reject: Some(std::sync::Arc::new(|_, _| {
                Some(Rejection {
                    status: 200,
                    retry_after: None,
                    body: r#"{
                        "User":{"ID":1}, "Login":{"ID":2,"Provider":"","LoginName":""},
                        "MachineAuthorized":true, "AuthURL":"bad url", "Error":" ",
                        "NodeKeyExpired":true, "NodeKeySignature":"AQ=="
                    }"#,
                })
            })),
            ..Default::default()
        };
        let (client, mut received) = connect_with(control).await;
        let result = register(
            &crate::Config::default(),
            &CarriedNodeState::default(),
            &"https://control.example.com/".parse().unwrap(),
            None,
            None,
            &ts_keys::NodeState::generate(),
            &[],
            &client,
        )
        .await;
        assert_eq!(result, Err(RegistrationError::Rejected(" ".to_owned())));
        assert_eq!(received.try_recv().unwrap().0, "/machine/register");
        assert!(received.is_empty());
    }

    #[test]
    fn malformed_auth_url_without_error_is_a_url_error_when_unauthorized() {
        let body = register_response_json(false, "bad url", "");
        let resp: RegisterResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(
            classify_register_response(&resp),
            Err(RegistrationError::Internal(InternalErrorKind::Url))
        );
    }

    /// A not-authorized response with neither an auth URL nor an `Error` falls back to
    /// `MachineNotAuthorized(None)`.
    #[test]
    fn rejection_without_error_yields_machine_not_authorized_none() {
        let body = register_response_json(false, "", "");
        let resp: RegisterResponse = serde_json::from_str(&body).unwrap();

        let err = classify_register_response(&resp).unwrap_err();
        assert_eq!(err, RegistrationError::MachineNotAuthorized(None));
    }

    /// Without an `Error`, an unauthorized response with an `AuthURL` requests interactive login.
    #[test]
    fn rejection_with_auth_url_yields_machine_not_authorized_some() {
        let body = register_response_json(false, "https://login.example.com/a/abc123", "");
        let resp: RegisterResponse = serde_json::from_str(&body).unwrap();

        let err = classify_register_response(&resp).unwrap_err();
        assert_eq!(
            err,
            RegistrationError::MachineNotAuthorized(Some(
                "https://login.example.com/a/abc123".parse().unwrap()
            ))
        );
    }

    /// An authorized response with no error classifies as success.
    #[test]
    fn authorized_response_is_ok() {
        let body = register_response_json(true, "", "");
        let resp: RegisterResponse = serde_json::from_str(&body).unwrap();

        assert!(classify_register_response(&resp).is_ok());
    }

    /// `MachineNotAuthorized(None)` — the await-admin-approval case — must map to the DISTINCT
    /// `crate::Error::NeedsMachineAuth`, NOT the generic `Internal(MachineAuthorization, _)` (tsr-dvu).
    /// This is what lets the control runner tell "awaiting approval, poll" apart from a hard internal
    /// failure: the runner matches `NeedsMachineAuth` as a transient poll arm, while `Internal` would
    /// fall into its terminal `Failed` arm and permanently stop the runner.
    #[test]
    fn machine_not_authorized_none_maps_to_needs_machine_auth() {
        let err = crate::Error::from(RegistrationError::MachineNotAuthorized(None));
        assert!(
            matches!(err, crate::Error::NeedsMachineAuth),
            "MachineNotAuthorized(None) must map to the distinct NeedsMachineAuth, got {err:?}"
        );
        // Specifically NOT the generic internal machine-auth error (the pre-tsr-dvu mapping that the
        // runner treated as a hard failure).
        assert!(!matches!(
            err,
            crate::Error::Internal(crate::InternalErrorKind::MachineAuthorization, _)
        ));
    }

    /// `MachineNotAuthorized(Some(url))` — the interactive-login case — is UNCHANGED by tsr-dvu: it
    /// still maps to the URL-carrying `crate::Error::MachineNotAuthorized(url)` (the runner surfaces
    /// `NeedsLogin`).
    #[test]
    fn machine_not_authorized_some_maps_to_machine_not_authorized_url() {
        let url: Url = "https://login.example.com/a/abc123".parse().unwrap();
        let err = crate::Error::from(RegistrationError::MachineNotAuthorized(Some(url.clone())));
        assert_eq!(err, crate::Error::MachineNotAuthorized(url));
    }

    /// Regression: a hard `Rejected(msg)` (bad/expired/unknown key — what `classify_register_response`
    /// returns for any nonempty `Error`) maps to `crate::Error::Registration(msg)`,
    /// which is DISTINCT from the transient `NeedsMachineAuth`. The runner routes `Registration` to
    /// its terminal `Failed` arm, so a genuine auth failure still terminates — tsr-dvu must NOT turn
    /// real rejections into infinite polls.
    #[test]
    fn rejected_maps_to_registration_not_needs_machine_auth() {
        let err = crate::Error::from(RegistrationError::Rejected("invalid key".to_string()));
        assert_eq!(err, crate::Error::Registration("invalid key".to_string()));
        assert!(
            !matches!(err, crate::Error::NeedsMachineAuth),
            "a hard rejection must NOT be the transient await-approval variant"
        );
    }
    /// A response with the given fields, as control writes it.
    fn response(
        error: &str,
        signature: Option<&str>,
        expired: bool,
        auth_url: &str,
        authorized: bool,
    ) -> String {
        serde_json::json!({
            "User": {"ID": 1},
            "Login": {"ID": 2, "Provider": "", "LoginName": ""},
            "NodeKeyExpired": expired,
            "MachineAuthorized": authorized,
            "AuthURL": auth_url,
            "NodeKeySignature": signature,
            "Error": error,
        })
        .to_string()
    }

    /// Go's order for a submitted login (`direct.go:857-899`): an `Error` first, then a signature
    /// demand, then `NodeKeyExpired`, then a URL (authorized or not), else a commit; an empty or
    /// null signature is none, and an unparsable URL is an error whatever `MachineAuthorized` says.
    /// Every combination of the fields, against an independent statement of the order.
    #[test]
    fn classify_login_follows_gos_order() {
        let url = "https://login.example/a";
        for mask in 0..8u32 {
            let (error, expired, authorized) = (mask & 1 != 0, mask & 2 != 0, mask & 4 != 0);
            for sig in [None, Some(""), Some("c2ln")] {
                for (url_name, auth_url) in
                    [("none", ""), ("valid", url), ("malformed", "http://[bad")]
                {
                    let body = response(
                        if error { "bad" } else { "" },
                        sig,
                        expired,
                        auth_url,
                        authorized,
                    );
                    let resp: RegisterResponse = serde_json::from_str(&body).unwrap();
                    let want = if error {
                        Err(RegistrationError::Rejected("bad".into()))
                    } else if sig == Some("c2ln") {
                        Ok(LoginAnswer::Demand)
                    } else if expired {
                        Ok(LoginAnswer::Expired)
                    } else if url_name == "valid" {
                        Ok(LoginAnswer::Url(url.parse().unwrap()))
                    } else if url_name == "malformed" {
                        Err(RegistrationError::Internal(InternalErrorKind::Url))
                    } else {
                        Ok(LoginAnswer::Commit { authorized })
                    };
                    assert_eq!(
                        classify_login(&resp),
                        want,
                        "error={error} sig={sig:?} expired={expired} url={url_name} \
                         authorized={authorized}"
                    );
                }
            }
        }
    }

    /// The status of a failed registration is known from its headers: a body that never ends does
    /// not hold it back, for a follow-up either.
    #[tokio::test(start_paused = true)]
    async fn a_failed_registration_does_not_wait_for_the_body() {
        use futures_util::{FutureExt as _, StreamExt as _};
        use http_body_util::StreamBody;
        use hyper::body::{Frame, Incoming};

        let url: Url = "https://login.example/a".parse().unwrap();
        let control: Url = "http://127.0.0.1/".parse().unwrap();
        let (config, carried) = (crate::Config::default(), CarriedNodeState::default());
        let keys = ts_keys::NodeState::generate();
        for (status, followup, want) in [
            (
                500,
                None,
                RegistrationError::Internal(InternalErrorKind::HttpStatus(500)),
            ),
            (410, Some(&url), RegistrationError::FollowupGone),
        ] {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let service = hyper::service::service_fn(move |_: hyper::Request<Incoming>| {
                let start = Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from("wait")));
                let endless =
                    futures_util::stream::iter([start]).chain(futures_util::stream::pending());
                std::future::ready(
                    hyper::Response::builder()
                        .status(status)
                        .body(StreamBody::new(endless.boxed())),
                )
            });
            let server =
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(server_io), service);
            let server = tokio::spawn(server.map(drop));
            let conn = ts_http_util::http2::connect(client_io).await.unwrap();
            let answer = register(
                &config,
                &carried,
                &control,
                None,
                followup,
                &keys,
                &[],
                &conn,
            );
            let answer = tokio::time::timeout(core::time::Duration::from_secs(1), answer).await;
            assert_eq!(answer.expect("the headers are enough"), Err(want));
            server.abort();
        }
    }

    /// Every secret part of a wrapped key is removed, whether control quotes the key or a part.
    #[test]
    fn a_wrapped_auth_key_is_scrubbed_whole_and_in_parts() {
        let raw = "tskey-auth-k--TLc2ln-cHJpdg";
        for quoted in [raw, "tskey-auth-k", "c2ln-cHJpdg", "cHJpdg"] {
            assert_eq!(
                scrub(format!("bad key {quoted}!"), Some(raw), None),
                "bad key <redacted>!",
                "{quoted}"
            );
        }
        assert_eq!(scrub("bad key".into(), Some(""), None), "bad key");
        assert_eq!(scrub("bad key".into(), None, None), "bad key");
    }

    /// The classifier of a registration nobody submitted ignores `NodeKeyExpired` and a signature, and follows an auth URL
    /// whether or not the machine is authorized, as Go does (`direct.go:885-905`).
    #[test]
    fn classify_register_response_ignores_expiry_and_signature() {
        let body = response("", Some("c2ln"), true, "", true);
        let resp: RegisterResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(classify_register_response(&resp), Ok(()));
        for authorized in [false, true] {
            let body = response(
                "",
                Some("c2ln"),
                true,
                "https://login.example/a",
                authorized,
            );
            let resp: RegisterResponse = serde_json::from_str(&body).unwrap();
            assert_eq!(
                classify_register_response(&resp),
                Err(RegistrationError::MachineNotAuthorized(Some(
                    "https://login.example/a".parse().unwrap()
                ))),
                "authorized={authorized}"
            );
        }
    }

    /// Go `tka/sig_test.go:479` wrapped pre-auth key vector: `register()` must strip the `--TL...`
    /// suffix from `Auth.AuthKey` before sending it to control and attach a `NodeKeySignature`
    /// signed by the embedded credential key that verifies under a Tailnet Lock authority trusting
    /// the credential's signing key (Go `control/controlclient/direct.go:650,746-754,771,782-786`).
    #[tokio::test]
    async fn register_unwraps_presigned_auth_key_and_signs_node_key() {
        use crate::tokio::fake_control::{FakeControl, connect_loopback_with};

        let node_keys = ts_keys::NodeState::generate();
        let mut received = {
            let (h2_client, received) = connect_loopback_with(FakeControl::default()).await;
            let config = crate::Config::default();
            let control_url: Url = "http://127.0.0.1/".parse().unwrap();

            register(
                &config,
                &CarriedNodeState::default(),
                &control_url,
                Some(GO_WRAPPED_AUTH_KEY),
                None,
                &node_keys,
                &[],
                &h2_client,
            )
            .await
            .unwrap();
            received
        };

        let (path, req_json, _) = received.try_recv().expect("register request recorded");
        assert_eq!(path, "/machine/register");
        assert_eq!(
            req_json["Auth"]["AuthKey"].as_str(),
            Some("tskey-auth-k7UagY1CNTRL-ZZZZZ"),
            "wrapped --TL suffix must be stripped before sending to control"
        );

        let pc_json = serde_json::json!({
            "NodeID": 1,
            "KeySignature": req_json["NodeKeySignature"]
        })
        .to_string();
        let wire_sig = serde_json::from_str::<ts_control_serde::PeerChange<'_>>(&pc_json)
            .expect("NodeKeySignature must be base64 bytes on the wire")
            .key_signature
            .expect("NodeKeySignature must be present");
        let wrapped = ts_tka::decode_wrapped_authkey(GO_WRAPPED_AUTH_KEY)
            .unwrap()
            .unwrap();
        let auth = ts_tka::Authority::from_state(
            ts_tka::AumHash([0u8; 32]),
            ts_tka::State {
                keys: vec![ts_tka::Key {
                    kind: ts_tka::KeyKind::Ed25519,
                    votes: 2,
                    public: wrapped.sig.key_id,
                }],
            },
        );
        auth.node_key_authorized(&node_keys.node_keys.public.to_bytes(), &wire_sig)
            .expect("wire NodeKeySignature must authorize this node under TKA");
    }

    /// Go `control/controlclient/direct.go:650,742-754,782-786`: when the caller supplies an
    /// explicit re-signed `node_key_signature`, it takes precedence over signing with the wrapped
    /// auth key's credential, while the `--TL...` suffix is still stripped from `Auth.AuthKey`.
    #[tokio::test]
    async fn register_explicit_nks_overrides_wrapped_auth_key_but_still_unwraps() {
        use crate::tokio::fake_control::{FakeControl, connect_loopback_with};

        let explicit_nks = [0xDEu8, 0xAD, 0xBE, 0xEF];
        let mut received = {
            let (h2_client, received) = connect_loopback_with(FakeControl::default()).await;
            let config = crate::Config::default();
            let node_keys = ts_keys::NodeState::generate();
            let control_url: Url = "http://127.0.0.1/".parse().unwrap();

            register(
                &config,
                &CarriedNodeState::default(),
                &control_url,
                Some(GO_WRAPPED_AUTH_KEY),
                None,
                &node_keys,
                &explicit_nks,
                &h2_client,
            )
            .await
            .unwrap();
            received
        };

        let (_, req_json, _) = received.try_recv().expect("register request recorded");
        assert_eq!(
            req_json["Auth"]["AuthKey"].as_str(),
            Some("tskey-auth-k7UagY1CNTRL-ZZZZZ")
        );
        let pc_json = serde_json::json!({
            "NodeID": 1,
            "KeySignature": req_json["NodeKeySignature"]
        })
        .to_string();
        let wire_sig = serde_json::from_str::<ts_control_serde::PeerChange<'_>>(&pc_json)
            .unwrap()
            .key_signature
            .unwrap();
        assert_eq!(wire_sig.as_slice(), explicit_nks.as_slice());
    }

    /// Go `tka/sig.go:473-494`: a malformed `--TL` suffix logs and falls back to sending the
    /// original auth key unchanged with no `NodeKeySignature`.
    #[tokio::test]
    async fn register_malformed_wrapped_auth_key_falls_back_to_raw() {
        use crate::tokio::fake_control::{FakeControl, connect_loopback_with};

        const MALFORMED: &str = "tskey-auth-k7UagY1CNTRL-ZZZZZ--TLnodelimiter";

        let mut received = {
            let (h2_client, received) = connect_loopback_with(FakeControl::default()).await;
            let config = crate::Config::default();
            let node_keys = ts_keys::NodeState::generate();
            let control_url: Url = "http://127.0.0.1/".parse().unwrap();

            register(
                &config,
                &CarriedNodeState::default(),
                &control_url,
                Some(MALFORMED),
                None,
                &node_keys,
                &[],
                &h2_client,
            )
            .await
            .unwrap();
            received
        };

        let (_, req_json, _) = received.try_recv().expect("register request recorded");
        assert_eq!(req_json["Auth"]["AuthKey"].as_str(), Some(MALFORMED));
        assert!(
            req_json.get("NodeKeySignature").is_none(),
            "malformed wrapped key must not attach NodeKeySignature: {req_json}"
        );
    }

    /// A wrapped key whose private half Go could not sign with (Go panics in `ed25519.Sign` on a
    /// short key, `tka/sig.go:458`) is refused locally: nothing is sent, so the suffix that holds
    /// the credential's private key never reaches control.
    #[tokio::test]
    async fn register_refuses_unusable_credential_key_without_request() {
        use crate::tokio::fake_control::{FakeControl, connect_loopback_with};

        // Go's vector with the 64-byte private key cut to its first 43 base64 chars (32 bytes).
        let (head, priv_b64) = GO_WRAPPED_AUTH_KEY.rsplit_once('-').unwrap();
        let short = format!("{head}-{}", &priv_b64[..43]);

        let (h2_client, mut received) = connect_loopback_with(FakeControl::default()).await;
        let err = register(
            &crate::Config::default(),
            &CarriedNodeState::default(),
            &"http://127.0.0.1/".parse().unwrap(),
            Some(&short),
            None,
            &ts_keys::NodeState::generate(),
            &[],
            &h2_client,
        )
        .await
        .unwrap_err();
        assert_eq!(err, RegistrationError::Internal(InternalErrorKind::Tka));
        assert!(
            received.try_recv().is_err(),
            "an unusable credential key must not send a register request"
        );
    }

    /// A registration without a client loop cannot make or re-sign a key, so it reports an expired
    /// key and a signature demand in Go's order (`direct.go:857-899`) instead of a success.
    #[tokio::test]
    async fn a_registration_without_a_loop_refuses_an_unusable_key() {
        use std::sync::Arc;

        use crate::tokio::fake_control::{FakeControl, connect_loopback_with};

        let expired = RegistrationError::Internal(InternalErrorKind::NodeKeyExpired);
        let demand = RegistrationError::Rejected(TAILNET_LOCK_DEMAND.into());
        for (extra, want) in [
            (r#""NodeKeyExpired":true"#, Err(expired)),
            (
                r#""NodeKeyExpired":false,"NodeKeySignature":"c2ln""#,
                Err(demand),
            ),
            (r#""NodeKeyExpired":false"#, Ok(())),
        ] {
            let answer = format!(
                r#"{{"User":{{"ID":1}},"Login":{{"ID":2,"Provider":"","LoginName":""}},"MachineAuthorized":true,"AuthURL":"","Error":"",{extra}}}"#
            );
            let (h2_client, _received) = connect_loopback_with(FakeControl {
                register_script: Some(Arc::new(move |_| Some((answer.clone(), None)))),
                ..Default::default()
            })
            .await;
            let got = register_once(
                &crate::Config::default(),
                None,
                None,
                &ts_keys::NodeState::generate(),
                &h2_client,
            )
            .await;
            assert_eq!(got, want, "{extra}");
        }
    }

    /// The traced register body names the auth key only as redacted: neither the plain key nor a
    /// wrapped key's suffix (which holds the credential's private key) reaches the logs, and the
    /// follow-up URL and the control URL's password do not either. Go logs no part of the key
    /// (`direct.go:777-779`).
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn register_trace_never_logs_the_auth_key_or_the_login_url() {
        use crate::tokio::fake_control::{FakeControl, connect_loopback_with};

        let (_, priv_b64) = GO_WRAPPED_AUTH_KEY.rsplit_once('-').unwrap();
        let (h2_client, _received) = connect_loopback_with(FakeControl::default()).await;
        for auth_key in [
            GO_WRAPPED_AUTH_KEY,
            "tskey-auth-k7UagY1CNTRL-ZZZZZ--TLnodelimiter",
        ] {
            register(
                &crate::Config::default(),
                &CarriedNodeState::default(),
                &"http://user:hunter2@127.0.0.1/".parse().unwrap(),
                Some(auth_key),
                Some(&"https://login.example/a/visit-me".parse().unwrap()),
                &ts_keys::NodeState::generate(),
                &[],
                &h2_client,
            )
            .await
            .unwrap();
        }
        assert!(logs_contain("sending registration request"));
        assert!(logs_contain("followup=true"));
        assert!(!logs_contain("visit-me"), "the follow-up URL was logged");
        assert!(!logs_contain("hunter2"), "a password was logged");
        assert!(logs_contain("<redacted>"));
        assert!(!logs_contain("k7UagY1CNTRL"), "the auth key was logged");
        assert!(
            !logs_contain(&priv_b64[..16]),
            "the credential key was logged"
        );
        assert!(
            !logs_contain("nodelimiter"),
            "a malformed suffix was logged"
        );
    }

    /// Go `control/controlclient/direct.go:750-753` + `tka/sig.go:443-445`: a wrapped auth key
    /// whose embedded signature is not `SigCredential` fails locally without contacting control.
    #[tokio::test]
    async fn register_wrapped_non_credential_signature_fails_without_request() {
        use crate::tokio::fake_control::{FakeControl, connect_loopback_with};

        let (h2_client, mut received) = connect_loopback_with(FakeControl::default()).await;
        let config = crate::Config::default();
        let node_keys = ts_keys::NodeState::generate();
        let control_url: Url = "http://127.0.0.1/".parse().unwrap();

        // Build a wrapped key carrying a Direct signature instead of a Credential signature.
        let b64_no_pad = |bytes: &[u8]| -> String {
            let v = serde_json::to_value(RegisterRequest {
                node_key_signature: bytes,
                ..Default::default()
            })
            .unwrap();
            v["NodeKeySignature"]
                .as_str()
                .unwrap()
                .trim_end_matches('=')
                .to_owned()
        };
        let tka_sk = node_keys.network_lock_keys.private.signing_key();
        let direct =
            ts_tka::NodeKeySignature::sign_direct(&node_keys.node_keys.public.to_bytes(), &tka_sk);
        let sig_b64 = b64_no_pad(&direct.serialize());
        let priv_b64 = b64_no_pad(&tka_sk.to_keypair_bytes());
        let bad_wrapped = format!("tskey-auth-plain--TL{sig_b64}-{priv_b64}");

        let err = register(
            &config,
            &CarriedNodeState::default(),
            &control_url,
            Some(&bad_wrapped),
            None,
            &node_keys,
            &[],
            &h2_client,
        )
        .await
        .unwrap_err();
        assert_eq!(err, RegistrationError::Internal(InternalErrorKind::Tka));
        assert_eq!(
            crate::Error::from(err),
            crate::Error::Internal(
                crate::InternalErrorKind::TailnetLock,
                crate::Operation::Registration
            )
        );
        assert!(
            received.try_recv().is_err(),
            "failed credential signing must not send a register request"
        );
    }

    /// `register_hostinfo` carries the Linux distro, container, env and cloud facts from
    /// `HostInfoData` (Go `doLogin`, `control/controlclient/direct.go:644,767`,
    /// `hostinfo/hostinfo.go:48-69`), matching `MapRequestBuilder::host_environment`.
    #[test]
    fn register_hostinfo_forwards_distro_and_cloud_fields() {
        let config = crate::Config::default();
        let carried = CarriedNodeState::default();
        let mut host = crate::hostinfo::HostInfoData::detect();
        host.distro = "debian".into();
        host.distro_version = "12.8".into();
        host.distro_code_name = "bookworm".into();
        host.container = Some(false);
        host.env = ts_control_serde::EnvType::FlyDotIo;
        host.cloud = "hetzner".into();

        let hi = register_hostinfo(&config, &carried, "tsnet", &host, "", &[]);
        let v = serde_json::to_value(&hi).unwrap();
        assert_eq!(v["Distro"], "debian");
        assert_eq!(v["DistroVersion"], "12.8");
        assert_eq!(v["DistroCodeName"], "bookworm");
        assert_eq!(v["Container"], false);
        assert_eq!(v["Env"], "fly");
        assert_eq!(v["Cloud"], "hetzner");
    }
}

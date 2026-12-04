use alloc::string::String;

use ts_control_serde::{C2NVIPServicesResponse, PingType};
use ts_http_util::{BytesBody, ClientExt, Http2, Method, Request};
use url::Url;

use crate::StateUpdate;

/// Path requested via a Control-to-Node (C2N) [`ts_control_serde::PingRequest`] to invoke the C2N
/// echo handler, which writes the request body back.
///
/// Method-agnostic, as upstream is: it registers this one as `req("/echo")`, the no-method form its
/// route table documents as the fallback for any method.
const C2N_PATH_ECHO: &str = "/echo";
/// Path requested in HTTP GET via a C2N [`ts_control_serde::PingRequest`] to fetch the VIP services
/// this node hosts (Go `c2n` `GET /vip-services`). Answered with a JSON
/// [`C2NVIPServicesResponse`].
///
/// Unlike [`C2N_PATH_ECHO`] this route is **method-specific**: upstream registers it as
/// `req("GET /vip-services")`, so any other method on it is a
/// [bad-method refusal](C2N_BAD_METHOD), not a response.
const C2N_PATH_VIP_SERVICES: &str = "/vip-services";
/// C2N URL path **prefix** under which requests are proxied into this node's LocalAPI, whatever the
/// LocalAPI version (`v0`, `v1`, …). Go `feature/remoteconfig`'s `c2nPrefix`, registered with
/// `ipnlocal.RegisterC2NPrefix`. Unlike every other route here this matches by prefix, so it is
/// tried only after the exact-path handlers above miss (Go `handleC2N` does the same).
const C2N_PREFIX_REMOTE_API: &str = "/remoteapi/localapi/";
/// The portion of [`C2N_PREFIX_REMOTE_API`] stripped from an incoming c2n path to yield the LocalAPI
/// path (Go `feature/remoteconfig`'s `localAPIStrip`).
const C2N_REMOTE_API_STRIP: &str = "/remoteapi";
/// What a stripped [`C2N_PREFIX_REMOTE_API`] path must begin with to be a LocalAPI path. Go
/// re-checks this after the strip so a mis-registered prefix cannot proxy somewhere else.
const C2N_LOCAL_API_PREFIX: &str = "/localapi/";
/// Path of the c2n Tailnet Lock log (capability version 138). Go `feature/tailnetlock` registers
/// it as `RegisterC2N("/debug/tka/log", handleC2NDebugTKALog)` — the no-method form, so every
/// method reaches it — and only in a build with the `tailnetlock` feature. Here it is registered
/// only when a [`TailnetLockLog`](crate::TailnetLockLog) is installed on the config.
const C2N_PATH_DEBUG_TKA_LOG: &str = "/debug/tka/log";
/// Go `feature/tailnetlock`'s `defaultC2NLogLimit`: the log length when `limit` is missing or is
/// not a number.
const C2N_TKA_LOG_DEFAULT_LIMIT: i64 = 50;
/// Go `feature/tailnetlock`'s `maxC2NLogLimit`: the largest `limit` honoured.
const C2N_TKA_LOG_MAX_LIMIT: i64 = 1000;
/// Go `net/url`'s `defaultMaxParams`: a query with more `&`-separated parameters than this parses
/// to no values at all (`urlParamsWithinMax`, Go 1.27).
const GO_MAX_QUERY_PARAMS: usize = 10_000;
/// HTTP 400 Bad Request response sent for all unimplemented C2N methods/paths: Go `handleC2N`'s
/// `http.Error(w, "unknown c2n path", http.StatusBadRequest)` as `feature/c2n`'s `answerC2NPing`
/// serializes it (`httprec.ResponseRecorder.Result().Write`), byte for byte. `http.Error` sets the
/// two headers and writes the message with a trailing newline; with no `Content-Length` the
/// HTTP/1.1 response is written with `Connection: close`.
const C2N_PATH_UNKNOWN: &str = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\
     Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\n\
     unknown c2n path\n";
/// HTTP 405 Method Not Allowed response sent when a path this node *does* serve is requested with
/// a method that path does not serve.
///
/// Go `handleC2N` (`ipn/ipnlocal/c2n.go`) keeps `c2nHandlerPaths` — every registered path with its
/// method dropped — purely to split its final refusal in two: a path in that set answers
/// `http.Error(w, "bad method", http.StatusMethodNotAllowed)`, and only a path outside it gets
/// [`C2N_PATH_UNKNOWN`]. The distinction is the useful half of the answer, because it tells control
/// "this build has the feature, retry it correctly" rather than "this build does not have it".
const C2N_BAD_METHOD: &str = "HTTP/1.1 405 Method Not Allowed\r\n\r\nbad method";
/// HTTP 403 Forbidden response sent when control invokes the `/remoteapi/localapi/*` proxy but the
/// local machine has not opted in via [`crate::Config::remote_config`] (Go
/// `handleC2NRemoteAPI`'s `http.Error(w, "remote config not enabled by local machine",
/// http.StatusForbidden)`).
const C2N_REMOTE_CONFIG_DISABLED: &str =
    "HTTP/1.1 403 Forbidden\r\n\r\nremote config not enabled by local machine";
/// HTTP 400 Bad Request response sent when a `/remoteapi/…` path does not survive the
/// `/remoteapi` strip into a `/localapi/` path (Go `handleC2NRemoteAPI`'s three
/// `http.Error(w, "unexpected remote-config path", http.StatusBadRequest)` refusals).
const C2N_REMOTE_API_BAD_PATH: &str =
    "HTTP/1.1 400 Bad Request\r\n\r\nunexpected remote-config path";
/// The start of an HTTP/1.1 200 response with no headers, just missing the body. Intended for use
/// with C2N echo responses, which can append the request body.
const C2N_RESPONSE_ECHO_PREAMBLE: &str = "HTTP/1.1 200 OK\r\n\r\n";

/// Go's `http.Error(w, message, status)` as `answerC2NPing` serializes it: see
/// [`C2N_PATH_UNKNOWN`]. `status` is the status code and reason phrase, e.g. `400 Bad Request`.
fn go_http_error(status: &str, message: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n\
         X-Content-Type-Options: nosniff\r\n\r\n{message}\n"
    )
}

/// Go `url.QueryUnescape`: `%XX` is a byte, `+` is a space, and a `%` not followed by two hex
/// digits makes the whole component invalid (`None`).
fn go_query_unescape(component: &str) -> Option<alloc::vec::Vec<u8>> {
    go_unescape(component, true)
}

/// Go `url.PathUnescape`, which `http.ReadRequest` applies to the request target to give
/// `r.URL.Path`, the path `handleC2N` dispatches on: `%XX` is a byte and `+` stays a `+`. A `%`
/// not followed by two hex digits is `None`; Go's `ReadRequest` then fails and the request is not
/// answered at all.
fn go_path_unescape(path: &str) -> Option<alloc::vec::Vec<u8>> {
    go_unescape(path, false)
}

/// Go `net/url`'s `unescape` for query components (`plus_is_space`) and paths.
fn go_unescape(component: &str, plus_is_space: bool) -> Option<alloc::vec::Vec<u8>> {
    fn hex(digit: u8) -> Option<u8> {
        (digit as char).to_digit(16).map(|value| value as u8)
    }
    let bytes = component.as_bytes();
    let mut out = alloc::vec::Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let high = bytes.get(i + 1).copied().and_then(hex)?;
                let low = bytes.get(i + 2).copied().and_then(hex)?;
                out.push(high << 4 | low);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    Some(out)
}

/// Go `url.URL.Query().Get(key)`: the first value `url.ParseQuery` gives `key`, or `None`.
///
/// `ParseQuery` splits on `&` only, skips a parameter that contains `;` or does not unescape, and
/// gives no values at all to a query of more than [`GO_MAX_QUERY_PARAMS`] parameters. So a
/// malformed first `limit` is skipped and a later one is used, as in Go.
fn go_query_get(raw_query: &str, key: &str) -> Option<alloc::vec::Vec<u8>> {
    if raw_query.matches('&').count() + 1 > GO_MAX_QUERY_PARAMS {
        return None;
    }
    raw_query
        .split('&')
        .filter(|param| !param.is_empty() && !param.contains(';'))
        .find_map(|param| {
            let (name, value) = param.split_once('=').unwrap_or((param, ""));
            let name = go_query_unescape(name)?;
            let value = go_query_unescape(value)?;
            (name == key.as_bytes()).then_some(value)
        })
}

/// The `limit` of a c2n `/debug/tka/log` request, as Go `handleC2NDebugTKALog` reads it: 50 when
/// the parameter is missing, empty or not a decimal `int` (`strconv.Atoi`, which takes an optional
/// sign and 64-bit range), otherwise the value capped at 1000. It stays **signed**: Go passes a zero
/// or negative value on to `TailnetLockLog`, whose `for range maxEntries` then reads no AUM, so the
/// answer is an empty log rather than the default.
fn c2n_tka_log_limit(raw_query: Option<&str>) -> i64 {
    let Some(value) = go_query_get(raw_query.unwrap_or(""), "limit") else {
        return C2N_TKA_LOG_DEFAULT_LIMIT;
    };
    if value.is_empty() {
        return C2N_TKA_LOG_DEFAULT_LIMIT;
    }
    match core::str::from_utf8(&value)
        .ok()
        .and_then(|text| text.parse::<i64>().ok())
    {
        Some(parsed) => parsed.min(C2N_TKA_LOG_MAX_LIMIT),
        None => C2N_TKA_LOG_DEFAULT_LIMIT,
    }
}

/// Answer a c2n `/debug/tka/log` request (capability version 138): Go `handleC2NDebugTKALog`
/// (`feature/tailnetlock/tailnetlock.go`) in a build with the debug handlers.
///
/// - `200` with `Content-Type: application/json` and the `tslockjsonv1.LogResponse` document
///   followed by a newline, as `json.NewEncoder(w).Encode` writes it;
/// - `400 tailnet lock not active` when this node has no authority;
/// - `500 failed to get tailnet lock log: …` when the log cannot be read or encoded.
fn handle_c2n_debug_tka_log(request: &Request<String>, log: &dyn crate::TailnetLockLog) -> String {
    let limit = c2n_tka_log_limit(request.uri().query());
    match log.log_response(limit) {
        Ok(json) => format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{json}\n"
        ),
        Err(crate::TailnetLockLogError::NotActive) => {
            go_http_error("400 Bad Request", "tailnet lock not active")
        }
        Err(crate::TailnetLockLogError::Failed(error)) => go_http_error(
            "500 Internal Server Error",
            &format!("failed to get tailnet lock log: {error}"),
        ),
    }
}

/// Build the full HTTP/1.1 response to a c2n `GET /vip-services` request from a node's config: a
/// `200 OK` with a JSON [`C2NVIPServicesResponse`] body listing the validated hosted VIP services
/// and their hash (which matches the `HostInfo.ServicesHash` the node advertises). Factored out as a
/// pure function so the response shape is unit-testable without a live control connection.
fn build_vip_services_response(config: &crate::Config) -> String {
    let vip_services = config.advertised_vip_services();
    let services_hash = crate::services_hash(&vip_services);
    let response = C2NVIPServicesResponse {
        vip_services,
        services_hash,
    };
    // Serialization of an owned VIP-service list never fails; fall back to an empty list on the
    // impossible error rather than panicking in the network loop.
    let body = serde_json::to_string(&response).unwrap_or_else(|_| {
        tracing::error!("serializing c2n /vip-services response");
        String::from(r#"{"VIPServices":[],"ServicesHash":""}"#)
    });
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}")
}

/// Route a parsed C2N request to the full HTTP/1.1 response this node sends back to control.
///
/// This mirrors Go's `handleC2N` (`ipn/ipnlocal/c2n.go`), including its dispatch *order*: exact
/// method-and-path matches are tried first, then exact path matches for the routes registered
/// without a method, then the prefix handlers registered with `ipnlocal.RegisterC2NPrefix`. Only
/// then does Go refuse, and it refuses in one of two ways — `405 bad method` if the path is one it
/// serves under some other method, `400 unknown c2n path` otherwise. Only the routes listed below
/// are registered here; both refusals are the contract for everything else, so they are asserted by
/// test rather than left implicit.
///
/// The method half of a route is part of the port, not decoration. Upstream registers `/echo` with
/// no method (its `req()` helper's documented "fallback" form, matching any method) but
/// `/vip-services` as `GET` only, so this node answers an `/echo` of any method and refuses a
/// non-`GET` `/vip-services` with `405`. The refusals are not interchangeable: a `400` would tell
/// control this build has no VIP-services support at all, which would be a lie, and a `200` would
/// tell it a write-shaped request had been accepted.
///
/// Go's 405 set is every path in its route table, including the many handlers this tree does not
/// implement (`/update`, `/sockstats`, `/posture/identity`, …). Those paths are deliberately *not*
/// in the set here: this node has no handler for them under any method, so `400 unknown c2n path` is
/// the honest answer and a `405` would claim a feature that is absent.
///
/// The one prefix route is [`C2N_PREFIX_REMOTE_API`] — the LocalAPI proxy — and it exists only when
/// a [`LocalApi`](crate::LocalApi) is installed on the config, mirroring upstream's
/// `feature/remoteconfig` build tag: with the feature omitted, `RegisterC2NPrefix` is never called,
/// no prefix matches, and the path takes the same 400 as any other unknown path. Its capability
/// version (142) is not declared either — the declaration is held at 125 for the reasons below — so
/// control does not yet know to send one. The route is here so that raising the declaration is a
/// declaration change and not also a port.
///
/// ## Debug paths
///
/// `/debug/tka/log` (capability version 138, Go `handleC2NDebugTKALog` in
/// `feature/tailnetlock/tailnetlock.go`) is served when a [`TailnetLockLog`](crate::TailnetLockLog)
/// is installed on the config, as `ts_runtime` does: see [`handle_c2n_debug_tka_log`]. Without one
/// it takes the 400, as in a Go build without the `tailnetlock` feature.
///
/// Three other debug paths take the 400 fallthrough like any other unregistered path, and that is
/// the answer some Go builds that declare capability version 152 give too:
///
/// - `GET|POST /debug/netmap` (127, Go `handleC2NDebugNetMap`) and `/debug/health` (128, Go
///   `handleC2NDebugHealth`) are registered only under `buildfeatures.HasDebug`
///   (`ipn/ipnlocal/c2n.go:50-65`), so a `ts_omit_debug` build answers both with `handleC2N`'s
///   `unknown c2n path` (`c2n.go:151`). `/debug/netmap` marshals Go's internal
///   `netmap.NetworkMap`, which control unmarshals back into that struct, and `/debug/health`
///   marshals `health.Tracker.CurrentState()`; this fork has neither the struct's exact shape nor
///   a health tracker, and a body with zero values would read as facts rather than as unknown.
/// - `GET /debug/rejects` (146, Go `feature/connreject`) is registered only without
///   `ts_omit_connreject`, so that build answers it the same way.
///
/// Capability versions are declared by the source tree, not by the build, so those builds still
/// declare 152 (`tailcfg.CurrentCapabilityVersion`). Control therefore already has to accept this
/// 400 from a node that declares 127, 128 and 146. The combination here — the Tailnet Lock log
/// served, the other debug handlers absent — is not one Go build: a `ts_omit_debug` build answers
/// `/debug/tka/log` with `501` (`feature.ErrUnavailable`). Each answer is one a Go build gives.
async fn build_c2n_response(request: &Request<String>, config: &crate::Config) -> String {
    let c2n_request_path = request.uri().path();
    let c2n_request_method = request.method();
    // Exact-path handlers first, each matching on the method its upstream registration names.
    // `/debug/tka/log` is registered with no method, so it serves every method, and only when a
    // log is installed (Go registers it only in a build with the `tailnetlock` feature).
    //
    // Go matches on `r.URL.Path`, which is percent-decoded, so `/debug/tka/%6cog` and
    // `/debug%2Ftka/log` reach the handler too. This route matches on the decoded path; the older
    // routes below still match the target as sent.
    if let Some(log) = &config.tailnet_lock_log
        && go_path_unescape(c2n_request_path).as_deref() == Some(C2N_PATH_DEBUG_TKA_LOG.as_bytes())
    {
        tracing::trace!(c2n_request_path, "handling c2n tailnet lock log");
        return handle_c2n_debug_tka_log(request, log.as_ref());
    }
    match c2n_request_path {
        // Go registers this one as `req("/echo")` — the no-method form, which its comment documents
        // as the fallback for *any* method — so every method reaches the echo handler.
        C2N_PATH_ECHO => {
            tracing::trace!(c2n_request_path, "handling c2n echo");
            return format!("{}{}", C2N_RESPONSE_ECHO_PREAMBLE, request.body());
        }
        // `req("GET /vip-services")`, so only a GET is served here; anything else falls through to
        // the bad-method refusal below rather than being answered as though it were a GET.
        C2N_PATH_VIP_SERVICES if *c2n_request_method == Method::GET => {
            tracing::trace!(c2n_request_path, "handling c2n vip-services fetch");
            return build_vip_services_response(config);
        }
        _ => {}
    }
    // Then prefix handlers, exactly as Go walks `c2nPrefixHandlers` after both exact-match lookups
    // miss. Registered only when this node has a LocalAPI to proxy into (see the fn docs).
    if let Some(local_api) = &config.local_api
        && c2n_request_path.starts_with(C2N_PREFIX_REMOTE_API)
    {
        tracing::trace!(
            c2n_request_path,
            "handling c2n remote-config localapi proxy"
        );
        return handle_c2n_remote_api(request, local_api.as_ref(), config.remote_config).await;
    }
    // Last, Go's split refusal: a path this node serves, reached with a method it does not serve, is
    // a 405 rather than a 400. The set to check against is this node's *own* route table with the
    // methods dropped (Go's `c2nHandlerPaths`), which here is `/echo` and `/vip-services` — and
    // `/echo` serves every method, so only `/vip-services` can land on this branch.
    if c2n_request_path == C2N_PATH_VIP_SERVICES {
        tracing::debug!(
            c2n_request_path,
            %c2n_request_method,
            "c2n path does not serve this method"
        );
        return C2N_BAD_METHOD.to_string();
    }
    tracing::debug!(c2n_request_path, "no handler for c2n path");
    C2N_PATH_UNKNOWN.to_string()
}

/// Proxy a c2n request under `/remoteapi/localapi/*` into this node's LocalAPI at `/localapi/*`,
/// with full read/write permission, when the local machine has opted in via
/// [`Config::remote_config`](crate::Config::remote_config).
///
/// A faithful port of Go `handleC2NRemoteAPI` (`feature/remoteconfig/remoteconfig.go`), refusals
/// included and in upstream's order:
///
/// 1. The pref gate comes **first**: with `RemoteConfig` off the answer is
///    `403 remote config not enabled by local machine`, and the path is never even parsed. This is
///    the whole of the authorization decision — upstream builds the proxied LocalAPI handler with
///    `Actor: ipnauth.Self`, `PermitRead`/`PermitWrite` set and no `RequiredPassword`, so nothing
///    downstream re-checks it.
/// 2. The prefix is re-checked inside the handler, so a mis-registered prefix refuses with
///    `400 unexpected remote-config path` instead of proxying an unrelated path.
/// 3. `/remoteapi` is stripped; if the strip changed nothing Go refuses "rather than looping".
///    Here that case *is* the failed `strip_prefix`, so the two collapse into one refusal.
/// 4. The stripped path must land under `/localapi/`, else the same 400. Upstream's own comment is
///    that the rewrite must not be able to aim the LocalAPI handler at an arbitrary path.
///
/// Only then is the request handed to the LocalAPI. The query string rides along: Go rewrites
/// `URL.Path` only, leaving `RawQuery` untouched, so a LocalAPI endpoint that reads query
/// parameters still sees them.
async fn handle_c2n_remote_api(
    request: &Request<String>,
    local_api: &dyn crate::LocalApi,
    remote_config: bool,
) -> String {
    if !remote_config {
        tracing::debug!("refusing c2n remote-config request: pref not enabled by local machine");
        return C2N_REMOTE_CONFIG_DISABLED.to_string();
    }
    let path = request.uri().path();
    if !path.starts_with(C2N_PREFIX_REMOTE_API) {
        tracing::debug!(
            c2n_request_path = path,
            "remote-config path outside the c2n prefix"
        );
        return C2N_REMOTE_API_BAD_PATH.to_string();
    }
    let Some(local_api_path) = path
        .strip_prefix(C2N_REMOTE_API_STRIP)
        .filter(|stripped| stripped.starts_with(C2N_LOCAL_API_PREFIX))
    else {
        tracing::debug!(
            c2n_request_path = path,
            "remote-config path is not a LocalAPI path"
        );
        return C2N_REMOTE_API_BAD_PATH.to_string();
    };
    let target = match request.uri().query() {
        Some(query) => format!("{local_api_path}?{query}"),
        None => local_api_path.to_string(),
    };
    local_api
        .serve(request.method().as_str(), &target, request.body())
        .await
}

#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
pub enum PingError {
    #[error("HTTP error")]
    Http,
    #[error("URL parsing error")]
    Url,
    #[error("Ping request with invalid format (missing payload)")]
    MessageFormat,
    #[error("Network error")]
    NetworkError,
}

impl From<ts_http_util::Error> for PingError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "HTTP error handling ping");

        if crate::http_error_is_recoverable(error) {
            PingError::NetworkError
        } else {
            PingError::Http
        }
    }
}

impl From<url::ParseError> for PingError {
    fn from(error: url::ParseError) -> Self {
        tracing::error!(%error, "Error parsing URL");
        PingError::Url
    }
}

/// Parses the payload of a Control-to-Node (C2N) [`ts_control_serde::PingRequest`] as an HTTP/1.1
/// request, or returns an error.
fn parse_c2n_ping(payload: &str) -> Result<Request<String>, PingError> {
    let req = ts_http_util::http1::parse_request(payload.as_bytes())?;
    tracing::trace!(
        payload_len = req.body().len(),
        payload = req.body(),
        "extracted payload from ping request body"
    );
    Ok(req)
}

/// The HTTP/1.1 response [`handle_ping`] posts back to control for one c2n request `payload` (the
/// raw HTTP/1.1 request a [`ts_control_serde::PingRequest`] carries), or `None` for a payload that
/// does not parse, which `handle_ping` ignores.
///
/// **Unstable test seam**: `#[doc(hidden)]`, no semver guarantee. It is `pub` so that `ts_runtime`
/// can test the handlers it installs on [`Config`](crate::Config) through the real responder.
#[doc(hidden)]
pub async fn answer_c2n_request(payload: &str, config: &crate::Config) -> Option<String> {
    let request = parse_c2n_ping(payload).ok()?;
    Some(build_c2n_response(&request, config).await)
}

/// Handles [`ts_control_serde::PingRequest`]s from the control plane to this Tailscale node.
/// Handles Control-to-Node (C2N) `/echo` (echo back the body, any method, as upstream registers it),
/// `GET /vip-services` (report the VIP services this node hosts, from `config`) and — when a
/// [`LocalApi`](crate::LocalApi) is installed on `config` — the `/remoteapi/localapi/*` prefix that
/// proxies into this node's LocalAPI; non-C2N requests are skipped with a warning, while C2N
/// requests for an unhandled path return a "400 Bad Request" to the control plane and a handled path
/// requested with a method it does not serve returns a "405 Method Not Allowed".
///
/// ## C2N Mechanism
///
/// The C2N mechanism provides a way for the control plane to query a Tailscale node about their
/// local state, or request changes to the node state. A lot of debugging and metrics-related
/// features are implemented via this mechanism, along with a number of knobs such as changing the
/// netfilter implementation or forcing a logs flush in the Tailscale Go client.
///
/// Ping requests of type [`PingType::C2N`] contain an entire HTTP/1.1 request as their payload.
/// The method and path of this request determine which handler is invoked; for example, in the
/// Tailscale Go client, "GET /echo ..." invokes the C2N echo handler, while
/// "POST /netfilter-kind ..." changes the netfilter implementation the client uses (on Linux only).
/// The handler must return a full HTTP response to the request containing the requested data and/or
/// status - for example, "HTTP/1.1 200 OK <body>" or "HTTP/1.1 400 Bad Request".
///
/// `tailscale-rs` returns an HTTP 400 Bad Request status with an error message to the control
/// plane for any unimplemented C2N path, and — as upstream does — an HTTP 405 Method Not Allowed
/// for a path it does implement under a different method.
pub async fn handle_ping(
    state: &StateUpdate,
    control_url: &Url,
    http2_client: &Http2<BytesBody>,
    config: &crate::Config,
) -> Result<(), PingError> {
    let Some(ping_request) = &state.ping else {
        return Ok(());
    };

    tracing::trace!(request = ?ping_request, "handling ping request");
    for typ in &ping_request.types {
        if typ != &PingType::C2N {
            tracing::warn!(ping_type = ?typ, "ignoring unsupported ping type");
            continue;
        }

        let ping_request_body = ping_request.payload.as_ref().ok_or_else(|| {
            tracing::error!("message format error in ping request: missing payload");
            PingError::MessageFormat
        })?;
        let c2n_request = match parse_c2n_ping(ping_request_body) {
            Ok(c2n_request) => {
                tracing::trace!(?c2n_request, "parsed c2n ping");
                c2n_request
            }
            Err(_) => {
                tracing::warn!(?ping_request_body, "ignoring malformed c2n ping");
                continue;
            }
        };

        let c2n_response = build_c2n_response(&c2n_request, config).await;

        // Go posts to `PingRequest.URL` as sent (`feature/c2n/c2n.go`), query included. This posts
        // over the Noise connection to control, so only the path and query are taken from it.
        let mut ping_response_url = control_url.join(ping_request.url.path())?;
        ping_response_url.set_query(ping_request.url.query());
        tracing::trace!(%ping_response_url, ?c2n_response, "posting c2n response");
        let response = http2_client
            .post(&ping_response_url, None, c2n_response.into())
            .await?;
        if !response.status().is_success() {
            tracing::error!(status = %response.status(), "responding to c2n ping");
        } else {
            tracing::debug!("c2n response sent");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    /// Parse a raw HTTP/1.1 request exactly as it arrives inside a C2N
    /// [`ts_control_serde::PingRequest`] payload, so the routing tests exercise the same parse the
    /// network path uses rather than a hand-built [`Request`].
    fn c2n_request(raw: &str) -> Request<String> {
        parse_c2n_ping(raw).expect("control sends a well-formed HTTP/1.1 c2n request")
    }

    /// Go `handleC2N`'s `http.Error(w, "unknown c2n path", http.StatusBadRequest)` as Go's
    /// `answerC2NPing` posts it to control, byte for byte (Go v1.106.0, `httprec` and
    /// `http.Response.Write`): the two `http.Error` headers, `Connection: close` for a body without
    /// a length, and the message's trailing newline. Written out rather than taken from the
    /// constant it tests.
    const GO_UNKNOWN_C2N_PATH: &str = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\
        Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\n\
        unknown c2n path\n";

    /// Capability versions 127, 128 and 146 as Go's omit builds answer them. `/debug/netmap` (127)
    /// and `/debug/health` (128) are registered only under `buildfeatures.HasDebug`
    /// (`ipn/ipnlocal/c2n.go:50-65`) and `GET /debug/rejects` (146) only without
    /// `ts_omit_connreject` (`feature/connreject`), so a `ts_omit_debug` or `ts_omit_connreject`
    /// build — which still declares 152 — answers each with `handleC2N`'s 400 (`c2n.go:151`).
    /// Go's `TestHandleC2NDebugNetmap` and integration `TestC2NDebugNetmap` cover the handler
    /// those builds leave out, so they have no counterpart here; this is the answer instead.
    ///
    /// Without a [`TailnetLockLog`](crate::TailnetLockLog) installed, `/debug/tka/log` (138) takes
    /// the same 400, as in a Go build without the `tailnetlock` feature; `/debug/tka` alone is not
    /// a Go route either way. The query-string cases pin that the match is on the path alone.
    #[tokio::test]
    async fn c2n_debug_endpoints_answer_like_go_omit_builds() {
        let config = crate::Config::default();
        for raw in [
            "GET /debug/netmap HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /debug/netmap HTTP/1.1\r\nHost: c2n\r\nContent-Length: 2\r\n\r\n{}",
            "GET /debug/health HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /debug/health HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/rejects HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/rejects?limit=5 HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka/log HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka/log?limit=60 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, GO_UNKNOWN_C2N_PATH,
                "{raw} must take the unknown-c2n-path fallthrough"
            );
        }

        // With the Tailnet Lock log installed, only `/debug/tka/log` changes.
        let config = crate::Config {
            tailnet_lock_log: Some(alloc::sync::Arc::new(FakeTailnetLockLog::default())),
            ..Default::default()
        };
        for raw in [
            "GET /debug/netmap HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/health HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/rejects HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka/log/ HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(resp, GO_UNKNOWN_C2N_PATH, "{raw}");
        }
    }

    /// A [`crate::TailnetLockLog`] that records each `limit` it is asked for and answers with
    /// `answer`.
    #[derive(Default)]
    struct FakeTailnetLockLog {
        limits: std::sync::Mutex<alloc::vec::Vec<i64>>,
        answer: Option<Result<String, crate::TailnetLockLogError>>,
    }

    impl crate::TailnetLockLog for FakeTailnetLockLog {
        fn log_response(&self, limit: i64) -> Result<String, crate::TailnetLockLogError> {
            self.limits.lock().unwrap().push(limit);
            self.answer
                .clone()
                .unwrap_or_else(|| Ok(String::from(r#"{"SchemaVersion":"1","Messages":[]}"#)))
        }
    }

    /// `/debug/tka/log` with a log installed (capability version 138, Go `handleC2NDebugTKALog`):
    /// every method reaches it (Go registers it without one), and each outcome is framed as Go
    /// frames it — the JSON with `Content-Type: application/json` and the encoder's newline, `400
    /// tailnet lock not active`, and `500 failed to get tailnet lock log: …` — byte for byte as Go
    /// v1.106.0 writes them.
    #[tokio::test]
    async fn c2n_tka_log_is_served_and_framed_as_go() {
        let log = alloc::sync::Arc::new(FakeTailnetLockLog::default());
        let config = crate::Config {
            tailnet_lock_log: Some(log.clone()),
            ..Default::default()
        };
        for method in ["GET", "POST", "PUT", "DELETE"] {
            let raw = format!("{method} /debug/tka/log?limit=7 HTTP/1.1\r\nHost: c2n\r\n\r\n");
            assert_eq!(
                build_c2n_response(&c2n_request(&raw), &config).await,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n\
                 {\"SchemaVersion\":\"1\",\"Messages\":[]}\n",
                "{method}"
            );
        }
        assert_eq!(*log.limits.lock().unwrap(), [7, 7, 7, 7]);

        // Go dispatches on the percent-decoded `r.URL.Path`, so escaped spellings of the path
        // reach the handler too (Go 1.27's `http.ReadRequest` gives `/debug/tka/log` for both).
        // A `+` is not decoded in a path, and an escape of the query separator is part of the path.
        for raw in [
            "GET /debug/tka/%6cog HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug%2Ftka/log?limit=7 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            assert_eq!(
                build_c2n_response(&c2n_request(raw), &config).await,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n\
                 {\"SchemaVersion\":\"1\",\"Messages\":[]}\n",
                "{raw}"
            );
        }
        for raw in [
            "GET /debug/tka/lo+g HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka/log%3Flimit=7 HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/tka/lo%6 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            assert_eq!(
                build_c2n_response(&c2n_request(raw), &config).await,
                GO_UNKNOWN_C2N_PATH,
                "{raw}"
            );
        }

        let not_active = crate::Config {
            tailnet_lock_log: Some(alloc::sync::Arc::new(FakeTailnetLockLog {
                answer: Some(Err(crate::TailnetLockLogError::NotActive)),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert_eq!(
            build_c2n_response(
                &c2n_request("GET /debug/tka/log HTTP/1.1\r\nHost: c2n\r\n\r\n"),
                &not_active
            )
            .await,
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain; \
             charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\ntailnet lock not active\n"
        );

        let failed = crate::Config {
            tailnet_lock_log: Some(alloc::sync::Arc::new(FakeTailnetLockLog {
                answer: Some(Err(crate::TailnetLockLogError::Failed(String::from(
                    "incorrect AUM hash: got A, want B",
                )))),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert_eq!(
            build_c2n_response(
                &c2n_request("GET /debug/tka/log HTTP/1.1\r\nHost: c2n\r\n\r\n"),
                &failed
            )
            .await,
            "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Type: text/plain; \
             charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\nfailed to get tailnet lock \
             log: incorrect AUM hash: got A, want B\n"
        );
    }

    /// The `limit` Go `handleC2NDebugTKALog` reads (`r.URL.Query().Get("limit")`, `strconv.Atoi`,
    /// `min(parsed, 1000)`, default 50), checked against Go: every row was run through those Go
    /// v1.106.0 lines, on Go 1.27, and gave the value here. It stays signed: zero and negative
    /// values are passed on (Go's `TailnetLockLog` then reads nothing).
    #[test]
    fn c2n_tka_log_limit_matches_go() {
        let many = |n: usize| format!("{}limit=3", "a&".repeat(n));
        for (query, want) in [
            ("", 50),
            ("limit=60", 60),
            ("limit=0", 0),
            ("limit=-1", -1),
            ("limit=abc", 50),
            ("limit=", 50),
            ("limit=5000", 1000),
            ("limit=1000", 1000),
            ("limit=1001", 1000),
            // `+` in a query is a space, and Atoi takes no spaces; `%2B` is a real plus.
            ("limit=+5", 50),
            ("limit=%2B5", 5),
            ("limit=%2D5", -5),
            ("limit=007", 7),
            ("limit= 5", 50),
            ("limit=5 ", 50),
            ("limit=0x10", 50),
            ("limit=1_0", 50),
            ("limit=9223372036854775807", 1000),
            ("limit=9223372036854775808", 50),
            ("limit=-9223372036854775808", i64::MIN),
            ("limit=-9223372036854775809", 50),
            // A parameter that does not unescape, or holds `;`, is skipped; the next one counts.
            ("limit=%zz&limit=7", 7),
            ("limit=5;x&limit=7", 7),
            // The first value counts, even an empty one.
            ("limit=&limit=7", 50),
            ("x=1&limit=8&limit=9", 8),
            ("LIMIT=7", 50),
            ("limit", 50),
            ("limit=%36%30", 60),
            ("limit=6%30", 60),
            ("limit=%", 50),
            ("&&limit=3&&", 3),
            ("limit=3=4", 50),
            ("l%69mit=12", 12),
            ("limit=12#frag", 50),
        ] {
            assert_eq!(c2n_tka_log_limit(Some(query)), want, "{query:?}");
        }
        assert_eq!(c2n_tka_log_limit(None), 50, "no query");
        // Go's `defaultMaxParams`: 10000 parameters parse, 10001 parse to nothing.
        assert_eq!(c2n_tka_log_limit(Some(&many(9_999))), 3);
        assert_eq!(c2n_tka_log_limit(Some(&many(10_000))), 50);
    }

    /// The 400 fallthrough is the contract for *every* unregistered path, not just the three debug
    /// endpoints — including other handlers Go registers that this node does not implement. Losing
    /// it (e.g. by routing a prefix) would make control believe an unimplemented feature works.
    #[tokio::test]
    async fn c2n_unknown_path_still_answers_400() {
        let config = crate::Config::default();
        for raw in [
            "GET /debug/goroutines HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/metrics HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /netfilter-kind HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /not-a-real-path HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, GO_UNKNOWN_C2N_PATH,
                "{raw} must take the unknown-c2n-path fallthrough"
            );
        }
    }

    /// A stand-in for this node's LocalAPI: records what the proxy handed it and answers with a
    /// fixed `200`, so the rewrite the proxy performs is observable without standing up a live
    /// LocalAPI server. The real implementation is installed by the `tsnet` facade.
    #[derive(Default)]
    struct RecordingLocalApi {
        /// Every `(method, target, body)` triple [`crate::LocalApi::serve`] was called with.
        seen: std::sync::Mutex<alloc::vec::Vec<(String, String, String)>>,
    }

    impl crate::LocalApi for RecordingLocalApi {
        fn serve<'a>(
            &'a self,
            method: &'a str,
            target: &'a str,
            body: &'a str,
        ) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = String> + Send + 'a>>
        {
            alloc::boxed::Box::pin(async move {
                self.seen
                    .lock()
                    .expect("no test panics while holding it")
                    .push((method.to_string(), target.to_string(), body.to_string()));
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"Target\":\"{target}\"}}"
                )
            })
        }
    }

    /// A config with a [`RecordingLocalApi`] installed, plus a handle to inspect what it recorded.
    fn config_with_local_api(
        remote_config: bool,
    ) -> (crate::Config, alloc::sync::Arc<RecordingLocalApi>) {
        let local_api = alloc::sync::Arc::new(RecordingLocalApi::default());
        let config = crate::Config {
            remote_config,
            local_api: Some(local_api.clone()),
            ..Default::default()
        };
        (config, local_api)
    }

    /// The one prefix route: `/remoteapi/localapi/*` is proxied into this node's LocalAPI at
    /// `/localapi/*` once the local machine has opted in (Go `handleC2NRemoteAPI`,
    /// `feature/remoteconfig/remoteconfig.go`). The proxy must strip exactly `/remoteapi`, keep the
    /// method and body, and leave the query string on — Go rewrites `URL.Path` only and never
    /// touches `RawQuery`. The version segment is deliberately not matched: the prefix ends at
    /// `/localapi/`, so a future `v1` proxies the same way `v0` does.
    #[tokio::test]
    async fn c2n_remote_api_proxies_into_the_local_api() {
        let (config, local_api) = config_with_local_api(true);

        let status = build_c2n_response(
            &c2n_request("GET /remoteapi/localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n"),
            &config,
        )
        .await;
        assert_eq!(
            status,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"Target\":\"/localapi/v0/status\"}",
            "the LocalAPI's own response is returned to control verbatim"
        );

        let set = build_c2n_response(
            &c2n_request(
                "POST /remoteapi/localapi/v1/prefs?exit-node=hq HTTP/1.1\r\nHost: c2n\r\nContent-Length: 14\r\n\r\n{\"RouteAll\":1}",
            ),
            &config,
        )
        .await;
        assert!(
            set.starts_with("HTTP/1.1 200 OK"),
            "a LocalAPI version the prefix does not name proxies the same way; got {set}"
        );

        let seen = local_api
            .seen
            .lock()
            .expect("no test panics while holding it")
            .clone();
        assert_eq!(
            seen,
            alloc::vec![
                (
                    "GET".to_string(),
                    "/localapi/v0/status".to_string(),
                    String::new()
                ),
                (
                    "POST".to_string(),
                    "/localapi/v1/prefs?exit-node=hq".to_string(),
                    "{\"RouteAll\":1}".to_string(),
                ),
            ],
            "method, the `/remoteapi`-stripped target (query string kept) and body all cross intact"
        );
    }

    /// The trust gate. Go checks `Prefs.RemoteConfig` *before* it looks at the path at all, and
    /// answers `403 remote config not enabled by local machine` when it is off. This fork's pref
    /// defaults to `false`, so an un-opted-in node refuses control's LocalAPI proxy and the request
    /// never reaches the LocalAPI.
    #[tokio::test]
    async fn c2n_remote_api_refuses_when_pref_disabled() {
        let (config, local_api) = config_with_local_api(false);

        for raw in [
            "GET /remoteapi/localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /remoteapi/localapi/v0/prefs HTTP/1.1\r\nHost: c2n\r\n\r\n",
            // Go `feature/remoteconfig/integration_test.go:TestRemoteConfigIntegration` case 1.
            "GET /remoteapi/localapi/v0/prefs HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 403 Forbidden\r\n\r\nremote config not enabled by local machine",
                "{raw} must be refused while the local machine has not opted in"
            );
        }
        assert!(
            local_api
                .seen
                .lock()
                .expect("no test panics while holding it")
                .is_empty(),
            "a refused request must never reach the LocalAPI"
        );
    }

    /// The prefix must match in full, trailing slash included — everything else keeps taking the
    /// `unknown c2n path` 400, *even with a LocalAPI installed*. Go registers the prefix as
    /// `"/remoteapi/localapi/"` and `handleC2N` prefix-matches on exactly that string, so
    /// `/remoteapi/localapi` (no slash), a sibling path under `/remoteapi/`, and a path that merely
    /// starts with the same bytes all fall through. Losing this would make control believe an
    /// unimplemented endpoint works.
    #[tokio::test]
    async fn c2n_remote_api_near_miss_paths_still_answer_400() {
        let (config, local_api) = config_with_local_api(true);

        for raw in [
            "GET /remoteapi/localapi HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapinot/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/ HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /remoteapi/localapi?v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            // Go `TestRemoteConfigIntegration` case 5 (a path outside the prefix is not served).
            "GET /remoteapi/nope HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, GO_UNKNOWN_C2N_PATH,
                "{raw} must take the unknown-c2n-path fallthrough"
            );
        }
        assert!(
            local_api
                .seen
                .lock()
                .expect("no test panics while holding it")
                .is_empty(),
            "no near-miss path may reach the LocalAPI"
        );
    }

    /// With no LocalAPI installed the prefix route is not registered at all, so the proxy path
    /// takes the same `unknown c2n path` 400 as any other unregistered path — and does so *before*
    /// the pref is consulted, so it is indistinguishable from a node that never had the feature.
    /// This is upstream's omitted-`remoteconfig`-build behaviour: the `init` that calls
    /// `ipnlocal.RegisterC2NPrefix` never runs, so `handleC2N` finds no prefix to match.
    #[tokio::test]
    async fn c2n_remote_api_unknown_without_a_local_api() {
        for remote_config in [false, true] {
            let config = crate::Config {
                remote_config,
                local_api: None,
                ..Default::default()
            };
            let resp = build_c2n_response(
                &c2n_request("GET /remoteapi/localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n"),
                &config,
            )
            .await;
            assert_eq!(
                resp, GO_UNKNOWN_C2N_PATH,
                "with no LocalAPI to proxy into, the prefix route does not exist \
                 (remote_config = {remote_config})"
            );
        }
    }

    /// Go's handler re-derives the LocalAPI path itself and refuses with
    /// `400 unexpected remote-config path` if the strip does not land under `/localapi/` — a
    /// defensive check against a mis-registered prefix, which is why it is unreachable through the
    /// dispatcher and is exercised on the handler directly.
    #[tokio::test]
    async fn c2n_remote_api_handler_refuses_a_path_it_cannot_rewrite() {
        let local_api = RecordingLocalApi::default();

        for raw in [
            // Strips to `/v0/status`, which is not under `/localapi/`.
            "GET /remoteapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            // Nothing to strip: Go refuses "rather than looping" when the rewrite is a no-op.
            "GET /localapi/v0/status HTTP/1.1\r\nHost: c2n\r\n\r\n",
            // Under the strip prefix but not under the registered c2n prefix.
            "GET /remoteapi/localapi HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = handle_c2n_remote_api(&c2n_request(raw), &local_api, true).await;
            assert_eq!(
                resp, "HTTP/1.1 400 Bad Request\r\n\r\nunexpected remote-config path",
                "{raw} is not rewritable into a LocalAPI path"
            );
        }
        assert!(
            local_api
                .seen
                .lock()
                .expect("no test panics while holding it")
                .is_empty(),
            "a path the handler cannot rewrite must never reach the LocalAPI"
        );
    }

    /// The two paths this node *does* serve still route through the same dispatcher, so the
    /// fallthrough above is proven to be a real routing decision and not a blanket 400.
    /// Go's `handleC2NEcho` writes the request body back verbatim with a bare 200.
    #[tokio::test]
    async fn c2n_echo_and_vip_services_still_route() {
        let config = crate::Config {
            advertise_services: alloc::vec!["svc:web".to_string()],
            ..Default::default()
        };

        let echo = build_c2n_response(
            &c2n_request("GET /echo HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"),
            &config,
        )
        .await;
        assert_eq!(echo, "HTTP/1.1 200 OK\r\n\r\nhello");

        let vip = build_c2n_response(
            &c2n_request("GET /vip-services HTTP/1.1\r\nHost: c2n\r\n\r\n"),
            &config,
        )
        .await;
        let (status, json) = parse_response(&vip);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(json["VIPServices"][0]["Name"].as_str().unwrap(), "svc:web");
    }

    /// `/vip-services` is registered upstream as `req("GET /vip-services")` — method-specific — so
    /// any other method on it takes `handleC2N`'s other refusal:
    /// `http.Error(w, "bad method", http.StatusMethodNotAllowed)`, reached because the path *is* in
    /// `c2nHandlerPaths`. Answering a `POST` with the GET body would report this node's services as
    /// though a write-shaped request had been accepted, and answering it with the `400` would
    /// instead tell control this build has no VIP-services support at all.
    ///
    /// A config with services advertised is used on purpose: a node with nothing to report would
    /// make a wrongly-routed 200 harder to tell apart from a refusal.
    #[tokio::test]
    async fn c2n_vip_services_refuses_a_method_it_does_not_serve() {
        let config = crate::Config {
            advertise_services: alloc::vec!["svc:web".to_string()],
            ..Default::default()
        };

        for raw in [
            "POST /vip-services HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /vip-services HTTP/1.1\r\nHost: c2n\r\nContent-Length: 2\r\n\r\n{}",
            "PUT /vip-services HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "DELETE /vip-services HTTP/1.1\r\nHost: c2n\r\n\r\n",
            // The method check is on the method alone, so a query string does not route around it.
            "POST /vip-services?refresh=1 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 405 Method Not Allowed\r\n\r\nbad method",
                "{raw} is a known path with a method it does not serve"
            );
        }

        // The GET this node does serve is unaffected, including with a query string.
        let resp = build_c2n_response(
            &c2n_request("GET /vip-services?refresh=1 HTTP/1.1\r\nHost: c2n\r\n\r\n"),
            &config,
        )
        .await;
        let (status, json) = parse_response(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(json["VIPServices"][0]["Name"].as_str().unwrap(), "svc:web");
    }

    /// The method check must not spread to `/echo`, which upstream registers with the no-method form
    /// `req("/echo")` — documented there as the fallback used when no method-specific entry matches,
    /// i.e. every method. Go's own `handleC2NEcho` writes the request body back whatever the method
    /// was, so a `POST /echo` must echo and not refuse.
    #[tokio::test]
    async fn c2n_echo_serves_every_method() {
        let config = crate::Config::default();

        for method in ["GET", "POST", "PUT", "DELETE"] {
            let raw =
                format!("{method} /echo HTTP/1.1\r\nHost: c2n\r\nContent-Length: 5\r\n\r\nhello");
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            assert_eq!(
                resp, "HTTP/1.1 200 OK\r\n\r\nhello",
                "{method} /echo must echo: upstream registers /echo for every method"
            );
        }
    }

    /// A path this node does not serve keeps the `400`, whatever the method — the 405 branch is
    /// scoped to this node's own route table, not to upstream's. Go would answer `405` for some of
    /// these (`/update`, `/sockstats` and `/netfilter-kind` are all in its `c2nHandlerPaths`), but
    /// here there is no handler for them under any method, so claiming "bad method" would claim a
    /// feature that is absent; `unknown c2n path` is the true answer.
    #[tokio::test]
    async fn c2n_unknown_path_keeps_400_for_every_method() {
        let config = crate::Config::default();
        for raw in [
            "POST /update HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /update HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /sockstats HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /netfilter-kind HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "PUT /vip-services-other HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, GO_UNKNOWN_C2N_PATH,
                "{raw} has no handler here under any method"
            );
        }
    }

    /// Split the HTTP/1.1 response built by [`build_vip_services_response`] into its status line and
    /// JSON body for assertions.
    fn parse_response(resp: &str) -> (&str, serde_json::Value) {
        let (head, body) = resp.split_once("\r\n\r\n").expect("response has a body");
        let status = head.lines().next().unwrap();
        let json: serde_json::Value = serde_json::from_str(body).expect("body is JSON");
        (status, json)
    }

    #[test]
    fn vip_services_response_lists_configured_services() {
        let config = crate::Config {
            advertise_services: alloc::vec!["svc:samba".to_string(), "svc:web".to_string()],
            ..Default::default()
        };
        let resp = build_vip_services_response(&config);
        let (status, json) = parse_response(&resp);

        assert_eq!(status, "HTTP/1.1 200 OK");
        let names: alloc::vec::Vec<&str> = json["VIPServices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["Name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"svc:samba"));
        assert!(names.contains(&"svc:web"));
        // The response hash must match the standalone hash over the same advertised set.
        let expected = crate::services_hash(&config.advertised_vip_services());
        assert_eq!(json["ServicesHash"].as_str().unwrap(), expected);
        assert!(!expected.is_empty());
    }

    #[test]
    fn vip_services_response_empty_when_none_configured() {
        let config = crate::Config::default();
        let resp = build_vip_services_response(&config);
        let (status, json) = parse_response(&resp);

        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(json["VIPServices"].as_array().unwrap().is_empty());
        // Empty set -> empty hash sentinel.
        assert_eq!(json["ServicesHash"].as_str().unwrap(), "");
    }

    #[test]
    fn vip_services_response_drops_invalid_names() {
        let config = crate::Config {
            advertise_services: alloc::vec![
                "svc:good".to_string(),
                "not-a-service".to_string(), // missing svc: prefix -> dropped
            ],
            ..Default::default()
        };
        let resp = build_vip_services_response(&config);
        let (_, json) = parse_response(&resp);

        let services = json["VIPServices"].as_array().unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0]["Name"].as_str().unwrap(), "svc:good");
    }

    /// The map poll answers a c2n ping while its post-connect update may still be in flight, and
    /// does not poll the update's future while it answers. The c2n answer's `POST` must not wait
    /// for that request: with the HTTP/2 client's lock held until a response was read, a ping in
    /// the poll's first frame stalled the poll until the read watchdog restarted it.
    #[tokio::test(start_paused = true)]
    async fn a_c2n_answer_does_not_wait_for_an_unpolled_request() {
        let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
        let control_url: Url = "http://control.example/".parse().unwrap();

        // The update: polled once, so it is sent and is waiting for its response.
        let update_url = control_url.join("machine/map").unwrap();
        let update = h2_client.post(&update_url, None, bytes::Bytes::from_static(b"{}").into());
        let mut update = core::pin::pin!(update);
        assert!(
            tokio::time::timeout(core::time::Duration::ZERO, &mut update)
                .await
                .is_err(),
            "the update is waiting for its response"
        );

        // The c2n answer, with the update still unpolled.
        let answer_url = control_url.join("c2n/s1/n/abc").unwrap();
        let answer = h2_client.post(
            &answer_url,
            None,
            String::from("HTTP/1.1 200 OK\r\n\r\n").into(),
        );
        let response = tokio::time::timeout(core::time::Duration::from_secs(10), answer)
            .await
            .expect("the answer is not held up by the unpolled update")
            .expect("control accepts the answer");
        assert!(response.status().is_success());
        let paths: Vec<String> = core::iter::from_fn(|| received.try_recv().ok())
            .map(|(path, _, _)| path)
            .collect();
        assert_eq!(paths, ["/machine/map", "/c2n/s1/n/abc"]);

        update.await.expect("the update completes once polled");
    }
}

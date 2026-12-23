use alloc::string::String;

use ts_control_serde::{C2NVIPServicesResponse, PingRequest, PingType};
use ts_http_util::{BytesBody, Client, ClientExt, Http2, Method, Request};
use url::Url;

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
/// Go's `http.Error(w, message, status)` as `feature/c2n`'s `answerC2NPing` serializes it
/// (`httprec.ResponseRecorder.Result().Write`), byte for byte: `http.Error` sets the two headers
/// and writes the message with a trailing newline, and with no `Content-Length` the HTTP/1.1
/// response is written with `Connection: close`. `$status` is the status code and reason phrase.
/// Every refusal of this responder is a Go `http.Error`, so every one is framed this way.
macro_rules! go_http_error {
    ($status:literal, $message:literal) => {
        concat!(
            "HTTP/1.1 ",
            $status,
            "\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n",
            "X-Content-Type-Options: nosniff\r\n\r\n",
            $message,
            "\n"
        )
    };
}
/// The c2n routes beyond `/echo`, `GET /vip-services` and the remote-config prefix, with the list
/// of Go routes this engine leaves out and why. Declared after `go_http_error!` so it can use it.
#[path = "c2n/mod.rs"]
mod c2n;
#[cfg(feature = "acme")]
pub use c2n::TlsCertInfo;
#[cfg(feature = "acme")]
pub(crate) use c2n::tls_cert_info;
pub use c2n::unescape_path;
/// HTTP 400 Bad Request response sent for all unimplemented C2N methods/paths: Go `handleC2N`'s
/// `http.Error(w, "unknown c2n path", http.StatusBadRequest)` (`ipn/ipnlocal/c2n.go:154`).
const C2N_PATH_UNKNOWN: &str = go_http_error!("400 Bad Request", "unknown c2n path");
/// Go's bad-method response for a path in its method-checking set
/// (`ipn/ipnlocal/c2n.go:127-131,151-155`). See [`build_c2n_response`] for the VIP exception.
const C2N_BAD_METHOD: &str = go_http_error!("405 Method Not Allowed", "bad method");
/// HTTP 403 Forbidden response sent when control invokes the `/remoteapi/localapi/*` proxy but the
/// local machine has not opted in via [`crate::Config::remote_config`] (Go
/// `handleC2NRemoteAPI`'s `http.Error(w, "remote config not enabled by local machine",
/// http.StatusForbidden)`, `feature/remoteconfig/remoteconfig.go:59`).
const C2N_REMOTE_CONFIG_DISABLED: &str = go_http_error!(
    "403 Forbidden",
    "remote config not enabled by local machine"
);
/// HTTP 400 Bad Request response sent when a `/remoteapi/…` path does not survive the
/// `/remoteapi` strip into a `/localapi/` path (Go `handleC2NRemoteAPI`'s three
/// `http.Error(w, "unexpected remote-config path", http.StatusBadRequest)` refusals,
/// `feature/remoteconfig/remoteconfig.go:63`, `:78` and `:82`).
const C2N_REMOTE_API_BAD_PATH: &str =
    go_http_error!("400 Bad Request", "unexpected remote-config path");
/// The start of an HTTP/1.1 200 response with no headers, just missing the body. Intended for use
/// with C2N echo responses, which can append the request body.
const C2N_RESPONSE_ECHO_PREAMBLE: &str = "HTTP/1.1 200 OK\r\n\r\n";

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
/// then does Go check its snapshot of paths for a 405. The snapshot in
/// `ipn/ipnlocal/c2n.go:127-131` predates the GET registrations in `cert.go:81` and `serve.go:71`.
/// Go therefore returns 400 on other methods for both. We follow this for `/tls-cert-status`
/// and preserve this crate's existing 405 for `/vip-services`.
///
/// The `c2n` module handles the remaining exact paths and lists the omitted Go routes.
/// A request to an omitted route gets `400 unknown c2n path` under any method.
///
/// The one prefix route is [`C2N_PREFIX_REMOTE_API`] — the LocalAPI proxy — and it exists only when
/// a [`LocalApi`](crate::LocalApi) is installed on the config, mirroring upstream's
/// `feature/remoteconfig` build tag: with the feature omitted, `RegisterC2NPrefix` is never called,
/// no prefix matches, and the path takes the same 400 as any other unknown path. The declaration
/// covers capability 142. Advertising remote configuration separately requires support from
/// the installed LocalAPI and the corresponding preference.
///
/// ## Debug paths
///
/// Four debug paths take the 400 fallthrough like any other unregistered path, and that is the
/// answer Go builds that declare capability version 152 give too:
///
/// - `/debug/tka/log` (138, Go `handleC2NDebugTKALog`) is registered by `feature/tailnetlock`,
///   which only `tailscaled` links (through `feature/condregister`). Go's `tsnet`, the Go
///   component this crate maps to, does not link it (`tsnet/depaware.txt` lists no
///   `feature/tailnetlock`), so a stock `tsnet` node answers it with `handleC2N`'s
///   `unknown c2n path` (`ipn/ipnlocal/c2n.go:154`).
/// - `GET|POST /debug/netmap` (127, Go `handleC2NDebugNetMap`) and `/debug/health` (128, Go
///   `handleC2NDebugHealth`) are registered only under `buildfeatures.HasDebug`
///   (`ipn/ipnlocal/c2n.go:50-65`), so a `ts_omit_debug` build answers both with the same 400.
///   `/debug/netmap` marshals Go's internal `netmap.NetworkMap`, which control unmarshals back
///   into that struct. Missing fields would appear as zero values. Go's `/debug/health` marshals
///   `health.Tracker.CurrentState()`. Rust exposes `Runtime::health_state` to local callers, but
///   this responder has no access to the runtime tracker.
/// - `GET /debug/rejects` (146, Go `feature/connreject`) is registered only by `tailscaled`
///   (through `feature/condregister`, and only without `ts_omit_connreject`); `tsnet` does not
///   link it either, so it is answered the same way.
///
/// Capability versions are declared by the source tree, not by the build, so `tsnet` and those
/// builds still declare 152 (`tailcfg.CurrentCapabilityVersion`). Control therefore already has
/// to accept this 400 from a node that declares 127, 128, 138 and 146.
async fn build_c2n_response(request: &Request<String>, config: &crate::Config) -> String {
    // `parse_c2n_ping` refused a path that cannot be decoded; an empty one matches no route.
    let c2n_request_path = &*c2n::url_path(request).unwrap_or_default();
    let c2n_request_method = request.method();
    // Exact-path handlers first, each matching on the method its upstream registration names.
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
    // The remaining exact-path routes (`c2n` module), with the same method rules.
    if let Some(response) = c2n::answer(request, c2n_request_path, config) {
        return response;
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
    // Preserve the existing VIP refusal alongside Go's method-checking set.
    if c2n_request_path == C2N_PATH_VIP_SERVICES || c2n::in_bad_method_set(c2n_request_path) {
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
/// parameters still sees them. The checks run on the decoded path, and the target carries that path
/// escaped again, so an escaped `?` cannot start a query.
async fn handle_c2n_remote_api(
    request: &Request<String>,
    local_api: &dyn crate::LocalApi,
    remote_config: bool,
) -> String {
    if !remote_config {
        tracing::debug!("refusing c2n remote-config request: pref not enabled by local machine");
        return C2N_REMOTE_CONFIG_DISABLED.to_string();
    }
    let path = &*c2n::url_path_bytes(request).unwrap_or_default();
    if !path.starts_with(C2N_PREFIX_REMOTE_API.as_bytes()) {
        tracing::debug!(
            c2n_request_path = request.uri().path(),
            "remote-config path outside the c2n prefix"
        );
        return C2N_REMOTE_API_BAD_PATH.to_string();
    }
    let Some(local_api_path) = path
        .strip_prefix(C2N_REMOTE_API_STRIP.as_bytes())
        .filter(|stripped| stripped.starts_with(C2N_LOCAL_API_PREFIX.as_bytes()))
    else {
        tracing::debug!(
            c2n_request_path = request.uri().path(),
            "remote-config path is not a LocalAPI path"
        );
        return C2N_REMOTE_API_BAD_PATH.to_string();
    };
    let mut target = c2n::escape_path(local_api_path);
    if let Some(query) = request.uri().query() {
        target.push('?');
        target.push_str(query);
    }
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
/// request, or returns an error. A path with a bad percent escape is one: Go's `http.ReadRequest`
/// refuses it, and `answerC2NPing` then answers nothing (`feature/c2n/c2n.go`).
fn parse_c2n_ping(payload: &str) -> Result<Request<String>, PingError> {
    let req = ts_http_util::http1::parse_request(payload.as_bytes())?;
    if c2n::url_path(&req).is_none() {
        return Err(PingError::Url);
    }
    tracing::trace!(
        payload_len = req.body().len(),
        payload = req.body(),
        "extracted payload from ping request body"
    );
    Ok(req)
}

/// Handles [`ts_control_serde::PingRequest`]s from the control plane to this Tailscale node, as
/// Go `Direct.answerPing` does (`control/controlclient/direct.go:1628-1668`):
///
/// - no `Types`: a liveness `HEAD` to the ping URL ([`answer_head_ping`]);
/// - `Types` exactly `c2n`: the c2n request described below;
/// - any other list: each disco, TSMP, ICMP or PeerAPI entry is run through
///   [`Config::pinger`](crate::Config::pinger) and its result posted back
///   ([`answer_pinger_ping`]); other entries are logged and skipped.
///
/// The caller drops a ping whose URL repeats the last one ([`PingDedupe`]).
///
/// Handles Control-to-Node (C2N) `/echo` (echo back the body, any method, as upstream registers it),
/// `GET /vip-services` (report the VIP services this node hosts, from `config`), the routes Go
/// answers from state this engine does not have (`POST /logtail/flush`, `POST /sockstats`, the heap
/// profiles, `GET /tls-cert-status`), each with Go's own answer for that case, and — when a
/// [`LocalApi`](crate::LocalApi) is installed on `config` — the `/remoteapi/localapi/*` prefix that
/// proxies into this node's LocalAPI; non-C2N requests are skipped with a warning, while C2N
/// requests for an unhandled path return a "400 Bad Request" to the control plane.
/// Unsupported methods on the POST routes and `/vip-services` get 405. Other methods on
/// `/tls-cert-status` get 400, as in Go.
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
pub async fn handle_ping(
    ping_request: &PingRequest,
    control_url: &Url,
    http2_client: &Http2<BytesBody>,
    config: &crate::Config,
) -> Result<(), PingError> {
    tracing::trace!(request = ?ping_request, "handling ping request");
    if ping_request.types.is_empty() {
        answer_head_ping(ping_request, control_url, http2_client).await;
        return Ok(());
    }
    // Go answers c2n only when `Types` is exactly "c2n" (`control/controlclient/direct.go:1648`).
    // In any longer list each entry goes to the pinger, where "c2n" and unknown entries are logged
    // and skipped (`direct.go:1661-1667`).
    if ping_request.types != [PingType::C2N] {
        // Go starts one goroutine per entry (`go doPingerPing(...)`), so the entries run at once
        // and one slow ping does not hold up the others.
        let pings = ping_request.types.iter().filter_map(|typ| match typ {
            PingType::Disco | PingType::Tsmp | PingType::Icmp | PingType::PeerApi => Some(
                answer_pinger_ping(ping_request, *typ, control_url, http2_client, config),
            ),
            other => {
                tracing::warn!(ping_type = ?other, "unsupported ping request type");
                None
            }
        });
        futures_util::future::join_all(pings).await;
        return Ok(());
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
            return Ok(());
        }
    };

    let c2n_response = build_c2n_response(&c2n_request, config).await;

    // Go posts to `PingRequest.URL` as sent (`feature/c2n/c2n.go`), query included. This posts
    // over the Noise connection to control, so only the path and query are taken from it.
    let ping_response_url = noise_url(control_url, &ping_request.url)?;
    tracing::trace!(?c2n_response, "posting c2n response");
    let response = http2_client
        .post(&ping_response_url, None, c2n_response.into())
        .await?;
    if !response.status().is_success() {
        tracing::error!(status = %response.status(), "responding to c2n ping");
    } else {
        tracing::debug!("c2n response sent");
    }

    Ok(())
}

/// Remembers the URL of the last ping answered, so a repeat of it is dropped (Go
/// `Direct.isUniquePingRequest`, `control/controlclient/direct.go:1607-1620`, called for every map
/// response at `:1307`). Control sends a fresh URL for every ping; a repeat is the same ping again.
///
/// Like Go's `lastPingURL` it lives as long as the control client, across map sessions, and it
/// remembers only the last URL: `A, B, A` answers all three.
#[derive(Debug, Default)]
pub(crate) struct PingDedupe {
    last: Option<Url>,
}

impl PingDedupe {
    /// Whether `url` differs from the last ping URL seen, noting it when it does.
    pub(crate) fn is_unique(&mut self, url: &Url) -> bool {
        if self.last.as_ref() == Some(url) {
            return false;
        }
        self.last = Some(url.clone());
        true
    }
}

/// How long a liveness `HEAD` and the post of a ping result may take (Go `answerHeadPing` and
/// `postPingResult`, `direct.go:1671` and `:1847`).
const PING_HTTP_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(15);

/// How long the pinger may take for one ping (Go `doPingerPing`, `direct.go:1826`).
const PINGER_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(10);

/// The URL to send to over the Noise connection: control's own URL with the ping URL's path and
/// query, as the Noise client reaches only control whatever host the URL names.
fn noise_url(control_url: &Url, ping_url: &Url) -> Result<Url, PingError> {
    let mut url = control_url.join(ping_url.path())?;
    url.set_query(ping_url.query());
    Ok(url)
}

/// The request sent to a ping URL: `method` with the origin-form target and `Host` of `url`.
fn ping_url_request(
    method: Method,
    url: &Url,
    body: BytesBody,
) -> Result<Request<BytesBody>, PingError> {
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    let mut builder = Request::builder().method(method).uri(target);
    if let Some((name, value)) = ts_http_util::host_header(url) {
        builder = builder.header(name, value);
    }
    builder.body(body).map_err(|error| {
        tracing::error!(%error, "building ping request");
        PingError::Http
    })
}

/// Send `method` with `body` to the ping URL, and return the response status.
///
/// Go picks the client by `PingRequest.URLIsNoise` (`direct.go:1631-1640`): the Noise client to
/// control, or its plain HTTP client, which dials around the tunnel (`direct.go:358-360`), to the
/// URL as sent. Go never checks the status, so callers only log it.
async fn send_to_ping_url(
    ping_request: &PingRequest,
    method: Method,
    body: BytesBody,
    control_url: &Url,
    http2_client: &Http2<BytesBody>,
) -> Result<ts_http_util::StatusCode, PingError> {
    let response = if ping_request.url_is_noise {
        let url = noise_url(control_url, &ping_request.url)?;
        http2_client
            .send(ping_url_request(method, &url, body)?)
            .await?
    } else {
        let url = &ping_request.url;
        let client: ts_http_util::Http1<BytesBody> = if url.scheme() == "http" {
            ts_http_util::http1::connect_tcp_system(url).await?
        } else {
            ts_http_util::http1::connect_tls_system(url).await?
        };
        client.send(ping_url_request(method, url, body)?).await?
    };
    Ok(response.status())
}

/// Answer a liveness ping, a [`PingRequest`] with no types: a `HEAD` to its URL proves the map
/// poll is still connected (Go `answerHeadPing`, `direct.go:1669-1690`). Failures are logged.
async fn answer_head_ping(
    ping_request: &PingRequest,
    control_url: &Url,
    http2_client: &Http2<BytesBody>,
) {
    if ping_request.log {
        tracing::info!(url = %ping_request.url, "sending HEAD ping");
    }
    let head = send_to_ping_url(
        ping_request,
        Method::HEAD,
        BytesBody::default(),
        control_url,
        http2_client,
    );
    match tokio::time::timeout(PING_HTTP_TIMEOUT, head).await {
        Ok(Ok(status)) if ping_request.log => {
            tracing::info!(url = %ping_request.url, %status, "HEAD ping complete");
        }
        Ok(Ok(status)) => tracing::debug!(%status, "HEAD ping complete"),
        Ok(Err(error)) => tracing::warn!(%error, url = %ping_request.url, "HEAD ping failed"),
        Err(_) => tracing::warn!(url = %ping_request.url, "HEAD ping timed out"),
    }
}

/// Run one `ping_type` ping through the configured [`Pinger`](crate::Pinger) and post the result
/// to the ping URL as a JSON [`PingResponse`](ts_control_serde::PingResponse) (Go `doPingerPing`
/// and `postPingResult`, `direct.go:1819-1871`).
///
/// As in Go, nothing is posted when the request has no target IP, no pinger is installed, the
/// pinger fails or it runs out of time; each case is logged.
async fn answer_pinger_ping(
    ping_request: &PingRequest,
    ping_type: PingType,
    control_url: &Url,
    http2_client: &Http2<BytesBody>,
    config: &crate::Config,
) {
    let (Some(ip), Some(pinger)) = (ping_request.ip, config.pinger.as_deref()) else {
        tracing::warn!(
            ?ping_type,
            "invalid ping request: missing url, ip or pinger"
        );
        return;
    };
    let start = tokio::time::Instant::now();
    let result = match tokio::time::timeout(PINGER_TIMEOUT, pinger.ping(ip, ping_type)).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => {
            tracing::warn!(?ping_type, %ip, elapsed = ?start.elapsed(), %error, "ping error");
            return;
        }
        Err(_) => {
            tracing::warn!(?ping_type, %ip, elapsed = ?start.elapsed(), "ping timed out");
            return;
        }
    };
    // `PingRequest.Log` only asks to log a success; a failure is logged regardless (Go v1.106.0
    // `tailcfg/tailcfg.go:1940`).
    if !result.err.is_empty() {
        tracing::warn!(?ping_type, %ip, error = %result.err, "ping failed");
    } else if ping_request.log {
        tracing::info!(%ip, latency_seconds = result.latency_seconds, "ping completed");
    }
    let body = match serde_json::to_vec(&result.to_ping_response(ping_type)) {
        Ok(body) => body,
        Err(error) => {
            tracing::error!(%error, "serializing ping response");
            return;
        }
    };
    let post = send_to_ping_url(
        ping_request,
        Method::POST,
        BytesBody::from(body),
        control_url,
        http2_client,
    );
    match tokio::time::timeout(PING_HTTP_TIMEOUT, post).await {
        Ok(Ok(status)) => tracing::debug!(?ping_type, %status, "ping result posted"),
        Ok(Err(error)) => tracing::warn!(?ping_type, %error, "posting ping result failed"),
        Err(_) => tracing::warn!(?ping_type, "posting ping result timed out"),
    }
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

    /// Capability versions 127, 128, 138 and 146 as Go builds that declare 152 answer them.
    /// `/debug/tka/log` (138) and `GET /debug/rejects` (146) are registered only by `tailscaled`'s
    /// `feature/condregister`, which Go's `tsnet` does not link, and `/debug/netmap` (127) and
    /// `/debug/health` (128) only under `buildfeatures.HasDebug` (`ipn/ipnlocal/c2n.go:50-65`). So
    /// `tsnet`, or a `ts_omit_debug` build, answers each with `handleC2N`'s 400 (`c2n.go:154`).
    /// Go's `TestHandleC2NDebugNetmap`, `TestHandleC2NDebugTKA` and integration
    /// `TestC2NDebugNetmap` cover handlers those builds leave out, so they have no counterpart
    /// here; this is the answer instead. `/debug/tka` alone is not a Go route either way. The
    /// query-string cases pin that the match is on the path alone.
    #[tokio::test]
    async fn c2n_debug_endpoints_answer_like_go_tsnet() {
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
    }

    /// The 400 fallthrough is the contract for *every* unregistered path, not just the three debug
    /// endpoints — including other handlers Go registers that this node does not implement. Losing
    /// it (e.g. by routing a prefix) would make control believe an unimplemented feature works.
    #[tokio::test]
    async fn c2n_unknown_path_still_answers_400() {
        let config = crate::Config::default();
        for raw in [
            "GET /debug/goroutines HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/prefs HTTP/1.1\r\nHost: c2n\r\n\r\n",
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

    /// Every route matches the path decoded once, as Go's do on `URL.Path`: an escaped letter or
    /// slash is the same route, a `+` stays a `+`, and an escaped `%` is not decoded again.
    #[tokio::test]
    async fn c2n_paths_are_percent_decoded_once() {
        let (config, local_api) = config_with_local_api(true);
        let answer = async |line: &str| {
            let raw = format!("{line} HTTP/1.1\r\nHost: c2n\r\n\r\n");
            build_c2n_response(&c2n_request(&raw), &config).await
        };
        for (escaped, plain) in [
            ("GET /%65cho", "GET /echo"),
            ("GET /vip%2dservices", "GET /vip-services"),
            ("POST /%76ip-services", "POST /vip-services"),
            ("POST /logtail%2Fflush", "POST /logtail/flush"),
            ("GET /logtail/%66lush", "GET /logtail/flush"),
        ] {
            let plain = answer(plain).await;
            assert_ne!(plain, GO_UNKNOWN_C2N_PATH);
            assert_eq!(answer(escaped).await, plain, "{escaped}");
        }
        for unknown in [
            "GET /%2565cho",
            "GET /echo+",
            "GET /echo%20",
            "GET /echo%3Fa",
            "GET /%FFecho",
        ] {
            assert_eq!(answer(unknown).await, GO_UNKNOWN_C2N_PATH, "{unknown}");
        }

        for line in [
            "GET /remoteapi/localapi/v0/%73tatus?a=%62",
            "GET /%72emoteapi%2Flocalapi/v0/a+b%3Fc%2541%20%C3%A9",
            "GET /remoteapi/localapi/v0/files/%FF",
        ] {
            assert!(answer(line).await.starts_with("HTTP/1.1 200 OK"), "{line}");
        }
        let seen = local_api.seen.lock().unwrap().clone();
        let targets: alloc::vec::Vec<&str> = seen.iter().map(|(_, target, _)| &**target).collect();
        assert_eq!(
            targets,
            [
                "/localapi/v0/status?a=%62",
                "/localapi/v0/a+b%3Fc%2541%20%C3%A9",
                "/localapi/v0/files/%FF"
            ],
            "the target stays escaped, so an escaped `?` starts no query"
        );
    }

    /// Go's `http.ReadRequest` refuses a path with a bad percent escape, so the ping gets no answer.
    #[test]
    fn c2n_path_with_a_bad_escape_is_malformed() {
        for path in ["/echo%", "/echo%4", "/%zzecho", "/%+1echo"] {
            let raw = format!("GET {path} HTTP/1.1\r\nHost: c2n\r\n\r\n");
            assert!(parse_c2n_ping(&raw).is_err(), "{path}");
        }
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
                resp,
                "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain; \
                 charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\n\
                 remote config not enabled by local machine\n",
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
                resp,
                "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain; \
                 charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\n\
                 unexpected remote-config path\n",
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

    /// The original echo and VIP paths still route through the same dispatcher, so the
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

    /// Preserve this crate's 405 for non-GET `/vip-services` requests. Go v1.106.0 actually
    /// returns 400 because `serve.go:71` runs after the snapshot in `c2n.go:127-131`.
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
                resp,
                "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Type: \
                 text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\n\
                 bad method\n",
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

    /// Omitted paths keep the 400 under every method. Go tsnet also omits `/update`.
    /// On Linux with OS routing, Go registers `POST /netfilter-kind` and returns 405 for GET.
    #[tokio::test]
    async fn c2n_unknown_path_keeps_400_for_every_method() {
        let config = crate::Config::default();
        for raw in [
            "POST /update HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /update HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /netfilter-kind HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /netfilter-kind HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "PUT /vip-services-other HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp, GO_UNKNOWN_C2N_PATH,
                "{raw} has no handler here under any method"
            );
        }
    }

    /// Go `http.Error(w, message, status)` as `answerC2NPing` posts it, byte for byte (written out
    /// here rather than taken from the macro under test).
    fn go_error(status: &str, message: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n\
             X-Content-Type-Options: nosniff\r\n\r\n{message}\n"
        )
    }

    /// Go `writeJSON` (or a handler that sets `application/json` and writes the body itself) as
    /// `answerC2NPing` posts it: no length, so `Connection: close`.
    fn go_json(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{body}"
        )
    }

    /// `POST /logtail/flush` (Go `handleC2NLogtailFlush`, `ipn/ipnlocal/c2n.go:48` and `:170`).
    /// `tsnet` wires a flusher only when it uploads logs (`tsnet/tsnet.go:1017-1020`); this engine
    /// uploads none, so it gives Go's answer for a backend with no flusher: `500 no log flusher
    /// wired up`. The route is `POST` only, so any other method is `405 bad method`. Bytes from
    /// Go v1.106.0's `handleC2N` run through `httprec` and `Response.Write`.
    #[tokio::test]
    async fn c2n_logtail_flush_answers_like_go_without_a_flusher() {
        let config = crate::Config::default();
        for raw in [
            "POST /logtail/flush HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /logtail/flush?now=1 HTTP/1.1\r\nHost: c2n\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(
                resp,
                go_error("500 Internal Server Error", "no log flusher wired up"),
                "{raw}"
            );
        }
        for method in ["GET", "HEAD", "PUT", "DELETE"] {
            let raw = format!("{method} /logtail/flush HTTP/1.1\r\nHost: c2n\r\n\r\n");
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            assert_eq!(
                resp,
                go_error("405 Method Not Allowed", "bad method"),
                "{raw}"
            );
        }
    }

    /// `POST /sockstats` (Go `handleC2NSockStats`, `ipn/ipnlocal/c2n.go:51` and `:320`). This engine
    /// has no sockstat logger, so it gives Go's answer for a nil `sockstatLogger`:
    /// `500 no sockstatLogger`. `http.Error` replaces the `text/plain` the handler set first.
    #[tokio::test]
    async fn c2n_sockstats_answers_like_go_without_a_sockstat_logger() {
        let config = crate::Config::default();
        let resp = build_c2n_response(
            &c2n_request("POST /sockstats HTTP/1.1\r\nHost: c2n\r\n\r\n"),
            &config,
        )
        .await;
        assert_eq!(
            resp,
            go_error("500 Internal Server Error", "no sockstatLogger")
        );
        for method in ["GET", "HEAD", "PUT"] {
            let raw = format!("{method} /sockstats HTTP/1.1\r\nHost: c2n\r\n\r\n");
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            assert_eq!(
                resp,
                go_error("405 Method Not Allowed", "bad method"),
                "{raw}"
            );
        }
    }

    /// `/debug/pprof/heap`, `/debug/pprof/allocs` and `/debug/logheap` (Go `handleC2NPprof` and
    /// `handleC2NDebugLogHeap`, `ipn/ipnlocal/c2n.go:55-62` and `:296-318`). They are registered
    /// for every method. A Go build without `c2n_pprof.go` (js, wasm) answers
    /// `501 not implemented`; this engine has no Go heap profile either, so it answers the same.
    /// Other pprof profiles are not registered by Go at all, so they stay `400`.
    #[tokio::test]
    async fn c2n_heap_profiles_answer_not_implemented_like_go() {
        let config = crate::Config::default();
        for path in ["/debug/pprof/heap", "/debug/pprof/allocs", "/debug/logheap"] {
            for method in ["GET", "HEAD", "POST", "DELETE"] {
                for query in ["", "?gc=1", "?debug=1"] {
                    let raw = format!("{method} {path}{query} HTTP/1.1\r\nHost: c2n\r\n\r\n");
                    let resp = build_c2n_response(&c2n_request(&raw), &config).await;
                    assert_eq!(
                        resp,
                        go_error("501 Not Implemented", "not implemented"),
                        "{raw}"
                    );
                }
            }
        }
        for raw in [
            "GET /debug/pprof/goroutine HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/pprof/ HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/pprof/heap/ HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let resp = build_c2n_response(&c2n_request(raw), &config).await;
            assert_eq!(resp, GO_UNKNOWN_C2N_PATH, "{raw}");
        }
    }

    /// `GET /tls-cert-status` without the `acme` feature: Go `ipn/ipnlocal/cert.go:80-89` with no
    /// `HookHandleC2NTLSCertStatus` (a `ts_omit_acme` build) writes `{"Missing":true}` with no
    /// trailing newline, whatever the query.
    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn c2n_tls_cert_status_without_acme_reports_missing() {
        let config = crate::Config::default();
        for query in ["", "?domain=node.tail1.ts.net", "?domain=nodot"] {
            let raw = format!("GET /tls-cert-status{query} HTTP/1.1\r\nHost: c2n\r\n\r\n");
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            assert_eq!(resp, go_json("{\"Missing\":true}"), "{raw}");
        }
    }

    /// `GET /tls-cert-status` with the `acme` feature: Go `feature/acme/c2n.go`
    /// (`handleC2NTLSCertStatus`) over a cert store that holds nothing, which is this engine: it
    /// keeps no certificate cache. Every case is Go v1.106.0's output for the same request line,
    /// including `FormValue`'s query rules (first value wins, a pair with `;` or a bad escape is
    /// dropped, `+` is a space), `validLookingCertDomain`, the `%q` quoting in the error and
    /// `encoding/json`'s HTML escaping.
    #[cfg(feature = "acme")]
    #[tokio::test]
    async fn c2n_tls_cert_status_with_acme_answers_like_go() {
        const NO_DOMAIN: &str = "";
        let config = crate::Config::default();
        let cases: &[(&str, &str)] = &[
            ("", NO_DOMAIN),
            ("?domain=", NO_DOMAIN),
            ("?other=1", NO_DOMAIN),
            (
                "?domain=node.tail1.ts.net",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?domain=*.node.tail1.ts.net",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?domain=nodot",
                "{\"Error\":\"invalid domain \\\"nodot\\\"\"}\n",
            ),
            (
                "?domain=a..b",
                "{\"Error\":\"invalid domain \\\"a..b\\\"\"}\n",
            ),
            (
                "?domain=a.b%2Fc",
                "{\"Error\":\"invalid domain \\\"a.b/c\\\"\"}\n",
            ),
            (
                "?domain=%22%3C%3E%26.x",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?domain=%ff.x%3A",
                "{\"Error\":\"invalid domain \\\"\\\\xff.x:\\\"\"}\n",
            ),
            ("?domain=a;b.c", NO_DOMAIN),
            (
                "?domain=a%zz.b&domain=c.d",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?domain=x.y&domain=nodot",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?domain=%E2%80%A8.x:",
                "{\"Error\":\"invalid domain \\\"\\\\u2028.x:\\\"\"}\n",
            ),
            (
                "?domain=caf%C3%A9:x",
                "{\"Error\":\"invalid domain \\\"café:x\\\"\"}\n",
            ),
            (
                "?domain=a+b.c",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?domain=*.x",
                "{\"Error\":\"invalid domain \\\"*.x\\\"\"}\n",
            ),
            (
                "?domain=a.*.c",
                "{\"Error\":\"invalid domain \\\"a.*.c\\\"\"}\n",
            ),
            (
                "?domain=%00.x",
                "{\"Error\":\"invalid domain \\\"\\\\x00.x\\\"\"}\n",
            ),
            (
                "?domain=a%5Cb.c",
                "{\"Error\":\"invalid domain \\\"a\\\\\\\\b.c\\\"\"}\n",
            ),
            (
                "?domain=%09.x:",
                "{\"Error\":\"invalid domain \\\"\\\\t.x:\\\"\"}\n",
            ),
            (
                "?domain=%3C%3E%26%22",
                "{\"Error\":\"invalid domain \\\"\\u003c\\u003e\\u0026\\\\\\\"\\\"\"}\n",
            ),
            ("?domain=a.b%4", NO_DOMAIN),
            (
                "?domain=a.b%41",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?domain=%7F.x%2F",
                "{\"Error\":\"invalid domain \\\"\\\\x7f.x/\\\"\"}\n",
            ),
            (
                "?domain=x%F0%9F%98%80",
                "{\"Error\":\"invalid domain \\\"x😀\\\"\"}\n",
            ),
            (
                "?domain=%C2%AD.x:",
                "{\"Error\":\"invalid domain \\\"\\\\u00ad.x:\\\"\"}\n",
            ),
            (
                "?domain=%EE%80%80:.x",
                "{\"Error\":\"invalid domain \\\"\\\\ue000:.x\\\"\"}\n",
            ),
            (
                "?domain=%E2%80%8B.b/",
                "{\"Error\":\"invalid domain \\\"\\\\u200b.b/\\\"\"}\n",
            ),
            (
                "?domain=a%C2%A0b:",
                "{\"Error\":\"invalid domain \\\"a\\\\u00a0b:\\\"\"}\n",
            ),
            (
                "?&domain=a.b",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?=x&domain=a.b",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            ("?domain&domain=a.b", NO_DOMAIN),
            ("?Domain=a.b", NO_DOMAIN),
            (
                "?domain=a.b%3B:",
                "{\"Error\":\"invalid domain \\\"a.b;:\\\"\"}\n",
            ),
            (
                "?domain=%2A.b.c",
                "{\"Error\":\"no certificate\",\"Missing\":true}\n",
            ),
            (
                "?domain=*.b.c*",
                "{\"Error\":\"invalid domain \\\"*.b.c*\\\"\"}\n",
            ),
            ("?domain=..", "{\"Error\":\"invalid domain \\\"..\\\"\"}\n"),
            (
                "?domain=%07%08%0B%0C%0D%0A.x:",
                "{\"Error\":\"invalid domain \\\"\\\\a\\\\b\\\\v\\\\f\\\\r\\\\n.x:\\\"\"}\n",
            ),
            (
                "?domain=%5C%22.c:",
                "{\"Error\":\"invalid domain \\\"\\\\\\\\\\\\\\\".c:\\\"\"}\n",
            ),
        ];
        for (query, body) in cases {
            let raw = format!("GET /tls-cert-status{query} HTTP/1.1\r\nHost: c2n\r\n\r\n");
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            let want = if body.is_empty() {
                go_error("400 Bad Request", "no 'domain'")
            } else {
                go_json(body)
            };
            assert_eq!(resp, want, "{raw}");
        }

        // Go's `url.ParseQuery` gives up on a query with more than 10000 parameters
        // (`net/url` `defaultMaxParams`), so `FormValue` sees no `domain` at all.
        for (ampersands, want) in [
            (
                9999,
                go_json("{\"Error\":\"no certificate\",\"Missing\":true}\n"),
            ),
            (10000, go_error("400 Bad Request", "no 'domain'")),
        ] {
            let raw = format!(
                "GET /tls-cert-status?{}domain=a.b HTTP/1.1\r\n\r\n",
                "&".repeat(ampersands)
            );
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            assert_eq!(resp, want, "{ampersands} empty pairs before domain");
        }
    }

    /// `GET /tls-cert-status` with `acme` reads the live [`crate::CertCache`] (Go
    /// `feature/acme/c2n.go:49-83`): `Missing` before issuance, `Valid` with UTC RFC3339
    /// `NotBefore`/`NotAfter` while valid, and `Expired` once the clock passes `NotAfter`.
    #[cfg(feature = "acme")]
    #[tokio::test]
    async fn c2n_tls_cert_status_reads_cert_cache() {
        use std::sync::{Arc, RwLock};

        use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};

        #[derive(Debug)]
        struct TestClock(RwLock<DateTime<Utc>>);
        impl crate::CertClock for TestClock {
            fn now(&self) -> DateTime<Utc> {
                *self.0.read().unwrap()
            }
        }

        let nb = Utc.with_ymd_and_hms(2026, 2, 1, 12, 0, 0).unwrap();
        let na = nb + TimeDelta::days(90);
        let clock = Arc::new(TestClock(RwLock::new(nb + TimeDelta::days(1))));
        let cache = Arc::new(crate::CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn crate::CertClock>
        ));
        let config = crate::Config {
            cert_cache: Some(Arc::clone(&cache)),
            ..Default::default()
        };

        let raw = "GET /tls-cert-status?domain=node.tail.ts.net HTTP/1.1\r\nHost: c2n\r\n\r\n";

        // Before insertion: Missing.
        assert_eq!(
            build_c2n_response(&c2n_request(raw), &config).await,
            go_json("{\"Error\":\"no certificate\",\"Missing\":true}\n")
        );

        // Insert a valid cert for `node.tail.ts.net`.
        let mut params = rcgen::CertificateParams::new(vec!["node.tail.ts.net".into()]).unwrap();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = epoch + std::time::Duration::from_secs(nb.timestamp() as u64);
        params.not_after = epoch + std::time::Duration::from_secs(na.timestamp() as u64);
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_pem = cert.pem();
        let key_pem = kp.serialize_pem();
        let certified = Arc::new(
            crate::certified_key_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap(),
        );
        cache
            .insert(
                "node.tail.ts.net",
                crate::CertBundle {
                    certified,
                    cert_chain_pem: cert_pem,
                    key_pem,
                },
            )
            .unwrap();

        // While valid: Valid + RFC3339 NotBefore / NotAfter.
        assert_eq!(
            build_c2n_response(&c2n_request(raw), &config).await,
            go_json(
                "{\"Valid\":true,\"NotBefore\":\"2026-02-01T12:00:00Z\",\"NotAfter\":\"2026-05-02T12:00:00Z\"}\n"
            )
        );

        // Advance clock past NotAfter: Expired.
        *clock.0.write().unwrap() = na + TimeDelta::seconds(1);
        assert_eq!(
            build_c2n_response(&c2n_request(raw), &config).await,
            go_json("{\"Error\":\"cert expired\",\"Expired\":true}\n")
        );
    }

    /// Go builds its 405 set in `ipn/ipnlocal/c2n.go:127-131`, before `cert.go:81` registers
    /// this GET route. Other methods miss both the handler and the set (`c2n.go:151-155`).
    #[tokio::test]
    async fn c2n_tls_cert_status_refuses_other_methods() {
        let config = crate::Config::default();
        for method in ["HEAD", "POST", "PUT", "DELETE"] {
            let raw = format!("{method} /tls-cert-status?domain=a.b HTTP/1.1\r\nHost: c2n\r\n\r\n");
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            assert_eq!(resp, GO_UNKNOWN_C2N_PATH, "{raw}");
        }
    }

    /// One request per Go v1.106.0 registration, including optional packages. Pin the full
    /// response for this engine's default config. See the `c2n` module for omissions.
    #[tokio::test]
    async fn c2n_every_go_route_has_a_decided_answer() {
        let config = crate::Config::default();
        let unknown = GO_UNKNOWN_C2N_PATH;
        let echo = "HTTP/1.1 200 OK\r\n\r\n";
        let flush = go_error("500 Internal Server Error", "no log flusher wired up");
        let stats = go_error("500 Internal Server Error", "no sockstatLogger");
        let heap = go_error("501 Not Implemented", "not implemented");
        let vip = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
            r#"{"VIPServices":[],"ServicesHash":""}"#
        );
        #[cfg(feature = "acme")]
        let tls = go_error("400 Bad Request", "no 'domain'");
        #[cfg(not(feature = "acme"))]
        let tls = go_json("{\"Missing\":true}");
        let census: &[(&str, &str)] = &[
            ("GET /echo", echo),                       // ipn/ipnlocal/c2n.go:45
            ("POST /logtail/flush", &flush),           // c2n.go:48
            ("POST /sockstats", &stats),               // c2n.go:51
            ("GET /debug/pprof/heap", &heap),          // c2n.go:55
            ("GET /debug/pprof/allocs", &heap),        // c2n.go:56
            ("GET /debug/goroutines", unknown),        // c2n.go:58
            ("GET /debug/prefs", unknown),             // c2n.go:59
            ("GET /debug/component-logging", unknown), // c2n.go:61
            ("GET /debug/logheap", &heap),             // c2n.go:62
            ("GET /debug/netmap", unknown),            // c2n.go:63
            ("GET /debug/health", unknown),            // c2n.go:64
            ("POST /netfilter-kind", unknown),         // c2n.go:67
            ("GET /tls-cert-status", &tls),            // ipn/ipnlocal/cert.go:81
            ("GET /vip-services", vip),                // ipn/ipnlocal/serve.go:71
            ("GET /ssh/usernames", unknown),           // ssh/tailssh/tailssh.go:142
            ("GET /posture/identity", unknown),        // feature/posture/posture.go:31
            ("GET /conn25/state", unknown),            // feature/conn25/conn25.go:93
            (
                "GET /appconnector/routes",
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{\"Domains\":null}\n",
            ), // feature/appconnectors/appconnectors.go:20-37
            ("GET /debug/rejects", unknown),           // feature/connreject/connreject.go:41
            ("GET /debug/tka/log", unknown),           // feature/tailnetlock/tailnetlock.go:24
            ("POST /wol", unknown),                    // feature/wakeonlan/wakeonlan.go:31
            ("GET /update", unknown),                  // feature/clientupdate/clientupdate.go:45
            ("POST /update", unknown),                 // feature/clientupdate/clientupdate.go:46
            ("GET /remoteapi/localapi/v0/status", unknown), // feature/remoteconfig, no LocalAPI here
        ];
        for (line, expected) in census {
            let raw = format!("{line} HTTP/1.1\r\nHost: c2n\r\n\r\n");
            let resp = build_c2n_response(&c2n_request(&raw), &config).await;
            assert_eq!(resp, *expected, "{line}");
        }
        // c2n.go:60 — body is the process-global `ts_metrics` snapshot, so verify Go's status and
        // headers here (the Prometheus body lines are asserted in `c2n::tests`).
        let metrics_resp = build_c2n_response(
            &c2n_request("GET /debug/metrics HTTP/1.1\r\nHost: c2n\r\n\r\n"),
            &config,
        )
        .await;
        assert!(
            metrics_resp.starts_with(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n"
            ),
            "GET /debug/metrics: {metrics_resp:?}"
        );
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

    #[test]
    fn vip_services_response_reflects_live_hosted_services_and_withdrawal() {
        let config = crate::Config::default();

        // Initially empty.
        let (_, json) = parse_response(&build_vip_services_response(&config));
        assert!(json["VIPServices"].as_array().unwrap().is_empty());
        assert_eq!(json["ServicesHash"].as_str().unwrap(), "");

        // Listening on svc:samba:445 advertises it with real TCP port and Go KAT ServicesHash.
        let g1 = config.hosted_services.register("svc:samba", 445).unwrap();
        let resp = build_vip_services_response(&config);
        let (status, json) = parse_response(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(
            json["VIPServices"],
            serde_json::json!([{
                "Name": "svc:samba",
                "Ports": ["tcp:445"],
                "Active": true,
            }])
        );
        assert_eq!(
            json["ServicesHash"].as_str().unwrap(),
            "b3948d106a676095000b3b6ec50f488780ffa6285e3732ea194fb7d0206b2681"
        );

        // Adding a second port updates the c2n response and hash; closing it restores the first.
        let g2 = config.hosted_services.register("svc:samba", 8445).unwrap();
        let (_, json_two) = parse_response(&build_vip_services_response(&config));
        assert_eq!(
            json_two["VIPServices"],
            serde_json::json!([{
                "Name": "svc:samba",
                "Ports": ["tcp:445", "tcp:8445"],
                "Active": true,
            }])
        );
        assert_ne!(
            json_two["ServicesHash"].as_str().unwrap(),
            json["ServicesHash"].as_str().unwrap()
        );

        drop(g2);
        let (_, json_one) = parse_response(&build_vip_services_response(&config));
        assert_eq!(json_one["VIPServices"], json["VIPServices"]);
        assert_eq!(json_one["ServicesHash"], json["ServicesHash"]);

        // Dropping the last listener withdraws the service completely.
        drop(g1);
        let (_, json_empty) = parse_response(&build_vip_services_response(&config));
        assert!(json_empty["VIPServices"].as_array().unwrap().is_empty());
        assert_eq!(json_empty["ServicesHash"].as_str().unwrap(), "");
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

    /// Go `isUniquePingRequest` (`control/controlclient/direct.go:1607-1620`) remembers only the
    /// last URL: a repeat right after it is dropped, and a URL seen before that is answered again.
    #[test]
    fn ping_dedupe_drops_only_a_repeat_of_the_last_url() {
        let a = Url::parse("https://control.example/ping/a").unwrap();
        let b = Url::parse("https://control.example/ping/b").unwrap();
        let mut dedupe = PingDedupe::default();
        let seen: alloc::vec::Vec<bool> = [&a, &a, &b, &a, &a]
            .into_iter()
            .map(|url| dedupe.is_unique(url))
            .collect();
        assert_eq!(seen, [true, false, true, true, false]);
    }

    fn ping_request(types: alloc::vec::Vec<PingType>, url_is_noise: bool) -> PingRequest {
        PingRequest {
            url: Url::parse("https://control.example/ping/abc?seq=1").unwrap(),
            url_is_noise,
            log: true,
            types,
            ip: Some("100.64.0.9".parse().unwrap()),
            payload: None,
        }
    }

    /// The request sent to a ping URL uses the origin-form target with the query and names the
    /// URL's host, so a HEAD to `https://host/ping/abc?seq=1` is `HEAD /ping/abc?seq=1`.
    #[test]
    fn ping_url_request_targets_the_path_and_query() {
        let url = Url::parse("https://control.example:8443/ping/abc?seq=1").unwrap();
        let req = ping_url_request(Method::HEAD, &url, BytesBody::default()).unwrap();
        assert_eq!(req.method(), Method::HEAD);
        assert_eq!(req.uri(), "/ping/abc?seq=1");
        assert_eq!(req.headers()["host"], "control.example:8443");
    }

    /// A liveness ping (no `Types`) with `URLIsNoise` is answered with a `HEAD` over the Noise
    /// connection, to the ping URL's path and query (Go `answerPing` case `""`,
    /// `direct.go:1645-1647`, and `answerHeadPing`, `:1669-1690`). Before, it was dropped.
    #[tokio::test]
    async fn liveness_ping_is_answered_over_noise() {
        let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
        let control_url = Url::parse("http://control.example/").unwrap();

        handle_ping(
            &ping_request(alloc::vec![], true),
            &control_url,
            &h2_client,
            &crate::Config::default(),
        )
        .await
        .expect("the ping is handled");

        let paths: alloc::vec::Vec<String> = core::iter::from_fn(|| received.try_recv().ok())
            .map(|(path, _, _)| path)
            .collect();
        assert_eq!(paths, ["/ping/abc?seq=1"]);
    }

    /// Without `URLIsNoise`, Go sends the liveness `HEAD` with its plain HTTP client to the URL as
    /// sent (`direct.go:1631-1640`), not to control over Noise.
    #[tokio::test]
    async fn liveness_ping_without_noise_heads_the_url_itself() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = alloc::vec![0u8; 4096];
            let mut len = 0;
            while !buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                let n = conn.read(&mut buf[len..]).await.unwrap();
                assert_ne!(n, 0, "the client closed before sending a whole request");
                len += n;
            }
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(buf[..len].to_vec()).unwrap()
        });

        let mut ping = ping_request(alloc::vec![], false);
        ping.url = Url::parse(&format!("http://{addr}/ping/live?seq=2")).unwrap();
        let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
        handle_ping(
            &ping,
            &Url::parse("http://control.example/").unwrap(),
            &h2_client,
            &crate::Config::default(),
        )
        .await
        .expect("the ping is handled");

        let request = server.await.unwrap();
        assert!(
            request.starts_with("HEAD /ping/live?seq=2 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains(&format!("host: {addr}\r\n")), "{request}");
        assert!(received.try_recv().is_err(), "nothing went to control");
    }

    /// A pinger that answers every ping with a fixed result, recording what it was asked.
    #[derive(Default)]
    struct FakePinger {
        answer: Option<Result<crate::PingResult, String>>,
        asked: std::sync::Mutex<alloc::vec::Vec<(core::net::IpAddr, PingType)>>,
    }

    impl crate::Pinger for FakePinger {
        fn ping<'a>(
            &'a self,
            ip: core::net::IpAddr,
            ping_type: PingType,
        ) -> core::pin::Pin<
            alloc::boxed::Box<
                dyn core::future::Future<Output = Result<crate::PingResult, String>> + Send + 'a,
            >,
        > {
            self.asked.lock().unwrap().push((ip, ping_type));
            let answer = self.answer.clone().expect("an answer is configured");
            alloc::boxed::Box::pin(async move { answer })
        }
    }

    async fn run_typed_ping(
        ping: &PingRequest,
        pinger: Option<alloc::sync::Arc<FakePinger>>,
    ) -> alloc::vec::Vec<(String, serde_json::Value)> {
        let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
        let config = crate::Config {
            pinger: pinger.map(|p| p as alloc::sync::Arc<dyn crate::Pinger>),
            ..Default::default()
        };
        handle_ping(
            ping,
            &Url::parse("http://control.example/").unwrap(),
            &h2_client,
            &config,
        )
        .await
        .expect("the ping is handled");
        core::iter::from_fn(|| received.try_recv().ok())
            .map(|(path, body, _)| (path, body))
            .collect()
    }

    /// Each disco, TSMP, ICMP or PeerAPI entry is run through the pinger and its result posted to
    /// the ping URL as a `tailcfg.PingResponse` (Go `doPingerPing` and `postPingResult`,
    /// `direct.go:1819-1871`); unknown and `c2n` entries in a longer list are skipped
    /// (`direct.go:1661-1667`). Before, every typed ping was dropped.
    #[tokio::test]
    async fn typed_pings_post_the_pinger_result() {
        let pinger = alloc::sync::Arc::new(FakePinger {
            answer: Some(Ok(crate::PingResult {
                ip: "100.64.0.9".into(),
                node_ip: "100.64.0.9".into(),
                node_name: "peer".into(),
                latency_seconds: 0.5,
                endpoint: "192.0.2.1:41641".into(),
                ..Default::default()
            })),
            ..Default::default()
        });
        let ping = ping_request(
            alloc::vec![
                PingType::Disco,
                PingType::Unknown,
                PingType::C2N,
                PingType::Tsmp,
                PingType::Icmp,
                PingType::PeerApi,
            ],
            true,
        );
        let posted = run_typed_ping(&ping, Some(pinger.clone())).await;

        let ip: core::net::IpAddr = "100.64.0.9".parse().unwrap();
        assert_eq!(
            *pinger.asked.lock().unwrap(),
            [
                (ip, PingType::Disco),
                (ip, PingType::Tsmp),
                (ip, PingType::Icmp),
                (ip, PingType::PeerApi)
            ]
        );
        let mut types: alloc::vec::Vec<&str> = posted
            .iter()
            .map(|(path, body)| {
                assert_eq!(path, "/ping/abc?seq=1");
                assert_eq!(body["IP"], "100.64.0.9");
                assert_eq!(body["NodeName"], "peer");
                assert_eq!(body["LatencySeconds"], 0.5);
                assert_eq!(body["Endpoint"], "192.0.2.1:41641");
                assert!(body.get("Err").is_none(), "{body}");
                body["Type"].as_str().unwrap()
            })
            .collect();
        types.sort_unstable();
        assert_eq!(types, ["ICMP", "TSMP", "disco", "peerapi"]);
    }

    /// A result that carries an error is still posted, so control learns why (Go posts whatever
    /// `Ping` returned without error, `direct.go:1829-1835`); a pinger error posts nothing.
    #[tokio::test]
    async fn a_ping_error_result_is_posted_but_a_pinger_error_is_not() {
        let local = alloc::sync::Arc::new(FakePinger {
            answer: Some(Ok(crate::PingResult {
                ip: "100.64.0.9".into(),
                err: "100.64.0.9 is local Tailscale IP".into(),
                is_local_ip: true,
                ..Default::default()
            })),
            ..Default::default()
        });
        let posted = run_typed_ping(
            &ping_request(alloc::vec![PingType::Disco], true),
            Some(local),
        )
        .await;
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0].1,
            serde_json::json!({
                "Type": "disco",
                "IP": "100.64.0.9",
                "Err": "100.64.0.9 is local Tailscale IP",
                "IsLocalIP": true,
            })
        );

        let failing = alloc::sync::Arc::new(FakePinger {
            answer: Some(Err("engine gone".into())),
            ..Default::default()
        });
        let posted = run_typed_ping(
            &ping_request(alloc::vec![PingType::Disco], true),
            Some(failing),
        )
        .await;
        assert!(posted.is_empty());
    }

    /// With no pinger installed, or no target IP, a typed ping is logged and dropped, as Go's
    /// `doPingerPing` does (`direct.go:1820-1823`).
    #[tokio::test]
    async fn a_typed_ping_without_pinger_or_ip_posts_nothing() {
        let posted = run_typed_ping(&ping_request(alloc::vec![PingType::Tsmp], true), None).await;
        assert!(posted.is_empty());

        let pinger = alloc::sync::Arc::new(FakePinger {
            answer: Some(Ok(crate::PingResult::default())),
            ..Default::default()
        });
        let mut ping = ping_request(alloc::vec![PingType::Tsmp], true);
        ping.ip = None;
        let posted = run_typed_ping(&ping, Some(pinger.clone())).await;
        assert!(posted.is_empty());
        assert!(pinger.asked.lock().unwrap().is_empty());
    }
}

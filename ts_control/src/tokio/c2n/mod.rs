//! The c2n routes this engine answers beyond `/echo`, `GET /vip-services` and the
//! `/remoteapi/localapi/` prefix, which [`super`] handles itself.
//!
//! Each one is a port of a Go v1.106.0 handler that a `tsnet` node registers:
//!
//! | Route | Go source | Answer here |
//! |---|---|---|
//! | `POST /logtail/flush` | `ipn/ipnlocal/c2n.go:48`, `:170` | `500 no log flusher wired up`: this engine uploads no logs, as a `tsnet` server without logtail (`tsnet/tsnet.go:1017`) |
//! | `POST /sockstats` | `c2n.go:51`, `:320` | `500 no sockstatLogger`: this engine keeps no socket statistics |
//! | `/debug/pprof/heap`, `/debug/pprof/allocs` | `c2n.go:55-56`, `:307` | `501 not implemented`: Go's answer where `c2n_pprof.go` is not built (js, wasm); a Rust process has no Go heap profile |
//! | `/debug/prefs` | `c2n.go:59`, `:257-263` | when [`crate::Config::c2n_state`] is installed, `200 OK` (`application/json`) with sanitized `ipn.Prefs` (private keys stripped, `local.go:1486-1497`); `400` without `c2n_state` |
//! | `/debug/metrics` | `c2n.go:60`, `:265-272` | `200 OK` (`text/plain`) with `ts_metrics::write_prometheus()`, matching Go `clientmetric.WritePrometheusExpositionFormat` (`util/clientmetric/clientmetric.go:296-306`) |
//! | `/debug/component-logging` | `c2n.go:61`, `:274-293` | when [`crate::Config::c2n_state`] is installed, `200 OK` (`application/json`) toggling component debug logging (`{}` or `{"Error":...}`); `400` without `c2n_state` |
//! | `/debug/logheap` | `c2n.go:62`, `:296` | `501 not implemented`, for the same reason |
//! | `/debug/netmap` | `c2n.go:63`, `:185-246` | when [`crate::Config::c2n_state`] is installed, `GET`/`POST` `200 OK` (`application/json`) with `C2NDebugNetmapResponse` (`{"current":...,"candidate":...}`, `omitFields` supported, private keys and `log-upload-auth` redacted), `405 method not allowed` on other methods; `400` without `c2n_state` |
//! | `/debug/health` | `c2n.go:64`, `:177-183` | when [`crate::Config::c2n_state`] is installed, `200 OK` (`application/json`) with `health.State` (`{"Warnings":...}` or `null`); `400` without `c2n_state` |
//! | `GET /tls-cert-status` | `ipn/ipnlocal/cert.go:81`, `feature/acme/c2n.go:28` | with the `acme` feature, Go's ACME handler reading [`crate::Config::cert_cache`] (reporting `Valid` + `NotBefore`/`NotAfter`, `Expired`, or `Missing`); without it, Go's `ts_omit_acme` answer `{"Missing":true}` |
//!
//! Go routes this engine leaves out answer `400 unknown c2n path`, like any path Go does not
//! register:
//!
//! - `/debug/goroutines` (`c2n.go:58`) has no Rust meaning; an empty dump would read as "no tasks".
//! - `POST /netfilter-kind` (`c2n.go:67`, Linux only) edits a pref for the OS router. This engine
//!   runs in user space and has no netfilter to switch.
//! - `/ssh/usernames`, `GET /posture/identity`, `GET /conn25/state`,
//!   `GET /appconnector/routes`, `GET /debug/rejects`, `/debug/tka/log`, `POST /wol` and
//!   `GET|POST /update` are registered by packages that Go's `tsnet` does not link
//!   (`tsnet/depaware.txt` lists none of `ssh/tailssh`, `feature/posture`, `feature/conn25`,
//!   `feature/appconnectors`, `feature/connreject`, `feature/tailnetlock`, `feature/wakeonlan`,
//!   `feature/clientupdate`). A Go `tsnet` node answers each with the same `400`.

mod debug;

use alloc::string::String;
use alloc::vec::Vec;

use ts_http_util::{Method, Request};

/// One exact-path c2n route: Go's `methodAndPath` key with its handler.
struct Route {
    /// `None` is Go's no-method registration (`req("/path")`), which serves every method.
    method: Option<Method>,
    /// The URL path, without the query string.
    path: &'static str,
    /// Builds the whole HTTP/1.1 response posted back to control.
    handler: fn(&Request<String>, Option<&crate::cert_cache::CertCache>) -> String,
}

const TLS_CERT_STATUS: &str = "/tls-cert-status";

/// The routes in this module, in Go's registration form.
const ROUTES: &[Route] = &[
    Route {
        method: Some(Method::POST),
        path: "/logtail/flush",
        handler: |_, _| NO_LOG_FLUSHER.into(),
    },
    Route {
        method: Some(Method::POST),
        path: "/sockstats",
        handler: |_, _| NO_SOCKSTAT_LOGGER.into(),
    },
    Route {
        method: None,
        path: "/debug/pprof/heap",
        handler: |_, _| NOT_IMPLEMENTED.into(),
    },
    Route {
        method: None,
        path: "/debug/pprof/allocs",
        handler: |_, _| NOT_IMPLEMENTED.into(),
    },
    Route {
        method: None,
        path: "/debug/metrics",
        handler: debug_metrics,
    },
    Route {
        method: None,
        path: "/debug/logheap",
        handler: |_, _| NOT_IMPLEMENTED.into(),
    },
    Route {
        method: Some(Method::GET),
        path: TLS_CERT_STATUS,
        handler: tls_cert_status,
    },
];

/// Go `handleC2NLogtailFlush` when `TryFlushLogs` reports no flusher (`ipn/ipnlocal/c2n.go:174`).
const NO_LOG_FLUSHER: &str = go_http_error!("500 Internal Server Error", "no log flusher wired up");
/// Go `handleC2NSockStats` with a nil `sockstatLogger` (`ipn/ipnlocal/c2n.go:323`). The handler
/// sets `Content-Type: text/plain` first, but `http.Error` replaces it, so the bytes are a plain
/// `http.Error`.
const NO_SOCKSTAT_LOGGER: &str = go_http_error!("500 Internal Server Error", "no sockstatLogger");
/// Go `handleC2NPprof` and `handleC2NDebugLogHeap` where no profiler is built in
/// (`ipn/ipnlocal/c2n.go:300` and `:311`).
const NOT_IMPLEMENTED: &str = go_http_error!("501 Not Implemented", "not implemented");

/// Answer `request` if one of this module's routes serves `path`, its [`url_path`], and its method, following Go
/// `handleC2N`: an exact method-and-path entry first, then a no-method entry for the path. `None`
/// means no route here serves it, so the caller goes on to the prefix routes and the refusals.
pub(super) fn answer(
    request: &Request<String>,
    path: &str,
    config: &crate::Config,
) -> Option<String> {
    let method = request.method();
    if let Some(route) = ROUTES
        .iter()
        .find(|route| route.path == path && route.method.as_ref() == Some(method))
        .or_else(|| {
            ROUTES
                .iter()
                .find(|route| route.path == path && route.method.is_none())
        })
    {
        tracing::trace!(c2n_request_path = path, "handling c2n route");
        return Some((route.handler)(request, config.cert_cache.as_deref()));
    }

    // App Connector c2n route: always registered and answers 200 {"Domains":null} when no
    // connector is running (Go v1.106.0 `feature/appconnectors/appconnectors.go:20-37`).
    if path == "/appconnector/routes" {
        if method != Method::GET {
            return None;
        }
        tracing::trace!(c2n_request_path = path, "handling c2n appconnector routes");
        return Some(appconnector_routes(config.c2n_state.as_deref()));
    }

    // State-backed debug routes.
    let state = config.c2n_state.as_deref()?;
    let response = match path {
        "/debug/prefs" => debug::debug_prefs(state),
        "/debug/component-logging" => debug::debug_component_logging(request, state),
        "/debug/netmap" => debug::debug_netmap(request, state),
        "/debug/health" => debug::debug_health(state),
        _ => return None,
    };
    tracing::trace!(c2n_request_path = path, "handling c2n debug route");
    Some(response)
}

/// `GET /appconnector/routes`: Go `handleC2NAppConnectorDomainRoutesGet`
/// (`feature/appconnectors/appconnectors.go:20-43`, `tailcfg/c2ntypes.go:80-84`).
///
/// A domain with no learned addresses marshals as `null` (matching Go's `map[string][]netip.Addr`
/// where a nil slice marshals to `null`), and when no connector is active `"Domains"` is `null`.
fn appconnector_routes(state: Option<&dyn crate::C2nState>) -> String {
    #[derive(serde::Serialize)]
    struct Response {
        #[serde(rename = "Domains")]
        domains: Option<
            alloc::collections::BTreeMap<
                alloc::string::String,
                Option<alloc::vec::Vec<core::net::IpAddr>>,
            >,
        >,
    }
    let domains = state
        .and_then(crate::C2nState::app_connector_domain_routes)
        .map(|map| {
            map.into_iter()
                .map(|(k, v)| (k, (!v.is_empty()).then_some(v)))
                .collect()
        });
    let body = serde_json::to_string(&Response { domains })
        .unwrap_or_else(|_| String::from("{\"Domains\":null}"));
    format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{body}\n"
    )
}

/// Go takes a snapshot of the registered paths in `ipn/ipnlocal/c2n.go:127-131`.
/// `cert.go:81` registers the TLS route later, so it never enters the 405 set.
pub(super) fn in_bad_method_set(path: &str) -> bool {
    path == "/appconnector/routes"
        || (path != TLS_CERT_STATUS && ROUTES.iter().any(|route| route.path == path))
}

/// `/debug/metrics` (any method): Go `handleC2NDebugMetrics` (`ipn/ipnlocal/c2n.go:265-272`).
/// Sets `Content-Type: text/plain` and writes the process-global client metric registry in
/// Prometheus text exposition format (`util/clientmetric/clientmetric.go:296-306`).
fn debug_metrics(_: &Request<String>, _: Option<&crate::cert_cache::CertCache>) -> String {
    let body = ts_metrics::write_prometheus();
    format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n{body}")
}

/// `GET /tls-cert-status` without the `acme` feature: Go `ipn/ipnlocal/cert.go:81-88` with no ACME
/// hook writes this minimal `tailcfg.C2NTLSCertInfo` itself, with no trailing newline.
#[cfg(not(feature = "acme"))]
fn tls_cert_status(_: &Request<String>, _: Option<&crate::cert_cache::CertCache>) -> String {
    String::from(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{\"Missing\":true}",
    )
}

/// `GET /tls-cert-status` with the `acme` feature: Go `feature/acme/c2n.go:28-83`
/// (`handleC2NTLSCertStatus` and `certStatus`). Reads only the in-memory [`CertCache`] and never
/// triggers ACME issuance.
///
/// [`CertCache`]: crate::cert_cache::CertCache
#[cfg(feature = "acme")]
fn tls_cert_status(
    request: &Request<String>,
    cert_cache: Option<&crate::cert_cache::CertCache>,
) -> String {
    let domain = form_value(request.uri().query().unwrap_or(""), "domain");
    if domain.is_empty() {
        return go_http_error!("400 Bad Request", "no 'domain'").into();
    }
    let body = tls_cert_info(cert_cache, &domain).to_go_json();
    format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{body}")
}

/// What this node knows about its cached TLS certificate for one domain: Go
/// `tailcfg.C2NTLSCertInfo` (`tailcfg/c2ntypes.go:87-107`), the answer of c2n `/tls-cert-status`
/// and of LocalAPI `cert-status` (`ipn/localapi/cert.go:29-46`). Built by
/// [`CertCache::cert_info`](crate::cert_cache::CertCache::cert_info), which never fetches or
/// issues a certificate (Go `certStatus`, `feature/acme/c2n.go:44-83`).
#[cfg(feature = "acme")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsCertInfo {
    /// Go `Valid`: a cached certificate exists and is inside its validity window.
    pub valid: bool,
    /// Go `Error`: why the certificate is not valid, empty when it is.
    pub error: String,
    /// Go `Missing`: no certificate has been fetched for this domain.
    pub missing: bool,
    /// Go `Expired`: the cached certificate's `notAfter` has passed.
    pub expired: bool,
    /// Go `NotBefore`, set only while [`valid`](Self::valid).
    pub not_before: Option<chrono::DateTime<chrono::Utc>>,
    /// Go `NotAfter`, set only while [`valid`](Self::valid).
    pub not_after: Option<chrono::DateTime<chrono::Utc>>,
}

#[cfg(feature = "acme")]
impl From<crate::cert_cache::CachedCertStatus> for TlsCertInfo {
    /// Go `certStatus` over `getCertPEMCached`'s result (`feature/acme/c2n.go:55-82`).
    fn from(status: crate::cert_cache::CachedCertStatus) -> Self {
        use crate::cert_cache::CachedCertStatus;
        match status {
            CachedCertStatus::Missing => Self {
                error: "no certificate".into(),
                missing: true,
                ..Self::default()
            },
            CachedCertStatus::Expired => Self {
                error: "cert expired".into(),
                expired: true,
                ..Self::default()
            },
            CachedCertStatus::NotYetValid => Self {
                error: "cert not yet valid".into(),
                ..Self::default()
            },
            CachedCertStatus::Valid {
                not_before,
                not_after,
            } => Self {
                valid: true,
                not_before: Some(not_before),
                not_after: Some(not_after),
                ..Self::default()
            },
        }
    }
}

#[cfg(feature = "acme")]
impl TlsCertInfo {
    /// The JSON Go's `json.NewEncoder(w).Encode(info)` writes, trailing newline included: fields
    /// in Go's order, each left out at its zero value (`omitempty`), times as RFC 3339 in UTC
    /// (`feature/acme/c2n.go:80-81`).
    pub fn to_go_json(&self) -> String {
        let mut fields = Vec::new();
        if self.valid {
            fields.push(String::from("\"Valid\":true"));
        }
        if !self.error.is_empty() {
            fields.push(format!("\"Error\":{}", go_json_string(&self.error)));
        }
        if self.missing {
            fields.push(String::from("\"Missing\":true"));
        }
        if self.expired {
            fields.push(String::from("\"Expired\":true"));
        }
        if let Some(at) = self.not_before {
            fields.push(format!("\"NotBefore\":\"{}\"", format_rfc3339_utc(at)));
        }
        if let Some(at) = self.not_after {
            fields.push(format!("\"NotAfter\":\"{}\"", format_rfc3339_utc(at)));
        }
        format!("{{{}}}\n", fields.join(","))
    }
}

/// Go `certStatus` for `domain` (`feature/acme/c2n.go:49-83`): an invalid-looking domain is an
/// error before the cache is read (`getCertPEMCached`, `feature/acme/certstore.go:302`), and no
/// cache, or a domain that is not UTF-8, reads as missing.
#[cfg(feature = "acme")]
pub(crate) fn tls_cert_info(
    cert_cache: Option<&crate::cert_cache::CertCache>,
    domain: &[u8],
) -> TlsCertInfo {
    use crate::cert_cache::CachedCertStatus;
    if !valid_looking_cert_domain(domain) {
        return TlsCertInfo {
            error: format!("invalid domain {}", go_quote(domain)),
            ..TlsCertInfo::default()
        };
    }
    match (cert_cache, core::str::from_utf8(domain)) {
        (Some(cache), Ok(name)) => cache.status(name).into(),
        _ => CachedCertStatus::Missing.into(),
    }
}

/// Format a UTC timestamp as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`), matching Go `time.RFC3339`
/// (`feature/acme/c2n.go:80-81`) without requiring `chrono`'s `alloc`/formatting feature.
#[cfg(feature = "acme")]
fn format_rfc3339_utc(dt: chrono::DateTime<chrono::Utc>) -> String {
    use chrono::{Datelike as _, Timelike as _};
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

/// Encode `value` as Go `writeJSON(w, value)` (`ipn/ipnlocal/c2n.go:158-161`):
/// `Content-Type: application/json`, Go's `encoding/json` HTML escapes (`<`, `>`, `&`, U+2028,
/// U+2029), and a trailing `\n`.
pub(super) fn go_json_response<T: serde::Serialize>(value: &T) -> String {
    let raw = serde_json::to_string(value).unwrap_or_else(|err| {
        tracing::error!(%err, "failed to serialize c2n debug JSON response");
        String::from("null")
    });
    let mut body = String::with_capacity(raw.len() + 1);
    for c in raw.chars() {
        match c {
            '<' => body.push_str("\\u003c"),
            '>' => body.push_str("\\u003e"),
            '&' => body.push_str("\\u0026"),
            '\u{2028}' => body.push_str("\\u2028"),
            '\u{2029}' => body.push_str("\\u2029"),
            c => body.push(c),
        }
    }
    body.push('\n');
    format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{body}")
}

/// Go `Request.FormValue(key)` for a single URL-encoded form/query string: returns `Some(value)`
/// for the first occurrence of `key` (even if empty), or `None` if `key` is absent.
///
/// Follows Go `net/url` `parseQuery` rules: more than 10000 parameters parse to nothing; pairs
/// split on `&`; a pair containing `;` or with a bad `%` escape is dropped; an empty pair is
/// skipped; `+` decodes to a space. The value is bytes, as a Go string is.
pub(super) fn form_value_opt(query: &str, key: &str) -> Option<Vec<u8>> {
    // `urlParamsWithinMax(strings.Count(query, "&") + 1)` with Go's `defaultMaxParams`.
    if query.matches('&').count() + 1 > 10_000 {
        return None;
    }
    for pair in query.split('&') {
        if pair.contains(';') || pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) else {
            continue;
        };
        if k == key.as_bytes() {
            return Some(v);
        }
    }
    None
}

/// Go `Request.FormValue(key)` for a request with no form body: the first value of `key` in the
/// query, or empty.
#[cfg(any(feature = "acme", test))]
fn form_value(query: &str, key: &str) -> Vec<u8> {
    form_value_opt(query, key).unwrap_or_default()
}

/// The request's path, percent-decoded once: Go's `URL.Path`, which every c2n route matches on.
/// `None` for a bad escape. Bytes that are not UTF-8 become U+FFFD, which is in no route.
pub(super) fn url_path(request: &Request<String>) -> Option<String> {
    unescape_path(request.uri().path())
}

/// The same path as its bytes, for a handler that passes it on.
pub(super) fn url_path_bytes(request: &Request<String>) -> Option<Vec<u8>> {
    unescape(request.uri().path(), false)
}

/// Percent-decode the path of a request target once. `None` for a bad escape. Not a stable API.
pub fn unescape_path(path: &str) -> Option<String> {
    let path = unescape(path, false)?;
    Some(String::from_utf8_lossy(&path).into_owned())
}

/// Escape a decoded path for use in a request target.
pub(super) fn escape_path(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path {
        if b.is_ascii_graphic() && !b"%?#".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&alloc::format!("%{b:02X}"));
        }
    }
    out
}

/// Go `url.QueryUnescape`: `+` is a space and `%` must start two hex digits, else `None`.
fn query_unescape(s: &str) -> Option<Vec<u8>> {
    unescape(s, true)
}

/// Go `url.unescape`. In a query, `+` is a space; in a path it is itself.
fn unescape(s: &str, query: bool) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hi = bytes.get(i + 1).and_then(|b| (*b as char).to_digit(16))?;
                let lo = bytes.get(i + 2).and_then(|b| (*b as char).to_digit(16))?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b'+' if query => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(out)
}

/// Go `validLookingCertDomain` (`feature/acme/cert.go:709`), on bytes as Go does.
#[cfg(any(feature = "acme", test))]
fn valid_looking_cert_domain(name: &[u8]) -> bool {
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    if name.is_empty()
        || contains(name, b"..")
        || name.iter().any(|b| b":/\\\0".contains(b))
        || !name.contains(&b'.')
    {
        return false;
    }
    match name.strip_prefix(b"*.") {
        Some(rest) => !rest.contains(&b'*') && rest.contains(&b'.'),
        None => !name.contains(&b'*'),
    }
}

/// Go `strconv.Quote` (the `%q` verb) over bytes that may not be UTF-8.
///
/// Exact for ASCII, for invalid UTF-8 and for every assigned code point. Go's `IsPrint` also
/// treats unassigned code points as unprintable; Rust's standard library has no Unicode category
/// table, so those are written literally here where Go would write `\u` escapes.
#[cfg(any(feature = "acme", test))]
fn go_quote(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' | '\\' => {
                    out.push('\\');
                    out.push(c);
                }
                _ if go_is_print(c) => out.push(c),
                '\u{7}' => out.push_str("\\a"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{b}' => out.push_str("\\v"),
                _ if c < ' ' || c == '\u{7f}' => {
                    out.push_str(&format!("\\x{:02x}", c as u32));
                }
                _ if (c as u32) < 0x1_0000 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                _ => {
                    out.push_str(&format!("\\U{:08x}", c as u32));
                }
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out.push('"');
    out
}

/// Go `strconv.IsPrint`: letters, marks, numbers, punctuation, symbols and the ASCII space. So
/// controls (Cc), format characters (Cf), private use (Co) and every separator but `' '` (Z*) are
/// not printable. See [`go_quote`] for the unassigned code points.
#[cfg(any(feature = "acme", test))]
fn go_is_print(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    let cp = c as u32;
    // Every Cf (format) code point in Unicode 15.
    let format = matches!(
        cp,
        0xAD | 0x600..=0x605
            | 0x61C
            | 0x6DD
            | 0x70F
            | 0x890..=0x891
            | 0x8E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    );
    let private_use = matches!(cp, 0xE000..=0xF8FF | 0xF_0000..=0xF_FFFD | 0x10_0000..=0x10_FFFD);
    !(c.is_control() || c.is_whitespace() || format || private_use)
}

/// A string as Go `encoding/json` writes it with HTML escaping on (the `json.Encoder` default):
/// `<`, `>` and `&` as `\u003c`, `\u003e` and `\u0026`, U+2028 and U+2029 escaped, and the short
/// escapes Go uses for controls.
#[cfg(any(feature = "acme", test))]
fn go_json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            _ if c < ' ' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go `strconv.Quote` output for each input (Go 1.27.4, the toolchain of v1.106.0).
    #[test]
    fn go_quote_matches_strconv_quote() {
        for (input, want) in [
            (&b"plain.example"[..], "\"plain.example\""),
            (b"a\"b\\c", "\"a\\\"b\\\\c\""),
            (b"\x07\x08\x0b\x0c\r\n\t", "\"\\a\\b\\v\\f\\r\\n\\t\""),
            (b"\x00\x1f\x7f", "\"\\x00\\x1f\\x7f\""),
            (b"\xff.x", "\"\\xff.x\""),
            (b"caf\xc3\xa9", "\"café\""),
            (b"\xc2\xa0\xc2\xad", "\"\\u00a0\\u00ad\""),
            (b"\xe2\x80\x8b\xe2\x80\xa8", "\"\\u200b\\u2028\""),
            (b"\xee\x80\x80", "\"\\ue000\""),
            (b"\xf3\xb0\x80\x80", "\"\\U000f0000\""),
            (b"\xf0\x9f\x98\x80", "\"😀\""),
            (b"\xe3\x80\x80", "\"\\u3000\""),
            (b"<>&", "\"<>&\""),
        ] {
            assert_eq!(go_quote(input), want, "{input:?}");
        }
    }

    /// Go `json.Marshal` of a string, HTML escaping on.
    #[test]
    fn go_json_string_matches_encoding_json() {
        for (input, want) in [
            ("a\"b\\c", "\"a\\\"b\\\\c\""),
            ("<>&", "\"\\u003c\\u003e\\u0026\""),
            ("\u{2028}\u{2029}", "\"\\u2028\\u2029\""),
            ("\u{1}\u{8}\u{c}\n\r\t", "\"\\u0001\\b\\f\\n\\r\\t\""),
            ("é😀\u{7f}", "\"é😀\u{7f}\""),
        ] {
            assert_eq!(go_json_string(input), want, "{input:?}");
        }
    }

    /// Go `url.ParseQuery` then `Values.Get`, case by case.
    #[test]
    fn form_value_follows_go_parse_query() {
        for (query, want) in [
            ("domain=a.b", &b"a.b"[..]),
            ("domain=a.b&domain=c.d", b"a.b"),
            ("domain=%zz&domain=c.d", b"c.d"),
            ("domain=a;b&domain=c.d", b"c.d"),
            ("domain&domain=c.d", b""),
            ("domain=a+b%20c", b"a b c"),
            ("d%6Fmain=x", b"x"),
            ("domain=%4", b""),
            ("domain=%ff", b"\xff"),
            ("&&domain=x", b"x"),
            ("Domain=x", b""),
            ("", b""),
        ] {
            assert_eq!(form_value(query, "domain"), want, "{query:?}");
        }
    }

    /// Go `validLookingCertDomain`, both ways.
    #[test]
    fn valid_looking_cert_domain_matches_go() {
        for ok in [
            &b"a.b"[..],
            b"*.a.b",
            b"node.tail1.ts.net",
            b"a b.c",
            b"\"<>.x",
        ] {
            assert!(valid_looking_cert_domain(ok), "{ok:?}");
        }
        for bad in [
            &b""[..],
            b"nodot",
            b"a..b",
            b"a:b.c",
            b"a/b.c",
            b"a\\b.c",
            b"a\0.b",
            b"*.x",
            b"*.a.b*",
            b"a.*.b",
            b"**.a.b",
        ] {
            assert!(!valid_looking_cert_domain(bad), "{bad:?}");
        }
    }

    /// A route registered for one method is not served for another, and a no-method route serves
    /// every method. Only the earlier registrations are in the 405 set.
    #[test]
    fn answer_and_bad_method_set_follow_go_method_rules() {
        let get = |path: &str| {
            ts_http_util::http1::parse_request(
                format!("GET {path} HTTP/1.1\r\nHost: c2n\r\n\r\n").as_bytes(),
            )
            .unwrap()
        };
        let cfg = crate::Config::default();
        assert!(answer(&get("/logtail/flush"), "/logtail/flush", &cfg).is_none());
        assert!(in_bad_method_set("/logtail/flush"));
        assert!(!in_bad_method_set("/tls-cert-status"));
        assert!(answer(&get("/debug/pprof/heap"), "/debug/pprof/heap", &cfg).is_some());
        assert!(answer(&get("/debug/metrics"), "/debug/metrics", &cfg).is_some());
        assert!(
            answer(
                &get("/debug/pprof/goroutine"),
                "/debug/pprof/goroutine",
                &cfg
            )
            .is_none()
        );
        assert!(!in_bad_method_set("/debug/pprof/goroutine"));
        assert!(!in_bad_method_set("/echo"), "the caller owns /echo");
    }

    /// `/debug/metrics` is registered without a method (`ipn/ipnlocal/c2n.go:60`) and writes the
    /// process-global `ts_metrics` registry in Go's Prometheus exposition format
    /// (`ipn/ipnlocal/c2n.go:265-272`, `util/clientmetric/clientmetric.go:296-306`).
    #[tokio::test]
    async fn debug_metrics_exports_prometheus_for_every_method() {
        let counter = ts_metrics::Metric::new_counter("c2n_debug_metrics_test_counter");
        let gauge = ts_metrics::Metric::new_gauge("c2n_debug_metrics_test_gauge");
        counter.add(7);
        gauge.set(-3);

        let config = crate::Config::default();
        let expected_preamble =
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n";

        for raw in [
            "GET /debug/metrics HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "POST /debug/metrics HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "HEAD /debug/metrics HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "PUT /debug/metrics HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "DELETE /debug/metrics HTTP/1.1\r\nHost: c2n\r\n\r\n",
            "GET /debug/metrics?ignored=1 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        ] {
            let req = ts_http_util::http1::parse_request(raw.as_bytes()).unwrap();
            let resp = super::super::build_c2n_response(&req, &config).await;
            let body = resp
                .strip_prefix(expected_preamble)
                .unwrap_or_else(|| panic!("unexpected headers for {raw:?}: {resp:?}"));
            let counter_block =
                "# TYPE c2n_debug_metrics_test_counter counter\nc2n_debug_metrics_test_counter 7\n";
            let gauge_block =
                "# TYPE c2n_debug_metrics_test_gauge gauge\nc2n_debug_metrics_test_gauge -3\n";
            let counter_pos = body
                .find(counter_block)
                .unwrap_or_else(|| panic!("missing counter in {body:?}"));
            let gauge_pos = body
                .find(gauge_block)
                .unwrap_or_else(|| panic!("missing gauge in {body:?}"));
            assert!(
                counter_pos < gauge_pos,
                "metrics must be sorted by name: {body:?}"
            );
        }

        // Subpaths under `/debug/metrics` are not registered and stay 400.
        let subpath_req = ts_http_util::http1::parse_request(
            b"GET /debug/metrics/extra HTTP/1.1\r\nHost: c2n\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            super::super::build_c2n_response(&subpath_req, &config).await,
            super::super::C2N_PATH_UNKNOWN
        );
    }

    /// `CertCache::cert_info` (LocalAPI `cert-status`) answers as Go's `certStatus` does for each
    /// case, in the JSON `json.Encoder` writes (`feature/acme/c2n.go:49-83`).
    #[cfg(feature = "acme")]
    #[test]
    fn cert_info_matches_go_cert_status() {
        use std::sync::Arc;

        use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};

        use crate::cert_cache::{CertBundle, CertCache, CertClock};

        #[derive(Debug)]
        struct FixedClock(std::sync::Mutex<DateTime<Utc>>);
        impl CertClock for FixedClock {
            fn now(&self) -> DateTime<Utc> {
                *self.0.lock().unwrap()
            }
        }

        let domain = "node.tail1.ts.net";
        let not_before = Utc.with_ymd_and_hms(2026, 2, 1, 12, 0, 0).unwrap();
        let not_after = not_before + TimeDelta::days(90);
        let clock = Arc::new(FixedClock(std::sync::Mutex::new(
            not_before + TimeDelta::days(1),
        )));
        let cache = CertCache::with_clock(clock.clone());

        // Never fetched: Go maps `ipn.ErrStateNotExist` to Missing with "no certificate".
        let missing = cache.cert_info(domain);
        assert!(missing.missing && !missing.valid && !missing.expired);
        assert_eq!(
            missing.to_go_json(),
            "{\"Error\":\"no certificate\",\"Missing\":true}\n"
        );

        // An invalid-looking domain is an error before the cache is read, quoted with `%q`.
        let invalid = cache.cert_info("nodots");
        assert_eq!(invalid.error, "invalid domain \"nodots\"");
        assert!(!invalid.missing && !invalid.valid);
        assert_eq!(
            invalid.to_go_json(),
            "{\"Error\":\"invalid domain \\\"nodots\\\"\"}\n"
        );

        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = epoch + std::time::Duration::from_secs(not_before.timestamp() as u64);
        params.not_after = epoch + std::time::Duration::from_secs(not_after.timestamp() as u64);
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert_chain_pem = params.self_signed(&key_pair).unwrap().pem();
        let key_pem = key_pair.serialize_pem();
        let certified = Arc::new(
            crate::cert::certified_key_from_pem(cert_chain_pem.as_bytes(), key_pem.as_bytes())
                .unwrap(),
        );
        cache
            .insert(
                domain,
                CertBundle {
                    certified,
                    cert_chain_pem,
                    key_pem,
                },
            )
            .unwrap();

        // Valid: the leaf's validity window, as RFC 3339 in UTC.
        let valid = cache.cert_info(domain);
        assert!(valid.valid && valid.error.is_empty());
        assert_eq!(valid.not_before, Some(not_before));
        assert_eq!(valid.not_after, Some(not_after));
        assert_eq!(
            valid.to_go_json(),
            "{\"Valid\":true,\"NotBefore\":\"2026-02-01T12:00:00Z\",\"NotAfter\":\"2026-05-02T12:00:00Z\"}\n"
        );

        // Past `notAfter`: Expired, with Go's error text.
        *clock.0.lock().unwrap() = not_after + TimeDelta::seconds(1);
        let expired = cache.cert_info(domain);
        assert!(expired.expired && !expired.valid);
        assert_eq!(
            expired.to_go_json(),
            "{\"Error\":\"cert expired\",\"Expired\":true}\n"
        );
    }

    #[cfg(feature = "acme")]
    #[test]
    fn tls_cert_status_reports_not_yet_valid_without_valid_or_expired() {
        use std::sync::Arc;

        use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};

        use crate::cert_cache::{CertBundle, CertCache, CertClock};

        #[derive(Debug)]
        struct FixedClock(DateTime<Utc>);
        impl CertClock for FixedClock {
            fn now(&self) -> DateTime<Utc> {
                self.0
            }
        }

        let domain = "node.tail1.ts.net";
        let not_before = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
        let not_after = not_before + TimeDelta::days(90);
        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = epoch + std::time::Duration::from_secs(not_before.timestamp() as u64);
        params.not_after = epoch + std::time::Duration::from_secs(not_after.timestamp() as u64);
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert_chain_pem = params.self_signed(&key_pair).unwrap().pem();
        let key_pem = key_pair.serialize_pem();
        let certified = Arc::new(
            crate::cert::certified_key_from_pem(cert_chain_pem.as_bytes(), key_pem.as_bytes())
                .unwrap(),
        );
        let bundle = CertBundle {
            certified,
            cert_chain_pem,
            key_pem,
        };

        // Clock is 1 hour before `not_before`.
        let cache = CertCache::with_clock(Arc::new(FixedClock(not_before - TimeDelta::hours(1))));
        cache.insert(domain, bundle).unwrap();

        let req = ts_http_util::http1::parse_request(
            format!("GET /tls-cert-status?domain={domain} HTTP/1.1\r\nHost: c2n\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let resp = tls_cert_status(&req, Some(&cache));
        assert!(
            resp.ends_with("\r\n\r\n{\"Error\":\"cert not yet valid\"}\n"),
            "{resp}"
        );
        assert!(!resp.contains("\"Valid\""));
        assert!(!resp.contains("\"Expired\""));
    }

    struct MockC2nState {
        prefs: serde_json::Value,
        netmap: Option<serde_json::Value>,
        health: Option<serde_json::Value>,
        last_logging: std::sync::Mutex<Option<(String, i64)>>,
    }

    impl crate::C2nState for MockC2nState {
        fn prefs_json(&self) -> serde_json::Value {
            self.prefs.clone()
        }

        fn netmap_json(&self) -> Option<serde_json::Value> {
            self.netmap.clone()
        }

        fn health_json(&self) -> Option<serde_json::Value> {
            self.health.clone()
        }

        fn set_component_debug_logging(&self, component: &str, secs: i64) -> Result<(), String> {
            *self.last_logging.lock().unwrap() = Some((component.to_owned(), secs));
            if component == "magicsock" {
                Ok(())
            } else {
                Err(format!(
                    "unknown component {}",
                    go_quote(component.as_bytes())
                ))
            }
        }
    }

    fn parse_http_json(resp: &str) -> (&str, serde_json::Value) {
        let (head, body) = resp.split_once("\r\n\r\n").expect("HTTP response has body");
        assert!(
            body.ends_with('\n'),
            "Go writeJSON ends with newline: {resp:?}"
        );
        assert!(
            head.contains("Content-Type: application/json"),
            "missing JSON content-type: {head:?}"
        );
        let status = head.lines().next().unwrap();
        let val: serde_json::Value = serde_json::from_str(body).expect("body is valid JSON");
        (status, val)
    }

    /// `/debug/prefs` answers any method with Go `ipn.Prefs` JSON and defensively strips private
    /// keys inside `Config` (`ipn/ipnlocal/c2n.go:257-263`, `ipn/ipnlocal/local.go:1486-1497`).
    #[tokio::test]
    async fn debug_prefs_redacts_private_keys_and_serves_any_method() {
        let state = std::sync::Arc::new(MockC2nState {
            prefs: serde_json::json!({
                "ControlURL": "https://controlplane.tailscale.com",
                "RouteAll": true,
                "CorpDNS": true,
                "Hostname": "node-a&b",
                "Config": {
                    "PrivateNodeKey": "privkey:secret-node-key",
                    "OldPrivateNodeKey": "privkey:secret-old-key",
                    "NetworkLockKey": "tlpriv:secret-lock-key",
                    "AttestationKey": "secret-attest-key",
                    "NodeID": "n1234",
                }
            }),
            netmap: None,
            health: None,
            last_logging: std::sync::Mutex::new(None),
        });
        let config = crate::Config {
            c2n_state: Some(state),
            ..Default::default()
        };

        for method in ["GET", "POST", "PUT"] {
            let raw = format!("{method} /debug/prefs HTTP/1.1\r\nHost: c2n\r\n\r\n");
            let req = ts_http_util::http1::parse_request(raw.as_bytes()).unwrap();
            let resp = super::super::build_c2n_response(&req, &config).await;
            // Go HTML-escapes `&` in JSON strings.
            assert!(resp.contains("node-a\\u0026b"), "{resp}");
            // Private keys must never appear on the wire.
            assert!(!resp.contains("secret-node-key"), "{resp}");
            assert!(!resp.contains("secret-old-key"), "{resp}");
            assert!(!resp.contains("secret-lock-key"), "{resp}");
            assert!(!resp.contains("secret-attest-key"), "{resp}");

            let (status, json) = parse_http_json(&resp);
            assert_eq!(status, "HTTP/1.1 200 OK");
            assert_eq!(json["ControlURL"], "https://controlplane.tailscale.com");
            assert_eq!(json["RouteAll"], true);
            assert_eq!(json["CorpDNS"], true);
            assert_eq!(json["Config"]["PrivateNodeKey"], "");
            assert_eq!(json["Config"]["OldPrivateNodeKey"], "");
            assert_eq!(json["Config"]["NetworkLockKey"], "");
            assert!(json["Config"].get("AttestationKey").is_none());
            assert_eq!(json["Config"]["NodeID"], "n1234");
        }
    }

    /// `/debug/health` returns Go `health.State` JSON (`{"Warnings":null}` or populated map), or
    /// `null\n` when `health_json()` is `None` (`ipn/ipnlocal/c2n.go:177-183`).
    #[tokio::test]
    async fn debug_health_matches_go_shape() {
        let healthy = std::sync::Arc::new(MockC2nState {
            prefs: serde_json::json!({}),
            netmap: None,
            health: Some(serde_json::json!({ "Warnings": null })),
            last_logging: std::sync::Mutex::new(None),
        });
        let cfg = crate::Config {
            c2n_state: Some(healthy),
            ..Default::default()
        };
        let req =
            ts_http_util::http1::parse_request(b"GET /debug/health HTTP/1.1\r\nHost: c2n\r\n\r\n")
                .unwrap();
        let resp = super::super::build_c2n_response(&req, &cfg).await;
        assert_eq!(
            resp,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{\"Warnings\":null}\n"
        );

        let nil_health = std::sync::Arc::new(MockC2nState {
            prefs: serde_json::json!({}),
            netmap: None,
            health: None,
            last_logging: std::sync::Mutex::new(None),
        });
        let cfg_nil = crate::Config {
            c2n_state: Some(nil_health),
            ..Default::default()
        };
        let resp_nil = super::super::build_c2n_response(&req, &cfg_nil).await;
        assert_eq!(
            resp_nil,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\nnull\n"
        );
    }

    /// `/debug/component-logging` parses query and form-urlencoded bodies with Go `FormValue`
    /// semantics, maps `secs=0`/missing to `-1` (`ipn/ipnlocal/c2n.go:274-293`), and answers `{}`
    /// on success or `{"Error":...}` on unknown component.
    #[tokio::test]
    async fn debug_component_logging_matches_go() {
        let state = std::sync::Arc::new(MockC2nState {
            prefs: serde_json::json!({}),
            netmap: None,
            health: None,
            last_logging: std::sync::Mutex::new(None),
        });
        let config = crate::Config {
            c2n_state: Some(std::sync::Arc::clone(&state) as std::sync::Arc<dyn crate::C2nState>),
            ..Default::default()
        };

        // Enable via query string.
        let req = ts_http_util::http1::parse_request(
            b"POST /debug/component-logging?component=magicsock&secs=60 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        )
        .unwrap();
        let resp = super::super::build_c2n_response(&req, &config).await;
        assert_eq!(
            resp,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{}\n"
        );
        assert_eq!(
            *state.last_logging.lock().unwrap(),
            Some(("magicsock".into(), 60))
        );

        // Missing or zero secs -> -1 (disable), read from form-urlencoded POST body first.
        let form_body = "component=magicsock&secs=0";
        let raw = format!(
            "POST /debug/component-logging?component=ignored&secs=99 HTTP/1.1\r\n\
             Host: c2n\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n{}",
            form_body.len(),
            form_body
        );
        let req = ts_http_util::http1::parse_request(raw.as_bytes()).unwrap();
        let resp = super::super::build_c2n_response(&req, &config).await;
        assert_eq!(
            resp,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{}\n"
        );
        assert_eq!(
            *state.last_logging.lock().unwrap(),
            Some(("magicsock".into(), -1))
        );

        // Unknown component -> 200 OK with {"Error":"unknown component \"bogus\""}.
        let req = ts_http_util::http1::parse_request(
            b"GET /debug/component-logging?component=bogus&secs=10 HTTP/1.1\r\nHost: c2n\r\n\r\n",
        )
        .unwrap();
        let resp = super::super::build_c2n_response(&req, &config).await;
        let (status, json) = parse_http_json(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(json["Error"], "unknown component \"bogus\"");
    }

    /// `/debug/netmap` supports `GET` and `POST`, refuses other methods with Go's
    /// `405 method not allowed`, applies `omitFields` (ignoring unknown fields), redacts
    /// `PrivateKey` and `log-upload-auth`, and validates/converts `candidate`
    /// (`ipn/ipnlocal/c2n.go:185-246`, `ipn/ipnlocal/c2n_test.go`).
    #[tokio::test]
    async fn debug_netmap_get_post_omit_candidate_and_redaction() {
        let state = std::sync::Arc::new(MockC2nState {
            prefs: serde_json::json!({}),
            netmap: Some(serde_json::json!({
                "Cached": false,
                "PrivateKey": "privkey:must-never-leak",
                "SelfNode": {
                    "ID": 100,
                    "Name": "myhost.tail.ts.net.",
                    "StableID": "n100",
                    "CapMap": {
                        "log-upload-auth": ["\"secret-bearer-token\""],
                        "funnel": []
                    }
                },
                "AllCaps": {
                    "log-upload-auth": {},
                    "funnel": {}
                },
                "NodeKey": "nodekey:0000000000000000000000000000000000000000000000000000000000000001",
                "MachineKey": "mkey:0000000000000000000000000000000000000000000000000000000000000002",
                "Peers": [{"ID": 101, "Name": "peer1"}],
                "Domain": "tail.ts.net"
            })),
            health: None,
            last_logging: std::sync::Mutex::new(None),
        });
        let config = crate::Config {
            c2n_state: Some(state),
            ..Default::default()
        };

        // 1. GET /debug/netmap -> 200 {"current":...}, no "candidate", secrets redacted.
        let req =
            ts_http_util::http1::parse_request(b"GET /debug/netmap HTTP/1.1\r\nHost: c2n\r\n\r\n")
                .unwrap();
        let resp = super::super::build_c2n_response(&req, &config).await;
        assert!(!resp.contains("must-never-leak"), "{resp}");
        assert!(!resp.contains("secret-bearer-token"), "{resp}");
        assert!(!resp.contains("log-upload-auth"), "{resp}");
        let (status, json) = parse_http_json(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(json.get("candidate").is_none());
        assert_eq!(json["current"]["SelfNode"]["ID"], 100);
        assert_eq!(json["current"]["Peers"][0]["ID"], 101);
        assert!(
            json["current"]["SelfNode"]["CapMap"]
                .get("funnel")
                .is_some()
        );

        // 2. PUT /debug/netmap -> 405 method not allowed (not "bad method").
        let req =
            ts_http_util::http1::parse_request(b"PUT /debug/netmap HTTP/1.1\r\nHost: c2n\r\n\r\n")
                .unwrap();
        let resp = super::super::build_c2n_response(&req, &config).await;
        assert_eq!(
            resp,
            go_http_error!("405 Method Not Allowed", "method not allowed")
        );

        // 3. POST /debug/netmap with omitFields (including an unknown field).
        let body = r#"{"omitFields":["Peers","Domain","ThisFieldDoesNotExist"]}"#;
        let raw = format!(
            "POST /debug/netmap HTTP/1.1\r\nHost: c2n\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let req = ts_http_util::http1::parse_request(raw.as_bytes()).unwrap();
        let resp = super::super::build_c2n_response(&req, &config).await;
        let (status, json) = parse_http_json(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(json["current"]["Peers"].is_null());
        assert_eq!(json["current"]["Domain"], "");
        assert_eq!(json["current"]["SelfNode"]["ID"], 100);

        // 4. POST /debug/netmap with invalid JSON -> 400.
        let bad = "{not json";
        let raw = format!(
            "POST /debug/netmap HTTP/1.1\r\nHost: c2n\r\nContent-Length: {}\r\n\r\n{}",
            bad.len(),
            bad
        );
        let req = ts_http_util::http1::parse_request(raw.as_bytes()).unwrap();
        let resp = super::super::build_c2n_response(&req, &config).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{resp}");
        assert!(resp.contains("failed to decode request body:"), "{resp}");

        // 5. POST /debug/netmap with a valid candidate MapResponse.
        let cand_body = r#"{"candidate":{"Domain":"cand.ts.net","CollectServices":true},"omitFields":["Peers"]}"#;
        let raw = format!(
            "POST /debug/netmap HTTP/1.1\r\nHost: c2n\r\nContent-Length: {}\r\n\r\n{}",
            cand_body.len(),
            cand_body
        );
        let req = ts_http_util::http1::parse_request(raw.as_bytes()).unwrap();
        let resp = super::super::build_c2n_response(&req, &config).await;
        let (status, json) = parse_http_json(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(json["candidate"]["Domain"], "cand.ts.net");
        assert_eq!(json["candidate"]["CollectServices"], true);
        assert!(json["candidate"]["Peers"].is_null());
    }

    #[tokio::test]
    async fn c2n_appconnector_routes_returns_domains_or_null_and_405_on_post() {
        struct AppCState(Option<alloc::collections::BTreeMap<String, Vec<core::net::IpAddr>>>);
        impl crate::C2nState for AppCState {
            fn prefs_json(&self) -> serde_json::Value {
                serde_json::json!({})
            }
            fn netmap_json(&self) -> Option<serde_json::Value> {
                None
            }
            fn health_json(&self) -> Option<serde_json::Value> {
                None
            }
            fn set_component_debug_logging(&self, _: &str, _: i64) -> Result<(), String> {
                Ok(())
            }
            fn app_connector_domain_routes(
                &self,
            ) -> Option<alloc::collections::BTreeMap<String, Vec<core::net::IpAddr>>> {
                self.0.clone()
            }
        }

        // No c2n_state at all -> 200 {"Domains":null} (Go appconnectors.go:31-37).
        let get_req = ts_http_util::http1::parse_request(
            b"GET /appconnector/routes HTTP/1.1\r\nHost: c2n\r\n\r\n",
        )
        .unwrap();
        let resp = super::super::build_c2n_response(&get_req, &crate::Config::default()).await;
        let (status, json) = parse_http_json(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(json["Domains"].is_null());

        // Inactive app connector -> {"Domains":null}.
        let cfg_none = crate::Config {
            c2n_state: Some(std::sync::Arc::new(AppCState(None))),
            ..Default::default()
        };
        let resp = super::super::build_c2n_response(&get_req, &cfg_none).await;
        let (status, json) = parse_http_json(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(json["Domains"].is_null());

        // Active app connector -> {"Domains":{"empty.example":null,"example.com":["192.0.2.10"]}}.
        let mut domains = alloc::collections::BTreeMap::new();
        domains.insert("empty.example".to_owned(), Vec::new());
        domains.insert(
            "example.com".to_owned(),
            vec!["192.0.2.10".parse::<core::net::IpAddr>().unwrap()],
        );
        let cfg_active = crate::Config {
            c2n_state: Some(std::sync::Arc::new(AppCState(Some(domains)))),
            ..Default::default()
        };
        let resp = super::super::build_c2n_response(&get_req, &cfg_active).await;
        let (status, json) = parse_http_json(&resp);
        assert_eq!(status, "HTTP/1.1 200 OK");
        assert!(
            json["Domains"]["empty.example"].is_null(),
            "domain with no learned addresses must serialize as null (Go map[string][]netip.Addr)"
        );
        assert_eq!(
            json["Domains"]["example.com"],
            serde_json::json!(["192.0.2.10"])
        );

        // Non-GET -> 405 Method Not Allowed.
        let post_req = ts_http_util::http1::parse_request(
            b"POST /appconnector/routes HTTP/1.1\r\nHost: c2n\r\n\r\n",
        )
        .unwrap();
        let resp = super::super::build_c2n_response(&post_req, &cfg_active).await;
        assert!(
            resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{resp}"
        );
    }
}

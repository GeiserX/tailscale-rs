//! C2N debug handlers backed by [`crate::C2nState`]: `/debug/prefs`,
//! `/debug/component-logging`, `/debug/netmap`, and `/debug/health`
//! (Go `ipn/ipnlocal/c2n.go:59,61,63-64`).

use alloc::string::String;
use alloc::vec::Vec;

use ts_http_util::{Method, Request};

use super::{form_value_opt, go_json_response};

/// Go `handleC2NDebugNetMap` method refusal (`ipn/ipnlocal/c2n.go:191-194`).
const METHOD_NOT_ALLOWED: &str = go_http_error!("405 Method Not Allowed", "method not allowed");

/// Format a dynamic Go `http.Error(w, message, status)` response (`net/http/server.go`).
fn go_http_error_dynamic(status: &str, message: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n\
         X-Content-Type-Options: nosniff\r\n\r\n{message}\n"
    )
}

/// `/debug/prefs` (any method): Go `handleC2NDebugPrefs` (`ipn/ipnlocal/c2n.go:257-263`).
///
/// Calls [`C2nState::prefs_json`](crate::C2nState::prefs_json) and defensively strips private
/// key fields inside `Config` (`ipn/ipnlocal/local.go:1486-1497` `stripKeysFromPrefs`) before
/// writing the JSON response.
pub(super) fn debug_prefs(state: &dyn crate::C2nState) -> String {
    let mut prefs = state.prefs_json();
    redact_prefs_keys(&mut prefs);
    go_json_response(&prefs)
}

/// Defensively zero/remove private key fields from an `ipn.Prefs` JSON object, matching Go's
/// `stripKeysFromPrefs` (`ipn/ipnlocal/local.go:1486-1497`):
/// `PrivateNodeKey`, `OldPrivateNodeKey`, `NetworkLockKey` become `""` (zero key text), and
/// `AttestationKey` is removed (`omitzero`).
fn redact_prefs_keys(prefs: &mut serde_json::Value) {
    let Some(persist) = prefs.get_mut("Config").and_then(|v| v.as_object_mut()) else {
        return;
    };
    for key in ["PrivateNodeKey", "OldPrivateNodeKey", "NetworkLockKey"] {
        if persist.contains_key(key) {
            persist.insert(key.into(), serde_json::Value::String(String::new()));
        }
    }
    persist.remove("AttestationKey");
}

/// `/debug/health` (any method): Go `handleC2NDebugHealth` (`ipn/ipnlocal/c2n.go:177-183`).
///
/// Writes `health.State` (`{"Warnings":null}` or `{"Warnings":{...}}`), or `null` when no health
/// tracker is attached.
pub(super) fn debug_health(state: &dyn crate::C2nState) -> String {
    let health = state.health_json().unwrap_or(serde_json::Value::Null);
    go_json_response(&health)
}

/// `/debug/component-logging` (any method): Go `handleC2NDebugComponentLogging`
/// (`ipn/ipnlocal/c2n.go:274-293`).
///
/// Reads `component` and `secs` with Go `Request.FormValue` semantics (form-urlencoded body first
/// on `POST`/`PUT`/`PATCH`, then query string). Applies Go's `if secs == 0 { secs -= 1 }` rule
/// (`c2n.go:281-283`) and writes `{"Error":"..."}` (with `Error` omitted on success).
pub(super) fn debug_component_logging(
    request: &Request<String>,
    state: &dyn crate::C2nState,
) -> String {
    let component_bytes = request_form_value(request, "component");
    let secs_bytes = request_form_value(request, "secs");

    let component = String::from_utf8_lossy(&component_bytes);
    // Go `strconv.Atoi` returns 0 on empty or non-integer input (`c2n.go:280`).
    let mut secs: i64 = core::str::from_utf8(&secs_bytes)
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    if secs == 0 {
        secs -= 1;
    }

    #[derive(serde::Serialize)]
    struct ComponentLoggingResponse {
        #[serde(rename = "Error", skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    }

    let res = match state.set_component_debug_logging(&component, secs) {
        Ok(()) => ComponentLoggingResponse { error: None },
        Err(err) => ComponentLoggingResponse { error: Some(err) },
    };
    go_json_response(&res)
}

/// Go `Request.FormValue(key)` (`net/http/request.go`): for `POST`, `PUT`, or `PATCH` with
/// `Content-Type: application/x-www-form-urlencoded`, check the body first, then fall back to the
/// URL query string.
fn request_form_value(request: &Request<String>, key: &str) -> Vec<u8> {
    let method = request.method();
    let has_form_body = matches!(method, &Method::POST | &Method::PUT | &Method::PATCH)
        && request
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                let media_type = ct.split(';').next().unwrap_or("").trim();
                media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });

    if has_form_body && let Some(val) = form_value_opt(request.body(), key) {
        return val;
    }
    form_value_opt(request.uri().query().unwrap_or(""), key).unwrap_or_default()
}

/// Request body for `POST /debug/netmap` (Go `tailcfg.C2NDebugNetmapRequest`,
/// `tailcfg/c2ntypes.go:126-134`).
#[derive(serde::Deserialize)]
struct DebugNetmapRequest {
    #[serde(default)]
    candidate: Option<serde_json::Value>,
    #[serde(default, rename = "omitFields")]
    omit_fields: Vec<String>,
}

/// Response body for `/debug/netmap` (Go `tailcfg.C2NDebugNetmapResponse`,
/// `tailcfg/c2ntypes.go:142-148`).
#[derive(serde::Serialize)]
struct DebugNetmapResponse {
    current: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate: Option<serde_json::Value>,
}

/// `/debug/netmap` (registered for any method; handler accepts only `GET` and `POST`):
/// Go `handleC2NDebugNetMap` (`ipn/ipnlocal/c2n.go:185-246`).
pub(super) fn debug_netmap(request: &Request<String>, state: &dyn crate::C2nState) -> String {
    let method = request.method();
    if *method != Method::GET && *method != Method::POST {
        return METHOD_NOT_ALLOWED.into();
    }

    tracing::debug!(method = %method, "c2n: /debug/netmap received");

    let mut omit_fields = Vec::new();
    let mut candidate_out = None;

    if *method == Method::POST {
        let req: DebugNetmapRequest = match serde_json::from_str(request.body()) {
            Ok(req) => req,
            Err(err) => {
                return go_http_error_dynamic(
                    "400 Bad Request",
                    &format!("failed to decode request body: {err}"),
                );
            }
        };
        omit_fields = req.omit_fields;

        if let Some(cand_val) = req.candidate.filter(|v| !v.is_null()) {
            match candidate_netmap_from_value(&cand_val) {
                Ok(mut cand_nm) => {
                    redact_and_omit_netmap(&mut cand_nm, &omit_fields);
                    candidate_out = Some(cand_nm);
                }
                Err(err) => {
                    return go_http_error_dynamic(
                        "400 Bad Request",
                        &format!("failed to convert candidate MapResponse: {err}"),
                    );
                }
            }
        }
    }

    let mut current = state.netmap_json().unwrap_or_else(empty_netmap_json);
    redact_and_omit_netmap(&mut current, &omit_fields);

    let resp = DebugNetmapResponse {
        current,
        candidate: candidate_out,
    };
    go_json_response(&resp)
}

/// Zero-valued Go `netmap.NetworkMap` JSON (`types/netmap/netmap.go:30-81`).
fn empty_netmap_json() -> serde_json::Value {
    serde_json::json!({
        "Cached": false,
        "SelfNode": null,
        "AllCaps": null,
        "NodeKey": "",
        "MachineKey": "",
        "Peers": null,
        "DNS": zero_dns_config_json(),
        "PacketFilter": null,
        "PacketFilterRules": null,
        "SSHPolicy": null,
        "CollectServices": false,
        "DERPMap": null,
        "DisplayMessages": null,
        "TKAEnabled": false,
        "TKAHead": "",
        "Domain": "",
        "DomainAuditLogID": "",
        "UserProfiles": null,
    })
}

/// Zero-valued Go `tailcfg.DNSConfig` JSON.
fn zero_dns_config_json() -> serde_json::Value {
    serde_json::json!({
        "Resolvers": null,
        "Routes": null,
        "FallbackResolvers": null,
        "Domains": null,
        "Nameservers": null,
        "Proxied": false,
    })
}

/// Convert a candidate `tailcfg.MapResponse` JSON value into a sanitized Go `netmap.NetworkMap`
/// JSON object (Go `controlclient.NetmapFromMapResponseForDebug`, `ipn/ipnlocal/c2n.go:224`).
fn candidate_netmap_from_value(
    val: &serde_json::Value,
) -> Result<serde_json::Value, serde_json::Error> {
    // Validate against the wire `MapResponse` schema first so malformed candidates fail with 400.
    let raw = serde_json::to_string(val)?;
    let parsed: ts_control_serde::MapResponse<'_> = serde_json::from_str(&raw)?;

    let mut nm = empty_netmap_json();
    let Some(obj) = nm.as_object_mut() else {
        return Ok(nm);
    };

    if let Some(map_obj) = val.as_object() {
        if let Some(node) = map_obj.get("Node").filter(|v| !v.is_null()) {
            if let Some(key) = node.get("Key").and_then(|v| v.as_str()) {
                obj.insert("NodeKey".into(), serde_json::Value::String(key.into()));
            }
            if let Some(mkey) = node.get("Machine").and_then(|v| v.as_str()) {
                obj.insert("MachineKey".into(), serde_json::Value::String(mkey.into()));
            }
            obj.insert("SelfNode".into(), node.clone());
        }
        if let Some(peers) = map_obj.get("Peers").filter(|v| !v.is_null()) {
            obj.insert("Peers".into(), peers.clone());
        }
        if let Some(dns) = map_obj.get("DNSConfig").filter(|v| !v.is_null()) {
            obj.insert("DNS".into(), dns.clone());
        }
        if let Some(derp) = map_obj.get("DERPMap").filter(|v| !v.is_null()) {
            obj.insert("DERPMap".into(), derp.clone());
        }
        if let Some(ssh) = map_obj.get("SSHPolicy").filter(|v| !v.is_null()) {
            obj.insert("SSHPolicy".into(), ssh.clone());
        }
        if let Some(pf) = map_obj.get("PacketFilter").filter(|v| !v.is_null()) {
            obj.insert("PacketFilterRules".into(), pf.clone());
        }
        if let Some(profiles) = map_obj.get("UserProfiles").and_then(|v| v.as_array()) {
            let mut by_id = serde_json::Map::new();
            for p in profiles {
                if let Some(id) = p.get("ID").and_then(|v| v.as_i64()) {
                    by_id.insert(id.to_string(), p.clone());
                }
            }
            if !by_id.is_empty() {
                obj.insert("UserProfiles".into(), serde_json::Value::Object(by_id));
            }
        }
        if let Some(tka) = map_obj.get("TKAInfo").and_then(|v| v.as_object()) {
            let head = tka.get("Head").and_then(|v| v.as_str()).unwrap_or("");
            let disabled = tka
                .get("Disabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            obj.insert(
                "TKAEnabled".into(),
                serde_json::Value::Bool(!head.is_empty() && !disabled),
            );
            obj.insert("TKAHead".into(), serde_json::Value::String(head.into()));
        }
    }

    if !parsed.domain.is_empty() {
        obj.insert(
            "Domain".into(),
            serde_json::Value::String(parsed.domain.into_owned()),
        );
    }
    if let Some(collect) = parsed.collect_services {
        obj.insert("CollectServices".into(), serde_json::Value::Bool(collect));
    }

    Ok(nm)
}

/// Redact any private key or `log-upload-auth` bearer token from a `netmap.NetworkMap` JSON
/// object, then zero out every known field named in `omit_fields` (Go `redactAndMarshal`,
/// `ipn/ipnlocal/c2n.go:198-210`; `stripLogUploadAuth`, `ipn/ipnlocal/logauth.go`).
fn redact_and_omit_netmap(nm: &mut serde_json::Value, omit_fields: &[String]) {
    let Some(obj) = nm.as_object_mut() else {
        return;
    };

    // Defensive redaction: never expose a PrivateKey field or log-upload-auth bearer token.
    obj.remove("PrivateKey");
    if let Some(self_node) = obj.get_mut("SelfNode").and_then(|v| v.as_object_mut()) {
        if let Some(cap_map) = self_node.get_mut("CapMap").and_then(|v| v.as_object_mut()) {
            cap_map.remove(crate::NODE_ATTR_LOG_UPLOAD_AUTH);
        }
        if let Some(caps) = self_node
            .get_mut("Capabilities")
            .and_then(|v| v.as_array_mut())
        {
            caps.retain(|v| v.as_str() != Some(crate::NODE_ATTR_LOG_UPLOAD_AUTH));
        }
    }
    if let Some(all_caps) = obj.get_mut("AllCaps").and_then(|v| v.as_object_mut()) {
        all_caps.remove(crate::NODE_ATTR_LOG_UPLOAD_AUTH);
    }

    // Apply `omitFields` by setting each known Go `netmap.NetworkMap` struct field to its Go
    // zero value (`ipn/ipnlocal/c2n.go:201-208`). Unknown fields are logged and ignored.
    for field in omit_fields {
        match field.as_str() {
            "Cached" | "CollectServices" | "TKAEnabled" => {
                obj.insert(field.clone(), serde_json::Value::Bool(false));
            }
            "NodeKey" | "MachineKey" | "TKAHead" | "Domain" | "DomainAuditLogID" => {
                obj.insert(field.clone(), serde_json::Value::String(String::new()));
            }
            "SelfNode" | "AllCaps" | "Peers" | "PacketFilter" | "PacketFilterRules"
            | "SSHPolicy" | "DERPMap" | "DisplayMessages" | "UserProfiles" => {
                obj.insert(field.clone(), serde_json::Value::Null);
            }
            "DNS" => {
                obj.insert(field.clone(), zero_dns_config_json());
            }
            _ => {
                tracing::debug!(
                    field = %field,
                    "c2n: /debug/netmap: unknown field in omitFields"
                );
            }
        }
    }
}

//! Wire types for web client browser-session authentication over Noise.
//!
//! Mirrors Go `tailcfg.WebClientAuthResponse` (`tailcfg/tailcfg.go:2977-2990`), returned by
//! control's `POST /machine/webclient/init/{src}/to/{dst}` and
//! `POST /machine/webclient/wait/{src}/to/{dst}/{id}` Noise endpoints
//! (`ipn/ipnlocal/web_client.go:155-207`, `client/web/auth.go`).

use alloc::string::String;
use core::fmt;

use serde::{Deserialize, Serialize};

/// Control's response to a `/machine/webclient/init` or `/machine/webclient/wait` Noise request
/// (Go `tailcfg.WebClientAuthResponse`, `tailcfg/tailcfg.go:2977-2990`).
///
/// `Debug` redacts [`id`](Self::id) and [`url`](Self::url) so neither the session auth token nor
/// the auth URL can leak into logs or panics.
#[serde_with::apply(
    _ => #[serde(default, deserialize_with = "crate::util::null_to_default")],
)]
#[derive(Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct WebClientAuthResponse {
    /// Unique identifier for the session auth request, passed to `/machine/webclient/wait` to wait
    /// until the user completes authentication.
    #[serde(rename = "ID", skip_serializing_if = "String::is_empty")]
    pub id: String,

    /// Link for the user to visit to authenticate the session. Empty when no action is needed.
    #[serde(rename = "URL", skip_serializing_if = "String::is_empty")]
    pub url: String,

    /// True when the session authentication has been completed.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub complete: bool,
}

impl fmt::Debug for WebClientAuthResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebClientAuthResponse")
            .field("id", &if self.id.is_empty() { "" } else { "<redacted>" })
            .field(
                "url",
                &if self.url.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("complete", &self.complete)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn web_client_auth_response_deserializes_init_and_wait() {
        let init: WebClientAuthResponse = serde_json::from_str(
            r#"{"ID":"auth-tok-123","URL":"https://login.tailscale.com/a/secret"}"#,
        )
        .unwrap();
        assert_eq!(init.id, "auth-tok-123");
        assert_eq!(init.url, "https://login.tailscale.com/a/secret");
        assert!(!init.complete);

        let done: WebClientAuthResponse =
            serde_json::from_str(r#"{"ID":"auth-tok-123","Complete":true}"#).unwrap();
        assert_eq!(done.id, "auth-tok-123");
        assert!(done.url.is_empty());
        assert!(done.complete);
    }

    #[test]
    fn web_client_auth_response_debug_redacts_id_and_url() {
        let resp = WebClientAuthResponse {
            id: "secret-auth-id".into(),
            url: "https://login.tailscale.com/a/secret-token".into(),
            complete: false,
        };
        let debug = format!("{resp:?}");
        assert!(!debug.contains("secret-auth-id"), "id leaked: {debug}");
        assert!(!debug.contains("secret-token"), "url leaked: {debug}");
        assert!(
            !debug.contains("login.tailscale.com"),
            "url leaked: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }
}

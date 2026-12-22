//! The Tailscale version control offers this node (Go `tailcfg.ClientVersion`).

use alloc::string::{String, ToString};

use serde::{Deserialize, Serialize};

/// What control says about the newest Tailscale version for this node's platform and package type
/// (Go `tailcfg.ClientVersion`, `tailcfg/tailcfg.go:2324-2355`).
///
/// It serializes to Go's JSON: Go's field names, and no field at its zero value. A field control
/// did not send is `false` or empty, as in Go. The strings are control's own text: check
/// [`notify_url`](Self::notify_url) before you open it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
#[non_exhaustive]
pub struct ClientVersion {
    /// This node runs the newest version.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub running_latest: bool,
    /// The newest version, such as `1.106.0`. Can be empty when
    /// [`running_latest`](Self::running_latest) is set.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub latest_version: String,
    /// This node misses an important security update.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub urgent_security_update: bool,
    /// The client should tell its user about the new version, once for each version however often
    /// control repeats it.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub notify: bool,
    /// The page to open when the user clicks that notification.
    #[serde(rename = "NotifyURL", skip_serializing_if = "String::is_empty")]
    pub notify_url: String,
    /// The text of that notification.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub notify_text: String,
}

impl From<&ts_control_serde::ClientVersion<'_>> for ClientVersion {
    fn from(v: &ts_control_serde::ClientVersion<'_>) -> Self {
        Self {
            running_latest: v.running_latest,
            latest_version: v.latest_version.to_string(),
            urgent_security_update: v.urgent_security_update,
            notify: v.notify,
            notify_url: v.notify_url.as_deref().unwrap_or_default().into(),
            notify_text: v.notify_text.as_deref().unwrap_or_default().into(),
        }
    }
}

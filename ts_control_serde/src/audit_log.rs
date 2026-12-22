//! Wire types for client audit log reporting (`POST /machine/audit-log`).
//!
//! Mirrors Go `tailcfg.ClientAuditAction` and `tailcfg.AuditLogRequest`
//! (`tailcfg/tailcfg.go:3348-3376`).

use alloc::string::String;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_capabilityversion::CapabilityVersion;
use ts_keys::NodePublicKey;

/// The `DISCONNECT_NODE` action string (Go `tailcfg.AuditNodeDisconnect`,
/// `tailcfg/tailcfg.go:3355`).
pub const AUDIT_NODE_DISCONNECT: &str = "DISCONNECT_NODE";

/// An auditable action reported by a client to the control plane (Go `tailcfg.ClientAuditAction`,
/// `tailcfg/tailcfg.go:3351`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClientAuditAction(pub String);

impl ClientAuditAction {
    /// Action sent when a node disconnects under an always-on policy override
    /// (Go `tailcfg.AuditNodeDisconnect`).
    pub fn node_disconnect() -> Self {
        Self(String::from(AUDIT_NODE_DISCONNECT))
    }

    /// Borrow the action string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the action string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for ClientAuditAction {
    fn from(s: &str) -> Self {
        Self(String::from(s))
    }
}

impl From<String> for ClientAuditAction {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl core::fmt::Display for ClientAuditAction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Request body for `POST /machine/audit-log` over Noise (Go `tailcfg.AuditLogRequest`,
/// `tailcfg/tailcfg.go:3364-3376`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuditLogRequest {
    /// Client capability version (serializes as `Version`).
    pub version: CapabilityVersion,
    /// This node's public key (serializes as `NodeKey` → `nodekey:`+hex).
    pub node_key: NodePublicKey,
    /// Action being reported (Go `ClientAuditAction`).
    #[serde(default, skip_serializing_if = "ClientAuditAction::is_empty")]
    pub action: ClientAuditAction,
    /// Opaque action-specific details (for `DISCONNECT_NODE`, includes the reason).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub details: String,
    /// Time when the audit event was generated on the node; omitted when `None` (Go `omitzero`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn audit_log_request_serializes_as_go_tailcfg() {
        let req = AuditLogRequest {
            version: CapabilityVersion::CURRENT,
            node_key: NodePublicKey::from([5u8; 32]),
            action: ClientAuditAction::node_disconnect(),
            details: "\"work\" is being disconnected by \"alice\": maintenance".to_string(),
            timestamp: None,
        };
        let json = serde_json::to_value(&req).unwrap();
        assert!(json.get("Version").is_some());
        assert_eq!(json["Action"], "DISCONNECT_NODE");
        assert_eq!(
            json["Details"],
            "\"work\" is being disconnected by \"alice\": maintenance"
        );
        assert!(json.get("Timestamp").is_none());
        let nk = json["NodeKey"].as_str().unwrap();
        assert!(nk.starts_with("nodekey:"));

        let roundtrip: AuditLogRequest = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip, req);
    }

    #[test]
    fn audit_log_request_includes_timestamp_when_set() {
        let ts = DateTime::parse_from_rfc3339("2026-12-22T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let req = AuditLogRequest {
            version: CapabilityVersion::CURRENT,
            node_key: NodePublicKey::from([1u8; 32]),
            action: ClientAuditAction::node_disconnect(),
            details: "reason".to_string(),
            timestamp: Some(ts),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["Timestamp"], "2026-12-22T10:00:00Z");
    }
}

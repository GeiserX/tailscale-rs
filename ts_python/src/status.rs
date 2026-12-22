//! Python marshaling for `status()`, `whois()`, and netmap snapshots.
//!
//! Mirrors `node_info.rs`: each returned struct derives [`IntoPyObject`] and exposes plain,
//! Python-friendly fields (`IpAddr`/`SocketAddr` become strings, `online` becomes `None`/`bool`,
//! routes become a list of CIDR strings, capabilities become a list of `(str, list[str])` tuples).

use pyo3::IntoPyObject;

use crate::node_info::NodeInfo;

/// A single node entry in a [`Status`] snapshot (mirrors `tailscale::StatusNode`).
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, IntoPyObject)]
pub struct StatusNode {
    /// The node's stable id (stable across re-registration).
    pub stable_id: String,
    /// Display name: fqdn if a tailnet component is known, else the bare hostname.
    pub display_name: String,
    /// The node's tailnet IPv4 address, as a string.
    pub ipv4: String,
    /// The node's tailnet IPv6 address, as a string.
    pub ipv6: String,
    /// Whether the node is online, if known (`ipnstate.PeerStatus.Online`). Tri-state: `Some(true)`
    /// online, `Some(false)` offline, `None` unknown (control sent no status). Reflects control's
    /// liveness state; `None` is never fabricated to `false`.
    pub online: Option<bool>,
    /// The routes this node accepts traffic for, as a list of CIDR strings.
    pub allowed_routes: Vec<String>,
    /// Whether this node advertises a default route, making it eligible as an exit node.
    pub is_exit_node: bool,
}

impl From<&tailscale::StatusNode> for StatusNode {
    fn from(value: &tailscale::StatusNode) -> Self {
        Self {
            stable_id: value.stable_id.0.clone(),
            display_name: value.display_name.clone(),
            ipv4: value.ipv4.to_string(),
            ipv6: value.ipv6.to_string(),
            online: value.online,
            allowed_routes: value.allowed_routes.iter().map(|r| r.to_string()).collect(),
            is_exit_node: value.is_exit_node,
        }
    }
}

/// A snapshot of the local netmap: this node plus every known peer (mirrors `tailscale::Status`).
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, IntoPyObject)]
pub struct Status {
    /// This node, if a netmap has been received from control yet.
    pub self_node: Option<StatusNode>,
    /// Every peer currently known in the netmap.
    pub peers: Vec<StatusNode>,
    /// The tailnet's MagicDNS suffix (e.g. `"tail0123.ts.net"`), or `None` before the first netmap.
    pub magic_dns_suffix: Option<String>,
    /// The tailnet this node is in (mirrors `tailscale::TailnetStatus`), or `None` before the
    /// first netmap.
    pub current_tailnet: Option<TailnetStatus>,
}

/// The tailnet this node is in (mirrors `tailscale::TailnetStatus`, Go `ipnstate.TailnetStatus`).
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, PartialEq, Eq, IntoPyObject)]
pub struct TailnetStatus {
    /// The tailnet's stable id (Go `TailnetStatus.StableID`), or `None` when control sent none.
    pub stable_id: Option<String>,
}

impl From<&tailscale::TailnetStatus> for TailnetStatus {
    fn from(value: &tailscale::TailnetStatus) -> Self {
        Self {
            stable_id: value.stable_id.as_ref().map(|id| id.0.clone()),
        }
    }
}

impl From<&tailscale::Status> for Status {
    fn from(value: &tailscale::Status) -> Self {
        Self {
            self_node: value.self_node.as_ref().map(StatusNode::from),
            peers: value.peers.iter().map(StatusNode::from).collect(),
            magic_dns_suffix: value.magic_dns_suffix.clone(),
            current_tailnet: value.current_tailnet.as_ref().map(TailnetStatus::from),
        }
    }
}

/// The result of a `whois()` lookup (mirrors `tailscale::WhoIs`).
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, IntoPyObject)]
pub struct WhoIs {
    /// The node that owns the queried source IP.
    pub node: NodeInfo,
    /// The login/email of the user that owns the node, if control sent a profile for it.
    pub user: Option<String>,
    /// The groups control reported for the owning user (SCIM groups such as
    /// `engineering@example.com`, or policy-document names such as `group:eng`). Empty when
    /// control reported none — which is not a proof of non-membership, so fail closed on it.
    pub groups: Vec<String>,
    /// The node's capability map, as a list of `(capability, args)` tuples.
    pub capabilities: Vec<(String, Vec<String>)>,
}

impl From<&tailscale::WhoIs> for WhoIs {
    fn from(value: &tailscale::WhoIs) -> Self {
        Self {
            node: NodeInfo::from(&value.node),
            user: value.user(),
            groups: value.user_groups().to_vec(),
            capabilities: value.capabilities.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(current_tailnet: Option<tailscale::TailnetStatus>) -> tailscale::Status {
        tailscale::Status {
            self_node: None,
            peers: vec![],
            active_exit_node: None,
            magic_dns_suffix: None,
            current_tailnet,
            health: vec![],
            ..Default::default()
        }
    }

    /// `status()["current_tailnet"]["stable_id"]` mirrors `tailscale::Status::current_tailnet`
    /// (Go `CurrentTailnet.StableID`): the id, `None` when control sent none, and no
    /// `current_tailnet` before the first netmap.
    #[test]
    fn status_mirrors_the_current_tailnet_stable_id() {
        let populated = Status::from(&status(Some(tailscale::TailnetStatus {
            stable_id: Some(tailscale::StableTailnetId("tailnet-abcd".to_string())),
            ..Default::default()
        })));
        assert_eq!(
            populated.current_tailnet,
            Some(TailnetStatus {
                stable_id: Some("tailnet-abcd".to_string())
            })
        );

        let missing = Status::from(&status(Some(tailscale::TailnetStatus::default())));
        assert_eq!(
            missing.current_tailnet,
            Some(TailnetStatus { stable_id: None })
        );

        assert_eq!(Status::from(&status(None)).current_tailnet, None);
    }
}

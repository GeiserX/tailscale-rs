//! Go's `ipnstate.Status` JSON (`ipn/ipnstate/ipnstate.go:31-89`, `:233-345`), the body of LocalAPI
//! `/status`, so a Go client can read it.
//!
//! The structs here have Go's field names, order and `omitempty` rules. What this node does not
//! know is left at Go's zero value: last-write times, endpoint candidates, profile pictures and
//! the magicsock flag. Capabilities have their names and never their values.

use std::collections::BTreeMap;

use chrono::{DateTime, SubsecRound, Utc};
use serde::Serialize;

use crate::{ClientVersion, Location, SessionProtocol, Status, StatusNode};

/// Go adds this first entry to `Self.Capabilities` (`ipn/ipnlocal/local.go:1630`).
const DEPRECATED_CAPS: &str = "HTTPS://TAILSCALE.COM/s/DEPRECATED-NODE-CAPS#see-https://github.com/tailscale/tailscale/issues/11508";

/// The text of a zero `key.NodePublic`.
const ZERO_NODE_KEY: &str =
    "nodekey:0000000000000000000000000000000000000000000000000000000000000000";

/// Go's zero `time.Time` is the start of year 1, not of 1970.
fn go_time(at: Option<DateTime<Utc>>) -> DateTime<Utc> {
    at.unwrap_or_else(|| {
        chrono::NaiveDate::from_ymd_opt(1, 1, 1)
            .unwrap_or_default()
            .and_time(chrono::NaiveTime::MIN)
            .and_utc()
    })
}

/// Go encodes a slice nobody appended to as `null`, not `[]`.
fn nil_if_empty<T>(list: Vec<T>) -> Option<Vec<T>> {
    (!list.is_empty()).then_some(list)
}

fn strings<T: ToString>(list: &[T]) -> Vec<String> {
    list.iter().map(T::to_string).collect()
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GoStatus<'a> {
    version: &'a str,
    #[serde(rename = "TUN")]
    tun: bool,
    backend_state: &'a str,
    #[serde(skip_serializing_if = "is_zero")]
    have_node_key: bool,
    #[serde(rename = "AuthURL")]
    auth_url: &'a str,
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Option<Vec<String>>,
    #[serde(rename = "Self")]
    self_node: GoPeer<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_node_status: Option<GoExitNode<'a>>,
    health: &'a [String],
    #[serde(rename = "MagicDNSSuffix")]
    magic_dns_suffix: &'a str,
    current_tailnet: Option<GoTailnet<'a>>,
    cert_domains: Option<Vec<String>>,
    extra_records: Option<Vec<GoDnsRecord<'a>>>,
    peer: Option<BTreeMap<String, GoPeer<'a>>>,
    user: Option<BTreeMap<i64, GoUser<'a>>>,
    client_version: Option<&'a ClientVersion>,
}

/// Go's `tailcfg.DNSRecord` (`tailcfg/tailcfg.go:1882-1897`).
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GoDnsRecord<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    r#type: &'a str,
    value: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GoExitNode<'a> {
    #[serde(rename = "ID")]
    id: &'a str,
    online: bool,
    /// Prefixes, where `PeerStatus.TailscaleIPs` has addresses.
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GoTailnet<'a> {
    name: &'a str,
    #[serde(rename = "StableID")]
    stable_id: &'a str,
    #[serde(rename = "MagicDNSSuffix")]
    magic_dns_suffix: &'a str,
    #[serde(rename = "MagicDNSEnabled")]
    magic_dns_enabled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GoUser<'a> {
    #[serde(rename = "ID")]
    id: i64,
    login_name: &'a str,
    display_name: &'a str,
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "str::is_empty")]
    profile_pic_url: &'a str,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    groups: &'a [String],
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GoPeer<'a> {
    #[serde(rename = "ID")]
    id: &'a str,
    #[serde(rename = "NodeID")]
    node_id: i64,
    public_key: String,
    host_name: &'a str,
    #[serde(rename = "DNSName")]
    dns_name: String,
    #[serde(rename = "OS")]
    os: &'a str,
    #[serde(rename = "UserID")]
    user_id: i64,
    #[serde(rename = "AltSharerUserID", skip_serializing_if = "is_zero")]
    alt_sharer_user_id: i64,
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Option<Vec<String>>,
    #[serde(rename = "AllowedIPs", skip_serializing_if = "Vec::is_empty")]
    allowed_ips: Vec<String>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    tags: &'a [String],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    primary_routes: Vec<String>,
    addrs: Option<()>,
    cur_addr: String,
    relay: &'a str,
    peer_relay: &'a str,
    rx_bytes: i64,
    tx_bytes: i64,
    created: DateTime<Utc>,
    last_write: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    last_handshake: DateTime<Utc>,
    online: bool,
    exit_node: bool,
    exit_node_option: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    protocol: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    last_protocol: &'a str,
    active: bool,
    #[serde(rename = "PeerAPIURL")]
    peer_api_url: Option<Vec<String>>,
    taildrop_target: i64,
    no_file_sharing_reason: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<&'a str>,
    /// Names only: a value can be a secret.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    cap_map: BTreeMap<&'a str, Option<()>>,
    #[serde(rename = "sshHostKeys", skip_serializing_if = "<[_]>::is_empty")]
    ssh_host_keys: &'a [String],
    #[serde(skip_serializing_if = "is_zero")]
    sharee_node: bool,
    in_network_map: bool,
    in_magic_sock: bool,
    in_engine: bool,
    #[serde(skip_serializing_if = "is_zero")]
    expired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_expiry: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<GoLocation<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GoLocation<'a> {
    #[serde(skip_serializing_if = "str::is_empty")]
    country: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    country_code: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    city: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    city_code: &'a str,
    #[serde(skip_serializing_if = "is_zero")]
    latitude: f64,
    #[serde(skip_serializing_if = "is_zero")]
    longitude: f64,
    #[serde(skip_serializing_if = "is_zero")]
    priority: i64,
}

impl<'a> From<&'a Location> for GoLocation<'a> {
    fn from(l: &'a Location) -> Self {
        Self {
            country: &l.country,
            country_code: &l.country_code,
            city: &l.city,
            city_code: &l.city_code,
            latitude: l.latitude.unwrap_or_default(),
            longitude: l.longitude.unwrap_or_default(),
            priority: l.priority,
        }
    }
}

impl<'a> GoPeer<'a> {
    /// The entry of a node with nothing known about it, which is `Self` before the first netmap.
    fn unknown() -> Self {
        Self {
            id: "",
            node_id: 0,
            public_key: ZERO_NODE_KEY.into(),
            host_name: "",
            dns_name: String::new(),
            os: "",
            user_id: 0,
            alt_sharer_user_id: 0,
            tailscale_ips: None,
            allowed_ips: Vec::new(),
            tags: &[],
            primary_routes: Vec::new(),
            addrs: None,
            cur_addr: String::new(),
            relay: "",
            peer_relay: "",
            rx_bytes: 0,
            tx_bytes: 0,
            created: go_time(None),
            last_write: go_time(None),
            last_seen: go_time(None),
            last_handshake: go_time(None),
            online: false,
            exit_node: false,
            exit_node_option: false,
            protocol: "",
            last_protocol: "",
            active: false,
            peer_api_url: None,
            taildrop_target: 0,
            no_file_sharing_reason: "",
            capabilities: Vec::new(),
            cap_map: BTreeMap::new(),
            ssh_host_keys: &[],
            sharee_node: false,
            in_network_map: false,
            in_magic_sock: false,
            in_engine: false,
            expired: false,
            key_expiry: None,
            location: None,
        }
    }

    fn new(n: &'a StatusNode) -> Self {
        let default_route = |v4: bool| {
            n.allowed_routes
                .iter()
                .any(|r| r.prefix_len() == 0 && r.addr().is_ipv4() == v4)
        };
        Self {
            id: &n.stable_id.0,
            node_id: n.node_id,
            public_key: n.node_key.to_string(),
            host_name: &n.host_name,
            // Go's is fully qualified. A bare name has no tailnet to qualify it with.
            dns_name: if n.display_name.contains('.') && !n.display_name.ends_with('.') {
                format!("{}.", n.display_name)
            } else {
                n.display_name.clone()
            },
            os: &n.os,
            user_id: n.user_id,
            alt_sharer_user_id: n.sharer.unwrap_or_default(),
            tailscale_ips: Some(strings(&n.tailscale_ips)),
            allowed_ips: strings(&n.allowed_routes),
            tags: &n.tags,
            primary_routes: strings(&n.primary_routes),
            cur_addr: n.cur_addr.map(|a| a.to_string()).unwrap_or_default(),
            rx_bytes: n.rx_bytes.try_into().unwrap_or(i64::MAX),
            tx_bytes: n.tx_bytes.try_into().unwrap_or(i64::MAX),
            last_handshake: go_time(n.last_handshake),
            in_engine: n.in_engine,
            relay: n.relay.as_deref().unwrap_or_default(),
            peer_relay: n.peer_relay.as_deref().unwrap_or_default(),
            created: go_time(n.created),
            last_seen: go_time(n.last_seen),
            online: n.online.unwrap_or_default(),
            exit_node: n.exit_node,
            // Go wants both default routes (`tsaddr.ContainsExitRoutes`).
            exit_node_option: default_route(true) && default_route(false),
            protocol: n.protocol.map(SessionProtocol::as_str).unwrap_or_default(),
            last_protocol: n
                .last_protocol
                .map(SessionProtocol::as_str)
                .unwrap_or_default(),
            active: n.active,
            peer_api_url: nil_if_empty(n.peerapi_urls.clone()),
            taildrop_target: n.taildrop_target.as_i64(),
            cap_map: n.capabilities.iter().map(|c| (c.as_str(), None)).collect(),
            ssh_host_keys: &n.ssh_host_keys,
            sharee_node: n.sharee_node,
            in_network_map: true,
            expired: n.expired,
            key_expiry: n.key_expiry.map(|at| at.round_subsecs(0)),
            location: n.location.as_ref().map(Into::into),
            ..Self::unknown()
        }
    }

    /// This node's own entry, where Go also lists the capability names in the older field.
    fn new_self(n: &'a StatusNode) -> Self {
        let names = n.capabilities.iter().map(String::as_str);
        let mut entry = Self::new(n);
        entry.tailscale_ips = entry.tailscale_ips.and_then(nil_if_empty);
        if !n.capabilities.is_empty() {
            entry.capabilities = std::iter::once(DEPRECATED_CAPS).chain(names).collect();
        }
        entry
    }
}

/// One peer per node key, since Go's map has room for one. Of several rows with one key it is the
/// row that has the tunnel: the highest node ID among the rows that did not expire (Go
/// `nodeBackend.updateNodeByKeyLocked`, `ipn/ipnlocal/node_backend.go:781-787`).
fn key_owners(peers: &[StatusNode]) -> impl Iterator<Item = &StatusNode> {
    let rank = |n: &StatusNode| (!n.expired, n.node_id);
    let mut owners = BTreeMap::new();
    for n in peers {
        let owner = owners.entry(n.node_key).or_insert(n);
        if rank(n) > rank(owner) {
            *owner = n;
        }
    }
    owners.into_values()
}

/// Serialize a [`Status`] snapshot into the LocalAPI `/status` body: Go's `ipnstate.Status` JSON.
///
/// `have_node_key` is whether the node has a key control accepted and no logout deleted
/// (Go `hasNodeKeyLocked`, `ipn/ipnlocal/local.go:1570,7230-7235`). `in_map_poll` is whether this node
/// is online while there is no netmap to name it.
pub(super) fn status_json(s: &Status, have_node_key: bool, in_map_poll: bool) -> Vec<u8> {
    let suffix = s.magic_dns_suffix.as_deref().unwrap_or_default();
    let exit_node = s.peers.iter().find(|p| p.exit_node);
    let body = GoStatus {
        version: env!("CARGO_PKG_VERSION"),
        tun: s.tun,
        backend_state: s.backend_state.as_str(),
        have_node_key,
        auth_url: s.state.auth_url().map(|u| u.as_str()).unwrap_or_default(),
        tailscale_ips: s
            .self_node
            .as_ref()
            .and_then(|n| nil_if_empty(strings(&n.tailscale_ips))),
        // Go always has an entry here, so a client may read it without a check, and says whether the
        // node is online in it (`ipn/ipnlocal/local.go:1616-1620`).
        self_node: match &s.self_node {
            Some(me) => GoPeer::new_self(me),
            None => GoPeer {
                online: in_map_poll,
                ..GoPeer::unknown()
            },
        },
        exit_node_status: exit_node.map(|n| GoExitNode {
            id: &n.stable_id.0,
            online: n.online.unwrap_or_default(),
            tailscale_ips: n
                .tailscale_ips
                .iter()
                .map(|&ip| ipnet::IpNet::from(ip).to_string())
                .collect(),
        }),
        health: &s.health,
        magic_dns_suffix: suffix,
        current_tailnet: s.current_tailnet.as_ref().map(|t| GoTailnet {
            name: t.name.as_deref().unwrap_or_default(),
            stable_id: t.stable_id.as_ref().map_or("", |id| &id.0),
            magic_dns_suffix: suffix,
            magic_dns_enabled: t.magic_dns_enabled,
        }),
        cert_domains: nil_if_empty(s.cert_domains.clone()),
        extra_records: nil_if_empty(
            s.extra_records
                .iter()
                .map(|r| GoDnsRecord {
                    name: &r.name,
                    r#type: &r.r#type,
                    value: &r.value,
                })
                .collect(),
        ),
        peer: (!s.peers.is_empty()).then(|| {
            key_owners(&s.peers)
                .map(|n| (n.node_key.to_string(), GoPeer::new(n)))
                .collect()
        }),
        user: (!s.users.is_empty()).then(|| {
            s.users
                .iter()
                .map(|(&id, u)| {
                    let user = GoUser {
                        id,
                        login_name: &u.login_name,
                        display_name: u.display_name.as_deref().unwrap_or_default(),
                        profile_pic_url: u.profile_pic_url.as_deref().unwrap_or_default(),
                        groups: &u.groups,
                    };
                    (id, user)
                })
                .collect()
        }),
        client_version: s.client_version.as_ref(),
    };
    serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec())
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::{BackendState, DeviceState, StableNodeId, StableTailnetId, TailnetStatus};

    /// What Go v1.106.0 writes for the statuses the tests build; `testdata/ipnstate.go.txt` made it.
    fn go_json(case: &str) -> Value {
        let all: Value = serde_json::from_str(include_str!("testdata/ipnstate.json")).unwrap();
        all[case].clone()
    }

    /// Our JSON for `status`, with the version, which cannot match Go's, set to the fixture's.
    fn our_json(status: &Status) -> Value {
        let have_node_key = status.self_node.is_some();
        let body = status_json(status, have_node_key, false);
        let mut json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["Version"], env!("CARGO_PKG_VERSION"));
        json["Version"] = "test".into();
        json
    }

    /// A status entry for `node`, wire JSON decoded by the live map poll's frame decoder.
    fn entry(node: &str) -> StatusNode {
        let update = ts_control::NetmapFrameDecoder::default()
            .state_update(format!(r#"{{"Node": {node}}}"#).as_bytes())
            .expect("a decodable frame");
        StatusNode::from_node(&update.node.expect("a node"))
    }

    /// Two live rows with one node key: the body has the row that has the tunnel, whichever comes
    /// first, and an expired row never takes its place.
    #[test]
    fn the_peer_map_has_the_row_that_owns_the_key() {
        let row = |id: i64, expired: bool| {
            let mut n = entry(&format!(
                r#"{{"ID": {id}, "StableID": "n{id}", "Name": "n{id}.example.ts.net.",
                "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202",
                "Addresses": ["100.64.0.{id}/32"]}}"#
            ));
            n.expired = expired;
            n
        };
        let mut peers = vec![row(2, false), row(3, false), row(4, true)];
        for _ in 0..peers.len() {
            peers.rotate_left(1);
            let status = Status {
                peers: peers.clone(),
                ..Default::default()
            };
            let body: Value = serde_json::from_slice(&status_json(&status, false, false)).unwrap();
            let map = body["Peer"].as_object().unwrap();
            let ids: Vec<_> = map.values().map(|p| p["ID"].as_str().unwrap()).collect();
            assert_eq!(ids, ["n3"]);
        }
    }

    /// Every field this node can fill, on a node, two peers (one bare) and two users, against Go's
    /// own encoding of the same status.
    #[test]
    fn a_full_status_is_the_json_go_writes() {
        let me = entry(
            r#"{
            "ID": 1, "StableID": "self-1", "Name": "self.example.ts.net.", "User": 10,
            "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101",
            "KeyExpiry": "2027-01-02T03:04:05.6Z", "Created": "2026-01-02T03:04:05Z",
            "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
            "AllowedIPs": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"], "Online": true,
            "CapMap": {"funnel": null, "https": ["value"]},
            "Hostinfo": {"Hostname": "me", "OS": "linux"}
        }"#,
        );
        let mut exit = entry(
            r#"{
            "ID": 2, "StableID": "exit-2", "Name": "exit.example.ts.net.", "User": 10, "Sharer": 11,
            "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202",
            "Created": "2026-01-02T03:04:05.123Z", "Addresses": ["100.64.0.2/32"],
            "AllowedIPs": ["100.64.0.2/32", "0.0.0.0/0", "::/0", "10.0.0.0/24"],
            "PrimaryRoutes": ["10.0.0.0/24"], "Tags": ["tag:web"], "Online": true,
            "CapMap": {"cap": ["value"]},
            "Hostinfo": {"Hostname": "exit & co", "OS": "linux", "ShareeNode": true,
                "sshHostKeys": ["ssh-ed25519 AAAA"],
                "Services": [{"Proto": "peerapi4", "Port": 4242}],
                "Location": {"Country": "Canada", "CountryCode": "CA", "City": "A \u0026 B",
                             "Latitude": 49.7, "Priority": 100}}
        }"#,
        );
        exit.exit_node = true;
        exit.active = true;
        exit.rx_bytes = 4096;
        exit.tx_bytes = 1 << 40;
        exit.last_handshake = Some("2026-02-03T04:05:06.789Z".parse().unwrap());
        exit.in_engine = true;
        exit.cur_addr = Some("[2001:db8::2]:41641".parse().unwrap());
        let mut bare = entry(
            r#"{
            "ID": 3, "StableID": "bare-3", "Name": "bare.example.ts.net.", "User": 11,
            "Key": "nodekey:0303030303030303030303030303030303030303030303030303030303030303",
            "Addresses": ["100.64.0.3/32"], "AllowedIPs": ["100.64.0.3/32", "0.0.0.0/0"],
            "LastSeen": "2026-02-03T04:05:06Z", "Online": false, "Expired": true
        }"#,
        );
        bare.relay = Some("nyc".into());
        bare.peer_relay = Some("192.0.2.9:7777:vni:42".into());
        let user = |id, login: &str, display: Option<&str>, groups: &[&str]| {
            let profile = ts_control::UserProfile {
                id,
                login_name: login.into(),
                display_name: display.map(Into::into),
                profile_pic_url: display.map(|_| "https://pics.example.com/a?s=1&v=2".into()),
                groups: groups.iter().map(|g| g.to_string()).collect(),
            };
            (id, profile)
        };
        let status = Status {
            state: DeviceState::NeedsLogin("https://login.example.com/a/1".parse().unwrap()),
            backend_state: BackendState::Running,
            tun: true,
            self_node: Some(me),
            peers: vec![bare, exit],
            active_exit_node: Some(StableNodeId("exit-2".into())),
            magic_dns_suffix: Some("example.ts.net".into()),
            current_tailnet: Some(TailnetStatus {
                stable_id: Some(StableTailnetId("tailnet-abcd".into())),
                name: Some("example.com".into()),
                magic_dns_enabled: true,
            }),
            health: vec!["warning text".into()],
            cert_domains: vec!["self.example.ts.net".into()],
            extra_records: Vec::new(),
            users: [
                user(10, "alice@example.com", Some("Alice"), &["group:eng"]),
                user(11, "bob@example.com", None, &[]),
            ]
            .into(),
            client_version: serde_json::from_str(
                r#"{"LatestVersion": "1.110.0", "UrgentSecurityUpdate": true, "Notify": true,
                    "NotifyURL": "https://example.com/a?b&c", "NotifyText": "Update"}"#,
            )
            .unwrap(),
        };
        assert_eq!(our_json(&status), go_json("full"));
    }

    /// `Protocol` and `LastProtocol` have Go's names and are left out when empty
    /// (`json:",omitzero"`, `ipn/ipnstate/ipnstate.go`).
    #[test]
    fn a_peer_has_the_protocol_of_its_session() {
        let mut node = entry(r#"{"ID": 1, "StableID": "n", "Name": "a.example.ts.net."}"#);
        let fields = |node: &StatusNode| {
            let json = serde_json::to_value(GoPeer::new(node)).unwrap();
            ["Protocol", "LastProtocol"].map(|name| json.get(name).cloned())
        };
        assert_eq!(fields(&node), [None, None]);
        node.last_protocol = Some(SessionProtocol::WireGuardV1PqHybridV1);
        assert_eq!(fields(&node), [None, Some("wg-v1-ts-pqh-v1".into())]);
        node.protocol = Some(SessionProtocol::WireGuardV1);
        node.last_protocol = node.protocol;
        assert_eq!(fields(&node), [Some("wg-v1".into()), Some("wg-v1".into())]);
    }

    /// Go's `DNSName` ends with one dot, also when the name already has it.
    #[test]
    fn a_dns_name_ends_with_one_dot() {
        let mut node = entry(r#"{"ID": 1, "StableID": "n", "Name": "a.example.ts.net."}"#);
        for (name, want) in [
            ("a.example.ts.net", "a.example.ts.net."),
            ("a.example.ts.net.", "a.example.ts.net."),
            ("a", "a"),
        ] {
            node.display_name = name.into();
            assert_eq!(GoPeer::new(&node).dns_name, want);
        }
    }

    /// Before the first netmap Go still has a `Self`, and `null` for the lists and maps.
    #[test]
    fn a_status_without_a_netmap_is_the_json_go_writes() {
        assert_eq!(our_json(&Status::default()), go_json("empty"));
    }

    /// Go `TestLogUploadAuthNotPublished`'s status-JSON check: the log-upload token (capability
    /// version 151) is not in the body, and no other capability value is either.
    #[test]
    fn no_capability_value_is_in_the_body() {
        let node = entry(
            r#"{"ID": 7, "StableID": "nself", "Name": "self.example.com.",
                "Addresses": ["192.0.2.7/32"], "Capabilities": ["log-upload-auth"],
                "CapMap": {"log-upload-auth": ["secret-1"], "other": ["secret-2"]}}"#,
        );
        let status = Status {
            peers: vec![node.clone()],
            self_node: Some(node),
            ..Default::default()
        };
        let json = String::from_utf8(status_json(&status, false, false)).expect("UTF-8 JSON");
        assert!(json.contains("nself") && json.contains(r#""other":null"#));
        assert!(!json.contains("secret-"));
    }

    #[test]
    fn extra_records_and_taildrop_target_serialize_as_go_does() {
        let me = entry(
            r#"{"ID": 1, "StableID": "s", "Name": "s.example.ts.net.",
                "Addresses": ["100.64.0.1/32"]}"#,
        );
        let mut peer = entry(
            r#"{"ID": 2, "StableID": "p", "Name": "p.example.ts.net.",
                "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202",
                "Addresses": ["100.64.0.2/32"]}"#,
        );
        peer.taildrop_target = crate::TaildropTargetStatus::Available;
        let status = Status {
            self_node: Some(me),
            peers: vec![peer],
            extra_records: vec![
                crate::DnsRecord {
                    name: "App.Example.com.".into(),
                    r#type: String::new(),
                    value: "100.64.0.9".into(),
                },
                crate::DnsRecord {
                    name: "_txt.example.com.".into(),
                    r#type: "TXT".into(),
                    value: "v=spf1 -all".into(),
                },
            ],
            ..Default::default()
        };
        let body = our_json(&status);
        assert_eq!(
            body["ExtraRecords"],
            serde_json::json!([
                {"Name": "App.Example.com.", "Value": "100.64.0.9"},
                {"Name": "_txt.example.com.", "Type": "TXT", "Value": "v=spf1 -all"},
            ])
        );
        assert_eq!(body["Self"]["TaildropTarget"], 0);
        assert_eq!(
            body["Peer"]["nodekey:0202020202020202020202020202020202020202020202020202020202020202"]
                ["TaildropTarget"],
            1
        );
    }
}

//! A read-only netmap over the client's folded map (design §2d.5): what Go's
//! `mapSession.netmap()` builds from its session state (`control/controlclient/map.go:990-1060`),
//! for embedders, the CLI and the devtools.

use alloc::{collections::BTreeMap, sync::Arc};

use ts_control_serde::UserId;

use crate::{
    ControlKnobs, DisplayMessage, DnsConfig, FoldedMap, MapChange, Node, PacketFilterRules,
    SshPolicy, Status, UserProfile,
};

/// One folded map as Go's `netmap.NetworkMap` reads: cheap to clone (it shares the map), and
/// unchanged by later responses, which build new maps.
#[derive(Clone, Debug)]
pub struct NetmapView {
    map: Arc<FoldedMap>,
}

impl NetmapView {
    /// The view of `map`.
    pub fn new(map: Arc<FoldedMap>) -> Self {
        Self { map }
    }

    /// The view of the map a status carries, if it carries one.
    pub fn of_status(status: &Status) -> Option<Self> {
        let MapChange::Rebuild { map, .. } = &status.map.as_ref()?.change;
        Some(Self::new(map.clone()))
    }

    /// The folded map underneath.
    pub fn folded(&self) -> &Arc<FoldedMap> {
        &self.map
    }

    /// This node (Go `NetworkMap.SelfNode`), without its log-upload token.
    pub fn self_node(&self) -> Option<&Node> {
        self.map.self_node.as_deref()
    }

    /// The peers, in node-id order (Go `NetworkMap.Peers`, sorted by `ID`): control's rows,
    /// unfiltered by the runtime's Tailnet-Lock admission.
    pub fn peers(&self) -> impl Iterator<Item = &Node> + '_ {
        self.map.peers.values().map(AsRef::as_ref)
    }

    /// The peer with node id `id`.
    pub fn peer(&self, id: crate::NodeId) -> Option<&Node> {
        self.map.peers.get(&id).map(AsRef::as_ref)
    }

    /// The user profiles the netmap carries (Go `mapSession.netmap`'s `addUserProfile` calls):
    /// this node's user's, and each peer's user's and sharer's, of the profiles control sent
    /// this session.
    pub fn user_profiles(&self) -> BTreeMap<UserId, Arc<UserProfile>> {
        let users = self
            .self_node()
            .map(|node| node.user_id)
            .into_iter()
            .chain(
                self.peers()
                    .flat_map(|peer| [peer.extra.sharer, peer.user_id]),
            )
            .filter(|id| *id != 0);
        users
            .filter_map(|id| Some((id, self.map.user_profiles.get(&id)?.clone())))
            .collect()
    }

    /// The DERP regions (Go `NetworkMap.DERPMap.Regions`), `None` before control sent any.
    pub fn derp_regions(&self) -> Option<&crate::DerpMap> {
        self.map.derp_regions().map(AsRef::as_ref)
    }

    /// The whole DERP map as folded, home parameters included.
    pub fn derp_map(&self) -> Option<&crate::FoldedDerpMap> {
        self.map.derp_map.as_deref()
    }

    /// The DNS configuration (Go `NetworkMap.DNS`).
    pub fn dns(&self) -> Option<&DnsConfig> {
        self.map.dns.as_deref()
    }

    /// The Tailscale SSH policy (Go `NetworkMap.SSHPolicy`).
    pub fn ssh_policy(&self) -> Option<&SshPolicy> {
        self.map.ssh_policy.as_deref()
    }

    /// The packet filter's named chunks (Go `NetworkMap.PacketFilterRules`, by chunk).
    pub fn packet_filter(&self) -> &PacketFilterRules {
        &self.map.packet_filter
    }

    /// The tailnet's domain (Go `NetworkMap.Domain`), empty before control named one. A new map
    /// session starts without one.
    pub fn domain(&self) -> &str {
        self.map.domain.as_deref().unwrap_or_default()
    }

    /// The tailnet's data-plane audit log id (Go `NetworkMap.DomainAuditLogID`).
    pub fn domain_audit_log_id(&self) -> &str {
        self.map.domain_audit_log_id.as_deref().unwrap_or_default()
    }

    /// Whether control reports Tailnet Lock on (Go `NetworkMap.TKAEnabled`): a `TKAInfo` that is
    /// not disabled, and whose head, if it has one, is a well-formed `AUMHash`. Go reports the lock
    /// off when the head does not parse (`map.go:1036-1046`); [`tka_info`](Self::tka_info) has
    /// control's report as sent.
    pub fn tka_enabled(&self) -> bool {
        self.map
            .tka
            .as_ref()
            .is_some_and(|tka| !tka.disabled && (tka.head.is_empty() || is_aum_hash(&tka.head)))
    }

    /// The Tailnet-Lock head control reported (Go `NetworkMap.TKAHead`, base32 as Go prints it):
    /// empty for none, and for a head that is not a well-formed `AUMHash`, which Go does not take.
    ///
    /// Go parses the head and prints the parsed hash (`tka/aum.go:24-40`). The last of the 52
    /// characters carries one bit of the hash and four bits the decoder ignores, so two spellings
    /// can name one hash; this returns the one Go prints, with those four bits clear.
    pub fn tka_head(&self) -> String {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let Some(head) = self
            .map
            .tka
            .as_ref()
            .map(|tka| tka.head.as_str())
            .filter(|head| is_aum_hash(head))
        else {
            return String::new();
        };
        let (data, last) = head.split_at(head.len() - 1);
        let value = ALPHABET
            .iter()
            .position(|&c| c == last.as_bytes()[0])
            .unwrap_or_default();
        let mut canonical = String::with_capacity(head.len());
        canonical.push_str(data);
        canonical.push(char::from(ALPHABET[value & 0b1_0000]));
        canonical
    }

    /// Control's last `TKAInfo` as it sent it, unvalidated; `None` before it sent one.
    pub fn tka_info(&self) -> Option<&crate::TkaStatus> {
        self.map.tka.as_ref()
    }

    /// Whether control asked for the services in Hostinfo (Go `NetworkMap.CollectServices`).
    pub fn collect_services(&self) -> bool {
        self.map.collect_services.unwrap_or_default()
    }

    /// The display messages, or one per health problem when control sent none (Go
    /// `NetworkMap.DisplayMessages`).
    pub fn display_messages(&self) -> BTreeMap<alloc::string::String, DisplayMessage> {
        self.map.display_messages_with_health()
    }

    /// The control knobs this node's attributes set.
    pub fn knobs(&self) -> &ControlKnobs {
        &self.map.knobs
    }

    /// `node`'s display names, as Go's `Node.InitDisplayNames` computes them with this netmap's
    /// MagicDNS suffix (the self node's name past its first label, `netmap.go:256`;
    /// `tailcfg.go:685-714`). Go computes them as each row arrives, with the self node of that
    /// moment; here they are computed with the current one.
    pub fn display_names(&self, node: &Node) -> DisplayNames {
        let self_name = self.self_node().map(full_name);
        let suffix = magic_dns_suffix_of_node_name(self_name.as_deref().unwrap_or(""));
        let mut name = trim_suffix(&full_name(node), suffix).to_owned();
        let mut host_if_different = node
            .extra
            .hostinfo
            .as_deref()
            .map(|hostinfo| {
                #[derive(serde::Deserialize)]
                struct Hostname {
                    #[serde(default, rename = "Hostname")]
                    hostname: alloc::string::String,
                }
                serde_json::from_str::<Hostname>(hostinfo)
                    .map(|h| sanitize_hostname(&h.hostname))
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        if name.to_lowercase() == host_if_different.to_lowercase() {
            host_if_different.clear();
        }
        if name.is_empty() {
            name = if host_if_different.is_empty() {
                node.node_key.to_string()
            } else {
                core::mem::take(&mut host_if_different)
            };
        }
        let name_with_host = if host_if_different.is_empty() {
            name.clone()
        } else {
            alloc::format!("{name} ({host_if_different})")
        };
        DisplayNames {
            name,
            host_if_different,
            name_with_host,
        }
    }
}

/// A node's user-facing names (Go's `ComputedName`, `computedHostIfDifferent` and
/// `ComputedNameWithHost`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisplayNames {
    /// Go `ComputedName`: the MagicDNS base name, the name without its trailing dot for a node
    /// outside this tailnet's suffix, or the hostname without MagicDNS.
    pub name: alloc::string::String,
    /// Go `computedHostIfDifferent`: the sanitized Hostinfo hostname when it differs from
    /// [`name`](Self::name), empty otherwise.
    pub host_if_different: alloc::string::String,
    /// Go `ComputedNameWithHost`: `name`, or `name (host)`.
    pub name_with_host: alloc::string::String,
}

/// `node`'s full name (Go `Node.Name`). A node built in code with `NodeExtra::default()` has none
/// there, but still has the `hostname` and `tailnet` a decoded node takes from that name; a decoded
/// node without a name has neither.
fn full_name(node: &Node) -> alloc::borrow::Cow<'_, str> {
    if node.extra.name.is_empty() && !node.hostname.is_empty() {
        alloc::borrow::Cow::Owned(node.fqdn(true))
    } else {
        alloc::borrow::Cow::Borrowed(node.extra.name.as_str())
    }
}

/// Go `netmap.MagicDNSSuffixOfNodeName`.
fn magic_dns_suffix_of_node_name(name: &str) -> &str {
    let name = name.trim_matches('.');
    name.split_once('.').map_or(name, |(_, rest)| rest)
}

/// Go `dnsname.HasSuffix`.
fn has_suffix(name: &str, suffix: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let suffix = suffix.strip_suffix('.').unwrap_or(suffix);
    let suffix = suffix.strip_prefix('.').unwrap_or(suffix);
    let base = name.strip_suffix(suffix).unwrap_or(name);
    base.len() < name.len() && base.ends_with('.')
}

/// Go `dnsname.TrimSuffix`.
fn trim_suffix<'n>(name: &'n str, suffix: &str) -> &'n str {
    let mut name = name;
    if has_suffix(name, suffix) {
        name = name.strip_suffix('.').unwrap_or(name);
        let suffix = suffix.trim_matches('.');
        name = name.strip_suffix(suffix).unwrap_or(name);
    }
    name.strip_suffix('.').unwrap_or(name)
}

/// Go `dnsname.SanitizeHostname`: common local suffixes trimmed, then `SanitizeLabel`.
fn sanitize_hostname(hostname: &str) -> alloc::string::String {
    let mut hostname = hostname;
    for suffix in [".local", ".localdomain", ".lan"] {
        hostname = hostname.strip_suffix(suffix).unwrap_or(hostname);
    }
    let label = &hostname.as_bytes()[..hostname.len().min(63)];
    let alnum = |c: &u8| c.is_ascii_alphanumeric();
    let (Some(start), Some(end)) = (label.iter().position(alnum), label.iter().rposition(alnum))
    else {
        return alloc::string::String::new();
    };
    let mut out = alloc::string::String::new();
    for (i, &c) in label.iter().enumerate().take(end + 1).skip(start) {
        let boundary = i == start || i == end;
        if !boundary && matches!(c, b' ' | b'.' | b'@' | b'_') {
            out.push('-');
        } else if c.is_ascii_alphanumeric() || c == b'-' {
            out.push(c.to_ascii_lowercase() as char);
        }
    }
    out
}

/// Whether `head` is what Go's `tka.AUMHash.UnmarshalText` takes: 32 bytes in unpadded RFC 4648
/// base32, so exactly 52 characters of `A-Z2-7`.
fn is_aum_hash(head: &str) -> bool {
    head.len() == 52
        && head
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go `netmap()`'s profiles: this node's user and each peer's user and sharer, whatever else
    /// the session received. A row that changes only its sharer changes the projected profiles
    /// (review 88 M1).
    #[test]
    fn the_view_projects_the_users_go_puts_in_the_netmap() {
        let profiles = r#""UserProfiles": [{"ID": 10, "LoginName": "self@example.com"},
            {"ID": 11, "LoginName": "peer@example.com"},
            {"ID": 12, "LoginName": "sharer@example.com"},
            {"ID": 13, "LoginName": "unrelated@example.com"}]"#;
        let map = FoldedMap::default()
            .with_response(
                format!(
                    r#"{{"Node": {{"ID": 1, "User": 10}},
                    "Peers": [{{"ID": 2, "User": 11}}], {profiles},
                    "Domain": "example.com"}}"#
                )
                .as_bytes(),
            )
            .unwrap();
        let view = NetmapView::new(Arc::new(map.clone()));
        assert_eq!(
            view.user_profiles().keys().copied().collect::<Vec<_>>(),
            [10, 11]
        );
        assert_eq!(view.domain(), "example.com");

        let shared = map
            .with_response(br#"{"PeersChanged": [{"ID": 2, "User": 11, "Sharer": 12}]}"#)
            .unwrap();
        assert!(!Arc::ptr_eq(&shared.peers[&2], &map.peers[&2]), "a new row");
        assert_eq!(
            NetmapView::new(Arc::new(shared))
                .user_profiles()
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [10, 11, 12]
        );
    }

    /// Review 88 R2-M3: Go's netmap reports the lock on for a `TKAInfo` that is not disabled, with
    /// a head that parses or no head at all, and off when the head does not parse
    /// (`map.go:1036-1046`). Control's report stays readable as sent.
    #[test]
    fn a_malformed_lock_head_reports_the_lock_off() {
        let head = "A".repeat(51) + "Q";
        let view = |tka: &str| {
            NetmapView::new(Arc::new(
                FoldedMap::default()
                    .with_response(format!(r#"{{"TKAInfo": {tka}}}"#).as_bytes())
                    .unwrap(),
            ))
        };
        let well_formed = view(&format!(r#"{{"Head": "{head}"}}"#));
        assert!(well_formed.tka_enabled());
        assert_eq!(well_formed.tka_head(), head);
        // CodeRabbit on #740: Go decodes `A…AB` and `A…AA` to one hash and prints the second, and
        // `A…AR` and `A…AQ` likewise.
        for (sent, printed) in [("B", "A"), ("R", "Q"), ("7", "Q")] {
            let view = view(&format!(r#"{{"Head": "{}{sent}"}}"#, "A".repeat(51)));
            assert_eq!(view.tka_head(), "A".repeat(51) + printed, "{sent}");
            assert_eq!(
                view.tka_info().map(|tka| tka.head.as_str()),
                Some((("A".repeat(51)) + sent).as_str()),
                "control's spelling stays readable"
            );
        }

        for malformed in [
            "h",
            "a".repeat(52).as_str(),
            &(head.clone() + "A"),
            "1".repeat(52).as_str(),
        ] {
            let view = view(&format!(r#"{{"Head": "{malformed}"}}"#));
            assert!(!view.tka_enabled(), "{malformed:?} does not parse");
            assert_eq!(view.tka_head(), "");
            assert_eq!(
                view.tka_info().map(|tka| tka.head.as_str()),
                Some(malformed)
            );
        }

        let headless = view("{}");
        assert!(headless.tka_enabled(), "Go: no head, not disabled, is on");
        assert_eq!(headless.tka_head(), "");
        assert!(!view(&format!(r#"{{"Head": "{head}", "Disabled": true}}"#)).tka_enabled());
        assert!(!NetmapView::new(Arc::default()).tka_enabled(), "no TKAInfo");
    }

    /// Go `Node.InitDisplayNames` (`tailcfg.go:685-714`) with the netmap's suffix: the MagicDNS
    /// base name, a node of another tailnet by its whole name, the sanitized Hostinfo hostname
    /// when it differs, and the node key when there is no name at all.
    #[test]
    fn display_names_match_go() {
        let map = FoldedMap::default()
            .with_response(
                br#"{"Node": {"ID": 1, "Name": "self.example.ts.net."}, "Peers": [
                {"ID": 2, "Name": "peer.example.ts.net.", "Hostinfo": {"Hostname": "Peer_Laptop.local"}},
                {"ID": 3, "Name": "other.elsewhere.ts.net."},
                {"ID": 4, "Name": "same.example.ts.net.", "Hostinfo": {"Hostname": "SAME"}},
                {"ID": 5, "Hostinfo": {"Hostname": "box"}},
                {"ID": 6, "Key": "nodekey:0606060606060606060606060606060606060606060606060606060606060606"}]}"#,
            )
            .unwrap();
        let view = NetmapView::new(Arc::new(map));
        let names = |id| {
            let d = view.display_names(view.peer(id).unwrap());
            (d.name, d.host_if_different, d.name_with_host)
        };
        let s = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());
        assert_eq!(names(2), s("peer", "peer-laptop", "peer (peer-laptop)"));
        assert_eq!(
            names(3),
            s("other.elsewhere.ts.net", "", "other.elsewhere.ts.net")
        );
        assert_eq!(names(4), s("same", "", "same"));
        assert_eq!(names(5), s("box", "", "box"));
        let key = view.peer(6).unwrap().node_key.to_string();
        assert_eq!(names(6), s(&key, "", &key));
        let self_names = view.display_names(view.self_node().unwrap());
        assert_eq!(self_names.name, "self");

        // CodeRabbit on #740: a node built in code with `NodeExtra::default()` is named by its
        // `hostname` and `tailnet`, not by its key.
        let mut built = view.peer(2).unwrap().clone();
        built.extra = Default::default();
        assert_eq!(
            view.display_names(&built).name_with_host,
            "peer",
            "the hostname, not the key"
        );
        built.tailnet = Some("elsewhere.ts.net".into());
        assert_eq!(view.display_names(&built).name, "peer.elsewhere.ts.net");
    }
}

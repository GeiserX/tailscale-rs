//! The interim `StateUpdate` publication (design §2d.5, F2a → S3b-2): the client hands the runtime
//! whole folded maps ([`ts_control::FoldedMap`]), while the bus subscribers still read
//! [`ts_control::StateUpdate`]. The runner publishes one per accepted map status, built here, until
//! the subscribers read installed state instead.

use std::{collections::BTreeMap, sync::Arc};

use ts_control::{
    FoldedMap, PacketFilterRules, PeerMap, PeerUpdate, SessionOpen, StateUpdate, TkaStatus, UserId,
    UserProfile,
};

/// Turns each folded map into the `StateUpdate` the bus subscribers expect, against a mirror of
/// what it published last.
///
/// **Peers.** A session's first map (`Fresh`, `Resumed`) restates the whole set as
/// [`PeerUpdate::Full`]. A continuing map sends [`PeerUpdate::Rebuild`]: the row diff against the
/// mirror (rows compared by the fold's `Arc`, which changes exactly when a response changed the
/// row) for the consumers that track the set, and the whole folded set, shared by `Arc`, for the
/// peer tracker. The tracker installs a map that only patched the endpoints, home DERP, online
/// state or last-seen time of rows it holds in place, as Go's incremental path does; for any other
/// map it runs its full admission (expiry, then the Tailnet-Lock pass with its rotation check)
/// over the whole set. A map that left the peer set as it was (the same `Arc`) still sends the
/// whole set, with an empty diff: under a new authority, or with a field Go builds a whole netmap
/// for, the verdicts over the same rows can change (a newer authority, a successor whose key
/// expired), and Go filters every netmap it installs (review 88 R2-H2). The tracker installs
/// nothing for rows whose verdicts did not change.
///
/// **Other fields.** Each goes out only when it differs from what was published last, and a field
/// the map no longer has goes out as an explicit clear: an empty DERP map, an empty DNS
/// configuration, an empty SSH policy, a filter that removes every named chunk with no grants. So
/// a new map session cannot leave an old session's state installed. A missing `TKAInfo` sends
/// nothing here: the runner reads the lock status from the folded map itself, where a session
/// without one reads as the lock off, as in Go. The tailnet domain has no `StateUpdate` field: it
/// is read from the fold ([`ts_control::NetmapView`]), which a new session clears.
#[derive(Default)]
pub(crate) struct LegacyProjection {
    /// What was published last; `None` before the first map of an epoch, when nothing is known
    /// about what the subscribers hold (a cold start may have replayed the cache).
    mirror: Option<Mirror>,
}

/// The fields last published, as the fold's `Arc`s, advanced on every projected map.
struct Mirror {
    peers: PeerMap,
    self_node: Option<Arc<ts_control::Node>>,
    derp: Option<Arc<ts_control::DerpMap>>,
    filter: Arc<PacketFilterRules>,
    dns: Option<Arc<ts_control::DnsConfig>>,
    ssh: Option<Arc<ts_control::SshPolicy>>,
    profiles: Arc<BTreeMap<UserId, Arc<UserProfile>>>,
    tka: Option<TkaStatus>,
}

/// Whether `new` differs from what was published, by `Arc` identity.
fn changed<T>(last: Option<&Option<Arc<T>>>, new: Option<&Arc<T>>) -> bool {
    match (last, new) {
        (None, _) => true,
        (Some(Some(a)), Some(b)) => !Arc::ptr_eq(a, b),
        (Some(a), b) => a.is_some() || b.is_some(),
    }
}

impl LegacyProjection {
    /// Forget what was published (a new epoch).
    pub(crate) fn reset(&mut self) {
        self.mirror = None;
    }

    /// The `StateUpdate` for `map`, the map of a status that opened its session as `open`.
    pub(crate) fn project(&mut self, open: SessionOpen, map: &FoldedMap) -> StateUpdate {
        // A session's first map restates everything; the subscribers' setters are idempotent.
        let last = match open {
            SessionOpen::Continuing => self.mirror.as_ref(),
            SessionOpen::Fresh | SessionOpen::Resumed => None,
        };
        let peer_update = match last {
            None => Some(PeerUpdate::Full(
                map.peers.values().map(|row| (**row).clone()).collect(),
            )),
            // The same set: an empty diff without walking it.
            Some(last) if Arc::ptr_eq(&last.peers, &map.peers) => Some(PeerUpdate::Rebuild {
                upsert: Vec::new(),
                remove: Vec::new(),
                all: map.peers.clone(),
            }),
            Some(last) => Some(PeerUpdate::Rebuild {
                upsert: map
                    .peers
                    .iter()
                    .filter(|(id, row)| last.peers.get(id).is_none_or(|old| !Arc::ptr_eq(old, row)))
                    .map(|(_, row)| (**row).clone())
                    .collect(),
                remove: last
                    .peers
                    .keys()
                    .filter(|id| !map.peers.contains_key(id))
                    .copied()
                    .collect(),
                all: map.peers.clone(),
            }),
        };
        let derp = map.derp_regions();
        let filter_changed = last.is_none_or(|l| !Arc::ptr_eq(&l.filter, &map.packet_filter));
        let (packetfilter, cap_grants) = if filter_changed {
            let mut named: BTreeMap<String, Option<ts_packetfilter::Ruleset>> =
                BTreeMap::from([(ts_packetfilter::CLEAR_MAP_KEY.into(), None)]);
            for (name, chunk) in &map.packet_filter.named {
                named.insert(name.clone(), Some((*chunk.rules).clone()));
            }
            (Some((None, named)), Some(map.packet_filter.cap_grants()))
        } else {
            (None, None)
        };
        let update = StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: changed(last.map(|l| &l.derp), derp)
                .then(|| derp.map(|regions| (**regions).clone()).unwrap_or_default()),
            node: changed(last.map(|l| &l.self_node), map.self_node.as_ref())
                .then(|| map.self_node.as_deref().cloned())
                .flatten(),
            peer_update,
            peer_patches: Vec::new(),
            user_profiles: if last.is_some_and(|l| Arc::ptr_eq(&l.profiles, &map.user_profiles)) {
                Vec::new()
            } else {
                map.user_profiles.values().map(|p| (**p).clone()).collect()
            },
            ping: None,
            packetfilter,
            cap_grants,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: changed(last.map(|l| &l.dns), map.dns.as_ref())
                .then(|| map.dns.as_deref().cloned().unwrap_or_default()),
            ssh_policy: changed(last.map(|l| &l.ssh), map.ssh_policy.as_ref())
                .then(|| map.ssh_policy.as_deref().cloned().unwrap_or_default()),
            tka: map
                .tka
                .clone()
                .filter(|tka| last.is_none_or(|l| l.tka.as_ref() != Some(tka))),
            online_change: BTreeMap::new(),
            peer_seen_change: BTreeMap::new(),
            control_time: None,
            netmap_cache: None,
        };
        self.mirror = Some(Mirror {
            peers: map.peers.clone(),
            self_node: map.self_node.clone(),
            derp: derp.cloned(),
            filter: map.packet_filter.clone(),
            dns: map.dns.clone(),
            ssh: map.ssh_policy.clone(),
            profiles: map.user_profiles.clone(),
            tka: map.tka.clone(),
        });
        update
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(frames: &[&str]) -> FoldedMap {
        frames
            .iter()
            .fold(FoldedMap::default(), |map, frame| next(&map, frame))
    }

    fn next(map: &FoldedMap, frame: &str) -> FoldedMap {
        map.with_response(frame.as_bytes()).expect("a MapResponse")
    }

    const PEER: &str = r#"{"ID": 5, "StableID": "p5", "Key":
        "nodekey:0505050505050505050505050505050505050505050505050505050505050505"}"#;
    const PEER_6: &str = r#"{"ID": 6, "StableID": "p6", "Key":
        "nodekey:0606060606060606060606060606060606060606060606060606060606060606"}"#;

    /// A continuing map publishes only what its response changed; a new session that lacks the
    /// DNS configuration, SSH policy and DERP map the previous one had clears them, and its empty
    /// filter replaces the old one (design §2d.5, non-peer clears; review 88 H7 for DERP).
    #[test]
    fn a_new_session_clears_what_it_does_not_restate() {
        let mut projection = LegacyProjection::default();
        let first = map(&[
            r#"{"Node": {"ID": 1}, "DNSConfig": {"Domains": ["example.com"]},
            "SSHPolicy": {"Rules": []}, "PacketFilter": [{"SrcIPs": ["*"],
            "DstPorts": [{"IP": "*", "Ports": {"First": 22, "Last": 22}}]}],
            "DERPMap": {"Regions": {"7": {"RegionID": 7, "RegionCode": "r7",
                "RegionName": "Seven", "Nodes": []}}},
            "TKAInfo": {"Head": "h"}}"#,
        ]);
        let whole = projection.project(SessionOpen::Fresh, &first);
        assert!(whole.node.is_some() && whole.dns_config.is_some() && whole.ssh_policy.is_some());
        assert_eq!(whole.derp.map(|d| d.len()), Some(1));
        assert!(whole.tka.is_some());

        let quiet = projection.project(
            SessionOpen::Continuing,
            &next(&first, r#"{"OnlineChange": {"5": true}}"#),
        );
        assert!(quiet.node.is_none() && quiet.dns_config.is_none() && quiet.ssh_policy.is_none());
        assert!(quiet.packetfilter.is_none() && quiet.derp.is_none());
        assert!(
            quiet.tka.is_none(),
            "an unchanged lock status is not republished"
        );
        assert!(
            matches!(&quiet.peer_update, Some(PeerUpdate::Rebuild { upsert, remove, all })
                if upsert.is_empty() && remove.is_empty() && Arc::ptr_eq(all, &first.peers)),
            "an unchanged peer set is an empty diff with the whole set for admission (R2-H2): {:?}",
            quiet.peer_update
        );

        let fresh = map(&[r#"{"Node": {"ID": 1}}"#]);
        let cleared = projection.project(SessionOpen::Fresh, &fresh);
        assert_eq!(cleared.dns_config, Some(ts_control::DnsConfig::default()));
        assert_eq!(cleared.ssh_policy, Some(ts_control::SshPolicy::default()));
        assert_eq!(
            cleared.derp,
            Some(ts_control::DerpMap::default()),
            "a fresh session without a DERP map clears the old regions"
        );
        assert!(
            cleared.tka.is_none(),
            "a missing TKAInfo is not a disablement"
        );
        let (base, named) = cleared.packetfilter.expect("the filter is restated");
        assert!(base.is_none());
        assert_eq!(named.into_iter().collect::<Vec<_>>(), [("*".into(), None)]);
        assert_eq!(cleared.cap_grants, Some(Vec::new()));
    }

    /// Review 88 H7: a continuing map with an explicitly empty `Regions` publishes an empty DERP
    /// map, so the DERP consumers drop the withdrawn regions.
    #[test]
    fn an_explicit_empty_derp_map_is_published_empty() {
        let mut projection = LegacyProjection::default();
        let first = map(&[
            r#"{"Node": {"ID": 1}, "DERPMap": {"Regions": {"7": {"RegionID": 7,
            "RegionCode": "r7", "RegionName": "Seven", "Nodes": []}}}}"#,
        ]);
        projection.project(SessionOpen::Fresh, &first);
        let scored = next(&first, r#"{"DERPMap": {"HomeParams": {}}}"#);
        let kept = projection.project(SessionOpen::Continuing, &scored);
        assert!(kept.derp.is_none(), "nil regions keep the previous ones");
        let emptied = projection.project(
            SessionOpen::Continuing,
            &next(&scored, r#"{"DERPMap": {"Regions": {}}}"#),
        );
        assert_eq!(emptied.derp, Some(ts_control::DerpMap::default()));
    }

    /// Review 88 M5 (design §2d.5): a continuing map that changes one peer sends that row and the
    /// removal as the diff, with the whole set, sharing the fold's rows, for the tracker's full
    /// admission. A session's first map sends the whole set.
    #[test]
    fn a_continuing_map_sends_its_row_diff_and_the_whole_set() {
        let mut projection = LegacyProjection::default();
        let first = map(&[&format!(
            r#"{{"Node": {{"ID": 1}}, "Peers": [{PEER}, {PEER_6}]}}"#
        )]);
        let opening = projection.project(SessionOpen::Fresh, &first);
        assert!(matches!(opening.peer_update, Some(PeerUpdate::Full(ref p)) if p.len() == 2));

        let moved = next(
            &first,
            r#"{"PeersChangedPatch": [{"NodeID": 5, "Endpoints": ["192.0.2.9:41641"]}],
            "PeersRemoved": [6]}"#,
        );
        let update = projection.project(SessionOpen::Continuing, &moved);
        let Some(PeerUpdate::Rebuild {
            upsert,
            remove,
            all,
        }) = update.peer_update
        else {
            panic!("a continuing map is a row diff: {:?}", update.peer_update);
        };
        assert_eq!(upsert.iter().map(|n| n.id).collect::<Vec<_>>(), [5]);
        assert_eq!(
            upsert[0].underlay_addresses,
            ["192.0.2.9:41641".parse().unwrap()]
        );
        assert_eq!(remove, [6]);
        assert!(
            Arc::ptr_eq(&all, &moved.peers),
            "the whole set is the fold's"
        );
        assert!(update.node.is_none() && update.packetfilter.is_none());

        let resumed = projection.project(SessionOpen::Resumed, &moved);
        assert!(
            matches!(resumed.peer_update, Some(PeerUpdate::Full(ref p)) if p.len() == 1),
            "a resumed session's first map restates the set"
        );
    }
}

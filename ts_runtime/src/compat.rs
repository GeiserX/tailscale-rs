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
            for (name, chunk) in map.packet_filter.chunks() {
                named.insert(name.into(), Some((*chunk.rules).clone()));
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

/// Merge `later` into `earlier`, two updates [`LegacyProjection::project`] made in turn, into the
/// one update that leaves a subscriber where the two applied in order leave it. `Err` hands both
/// back when they cannot be merged: either carries a per-frame field the projection never sets (a
/// session handle or sequence number, a keep-alive, a ping, a URL, a dial plan, legacy peer
/// patches, online or last-seen flips, a control time), or a pair of changes this merge does not
/// combine (a filter update that does not restate the whole filter after another one, a
/// [`PeerUpdate::Delta`] with a `Rebuild`).
///
/// This is Go's `canSkipStatus` for the maps the control runner holds while a Tailnet-Lock sync
/// runs ([`MapHold`](crate::control_runner::MapHold)): Go's status queue keeps only the newer of two
/// adjacent netmaps (`control/controlclient/auto.go:797-835`), and each of these updates is the
/// change to a whole folded netmap, so the merge is the newer map's change from what the subscribers
/// held before the older one. The peer set is the newer one; its diff names every row either
/// update changed and every row that left and did not come back. A field the later update leaves
/// unchanged keeps the earlier update's value. User profiles accumulate, as the subscribers
/// accumulate them, except after a later whole peer set, whose profiles replace the table. The
/// netmap-cache acknowledgement of the later update stands for the earlier one's frames too
/// ([`ts_control::NetmapCacheAck::absorb`]).
#[allow(
    clippy::result_large_err,
    reason = "the error hands both updates back unchanged, to be published in turn"
)]
pub(crate) fn merge(
    earlier: StateUpdate,
    later: StateUpdate,
) -> Result<StateUpdate, (StateUpdate, StateUpdate)> {
    fn per_frame(u: &StateUpdate) -> bool {
        u.session_handle.is_some()
            || u.seq != 0
            || u.keep_alive
            || u.ping.is_some()
            || u.pop_browser_url.is_some()
            || u.dial_plan.is_some()
            || !u.peer_patches.is_empty()
            || !u.online_change.is_empty()
            || !u.peer_seen_change.is_empty()
            || u.control_time.is_some()
    }
    let restates_filter = |u: &StateUpdate| {
        u.packetfilter.as_ref().is_some_and(|(_, named)| {
            named
                .get(ts_packetfilter::CLEAR_MAP_KEY)
                .is_some_and(Option::is_none)
        })
    };
    let peers_merge = matches!(
        (&earlier.peer_update, &later.peer_update),
        (_, None | Some(PeerUpdate::Full(_)))
            | (None | Some(PeerUpdate::Full(_)), _)
            | (
                Some(PeerUpdate::Rebuild { .. }),
                Some(PeerUpdate::Rebuild { .. })
            )
    );
    if per_frame(&earlier)
        || per_frame(&later)
        || !peers_merge
        || (earlier.packetfilter.is_some()
            && later.packetfilter.is_some()
            && !restates_filter(&later))
    {
        return Err((earlier, later));
    }

    // A whole peer set (a new session's first map) makes the peer tracker replace its profile
    // table with the update's profiles, so the earlier update's profiles go, even when it has none.
    let later_restates = matches!(later.peer_update, Some(PeerUpdate::Full(_)));
    let StateUpdate {
        derp,
        node,
        peer_update,
        user_profiles,
        packetfilter,
        cap_grants,
        dns_config,
        ssh_policy,
        tka,
        netmap_cache,
        ..
    } = earlier;
    let peer_update = match (peer_update, later.peer_update) {
        (earlier, None) => earlier,
        (_, Some(PeerUpdate::Full(rows))) => Some(PeerUpdate::Full(rows)),
        (None, later) => later,
        (Some(PeerUpdate::Full(_)), Some(PeerUpdate::Rebuild { all, .. })) => Some(
            PeerUpdate::Full(all.values().map(|row| (**row).clone()).collect()),
        ),
        (Some(PeerUpdate::Full(rows)), Some(PeerUpdate::Delta { upsert, remove })) => {
            let mut set: BTreeMap<_, _> = rows.into_iter().map(|row| (row.id, row)).collect();
            for id in remove {
                set.remove(&id);
            }
            set.extend(upsert.into_iter().map(|row| (row.id, row)));
            Some(PeerUpdate::Full(set.into_values().collect()))
        }
        (
            Some(PeerUpdate::Rebuild {
                upsert: first,
                remove: gone,
                ..
            }),
            Some(PeerUpdate::Rebuild {
                upsert,
                remove,
                all,
            }),
        ) => {
            let changed: std::collections::BTreeSet<_> =
                first.iter().chain(&upsert).map(|row| row.id).collect();
            let upsert = changed
                .iter()
                .filter_map(|id| all.get(id))
                .map(|row| (**row).clone())
                .collect();
            let mut remove: Vec<_> = gone
                .into_iter()
                .chain(remove)
                .filter(|id| !all.contains_key(id))
                .collect();
            remove.sort_unstable();
            remove.dedup();
            Some(PeerUpdate::Rebuild {
                upsert,
                remove,
                all,
            })
        }
        _ => unreachable!("checked above"),
    };
    let user_profiles = if later_restates {
        later.user_profiles
    } else if later.user_profiles.is_empty() {
        user_profiles
    } else if user_profiles.is_empty() {
        later.user_profiles
    } else {
        // Subscribers accumulate profiles: a later profile replaces an earlier one with its id.
        let mut by_id: BTreeMap<_, _> = user_profiles.into_iter().map(|p| (p.id, p)).collect();
        by_id.extend(later.user_profiles.into_iter().map(|p| (p.id, p)));
        by_id.into_values().collect()
    };
    let (packetfilter, cap_grants) = if later.packetfilter.is_some() {
        (later.packetfilter, later.cap_grants)
    } else {
        (packetfilter, cap_grants)
    };
    let netmap_cache = match (netmap_cache, later.netmap_cache) {
        (Some(earlier), Some(mut ack)) => {
            ack.absorb(&earlier);
            Some(ack)
        }
        (earlier, later) => later.or(earlier),
    };
    Ok(StateUpdate {
        derp: later.derp.or(derp),
        node: later.node.or(node),
        peer_update,
        user_profiles,
        packetfilter,
        cap_grants,
        dns_config: later.dns_config.or(dns_config),
        ssh_policy: later.ssh_policy.or(ssh_policy),
        tka: later.tka.or(tka),
        netmap_cache,
        ..later
    })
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

    /// A filter with a rule that Go refuses allows nothing, not what its other rules allow.
    #[test]
    fn a_refused_filter_is_published_empty() {
        let mut projection = LegacyProjection::default();
        let refused = map(&[r#"{"Node": {"ID": 1}, "PacketFilters": {
            "good": [{"SrcIPs": ["*"],
                "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}],
            "bad": [{"SrcIPs": ["10.0.0.0"], "SrcBits": [8],
                "DstPorts": [{"IP": "*", "Ports": {"First": 22, "Last": 22}}]}]}}"#]);
        let update = projection.project(SessionOpen::Fresh, &refused);
        let (base, named) = update.packetfilter.expect("the filter is published");
        assert!(base.is_none());
        assert_eq!(named.into_iter().collect::<Vec<_>>(), [("*".into(), None)]);
        assert_eq!(update.cap_grants, Some(Vec::new()));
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

    /// The maps the control runner holds during a Tailnet-Lock sync are merged ([`merge`]): the
    /// result leaves a subscriber where the updates applied in turn leave it. The peer diff names
    /// each row either update changed that is still in the newer set, and each row that left and
    /// did not come back; a field the later update leaves unchanged keeps the earlier value.
    #[test]
    fn merged_updates_restate_the_newest_map_against_what_came_before() {
        let mut projection = LegacyProjection::default();
        let first = map(&[&format!(
            r#"{{"Node": {{"ID": 1}}, "Peers": [{PEER}, {PEER_6}],
            "DNSConfig": {{"Domains": ["a.example"]}}}}"#
        )]);
        projection.project(SessionOpen::Fresh, &first);
        // 6 leaves and the DNS configuration changes.
        let m1 = next(
            &first,
            r#"{"PeersRemoved": [6], "DNSConfig": {"Domains": ["b.example"]}}"#,
        );
        // 6 comes back and 5 moves.
        let m2 = next(
            &m1,
            &format!(
                r#"{{"PeersChanged": [{PEER_6}],
                "PeersChangedPatch": [{{"NodeID": 5, "Endpoints": ["192.0.2.1:1"]}}]}}"#
            ),
        );
        // 5 leaves.
        let m3 = next(&m2, r#"{"PeersRemoved": [5]}"#);
        let updates = [&m1, &m2, &m3].map(|m| projection.project(SessionOpen::Continuing, m));

        let merged = updates
            .into_iter()
            .reduce(|a, b| merge(a, b).expect("projected updates merge"))
            .unwrap();
        let Some(PeerUpdate::Rebuild {
            upsert,
            remove,
            all,
        }) = &merged.peer_update
        else {
            panic!("a rebuild: {:?}", merged.peer_update);
        };
        assert!(Arc::ptr_eq(all, &m3.peers), "the newest set");
        assert_eq!(
            upsert.iter().map(|row| row.id).collect::<Vec<_>>(),
            [6],
            "6 came back; 5 changed but left"
        );
        assert_eq!(remove, &[5], "5 left; 6 left and came back");
        assert_eq!(
            merged.dns_config.map(|dns| dns.search_domains),
            Some(vec!["b.example".to_string()]),
            "the change the later updates did not repeat"
        );

        // A per-frame field the projection never sets is not merged away.
        let quiet = || projection_of(&m3);
        let keep_alive = StateUpdate {
            keep_alive: true,
            ..quiet()
        };
        assert!(
            merge(quiet(), keep_alive).is_err(),
            "a per-frame field is never merged away"
        );
        // A filter change that does not restate the whole filter is not merged over another one.
        let filter = |named: BTreeMap<String, Option<ts_packetfilter::Ruleset>>| StateUpdate {
            packetfilter: Some((None, named)),
            ..quiet()
        };
        let clear = || BTreeMap::from([(ts_packetfilter::CLEAR_MAP_KEY.to_string(), None)]);
        let partial = BTreeMap::from([("chunk".to_string(), None)]);
        assert!(merge(filter(clear()), filter(partial)).is_err());
        let restated = merge(filter(BTreeMap::new()), filter(clear())).expect("restated");
        assert_eq!(restated.packetfilter.map(|(_, named)| named), Some(clear()));
    }

    /// A map poll that reconnects while the maps are held opens a new session, whose first map
    /// restates the whole peer set. The peer tracker then replaces its profile table with that
    /// map's profiles, so the merge keeps only the new session's profiles, even none: an earlier
    /// session's profile must not answer `WhoIs` for this one.
    #[test]
    fn a_new_session_merged_after_an_old_map_keeps_only_its_own_profiles() {
        let mut projection = LegacyProjection::default();
        let opening = || map(&[&format!(r#"{{"Node": {{"ID": 1}}, "Peers": [{PEER}]}}"#)]);
        let first = opening();
        projection.project(SessionOpen::Fresh, &first);
        let old = projection.project(
            SessionOpen::Continuing,
            &next(
                &first,
                r#"{"UserProfiles": [{"ID": 7, "LoginName": "old@example.com"}]}"#,
            ),
        );
        assert_eq!(old.user_profiles.len(), 1, "the old session's profile");
        let new = projection.project(SessionOpen::Fresh, &opening());
        assert!(new.user_profiles.is_empty());

        let merged = merge(old, new).expect("projected updates merge");
        assert!(matches!(merged.peer_update, Some(PeerUpdate::Full(_))));
        assert!(
            merged.user_profiles.is_empty(),
            "the old session's profile is dropped: {:?}",
            merged.user_profiles
        );
    }

    /// The hold most often merges a session's first map with the continuing maps after it. Nothing
    /// was published for the first map, so the merge restates the whole newest peer set, and each
    /// field two updates both carry takes the later value: the subscribers end where the updates
    /// applied in turn leave them. Profiles from two continuing updates accumulate, and the
    /// netmap-cache acknowledgement stands for both frames, so the cache is still written.
    #[tokio::test]
    async fn a_merge_keeps_what_the_updates_applied_in_turn_leave() {
        let mut projection = LegacyProjection::default();
        let first = map(&[&format!(
            r#"{{"Node": {{"ID": 1, "StableID": "self-a"}}, "Peers": [{PEER}],
            "DNSConfig": {{"Domains": ["a.example"]}}}}"#
        )]);
        let whole = projection.project(SessionOpen::Fresh, &first);
        let m1 = next(
            &first,
            &format!(
                r#"{{"Node": {{"ID": 1, "StableID": "self-b"}}, "PeersChanged": [{PEER_6}],
                "DNSConfig": {{"Domains": ["b.example"]}}}}"#
            ),
        );
        let continuing = projection.project(SessionOpen::Continuing, &m1);

        let merged = merge(whole, continuing).expect("projected updates merge");
        let Some(PeerUpdate::Full(rows)) = &merged.peer_update else {
            panic!(
                "the first map was never published, so the whole set: {:?}",
                merged.peer_update
            );
        };
        assert_eq!(rows.iter().map(|row| row.id).collect::<Vec<_>>(), [5, 6]);
        assert_eq!(
            merged.node.map(|node| node.stable_id.0),
            Some("self-b".to_string()),
            "the later self node"
        );
        assert_eq!(
            merged.dns_config.map(|dns| dns.search_domains),
            Some(vec!["b.example".to_string()]),
            "the later DNS configuration"
        );

        // Two continuing updates: the subscribers accumulate profiles, so the merge keeps both.
        let quiet = || projection_of(&m1);
        let profile = |id, login: &str| UserProfile {
            id,
            login_name: login.to_string(),
            display_name: None,
            profile_pic_url: None,
            groups: Vec::new(),
        };
        let with = |profiles| StateUpdate {
            user_profiles: profiles,
            ..quiet()
        };
        let merged = merge(
            with(vec![profile(7, "seven@example.com")]),
            with(vec![profile(8, "eight@example.com")]),
        )
        .expect("continuing updates merge");
        assert_eq!(
            merged
                .user_profiles
                .iter()
                .map(|p| p.id)
                .collect::<Vec<_>>(),
            [7, 8],
            "both profiles"
        );

        // A per-frame field the projection never sets is never merged away, in either update.
        let per_frame: [(&str, &dyn Fn() -> StateUpdate); 5] = [
            ("session_handle", &|| StateUpdate {
                session_handle: Some("h".into()),
                ..quiet()
            }),
            ("seq", &|| StateUpdate { seq: 1, ..quiet() }),
            ("online_change", &|| StateUpdate {
                online_change: BTreeMap::from([(5, true)]),
                ..quiet()
            }),
            ("peer_seen_change", &|| StateUpdate {
                peer_seen_change: BTreeMap::from([(5, true)]),
                ..quiet()
            }),
            ("control_time", &|| StateUpdate {
                control_time: Some(chrono::DateTime::UNIX_EPOCH),
                ..quiet()
            }),
        ];
        for (field, update) in per_frame {
            assert!(merge(quiet(), update()).is_err(), "a later {field}");
            assert!(merge(update(), quiet()).is_err(), "an earlier {field}");
        }

        // The later acknowledgement stands for the earlier frame, a session's first, so the cache
        // is written once the merged update is installed. Alone it would follow no installed
        // frame, and the writer would take the merge for a missed update and discard the cache.
        let dir =
            std::env::temp_dir().join(format!("ts-rs-merged-cache-ack-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        let fold = |frame: &[u8]| {
            writer
                .fold(frame, chrono::DateTime::UNIX_EPOCH)
                .expect("an acknowledgement")
        };
        let opened = fold(
            br#"{"Node": {"ID": 1, "StableID": "self-1", "Addresses": ["100.64.0.1/32"],
                          "CapMap": {"cache-network-maps": null}}}"#,
        );
        let changed = fold(br#"{"DNSConfig": {"Domains": ["b.example"]}}"#);
        let acked = |ack| StateUpdate {
            netmap_cache: Some(ack),
            ..quiet()
        };
        let merged = merge(acked(opened), acked(changed)).expect("continuing updates merge");
        merged
            .netmap_cache
            .expect("the later acknowledgement")
            .installed()
            .await;
        let written = cache.path().exists();
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            written,
            "the merged frames are installed, so the cache is written"
        );
    }

    /// A continuing update of `map` against itself: an empty diff and nothing else.
    fn projection_of(map: &FoldedMap) -> StateUpdate {
        let mut projection = LegacyProjection::default();
        projection.project(SessionOpen::Fresh, map);
        projection.project(SessionOpen::Continuing, map)
    }
}

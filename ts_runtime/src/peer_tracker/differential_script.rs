//! The frame scripts and the observation recorder of the differential test of the peer tracker.
//!
//! **This file is byte-identical in both trees** (the branch and the scratch copy of its base the
//! recordings were taken on): the scripts, the recorder and the transcript format are shared, and
//! only a [`Driver`] differs. The base driver hands the tracker the `Arc<StateUpdate>` the runner
//! published for a map; the branch driver sends `Install` / `Reset` exactly as the runner does.
//! Each script's transcript is what the tracker did, observed from outside: every `PeerState` it
//! published (upserts and deletions as control IDs, the installed rows with their liveness), the
//! peer watch, the netmap cache on disk after the ordered worker finished, whether a parked query
//! was answered, and the installed rows with their `PeerId` continuity.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use kameo::{
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use tokio::sync::watch;
use ts_control::{
    ControlTimeSample, Epoch, FoldedMap, NetmapCacheAck, NetmapCacheWriter, SessionOpen,
};
use ts_keys::DiscoPublicKey;
use ts_tka::NodeKeySignature;
use ts_transport::PeerId;

use crate::{
    dataplane::PeerDiscoKeyAdvertisement,
    direct::DiscoKeyObserved,
    peer_tracker::{
        AllPeers, ExpiryTimerFired, FlushNetmapCache, GetStatus, PeerByTailnetIp, PeerDb,
        PeerState, PeerTracker, RepublishState, WatchNetmap, Whois,
        tka_tests::{authority_trusting, test_env_booted_as_the_cached_node},
    },
};

/// The real wall clock, in whole seconds.
fn real_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs() as i64
}

/// A time `secs` after the clock now (the test clock if installed), read when a frame is resolved.
pub(super) fn after(secs: i64) -> chrono::DateTime<chrono::Utc> {
    let now = match crate::peer_tracker::test_clock::now() {
        Some(now) => now.timestamp(),
        None => real_secs(),
    };
    chrono::DateTime::from_timestamp(now + secs, 0).expect("a valid time")
}

fn at(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(secs, 0).expect("a valid time")
}

fn rfc3339(at: chrono::DateTime<chrono::Utc>) -> String {
    use chrono::{Datelike as _, Timelike as _};
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        at.year(),
        at.month(),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// Replace each `@in:N@` of a frame with the time N seconds after the moment the first frame
/// naming N is resolved, and the same time for every later use of N: a frame that restates a peer
/// restates its expiry too.
pub(super) fn resolve(frame: &str, times: &mut HashMap<i64, String>) -> String {
    let mut out = String::new();
    let mut rest = frame;
    while let Some(start) = rest.find("@in:") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 4..];
        let end = tail.find('@').expect("a closing @");
        let secs: i64 = tail[..end].parse().expect("seconds");
        out.push_str(times.entry(secs).or_insert_with(|| rfc3339(after(secs))));
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

fn hex32(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

/// The signing keys the scripts use: the lock's trusted key and a second one, and the pivot a
/// rotation chain starts from.
pub(super) fn trusted() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}
pub(super) fn other_trusted() -> SigningKey {
    SigningKey::from_bytes(&[43u8; 32])
}
fn pivot() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

/// The node key of the peer whose key is the pivot, which a rotation successor obsoletes.
pub(super) const PIVOT_KEY: u8 = 0;
pub(super) const SUCCESSOR_KEY: u8 = 4;

/// One peer of a frame.
#[derive(Clone)]
pub(super) struct P {
    pub id: i64,
    pub key: u8,
    /// A raw node key, when it is not `[key; 32]` (the pivot's).
    pub raw_key: Option<[u8; 32]>,
    /// Seconds from the moment the frame is delivered.
    pub expiry: Option<i64>,
    /// The signature the row carries, when it is under a lock.
    pub sig: Option<Vec<u8>>,
    pub disco: Option<u8>,
    pub endpoint: bool,
    pub tagged: bool,
    /// The owning user id, when the row carries one.
    pub user: Option<i64>,
    /// The stable ID's number, when it is not the control ID's.
    pub stable: Option<i64>,
    /// The `Online` the row carries.
    pub online: Option<bool>,
    /// The `LastSeen` the row carries, as seconds since the Unix epoch.
    pub last_seen: Option<i64>,
}

impl P {
    pub(super) fn new(id: i64, key: u8) -> Self {
        Self {
            id,
            key,
            raw_key: None,
            expiry: None,
            sig: None,
            disco: None,
            endpoint: true,
            tagged: false,
            user: None,
            stable: None,
            online: None,
            last_seen: None,
        }
    }

    pub(super) fn online(mut self, online: bool) -> Self {
        self.online = Some(online);
        self
    }

    pub(super) fn last_seen(mut self, secs: i64) -> Self {
        self.last_seen = Some(secs);
        self
    }

    /// The row's `StableID` is `node{stable}`, shared with another row's.
    pub(super) fn stable_as(mut self, stable: i64) -> Self {
        self.stable = Some(stable);
        self
    }

    pub(super) fn expiring(mut self, secs: i64) -> Self {
        self.expiry = Some(secs);
        self
    }

    pub(super) fn disco(mut self, key: u8) -> Self {
        self.disco = Some(key);
        self
    }

    /// Signed directly by `signer`.
    pub(super) fn signed(mut self, signer: &SigningKey) -> Self {
        let key = self.node_key();
        self.sig = Some(NodeKeySignature::sign_direct(&key, signer).serialize());
        self
    }

    /// The pivot peer: its node key is the pivot's, signed directly.
    pub(super) fn pivot(id: i64, signer: &SigningKey) -> Self {
        let mut p = Self::new(id, PIVOT_KEY);
        p.raw_key = Some(pivot().verifying_key().to_bytes());
        p.signed(signer)
    }

    /// The rotation successor of [`pivot`](Self::pivot): obsoletes it while it is live under a lock.
    pub(super) fn successor(id: i64, signer: &SigningKey) -> Self {
        let mut p = Self::new(id, SUCCESSOR_KEY);
        let key = p.node_key();
        p.sig = Some(NodeKeySignature::sign_rotation(&key, signer, &pivot()).serialize());
        p
    }

    fn node_key(&self) -> [u8; 32] {
        self.raw_key.unwrap_or([self.key; 32])
    }

    pub(super) fn json(&self) -> String {
        let mut fields = vec![
            format!(r#""ID": {}"#, self.id),
            format!(r#""StableID": "node{}""#, self.stable.unwrap_or(self.id)),
            format!(r#""Name": "node{}.example.ts.net.""#, self.id),
            format!(
                r#""Key": "nodekey:{}""#,
                self.node_key()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
            format!(
                r#""Addresses": ["192.0.2.{}/32", "2001:db8::{:x}/128"]"#,
                10 + self.id,
                self.id
            ),
        ];
        if self.endpoint {
            fields.push(format!(
                r#""Endpoints": ["192.0.2.{}:41641"]"#,
                100 + self.id
            ));
            fields.push(r#""HomeDERP": 3"#.to_string());
        }
        if let Some(secs) = self.expiry {
            fields.push(format!(r#""KeyExpiry": "@in:{secs}@""#));
        }
        if let Some(sig) = &self.sig {
            fields.push(format!(
                r#""KeySignature": "{}""#,
                base64::engine::general_purpose::STANDARD.encode(sig)
            ));
        }
        if let Some(disco) = self.disco {
            fields.push(format!(r#""DiscoKey": "discokey:{}""#, hex32(disco)));
        }
        if self.tagged {
            fields.push(r#""Tags": ["tag:t"]"#.to_string());
        }
        if let Some(user) = self.user {
            fields.push(format!(r#""User": {user}"#));
        }
        if let Some(online) = self.online {
            fields.push(format!(r#""Online": {online}"#));
        }
        if let Some(secs) = self.last_seen {
            fields.push(format!(r#""LastSeen": "{}""#, rfc3339(at(secs))));
        }
        format!("{{{}}}", fields.join(", "))
    }
}

/// The self node every script's map carries. It is granted the netmap cache.
pub(super) fn self_json() -> String {
    r#"{"ID": 1, "StableID": "node1", "Name": "node1.example.ts.net.",
        "Key": "nodekey:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "Addresses": ["192.0.2.1/32", "2001:db8::1/128"],
        "CapMap": {"cache-network-maps": null}}"#
        .to_string()
}

/// A whole map frame: self and these peers.
pub(super) fn whole(peers: &[P]) -> String {
    format!(
        r#"{{"Node": {}, "Peers": [{}]}}"#,
        self_json(),
        peers.iter().map(P::json).collect::<Vec<_>>().join(", ")
    )
}

/// A frame that changes (or adds) these peers.
pub(super) fn changed(peers: &[P]) -> String {
    format!(
        r#"{{"PeersChanged": [{}]}}"#,
        peers.iter().map(P::json).collect::<Vec<_>>().join(", ")
    )
}

/// One `PeersChangedPatch` entry: the fields of control peer `id` it changes.
#[derive(Clone, Default)]
pub(super) struct Patch {
    pub id: i64,
    pub endpoints: Option<Vec<String>>,
    pub derp: Option<u32>,
    pub online: Option<bool>,
    pub last_seen: Option<i64>,
}

impl Patch {
    pub(super) fn of(id: i64) -> Self {
        Self {
            id,
            ..Self::default()
        }
    }

    pub(super) fn endpoint(mut self, last: u8) -> Self {
        self.endpoints = Some(vec![format!("192.0.2.{last}:41641")]);
        self
    }

    pub(super) fn derp(mut self, region: u32) -> Self {
        self.derp = Some(region);
        self
    }

    pub(super) fn online(mut self, online: bool) -> Self {
        self.online = Some(online);
        self
    }

    pub(super) fn last_seen(mut self, secs: i64) -> Self {
        self.last_seen = Some(secs);
        self
    }

    fn json(&self) -> String {
        let mut fields = vec![format!(r#""NodeID": {}"#, self.id)];
        if let Some(eps) = &self.endpoints {
            fields.push(format!(
                r#""Endpoints": [{}]"#,
                eps.iter()
                    .map(|e| format!("\"{e}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if let Some(region) = self.derp {
            fields.push(format!(r#""DERPRegion": {region}"#));
        }
        if let Some(online) = self.online {
            fields.push(format!(r#""Online": {online}"#));
        }
        if let Some(secs) = self.last_seen {
            fields.push(format!(r#""LastSeen": "{}""#, rfc3339(at(secs))));
        }
        format!("{{{}}}", fields.join(", "))
    }
}

/// A frame of in-place patches (`PeersChangedPatch`).
pub(super) fn patched(patches: &[Patch]) -> String {
    format!(
        r#"{{"PeersChangedPatch": [{}]}}"#,
        patches
            .iter()
            .map(Patch::json)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// A frame of `OnlineChange` entries.
pub(super) fn online_change(changes: &[(i64, bool)]) -> String {
    format!(
        r#"{{"OnlineChange": {{{}}}}}"#,
        changes
            .iter()
            .map(|(id, on)| format!(r#""{id}": {on}"#))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// A frame of `PeerSeenChange` entries (`true` stamps the peer seen now).
pub(super) fn seen_change(changes: &[(i64, bool)]) -> String {
    format!(
        r#"{{"PeerSeenChange": {{{}}}}}"#,
        changes
            .iter()
            .map(|(id, seen)| format!(r#""{id}": {seen}"#))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// A frame that removes these control IDs.
pub(super) fn removed(ids: &[i64]) -> String {
    format!(
        r#"{{"PeersRemoved": [{}]}}"#,
        ids.iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// A map that carries only a DNS config: nothing the tracker publishes, but the cache's content
/// follows it, so skipping its acknowledgement is visible.
pub(super) fn dns_only(n: u32) -> String {
    format!(r#"{{"DNSConfig": {{"Domains": ["dns{n}.example.ts.net"]}}}}"#)
}

/// What the lock's authority cell holds.
#[derive(Clone, Copy, Debug)]
pub(super) enum Lock {
    /// No lock.
    Off,
    /// An authority trusting [`trusted`].
    Trusting,
    /// An authority trusting [`other_trusted`] only.
    Other,
}

/// One step of a script.
#[derive(Clone)]
pub(super) enum Step {
    /// A map the runner accepted: `frame` folded on the running map (on an empty one for `Fresh`).
    Map {
        open: SessionOpen,
        frame: String,
        ack: bool,
    },
    /// A cold-start replay of the netmap cache: `frame` is written to the cache as a live node
    /// writes it, and the runner's own replay function reads it back.
    Replay { frame: String },
    /// Control's clock, `ahead` seconds ahead of the local one, on the control-time cell.
    Sample { ahead: i64 },
    /// The expiry timer fires.
    Timer,
    /// The authority cell changes.
    Authority(Lock),
    /// A logout: the epoch moves.
    Logout,
    /// A TSMP disco-key advertisement of control peer `peer`.
    Tsmp { peer: i64, key: u8 },
    /// A disco frame observed from control peer `peer` under `key`.
    Observed { peer: i64, key: u8 },
    /// Park the queries a client makes before the first map.
    Query,
    /// The test clock (tokio's paused time and the wall clock that follows it) moves on by this
    /// many milliseconds, so a wall-clock expiry crosses without any real waiting.
    Advance(u64),
    /// `RepublishState`.
    Republish,
}

/// A named script and the tag of the behaviour change it carries, if any.
pub(super) struct Script {
    pub name: &'static str,
    pub allowance: Option<&'static str>,
    pub steps: Vec<(&'static str, Step)>,
}

fn map(label: &'static str, open: SessionOpen, frame: String, ack: bool) -> (&'static str, Step) {
    (label, Step::Map { open, frame, ack })
}

fn fresh(label: &'static str, frame: String) -> (&'static str, Step) {
    map(label, SessionOpen::Fresh, frame, true)
}

fn cont(label: &'static str, frame: String) -> (&'static str, Step) {
    map(label, SessionOpen::Continuing, frame, true)
}

/// Every script, the tagged ones last.
pub(super) fn scripts() -> Vec<Script> {
    let k1 = trusted();
    let hour = 3600;
    let mut out = Vec::new();

    out.push(Script {
        name: "open_with_self_and_a_then_a_dns_only_frame",
        allowance: None,
        steps: vec![
            ("park the first queries", Step::Query),
            fresh("open: self and A", whole(&[P::new(2, 2)])),
            cont("a DNS-only frame", dns_only(1)),
            map(
                "a second DNS-only frame, no acknowledgement",
                SessionOpen::Continuing,
                dns_only(2),
                false,
            ),
        ],
    });

    out.push(Script {
        name: "fresh_continuing_add_remove_then_resumed_with_unchanged_self",
        allowance: None,
        steps: vec![
            fresh("fresh: A and B", whole(&[P::new(2, 2), P::new(3, 3)])),
            cont("continuing: add C", changed(&[P::new(4, 4)])),
            cont("continuing: remove B", removed(&[3])),
            map(
                "continuing: change A's endpoint",
                SessionOpen::Continuing,
                changed(&[{
                    let mut a = P::new(2, 2);
                    a.endpoint = false;
                    a
                }]),
                true,
            ),
            map(
                "resumed: self restated unchanged",
                SessionOpen::Resumed,
                format!(r#"{{"Node": {}}}"#, self_json()),
                true,
            ),
            fresh("fresh again: only C", whole(&[P::new(4, 4)])),
        ],
    });

    out.push(Script {
        name: "quiet_continuing_map_watches_and_acks_without_a_peer_state",
        allowance: None,
        steps: vec![
            fresh("fresh: A", whole(&[P::new(2, 2)])),
            cont("continuing: A restated unchanged", changed(&[P::new(2, 2)])),
            cont("continuing: nothing at all", "{}".to_string()),
        ],
    });

    let cached = |frame: String| Step::Replay { frame };
    out.push(Script {
        name: "replay_with_peers_then_the_first_live_map",
        allowance: None,
        steps: vec![
            ("park the first queries", Step::Query),
            ("replay: self and A", cached(whole(&[P::new(2, 2)]))),
            fresh(
                "first live map: A and B",
                whole(&[P::new(2, 2), P::new(3, 3)]),
            ),
        ],
    });
    out.push(Script {
        name: "replay_metadata_only_then_the_first_live_map",
        allowance: None,
        steps: vec![
            ("park the first queries", Step::Query),
            (
                "replay: self and a DERP map, no peers key",
                cached(format!(
                    r#"{{"Node": {}, "DERPMap": {{"Regions": {{"3": {{"RegionID": 3, "RegionCode": "tst", "RegionName": "Test", "Nodes": []}}}}}}}}"#,
                    self_json()
                )),
            ),
            fresh("first live map: A", whole(&[P::new(2, 2)])),
        ],
    });
    out.push(Script {
        name: "replay_empty_peer_set_then_the_first_live_map",
        allowance: None,
        steps: vec![
            ("park the first queries", Step::Query),
            ("replay: self, empty peers", cached(whole(&[]))),
            fresh("first live map: A", whole(&[P::new(2, 2)])),
        ],
    });
    out.push(Script {
        name: "replay_withheld_peers_then_the_first_live_map",
        allowance: None,
        steps: vec![
            ("park the first queries", Step::Query),
            (
                "replay: lock-on frame, no chain, peers withheld",
                cached(format!(
                    r#"{{"TKAInfo": {{"Head": "{}", "Disabled": false}}, "Node": {}, "Peers": [{}]}}"#,
                    ts_tka::AumHash([7; 32]).to_base32(),
                    self_json(),
                    P::new(2, 2).json()
                )),
            ),
            fresh("first live map: A", whole(&[P::new(2, 2)])),
        ],
    });

    out.push(Script {
        name: "pending_queries_are_released_by_a_self_only_first_map",
        allowance: None,
        steps: vec![
            ("park the first queries", Step::Query),
            fresh(
                "first map: self only, no Peers",
                format!(r#"{{"Node": {}}}"#, self_json()),
            ),
            cont("continuing: A joins", changed(&[P::new(2, 2)])),
        ],
    });

    out.push(Script {
        name: "expiry_by_the_timer_and_by_a_clock_sample_unlocked",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A expires in two seconds, B in an hour, C never",
                whole(&[
                    P::new(2, 2).expiring(2),
                    P::new(3, 3).expiring(hour),
                    P::new(4, 4),
                ]),
            ),
            ("the wall clock crosses A's expiry", Step::Advance(2300)),
            ("the timer fires: A expires", Step::Timer),
            ("the timer fires again: nothing", Step::Timer),
            (
                "control's clock jumps two hours: B expires",
                Step::Sample { ahead: 7200 },
            ),
            cont("continuing: DNS only, after the expiries", dns_only(3)),
            cont(
                "continuing: A's key extended",
                changed(&[P::new(2, 2).expiring(7 * 86400)]),
            ),
        ],
    });

    let a_signed = P::new(2, 2).signed(&k1);
    let unsigned = P::new(3, 3);
    out.push(Script {
        name: "authority_enable_disable_with_a_rotation",
        allowance: None,
        steps: vec![
            fresh(
                "fresh, no lock: pivot, successor, signed, unsigned",
                whole(&[
                    P::pivot(5, &k1),
                    P::successor(6, &k1),
                    a_signed.clone(),
                    unsigned.clone(),
                ]),
            ),
            ("the lock turns on", Step::Authority(Lock::Trusting)),
            (
                "the same authority is written again",
                Step::Authority(Lock::Trusting),
            ),
            (
                "another authority that trusts neither signer's rows",
                Step::Authority(Lock::Other),
            ),
            ("the lock turns off", Step::Authority(Lock::Off)),
            ("the lock turns on again", Step::Authority(Lock::Trusting)),
            cont("continuing: DNS only under the lock", dns_only(4)),
        ],
    });

    out.push(Script {
        name: "tsmp_advert_then_a_restating_map",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A and B with control disco keys",
                whole(&[P::new(2, 2).disco(0x10), P::new(3, 3).disco(0x13)]),
            ),
            ("TSMP: A advertises 0x11", Step::Tsmp { peer: 2, key: 0x11 }),
            cont(
                "a map restating A's control key 0x10",
                changed(&[P::new(2, 2).disco(0x10)]),
            ),
            (
                "disco observed from A under 0x10",
                Step::Observed { peer: 2, key: 0x10 },
            ),
            cont(
                "a map restating control's 0x10 again",
                changed(&[P::new(2, 2).disco(0x10)]),
            ),
            cont(
                "control changes A's key to 0x12",
                changed(&[P::new(2, 2).disco(0x12)]),
            ),
            (
                "TSMP: B advertises the key control gave A (0x12)",
                Step::Tsmp { peer: 3, key: 0x12 },
            ),
            cont(
                "a whole map restating both",
                whole(&[P::new(2, 2).disco(0x12), P::new(3, 3).disco(0x13)]),
            ),
            ("republish", Step::Republish),
        ],
    });

    out.push(Script {
        name: "tsmp_key_that_control_gives_to_another_peer",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A with control key 0x10",
                whole(&[P::new(2, 2).disco(0x10)]),
            ),
            ("TSMP: A advertises 0x11", Step::Tsmp { peer: 2, key: 0x11 }),
            cont(
                "control gives B the key A advertised (0x11)",
                changed(&[P::new(3, 3).disco(0x11)]),
            ),
            cont(
                "a whole map restating A and B",
                whole(&[P::new(2, 2).disco(0x10), P::new(3, 3).disco(0x11)]),
            ),
            (
                "disco observed from A under 0x10",
                Step::Observed { peer: 2, key: 0x10 },
            ),
        ],
    });

    out.push(Script {
        name: "masked_control_key_changes_and_quiet_refilters_keep_the_inactive_key",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A with control key 0x10",
                whole(&[P::new(2, 2).disco(0x10)]),
            ),
            (
                "TSMP: A advertises 0x11 (active); control's 0x10 is inactive",
                Step::Tsmp { peer: 2, key: 0x11 },
            ),
            cont(
                "control restates 0x10: quiet",
                changed(&[P::new(2, 2).disco(0x10)]),
            ),
            (
                "a clock sample that changes nothing",
                Step::Sample { ahead: 0 },
            ),
            ("the timer fires: a quiet refilter", Step::Timer),
            cont(
                "control moves to 0x12: only the inactive key changes",
                changed(&[P::new(2, 2).disco(0x12)]),
            ),
            ("the timer fires again", Step::Timer),
            cont(
                "control restates 0x12: quiet",
                changed(&[P::new(2, 2).disco(0x12)]),
            ),
            (
                "TSMP: A advertises 0x12 (control's key)",
                Step::Tsmp { peer: 2, key: 0x12 },
            ),
        ],
    });

    // An expiry that breaks the node key starts the endpoint afresh; one that leaves the key bytes
    // as they were keeps it.
    let broken = ts_keys::node_public_with_bad_old_prefix([4u8; 32].into()).to_bytes();
    let mut shaped = P::new(3, 4).disco(0x13).expiring(hour);
    shaped.raw_key = Some(broken);
    out.push(Script {
        name: "expiry_breaks_the_key_and_the_disco_state_or_leaves_both",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A (live key) and B (key already in the broken shape), both expiring in an hour",
                whole(&[P::new(2, 2).disco(0x10).expiring(hour), shaped.clone()]),
            ),
            ("TSMP: A advertises 0x11", Step::Tsmp { peer: 2, key: 0x11 }),
            ("TSMP: B advertises 0x14", Step::Tsmp { peer: 3, key: 0x14 }),
            ("control's clock jumps two hours: both expire", Step::Sample { ahead: 7200 }),
            ("disco observed from B under its inactive key", Step::Observed { peer: 3, key: 0x13 }),
            cont("a map restating both: they are still expired", changed(&[P::new(2, 2).disco(0x10).expiring(hour), shaped.clone()])),
            cont("control extends A's key", changed(&[P::new(2, 2).disco(0x10).expiring(7 * 86400)])),
        ],
    });

    // A row already expired and restated with another expiry that is still past (a changed row,
    // so published, on both sides).
    out.push(Script {
        name: "an_expired_row_restated_with_another_past_expiry",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A expires in an hour",
                whole(&[P::new(2, 2).expiring(hour)]),
            ),
            (
                "control's clock jumps two hours: A expires",
                Step::Sample { ahead: 7200 },
            ),
            cont(
                "A restated with an expiry a second later, still past",
                changed(&[P::new(2, 2).expiring(hour + 1)]),
            ),
            cont(
                "A restated again, unchanged",
                changed(&[P::new(2, 2).expiring(hour + 1)]),
            ),
        ],
    });

    out.push(Script {
        name: "an_expired_row_with_a_disco_key_restated_with_another_past_expiry",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A with a disco key, expires in an hour",
                whole(&[P::new(2, 2).disco(0x10).expiring(hour)]),
            ),
            (
                "control's clock jumps two hours: A expires",
                Step::Sample { ahead: 7200 },
            ),
            cont(
                "A restated with an expiry a second later, still past",
                changed(&[P::new(2, 2).disco(0x10).expiring(hour + 1)]),
            ),
            cont(
                "A restated again, unchanged",
                changed(&[P::new(2, 2).disco(0x10).expiring(hour + 1)]),
            ),
        ],
    });

    let mut shaped2 = P::new(3, 4).disco(0x13).expiring(hour + 2);
    shaped2.raw_key = Some(broken);
    out.push(Script {
        name: "expired_rows_restated_with_other_past_expiries_after_disco_writes",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A and B (key already in the broken shape)",
                whole(&[P::new(2, 2).disco(0x10).expiring(hour), shaped.clone()]),
            ),
            ("TSMP: A advertises 0x11", Step::Tsmp { peer: 2, key: 0x11 }),
            ("TSMP: B advertises 0x14", Step::Tsmp { peer: 3, key: 0x14 }),
            (
                "control's clock jumps two hours: both expire",
                Step::Sample { ahead: 7200 },
            ),
            (
                "disco observed from B under its inactive key",
                Step::Observed { peer: 3, key: 0x13 },
            ),
            cont(
                "both restated with other, still past, expiries",
                changed(&[P::new(2, 2).disco(0x10).expiring(hour + 2), shaped2]),
            ),
        ],
    });

    // Who-is answers with the owner's groups, before and after a profile-only map.
    let profile = |groups: &str| {
        format!(
            r#""UserProfiles": [{{"ID": 1, "LoginName": "amelie@example.com", "DisplayName": "Amelie", "Groups": [{groups}]}}]"#
        )
    };
    let mut owned = P::new(2, 2);
    owned.user = Some(1);
    out.push(Script {
        name: "who_is_answers_carry_the_owner_groups",
        allowance: None,
        steps: vec![
            ("park the first queries", Step::Query),
            fresh(
                "first map: A owned by user 1, with its groups",
                format!(
                    r#"{{"Node": {}, {}, "Peers": [{}]}}"#,
                    self_json(),
                    profile(r#""group:eng", "eng@example.com""#),
                    owned.json()
                ),
            ),
            ("ask again after the first map", Step::Query),
            cont(
                "a profile-only map: the groups change",
                format!("{{{}}}", profile(r#""group:ops""#)),
            ),
            ("ask after the profile changed", Step::Query),
        ],
    });

    // A self node with the silent-disco attribute: it rides every snapshot.
    let silent_self = self_json().replace(
        r#""CapMap": {"cache-network-maps": null}"#,
        r#""CapMap": {"cache-network-maps": null, "silent-disco": null}"#,
    );
    out.push(Script {
        name: "silent_disco_rides_the_published_snapshots",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: self with silent-disco, and A",
                format!(
                    r#"{{"Node": {silent_self}, "Peers": [{}]}}"#,
                    P::new(2, 2).json()
                ),
            ),
            cont("a quiet map", "{}".to_string()),
            ("republish", Step::Republish),
            cont(
                "A changes: the snapshot still says silent",
                changed(&[P::new(2, 2).disco(0x10)]),
            ),
            fresh("fresh: self without it", whole(&[P::new(2, 2).disco(0x10)])),
        ],
    });

    // A TSMP key learned, then the row leaves under an authority and comes back, and a control ID
    // is retired and restated: each is a new endpoint.
    let signed_disco = P::new(2, 2).disco(0x10).signed(&k1);
    out.push(Script {
        name: "disco_state_across_an_authority_readmission_and_a_retired_control_id",
        allowance: None,
        steps: vec![
            fresh(
                "fresh, no lock: A signed, B unsigned, both with control keys",
                whole(&[signed_disco.clone(), P::new(3, 3).disco(0x13)]),
            ),
            ("TSMP: A advertises 0x11", Step::Tsmp { peer: 2, key: 0x11 }),
            ("TSMP: B advertises 0x14", Step::Tsmp { peer: 3, key: 0x14 }),
            (
                "the lock turns on: B leaves",
                Step::Authority(Lock::Trusting),
            ),
            ("TSMP: A advertises 0x12", Step::Tsmp { peer: 2, key: 0x12 }),
            (
                "the lock turns off: B is readmitted",
                Step::Authority(Lock::Off),
            ),
            (
                "A's control ID is retired",
                map("", SessionOpen::Continuing, removed(&[2]), true).1,
            ),
            cont(
                "A is restated under the same control ID",
                changed(std::slice::from_ref(&signed_disco)),
            ),
            (
                "TSMP: the new A advertises 0x15",
                Step::Tsmp { peer: 2, key: 0x15 },
            ),
        ],
    });

    // A expires with no lock; control then restates A under the same ID with the already-marked
    // form of its old key and a future expiry. The base's memo restores only the key control
    // sent, so the wire key is installed and nothing differs from the base.
    let broken_a = ts_keys::node_public_with_bad_old_prefix([2u8; 32].into()).to_bytes();
    let mut restated = P::new(2, 2).expiring(7 * 86400);
    restated.raw_key = Some(broken_a);
    out.push(Script {
        name: "a_restated_broken_key_is_the_wire_row_not_the_remembered_key",
        allowance: None,
        steps: vec![
            fresh(
                "fresh: A expires in an hour",
                whole(&[P::new(2, 2).expiring(hour)]),
            ),
            (
                "control's clock jumps two hours: A expires",
                Step::Sample { ahead: 7200 },
            ),
            cont(
                "control restates A with the marked form of its old key and a future expiry",
                changed(&[restated]),
            ),
            cont(
                "a map that restates it again",
                changed(&[{
                    let mut again = P::new(2, 2).expiring(7 * 86400);
                    again.raw_key = Some(broken_a);
                    again
                }]),
            ),
        ],
    });

    // In-place patches of the installed peers, under no lock and under a lock that trusts them:
    // a frame of patches changes only liveness or the endpoint fields, and every installed row
    // keeps the same `PeerId`.
    for (name, lock) in [
        ("patches_of_installed_peers_with_no_lock", false),
        ("patches_of_installed_peers_under_a_lock", true),
    ] {
        let (a, b) = if lock {
            (P::new(2, 2).signed(&k1), P::new(3, 3).signed(&k1))
        } else {
            (P::new(2, 2), P::new(3, 3))
        };
        let mut steps: Vec<(&'static str, Step)> = Vec::new();
        if lock {
            steps.push(("the lock is on", Step::Authority(Lock::Trusting)));
        }
        steps.extend([
            fresh("fresh: A and B", whole(&[a.clone(), b.clone()])),
            cont(
                "A's endpoints are patched",
                patched(&[Patch::of(2).endpoint(150)]),
            ),
            cont("B's home DERP is patched", patched(&[Patch::of(3).derp(7)])),
            cont("A comes online", online_change(&[(2, true)])),
            cont("B is seen", seen_change(&[(3, true)])),
            cont(
                "A goes offline with a LastSeen the patch supplies",
                patched(&[Patch::of(2).online(false).last_seen(1_717_200_000)]),
            ),
            cont(
                "a patch of a peer that is not installed",
                patched(&[Patch::of(99).endpoint(9)]),
            ),
            cont(
                "a patch that restates the installed values",
                patched(&[Patch::of(3).derp(7)]),
            ),
            cont(
                "a patch and a changed row in one frame",
                format!(
                    r#"{{"PeersChanged": [{}], "PeersChangedPatch": [{}]}}"#,
                    P::new(4, 4).signed(&k1).json(),
                    Patch::of(2).endpoint(151).json()
                ),
            ),
            cont(
                "B is restated with its liveness",
                changed(&[b.clone().online(true).last_seen(1_717_200_000)]),
            ),
            cont("a DNS-only frame after the patches", dns_only(8)),
        ]);
        out.push(Script {
            name,
            allowance: None,
            steps,
        });
    }

    // A patch of a peer the lock filters out installs nothing; one of its successor installs.
    let (a, b) = (P::pivot(2, &k1), P::successor(3, &k1));
    out.push(Script {
        name: "a_patch_of_a_filtered_peer_installs_nothing",
        allowance: None,
        steps: vec![
            ("the lock is on", Step::Authority(Lock::Trusting)),
            fresh("fresh: A and its successor B", whole(&[a, b])),
            cont(
                "the filtered A's endpoints are patched",
                patched(&[Patch::of(2).endpoint(150)]),
            ),
            cont(
                "B's endpoints are patched",
                patched(&[Patch::of(3).endpoint(151)]),
            ),
            cont("A comes online", online_change(&[(2, true)])),
            cont("a DNS-only frame", dns_only(9)),
        ],
    });

    // A patch after each pass that re-judges the installed rows: the clock, the timer, the
    // authority.
    out.push(Script {
        name: "patches_after_a_clock_a_timer_and_an_authority_pass",
        allowance: Some("backward-step"),
        steps: vec![
            fresh(
                "fresh: A expires in an hour, B is signed",
                whole(&[P::new(2, 2).expiring(hour), P::new(3, 3).signed(&k1)]),
            ),
            cont(
                "B's endpoints are patched",
                patched(&[Patch::of(3).endpoint(150)]),
            ),
            (
                "control's clock jumps two hours: A expires",
                Step::Sample { ahead: 7200 },
            ),
            cont(
                "the expired A's endpoints are patched",
                patched(&[Patch::of(2).endpoint(151)]),
            ),
            ("the timer fires", Step::Timer),
            cont("B is seen", seen_change(&[(3, true)])),
            (
                "the lock turns on: A is unsigned",
                Step::Authority(Lock::Trusting),
            ),
            cont("B's home DERP is patched", patched(&[Patch::of(3).derp(8)])),
            (
                "another authority trusts nobody here",
                Step::Authority(Lock::Other),
            ),
            cont(
                "B's endpoints are patched",
                patched(&[Patch::of(3).endpoint(152)]),
            ),
            ("the lock turns off", Step::Authority(Lock::Off)),
            cont("A comes online", online_change(&[(2, true)])),
            (
                "control's clock steps back to the local one",
                Step::Sample { ahead: 0 },
            ),
            cont("B goes online", online_change(&[(3, true)])),
        ],
    });

    // A tick under a lock. B (expiring) obsoletes A; the clock passes B's expiry. The timer
    // re-judges the installed rows only (Go's `handleNetmapExpiry`), so A stays out.
    let (a, b) = (P::pivot(2, &k1), P::successor(3, &k1).expiring(hour));
    let tick_frame = whole(&[a.clone(), b.clone()]);
    out.push(Script {
        name: "a_tick_under_a_lock_does_not_bring_the_filtered_predecessor_back",
        allowance: Some("tick-under-lock"),
        steps: vec![
            ("the lock is on", Step::Authority(Lock::Trusting)),
            fresh("fresh: A and its successor B", tick_frame.clone()),
            (
                "control's clock jumps two hours: B expires",
                Step::Sample { ahead: 7200 },
            ),
            ("the timer fires", Step::Timer),
            cont("a DNS-only map: the next map admits A", dns_only(5)),
        ],
    });

    // A backward control-time step after an unlocked expiry: the flag stays until the next install.
    out.push(Script {
        name: "a_backward_clock_step_does_not_restore_an_expired_peer",
        allowance: Some("backward-step"),
        steps: vec![
            fresh(
                "fresh: A expires in an hour",
                whole(&[P::new(2, 2).expiring(hour), P::new(3, 3)]),
            ),
            (
                "control's clock jumps two hours: A expires",
                Step::Sample { ahead: 7200 },
            ),
            (
                "control's clock steps back to the local one",
                Step::Sample { ahead: 0 },
            ),
            ("the timer fires", Step::Timer),
            cont("the next map judges A again", dns_only(6)),
        ],
    });

    // A logout withdraws every installed peer (Go `setNetMapLocked(nil)`).
    out.push(Script {
        name: "a_logout_deletes_every_installed_peer",
        allowance: Some("logout"),
        steps: vec![
            fresh("fresh: A and B", whole(&[P::new(2, 2), P::new(3, 3)])),
            ("logout", Step::Logout),
            (
                "the lock turns on after the logout",
                Step::Authority(Lock::Trusting),
            ),
            ("the timer fires after the logout", Step::Timer),
            ("republish", Step::Republish),
            fresh("the new session's first map: C", whole(&[P::new(4, 4)])),
        ],
    });

    out
}

/// What drives a tracker and differs between the trees.
#[allow(async_fn_in_trait)]
pub(super) trait Driver {
    /// Hand the tracker one map the runner accepted, as the runner hands it over.
    async fn map(
        h: &mut Harness,
        open: SessionOpen,
        folded: Arc<FoldedMap>,
        ack: Option<NetmapCacheAck>,
    );
    /// Run the runner's own cold-start replay over the cache `h.cache_dir` holds.
    async fn replay(h: &mut Harness);
    /// A logout: the epoch moves and the tracker is told.
    async fn logout(h: &mut Harness);
}

/// Records the `PeerState`s the tracker publishes, in the order the bus delivers them.
struct Tap(Arc<Mutex<Vec<Arc<PeerState>>>>);

impl kameo::Actor for Tap {
    type Args = Arc<Mutex<Vec<Arc<PeerState>>>>;
    type Error = crate::Error;
    async fn on_start(seen: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(seen))
    }
}

impl Message<Arc<PeerState>> for Tap {
    type Reply = ();
    async fn handle(&mut self, m: Arc<PeerState>, _: &mut Context<Self, Self::Reply>) {
        self.0.lock().unwrap().push(m);
    }
}

/// One `PeerState` a step published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StateObs {
    /// Control IDs, sorted; `"?"` for a `PeerId` no snapshot named.
    pub up: Vec<String>,
    pub del: Vec<String>,
    pub silent: bool,
    pub rows: Vec<String>,
}

/// What a step did, observed from outside.
#[derive(Debug, Clone)]
pub(super) struct Obs {
    /// The `PeerState`s published, in order.
    pub states: Vec<StateObs>,
    /// The installed rows, one token each (a `RepublishState` snapshot).
    pub installed: Vec<String>,
    /// `control=same|new`: whether the row has the `PeerId` it had at the previous step.
    pub peer_ids: Vec<String>,
    /// Whether the peer watch changed since the previous step, and what it holds (`!` marks expired).
    pub watch_changed: bool,
    pub watched: Vec<String>,
    /// The watch's nodes in full: stable ID, name, addresses, routes, expiry.
    pub watch_detail: Vec<String>,
    /// The netmap cache on disk once its worker is done.
    pub cache: String,
    /// The parked queries: name and `pending` or the answer.
    pub queries: Vec<(String, String)>,
}

impl Obs {
    /// The transcript lines.
    pub(super) fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for s in &self.states {
            lines.push(format!(
                "peer-state up={:?} del={:?} silent={} rows={:?}",
                s.up, s.del, s.silent, s.rows
            ));
        }
        lines.push(format!("installed {:?}", self.installed));
        lines.push(format!("peer-ids {:?}", self.peer_ids));
        lines.push(format!(
            "watch changed={} peers={:?}",
            self.watch_changed, self.watched
        ));
        lines.push(format!("watch-detail {:?}", self.watch_detail));
        lines.push(format!("cache {}", self.cache));
        for (name, state) in &self.queries {
            lines.push(format!("query {name}: {state}"));
        }
        lines
    }
}

/// A parked query: the reply future the tracker will complete, or its answer once read.
enum Parked {
    Waiting(std::pin::Pin<Box<dyn std::future::Future<Output = String>>>),
    Answered(String),
}

/// Everything a script runs against.
pub(super) struct Harness {
    pub env: crate::Env,
    pub tracker: ActorRef<PeerTracker>,
    pub tka_tx: watch::Sender<Option<Arc<ts_tka::Authority>>>,
    pub time_tx: watch::Sender<Option<ControlTimeSample>>,
    pub epoch_tx: watch::Sender<Epoch>,
    pub epoch: Epoch,
    pub writer: NetmapCacheWriter,
    pub cache_dir: PathBuf,
    /// What the runner's compatibility projection last published.
    pub projection: crate::compat::LegacyProjection,
    /// The running folded map of the session.
    pub folded: Arc<FoldedMap>,
    seen: Arc<Mutex<Vec<Arc<PeerState>>>>,
    pub(super) watch_rx: watch::Receiver<Vec<crate::status::StatusNode>>,
    parked: std::cell::RefCell<Vec<(&'static str, Parked)>>,
    /// Control ID of every `PeerId` a snapshot ever held.
    control_of: HashMap<PeerId, i64>,
    /// The `PeerId` of every control ID the previous step ended with.
    previous: BTreeMap<i64, PeerId>,
    times: HashMap<i64, String>,
    /// The `LastSeen` stamps the fold generated from a `PeerSeenChange`, by control ID: the only
    /// times a transcript prints as `now`. Every other time is one a script supplied.
    generated: std::collections::HashSet<(i64, chrono::DateTime<chrono::Utc>)>,
    /// What the tracker's two cell watchers have sent it.
    acks: Arc<crate::peer_tracker::test_acks::Acks>,
    _tap: ActorRef<Tap>,
}

impl Harness {
    pub(super) async fn new(name: &str) -> Self {
        Self::with_env(name, test_env_booted_as_the_cached_node()).await
    }

    /// A harness over `env` (a test that replaces the bus builds the environment itself).
    pub(super) async fn with_env(name: &str, env: crate::Env) -> Self {
        let cache_dir = std::env::temp_dir().join(format!(
            "ts-rs-peer-differential-{}-{name}-{:032x}",
            std::process::id(),
            rand::random::<u128>()
        ));
        // Parallel scripts can share a name and PID. Let the cache writer create
        // this instance's private directory on first use.
        let (tka_tx, tka_rx) = watch::channel(None);
        let (time_tx, time_rx) = watch::channel(None);
        let (epoch_tx, epoch_rx) = watch::channel(Epoch::initial());
        let acks = crate::peer_tracker::test_acks::install();
        let tracker = PeerTracker::spawn((env.clone(), tka_rx, time_rx, epoch_rx));
        let seen: Arc<Mutex<Vec<Arc<PeerState>>>> = Default::default();
        let tap = Tap::spawn(seen.clone());
        env.subscribe::<Arc<PeerState>>(&tap)
            .await
            .expect("subscribe the tap");
        let watch_rx = tracker.ask(WatchNetmap).await.expect("the tracker started");
        let writer = NetmapCacheWriter::new(ts_control::NetmapCache::new(&cache_dir));
        Self {
            env,
            tracker,
            tka_tx,
            time_tx,
            epoch_tx,
            epoch: Epoch::initial(),
            writer,
            cache_dir,
            projection: Default::default(),
            folded: Arc::default(),
            seen,
            watch_rx,
            parked: Default::default(),
            control_of: HashMap::new(),
            previous: BTreeMap::new(),
            times: HashMap::new(),
            generated: Default::default(),
            acks,
            _tap: tap,
        }
    }

    /// Remember the `LastSeen` the fold stamped for each peer a frame's `PeerSeenChange` marks seen.
    fn record_generated_stamps(&mut self, frame: &str, folded: &FoldedMap) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(frame) else {
            return;
        };
        let Some(changes) = value.get("PeerSeenChange").and_then(|v| v.as_object()) else {
            return;
        };
        // The fold ignores liveness deltas in a frame with a whole peer list, and a later patch
        // of the same frame may set the peer's `LastSeen` itself: a script's seen-change frame has
        // neither, so the stamp it generates is the final value.
        assert!(
            value
                .get("Peers")
                .is_none_or(|peers| peers.as_array().is_some_and(Vec::is_empty)),
            "a seen-change frame carries a whole peer list"
        );
        let patches = value
            .get("PeersChangedPatch")
            .and_then(|p| p.as_array())
            .cloned()
            .unwrap_or_default();
        for (id, seen) in changes {
            let (Ok(id), Some(true)) = (id.parse::<i64>(), seen.as_bool()) else {
                continue;
            };
            assert!(
                !patches
                    .iter()
                    .any(
                        |patch| patch.get("NodeID").and_then(|n| n.as_i64()) == Some(id)
                            && patch.get("LastSeen").is_some_and(|t| !t.is_null())
                    ),
                "a seen-change frame patches the same peer's LastSeen"
            );
            if let Some(stamp) = folded.peers.get(&id).and_then(|row| row.last_seen) {
                self.generated.insert((id, stamp));
            }
        }
    }

    /// How many `PeerState`s the tap has received so far (the flush marker aside), without waiting
    /// for anything: a test whose bus is held up reads it to see what already went out.
    pub(super) fn published_so_far(&self) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|m| !m.deletions.contains(&PeerId(u32::MAX)))
            .count()
    }

    /// Which parked queries have been answered, in the order they were parked.
    pub(super) fn parked_answered(&self) -> Vec<(&'static str, bool)> {
        self.poll_parked();
        self.parked
            .borrow()
            .iter()
            .map(|(name, state)| (*name, matches!(state, Parked::Answered(_))))
            .collect()
    }

    /// Poll every still-waiting reply once, without waiting: a reply the tracker has sent is
    /// ready, so the answer is recorded; the others stay pending.
    fn poll_parked(&self) {
        use futures::FutureExt;
        for (_, state) in self.parked.borrow_mut().iter_mut() {
            if let Parked::Waiting(reply) = state
                && let Some(answer) = reply.now_or_never()
            {
                *state = Parked::Answered(answer);
            }
        }
    }

    /// Whether the peer watch has a value its receiver has not seen, without marking it seen.
    pub(super) fn watch_updated(&self) -> bool {
        self.watch_rx.has_changed().unwrap_or(false)
    }

    /// The stable IDs the peer watch holds now (`!` marks expired), without marking it seen.
    pub(super) fn watched_now(&self) -> Vec<String> {
        let mut names = self
            .watch_rx
            .borrow()
            .iter()
            .map(|n| format!("{}{}", n.stable_id.0, if n.expired { "!" } else { "" }))
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    /// Write control's clock sample to its cell and wait until the tracker's watcher has put the
    /// notification in the tracker's mailbox (the watcher counts it after its send), so the next
    /// barrier is queued behind it.
    pub(super) async fn write_time(&self, sample: Option<ControlTimeSample>) {
        let seen = self.acks.time.count();
        self.time_tx.send_replace(sample);
        self.acks.time.after(seen).await;
    }

    /// Write the enforcement authority to its cell and wait for the watcher's notification to be
    /// in the tracker's mailbox, as [`write_time`](Self::write_time) does.
    pub(super) async fn write_authority(&self, authority: Option<Arc<ts_tka::Authority>>) {
        let seen = self.acks.authority.count();
        self.tka_tx.send_replace(authority);
        self.acks.authority.after(seen).await;
    }

    /// A barrier: everything published so far has reached the tracker's mailbox (the tap, a
    /// subscriber like it, has seen a marker published after it, and the bus hands each message to
    /// every subscriber before the next), the tracker has handled all of it (its reply to an `ask`
    /// queued behind it), and what the tracker published in turn has reached the tap.
    /// Parked replies are read by polling their futures after it (`poll_parked`).
    pub(super) async fn settle(&self) {
        self.flush_tap().await;
        self.tracker
            .ask(AllPeers)
            .await
            .expect("the tracker is alive");
        self.flush_tap().await;
    }

    /// Wait until the tap has seen everything published before this call.
    async fn flush_tap(&self) {
        let marker = Arc::new(PeerState {
            deletions: [PeerId(u32::MAX)].into_iter().collect(),
            upserts: Default::default(),
            peers: Arc::new(PeerDb::default()),
            silent_disco: false,
            withdrawn: false,
            self_key: None,
        });
        self.env
            .publish(marker.clone())
            .await
            .expect("publish the marker");
        for _ in 0..10_000 {
            if self
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|m| Arc::ptr_eq(m, &marker))
            {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("the tap never saw its marker");
    }

    /// The `PeerState`s published since the last call, without the markers.
    pub(super) async fn drain(&self) -> Vec<Arc<PeerState>> {
        self.flush_tap().await;
        std::mem::take(&mut *self.seen.lock().unwrap())
            .into_iter()
            .filter(|m| !m.deletions.contains(&PeerId(u32::MAX)))
            .collect()
    }

    pub(super) fn control_ids(&self, ids: &std::collections::HashSet<PeerId>) -> Vec<String> {
        let mut out = ids
            .iter()
            .map(|id| match self.control_of.get(id) {
                Some(control) => control.to_string(),
                None => "?".to_string(),
            })
            .collect::<Vec<_>>();
        out.sort();
        out
    }

    /// Remember which control ID each `PeerId` of `db` is.
    pub(super) fn learn(&mut self, db: &PeerDb) {
        for (id, node) in db.peers() {
            self.control_of.insert(*id, node.id);
        }
    }

    /// The rows of a snapshot, one token each, with no generated `LastSeen` stamp known.
    pub(super) fn rows(db: &PeerDb) -> Vec<String> {
        Self::rows_with(db, &Default::default())
    }

    /// The rows of a snapshot, one token each; a `LastSeen` in `generated` prints as `now`.
    fn rows_with(
        db: &PeerDb,
        generated: &std::collections::HashSet<(i64, chrono::DateTime<chrono::Utc>)>,
    ) -> Vec<String> {
        let mut rows = db
            .peers()
            .values()
            .map(|node| {
                let key = node.node_key.to_bytes();
                let disco = node
                    .disco_key
                    .map(|k| format!("{:02x}", k.to_bytes()[0]))
                    .unwrap_or_else(|| "-".into());
                let inactive = (0x10u8..=0x1f)
                    .filter_map(|b| {
                        let probe: DiscoPublicKey = [b; 32].into();
                        match db.peer_by_known_disco_key(&probe) {
                            Some((_, row, crate::peer_tracker::DiscoKeyMatch::Inactive))
                                if row.id == node.id =>
                            {
                                Some(format!("{b:02x}"))
                            }
                            _ => None,
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("+");
                let hex =
                    |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                let owner = node
                    .disco_key
                    .and_then(|k| match db.peer_by_known_disco_key(&k) {
                        Some((_, row, crate::peer_tracker::DiscoKeyMatch::Active)) => {
                            Some(row.id.to_string())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| "-".into());
                let inactive_full = (0x10u8..=0x1f)
                    .filter_map(|b| {
                        let probe: DiscoPublicKey = [b; 32].into();
                        match db.peer_by_known_disco_key(&probe) {
                            Some((_, row, crate::peer_tracker::DiscoKeyMatch::Inactive))
                                if row.id == node.id =>
                            {
                                Some(hex([b; 32]))
                            }
                            _ => None,
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("+");
                let on = match node.online {
                    None => "-",
                    Some(true) => "1",
                    Some(false) => "0",
                };
                // A stamp the fold generated prints `now`; every time a script supplied prints at
                // full precision.
                let seen = match node.last_seen {
                    None => "-".to_string(),
                    Some(t) if generated.contains(&(node.id, t)) => "now".to_string(),
                    Some(t) => format!("{}.{:09}", t.timestamp(), t.timestamp_subsec_nanos()),
                };
                let detail = format!(
                    ",on={on},seen={seen},key={},disco={},inactive={},eps={:?},own={}",
                    hex(key),
                    node.disco_key.map_or("-".into(), |k| hex(k.to_bytes())),
                    if inactive_full.is_empty() {
                        "-".into()
                    } else {
                        inactive_full
                    },
                    node.underlay_addresses,
                    owner,
                );
                (
                    node.id,
                    format!(
                        "{}:k={:02x}{:02x}{:02x}{:02x},x={},d={},i={},ep={},home={}{}",
                        node.id,
                        key[0],
                        key[1],
                        key[2],
                        key[3],
                        u8::from(node.expired),
                        disco,
                        if inactive.is_empty() {
                            "-".into()
                        } else {
                            inactive
                        },
                        node.underlay_addresses.len(),
                        node.derp_region.map_or(0, |r| r.0.get()),
                        detail,
                    ),
                )
            })
            .collect::<Vec<_>>();
        rows.sort();
        rows.into_iter().map(|(_, row)| row).collect()
    }

    pub(super) async fn cache_state(&self) -> String {
        self.tracker
            .ask(FlushNetmapCache)
            .await
            .expect("the tracker is alive");
        match ts_control::NetmapCache::new(&self.cache_dir)
            .load_state_update_vouched(|_, peers| peers)
            .await
        {
            None => "absent".to_string(),
            Some(update) => {
                let dns = update.dns_config.as_ref().map(|d| d.search_domains.clone());
                match update.peer_update {
                    Some(ts_control::PeerUpdate::Full(peers)) => {
                        let mut ids = peers.iter().map(|p| p.id).collect::<Vec<_>>();
                        ids.sort();
                        format!("peers={ids:?} dns={dns:?}")
                    }
                    _ => format!("no peers dns={dns:?}"),
                }
            }
        }
    }

    /// What the step that just ran did, observed from outside.
    pub(super) async fn observe(&mut self) -> Obs {
        self.settle().await;

        let events = self.drain().await;
        for event in &events {
            self.learn(&event.peers);
        }
        let states = events
            .iter()
            .map(|event| StateObs {
                up: self.control_ids(&event.upserts),
                del: self.control_ids(&event.deletions),
                silent: event.silent_disco,
                rows: Self::rows_with(&event.peers, &self.generated),
            })
            .collect::<Vec<_>>();

        // The installed rows now: a fresh snapshot, which is not a publication of the step.
        let db = self.snapshot().await;
        let now = db
            .peers()
            .iter()
            .map(|(id, node)| (node.id, *id))
            .collect::<BTreeMap<_, _>>();
        let peer_ids = now
            .iter()
            .map(|(control, id)| {
                let state = if self.previous.get(control) == Some(id) {
                    "same"
                } else {
                    "new"
                };
                format!("{control}={state}")
            })
            .collect::<Vec<_>>();
        let installed = Self::rows_with(&db, &self.generated);
        self.previous = now;

        let watch_changed = self.watch_rx.has_changed().unwrap_or(false);
        let watched = {
            let value = self.watch_rx.borrow_and_update();
            let mut names = value
                .iter()
                .map(|n| format!("{}{}", n.stable_id.0, if n.expired { "!" } else { "" }))
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        let watch_detail = {
            let value = self.watch_rx.borrow();
            let mut names = value
                .iter()
                .map(|n| {
                    format!(
                        "{}|{}|{:?}|{:?}|expired={}",
                        n.stable_id.0, n.display_name, n.tailscale_ips, n.allowed_routes, n.expired
                    )
                })
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        let cache = self.cache_state().await;

        let mut queries = Vec::new();
        self.poll_parked();
        for (name, state) in self.parked.borrow().iter() {
            let state = match state {
                Parked::Answered(answer) => answer.clone(),
                Parked::Waiting(_) => "pending".to_string(),
            };
            queries.push((name.to_string(), state));
        }
        self.parked
            .borrow_mut()
            .retain(|(_, state)| matches!(state, Parked::Waiting(_)));
        Obs {
            states,
            installed,
            peer_ids,
            watch_changed,
            watched,
            watch_detail,
            cache,
            queries,
        }
    }

    /// The installed rows now, as a published snapshot (a `RepublishState`): drains the events, so
    /// observe the step's own first.
    pub(super) async fn snapshot(&mut self) -> Arc<PeerDb> {
        self.tracker
            .tell(RepublishState)
            .await
            .expect("the tracker is alive");
        self.settle().await;
        let probe = self.drain().await;
        let db = probe
            .last()
            .expect("the republish probe published no snapshot")
            .peers
            .clone();
        self.learn(&db);
        db
    }

    /// The `PeerId` of control peer `control` now.
    pub(super) async fn peer_id(&mut self, control: i64) -> PeerId {
        self.tracker.tell(RepublishState).await.expect("alive");
        self.settle().await;
        let probe = self.drain().await;
        let db = probe
            .last()
            .expect("the republish probe published no snapshot")
            .peers
            .clone();
        self.learn(&db);
        db.peers()
            .iter()
            .find(|(_, n)| n.id == control)
            .map(|(id, _)| *id)
            .unwrap_or_else(|| panic!("control peer {control} is not installed"))
    }

    pub(super) async fn step<D: Driver>(&mut self, step: &Step) {
        match step {
            Step::Map { open, frame, ack } => {
                let frame = &resolve(frame, &mut self.times);
                let base = match open {
                    SessionOpen::Fresh => Arc::new(FoldedMap::default()),
                    _ => self.folded.clone(),
                };
                let folded = Arc::new(
                    base.with_response(frame.as_bytes())
                        .expect("a map response"),
                );
                self.record_generated_stamps(frame, &folded);
                self.folded = folded.clone();
                let ack = if *ack {
                    self.writer
                        .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
                } else {
                    None
                };
                D::map(self, *open, folded, ack).await;
            }
            Step::Replay { frame } => {
                let frame = &resolve(frame, &mut self.times);
                self.writer
                    .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
                    .expect("an acknowledgement")
                    .installed()
                    .await;
                D::replay(self).await;
            }
            Step::Sample { ahead } => {
                let now = after(0);
                self.write_time(Some(ControlTimeSample {
                    epoch: self.epoch,
                    control: now + chrono::TimeDelta::seconds(*ahead),
                    local_at_receive: now,
                }))
                .await;
            }
            Step::Timer => {
                self.tracker.tell(ExpiryTimerFired).await.expect("alive");
            }
            Step::Authority(lock) => match lock {
                Lock::Off => self.write_authority(None).await,
                Lock::Trusting | Lock::Other => {
                    let signer = if matches!(lock, Lock::Trusting) {
                        trusted()
                    } else {
                        other_trusted()
                    };
                    // As the runner does: the cache's peers are dropped, then the cell is written.
                    self.writer.invalidate_peers().await;
                    self.write_authority(Some(Arc::new(authority_trusting(&signer))))
                        .await;
                }
            },
            Step::Logout => D::logout(self).await,
            Step::Tsmp { peer, key } => {
                let peer = self.peer_id(*peer).await;
                self.env
                    .publish(PeerDiscoKeyAdvertisement {
                        peer,
                        key: [*key; 32].into(),
                    })
                    .await
                    .expect("published");
            }
            Step::Observed { peer, key } => {
                let peer = self.peer_id(*peer).await;
                self.env
                    .publish(DiscoKeyObserved {
                        peer,
                        key: [*key; 32].into(),
                    })
                    .await
                    .expect("published");
            }
            Step::Query => {
                // Each query is in the tracker's mailbox, in this order, before the step ends; the
                // future kept for it only waits for the reply, and is polled at the barrier.
                let status = self.tracker.ask(GetStatus).enqueue().await.expect("queued");
                self.parked.borrow_mut().push((
                    "status",
                    Parked::Waiting(Box::pin(async move {
                        let peers = status.await.expect("alive").peers;
                        let mut nodes = peers
                            .iter()
                            .map(|(_, n)| {
                                format!(
                                    "{}|{}|{:?}",
                                    n.stable_id.0, n.display_name, n.tailscale_ips
                                )
                            })
                            .collect::<Vec<_>>();
                        nodes.sort();
                        format!("answered with {} peer(s) {nodes:?}", peers.len())
                    })),
                ));
                let ip = "192.0.2.12".parse().unwrap();
                let by_ip = self
                    .tracker
                    .ask(PeerByTailnetIp { ip })
                    .enqueue()
                    .await
                    .expect("queued");
                self.parked.borrow_mut().push((
                    "by-ip",
                    Parked::Waiting(Box::pin(async move {
                        let peer = by_ip.await.expect("alive");
                        format!(
                            "answered, found={:?}",
                            peer.map(|n| (n.id, n.stable_id.0.clone()))
                        )
                    })),
                ));
                let addr = "192.0.2.12:0".parse().unwrap();
                let whois = self
                    .tracker
                    .ask(Whois { addr })
                    .enqueue()
                    .await
                    .expect("queued");
                self.parked.borrow_mut().push((
                    "whois",
                    Parked::Waiting(Box::pin(async move {
                        let who = whois.await.expect("alive");
                        format!(
                            "answered, {:?}",
                            who.map(|w| (
                                w.node.id,
                                w.user_profile
                                    .map(|p| (p.login_name, p.display_name, p.groups))
                            ))
                        )
                    })),
                ));
            }
            Step::Advance(ms) => {
                tokio::time::advance(std::time::Duration::from_millis(*ms)).await;
                self.settle().await;
            }
            Step::Republish => {
                self.tracker.tell(RepublishState).await.expect("alive");
            }
        }
    }
}

/// A script that moves the clock runs on paused time, with the wall clock reading tokio's: the
/// guard keeps that clock installed.
pub(super) fn clocked(script: &Script) -> Option<crate::peer_tracker::test_clock::Guard> {
    script
        .steps
        .iter()
        .any(|(_, s)| matches!(s, Step::Advance(_)))
        .then(|| {
            tokio::time::pause();
            crate::peer_tracker::test_clock::install(at(real_secs()))
        })
}

/// Run the script `name` through driver `D` on a runtime of its own (on a thread of its own, so the
/// test clock and the paused time it may use end with the script) and render its transcript.
pub(super) fn run<D: Driver>(name: &'static str) -> String {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let script = scripts()
                    .into_iter()
                    .find(|s| s.name == name)
                    .unwrap_or_else(|| panic!("no script {name}"));
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime")
                    .block_on(transcript::<D>(&script))
            })
            .join()
            .expect("the script ran")
    })
}

/// Run `script` through driver `D` and render its transcript.
pub(super) async fn transcript<D: Driver>(script: &Script) -> String {
    let _clock = clocked(script);
    let mut h = Harness::new(script.name).await;
    let mut out = format!("## {}\n", script.name);
    for (i, (label, step)) in script.steps.iter().enumerate() {
        h.step::<D>(step).await;
        out.push_str(&format!("### {i} {label}\n"));
        for line in h.observe().await.lines() {
            out.push_str(&line);
            out.push('\n');
        }
    }
    std::fs::remove_dir_all(&h.cache_dir).ok();
    out
}

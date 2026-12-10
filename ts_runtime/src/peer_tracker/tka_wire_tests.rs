//! Tailnet Lock over the wire: map frames as Go's control encodes them, with node-key signatures
//! made by Go's `tka` (`ts_runtime/testdata/tka_signed_netmap.json`, from
//! `tests/vectors/gen/tka_wire`), folded as the client's run loop folds them
//! ([`ts_control::FoldedMap::with_response`]), projected for the runtime
//! ([`crate::compat::LegacyProjection`]) and admitted by the tracker under the authority whose
//! genesis Go wrote. Every assertion is on the installed peer set, and each rejection path has
//! its own negative assertion.

use std::collections::BTreeMap;

use base64::Engine as _;
use ts_control::{FoldedMap, SessionOpen, StableNodeId};

use super::{PeerTracker, local_now, tka_tests::test_env};

/// The Go fixture, decoded.
pub(crate) struct GoSignedNetmap {
    pub(crate) full_map: String,
    pub(crate) rotated_full_map: String,
    pub(crate) rotation_patch: String,
    pub(crate) stale_patch: String,
    pub(crate) renewal_full_map: String,
    pub(crate) renewal_patches: String,
    pub(crate) genesis: ts_tka::Aum,
    pub(crate) trusted_key_seed: [u8; 32],
    /// Go's `NodeKeyAuthorized` verdict per fixture node (its key with its signature).
    pub(crate) authorized: BTreeMap<String, bool>,
    /// Go's `rotationDetails(...).PrevNodeKeys` of the rotation signature, as node keys.
    pub(crate) rotated_prev_node_keys: Vec<ts_keys::NodePublicKey>,
}

impl GoSignedNetmap {
    /// The authority whose genesis Go wrote, verified from that genesis (its AUM signature
    /// included).
    pub(crate) fn authority(&self) -> ts_tka::Authority {
        ts_tka::Authority::from_verified_chain(
            ts_tka::VerifiedAumChain::verify(core::slice::from_ref(&self.genesis))
                .expect("Go's genesis verifies"),
        )
    }
}

/// [`GoSignedNetmap::authority`] checks the genesis AUM's signature, not only the chain's shape.
#[test]
#[should_panic(expected = "Go's genesis verifies")]
fn the_fixture_authority_checks_the_genesis_signature() {
    let mut go = go_signed_netmap();
    go.genesis.signatures[0].signature[0] ^= 1;
    go.authority();
}

pub(crate) fn go_signed_netmap() -> GoSignedNetmap {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("../../testdata/tka_signed_netmap.json"))
            .expect("the fixture is JSON");
    let text = |k: &str| json[k].as_str().expect(k).to_string();
    let b64 = |k: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(json[k].as_str().expect(k))
            .expect(k)
    };
    GoSignedNetmap {
        full_map: text("full_map"),
        rotated_full_map: text("rotated_full_map"),
        rotation_patch: text("rotation_patch"),
        stale_patch: text("stale_patch"),
        renewal_full_map: text("renewal_full_map"),
        renewal_patches: text("renewal_patches"),
        genesis: ts_tka::Aum::from_cbor(&b64("genesis_aum")).expect("Go's genesis decodes"),
        trusted_key_seed: b64("trusted_key_seed").try_into().expect("32 bytes"),
        authorized: serde_json::from_value(json["node_key_authorized"].clone()).expect("verdicts"),
        rotated_prev_node_keys: json["rotated_prev_node_keys"]
            .as_array()
            .expect("prev keys")
            .iter()
            .map(|k| k.as_str().expect("key").parse().expect("a node key"))
            .collect(),
    }
}

/// Every stable id the fixture's frames carry.
const STABLE_IDS: [&str; 7] = [
    "signed",
    "unsigned",
    "other-sig",
    "credential",
    "signed-rotated",
    "renewing",
    "absent",
];

/// A tracker under Go's authority, fed the folded map of a frame sequence the way the run loop
/// and the runtime feed it: the first frame opens a fresh session, the rest continue it.
struct Wire {
    tracker: PeerTracker,
    _tka_tx: tokio::sync::watch::Sender<Option<std::sync::Arc<ts_tka::Authority>>>,
    shim: crate::compat::LegacyProjection,
    map: FoldedMap,
    opened: bool,
}

impl Wire {
    fn new(authority: Option<ts_tka::Authority>) -> Self {
        let (tracker, _tka_tx) = PeerTracker::for_test(test_env(), authority);
        Self {
            tracker,
            _tka_tx,
            shim: Default::default(),
            map: FoldedMap::default(),
            opened: false,
        }
    }

    fn locked(go: &GoSignedNetmap) -> Self {
        Self::new(Some(go.authority()))
    }

    /// Fold `frame` and install the result. Panics if the frame does not decode.
    fn feed(&mut self, frame: &str) -> &mut Self {
        self.map = self
            .map
            .with_response(frame.as_bytes())
            .unwrap_or_else(|| panic!("frame refused: {frame}"));
        let open = if self.opened {
            SessionOpen::Continuing
        } else {
            SessionOpen::Fresh
        };
        self.opened = true;
        let update = self.shim.project(open, &self.map);
        if let Some(peers) = update.peer_update.as_ref() {
            self.tracker.apply_peer_update(peers, local_now());
        }
        self
    }

    /// The stable id of every row in the peer db, one entry per row, in [`STABLE_IDS`] order, then
    /// any id the fixture does not name, by name. A retired row left beside its successor, or a
    /// row the fixture never named, shows up here and fails the comparison.
    fn installed(&self) -> Vec<String> {
        let rank = |id: &str| STABLE_IDS.iter().position(|known| *known == id);
        let mut ids = self
            .tracker
            .peer_db
            .peers()
            .values()
            .map(|node| node.stable_id.0.clone())
            .collect::<Vec<_>>();
        ids.sort_by(|a, b| {
            (rank(a).unwrap_or(usize::MAX), a).cmp(&(rank(b).unwrap_or(usize::MAX), b))
        });
        ids
    }

    /// The node key the tracker installed for `stable_id`.
    fn installed_key(&self, stable_id: &str) -> Option<ts_keys::NodePublicKey> {
        self.tracker
            .peer_db
            .get(&StableNodeId(stable_id.to_string()))
            .map(|(_, node)| node.node_key)
    }
}

/// A Go-signed netmap admits exactly the peers Go's lock admits: the directly signed peer and the
/// one that joined with a wrapped auth key (a rotation over a credential); not the unsigned peer,
/// nor the one presenting another node's signature (Go `tkaFilterNetmapLocked`,
/// `ipn/ipnlocal/tailnet-lock.go:189-246`).
#[tokio::test]
async fn a_go_signed_full_map_admits_the_peers_go_admits() {
    let go = go_signed_netmap();
    for (name, want) in [
        ("signed", true),
        ("unsigned", false),
        ("other-sig", false),
        ("credential", true),
    ] {
        assert_eq!(go.authorized[name], want, "Go's verdict for {name}");
    }
    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    assert_eq!(wire.installed(), ["signed", "credential"]);
}

/// [`Wire::installed`] reports every row of the peer db, so a row the assertions do not expect
/// fails them: here a row the fixture never names, installed beside Go's admitted peers.
#[tokio::test]
async fn installed_reports_every_row_of_the_peer_db() {
    let go = go_signed_netmap();
    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    let (_, signed) = wire
        .tracker
        .peer_db
        .get(&StableNodeId("signed".to_string()))
        .expect("the signed peer is installed");
    let mut stray = signed.clone();
    stray.id += 1000;
    stray.stable_id = StableNodeId("stray".to_string());
    stray.node_key = ts_keys::NodePublicKey::from([0x5a; 32]);
    wire.tracker.peer_db.upsert(&stray);
    assert_eq!(wire.installed(), ["signed", "credential", "stray"]);
}

impl Wire {
    /// Fold `frame` and install the result, or report that the fold refused it (the map stays as
    /// it was, as Go's `json.Unmarshal` failing leaves its netmap).
    fn try_feed(&mut self, frame: &str) -> bool {
        match self.map.with_response(frame.as_bytes()) {
            Some(_) => {
                self.feed(frame);
                true
            }
            None => false,
        }
    }
}

/// `frame` with `edit` applied to its JSON.
fn edited(frame: &str, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut json: serde_json::Value = serde_json::from_str(frame).expect("a JSON frame");
    edit(&mut json);
    json.to_string()
}

/// The node key a frame's JSON names at `pointer`.
fn key_at(frame: &str, pointer: &str) -> ts_keys::NodePublicKey {
    let json: serde_json::Value = serde_json::from_str(frame).expect("a JSON frame");
    json.pointer(pointer)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("no key at {pointer}"))
        .parse()
        .expect("a node key")
}

/// A full map in which the second peer of `rotated_full_map` (Go's rotation of `signed`'s key)
/// sits beside `signed`: the rotation obsoletes `signed`'s key, so only the rotated peer stays
/// (Go `rotationTracker`, `tailnet-lock.go`), with the exact key Go signed and the previous key
/// Go's `rotationDetails` names.
#[tokio::test]
async fn a_go_rotation_in_a_full_map_obsoletes_the_old_key() {
    let go = go_signed_netmap();
    assert!(go.authorized["signed"] && go.authorized["signed-rotated"]);
    assert_eq!(
        go.rotated_prev_node_keys,
        [key_at(&go.full_map, "/Peers/0/Key")]
    );
    let mut wire = Wire::locked(&go);
    wire.feed(&go.rotated_full_map);
    assert_eq!(wire.installed(), ["signed-rotated"]);
    assert_eq!(
        wire.installed_key("signed-rotated"),
        Some(key_at(&go.rotated_full_map, "/Peers/1/Key"))
    );

    // Negative: without the lock both are installed; the rotation filter is the lock's.
    let mut open = Wire::new(None);
    open.feed(&go.rotated_full_map);
    assert_eq!(open.installed(), ["signed", "signed-rotated"]);
}

/// Review 84 r1 H: control rotates a signed peer's key with a `PeersChangedPatch` carrying the new
/// key and Go's `ResignNKS` signature. The patch is folded into the map and the whole set judged,
/// so the peer stays, under the rotated key.
#[tokio::test]
async fn a_go_rotation_patch_rotates_the_peer() {
    let go = go_signed_netmap();
    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    assert_eq!(
        wire.installed_key("signed"),
        Some(key_at(&go.full_map, "/Peers/0/Key"))
    );
    wire.feed(&go.rotation_patch);
    assert_eq!(wire.installed(), ["signed", "credential"]);
    assert_eq!(
        wire.installed_key("signed"),
        Some(key_at(&go.rotation_patch, "/PeersChangedPatch/0/Key"))
    );

    // Negative: the same key without its signature keeps the old signature, which does not cover
    // the new key, so the peer is dropped (Go's `signed-rotated-key-only` verdict).
    assert!(!go.authorized["signed-rotated-key-only"]);
    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    wire.feed(&edited(&go.rotation_patch, |f| {
        f["PeersChangedPatch"][0]
            .as_object_mut()
            .unwrap()
            .remove("KeySignature");
    }));
    assert_eq!(wire.installed(), ["credential"]);
}

/// A patch moving a signed peer to a key its signature does not cover drops that peer only: the
/// fold pairs the new key with the signature `full_map` gave it, which Go's `signed-stale` verdict
/// judges false.
#[tokio::test]
async fn a_go_stale_key_patch_drops_the_peer() {
    let go = go_signed_netmap();
    assert!(!go.authorized["signed-stale"]);
    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map).feed(&go.stale_patch);
    assert_eq!(wire.installed(), ["credential"]);
}

/// Review 84 r1 M: a key and its rotation signature in two patches of one frame are folded before
/// the set is judged, as Go's `mapSession` folds them, so the renewing peer is admitted under the
/// rotated key and the rotation obsoletes `signed`'s key.
#[tokio::test]
async fn a_go_renewal_split_over_two_patches_obsoletes_the_old_key() {
    let go = go_signed_netmap();
    assert!(go.authorized["renewing"]);
    let mut wire = Wire::locked(&go);
    wire.feed(&go.renewal_full_map);
    assert_eq!(wire.installed(), ["signed", "renewing"]);
    wire.feed(&go.renewal_patches);
    assert_eq!(wire.installed(), ["renewing"]);
    assert_eq!(
        wire.installed_key("renewing"),
        Some(key_at(&go.renewal_patches, "/PeersChangedPatch/0/Key"))
    );

    // Negative: the key patch alone leaves the renewing peer with a signature over its old key
    // (Go's `renewing-rotated-key-only` verdict).
    assert!(!go.authorized["renewing-rotated-key-only"]);
    let mut wire = Wire::locked(&go);
    wire.feed(&go.renewal_full_map);
    wire.feed(&edited(&go.renewal_patches, |f| {
        f["PeersChangedPatch"].as_array_mut().unwrap().pop();
    }));
    assert_eq!(wire.installed(), ["signed"]);
}

/// Review 84 r2 M: a newcomer in `PeersChanged` whose signature arrives in a `PeersChangedPatch` of
/// the same frame. Go applies `PeersChanged` and then the patches before the lock filter, so the
/// newcomer is admitted (and its rotation obsoletes `signed`'s key).
#[tokio::test]
async fn a_newcomer_and_its_signature_patch_in_one_frame_are_admitted() {
    let go = go_signed_netmap();
    let rotated: serde_json::Value = serde_json::from_str(&go.rotated_full_map).unwrap();
    let newcomer = rotated["Peers"][1].clone();
    let signature = newcomer["KeySignature"].clone();
    let mut unsigned = newcomer.clone();
    unsigned.as_object_mut().unwrap().remove("KeySignature");
    let frame = |patches: serde_json::Value| {
        serde_json::json!({
            "PeersChanged": [unsigned.clone()],
            "PeersChangedPatch": patches,
        })
        .to_string()
    };

    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    wire.feed(&frame(serde_json::json!([
        {"NodeID": 5, "KeySignature": signature}
    ])));
    assert_eq!(wire.installed(), ["credential", "signed-rotated"]);

    // Negative: without the patch the newcomer is unsigned and `signed` keeps its key.
    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    wire.feed(&frame(serde_json::json!([])));
    assert_eq!(wire.installed(), ["signed", "credential"]);
}

/// Review 84 r1 L: a patch whose `KeySignature` is empty (`""` or `[]`, Go's non-nil empty
/// `[]byte`) replaces the signature with nothing (`map.go:660-662`), so the peer is dropped.
#[tokio::test]
async fn a_patch_clearing_the_signature_drops_the_peer() {
    let go = go_signed_netmap();
    for empty in [serde_json::json!(""), serde_json::json!([])] {
        let mut wire = Wire::locked(&go);
        wire.feed(&go.full_map);
        wire.feed(
            &serde_json::json!({"PeersChangedPatch": [{"NodeID": 2, "KeySignature": empty}]})
                .to_string(),
        );
        assert_eq!(wire.installed(), ["credential"], "{empty}");
    }
}

/// A signature-only patch giving a signed peer another node's valid signature drops that peer (Go's
/// `signed-with-renewing-sig` verdict); the patch that gives it back its own keeps it.
#[tokio::test]
async fn a_signature_patch_for_another_key_drops_the_peer() {
    let go = go_signed_netmap();
    assert!(!go.authorized["signed-with-renewing-sig"]);
    let signature = |frame: &str, peer: usize| {
        let json: serde_json::Value = serde_json::from_str(frame).unwrap();
        json["Peers"][peer]["KeySignature"].clone()
    };
    for (name, signature, want) in [
        (
            "renewing's",
            signature(&go.renewal_full_map, 1),
            &["credential"][..],
        ),
        (
            "its own",
            signature(&go.full_map, 0),
            &["signed", "credential"][..],
        ),
    ] {
        let mut wire = Wire::locked(&go);
        wire.feed(&go.full_map);
        wire.feed(
            &serde_json::json!({"PeersChangedPatch": [{"NodeID": 2, "KeySignature": signature}]})
                .to_string(),
        );
        assert_eq!(wire.installed(), want, "{name}");
    }
}

/// A frame whose `Peers` restates the signed peer and whose `PeersChangedPatch` clears its
/// signature keeps the peer: a non-empty `Peers` precludes every delta of its frame (Go
/// `updatePeersStateFromResponse`, `map.go:558-590`). Without `Peers` the same patch drops it.
#[tokio::test]
async fn a_full_map_wins_over_a_patch_clearing_its_signature() {
    let go = go_signed_netmap();
    let clear = serde_json::json!([{"NodeID": 2, "KeySignature": ""}]);
    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    wire.feed(&edited(&go.full_map, |f| {
        f["PeersChangedPatch"] = clear.clone();
    }));
    assert_eq!(wire.installed(), ["signed", "credential"]);

    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    wire.feed(&serde_json::json!({ "PeersChangedPatch": clear }).to_string());
    assert_eq!(wire.installed(), ["credential"]);
}

/// A rotation successor whose signature the lock rejects obsoletes nothing: its predecessor, in
/// the same map, stays. Rejected for trailing bytes after Go's rotation signature, and for
/// presenting that signature on a key it was not made for (Go's `unsigned-with-rotated-sig`
/// verdict). With Go's signature as made, the successor obsoletes the predecessor.
#[tokio::test]
async fn a_rejected_rotation_successor_keeps_its_predecessor() {
    use base64::Engine as _;
    let go = go_signed_netmap();
    assert!(!go.authorized["unsigned-with-rotated-sig"]);
    let b64 = base64::engine::general_purpose::STANDARD;
    let unsigned_key = {
        let json: serde_json::Value = serde_json::from_str(&go.full_map).unwrap();
        json["Peers"][1]["Key"].clone()
    };
    let trailing_byte = |f: &mut serde_json::Value| {
        let mut cbor = b64
            .decode(f["Peers"][1]["KeySignature"].as_str().unwrap())
            .unwrap();
        cbor.push(0);
        f["Peers"][1]["KeySignature"] = b64.encode(cbor).into();
    };
    let another_key = |f: &mut serde_json::Value| f["Peers"][1]["Key"] = unsigned_key.clone();
    let as_made = |_: &mut serde_json::Value| {};
    type Edit<'e> = &'e dyn Fn(&mut serde_json::Value);
    let cases: [(&str, Edit<'_>, &[&str]); 3] = [
        ("a trailing byte", &trailing_byte, &["signed"]),
        ("another key", &another_key, &["signed"]),
        ("as made", &as_made, &["signed-rotated"]),
    ];
    for (name, edit, want) in cases {
        let mut wire = Wire::locked(&go);
        wire.feed(&edited(&go.rotated_full_map, edit));
        assert_eq!(wire.installed(), want, "{name}");
    }
}

/// Review 84 r1 L: a patch whose `KeySignature` is `null` or absent is Go's nil, which leaves the
/// signature alone, so the peer stays.
#[tokio::test]
async fn a_null_or_absent_signature_patch_keeps_the_peer() {
    let go = go_signed_netmap();
    for patch in [
        serde_json::json!({"NodeID": 2, "KeySignature": null}),
        serde_json::json!({"NodeID": 2, "Online": true}),
    ] {
        let mut wire = Wire::locked(&go);
        wire.feed(&go.full_map);
        wire.feed(&serde_json::json!({ "PeersChangedPatch": [patch] }).to_string());
        assert_eq!(wire.installed(), ["signed", "credential"], "{patch}");
    }
}

/// A `KeySignature` Go's `json.Unmarshal` refuses fails the whole frame, in a full map or a patch:
/// the frame is not folded, and the map installed before it stays installed.
#[tokio::test]
async fn a_signature_that_is_not_base64_refuses_the_frame() {
    let go = go_signed_netmap();
    for bad in ["!!", "AQI", "-_8="] {
        let mut wire = Wire::locked(&go);
        wire.feed(&go.full_map);
        let full = edited(&go.rotated_full_map, |f| {
            f["Peers"][1]["KeySignature"] = bad.into()
        });
        assert!(!wire.try_feed(&full), "full map {bad}");
        let patch = serde_json::json!({"PeersChangedPatch": [{"NodeID": 2, "KeySignature": bad}]})
            .to_string();
        assert!(!wire.try_feed(&patch), "patch {bad}");
        assert_eq!(wire.installed(), ["signed", "credential"], "{bad}");
        assert_eq!(
            wire.installed_key("signed"),
            Some(key_at(&go.full_map, "/Peers/0/Key")),
            "{bad}"
        );
    }
}

/// A `KeySignature` that is valid base64 of CBOR the bounded decoder refuses fails that node's
/// check only: the peer is dropped and every other peer of the map is installed.
#[tokio::test]
async fn malformed_or_hostile_signature_cbor_drops_only_that_peer() {
    use base64::Engine as _;
    let go = go_signed_netmap();
    let valid = {
        let json: serde_json::Value = serde_json::from_str(&go.full_map).unwrap();
        base64::engine::general_purpose::STANDARD
            .decode(json["Peers"][0]["KeySignature"].as_str().unwrap())
            .unwrap()
    };
    // 17 nested signature maps, one past Go's `MaxNestedLevels`.
    let too_deep = {
        let mut blob = Vec::new();
        for _ in 0..16 {
            blob.extend([0xa2, 0x01, 0x03, 0x05]);
        }
        blob.extend([0xa1, 0x01, 0x01]);
        blob
    };
    let cases: [(&str, Vec<u8>); 7] = [
        ("a trailing byte", [valid.as_slice(), &[0x00]].concat()),
        ("truncated", valid[..valid.len() - 1].to_vec()),
        (
            "an indefinite-length map",
            [&[0xbf][..], &valid[1..], &[0xff]].concat(),
        ),
        ("a tagged signature", [&[0xc0][..], &valid].concat()),
        ("a duplicate key", vec![0xa2, 0x01, 0x01, 0x01, 0x01]),
        (
            "a byte string claiming 2^64-1 bytes",
            vec![
                0xa2, 0x01, 0x01, 0x02, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
        ),
        ("17 nested maps", too_deep),
    ];
    for (name, blob) in cases {
        let frame = edited(&go.full_map, |f| {
            f["Peers"][0]["KeySignature"] = base64::engine::general_purpose::STANDARD
                .encode(&blob)
                .into();
        });
        let mut wire = Wire::locked(&go);
        wire.feed(&frame);
        assert_eq!(wire.installed(), ["credential"], "{name}");
    }
}

// ----- The key installed for a kept peer is the key that was verified -----

/// A peer row for `stable_id` with node key `key`, signed `Direct` by the trusted key of Go's
/// genesis (the bytes Go's `signNodeKey` makes: `sign_direct_makes_gos_signature`).
fn trusted_row(
    go: &GoSignedNetmap,
    stable_id: &str,
    id: ts_control::NodeId,
    key: [u8; 32],
) -> ts_control::Node {
    let signer = ed25519_dalek::SigningKey::from_bytes(&go.trusted_key_seed);
    let mut row = super::tka_tests::peer_node(
        stable_id,
        key,
        ts_tka::NodeKeySignature::sign_direct(&key, &signer).serialize(),
    );
    row.id = id;
    row
}

/// A key expiry long past on any clock this test runs on.
fn long_ago() -> chrono::DateTime<chrono::Utc> {
    "2021-01-01T00:00:00Z".parse().expect("a time")
}

/// The marked form of `key`, as the expiry pass breaks an expired peer's key.
fn marked(key: [u8; 32]) -> [u8; 32] {
    ts_keys::node_public_with_bad_old_prefix(key.into()).to_bytes()
}

/// A signature this node makes names its key as Go does: `sign_direct` over the self node's key
/// with the trusted key is byte for byte the signature Go's `signNodeKey` made for it.
#[test]
fn sign_direct_makes_gos_signature() {
    use base64::Engine as _;
    let go = go_signed_netmap();
    let json: serde_json::Value = serde_json::from_str(&go.full_map).unwrap();
    let self_key = key_at(&go.full_map, "/Node/Key");
    let go_sig = base64::engine::general_purpose::STANDARD
        .decode(json["Node"]["KeySignature"].as_str().unwrap())
        .unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&go.trusted_key_seed);
    assert_eq!(
        ts_tka::NodeKeySignature::sign_direct(&self_key.to_bytes(), &signer).serialize(),
        go_sig,
        "a signature this node makes for its key is the one Go makes"
    );
    assert!(go.authorized["self"]);
}

/// Review 84 r2 M / r3 H: a control row whose key bytes are the marked form of a key an earlier
/// map's expiry pass broke is judged and installed with the key control sent, whether or not
/// control marks it expired. The memo of the earlier key is never restored into it (Go's
/// `previouslyExpired` is a `bool`, `expiry.go:100-135`).
#[tokio::test]
async fn a_control_row_with_marked_key_bytes_is_verified_as_sent() {
    let go = go_signed_netmap();
    let key = [0x31; 32];
    for control_marked_expired in [false, true] {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(go.authority()));
        let mut expired = trusted_row(&go, "s", 1, key);
        expired.node_key_expiry = Some(long_ago());
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![expired]), local_now());
        assert_eq!(
            tracker.peer_db.peers().len(),
            0,
            "the expired row's broken key does not verify"
        );

        let mut row = trusted_row(&go, "s", 1, marked(key));
        row.expired = control_marked_expired;
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![row]), local_now());
        let installed = tracker
            .peer_db
            .get(&StableNodeId("s".into()))
            .map(|(_, node)| node.node_key.to_bytes());
        assert_eq!(
            installed,
            Some(marked(key)),
            "Expired: {control_marked_expired}"
        );
    }
}

/// Review 84 r2 M / r3 H: two rows sharing a stable id (malformed, but control's to send): the
/// first, kept, carries the marked bytes of the second's key; the second expired and is dropped.
/// The kept row's verified key is the one installed, and no later expiry pass restores the
/// dropped row's key into it.
#[tokio::test]
async fn a_later_expired_row_cannot_change_a_verified_key() {
    let go = go_signed_netmap();
    let key = [0x32; 32];
    for control_marked_expired in [false, true] {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(go.authority()));
        let mut kept = trusted_row(&go, "s", 1, marked(key));
        kept.expired = control_marked_expired;
        let mut later = trusted_row(&go, "s", 2, key);
        later.node_key_expiry = Some(long_ago());
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![kept, later]),
            local_now(),
        );
        let installed = |tracker: &PeerTracker| {
            tracker
                .peer_db
                .get(&StableNodeId("s".into()))
                .map(|(_, node)| (node.id, node.node_key.to_bytes()))
        };
        assert_eq!(
            installed(&tracker),
            Some((1, marked(key))),
            "Expired: {control_marked_expired}"
        );
        tracker.reevaluate_expiry(local_now() + chrono::TimeDelta::hours(1));
        assert_eq!(
            installed(&tracker),
            Some((1, marked(key))),
            "after an expiry pass, Expired: {control_marked_expired}"
        );
    }
}

/// [`a_later_expired_row_cannot_change_a_verified_key`] through the `StateUpdate` handler, with
/// control's clock moving in the response that carries the set and again in one that carries
/// none, asserting the key the tracker publishes.
#[tokio::test]
async fn a_later_expired_row_cannot_change_the_published_key() {
    use std::sync::Arc;

    use kameo::actor::Spawn as _;

    let go = go_signed_netmap();
    let key = [0x33; 32];
    let env = test_env();
    let (_tka_tx, tka_rx) = tokio::sync::watch::channel(Some(Arc::new(go.authority())));
    let tracker = PeerTracker::spawn((
        env.clone(),
        tka_rx,
        tokio::sync::watch::channel(None).1,
        super::tka_tests::no_logout(),
    ));
    let tap = KeyTap::subscribed(&env).await;
    // Started, and so subscribed to the bus, before anything is published.
    assert!(
        tracker
            .ask(super::AllPeers)
            .await
            .expect("peer tracker started")
            .is_empty()
    );

    let mut kept = trusted_row(&go, "s", 1, marked(key));
    kept.expired = true;
    let mut later = trusted_row(&go, "s", 2, key);
    later.node_key_expiry = Some(long_ago());
    env.publish(Arc::new(ts_control::StateUpdate {
        control_time: Some(local_now() + chrono::TimeDelta::hours(2)),
        ..super::tka_tests::netmap_with_peers(vec![kept, later])
    }))
    .await
    .expect("publish the set");
    let peers = super::tka_tests::await_peer_count(&tracker, 1).await;
    assert_eq!(peers[0].node_key.to_bytes(), marked(key));

    // A response with no peer set, control's clock moved again: the expiry pass runs over the
    // installed rows. The online flip marks when it has been handled.
    env.publish(Arc::new(ts_control::StateUpdate {
        control_time: Some(local_now() + chrono::TimeDelta::hours(4)),
        peer_update: None,
        online_change: [(1, true)].into(),
        ..super::tka_tests::netmap_with_peers(Vec::new())
    }))
    .await
    .expect("publish the clock");
    let peers = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let peers = tracker
                .ask(super::AllPeers)
                .await
                .expect("peer tracker is alive");
            if peers.iter().any(|p| p.online == Some(true)) {
                return peers;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the clock-only response is handled");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].node_key.to_bytes(), marked(key));

    // What the dataplane received: the set's snapshot and the clock-only one, each with the
    // verified key.
    let published = KeyTap::published(&env, &tap).await;
    assert!(published.len() >= 2, "{published:?}");
    assert!(
        published.iter().all(|k| *k == Some(marked(key))),
        "{published:?}"
    );
}

/// A bus subscriber that records the key every published [`super::PeerState`] carries for the
/// stable id `s`, as the dataplane receives it.
struct KeyTap(std::sync::Arc<std::sync::Mutex<Vec<Option<[u8; 32]>>>>);

impl kameo::Actor for KeyTap {
    type Args = std::sync::Arc<std::sync::Mutex<Vec<Option<[u8; 32]>>>>;
    type Error = crate::Error;
    async fn on_start(
        seen: Self::Args,
        _: kameo::actor::ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        Ok(Self(seen))
    }
}

impl kameo::message::Message<std::sync::Arc<super::PeerState>> for KeyTap {
    type Reply = ();
    async fn handle(
        &mut self,
        m: std::sync::Arc<super::PeerState>,
        _: &mut kameo::message::Context<Self, Self::Reply>,
    ) {
        let key = m
            .peers
            .get(&StableNodeId("s".into()))
            .map(|(_, node)| node.node_key.to_bytes());
        self.0.lock().unwrap().push(key);
    }
}

/// Every key published so far, once the tap has handled every snapshot already sent to it.
struct Published;

/// A delivery barrier: the bus delivers to each subscriber in order, so once the tap has seen
/// this, it has seen every snapshot published before it.
#[derive(Clone)]
struct TapBarrier(std::sync::Arc<tokio::sync::Notify>);

impl kameo::message::Message<TapBarrier> for KeyTap {
    type Reply = ();
    async fn handle(&mut self, m: TapBarrier, _: &mut kameo::message::Context<Self, Self::Reply>) {
        m.0.notify_one();
    }
}

impl KeyTap {
    /// A tap subscribed to the published [`super::PeerState`] and to [`TapBarrier`].
    async fn subscribed(env: &crate::Env) -> kameo::actor::ActorRef<Self> {
        use kameo::actor::Spawn as _;

        let tap = Self::spawn(std::sync::Arc::default());
        env.subscribe::<std::sync::Arc<super::PeerState>>(&tap)
            .await
            .expect("subscribe the tap");
        env.subscribe::<TapBarrier>(&tap)
            .await
            .expect("subscribe the tap to the barrier");
        tap
    }

    /// Every key published before this call, once the bus has delivered all of them.
    async fn published(
        env: &crate::Env,
        tap: &kameo::actor::ActorRef<Self>,
    ) -> Vec<Option<[u8; 32]>> {
        let delivered = std::sync::Arc::new(tokio::sync::Notify::new());
        env.publish(TapBarrier(delivered.clone()))
            .await
            .expect("publish the barrier");
        tokio::time::timeout(std::time::Duration::from_secs(10), delivered.notified())
            .await
            .expect("the tap sees the barrier");
        tap.ask(Published).await.expect("the tap is alive")
    }
}

impl kameo::message::Message<Published> for KeyTap {
    type Reply = Vec<Option<[u8; 32]>>;
    async fn handle(
        &mut self,
        _: Published,
        _: &mut kameo::message::Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.0.lock().unwrap().clone()
    }
}

/// Review 95 R1B-B1: under a lock, a row the lock admitted in its expired form (its signature
/// covers the marked key only) stays expired when control's clock steps back across its expiry
/// with no whole set to admit again (a logout's fence dropped it). Before the fix the expiry pass
/// restored the memo's key, which no verdict judged: the row's own pre-expiry key, or that of a
/// rejected row sharing its stable id whose key differs only in the bytes the marking overwrites.
/// Asserted on the installed row and on every snapshot published to the dataplane. Without the
/// lock, the clock correction still gives the row its key back.
#[tokio::test]
async fn a_clock_correction_restores_no_key_the_lock_did_not_judge() {
    use std::sync::Arc;

    use kameo::actor::Spawn as _;

    let go = go_signed_netmap();
    let key = [0x34; 32];
    let mut twin_key = key;
    twin_key[0] = 0x35;
    assert_eq!(marked(key), marked(twin_key));

    for (locked, with_twin) in [(true, false), (true, true), (false, false)] {
        let case = format!("locked: {locked}, twin: {with_twin}");
        let now = local_now();
        let sample = |epoch, control| {
            Some(ts_control::ControlTimeSample {
                epoch,
                control,
                local_at_receive: now,
            })
        };
        let initial = ts_control::Epoch::initial();
        let env = test_env();
        let (_tka_tx, tka_rx) =
            tokio::sync::watch::channel(locked.then(|| Arc::new(go.authority())));
        let (time_tx, time_rx) =
            tokio::sync::watch::channel(sample(initial, now + chrono::TimeDelta::hours(2)));
        let (epoch_tx, epoch_rx) = tokio::sync::watch::channel(initial);
        let tracker = PeerTracker::spawn((env.clone(), tka_rx, time_rx, epoch_rx));
        let tap = KeyTap::subscribed(&env).await;

        // Signed over the marked key only, and expired on control's clock.
        let mut row = trusted_row(&go, "s", 1, marked(key));
        row.node_key = key.into();
        row.node_key_expiry = Some(now + chrono::TimeDelta::hours(1));
        let mut twin = trusted_row(&go, "s", 2, twin_key);
        twin.node_key_expiry = row.node_key_expiry;
        let rows = if with_twin {
            vec![row, twin]
        } else {
            vec![row]
        };
        tracker
            .ask(Arc::new(super::tka_tests::netmap_with_peers(rows)))
            .await
            .expect("peer tracker is alive");
        let installed = async || {
            tracker
                .ask(super::PeerByStableId {
                    stable_id: StableNodeId("s".into()),
                })
                .await
                .expect("peer tracker is alive")
                .map(|node| (node.id, node.node_key.to_bytes(), node.expired))
        };
        assert_eq!(installed().await, Some((1, marked(key), true)), "{case}");

        // The logout's fence drops the retained set, then control's clock steps back.
        let next = initial.next();
        epoch_tx.send_replace(next);
        tracker
            .ask(super::EpochStarted(next))
            .await
            .expect("peer tracker is alive");
        time_tx.send_replace(sample(next, now));
        tracker
            .ask(super::ControlTimeChanged)
            .await
            .expect("peer tracker is alive");

        let published = KeyTap::published(&env, &tap).await;
        assert!(!published.is_empty(), "{case}");
        if locked {
            assert_eq!(installed().await, Some((1, marked(key), true)), "{case}");
            assert!(
                published.iter().all(|k| *k == Some(marked(key))),
                "{case}: {published:?}"
            );
        } else {
            assert_eq!(installed().await, Some((1, key, false)), "{case}");
            assert_eq!(published.last(), Some(&Some(key)), "{case}");
        }
    }
}

// ----- The verdict memo (#740's `TkaVerdictMemo`) over signatures that decode -----

/// A map that restates Go's signed peers verifies nothing again, and the peers the lock rejected
/// stay rejected on the memoized verdict. A signature that changes for the same node key is judged
/// afresh, both ways, and the memo holds no more than the set's rows.
#[tokio::test]
async fn a_restated_go_signed_map_reuses_its_verdicts() {
    let go = go_signed_netmap();
    let signature = |frame: &str, peer: usize| {
        let json: serde_json::Value = serde_json::from_str(frame).unwrap();
        json["Peers"][peer]["KeySignature"].clone()
    };
    let patch =
        |patch: serde_json::Value| serde_json::json!({ "PeersChangedPatch": [patch] }).to_string();
    let mut wire = Wire::locked(&go);
    wire.feed(&go.full_map);
    assert_eq!(
        wire_computed(&wire),
        4,
        "each row of the first map verified once"
    );
    assert_eq!(wire.installed(), ["signed", "credential"]);

    wire.feed(&patch(serde_json::json!({"NodeID": 2, "Online": true})));
    assert_eq!(
        wire_computed(&wire),
        4,
        "a restated map verifies nothing again"
    );
    assert_eq!(
        wire.installed(),
        ["signed", "credential"],
        "the rejected rows stay rejected"
    );

    wire.feed(&patch(
        serde_json::json!({"NodeID": 2, "KeySignature": signature(&go.renewal_full_map, 1)}),
    ));
    assert_eq!(
        wire_computed(&wire),
        5,
        "a new signature for the key is judged"
    );
    assert_eq!(wire.installed(), ["credential"]);

    wire.feed(&patch(
        serde_json::json!({"NodeID": 2, "KeySignature": signature(&go.full_map, 0)}),
    ));
    assert_eq!(wire_computed(&wire), 6, "and so is the old one again");
    assert_eq!(wire.installed(), ["signed", "credential"]);

    // A new key for the peer: judged, and the old key's verdict is not kept.
    wire.feed(&go.stale_patch);
    assert_eq!(wire_computed(&wire), 7);
    assert_eq!(wire.installed(), ["credential"]);
    assert_eq!(
        wire.tracker.tka_verdicts.verdicts.len(),
        4,
        "one verdict per row of the set"
    );
}

fn wire_computed(wire: &Wire) -> usize {
    wire.tracker.tka_verdicts.computed
}

/// A memoized verdict is for the key the lock judged, after the expiry projection. A peer admitted
/// under its key is judged again once it expires (its broken key is another key, which its
/// signature does not cover, so it is dropped), and admitted again under its own key once the
/// clock is back before its expiry; under the lock the expiry pass restores no key.
#[tokio::test]
async fn an_expired_peer_is_judged_on_its_broken_key() {
    let go = go_signed_netmap();
    let key = [0x35; 32];
    let now = local_now();
    let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(go.authority()));
    let mut row = trusted_row(&go, "s", 1, key);
    row.node_key_expiry = Some(now + chrono::TimeDelta::hours(1));
    let update = ts_control::PeerUpdate::Full(vec![row]);
    let installed = |tracker: &PeerTracker| {
        tracker
            .peer_db
            .get(&StableNodeId("s".into()))
            .map(|(_, node)| node.node_key.to_bytes())
    };

    tracker.apply_peer_update(&update, now);
    assert_eq!(installed(&tracker), Some(key));
    tracker.apply_peer_update(&update, now + chrono::TimeDelta::hours(2));
    assert_eq!(
        installed(&tracker),
        None,
        "the expired row's broken key is judged, and refused"
    );
    tracker.apply_peer_update(&update, now);
    assert_eq!(
        installed(&tracker),
        Some(key),
        "its own key is admitted again"
    );
}

/// [`a_later_expired_row_cannot_change_a_verified_key`] when the authority the set is judged under
/// is not the one in the live cell, as when verified disablement clears the cell while a pass is
/// running (`readmit_candidate` samples the authority, and a disablement can land between that
/// sample, the expiry projection and the upsert). The pass's expiry policy follows the authority
/// it judges under, so the key installed is still the key its verdict covered.
#[tokio::test]
async fn a_lock_cleared_during_a_pass_restores_no_unjudged_key() {
    let go = go_signed_netmap();
    let key = [0x36; 32];
    let (mut tracker, tka_tx) = PeerTracker::for_test(test_env(), Some(go.authority()));
    let authority = tracker.tka_authority_snapshot();
    tka_tx.send(None).expect("the tracker holds the receiver");
    let kept = trusted_row(&go, "s", 1, marked(key));
    let mut later = trusted_row(&go, "s", 2, key);
    later.node_key_expiry = Some(long_ago());
    tracker.apply_peer_update_under(
        &ts_control::PeerUpdate::Full(vec![kept, later]),
        local_now(),
        authority,
    );
    assert_eq!(
        tracker
            .peer_db
            .get(&StableNodeId("s".into()))
            .map(|(_, node)| (node.id, node.node_key.to_bytes())),
        Some((1, marked(key))),
        "the kept row is installed with the key the lock judged"
    );
}

/// [`a_lock_cleared_during_a_pass_restores_no_unjudged_key`] for the first expiry pass, the one the
/// verdict judges: an earlier map's pass left a memo of a key it broke, and the live cell is
/// cleared before a set judged under the lock arrives. Its row carries the marked bytes of that
/// key, signed as sent. A restoring projection would hand the verdict the memo's key, which the
/// row's signature does not cover, and drop the peer. The pass follows its own authority, so the
/// key judged and installed is the one control sent.
#[tokio::test]
async fn the_first_expiry_pass_follows_the_authority_the_set_is_judged_under() {
    let go = go_signed_netmap();
    let key = [0x37; 32];
    let (mut tracker, tka_tx) = PeerTracker::for_test(test_env(), Some(go.authority()));
    let mut expired = trusted_row(&go, "s", 1, key);
    expired.node_key_expiry = Some(long_ago());
    tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![expired]), local_now());
    assert_eq!(
        tracker.peer_db.peers().len(),
        0,
        "the expired row's broken key does not verify"
    );

    let authority = tracker.tka_authority_snapshot();
    tka_tx.send(None).expect("the tracker holds the receiver");
    tracker.apply_peer_update_under(
        &ts_control::PeerUpdate::Full(vec![trusted_row(&go, "s", 1, marked(key))]),
        local_now(),
        authority,
    );
    assert_eq!(
        tracker
            .peer_db
            .get(&StableNodeId("s".into()))
            .map(|(_, node)| node.node_key.to_bytes()),
        Some(marked(key)),
        "the row is judged and installed with the key control sent"
    );
}

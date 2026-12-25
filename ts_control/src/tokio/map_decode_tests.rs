//! The wire types against Go's decoder.
//!
//! `testdata/map_decode.json` holds each message with every field of its `tailcfg` type set, and
//! for each path in it which of a list of JSON values Go v1.106.8 decodes there
//! (`tests/vectors/gen/map_decode`). One value that Go takes and this client does not ends the map
//! poll, and the next poll ends on the same map.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde::de::DeserializeOwned;
use serde_json::Value;

use super::map_stream::NetmapFrameDecoder;

#[derive(serde::Deserialize)]
struct Fixture {
    values: Vec<String>,
    messages: BTreeMap<String, Message>,
}

#[derive(serde::Deserialize)]
struct Message {
    doc: Value,
    accepts: BTreeMap<String, String>,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("../../testdata/map_decode.json")).unwrap()
}

/// `doc` as JSON text, with `text` as it stands in place of the value at `path`.
fn with_value(doc: &Value, path: &str, text: &str) -> String {
    const HOLE: &str = "the value under test";
    let mut doc = doc.clone();
    *doc.pointer_mut(path).unwrap() = HOLE.into();
    let json = doc.to_string();
    assert_eq!(json.matches(HOLE).count(), 1);
    json.replace(&format!("\"{HOLE}\""), text)
}

fn decodes<T: DeserializeOwned>(json: &str) -> bool {
    serde_json::from_str::<T>(json).is_ok()
}

/// Whether this client decodes `json` as the message `name`; a map takes the path of a map frame.
fn accepts(name: &str, json: &str) -> bool {
    use ts_control_serde as wire;
    match name {
        "MapResponse" => NetmapFrameDecoder::default()
            .state_update(json.as_bytes())
            .is_some(),
        "RegisterResponse" => serde_json::from_str::<wire::RegisterResponse<'_>>(json).is_ok(),
        "SSHAction" => crate::SshAction::from_json(json.as_bytes()).is_ok(),
        "TokenResponse" => decodes::<wire::TokenResponse>(json),
        "WebClientAuthResponse" => decodes::<wire::WebClientAuthResponse>(json),
        "TKAInitBeginResponse" => decodes::<wire::TkaInitBeginResponse>(json),
        "TKABootstrapResponse" => decodes::<wire::TkaBootstrapResponse>(json),
        "TKASyncOfferResponse" => decodes::<wire::TkaSyncOfferResponse>(json),
        "TKASyncSendResponse" => decodes::<wire::TkaSyncSendResponse>(json),
        "TKASignaturesUsingKeyResponse" => decodes::<wire::TkaSignaturesUsingKeyResponse>(json),
        _ => panic!("no decoder for {name}"),
    }
}

/// Whether this client is known to take `value` at `path` where Go refuses it.
///
/// Neither case gives a field a value that the message does not hold.
fn taken_only_here(doc: &Value, path: &str, value: &str) -> bool {
    /// Fields that Go decodes and this client has no use for.
    const UNREAD: &[&str] = &["ComputedName", "ComputedNameWithHost", "TempCorpIssue13969"];

    // `serde` also takes a struct as an array of its fields.
    let array_as_struct = doc.pointer(path).unwrap().is_object() && value.starts_with('[');
    array_as_struct || UNREAD.iter().any(|field| path.ends_with(field))
}

/// Every value Go decodes at a path decodes here, and every value Go refuses is refused.
#[test]
fn accepts_what_go_accepts() {
    let Fixture { values, messages } = fixture();
    let mut wrong = Vec::new();
    for (name, message) in &messages {
        if !accepts(name, &message.doc.to_string()) {
            wrong.push(format!("{name} as sent"));
        }
        for (path, verdicts) in &message.accepts {
            assert_eq!(verdicts.len(), values.len());
            for (value, go) in values.iter().zip(verdicts.bytes()) {
                let go = go == b'1';
                // Half of a surrogate pair is repaired in a map frame only. In a reply to a single
                // request it fails that request.
                if value == r#""\ud800""# && name != "MapResponse" {
                    continue;
                }
                let here = accepts(name, &with_value(&message.doc, path, value));
                if here != go && !(here && taken_only_here(&message.doc, path, value)) {
                    let verdict = if go {
                        "refused, Go takes it"
                    } else {
                        "taken, Go refuses it"
                    };
                    wrong.push(format!("{name}{path} = {value}: {verdict}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ from Go:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The netmap cache takes every map that Go takes, and what it writes loads again. A map it cannot
/// take ends the cache.
#[test]
fn the_cache_takes_what_go_takes() {
    use super::netmap_aggregate::NetmapAggregate;

    let Fixture { values, messages } = fixture();
    let mut message = messages
        .into_iter()
        .find(|(name, _)| name == "MapResponse")
        .unwrap()
        .1;
    message
        .doc
        .as_object_mut()
        .unwrap()
        .remove("KeepAlive")
        .unwrap();
    let now = chrono::DateTime::UNIX_EPOCH;
    let opened = NetmapAggregate::from_frame(br#"{"Node": {"ID": 1}}"#, now).unwrap();
    let mut wrong = Vec::new();
    for (path, verdicts) in message
        .accepts
        .iter()
        .filter(|(path, _)| *path != "/KeepAlive")
    {
        for (value, go) in values.iter().zip(verdicts.bytes()) {
            // Half of a surrogate pair is repaired before the cache gets the map.
            if go != b'1' || value == r#""\ud800""# {
                continue;
            }
            let mut cache = opened.clone();
            let map = with_value(&message.doc, path, value);
            if let Err(e) = cache.apply(map.as_bytes(), now) {
                wrong.push(format!("{path} = {value}: {e}"));
            } else if NetmapAggregate::from_frame(&cache.to_frame().unwrap(), now).is_err() {
                wrong.push(format!("{path} = {value}: does not load"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} refused:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// `json` decoded as a map, without the peers' `Hostinfo` as sent, in which the ways to write the same
/// thing differ.
fn decoded(json: &str) -> String {
    let mut map: ts_control_serde::MapResponse<'_> = serde_json::from_str(json).unwrap();
    for peer in map.peers.iter_mut().flatten() {
        peer.host_info.raw = None;
    }
    format!("{map:#?}")
}

/// Write `value` with the first character of every text and key as an escape. Go writes `&`, `<` and
/// `>` so. Capability values are kept as sent, so they stay as they are.
fn write_escaped(value: &Value, out: &mut String) {
    fn text(text: &str, out: &mut String) {
        let plain = Value::from(text).to_string();
        match text.chars().next() {
            Some(c) if c.is_ascii_alphabetic() => {
                out.push_str(&format!("\"\\u{:04x}{}", u32::from(c), &plain[2..]));
            }
            _ => out.push_str(&plain),
        }
    }
    match value {
        Value::String(s) => text(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                out.push_str(if i == 0 { "" } else { "," });
                write_escaped(item, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (i, (key, member)) in members.iter().enumerate() {
                out.push_str(if i == 0 { "" } else { "," });
                text(key, out);
                out.push(':');
                if key == "CapMap" {
                    out.push_str(&member.to_string());
                } else {
                    write_escaped(member, out);
                }
            }
            out.push('}');
        }
        _ => out.push_str(&value.to_string()),
    }
}

/// An escape is another way to write the same text, in every field. Only a field that can hold
/// owned text decodes one.
#[test]
fn escaped_text_is_the_same_text() {
    let doc = &fixture().messages["MapResponse"].doc;
    let mut escaped = String::new();
    write_escaped(doc, &mut escaped);
    assert!(escaped.matches("\\u").count() > 300, "{escaped}");
    similar(&decoded(&escaped), &decoded(&doc.to_string()));
}

/// Go leaves a field alone for `null`, so `null` means the same as no field, in every struct.
#[test]
fn null_is_no_field() {
    let mut messages = fixture().messages;
    let message = messages.remove("MapResponse").unwrap();
    let mut checked = 0;
    for path in message.accepts.keys() {
        let (parent, key) = path.rsplit_once('/').unwrap();
        // A list element, or an entry of a map, where `null` is a value.
        let entry = key.bytes().all(|b| b.is_ascii_digit()) || key == "text" || key.contains("~1");
        if entry || parent.contains("/CapMap") {
            continue;
        }
        let mut without = message.doc.clone();
        let members = without
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap();
        members.remove(key).unwrap();
        let null = with_value(&message.doc, path, "null");
        assert!(decoded(&null) == decoded(&without.to_string()), "{path}");
        checked += 1;
    }
    assert!(checked > 250, "{checked}");
}

/// The fixture sets every field, so a field that is still empty is one it does not have, and none
/// of the tests here covers it. Generate the fixture again (`tests/vectors/gen/map_decode`).
#[test]
fn the_fixture_has_every_field() {
    // `PeersChanged` holds the same `Node` as `Peers`, and the self node is a `Node` too. The text
    // "text" is no address. Go no longer has `HairPinning`.
    const EMPTY: &[&str] = &[
        "peers_changed",
        "node",
        "stun_test_ip",
        "raw",
        "hair_pinning",
    ];

    let mut doc = fixture().messages.remove("MapResponse").unwrap().doc;
    doc.as_object_mut().unwrap().remove("Node");
    let mut missing = Vec::new();
    for line in decoded(&doc.to_string()).lines() {
        let Some((field, value)) = line.trim().trim_end_matches(',').split_once(": ") else {
            continue;
        };
        let empty = ["None", "\"\"", "0", "0.0", "false", "[]", "{}"].contains(&value);
        if empty && field != ")" && !EMPTY.contains(&field) {
            missing.push(field.to_owned());
        }
    }
    assert!(missing.is_empty(), "not in the fixture: {missing:?}");
}

/// Assert that two printed messages are equal, showing the first line that is not.
fn similar(got: &str, want: &str) {
    for (got, want) in got.lines().zip(want.lines()) {
        assert_eq!(got.trim(), want.trim());
    }
    assert_eq!(got.lines().count(), want.lines().count());
}

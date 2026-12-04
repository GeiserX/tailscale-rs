//! The Tailnet Lock log that the c2n `/debug/tka/log` handler serves (capability version 138).
//!
//! Go's handler (`feature/tailnetlock/tailnetlock.go`, `handleC2NDebugTKALog`) reads the newest
//! AUMs with `LocalBackend.TailnetLockLog` and encodes them with `tslockjsonv1.LogResponse`
//! (`feature/tailnetlock/tslockjsonv1/log.go`). `ts_control` owns the route, the `limit` parameter
//! and the HTTP framing, but does not depend on `ts_tka`; this module is the half that needs the
//! chain, installed on [`ts_control::Config::tailnet_lock_log`] by [`crate::Runtime::spawn`].
//!
//! The control runner publishes each chain it syncs into a `watch` cell ([`publish_tka_log`]); the
//! handler only reads that cell. It runs inside the map poll, so it never waits on the control
//! runner actor, which may itself be waiting on the poll.

use std::sync::Arc;

use base64::Engine as _;
use tokio::sync::watch;
use ts_tka::{Aum, AumHash, AumKey, AumState, MemAumStore};

use crate::tka_sync::{SyncedTka, TkaLogEntry, tka_log_entries};

/// The synced Tailnet Lock chain the c2n log reads: the AUM store and its oldest AUM, as of the
/// last sync the control runner applied.
pub(crate) struct TkaLogChain {
    store: MemAumStore,
    oldest: AumHash,
}

/// The cell the control runner publishes the synced chain into. `None` means there is no
/// Tailnet Lock authority (Go `b.tka == nil`).
pub(crate) type TkaLogCell = watch::Sender<Option<Arc<TkaLogChain>>>;

/// Publish the chain the control runner enforces, or `None` when the lock is off.
///
/// Called where the control runner writes the enforcement authority, so the c2n log reports a
/// lock exactly while one is enforced. A sync in flight, or one that fails, leaves the cell as it
/// is, as it leaves the enforced authority.
pub(crate) fn publish_tka_log(cell: &TkaLogCell, synced: Option<&SyncedTka>) {
    cell.send_replace(synced.map(|synced| {
        Arc::new(TkaLogChain {
            store: synced.store.clone(),
            oldest: synced.oldest,
        })
    }));
}

/// The [`ts_control::TailnetLockLog`] this runtime installs: Go `LocalBackend.TailnetLockLog`
/// followed by `tslockjsonv1.LogResponse`, over the chain in a [`TkaLogCell`].
pub(crate) struct RuntimeTailnetLockLog {
    chain: watch::Receiver<Option<Arc<TkaLogChain>>>,
}

impl RuntimeTailnetLockLog {
    pub(crate) fn new(chain: watch::Receiver<Option<Arc<TkaLogChain>>>) -> Self {
        Self { chain }
    }
}

impl ts_control::TailnetLockLog for RuntimeTailnetLockLog {
    fn log_response(&self, limit: i64) -> Result<String, ts_control::TailnetLockLogError> {
        // Cloned out of the cell so no `watch` borrow is held while the log is encoded.
        let Some(chain) = self.chain.borrow().clone() else {
            return Err(ts_control::TailnetLockLogError::NotActive);
        };
        // Go's `for range maxEntries` reads nothing for a zero or negative count.
        let max_entries = usize::try_from(limit).unwrap_or(0);
        let updates = tka_log_entries(&chain.store, chain.oldest, max_entries);
        log_response(&updates).map_err(ts_control::TailnetLockLogError::Failed)
    }
}

/// Go `tslockjsonv1.LogResponse` followed by `encoding/json`: the stable "v1" JSON form of the
/// log, `{"SchemaVersion":"1","Messages":[…]}`, without the trailing newline.
///
/// As in Go, each entry's raw AUM is decoded again and its hash recomputed; an entry whose hash
/// does not match is an error (Go's `incorrect AUM hash`, a `500` from the c2n handler), and so is
/// one that does not decode. Field order, `omitzero` fields and string escaping follow Go's
/// encoder (see [`push_json_string`]).
///
/// # Errors
///
/// The text of Go's error: `decoding: …` (with this decoder's message) or
/// `incorrect AUM hash: got …, want …` (byte for byte).
pub(crate) fn log_response(updates: &[TkaLogEntry]) -> Result<String, String> {
    let mut out = String::from(r#"{"SchemaVersion":"1","Messages":["#);
    for (i, update) in updates.iter().enumerate() {
        let aum = Aum::from_cbor(&update.raw).map_err(|error| format!("decoding: {error}"))?;
        let hash = aum.hash();
        if hash.0 != update.aum_hash {
            return Err(format!(
                "incorrect AUM hash: got {}, want {}",
                hash.to_base32(),
                go_format_update(update)
            ));
        }
        if i > 0 {
            out.push(',');
        }
        push_log_message(&mut out, &aum, &update.raw);
    }
    out.push_str("]}");
    Ok(out)
}

/// Go's `%v` of an `ipnstate.TailnetLockUpdate`: `{[h0 h1 …] change [r0 r1 …]}`. Its `Hash` is a
/// plain `[32]byte`, so unlike the AUM hash it prints as decimal bytes.
fn go_format_update(update: &TkaLogEntry) -> String {
    fn bytes(b: &[u8]) -> String {
        let decimal: Vec<String> = b.iter().map(u8::to_string).collect();
        format!("[{}]", decimal.join(" "))
    }
    format!(
        "{{{} {} {}}}",
        bytes(&update.aum_hash),
        update.change,
        bytes(&update.raw)
    )
}

/// One `tslockjsonv1.LogMessage`: `{"Hash":…,"AUM":…,"Raw":…}` (Go `logMessage`).
fn push_log_message(out: &mut String, aum: &Aum, raw: &[u8]) {
    out.push_str(r#"{"Hash":"#);
    push_json_string(out, &aum.hash().to_base32());
    out.push_str(r#","AUM":"#);
    push_expanded_aum(out, aum);
    out.push_str(r#","Raw":"#);
    push_json_string(out, &base64::engine::general_purpose::URL_SAFE.encode(raw));
    out.push('}');
}

/// A `tslockjsonv1.AUM`, the expanded AUM, in Go's field order. The fields Go marks `omitzero`
/// are left out when Go's `logMessage` leaves them zero.
fn push_expanded_aum(out: &mut String, aum: &Aum) {
    out.push_str(r#"{"MessageKind":"#);
    push_json_string(out, aum.message_kind.as_str());
    if let Some(prev) = &aum.prev_aum_hash {
        out.push_str(r#","PrevAUMHash":"#);
        push_json_string(out, &prev.to_base32());
    }
    if let Some(key) = &aum.key {
        out.push_str(r#","Key":"#);
        push_key(out, key);
    }
    // Go `if keyID := aum.KeyID; keyID != nil`: the decoder gives no key id as an empty one.
    if !aum.key_id.is_empty() {
        out.push_str(r#","KeyID":"#);
        push_json_string(out, &tlpub(&aum.key_id));
    }
    if let Some(state) = &aum.state
        && !state_is_zero(state)
    {
        out.push_str(r#","State":"#);
        push_state(out, state);
    }
    if let Some(votes) = aum.votes
        && votes != 0
    {
        out.push_str(&format!(r#","Votes":{votes}"#));
    }
    if !aum.meta.is_empty() {
        out.push_str(r#","Meta":"#);
        push_meta(out, &aum.meta);
    }
    if !aum.signatures.is_empty() {
        out.push_str(r#","Signatures":["#);
        for (i, signature) in aum.signatures.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(r#"{"KeyID":"#);
            push_json_string(out, &tlpub(&signature.key_id));
            out.push_str(r#","Signature":"#);
            push_json_string(
                out,
                &base64::engine::general_purpose::URL_SAFE.encode(&signature.signature),
            );
            out.push('}');
        }
        out.push(']');
    }
    out.push('}');
}

/// A `tslockjsonv1.Key` (Go `tkaKey`).
fn push_key(out: &mut String, key: &AumKey) {
    out.push_str(r#"{"Kind":"#);
    // Go `KeyKind.String()`; `Key25519` is the only kind the decoder accepts.
    push_json_string(
        out,
        match key.kind {
            ts_tka::KeyKind::Ed25519 => "25519",
        },
    );
    out.push_str(&format!(r#","Votes":{},"Public":"#, key.votes));
    push_json_string(out, &tlpub(&key.public));
    if !key.meta.is_empty() {
        out.push_str(r#","Meta":"#);
        push_meta(out, &key.meta);
    }
    out.push('}');
}

/// Whether Go's `TKAState` built from `state` is its zero value, which `omitzero` leaves out: no
/// last AUM hash, no disablement values, no keys and both state ids zero. Go builds the two lists
/// by appending, so an empty list is `nil`, which is zero.
fn state_is_zero(state: &AumState) -> bool {
    state.last_aum_hash.is_none()
        && state.disablement_values.as_ref().is_none_or(Vec::is_empty)
        && state.keys.as_ref().is_none_or(Vec::is_empty)
        && state.state_id1 == 0
        && state.state_id2 == 0
}

/// A `tslockjsonv1.TKAState`. `DisablementValues` and `Keys` are not `omitzero`, so an empty list
/// (Go `nil`) is written as `null`.
fn push_state(out: &mut String, state: &AumState) {
    out.push('{');
    if let Some(last) = &state.last_aum_hash {
        out.push_str(r#""LastAUMHash":"#);
        push_json_string(out, &last.to_base32());
        out.push(',');
    }
    out.push_str(r#""DisablementValues":"#);
    match state.disablement_values.as_deref() {
        Some(values) if !values.is_empty() => {
            out.push('[');
            for (i, value) in values.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_string(out, &hex(value));
            }
            out.push(']');
        }
        _ => out.push_str("null"),
    }
    out.push_str(r#","Keys":"#);
    match state.keys.as_deref() {
        Some(keys) if !keys.is_empty() => {
            out.push('[');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_key(out, key);
            }
            out.push(']');
        }
        _ => out.push_str("null"),
    }
    out.push_str(&format!(
        r#","StateID1":{},"StateID2":{}}}"#,
        state.state_id1, state.state_id2
    ));
}

/// A Go `map[string]string`: keys in byte order, and a key given twice keeps its last value, as
/// Go's CBOR decoder leaves it.
fn push_meta(out: &mut String, meta: &[(String, String)]) {
    let sorted: std::collections::BTreeMap<&str, &str> = meta
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    out.push('{');
    for (i, (key, value)) in sorted.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_string(out, key);
        out.push(':');
        push_json_string(out, value);
    }
    out.push('}');
}

/// Go's `fmt.Sprintf("tlpub:%x", id)`.
fn tlpub(id: &[u8]) -> String {
    format!("tlpub:{}", hex(id))
}

/// Lowercase hex, Go's `%x` of a byte slice.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A JSON string as Go's `encoding/json` writes it with HTML escaping on (the default for
/// `json.NewEncoder`): `"` and `\` escaped, `\b`, `\f`, `\n`, `\r` and `\t` short, other control
/// characters as `\u00XX`, and `<`, `>`, `&`, U+2028 and U+2029 as `\uXXXX`. Everything else,
/// DEL included, is written as is.
fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use ts_tka::{AumKind, KeyKind};

    use super::*;

    fn key(seed: u8, votes: u32, meta: &[(&str, &str)]) -> AumKey {
        AumKey {
            kind: KeyKind::Ed25519,
            votes,
            public: SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
            meta: meta
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        }
    }

    fn aum(kind: AumKind, parent: Option<&Aum>) -> Aum {
        Aum {
            message_kind: kind,
            prev_aum_hash: parent.map(Aum::hash),
            key: None,
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        }
    }

    /// Every field of Go's expanded AUM, genesis first.
    fn vector_chain() -> Vec<Aum> {
        let sk1 = SigningKey::from_bytes(&[1; 32]);
        let sk2 = SigningKey::from_bytes(&[2; 32]);
        let mut g = aum(AumKind::Checkpoint, None);
        g.state = Some(AumState {
            last_aum_hash: None,
            disablement_values: Some(vec![vec![0x11; 32]]),
            keys: Some(vec![key(1, 2, &[("owner", "<ops> & co")])]),
            state_id1: 7,
            state_id2: 9,
        });
        g.sign(&sk1);
        let mut a1 = aum(AumKind::AddKey, Some(&g));
        a1.key = Some(key(2, 1, &[]));
        a1.sign(&sk1);
        let mut a2 = aum(AumKind::UpdateKey, Some(&a1));
        a2.key_id = key(2, 1, &[]).public;
        a2.votes = Some(3);
        a2.meta = vec![
            ("z".into(), "last".into()),
            ("note".into(), "line\u{2028}break\t\"q\"\\\u{1}".into()),
            ("a".into(), "x".into()),
        ];
        a2.sign(&sk1);
        a2.sign(&sk2);
        let mut a3 = aum(AumKind::RemoveKey, Some(&a2));
        a3.key_id = key(2, 1, &[]).public;
        a3.sign(&sk1);
        let a4 = aum(AumKind::NoOp, Some(&a3));
        // Empty lists, present (CBOR `[]`) or absent (CBOR null), are Go `nil` either way: `null`
        // in a state that is otherwise set, and no `State` at all when nothing else is.
        let mut a5 = aum(AumKind::Checkpoint, Some(&a4));
        a5.state = Some(AumState {
            last_aum_hash: Some(a4.hash()),
            disablement_values: Some(Vec::new()),
            keys: Some(Vec::new()),
            state_id1: 0,
            state_id2: 0,
        });
        let mut a6 = aum(AumKind::Checkpoint, Some(&a5));
        a6.state = Some(AumState {
            last_aum_hash: None,
            disablement_values: None,
            keys: None,
            state_id1: 0,
            state_id2: 5,
        });
        a6.votes = Some(0);
        let mut a7 = aum(AumKind::Checkpoint, Some(&a6));
        a7.state = Some(AumState {
            last_aum_hash: None,
            disablement_values: Some(Vec::new()),
            keys: Some(Vec::new()),
            state_id1: 0,
            state_id2: 0,
        });
        let mut a8 = aum(AumKind::Checkpoint, Some(&a7));
        a8.state = Some(AumState::default());
        vec![g, a1, a2, a3, a4, a5, a6, a7, a8]
    }

    /// The Go `tslockjsonv1.LogResponse` document for [`vector_chain`], with the trailing newline
    /// Go's encoder writes. Generated by Go v1.106.0 (`tslockjsonv1.LogResponse` and
    /// `json.NewEncoder(w).Encode`) from this chain's raw AUMs and hashes; Go recomputed every hash
    /// from the raw bytes and found it equal.
    const GO_LOG_RESPONSE: &str = include_str!("../testdata/tslockjsonv1_log_response.json");

    /// Go `handleC2NDebugTKALog`'s `500` body for [`vector_chain`]'s genesis with the first byte of
    /// its hash flipped, as Go v1.106.0 writes it.
    const GO_HASH_MISMATCH_BODY: &str =
        include_str!("../testdata/tslockjsonv1_log_hash_mismatch.txt");

    /// The log of `chain` (genesis first), head first, as the c2n handler reads it.
    fn log_of(chain: &[Aum], limit: usize) -> Vec<TkaLogEntry> {
        let store = MemAumStore::from_aums(chain.iter().cloned());
        tka_log_entries(&store, chain[0].hash(), limit)
    }

    /// A config whose c2n responder serves the Tailnet Lock log in `cell`, as
    /// [`crate::Runtime::spawn`] installs it.
    fn config_over(cell: &TkaLogCell) -> ts_control::Config {
        ts_control::Config {
            tailnet_lock_log: Some(Arc::new(RuntimeTailnetLockLog::new(cell.subscribe()))),
            ..Default::default()
        }
    }

    /// The response the real c2n responder gives `request` under `config`.
    async fn c2n(request: &str, config: &ts_control::Config) -> String {
        ts_control::answer_c2n_request(request, config)
            .await
            .expect("a well-formed c2n request")
    }

    /// Split a c2n `200` response into its parsed JSON body, checking Go's framing.
    fn json_body(response: &str) -> serde_json::Value {
        let body = response
            .strip_prefix(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n",
            )
            .unwrap_or_else(|| panic!("not Go's 200 framing: {response:?}"));
        assert!(
            body.ends_with("}\n"),
            "Go's encoder ends the body with a newline"
        );
        serde_json::from_str(body).expect("the body is JSON")
    }

    fn message_count(response: &str) -> usize {
        let json = json_body(response);
        assert_eq!(json["SchemaVersion"], "1");
        json["Messages"]
            .as_array()
            .expect("Messages is a list")
            .len()
    }

    /// Go `TestHandleC2NDebugTKA`'s `makeTKA(length)`: a genesis checkpoint trusting the signer
    /// (2 votes), then `length - 1` signed `AddKey` AUMs, each adding a new 2-vote key. Verified,
    /// signatures included, into an authority by the path a sync takes
    /// (`VerifiedAumChain::verify`, then `Authority::from_verified_chain`).
    fn make_tka(length: u8) -> SyncedTka {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let mut genesis =
            Aum::new_genesis_checkpoint(vec![key(1, 2, &[])], vec![vec![0x11; 32]]).unwrap();
        genesis.sign(&signer);
        let mut chain = vec![genesis];
        for seed in 2..=length {
            let mut add = aum(AumKind::AddKey, chain.last());
            add.key = Some(key(seed, 2, &[]));
            add.sign(&signer);
            chain.push(add);
        }
        let authority = ts_tka::Authority::from_verified_chain(
            ts_tka::VerifiedAumChain::verify(&chain).expect("the signed chain verifies"),
        );
        SyncedTka {
            authority: Arc::new(authority),
            oldest: chain[0].hash(),
            store: MemAumStore::from_aums(chain),
        }
    }

    /// Go `feature/tailnetlock/tailnetlock_test.go:TestHandleC2NDebugTKA`, case for case, through
    /// the real c2n responder with this runtime's log installed:
    ///
    /// - `tailnet-lock-disabled` → `400` (here byte for byte: `tailnet lock not active`);
    /// - `tailnet-lock-enabled`, a 2-AUM chain → `200` with 2 messages;
    /// - `default-limit`, 60 AUMs → 50;
    /// - `override-limit`, 65 AUMs with `?limit=60` → 60.
    #[tokio::test]
    async fn handle_c2n_debug_tka_matches_go() {
        let (cell, _) = watch::channel(None);
        let config = config_over(&cell);
        let get = "GET /debug/tka/log HTTP/1.1\r\nHost: c2n\r\n\r\n";

        assert_eq!(
            c2n(get, &config).await,
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain; \
             charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\ntailnet lock not active\n",
            "tailnet-lock-disabled"
        );

        publish_tka_log(&cell, Some(&make_tka(2)));
        assert_eq!(
            message_count(&c2n(get, &config).await),
            2,
            "tailnet-lock-enabled"
        );

        publish_tka_log(&cell, Some(&make_tka(60)));
        assert_eq!(message_count(&c2n(get, &config).await), 50, "default-limit");

        publish_tka_log(&cell, Some(&make_tka(65)));
        let response = c2n(
            "GET /debug/tka/log?limit=60 HTTP/1.1\r\nHost: c2n\r\n\r\n",
            &config,
        )
        .await;
        assert_eq!(message_count(&response), 60, "override-limit");
        // Head first, as Go walks from `authority.Head()`.
        let synced = make_tka(65);
        assert_eq!(
            json_body(&response)["Messages"][0]["Hash"],
            synced.authority.head().to_base32()
        );
    }

    /// The `limit` cases Go's test does not cover, through the responder: Go's signed `limit`
    /// reads no entry for zero or a negative value, takes 50 for a non-number, and caps a larger
    /// value at 1000. The route also serves every method, as Go registers it without one.
    #[tokio::test]
    async fn handle_c2n_debug_tka_limits_beyond_go_tests() {
        // 1005 AUMs, more than the cap: a genesis then no-ops (the log reads, it does not verify).
        let mut chain = vec![vector_chain().remove(0)];
        for _ in 0..1004 {
            let next = aum(AumKind::NoOp, chain.last());
            chain.push(next);
        }
        let (cell, _) = watch::channel(Some(Arc::new(TkaLogChain {
            store: MemAumStore::from_aums(chain.iter().cloned()),
            oldest: chain[0].hash(),
        })));
        let config = config_over(&cell);
        for (query, want) in [
            ("limit=0", 0),
            ("limit=-1", 0),
            ("limit=abc", 50),
            ("limit=5000", 1000),
            ("limit=%2B5", 5),
            ("limit=+5", 50),
        ] {
            let request = format!("GET /debug/tka/log?{query} HTTP/1.1\r\nHost: c2n\r\n\r\n");
            let response = c2n(&request, &config).await;
            assert_eq!(message_count(&response), want, "{query}");
            if want == 0 {
                assert!(
                    response.ends_with("\r\n\r\n{\"SchemaVersion\":\"1\",\"Messages\":[]}\n"),
                    "an empty log is an empty list, as Go's make([]LogMessage, 0): {response:?}"
                );
            }
        }
        let post = c2n(
            "POST /debug/tka/log?limit=3 HTTP/1.1\r\nHost: c2n\r\nContent-Length: 2\r\n\r\n{}",
            &config,
        )
        .await;
        assert_eq!(message_count(&post), 3, "every method is served");
    }

    /// Go `cmd/tailscale/tslockjsonv1`'s `ExampleLogResponse` reads this document; here it is
    /// checked byte for byte against what Go writes for the same AUMs: every expanded-AUM field,
    /// the `omitzero` ones absent when zero (an unsigned no-op, a zero `Votes`, an all-zero
    /// checkpoint state, with its lists absent or empty), `null` for an absent or empty state list
    /// in a state that is otherwise set, sorted `Meta` keys and Go's string escaping (`<`, `>`,
    /// `&`, U+2028, a control character).
    #[tokio::test]
    async fn log_response_matches_go() {
        let chain = vector_chain();
        let log = log_of(&chain, 100);
        assert_eq!(log.len(), chain.len());
        assert_eq!(
            format!("{}\n", log_response(&log).expect("the log encodes")),
            GO_LOG_RESPONSE
        );

        // The same bytes through the responder, framed as Go frames them.
        let (cell, _) = watch::channel(Some(Arc::new(TkaLogChain {
            store: MemAumStore::from_aums(chain.iter().cloned()),
            oldest: chain[0].hash(),
        })));
        assert_eq!(
            c2n(
                "GET /debug/tka/log HTTP/1.1\r\nHost: c2n\r\n\r\n",
                &config_over(&cell)
            )
            .await,
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n\
                 {GO_LOG_RESPONSE}"
            )
        );
    }

    /// Go `LogResponse` re-decodes each raw AUM and fails on a hash that does not match it; the
    /// c2n handler then answers `500 failed to get tailnet lock log: …`. The message is Go's, byte
    /// for byte. An AUM that does not decode fails too (with this decoder's message).
    #[test]
    fn log_response_rejects_a_hash_mismatch_as_go_does() {
        let chain = vector_chain();
        let mut genesis = log_of(&chain, 100).pop().expect("the genesis entry");
        genesis.aum_hash[0] ^= 1;
        let error = log_response(core::slice::from_ref(&genesis)).expect_err("a hash mismatch");
        assert_eq!(
            format!("failed to get tailnet lock log: {error}\n"),
            GO_HASH_MISMATCH_BODY
        );

        let mut garbled = log_of(&chain, 1).remove(0);
        garbled.raw = vec![0xff, 0x00];
        let error = log_response(&[garbled]).expect_err("an AUM that does not decode");
        assert!(error.starts_with("decoding: "), "{error}");
    }

    /// The installed log reports a lock exactly while the control runner has published one: a
    /// published chain is served, and `None` (the lock disabled, or control reporting none) is
    /// `NotActive` again.
    #[test]
    fn the_log_follows_the_published_chain() {
        use ts_control::{TailnetLockLog as _, TailnetLockLogError};

        let (cell, rx) = watch::channel(None);
        let log = RuntimeTailnetLockLog::new(rx);
        assert_eq!(log.log_response(50), Err(TailnetLockLogError::NotActive));

        let synced = make_tka(3);
        publish_tka_log(&cell, Some(&synced));
        let json = log.log_response(50).expect("an active lock");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["Messages"].as_array().unwrap().len(), 3);
        assert_eq!(
            parsed["Messages"][0]["Hash"],
            synced.authority.head().to_base32()
        );

        publish_tka_log(&cell, None);
        assert_eq!(log.log_response(50), Err(TailnetLockLogError::NotActive));
    }
}

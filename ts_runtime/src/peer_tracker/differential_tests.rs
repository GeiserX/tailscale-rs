//! The differential test of the peer tracker: the same frame scripts through the tracker as it
//! was before the install cutover (taking `Arc<StateUpdate>` and `EpochStarted` off the bus) and
//! through `Install` / `Reset`.
//!
//! The base's transcripts are recorded in `testdata/differential_base.txt` (its header names the
//! commit and the command). A script without a tag must give exactly the base's transcript; a
//! tagged script differs from it only in the steps `testdata/differential_allowances.txt` lists,
//! each compared as the complete ordered event sequence (the base's, then the branch's), with the
//! reason the branch behaves as it does.
//!
//! # Recording the base
//!
//! The base's tree has no differential module, so its transcripts are recorded in a scratch
//! worktree of it with a small test-only overlay (nothing else changes):
//!
//! 1. `git worktree add --detach <dir> d4449ed5`.
//! 2. In `<dir>/ts_runtime/src/peer_tracker/mod.rs`: copy this branch's `test_acks` and
//!    `test_clock` modules (both `#[cfg(test)]`, next to `local_now`); make `local_now` return
//!    `test_clock::now()` first when it has a value; add `#[cfg(test)] mod differential_tests;`;
//!    make `authority_trusting` `pub(crate)`; copy this branch's `test_env_booted_as_the_cached_node`
//!    and `test_env_keyed` into `tka_tests` (the scripts boot under the cached self node's key); and in
//!    the two watchers that tell the tracker
//!    `TkaAuthorityChanged` and `ControlTimeChanged`, call `test_acks::take()` once before the task
//!    is spawned and bump the matching counter after each successful `tell`.
//! 3. Append this branch's `control_runner::test_support::replay` (as a `#[cfg(test)]` module of
//!    that name, calling the base's `replay_netmap_cache`) to `<dir>/ts_runtime/src/control_runner.rs`.
//! 4. Copy `testdata/differential_base_driver.rs.txt` to
//!    `<dir>/ts_runtime/src/peer_tracker/differential_tests.rs` and this branch's
//!    `differential_script.rs` beside it.
//! 5. In `<dir>`: `TRANSCRIPT_OUT=<file> cargo +1.95.0 test -p geiserx_ts_runtime --lib -- --ignored
//!    record_the_base_transcripts`. The test writes the header line and every script's transcript to
//!    `<file>`; the checked-in fixture is that file. The branch's own recorder is the same command
//!    with `record_the_branch_transcripts` on this tree.

#[path = "differential_script.rs"]
mod script;

mod host_tests;

use std::{collections::BTreeMap, sync::Arc};

use ts_control::{FoldedMap, NetmapCacheAck, SessionOpen};

use self::script::{Driver, Harness, run, scripts};
use super::Reset;
use crate::control_runner::{map_messages, test_support};

/// The branch's driver: what the runner publishes for a map, a replay and a logout.
struct Branch;

impl Driver for Branch {
    /// What `Message<Status>` publishes for an accepted map: the runner's own `map_messages`
    /// (the legacy projection and the `Install` built from it) and its own `publish_map` (the
    /// `StateUpdate`, then the `Install`, on the bus). The handler itself needs a live control
    /// client, so the `Status` message is not sent; everything it hands the bus is the runner's code.
    async fn map(
        h: &mut Harness,
        open: SessionOpen,
        folded: Arc<FoldedMap>,
        ack: Option<NetmapCacheAck>,
    ) {
        let (update, install) = map_messages(&mut h.projection, open, folded, ack, h.epoch);
        test_support::publish_map(&h.env, Arc::new(update), install).await;
    }

    async fn replay(h: &mut Harness) {
        test_support::replay(&h.cache_dir, &h.env, &h.tracker).await;
    }

    /// `ControlRunner::enter_epoch`, as far as the tracker sees it: the epoch moved first
    /// (`Backend::logout`), then `Reset` on the bus, then the control time and the projection are
    /// cleared. `enter_epoch` itself needs a whole runner, so this repeats its three steps.
    async fn logout(h: &mut Harness) {
        h.epoch = h.epoch.next();
        h.epoch_tx.send_replace(h.epoch);
        h.env
            .publish(Reset {
                epoch: h.epoch,
                blocked: false,
            })
            .await
            .expect("the bus is alive");
        h.write_time(None).await;
        h.projection.reset();
    }
}

/// Every script's transcript on the branch, in order, as the fixture lays them out. Each script
/// runs on a runtime of its own.
fn branch_transcripts() -> BTreeMap<&'static str, String> {
    scripts()
        .into_iter()
        .map(|s| (s.name, run::<Branch>(s.name)))
        .collect()
}

/// Writes the branch's transcripts to `$TRANSCRIPT_OUT`, to compare against the base's by hand.
#[tokio::test]
#[ignore = "a recorder, run by hand"]
async fn record_the_branch_transcripts() {
    let path = std::env::var("TRANSCRIPT_OUT").expect("TRANSCRIPT_OUT");
    let all = branch_transcripts();
    let header = "# The branch's transcripts, recorded by: TRANSCRIPT_OUT=<file> cargo +1.95.0 test -p \
                  geiserx_ts_runtime --lib -- --ignored record_the_branch_transcripts\n";
    std::fs::write(
        path,
        header.to_string() + &all.values().cloned().collect::<String>(),
    )
    .expect("write");
}

/// One allowance of `testdata/differential_allowances.txt`: a step of a tagged script whose observations the
/// row changes, with the complete ordered event lines of the base (`old`) and of the branch (`new`).
struct Allowance {
    script: String,
    step: usize,
    label: String,
    tag: String,
    reason: String,
    old: Vec<String>,
    new: Vec<String>,
}

fn allowances() -> Vec<Allowance> {
    let mut out: Vec<Allowance> = Vec::new();
    for line in include_str!("testdata/differential_allowances.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some(head) = line.strip_prefix("@@ ") {
            let f = head.splitn(5, " | ").collect::<Vec<_>>();
            out.push(Allowance {
                script: f[0].into(),
                step: f[1].parse().expect("a step number"),
                label: f[2].into(),
                tag: f[3].into(),
                reason: f[4].into(),
                old: vec![],
                new: vec![],
            });
        } else if let Some(l) = line.strip_prefix("< ") {
            out.last_mut().expect("a header").old.push(l.into());
        } else if let Some(l) = line.strip_prefix("> ") {
            out.last_mut().expect("a header").new.push(l.into());
        }
    }
    // One allowance per script step: the comparator takes the first it finds, so a second entry
    // for the same key would sit in the fixture unchecked.
    let mut keys = std::collections::BTreeSet::new();
    for c in &out {
        assert!(
            keys.insert((c.script.clone(), c.step)),
            "two allowances for step {} of {}",
            c.step,
            c.script
        );
    }
    out
}

/// The base's transcripts by script, from the fixture. The base also parked a status query before
/// the first map; a status is answered at once now, so those lines are left out.
fn base_transcripts() -> BTreeMap<String, String> {
    let mut out = BTreeMap::<String, String>::new();
    let mut name = None::<String>;
    for line in include_str!("testdata/differential_base.txt").lines() {
        if let Some(n) = line.strip_prefix("## ") {
            name = Some(n.to_string());
        }
        if let Some(n) = &name
            && !line.starts_with("query status: ")
        {
            let t = out.entry(n.clone()).or_default();
            t.push_str(line);
            t.push('\n');
        }
    }
    out
}

/// One script's transcript as `(label, lines)` per step.
fn steps(transcript: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in transcript.lines().skip(1) {
        if let Some(label) = line.strip_prefix("### ") {
            out.push((label.to_string(), Vec::new()));
        } else if let Some((_, lines)) = out.last_mut() {
            lines.push(line.to_string());
        }
    }
    out
}

/// The same scripts the pre-cutover tracker ran (the fixture) give the same observations through
/// `Install` / `Reset`, except where a tagged behaviour change applies, and each such difference is
/// the one `testdata/differential_allowances.txt` lists, step by step: every `PeerState` (upserts, deletions, rows), the peer watch, the
/// netmap cache, the parked queries and the installed rows with their `PeerId` continuity.
#[tokio::test]
async fn the_branch_matches_the_base_transcripts_except_the_allowances() {
    let base = base_transcripts();
    let branch = branch_transcripts();
    assert_eq!(
        base.keys().map(String::as_str).collect::<Vec<_>>(),
        branch.keys().copied().collect::<Vec<_>>(),
        "the fixture holds exactly the scripts"
    );

    let allowed = allowances();
    let mut rows_seen = std::collections::BTreeSet::new();
    for script in scripts() {
        let (old_steps, new_steps) = (steps(&base[script.name]), steps(&branch[script.name]));
        assert_eq!(old_steps.len(), new_steps.len(), "{}", script.name);
        let mine = allowed
            .iter()
            .filter(|c| c.script == script.name)
            .collect::<Vec<_>>();
        // A script without a tag has no allowance; a tagged one has only its own tag's.
        assert!(
            mine.iter()
                .all(|c| Some(c.tag.as_str()) == script.allowance),
            "{}: allowances of another row",
            script.name
        );
        assert_eq!(
            mine.is_empty(),
            script.allowance.is_none(),
            "{}: exactly the tagged scripts have allowances",
            script.name
        );
        for (i, ((label, before), (label2, after))) in old_steps.iter().zip(&new_steps).enumerate()
        {
            assert_eq!(label, label2, "{} step {i}", script.name);
            match mine.iter().find(|c| c.step == i) {
                // The step the row changes: the complete ordered events of each side, as written.
                Some(c) => {
                    assert_eq!(&c.label, label, "{} step {i}", script.name);
                    assert_ne!(c.old, c.new, "{} step {i}: not a difference", script.name);
                    assert_eq!(
                        before, &c.old,
                        "{} step {i} {label:?}: the base's events ({}: {})",
                        script.name, c.tag, c.reason
                    );
                    assert_eq!(
                        after, &c.new,
                        "{} step {i} {label:?}: the branch's events ({}: {})",
                        script.name, c.tag, c.reason
                    );
                }
                // Every other step: the same events, in the same order, the same number of times.
                None => assert_eq!(
                    before, after,
                    "{} step {i} {label:?}: no allowance covers a difference",
                    script.name
                ),
            }
        }
        for c in &mine {
            assert!(c.step < old_steps.len(), "{}: step {}", script.name, c.step);
            rows_seen.insert(c.tag.clone());
        }
    }
    assert_eq!(
        rows_seen.into_iter().collect::<Vec<_>>(),
        ["backward-step", "logout", "tick-under-lock"],
        "each tag has a script with an allowance"
    );
    for c in &allowed {
        assert!(
            scripts().iter().any(|s| s.name == c.script),
            "an allowance for a script that does not exist: {}",
            c.script
        );
    }
}

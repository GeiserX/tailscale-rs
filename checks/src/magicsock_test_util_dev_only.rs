//! The magicsock `test-util` feature stays out of every build but tests.
//!
//! WHY: `ts_magicsock`'s `test-util` feature compiles `MagicSock::confirm_direct_path_for_test`
//! and `confirm_relay_path_for_test`. They mark a path trusted with no ping or pong, so the next
//! WireGuard send goes to an address nobody confirmed. Other crates' tests need them to read the
//! real path state. In any other build they would let a caller steer traffic, so only a
//! dev-dependency may enable the feature, and it must not be on by default.

use crate::{Args, BoxResult, portmapper_lan_only::dev_only_feature_problems};

/// The magicsock's package name.
const MAGICSOCK: &str = "geiserx_ts_magicsock";
/// The name the workspace depends on it under.
const ALIAS: &str = "ts_magicsock";
/// The feature only dev-dependencies may enable.
const FEATURE: &str = "test-util";

pub fn run(_args: &Args) -> BoxResult<()> {
    let metadata = crate::portmapper_lan_only::cargo_metadata()?;
    let problems = problems(&metadata);
    if problems.is_empty() {
        return Ok(());
    }
    eprintln!("the magicsock test-util feature can reach a non-test build:");
    for p in &problems {
        eprintln!("  {p}");
    }
    eprintln!("Only a dev-dependency may enable {MAGICSOCK}/{FEATURE}. STOP.");
    Err("magicsock test-util feature enabled outside dev-dependencies".into())
}

fn problems(metadata: &serde_json::Value) -> Vec<String> {
    dev_only_feature_problems(metadata, MAGICSOCK, ALIAS, FEATURE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(kind: Option<&str>, features: &[&str], own: &str) -> serde_json::Value {
        serde_json::json!({
            "workspace_members": ["ms-id", "rt-id"],
            "packages": [
                {"id": "ms-id", "name": MAGICSOCK, "features": {"test-util": []}, "dependencies": []},
                {
                    "id": "rt-id", "name": "geiserx_ts_runtime",
                    "features": {"x": [own]},
                    "dependencies": [{"name": MAGICSOCK, "rename": ALIAS, "kind": kind, "features": features}]
                },
            ],
        })
    }

    #[test]
    fn only_a_dev_dependency_may_enable_it() {
        assert!(problems(&metadata(None, &[], "")).is_empty());
        assert!(problems(&metadata(Some("dev"), &["test-util"], "")).is_empty());
        assert_eq!(problems(&metadata(None, &["test-util"], "")).len(), 1);
        assert_eq!(
            problems(&metadata(Some("build"), &["test-util"], "")).len(),
            1
        );
        assert_eq!(
            problems(&metadata(None, &[], "ts_magicsock/test-util")).len(),
            1
        );
        let mut d = metadata(None, &[], "");
        d["packages"][0]["features"]["default"] = serde_json::json!(["test-util"]);
        assert_eq!(problems(&d).len(), 1);
    }
}

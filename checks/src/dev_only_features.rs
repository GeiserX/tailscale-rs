//! Leak firewall: features that exist only for tests and benches stay out of normal builds.
//!
//! WHY: some crates expose test or bench plumbing behind an off-by-default feature, so that other
//! crates' tests, or the crate's own benches through a dev-dependency on itself, can reach it. The
//! plumbing is not API and must never reach a build that ships. Cargo cannot say "only a
//! dev-dependency may enable this feature", so this check does, from `cargo metadata`. A feature in
//! [`DEV_ONLY`] fails the check if:
//!
//! - its own crate's default features, or any other feature of that crate, enable it;
//! - a workspace crate enables it on a normal or build dependency (a dev-dependency may);
//! - a feature of a workspace crate enables it (`dep/feature` or `dep?/feature`).

use std::collections::BTreeSet;

use crate::{Args, BoxResult};

/// `(package, feature)` pairs only dev-dependencies may enable.
const DEV_ONLY: &[(&str, &str)] = &[
    // The fake NAT-PMP/PCP router and `TestCap`, for other crates' port-mapper tests.
    ("geiserx_ts_portmapper", "test-harness"),
    // The hidden `bench_hooks` module, for `ts_runtime/benches/map_frame.rs`.
    ("geiserx_ts_runtime", "bench-hooks"),
    // `MagicSock::confirm_direct_path_for_test` and `confirm_relay_path_for_test`, which mark a
    // path trusted with no ping or pong. In a normal build they would let a caller steer traffic
    // to an address nobody confirmed.
    ("geiserx_ts_magicsock", "test-util"),
    // `AsyncControlClient::unstarted_for_test`, a control client with no control behind it, for
    // `ts_runtime`'s control-runner tests.
    ("geiserx_ts_control", "test-util"),
    // `ts_netns::test_hooks`, a process-wide bypass-recording hook for unit tests in downstream
    // crates to verify every underlay socket passes through `apply_underlay_bypass`.
    ("geiserx_ts_netns", "test-util"),
];

pub fn run(_args: &Args) -> BoxResult<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
            "--no-deps",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let metadata: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let problems = problems(&metadata, DEV_ONLY);
    if problems.is_empty() {
        return Ok(());
    }
    eprintln!("a test- or bench-only feature can reach a normal build:");
    for p in &problems {
        eprintln!("  {p}");
    }
    eprintln!("Only a dev-dependency may enable these features. STOP.");
    Err("dev-only feature enabled outside a dev-dependency".into())
}

fn problems(metadata: &serde_json::Value, dev_only: &[(&str, &str)]) -> Vec<String> {
    let mut problems = Vec::new();
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m.as_str())
        .collect();
    for p in metadata["packages"].as_array().into_iter().flatten() {
        let Some(id) = p["id"].as_str() else { continue };
        if !members.contains(id) {
            continue;
        }
        let name = p["name"].as_str().unwrap_or_default();
        for &(pkg, gated) in dev_only {
            problems.extend(package_problems(p, name, pkg, gated));
        }
    }
    problems
}

/// What `p` (named `name`) does wrong with `pkg`'s feature `gated`.
fn package_problems(p: &serde_json::Value, name: &str, pkg: &str, gated: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let features = p["features"].as_object();
    if name == pkg {
        for (feature, enables) in features.into_iter().flatten() {
            let hit = enables
                .as_array()
                .into_iter()
                .flatten()
                .any(|e| e.as_str() == Some(gated));
            if hit && feature != gated {
                problems.push(format!("{pkg}'s feature `{feature}` enables {gated}"));
            }
        }
        return problems;
    }
    // The names a feature of `p` may use for `pkg`: its package name and any rename. A workspace
    // dependency such as `ts_runtime.workspace = true` is a rename (`package = "geiserx_..."`).
    let mut aliases = vec![pkg.to_owned()];
    for d in p["dependencies"].as_array().into_iter().flatten() {
        if d["name"].as_str() != Some(pkg) {
            continue;
        }
        if let Some(r) = d["rename"].as_str() {
            aliases.push(r.to_owned());
        }
        let dev = d["kind"].as_str() == Some("dev");
        let enabled = d["features"]
            .as_array()
            .is_some_and(|fs| fs.iter().any(|f| f.as_str() == Some(gated)));
        if enabled && !dev {
            problems.push(format!(
                "{name} enables {pkg}/{gated} on a non-dev dependency"
            ));
        }
    }
    for (feature, enables) in features.into_iter().flatten() {
        for e in enables
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e.as_str())
        {
            let hit = aliases
                .iter()
                .any(|a| e == format!("{a}/{gated}") || e == format!("{a}?/{gated}"));
            if hit {
                problems.push(format!(
                    "{name}'s feature `{feature}` enables {pkg}/{gated}"
                ));
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    const PM: &str = "geiserx_ts_portmapper";
    const RT: &str = "geiserx_ts_runtime";

    /// A workspace of the port mapper, the runtime (which depends on the port mapper and, as a
    /// dev-dependency, on itself with `bench-hooks`) and the facade (which depends on the runtime).
    fn metadata() -> serde_json::Value {
        serde_json::json!({
            "packages": [
                {"id": "pm-id", "name": PM, "features": {"test-harness": []}, "dependencies": []},
                {
                    "id": "rt-id", "name": RT,
                    "features": {"default": ["portmapper"], "portmapper": ["dep:ts_portmapper"], "bench-hooks": []},
                    "dependencies": [
                        {"name": PM, "rename": "ts_portmapper", "kind": null, "features": []},
                        {"name": PM, "rename": "ts_portmapper", "kind": "dev", "features": ["test-harness"]},
                        {"name": RT, "kind": "dev", "features": ["bench-hooks"]}
                    ]
                },
                {
                    "id": "facade-id", "name": "geiserx_tailscale",
                    "features": {"portmapper": ["ts_runtime/portmapper"]},
                    "dependencies": [{"name": RT, "rename": "ts_runtime", "kind": null, "features": []}]
                },
            ],
            "workspace_members": ["pm-id", "rt-id", "facade-id"],
        })
    }

    #[test]
    fn dev_dependencies_may_enable_them() {
        assert_eq!(problems(&metadata(), DEV_ONLY), Vec::<String>::new());
    }

    #[test]
    fn a_normal_dependency_may_not() {
        for (pkg, dep, feature) in [(1, 0, "test-harness"), (2, 0, "bench-hooks")] {
            let mut m = metadata();
            m["packages"][pkg]["dependencies"][dep]["features"] = serde_json::json!([feature]);
            assert_eq!(problems(&m, DEV_ONLY).len(), 1, "{feature}");
            m["packages"][pkg]["dependencies"][dep]["kind"] = serde_json::json!("build");
            assert_eq!(problems(&m, DEV_ONLY).len(), 1, "{feature} (build)");
        }
    }

    #[test]
    fn a_feature_may_not() {
        for (pkg, enables) in [
            (1, "ts_portmapper/test-harness"),
            (1, "ts_portmapper?/test-harness"),
            (2, "ts_runtime/bench-hooks"),
            (2, "ts_runtime?/bench-hooks"),
            (2, "geiserx_ts_runtime/bench-hooks"),
        ] {
            let mut m = metadata();
            m["packages"][pkg]["features"]["x"] = serde_json::json!([enables]);
            assert_eq!(problems(&m, DEV_ONLY).len(), 1, "{enables}");
        }
    }

    #[test]
    fn a_feature_may_not_through_a_rename() {
        let mut m = metadata();
        m["packages"][2]["dependencies"][0]["rename"] = serde_json::json!("rt");
        m["packages"][2]["features"]["x"] = serde_json::json!(["rt/bench-hooks"]);
        assert_eq!(problems(&m, DEV_ONLY).len(), 1);
    }

    /// The magicsock's `test-util`: a dev-dependency may enable it; a normal or build dependency,
    /// a feature of another crate, and any feature of the magicsock itself may not. A magicsock
    /// feature that turns it on through another (`default` -> `seed` -> `test-util`) is caught at
    /// the link that names it.
    #[test]
    fn the_magicsock_test_util_is_dev_only() {
        const MS: &str = "geiserx_ts_magicsock";
        let base = || {
            let mut m = metadata();
            m["packages"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!(
                    {"id": "ms-id", "name": MS, "features": {"test-util": []}, "dependencies": []}
                ));
            m["workspace_members"]
                .as_array_mut()
                .unwrap()
                .push("ms-id".into());
            m["packages"][1]["dependencies"].as_array_mut().unwrap().extend([
                serde_json::json!({"name": MS, "rename": "ts_magicsock", "kind": null, "features": []}),
                serde_json::json!({"name": MS, "rename": "ts_magicsock", "kind": "dev", "features": ["test-util"]}),
            ]);
            m
        };
        assert_eq!(problems(&base(), DEV_ONLY), Vec::<String>::new());
        for kind in [serde_json::Value::Null, "build".into()] {
            let mut m = base();
            m["packages"][1]["dependencies"][3]["features"] = serde_json::json!(["test-util"]);
            m["packages"][1]["dependencies"][3]["kind"] = kind;
            assert_eq!(problems(&m, DEV_ONLY).len(), 1);
        }
        for enables in ["ts_magicsock/test-util", "ts_magicsock?/test-util"] {
            let mut m = base();
            m["packages"][1]["features"]["x"] = serde_json::json!([enables]);
            assert_eq!(problems(&m, DEV_ONLY).len(), 1, "{enables}");
        }
        let mut m = base();
        m["packages"][3]["features"] = serde_json::json!(
            {"test-util": [], "seed": ["test-util"], "default": ["seed"]}
        );
        assert_eq!(
            problems(&m, DEV_ONLY),
            vec![format!("{MS}'s feature `seed` enables test-util")]
        );
    }

    #[test]
    fn its_own_crate_may_not_turn_it_on() {
        for (pkg, feature, gated) in [
            (0, "default", "test-harness"),
            (1, "default", "bench-hooks"),
            (1, "portmapper", "bench-hooks"),
        ] {
            let mut m = metadata();
            m["packages"][pkg]["features"][feature] = serde_json::json!([gated]);
            assert_eq!(problems(&m, DEV_ONLY).len(), 1, "{feature} -> {gated}");
        }
    }
}

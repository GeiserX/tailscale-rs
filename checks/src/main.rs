//! Collection of repo-specific CI checks.

use std::{path::PathBuf, process::Command, str::FromStr};

use clap::Parser;

mod funnel_fail_closed;
mod ipv4_only_forwarder;
mod ipv4_only_host_net;
mod lints_enabled;
mod magicsock_test_util_dev_only;
mod no_std_deps;
mod no_std_honest;
mod parity_audit;
mod porting_ledger;
mod portmapper_lan_only;
mod portmapper_test_isolation;
mod restock_beads;
mod ssh_isolation;

/// Run CI checks on all crates.
#[derive(clap::Parser)]
pub struct Args {
    /// Set the directory to treat as the repo root.
    ///
    /// If omitted, shells out to `git rev-parse --show-toplevel` from the cwd.
    #[clap(long, short)]
    root: Option<PathBuf>,
}

/// Alias for a check function, which performs some check on the repo and may return an
/// error.
pub type CheckFn = fn(&Args) -> BoxResult<()>;

/// The set of check fns to run.
pub const CHECK_FNS: &[(&str, CheckFn)] = &[
    ("lints_enabled", lints_enabled::run),
    ("no_std_honest", no_std_honest::run),
    ("ipv4_only_forwarder", ipv4_only_forwarder::run),
    ("ipv4_only_host_net", ipv4_only_host_net::run),
    ("no_std_deps", no_std_deps::run),
    ("funnel_fail_closed", funnel_fail_closed::run),
    ("ssh_isolation", ssh_isolation::run),
    ("portmapper_lan_only", portmapper_lan_only::run),
    ("portmapper_test_isolation", portmapper_test_isolation::run),
    (
        "magicsock_test_util_dev_only",
        magicsock_test_util_dev_only::run,
    ),
    ("porting_ledger", porting_ledger::run),
    ("parity_audit", parity_audit::run),
    ("restock_beads", restock_beads::run),
];

/// Convenience alias for `Result` with a boxed `std::error::Error`.
pub type BoxResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Return the path to the root of the repo by shelling out to `git rev-parse`.
pub fn repo_root() -> BoxResult<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()?;

    let s = core::str::from_utf8(&output.stdout)?.trim();
    let path = PathBuf::from_str(s)?;

    Ok(path)
}

fn main() {
    let args = Args::parse();

    let root = args
        .root
        .clone()
        .ok_or("no root")
        .or_else(|_| repo_root())
        .unwrap();

    std::env::set_current_dir(&root).unwrap();

    let mut failed = false;

    for (name, f) in CHECK_FNS {
        if let Err(e) = f(&args) {
            failed = true;
            eprintln!("check {name}: {e}");
        }
    }

    if failed {
        std::process::exit(1);
    }
}

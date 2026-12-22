//! macOS implementation of [`HostNet`].
//!
//! Shells out to the system `route(8)` and `scutil(8)` binaries, mirroring Go
//! `tailscaled`'s `router_darwin`. No new crate dependencies: pure `std`.
//!
//! Route programming uses the `-interface` form (point-to-point on the TUN).
//! DNS follows Go v1.106.0 `net/dns/manager_darwin.go`: split DNS is one file per match domain
//! in `/etc/resolver` (see `resolver(5)`), and a primary resolver is a
//! `State:/Network/Service/tailscale-rs/DNS` dictionary set with `scutil`. All argv/script
//! construction is factored into pure free functions ([`route_add_argv`], [`route_del_argv`],
//! [`scutil_set_script`], [`scutil_teardown_script`]), and the resolver directory and the
//! `scutil` runner are parameters, so tests need no root and touch no system state.

use core::net::Ipv4Addr;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use ipnet::IpNet;

use crate::{
    HostDns, HostNet, HostNetError, HostRoutes, linux::InstalledRoutes, primary_and_domains,
    valid_dns_name,
};

/// `route(8)` binary path. On macOS `route(8)` lives in `/sbin` (NOT `/usr/sbin`, which is the
/// Linux/iproute2 location and does not exist here) — a wrong path makes `Command::new` fail with
/// ENOENT ("No such file or directory (os error 2)"), which `TunActor` treats as fatal and
/// fail-closes the interface. `scutil(8)` below genuinely is in `/usr/sbin`.
const ROUTE_BIN: &str = "/sbin/route";
/// `scutil(8)` binary path.
const SCUTIL_BIN: &str = "/usr/sbin/scutil";
/// SCDynamicStore DNS key owned by this fork.
const DNS_KEY: &str = "State:/Network/Service/tailscale-rs/DNS";
/// Where macOS reads one resolver configuration per domain (`resolver(5)`).
#[cfg(target_os = "macos")]
const RESOLVER_DIR: &str = "/etc/resolver";
/// First line of every resolver file this crate writes. A file without it belongs to someone else
/// (an administrator, or Go's tailscaled with its `# Added by tailscaled`) and is never changed.
const RESOLVER_FILE_HEADER: &str = "# Added by tailscale-rs\n";
/// Made-up domain whose file only carries the search domains (Go `manager_darwin.go:91-107`).
const SEARCH_FILE: &str = "search.tailscale";
/// Written first, then renamed onto the real name. The leading dot keeps it apart from every
/// name [`valid_dns_name`] accepts.
const TEMP_FILE: &str = ".tailscale-rs.tmp";

/// macOS host-networking implementation.
///
/// Routes are tracked, so [`HostNet::teardown`] (and rollback-on-partial-failure) reverses exactly
/// what was installed. DNS state is recognised on the host itself, by [`DNS_KEY`] and
/// [`RESOLVER_FILE_HEADER`], so what a crashed process left behind is removed too.
pub(crate) struct MacOsHostNet {
    /// Route prefixes currently installed in the host FIB by this instance.
    installed_routes: InstalledRoutes,
    /// [`RESOLVER_DIR`], except in tests.
    resolver_dir: PathBuf,
}

/// What is at a path in the resolver directory.
enum ResolverFile {
    Absent,
    /// A regular file that starts with [`RESOLVER_FILE_HEADER`].
    Ours(Vec<u8>),
    /// Anything else, symlinks included.
    Foreign,
}

impl ResolverFile {
    fn at(path: &Path) -> io::Result<Self> {
        let read = || -> io::Result<Self> {
            // Does not follow a symlink.
            if !fs::symlink_metadata(path)?.is_file() {
                return Ok(Self::Foreign);
            }
            let contents = fs::read(path)?;
            Ok(if contents.starts_with(RESOLVER_FILE_HEADER.as_bytes()) {
                Self::Ours(contents)
            } else {
                Self::Foreign
            })
        };
        match read() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::Absent),
            other => other,
        }
    }
}

impl MacOsHostNet {
    /// Construct an instance that has installed nothing yet. Touches no system state.
    #[cfg(target_os = "macos")]
    pub(crate) fn new() -> Self {
        Self::with_resolver_dir(RESOLVER_DIR.into())
    }

    fn with_resolver_dir(resolver_dir: PathBuf) -> Self {
        Self {
            installed_routes: InstalledRoutes::default(),
            resolver_dir,
        }
    }

    /// Remove the primary resolver and every resolver file of ours, also those of an earlier
    /// process.
    #[cfg(target_os = "macos")]
    pub(crate) fn clean_up_dns(&self) -> Result<(), HostNetError> {
        self.remove_dns(&mut run_scutil)
    }

    /// Go `manager_darwin.go:60-122`. Only an explicit root entry installs a primary resolver.
    /// Everything else is written as files that each cover one domain, so split DNS can never
    /// become a resolver for every name.
    ///
    /// The domains come from the untrusted control server and end up in file names, resolver files
    /// and a newline-delimited `scutil` script. All of them are checked ([`valid_dns_name`]) before
    /// anything is changed. A later failure removes all our DNS settings.
    fn apply_dns_with(
        &self,
        dns: &HostDns,
        mut run: impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        if dns.is_withdrawal() {
            return self.remove_dns(&mut run);
        }
        let (primary, match_domains) = primary_and_domains(&dns.match_domains);
        for d in match_domains.iter().chain(&dns.search_domains) {
            if !valid_dns_name(d) {
                return Err(HostNetError::Dns(format!("invalid DNS domain: {d:?}")));
            }
        }
        let result = if primary {
            run(&scutil_set_script(&dns.nameservers, &dns.search_domains))
                .and_then(|out| check_scutil(out, false))
                .and_then(|()| self.remove_resolver_files(|_| false))
        } else {
            remove_primary(&mut run).and_then(|()| self.write_resolver_files(dns, &match_domains))
        };
        if result.is_err()
            && let Err(e) = self.remove_dns(&mut run)
        {
            tracing::warn!(error = %e, "could not remove the DNS settings of a failed apply");
        }
        result
    }

    /// Remove all our DNS settings. A failure to remove one kind does not keep the other.
    fn remove_dns(
        &self,
        run: &mut impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        let primary = remove_primary(run);
        let files = self.remove_resolver_files(|_| false);
        primary.and(files)
    }

    /// Write one file per match domain, plus one for the search domains, and remove our files for
    /// other domains (Go `manager_darwin.go:71-122`). Names are lowercased: the file system
    /// ignores case, so two spellings of a domain are one file.
    fn write_resolver_files(
        &self,
        dns: &HostDns,
        match_domains: &[String],
    ) -> Result<(), HostNetError> {
        let mut files = BTreeMap::new();
        if !dns.search_domains.is_empty() {
            files.insert(
                SEARCH_FILE.to_owned(),
                format!(
                    "{RESOLVER_FILE_HEADER}search {}\n",
                    dns.search_domains.join(" ")
                ),
            );
        }
        let mut resolver = RESOLVER_FILE_HEADER.to_owned();
        for ip in &dns.nameservers {
            resolver.push_str(&format!("nameserver {ip}\n"));
        }
        for domain in match_domains {
            files.insert(domain.to_ascii_lowercase(), resolver.clone());
        }

        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o755);
        dir.create(&self.resolver_dir)?;
        for (name, contents) in &files {
            self.write_resolver_file(name, contents)?;
        }
        self.remove_resolver_files(|name| files.contains_key(&name.to_ascii_lowercase()))
    }

    /// Put `contents` at `name` in one step: a new file is renamed into place, and neither the
    /// exclusive create nor the rename follows a symlink. Something at `name` that is not ours
    /// stays, and its domain keeps the resolver the administrator gave it (Go overwrites it).
    fn write_resolver_file(&self, name: &str, contents: &str) -> Result<(), HostNetError> {
        let path = self.resolver_dir.join(name);
        match ResolverFile::at(&path)? {
            ResolverFile::Ours(current) if current == contents.as_bytes() => return Ok(()),
            ResolverFile::Ours(_) | ResolverFile::Absent => {}
            ResolverFile::Foreign => {
                tracing::warn!(path = %path.display(), "keeping a resolver file that is not ours");
                return Ok(());
            }
        }
        let temp = self.resolver_dir.join(TEMP_FILE);
        remove_if_present(&temp)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
        let written = options
            .open(&temp)
            .and_then(|mut file| file.write_all(contents.as_bytes()))
            .and_then(|()| fs::rename(&temp, &path));
        if written.is_err() {
            // Best effort: the rollback and the next write remove it too.
            drop(fs::remove_file(&temp));
        }
        Ok(written?)
    }

    /// Remove every resolver file of ours whose name `keep` does not accept
    /// (Go `manager_darwin.go:258-297`). One that cannot be removed does not keep the others; the
    /// first error is returned.
    fn remove_resolver_files(&self, keep: impl Fn(&str) -> bool) -> Result<(), HostNetError> {
        let entries = match fs::read_dir(&self.resolver_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            entries => entries?,
        };
        let remove = |entry: io::Result<fs::DirEntry>| {
            let entry = entry?;
            let (name, path) = (entry.file_name(), entry.path());
            let ours = name == TEMP_FILE
                || (!name.to_str().is_some_and(&keep)
                    && matches!(ResolverFile::at(&path)?, ResolverFile::Ours(_)));
            if ours {
                remove_if_present(&path)
            } else {
                Ok(())
            }
        };
        Ok(entries.map(remove).fold(Ok(()), io::Result::and)?)
    }
}

/// Delete the file (or symlink) at `path`; a missing one is fine.
fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Remove the primary resolver, if there is one (Go `manager_darwin.go:169-180`).
fn remove_primary(
    run: &mut impl FnMut(&str) -> Result<Output, HostNetError>,
) -> Result<(), HostNetError> {
    run(&scutil_teardown_script()).and_then(|out| check_scutil(out, true))
}

/// Family flag for macOS `route(8)` (Go v1.106.0 `wgengine/router/osrouter/router_userspace_bsd.go:96-101`).
fn inet_flag(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => "-inet",
        IpNet::V6(_) => "-inet6",
    }
}

/// Build the argv for adding `net` as a point-to-point route via `if_name`.
pub(crate) fn route_add_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "add".to_owned(),
        inet_flag(net).to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the argv for deleting the `net` point-to-point route via `if_name`.
pub(crate) fn route_del_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "delete".to_owned(),
        inet_flag(net).to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the `scutil` script that installs the primary resolver, with its search domains
/// (Go `manager_darwin.go:130-167`).
///
/// `search_domains` must have passed [`valid_dns_name`]: one with a newline could otherwise add
/// a `scutil` verb of its own.
fn scutil_set_script(nameservers: &[Ipv4Addr], search_domains: &[String]) -> String {
    let servers = nameservers
        .iter()
        .map(Ipv4Addr::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let mut script = format!(
        "open\n\
         d.init\n\
         d.add SearchOrder # 100000\n\
         d.add ServerAddresses * {servers}\n"
    );
    // An empty SupplementalMatchDomains entry makes this a default resolver.
    script.push_str("d.add SupplementalMatchDomains * \"\"\n");
    if !search_domains.is_empty() {
        script.push_str(&format!(
            "d.add SearchDomains * {}\n",
            search_domains.join(" ")
        ));
    }
    script.push_str(&format!("set {DNS_KEY}\nquit\n"));
    script
}

/// Build the `scutil` script that removes the DNS dictionary on teardown.
pub(crate) fn scutil_teardown_script() -> String {
    format!("open\nremove {DNS_KEY}\nquit\n")
}

/// Run `route(8)` with `argv`; see [`check_route`].
fn run_route(argv: &[String], deleting: bool) -> Result<(), HostNetError> {
    let output = Command::new(ROUTE_BIN)
        .env("LC_ALL", "C")
        .args(argv)
        .output()?;
    check_route(
        argv,
        deleting,
        output.status.success(),
        &String::from_utf8_lossy(&output.stderr),
    )
}

/// Decide whether a `route(8)` call did what it asked.
///
/// `route` exits 0 even when the routing socket refuses the change. It only prints
/// `route: writing to routing socket: <error>` to stderr (macOS 26.6: a duplicate `add` prints
/// `File exists`, a `delete` of a missing route prints `not in table`, both with exit 0). Go
/// reads only the exit status (`wgengine/router/osrouter/router_userspace_bsd.go:177-195`), so
/// a refused add is recorded as installed, and the later `delete -interface utunN` removes the
/// route that was there first, on whatever interface owns it. A `delete` that finds nothing
/// already has the outcome it wanted.
fn check_route(
    argv: &[String],
    deleting: bool,
    success: bool,
    stderr: &str,
) -> Result<(), HostNetError> {
    let refused = stderr.contains("writing to routing socket");
    if success && (!refused || (deleting && stderr.contains("not in table"))) {
        return Ok(());
    }
    let detail = stderr.trim();
    let detail = if detail.is_empty() {
        "non-zero exit status"
    } else {
        detail
    };
    Err(HostNetError::Route(format!(
        "{ROUTE_BIN} {} failed: {detail}",
        argv.join(" "),
    )))
}

/// Feed `script` to `scutil` and capture diagnostics on both output streams.
fn run_scutil(script: &str) -> Result<Output, HostNetError> {
    let mut child = Command::new(SCUTIL_BIN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child
        .stdin
        .take()
        .ok_or_else(|| HostNetError::Dns("scutil stdin unavailable".to_owned()))?
        .write_all(script.as_bytes());
    let output = child.wait_with_output()?;
    write?;
    Ok(output)
}

// scutil can report a failed verb on stdout with a successful exit.
// Go net/dns/manager_darwin.go:159-166,176-180,191-198.
fn check_scutil(output: Output, remove: bool) -> Result<(), HostNetError> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = format!("{stdout}\n{stderr}");
    let message = message.trim();
    if output.status.success() && (message.is_empty() || (remove && message == "No such key")) {
        Ok(())
    } else {
        Err(HostNetError::Dns(format!(
            "{SCUTIL_BIN} exited with {}: {message}",
            output.status
        )))
    }
}

impl HostNet for MacOsHostNet {
    fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
        self.installed_routes.apply(
            routes,
            true,
            |iface, net| run_route(&route_add_argv(iface, net), false),
            |iface, net| run_route(&route_del_argv(iface, net), true),
        )
    }

    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
        self.apply_dns_with(dns, run_scutil)
    }

    fn teardown(&mut self) {
        self.installed_routes
            .teardown(|iface, net| run_route(&route_del_argv(iface, net), true));

        if let Err(e) = self.apply_dns(&HostDns::default()) {
            tracing::warn!(error = %e, "could not remove the host DNS settings");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `route` exits 0 when the routing socket refuses an add, so the error text decides.
    /// Output as printed by macOS 26.6.
    #[test]
    fn route_refusal_is_read_from_stderr() {
        let net: IpNet = "192.168.1.0/24".parse().unwrap();
        let add = route_add_argv("utun9", &net);
        let add_iface_named_delete = route_add_argv("delete", &net);
        let del = route_del_argv("utun9", &net);
        let exists = "route: writing to routing socket: File exists\n";
        let missing = "route: writing to routing socket: not in table\n";

        assert!(check_route(&add, false, true, "").is_ok());
        assert!(check_route(&add, false, true, exists).is_err());
        assert!(check_route(&add, false, false, "").is_err());
        assert!(check_route(&del, true, true, "").is_ok());
        assert!(check_route(&del, true, true, missing).is_ok());
        assert!(
            check_route(
                &del,
                true,
                true,
                "route: writing to routing socket: Operation not permitted\n"
            )
            .is_err()
        );
        assert!(check_route(&add, false, true, missing).is_err());
        assert!(check_route(&add_iface_named_delete, false, true, missing).is_err());
    }

    /// A resolver directory under the system's temporary directory, removed on drop.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!("ts-resolver-{}-{n}", std::process::id()));
            drop(fs::remove_dir_all(&root));
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn resolver_dir(&self) -> PathBuf {
            self.0.join("resolver")
        }

        fn host(&self) -> MacOsHostNet {
            MacOsHostNet::with_resolver_dir(self.resolver_dir())
        }

        /// Put a file in the resolver directory, as someone else or an earlier process.
        fn put(&self, name: &str, contents: &str) {
            fs::create_dir_all(self.resolver_dir()).unwrap();
            fs::write(self.resolver_dir().join(name), contents).unwrap();
        }

        /// Every file in the resolver directory with its contents.
        fn files(&self) -> BTreeMap<String, String> {
            let Ok(entries) = fs::read_dir(self.resolver_dir()) else {
                return BTreeMap::new();
            };
            entries
                .map(|entry| {
                    let entry = entry.unwrap();
                    let contents = fs::read_to_string(entry.path()).unwrap();
                    (entry.file_name().into_string().unwrap(), contents)
                })
                .collect()
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    const OURS: &str = "# Added by tailscale-rs\nnameserver 100.100.100.100\n";
    const ADMIN: &str = "# not ours\nnameserver 192.0.2.1\n";

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    fn dns(search_domains: &[&str], match_domains: &[&str]) -> HostDns {
        HostDns {
            if_name: "utun9".into(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            search_domains: owned(search_domains),
            match_domains: owned(match_domains),
        }
    }

    fn primary() -> HostDns {
        dns(&["corp.example"], &[crate::PRIMARY_RESOLVER_DOMAIN])
    }

    fn files(expected: &[(&str, &str)]) -> BTreeMap<String, String> {
        expected
            .iter()
            .map(|(name, contents)| ((*name).to_owned(), (*contents).to_owned()))
            .collect()
    }

    fn output(stdout: &str, stderr: &str) -> Output {
        Output {
            status: std::process::ExitStatus::default(),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    /// A `scutil` that has no key of ours and accepts everything.
    fn no_key(script: &str) -> Result<Output, HostNetError> {
        Ok(output(
            if script == scutil_teardown_script() {
                "No such key\n"
            } else {
                ""
            },
            "",
        ))
    }

    /// Apply `dns` and return the scripts `scutil` got.
    fn apply(host: &MacOsHostNet, dns: &HostDns) -> Vec<String> {
        let mut scripts = Vec::new();
        host.apply_dns_with(dns, |script| {
            scripts.push(script.to_owned());
            no_key(script)
        })
        .unwrap();
        scripts
    }

    // Go net/dns/manager_darwin_test.go TestSetDNS.
    #[test]
    fn split_dns_writes_one_file_per_match_domain_and_one_for_search() {
        let dir = TestDir::new();
        let host = dir.host();
        apply(&host, &dns(&[], &["example.com", "ts.net"]));
        assert_eq!(
            dir.files(),
            files(&[("example.com", OURS), ("ts.net", OURS)])
        );

        // The search domains only expand bare names. The domain that is gone loses its file.
        apply(&host, &dns(&["tail1.ts.net", "corp.example"], &["ts.net"]));
        assert_eq!(
            dir.files(),
            files(&[
                (
                    "search.tailscale",
                    "# Added by tailscale-rs\nsearch tail1.ts.net corp.example\n"
                ),
                ("ts.net", OURS),
            ])
        );
    }

    // scutil takes at most 99 values, so before the files a longer list lost the reverse zones.
    #[test]
    fn split_dns_keeps_every_reverse_zone_next_to_many_domains() {
        let dir = TestDir::new();
        let mut config = dns(&[], &[]);
        config.match_domains = (0..200).map(|n| format!("d{n}.example")).collect();
        config.match_domains.extend(crate::tailnet_reverse_zones());
        apply(&dir.host(), &config);
        let written: Vec<_> = dir.files().into_keys().collect();
        let mut want = config.match_domains;
        want.sort();
        assert_eq!(written, want);
    }

    // Split DNS never sets the scutil key, whatever its scope holds, so it cannot turn into a
    // resolver for every name.
    #[test]
    fn split_dns_never_installs_a_primary_resolver() {
        let mut zones = dns(&[], &[]);
        zones.match_domains = crate::tailnet_reverse_zones();
        for config in [zones, dns(&["corp.example"], &[]), dns(&[], &["ts.net"])] {
            let dir = TestDir::new();
            // It only removes a primary resolver (Go TestSetDNSSplitRemovesGlobal).
            assert_eq!(apply(&dir.host(), &config), [scutil_teardown_script()]);
        }
        // A search domain alone gets no nameserver at all.
        let dir = TestDir::new();
        apply(&dir.host(), &dns(&["corp.example"], &[]));
        assert_eq!(
            dir.files(),
            files(&[(
                "search.tailscale",
                "# Added by tailscale-rs\nsearch corp.example\n"
            )])
        );
    }

    // Go TestSetDNSGlobal.
    #[test]
    fn primary_dns_sets_the_key_and_removes_the_split_files() {
        let dir = TestDir::new();
        let host = dir.host();
        apply(&host, &dns(&["corp.example"], &["ts.net"]));
        dir.put("other.example", ADMIN);
        assert_eq!(
            apply(&host, &primary()),
            ["open\n\
              d.init\n\
              d.add SearchOrder # 100000\n\
              d.add ServerAddresses * 100.100.100.100\n\
              d.add SupplementalMatchDomains * \"\"\n\
              d.add SearchDomains * corp.example\n\
              set State:/Network/Service/tailscale-rs/DNS\n\
              quit\n"]
        );
        assert_eq!(dir.files(), files(&[("other.example", ADMIN)]));
    }

    // Shutdown, and the next start after a crash: a fresh instance removes what an earlier process
    // left, half-written file included, and nothing else (Go TestRemoveResolverFiles).
    #[test]
    fn withdrawal_removes_only_our_settings_even_from_another_process() {
        let mut no_nameservers = dns(&["corp.example"], &["ts.net"]);
        no_nameservers.nameservers.clear();
        for empty in [HostDns::default(), dns(&[], &[]), no_nameservers] {
            let dir = TestDir::new();
            let go = "# Added by tailscaled\nnameserver 100.100.100.100\n";
            dir.put("ts.net", OURS);
            dir.put("search.tailscale", OURS);
            dir.put(TEMP_FILE, "# Add");
            dir.put("admin.example", ADMIN);
            dir.put("go.example", go);
            dir.put("empty.example", "");
            assert_eq!(apply(&dir.host(), &empty), [scutil_teardown_script()]);
            assert_eq!(
                dir.files(),
                files(&[
                    ("admin.example", ADMIN),
                    ("empty.example", ""),
                    ("go.example", go)
                ])
            );
        }
    }

    #[test]
    fn withdrawal_does_not_need_the_resolver_directory() {
        let dir = TestDir::new();
        apply(&dir.host(), &HostDns::default());
        assert!(!dir.resolver_dir().exists());
    }

    #[test]
    fn a_domain_with_an_administrators_file_keeps_it() {
        let dir = TestDir::new();
        dir.put("corp.example", ADMIN);
        let host = dir.host();
        apply(&host, &dns(&[], &["corp.example", "ts.net"]));
        assert_eq!(
            dir.files(),
            files(&[("corp.example", ADMIN), ("ts.net", OURS)])
        );
    }

    #[test]
    fn a_changed_file_is_replaced_and_domain_case_does_not_matter() {
        let dir = TestDir::new();
        dir.put("ts.net", "# Added by tailscale-rs\nnameserver 192.0.2.7\n");
        apply(&dir.host(), &dns(&[], &["TS.net", "ts.NET"]));
        assert_eq!(dir.files(), files(&[("ts.net", OURS)]));
    }

    // Active Directory split DNS.
    #[test]
    fn a_domain_with_an_underscore_gets_its_file() {
        let dir = TestDir::new();
        apply(
            &dir.host(),
            &dns(&["_sites.corp.example"], &["_msdcs.corp.example"]),
        );
        assert_eq!(
            dir.files(),
            files(&[
                ("_msdcs.corp.example", OURS),
                (
                    "search.tailscale",
                    "# Added by tailscale-rs\nsearch _sites.corp.example\n"
                ),
            ])
        );
    }

    // With the bad domains dropped, the good ones are applied. When the only match domain goes, no
    // resolver is left: not a primary one, and no file with a nameserver.
    #[test]
    fn a_dropped_domain_leaves_the_others_and_no_wider_resolver() {
        let dir = TestDir::new();
        let host = dir.host();
        let mut some = dns(&[], &["corp.example", "../evil", "ts.net"]);
        assert_eq!(some.drop_invalid_domains(), ["../evil"]);
        assert_eq!(apply(&host, &some), [scutil_teardown_script()]);
        assert_eq!(
            dir.files(),
            files(&[("corp.example", OURS), ("ts.net", OURS)])
        );

        let search = "# Added by tailscale-rs\nsearch corp.example\n";
        for (search_domains, left) in [
            (&[][..], files(&[])),
            (&["corp.example"], files(&[("search.tailscale", search)])),
        ] {
            let mut only = dns(search_domains, &["../evil"]);
            assert_eq!(only.drop_invalid_domains(), ["../evil"]);
            assert_eq!(apply(&host, &only), [scutil_teardown_script()]);
            assert_eq!(dir.files(), left);
        }
    }

    // Control names the domains. Go TestSetDNS_PathTraversal.
    #[test]
    fn a_hostile_domain_changes_nothing_in_or_outside_the_directory() {
        for evil in [
            "../evil",
            "../../evil",
            "sub/../../evil",
            "/evil",
            "a/evil",
            "a\\evil",
            "a:evil",
            "..",
            ".evil",
            "evil.",
            "a..evil",
            "evil\0.example",
            "",
            TEMP_FILE,
            "x\nnameserver 192.0.2.66",
            "x\nd.add ServerAddresses * 192.0.2.66",
        ] {
            for config in [
                dns(&[], &["ts.net", evil]),
                dns(&[evil], &["ts.net"]),
                dns(&[evil], &[crate::PRIMARY_RESOLVER_DOMAIN]),
            ] {
                let dir = TestDir::new();
                dir.put("old.example", OURS);
                let result = dir
                    .host()
                    .apply_dns_with(&config, |script| panic!("{evil:?} ran scutil: {script}"));
                assert!(matches!(result, Err(HostNetError::Dns(_))), "{evil:?}");
                assert_eq!(dir.files(), files(&[("old.example", OURS)]), "{evil:?}");
                let around: Vec<_> = fs::read_dir(&dir.0)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                assert_eq!(around, ["resolver"], "{evil:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_neither_followed_nor_removed() {
        use std::os::unix::fs::symlink;
        let dir = TestDir::new();
        let target = dir.0.join("target");
        fs::write(&target, OURS).unwrap();
        fs::create_dir(dir.resolver_dir()).unwrap();
        // One in the way of a domain, one in the way of the temporary file, one that is stale.
        for name in ["corp.example", TEMP_FILE, "old.example"] {
            symlink(&target, dir.resolver_dir().join(name)).unwrap();
        }
        let mut config = dns(&[], &["corp.example", "ts.net"]);
        config.nameservers = vec![Ipv4Addr::new(192, 0, 2, 1)];
        let host = dir.host();
        apply(&host, &config);
        apply(&host, &HostDns::default());

        assert_eq!(fs::read_to_string(&target).unwrap(), OURS);
        let mut left: Vec<_> = fs::read_dir(dir.resolver_dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["corp.example", "old.example"]);
    }

    // The new contents arrive by rename: a reader that has the old file open keeps the old
    // contents and never sees a partial file.
    #[cfg(unix)]
    #[test]
    fn a_file_is_replaced_not_rewritten() {
        use std::{io::Read as _, os::unix::fs::PermissionsExt as _};
        let old = "# Added by tailscale-rs\nnameserver 192.0.2.7\n";
        let dir = TestDir::new();
        dir.put("ts.net", old);
        let path = dir.resolver_dir().join("ts.net");
        let mut reader = fs::File::open(&path).unwrap();
        apply(&dir.host(), &dns(&[], &["ts.net"]));
        let mut seen = String::new();
        reader.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, old);
        assert_eq!(dir.files(), files(&[("ts.net", OURS)]));
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o133, 0, "nobody but root may write it: {mode:o}");
    }

    // scutil can fail with exit 0 and still have set the key (Go manager_darwin.go:159-166). The
    // failed apply is rolled back.
    #[test]
    fn a_failed_primary_install_is_removed() {
        for (stdout, stderr) in [("No such key", ""), ("", "Access denied")] {
            let dir = TestDir::new();
            let host = dir.host();
            apply(&host, &dns(&[], &["ts.net"]));
            let mut scripts = Vec::new();
            let result = host.apply_dns_with(&primary(), |script| {
                scripts.push(script.to_owned());
                Ok(if scripts.len() == 1 {
                    output(stdout, stderr)
                } else {
                    output("", "")
                })
            });
            assert!(matches!(result, Err(HostNetError::Dns(_))));
            assert_eq!(scripts.len(), 2);
            assert_eq!(scripts[1], scutil_teardown_script());
            assert!(dir.files().is_empty());
        }
    }

    #[test]
    fn a_failed_split_install_is_removed() {
        let dir = TestDir::new();
        dir.put("a.example", OURS);
        // A directory in the way of the temporary file: the write fails.
        fs::create_dir(dir.resolver_dir().join(TEMP_FILE)).unwrap();
        let mut scripts = 0;
        let result = dir
            .host()
            .apply_dns_with(&dns(&[], &["a.example", "b.example"]), |script| {
                scripts += 1;
                no_key(script)
            });
        assert!(matches!(result, Err(HostNetError::Io(_))));
        assert_eq!(scripts, 2, "the rollback also removes the key");
        assert!(!dir.resolver_dir().join("a.example").exists());
        assert!(!dir.resolver_dir().join("b.example").exists());
    }

    // A failed removal is an error, so the caller retries it, and the files still go.
    #[test]
    fn a_failed_key_removal_is_reported_and_can_be_retried() {
        let dir = TestDir::new();
        dir.put("ts.net", OURS);
        let host = dir.host();
        let result = host.apply_dns_with(&HostDns::default(), |_| Ok(output("Access denied", "")));
        assert!(matches!(result, Err(HostNetError::Dns(_))));
        assert!(dir.files().is_empty());
        assert_eq!(
            apply(&host, &HostDns::default()),
            [scutil_teardown_script()]
        );
    }

    #[test]
    fn route_add_argv_exact() {
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_add_argv("utun9", &net),
            vec![
                "-n",
                "-q",
                "add",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "utun9"
            ]
        );
        let net6: IpNet = "::/1".parse().unwrap();
        assert_eq!(
            route_add_argv("utun9", &net6),
            vec!["-n", "-q", "add", "-inet6", "::/1", "-interface", "utun9"]
        );
    }

    #[test]
    fn route_del_argv_exact() {
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_del_argv("utun9", &net),
            vec![
                "-n",
                "-q",
                "delete",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "utun9"
            ]
        );
        let net6: IpNet = "8000::/1".parse().unwrap();
        assert_eq!(
            route_del_argv("utun9", &net6),
            vec![
                "-n",
                "-q",
                "delete",
                "-inet6",
                "8000::/1",
                "-interface",
                "utun9"
            ]
        );
    }

    #[test]
    fn route_argv_default_exit_route() {
        let net: IpNet = "0.0.0.0/0".parse().unwrap();
        let argv = route_add_argv("utun9", &net);
        assert_eq!(argv[3], "-inet");
        assert_eq!(argv[4], "0.0.0.0/0");

        let net6: IpNet = "::/0".parse().unwrap();
        let argv6 = route_add_argv("utun9", &net6);
        assert_eq!(argv6[3], "-inet6");
        assert_eq!(argv6[4], "::/0");
    }

    #[test]
    fn scutil_teardown_script_exact() {
        assert_eq!(
            scutil_teardown_script(),
            "open\nremove State:/Network/Service/tailscale-rs/DNS\nquit\n"
        );
    }
}

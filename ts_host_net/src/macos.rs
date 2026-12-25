//! macOS implementation of [`HostNet`].
//!
//! Shells out to the system `route(8)` and `scutil(8)` binaries, mirroring Go
//! `tailscaled`'s `router_darwin`. No new crate dependencies: pure `std`.
//!
//! Route programming uses the `-interface` form (point-to-point on the TUN).
//! DNS follows Go v1.106.0 `net/dns/manager_darwin.go`: split DNS is one file per match domain
//! in `/etc/resolver` (see `resolver(5)`), and a primary resolver is a
//! `State:/Network/Service/tailscale-rs-utunN/DNS` dictionary set with `scutil`. All argv/script
//! construction is factored into pure free functions ([`route_add_argv`], [`route_del_argv`],
//! [`scutil_set_script`], [`scutil_teardown_script`]), and the resolver directory and the
//! `scutil` runner are parameters, so tests need no root and touch no system state.
//!
//! # A peer's subnet that is also the Mac's own LAN
//!
//! macOS has one route for a prefix that is not bound to an interface, and refuses a second one
//! with "File exists". Go (v1.106.8 `wgengine/router/osrouter/router_userspace_bsd.go:177-195`)
//! goes on without that route, so the subnet stays on the local network, and so does this. Go then
//! keeps the route as one of its own: it never tries again, and a later `route delete`, which does
//! not look at the interface, takes the LAN's own route away. Here a route that was refused is not
//! ours. Each apply tries it again, and the route of another interface is never deleted
//! ([`MacOsHostNet::delete_own`]).
//!
//! A subnet that is in the tunnel stays there when the Mac joins a network with the same subnet, as
//! in Go: macOS binds the route of that network to its interface. Otherwise any network could take
//! the traffic for the tailnet's subnets out of the tunnel.
//!
//! # Several nodes on one Mac
//!
//! Go does not support this: every `tailscaled` uses the same file header and the same `scutil` key
//! (`manager_darwin.go:43-57,134`), so one that stops or starts takes away the DNS settings of the
//! others. Here each setting names the TUN interface it belongs to:
//!
//! | Setting | Where | Owner |
//! | --- | --- | --- |
//! | primary resolver | the key `State:/Network/Service/tailscale-rs-utunN/DNS` | in the name |
//! | one per match domain | `/etc/resolver/<domain>` | second line, `# Interface utunN` |
//! | search domains | `/etc/resolver/utunN.search.tailscale` | the same second line |
//!
//! All files start with the line `# Added by tailscale-rs`; a file without it is never ours, whatever
//! its name. Older versions wrote `State:/Network/Service/tailscale-rs/DNS` and resolver files
//! without the second line; these have no owner.
//!
//! From its first settings until it stops, a node holds an exclusive `flock(2)` on
//! `/var/run/tailscale-rs/node-utunN.lock`. The kernel releases it when the process ends, however it
//! ends, so a setting is stale exactly when nobody holds the lock of its owner. A setting without an
//! owner is always stale. An interface with that name proves nothing: macOS gives the name of a
//! dead node's interface to the next program that asks. Every start and every stop removes what is
//! stale. All changes, and the look at the locks before them, happen under a second lock,
//! `dns.lock` in the same directory. A node takes its own lock first. The lock files stay; macOS
//! empties `/var/run` when it boots.
//!
//! An ordinary change waits only [`APPLY_LOCK_WAIT`] for a lock, because it runs on an async worker;
//! its caller tries again. A node that stops waits longer for `dns.lock` ([`STOP_LOCK_WAIT`]), because nobody may be left to
//! try again. The lock of a process that dies is free at once, so only a live process that is stuck
//! can make it give up. It then still removes its own settings, and what other dead nodes left stays
//! until the next start or [`clean_up_dns`](crate::clean_up_dns).
//!
//! New files are written in the lock directory, which only this user can write to, and renamed into
//! `/etc/resolver`. Both are on the same file system on macOS.

use core::net::IpAddr;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use ipnet::IpNet;

use crate::{
    HostDns, HostNet, HostNetError, HostRoutes, linux::InstalledRoutes, primary_and_domains,
    valid_dns_name, valid_if_name,
};

/// `route(8)` binary path. On macOS `route(8)` lives in `/sbin` (NOT `/usr/sbin`, which is the
/// Linux/iproute2 location and does not exist here) — a wrong path makes `Command::new` fail with
/// ENOENT ("No such file or directory (os error 2)"), which `TunActor` treats as fatal and
/// fail-closes the interface. `scutil(8)` below genuinely is in `/usr/sbin`.
const ROUTE_BIN: &str = "/sbin/route";
/// `ifconfig(8)` binary path.
const IFCONFIG_BIN: &str = "/sbin/ifconfig";
/// `scutil(8)` binary path.
const SCUTIL_BIN: &str = "/usr/sbin/scutil";
/// The SCDynamicStore DNS keys of this crate are `{DNS_KEY_PREFIX}-{interface}{DNS_KEY_SUFFIX}`.
/// Versions before the interface was part of it used one key, without `-{interface}`.
const DNS_KEY_PREFIX: &str = "State:/Network/Service/tailscale-rs";
const DNS_KEY_SUFFIX: &str = "/DNS";
/// Where macOS reads one resolver configuration per domain (`resolver(5)`).
#[cfg(target_os = "macos")]
const RESOLVER_DIR: &str = "/etc/resolver";
/// First line of every resolver file this crate writes. A file without it belongs to someone else
/// (an administrator, or Go's tailscaled with its `# Added by tailscaled`) and is never changed.
const RESOLVER_FILE_HEADER: &str = "# Added by tailscale-rs\n";
/// Start of the second line, which names the TUN interface the file belongs to. Versions before
/// this line wrote files without it.
const RESOLVER_FILE_OWNER: &str = "# Interface ";

/// Where the lock files are, and new resolver files until they are complete. Only root can write
/// here, or open what is in it.
const LOCK_DIR: &str = "/var/run/tailscale-rs";
/// Held for one change of the DNS settings.
const DNS_LOCK: &str = "dns.lock";
/// How long a clean-up waits for [`DNS_LOCK`]. Another node holds it for a few `scutil` calls.
const LOCK_WAIT: Duration = Duration::from_secs(5);
/// How long an ordinary change waits for a lock. It runs on an async worker, and whoever asked for it
/// tries again after an error.
const APPLY_LOCK_WAIT: Duration = Duration::from_millis(100);
/// How long a node that stops waits for [`DNS_LOCK`].
const STOP_LOCK_WAIT: Duration = Duration::from_secs(30);
const LOCK_RETRY: Duration = Duration::from_millis(10);

/// The lock file that the node on `if_name` holds while it runs.
fn node_lock(if_name: &str) -> String {
    format!("node-{if_name}.lock")
}

/// The directory with the lock files, [`LOCK_DIR`] except in tests.
struct Locks {
    dir: PathBuf,
    /// See [`APPLY_LOCK_WAIT`].
    wait: Duration,
    /// See [`LOCK_WAIT`].
    clean_up_wait: Duration,
    /// See [`STOP_LOCK_WAIT`].
    stop_wait: Duration,
    /// Set once a lock was found held.
    #[cfg(test)]
    waited: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Locks {
    /// Create the directory, or check that nobody else can change what is in an existing one.
    fn trusted_dir(&self) -> io::Result<()> {
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        // Who can open a lock file can hold its lock.
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(&self.dir)?;
        // Does not follow a symlink.
        let found = fs::symlink_metadata(&self.dir)?;
        let trusted = found.is_dir();
        #[cfg(unix)]
        let trusted = {
            use std::os::unix::fs::MetadataExt as _;
            // SAFETY: always succeeds and touches no memory.
            trusted && found.uid() == unsafe { libc::geteuid() } && found.mode() & 0o022 == 0
        };
        if trusted {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a directory that belongs to this user and that nobody else can write to",
                self.dir.display()
            ),
        ))
    }

    /// How to open a lock file. It does not follow a symlink.
    fn options() -> fs::OpenOptions {
        let mut options = fs::OpenOptions::new();
        options.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        options
    }

    /// Take the lock `name` within `wait`, and hold it until the returned file is dropped.
    fn take(&self, name: &str, wait: Duration) -> io::Result<fs::File> {
        self.trusted_dir()?;
        let file = Self::options()
            .create(true)
            .truncate(false)
            .open(self.dir.join(name))?;
        let deadline = Instant::now() + wait;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    #[cfg(test)]
                    self.waited
                        .store(true, std::sync::atomic::Ordering::Release);
                    std::thread::sleep(LOCK_RETRY);
                }
                Err(e) => return Err(io::Error::from(e)),
            }
        }
    }

    /// Whether the node on `if_name` runs. Call it with [`DNS_LOCK`] held. A lock that cannot be
    /// looked at counts as held, so that no running node loses its settings.
    fn node_runs(&self, if_name: &str) -> bool {
        let path = self.dir.join(node_lock(if_name));
        // Opened for writing, so that a directory is an error.
        match Self::options().open(&path) {
            Ok(file) => match file.try_lock() {
                Ok(()) => false,
                Err(fs::TryLockError::WouldBlock) => true,
                Err(fs::TryLockError::Error(error)) => {
                    tracing::warn!(path = %path.display(), %error, "could not look at a node lock");
                    true
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "could not open a node lock");
                true
            }
        }
    }
}

/// The SCDynamicStore key for the primary resolver of the node on `if_name`.
fn dns_key(if_name: &str) -> String {
    format!("{DNS_KEY_PREFIX}-{if_name}{DNS_KEY_SUFFIX}")
}

/// Made-up domain whose file only carries the search domains of the node on `if_name` (Go
/// `manager_darwin.go:91-107` has one, `search.tailscale`).
fn search_file(if_name: &str) -> String {
    format!("{if_name}.search.tailscale")
}

/// The file in [`LOCK_DIR`] that becomes a resolver file of the node on `if_name`.
fn new_file(if_name: &str) -> String {
    format!("resolver-{if_name}.new")
}

/// Which node a DNS setting of this crate belongs to: its TUN interface, or `None` for a setting
/// written by a version that did not record it.
type Owner = Option<String>;

/// The owner in a resolver file, after [`RESOLVER_FILE_HEADER`].
fn file_owner(after_header: &[u8]) -> Owner {
    let line = after_header
        .strip_prefix(RESOLVER_FILE_OWNER.as_bytes())?
        .split(|b| *b == b'\n')
        .next()?;
    let name = std::str::from_utf8(line).ok()?;
    valid_if_name(name).then(|| name.to_owned())
}

/// The keys of ours in the output of a `scutil` `list`, each with its owner. Its lines are
/// `  subKey [0] = State:/...`, or `  no keys.`.
fn listed_dns_keys(output: &str) -> Vec<(String, Owner)> {
    let owner = |key: &str| -> Option<Owner> {
        let name = key
            .strip_prefix(DNS_KEY_PREFIX)?
            .strip_suffix(DNS_KEY_SUFFIX)?;
        if name.is_empty() {
            return Some(None);
        }
        let if_name = name.strip_prefix('-')?;
        valid_if_name(if_name).then(|| Some(if_name.to_owned()))
    };
    output
        .lines()
        .filter_map(|line| line.split_once(" = "))
        .filter_map(|(_, key)| Some((key.to_owned(), owner(key)?)))
        .collect()
}

/// macOS host-networking implementation.
///
/// Routes are tracked, so [`HostNet::teardown`] (and rollback-on-partial-failure) reverses exactly
/// what was installed. DNS state is recognised on the host itself; see the [module docs](self).
pub(crate) struct MacOsHostNet {
    /// Route prefixes currently installed in the host FIB by this instance.
    installed_routes: InstalledRoutes,
    /// The node's IPv6 address on the interface, while it is there.
    address: InstalledRoutes,
    /// Tracked routes that may be missing: [`Self::add_again`] could not run the command.
    unsure: Vec<IpNet>,
    /// Accepted subnets that macOS refused at the last apply, because it has another route for
    /// them; see the [module docs](self).
    refused: Vec<IpNet>,
    /// [`RESOLVER_DIR`], except in tests.
    resolver_dir: PathBuf,
    locks: Locks,
    /// Set from the first DNS settings until [`HostNet::teardown`].
    node: Option<Node>,
}

/// The interface that this instance has DNS settings for, and its lock.
struct Node {
    if_name: String,
    _lock: fs::File,
}

/// What is at a path in the resolver directory.
enum ResolverFile {
    Absent,
    /// A regular file that starts with [`RESOLVER_FILE_HEADER`].
    Ours {
        contents: Vec<u8>,
        owner: Owner,
    },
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
            Ok(
                match contents.strip_prefix(RESOLVER_FILE_HEADER.as_bytes()) {
                    Some(rest) => Self::Ours {
                        owner: file_owner(rest),
                        contents,
                    },
                    None => Self::Foreign,
                },
            )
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
        Self::with_host(
            RESOLVER_DIR.into(),
            LOCK_DIR.into(),
            APPLY_LOCK_WAIT,
            LOCK_WAIT,
            STOP_LOCK_WAIT,
        )
    }

    fn with_host(
        resolver_dir: PathBuf,
        lock_dir: PathBuf,
        wait: Duration,
        clean_up_wait: Duration,
        stop_wait: Duration,
    ) -> Self {
        Self {
            installed_routes: InstalledRoutes::default(),
            address: InstalledRoutes::default(),
            unsure: Vec::new(),
            refused: Vec::new(),
            resolver_dir,
            locks: Locks {
                dir: lock_dir,
                wait,
                clean_up_wait,
                stop_wait,
                #[cfg(test)]
                waited: Default::default(),
            },
            node: None,
        }
    }

    /// Program the routes and the node's IPv6 address.
    ///
    /// Go sets the address before the routes (v1.106.0
    /// `wgengine/router/osrouter/router_userspace_bsd.go:119-196`), and so does this. An old
    /// address stays until the routes are in. macOS can drop the routes of an interface along with
    /// an address (Go adds them all again for that, lines 112-116), so each IPv6 route is then
    /// added once more: without `::/1`, an exit node's IPv6 traffic would leave outside the tunnel.
    ///
    /// `owner` tells which interface has the route for a prefix; see the [module docs](self).
    fn apply_routes_with(
        &mut self,
        routes: &HostRoutes,
        owner: impl Fn(&str, &IpNet) -> RouteOwner,
        route: impl Fn(&[String], bool) -> Result<(), HostNetError>,
        ifconfig: impl Fn(&[String]) -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        let iface = &routes.if_name;
        let required = crate::expand_all_routes(routes, true);
        let (v4, v6) = (&routes.lan_routes, &routes.lan_routes_v6);
        let best_effort = crate::expand_best_effort(v4, v6, true, &required);
        let refused = std::cell::RefCell::new(Vec::new());
        let is_v6 = |net: &IpNet| net.addr().is_ipv6();
        let before = self.address.installed().to_vec();
        let want: Vec<IpNet> = routes.self_v6.map(IpNet::V6).into_iter().collect();
        let set_address = |address: &mut InstalledRoutes, want: &[IpNet], keep: &[IpNet]| {
            address
                .apply_sets(
                    iface,
                    want,
                    keep,
                    |iface, net| ifconfig(&addr_add_argv(iface, net)),
                    |iface, net| ifconfig(&addr_del_argv(iface, net)),
                )
                .map_err(|e| HostNetError::Address(e.to_string()))
        };
        let mut address = set_address(&mut self.address, &want, &before);
        let result = self.installed_routes.apply_sets(
            iface,
            &required,
            &best_effort,
            |iface, net| match route(&route_add_argv(iface, net), false) {
                Err(HostNetError::Route(e))
                    if e.contains("File exists")
                        && can_be_local(net)
                        && !best_effort.contains(net) =>
                {
                    refused.borrow_mut().push(*net);
                    Ok(())
                }
                result => result.map_err(|e| taken(net, e)),
            },
            // The rollback comes here too.
            |iface, net| match refused.borrow().contains(net) {
                true => Ok(()),
                false => Self::delete_own(iface, net, &owner, &route),
            },
        );
        // Not ours, so nothing may delete it, and the next apply tries again.
        let refused = refused.into_inner();
        self.installed_routes.forget(&refused);
        if result.as_ref().is_err_and(|e| !e.routes_in_place()) {
            let added = self.address.installed().iter().any(|n| !before.contains(n));
            if added {
                if let Err(error) = set_address(&mut self.address, &[], &before) {
                    tracing::warn!(%error, "failed to roll back the interface address");
                }
                if let Err(error) = self.add_again(iface, &owner, &route, is_v6, |_| true) {
                    tracing::warn!(%error, "failed to restore the routes after the rollback");
                }
            }
            // This apply may have stopped before it came to a subnet that was refused earlier.
            return result;
        }
        for net in refused.iter().filter(|net| !self.refused.contains(net)) {
            warn_refused(iface, net);
        }
        self.refused = refused;
        let mut restored = Ok(());
        // A route that is no longer wanted stays only because its delete failed. It must not go in
        // again.
        let wanted = |net: &IpNet| required.contains(net) || best_effort.contains(net);
        if address.is_ok() && before.iter().any(|net| !want.contains(net)) {
            address = set_address(&mut self.address, &want, &[]);
            restored = self.add_again(iface, &owner, &route, is_v6, wanted);
        } else if !self.unsure.is_empty() {
            restored = self.add_again(iface, &owner, &route, |_| false, wanted);
        }
        // A missing route first: the other two errors say that the routes are in place.
        restored.and(result).and(address)
    }

    /// Add each route that `which` picks once more: every IPv6 one after an address came off the
    /// interface, those of an exit node when one is selected. Those in `unsure` too, unless they are
    /// no longer `wanted`. One that is still there answers "File exists", and so does one that
    /// another interface has taken meanwhile: that one is no longer ours. After any other error
    /// nothing says whether the route is there: it stays tracked, so that a clear or the teardown
    /// deletes it, and the next apply comes here again.
    fn add_again(
        &mut self,
        iface: &str,
        owner: impl Fn(&str, &IpNet) -> RouteOwner,
        route: impl Fn(&[String], bool) -> Result<(), HostNetError>,
        which: impl Fn(&IpNet) -> bool,
        wanted: impl Fn(&IpNet) -> bool,
    ) -> Result<(), HostNetError> {
        let mut result = Ok(());
        let unsure = std::mem::take(&mut self.unsure);
        for net in self.installed_routes.installed().to_vec() {
            if !which(&net) && !unsure.contains(&net) {
                continue;
            }
            if !wanted(&net) {
                self.unsure.push(net);
                continue;
            }
            match route(&route_add_argv(iface, &net), false) {
                Err(HostNetError::Route(e)) if e.contains("File exists") => {
                    if can_be_local(&net) && matches!(owner(iface, &net), RouteOwner::Other(_)) {
                        warn_refused(iface, &net);
                        self.installed_routes.forget(&[net]);
                        self.refused.push(net);
                    }
                }
                Err(e) => {
                    self.unsure.push(net);
                    result = result.and(Err(HostNetError::Route(format!(
                        "could not add {net} again: {e}"
                    ))));
                }
                Ok(()) => {}
            }
        }
        result
    }

    /// See [`HostNet::restore_exit_routes`]. A route of another program for the same destination
    /// also answers "File exists" and is taken for ours.
    fn restore_exit_routes_with(
        &mut self,
        route: impl Fn(&[String], bool) -> Result<(), HostNetError>,
    ) {
        let iface = self.installed_routes.if_name().to_owned();
        // No network has the prefix of an exit route, so nobody asks for the owner.
        let owner = |_: &str, _: &IpNet| RouteOwner::Unknown;
        let exit = crate::is_exit_route;
        if let Err(error) = self.add_again(&iface, owner, route, exit, exit) {
            tracing::warn!(%error, "an exit route is missing");
        }
    }

    /// Delete the route for `net` if it is ours. `route delete -interface utunN` does not compare the
    /// interface: it deletes the one route for `net`, whoever made it. Without an answer about the
    /// owner nothing is deleted. That is an error, so the route stays on the list.
    fn delete_own(
        iface: &str,
        net: &IpNet,
        owner: impl Fn(&str, &IpNet) -> RouteOwner,
        route: impl Fn(&[String], bool) -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        let owner = match can_be_local(net) {
            true => owner(iface, net),
            false => RouteOwner::Ours,
        };
        match owner {
            RouteOwner::Ours => route(&route_del_argv(iface, net), true),
            RouteOwner::Missing => Ok(()),
            RouteOwner::Other(other) => {
                tracing::info!(%iface, %net, %other, "the route belongs to another interface; it stays");
                Ok(())
            }
            RouteOwner::Unknown => Err(HostNetError::Route(format!(
                "could not tell which interface has the route for {net}, so it stays"
            ))),
        }
    }

    /// Remove the routes, then the IPv6 address.
    fn teardown_routes_with(
        &mut self,
        owner: impl Fn(&str, &IpNet) -> RouteOwner,
        route: impl Fn(&[String], bool) -> Result<(), HostNetError>,
        ifconfig: impl Fn(&[String]) -> Result<(), HostNetError>,
    ) {
        self.installed_routes
            .teardown(|iface, net| Self::delete_own(iface, net, &owner, &route));
        self.address
            .teardown(|iface, net| ifconfig(&addr_del_argv(iface, net)));
        self.refused.clear();
        self.unsure.clear();
    }

    /// Take [`DNS_LOCK`] for one change.
    fn lock_dns(&self, wait: Duration) -> Result<fs::File, HostNetError> {
        self.locks
            .take(DNS_LOCK, wait)
            .map_err(|e| HostNetError::Dns(format!("could not lock the DNS settings: {e}")))
    }

    /// Remove the DNS settings of every node that no longer runs.
    #[cfg(target_os = "macos")]
    pub(crate) fn clean_up_dns(&self) -> Result<(), HostNetError> {
        self.clean_up_dns_with(run_scutil)
    }

    fn clean_up_dns_with(
        &self,
        mut run: impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        let _dns_lock = self.lock_dns(self.locks.clean_up_wait)?;
        self.remove_stale_dns(&mut run)
    }

    /// Needs [`DNS_LOCK`]. A failure to remove one setting does not keep the others; the first error
    /// is returned.
    fn remove_stale_dns(
        &self,
        run: &mut impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        let stale = |owner: &Owner| owner.as_ref().is_none_or(|o| !self.locks.node_runs(o));
        let keys = run(&scutil_list_script()).and_then(|out| {
            if !out.status.success() {
                return check_scutil(out, false);
            }
            listed_dns_keys(&String::from_utf8_lossy(&out.stdout))
                .iter()
                .filter(|(_, owner)| stale(owner))
                .map(|(key, _)| remove_key(run, key))
                .fold(Ok(()), Result::and)
        });
        let files = self.remove_resolver_files(stale, |_| false);
        keys.and(files)
    }

    /// An IPv6 nameserver needs the node's IPv6 address on the interface and a route into it.
    fn dns_in_reach(&self, dns: &HostDns) -> HostDns {
        let routes = self.installed_routes.installed();
        let mut dns = dns.reachable(!self.address.is_empty());
        let routed = |ip: &IpAddr| {
            let mut to = routes.iter().filter(|net| !self.unsure.contains(net));
            to.any(|net| net.contains(ip))
        };
        dns.nameservers.retain(|ip| ip.is_ipv4() || routed(ip));
        dns
    }

    /// Go `manager_darwin.go:60-122`. Only an explicit root entry installs a primary resolver.
    /// Everything else is written as files that each cover one domain, so split DNS can never
    /// become a resolver for every name.
    ///
    /// The domains come from the untrusted control server and end up in file names, resolver files
    /// and a newline-delimited `scutil` script. All of them are checked ([`valid_dns_name`]) before
    /// anything is changed. A later failure removes all our DNS settings.
    fn apply_dns_with(
        &mut self,
        dns: &HostDns,
        mut run: impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        let dns = &self.dns_in_reach(dns);
        if dns.is_withdrawal() {
            // Not `dns.if_name`: a withdrawal need not name the interface.
            return self.withdraw_dns(&mut run);
        }
        // The name ends up in keys, file names and file contents.
        if !valid_if_name(&dns.if_name) {
            return Err(HostNetError::Dns(format!(
                "invalid interface name: {:?}",
                dns.if_name
            )));
        }
        let (primary, match_domains) = primary_and_domains(&dns.match_domains);
        for d in match_domains.iter().chain(&dns.search_domains) {
            if !valid_dns_name(d) {
                return Err(HostNetError::Dns(format!("invalid DNS domain: {d:?}")));
            }
        }
        if self.node.as_ref().is_none_or(|n| n.if_name != dns.if_name) {
            self.withdraw_dns(&mut run)?;
            let lock = self
                .locks
                .take(&node_lock(&dns.if_name), self.locks.wait)
                .map_err(|e| {
                    HostNetError::Dns(format!("could not lock {} as our own: {e}", dns.if_name))
                })?;
            self.node = Some(Node {
                if_name: dns.if_name.clone(),
                _lock: lock,
            });
        }
        let _dns_lock = self.lock_dns(self.locks.wait)?;
        let result = if primary {
            run(&scutil_set_script(dns))
                .and_then(|out| check_scutil(out, false))
                .and_then(|()| self.remove_files_of(&dns.if_name, |_| false))
        } else {
            remove_key(&mut run, &dns_key(&dns.if_name))
                .and_then(|()| self.write_resolver_files(dns, &match_domains))
        };
        if result.is_err()
            && let Err(e) = self.remove_dns(&dns.if_name, &mut run)
        {
            tracing::warn!(error = %e, "could not remove the DNS settings of a failed apply");
        }
        result
    }

    /// Remove the DNS settings of this instance. It keeps its lock.
    fn withdraw_dns(
        &self,
        run: &mut impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        let Some(node) = &self.node else {
            return Ok(());
        };
        let _dns_lock = self.lock_dns(self.locks.wait)?;
        self.remove_dns(&node.if_name, run)
    }

    /// Remove the DNS settings of this instance, and those of nodes that no longer run. Nothing
    /// changes before [`DNS_LOCK`] is held or [`STOP_LOCK_WAIT`] is over.
    fn stop_dns_with(
        &mut self,
        mut run: impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        let dns_lock = self.lock_dns(self.locks.stop_wait);
        if let Err(error) = &dns_lock {
            tracing::warn!(
                %error,
                "removing only this node's DNS settings; call clean_up_dns() to remove \
                 what nodes that no longer run left behind"
            );
        }
        // Our own go even without the lock: this is the last chance.
        let own = self
            .node
            .take()
            .map_or(Ok(()), |node| self.remove_dns(&node.if_name, &mut run));
        let stale = dns_lock.and_then(|_dns_lock| self.remove_stale_dns(&mut run));
        own.and(stale)
    }

    /// Remove the DNS settings of the node on `if_name`. A failure to remove one kind does not keep
    /// the other.
    fn remove_dns(
        &self,
        if_name: &str,
        run: &mut impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        let primary = remove_key(run, &dns_key(if_name));
        let files = self.remove_files_of(if_name, |_| false);
        primary.and(files)
    }

    /// Remove the resolver files of the node on `if_name` whose name `keep` does not accept.
    fn remove_files_of(
        &self,
        if_name: &str,
        keep: impl Fn(&str) -> bool,
    ) -> Result<(), HostNetError> {
        self.remove_resolver_files(|owner| owner.as_deref() == Some(if_name), keep)
    }

    /// Write one file per match domain, plus one for the search domains, and remove this node's files
    /// for other domains (Go `manager_darwin.go:71-122`). Names are lowercased: the file system
    /// ignores case, so two spellings of a domain are one file.
    ///
    /// A domain has one file, so the first node to claim it keeps it while that node runs.
    fn write_resolver_files(
        &self,
        dns: &HostDns,
        match_domains: &[String],
    ) -> Result<(), HostNetError> {
        let head = format!(
            "{RESOLVER_FILE_HEADER}{RESOLVER_FILE_OWNER}{}\n",
            dns.if_name
        );
        let mut files = BTreeMap::new();
        if !dns.search_domains.is_empty() {
            files.insert(
                search_file(&dns.if_name),
                format!("{head}search {}\n", dns.search_domains.join(" ")),
            );
        }
        let mut resolver = head;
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
        let other_node = |owner: &Owner| {
            owner
                .as_ref()
                .is_some_and(|o| *o != dns.if_name && self.locks.node_runs(o))
        };
        for (name, contents) in &files {
            self.write_resolver_file(&dns.if_name, name, contents, other_node)?;
        }
        self.remove_files_of(&dns.if_name, |name| {
            files.contains_key(&name.to_ascii_lowercase())
        })
    }

    /// Put `contents` at `name` in one step: a new file is renamed into place, and the rename does
    /// not follow a symlink. Needs [`DNS_LOCK`], and so its trusted directory. Something at `name` that is not ours
    /// stays, and its domain keeps the resolver the administrator gave it (Go overwrites it). So
    /// does a file whose owner is an `other_node`.
    fn write_resolver_file(
        &self,
        if_name: &str,
        name: &str,
        contents: &str,
        other_node: impl Fn(&Owner) -> bool,
    ) -> Result<(), HostNetError> {
        let path = self.resolver_dir.join(name);
        match ResolverFile::at(&path)? {
            ResolverFile::Ours { owner, .. } if other_node(&owner) => {
                // Two tailnets always share the reverse zones, so this is not a warning.
                tracing::debug!(path = %path.display(), ?owner, "another node resolves this domain");
                return Ok(());
            }
            ResolverFile::Ours {
                contents: current, ..
            } if current == contents.as_bytes() => return Ok(()),
            ResolverFile::Ours { .. } | ResolverFile::Absent => {}
            ResolverFile::Foreign => {
                tracing::warn!(path = %path.display(), "keeping a resolver file that is not ours");
                return Ok(());
            }
        }
        let temp = self.locks.dir.join(new_file(if_name));
        // A process that was killed can have left one.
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
            // Best effort: the next write removes it too.
            drop(fs::remove_file(&temp));
        }
        Ok(written?)
    }

    /// Remove every resolver file of ours whose owner is `removed` and whose name `keep` does not
    /// accept (Go `manager_darwin.go:258-297`). One that cannot be removed does not keep the
    /// others; the first error is returned.
    fn remove_resolver_files(
        &self,
        removed: impl Fn(&Owner) -> bool,
        keep: impl Fn(&str) -> bool,
    ) -> Result<(), HostNetError> {
        let entries = match fs::read_dir(&self.resolver_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            entries => entries?,
        };
        let remove = |entry: io::Result<fs::DirEntry>| {
            let entry = entry?;
            let (name, path) = (entry.file_name(), entry.path());
            let name = name.to_str();
            if name.is_some_and(&keep) {
                return Ok(());
            }
            match ResolverFile::at(&path)? {
                ResolverFile::Ours { owner, .. } if removed(&owner) => remove_if_present(&path),
                _ => Ok(()),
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

/// Remove a primary resolver, if there is one at `key` (Go `manager_darwin.go:169-180`).
fn remove_key(
    run: &mut impl FnMut(&str) -> Result<Output, HostNetError>,
    key: &str,
) -> Result<(), HostNetError> {
    run(&scutil_remove_script(key)).and_then(|out| check_scutil(out, true))
}

/// Family flag for macOS `route(8)` (Go v1.106.0 `wgengine/router/osrouter/router_userspace_bsd.go:96-101`).
fn inet_flag(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => "-inet",
        IpNet::V6(_) => "-inet6",
    }
}

/// Whether `net` can also be a network that this Mac is on: not a tailnet address, and not half of
/// an exit node's default route.
fn can_be_local(net: &IpNet) -> bool {
    !crate::is_exit_route(net) && !crate::is_tailscale_ip(net.addr())
}

/// Say once that macOS keeps a subnet out of the tunnel.
fn warn_refused(if_name: &str, net: &IpNet) {
    tracing::warn!(
        %if_name,
        %net,
        "this Mac already has another route for an accepted subnet, such as that of its own LAN; the \
         subnet does not go into the tunnel as long as that route is there"
    );
}

/// Who has the route for a prefix that is not bound to an interface.
#[derive(Debug, PartialEq)]
enum RouteOwner {
    Ours,
    /// Another interface, by its name.
    Other(String),
    /// There is no such route.
    Missing,
    /// `route` gave no answer, or not one that this crate can read.
    Unknown,
}

/// Build the argv that shows the route for `net`; see [`route_owner`].
fn route_get_argv(net: &IpNet) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "get".to_owned(),
        inet_flag(net).to_owned(),
        net.to_string(),
    ]
}

/// Read what `route -n get` says about exactly `net`. A route that is bound to another interface does
/// not hide ours: `get` starts from the unbound one (xnu `bsd/net/route.c`, `rt_lookup_common`).
/// Without a route for `net`, `route` shows the wider one that covers it, or prints "not in table".
/// It exits 0 also then.
fn route_owner(
    if_name: &str,
    net: &IpNet,
    success: bool,
    stdout: &str,
    stderr: &str,
) -> RouteOwner {
    if !success {
        return RouteOwner::Unknown;
    }
    if stderr.contains("writing to routing socket") {
        return match stderr.contains("not in table") {
            true => RouteOwner::Missing,
            false => RouteOwner::Unknown,
        };
    }
    let field = |name: &str| {
        stdout
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim() == name)
            .map(|(_, value)| value.trim())
    };
    let addr = |value: &str| match value {
        "default" => Some(match net {
            IpNet::V4(_) => IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED),
            IpNet::V6(_) => IpAddr::V6(core::net::Ipv6Addr::UNSPECIFIED),
        }),
        // A link-local destination has a zone, as in `fe80::%en0`.
        value => value.split('%').next()?.parse().ok(),
    };
    let found = || {
        let len = match field("mask") {
            Some(mask) => ipnet::ip_mask_to_prefix(addr(mask)?).ok()?,
            // The route to one address has no mask.
            None if field("flags")?.contains("HOST") => net.max_prefix_len(),
            None => return None,
        };
        let same = addr(field("destination")?)? == net.network() && len == net.prefix_len();
        Some((same, field("interface")?))
    };
    match found() {
        None => RouteOwner::Unknown,
        Some((false, _)) => RouteOwner::Missing,
        Some((true, name)) if name == if_name => RouteOwner::Ours,
        Some((true, name)) => RouteOwner::Other(name.to_owned()),
    }
}

/// Ask `route(8)` who has the route for `net`; see [`route_owner`].
fn run_route_get(if_name: &str, net: &IpNet) -> RouteOwner {
    let output = Command::new(ROUTE_BIN)
        .env("LC_ALL", "C")
        .args(route_get_argv(net))
        .output();
    match output {
        Ok(output) => route_owner(
            if_name,
            net,
            output.status.success(),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        ),
        Err(error) => {
            tracing::warn!(%net, %error, "could not look up a route");
            RouteOwner::Unknown
        }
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

/// Name the likely cause when a route to a tailnet address is refused because the host has one.
/// The MagicDNS addresses are the same for every node, so a second node in TUN mode always gets
/// here. Go does not support two either: its second `tailscaled` does not see the refusal, and the
/// first one gets its DNS queries (v1.106.0
/// `wgengine/router/osrouter/router_userspace_bsd.go:177-195`).
fn taken(net: &IpNet, error: HostNetError) -> HostNetError {
    match error {
        HostNetError::Route(e)
            if e.contains("File exists") && crate::is_tailscale_ip(net.addr()) =>
        {
            HostNetError::Route(format!(
                "{net} already has a route on this Mac, probably from another Tailscale node. Only \
                 one node on a Mac can run in TUN mode; stop the other one, or run this one in \
                 netstack mode ({e})"
            ))
        }
        other => other,
    }
}

/// Build the argv that puts the node's own IPv6 address `net` on `if_name` (Go v1.106.0
/// `wgengine/router/osrouter/router_userspace_bsd.go:128-141`).
fn addr_add_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        if_name.to_owned(),
        "inet6".to_owned(),
        net.to_string(),
        net.addr().to_string(),
    ]
}

/// Build the argv that takes `net` off `if_name` (Go `router_userspace_bsd.go:119-126`).
fn addr_del_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        if_name.to_owned(),
        "inet6".to_owned(),
        net.to_string(),
        "-alias".to_owned(),
    ]
}

/// Build the `scutil` script that installs the primary resolver, with its search domains
/// (Go `manager_darwin.go:130-167`).
///
/// The search domains must have passed [`valid_dns_name`], and the interface name
/// [`valid_if_name`]: one with a newline could otherwise add a `scutil` verb of its own.
fn scutil_set_script(dns: &HostDns) -> String {
    let servers = dns
        .nameservers
        .iter()
        .map(IpAddr::to_string)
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
    if !dns.search_domains.is_empty() {
        script.push_str(&format!(
            "d.add SearchDomains * {}\n",
            dns.search_domains.join(" ")
        ));
    }
    script.push_str(&format!("set {}\nquit\n", dns_key(&dns.if_name)));
    script
}

/// Build the `scutil` script that removes the DNS dictionary at `key`.
fn scutil_remove_script(key: &str) -> String {
    format!("open\nremove {key}\nquit\n")
}

/// Build the `scutil` script that lists our DNS dictionaries; see [`listed_dns_keys`].
fn scutil_list_script() -> String {
    format!("open\nlist {DNS_KEY_PREFIX}[^/]*{DNS_KEY_SUFFIX}\nquit\n")
}

/// Run `ifconfig(8)` with `argv`. Deleting an address that is already gone is a success.
fn run_ifconfig(argv: &[String]) -> Result<(), HostNetError> {
    let output = Command::new(IFCONFIG_BIN)
        .env("LC_ALL", "C")
        .args(argv)
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let deleting = argv.last().is_some_and(|arg| arg == "-alias");
    if output.status.success() || (deleting && stderr.contains("Can't assign requested address")) {
        return Ok(());
    }
    Err(HostNetError::Address(format!(
        "{IFCONFIG_BIN} {} failed: {}",
        argv.join(" "),
        stderr.trim()
    )))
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
        self.apply_routes_with(routes, run_route_get, run_route, run_ifconfig)
    }

    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
        self.apply_dns_with(dns, run_scutil)
    }

    fn reachable_dns(&self, dns: &HostDns) -> HostDns {
        self.dns_in_reach(dns)
    }

    fn has_exit_routes(&self) -> bool {
        // Both families: the IPv6 routes go in also when the tailnet has only IPv4.
        let mut routes = self.installed_routes.installed().to_vec();
        routes.retain(|net| !self.unsure.contains(net));
        crate::has_v4_exit_routes(&routes) && crate::has_v6_exit_routes(&routes)
    }

    fn restore_exit_routes(&mut self) {
        self.restore_exit_routes_with(run_route);
    }

    fn routes_follow_lan(&self) -> bool {
        !self.refused.is_empty()
    }

    fn teardown(&mut self) {
        self.teardown_routes_with(run_route_get, run_route, run_ifconfig);
        if let Err(e) = self.stop_dns_with(run_scutil) {
            tracing::warn!(error = %e, "could not remove the host DNS settings");
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;
    use std::collections::btree_map::Entry;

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

        /// One node on this Mac. It gives up on a lock at once.
        fn host(&self) -> MacOsHostNet {
            let locks = self.0.join("locks");
            let no_wait = Duration::ZERO;
            MacOsHostNet::with_host(self.resolver_dir(), locks, no_wait, no_wait, no_wait)
        }

        /// Hold a lock, as another node would.
        fn hold(&self, name: &str) -> fs::File {
            self.host().locks.take(name, Duration::ZERO).unwrap()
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

    const OURS: &str = "# Added by tailscale-rs\n# Interface utun9\nnameserver 100.100.100.100\n";
    const ADMIN: &str = "# not ours\nnameserver 192.0.2.1\n";

    fn remove_own_key() -> String {
        scutil_remove_script("State:/Network/Service/tailscale-rs-utun9/DNS")
    }

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    fn dns(search_domains: &[&str], match_domains: &[&str]) -> HostDns {
        HostDns {
            if_name: "utun9".into(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100).into()],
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
            if script == remove_own_key() {
                "No such key\n"
            } else {
                ""
            },
            "",
        ))
    }

    fn withdrawal() -> HostDns {
        dns(&[], &[])
    }

    /// Apply `dns` and return the scripts `scutil` got.
    fn apply(host: &mut MacOsHostNet, dns: &HostDns) -> Vec<String> {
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
        let mut host = dir.host();
        apply(&mut host, &dns(&[], &["example.com", "ts.net"]));
        assert_eq!(
            dir.files(),
            files(&[("example.com", OURS), ("ts.net", OURS)])
        );

        // The search domains only expand bare names. The domain that is gone loses its file.
        apply(
            &mut host,
            &dns(&["tail1.ts.net", "corp.example"], &["ts.net"]),
        );
        assert_eq!(
            dir.files(),
            files(&[
                (
                    "utun9.search.tailscale",
                    "# Added by tailscale-rs\n# Interface utun9\nsearch tail1.ts.net corp.example\n"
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
        apply(&mut dir.host(), &config);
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
            assert_eq!(apply(&mut dir.host(), &config), [remove_own_key()]);
        }
        // A search domain alone gets no nameserver at all.
        let dir = TestDir::new();
        apply(&mut dir.host(), &dns(&["corp.example"], &[]));
        assert_eq!(
            dir.files(),
            files(&[(
                "utun9.search.tailscale",
                "# Added by tailscale-rs\n# Interface utun9\nsearch corp.example\n"
            )])
        );
    }

    // Go TestSetDNSGlobal.
    #[test]
    fn primary_dns_sets_the_key_and_removes_the_split_files() {
        let dir = TestDir::new();
        let mut host = dir.host();
        apply(&mut host, &dns(&["corp.example"], &["ts.net"]));
        dir.put("other.example", ADMIN);
        assert_eq!(
            apply(&mut host, &primary()),
            ["open\n\
              d.init\n\
              d.add SearchOrder # 100000\n\
              d.add ServerAddresses * 100.100.100.100\n\
              d.add SupplementalMatchDomains * \"\"\n\
              d.add SearchDomains * corp.example\n\
              set State:/Network/Service/tailscale-rs-utun9/DNS\n\
              quit\n"]
        );
        assert_eq!(dir.files(), files(&[("other.example", ADMIN)]));
    }

    // Go TestRemoveResolverFiles. The empty config that names no interface counts too.
    #[test]
    fn withdrawal_removes_only_our_settings() {
        let mut no_nameservers = dns(&["corp.example"], &["ts.net"]);
        no_nameservers.nameservers.clear();
        for empty in [withdrawal(), no_nameservers, HostDns::default()] {
            let dir = TestDir::new();
            let go = "# Added by tailscaled\nnameserver 100.100.100.100\n";
            let mut host = dir.host();
            apply(&mut host, &dns(&["corp.example"], &["ts.net"]));
            dir.put("admin.example", ADMIN);
            dir.put("go.example", go);
            dir.put("empty.example", "");
            assert_eq!(apply(&mut host, &empty), [remove_own_key()]);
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
        let mut host = dir.host();
        assert!(apply(&mut host, &withdrawal()).is_empty());
        apply(&mut host, &primary());
        assert_eq!(apply(&mut host, &withdrawal()), [remove_own_key()]);
        assert!(!dir.resolver_dir().exists());
    }

    #[test]
    fn a_domain_with_an_administrators_file_keeps_it() {
        let dir = TestDir::new();
        dir.put("corp.example", ADMIN);
        let mut host = dir.host();
        apply(&mut host, &dns(&[], &["corp.example", "ts.net"]));
        assert_eq!(
            dir.files(),
            files(&[("corp.example", ADMIN), ("ts.net", OURS)])
        );
    }

    #[test]
    fn a_changed_file_is_replaced_and_domain_case_does_not_matter() {
        let dir = TestDir::new();
        dir.put(
            "ts.net",
            "# Added by tailscale-rs\n# Interface utun9\nnameserver 192.0.2.7\n",
        );
        apply(&mut dir.host(), &dns(&[], &["TS.net", "ts.NET"]));
        assert_eq!(dir.files(), files(&[("ts.net", OURS)]));
    }

    // Active Directory split DNS.
    #[test]
    fn a_domain_with_an_underscore_gets_its_file() {
        let dir = TestDir::new();
        apply(
            &mut dir.host(),
            &dns(&["_sites.corp.example"], &["_msdcs.corp.example"]),
        );
        assert_eq!(
            dir.files(),
            files(&[
                ("_msdcs.corp.example", OURS),
                (
                    "utun9.search.tailscale",
                    "# Added by tailscale-rs\n# Interface utun9\nsearch _sites.corp.example\n"
                ),
            ])
        );
    }

    // With the bad domains dropped, the good ones are applied. When the only match domain goes, no
    // resolver is left: not a primary one, and no file with a nameserver.
    #[test]
    fn a_dropped_domain_leaves_the_others_and_no_wider_resolver() {
        let dir = TestDir::new();
        let mut host = dir.host();
        let mut some = dns(&[], &["corp.example", "../evil", "ts.net"]);
        assert_eq!(some.drop_invalid_domains(), ["../evil"]);
        assert_eq!(apply(&mut host, &some), [remove_own_key()]);
        assert_eq!(
            dir.files(),
            files(&[("corp.example", OURS), ("ts.net", OURS)])
        );

        let search = "# Added by tailscale-rs\n# Interface utun9\nsearch corp.example\n";
        for (search_domains, left) in [
            (&[][..], files(&[])),
            (
                &["corp.example"],
                files(&[("utun9.search.tailscale", search)]),
            ),
        ] {
            let mut only = dns(search_domains, &["../evil"]);
            assert_eq!(only.drop_invalid_domains(), ["../evil"]);
            assert_eq!(apply(&mut host, &only), [remove_own_key()]);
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
            ".tailscale-rs.tmp",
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
        // One in the way of a domain, and one that looks stale.
        for name in ["corp.example", "old.example"] {
            symlink(&target, dir.resolver_dir().join(name)).unwrap();
        }
        // One in the way of the new file, which is in our own directory.
        drop(dir.hold(DNS_LOCK));
        symlink(&target, dir.0.join("locks").join(new_file("utun9"))).unwrap();
        let mut config = dns(&[], &["corp.example", "ts.net"]);
        config.nameservers = vec![Ipv4Addr::new(192, 0, 2, 1).into()];
        let mut host = dir.host();
        apply(&mut host, &config);
        apply(&mut host, &withdrawal());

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
        let old = "# Added by tailscale-rs\n# Interface utun9\nnameserver 192.0.2.7\n";
        let dir = TestDir::new();
        dir.put("ts.net", old);
        let path = dir.resolver_dir().join("ts.net");
        let mut reader = fs::File::open(&path).unwrap();
        apply(&mut dir.host(), &dns(&[], &["ts.net"]));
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
            let mut host = dir.host();
            apply(&mut host, &dns(&[], &["ts.net"]));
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
            assert_eq!(scripts[1], remove_own_key());
            assert!(dir.files().is_empty());
        }
    }

    #[test]
    fn a_failed_split_install_is_removed() {
        let dir = TestDir::new();
        dir.put("a.example", OURS);
        // A directory in the way of the new file: the write fails.
        drop(dir.hold(DNS_LOCK));
        fs::create_dir(dir.0.join("locks").join(new_file("utun9"))).unwrap();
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
        let mut host = dir.host();
        apply(&mut host, &dns(&[], &["ts.net"]));
        let result = host.apply_dns_with(&withdrawal(), |_| Ok(output("Access denied", "")));
        assert!(matches!(result, Err(HostNetError::Dns(_))));
        assert!(dir.files().is_empty());
        assert_eq!(apply(&mut host, &withdrawal()), [remove_own_key()]);
    }

    /// The second node on a Mac gets an error that says so. Another refused route, or another
    /// reason, keeps its own.
    #[test]
    fn a_second_node_is_told_about_the_first() {
        for (net, reason, second) in [
            ("100.100.100.100/32", "File exists", true),
            ("fd7a:115c:a1e0::/48", "File exists", true),
            ("192.0.2.0/24", "Network is unreachable", false),
            ("0.0.0.0/1", "File exists", false),
            ("100.100.100.100/32", "Operation not permitted", false),
        ] {
            let mut routes = v6_node(None);
            match net.parse().unwrap() {
                IpNet::V4(net) => routes.routed = vec![net],
                IpNet::V6(net) => routes.routed_v6 = vec![net],
            }
            let mut host = TestDir::new().host();
            let (_, result) = apply_routes(&mut host, &routes, |line| {
                line.contains(net).then_some(reason)
            });
            let error = result.unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
            assert_eq!(error.contains("another Tailscale node"), second, "{error}");
            assert!(host.installed_routes.is_empty());
        }
    }

    /// The routes of a node that accepts `subnets` of its peers.
    fn accepting(subnets: &[&str]) -> HostRoutes {
        let mut routes = v6_node(None);
        routes.routed_v6.clear();
        for net in subnets {
            match net.parse().unwrap() {
                IpNet::V4(net) => routes.routed.push(net),
                IpNet::V6(net) => routes.routed_v6.push(net),
            }
        }
        routes
    }

    /// The Mac's own LAN has a route already, so macOS refuses the same subnet of a peer. The other
    /// routes go in, the LAN stays, and nothing ever deletes its route.
    #[test]
    fn an_accepted_subnet_that_is_the_lan_does_not_refuse_the_other_routes() {
        const LAN: &str = "192.168.1.0/24";
        let exists = |line: &str| {
            (line.contains(" add ") && line.contains(LAN))
                .then_some("route: writing to routing socket: File exists")
        };
        let mut host = TestDir::new().host();
        let routes = accepting(&["100.64.0.2/32", LAN, "10.9.0.0/16"]);
        let (_, result) = apply_routes(&mut host, &routes, exists);
        result.unwrap();
        let installed = ["100.64.0.2/32", "10.9.0.0/16"].map(|n| n.parse::<IpNet>().unwrap());
        assert_eq!(host.installed_routes.installed(), installed);

        let (log, result) = apply_routes(&mut host, &accepting(&[]), exists);
        result.unwrap();
        assert!(!log.iter().any(|line| line.contains(LAN)), "{log:?}");
    }

    /// An apply that is rolled back before it comes to a refused subnet does not forget it, and a
    /// stopped node waits for none.
    #[test]
    fn a_refused_subnet_is_remembered_until_the_stop() {
        const LAN: &str = "192.168.1.0/24";
        let mut host = TestDir::new().host();
        let exists = |line: &str| line.contains(LAN).then_some("File exists");
        let (_, result) = apply_routes(&mut host, &accepting(&[LAN]), exists);
        result.unwrap();
        assert!(host.routes_follow_lan());

        let full = |line: &str| line.contains("10.9.0.0/16").then_some("no buffer");
        let (log, result) = apply_routes(&mut host, &accepting(&["10.9.0.0/16", LAN]), full);
        result.unwrap_err();
        assert!(!log.iter().any(|line| line.contains(LAN)), "{log:?}");
        assert!(host.routes_follow_lan());

        host.teardown_routes_with(|_, _| RouteOwner::Ours, |_, _| Ok(()), |_| Ok(()));
        assert!(!host.routes_follow_lan());
    }

    /// macOS with its one unbound route for each prefix, by prefix. `log` has the commands that ask
    /// for a change.
    #[derive(Default)]
    struct Table {
        routes: std::cell::RefCell<BTreeMap<String, String>>,
        log: std::cell::RefCell<Vec<String>>,
    }

    impl Table {
        fn route(&self, argv: &[String]) -> Result<(), HostNetError> {
            self.log.borrow_mut().push(argv.join(" "));
            let (net, iface) = (argv[4].clone(), argv[6].clone());
            let mut routes = self.routes.borrow_mut();
            if argv[2] == "delete" {
                // Whoever it belongs to.
                routes.remove(&net);
                return Ok(());
            }
            match routes.entry(net) {
                Entry::Occupied(_) => Err(HostNetError::Route("File exists".into())),
                Entry::Vacant(free) => {
                    free.insert(iface);
                    Ok(())
                }
            }
        }

        fn owner(&self, if_name: &str, net: &IpNet) -> RouteOwner {
            match self.routes.borrow().get(&net.to_string()) {
                None => RouteOwner::Missing,
                Some(name) if name == if_name => RouteOwner::Ours,
                Some(name) => RouteOwner::Other(name.clone()),
            }
        }

        fn apply(&self, host: &mut MacOsHostNet, routes: &HostRoutes) -> Vec<String> {
            let owner = |if_name: &str, net: &IpNet| self.owner(if_name, net);
            host.apply_routes_with(routes, owner, |argv, _| self.route(argv), |_| Ok(()))
                .unwrap();
            self.log.take()
        }

        /// The Mac joins a network with `net`. An unbound route that is there stays.
        fn join(&self, net: &str) {
            let mut routes = self.routes.borrow_mut();
            routes.entry(net.into()).or_insert("en0".into());
        }

        fn leave(&self) {
            self.routes.borrow_mut().retain(|_, name| name != "en0");
        }

        fn interface(&self, net: &str) -> Option<String> {
            self.routes.borrow().get(net).cloned()
        }
    }

    /// Any network can have the subnet of a peer. It must not get the traffic for the peer because
    /// the Mac joins it.
    #[test]
    fn a_subnet_in_the_tunnel_stays_there_when_the_mac_joins_the_same_one() {
        for lan in ["192.168.1.0/24", "2001:db8:1::/64"] {
            let (mut host, mac) = (TestDir::new().host(), Table::default());
            let routes = accepting(&["100.64.0.2/32", lan]);
            mac.apply(&mut host, &routes);
            let before = host.installed_routes.installed().to_vec();
            mac.join(lan);
            assert_eq!(mac.apply(&mut host, &routes), [""; 0]);
            // Nor when another route of the same apply is refused.
            let more = accepting(&["100.64.0.2/32", lan, "10.9.0.0/16", "100.64.0.3/32"]);
            mac.routes
                .borrow_mut()
                .insert("100.64.0.3/32".into(), "utun3".into());
            host.apply_routes_with(
                &more,
                |if_name, net| mac.owner(if_name, net),
                |argv, _| mac.route(argv),
                |_| Ok(()),
            )
            .unwrap_err();
            let log = mac.log.take();
            assert!(!log.iter().any(|line| line.contains(lan)), "{log:?}");
            assert_eq!(mac.interface(lan).as_deref(), Some("utun9"));
            assert_eq!(host.installed_routes.installed(), before);
            assert!(!host.routes_follow_lan(), "nothing to try again");
        }
    }

    /// A node that starts on that network leaves the subnet there, and takes it into the tunnel at
    /// the first apply after the Mac has left.
    #[test]
    fn a_refused_subnet_goes_into_the_tunnel_once_the_mac_has_left_it() {
        for lan in ["192.168.1.0/24", "2001:db8:1::/64"] {
            let (mut host, mac) = (TestDir::new().host(), Table::default());
            let routes = accepting(&["100.64.0.2/32", lan]);
            let flag = inet_flag(&lan.parse().unwrap());
            let add = format!("-n -q add {flag} {lan} -interface utun9");
            mac.join(lan);
            mac.apply(&mut host, &routes);
            for _ in 0..2 {
                assert_eq!(mac.interface(lan).as_deref(), Some("en0"));
                assert!(host.routes_follow_lan());
                assert_eq!(mac.apply(&mut host, &routes), [add.as_str()]);
            }
            mac.leave();
            assert_eq!(mac.apply(&mut host, &routes), [add.as_str()]);
            assert_eq!(mac.interface(lan).as_deref(), Some("utun9"));
            assert!(!host.routes_follow_lan());
            mac.join(lan);
            assert_eq!(mac.apply(&mut host, &routes), [""; 0]);
        }
    }

    /// The IPv6 routes can go with an old address. If the LAN takes one of them before it is added
    /// again, it is the LAN's: not deleted, and tried again.
    #[test]
    fn a_route_that_the_lan_took_is_no_longer_ours() {
        const LAN: &str = "2001:db8:1::/64";
        let (mut host, mac) = (TestDir::new().host(), Table::default());
        let mut routes = accepting(&[LAN]);
        routes.self_v6 = Some("fd7a::1/128".parse().unwrap());
        mac.apply(&mut host, &routes);
        routes.self_v6 = Some("fd7a::2/128".parse().unwrap());
        let drop_routes = |argv: &[String]| {
            if argv.last().is_some_and(|arg| arg == "-alias") {
                mac.routes.borrow_mut().clear();
                mac.join(LAN);
            }
            Ok(())
        };
        let owner = |if_name: &str, net: &IpNet| mac.owner(if_name, net);
        host.apply_routes_with(&routes, owner, |argv, _| mac.route(argv), drop_routes)
            .unwrap();
        assert!(host.installed_routes.is_empty() && host.routes_follow_lan());
        mac.leave();
        mac.apply(&mut host, &routes);
        assert_eq!(mac.interface(LAN).as_deref(), Some("utun9"));
    }

    /// macOS may have given the prefix of one of our routes to another interface. A change of the
    /// routes and a stop leave that route alone, and also one whose owner nobody can tell. The
    /// latter stays on the list.
    #[test]
    fn only_a_route_of_our_own_is_deleted() {
        let owner = |if_name: &str, net: &IpNet| {
            assert_eq!(if_name, "utun9");
            match net.to_string().as_str() {
                "192.168.1.0/24" => RouteOwner::Other("en0".into()),
                "10.9.0.0/16" => RouteOwner::Ours,
                "10.8.0.0/16" => RouteOwner::Missing,
                "10.7.0.0/16" => RouteOwner::Unknown,
                other => panic!("nobody asks for {other}"),
            }
        };
        let log = std::cell::RefCell::new(Vec::new());
        let route = |argv: &[String], _| {
            log.borrow_mut().push(argv.join(" "));
            Ok(())
        };
        let unknown = ["10.7.0.0/16".parse::<IpNet>().unwrap()];
        for stop in [true, false] {
            let mut host = TestDir::new().host();
            let subnets = [
                "192.168.1.0/24",
                "10.9.0.0/16",
                "10.8.0.0/16",
                "10.7.0.0/16",
            ];
            let mut routes = accepting(&subnets);
            routes.routed.push("100.64.0.2/32".parse().unwrap());
            apply_routes(&mut host, &routes, |_| None).1.unwrap();
            if stop {
                host.teardown_routes_with(owner, route, |_| Ok(()));
            } else {
                let result = host.apply_routes_with(&accepting(&[]), owner, route, |_| Ok(()));
                let error = result.unwrap_err();
                assert!(error.should_retry() && error.routes_in_place(), "{error}");
            }
            assert_eq!(
                log.take(),
                [
                    "-n -q delete -inet 10.9.0.0/16 -interface utun9",
                    "-n -q delete -inet 100.64.0.2/32 -interface utun9",
                ]
            );
            assert_eq!(host.installed_routes.installed(), unknown);
            // The next try has an answer.
            let (log, result) = apply_routes(&mut host, &accepting(&[]), |_| None);
            result.unwrap();
            assert_eq!(log, ["-n -q delete -inet 10.7.0.0/16 -interface utun9"]);
        }
    }

    /// The rollback of an apply does not delete a route that was refused, because it is not ours.
    #[test]
    fn a_rollback_leaves_the_lan_route() {
        let mut host = TestDir::new().host();
        let routes = accepting(&["10.9.0.0/16", "192.168.1.0/24", "10.8.0.0/16"]);
        let (log, result) = apply_routes(&mut host, &routes, |line| match line {
            l if l.contains("add") && l.contains("192.168.1.0/24") => Some("File exists"),
            l if l.contains("add") && l.contains("10.8.0.0/16") => Some("no buffer"),
            _ => None,
        });
        result.unwrap_err();
        assert_eq!(
            log[3..],
            ["-n -q delete -inet 10.9.0.0/16 -interface utun9"]
        );
        assert!(host.installed_routes.is_empty());
    }

    /// Output as printed by macOS 27.2.
    #[test]
    fn the_owner_of_a_route_is_read_from_route_get() {
        let get = |destination: &str, mask: &str, interface: &str| {
            format!(
                "   route to: 192.168.4.0\ndestination: {destination}\n       mask: {mask}\n  \
                 interface: {interface}\n      flags: <UP,DONE,CLONING,STATIC>\n recvpipe  \
                 sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n       0 \
                 0         0         0         0         0      1500      -291 \n"
            )
        };
        let owner =
            |output: &str, net: &str| route_owner("utun9", &net.parse().unwrap(), true, output, "");
        let other = |name: &str| RouteOwner::Other(name.into());
        let lan = get("192.168.4.0", "255.255.252.0", "en0");
        assert_eq!(owner(&lan, "192.168.4.0/22"), other("en0"));
        assert_eq!(owner(&lan, "192.168.4.0/24"), RouteOwner::Missing);
        assert_eq!(owner(&lan, "192.168.8.0/22"), RouteOwner::Missing);
        let ours = get("192.168.4.0", "255.255.252.0", "utun9");
        assert_eq!(owner(&ours, "192.168.4.0/22"), RouteOwner::Ours);
        let longer = get("192.168.4.0", "255.255.252.0", "utun91");
        assert_eq!(owner(&longer, "192.168.4.0/22"), other("utun91"));
        let default = get("default", "default", "en0");
        assert_eq!(owner(&default, "10.9.9.0/24"), RouteOwner::Missing);
        assert_eq!(owner(&default, "0.0.0.0/8"), RouteOwner::Missing);
        let v6 = get("2001:db8:1::", "ffff:ffff:ffff:ffff::", "en1");
        assert_eq!(owner(&v6, "2001:db8:1::/64"), other("en1"));
        assert_eq!(owner(&v6, "2001:db8:1::/48"), RouteOwner::Missing);
        let v6_default = get("::", "default", "en0");
        assert_eq!(owner(&v6_default, "2001:db8:1::/64"), RouteOwner::Missing);
        let zone = get("fe80::%en0", "ffff:ffff:ffff:ffff::", "en0");
        assert_eq!(owner(&zone, "fe80::/64"), other("en0"));
        assert_eq!(owner(&zone, "2001:db8:1::/64"), RouteOwner::Missing);
        let host = "destination: 192.0.2.1\n  interface: en0\n      flags: <UP,HOST,DONE>\n";
        assert_eq!(owner(host, "192.0.2.1/32"), other("en0"));
        assert_eq!(owner(host, "192.0.2.1/24"), RouteOwner::Missing);

        // Nothing that `route` prints today.
        for output in [
            "",
            "destination: 10.9.9.0\n  interface: en0\n      flags: <UP,DONE>\n",
            &get("somewhere", "255.255.255.0", "en0"),
            &get("10.9.9.0", "255.0.255.0", "en0"),
            "destination: 10.9.9.0\n       mask: 255.255.255.0\n",
        ] {
            assert_eq!(
                owner(output, "10.9.9.0/24"),
                RouteOwner::Unknown,
                "{output}"
            );
        }
        let failed = |success, stdout: &str, stderr: &str| {
            route_owner(
                "utun9",
                &"192.168.4.0/22".parse().unwrap(),
                success,
                stdout,
                stderr,
            )
        };
        let socket = "route: writing to routing socket: ";
        let missing = format!("{socket}not in table\n");
        assert_eq!(failed(true, "", &missing), RouteOwner::Missing);
        let refused = format!("{socket}Operation not permitted\n");
        assert_eq!(failed(true, "", &refused), RouteOwner::Unknown);
        for stdout in [&ours, &lan, ""] {
            assert_eq!(failed(false, stdout, &missing), RouteOwner::Unknown);
        }
        assert_eq!(
            route_get_argv(&"2001:db8:1::/64".parse().unwrap()).join(" "),
            "-n get -inet6 2001:db8:1::/64"
        );
    }

    /// Reads this Mac's own networks and the routes macOS made for them. Changes nothing.
    ///
    /// Not with the others: a process that starts has the open lock files of all tests for a moment.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "starts processes; run it on its own"]
    fn macos_tells_who_has_the_route_of_a_real_lan() {
        let lans = crate::external_lan_subnets("utun-none").unwrap();
        let owners: Vec<_> = (lans.iter())
            .map(|net| run_route_get("utun-none", net))
            .collect();
        assert!(!owners.contains(&RouteOwner::Unknown), "{owners:?}");
        let has_lan = owners.iter().any(|o| matches!(o, RouteOwner::Other(_)));
        assert!(lans.is_empty() || has_lan, "{lans:?}: {owners:?}");
        // No route is exactly this one.
        let nowhere = "198.51.100.64/29".parse().unwrap();
        assert_eq!(run_route_get("utun-none", &nowhere), RouteOwner::Missing);
    }

    fn v6_node(addr: Option<&str>) -> HostRoutes {
        HostRoutes {
            if_name: "utun9".into(),
            self_v4: "100.64.0.1/32".parse().unwrap(),
            self_v6: addr.map(|a| format!("{a}/128").parse().unwrap()),
            routed_v6: vec!["::/0".parse().unwrap()],
            ..HostRoutes::default()
        }
    }

    /// Apply `routes` to a fake host. `refuse` answers each command with the error to give it.
    fn apply_routes(
        host: &mut MacOsHostNet,
        routes: &HostRoutes,
        refuse: impl Fn(&str) -> Option<&'static str>,
    ) -> (Vec<String>, Result<(), HostNetError>) {
        let log = std::cell::RefCell::new(Vec::new());
        let run = |argv: &[String]| {
            let line = argv.join(" ");
            let error = refuse(&line);
            log.borrow_mut().push(line);
            error.map_or(Ok(()), |e| Err(HostNetError::Route(e.into())))
        };
        let result =
            host.apply_routes_with(routes, |_, _| RouteOwner::Ours, |argv, _| run(argv), run);
        (log.into_inner(), result)
    }

    /// The node's own IPv6 address goes on before the routes, once. When it changes, the new one
    /// goes on first, and the IPv6 routes are added again after the old one came off.
    #[test]
    fn the_nodes_ipv6_address_is_on_the_interface() {
        let mut host = TestDir::new().host();
        let one = v6_node(Some("fd7a::1"));
        let (log, result) = apply_routes(&mut host, &one, |_| None);
        result.unwrap();
        assert_eq!(
            log,
            [
                "utun9 inet6 fd7a::1/128 fd7a::1",
                "-n -q add -inet6 ::/1 -interface utun9",
                "-n -q add -inet6 8000::/1 -interface utun9",
            ]
        );
        let (log, result) = apply_routes(&mut host, &one, |_| None);
        result.unwrap();
        assert!(log.is_empty(), "nothing changed: {log:?}");

        // One route survived the change of address, the other did not.
        let (log, result) = apply_routes(&mut host, &v6_node(Some("fd7a::2")), |line| {
            line.contains("add -inet6 ::/1").then_some("File exists")
        });
        result.unwrap();
        assert_eq!(
            log,
            [
                "utun9 inet6 fd7a::2/128 fd7a::2",
                "utun9 inet6 fd7a::1/128 -alias",
                "-n -q add -inet6 ::/1 -interface utun9",
                "-n -q add -inet6 8000::/1 -interface utun9",
            ]
        );

        let log = std::cell::RefCell::new(Vec::new());
        let run = |argv: &[String]| {
            log.borrow_mut().push(argv.join(" "));
            Ok(())
        };
        host.teardown_routes_with(|_, _| RouteOwner::Ours, |argv, _| run(argv), run);
        assert_eq!(
            log.into_inner(),
            [
                "-n -q delete -inet6 ::/1 -interface utun9",
                "-n -q delete -inet6 8000::/1 -interface utun9",
                "utun9 inet6 fd7a::2/128 -alias",
            ]
        );
    }

    /// A route that is lost with the old address and cannot be put back is an error, and the next
    /// apply adds it.
    #[test]
    fn an_ipv6_route_lost_with_the_old_address_is_added_by_the_next_apply() {
        let mut host = TestDir::new().host();
        let two = v6_node(Some("fd7a::2"));
        let one = v6_node(Some("fd7a::1"));
        apply_routes(&mut host, &one, |_| None).1.unwrap();
        let (_, result) = apply_routes(&mut host, &two, |line| {
            line.contains("add -inet6 8000::/1").then_some("no buffer")
        });
        let error = result.unwrap_err();
        assert!(!error.routes_in_place(), "8000::/1 is missing: {error}");
        assert!(error.to_string().contains("8000::/1"), "{error}");
        let mut resolvers = primary();
        resolvers
            .nameservers
            .push("fd7a:115c:a1e0::53".parse().unwrap());
        let in_reach = |host: &MacOsHostNet| host.dns_in_reach(&resolvers).nameservers.len();
        assert_eq!(in_reach(&host), 1, "no route to the IPv6 nameserver");
        let (log, result) = apply_routes(&mut host, &two, |_| None);
        result.unwrap();
        assert_eq!(log, ["-n -q add -inet6 8000::/1 -interface utun9"]);
        assert_eq!(in_reach(&host), 2);

        // A command that did not run says nothing about the route. It stays tracked, no nameserver
        // relies on it, and the next apply tries it again.
        let tracked = host.installed_routes.installed().to_vec();
        let no_route = |argv: &[String], _| match argv.contains(&"add".to_owned()) {
            true => Err(HostNetError::Io(io::ErrorKind::WouldBlock.into())),
            false => Ok(()),
        };
        host.apply_routes_with(&one, |_, _| RouteOwner::Ours, no_route, |_| Ok(()))
            .unwrap_err();
        assert_eq!(host.installed_routes.installed(), tracked);
        assert_eq!(in_reach(&host), 1);
        let (log, result) = apply_routes(&mut host, &one, |_| Some("File exists"));
        result.unwrap();
        assert_eq!(
            log,
            [
                "-n -q add -inet6 ::/1 -interface utun9",
                "-n -q add -inet6 8000::/1 -interface utun9",
            ]
        );
        assert_eq!(in_reach(&host), 2);
        assert!(apply_routes(&mut host, &one, |_| None).0.is_empty());
        apply_routes(&mut host, &two, |_| None).1.unwrap();

        // A missing route also wins over a route that could not be deleted.
        let mut three = v6_node(Some("fd7a::3"));
        three.routed_v6.push("2001:db8::/32".parse().unwrap());
        apply_routes(&mut host, &three, |_| None).1.unwrap();
        let (_, result) = apply_routes(&mut host, &one, |line| {
            (line.contains("delete") || line.contains("add -inet6 ::/1")).then_some("no buffer")
        });
        assert!(!result.unwrap_err().routes_in_place());
    }

    /// An apply skips a route that it takes for installed. A selected exit node needs its routes, so
    /// they go in again. One that is not there for sure does not count, in either family.
    #[test]
    fn exit_routes_that_another_program_deleted_go_in_again() {
        let mut host = TestDir::new().host();
        let mut exit = v6_node(None);
        exit.routed = vec![
            "0.0.0.0/0".parse().unwrap(),
            "192.0.2.0/24".parse().unwrap(),
        ];
        apply_routes(&mut host, &exit, |_| None).1.unwrap();
        assert!(host.has_exit_routes());

        let log = std::cell::RefCell::new(Vec::new());
        host.restore_exit_routes_with(|argv, _| {
            log.borrow_mut().push(argv.join(" "));
            Err(HostNetError::Route("File exists".into()))
        });
        let log = log.into_inner();
        assert_eq!(log.len(), 4, "only the exit routes: {log:?}");
        assert!(host.has_exit_routes());

        for lost in ["0.0.0.0/1", "8000::/1"] {
            for error in [
                || HostNetError::Route("no buffer".into()),
                || HostNetError::Io(io::ErrorKind::WouldBlock.into()),
            ] {
                host.restore_exit_routes_with(|argv, _| match argv.iter().any(|a| a == lost) {
                    true => Err(error()),
                    false => Ok(()),
                });
                assert!(!host.has_exit_routes(), "{lost} is missing");
                let (log, result) = apply_routes(&mut host, &exit, |_| None);
                result.unwrap();
                assert!(
                    log.iter().any(|line| line.contains(lost)),
                    "{lost}: {log:?}"
                );
                assert!(host.has_exit_routes());
            }
        }

        // The route may still be there after any error, so a clear deletes it. One whose delete fails
        // does not go in again.
        let mut cleared = exit.clone();
        cleared.routed.remove(0);
        cleared.routed_v6.clear();
        host.restore_exit_routes_with(|_, _| Err(HostNetError::Route("no buffer".into())));
        let stuck = |line: &str| line.contains("delete -inet6 ::/1").then_some("no buffer");
        let (log, result) = apply_routes(&mut host, &cleared, stuck);
        assert!(matches!(result, Err(HostNetError::RouteCleanup(_))));
        assert_eq!(log.len(), 4, "{log:?}");
        assert!(log.iter().all(|line| line.contains("delete")), "{log:?}");
        let (log, result) = apply_routes(&mut host, &cleared, |_| None);
        result.unwrap();
        assert_eq!(log, ["-n -q delete -inet6 ::/1 -interface utun9"]);

        // The old address can take a route along whose delete failed.
        exit.self_v6 = Some("fd7a::1/128".parse().unwrap());
        apply_routes(&mut host, &exit, |_| None).1.unwrap();
        cleared.self_v6 = Some("fd7a::2/128".parse().unwrap());
        apply_routes(&mut host, &cleared, stuck).1.unwrap_err();
        exit.self_v6 = cleared.self_v6;
        assert!(!host.has_exit_routes());
        let (log, result) = apply_routes(&mut host, &exit, |_| None);
        result.unwrap();
        assert!(log.iter().any(|l| l.contains("add -inet6 ::/1")), "{log:?}");

        // A selection puts back the exit routes, and no subnet that is no longer wanted.
        host.installed_routes
            .record("utun9", "2001:db8::/32".parse().unwrap());
        host.unsure.push("2001:db8::/32".parse().unwrap());
        host.restore_exit_routes_with(|argv, _| {
            assert!(!argv.concat().contains("2001:db8"), "{argv:?}");
            Ok(())
        });
        assert_eq!(host.unsure.len(), 1);
    }

    /// Taking the new address off again in a rollback can drop the IPv6 routes too. Without them
    /// the traffic for an exit node would leave outside the tunnel.
    #[test]
    fn a_rolled_back_address_does_not_cost_the_ipv6_routes() {
        const LAN: &str = "192.0.2.0/24";
        let mut host = TestDir::new().host();
        apply_routes(&mut host, &v6_node(Some("fd7a::1")), |_| None)
            .1
            .unwrap();
        let mut next = v6_node(Some("fd7a::2"));
        next.routed = vec![LAN.parse().unwrap()];
        let refused = |line: &str| line.contains(LAN).then_some("no buffer");
        let (log, result) = apply_routes(&mut host, &next, refused);
        assert!(matches!(result, Err(HostNetError::Route(_))));
        let rollback = log
            .iter()
            .position(|l| l == "utun9 inet6 fd7a::2/128 -alias");
        assert_eq!(
            log[rollback.expect("the new address comes off") + 1..],
            [
                "-n -q add -inet6 ::/1 -interface utun9",
                "-n -q add -inet6 8000::/1 -interface utun9",
            ]
        );

        // One that cannot be put back is added by the next apply.
        apply_routes(&mut host, &next, |line| {
            (line.contains(LAN) || line.contains(" 8000::/1")).then_some("no buffer")
        })
        .1
        .unwrap_err();
        let (log, result) = apply_routes(&mut host, &v6_node(Some("fd7a::1")), |_| None);
        result.unwrap();
        assert_eq!(log, ["-n -q add -inet6 8000::/1 -interface utun9"]);

        // Nothing came off, so nothing is added again.
        let mut same = v6_node(Some("fd7a::1"));
        same.routed = next.routed.clone();
        let (log, _) = apply_routes(&mut host, &same, refused);
        assert!(!log.iter().any(|l| l.contains("inet6")), "{log:?}");
    }

    /// A refused address leaves the routes in and is tried again. Refused routes take the new
    /// address off again.
    #[test]
    fn a_refused_ipv6_address_keeps_the_routes() {
        let mut host = TestDir::new().host();
        let one = v6_node(Some("fd7a::1"));
        let (log, result) = apply_routes(&mut host, &one, |line| {
            line.contains(" inet6 ").then_some("no buffer")
        });
        let error = result.unwrap_err();
        assert!(matches!(error, HostNetError::Address(_)), "{error}");
        assert!(error.routes_in_place());
        assert_eq!(log.len(), 3);
        let (log, result) = apply_routes(&mut host, &one, |_| None);
        result.unwrap();
        assert_eq!(log, ["utun9 inet6 fd7a::1/128 fd7a::1"]);

        let mut host = TestDir::new().host();
        let (log, result) = apply_routes(&mut host, &one, |line| {
            line.contains(" add ").then_some("File exists")
        });
        assert!(matches!(result, Err(HostNetError::Route(_))));
        assert_eq!(log.last().unwrap(), "utun9 inet6 fd7a::1/128 -alias");
        assert!(host.address.is_empty());
    }

    /// Both kinds of resolver settings name the IPv6 nameserver only while the interface has the
    /// node's IPv6 address.
    #[test]
    fn an_ipv6_nameserver_needs_the_ipv6_address() {
        for addr in [None, Some("fd7a::1")] {
            let dir = TestDir::new();
            let mut host = dir.host();
            apply_routes(&mut host, &v6_node(addr), |_| None).1.unwrap();
            let v6 = "fd7a:115c:a1e0::53";
            let mut split = dns(&[], &["ts.net"]);
            split.nameservers.push(v6.parse().unwrap());
            apply(&mut host, &split);
            let file = &dir.files()["ts.net"];
            assert!(file.contains("nameserver 100.100.100.100\n"));
            assert_eq!(file.contains(v6), addr.is_some(), "{file}");

            let mut primary = primary();
            primary.nameservers.push(v6.parse().unwrap());
            let scripts = apply(&mut host, &primary).join("");
            assert!(scripts.contains("ServerAddresses * 100.100.100.100"));
            assert_eq!(scripts.contains(v6), addr.is_some(), "{scripts}");
        }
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
    fn scutil_remove_script_exact() {
        assert_eq!(
            scutil_remove_script(&dns_key("utun9")),
            "open\nremove State:/Network/Service/tailscale-rs-utun9/DNS\nquit\n"
        );
    }

    const OTHER: &str = "# Added by tailscale-rs\n# Interface utun5\nnameserver 100.100.100.100\n";

    fn on(if_name: &str, mut config: HostDns) -> HostDns {
        config.if_name = if_name.to_owned();
        config
    }

    // Two nodes on one Mac: each changes and removes only its own settings.
    #[test]
    fn one_nodes_stop_leaves_the_others_settings() {
        let dir = TestDir::new();
        let (mut five, mut nine) = (dir.host(), dir.host());
        apply(
            &mut five,
            &on(
                "utun5",
                dns(&["five.example"], &["five.example", "shared.example"]),
            ),
        );
        let of_five = files(&[
            ("five.example", OTHER),
            ("shared.example", OTHER),
            (
                "utun5.search.tailscale",
                "# Added by tailscale-rs\n# Interface utun5\nsearch five.example\n",
            ),
        ]);
        assert_eq!(dir.files(), of_five);

        // The second node gets its own domains, and the first keeps the one both want.
        apply(&mut nine, &dns(&[], &["nine.example", "shared.example"]));
        let mut both = of_five.clone();
        both.insert("nine.example".to_owned(), OURS.to_owned());
        assert_eq!(dir.files(), both);

        // A primary resolver, and then the stop, of the second node touch only its settings.
        let scripts = apply(&mut nine, &primary());
        assert!(scripts[0].ends_with("set State:/Network/Service/tailscale-rs-utun9/DNS\nquit\n"));
        assert_eq!(dir.files(), of_five);
        assert_eq!(
            stop(&mut nine, &["utun5"]),
            [remove_own_key(), scutil_list_script()]
        );
        assert_eq!(dir.files(), of_five);

        // With the first node gone, its domains are free, although it never cleaned up.
        drop(five);
        apply(&mut nine, &dns(&[], &["shared.example"]));
        assert_eq!(dir.files()["shared.example"], OURS);
    }

    /// Stop `host` while `scutil` has the keys of `interfaces`, and return the scripts it got.
    fn stop(host: &mut MacOsHostNet, interfaces: &[&str]) -> Vec<String> {
        let mut scripts = Vec::new();
        host.stop_dns_with(|script| {
            scripts.push(script.to_owned());
            if script == scutil_list_script() {
                let keys = interfaces.iter().enumerate();
                let list = keys.map(|(n, i)| format!("  subKey [{n}] = {}\n", dns_key(i)));
                return Ok(output(&list.collect::<String>(), ""));
            }
            Ok(output("", ""))
        })
        .unwrap();
        scripts
    }

    // Two nodes, the first with a primary resolver. It is killed, and then the second stops: nobody
    // is left to remove the settings of the first later.
    #[test]
    fn the_last_stop_removes_what_a_killed_node_left() {
        let dir = TestDir::new();
        let (mut five, mut nine) = (dir.host(), dir.host());
        apply(&mut five, &on("utun5", primary()));
        apply(&mut nine, &dns(&[], &["nine.example"]));
        dir.put("five.example", OTHER);
        let own = remove_own_key();
        let list = scutil_list_script();
        let killed = five.node.take();
        drop(killed);
        assert_eq!(
            stop(&mut nine, &["utun5"]),
            [own, list, scutil_remove_script(&dns_key("utun5"))]
        );
        assert!(dir.files().is_empty());
        assert!(!nine.locks.node_runs("utun9"));
    }

    // While another node changes the settings, neither an install nor a clean-up touches them.
    #[test]
    fn changes_wait_for_each_other() {
        let dir = TestDir::new();
        dir.put("dead.example", OTHER);
        let before = dir.files();
        let mut host = dir.host();
        apply(&mut host, &withdrawal());
        let changing = dir.hold(DNS_LOCK);
        let no_scutil = |script: &str| -> Result<Output, HostNetError> { panic!("ran {script}") };
        assert!(host.clean_up_dns_with(no_scutil).is_err());
        assert!(host.apply_dns_with(&primary(), no_scutil).is_err());
        assert!(
            host.apply_dns_with(&dns(&[], &["ts.net"]), no_scutil)
                .is_err()
        );
        assert!(host.apply_dns_with(&withdrawal(), no_scutil).is_err());
        assert_eq!(dir.files(), before);

        // An ordinary change does not wait as long as a clean-up: it holds up an async worker.
        host.locks.wait = APPLY_LOCK_WAIT;
        host.locks.clean_up_wait = LOCK_WAIT;
        let started = Instant::now();
        assert!(host.apply_dns_with(&primary(), no_scutil).is_err());
        assert!(started.elapsed() < LOCK_WAIT / 2, "{:?}", started.elapsed());

        // With time to wait, it goes on as soon as the other one is done.
        host.locks.wait = LOCK_WAIT;
        std::thread::scope(|scope| {
            let install = scope.spawn(|| apply(&mut host, &dns(&[], &["ts.net"])));
            drop(changing);
            install.join().unwrap();
        });
        assert_eq!(dir.files()["ts.net"], OURS);
    }

    // A node was killed, and the last other one stops while a clean-up is under way. The stop changes
    // nothing until that ends, and then finishes the work.
    #[test]
    fn the_last_stop_waits_for_a_change_by_another_process() {
        let dir = TestDir::new();
        let mut nine = dir.host();
        apply(&mut nine, &dns(&[], &["nine.example"]));
        dir.put("five.example", OTHER);
        let before = dir.files();
        nine.locks.stop_wait = STOP_LOCK_WAIT;
        let waited = nine.locks.waited.clone();
        let changing = dir.hold(DNS_LOCK);
        std::thread::scope(|scope| {
            let stopping = scope.spawn(|| stop(&mut nine, &["utun5"]));
            while !waited.load(std::sync::atomic::Ordering::Acquire) {
                assert!(!stopping.is_finished(), "it did not wait");
                std::thread::yield_now();
            }
            assert_eq!(dir.files(), before);
            drop(changing);
            assert_eq!(
                stopping.join().unwrap(),
                [
                    remove_own_key(),
                    scutil_list_script(),
                    scutil_remove_script(&dns_key("utun5"))
                ]
            );
        });
        assert!(dir.files().is_empty());
    }

    // The other process is alive but stuck.
    #[test]
    fn a_stop_that_never_gets_the_lock_removes_its_own_settings() {
        let dir = TestDir::new();
        let mut nine = dir.host();
        apply(&mut nine, &dns(&[], &["nine.example"]));
        dir.put("five.example", OTHER);
        let before = dir.files();
        nine.locks.stop_wait = LOCK_RETRY * 3;
        let _stuck = dir.hold(DNS_LOCK);
        let started = Instant::now();
        let mut scripts = Vec::new();
        let result = nine.stop_dns_with(|script| {
            assert!(started.elapsed() >= LOCK_RETRY * 3, "too early");
            assert_eq!(dir.files(), before);
            scripts.push(script.to_owned());
            Ok(output("", ""))
        });
        assert!(matches!(result, Err(HostNetError::Dns(_))));
        assert_eq!(scripts, [remove_own_key()]);
        assert_eq!(dir.files(), files(&[("five.example", OTHER)]));
        assert!(!dir.host().locks.node_runs("utun9"));
    }

    // Only the header makes a file ours.
    #[test]
    fn a_file_is_not_ours_by_its_name() {
        let dir = TestDir::new();
        let names = [
            ".tailscale-rs.tmp",
            ".tailscale-rs.admin.tmp",
            ".tailscale-rs.utun9.tmp",
            "utun9.search.tailscale",
        ];
        for name in names {
            dir.put(name, ADMIN);
        }
        let before = dir.files();
        let mut host = dir.host();
        host.clean_up_dns_with(|_| Ok(output("", ""))).unwrap();
        apply(&mut host, &dns(&["corp.example"], &["ts.net"]));
        stop(&mut host, &[]);
        assert_eq!(dir.files(), before);
    }

    // Who can write to the lock directory can take away the settings of any node.
    #[cfg(unix)]
    #[test]
    fn a_lock_directory_others_control_is_refused() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let refused = |dir: &TestDir, what: &str| {
            dir.put("dead.example", OTHER);
            let before = dir.files();
            let mut host = dir.host();
            let no_scutil =
                |script: &str| -> Result<Output, HostNetError> { panic!("ran {script}") };
            let clean_up = host.clean_up_dns_with(no_scutil);
            let install = host.apply_dns_with(&dns(&[], &["ts.net"]), no_scutil);
            for result in [clean_up, install] {
                let error = result.expect_err(what).to_string();
                assert!(
                    error.contains("nobody else can write to"),
                    "{what}: {error}"
                );
            }
            assert_eq!(dir.files(), before, "{what}");
        };
        for mode in [0o720, 0o702, 0o777] {
            let dir = TestDir::new();
            let locks = dir.0.join("locks");
            fs::create_dir(&locks).unwrap();
            fs::set_permissions(&locks, fs::Permissions::from_mode(mode)).unwrap();
            refused(&dir, &format!("{mode:o}"));
        }
        let dir = TestDir::new();
        let elsewhere = dir.0.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&elsewhere, dir.0.join("locks")).unwrap();
        refused(&dir, "a symlink");
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        // The root directory belongs to somebody else, unless the tests run as root.
        // SAFETY: always succeeds and touches no memory.
        if unsafe { libc::geteuid() } != 0 {
            let mut locks = dir.host().locks;
            locks.dir = "/".into();
            assert!(locks.trusted_dir().is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn lock_files_are_opened_without_following_a_symlink() {
        let dir = TestDir::new();
        let mut host = dir.host();
        apply(&mut host, &withdrawal());
        drop(dir.hold(DNS_LOCK));
        let target = dir.0.join("target");
        fs::write(&target, "").unwrap();
        for name in ["node-utun5.lock", "node-utun9.lock"] {
            std::os::unix::fs::symlink(&target, dir.0.join("locks").join(name)).unwrap();
        }
        // A node whose lock cannot be looked at keeps its settings.
        assert!(host.locks.node_runs("utun5"));
        let result = host.apply_dns_with(&dns(&[], &["ts.net"]), |script| panic!("ran {script}"));
        assert!(matches!(result, Err(HostNetError::Dns(_))));
    }

    // The old owner of an interface name may still be on its way out.
    #[test]
    fn settings_need_the_lock_of_the_interface() {
        let dir = TestDir::new();
        let mut host = dir.host();
        let leaving = dir.hold(&node_lock("utun9"));
        let result = host.apply_dns_with(&dns(&[], &["ts.net"]), |script| panic!("ran {script}"));
        assert!(matches!(result, Err(HostNetError::Dns(_))));
        assert!(dir.files().is_empty());
        drop(leaving);
        apply(&mut host, &dns(&[], &["ts.net"]));
        // Held from here on, also without settings.
        apply(&mut host, &withdrawal());
        assert!(host.locks.node_runs("utun9"));
        drop(host);
        assert!(!dir.host().locks.node_runs("utun9"));
    }

    #[test]
    fn a_node_whose_lock_cannot_be_opened_counts_as_running() {
        let dir = TestDir::new();
        dir.put("ts.net", OTHER);
        drop(dir.hold(DNS_LOCK));
        fs::create_dir(dir.0.join("locks").join(node_lock("utun5"))).unwrap();
        let mut host = dir.host();
        apply(&mut host, &dns(&[], &["ts.net", "nine.example"]));
        let both = files(&[("nine.example", OURS), ("ts.net", OTHER)]);
        assert_eq!(dir.files(), both);
        host.clean_up_dns_with(|_| Ok(output("", ""))).unwrap();
        assert_eq!(dir.files(), both);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_open_the_locks() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TestDir::new();
        let _held = dir.hold(DNS_LOCK);
        for (path, want) in [("locks", 0o700), ("locks/dns.lock", 0o600)] {
            let mode = fs::metadata(dir.0.join(path)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, want, "{path}");
        }
    }

    // The next start after a crash: the settings of nodes that no longer run go, and so do those of
    // versions that did not name the interface. A running node keeps its settings.
    #[test]
    fn clean_up_removes_only_the_settings_of_nodes_that_are_gone() {
        let old = "# Added by tailscale-rs\nnameserver 100.100.100.100\n";
        let odd = "# Added by tailscale-rs\n# Interface ../x\nnameserver 100.100.100.100\n";
        let dir = TestDir::new();
        for (name, contents) in [
            ("live.example", OTHER),
            ("dead.example", OURS),
            ("old.example", old),
            // Left by an older version that was killed.
            (".tailscale-rs.tmp", old),
            ("odd.example", odd),
            ("admin.example", ADMIN),
        ] {
            dir.put(name, contents);
        }
        let _runs = dir.hold(&node_lock("utun5"));
        // Its process ended, and the file stays.
        drop(dir.hold(&node_lock("utun9")));
        let mut scripts = Vec::new();
        dir.host()
            .clean_up_dns_with(|script| {
                scripts.push(script.to_owned());
                Ok(output(
                    if script == scutil_list_script() {
                        "  subKey [0] = State:/Network/Service/tailscale-rs/DNS\n  \
                         subKey [1] = State:/Network/Service/tailscale-rs-utun5/DNS\n  \
                         subKey [2] = State:/Network/Service/tailscale-rs-utun9/DNS\n  \
                         subKey [3] = State:/Network/Service/tailscale-rsx/DNS\n"
                    } else {
                        ""
                    },
                    "",
                ))
            })
            .unwrap();
        assert_eq!(
            scripts,
            [
                scutil_list_script(),
                scutil_remove_script("State:/Network/Service/tailscale-rs/DNS"),
                remove_own_key(),
            ]
        );
        assert_eq!(
            dir.files(),
            files(&[("admin.example", ADMIN), ("live.example", OTHER),])
        );
    }

    #[test]
    fn clean_up_without_leftovers_only_looks() {
        let dir = TestDir::new();
        let mut scripts = Vec::new();
        dir.host()
            .clean_up_dns_with(|script| {
                scripts.push(script.to_owned());
                Ok(output("  no keys.\n", ""))
            })
            .unwrap();
        assert_eq!(scripts, [scutil_list_script()]);
    }

    #[test]
    fn an_interface_name_that_is_not_safe_is_refused() {
        for name in ["", "../x", "utun9\nremove x"] {
            let dir = TestDir::new();
            let result = dir
                .host()
                .apply_dns_with(&on(name, dns(&[], &["ts.net"])), |script| {
                    panic!("{name:?} ran scutil: {script}")
                });
            assert!(matches!(result, Err(HostNetError::Dns(_))), "{name:?}");
            assert!(dir.files().is_empty());
        }
    }
}

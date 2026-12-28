//! Local accounts: who a session runs as, and how its process becomes that user.

use std::{ffi::CString, io, os::unix::ffi::OsStrExt as _, path::PathBuf, time::Duration};

use nix::unistd::{Gid, Uid, User};
use tokio::sync::Semaphore;

/// Default shell used when a resolved user has no shell set in the passwd database.
const DEFAULT_SHELL: &str = "/bin/sh";

/// The longest user name to look up (Go `checkGetentInput`, `util/osuser/user.go:145-167`).
const MAX_NAME_LEN: usize = if cfg!(target_os = "linux") { 256 } else { 32 };

/// The most groups `setgroups` takes on Apple targets. Go cuts the list there too
/// (`ssh/tailssh/incubator.go:1432-1442`).
#[cfg(target_vendor = "apple")]
const APPLE_MAX_GROUPS: usize = 16;

/// The resolved local-user facts needed to spawn and privilege-drop into a login shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedUser {
    /// Unix login name.
    pub(super) name: String,
    /// Numeric user id to `setuid` to.
    pub(super) uid: Uid,
    /// Numeric primary group id to `setgid` to.
    pub(super) gid: Gid,
    /// Home directory: `$HOME`, and where the shell starts if the user may enter it.
    pub(super) home: PathBuf,
    /// Login shell to exec (falls back to [`DEFAULT_SHELL`] if the passwd entry is empty).
    pub(super) shell: PathBuf,
}

impl ResolvedUser {
    /// Whether this is the superuser, under whatever name (Go `isRootUser`,
    /// `ssh/tailssh/user_unix.go:30-43`).
    pub(super) fn is_root(&self) -> bool {
        self.name == "root" || self.uid.is_root()
    }
}

impl From<User> for ResolvedUser {
    fn from(user: User) -> Self {
        Self {
            name: user.name,
            uid: user.uid,
            gid: user.gid,
            home: user.dir,
            shell: if user.shell.as_os_str().is_empty() {
                PathBuf::from(DEFAULT_SHELL)
            } else {
                user.shell
            },
        }
    }
}

/// Look `name` up in the passwd database. A name that is a number is a user ID, as in Go
/// (`userLookup`, `ssh/tailssh/user.go:27-41`). `Ok(None)` means that there is no such account, and
/// `Err` that the database did not answer.
fn lookup_blocking(name: &str) -> io::Result<Option<ResolvedUser>> {
    let valid = (1..=MAX_NAME_LEN).contains(&name.len())
        && !name.starts_with('-')
        && !name
            .chars()
            .any(|c| c < ' ' || c == '\x7f' || c == char::REPLACEMENT_CHARACTER);
    if !valid {
        return Ok(None);
    }
    // `u32` also parses a leading `+`, which is not a user ID.
    let uid = name
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| name.parse().ok())
        .flatten();
    let user = match uid {
        Some(uid) => User::from_uid(Uid::from_raw(uid)),
        None => User::from_name(name),
    };
    Ok(user?.map(ResolvedUser::from))
}

/// How long the account database may take to answer. Go gives its `getent` call the same time, and then
/// asks the standard library (`util/osuser/user.go:163,187-201`).
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// The most questions of one kind that wait for the account database. Nobody can stop a thread that asks
/// it, so a question counts until its answer comes, also when nobody waits for that any more. This
/// limits the threads that a database without answers can hold.
const MAX_QUESTIONS: usize = 16;

/// The questions of logins, and of the shells that start.
static LOGINS: Semaphore = Semaphore::const_new(MAX_QUESTIONS);

/// The questions about clients that are in. They have their own places, so that logins cannot take them.
static CLIENTS: Semaphore = Semaphore::const_new(MAX_QUESTIONS);

/// The account database, for one kind of question. Every question is asked off the async threads,
/// because a directory service can take long to answer. After [`ANSWER_LIMIT`] the database counts as
/// one that did not answer.
#[derive(Debug, Clone, Copy)]
pub(super) struct Accounts {
    places: &'static Semaphore,
    limit: Duration,
    look_up: fn(&str) -> io::Result<Option<ResolvedUser>>,
}

impl Accounts {
    /// For a login, and for a shell that starts.
    pub(super) fn for_login() -> Self {
        Self {
            places: &LOGINS,
            limit: ANSWER_LIMIT,
            look_up: lookup_blocking,
        }
    }

    /// For a client that is in.
    pub(super) fn for_client() -> Self {
        Self {
            places: &CLIENTS,
            ..Self::for_login()
        }
    }

    /// One that answers with `look_up`.
    #[cfg(test)]
    pub(super) fn that(look_up: fn(&str) -> io::Result<Option<ResolvedUser>>) -> Self {
        Self {
            places: Box::leak(Box::new(Semaphore::new(MAX_QUESTIONS))),
            limit: ANSWER_LIMIT,
            look_up,
        }
    }

    async fn ask<T: Send + 'static>(
        &self,
        question: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let answer = async {
            let place = self.places.acquire().await.map_err(io::Error::other)?;
            let asking = move || {
                let _place = place;
                question()
            };
            let answer = tokio::task::spawn_blocking(asking).await;
            answer.map_err(io::Error::other)?
        };
        let late = |_| Err(io::Error::from(io::ErrorKind::TimedOut));
        tokio::time::timeout(self.limit, answer)
            .await
            .unwrap_or_else(late)
    }

    async fn lookup(&self, name: &str) -> io::Result<Option<ResolvedUser>> {
        let (name, look_up) = (name.to_owned(), self.look_up);
        self.ask(move || look_up(&name)).await
    }

    /// Resolve `local_user` against the local passwd database.
    ///
    /// **Fail-closed:** a missing entry and a lookup error both yield `Err`, so callers never proceed
    /// to spawn a shell for an unresolved user.
    pub(super) async fn resolve(&self, local_user: &str) -> io::Result<ResolvedUser> {
        match self.lookup(local_user).await {
            Ok(Some(user)) => Ok(user),
            Ok(None) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("ssh: local user {local_user:?} not found in passwd database"),
            )),
            Err(e) => Err(io::Error::other(format!(
                "ssh: resolving local user {local_user:?} failed: {e}"
            ))),
        }
    }

    /// Look up whether a policy's `"="` may map a client that asks for `name` to that account.
    pub(super) async fn may_run_as_itself(&self, name: &str, known: Option<bool>) -> bool {
        // gokrazy has no user database, and all its programs run as root. Go exempts it.
        if cfg!(target_os = "linux") && std::path::Path::new("/gokrazy").is_dir() {
            return true;
        }
        may_map_to(&self.lookup(name).await, known)
    }

    /// Look up whether `name` is still the account `at_login`. If not, this returns why.
    pub(super) async fn changed_since(
        &self,
        name: &str,
        at_login: &ResolvedUser,
    ) -> Option<String> {
        identity_change(name, &self.lookup(name).await, at_login)
    }

    /// The [`PrivDrop`] that makes a process become `at_login`, the account of `name` at the login.
    ///
    /// **Fail-closed:** the groups are found by name, so they can belong to another account by now. If
    /// `name` is no longer `at_login` after they were read, or the database does not say, this is an
    /// error, and no shell starts with the user of one account and the groups of another.
    pub(super) async fn priv_drop(
        &self,
        name: &str,
        at_login: &ResolvedUser,
    ) -> io::Result<PrivDrop> {
        let (name, at_login, look_up) = (name.to_owned(), at_login.clone(), self.look_up);
        self.ask(move || {
            let drop = PrivDrop::to(&at_login)?;
            match identity_change(&name, &Ok(look_up(&name)?), &at_login) {
                None => Ok(drop),
                Some(change) => Err(io::Error::other(format!("ssh: {change}"))),
            }
        })
        .await
    }
}

/// Whether a policy's `"="` may map a client to the account that `found` is the lookup of: only to
/// one that exists and is not the superuser (Go `mapLocalUser`,
/// `ssh/tailssh/tailssh.go:1749-1772`).
///
/// `known` is the answer from the login, for a later check of the same name. It stands in when the
/// database does not answer, so an outage does not end running sessions (Go
/// `materialPolicyChangeWithUserLookup`, `ssh/tailssh/tailssh.go:1171-1177`).
fn may_map_to(found: &io::Result<Option<ResolvedUser>>, known: Option<bool>) -> bool {
    match found {
        Ok(Some(user)) => !user.is_root(),
        Ok(None) => false,
        Err(error) => {
            tracing::warn!(%error, "ssh: the account database did not answer");
            known.unwrap_or(false)
        }
    }
}

/// Why `name` is no longer the account that it was at the login, or `None` if it is (Go
/// `materialPolicyChangeWithUserLookup`, `ssh/tailssh/tailssh.go:1199-1212`).
fn identity_change(
    name: &str,
    found: &io::Result<Option<ResolvedUser>>,
    at_login: &ResolvedUser,
) -> Option<String> {
    let identity = |user: &ResolvedUser| (user.name.clone(), user.uid, user.gid);
    match found {
        Ok(Some(now)) if identity(now) == identity(at_login) => None,
        Ok(Some(now)) => Some(format!(
            "local user {name:?} changed from {} (uid {}, gid {}) to {} (uid {}, gid {})",
            at_login.name, at_login.uid, at_login.gid, now.name, now.uid, now.gid
        )),
        Ok(None) => Some(format!("local user {name:?} no longer exists")),
        // An outage does not end running sessions.
        Err(error) => {
            tracing::warn!(%error, "ssh: the account database did not answer");
            None
        }
    }
}

/// The groups of a session: the primary group first, then the others, each once.
///
/// The first place matters. On macOS and on older FreeBSD, `setgroups` makes the first entry the
/// effective group (Go `doDropPrivileges`, `ssh/tailssh/incubator.go:817-835`).
fn primary_first(gid: Gid, groups: Vec<Gid>) -> Vec<Gid> {
    let mut out = vec![gid];
    for group in groups {
        if !out.contains(&group) {
            out.push(group);
        }
    }
    out
}

/// The groups `user` is a member of, from the group database.
#[cfg(not(target_vendor = "apple"))]
fn group_list(user: &std::ffi::CStr, gid: Gid) -> io::Result<Vec<Gid>> {
    Ok(nix::unistd::getgrouplist(user, gid)?)
}

/// The groups `user` is a member of, from the group database. `nix` leaves this call out on Apple
/// targets.
#[cfg(target_vendor = "apple")]
fn group_list(user: &std::ffi::CStr, gid: Gid) -> io::Result<Vec<Gid>> {
    use nix::libc::{c_int, getgrouplist, gid_t};

    // Far more than an account has. It ends the search if the call fails for another reason.
    const MAX: c_int = 1 << 16;
    let mut capacity: c_int = 64;
    while capacity <= MAX {
        let mut groups = vec![0 as c_int; capacity as usize];
        let mut len = capacity;
        // SAFETY: `user` is a NUL-terminated string, `groups` has room for `len` entries, and all
        // three pointers are valid for the call, which keeps none of them.
        let found = unsafe {
            getgrouplist(
                user.as_ptr(),
                gid.as_raw() as c_int,
                groups.as_mut_ptr(),
                &mut len,
            )
        };
        if found >= 0 {
            groups.truncate(usize::try_from(len).unwrap_or(0));
            return Ok(groups
                .into_iter()
                .map(|group| Gid::from_raw(group as gid_t))
                .collect());
        }
        // The only documented failure: there are more groups than room.
        capacity *= 2;
    }
    Err(io::Error::other("ssh: the user's group list has no end"))
}

/// Replace the supplementary groups of this process. Async-signal-safe.
#[cfg(not(target_vendor = "apple"))]
fn set_groups(groups: &[Gid]) -> io::Result<()> {
    Ok(nix::unistd::setgroups(groups)?)
}

/// Replace the supplementary groups of this process with the first [`APPLE_MAX_GROUPS`] of `groups`.
/// Async-signal-safe. `nix` leaves this call out on Apple targets.
#[cfg(target_vendor = "apple")]
fn set_groups(groups: &[Gid]) -> io::Result<()> {
    let mut raw = [0; APPLE_MAX_GROUPS];
    let mut len = 0;
    for (slot, group) in raw.iter_mut().zip(groups) {
        *slot = group.as_raw();
        len += 1;
    }
    // SAFETY: `raw` lives across the call and holds at least `len` group IDs.
    let result = unsafe { nix::libc::setgroups(len, raw.as_ptr()) };
    Ok(nix::errno::Errno::result(result).map(drop)?)
}

/// Whether this process already has exactly `groups` (Go `groupsMatchCurrent`,
/// `ssh/tailssh/incubator.go:1452-1465`).
fn has_groups(groups: &[Gid]) -> bool {
    let limit = usize::MAX;
    #[cfg(target_vendor = "apple")]
    let limit = limit.min(APPLE_MAX_GROUPS);
    let sorted = |mut ids: Vec<u32>| {
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let wanted = sorted(groups.iter().take(limit).map(|g| g.as_raw()).collect());
    rustix::process::getgroups()
        .is_ok_and(|now| sorted(now.iter().map(|g| g.as_raw()).collect()) == wanted)
}

/// One privilege-drop operation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PrivDropStep {
    /// Replace the supplementary groups of the daemon with the user's.
    SetGroups(Vec<Gid>),
    /// Set the real/effective/saved group id.
    SetGid(Gid),
    /// Set the real/effective/saved user id. After it, nothing else can change.
    SetUid(Uid),
    /// Fail unless the process now runs as `to` and cannot go back to `from`.
    Verify {
        /// The effective user and group of the daemon.
        from: (Uid, Gid),
        /// The user and group of the session.
        to: (Uid, Gid),
    },
    /// Go to this directory, with the rights of the user. If that fails, stay where the process is.
    EnterHome(CString),
}

impl PrivDropStep {
    /// Runs in the child between fork and exec, so it must stay async-signal-safe: system calls
    /// only, and no allocation.
    fn apply(&self) -> io::Result<()> {
        match self {
            Self::SetGroups(groups) => set_groups(groups),
            Self::SetGid(gid) => Ok(nix::unistd::setgid(*gid)?),
            Self::SetUid(uid) => Ok(nix::unistd::setuid(*uid)?),
            Self::Verify { from, to } => {
                let real = (nix::unistd::getuid(), nix::unistd::getgid());
                let effective = (nix::unistd::geteuid(), nix::unistd::getegid());
                if real == *to && effective == *to && !can_go_back(*from, *to) {
                    Ok(())
                } else {
                    Err(nix::errno::Errno::EPERM.into())
                }
            }
            Self::EnterHome(home) => {
                let _ = rustix::process::chdir(home.as_c_str());
                Ok(())
            }
        }
    }
}

/// Whether this process, which now runs as `to`, can take back an ID that it had in `from` (Go
/// `assertPrivilegesWereDroppedByAttemptingToUnDrop`, `ssh/tailssh/incubator.go:872-884`).
/// Async-signal-safe.
///
/// It finds what the real and the effective IDs do not show: a saved ID, or a capability to change
/// them. If it returns true, the process can have that ID again, and must end.
fn can_go_back(from: (Uid, Gid), to: (Uid, Gid)) -> bool {
    // Root can become anybody, so a session of root has nothing to lose.
    if to.0.is_root() {
        return false;
    }
    (from.1 != to.1 && nix::unistd::setegid(from.1).is_ok())
        || (from.0 != to.0 && nix::unistd::seteuid(from.0).is_ok())
}

/// How a session's process becomes its user (Go `doDropPrivileges`,
/// `ssh/tailssh/incubator.go:797-884`).
///
/// It is built before the fork, because the group database cannot be read safely after it, and
/// applied in the child before the exec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PrivDrop(Vec<PrivDropStep>);

impl PrivDrop {
    /// The steps that make a process of this daemon run as `user`.
    fn to(user: &ResolvedUser) -> io::Result<Self> {
        let name = CString::new(user.name.as_str())?;
        let groups = primary_first(user.gid, group_list(&name, user.gid)?);
        // Only root may set groups. A daemon that is not root can still run a session as itself, if
        // there is nothing to change (Go `setGroups`, `ssh/tailssh/incubator.go:1444-1449`).
        let keep = !nix::unistd::geteuid().is_root() && has_groups(&groups);
        let home = CString::new(user.home.as_os_str().as_bytes())?;
        let groups = (!keep).then_some(groups);
        let from = (Uid::effective(), Gid::effective());
        Ok(Self::plan(from, (user.uid, user.gid), groups, home))
    }

    /// The order is what makes it safe: the groups and the gid need the privilege that `setuid`
    /// gives up, so the uid goes after them. The home comes last, so that root's rights open no
    /// directory for the user (Go `ssh/tailssh/incubator.go:894-899`).
    fn plan(from: (Uid, Gid), to: (Uid, Gid), groups: Option<Vec<Gid>>, home: CString) -> Self {
        let mut steps = Vec::with_capacity(5);
        steps.extend(groups.map(PrivDropStep::SetGroups));
        steps.push(PrivDropStep::SetGid(to.1));
        steps.push(PrivDropStep::SetUid(to.0));
        steps.push(PrivDropStep::Verify { from, to });
        steps.push(PrivDropStep::EnterHome(home));
        Self(steps)
    }

    /// Apply every step, and stop at the first that fails. Async-signal-safe.
    pub(super) fn apply(&self) -> io::Result<()> {
        self.0.iter().try_for_each(PrivDropStep::apply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gids(raw: &[u32]) -> Vec<Gid> {
        raw.iter().copied().map(Gid::from_raw).collect()
    }

    fn user(name: &str, uid: u32) -> ResolvedUser {
        ResolvedUser {
            name: name.to_owned(),
            uid: Uid::from_raw(uid),
            gid: Gid::from_raw(uid),
            home: "/".into(),
            shell: DEFAULT_SHELL.into(),
        }
    }

    /// Start `program` with `drop` applied in the child, and return what it prints.
    fn run_as(drop: &PrivDrop, program: &str, args: &[&str]) -> io::Result<String> {
        use std::os::unix::process::CommandExt as _;

        let drop = drop.clone();
        let mut command = std::process::Command::new(program);
        command.args(args).current_dir("/");
        // SAFETY: `PrivDrop::apply` is async-signal-safe.
        unsafe { command.pre_exec(move || drop.apply()) };
        let output = command.output()?;
        assert!(output.status.success(), "{output:?}");
        Ok(String::from_utf8(output.stdout).unwrap())
    }

    /// The group IDs that `id -G` prints, sorted.
    fn printed_groups(printed: &str) -> Vec<u32> {
        let mut ids: Vec<u32> = printed
            .split_whitespace()
            .map(|id| id.parse().unwrap())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    #[test]
    fn root_is_known_by_name_and_by_uid() {
        assert!(user("root", 0).is_root());
        assert!(user("toor", 0).is_root(), "an alias with uid 0");
        assert!(
            user("root", 1000).is_root(),
            "the name alone counts, as in Go"
        );
        assert!(!user("alice", 1000).is_root());
    }

    /// `"="` gives a client the account it asked for, except root's and one that does not exist. An
    /// outage keeps the answer of the login, and never lets a new client in.
    #[test]
    fn an_identity_mapping_needs_an_account_that_is_not_root() {
        let outage = || Err(io::Error::other("no answer"));
        for (found, known, want) in [
            (Ok(Some(user("alice", 1000))), None, true),
            (Ok(Some(user("root", 0))), None, false),
            (Ok(Some(user("toor", 0))), None, false),
            (Ok(Some(user("toor", 0))), Some(true), false),
            (Ok(None), None, false),
            (Ok(None), Some(true), false),
            (outage(), None, false),
            (outage(), Some(false), false),
            (outage(), Some(true), true),
        ] {
            assert_eq!(may_map_to(&found, known), want, "{found:?}, {known:?}");
        }
    }

    /// A session goes on only while its account has the same name, user ID and primary group ID. An
    /// outage changes nothing, and neither does a new home or shell.
    #[test]
    fn an_account_that_changed_is_found() {
        let alice = user("alice", 1000);
        let same = ResolvedUser {
            home: "/new-home".into(),
            shell: "/new-shell".into(),
            ..alice.clone()
        };
        let other_gid = ResolvedUser {
            gid: Gid::from_raw(1001),
            ..alice.clone()
        };
        for (found, changed) in [
            (Ok(Some(same)), false),
            (Err(io::Error::other("no answer")), false),
            (Ok(None), true),
            (Ok(Some(user("alice", 1001))), true),
            (Ok(Some(user("bob", 1000))), true),
            (Ok(Some(other_gid)), true),
        ] {
            let change = identity_change("alice", &found, &alice);
            assert_eq!(change.is_some(), changed, "{found:?}: {change:?}");
        }
    }

    /// The real database: root under its name and under every spelling of its uid, this user, and
    /// names that are nobody's.
    #[tokio::test]
    async fn the_account_database_tells_root_from_others() {
        for name in ["root", "0", "00"] {
            assert!(
                Accounts::for_login()
                    .lookup(name)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_root(),
                "{name}"
            );
            assert!(
                !Accounts::for_login().may_run_as_itself(name, None).await,
                "{name}"
            );
        }
        let me = User::from_uid(Uid::current()).unwrap().unwrap();
        for name in [me.name.clone(), me.uid.to_string()] {
            let found = Accounts::for_login().lookup(&name).await.unwrap().unwrap();
            assert_eq!((&found.name, found.uid), (&me.name, me.uid));
            assert_eq!(
                Accounts::for_login().may_run_as_itself(&name, None).await,
                !found.is_root()
            );
        }
        let long = "a".repeat(MAX_NAME_LEN + 1);
        for name in ["", "-u", "+0", "a\0b", "a\nb", "no-such-user-xyz", &long] {
            assert_eq!(
                Accounts::for_login().lookup(name).await.unwrap(),
                None,
                "{name:?}"
            );
            assert!(
                !Accounts::for_login().may_run_as_itself(name, None).await,
                "{name:?}"
            );
        }
    }

    #[tokio::test]
    async fn resolving_an_unknown_user_fails_closed() {
        let error = Accounts::for_login()
            .resolve("definitely-not-a-real-user-xyz")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_empty_shell_falls_back_to_the_default() {
        let mut me = User::from_uid(Uid::current()).unwrap().unwrap();
        me.shell = PathBuf::new();
        assert_eq!(ResolvedUser::from(me).shell, PathBuf::from(DEFAULT_SHELL));
    }

    #[test]
    fn the_primary_group_comes_first_and_once() {
        let gid = Gid::from_raw(20);
        assert_eq!(primary_first(gid, vec![]), gids(&[20]));
        assert_eq!(
            primary_first(gid, gids(&[12, 20, 61, 12])),
            gids(&[20, 12, 61])
        );
    }

    /// The daemon's groups go first and the uid last, on every platform, and the result is checked.
    #[test]
    fn the_steps_are_groups_then_gid_then_uid_then_the_check_then_home() {
        let me = ResolvedUser::from(User::from_uid(Uid::current()).unwrap().unwrap());
        let groups = gids(&[me.gid.as_raw(), 12]);
        let from = (Uid::from_raw(0), Gid::from_raw(0));
        let to = (me.uid, me.gid);
        let PrivDrop(steps) = PrivDrop::plan(from, to, Some(groups.clone()), c"/home".into());
        assert_eq!(
            steps,
            [
                PrivDropStep::SetGroups(groups),
                PrivDropStep::SetGid(me.gid),
                PrivDropStep::SetUid(me.uid),
                PrivDropStep::Verify { from, to },
                PrivDropStep::EnterHome(c"/home".into()),
            ]
        );
    }

    /// The program starts in the user's home, and still starts if the user has none that it can
    /// enter.
    #[test]
    fn a_home_that_cannot_be_entered_does_not_stop_the_program() {
        let mut me = ResolvedUser::from(User::from_uid(Uid::current()).unwrap().unwrap());
        let home = std::env::temp_dir().canonicalize().unwrap();
        for (home, want) in [
            (home.clone(), home),
            ("/no-such-home".into(), "/".into()),
            ("/etc/passwd".into(), "/".into()),
            ("".into(), "/".into()),
        ] {
            me.home = home;
            let drop = PrivDrop::to(&me).unwrap();
            let printed = run_as(&drop, "/bin/pwd", &["-P"]).unwrap();
            assert_eq!(printed.trim_end(), want.to_str().unwrap(), "{:?}", me.home);
        }
    }

    /// For any other user than the one it runs as, the daemon replaces its groups. The step is left
    /// out only for a daemon that is not root and has exactly these groups already.
    #[test]
    fn the_groups_are_set_unless_nothing_would_change() {
        let root = ResolvedUser::from(User::from_name("root").unwrap().unwrap());
        let PrivDrop(steps) = PrivDrop::to(&root).unwrap();
        let PrivDropStep::SetGroups(groups) = &steps[0] else {
            panic!("no groups step: {steps:?}");
        };
        assert_eq!(groups[0], root.gid);

        let now: Vec<u32> = rustix::process::getgroups()
            .unwrap()
            .iter()
            .map(|g| g.as_raw())
            .collect();
        assert!(has_groups(&gids(&now)));
        let other = (54321..).find(|id| !now.contains(id)).unwrap();
        // In front, because on Apple targets only the first groups count.
        assert!(!has_groups(&gids(&[vec![other], now].concat())));
    }

    /// A shell gets its groups by name. It starts only while the name is still the account of the login,
    /// and only if the database says so.
    #[tokio::test]
    async fn a_shell_gets_no_groups_of_another_account() {
        let root = user("root", 0);
        let same = Accounts::that(|_| Ok(Some(user("root", 0))));
        let drop = same.priv_drop("root", &root).await.unwrap();
        assert_eq!(drop, PrivDrop::to(&root).unwrap());

        for refused in [
            Accounts::that(|_| Ok(Some(user("root", 1000)))),
            Accounts::that(|_| Ok(None)),
            Accounts::that(|_| Err(io::ErrorKind::TimedOut.into())),
        ] {
            let error = refused.priv_drop("root", &root).await;
            error.expect_err("not known to be the same account");
        }
    }

    /// Each step that fails keeps the program from running. Without root, every change fails.
    #[test]
    fn a_step_that_fails_stops_the_program() {
        let (uid, gid) = (Uid::effective(), Gid::effective());
        let verify = |uid, gid| PrivDropStep::Verify {
            from: (Uid::effective(), Gid::effective()),
            to: (uid, gid),
        };
        assert!(run_as(&PrivDrop(vec![verify(uid, gid)]), "id", &[]).is_ok());

        let (other_uid, other_gid) = (
            Uid::from_raw(uid.as_raw() + 1),
            Gid::from_raw(gid.as_raw() + 1),
        );
        let mut failing = vec![verify(other_uid, gid), verify(uid, other_gid)];
        if !uid.is_root() {
            failing.extend([
                PrivDropStep::SetGroups(gids(&[54321])),
                PrivDropStep::SetGid(other_gid),
                PrivDropStep::SetUid(other_uid),
            ]);
        }
        for step in failing {
            // The steps after it would succeed.
            let plan = PrivDrop(vec![step.clone(), verify(uid, gid)]);
            let error = run_as(&plan, "id", &[]).expect_err("it must not run");
            assert_eq!(
                error.raw_os_error(),
                Some(nix::libc::EPERM),
                "{step:?}: {error}"
            );
        }
    }

    /// An ID that the process still has can be taken back, and one that it never had cannot.
    #[test]
    fn an_id_that_can_come_back_is_found() {
        let now = (Uid::effective(), Gid::effective());
        // Nobody is this user, so both differ from what the process has.
        let other = (Uid::from_raw(54321), Gid::from_raw(54321));
        let root = (Uid::from_raw(0), Gid::from_raw(0));
        let mut cases = vec![
            (now, other, true, "both can be set again"),
            ((now.0, other.1), other, true, "the user alone"),
            ((other.0, now.1), other, true, "the group alone"),
            (now, now, false, "nothing was given up"),
            (now, (root.0, other.1), false, "root"),
        ];
        if !now.0.is_root() {
            cases.push((root, now, false, "it never was root"));
        }
        for (from, to, found, what) in cases {
            use std::os::unix::process::CommandExt as _;

            // In a child, as for a session. glibc sets an ID in every thread of the process, and that
            // can block for ever while the other tests start theirs.
            let check = move || {
                let right = can_go_back(from, to) == found;
                right.then_some(()).ok_or(nix::errno::Errno::EPERM.into())
            };
            let mut command = std::process::Command::new("true");
            // SAFETY: `can_go_back` is async-signal-safe, and nothing here allocates.
            unsafe { command.pre_exec(check) };
            let status = command.status();
            assert!(status.is_ok_and(|status| status.success()), "{what}");
        }
    }

    /// The groups found in the database are those that `id` finds.
    #[test]
    fn the_group_list_is_the_users_own() {
        let me = User::from_uid(Uid::current()).unwrap().unwrap();
        let name = CString::new(me.name.clone()).unwrap();
        let mut found: Vec<u32> = group_list(&name, me.gid)
            .unwrap()
            .iter()
            .map(|g| g.as_raw())
            .collect();
        found.sort_unstable();
        found.dedup();
        let id = std::process::Command::new("id")
            .args(["-G", &me.name])
            .output()
            .unwrap();
        assert_eq!(
            found,
            printed_groups(&String::from_utf8(id.stdout).unwrap())
        );
    }

    /// Removes an empty directory, also after a panic.
    struct RemoveDir(std::path::PathBuf);

    impl Drop for RemoveDir {
        fn drop(&mut self) {
            let removed = std::fs::remove_dir(&self.0);
            if !std::thread::panicking() {
                removed.unwrap();
            }
        }
    }

    /// A session of another user has that user's groups and none of root's. Run it as root, and name
    /// the user: `sudo env TS_RS_TEST_SSH_USER=<user> <test binary> --ignored root_drops_its_groups`.
    #[test]
    #[ignore = "needs root, and TS_RS_TEST_SSH_USER with the name of another user"]
    fn root_drops_its_groups() {
        assert!(Uid::effective().is_root(), "run this test as root");
        let name = std::env::var("TS_RS_TEST_SSH_USER").expect("TS_RS_TEST_SSH_USER");
        let user = lookup_blocking(&name).unwrap().expect("the user exists");
        assert!(!user.is_root(), "name a user that is not root");

        let drop = PrivDrop::to(&user).unwrap();
        let PrivDropStep::SetGroups(groups) = &drop.0[0] else {
            panic!("no groups step: {drop:?}");
        };
        let mut wanted: Vec<u32> = groups.iter().map(|g| g.as_raw()).collect();
        #[cfg(target_vendor = "apple")]
        wanted.truncate(APPLE_MAX_GROUPS);
        wanted.sort_unstable();
        assert_eq!(
            printed_groups(&run_as(&drop, "id", &["-G"]).unwrap()),
            wanted
        );
        for (flag, id) in [("-u", user.uid.as_raw()), ("-g", user.gid.as_raw())] {
            let printed = run_as(&drop, "id", &[flag]).unwrap();
            assert_eq!(printed.trim(), id.to_string(), "id {flag}");
        }
        // It enters the home with the user's rights, not with root's.
        // Not in the temporary directory of root, which only root may enter on macOS.
        let home = format!("/tmp/tsrs-ssh-home-{}", std::process::id());
        std::fs::create_dir(&home).unwrap();
        let _remove = RemoveDir(home.clone().into());
        let home = std::fs::canonicalize(home).unwrap();
        let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&home, private).unwrap();
        let at = |uid: Uid| {
            std::os::unix::fs::chown(&home, Some(uid.as_raw()), None).unwrap();
            let user = ResolvedUser {
                home: home.clone(),
                ..user.clone()
            };
            run_as(&PrivDrop::to(&user).unwrap(), "/bin/pwd", &["-P"])
        };
        let (roots, own) = (at(Uid::from_raw(0)), at(user.uid));
        assert_eq!(
            roots.unwrap().trim_end(),
            "/",
            "a home that only root enters"
        );
        assert_eq!(own.unwrap().trim_end(), home.to_str().unwrap());
        // A real or a saved ID of root that is left over keeps the program from running.
        #[cfg(target_os = "linux")]
        for left in ["real", "saved"] {
            let (root, to) = (Uid::from_raw(0), user.uid);
            let (before, after): (Vec<_>, Vec<_>) = drop
                .0
                .iter()
                .filter(|&step| *step != PrivDropStep::SetUid(to))
                .cloned()
                .partition(|step| {
                    matches!(step, PrivDropStep::SetGroups(_) | PrivDropStep::SetGid(_))
                });
            let (before, after) = (PrivDrop(before), PrivDrop(after));
            let real = if left == "real" { root } else { to };
            let mut command = std::process::Command::new("id");
            // SAFETY: `PrivDrop::apply` and `setresuid` are async-signal-safe.
            unsafe {
                std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
                    before.apply()?;
                    nix::unistd::setresuid(real, to, root)?;
                    after.apply()
                });
            }
            let error = command.output().expect_err("it must not run");
            assert_eq!(error.raw_os_error(), Some(nix::libc::EPERM), "{left}");
        }
        // Neither can come back.
        let back = run_as(&drop, "sh", &["-c", "id -ru; id -rg"]).unwrap();
        assert_eq!(
            back.split_whitespace().collect::<Vec<_>>(),
            [user.uid.to_string(), user.gid.to_string()]
        );
    }

    /// A database that does not answer counts as one after the limit, and holds only a few threads
    /// until it answers.
    #[tokio::test]
    async fn a_question_without_an_answer_has_a_limit() {
        use std::sync::{Arc, Condvar, Mutex};

        #[derive(Default)]
        struct Stuck {
            asked: Mutex<usize>,
            answers: Mutex<bool>,
            changed: Condvar,
        }

        impl Stuck {
            fn answer(&self) {
                *self.answers.lock().unwrap() = true;
                self.changed.notify_all();
            }
        }

        /// The runtime waits for its threads, so a test that fails has to let them go.
        struct Answer(Arc<Stuck>);

        impl Drop for Answer {
            fn drop(&mut self) {
                self.0.answer();
            }
        }

        let accounts: &Accounts = Box::leak(Box::new(Accounts {
            limit: Duration::from_millis(100),
            ..Accounts::that(|_| Ok(None))
        }));
        let stuck = Arc::new(Stuck::default());
        let _answer = Answer(stuck.clone());
        let ask = || {
            let stuck = stuck.clone();
            accounts.ask(move || {
                *stuck.asked.lock().unwrap() += 1;
                let mut answers = stuck.answers.lock().unwrap();
                while !*answers {
                    answers = stuck.changed.wait(answers).unwrap();
                }
                Ok(())
            })
        };
        for _ in 0..2 {
            let mut asking = tokio::task::JoinSet::new();
            for question in (0..MAX_QUESTIONS).map(|_| ask()).collect::<Vec<_>>() {
                let limited = tokio::time::timeout(Duration::from_secs(5), question);
                asking.spawn(limited);
            }
            for answer in asking.join_all().await {
                let error = answer.expect("it has a limit").expect_err("no answer");
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            }
        }
        assert_eq!(*stuck.asked.lock().unwrap(), MAX_QUESTIONS, "threads");
        // For a login that is a refusal, and a client that is in stays.
        accounts.resolve("alice").await.expect_err("no answer");
        assert!(!accounts.may_run_as_itself("alice", None).await);
        assert!(accounts.may_run_as_itself("alice", Some(true)).await);
        let alice = user("alice", 1000);
        assert_eq!(accounts.changed_since("alice", &alice).await, None);

        stuck.answer();
        let free = async { while ask().await.is_err() {} };
        let free = tokio::time::timeout(Duration::from_secs(5), free);
        free.await.expect("the places are free again");
    }
}

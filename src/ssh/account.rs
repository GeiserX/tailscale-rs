//! Local accounts: who a session runs as.

use std::{io, path::PathBuf};

use nix::unistd::{Gid, Uid, User};

/// Default shell used when a resolved user has no shell set in the passwd database.
const DEFAULT_SHELL: &str = "/bin/sh";

/// The longest user name to look up (Go `checkGetentInput`, `util/osuser/user.go:145-167`).
const MAX_NAME_LEN: usize = if cfg!(target_os = "linux") { 256 } else { 32 };

/// The resolved local-user facts needed to spawn and privilege-drop into a login shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedUser {
    /// Unix login name.
    pub(super) name: String,
    /// Numeric user id to `setuid` to.
    pub(super) uid: Uid,
    /// Numeric primary group id to `setgid` to.
    pub(super) gid: Gid,
    /// Home directory (used as the shell's working directory and `$HOME`).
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

/// [`lookup_blocking`] off the async threads: a directory service can take long to answer.
pub(super) async fn lookup(name: &str) -> io::Result<Option<ResolvedUser>> {
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || lookup_blocking(&name))
        .await
        .map_err(io::Error::other)?
}

/// Resolve `local_user` against the local passwd database.
///
/// **Fail-closed:** a missing entry and a lookup error both yield `Err`, so callers never proceed
/// to spawn a shell for an unresolved user.
pub(super) async fn resolve(local_user: &str) -> io::Result<ResolvedUser> {
    match lookup(local_user).await {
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

/// Look up whether a policy's `"="` may map a client that asks for `name` to that account.
pub(super) async fn may_run_as_itself(name: &str, known: Option<bool>) -> bool {
    // gokrazy has no user database, and all its programs run as root. Go exempts it.
    if cfg!(target_os = "linux") && std::path::Path::new("/gokrazy").is_dir() {
        return true;
    }
    may_map_to(&lookup(name).await, known)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, uid: u32) -> ResolvedUser {
        ResolvedUser {
            name: name.to_owned(),
            uid: Uid::from_raw(uid),
            gid: Gid::from_raw(uid),
            home: "/".into(),
            shell: DEFAULT_SHELL.into(),
        }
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

    /// The real database: root under its name and under every spelling of its uid, this user, and
    /// names that are nobody's.
    #[tokio::test]
    async fn the_account_database_tells_root_from_others() {
        for name in ["root", "0", "00"] {
            assert!(lookup(name).await.unwrap().unwrap().is_root(), "{name}");
            assert!(!may_run_as_itself(name, None).await, "{name}");
        }
        let me = User::from_uid(Uid::current()).unwrap().unwrap();
        for name in [me.name.clone(), me.uid.to_string()] {
            let found = lookup(&name).await.unwrap().unwrap();
            assert_eq!((&found.name, found.uid), (&me.name, me.uid));
            assert_eq!(may_run_as_itself(&name, None).await, !found.is_root());
        }
        let long = "a".repeat(MAX_NAME_LEN + 1);
        for name in ["", "-u", "+0", "a\0b", "a\nb", "no-such-user-xyz", &long] {
            assert_eq!(lookup(name).await.unwrap(), None, "{name:?}");
            assert!(!may_run_as_itself(name, None).await, "{name:?}");
        }
    }

    #[tokio::test]
    async fn resolving_an_unknown_user_fails_closed() {
        let error = resolve("definitely-not-a-real-user-xyz").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_empty_shell_falls_back_to_the_default() {
        let mut me = User::from_uid(Uid::current()).unwrap().unwrap();
        me.shell = PathBuf::new();
        assert_eq!(ResolvedUser::from(me).shell, PathBuf::from(DEFAULT_SHELL));
    }
}

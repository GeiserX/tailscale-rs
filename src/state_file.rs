//! Crash-safe, owner-only files for persisted node state: the analog of Go's
//! `atomicfile.WriteFile` and `paths.MkStateDir`.

use std::{
    io::{self, Write as _},
    path::{Path, PathBuf},
};

/// Create the state directory `dir`, and any missing parent, with mode `0700` on Unix (Go
/// `paths.MkStateDir`).
///
/// An existing directory keeps its mode, except one whose base name is `tailscale`, which is set to
/// exactly `0700`. That is Go's rule: it only takes over a directory it can tell is its own. On
/// Windows the same rule holds, with the name compared case-insensitively, and the directory's
/// owner and access list are reset so only the current user and the Administrators can reach it.
/// A directory that this creates on Windows gets that access list whatever its name is. In Go it does
/// not.
pub(crate) fn mk_state_dir(dir: &Path) -> io::Result<()> {
    // A drive can refuse access lists. Then the folder is made without one, and `create_temp` warns.
    #[cfg(windows)]
    ts_control::windows_acl::create_dir_all(dir).or_else(|_| std::fs::create_dir_all(dir))?;
    #[cfg(not(windows))]
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }

    #[cfg(any(unix, windows))]
    ensure_state_dir_perms(dir)?;

    Ok(())
}

/// Go `paths.ensureStateDirPermsUnix`.
#[cfg(unix)]
fn ensure_state_dir_perms(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    if dir.file_name().is_none_or(|name| name != "tailscale") {
        return Ok(());
    }
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::other(format!(
            "expected {} to be a directory",
            dir.display()
        )));
    }
    if meta.permissions().mode() & 0o777 == 0o700 {
        return Ok(());
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Go `paths.ensureStateDirPermsWindows`, in Go's order: the directory must exist and be a
/// directory, and only one named `tailscale` (any case, Go's `strings.ToLower`) is touched.
#[cfg(windows)]
fn ensure_state_dir_perms(dir: &Path) -> io::Result<()> {
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected {} to be a directory", dir.display()),
        ));
    }
    let named_tailscale = dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.to_lowercase() == "tailscale");
    if !named_tailscale {
        return Ok(());
    }
    ts_control::windows_acl::restrict_dir_as_go(dir)
}

/// On Windows, make an existing key file private. In 0.71.0 and earlier it took its rights from the
/// folder, so others can have had access. A file that belongs to another account is left alone.
///
/// Its folder is not changed unless it is named `tailscale`: it can be a folder that other programs
/// share. Nothing here fails, because a node on a drive without access lists has to start too.
#[cfg(windows)]
pub(crate) fn restrict_existing_key_file(path: &Path) {
    use ts_control::windows_acl::{self as acl, Others};

    let folder = parent_dir(path);
    if let Ok(access) = acl::open(folder).and_then(|folder| acl::access(&folder))
        && access.others == Others::Write
        && acl::first_time(folder, "key folder")
    {
        tracing::warn!(
            folder = %folder.display(),
            "other users can write to the folder of the key file, so they can delete or replace the file"
        );
    }

    let warn = |why: &dyn std::fmt::Display| warn_not_private(path, why);
    let file = match acl::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => return warn(&e),
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return warn(&"it is not a regular file"),
        Err(e) => return warn(&e),
    }
    match acl::access(&file) {
        Ok(access) if access.foreign_owner => warn(&"it belongs to another user"),
        Ok(access) if access.others == Others::Nothing && access.protected => {}
        Ok(access) => match acl::restrict(&file) {
            Ok(()) if access.others != Others::Nothing => tracing::warn!(
                path = %path.display(),
                "other users could reach the key file; now only this user and Administrators can"
            ),
            Ok(()) => {}
            Err(e) => warn(&e),
        },
        Err(e) => warn(&e),
    }
}

/// Warn, once for each path, that others can perhaps reach the key file at `path`.
#[cfg(windows)]
fn warn_not_private(path: &Path, why: &dyn std::fmt::Display) {
    if ts_control::windows_acl::first_time(path, "key file") {
        tracing::warn!(path = %path.display(), error = %why, "cannot keep the key file from other users");
    }
}

/// Replace the file at `path` with `data` so that a crash at any point leaves either the old file or
/// the new one, never a truncated mix (Go `atomicfile.WriteFile`).
///
/// The data goes to a temporary file in the same directory, made owner-only (`0600` on Unix, a private
/// access list on Windows, which the rename keeps) before any byte is written, synced to disk, then
/// renamed over `path`. A `path` that exists but is not a regular file is refused. On Unix we sync the
/// directory after renaming. If that sync fails, the replacement is already visible but its
/// durability is uncertain.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Ok(meta) = std::fs::metadata(path)
        && !meta.is_file()
    {
        return Err(io::Error::other(format!(
            "{} already exists and is not a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    let dir = std::fs::File::open(parent_dir(path))?;
    let (tmp, file) = create_temp(path)?;
    if let Err(err) = fill_and_rename(file, &tmp, path, data) {
        drop(std::fs::remove_file(&tmp));
        return Err(err);
    }
    // Syncing the data alone does not persist the new directory entry.
    #[cfg(unix)]
    dir.sync_all()?;
    Ok(())
}

fn fill_and_rename(
    mut file: std::fs::File,
    tmp: &Path,
    path: &Path,
    data: &[u8],
) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(tmp, path)
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Create a new, empty temporary file next to `path`, named `<name>.tmp<random>` like Go's
/// `os.CreateTemp(dir, name+".tmp")`. Exclusive creation, so it can never open a file or symlink
/// that is already there.
fn create_temp(path: &Path) -> io::Result<(PathBuf, std::fs::File)> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        )
    })?;
    let dir = parent_dir(path);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }

    // Go gives up after 10000 name collisions; so do we.
    for _ in 0..10_000 {
        let mut tmp_name = name.to_os_string();
        tmp_name.push(format!(".tmp{}", rand::random::<u32>()));
        let tmp = dir.join(tmp_name);
        #[cfg(windows)]
        let made = ts_control::windows_acl::create_new_file(&tmp).or_else(|e| match e.kind() {
            io::ErrorKind::AlreadyExists | io::ErrorKind::NotFound => Err(e),
            // For example a network share that takes no access list.
            _ => opts.open(&tmp),
        });
        // A drive without access lists can ignore the list and make the file all the same.
        #[cfg(windows)]
        if let Ok(file) = &made
            && let Err(e) = ts_control::windows_acl::ensure_private(file)
        {
            warn_not_private(path, &e);
        }
        #[cfg(not(windows))]
        let made = opts.open(&tmp);
        match made {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free temporary file name next to {}", path.display()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ts-state-file-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        dir
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn write_atomic_creates_and_replaces_leaving_only_the_target() {
        let dir = scratch("replace");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");

        write_atomic(&path, b"first").unwrap();
        write_atomic(&path, b"second").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert_eq!(
            entries(&dir),
            ["state.json"],
            "no temporary file may be left"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "got {mode:o}");
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_atomic_refuses_a_target_that_is_not_a_regular_file() {
        let dir = scratch("not-regular");
        let path = dir.join("state.json");
        std::fs::create_dir_all(&path).unwrap();

        write_atomic(&path, b"data").unwrap_err();
        assert_eq!(
            entries(&dir),
            ["state.json"],
            "the temporary file is not left behind"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Go's rule, exactly: new directories are `0700`, an existing directory named `tailscale` is
    /// set to `0700`, and any other existing directory is left alone.
    #[cfg(unix)]
    #[test]
    fn mk_state_dir_matches_go() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        let root = scratch("mkdir");
        let nested = root.join("a").join("b");
        mk_state_dir(&nested).unwrap();
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&root.join("a")), 0o700);
        assert_eq!(mode(&nested), 0o700);

        let own = root.join("tailscale");
        std::fs::create_dir(&own).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        mk_state_dir(&own).unwrap();
        assert_eq!(mode(&own), 0o700, "an existing tailscale dir is tightened");

        let other = root.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o755)).unwrap();
        mk_state_dir(&other).unwrap();
        assert_eq!(mode(&other), 0o755, "any other existing dir is left alone");

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The lines that `icacls` prints for `path`: one for each entry of its list.
    #[cfg(windows)]
    fn icacls(path: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Assert that `path` has a list of its own, with full control for this user and Administrators,
    /// and nothing else.
    #[cfg(windows)]
    fn assert_private(path: &Path) {
        use ts_control::windows_acl::{Access, Others, access, open};

        assert_eq!(
            access(&open(path).unwrap()).unwrap(),
            Access {
                others: Others::Nothing,
                foreign_owner: false,
                protected: true
            },
            "{}",
            path.display()
        );
        // SYSTEM would count as private too, but Go's list does not have it.
        let list = icacls(path, &[]);
        assert_eq!(list.matches(":(").count(), 2, "{list}");
        assert_eq!(list.matches("(F)").count(), 2, "{list}");
        assert!(list.contains(r"BUILTIN\Administrators:"), "{list}");
    }

    #[cfg(windows)]
    fn others(path: &Path) -> ts_control::windows_acl::Others {
        ts_control::windows_acl::access(&ts_control::windows_acl::open(path).unwrap())
            .unwrap()
            .others
    }

    /// A key folder is private if this makes it, or if it is named `tailscale` in any case (Go). Any other
    /// folder that exists is left alone.
    #[cfg(windows)]
    #[test]
    fn mk_state_dir_on_windows() {
        use ts_control::windows_acl::Others;

        let root = scratch("mkdir-win");
        let nested = root.join("a").join("b");
        mk_state_dir(&nested).unwrap();
        for dir in [&root, &root.join("a"), &nested] {
            assert_private(dir);
        }

        let own = root.join("TailScale");
        std::fs::create_dir(&own).unwrap();
        icacls(&own, &["/grant", "*S-1-1-0:(OI)(CI)F"]);
        assert_eq!(others(&own), Others::Write);
        for _ in 0..2 {
            mk_state_dir(&own).unwrap();
            assert_private(&own);
        }

        let other = root.join("other");
        std::fs::create_dir(&other).unwrap();
        icacls(&other, &["/grant", "*S-1-1-0:(OI)(CI)R"]);
        mk_state_dir(&other).unwrap();
        assert_eq!(
            others(&other),
            Others::Read,
            "any other folder is left alone"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// In a folder that others can use, the key file is private from its first moment, and a file of an
    /// older version is made private. The folder and the other files in it keep their rights.
    #[cfg(windows)]
    #[test]
    fn a_key_file_in_a_shared_folder_is_private() {
        use ts_control::windows_acl::Others;

        let dir = scratch("shared-win");
        std::fs::create_dir_all(&dir).unwrap();
        icacls(&dir, &["/grant", "*S-1-1-0:(OI)(CI)F"]);
        let (key, neighbour) = (dir.join("keys.json"), dir.join("neighbour.txt"));
        std::fs::write(&neighbour, b"shared").unwrap();

        // The temporary file already, while it is empty.
        let (tmp, file) = create_temp(&key).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 0);
        drop(file);
        assert_private(&tmp);
        std::fs::remove_file(&tmp).unwrap();

        write_atomic(&key, b"first").unwrap();
        assert_private(&key);

        // As 0.71.0 left it.
        std::fs::remove_file(&key).unwrap();
        std::fs::write(&key, b"old").unwrap();
        assert_eq!(others(&key), Others::Write, "the old file can be reached");
        restrict_existing_key_file(&key);
        assert_private(&key);
        assert_eq!(std::fs::read(&key).unwrap(), b"old");
        write_atomic(&key, b"new").unwrap();
        assert_private(&key);
        assert_eq!(std::fs::read(&key).unwrap(), b"new");

        assert_eq!(others(&dir), Others::Write, "the folder is left alone");
        assert_eq!(others(&neighbour), Others::Write, "so is another file");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A key file that belongs to another account is left alone, with a warning that names it, once. So
    /// is something that is no file.
    #[cfg(windows)]
    #[test]
    #[tracing_test::traced_test]
    fn a_key_file_that_cannot_be_made_private_gives_one_warning() {
        let dir = scratch("foreign-win");
        std::fs::create_dir_all(&dir).unwrap();
        let count = |name: &'static str, want: usize| {
            logs_assert(|lines: &[&str]| {
                let found = lines
                    .iter()
                    .filter(|l| {
                        l.contains("WARN")
                            && l.contains("cannot keep the key file from other users")
                            && l.contains(name)
                    })
                    .count();
                match found == want {
                    true => Ok(()),
                    false => Err(format!("{name}: {found} warnings, not {want}: {lines:?}")),
                }
            });
        };

        let folder = dir.join("folder.json");
        std::fs::create_dir(&folder).unwrap();
        restrict_existing_key_file(&folder);
        restrict_existing_key_file(&folder);
        count("folder.json", 1);

        // The Guests group. Only an administrator can give a file away.
        let foreign = dir.join("foreign.json");
        std::fs::write(&foreign, b"old").unwrap();
        let given = std::process::Command::new("icacls")
            .arg(&foreign)
            .args(["/setowner", "*S-1-5-32-546"])
            .output()
            .unwrap();
        if given.status.success() {
            let before = icacls(&foreign, &[]);
            restrict_existing_key_file(&foreign);
            restrict_existing_key_file(&foreign);
            assert_eq!(icacls(&foreign, &[]), before, "its rights stay");
            count("foreign.json", 1);
        } else {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "the runner is an administrator: {given:?}"
            );
        }

        restrict_existing_key_file(&dir.join("absent.json"));
        count("absent.json", 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Write the files that the CI then tries to reach as another account. It gives the folder, which
    /// everybody can use.
    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "needs a second account, see .github/workflows/windows-net.yml"]
    async fn write_files_for_the_second_account() {
        let dir = PathBuf::from(std::env::var_os("TS_SHARED_DIR").expect("TS_SHARED_DIR"));

        // Each in a way that the node uses. The folder of the first exists and is shared.
        for key in [dir.join("keys.json"), dir.join("made").join("keys.json")] {
            crate::config::load_key_file(&key, Default::default())
                .await
                .unwrap();
        }
        // As 0.71.0 left it, and then one start.
        let old = dir.join("old.json");
        std::fs::copy(dir.join("keys.json"), dir.join("copy.json")).unwrap();
        std::fs::write(&old, std::fs::read(dir.join("copy.json")).unwrap()).unwrap();
        crate::config::load_key_file(&old, Default::default())
            .await
            .unwrap();

        // A cache of 0.71.0 in the shared folder, and then one start.
        let cache = dir.join("cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::write(cache.join("netmap.json"), b"{}").unwrap();
        ts_control::windows_cache_dir::CacheDir::open(&cache)
            .unwrap()
            .secure(&cache)
            .unwrap();
        std::fs::write(cache.join("netmap.json"), b"{}").unwrap();
    }
}

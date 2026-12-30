//! Files and folders that only the current user can reach: the key file of the `tailscale` crate, the
//! certificates and the ACME account key.

use std::{
    io::{self, Write as _},
    path::{Path, PathBuf},
};

/// Create `dir`, and any missing parent, with mode `0700` on Unix and a private access list on Windows.
/// A folder that exists keeps its rights.
pub fn create_dir_all(dir: &Path) -> io::Result<()> {
    // A drive can refuse access lists. Then the folder is made without one, and `create_temp` warns.
    #[cfg(windows)]
    crate::windows_acl::create_dir_all(dir).or_else(|_| std::fs::create_dir_all(dir))?;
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
    Ok(())
}

/// The user this process runs as.
#[cfg(unix)]
pub(crate) fn effective_uid() -> u32 {
    // SAFETY: `geteuid` cannot fail, takes no arguments and touches no memory.
    unsafe { libc::geteuid() }
}

/// Open `path` to read a secret from it, or `None` if there is no such file.
///
/// A link, anything else that is not a regular file, and a file of another user are errors that name
/// the file. If other users can reach the file, it is made private. If that does not work, for example on
/// a volume that sets the rights itself, there is one warning and the file is used all the same.
#[cfg(feature = "acme")]
pub(crate) fn open_secret(path: &Path) -> io::Result<Option<std::fs::File>> {
    let refused = |why: &str| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: {why}", path.display()),
        )
    };
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    // For a clear reason. The open below does not follow a link either.
    let what = |meta: &std::fs::Metadata| match meta.file_type() {
        t if t.is_symlink() => Err(refused("it is a link")),
        t if !t.is_file() => Err(refused("it is not a regular file")),
        _ => Ok(()),
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) => what(&meta)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(named(e)),
    }

    #[cfg(windows)]
    let opened = crate::windows_acl::open(path);
    #[cfg(not(windows))]
    let opened = {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // `O_NONBLOCK`: the open of a pipe would wait for a writer.
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        opts.open(path)
    };
    let file = match opened {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(named(e)),
    };
    let meta = file.metadata().map_err(named)?;
    what(&meta)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        if meta.uid() != effective_uid() {
            return Err(refused("it belongs to another user"));
        }
        if meta.mode() & 0o077 != 0 {
            match file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                Ok(()) => tracing::warn!(
                    path = %path.display(),
                    "other users could reach the file; now only this user can"
                ),
                Err(e) => warn_not_private(path, &e),
            }
        }
    }
    #[cfg(windows)]
    {
        use crate::windows_acl::{self as acl, Others};

        match acl::access(&file) {
            Ok(access) if access.foreign_owner => {
                return Err(refused("it belongs to another user"));
            }
            Ok(access) if access.others == Others::Nothing => {}
            Ok(_) => match acl::restrict(&file) {
                Ok(()) => tracing::warn!(
                    path = %path.display(),
                    "other users could reach the file; now only this user and Administrators can"
                ),
                Err(e) => warn_not_private(path, &e),
            },
            // For example a drive without access lists.
            Err(e) => warn_not_private(path, &e),
        }
    }
    Ok(Some(file))
}

/// Whether nobody has warned yet, in this process, that others can perhaps reach the file at `path`.
#[cfg(any(windows, all(unix, feature = "acme")))]
pub fn first_warning(path: &Path) -> bool {
    static SEEN: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    SEEN.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(path.to_owned())
}

/// Warn, once for each path, that others can perhaps reach the secret file at `path`.
#[cfg(any(windows, all(unix, feature = "acme")))]
fn warn_not_private(path: &Path, why: &dyn std::fmt::Display) {
    if first_warning(path) {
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
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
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

/// The folder of `path`.
pub fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Create a new, empty temporary file next to `path`, named `<name>.tmp<random>` like Go's
/// `os.CreateTemp(dir, name+".tmp")`. Exclusive creation, so it can never open a file or symlink
/// that is already there.
pub fn create_temp(path: &Path) -> io::Result<(PathBuf, std::fs::File)> {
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
        let made = crate::windows_acl::create_new_file(&tmp).or_else(|e| match e.kind() {
            io::ErrorKind::AlreadyExists | io::ErrorKind::NotFound => Err(e),
            // For example a network share that takes no access list.
            _ => opts.open(&tmp),
        });
        // A drive without access lists can ignore the list and make the file all the same.
        #[cfg(windows)]
        if let Ok(file) = &made
            && let Err(e) = crate::windows_acl::ensure_private(file)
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

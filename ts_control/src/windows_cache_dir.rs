//! The folder of the netmap cache and the Tailnet Lock chain on Windows: private before the node uses
//! anything in it.
//!
//! On Unix the folder is made with mode `0700`, and one that others can reach is refused. Up to 0.71.0
//! the folder on Windows took its rights from its parent, so a folder of an older version is made
//! private here if it is clear that it is only for the cache. If others could write to it, what it
//! holds is not trusted.

use std::{fs::File, io, path::Path};

use crate::{
    NETMAP_CACHE_FILE, TKA_CHAIN_CACHE_FILE, TKA_CHAIN_LOCK_FILE,
    windows_acl::{self, Others},
};

/// The folder, opened. While this is held, nobody can move the folder or put another one in its place.
#[derive(Debug)]
pub struct CacheDir {
    folder: File,
    /// Others could write here when the folder was opened.
    planted: bool,
}

impl CacheDir {
    /// Open the folder `dir`, or create a private one. This fails, and changes nothing, if `dir` is a
    /// link, or if others can reach it and it holds something that is not of the cache.
    pub fn open(dir: &Path) -> io::Result<Self> {
        if let Err(e) = std::fs::symlink_metadata(dir) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
            windows_acl::create_dir_all(dir)?;
        }
        let folder = windows_acl::open_held(dir)?;
        let meta = folder.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(refused(dir, "not a directory"));
        }
        let others = windows_acl::access(&folder)?.others;
        if others != Others::Nothing {
            for entry in std::fs::read_dir(dir)? {
                let name = entry?.file_name();
                if kind(&name).is_none() {
                    let why = format!(
                        "other users can reach it, and {} in it is not a file of the cache",
                        name.display()
                    );
                    return Err(refused(dir, &why));
                }
            }
        }
        Ok(Self {
            folder,
            planted: others == Others::Write,
        })
    }

    /// Make the folder `dir`, which [`open`](Self::open) opened, and the files in it private. Call this
    /// with the lock of the folder held, before anything in it is read.
    ///
    /// Where others could write, the cached map goes, and an empty chain takes the place of the old one:
    /// it does not verify, so it vouches for no peer, and the next sync with control replaces it. Both
    /// are new files, because somebody can still have the old ones open.
    pub fn secure(&self, dir: &Path) -> io::Result<()> {
        let now = windows_acl::access(&self.folder)?;
        // If the folder is private by now, another start did that while this one waited for the lock, and
        // what is there is what that node wrote.
        let planted =
            now.others == Others::Write || (self.planted && now.others != Others::Nothing);
        // First while the folder still shows that others could write: if this process ends here, the
        // next one sees it too. Then again for what came in between.
        if planted {
            clean(dir, true)?;
        }
        // A list of its own can let others in too.
        if now.others != Others::Nothing || !now.protected {
            windows_acl::restrict(&self.folder)?;
        }
        windows_acl::ensure_private(&self.folder)?;
        clean(dir, planted)
    }
}

/// Fail unless the file or folder at `path` is there, is no link, and nobody else can reach it.
pub(crate) fn ensure_private(path: &Path) -> io::Result<()> {
    let file = windows_acl::open(path)?;
    if windows_acl::is_link(&file)? {
        return Err(refused(path, "a link"));
    }
    windows_acl::ensure_private(&file).map_err(|e| refused(path, &e.to_string()))
}

/// What a file of the cache is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The cached map, or a file that a write left before it was complete.
    Disposable,
    Chain,
    Lock,
}

fn kind(name: &std::ffi::OsStr) -> Option<Kind> {
    let name = name.to_str()?;
    if name == TKA_CHAIN_CACHE_FILE {
        return Some(Kind::Chain);
    }
    if name == TKA_CHAIN_LOCK_FILE {
        return Some(Kind::Lock);
    }
    // Only the exact names that a write uses for a file that is not complete yet. Any other name, such
    // as `tka-chain.2026-12-29.tmp`, can be a copy that somebody made.
    let stage_of_chain = || {
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        name.strip_prefix(TKA_CHAIN_CACHE_FILE)
            .and_then(|rest| rest.strip_prefix('.')?.strip_suffix(".tmp"))
            .and_then(|ids| ids.split_once('-'))
            .is_some_and(|(pid, n)| digits(pid) && digits(n))
    };
    let whole_stage = |file: &str| name.strip_prefix(file) == Some(".tmp");
    let disposable = name == NETMAP_CACHE_FILE
        || whole_stage(NETMAP_CACHE_FILE)
        || whole_stage(TKA_CHAIN_CACHE_FILE)
        || stage_of_chain();
    disposable.then_some(Kind::Disposable)
}

/// Make each file of the cache in `dir` private. `planted` says that others could write to the folder.
/// The rights of a file can also be wider than those of the folder.
fn clean(dir: &Path, planted: bool) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Some(kind) = kind(&entry.file_name()) else {
            if planted {
                let why = format!("{} is not a file of the cache", entry.path().display());
                return Err(refused(dir, &why));
            }
            continue;
        };
        let path = entry.path();
        let file = windows_acl::open(&path)?;
        let others = match file.metadata()?.is_file() {
            true => windows_acl::access(&file)?.others,
            // A link or a folder in the place of a file.
            false => Others::Write,
        };
        let distrust = planted || others == Others::Write;
        match kind {
            Kind::Disposable if distrust => {
                drop(file);
                std::fs::remove_file(&path)?;
                if windows_acl::first_time(&path, "cache file") {
                    tracing::warn!(path = %path.display(), "removed a file of the netmap cache that other users could change");
                }
            }
            Kind::Chain if distrust => {
                drop(file);
                let empty = dir.join(format!(
                    "{TKA_CHAIN_CACHE_FILE}.{}-0.tmp",
                    std::process::id()
                ));
                match std::fs::remove_file(&empty) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => drop(windows_acl::create_new_file(&empty)?),
                }
                std::fs::rename(&empty, &path)?;
                if windows_acl::first_time(&path, "chain") {
                    tracing::warn!(path = %path.display(), "other users could change the stored tailnet-lock chain, so it is not used");
                }
            }
            // Never another file here: two nodes could then each hold a lock. It has no content.
            Kind::Lock if !file.metadata()?.is_file() => {
                return Err(refused(&path, "not a regular file"));
            }
            _ if others != Others::Nothing => windows_acl::restrict(&file)?,
            _ => {}
        }
    }
    Ok(())
}

fn refused(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing the netmap cache at {}: {why}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use std::{os::windows::fs::OpenOptionsExt as _, path::PathBuf, process::Command};

    use super::*;
    use crate::windows_acl::Access;

    const STAGE: &str = "tka-chain.12-3.tmp";
    const EVERYONE_FULL: [&str; 2] = ["/grant", "*S-1-1-0:(OI)(CI)F"];
    const EVERYONE_READ: [&str; 2] = ["/grant", "*S-1-1-0:(OI)(CI)R"];

    /// A new folder whose files take their rights from it, as an older version left it.
    fn old_folder(name: &str, rights: &[&str]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ts-cache-dir-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        if !rights.is_empty() {
            icacls(&dir, rights);
        }
        dir
    }

    fn fill(dir: &Path) {
        for name in [
            NETMAP_CACHE_FILE,
            TKA_CHAIN_CACHE_FILE,
            STAGE,
            TKA_CHAIN_LOCK_FILE,
        ] {
            std::fs::write(dir.join(name), b"old").unwrap();
        }
    }

    fn icacls(path: &Path, args: &[&str]) -> String {
        let out = Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn access(path: &Path) -> Access {
        windows_acl::access(&windows_acl::open(path).unwrap()).unwrap()
    }

    fn assert_private(path: &Path) {
        let access = access(path);
        assert_eq!(access.others, Others::Nothing, "{}", path.display());
        assert!(!access.foreign_owner, "{}", path.display());
    }

    fn secure(dir: &Path) -> io::Result<()> {
        CacheDir::open(dir)?.secure(dir)
    }

    fn read(dir: &Path, name: &str) -> Option<Vec<u8>> {
        std::fs::read(dir.join(name)).ok()
    }

    #[test]
    fn a_new_folder_is_private_and_so_is_what_is_made_in_it() {
        let root = old_folder("new", &EVERYONE_FULL);
        let dir = root.join("a").join("cache");
        let opened = CacheDir::open(&dir).unwrap();
        for dir in [&dir, &root.join("a")] {
            assert_private(dir);
            assert!(access(dir).protected);
        }
        std::fs::rename(&dir, root.join("moved")).expect_err("nobody can move it now");
        opened.secure(&dir).unwrap();
        std::fs::write(dir.join(TKA_CHAIN_LOCK_FILE), b"").unwrap();
        assert_private(&dir.join(TKA_CHAIN_LOCK_FILE));
        assert_eq!(access(&root).others, Others::Write, "the parent stays");
        drop(opened);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Others could read, so what is there is still ours.
    #[test]
    fn a_folder_that_others_can_read_becomes_private_and_keeps_its_files() {
        let dir = old_folder("read", &EVERYONE_READ);
        fill(&dir);
        assert_eq!(access(&dir).others, Others::Read);
        assert_eq!(access(&dir.join(NETMAP_CACHE_FILE)).others, Others::Read);

        secure(&dir).unwrap();

        assert_private(&dir);
        assert!(access(&dir).protected);
        for name in [
            NETMAP_CACHE_FILE,
            TKA_CHAIN_CACHE_FILE,
            STAGE,
            TKA_CHAIN_LOCK_FILE,
        ] {
            assert_private(&dir.join(name));
            assert_eq!(read(&dir, name).as_deref(), Some(&b"old"[..]), "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Others could write, so nothing that is there counts. A handle from before does not reach the new
    /// files.
    #[test]
    fn a_folder_that_others_can_write_loses_the_map_and_the_chain() {
        use std::io::Write as _;

        let dir = old_folder("write", &EVERYONE_FULL);
        fill(&dir);
        let mut held = [NETMAP_CACHE_FILE, TKA_CHAIN_CACHE_FILE].map(|name| {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).open(dir.join(name)).unwrap()
        });

        secure(&dir).unwrap();

        for file in &mut held {
            file.write_all(b"planted").unwrap();
        }
        assert_private(&dir);
        assert_eq!(read(&dir, NETMAP_CACHE_FILE), None);
        assert_eq!(read(&dir, STAGE), None);
        assert_eq!(read(&dir, TKA_CHAIN_CACHE_FILE).as_deref(), Some(&b""[..]));
        assert_eq!(
            read(&dir, TKA_CHAIN_LOCK_FILE).as_deref(),
            Some(&b"old"[..])
        );
        for name in [TKA_CHAIN_CACHE_FILE, TKA_CHAIN_LOCK_FILE] {
            assert_private(&dir.join(name));
        }

        // What the node writes from now on stays.
        std::fs::write(dir.join(NETMAP_CACHE_FILE), b"new").unwrap();
        secure(&dir).unwrap();
        assert_eq!(read(&dir, NETMAP_CACHE_FILE).as_deref(), Some(&b"new"[..]));
        drop(held);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The folder is private, but one file has rights of its own.
    #[test]
    fn a_file_with_rights_of_its_own_is_judged_by_them() {
        let dir = old_folder("own-rights", &[]);
        fill(&dir);
        assert_eq!(
            access(&dir).others,
            Others::Nothing,
            "the folder of the test"
        );
        icacls(&dir.join(NETMAP_CACHE_FILE), &["/grant", "*S-1-1-0:M"]);
        icacls(&dir.join(TKA_CHAIN_CACHE_FILE), &["/grant", "*S-1-1-0:R"]);
        icacls(&dir.join(TKA_CHAIN_LOCK_FILE), &["/grant", "*S-1-1-0:M"]);

        secure(&dir).unwrap();

        assert_eq!(
            read(&dir, NETMAP_CACHE_FILE),
            None,
            "others could change it"
        );
        assert_eq!(
            read(&dir, TKA_CHAIN_CACHE_FILE).as_deref(),
            Some(&b"old"[..])
        );
        for name in [TKA_CHAIN_CACHE_FILE, STAGE, TKA_CHAIN_LOCK_FILE] {
            assert_private(&dir.join(name));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Only an administrator can give a folder away, so this needs one. The runner of the CI is one.
    #[test]
    fn a_folder_of_another_owner_counts_as_writable() {
        let dir = old_folder("owner", &[]);
        fill(&dir);
        // The Guests group.
        let given = Command::new("icacls")
            .arg(&dir)
            .args(["/setowner", "*S-1-5-32-546"])
            .output()
            .unwrap();
        if !given.status.success() {
            assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "{given:?}");
            return;
        }
        let before = access(&dir);
        assert!(before.foreign_owner);
        assert_eq!(before.others, Others::Write);

        secure(&dir).unwrap();

        assert_private(&dir);
        assert_eq!(read(&dir, NETMAP_CACHE_FILE), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_shared_folder_with_other_files_is_refused_and_not_changed() {
        for rights in [EVERYONE_READ, EVERYONE_FULL] {
            let dir = old_folder("foreign", &rights);
            fill(&dir);
            std::fs::write(dir.join("report.txt"), b"mine").unwrap();
            let before = icacls(&dir, &[]);

            let error = CacheDir::open(&dir).unwrap_err();

            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("report.txt"), "{error}");
            assert_eq!(icacls(&dir, &[]), before);
            for name in [
                NETMAP_CACHE_FILE,
                TKA_CHAIN_CACHE_FILE,
                STAGE,
                TKA_CHAIN_LOCK_FILE,
            ] {
                assert_eq!(read(&dir, name).as_deref(), Some(&b"old"[..]), "{name}");
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Only the names that a write uses count as files of the cache. A copy with a similar name keeps the
    /// whole folder from being changed.
    #[test]
    fn a_copy_with_a_similar_name_is_not_removed() {
        for ours in ["netmap.json.tmp", "tka-chain.tmp", STAGE] {
            assert!(kind(ours.as_ref()) == Some(Kind::Disposable), "{ours}");
        }
        for name in [
            "tka-chain.2026-12-29.tmp",
            "tka-chain.20261229.tmp",
            "tka-chain.12-.tmp",
            "tka-chain.-3.tmp",
            "tka-chain..tmp",
            "netmap.json.12-3.tmp",
            "netmap.json.1.tmp",
        ] {
            let dir = old_folder("similar", &EVERYONE_FULL);
            fill(&dir);
            std::fs::write(dir.join(name), b"mine").unwrap();
            let error = CacheDir::open(&dir).unwrap_err();
            assert!(error.to_string().contains(name), "{error}");
            assert_eq!(read(&dir, name).as_deref(), Some(&b"mine"[..]));
            assert_eq!(
                read(&dir, TKA_CHAIN_CACHE_FILE).as_deref(),
                Some(&b"old"[..])
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A folder whose list does not come from its parent can let others in all the same.
    #[test]
    fn a_folder_with_its_own_list_that_lets_others_in_becomes_private() {
        let dir = old_folder("own-list", &["/inheritance:d"]);
        icacls(&dir, &EVERYONE_FULL);
        fill(&dir);
        let before = access(&dir);
        assert!(before.protected);
        assert_eq!(before.others, Others::Write);

        secure(&dir).unwrap();

        assert_private(&dir);
        assert_eq!(read(&dir, NETMAP_CACHE_FILE), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Two starts open the same old folder. The second one gets the lock when the first has made the
    /// folder private and written its state, and keeps that state.
    #[test]
    fn a_start_that_waited_for_the_lock_keeps_what_the_first_one_wrote() {
        let dir = old_folder("second-start", &EVERYONE_FULL);
        fill(&dir);
        let [first, second] = [(); 2].map(|()| CacheDir::open(&dir).unwrap());
        first.secure(&dir).unwrap();
        for name in [NETMAP_CACHE_FILE, TKA_CHAIN_CACHE_FILE] {
            std::fs::write(dir.join(name), b"new").unwrap();
        }
        drop(first);

        second.secure(&dir).unwrap();

        for name in [NETMAP_CACHE_FILE, TKA_CHAIN_CACHE_FILE] {
            assert_eq!(read(&dir, name).as_deref(), Some(&b"new"[..]), "{name}");
        }
        drop(second);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The folder is private when the second start gets the lock, but others can still write to the files
    /// in it. The second start does not use them.
    #[test]
    fn a_start_that_waited_for_the_lock_still_judges_each_file() {
        let dir = old_folder("second-start-files", &EVERYONE_FULL);
        fill(&dir);
        let [first, second] = [(); 2].map(|()| CacheDir::open(&dir).unwrap());
        first.secure(&dir).unwrap();
        for name in [NETMAP_CACHE_FILE, TKA_CHAIN_CACHE_FILE] {
            std::fs::write(dir.join(name), b"planted").unwrap();
            icacls(&dir.join(name), &["/grant", "*S-1-1-0:M"]);
            assert_eq!(access(&dir.join(name)).others, Others::Write, "{name}");
        }
        drop(first);
        assert_private(&dir);

        second.secure(&dir).unwrap();

        assert_eq!(read(&dir, NETMAP_CACHE_FILE), None);
        assert_eq!(read(&dir, TKA_CHAIN_CACHE_FILE).as_deref(), Some(&b""[..]));
        assert_private(&dir.join(TKA_CHAIN_CACHE_FILE));
        drop(second);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A file that is not of the cache is no problem while nobody else can reach the folder.
    #[test]
    fn a_private_folder_with_other_files_is_used() {
        let dir = old_folder("private-foreign", &[]);
        fill(&dir);
        std::fs::write(dir.join("report.txt"), b"mine").unwrap();
        secure(&dir).unwrap();
        assert_eq!(read(&dir, "report.txt").as_deref(), Some(&b"mine"[..]));
        assert_eq!(read(&dir, NETMAP_CACHE_FILE).as_deref(), Some(&b"old"[..]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_junction_is_not_followed() {
        let junction = |link: &Path, target: &Path| {
            let made = Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .args([link, target])
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        };
        let target = old_folder("junction-target", &EVERYONE_FULL);
        fill(&target);
        let before = icacls(&target, &[]);
        let root = old_folder("junction", &EVERYONE_FULL);

        // In the place of the folder.
        junction(&root.join("link"), &target);
        CacheDir::open(&root.join("link")).unwrap_err();

        // In the place of a file.
        let dir = root.join("cache");
        std::fs::create_dir(&dir).unwrap();
        junction(&dir.join(TKA_CHAIN_LOCK_FILE), &target);
        secure(&dir).unwrap_err();

        assert_eq!(icacls(&target, &[]), before);
        assert_eq!(
            read(&target, NETMAP_CACHE_FILE).as_deref(),
            Some(&b"old"[..])
        );
        std::fs::remove_dir(root.join("link")).unwrap();
        std::fs::remove_dir(dir.join(TKA_CHAIN_LOCK_FILE)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&target).unwrap();
    }

    /// Somebody keeps the planted map open so that it cannot go. The folder is then refused, and the next
    /// start still sees that others could write.
    #[test]
    fn a_map_that_cannot_be_removed_fails_and_the_next_start_tries_again() {
        let dir = old_folder("held", &EVERYONE_FULL);
        fill(&dir);
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(3) // Not FILE_SHARE_DELETE.
            .open(dir.join(NETMAP_CACHE_FILE))
            .unwrap();
        secure(&dir).unwrap_err();
        assert_eq!(access(&dir).others, Others::Write);

        drop(held);
        secure(&dir).unwrap();
        assert_eq!(read(&dir, NETMAP_CACHE_FILE), None);
        assert_private(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_the_names_of_the_cache_are_its_files() {
        for name in [
            "netmap.json",
            "netmap.json.tmp",
            "tka-chain",
            "tka-chain.tmp",
            "tka-chain.12-3.tmp",
            "tka-chain.lock",
        ] {
            assert!(kind(name.as_ref()).is_some(), "{name}");
        }
        for name in [
            "",
            "tka-chain.manual-backup.tmp",
            "tka-chain..tmp",
            "keys.json",
        ] {
            assert!(kind(name.as_ref()).is_none(), "{name}");
        }
    }
}

//! Persist the identity accepted by control, independently of registration and packet handling.

use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use tailscale::config::save_key_file;
use tokio::sync::watch;
use ts_keys::PersistState;

/// Lock before even the first load (which can create or migrate the file). Atomic replacement
/// changes the key file's inode, so lock a separate, permanent entry. As with the runtime's
/// profile lease, the directory and its contents must stay under the runner's exclusive control.
pub(super) fn acquire(dir: &Path) -> io::Result<(PathBuf, File)> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        builder.mode(0o700);
        options.mode(0o600);
    }
    builder.create(dir)?;
    let dir = dir.canonicalize()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if dir.metadata()?.mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "state directory is writable by other users",
            ));
        }
    }
    // `save_key_file` opens the parent directory read-only to fsync atomic renames on Unix, so
    // verify read access at startup rather than letting a mode such as 0300 fail on the first key
    // rotation.
    fs::read_dir(&dir)?;

    let lock_path = dir.join("keys.lock");
    check_entry(&lock_path)?;
    let lock = options.open(lock_path)?;
    lock.try_lock().map_err(|err| match err {
        fs::TryLockError::WouldBlock => io::Error::other("state directory already in use"),
        fs::TryLockError::Error(err) => err,
    })?;
    let path = dir.join("keys.json");
    check_entry(&path)?;
    Ok((path, lock))
}

// Loading through a symlink would read its target, but saving would replace the link itself.
fn check_entry(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 {
                    return Err(io::Error::other("hard-linked identity file"));
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::Storage::FileSystem::{
                    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
                };

                let file = File::open(path)?;
                // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 C struct whose all-zero
                // bit pattern is valid before `GetFileInformationByHandle` populates it.
                let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
                // SAFETY: `file.as_raw_handle()` is a live OS file handle for this call and
                // `&mut info` is valid for writes.
                if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                if info.nNumberOfLinks != 1 {
                    return Err(io::Error::other("hard-linked identity file"));
                }
            }
            Ok(())
        }
        Ok(_) => Err(io::Error::other("expected a regular identity file")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

pub(super) async fn persist(
    keys: watch::Receiver<PersistState>,
    path: PathBuf,
) -> Result<(), tailscale::Error> {
    write_updates(keys, |state| save_key_file(&path, state)).await
}

async fn write_updates<E, F: Future<Output = Result<(), E>>>(
    mut keys: watch::Receiver<PersistState>,
    mut save: impl FnMut(PersistState) -> F,
) -> Result<(), E> {
    // The device marks only the original startup value seen. changed() delivers even a
    // pre-subscription rotation, and the final unseen update after the publisher closes.
    while keys.changed().await.is_ok() {
        let mut delay = Duration::from_secs(1);
        let mut final_attempt = false;
        loop {
            // Never hold the watch lock over I/O or race two renames. A newer update
            // supersedes any failed or queued snapshot, including during backoff.
            let state = keys.borrow_and_update().clone();
            match save(state).await {
                Ok(()) => break,
                Err(err) if final_attempt => return Err(err),
                Err(_) => tracing::warn!("could not save accepted identity, retrying"),
            }
            tokio::select! {
                changed = keys.changed() => final_attempt = changed.is_err(),
                _ = tokio::time::sleep(delay) => {
                    delay = (delay * 2).min(Duration::from_secs(30));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use tailscale::config::{BadFormatBehavior, load_key_file};

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("exit-keys-{:x}", rand::random::<u128>())))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                drop(fs::set_permissions(
                    &self.0,
                    fs::Permissions::from_mode(0o700),
                ));
            }
            drop(fs::remove_dir_all(&self.0));
        }
    }

    #[tokio::test]
    async fn rotation_before_subscription_survives_restart_and_file_replacement() {
        let dir = Scratch::new();
        let (path, lock) = acquire(&dir.0).unwrap();
        let mut state = load_key_file(&path, BadFormatBehavior::Error)
            .await
            .unwrap();
        #[cfg(unix)]
        let before = File::open(&path).unwrap();

        let (tx, startup) = watch::channel(state.clone());
        state.rotate_node_key();
        tx.send_replace(state.clone());
        let keys = startup.clone(); // Device::watch_key_state
        drop(tx);
        persist(keys, path.clone()).await.unwrap();
        assert!(acquire(&dir.0).is_err());
        drop(lock);

        let (path, _lock) = acquire(&dir.0).unwrap();
        let restored = load_key_file(&path, BadFormatBehavior::Error)
            .await
            .unwrap();
        assert!(restored.node_key.public_key() == state.node_key.public_key());
        assert!(restored.old_node_key == state.old_node_key);
        assert!(restored.machine_key.public_key() == state.machine_key.public_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let after = path.metadata().unwrap();
            assert_ne!(before.metadata().unwrap().ino(), after.ino());
            assert_eq!(after.mode() & 0o777, 0o600);
        }

        // Clearing the rotation anchor alone is also a durable update.
        let (tx, keys) = watch::channel(restored);
        state.old_node_key = None;
        tx.send_replace(state);
        drop(tx);
        persist(keys, path.clone()).await.unwrap();
        let restored = load_key_file(&path, BadFormatBehavior::Error)
            .await
            .unwrap();
        assert!(restored.old_node_key.is_none());
    }

    #[tokio::test]
    async fn unchanged_startup_is_never_rewritten() {
        let (tx, keys) = watch::channel(PersistState::default());
        drop(tx);
        write_updates(keys, |_| ready(Err(()))).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn failed_write_retries_without_another_rotation() {
        let (tx, keys) = watch::channel(PersistState::default());
        tx.send_replace(PersistState::default());
        let mut tx = Some(tx);
        let start = tokio::time::Instant::now();
        let mut attempts = Vec::new();
        write_updates(keys, |_| {
            attempts.push(start.elapsed().as_secs());
            ready(if attempts.len() < 3 {
                Err(())
            } else {
                drop(tx.take());
                Ok(())
            })
        })
        .await
        .unwrap();
        assert_eq!(attempts, [0, 1, 3]);
    }

    #[tokio::test(start_paused = true)]
    async fn updates_during_failed_write_coalesce_and_bypass_backoff() {
        let (tx, keys) = watch::channel(PersistState::default());
        let first = PersistState::default();
        let last = PersistState::default();
        tx.send_replace(first.clone());
        let mut tx = Some(tx);
        let start = tokio::time::Instant::now();
        let mut seen = Vec::new();
        write_updates(keys, |state| {
            seen.push(state.node_key.public_key());
            ready(if seen.len() == 1 {
                let tx = tx.as_ref().unwrap();
                tx.send_replace(PersistState::default());
                tx.send_replace(last.clone());
                Err(())
            } else {
                drop(tx.take());
                Ok(())
            })
        })
        .await
        .unwrap();
        assert!(seen == [first.node_key.public_key(), last.node_key.public_key()]);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_retries_once_then_reports_a_persistent_failure() {
        let (tx, keys) = watch::channel(PersistState::default());
        tx.send_replace(PersistState::default());
        drop(tx);
        let mut attempts = 0;
        let result = write_updates(keys, |_| {
            attempts += 1;
            ready(Err(()))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts, 2);
    }

    #[cfg(unix)]
    #[test]
    fn creates_a_private_directory_and_refuses_a_shared_one() {
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new();
        let (_, lock) = acquire(&dir.0).unwrap();
        assert_eq!(lock.metadata().unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(dir.0.metadata().unwrap().permissions().mode() & 0o077, 0);
        drop(lock);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(acquire(&dir.0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_linked_identity_or_lock() {
        let dir = Scratch::new();
        let (path, lock) = acquire(&dir.0).unwrap();
        drop(lock);
        let other = dir.0.join("other");
        fs::write(&other, []).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(acquire(&dir.0).is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(acquire(&dir.0).is_err());
        fs::remove_file(&path).unwrap();
        let lock = dir.0.join("keys.lock");
        fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink(&other, lock).unwrap();
        assert!(acquire(&dir.0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_unreadable_state_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new();
        let (_, lock) = acquire(&dir.0).unwrap();
        drop(lock);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o300)).unwrap();
        if fs::read_dir(&dir.0).is_ok() {
            // Running with privileges (e.g. root) that bypass directory read permissions.
            return;
        }
        assert!(acquire(&dir.0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn refuses_hard_linked_identity_file() {
        let dir = Scratch::new();
        let (path, lock) = acquire(&dir.0).unwrap();
        drop(lock);
        let other = dir.0.join("other");
        fs::write(&other, []).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(acquire(&dir.0).is_err());
    }
}

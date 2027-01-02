//! The profile's Tailnet-Lock chain store and the one task that advances it (design §2a.8, §2e.2).
//!
//! Go keeps a profile's authority in its own store (`tka-profiles/<id>`, `tailnet-lock.go:532`),
//! opened apart from the netmap cache and advanced only through that storage: a sync that cannot
//! store what it verified reports an error and leaves the authority it had
//! (`tailnet-lock.go:487-533`). Here the store is [`TkaChainStore`], one file in the netmap cache's
//! vetted directory, and the one writer is an [`AuthorityTask`]: it runs the sync, writes the chain
//! it verified, and only then reports. [`TkaAuthority`] owns the chain, the store and the task for
//! the control runner: it starts at most one task, adopts a result only from the task it is
//! waiting for, and stops the task with [`TkaAuthority::finish`], which cancels the control round
//! trips but never a write that has started and joins the task, so after `finish` returns nothing
//! of it can still reach the disk.
//!
//! A configured store is owned through a [`ProfileLease`]: an exclusive OS lock on
//! `<dir>/tka-chain.lock`, taken before the control runner starts and held for the runtime's
//! lifetime (design F2a-3). A second runtime on the same directory, under any spelling of it, does
//! not start ([`LeaseError::Busy`]). An owner that is dropped instead of stopped (a shutdown that
//! timed out) releases the lease when its last reference closes: a write it had been admitted to
//! holds one until it has renamed into place (or failed, leaving the old chain), so a start that
//! takes the lease after it reads the chain that write left, and a write not admitted by then can
//! no longer begin. A start that the old owner or its write outlasts fails busy instead.
//!
//! The chain changes only through verified outcomes. A bare disabled bit, an absent genesis, a
//! failed sync and a failed write leave it as it was; only a verified disablement removes it: with
//! the lock reported off, the task fetches control's disablement secret and the chain is removed
//! only when the secret matches one of its disablement values (Go `tkaApplyDisablementLocked`,
//! `tailnet-lock.go:405-414,517-526`).

use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Arc, Weak},
    time::Duration,
};

use futures::FutureExt as _;
use tokio::sync::watch;
use ts_control::TkaStatus;

use crate::tka_sync::{SyncedTka, TkaSyncDriverError};

/// The stored chain, as a run finds it (design §2a.8 `ChainState`).
pub(crate) enum ChainState {
    /// No chain is stored for the profile.
    None,
    /// A chain that verifies from genesis.
    Verified(SyncedTka),
    /// A chain may be stored but cannot be read, fails the directory vetting, or does not verify.
    /// It vouches for no peer and is never taken for "no lock": a disabled bit does not remove it,
    /// and the next sync bootstraps over it.
    Unverifiable,
}

impl ChainState {
    /// The verified chain, if any.
    pub(crate) fn verified(&self) -> Option<&SyncedTka> {
        match self {
            Self::Verified(synced) => Some(synced),
            Self::None | Self::Unverifiable => None,
        }
    }
}

/// Why a verified chain was not committed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ChainStoreError {
    /// The store cannot be walked from genesis to head, so it has no linear form to write.
    #[error("the verified chain cannot be walked from genesis to head")]
    Unwalkable,
    /// The write or the rename failed; the chain on disk is the one that was there before.
    #[error("writing the tailnet-lock chain: {0}")]
    Write(#[from] std::io::Error),
    /// The owner stopped, or released the profile, before the write was admitted: nothing was
    /// written, so the next owner reads the chain it opened (design F2a-3).
    #[error("the tailnet-lock chain's owner stopped before the write began")]
    Stopped,
}

/// How long a start waits for the profile's previous owner to release its lease before it fails
/// with [`LeaseError::Busy`]: long enough for a write a stopped owner had begun to rename into
/// place.
const LEASE_WAIT: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(5)
};

/// How often a start waiting for the lease tries it again.
const LEASE_RETRY: Duration = Duration::from_millis(20);

/// Why a configured chain store could not be opened at start-up.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LeaseError {
    /// Another owner held the profile directory's lease for the whole start-up wait: another live
    /// runtime on the same directory, or a stopped one whose write has not finished. Retryable.
    #[error("the tailnet-lock chain in {0} is held by another runtime")]
    Busy(PathBuf),
    /// The directory or its lock entry could not be created, vetted, opened or locked.
    #[error("opening the tailnet-lock chain in {path}: {source}")]
    Unavailable {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// The profile directory as the runtime uses it from start-up on: absolute against the working
/// directory at start-up, with `.` components and trailing separators removed, so a later change
/// of working directory cannot move it and a final component that is a link is seen as one
/// (`link/` and `link/.` name the link, not its target). `..` is kept as written on Unix, where it
/// follows the links it crosses; on Windows `std::path::absolute` resolves it by name.
pub(crate) fn freeze_profile_dir(dir: &Path) -> std::io::Result<PathBuf> {
    Ok(std::path::absolute(dir)?.components().collect())
}

/// The exclusive lease on a configured profile directory (design F2a-3): its lock entry, opened and
/// locked with [`File::try_lock`] (`flock` on Unix, `LockFileEx` on Windows), and the directory's
/// path, frozen when the lease was taken ([`freeze_profile_dir`]).
///
/// **Precondition.** From the start of the acquisition, its wait for a previous owner included,
/// to the lease's final release, which can follow the runtime's shutdown while a write it admitted
/// finishes, the profile directory, the links among its ancestors and the lock entry stay what
/// they were: the same directory at the same path, the same file at `tka-chain.lock`. The
/// guarantee is for cooperating runtimes on supported local filesystems (a network filesystem may
/// grant the lock without excluding anyone). This is Go's own assumption for its chain store, whose
/// filesystem chonk needs exclusive, stable access to its directory (`tka/tailchonk.go:289-331`).
/// Within it the kernel arbitrates every opening of the lock entry, whatever the spelling of the
/// directory, and the chain's path-based reads and writes reach the leased directory.
#[derive(Debug)]
pub(crate) struct ProfileLease {
    /// The profile directory, frozen.
    dir: PathBuf,
    /// The chain's reader, with the netmap cache's vetting.
    cache: ts_control::NetmapCache,
    /// The locked lock entry: the lease lasts until it closes.
    _lock: File,
    /// Closed right after the lock entry, when the last reference to the lease goes:
    /// [`released`](Self::released) watches for it.
    released: watch::Sender<()>,
}

impl ProfileLease {
    /// Take the lease on `dir`, waiting up to [`LEASE_WAIT`] for a previous owner to release it.
    /// The wait ends with the future: dropping it stops waiting.
    pub(crate) async fn acquire(dir: &Path) -> Result<Arc<Self>, LeaseError> {
        Self::acquire_within(dir, LEASE_WAIT).await
    }

    /// Take the lease on `dir` with one lock attempt: `Busy` if anyone holds it now.
    #[cfg(test)]
    pub(crate) async fn try_acquire(dir: &Path) -> Result<Arc<Self>, LeaseError> {
        Self::acquire_within(dir, Duration::ZERO).await
    }

    async fn acquire_within(dir: &Path, wait: Duration) -> Result<Arc<Self>, LeaseError> {
        let deadline = tokio::time::Instant::now() + wait;
        let unavailable = |path: &Path, source| LeaseError::Unavailable {
            path: path.to_path_buf(),
            source,
        };
        let dir = freeze_profile_dir(dir).map_err(|e| unavailable(dir, e))?;
        // Make and vet the directory and open and vet the lock entry once, on this thread: a few
        // local metadata calls, so the wait below never queues behind the blocking pool.
        // On Windows the directory opens here and becomes private below, under the lock.
        #[cfg(windows)]
        let opened = ts_control::windows_cache_dir::CacheDir::open(&dir)
            .map_err(|e| unavailable(&dir, e))?;
        let lock = create_private_dir(&dir)
            .and_then(|()| open_lock_entry(&dir.join(ts_control::TKA_CHAIN_LOCK_FILE)))
            .map_err(|e| unavailable(&dir, e))?;
        // Only contention is retried, on the handle already open, and never past the deadline.
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(e) => {
                    if let Some(failed) = lock_failure(&dir, e) {
                        return Err(failed);
                    }
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(LeaseError::Busy(dir));
                    }
                    tokio::time::sleep(LEASE_RETRY.min(deadline - now)).await;
                    // A retry never starts past the deadline, however late this task runs again.
                    if tokio::time::Instant::now() > deadline {
                        return Err(LeaseError::Busy(dir));
                    }
                }
            }
        }
        #[cfg(windows)]
        opened.secure(&dir).map_err(|e| unavailable(&dir, e))?;
        // Held now: no other owner writes here until this lease is released, so every stage
        // already in the directory is a dead write's leftover.
        sweep_stale_stages(&dir);
        let (released, _) = watch::channel(());
        Ok(Arc::new(Self {
            cache: ts_control::NetmapCache::new(&dir),
            dir,
            _lock: lock,
            released,
        }))
    }

    /// A receiver whose `changed` fails once the lease has been released: every reference to it
    /// dropped, the lock entry closed, a write it admitted finished.
    pub(crate) fn released(&self) -> watch::Receiver<()> {
        self.released.subscribe()
    }

    /// Replace the chain with `blob`, synchronously: a private staging file this call creates (a
    /// name already taken is skipped; stages a crash left were removed when the lease was taken,
    /// [`sweep_stale_stages`]), renamed onto `tka-chain`, and removed again if anything after its
    /// creation fails, so the chain on disk is the old one or the new one. An error means the old
    /// one. Runs with the lease held by its caller.
    fn write_chain(&self, blob: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;

        // Opened before anything changes: a directory this process cannot open fails the write
        // with the old chain in place, not after the rename.
        #[cfg(unix)]
        let dir = File::open(&self.dir)?;

        #[cfg(not(windows))]
        let options = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            options
        };
        let mut attempts = 0;
        let (tmp, mut file) = loop {
            let n = STAGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp = self.dir.join(format!(
                "{}.{}-{n}.tmp",
                ts_control::TKA_CHAIN_CACHE_FILE,
                std::process::id()
            ));
            #[cfg(windows)]
            let made = ts_control::windows_acl::create_new_file(&tmp);
            #[cfg(not(windows))]
            let made = options.open(&tmp);
            match made {
                Ok(file) => break (tmp, file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => {
                    attempts += 1;
                }
                Err(e) => return Err(e),
            }
        };
        let written = file
            .write_all(blob)
            .and_then(|()| file.sync_all())
            .and_then(|()| std::fs::rename(&tmp, self.dir.join(ts_control::TKA_CHAIN_CACHE_FILE)));
        if written.is_err() {
            std::fs::remove_file(&tmp).ok();
            return written;
        }
        // The rename is durable only once the directory entry is: without this a power cut can
        // bring back the older chain, an authority this node has already moved past.
        #[cfg(unix)]
        sync_dir(&dir, &self.dir);
        Ok(())
    }

    /// Remove the chain, synchronously (Go `tkaApplyDisablementLocked`'s `storage.RemoveAll`): a
    /// chain already gone counts as removed, and its removal is synced again, as an earlier one
    /// may not have been. An error means the chain is still there. Runs with the lease held by its
    /// caller.
    fn remove_chain(&self) -> std::io::Result<()> {
        #[cfg(unix)]
        let dir = File::open(&self.dir)?;
        match std::fs::remove_file(self.dir.join(ts_control::TKA_CHAIN_CACHE_FILE)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        #[cfg(unix)]
        sync_dir(&dir, &self.dir);
        Ok(())
    }
}

/// The counter in this process's staging names, `tka-chain.<pid>-<n>.tmp`. It starts at 0 in
/// every process, so a process that always runs with the same pid (pid 1 in a container) reuses
/// the names an earlier crash may have left.
static STAGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Remove the staging files a write that never finished left in `dir` (`tka-chain.<pid>-<n>.tmp`,
/// both parts decimal digits, as [`ProfileLease::write_chain`] names them), called with the lease
/// held, so none of them can belong to a live write. Any other file, such as a
/// `tka-chain.manual-backup.tmp` an operator left there, stays. Without this, every crash between
/// a stage's creation and its rename leaves one more, and a process that always starts with the
/// same pid tries those same names first: after 9 of them the first write of that process fails
/// (each name it tries moves its counter on, so a later write can find a free one).
/// Go's `atomicfile.WriteFile` names each stage at random (`os.CreateTemp`,
/// `atomicfile/atomicfile.go:26`), so its leftovers never block a write, but they stay forever;
/// here they go. A stage that cannot be removed is logged and left: the write still tries 9 names.
/// The directory is not synced: a stage the next start finds again is removed again.
fn sweep_stale_stages(dir: &Path) {
    let prefix = format!("{}.", ts_control::TKA_CHAIN_CACHE_FILE);
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            tracing::warn!(
                dir = %dir.display(),
                error = %e,
                "cannot list the profile directory for stale tailnet-lock chain stages"
            );
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let is_stage = name
            .to_str()
            .and_then(|name| name.strip_prefix(&prefix))
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .and_then(|rest| rest.split_once('-'))
            .is_some_and(|(pid, n)| digits(pid) && digits(n));
        if !is_stage {
            continue;
        }
        let path = entry.path();
        match std::fs::remove_file(&path) {
            Ok(()) => {
                tracing::debug!(path = %path.display(), "removed a stale tailnet-lock chain stage")
            }
            Err(e) => tracing::warn!(
                path = %path.display(),
                error = %e,
                "cannot remove a stale tailnet-lock chain stage"
            ),
        }
    }
}

/// Sync the directory `dir` opened at `path`, so the entries changed in it survive a power loss. A
/// failure is logged, not returned: the change has been made, so the chain on disk is the new
/// one, and a failed write would leave this runtime enforcing a chain other than the one a
/// restart reads. (Go's filesystem chonk does not sync directories at all: `atomicfile.WriteFile`,
/// `tka/tailchonk.go:742`.)
#[cfg(unix)]
fn sync_dir(dir: &File, path: &Path) {
    if let Err(e) = dir.sync_all() {
        tracing::warn!(
            dir = %path.display(),
            error = %e,
            "cannot sync the profile directory; the last tailnet-lock chain change may not \
             survive a power loss"
        );
    }
}

/// What a failed `try_lock` means: `None` for contention, which is retried until the deadline;
/// any other error, `Unsupported` included, fails the start-up.
fn lock_failure(dir: &Path, e: std::fs::TryLockError) -> Option<LeaseError> {
    match e {
        std::fs::TryLockError::WouldBlock => None,
        std::fs::TryLockError::Error(source) => Some(LeaseError::Unavailable {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

/// Create `dir` (and its parents) private to this user, `0700` on Unix, and require that it is a
/// directory, not a link, and on Unix owned by this user with no group or other permission. On
/// Unix the parent of each directory this call created is synced, so a chain committed below a
/// new directory survives a power loss with the directory that holds it.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    let created: Vec<&Path> = dir
        .ancestors()
        .take_while(|path| {
            matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
        .collect();
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(refused(dir, "not a directory"));
    }
    ensure_private(dir, &meta)?;
    #[cfg(unix)]
    for parent in created.iter().rev().filter_map(|path| path.parent()) {
        match File::open(parent) {
            Ok(opened) => sync_dir(&opened, parent),
            Err(e) => tracing::warn!(
                dir = %parent.display(),
                error = %e,
                "cannot sync the directory that holds the new profile directory"
            ),
        }
    }
    Ok(())
}

/// Open the lock entry at `path` for writing, created `0600` if missing and never truncated or
/// replaced, and require a private regular file: a link is refused, on Unix by `O_NOFOLLOW`. With
/// std's default sharing on Windows, so every contender reaches the lock.
fn open_lock_entry(path: &Path) -> std::io::Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => return Err(refused(path, "not a regular file")),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refused(path, "not a regular file"));
    }
    ensure_private(path, &meta)?;
    Ok(file)
}

/// On Unix, fail unless `meta` is owned by this user and has no group or other permission bits.
fn ensure_private(path: &Path, meta: &std::fs::Metadata) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // SAFETY: `geteuid` cannot fail, takes no arguments and touches no memory.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(refused(path, "owned by another user"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(refused(path, "readable or writable by other users"));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, meta);
    Ok(())
}

fn refused(path: &Path, why: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!("refusing {}: {why}", path.display()),
    )
}

/// The chain stored in `cache`'s directory, verified as it stands by the verifier the cold-start
/// replay uses.
pub(crate) async fn read_chain(cache: &ts_control::NetmapCache) -> ChainState {
    match cache.read_tka_chain().await {
        Ok(None) => ChainState::None,
        Ok(Some(blob)) => match crate::tka_sync::synced_from_encoded_chain(&blob) {
            Ok(synced) => ChainState::Verified(synced),
            Err(e) => {
                tracing::warn!(error = %e, "the stored tailnet-lock chain does not verify");
                ChainState::Unverifiable
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "the stored tailnet-lock chain cannot be read");
            ChainState::Unverifiable
        }
    }
}

/// The profile's Tailnet-Lock chain: in a configured directory under its [`ProfileLease`], one file
/// ([`ts_control::TKA_CHAIN_CACHE_FILE`]) vetted like the cached netmap but kept whatever the
/// netmap grant says and never removed by a netmap discard; without one, in memory only, as Go's
/// in-memory chonk without a var root.
#[derive(Debug)]
pub(crate) struct TkaChainStore {
    /// The lease, `None` in memory: the control runner's hold on it, beside the runtime's own.
    lease: Option<Arc<ProfileLease>>,
    /// Held by the store, so by the control runner until its stop has joined the authority task,
    /// and by the runtime: a graceful shutdown waits for it in either mode.
    owner: Arc<StoreOwner>,
    /// A test hook that holds an admitted write before it begins.
    #[cfg(test)]
    hold: Arc<std::sync::Mutex<Option<WriteHold>>>,
    /// A test hook that pauses admission between the stop check and the upgrade.
    #[cfg(test)]
    admission: Arc<std::sync::Mutex<Option<AdmissionPause>>>,
    /// A test hook that fails the next admitted write before it touches the directory.
    #[cfg(test)]
    fail: Arc<std::sync::atomic::AtomicBool>,
}

/// The token of a store's owners, in memory as on disk: the store (the control runner, until its
/// stop has joined the authority task and the runner is dropped) and the runtime hold it, and
/// [`released`](Self::released) reports when both are gone.
#[derive(Debug)]
pub(crate) struct StoreOwner {
    released: watch::Sender<()>,
}

impl StoreOwner {
    /// A receiver whose `changed` fails once every holder has dropped the token.
    pub(crate) fn released(&self) -> watch::Receiver<()> {
        self.released.subscribe()
    }
}

/// A held write: `entered` fires once the write is admitted and holds the lease, and it goes on
/// when `release` fires.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct WriteHold {
    pub(crate) entered: tokio::sync::oneshot::Sender<()>,
    pub(crate) release: tokio::sync::oneshot::Receiver<()>,
}

/// A paused admission: `reached` fires once the stop check has passed, the admitting thread then
/// sleeps for `pause` and records in `done` when it goes on to upgrade.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct AdmissionPause {
    pub(crate) reached: std::sync::mpsc::Sender<()>,
    pub(crate) pause: Duration,
    pub(crate) done: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
}

#[cfg(test)]
fn admission_pause(admission: &std::sync::Mutex<Option<AdmissionPause>>) {
    let paused = admission.lock().unwrap().take();
    if let Some(paused) = paused {
        paused.reached.send(()).ok();
        std::thread::sleep(paused.pause);
        *paused.done.lock().unwrap() = Some(std::time::Instant::now());
    }
}

impl TkaChainStore {
    /// The store in `dir`, the configured netmap cache directory, under its lease
    /// ([`ProfileLease::acquire`]); in memory without one.
    pub(crate) async fn open(dir: Option<&Path>) -> Result<Self, LeaseError> {
        let lease = match dir {
            Some(dir) => Some(ProfileLease::acquire(dir).await?),
            None => None,
        };
        Ok(Self::with_lease(lease))
    }

    /// A store without a directory: the chain lives in memory only.
    pub(crate) fn memory() -> Self {
        Self::with_lease(None)
    }

    fn with_lease(lease: Option<Arc<ProfileLease>>) -> Self {
        Self {
            lease,
            owner: Arc::new(StoreOwner {
                released: watch::channel(()).0,
            }),
            #[cfg(test)]
            hold: Default::default(),
            #[cfg(test)]
            admission: Default::default(),
            #[cfg(test)]
            fail: Default::default(),
        }
    }

    /// Hold this store's next admitted write before it begins.
    #[cfg(test)]
    pub(crate) fn hold_next_write(&self, hold: WriteHold) {
        *self.hold.lock().unwrap() = Some(hold);
    }

    /// Pause this store's next admission between its stop check and its upgrade.
    #[cfg(test)]
    pub(crate) fn pause_next_admission(&self, pause: AdmissionPause) {
        *self.admission.lock().unwrap() = Some(pause);
    }

    /// Fail this store's next admitted write with an I/O error, the directory left as it was.
    #[cfg(test)]
    pub(crate) fn fail_next_write(&self) {
        self.fail.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Open and verify the stored chain (design F2a-2).
    pub(crate) async fn load(&self) -> ChainState {
        match &self.lease {
            Some(lease) => read_chain(&lease.cache).await,
            None => ChainState::None,
        }
    }

    /// The writer an authority task commits through: it holds the lease weakly, so a task cannot
    /// keep the profile from the next owner while its round trips run.
    fn writer(&self) -> ChainWriter {
        ChainWriter {
            lease: self.lease.as_ref().map(Arc::downgrade),
            #[cfg(test)]
            hold: self.hold.clone(),
            #[cfg(test)]
            admission: self.admission.clone(),
            #[cfg(test)]
            fail: self.fail.clone(),
        }
    }

    /// The lease, for the runtime to hold for its lifetime; `None` in memory.
    pub(crate) fn lease(&self) -> Option<Arc<ProfileLease>> {
        self.lease.clone()
    }

    /// The store's owner token, for the runtime to hold beside the store's own.
    pub(crate) fn owner(&self) -> Arc<StoreOwner> {
        self.owner.clone()
    }

    /// Commit `synced` as the profile's chain: it has committed exactly when this returns `Ok`.
    #[cfg(test)]
    pub(crate) async fn commit(&self, synced: &SyncedTka) -> Result<(), ChainStoreError> {
        let (_running, running) = watch::channel(false);
        self.writer().commit_unless(synced, &running).await
    }

    /// Remove the stored chain from disk under the profile lease (Go `storage.RemoveAll`,
    /// `ipn/ipnlocal/tailnet-lock.go:830-832`). No-op for an in-memory store.
    pub(crate) async fn remove(&self) -> Result<(), ChainStoreError> {
        let (_running, running) = watch::channel(false);
        self.writer().remove_unless(&running).await
    }
}

/// Write `blob` as the stored chain in `cache`'s directory without a lease, as an earlier run left
/// it: a test fixture for a directory no runtime holds.
#[cfg(test)]
pub(crate) fn store_chain_fixture(cache: &ts_control::NetmapCache, blob: &[u8]) {
    let path = cache.tka_chain_path();
    create_private_dir(path.parent().expect("a directory")).expect("the fixture directory");
    std::fs::write(&path, blob).expect("the fixture chain");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("a private fixture");
    }
}

/// An authority task's way to the chain: a weak reference to the lease, made strong only to admit a
/// write.
struct ChainWriter {
    /// `None` in memory.
    lease: Option<Weak<ProfileLease>>,
    #[cfg(test)]
    hold: Arc<std::sync::Mutex<Option<WriteHold>>>,
    #[cfg(test)]
    admission: Arc<std::sync::Mutex<Option<AdmissionPause>>>,
    #[cfg(test)]
    fail: Arc<std::sync::atomic::AtomicBool>,
}

impl ChainWriter {
    /// Commit `synced`, unless `stopped` reads `true` or the owner has released the lease: then
    /// nothing is written. Admission is one step: the stop cell's read guard is held while the
    /// weak reference is upgraded, so a stop (`watch::Sender::send_replace`, which waits for that
    /// guard) lands either before admission, and nothing is written, or after it, and the stopping
    /// owner's join waits for the write. Once admitted, the write owns a strong reference to the
    /// lease and runs on its own blocking thread through the rename and any cleanup, so the lease
    /// outlasts it even if this future is dropped, and the next owner's start waits for it.
    async fn commit_unless(
        &self,
        synced: &SyncedTka,
        stopped: &watch::Receiver<bool>,
    ) -> Result<(), ChainStoreError> {
        let Some(lease) = self.admit(stopped)? else {
            return Ok(());
        };
        let blob = crate::tka_sync::encode_chain(&synced.store, synced.oldest)
            .ok_or(ChainStoreError::Unwalkable)?;
        self.run_held(move || lease.write_chain(&blob)).await
    }

    /// Remove the chain after a verified disablement, unless `stopped` reads `true` or the owner
    /// has released the lease, under the same one-step admission as
    /// [`commit_unless`](Self::commit_unless).
    async fn remove_unless(&self, stopped: &watch::Receiver<bool>) -> Result<(), ChainStoreError> {
        let Some(lease) = self.admit(stopped)? else {
            return Ok(());
        };
        self.run_held(move || lease.remove_chain()).await
    }

    /// Admit a write: `Ok(None)` in memory, the lease made strong otherwise. The stop cell's read
    /// guard is held while the weak reference is upgraded.
    fn admit(
        &self,
        stopped: &watch::Receiver<bool>,
    ) -> Result<Option<Arc<ProfileLease>>, ChainStoreError> {
        let stopped = stopped.borrow();
        if *stopped {
            return Err(ChainStoreError::Stopped);
        }
        let Some(lease) = &self.lease else {
            return Ok(None);
        };
        #[cfg(test)]
        admission_pause(&self.admission);
        lease.upgrade().map(Some).ok_or(ChainStoreError::Stopped)
    }

    /// Run an admitted write on its own blocking thread, which owns the lease until it is done.
    async fn run_held(
        &self,
        write: impl FnOnce() -> std::io::Result<()> + Send + 'static,
    ) -> Result<(), ChainStoreError> {
        #[cfg(test)]
        let hold = self.hold.lock().unwrap().take();
        #[cfg(test)]
        let fail = self.fail.swap(false, std::sync::atomic::Ordering::Relaxed);
        let write = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            if let Some(hold) = hold {
                hold.entered.send(()).ok();
                hold.release.blocking_recv().ok();
            }
            #[cfg(test)]
            if fail {
                return Err(std::io::Error::other("an injected write failure"));
            }
            write()
        });
        write.await.map_err(std::io::Error::other)??;
        Ok(())
    }
}

/// What an authority task produced.
#[derive(Clone)]
pub(crate) enum SyncOutcome {
    /// A verified chain; once reported, it has committed.
    Chain(SyncedTka),
    /// Control returned no genesis: nothing changes.
    NoGenesis,
    /// The sync verified the head this owner already holds: nothing is written and nothing changes
    /// (Go writes only the AUMs control sends, `tailnet-lock.go:479`).
    Unchanged,
    /// The sync verified the head this owner already holds, and compaction moved its oldest AUM
    /// (Go compacts its storage after every sync, `tailnet-lock.go:427-433`). Once reported, the
    /// compacted chain has committed; the authority is the same, so nothing is published.
    Compacted(SyncedTka),
    /// Control reported the lock off and sent a disablement secret the held chain verifies; once
    /// reported, the chain is removed.
    Disabled,
}

/// What an authority task produced, once it is stored: `Err` is a failed round trip, verification,
/// disablement check or write, and changes nothing.
pub(crate) type SyncResult = Result<SyncOutcome, TkaSyncDriverError>;

/// What an authority task asks control for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncKind {
    /// Bootstrap or advance the chain (the lock is on).
    Sync,
    /// Check control's disablement secret against the held chain (the lock is reported off).
    Disable,
}

/// What the owner of the enforcement cell must do after an authority task.
pub(crate) enum AuthorityChange {
    /// Enforce this verified chain's authority.
    Enforce(Arc<ts_tka::Authority>),
    /// A verified disablement removed the chain: enforce nothing.
    Disable,
}

/// How long after a failed disablement check the next one waits. Go checks on every full netmap
/// (`tailnet-lock.go:384-414`); here every map status would ask, so a secret that keeps failing
/// is asked for again at most this often.
const DISABLE_RETRY: Duration = Duration::from_secs(60);

/// The running authority task: a sync whose verified chain is stored before it reports.
pub(crate) struct AuthorityTask {
    cancel: watch::Sender<bool>,
    /// Ends with what the task stored, reported or not.
    handle: tokio::task::JoinHandle<Option<SyncOutcome>>,
}

impl AuthorityTask {
    /// Spawn `sync`, commit what it verified to `store`, then hand the result to `report`, unless
    /// the task was stopped first. A stop during the round trips abandons them, a stop before the
    /// write began means it never does, and a stop after the write began lets the write finish and
    /// drops the report; the task still ends with what it stored, for [`finish`](Self::finish). An
    /// admitted write holds the profile's lease, not the owner, so it finishes before a later owner
    /// starts even when this one is dropped without joining the task.
    ///
    /// A `sync` that panics is reported as a failed one: without a report the owner would go on
    /// waiting for this task, and the maps that are held for it would never go out.
    fn spawn<S, R>(
        sync: S,
        store: ChainWriter,
        report: impl FnOnce(SyncResult) -> R + Send + 'static,
    ) -> Self
    where
        S: Future<Output = SyncResult> + Send + 'static,
        R: Future<Output = ()> + Send + 'static,
    {
        let (cancel, mut cancelled) = watch::channel(false);
        let sync = std::panic::AssertUnwindSafe(sync).catch_unwind();
        let handle = tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                _ = cancelled.wait_for(|stop| *stop) => return None,
                result = sync => result.unwrap_or(Err(TkaSyncDriverError::Panicked)),
            };
            let result = store_verified(result, &store, &cancelled).await;
            let stored = match &result {
                Ok(
                    outcome @ (SyncOutcome::Chain(_)
                    | SyncOutcome::Compacted(_)
                    | SyncOutcome::Disabled),
                ) => Some(outcome.clone()),
                Ok(SyncOutcome::NoGenesis | SyncOutcome::Unchanged) | Err(_) => None,
            };
            // A stop seen here drops the report; one that lands after this check is the
            // generation fence's: `TkaAuthority::finish` moves the generation before it stops the
            // task, so a result queued now is never adopted. Either way `finish` adopts what was
            // stored from the join.
            if *cancelled.borrow() {
                return stored;
            }
            report(result).await;
            stored
        });
        Self { cancel, handle }
    }

    /// Stop the task and wait for it: a write it was admitted to has finished, and a result it had
    /// not reported is either never reported or reported under a generation its owner has already
    /// moved past. Returns what the task stored, if anything.
    pub(crate) async fn finish(self) -> Option<SyncOutcome> {
        self.cancel.send_replace(true);
        match self.handle.await {
            Ok(stored) => stored,
            Err(e) => {
                tracing::warn!(error = %e, "the tailnet-lock authority task failed");
                None
            }
        }
    }

    /// Stop the task without waiting (the owner is being dropped).
    pub(crate) fn abort(&self) {
        self.cancel.send_replace(true);
    }
}

/// Commit a verified chain, or remove the chain after a verified disablement, before it is
/// reported: a write that fails turns the outcome into a failure, so the runner keeps the chain it
/// had. Nothing is written when `stopped` reads `true` at admission.
async fn store_verified(
    result: SyncResult,
    store: &ChainWriter,
    stopped: &watch::Receiver<bool>,
) -> SyncResult {
    let stored = match &result {
        Ok(SyncOutcome::Chain(synced) | SyncOutcome::Compacted(synced)) => {
            store.commit_unless(synced, stopped).await
        }
        Ok(SyncOutcome::Disabled) => store.remove_unless(stopped).await,
        Ok(SyncOutcome::NoGenesis | SyncOutcome::Unchanged) | Err(_) => return result,
    };
    stored.map_err(TkaSyncDriverError::Store).and(result)
}

/// The profile's Tailnet-Lock authority as the control runner owns it: the chain it holds, the store
/// it is committed to, and the one authority task that may be advancing it (design §2a.8). It never
/// touches the enforcement cell; its owner publishes what [`accept`](Self::accept) and
/// [`finish`](Self::finish) return.
pub(crate) struct TkaAuthority {
    chain: ChainState,
    /// Whether `chain` is [`ChainState::Unverifiable`], which only an adopted chain or a removal ends.
    unreadable: watch::Sender<bool>,
    store: TkaChainStore,
    /// The running task and what it asks control for.
    task: Option<(AuthorityTask, SyncKind)>,
    /// The generation a task's result must carry to be adopted; bumped when a task is finished
    /// before it reported, so a result it queued is dropped.
    generation: u64,
    /// When a disablement check of the held chain may run again after one failed
    /// ([`DISABLE_RETRY`]); cleared when a newer chain is adopted.
    disable_retry_at: Option<tokio::time::Instant>,
    /// Control's lock status from the last map that arrived while a task ran, which that task did
    /// not see: judged once the task ends ([`after_task`](Self::after_task)), as Go's
    /// `tkaSyncIfNeeded` runs for each netmap in turn under its sync lock.
    pending: Option<TkaStatus>,
    /// A verified disablement removed the chain while control already reported the lock on again:
    /// the authority in force stays until a sync for that lock commits or control reports the lock
    /// off with no sync running, so the newer map's peers are never admitted without a lock in
    /// between.
    held_disable: bool,
}

impl TkaAuthority {
    /// Open the stored chain (design F2a-2), before the cached netmap and the first live map, from
    /// a store whose lease the runner now holds (design F2a-3).
    pub(crate) async fn open(store: TkaChainStore) -> Self {
        let chain = store.load().await;
        Self {
            unreadable: watch::Sender::new(matches!(chain, ChainState::Unverifiable)),
            chain,
            store,
            task: None,
            generation: 0,
            disable_retry_at: None,
            pending: None,
            held_disable: false,
        }
    }

    /// The chain this node holds.
    pub(crate) fn chain(&self) -> &ChainState {
        &self.chain
    }

    /// Whether a chain may be stored that this node cannot read or verify. Shared, so that the control
    /// client asks for it when it needs it.
    pub(crate) fn unreadable(&self) -> watch::Receiver<bool> {
        self.unreadable.subscribe()
    }

    /// The profile lease the store holds; `None` in memory.
    pub(crate) fn lease(&self) -> Option<Arc<ProfileLease>> {
        self.store.lease()
    }

    /// What control's lock status needs now, if anything (Go `tkaSyncIfNeeded`,
    /// `tailnet-lock.go:357-437`), while no task is running. With the lock on: a sync when no chain
    /// is verified yet (bootstrap) or its head differs from control's. With the lock reported off
    /// (no `TKAInfo` included, as Go's `TKAEnabled` reads it) and a verified chain held: a
    /// disablement check, which removes the chain only if control's disablement secret verifies
    /// against it; after a failed one the next waits [`DISABLE_RETRY`]. An unverifiable chain stays
    /// stored with the lock off (design §2d.5, the authority bridge).
    pub(crate) fn sync_kind(&self, tka: &TkaStatus) -> Option<SyncKind> {
        if self.task.is_some() {
            return None;
        }
        if !tka.is_enabled() {
            let retry_due = self
                .disable_retry_at
                .is_none_or(|at| tokio::time::Instant::now() >= at);
            return (self.chain.verified().is_some() && retry_due).then_some(SyncKind::Disable);
        }
        // A malformed control head is "different": the sync fail-closes harmlessly.
        let current = self.chain.verified().is_some_and(|synced| {
            ts_tka::AumHash::from_base32(&tka.head)
                .is_some_and(|head| synced.authority.head_matches(&head))
        });
        (!current).then_some(SyncKind::Sync)
    }

    /// Take control's lock status from one map: `None`, a map session with no `TKAInfo`, reads as
    /// the lock off, as Go's `TKAEnabled` does (`lastTKAInfo != nil && !Disabled`). Returns a change
    /// to publish now (a held disablement, once control reports the lock off) and the task to
    /// start, if any ([`sync_kind`](Self::sync_kind)).
    ///
    /// While a task runs, the status is kept for [`after_task`](Self::after_task) instead, a held
    /// disablement included: the running task is the sync for the lock that holds it, and it may
    /// already have committed that lock's chain. Go runs `tkaSyncIfNeeded` for each netmap in turn
    /// (`tailnet-lock.go:357-437`), so it judges a map that reports the lock off against the chain
    /// that sync committed, and turns it off only with that chain's disablement secret.
    pub(crate) fn on_lock(
        &mut self,
        lock: Option<&TkaStatus>,
    ) -> (Option<AuthorityChange>, Option<SyncKind>) {
        let lock = lock.cloned().unwrap_or_default();
        if self.task.is_some() {
            self.pending = Some(lock);
            return (None, None);
        }
        let change = (self.held_disable && !lock.is_enabled()).then(|| {
            self.held_disable = false;
            AuthorityChange::Disable
        });
        let kind = self.sync_kind(&lock);
        (change, kind)
    }

    /// What the status of a map that arrived while the last task ran needs, now that it has ended
    /// ([`on_lock`](Self::on_lock)): a lock turned on again during a disablement check syncs at
    /// once, and one reported off during a sync is checked at once, rather than at the next map. A
    /// held disablement whose sync committed no chain is published once control reports the lock
    /// off; one whose sync committed a chain has ended, and that chain's own disablement check
    /// starts. A late result of a stopped task, which arrives while a newer task runs, keeps the
    /// status for that task's end.
    pub(crate) fn after_task(&mut self) -> (Option<AuthorityChange>, Option<SyncKind>) {
        if self.task.is_some() {
            return (None, None);
        }
        let Some(lock) = self.pending.take() else {
            return (None, None);
        };
        self.on_lock(Some(&lock))
    }

    /// Whether control's lock status needs a task now ([`sync_kind`](Self::sync_kind)).
    #[cfg(test)]
    pub(crate) fn needs_sync(&self, tka: &TkaStatus) -> bool {
        self.sync_kind(tka).is_some()
    }

    /// Whether the running task syncs the lock (it bootstraps or advances the chain), rather than
    /// checking a disablement.
    pub(crate) fn syncs_lock(&self) -> bool {
        matches!(self.task, Some((_, SyncKind::Sync)))
    }

    /// Whether a result reported under `generation` is the running task's, so that
    /// [`accept`](Self::accept) ends that task. The late result of a stopped task is not.
    pub(crate) fn ends_task(&self, generation: u64) -> bool {
        self.task.is_some() && generation == self.generation
    }

    /// Start the authority task: `sync` runs from a copy of the verified chain, which stays this
    /// owner's until a newer one commits, and `report` gets the stored result with the generation
    /// to hand back to [`accept`](Self::accept). A sync that verifies the head held now reports
    /// [`SyncOutcome::Unchanged`] and writes nothing: control can report a head its sync does not
    /// serve yet, and each map then asks for the sync again, as Go's does. If compaction moved the
    /// oldest AUM of that head, it reports [`SyncOutcome::Compacted`] so the smaller chain is kept.
    pub(crate) fn start<S, R>(
        &mut self,
        kind: SyncKind,
        sync: impl FnOnce(Option<SyncedTka>) -> S,
        report: impl FnOnce(SyncResult, u64) -> R + Send + 'static,
    ) where
        S: Future<Output = SyncResult> + Send + 'static,
        R: Future<Output = ()> + Send + 'static,
    {
        let generation = self.generation;
        let held = self
            .chain
            .verified()
            .map(|held| (held.authority.head(), held.oldest));
        let sync = sync(self.chain.verified().cloned());
        let task = AuthorityTask::spawn(
            async move {
                match (sync.await, held) {
                    (Ok(SyncOutcome::Chain(synced)), Some((head, oldest)))
                        if synced.authority.head() == head =>
                    {
                        if synced.oldest == oldest {
                            Ok(SyncOutcome::Unchanged)
                        } else {
                            Ok(SyncOutcome::Compacted(synced))
                        }
                    }
                    (result, _) => result,
                }
            },
            self.store.writer(),
            move |result| report(result, generation),
        );
        self.task = Some((task, kind));
    }

    /// Adopt a task's result: the change to make when it is a newer verified chain the store
    /// committed or a verified disablement that removed the chain, `None` otherwise (a stale
    /// result, no genesis, a failure: nothing changes).
    pub(crate) fn accept(
        &mut self,
        result: SyncResult,
        generation: u64,
    ) -> Option<AuthorityChange> {
        if generation != self.generation {
            tracing::info!("TKA sync result from a finished authority task; discarding");
            return None;
        }
        // The task reported, so it is ending; the in-flight guard clears.
        let kind = self.task.take().map(|(_, kind)| kind);
        match result {
            Ok(SyncOutcome::Chain(synced)) => {
                tracing::info!(
                    head = %synced.authority.head().to_base32(),
                    "TKA sync succeeded; enforcing verified Authority (Go tkaFilterNetmapLocked)"
                );
                Some(self.adopt(synced))
            }
            Ok(SyncOutcome::Disabled) => self.disable(),
            Ok(SyncOutcome::Unchanged) => {
                tracing::debug!("TKA sync: the chain is at the head this node holds");
                None
            }
            Ok(SyncOutcome::Compacted(synced)) => {
                tracing::debug!("TKA sync: the held chain was compacted");
                self.keep_compacted(synced);
                None
            }
            Ok(SyncOutcome::NoGenesis) => {
                // Not a disablement: whatever chain this node holds stays (design §2a.8).
                tracing::info!("TKA sync: control returned no genesis; the chain stays as it was");
                None
            }
            Err(e) => {
                // Transport, verify, disablement or store failure: the prior chain and authority
                // stay (a failed sync must not drop enforcement — that would fail OPEN). Go logs a
                // refused disablement and leaves the lock on (`tailnet-lock.go:406-410`).
                if kind == Some(SyncKind::Disable) {
                    self.disable_retry_at = Some(tokio::time::Instant::now() + DISABLE_RETRY);
                }
                tracing::warn!(error = %e, "TKA sync failed; keeping prior enforcement state");
                None
            }
        }
    }

    /// Hold and enforce `synced`, a newer chain the store committed. A failed disablement check
    /// delays only the next check of the chain it failed against: the new chain's first one may
    /// run at once.
    /// Hold the compacted form of the chain held now, which the store committed. The head and the
    /// authority are the same, so nothing else changes.
    fn keep_compacted(&mut self, synced: SyncedTka) {
        if self
            .chain
            .verified()
            .is_some_and(|held| held.authority.head() == synced.authority.head())
        {
            self.chain = ChainState::Verified(synced);
        }
    }

    fn adopt(&mut self, synced: SyncedTka) -> AuthorityChange {
        let authority = synced.authority.clone();
        self.chain = ChainState::Verified(synced);
        self.unreadable.send_replace(false);
        self.held_disable = false;
        self.disable_retry_at = None;
        AuthorityChange::Enforce(authority)
    }

    /// Adopt a disablement whose removal the store committed: no chain, nothing to enforce. If a
    /// map that arrived during the check reports the lock on again, the authority in force is held
    /// until a sync for that lock commits ([`after_task`](Self::after_task) starts it) or control
    /// reports the lock off with that sync ended and no chain committed
    /// ([`on_lock`](Self::on_lock)). Go runs that map's sync before it filters the map, so its
    /// peers never pass without a lock.
    fn disable(&mut self) -> Option<AuthorityChange> {
        self.disable_retry_at = None;
        if matches!(self.chain, ChainState::None) {
            return None;
        }
        self.chain = ChainState::None;
        self.unreadable.send_replace(false);
        if self.pending.as_ref().is_some_and(TkaStatus::is_enabled) {
            tracing::info!(
                "control's disablement secret verifies, but control reports the lock on again; \
                 enforcing the old chain until the new one syncs"
            );
            self.held_disable = true;
            return None;
        }
        tracing::info!("control's disablement secret verifies; the tailnet lock is off");
        Some(AuthorityChange::Disable)
    }

    /// Stop the running task and join it before the profile is handed on (a logout, a shutdown):
    /// its round trips are abandoned, a write it started has finished, and a result it queued is
    /// dropped (design F2a-3). What it stored before it stopped is the profile's chain now (a newer
    /// chain, or none after a disablement), so the task hands it back through its join and it is
    /// returned to enforce: the store, not the dropped result, says what the lock is, in memory as
    /// on disk.
    ///
    /// A status kept for [`after_task`](Self::after_task) is dropped: it came from the session the
    /// stop ends.
    pub(crate) async fn finish(&mut self) -> Option<AuthorityChange> {
        let (task, _) = self.task.take()?;
        self.generation = self.generation.wrapping_add(1);
        let change = match task.finish().await {
            Some(SyncOutcome::Chain(stored)) => {
                if self
                    .chain
                    .verified()
                    .is_some_and(|held| held.authority.head() == stored.authority.head())
                {
                    None
                } else {
                    tracing::info!(
                        head = %stored.authority.head().to_base32(),
                        "enforcing the tailnet-lock chain a stopped sync stored"
                    );
                    Some(self.adopt(stored))
                }
            }
            Some(SyncOutcome::Compacted(stored)) => {
                self.keep_compacted(stored);
                None
            }
            Some(SyncOutcome::Disabled) => self.disable(),
            Some(SyncOutcome::NoGenesis | SyncOutcome::Unchanged) | None => None,
        };
        self.pending = None;
        change
    }

    /// Forcibly remove the stored chain and clear the local authority (Go
    /// `TailnetLockForceLocalDisable`, `ipn/ipnlocal/tailnet-lock.go:830-833`). Caller must have
    /// stopped any running authority task first (`finish`) and recorded the authority's StateID in
    /// `PersistState::disallowed_tka_state_ids`.
    pub(crate) async fn force_local_disable(&mut self) -> Result<AuthorityChange, ChainStoreError> {
        self.store.remove().await?;
        self.chain = ChainState::None;
        self.unreadable.send_replace(false);
        self.held_disable = false;
        self.disable_retry_at = None;
        self.pending = None;
        Ok(AuthorityChange::Disable)
    }

    /// Stop the running task without waiting (its owner is being dropped without a stop).
    pub(crate) fn abort(&self) {
        if let Some((task, _)) = &self.task {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    //! The chain store boundary (design §2a.8, F2a-2, F2a-3): a chain commits at its successful
    //! write and only then is adopted; a stopped task writes nothing afterwards and publishes
    //! nothing; only verified outcomes change the chain; one owner holds a configured directory's
    //! lease at a time, and the next waits for a write the previous one had begun.

    use ed25519_dalek::SigningKey;
    use tokio::sync::{mpsc, oneshot};

    use super::*;

    /// A cache directory private to this user, as the netmap cache creates it.
    fn scratch_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ts-rs-tka-store-{}-{label}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    /// A verified one-AUM chain whose only trusted key is `signer`'s.
    fn chain_of(signer: u8) -> SyncedTka {
        let signer = SigningKey::from_bytes(&[signer; 32]);
        let key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: signer.verifying_key().to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let mut genesis = ts_tka::Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]])
            .expect("a genesis checkpoint");
        genesis.sign(&signer);
        let oldest = genesis.hash();
        let store = ts_tka::MemAumStore::from_aums([genesis]);
        let blob = crate::tka_sync::encode_chain(&store, oldest).expect("encode");
        crate::tka_sync::synced_from_encoded_chain(&blob).expect("the chain verifies")
    }

    fn head(synced: &SyncedTka) -> ts_tka::AumHash {
        synced.authority.head()
    }

    fn held_head(authority: &TkaAuthority) -> Option<ts_tka::AumHash> {
        authority.chain().verified().map(head)
    }

    /// The head of the chain stored in `dir`, read without its lease, as a later start would.
    async fn stored_head(dir: &Path) -> Option<ts_tka::AumHash> {
        read_chain(&ts_control::NetmapCache::new(dir))
            .await
            .verified()
            .map(head)
    }

    async fn store_at(dir: &Path) -> TkaChainStore {
        TkaChainStore::open(Some(dir))
            .await
            .expect("the lease is taken")
    }

    /// [`store_at`] for an owner that waits for a write in progress. It waits as long as in
    /// production: that write still has to reach the disk, which can take longer than the short
    /// [`LEASE_WAIT`] of the tests.
    async fn store_after_write(dir: &Path) -> TkaChainStore {
        let lease = ProfileLease::acquire_within(dir, Duration::from_secs(5))
            .await
            .expect("the lease is free after the write");
        TkaChainStore::with_lease(Some(lease))
    }

    fn lock_on(at: &SyncedTka) -> TkaStatus {
        TkaStatus {
            head: head(at).to_base32(),
            disabled: false,
        }
    }

    const LOCK_OFF: TkaStatus = TkaStatus {
        head: String::new(),
        disabled: true,
    };

    /// An owner over `dir` holding `stored`, committed as a completed sync would.
    async fn owner_holding(dir: &Path, stored: &SyncedTka) -> TkaAuthority {
        let store = store_at(dir).await;
        store.commit(stored).await.expect("the first chain commits");
        let owner = TkaAuthority::open(store).await;
        assert_eq!(held_head(&owner), Some(head(stored)));
        owner
    }

    /// Wait until a held write has been admitted; a write that never begins fails the test rather
    /// than hanging it.
    async fn write_entered(in_progress: oneshot::Receiver<()>) {
        tokio::time::timeout(Duration::from_secs(5), in_progress)
            .await
            .expect("the held write begins")
            .expect("the held write begins");
    }

    /// Start a sync on `owner` that returns `result` once `gate` opens, reporting into a channel.
    fn start(
        owner: &mut TkaAuthority,
        gate: oneshot::Receiver<()>,
        result: SyncResult,
    ) -> mpsc::UnboundedReceiver<(SyncResult, u64)> {
        start_kind(owner, SyncKind::Sync, gate, result)
    }

    /// [`start`] for a task of `kind`.
    fn start_kind(
        owner: &mut TkaAuthority,
        kind: SyncKind,
        gate: oneshot::Receiver<()>,
        result: SyncResult,
    ) -> mpsc::UnboundedReceiver<(SyncResult, u64)> {
        async fn after(gate: oneshot::Receiver<()>, result: SyncResult) -> SyncResult {
            gate.await.ok();
            result
        }
        async fn send(tx: mpsc::UnboundedSender<(SyncResult, u64)>, report: (SyncResult, u64)) {
            tx.send(report).ok();
        }
        let (tx, rx) = mpsc::unbounded_channel();
        owner.start(
            kind,
            move |_current| after(gate, result),
            move |result, generation| send(tx, (result, generation)),
        );
        rx
    }

    /// A sync that panics ends as a failed one: the chain stays, the owner waits for nothing any more
    /// (the runner holds the maps back while it does), and the next map asks again.
    #[tokio::test]
    async fn a_sync_that_panics_is_a_failed_sync() {
        async fn panics() -> SyncResult {
            panic!("a panic in the sync, on purpose")
        }
        let dir = scratch_dir("panicked-sync");
        let (h, h2) = (chain_of(1), chain_of(2));
        let store = store_at(&dir).await;
        store.commit(&h).await.expect("the first chain commits");
        let mut owner = TkaAuthority::open(store).await;

        let (tx, mut reports) = mpsc::unbounded_channel();
        owner.start(
            SyncKind::Sync,
            |_current| panics(),
            move |result, generation| {
                tx.send((result, generation)).ok();
                std::future::ready(())
            },
        );
        assert!(owner.syncs_lock());
        let report = tokio::time::timeout(Duration::from_secs(10), reports.recv()).await;
        let (result, generation) = report.expect("no time-out").expect("the task reports");
        assert!(matches!(result, Err(TkaSyncDriverError::Panicked)));
        assert!(owner.accept(result, generation).is_none());
        assert!(!owner.syncs_lock(), "nothing waits for the task");
        assert_eq!(held_head(&owner), Some(head(&h)), "H stays in force");
        assert!(owner.needs_sync(&lock_on(&h2)), "the next map retries");
        drop(owner);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 88 H1: with H stored, a sync to H' whose write fails reports a failure, so the owner
    /// keeps H in memory and on disk, and a restart opens H. Before the fix the sync reported
    /// success with no file written, and the runner enforced H' while a restart enforced H.
    ///
    /// The write fails through a test hook, not through the directory's mode, which a process with
    /// `CAP_DAC_OVERRIDE` ignores.
    #[tokio::test]
    async fn a_failed_chain_write_keeps_the_stored_chain() {
        let dir = scratch_dir("failed-write");
        let (h, h2) = (chain_of(1), chain_of(2));
        let store = store_at(&dir).await;
        store.commit(&h).await.expect("the first chain commits");
        store.fail_next_write();
        let mut owner = TkaAuthority::open(store).await;
        assert_eq!(held_head(&owner), Some(head(&h)));
        assert!(owner.needs_sync(&lock_on(&h2)));

        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h2.clone())));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.expect("the task reports");

        assert!(
            matches!(result, Err(TkaSyncDriverError::Store(_))),
            "a failed write is a failed sync"
        );
        assert!(
            owner.accept(result, generation).is_none(),
            "nothing to enforce"
        );
        assert_eq!(held_head(&owner), Some(head(&h)), "H stays in force");
        assert!(owner.needs_sync(&lock_on(&h2)), "the next map retries");
        drop(owner);
        let restarted = TkaAuthority::open(store_at(&dir).await).await;
        assert_eq!(held_head(&restarted), Some(head(&h)), "a restart opens H");
        let staged = std::fs::read_dir(&dir)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count();
        assert_eq!(staged, 0, "no staging file is left");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A write whose rename fails (here onto a directory squatting on the chain's name) fails
    /// the commit and removes its staging file.
    #[tokio::test]
    async fn a_failed_rename_leaves_no_staging_file() {
        let dir = scratch_dir("failed-rename");
        let store = store_at(&dir).await;
        let squatter = dir.join(ts_control::TKA_CHAIN_CACHE_FILE);
        std::fs::create_dir(&squatter).unwrap();
        std::fs::write(squatter.join("entry"), b"").unwrap();
        let result = store.commit(&chain_of(1)).await;
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            matches!(result, Err(ChainStoreError::Write(_))),
            "{result:?}"
        );
        assert!(
            !entries.iter().any(|name| name.ends_with(".tmp")),
            "no staging file is left: {entries:?}"
        );
    }

    /// Issue #757: staging files left by crashes never block a write. Each crash between a
    /// stage's creation and its rename leaves `tka-chain.<pid>-<n>.tmp`, and a process that
    /// always has the same pid (pid 1 in a container) counts `n` from 0 again, so the names it
    /// tries next are the ones earlier crashes took. Before the fix, 9 taken names failed the
    /// process's first write with `AlreadyExists`, so its first sync could not adopt a newer
    /// chain. Now the stale stages go when the lease is taken, and other entries stay, a file
    /// that only looks like a stage among them.
    #[tokio::test]
    async fn stale_staging_files_never_block_a_chain_write() {
        let dir = scratch_dir("stale-stages");
        create_private_dir(&dir).unwrap();
        // The names this process tries next, with room for the writes of tests running beside
        // this one: far more than the 9 attempts a write makes.
        let next = STAGED.load(std::sync::atomic::Ordering::Relaxed);
        let stale: Vec<PathBuf> = (next..next + 64)
            .map(|n| {
                dir.join(format!(
                    "{}.{}-{n}.tmp",
                    ts_control::TKA_CHAIN_CACHE_FILE,
                    std::process::id()
                ))
            })
            .collect();
        for path in &stale {
            std::fs::write(path, b"half a chain").unwrap();
        }
        // Entries that are not this store's stages stay where they are.
        let kept = [
            "netmap.json.tmp",
            "tka-chain.tmp",
            "tka-chain.backup",
            "tka-chain.manual-backup.tmp",
            "tka-chain.12-.tmp",
            "tka-chain.-3.tmp",
            "tka-chain.12-3-4.tmp",
            "tka-chain.12-3.tmp.old",
        ];
        for name in kept {
            std::fs::write(dir.join(name), b"kept").unwrap();
        }

        let store = store_at(&dir).await;
        let result = store.commit(&chain_of(1)).await;
        let entries: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        let left = stale.iter().filter(|path| path.exists()).count();
        drop(store);
        let stored = stored_head(&dir).await;
        std::fs::remove_dir_all(&dir).ok();

        assert!(result.is_ok(), "the write succeeds: {result:?}");
        assert_eq!(stored, Some(head(&chain_of(1))), "the new chain is stored");
        assert_eq!(left, 0, "no stale stage is left: {entries:?}");
        for name in kept {
            assert!(
                entries.iter().any(|entry| entry == name),
                "{name} is kept: {entries:?}"
            );
        }
    }

    /// CodeRabbit on #740: a commit's result says what the disk holds. In a profile directory this
    /// process can write but not open (`0300`), a write or a removal fails before it changes the
    /// chain, so the owner and a restart agree. Before, the rename or the unlink ran and the
    /// directory sync then failed, so the owner kept the old chain while the disk held the new
    /// state. A process that ignores modes (`CAP_DAC_OVERRIDE`) succeeds, and then the disk has
    /// the new state.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_chain_change_reports_what_the_disk_holds() {
        use std::os::unix::fs::PermissionsExt as _;

        let mode = |dir: &Path, mode| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let dir = scratch_dir("write-only-dir");
        let (h, h2) = (chain_of(1), chain_of(2));
        let store = store_at(&dir).await;
        store.commit(&h).await.expect("the first chain commits");
        mode(&dir, 0o300);
        let committed = store.commit(&h2).await.is_ok();
        mode(&dir, 0o700);
        let on_disk = stored_head(&dir).await;
        assert_eq!(
            on_disk,
            Some(head(if committed { &h2 } else { &h })),
            "a write reported {committed} leaves {on_disk:?}"
        );
        drop(store);

        let dir2 = scratch_dir("write-only-dir-removal");
        let mut owner = owner_holding(&dir2, &h).await;
        let (open, gate) = oneshot::channel();
        let mut reports = start_kind(
            &mut owner,
            SyncKind::Disable,
            gate,
            Ok(SyncOutcome::Disabled),
        );
        mode(&dir2, 0o300);
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        mode(&dir2, 0o700);
        let removed = owner.accept(result, generation).is_some();
        let on_disk = stored_head(&dir2).await;
        assert_eq!(
            on_disk,
            (!removed).then(|| head(&h)),
            "a removal reported {removed} leaves {on_disk:?}"
        );
        assert_eq!(
            held_head(&owner),
            on_disk,
            "the owner holds what the disk holds"
        );
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&dir2).ok();
    }

    /// A stop that lands after the sync's round trips but before the write is admitted (the
    /// runner's `finish` racing the task on another thread) writes nothing.
    #[tokio::test]
    async fn a_stop_at_admission_writes_nothing() {
        let dir = scratch_dir("stop-at-admission");
        let (h, h2) = (chain_of(1), chain_of(2));
        let owner = owner_holding(&dir, &h).await;
        let (_stopping, stopped) = watch::channel(true);
        let result = owner.store.writer().commit_unless(&h2, &stopped).await;
        let after = stored_head(&dir).await;
        drop(owner);
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            matches!(result, Err(ChainStoreError::Stopped)),
            "{result:?}"
        );
        assert_eq!(after, Some(head(&h)), "nothing was written");
    }

    /// Review 93 R1-B3: admission is one step. A stop that lands while a write is being admitted
    /// (here between the stop check and the upgrade) waits for the admission to finish, so the
    /// stopping owner's join covers the write; it can never land between the check and the upgrade.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_cannot_land_inside_admission() {
        let dir = scratch_dir("stop-inside-admission");
        let (h, h2) = (chain_of(1), chain_of(2));
        let store = store_at(&dir).await;
        store.commit(&h).await.unwrap();
        let (reached, at_admission) = std::sync::mpsc::channel();
        let done = Arc::new(std::sync::Mutex::new(None));
        store.pause_next_admission(AdmissionPause {
            reached,
            pause: Duration::from_millis(150),
            done: done.clone(),
        });
        let (stop, stopped) = watch::channel(false);
        let stopper = std::thread::spawn(move || {
            at_admission.recv().unwrap();
            stop.send_replace(true);
            std::time::Instant::now()
        });
        let result = store.writer().commit_unless(&h2, &stopped).await;
        let stop_landed = stopper.join().unwrap();
        let admitted = done.lock().unwrap().expect("the admission paused");
        let after = stored_head(&dir).await;
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            stop_landed >= admitted,
            "the stop waited for the admission ({:?} early)",
            admitted.saturating_duration_since(stop_landed)
        );
        assert!(result.is_ok(), "admitted before the stop: {result:?}");
        assert_eq!(after, Some(head(&h2)), "and written");
    }

    /// Review 88 H2, before the write: a logout stops a sync still in its round trips. Nothing is
    /// written, nothing is reported, and the in-flight guard is gone, so the next epoch's first map
    /// starts its own sync.
    #[tokio::test]
    async fn a_logout_before_the_write_writes_nothing() {
        let dir = scratch_dir("stop-before-write");
        let (h, h2) = (chain_of(1), chain_of(2));
        let mut owner = owner_holding(&dir, &h).await;
        let (_never, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h2.clone())));
        assert!(!owner.needs_sync(&lock_on(&h2)), "one task at a time");

        assert!(owner.finish().await.is_none());
        assert!(
            reports.recv().await.is_none(),
            "the stopped task never reports"
        );
        assert_eq!(
            stored_head(&dir).await,
            Some(head(&h)),
            "nothing was written"
        );
        assert!(
            owner.needs_sync(&lock_on(&h2)),
            "the next epoch's first sync is not suppressed"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Design F2a-3 and review 88 H2, after the write: a sync commits H' and queues its result;
    /// the logout then finishes the task. The write survives and the next epoch enforces it,
    /// read back from the store, while the queued result is rejected. The chain is written with no
    /// netmap cached at all: the store does not depend on the netmap grant (review 88 H3).
    #[tokio::test]
    async fn a_logout_after_the_write_keeps_the_chain_and_drops_the_result() {
        let dir = scratch_dir("stop-after-write");
        let (h, h2) = (chain_of(1), chain_of(2));
        let mut owner = owner_holding(&dir, &h).await;
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h2.clone())));
        open.send(()).unwrap();
        let (stale, generation) = reports.recv().await.expect("the write committed first");

        let Some(AuthorityChange::Enforce(enforced)) = owner.finish().await else {
            panic!("the committed chain is enforced");
        };
        assert!(enforced.head_matches(&head(&h2)));
        assert_eq!(held_head(&owner), Some(head(&h2)));
        assert!(
            owner.accept(stale, generation).is_none(),
            "the old result publishes nothing"
        );
        assert!(
            !ts_control::NetmapCache::new(&dir).path().exists(),
            "no netmap is cached"
        );
        drop(owner);
        assert_eq!(
            held_head(&TkaAuthority::open(store_at(&dir).await).await),
            Some(head(&h2)),
            "a same-profile restart opens the written chain"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 88 H3: neither an absent genesis nor a bare disabled bit changes a verified chain:
    /// the authority stays and the file stays. A disabled bit asks for control's disablement
    /// secret, and one the chain does not verify changes nothing; the next check waits.
    #[tokio::test]
    async fn no_genesis_and_a_disabled_bit_keep_the_chain() {
        let dir = scratch_dir("no-genesis");
        let h = chain_of(1);
        let mut owner = owner_holding(&dir, &h).await;
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::NoGenesis));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_none());
        assert_eq!(held_head(&owner), Some(head(&h)), "no genesis is no change");

        assert_eq!(
            owner.sync_kind(&LOCK_OFF),
            Some(SyncKind::Disable),
            "a disabled bit asks for the disablement secret"
        );
        let (open, gate) = oneshot::channel();
        let mut reports = start_kind(
            &mut owner,
            SyncKind::Disable,
            gate,
            Err(TkaSyncDriverError::DisablementRefused),
        );
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_none());
        assert_eq!(
            held_head(&owner),
            Some(head(&h)),
            "a refused secret clears nothing"
        );
        assert_eq!(stored_head(&dir).await, Some(head(&h)), "the file stays");
        assert!(
            !owner.needs_sync(&LOCK_OFF),
            "and the next check waits for its retry time"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// CodeRabbit on #740: a disablement check that failed against H delays the next check of H
    /// only. Once a sync commits H2, whether its report is adopted or a stop hands H2 over, a map
    /// that reports the lock off checks H2's disablement secret at once. Before, H's deadline
    /// stayed in place and H2's first check waited up to a minute.
    #[tokio::test]
    async fn a_failed_check_delays_only_the_chain_it_failed_against() {
        for by_finish in [false, true] {
            let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
            let (h, h2) = (chain_of(1), chain_of(2));
            let (open, gate) = oneshot::channel();
            let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
            open.send(()).unwrap();
            let (result, generation) = reports.recv().await.unwrap();
            assert!(owner.accept(result, generation).is_some());

            let (open, gate) = oneshot::channel();
            let mut reports = start_kind(
                &mut owner,
                SyncKind::Disable,
                gate,
                Err(TkaSyncDriverError::DisablementRefused),
            );
            open.send(()).unwrap();
            let (result, generation) = reports.recv().await.unwrap();
            assert!(owner.accept(result, generation).is_none());
            assert_eq!(owner.sync_kind(&LOCK_OFF), None, "H's next check waits");

            let (open, gate) = oneshot::channel();
            let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h2.clone())));
            open.send(()).unwrap();
            let report = reports.recv().await.unwrap();
            let change = if by_finish {
                owner.finish().await
            } else {
                owner.accept(report.0, report.1)
            };
            assert!(
                matches!(change, Some(AuthorityChange::Enforce(_))),
                "by_finish {by_finish}: H2 is enforced"
            );
            assert_eq!(held_head(&owner), Some(head(&h2)));
            assert_eq!(
                owner.sync_kind(&LOCK_OFF),
                Some(SyncKind::Disable),
                "by_finish {by_finish}: H2's first check runs at once"
            );
        }
    }

    /// CodeRabbit on #740: control reports H2, but its sync still serves H, the head this node
    /// holds. The sync writes nothing and changes nothing, so no authority is published and the
    /// netmap cache is not invalidated; a map that reported the lock off meanwhile is still judged
    /// when the task ends. Before, H was written again and published as a new authority on every
    /// map until control served H2.
    #[tokio::test]
    async fn a_sync_that_ends_at_the_held_head_changes_nothing() {
        let dir = scratch_dir("same-head");
        let (h, h2) = (chain_of(1), chain_of(2));
        let mut owner = owner_holding(&dir, &h).await;
        assert_eq!(owner.sync_kind(&lock_on(&h2)), Some(SyncKind::Sync));
        // A write would fail and report a store error.
        owner.store.fail_next_write();
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        assert!(
            matches!(owner.on_lock(Some(&LOCK_OFF)), (None, None)),
            "kept for the task's end"
        );
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(
            matches!(result, Ok(SyncOutcome::Unchanged)),
            "nothing is written"
        );
        assert!(
            owner.accept(result, generation).is_none(),
            "nothing is published"
        );
        assert_eq!(held_head(&owner), Some(head(&h)));
        assert_eq!(stored_head(&dir).await, Some(head(&h)));
        assert!(
            matches!(owner.after_task(), (None, Some(SyncKind::Disable))),
            "the lock-off map is still judged"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The same head held from two anchors: the whole chain from its genesis, and the chain
    /// compaction leaves when it moves the oldest AUM to the head's checkpoint.
    fn full_and_compacted() -> (SyncedTka, SyncedTka) {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: signer.verifying_key().to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let mut genesis =
            ts_tka::Aum::new_genesis_checkpoint(vec![key.clone()], vec![vec![0x11; 32]])
                .expect("a genesis checkpoint");
        genesis.sign(&signer);
        let mut checkpoint = ts_tka::Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]])
            .expect("a checkpoint");
        checkpoint.prev_aum_hash = Some(genesis.hash());
        checkpoint.sign(&signer);
        let synced = |aums: Vec<ts_tka::Aum>| {
            let oldest = aums[0].hash();
            let store = ts_tka::MemAumStore::from_aums(aums);
            let blob = crate::tka_sync::encode_chain(&store, oldest).expect("encode");
            crate::tka_sync::synced_from_encoded_chain(&blob).expect("the chain verifies")
        };
        (
            synced(vec![genesis, checkpoint.clone()]),
            synced(vec![checkpoint]),
        )
    }

    /// CodeRabbit on #911: a sync that ends at the held head but compacted the chain must keep the
    /// smaller chain (Go compacts its storage after every sync, `tailnet-lock.go:427-433`). The
    /// authority is the same, so nothing is published.
    #[tokio::test]
    async fn a_sync_that_compacts_the_held_head_keeps_the_compacted_chain() {
        let dir = scratch_dir("same-head-compacted");
        let (full, compacted) = full_and_compacted();
        assert_eq!(head(&full), head(&compacted));
        assert_ne!(full.oldest, compacted.oldest);
        let mut owner = owner_holding(&dir, &full).await;
        assert_eq!(
            owner.sync_kind(&lock_on(&chain_of(2))),
            Some(SyncKind::Sync)
        );
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(compacted.clone())));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(matches!(result, Ok(SyncOutcome::Compacted(_))));
        assert!(
            owner.accept(result, generation).is_none(),
            "nothing is published"
        );
        assert_eq!(
            owner.chain().verified().map(|held| held.oldest),
            Some(compacted.oldest)
        );
        let stored = read_chain(&ts_control::NetmapCache::new(&dir)).await;
        assert_eq!(
            stored.verified().map(|s| (head(s), s.oldest)),
            Some((head(&full), compacted.oldest)),
            "the compacted chain is written"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go `tkaApplyDisablementLocked`: control reports the lock off and sends a disablement secret
    /// the chain verifies. The chain is removed from the store before the result is reported, the
    /// owner holds none and enforces nothing, and a restart opens no chain. Before, nothing removed
    /// a verified chain, so a node with a profile directory enforced a disabled lock forever.
    #[tokio::test]
    async fn a_verified_disablement_removes_the_chain() {
        let dir = scratch_dir("disabled");
        let h = chain_of(1);
        let mut owner = owner_holding(&dir, &h).await;
        assert_eq!(owner.sync_kind(&LOCK_OFF), Some(SyncKind::Disable));
        let (open, gate) = oneshot::channel();
        let mut reports = start_kind(
            &mut owner,
            SyncKind::Disable,
            gate,
            Ok(SyncOutcome::Disabled),
        );
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(
            matches!(
                owner.accept(result, generation),
                Some(AuthorityChange::Disable)
            ),
            "the lock turns off"
        );
        assert!(
            matches!(owner.chain(), ChainState::None),
            "no chain is held"
        );
        assert_eq!(stored_head(&dir).await, None, "and none is stored");
        assert!(!owner.needs_sync(&LOCK_OFF), "nothing more to ask");
        drop(owner);
        let restarted = TkaAuthority::open(store_at(&dir).await).await;
        assert!(
            matches!(restarted.chain(), ChainState::None),
            "a restart opens none"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go's `TKAEnabled` is `lastTKAInfo != nil && !Disabled`: a map session with no `TKAInfo`
    /// reads as the lock off, so with a chain held it asks for the disablement secret, while a
    /// status at the held head asks for nothing.
    #[tokio::test]
    async fn no_tka_info_reads_as_the_lock_off() {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let h = chain_of(1);
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_some());

        assert!(matches!(owner.on_lock(Some(&lock_on(&h))), (None, None)));
        assert!(
            matches!(owner.on_lock(None), (None, Some(SyncKind::Disable))),
            "no TKAInfo asks for the disablement secret"
        );
    }

    /// CodeRabbit on #740: a map that turns the lock on again (a new head) arrives while a
    /// disablement check runs. The check verifies and removes the chain, but the authority in
    /// force is held, not cleared, so the newer map's peers never pass without a lock; the sync
    /// for the new head starts at once and its chain replaces the held one. Before, the old check
    /// cleared the authority and nothing synced the new head until the next map.
    #[tokio::test]
    async fn a_lock_turned_on_during_a_disablement_holds_the_authority() {
        let dir = scratch_dir("relocked");
        let (h, h2) = (chain_of(1), chain_of(2));
        let mut owner = owner_holding(&dir, &h).await;
        assert!(matches!(
            owner.on_lock(Some(&LOCK_OFF)),
            (None, Some(SyncKind::Disable))
        ));
        let (open, gate) = oneshot::channel();
        let mut reports = start_kind(
            &mut owner,
            SyncKind::Disable,
            gate,
            Ok(SyncOutcome::Disabled),
        );
        assert!(
            matches!(owner.on_lock(Some(&lock_on(&h2))), (None, None)),
            "nothing starts while the check runs"
        );
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(
            owner.accept(result, generation).is_none(),
            "the authority in force is held"
        );
        assert!(matches!(owner.chain(), ChainState::None));
        assert_eq!(stored_head(&dir).await, None, "the verified removal stands");
        assert!(
            matches!(owner.after_task(), (None, Some(SyncKind::Sync))),
            "the new head syncs at once"
        );

        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h2.clone())));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        let Some(AuthorityChange::Enforce(enforced)) = owner.accept(result, generation) else {
            panic!("the new chain replaces the held authority");
        };
        assert!(enforced.head_matches(&head(&h2)));
        assert!(
            matches!(owner.on_lock(Some(&lock_on(&h2))), (None, None)),
            "nothing is held any more"
        );
        assert!(
            matches!(
                owner.on_lock(Some(&LOCK_OFF)),
                (None, Some(SyncKind::Disable))
            ),
            "the new chain turns off only with its own disablement secret"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A held disablement is published once control reports the lock off again: with no chain
    /// left, nothing else is asked.
    #[tokio::test]
    async fn a_held_disablement_clears_when_the_lock_is_reported_off() {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (h, h2) = (chain_of(1), chain_of(2));
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_some());

        let (open, gate) = oneshot::channel();
        let mut reports = start_kind(
            &mut owner,
            SyncKind::Disable,
            gate,
            Ok(SyncOutcome::Disabled),
        );
        owner.on_lock(Some(&lock_on(&h2)));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_none(), "held");

        assert!(
            matches!(
                owner.on_lock(Some(&LOCK_OFF)),
                (Some(AuthorityChange::Disable), None)
            ),
            "the lock off clears the held authority"
        );
        assert!(matches!(owner.on_lock(Some(&LOCK_OFF)), (None, None)));
    }

    /// The reverse: control reports the lock off while a sync runs. Once the sync's chain is
    /// enforced, the disablement check starts at once, not at the next map.
    #[tokio::test]
    async fn a_lock_reported_off_during_a_sync_is_checked_when_it_ends() {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let h = chain_of(1);
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        owner.on_lock(Some(&LOCK_OFF));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(matches!(
            owner.accept(result, generation),
            Some(AuthorityChange::Enforce(_))
        ));
        assert!(matches!(
            owner.after_task(),
            (None, Some(SyncKind::Disable))
        ));
        assert!(matches!(owner.after_task(), (None, None)), "asked once");
    }

    /// A `start` for the control runner's authority steps: it records the kind and runs a task
    /// that returns `result` once `gate` opens, reporting into `reports`.
    fn starter<'a>(
        started: &'a mut Vec<SyncKind>,
        reports: &mpsc::UnboundedSender<(SyncResult, u64)>,
        gate: oneshot::Receiver<()>,
        result: SyncResult,
    ) -> impl FnOnce(&mut TkaAuthority, SyncKind) + 'a {
        async fn after(gate: oneshot::Receiver<()>, result: SyncResult) -> SyncResult {
            gate.await.ok();
            result
        }
        async fn send(tx: mpsc::UnboundedSender<(SyncResult, u64)>, report: (SyncResult, u64)) {
            tx.send(report).ok();
        }
        let reports = reports.clone();
        move |owner, kind| {
            started.push(kind);
            owner.start(
                kind,
                move |_current| after(gate, result),
                move |result, generation| send(reports, (result, generation)),
            );
        }
    }

    /// A `start` for a step that must start no task.
    fn no_task(_: &mut TkaAuthority, kind: SyncKind) {
        panic!("no task starts here, but a {kind:?} task did");
    }

    /// The verifier on #740: the control runner publishes what the authority returns and starts
    /// the task it asks for, through `take_lock_status` (`maybe_sync_tka`) and `take_task_result`
    /// (`apply_tka_synced`). A map turns the lock on again while a disablement check runs: once
    /// the check verifies, the peer tracker keeps enforcing the old chain and the sync for the new
    /// head starts at once. A map that reports the lock off while that sync runs is judged when the
    /// sync ends: it commits no chain, so the held disablement is published then. Each step was
    /// covered only on `TkaAuthority` itself, so dropping the runner's publish or start call left
    /// every test green.
    #[tokio::test]
    async fn the_runner_publishes_and_starts_what_the_authority_returns() {
        use crate::control_runner::{take_lock_status, take_task_result};

        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (cell, enforced) = watch::channel(None::<Arc<ts_tka::Authority>>);
        let enforces = |at: &SyncedTka| {
            enforced
                .borrow()
                .as_ref()
                .is_some_and(|authority| authority.head_matches(&head(at)))
        };
        let (tx, mut reports) = mpsc::unbounded_channel();
        let mut started = Vec::new();
        let (h, h2) = (chain_of(1), chain_of(2));

        let (open, gate) = oneshot::channel();
        let bootstrap = starter(&mut started, &tx, gate, Ok(SyncOutcome::Chain(h.clone())));
        take_lock_status(&mut owner, None, &cell, Some(&lock_on(&h)), bootstrap).await;
        assert_eq!(started, [SyncKind::Sync], "the lock on starts a sync");
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        let newly = take_task_result(&mut owner, None, &cell, result, generation, no_task).await;
        assert!(newly.is_some_and(|authority| authority.head_matches(&head(&h))));
        assert!(enforces(&h), "the synced chain is enforced");

        let (open, gate) = oneshot::channel();
        let check = starter(&mut started, &tx, gate, Ok(SyncOutcome::Disabled));
        take_lock_status(&mut owner, None, &cell, Some(&LOCK_OFF), check).await;
        assert_eq!(started, [SyncKind::Sync, SyncKind::Disable]);
        take_lock_status(&mut owner, None, &cell, Some(&lock_on(&h2)), no_task).await;
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        let (open_h2, gate) = oneshot::channel();
        let sync_h2 = starter(
            &mut started,
            &tx,
            gate,
            Err(TkaSyncDriverError::Store(ChainStoreError::Stopped)),
        );
        let newly = take_task_result(&mut owner, None, &cell, result, generation, sync_h2).await;
        assert!(newly.is_none());
        assert!(enforces(&h), "the old chain is held");
        assert_eq!(
            started,
            [SyncKind::Sync, SyncKind::Disable, SyncKind::Sync],
            "the new head syncs at once"
        );

        take_lock_status(&mut owner, None, &cell, Some(&LOCK_OFF), no_task).await;
        assert!(
            enforces(&h),
            "the old chain is held while the new head syncs"
        );
        open_h2.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        let newly = take_task_result(&mut owner, None, &cell, result, generation, no_task).await;
        assert!(newly.is_none(), "the new head's sync committed nothing");
        assert!(
            enforced.borrow().is_none(),
            "the held disablement is published"
        );
    }

    /// CodeRabbit on #740: a map reports the lock off while the sync for the new head runs, after
    /// that sync committed the new chain but before its result reached the owner. The held
    /// authority stays, and the map is judged once the result is adopted: against the new chain,
    /// whose own disablement check starts. Go runs `tkaSyncIfNeeded` for each map in turn, so it
    /// judges that map against the chain the sync for the previous map committed. Before, the map
    /// published the old chain's disablement at once, and its peers were installed with no lock
    /// until the new chain's result was enforced.
    #[tokio::test]
    async fn a_lock_reported_off_while_the_new_head_syncs_is_judged_against_its_chain() {
        let dir = scratch_dir("off-during-relock-sync");
        let (h, h2) = (chain_of(1), chain_of(2));
        let mut owner = owner_holding(&dir, &h).await;
        assert!(matches!(
            owner.on_lock(Some(&LOCK_OFF)),
            (None, Some(SyncKind::Disable))
        ));
        let (open, gate) = oneshot::channel();
        let mut reports = start_kind(
            &mut owner,
            SyncKind::Disable,
            gate,
            Ok(SyncOutcome::Disabled),
        );
        owner.on_lock(Some(&lock_on(&h2)));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_none(), "held");
        assert!(matches!(owner.after_task(), (None, Some(SyncKind::Sync))));

        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h2.clone())));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert_eq!(
            stored_head(&dir).await,
            Some(head(&h2)),
            "the sync committed"
        );
        assert!(
            matches!(owner.on_lock(Some(&LOCK_OFF)), (None, None)),
            "the held authority stays while the sync's result is on its way"
        );
        let Some(AuthorityChange::Enforce(enforced)) = owner.accept(result, generation) else {
            panic!("the new chain replaces the held authority");
        };
        assert!(enforced.head_matches(&head(&h2)));
        assert!(
            matches!(owner.after_task(), (None, Some(SyncKind::Disable))),
            "the lock off asks for the new chain's disablement secret"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A held disablement also ends when a logout stops the new head's sync after it stored the
    /// chain: `finish` enforces that chain, and control reporting the lock off then asks for the
    /// new chain's disablement secret instead of clearing the authority at once.
    #[tokio::test]
    async fn a_stopped_sync_ends_a_held_disablement() {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (h, h2) = (chain_of(1), chain_of(2));
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_some());

        let (open, gate) = oneshot::channel();
        let mut reports = start_kind(
            &mut owner,
            SyncKind::Disable,
            gate,
            Ok(SyncOutcome::Disabled),
        );
        owner.on_lock(Some(&lock_on(&h2)));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_none(), "held");
        assert!(matches!(owner.after_task(), (None, Some(SyncKind::Sync))));

        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h2.clone())));
        open.send(()).unwrap();
        let (stale, generation) = reports.recv().await.expect("the task reports");
        let Some(AuthorityChange::Enforce(enforced)) = owner.finish().await else {
            panic!("the stored chain is enforced");
        };
        assert!(enforced.head_matches(&head(&h2)));
        assert!(owner.accept(stale, generation).is_none());
        assert!(
            matches!(
                owner.on_lock(Some(&LOCK_OFF)),
                (None, Some(SyncKind::Disable))
            ),
            "the new chain turns off only with its own disablement secret"
        );
    }

    /// A status kept while a task ran comes from the session a logout ends: `finish` drops it,
    /// so no task follows for the old session's lock.
    #[tokio::test]
    async fn a_stop_drops_the_status_kept_for_the_task_end() {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (h, h2) = (chain_of(1), chain_of(2));
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        assert!(
            matches!(owner.on_lock(Some(&lock_on(&h2))), (None, None)),
            "kept"
        );
        open.send(()).unwrap();
        let (_stale, _) = reports.recv().await.expect("the task reports");
        assert!(matches!(
            owner.finish().await,
            Some(AuthorityChange::Enforce(_))
        ));
        assert!(
            matches!(owner.after_task(), (None, None)),
            "the old session's status is dropped"
        );
    }

    /// The late report of a task a logout stopped arrives while a newer task runs: the status
    /// kept for the newer task stays kept until that task ends.
    #[tokio::test]
    async fn a_late_report_keeps_the_status_for_the_running_task() {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (h, h2) = (chain_of(1), chain_of(2));
        let (open, gate) = oneshot::channel();
        let mut stopped = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        open.send(()).unwrap();
        let (late, late_generation) = stopped.recv().await.expect("the task reports");
        assert!(owner.finish().await.is_some());

        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        assert!(
            matches!(owner.on_lock(Some(&lock_on(&h2))), (None, None)),
            "kept"
        );
        assert!(owner.accept(late, late_generation).is_none(), "dropped");
        assert!(
            matches!(owner.after_task(), (None, None)),
            "the newer task still runs"
        );
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(
            owner.accept(result, generation).is_none(),
            "it ends at the held head: nothing changes"
        );
        assert!(
            matches!(owner.after_task(), (None, Some(SyncKind::Sync))),
            "judged when it ends"
        );
    }

    /// A logout stops a disablement check whose removal had committed: the stored outcome, not
    /// the dropped report, says the lock is off, so `finish` hands back the disablement.
    #[tokio::test]
    async fn a_stopped_disablement_hands_back_the_lock_off() {
        let dir = scratch_dir("stopped-disable");
        let h = chain_of(1);
        let mut owner = owner_holding(&dir, &h).await;
        let (open, gate) = oneshot::channel();
        let mut reports = start_kind(
            &mut owner,
            SyncKind::Disable,
            gate,
            Ok(SyncOutcome::Disabled),
        );
        open.send(()).unwrap();
        let (stale, generation) = reports.recv().await.expect("the task reports");
        assert!(
            matches!(owner.finish().await, Some(AuthorityChange::Disable)),
            "the lock turns off"
        );
        assert!(matches!(owner.chain(), ChainState::None));
        assert!(owner.accept(stale, generation).is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// CodeRabbit on #740: with the chain in memory (no profile directory), a sync that committed
    /// H' and whose report a logout fenced off must still hand H' to `finish`. Before, `finish`
    /// read the store back, which in memory holds nothing, so the verified chain was dropped.
    #[tokio::test]
    async fn a_stopped_sync_hands_its_chain_back_in_memory() {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let h = chain_of(1);
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        open.send(()).unwrap();
        let (stale, generation) = reports.recv().await.expect("the task reports");

        let Some(AuthorityChange::Enforce(enforced)) = owner.finish().await else {
            panic!("the committed chain is enforced");
        };
        assert!(enforced.head_matches(&head(&h)));
        assert_eq!(held_head(&owner), Some(head(&h)));
        assert!(
            owner.accept(stale, generation).is_none(),
            "the fenced report adds nothing"
        );
    }

    /// Review 88 M9 (design F2a-2): an absent chain, a chain the directory vetting refuses and a
    /// chain that does not verify stay apart at start-up. Only the first is no lock; the other two
    /// are `Unverifiable`, survive a disabled bit, and are bootstrapped over by the next sync.
    /// Without a configured directory the store is in memory and holds no chain.
    #[cfg(unix)]
    #[tokio::test]
    async fn absent_refused_and_corrupt_chains_stay_apart() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir("states");
        let store = store_at(&dir).await;
        assert!(matches!(store.load().await, ChainState::None));
        let memory = TkaChainStore::open(None).await.unwrap();
        assert!(matches!(memory.load().await, ChainState::None));
        memory.commit(&chain_of(1)).await.unwrap();
        assert!(matches!(memory.load().await, ChainState::None), "in memory");

        let cache = ts_control::NetmapCache::new(&dir);
        crate::tka_chain::store_chain_fixture(&cache, b"ts-tka-chain-v1\nAQID");
        assert!(
            matches!(store.load().await, ChainState::Unverifiable),
            "corrupt"
        );

        store.commit(&chain_of(1)).await.unwrap();
        assert!(matches!(store.load().await, ChainState::Verified(_)));
        let path = cache.tka_chain_path();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            matches!(store.load().await, ChainState::Unverifiable),
            "refused by vetting"
        );

        let mut owner = TkaAuthority::open(store).await;
        assert!(!owner.needs_sync(&LOCK_OFF));
        assert!(
            path.exists(),
            "a disabled bit leaves an unverifiable chain stored"
        );
        let h = chain_of(1);
        assert!(owner.needs_sync(&lock_on(&h)), "a sync bootstraps over it");
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h.clone())));
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        assert!(owner.accept(result, generation).is_some());
        assert_eq!(
            stored_head(&dir).await,
            Some(head(&h)),
            "replaced by the write"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 88 R2-H1, a forced stop mid-write: the shutdown's `finish` is cancelled by its timeout
    /// and the owner is dropped while its write of H' is in progress. The next owner's start waits
    /// for that write to rename into place and opens H', and the stopped owner's result is never
    /// reported. The admitted write holds the lease though its waiter is gone.
    #[tokio::test]
    async fn a_forced_stop_mid_write_hands_the_written_chain_to_the_next_owner() {
        let dir = scratch_dir("forced-stop-mid-write");
        next_owner_waits_for_a_held_write(&dir, &dir).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 88 R3-H1: the next owner names the profile directory another way, through a `..`
    /// and through a symlinked ancestor, and still waits for the write in progress and opens H'.
    #[tokio::test]
    async fn an_aliased_profile_directory_waits_for_the_held_write() {
        let dir = scratch_dir("aliased-mid-write");
        let dotdot = dir.join("..").join(dir.file_name().unwrap());
        next_owner_waits_for_a_held_write(&dir, &dotdot).await;
        std::fs::remove_dir_all(&dir).ok();

        #[cfg(unix)]
        {
            let parent = scratch_dir("aliased-mid-write-parent");
            std::fs::create_dir_all(&parent).unwrap();
            let link = scratch_dir("aliased-mid-write-link");
            std::os::unix::fs::symlink(&parent, &link).unwrap();
            next_owner_waits_for_a_held_write(&parent.join("profile"), &link.join("profile")).await;
            std::fs::remove_file(&link).ok();
            std::fs::remove_dir_all(&parent).ok();
        }
    }

    /// Hold the first owner's write of H' at `dir`, stop the owner as a timed-out shutdown does,
    /// and check that the next owner, starting on the profile as `next`, waits for the write and
    /// opens H', and that the stopped owner's result is never reported.
    async fn next_owner_waits_for_a_held_write(dir: &Path, next: &Path) {
        let (h, h2) = (chain_of(1), chain_of(2));
        let store = store_at(dir).await;
        store.commit(&h).await.expect("H commits");
        let (entered, in_progress) = oneshot::channel();
        let (release, held) = oneshot::channel();
        store.hold_next_write(WriteHold {
            entered,
            release: held,
        });
        let mut owner = TkaAuthority::open(store).await;
        let (open, gate) = oneshot::channel();
        let mut reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(h2.clone())));
        open.send(()).unwrap();
        write_entered(in_progress).await;

        assert!(
            tokio::time::timeout(Duration::from_millis(20), owner.finish())
                .await
                .is_err(),
            "the shutdown times out while the write is held"
        );
        drop(owner);
        let next = next.to_path_buf();
        let next =
            tokio::spawn(async move { TkaAuthority::open(store_after_write(&next).await).await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !next.is_finished(),
            "the next owner waits for the write in progress"
        );
        release.send(()).unwrap();
        let next = next.await.unwrap();
        assert_eq!(held_head(&next), Some(head(&h2)), "it opens the written H'");
        assert!(
            reports.recv().await.is_none(),
            "the stopped owner's result is never reported"
        );
    }

    /// Review 89 R1-H1, a first write on a case-insensitive disk: the first owner's store makes the
    /// profile directory and holds its first write; the next owner names it in another case and
    /// waits for the first owner to finish and release it, then opens H. Skipped on a
    /// case-sensitive disk, where the names are two directories.
    #[tokio::test]
    async fn a_first_write_waits_for_a_case_alias_of_its_directory() {
        let parent = scratch_dir("first-write-case-alias");
        let (dir, alias) = (parent.join("Profile"), parent.join("profile"));
        std::fs::create_dir_all(&dir).unwrap();
        let case_insensitive = alias.exists();
        std::fs::remove_dir(&dir).unwrap();
        if !case_insensitive {
            std::fs::remove_dir_all(&parent).ok();
            return;
        }
        let store = store_at(&dir).await;
        let (entered, in_progress) = oneshot::channel();
        let (release, held) = oneshot::channel();
        store.hold_next_write(WriteHold {
            entered,
            release: held,
        });
        let mut owner = TkaAuthority::open(store).await;
        let (open, gate) = oneshot::channel();
        let _reports = start(&mut owner, gate, Ok(SyncOutcome::Chain(chain_of(1))));
        open.send(()).unwrap();
        write_entered(in_progress).await;
        let mut next =
            tokio::spawn(async move { TkaAuthority::open(store_after_write(&alias).await).await });
        let early = tokio::time::timeout(Duration::from_millis(40), &mut next).await;
        let waited = early.is_err();
        release.send(()).unwrap();
        owner.finish().await;
        drop(owner);
        let next = match early {
            Ok(opened) => opened.unwrap(),
            Err(_) => next.await.unwrap(),
        };
        std::fs::remove_dir_all(&parent).ok();
        assert!(waited, "the alias waits for the first owner");
        assert!(
            next.chain().verified().is_some(),
            "and opens the chain it wrote"
        );
    }

    /// Review 88 R2-H1, a forced stop before the write: the old owner is gone but its task had
    /// not seen a stop yet (dropping an owner closes the task's stop signal, which reads "not
    /// stopped" to a task already past its round trips), and a new owner starts and opens H. The
    /// old task's write of H' then comes up for admission after the restart: the lease it held
    /// weakly is gone, so it writes nothing and fails; the new owner and the disk keep H.
    #[tokio::test]
    async fn an_old_task_released_after_a_restart_writes_nothing() {
        let dir = scratch_dir("write-after-restart");
        let (h, h2) = (chain_of(1), chain_of(2));
        let owner = owner_holding(&dir, &h).await;
        let old_task = owner.store.writer();
        drop(owner);
        let next = TkaAuthority::open(store_at(&dir).await).await;
        assert_eq!(held_head(&next), Some(head(&h)));

        let (_running, running) = watch::channel(false);
        let result = old_task.commit_unless(&h2, &running).await;
        let after = stored_head(&dir).await;
        drop(next);
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            matches!(result, Err(ChainStoreError::Stopped)),
            "a write that is not admitted fails"
        );
        assert_eq!(
            after,
            Some(head(&h)),
            "nothing was written after the restart"
        );
    }

    /// One owner at a time (design F2a-3): while a lease is held, another start on the same
    /// directory, under the same name or another spelling of it, waits out its start-up wait and
    /// fails busy; once the lease is released the next start takes it.
    #[tokio::test]
    async fn a_second_live_owner_is_busy_under_every_spelling() {
        let parent = scratch_dir("busy");
        let dir = parent.join("profile");
        let held = ProfileLease::acquire(&dir).await.unwrap();
        let mut spellings = vec![
            dir.clone(),
            parent.join(".").join("profile"),
            dir.join("sub").join(".."),
        ];
        std::fs::create_dir(dir.join("sub")).unwrap();
        #[cfg(unix)]
        {
            // A link among the ancestors; the profile directory itself must not be one.
            let link = parent.with_extension("link");
            std::fs::remove_file(&link).ok();
            std::os::unix::fs::symlink(&parent, &link).unwrap();
            spellings.push(link.join("profile"));
        }
        let upper = parent.join("PROFILE");
        if upper.exists() {
            spellings.push(upper);
        }
        let mut busy = Vec::new();
        for spelling in &spellings {
            let second = ProfileLease::acquire_within(spelling, Duration::from_millis(60)).await;
            busy.push(matches!(second, Err(LeaseError::Busy(_))));
        }
        drop(held);
        let after = ProfileLease::acquire_within(&dir, Duration::from_millis(60)).await;
        std::fs::remove_dir_all(&parent).ok();
        std::fs::remove_file(parent.with_extension("link")).ok();
        assert!(busy.iter().all(|busy| *busy), "{spellings:?}: {busy:?}");
        assert!(after.is_ok(), "the released lease is taken: {after:?}");
    }

    /// A start whose directory or lock entry cannot be made, vetted, opened or locked fails with
    /// an error, without taking a lease or changing the lock entry: a directory it cannot create,
    /// a directory other users can reach, and a lock entry that is a link, a directory or a file
    /// other users can reach.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unusable_directory_or_lock_entry_is_a_start_up_error() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = scratch_dir("unusable");
        std::fs::create_dir_all(&parent).unwrap();
        let unavailable = |result: Result<Arc<ProfileLease>, LeaseError>| {
            matches!(result, Err(LeaseError::Unavailable { .. }))
        };

        // A file as the parent: no process can create a directory under it, privileged or not.
        let shut = parent.join("shut");
        std::fs::write(&shut, b"").unwrap();
        let cannot_create = unavailable(ProfileLease::acquire(&shut.join("profile")).await);

        let shared = parent.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        let shared_dir = unavailable(ProfileLease::acquire(&shared).await);

        let entry = |label: &str| {
            let dir = parent.join(label);
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            (dir.clone(), dir.join(ts_control::TKA_CHAIN_LOCK_FILE))
        };
        let (linked, link) = entry("linked");
        std::fs::write(parent.join("target"), b"").unwrap();
        std::fs::set_permissions(
            parent.join("target"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::os::unix::fs::symlink(parent.join("target"), &link).unwrap();
        let link_entry = unavailable(ProfileLease::acquire(&linked).await);
        let link_kept = std::fs::symlink_metadata(&link).unwrap().is_symlink();

        // A profile directory that is itself a link, however its last component is spelled.
        let (link_target, _) = entry("link-target");
        let final_link = parent.join("final-link");
        std::os::unix::fs::symlink(&link_target, &final_link).unwrap();
        let mut final_link_spellings = Vec::new();
        for spelling in [
            final_link.clone(),
            PathBuf::from(format!("{}/", final_link.display())),
            final_link.join("."),
        ] {
            final_link_spellings.push(unavailable(ProfileLease::acquire(&spelling).await));
        }

        let (dir_entry_dir, dir_entry) = entry("dir-entry");
        std::fs::create_dir(&dir_entry).unwrap();
        let dir_as_entry = unavailable(ProfileLease::acquire(&dir_entry_dir).await);

        let (open_dir, open_entry) = entry("open-entry");
        std::fs::write(&open_entry, b"").unwrap();
        std::fs::set_permissions(&open_entry, std::fs::Permissions::from_mode(0o644)).unwrap();
        let open_file = unavailable(ProfileLease::acquire(&open_dir).await);

        std::fs::remove_dir_all(&parent).ok();
        assert!(cannot_create, "a directory that cannot be made");
        assert!(shared_dir, "a directory other users can reach");
        assert!(link_entry, "a lock entry that is a link");
        assert!(link_kept, "the link is left as it was");
        assert_eq!(
            final_link_spellings, [true; 3],
            "a linked profile directory, bare, with a trailing slash and with a trailing dot"
        );
        assert!(dir_as_entry, "a lock entry that is a directory");
        assert!(open_file, "a lock entry other users can reach");
    }

    /// The lock entry is permanent: taking the lease opens the entry as it is, without truncating
    /// it, and discarding the netmap cache while the lease is held leaves the entry in place and
    /// still locked, so a separately opened handle on it is refused, and once the lease is released
    /// that handle can take it.
    #[tokio::test]
    async fn a_netmap_discard_leaves_the_lease_in_place() {
        let dir = scratch_dir("discard-leased");
        drop(ProfileLease::acquire(&dir).await.unwrap());
        let entry = dir.join(ts_control::TKA_CHAIN_LOCK_FILE);
        std::fs::write(&entry, b"kept").unwrap();
        let lease = ProfileLease::acquire(&dir).await.unwrap();
        let cache = ts_control::NetmapCache::new(&dir);
        std::fs::write(cache.path(), b"{}").unwrap();
        cache.discard().await;
        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&entry)
            .expect("the lock entry stays");
        let while_held = other.try_lock();
        drop(lease);
        // Read once released: Windows locks the entry's bytes against other handles.
        let kept = std::fs::read(&entry).ok();
        let after = other.try_lock();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            kept.as_deref(),
            Some(&b"kept"[..]),
            "taking the lease does not truncate the entry"
        );
        assert!(
            matches!(while_held, Err(std::fs::TryLockError::WouldBlock)),
            "{while_held:?}"
        );
        assert!(after.is_ok(), "{after:?}");
    }

    /// The profile path is fixed at start-up: absolute against the working directory then, so a
    /// later change of directory cannot move it, with `.` and trailing separators dropped and `..`
    /// kept as written.
    #[test]
    fn the_profile_path_is_frozen_absolute() {
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            freeze_profile_dir(Path::new("profile/./x/")).unwrap(),
            cwd.join("profile").join("x")
        );
        let absolute = std::env::temp_dir().join("a");
        let frozen = freeze_profile_dir(&absolute.join("..").join("b").join(".")).unwrap();
        #[cfg(unix)]
        assert_eq!(frozen, absolute.join("..").join("b"), "`..` kept");
        #[cfg(windows)]
        assert_eq!(
            frozen,
            std::env::temp_dir().join("b"),
            "`..` resolved by name"
        );
    }

    /// The start-up wait is bounded by its deadline even when the blocking pool is saturated: only
    /// contention is retried, on the handle already open, without queueing behind the pool.
    #[test]
    fn the_start_up_wait_ends_on_time_with_a_saturated_blocking_pool() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = scratch_dir("saturated-pool");
            let held = ProfileLease::acquire(&dir).await.unwrap();
            let (occupied, mut occupying) = mpsc::unbounded_channel();
            let blocker = tokio::task::spawn_blocking(move || {
                occupied.send(()).ok();
                std::thread::sleep(Duration::from_secs(3));
            });
            occupying.recv().await;
            let started = tokio::time::Instant::now();
            let second = tokio::time::timeout(
                Duration::from_secs(2),
                ProfileLease::acquire_within(&dir, Duration::from_millis(100)),
            )
            .await;
            let waited = started.elapsed();
            drop(held);
            blocker.await.unwrap();
            std::fs::remove_dir_all(&dir).ok();
            assert!(
                matches!(second, Ok(Err(LeaseError::Busy(_)))),
                "busy at the deadline: {second:?}"
            );
            assert!(waited < Duration::from_secs(1), "waited {waited:?}");
        });
    }

    /// Only contention is retried: a lock call the platform or filesystem does not support, or
    /// that fails otherwise, is a start-up error at once.
    #[test]
    fn only_contention_is_retried() {
        let dir = Path::new("profile");
        assert!(lock_failure(dir, std::fs::TryLockError::WouldBlock).is_none());
        for kind in [
            std::io::ErrorKind::Unsupported,
            std::io::ErrorKind::PermissionDenied,
        ] {
            assert!(matches!(
                lock_failure(dir, std::fs::TryLockError::Error(kind.into())),
                Some(LeaseError::Unavailable { .. })
            ));
        }
    }

    /// Review 93 R2-B1: a contender that only runs again after its deadline does not retry, even
    /// when the incumbent released the lease meanwhile: it is busy.
    #[test]
    fn no_retry_starts_past_the_deadline() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = scratch_dir("past-deadline");
            let held = ProfileLease::acquire(&dir).await.unwrap();
            let contender = ProfileLease::acquire_within(&dir, Duration::from_millis(30));
            tokio::pin!(contender);
            // One poll: the lock is busy and the contender sleeps until its next retry.
            assert!(
                tokio::time::timeout(Duration::ZERO, &mut contender)
                    .await
                    .is_err()
            );
            // This thread is the contender's only worker: it does not run again until well past
            // its deadline, and by then the incumbent has released the lease.
            std::thread::sleep(Duration::from_millis(80));
            drop(held);
            let late = contender.await;
            std::fs::remove_dir_all(&dir).ok();
            assert!(matches!(late, Err(LeaseError::Busy(_))), "{late:?}");
        });
    }

    /// Review 93 R2-B2: a FIFO planted at the chain's path is refused at once (an unverifiable
    /// chain), instead of holding the start-up, and the runner's lease, until a writer comes.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_at_the_chain_path_is_unverifiable_at_once() {
        let dir = scratch_dir("fifo-chain");
        let store = store_at(&dir).await;
        let path =
            std::ffi::CString::new(dir.join(ts_control::TKA_CHAIN_CACHE_FILE).to_str().unwrap())
                .unwrap();
        // SAFETY: `path` is a valid NUL-terminated string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let loaded = tokio::time::timeout(Duration::from_secs(5), store.load()).await;
        // Release a reader left blocked on the FIFO, so the test runtime can shut down.
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            drop(
                std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(dir.join(ts_control::TKA_CHAIN_CACHE_FILE)),
            );
        }
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            matches!(loaded, Ok(ChainState::Unverifiable)),
            "refused at once"
        );
    }

    /// Go `TailnetLockForceLocalDisable` (`ipn/ipnlocal/tailnet-lock.go:811-835`): force-disabling
    /// removes the stored chain from disk, clears the in-memory authority, and emits
    /// `AuthorityChange::Disable`.
    #[tokio::test]
    async fn force_local_disable_removes_stored_chain_and_clears_authority() {
        let dir = scratch_dir("force-local-disable");
        let store = store_at(&dir).await;
        let synced = chain_of(1);
        store.commit(&synced).await.expect("commit");
        assert!(dir.join(ts_control::TKA_CHAIN_CACHE_FILE).exists());

        let mut owner = TkaAuthority::open(store).await;
        assert!(owner.chain().verified().is_some());

        let change = owner
            .force_local_disable()
            .await
            .expect("force local disable");
        assert!(matches!(change, AuthorityChange::Disable));
        assert!(matches!(owner.chain(), ChainState::None));
        assert!(
            !dir.join(ts_control::TKA_CHAIN_CACHE_FILE).exists(),
            "chain file removed from disk"
        );
        drop(owner);
        std::fs::remove_dir_all(&dir).ok();
    }
}

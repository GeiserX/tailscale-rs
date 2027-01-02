//! Persistent per-profile client audit log queue and disconnect policy checks.
//!
//! Mirrors Go `ipn/auditlog/` (`auditlog.go`, `extension.go`, `store.go`) and
//! `ipn/ipnauth/policy.go:54-79` (`CheckDisconnectPolicy`):
//!
//! - Records are persisted per profile ID (`"auditlog-<profile_id>"`) in an [`AuditLogStore`]
//!   (disk via [`FileAuditLogStore`] or memory via [`MemoryAuditLogStore`]).
//! - Unsent records are deduplicated by `event_id`, sorted oldest-first by `timestamp`, and
//!   retried asynchronously over Noise (`POST /machine/audit-log`) with Go's exponential backoff
//!   (`0.5 s, 1 s, 2 s, 4 s, 8 s, 10 s, 10 s, ...`) up to [`DEFAULT_RETRY_LIMIT`] (32) attempts.
//! - Non-retryable errors (4xx other than 429) and records that reach `retry_limit` are dropped
//!   permanently so the queue never grows without bound.
//! - [`check_disconnect_policy`] implements Go's `CheckDisconnectPolicy` (`policy.go:54-79`):
//!   the only action Go currently audits is [`ClientAuditAction::node_disconnect`]
//!   (`"DISCONNECT_NODE"`), and Go refuses a disconnect when always-on mode is enabled without
//!   override, when override requires a reason and none was supplied, or when persisting the audit
//!   record fails.

use std::{
    collections::{BTreeMap, HashSet},
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use chrono::{DateTime, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize, de::Error as _};
use tokio::sync::{Notify, watch};
use ts_control::{AuditLogError, ClientAuditAction};

/// Default maximum attempts before permanently dropping a failing audit record
/// (Go `ipn/auditlog/extension.go:108`).
pub const DEFAULT_RETRY_LIMIT: usize = 32;

/// Default initial retry backoff (Go `ipn/auditlog/auditlog.go:86-90`: 500 ms).
pub const DEFAULT_BACKOFF_MIN: Duration = Duration::from_millis(500);

/// Default maximum retry backoff (Go `ipn/auditlog/auditlog.go:86-90`: 10 s).
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(10);

/// Default backoff multiplier (Go `ipn/auditlog/auditlog.go:86-90`: 2x).
pub const DEFAULT_BACKOFF_MULTIPLIER: u32 = 2;

/// Default filename inside a state directory for [`FileAuditLogStore`].
///
/// Uses a `tailscale-rs`-specific name and JSON object layout
/// (`{"auditlog-<profile_id>": [AuditTransaction, ...]}`) rather than Go `tailscaled`'s
/// base64-wrapped `audit-log.json` state store, because our daemon does not share Go's state
/// files.
pub const DEFAULT_AUDIT_LOG_FILENAME: &str = "ts-rs-audit-log.json";

/// An audit log transaction persisted on disk until sent or permanently failed
/// (Go `auditlog.transaction`, `ipn/auditlog/auditlog.go:24-37`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTransaction {
    /// Client-side unique identifier for deduplication (not sent to control).
    #[serde(rename = "EventID", default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    /// Number of send attempts already made (client-side only).
    #[serde(rename = "Retries", default, skip_serializing_if = "is_zero_usize")]
    pub retries: usize,
    /// Action name sent to control (for example `"DISCONNECT_NODE"`).
    #[serde(
        rename = "Action",
        default,
        skip_serializing_if = "ClientAuditAction::is_empty"
    )]
    pub action: ClientAuditAction,
    /// Opaque action-specific details.
    #[serde(rename = "Details", default, skip_serializing_if = "String::is_empty")]
    pub details: String,
    /// Time the audit event was created on the node.
    #[serde(rename = "TimeStamp")]
    pub timestamp: DateTime<Utc>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Payload handed to an [`AuditLogTransport`] for delivery to control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditLogEntry {
    /// Action to record in control's audit log.
    pub action: ClientAuditAction,
    /// Opaque details string (for `DISCONNECT_NODE`, includes the reason).
    pub details: String,
    /// Time when the event was generated on the node.
    pub timestamp: DateTime<Utc>,
}

/// Transport that delivers one audit log entry to control (Go `auditlog.Transport`,
/// `ipn/auditlog/auditlog.go:39-44`).
pub trait AuditLogTransport: Send + Sync + 'static {
    /// Submit one audit record over Noise. Errors are classified via
    /// [`AuditLogError::is_retryable`].
    fn send_audit_log(
        &self,
        entry: AuditLogEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>>;
}

/// Storage failure from an [`AuditLogStore`].
#[derive(Debug, thiserror::Error)]
pub enum AuditStorageError {
    /// Profile ID was empty (Go `ipn/auditlog/auditlog.go:436,455`).
    #[error("empty profile id")]
    EmptyProfileId,
    /// Filesystem I/O error.
    #[error("audit log storage I/O error: {0}")]
    Io(#[from] io::Error),
    /// Existing queue file could not be parsed as valid JSON.
    #[error("audit log storage file {} is corrupt: {source}", path.display())]
    Corrupt {
        /// Path of the corrupt queue file.
        path: PathBuf,
        /// Where the JSON is wrong. It never holds text of the file, which can be a user's reason.
        #[source]
        source: serde_json::Error,
    },
    /// JSON encoding/decoding error.
    #[error("audit log storage JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Persistent per-profile store for unsent audit log records (Go `auditlog.LogStore`,
/// `ipn/auditlog/auditlog.go:46-55`).
pub trait AuditLogStore: Send + Sync + 'static {
    /// Load all pending transactions for `profile_id`. Returns an empty vector if none exist.
    fn load(&self, profile_id: &str) -> Result<Vec<AuditTransaction>, AuditStorageError>;

    /// Overwrite the pending transactions for `profile_id`.
    fn save(&self, profile_id: &str, txns: &[AuditTransaction]) -> Result<(), AuditStorageError>;
}

/// State key prefix matching Go `logStateStore.generateKey` (`ipn/auditlog/auditlog.go:428-430`).
fn profile_state_key(profile_id: &str) -> Result<String, AuditStorageError> {
    if profile_id.is_empty() {
        return Err(AuditStorageError::EmptyProfileId);
    }
    Ok(format!("auditlog-{profile_id}"))
}

/// In-memory [`AuditLogStore`], useful for tests and as a fallback when no disk path is available.
#[derive(Debug, Default)]
pub struct MemoryAuditLogStore {
    inner: Mutex<BTreeMap<String, Vec<AuditTransaction>>>,
}

impl MemoryAuditLogStore {
    /// Create an empty in-memory audit log store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl AuditLogStore for MemoryAuditLogStore {
    fn load(&self, profile_id: &str) -> Result<Vec<AuditTransaction>, AuditStorageError> {
        let key = profile_state_key(profile_id)?;
        let map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Ok(map.get(&key).cloned().unwrap_or_default())
    }

    fn save(&self, profile_id: &str, txns: &[AuditTransaction]) -> Result<(), AuditStorageError> {
        let key = profile_state_key(profile_id)?;
        let mut map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if txns.is_empty() {
            map.remove(&key);
        } else {
            map.insert(key, txns.to_vec());
        }
        Ok(())
    }
}

/// Disk-backed [`AuditLogStore`] persisting per-profile queues in one JSON file
/// (`"auditlog-<profile_id>"` -> `[AuditTransaction]`), written atomically via temp file + rename.
///
/// This uses `tailscale-rs`'s own JSON map format (not Go `tailscaled`'s base64-wrapped
/// `ipn/store` format), stored under [`DEFAULT_AUDIT_LOG_FILENAME`]. Opening an existing corrupt
/// file fails fast with [`AuditStorageError::Corrupt`] (matching Go `ipn/store/stores.go:188-194`)
/// so corrupt compliance records are never silently discarded.
///
/// Open each file once and share that store between its loggers. Two stores of one file can lose
/// records.
#[derive(Debug)]
pub struct FileAuditLogStore {
    path: PathBuf,
    mu: Mutex<()>,
}

impl FileAuditLogStore {
    /// Open or create an audit log file at `path`. Parent directories are created if absent.
    /// Returns an error if an existing file at `path` is a symlink or contains corrupt JSON.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, AuditStorageError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let store = Self {
            path,
            mu: Mutex::new(()),
        };
        // Fail fast on a corrupt or symlinked queue file at open time (Go `stores.go:188-194`).
        drop(store.read_map()?);
        Ok(store)
    }

    /// Open or create [`DEFAULT_AUDIT_LOG_FILENAME`] in `state_dir` (Go `newDefaultLogStore`, `store.go:51-53`).
    pub fn in_state_dir(state_dir: impl AsRef<Path>) -> Result<Self, AuditStorageError> {
        Self::new(state_dir.as_ref().join(DEFAULT_AUDIT_LOG_FILENAME))
    }

    fn read_map(&self) -> Result<BTreeMap<String, Vec<AuditTransaction>>, AuditStorageError> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(AuditStorageError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "audit log store path is a symlink",
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(AuditStorageError::Io(e)),
        }
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(AuditStorageError::Io(e)),
        };
        if bytes.is_empty() {
            return Ok(BTreeMap::new());
        }
        serde_json::from_slice(&bytes).map_err(|source| AuditStorageError::Corrupt {
            path: self.path.clone(),
            source: without_content(&source),
        })
    }

    fn write_map(
        &self,
        map: &BTreeMap<String, Vec<AuditTransaction>>,
    ) -> Result<(), AuditStorageError> {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.file_type().is_symlink()
        {
            return Err(AuditStorageError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit log store path is a symlink",
            )));
        }
        let data = serde_json::to_vec_pretty(map)?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(DEFAULT_AUDIT_LOG_FILENAME);
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);
        let tmp_name = format!(
            ".{file_name}.{}.tmp",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let tmp_path = parent.join(tmp_name);

        let write_res = (|| -> io::Result<()> {
            use std::io::Write as _;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&data)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();
        if write_res.is_err() {
            drop(std::fs::remove_file(&tmp_path));
        }
        write_res?;
        Ok(())
    }
}

impl AuditLogStore for FileAuditLogStore {
    fn load(&self, profile_id: &str) -> Result<Vec<AuditTransaction>, AuditStorageError> {
        let key = profile_state_key(profile_id)?;
        let _guard = self.mu.lock().unwrap_or_else(|p| p.into_inner());
        let map = self.read_map()?;
        Ok(map.get(&key).cloned().unwrap_or_default())
    }

    fn save(&self, profile_id: &str, txns: &[AuditTransaction]) -> Result<(), AuditStorageError> {
        let key = profile_state_key(profile_id)?;
        let _guard = self.mu.lock().unwrap_or_else(|p| p.into_inner());
        let mut map = self.read_map()?;
        if txns.is_empty() {
            map.remove(&key);
        } else {
            map.insert(key, txns.to_vec());
        }
        self.write_map(&map)
    }
}

/// The position of a parse error without its text, which can quote the file.
fn without_content(e: &serde_json::Error) -> serde_json::Error {
    let what = match e.classify() {
        serde_json::error::Category::Eof => "the file ends too early",
        serde_json::error::Category::Data => "unexpected data",
        _ => "invalid JSON",
    };
    // `serde_json` takes the line and column out of this text again.
    let (line, column) = (e.line(), e.column());
    serde_json::Error::custom(format_args!("{what} at line {line} column {column}"))
}

/// Configuration for [`AuditLogger`] (Go `auditlog.Opts`, `ipn/auditlog/auditlog.go:58-66`).
#[derive(Clone)]
pub struct AuditLoggerOpts {
    /// Maximum send attempts per record before permanently dropping it (default: 32).
    pub retry_limit: usize,
    /// Minimum retry backoff delay (default: 500 ms).
    pub backoff_min: Duration,
    /// Maximum retry backoff delay (default: 10 s).
    pub backoff_max: Duration,
    /// Exponential backoff multiplier (default: 2).
    pub backoff_multiplier: u32,
    /// Persistent store for unsent records.
    pub store: Arc<dyn AuditLogStore>,
}

impl AuditLoggerOpts {
    /// Build options using Go's default retry limit (32) and backoff (`0.5 s`..=`10 s`, 2x).
    pub fn with_store(store: Arc<dyn AuditLogStore>) -> Self {
        Self {
            retry_limit: DEFAULT_RETRY_LIMIT,
            backoff_min: DEFAULT_BACKOFF_MIN,
            backoff_max: DEFAULT_BACKOFF_MAX,
            backoff_multiplier: DEFAULT_BACKOFF_MULTIPLIER,
            store,
        }
    }
}

/// Errors returned by [`AuditLogger`] operations.
#[derive(Debug, thiserror::Error)]
pub enum AuditLoggerError {
    /// `set_profile_id` was called with a different ID after one was already set
    /// (Go `auditlog.go:147`).
    #[error("profileID cannot be changed once set")]
    ProfileIdImmutable,
    /// `start` was called more than once (Go `auditlog.go:162`).
    #[error("audit logger already started")]
    AlreadyStarted,
    /// Failed to persist an audit log record (Go `ErrAuditLogStorageFailure`, `auditlog.go:180`).
    #[error("audit log storage failure: {0}")]
    StorageFailure(String),
}

struct LoggerInner {
    profile_id: String,
    transport: Option<Arc<dyn AuditLogTransport>>,
    worker: Option<tokio::task::JoinHandle<()>>,
    stopped: bool,
}

/// Per-profile audit logger that persists records to disk and delivers them asynchronously over
/// Noise with exponential backoff (Go `auditlog.Logger`, `ipn/auditlog/auditlog.go:95-410`).
#[derive(Clone)]
pub struct AuditLogger {
    state: Arc<AuditLoggerState>,
}

struct AuditLoggerState {
    retry_limit: usize,
    backoff_min: Duration,
    backoff_max: Duration,
    backoff_multiplier: u32,
    store: Arc<dyn AuditLogStore>,
    flusher: Notify,
    stop_tx: watch::Sender<bool>,
    /// Serializes flush runs (background worker, `flush_once`, and `flush_and_stop`) so two
    /// callers can never transmit the same pending record concurrently.
    flush_lock: tokio::sync::Mutex<()>,
    /// Serializes each load-and-save of `store`, see [`lock_of`]. Never taken with `inner` held, so a
    /// stalled disk does not hold `inner`.
    store_lock: Arc<Mutex<()>>,
    /// Event ids that need no more sends and may still be in `store`: their removal is running, or
    /// it failed. Locked after `store_lock`.
    finished: Mutex<HashSet<String>>,
    inner: Mutex<LoggerInner>,
}

/// The lock of `store`. All its loggers share it: one that was stopped can still be saving, and it must
/// not overwrite what the next one saves.
fn lock_of(store: &Arc<dyn AuditLogStore>) -> Arc<Mutex<()>> {
    type Locks = Vec<(Weak<dyn AuditLogStore>, Arc<Mutex<()>>)>;
    static LOCKS: Mutex<Locks> = Mutex::new(Vec::new());
    let mut locks = LOCKS.lock().unwrap_or_else(|p| p.into_inner());
    locks.retain(|(store, _)| store.strong_count() > 0);
    let known = (locks.iter()).find(|(s, _)| std::ptr::addr_eq(s.as_ptr(), Arc::as_ptr(store)));
    if let Some((_, lock)) = known {
        return lock.clone();
    }
    let lock = Arc::new(Mutex::new(()));
    locks.push((Arc::downgrade(store), lock.clone()));
    lock
}

/// Delete the records of `profile_id` from `store`, for example after its login has ended. Stop the logger
/// of the profile first.
///
/// A logger that was stopped can still be saving. Deleting them with [`AuditLogStore::save`] could then
/// bring them back.
pub fn delete_audit_records(
    store: &Arc<dyn AuditLogStore>,
    profile_id: &str,
) -> Result<(), AuditStorageError> {
    let lock = lock_of(store);
    let _store = lock.lock().unwrap_or_else(|p| p.into_inner());
    store.save(profile_id, &[])
}

/// Stops its task when it goes away.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl AuditLogger {
    /// Create a new [`AuditLogger`] (not yet started; call [`start`](Self::start) with a
    /// transport once the control client is ready).
    pub fn new(opts: AuditLoggerOpts) -> Self {
        let (stop_tx, _stop_rx) = watch::channel(false);
        Self {
            state: Arc::new(AuditLoggerState {
                retry_limit: opts.retry_limit.max(1),
                backoff_min: opts.backoff_min,
                backoff_max: opts.backoff_max.max(opts.backoff_min),
                backoff_multiplier: opts.backoff_multiplier.max(1),
                store_lock: lock_of(&opts.store),
                store: opts.store,
                flusher: Notify::new(),
                stop_tx,
                flush_lock: tokio::sync::Mutex::new(()),
                finished: Mutex::new(HashSet::new()),
                inner: Mutex::new(LoggerInner {
                    profile_id: String::new(),
                    transport: None,
                    worker: None,
                    stopped: false,
                }),
            }),
        }
    }

    /// Set the profile ID for this logger. Must be called before [`enqueue`](Self::enqueue).
    /// Idempotent when called again with the same ID; returns
    /// [`AuditLoggerError::ProfileIdImmutable`] if changed once non-empty
    /// (Go `auditlog.go:142-153`).
    pub fn set_profile_id(&self, profile_id: impl Into<String>) -> Result<(), AuditLoggerError> {
        let profile_id = profile_id.into();
        let mut inner = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !inner.profile_id.is_empty() && inner.profile_id != profile_id {
            return Err(AuditLoggerError::ProfileIdImmutable);
        }
        inner.profile_id = profile_id;
        drop(inner);
        // A worker that started without a profile has not looked at this one's records yet.
        self.state.flusher.notify_one();
        Ok(())
    }

    /// Start the background flush worker with `transport`. Returns
    /// [`AuditLoggerError::AlreadyStarted`] if already started (Go `auditlog.go:157-177`), or
    /// [`AuditLoggerError::StorageFailure`] if restoring existing records from the store fails
    /// (failing fast on corrupt storage so compliance records are not silently dropped).
    ///
    /// If unsent records already exist on disk for this profile, an immediate flush is scheduled.
    ///
    /// Blocks while another logger of the same store loads or saves.
    pub fn start(&self, transport: Arc<dyn AuditLogTransport>) -> Result<(), AuditLoggerError> {
        let profile_id = {
            let inner = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.transport.is_some() {
                return Err(AuditLoggerError::AlreadyStarted);
            }
            inner.profile_id.clone()
        };
        let pending = if !profile_id.is_empty() {
            let _store = self
                .state
                .store_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            self.state
                .store
                .load(&profile_id)
                .map_err(|e| AuditLoggerError::StorageFailure(e.to_string()))?
                .len()
        } else {
            0
        };
        let mut inner = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.transport.is_some() {
            return Err(AuditLoggerError::AlreadyStarted);
        }
        inner.transport = Some(transport);

        let worker_state = self.state.clone();
        let mut stop_rx = self.state.stop_tx.subscribe();
        inner.worker = Some(tokio::spawn(async move {
            flush_worker(worker_state, &mut stop_rx).await;
        }));
        drop(inner);

        if pending > 0 {
            self.state.flusher.notify_one();
        }
        Ok(())
    }

    /// Persist a new audit record and schedule asynchronous delivery (Go `Logger.Enqueue`,
    /// `auditlog.go:184-194`).
    ///
    /// Blocks while another logger of the same store loads or saves.
    ///
    /// Fails with [`AuditLoggerError::StorageFailure`] if no profile ID is set or persistence
    /// fails.
    pub fn enqueue(
        &self,
        action: ClientAuditAction,
        details: impl Into<String>,
    ) -> Result<(), AuditLoggerError> {
        let now = Utc::now();
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let txn = AuditTransaction {
            event_id: format!("{}-{hex}", now.to_rfc3339()),
            retries: 0,
            action,
            details: details.into(),
            timestamp: now,
        };
        let profile_id = {
            let inner = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
            inner.profile_id.clone()
        };
        {
            let _store = self
                .state
                .store_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            append_to_store(&*self.state.store, &profile_id, vec![txn])
                .map_err(|e| AuditLoggerError::StorageFailure(e.to_string()))?;
        }
        // Before `start` this leaves a permit that the worker finds.
        self.state.flusher.notify_one();
        Ok(())
    }

    /// Run one synchronous flush attempt of all pending records for this profile. Returns `Ok(())`
    /// when all records were delivered or permanently dropped, or `Err(unsent_count)` when
    /// retryable failures remain queued on disk. Returns `Err(0)` after [`flush_and_stop`].
    #[cfg(test)]
    pub(crate) async fn flush_once(&self) -> Result<(), usize> {
        flush_once_inner(&self.state, false).await
    }

    /// Stop the background worker and perform one final synchronous flush bounded by `timeout`
    /// (Go `extension.go:135-140`), persisting any remaining unsent records to the store.
    ///
    /// A send that is under way goes on, and the final flush sends only the rest. Go cancels that send
    /// and repeats it (`auditlog.go:308-320`), so control can get the record twice.
    ///
    /// `timeout` covers the whole call, and the send ends with it. A record that control did not confirm
    /// by then stays in the store for the next start.
    ///
    /// Calling `flush_and_stop` before [`start`](Self::start) is a no-op (matching Go
    /// `auditlog.go:313-317`).
    pub async fn flush_and_stop(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        let handle = {
            let mut inner = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
            let handle = inner.worker.take();
            if handle.is_some() {
                inner.stopped = true;
            }
            handle
        };
        let Some(handle) = handle else {
            return;
        };
        let _ = self.state.stop_tx.send(true);
        let mut worker = AbortOnDrop(handle);
        if timeout.is_zero() {
            return;
        }
        let stop = async move {
            drop((&mut worker.0).await);
            flush_once_inner(&self.state, true).await
        };
        let _ = tokio::time::timeout_at(deadline, stop).await;
    }
}

/// Compute the next exponential backoff delay matching Go `flushWorker`
/// (`ipn/auditlog/auditlog.go:217`):
/// `max(min, min(prev * multiplier, max))`.
pub(crate) fn next_backoff(
    prev: Duration,
    min_delay: Duration,
    max_delay: Duration,
    multiplier: u32,
) -> Duration {
    let scaled = prev.saturating_mul(multiplier);
    scaled.clamp(min_delay, max_delay)
}

/// Deduplicate transactions by `event_id` (keeping the first occurrence so newly-updated retry
/// counts win over older persisted copies) and sort oldest-to-newest by `timestamp`
/// (Go `deduplicateAndSort`, `ipn/auditlog/auditlog.go:381-396`).
pub(crate) fn deduplicate_and_sort(txns: Vec<AuditTransaction>) -> Vec<AuditTransaction> {
    let mut seen = HashSet::with_capacity(txns.len());
    let mut out = Vec::with_capacity(txns.len());
    for txn in txns {
        if seen.insert(txn.event_id.clone()) {
            out.push(txn);
        }
    }
    out.sort_by_key(|t| t.timestamp);
    out
}

fn append_to_store(
    store: &dyn AuditLogStore,
    profile_id: &str,
    mut txns: Vec<AuditTransaction>,
) -> Result<(), AuditStorageError> {
    if txns.is_empty() {
        return Ok(());
    }
    if profile_id.is_empty() {
        return Err(AuditStorageError::EmptyProfileId);
    }
    // Stricter than Go (`auditlog.go:339-344`), which logs a failed load and saves only the new
    // records: that save would erase every queued record the load could not read.
    let persisted = store.load(profile_id)?;
    // Newest transactions first so dedup retains updated retry counts (Go `auditlog.go:346-350`).
    txns.extend(persisted);
    let merged = deduplicate_and_sort(txns);
    store.save(profile_id, &merged)
}

/// Save how often `txns` were tried. A record that left the store in the meantime stays out of it:
/// another logger of this profile has sent it.
fn save_retries(
    store: &dyn AuditLogStore,
    profile_id: &str,
    txns: &[AuditTransaction],
) -> Result<(), AuditStorageError> {
    let mut persisted = store.load(profile_id)?;
    let tried: BTreeMap<_, _> = (txns.iter())
        .map(|t| (t.event_id.as_str(), t.retries))
        .collect();
    let mut changed = false;
    for txn in &mut persisted {
        if let Some(&retries) = tried.get(txn.event_id.as_str()) {
            txn.retries = txn.retries.max(retries);
            changed = true;
        }
    }
    if changed {
        store.save(profile_id, &persisted)?;
    }
    Ok(())
}

/// Run `f` on the blocking pool with [`AuditLoggerState::store_lock`] held, so a slow disk stalls
/// neither an async worker nor the deadline of [`AuditLogger::flush_and_stop`]. Once started, `f`
/// runs to its end even when the caller stops waiting.
async fn with_store<T: Send + 'static>(
    state: &Arc<AuditLoggerState>,
    f: impl FnOnce(&AuditLoggerState) -> Result<T, AuditStorageError> + Send + 'static,
) -> Result<T, AuditStorageError> {
    let state = state.clone();
    tokio::task::spawn_blocking(move || {
        let _store = state.store_lock.lock().unwrap_or_else(|p| p.into_inner());
        f(&state)
    })
    .await
    .unwrap_or_else(|e| Err(AuditStorageError::Io(io::Error::other(e))))
}

/// Load the records still to be sent. Removes from the store each record that is
/// [`finished`](AuditLoggerState::finished) but whose removal failed or was cancelled, and returns
/// how many of those are still there.
fn load_pending(
    state: &AuditLoggerState,
    profile_id: &str,
) -> Result<(Vec<AuditTransaction>, usize), AuditStorageError> {
    let persisted = state.store.load(profile_id)?;
    let mut finished = state.finished.lock().unwrap_or_else(|p| p.into_inner());
    let (done, pending): (Vec<_>, Vec<_>) = persisted
        .into_iter()
        .partition(|t| finished.contains(&t.event_id));
    if !done.is_empty() {
        if let Err(e) = state.store.save(profile_id, &pending) {
            tracing::warn!(error = %e, "auditlog: failed to remove finished logs");
            return Ok((pending, done.len()));
        }
        for txn in &done {
            finished.remove(&txn.event_id);
        }
    }
    Ok((pending, 0))
}

/// Remove a delivered or permanently failed record from the store. Returns whether it is gone. If
/// not, it stays in [`AuditLoggerState::finished`] and no later flush sends it again.
async fn finish(state: &Arc<AuditLoggerState>, profile_id: &str, txn: AuditTransaction) -> bool {
    {
        let mut finished = state.finished.lock().unwrap_or_else(|p| p.into_inner());
        finished.insert(txn.event_id);
    }
    let profile_id = profile_id.to_owned();
    match with_store(state, move |state| load_pending(state, &profile_id)).await {
        Ok((_, left)) => left == 0,
        Err(e) => {
            tracing::warn!(error = %e, "auditlog: failed to restore logs to remove a finished one");
            false
        }
    }
}

async fn flush_once_inner(
    state: &Arc<AuditLoggerState>,
    allow_when_stopped: bool,
) -> Result<(), usize> {
    let _flush_guard = state.flush_lock.lock().await;
    let (profile_id, transport) = {
        let inner = state.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.stopped && !allow_when_stopped {
            return Err(0);
        }
        let Some(transport) = inner.transport.clone() else {
            return Err(0);
        };
        if inner.profile_id.is_empty() {
            return Err(0);
        }
        (inner.profile_id.clone(), transport)
    };
    let id = profile_id.clone();
    let (pending, left) = match with_store(state, move |state| load_pending(state, &id)).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "auditlog: failed to restore pending logs");
            return Err(1);
        }
    };

    let mut unsent = Vec::new();
    let mut all_removed = left == 0;

    // Commit each accepted or permanently dropped record immediately so a cancelled or timed-out
    // flush never re-sends already-accepted records on restart (Go `auditlog.go:252-257, 283-288`),
    // while batching retry-count updates from one failed flush into a single store write.
    let mut stopped = false;
    for mut txn in pending {
        if !allow_when_stopped && *state.stop_tx.borrow() {
            // The final flush sends the rest.
            stopped = true;
            break;
        }
        let entry = AuditLogEntry {
            action: txn.action.clone(),
            details: txn.details.clone(),
            timestamp: txn.timestamp,
        };
        match transport.send_audit_log(entry).await {
            Ok(()) => all_removed = finish(state, &profile_id, txn).await,
            Err(err) if err.is_retryable() && txn.retries + 1 < state.retry_limit => {
                txn.retries += 1;
                unsent.push(txn);
            }
            Err(err) => {
                // Log only the HTTP status code (never the response body text).
                match err {
                    AuditLogError::BadHttpResponse { status, .. } => {
                        tracing::warn!(
                            status,
                            action = %txn.action,
                            "auditlog: failed permanently"
                        );
                    }
                    other => {
                        tracing::warn!(
                            error = %other,
                            action = %txn.action,
                            "auditlog: failed permanently"
                        );
                    }
                }
                all_removed = finish(state, &profile_id, txn).await;
            }
        }
    }

    // A record the store could not remove counts as remaining, so the worker tries again later.
    let remaining = unsent.len() + usize::from(!all_removed || stopped);
    if !unsent.is_empty() {
        let save =
            move |state: &AuditLoggerState| save_retries(&*state.store, &profile_id, &unsent);
        if let Err(e) = with_store(state, save).await {
            tracing::warn!(error = %e, "auditlog: failed to persist retry counts");
        }
    }
    if remaining == 0 {
        Ok(())
    } else {
        Err(remaining)
    }
}

async fn flush_worker(state: Arc<AuditLoggerState>, stop_rx: &mut watch::Receiver<bool>) {
    let mut retry_delay = Duration::ZERO;
    let mut retry_deadline: Option<tokio::time::Instant> = None;

    loop {
        if *stop_rx.borrow() {
            return;
        }
        let notified = state.flusher.notified();
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    return;
                }
            }
            _ = notified => {
                // A new record waits for the retry in progress. Go flushes at once
                // (`auditlog.go:212-227`), so a burst of new records uses up the retry limit of the
                // older ones while control cannot be reached.
                if retry_deadline.is_some_and(|d| d > tokio::time::Instant::now()) {
                    continue;
                }
                // After a stop it ends with the send that is under way.
                match flush_once_inner(&state, false).await {
                    Ok(()) => {
                        retry_delay = Duration::ZERO;
                        retry_deadline = None;
                    }
                    Err(remaining) => {
                        retry_delay = next_backoff(
                            retry_delay,
                            state.backoff_min,
                            state.backoff_max,
                            state.backoff_multiplier,
                        );
                        tracing::debug!(?retry_delay, remaining, "auditlog: scheduling retry");
                        retry_deadline = Some(tokio::time::Instant::now() + retry_delay);
                    }
                }
            }
            _ = async {
                match retry_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                retry_deadline = None;
                state.flusher.notify_one();
            }
        }
    }
}

/// System policy governing whether a user may disconnect Tailscale
/// (Go `ipn/ipnauth/policy.go:54-79`, `pkey.AlwaysOn` and `pkey.AlwaysOnOverrideWithReason`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisconnectPolicy {
    /// Whether always-on mode is enforced by policy (`pkey.AlwaysOn`).
    pub always_on: bool,
    /// Whether a user may override always-on mode by providing a non-empty disconnect reason
    /// (`pkey.AlwaysOnOverrideWithReason`).
    pub allow_override_with_reason: bool,
}

/// Error returned by [`check_disconnect_policy`] when a disconnect is refused
/// (Go `ipn/ipnauth/policy.go:61-77`).
#[derive(Debug, thiserror::Error)]
pub enum DisconnectPolicyError {
    /// Always-on mode is enabled and override-with-reason is disabled.
    #[error("disconnect not allowed: always-on mode is enabled")]
    AlwaysOnEnabled,
    /// Always-on override requires a non-empty reason, and none was provided.
    #[error("disconnect not allowed: reason required")]
    ReasonRequired,
    /// Recording the mandatory `DISCONNECT_NODE` audit log failed (for example no logger or
    /// storage failure). Disconnect is refused fail-closed, as in Go `policy.go:74-76`.
    #[error("disconnect not allowed: {0}")]
    AuditLogFailed(String),
}

/// Enforce Go's `CheckDisconnectPolicy` (`ipn/ipnauth/policy.go:54-79`) before allowing a
/// disconnect.
///
/// - If `policy.always_on` is `false`, returns `Ok(())` without requiring a reason or logging.
/// - If `policy.always_on` is `true` and `policy.allow_override_with_reason` is `false`, returns
///   [`DisconnectPolicyError::AlwaysOnEnabled`].
/// - If `reason` is empty, returns [`DisconnectPolicyError::ReasonRequired`].
/// - Otherwise, formats Go's exact details string and calls `logger.enqueue(DISCONNECT_NODE,
///   details)`. Refuses the disconnect fail-closed if `logger` is `None` or if enqueue fails
///   (matching Go `ipn/auditlog/extension.go:127-131, 178-194` and `ipn/ipnauth/policy.go:74-76`).
pub fn check_disconnect_policy(
    policy: DisconnectPolicy,
    profile_name: &str,
    username: Option<&str>,
    reason: &str,
    logger: Option<&AuditLogger>,
) -> Result<(), DisconnectPolicyError> {
    if !policy.always_on {
        return Ok(());
    }
    if !policy.allow_override_with_reason {
        return Err(DisconnectPolicyError::AlwaysOnEnabled);
    }
    if reason.is_empty() {
        return Err(DisconnectPolicyError::ReasonRequired);
    }
    let Some(logger) = logger else {
        return Err(DisconnectPolicyError::AuditLogFailed(
            "audit logger unavailable".into(),
        ));
    };
    let details = match username.filter(|u| !u.is_empty()) {
        Some(user) => format!("{profile_name:?} is being disconnected by {user:?}: {reason}"),
        None => format!("{profile_name:?} is being disconnected: {reason}"),
    };
    logger
        .enqueue(ClientAuditAction::node_disconnect(), details)
        .map_err(|e| DisconnectPolicyError::AuditLogFailed(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    struct MockTransport {
        handler: Box<dyn Fn(AuditLogEntry) -> Result<(), AuditLogError> + Send + Sync>,
    }

    impl MockTransport {
        fn new(
            handler: impl Fn(AuditLogEntry) -> Result<(), AuditLogError> + Send + Sync + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                handler: Box::new(handler),
            })
        }
    }

    impl AuditLogTransport for MockTransport {
        fn send_audit_log(
            &self,
            entry: AuditLogEntry,
        ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>> {
            let res = (self.handler)(entry);
            Box::pin(async move { res })
        }
    }

    impl AuditLogger {
        /// Attach a transport without spawning the background worker so unit tests can drive
        /// `flush_once` deterministically.
        fn attach_transport_without_worker(&self, transport: Arc<dyn AuditLogTransport>) {
            let mut inner = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
            inner.transport = Some(transport);
        }
    }

    fn tmp_audit_file() -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ts-auditlog-test-{}-{n}/audit-log.json",
            std::process::id()
        ))
    }

    #[test]
    fn file_store_persists_per_profile_and_rejects_empty_profile_id() {
        let path = tmp_audit_file();
        let store = FileAuditLogStore::new(&path).unwrap();

        assert!(matches!(
            store.load(""),
            Err(AuditStorageError::EmptyProfileId)
        ));
        assert!(matches!(
            store.save("", &[]),
            Err(AuditStorageError::EmptyProfileId)
        ));

        let tx_a = AuditTransaction {
            event_id: "ev-a".into(),
            retries: 1,
            action: ClientAuditAction::node_disconnect(),
            details: "reason-a".into(),
            timestamp: Utc::now(),
        };
        let tx_b = AuditTransaction {
            event_id: "ev-b".into(),
            retries: 0,
            action: ClientAuditAction::node_disconnect(),
            details: "reason-b".into(),
            timestamp: Utc::now(),
        };

        store.save("prof-a", std::slice::from_ref(&tx_a)).unwrap();
        store.save("prof-b", std::slice::from_ref(&tx_b)).unwrap();

        // Reload from disk via a fresh FileAuditLogStore instance.
        let reloaded = FileAuditLogStore::new(&path).unwrap();
        assert_eq!(reloaded.load("prof-a").unwrap(), vec![tx_a]);
        assert_eq!(reloaded.load("prof-b").unwrap(), vec![tx_b]);
        assert!(reloaded.load("prof-missing").unwrap().is_empty());

        drop(std::fs::remove_dir_all(path.parent().unwrap()));
    }

    #[test]
    fn backoff_sequence_matches_go_defaults() {
        let mut d = Duration::ZERO;
        let expected_ms = [500, 1000, 2000, 4000, 8000, 10_000, 10_000];
        for want in expected_ms {
            d = next_backoff(
                d,
                DEFAULT_BACKOFF_MIN,
                DEFAULT_BACKOFF_MAX,
                DEFAULT_BACKOFF_MULTIPLIER,
            );
            assert_eq!(d, Duration::from_millis(want));
        }
    }

    #[test]
    fn set_profile_id_is_idempotent_and_immutable() {
        let store = Arc::new(MemoryAuditLogStore::new());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store));

        // Enqueue before set_profile_id fails with StorageFailure.
        assert!(matches!(
            logger.enqueue(ClientAuditAction::node_disconnect(), "r"),
            Err(AuditLoggerError::StorageFailure(_))
        ));

        logger.set_profile_id("p1").unwrap();
        logger.set_profile_id("p1").unwrap(); // idempotent
        assert!(matches!(
            logger.set_profile_id("p2"),
            Err(AuditLoggerError::ProfileIdImmutable)
        ));
    }

    #[tokio::test]
    async fn retries_transient_errors_and_drops_permanent_or_exhausted() {
        let store = Arc::new(MemoryAuditLogStore::new());
        let mut opts = AuditLoggerOpts::with_store(store.clone());
        opts.retry_limit = 3;
        let logger = AuditLogger::new(opts);
        logger.set_profile_id("p1").unwrap();

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_c = attempts.clone();
        let transport = MockTransport::new(move |entry| {
            let n = attempts_c.fetch_add(1, Ordering::SeqCst);
            if entry.details == "permanent-fail" {
                return Err(AuditLogError::BadHttpResponse {
                    status: 400,
                    body: "bad".into(),
                });
            }
            if n < 2 {
                return Err(AuditLogError::BadHttpResponse {
                    status: 503,
                    body: "busy".into(),
                });
            }
            Ok(())
        });

        // Start once, second start fails.
        let started_logger = AuditLogger::new(AuditLoggerOpts::with_store(Arc::new(
            MemoryAuditLogStore::new(),
        )));
        started_logger
            .start(MockTransport::new(|_| Ok(())))
            .unwrap();
        assert!(matches!(
            started_logger.start(MockTransport::new(|_| Ok(()))),
            Err(AuditLoggerError::AlreadyStarted)
        ));
        started_logger.flush_and_stop(Duration::from_secs(1)).await;

        // Drive flushes deterministically without the background worker.
        logger.attach_transport_without_worker(transport);

        logger
            .enqueue(ClientAuditAction::node_disconnect(), "transient-ok")
            .unwrap();
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "permanent-fail")
            .unwrap();

        // Flush 1: transient-ok fails with 503 (retries=1), permanent-fail fails 400 (dropped).
        assert_eq!(logger.flush_once().await, Err(1));
        let remaining = store.load("p1").unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].details, "transient-ok");
        assert_eq!(remaining[0].retries, 1);

        // Flush 2: succeeds! Queue is now empty.
        assert_eq!(logger.flush_once().await, Ok(()));
        assert!(store.load("p1").unwrap().is_empty());

        // Exhaustion test: 2 consecutive retryable errors drop the record at retry_limit = 2.
        let store2 = Arc::new(MemoryAuditLogStore::new());
        let mut opts2 = AuditLoggerOpts::with_store(store2.clone());
        opts2.retry_limit = 2;
        let logger2 = AuditLogger::new(opts2);
        logger2.set_profile_id("p2").unwrap();
        logger2.attach_transport_without_worker(MockTransport::new(|_| {
            Err(AuditLogError::NoNoiseClient)
        }));

        logger2
            .enqueue(ClientAuditAction::node_disconnect(), "always-503")
            .unwrap();
        // Attempt 1 -> retries becomes 1 (< 2), stays queued.
        assert_eq!(logger2.flush_once().await, Err(1));
        assert_eq!(store2.load("p2").unwrap()[0].retries, 1);
        // Attempt 2 -> retries + 1 == 2 >= retry_limit, dropped permanently.
        assert_eq!(logger2.flush_once().await, Ok(()));
        assert!(store2.load("p2").unwrap().is_empty());
    }

    #[tokio::test]
    async fn background_worker_delivers_and_flush_and_stop_drains() {
        let store = Arc::new(MemoryAuditLogStore::new());
        let mut opts = AuditLoggerOpts::with_store(store.clone());
        opts.backoff_min = Duration::from_millis(1);
        opts.backoff_max = Duration::from_millis(5);
        let logger = AuditLogger::new(opts);
        logger.set_profile_id("p-bg").unwrap();

        let delivered = Arc::new(Mutex::new(Vec::new()));
        let delivered_c = delivered.clone();
        let done_notify = Arc::new(Notify::new());
        let done_notify_c = done_notify.clone();
        let transport = MockTransport::new(move |entry| {
            delivered_c.lock().unwrap().push(entry);
            done_notify_c.notify_one();
            Ok(())
        });

        logger
            .enqueue(ClientAuditAction::node_disconnect(), "before-start")
            .unwrap();
        logger.start(transport).unwrap();
        done_notify.notified().await;
        logger.flush_and_stop(Duration::from_secs(5)).await;

        let sent = delivered.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].action, ClientAuditAction::node_disconnect());
        assert_eq!(sent[0].details, "before-start");
        assert!(store.load("p-bg").unwrap().is_empty());
    }

    #[test]
    fn disconnect_policy_enforces_always_on_reason_and_audit_logging() {
        let store = Arc::new(MemoryAuditLogStore::new());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("work").unwrap();

        // Always-on off: allowed with empty reason and no audit log recorded.
        check_disconnect_policy(
            DisconnectPolicy {
                always_on: false,
                allow_override_with_reason: false,
            },
            "work",
            Some("alice"),
            "",
            Some(&logger),
        )
        .unwrap();
        assert!(store.load("work").unwrap().is_empty());

        // Always-on on, override disabled: refused.
        assert!(matches!(
            check_disconnect_policy(
                DisconnectPolicy {
                    always_on: true,
                    allow_override_with_reason: false,
                },
                "work",
                Some("alice"),
                "maintenance",
                Some(&logger),
            ),
            Err(DisconnectPolicyError::AlwaysOnEnabled)
        ));

        // Always-on on, override enabled, empty reason: refused.
        assert!(matches!(
            check_disconnect_policy(
                DisconnectPolicy {
                    always_on: true,
                    allow_override_with_reason: true,
                },
                "work",
                Some("alice"),
                "",
                Some(&logger),
            ),
            Err(DisconnectPolicyError::ReasonRequired)
        ));

        // Always-on on, override enabled, reason given: allowed and DISCONNECT_NODE enqueued.
        check_disconnect_policy(
            DisconnectPolicy {
                always_on: true,
                allow_override_with_reason: true,
            },
            "work",
            Some("alice"),
            "captive portal",
            Some(&logger),
        )
        .unwrap();
        let logged = store.load("work").unwrap();
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].action, ClientAuditAction::node_disconnect());
        assert_eq!(
            logged[0].details,
            "\"work\" is being disconnected by \"alice\": captive portal"
        );

        // Without username: Go's alternate format.
        check_disconnect_policy(
            DisconnectPolicy {
                always_on: true,
                allow_override_with_reason: true,
            },
            "work",
            None,
            "debugging",
            Some(&logger),
        )
        .unwrap();
        let logged = store.load("work").unwrap();
        assert_eq!(logged.len(), 2);
        assert_eq!(
            logged[1].details,
            "\"work\" is being disconnected: debugging"
        );

        // Storage failure (unconfigured profile ID) refuses disconnect fail-closed.
        let unconfigured = AuditLogger::new(AuditLoggerOpts::with_store(Arc::new(
            MemoryAuditLogStore::new(),
        )));
        assert!(matches!(
            check_disconnect_policy(
                DisconnectPolicy {
                    always_on: true,
                    allow_override_with_reason: true,
                },
                "work",
                Some("alice"),
                "valid reason",
                Some(&unconfigured),
            ),
            Err(DisconnectPolicyError::AuditLogFailed(_))
        ));

        // Absent logger (for example, corrupt queue at startup) refuses disconnect fail-closed.
        assert!(matches!(
            check_disconnect_policy(
                DisconnectPolicy {
                    always_on: true,
                    allow_override_with_reason: true,
                },
                "work",
                Some("alice"),
                "valid reason",
                None,
            ),
            Err(DisconnectPolicyError::AuditLogFailed(_))
        ));
    }

    struct BlockingTransport {
        entered: Arc<Notify>,
    }

    impl AuditLogTransport for BlockingTransport {
        fn send_audit_log(
            &self,
            _entry: AuditLogEntry,
        ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>> {
            let entered = self.entered.clone();
            Box::pin(async move {
                entered.notify_one();
                std::future::pending::<Result<(), AuditLogError>>().await
            })
        }
    }

    #[tokio::test]
    async fn flush_and_stop_ends_a_blocked_send_at_its_timeout() {
        for timeout in [Duration::ZERO, Duration::from_millis(50)] {
            let store = Arc::new(MemoryAuditLogStore::new());
            let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
            logger.set_profile_id("p-block").unwrap();
            logger
                .enqueue(ClientAuditAction::node_disconnect(), "blocked")
                .unwrap();

            let entered = Arc::new(Notify::new());
            logger
                .start(Arc::new(BlockingTransport {
                    entered: entered.clone(),
                }))
                .unwrap();
            entered.notified().await;
            let worker = {
                let inner = logger.state.inner.lock().unwrap();
                inner.worker.as_ref().unwrap().abort_handle()
            };

            // Even though the transport is blocked forever, `flush_and_stop` completes within its
            // shutdown budget and ends the send.
            let stop = logger.flush_and_stop(timeout);
            let stopped = tokio::time::timeout(Duration::from_secs(2), stop).await;
            assert!(
                stopped.is_ok(),
                "flush_and_stop must not hang on a blocked worker"
            );
            tokio::time::timeout(Duration::from_secs(2), async {
                // This test and the transport have one each, and the send has one.
                while !worker.is_finished() || Arc::strong_count(&entered) > 2 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("neither the worker nor its send goes on after the stop");
            let left = store.load("p-block").unwrap();
            assert_eq!((left.len(), left[0].retries), (1, 0), "{timeout:?}");
        }
    }

    /// A stop waits for the send that is under way and does not repeat it. Then it sends the rest.
    #[tokio::test]
    async fn a_stop_sends_no_record_twice() {
        struct Gated {
            sent: Mutex<Vec<String>>,
            entered: Notify,
            may: tokio::sync::Semaphore,
        }
        impl AuditLogTransport for Gated {
            fn send_audit_log(
                &self,
                entry: AuditLogEntry,
            ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>> {
                // Control has it now, although the answer takes some time.
                self.sent.lock().unwrap().push(entry.details);
                self.entered.notify_one();
                Box::pin(async {
                    drop(self.may.acquire().await.unwrap());
                    Ok(())
                })
            }
        }

        let store = Arc::new(MemoryAuditLogStore::new());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p").unwrap();
        for record in ["first", "second"] {
            (logger.enqueue(ClientAuditAction::node_disconnect(), record)).unwrap();
        }
        let transport = Arc::new(Gated {
            sent: Default::default(),
            entered: Notify::new(),
            may: tokio::sync::Semaphore::new(0),
        });
        logger.start(transport.clone()).unwrap();
        transport.entered.notified().await;
        tokio::join!(logger.flush_and_stop(Duration::from_secs(5)), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            transport.may.add_permits(1);
        });
        assert_eq!(*transport.sent.lock().unwrap(), ["first", "second"]);
        assert!(store.load("p").unwrap().is_empty());
    }

    struct SecondBlocksTransport {
        count: AtomicUsize,
        second_started: Arc<Notify>,
    }

    impl AuditLogTransport for SecondBlocksTransport {
        fn send_audit_log(
            &self,
            _entry: AuditLogEntry,
        ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>> {
            let n = self.count.fetch_add(1, Ordering::SeqCst);
            let notify = self.second_started.clone();
            Box::pin(async move {
                if n == 0 {
                    Ok(())
                } else {
                    notify.notify_one();
                    std::future::pending::<Result<(), AuditLogError>>().await
                }
            })
        }
    }

    #[tokio::test]
    async fn cancelled_flush_commits_already_sent_records_and_serializes_flushes() {
        let store = Arc::new(MemoryAuditLogStore::new());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p-batch").unwrap();
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "first")
            .unwrap();
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "second")
            .unwrap();

        let second_started = Arc::new(Notify::new());
        logger
            .start(Arc::new(SecondBlocksTransport {
                count: AtomicUsize::new(0),
                second_started: second_started.clone(),
            }))
            .unwrap();
        second_started.notified().await;

        // Cancel mid-batch while record 2 is blocked: record 1 must already be removed from store.
        logger.flush_and_stop(Duration::from_millis(20)).await;
        let remaining = store.load("p-batch").unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].details, "second");

        // Concurrent `flush_once` calls must serialize so a single record is sent once, not twice.
        struct SlowOkTransport {
            calls: Arc<AtomicUsize>,
            release: Arc<Notify>,
            started: Arc<Notify>,
        }
        impl AuditLogTransport for SlowOkTransport {
            fn send_audit_log(
                &self,
                _entry: AuditLogEntry,
            ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let release = self.release.clone();
                let started = self.started.clone();
                Box::pin(async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(())
                })
            }
        }
        let store2 = Arc::new(MemoryAuditLogStore::new());
        let logger2 = AuditLogger::new(AuditLoggerOpts::with_store(store2.clone()));
        logger2.set_profile_id("p-serial").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let started = Arc::new(Notify::new());
        logger2.attach_transport_without_worker(Arc::new(SlowOkTransport {
            calls: calls.clone(),
            release: release.clone(),
            started: started.clone(),
        }));
        logger2
            .enqueue(ClientAuditAction::node_disconnect(), "once")
            .unwrap();

        let f1 = tokio::spawn({
            let l = logger2.clone();
            async move { l.flush_once().await }
        });
        started.notified().await;
        let f2 = tokio::spawn({
            let l = logger2.clone();
            async move { l.flush_once().await }
        });
        tokio::task::yield_now().await;
        // Wake every waiter so if `flush_lock` were absent both concurrent flushes finish and
        // fail `assert_eq!(calls, 1)` rather than hanging.
        release.notify_waiters();
        assert_eq!(f1.await.unwrap(), Ok(()));
        assert_eq!(f2.await.unwrap(), Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "record must be sent once");
    }

    #[test]
    fn corrupt_queue_file_is_refused_on_open_and_start() {
        let path = tmp_audit_file();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{not valid json").unwrap();

        let err = FileAuditLogStore::new(&path).unwrap_err();
        assert!(
            matches!(&err, AuditStorageError::Corrupt { path: p, .. } if p == &path),
            "expected Corrupt naming the queue file, got {err:?}"
        );
        assert!(
            err.to_string().contains(path.to_string_lossy().as_ref()),
            "error message must name the corrupt file: {err}"
        );

        // If a store fails on load, `AuditLogger::start` propagates `StorageFailure` instead of
        // silently starting with an empty queue.
        struct BrokenStore;
        impl AuditLogStore for BrokenStore {
            fn load(&self, _profile_id: &str) -> Result<Vec<AuditTransaction>, AuditStorageError> {
                Err(AuditStorageError::Io(io::Error::other("corrupt")))
            }
            fn save(
                &self,
                _profile_id: &str,
                _txns: &[AuditTransaction],
            ) -> Result<(), AuditStorageError> {
                Ok(())
            }
        }
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(Arc::new(BrokenStore)));
        logger.set_profile_id("p-corrupt").unwrap();
        assert!(matches!(
            logger.start(MockTransport::new(|_| Ok(()))),
            Err(AuditLoggerError::StorageFailure(_))
        ));

        drop(std::fs::remove_dir_all(path.parent().unwrap()));
    }

    /// The queue holds what users wrote, and the error goes to logs.
    #[test]
    fn the_error_of_a_corrupt_queue_file_does_not_quote_it() {
        let path = tmp_audit_file();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for file in [
            r#"{"auditlog-p": "my reason"}"#,
            "{\n \"auditlog-p\": [{\"my reason\"}]}",
            "{\"auditlog-p\": [{\"Details\": \"my reason",
        ] {
            std::fs::write(&path, file).unwrap();
            let error = FileAuditLogStore::new(&path).unwrap_err();
            let AuditStorageError::Corrupt { source, .. } = &error else {
                panic!("{error}");
            };
            let place = serde_json::from_str::<BTreeMap<String, Vec<AuditTransaction>>>(file);
            let place = place.unwrap_err();
            assert_eq!(
                (source.line(), source.column()),
                (place.line(), place.column())
            );
            for text in [format!("{error}"), format!("{error:?}"), source.to_string()] {
                assert!(!text.contains("reason"), "{text}");
                assert!(text.contains("line"), "{text}");
            }
        }
        drop(std::fs::remove_dir_all(path.parent().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn file_store_uses_mode_0600_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let path = tmp_audit_file();
        let store = FileAuditLogStore::new(&path).unwrap();
        let txn = AuditTransaction {
            event_id: "ev-mode".into(),
            retries: 0,
            action: ClientAuditAction::node_disconnect(),
            details: "mode-check".into(),
            timestamp: Utc::now(),
        };
        store.save("p-mode", &[txn]).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "queue file must be 0600");

        // Replace queue file with a symlink to a temporary target file created by this test.
        let target = path.parent().unwrap().join("victim.json");
        std::fs::write(&target, b"{}").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        assert!(
            FileAuditLogStore::new(&path).is_err(),
            "opening a symlinked queue file must fail"
        );
        assert!(
            store.load("p-mode").is_err(),
            "loading through a symlinked queue file must fail"
        );
        assert!(
            store.save("p-mode", &[]).is_err(),
            "saving through a symlinked queue file must fail"
        );

        drop(std::fs::remove_dir_all(path.parent().unwrap()));
    }

    #[tokio::test]
    async fn flush_and_stop_delivers_final_flush_and_blocks_later_flush_once() {
        // Calling flush_and_stop before start is a no-op; subsequent start still delivers.
        let pre_store = Arc::new(MemoryAuditLogStore::new());
        let pre_logger = AuditLogger::new(AuditLoggerOpts::with_store(pre_store.clone()));
        pre_logger.set_profile_id("p-pre").unwrap();
        pre_logger.flush_and_stop(Duration::from_millis(50)).await;
        pre_logger
            .enqueue(ClientAuditAction::node_disconnect(), "after-pre-stop")
            .unwrap();
        let delivered = Arc::new(Notify::new());
        let delivered_c = delivered.clone();
        pre_logger
            .start(MockTransport::new(move |_| {
                delivered_c.notify_one();
                Ok(())
            }))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), delivered.notified())
            .await
            .expect("start after pre-start stop must deliver");
        pre_logger.flush_and_stop(Duration::from_secs(1)).await;

        // When the background worker is backed off on a long retry delay, flush_and_stop must
        // cancel the worker and perform the final synchronous flush so the record is delivered.
        let store = Arc::new(MemoryAuditLogStore::new());
        let mut opts = AuditLoggerOpts::with_store(store.clone());
        opts.backoff_min = Duration::from_secs(60);
        opts.backoff_max = Duration::from_secs(60);
        let logger = AuditLogger::new(opts);
        logger.set_profile_id("p-final").unwrap();

        let attempts = Arc::new(AtomicUsize::new(0));
        let first_failed = Arc::new(Notify::new());
        let attempts_c = attempts.clone();
        let first_failed_c = first_failed.clone();
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "deliver-on-stop")
            .unwrap();
        logger
            .start(MockTransport::new(move |_| {
                if attempts_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    first_failed_c.notify_one();
                    Err(AuditLogError::NoNoiseClient)
                } else {
                    Ok(())
                }
            }))
            .unwrap();
        first_failed.notified().await;
        // Worker is now sleeping for 60s; flush_and_stop must run the final flush immediately.
        logger.flush_and_stop(Duration::from_secs(2)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(
            store.load("p-final").unwrap().is_empty(),
            "final flush on stop must deliver queued record"
        );

        // After flush_and_stop, flush_once must refuse to send newly enqueued records.
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "after-stop")
            .unwrap();
        assert_eq!(logger.flush_once().await, Err(0));
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "flush_once must not transmit after flush_and_stop"
        );
    }

    #[tokio::test]
    async fn failed_flush_batches_retry_saves_into_single_store_write() {
        struct CountingStore {
            inner: MemoryAuditLogStore,
            saves: AtomicUsize,
        }
        impl AuditLogStore for CountingStore {
            fn load(&self, profile_id: &str) -> Result<Vec<AuditTransaction>, AuditStorageError> {
                self.inner.load(profile_id)
            }
            fn save(
                &self,
                profile_id: &str,
                txns: &[AuditTransaction],
            ) -> Result<(), AuditStorageError> {
                self.saves.fetch_add(1, Ordering::SeqCst);
                self.inner.save(profile_id, txns)
            }
        }

        let store = Arc::new(CountingStore {
            inner: MemoryAuditLogStore::new(),
            saves: AtomicUsize::new(0),
        });
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p-batch-fail").unwrap();
        logger.attach_transport_without_worker(MockTransport::new(|_| {
            Err(AuditLogError::NoNoiseClient)
        }));

        for i in 0..20 {
            logger
                .enqueue(ClientAuditAction::node_disconnect(), format!("r-{i}"))
                .unwrap();
        }
        let saves_before = store.saves.load(Ordering::SeqCst);
        assert_eq!(logger.flush_once().await, Err(20));
        let saves_during_flush = store.saves.load(Ordering::SeqCst) - saves_before;
        assert_eq!(
            saves_during_flush, 1,
            "all retryable failures in one flush must persist in a single store write"
        );
        let remaining = store.load("p-batch-fail").unwrap();
        assert_eq!(remaining.len(), 20);
        assert!(remaining.iter().all(|t| t.retries == 1));
    }

    /// A store over [`MemoryAuditLogStore`] whose loads or saves can be made to fail or stall.
    #[derive(Default)]
    struct FaultyStore {
        inner: MemoryAuditLogStore,
        fail_load: AtomicBool,
        fail_save: AtomicBool,
        stall_save: AtomicBool,
        saving: Notify,
        loads: AtomicUsize,
    }

    impl AuditLogStore for FaultyStore {
        fn load(&self, profile_id: &str) -> Result<Vec<AuditTransaction>, AuditStorageError> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            if self.fail_load.load(Ordering::SeqCst) {
                return Err(AuditStorageError::Io(io::Error::other("load")));
            }
            self.inner.load(profile_id)
        }

        fn save(
            &self,
            profile_id: &str,
            txns: &[AuditTransaction],
        ) -> Result<(), AuditStorageError> {
            self.saving.notify_one();
            // Bounded, so a regression fails the test and does not hang it.
            for _ in 0..300 {
                if !self.stall_save.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if self.fail_save.load(Ordering::SeqCst) {
                return Err(AuditStorageError::Io(io::Error::other("save")));
            }
            self.inner.save(profile_id, txns)
        }
    }

    /// A store whose next save waits for `hold`.
    #[derive(Default)]
    struct HeldStore {
        inner: MemoryAuditLogStore,
        hold: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        saving: Notify,
    }

    impl AuditLogStore for HeldStore {
        fn load(&self, profile_id: &str) -> Result<Vec<AuditTransaction>, AuditStorageError> {
            self.inner.load(profile_id)
        }

        fn save(
            &self,
            profile_id: &str,
            txns: &[AuditTransaction],
        ) -> Result<(), AuditStorageError> {
            let hold = self.hold.lock().unwrap().take();
            if let Some(hold) = hold {
                self.saving.notify_one();
                // Bounded, so a regression fails the test and does not hang it.
                hold.recv_timeout(Duration::from_secs(5)).ok();
            }
            self.inner.save(profile_id, txns)
        }
    }

    /// A logger that was stopped during a slow save does not overwrite what the next logger of the
    /// profile saves.
    #[tokio::test]
    async fn a_late_save_of_a_stopped_logger_keeps_new_records() {
        let store = Arc::new(HeldStore::default());
        let logger = || {
            let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
            logger.set_profile_id("p").unwrap();
            logger
        };
        let old = logger();
        old.enqueue(ClientAuditAction::node_disconnect(), "old")
            .unwrap();
        let (release, hold) = std::sync::mpsc::channel();
        *store.hold.lock().unwrap() = Some(hold);
        old.start(counting(|_| Ok(())).1).unwrap();
        store.saving.notified().await;
        old.flush_and_stop(Duration::from_millis(50)).await;

        let new = logger();
        let mut added = tokio::task::spawn_blocking(move || {
            new.enqueue(ClientAuditAction::node_disconnect(), "new")
        });
        let early = tokio::time::timeout(Duration::from_millis(200), &mut added).await;
        assert!(early.is_err(), "the new record waits for the save");
        release.send(()).unwrap();
        added.await.unwrap().unwrap();
        let queued = || -> Vec<String> {
            let queued = store.load("p").unwrap();
            queued.into_iter().map(|t| t.details).collect()
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while queued().contains(&"old".to_owned()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the old logger removes its record");
        assert_eq!(queued(), ["new"]);
    }

    /// A logger that was stopped during a slow save does not bring deleted records back.
    #[tokio::test]
    async fn a_late_save_of_a_stopped_logger_restores_no_deleted_record() {
        let store = Arc::new(HeldStore::default());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p").unwrap();
        for details in ["sent", "waits"] {
            logger
                .enqueue(ClientAuditAction::node_disconnect(), details)
                .unwrap();
        }
        let (release, hold) = std::sync::mpsc::channel();
        *store.hold.lock().unwrap() = Some(hold);
        logger.start(counting(|_| Ok(())).1).unwrap();
        store.saving.notified().await;
        logger.flush_and_stop(Duration::from_millis(50)).await;

        let shared: Arc<dyn AuditLogStore> = store.clone();
        let mut deleted = tokio::task::spawn_blocking(move || delete_audit_records(&shared, "p"));
        let early = tokio::time::timeout(Duration::from_millis(200), &mut deleted).await;
        assert!(early.is_err(), "the deletion waits for the save");
        release.send(()).unwrap();
        deleted.await.unwrap().unwrap();
        assert!(store.load("p").unwrap().is_empty());
    }

    /// A failed send does not bring back a record that another logger of the profile has sent.
    #[tokio::test]
    async fn a_failed_send_does_not_bring_a_record_back() {
        let store = Arc::new(MemoryAuditLogStore::new());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p").unwrap();
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "r")
            .unwrap();
        let other = store.clone();
        logger.attach_transport_without_worker(MockTransport::new(move |_| {
            other.save("p", &[]).unwrap();
            Err(AuditLogError::NoNoiseClient)
        }));
        assert_eq!(logger.flush_once().await, Err(1));
        assert!(store.load("p").unwrap().is_empty());
    }

    fn counting(
        result: fn(usize) -> Result<(), AuditLogError>,
    ) -> (Arc<AtomicUsize>, Arc<MockTransport>) {
        let sends = Arc::new(AtomicUsize::new(0));
        let n = sends.clone();
        let transport = MockTransport::new(move |_| result(n.fetch_add(1, Ordering::SeqCst)));
        (sends, transport)
    }

    #[test]
    fn enqueue_with_an_unreadable_queue_keeps_the_queue() {
        let store = Arc::new(FaultyStore::default());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p").unwrap();
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "old")
            .unwrap();

        store.fail_load.store(true, Ordering::SeqCst);
        assert!(matches!(
            logger.enqueue(ClientAuditAction::node_disconnect(), "new"),
            Err(AuditLoggerError::StorageFailure(_))
        ));
        let queued = store.inner.load("p").unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].details, "old");
    }

    #[tokio::test]
    async fn flush_and_stop_is_bounded_when_the_store_stalls() {
        let store = Arc::new(FaultyStore::default());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p").unwrap();
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "r")
            .unwrap();
        store.saving.notified().await;

        store.stall_save.store(true, Ordering::SeqCst);
        let (sends, transport) = counting(|_| Ok(()));
        logger.start(transport).unwrap();
        store.saving.notified().await;
        let started = std::time::Instant::now();
        logger.flush_and_stop(Duration::from_millis(50)).await;
        let took = started.elapsed();
        store.stall_save.store(false, Ordering::SeqCst);
        assert!(took < Duration::from_secs(2), "stop took {took:?}");
        assert_eq!(sends.load(Ordering::SeqCst), 1);
    }

    /// A stop that has no time leaves the store alone, also if the worker has just ended.
    #[tokio::test]
    async fn a_stop_without_time_loads_nothing() {
        let store = Arc::new(FaultyStore::default());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p").unwrap();
        logger.attach_transport_without_worker(counting(|_| Ok(())).1);
        let worker = tokio::spawn(async {});
        while !worker.is_finished() {
            tokio::task::yield_now().await;
        }
        logger.state.inner.lock().unwrap().worker = Some(worker);
        logger.flush_and_stop(Duration::ZERO).await;
        // A load that has started would show by now.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(store.loads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_delivered_record_the_store_kept_is_not_sent_again() {
        let store = Arc::new(FaultyStore::default());
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        logger.set_profile_id("p").unwrap();
        let (sends, transport) = counting(|_| Ok(()));
        logger.attach_transport_without_worker(transport);
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "once")
            .unwrap();

        store.fail_save.store(true, Ordering::SeqCst);
        assert_eq!(logger.flush_once().await, Err(1));
        assert_eq!(logger.flush_once().await, Err(1));
        store.fail_save.store(false, Ordering::SeqCst);
        assert_eq!(logger.flush_once().await, Ok(()));
        assert_eq!(sends.load(Ordering::SeqCst), 1);
        assert!(store.inner.load("p").unwrap().is_empty());
        assert!(logger.state.finished.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_new_record_does_not_cut_the_backoff_short() {
        let store = Arc::new(MemoryAuditLogStore::new());
        let mut opts = AuditLoggerOpts::with_store(store.clone());
        opts.backoff_min = Duration::from_secs(60);
        opts.backoff_max = Duration::from_secs(60);
        let logger = AuditLogger::new(opts);
        logger.set_profile_id("p").unwrap();
        logger
            .enqueue(ClientAuditAction::node_disconnect(), "first")
            .unwrap();
        let (sends, transport) = counting(|_| Err(AuditLogError::NoNoiseClient));
        logger.start(transport).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while store.load("p").unwrap()[0].retries == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the first attempt fails and is recorded");
        tokio::time::sleep(Duration::from_millis(50)).await;

        logger
            .enqueue(ClientAuditAction::node_disconnect(), "second")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(sends.load(Ordering::SeqCst), 1);
        assert_eq!(store.load("p").unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_profile_set_after_start_gets_its_records_sent() {
        let store = Arc::new(MemoryAuditLogStore::new());
        let before = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        before.set_profile_id("p").unwrap();
        before
            .enqueue(ClientAuditAction::node_disconnect(), "from-last-run")
            .unwrap();

        let logger = AuditLogger::new(AuditLoggerOpts::with_store(store.clone()));
        let (_, transport) = counting(|_| Ok(()));
        logger.start(transport).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        logger.set_profile_id("p").unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !store.load("p").unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the record from the last run is sent");
    }
}

//! Taildrop file store — the receiving half of Tailscale's peer-to-peer file transfer.
//!
//! A peer sends a file to this node via the peerAPI route `PUT /v0/put/<name>` (handled in
//! `peerapi`). This module owns the on-disk store those puts land in, faithfully mirroring
//! Go's `taildrop.manager`:
//!
//! - Incoming bytes are written to a per-transfer **partial** file (`<base>.partial`) so an
//!   interrupted transfer never exposes a truncated file under its real name, and can be resumed
//!   from an offset.
//! - On successful completion the partial is **atomically renamed** to the final base name. If the
//!   final name already exists, advance the ` (n)` suffix before any extensions (Go `nextFilename`).
//!   If all ten candidates are occupied, keep the partial and report an I/O error.
//! - File names are strictly validated ([`validate_base_name`](crate::taildrop::validate_base_name)) to defeat path traversal and
//!   reserved-suffix abuse before any path is constructed — this is the security boundary.
//!
//! # Anti-abuse / safety
//!
//! Every name is validated to be a single, local, non-traversing path component before it touches
//! the filesystem; a name containing `/`, `\`, `..`, a NUL, control chars, or the reserved
//! `.partial` / `.deleted` suffixes is rejected with [`TaildropError::InvalidFileName`](crate::taildrop::TaildropError::InvalidFileName). The store
//! root is fixed at construction; all I/O is confined to it by joining only validated base names.

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};

use same_file::Handle;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Block size used to hash partial files for resume (Go `feature/taildrop/resume.go:17`: `64 << 10`).
pub const BLOCK_SIZE: usize = 64 << 10;

/// Hash algorithm name on the wire for resume block checksums (Go `feature/taildrop/resume.go:18`).
pub const HASH_ALGORITHM: &str = "sha256";

/// Maximum length in bytes of a per-peer client ID used in partial filenames.
const MAX_CLIENT_ID_LEN: usize = 64;

/// Maximum concurrent partial-file hash streams allowed per sending peer, preventing one peer from
/// stalling the node or exhausting file descriptors via parallel `GET /v0/put/<name>` requests.
pub const MAX_CONCURRENT_HASHES_PER_PEER: usize = 1;

/// Maximum concurrent partial-file hash streams allowed across all peers combined.
pub const MAX_CONCURRENT_HASHES_TOTAL: usize = 8;

/// Checksum for one block of a partial file (Go `feature/taildrop/resume.go:21-26`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlockChecksum {
    /// Lowercase hex SHA-256 digest of the block.
    pub checksum: String,
    /// Hash algorithm name (`"sha256"`).
    pub algo: String,
    /// Number of bytes covered by this block (`1..=BLOCK_SIZE`).
    pub size: u64,
}

/// Compute lowercase hex SHA-256 of `data`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Validate a per-peer client ID used to scope partial filenames (Go `feature/taildrop/taildrop.go:50-58`).
///
/// An empty client ID is allowed (legacy/unscoped `.partial` suffix). A non-empty ID must be
/// ASCII alphanumeric plus `-` or `_` (matching Tailscale `StableNodeID` values like
/// `"n12345CNTRL"`) and at most 64 bytes so a peer-supplied or unexpected ID can never inject
/// path separators, dots, or traversal segments into a partial filename.
pub(crate) fn validate_client_id(client_id: &str) -> Result<(), TaildropError> {
    if client_id.is_empty() {
        return Ok(());
    }
    if client_id.len() > MAX_CLIENT_ID_LEN
        || !client_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TaildropError::InvalidFileName);
    }
    Ok(())
}

/// Partial filename suffix for `client_id` (Go `clientID.partialSuffix`,
/// `feature/taildrop/taildrop.go:52-57`).
pub(crate) fn partial_suffix_for_client(client_id: &str) -> String {
    if client_id.is_empty() {
        PARTIAL_SUFFIX.to_owned()
    } else {
        format!(".{client_id}{PARTIAL_SUFFIX}")
    }
}

/// RAII permit accounting for one active partial-file hash stream.
struct HashPermit {
    active: Arc<Mutex<HashMap<String, usize>>>,
    client_id: String,
}

impl Drop for HashPermit {
    fn drop(&mut self) {
        let mut map = self.active.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = map.get_mut(&self.client_id) {
            if *count <= 1 {
                map.remove(&self.client_id);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Streaming block hasher over an on-disk partial file (Go `manager.HashPartialFile`,
/// `feature/taildrop/resume.go:71-103`).
pub struct PartialFileHasher {
    file: Option<std::fs::File>,
    buf: Vec<u8>,
    _permit: HashPermit,
}

impl PartialFileHasher {
    /// Return the next [`BlockChecksum`], or `Ok(None)` at EOF.
    pub fn next_block(&mut self) -> Result<Option<BlockChecksum>, TaildropError> {
        let Some(file) = self.file.as_mut() else {
            return Ok(None);
        };
        let mut filled = 0;
        while filled < self.buf.len() {
            match file.read(&mut self.buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        if filled == 0 {
            self.file = None;
            return Ok(None);
        }
        Ok(Some(BlockChecksum {
            checksum: sha256_hex(&self.buf[..filled]),
            algo: HASH_ALGORITHM.to_owned(),
            size: filled as u64,
        }))
    }

    /// Hash up to `max_blocks` consecutive blocks in one blocking call. Returns an empty `Vec`
    /// once EOF has been reached.
    pub fn next_blocks(&mut self, max_blocks: usize) -> Result<Vec<BlockChecksum>, TaildropError> {
        let mut out = Vec::with_capacity(max_blocks.min(16));
        for _ in 0..max_blocks {
            match self.next_block()? {
                Some(cs) => out.push(cs),
                None => break,
            }
        }
        Ok(out)
    }
}

/// How long an abandoned `.partial` is kept before the reaper deletes it (Go
/// `feature/taildrop/delete.go` `deleteDelay = time.Hour`). A resume within the window keeps the
/// partial alive (its mtime advances on every write, and an in-flight transfer is skipped outright),
/// so this is the grace period for a transfer to be resumed before its leftovers are reclaimed.
pub const DELETE_DELAY: Duration = Duration::from_secs(60 * 60);

/// Suffix for in-progress transfers. A completed transfer is renamed off this suffix; a name
/// ending in it is itself never accepted as a base name (Go `partialSuffix`).
const PARTIAL_SUFFIX: &str = ".partial";
/// Suffix Go uses to tombstone files pending deletion on platforms with async close; we reject it
/// as a base name for parity so a sender can't create one (Go `deletedSuffix`).
const DELETED_SUFFIX: &str = ".deleted";
/// Maximum base-name length in bytes (Go `validateBaseName`: 255).
const MAX_BASE_NAME_LEN: usize = 255;

/// Errors from the Taildrop file store.
#[derive(Debug)]
pub enum TaildropError {
    /// The requested file name is invalid (traversal, reserved suffix, empty, too long, bad runes).
    /// Maps to peerAPI `400 Bad Request`.
    InvalidFileName,
    /// A transfer for this exact base name is already in progress. Maps to peerAPI `409 Conflict`.
    FileExists,
    /// Too many concurrent partial-file hash streams are already active for this peer or globally.
    /// Maps to peerAPI `503 Service Unavailable` (senders treat non-200 as "no resume").
    Busy,
    /// Underlying filesystem I/O failure. Maps to peerAPI `500`.
    Io(io::Error),
}

impl core::fmt::Display for TaildropError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TaildropError::InvalidFileName => write!(f, "invalid taildrop file name"),
            TaildropError::FileExists => {
                write!(f, "a transfer for this file is already in progress")
            }
            TaildropError::Busy => write!(f, "too many concurrent taildrop hash requests"),
            TaildropError::Io(e) => write!(f, "taildrop I/O error: {e}"),
        }
    }
}

impl std::error::Error for TaildropError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TaildropError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for TaildropError {
    fn from(e: io::Error) -> Self {
        TaildropError::Io(e)
    }
}

/// A waiting (fully-received) Taildrop file, as reported to the embedder. Mirrors Go
/// `apitype.WaitingFile` (default field-name JSON marshalling: `Name`, `Size`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingFile {
    /// The file's base name.
    pub name: String,
    /// The file's size in bytes.
    pub size: u64,
}

/// Case-insensitive ASCII suffix check (prevents case-folding filesystems such as macOS APFS from
/// treating `report.nB.PARTIAL` as a partial file owned by another peer).
fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Whether `ch` is allowed in a Taildrop base name, mirroring Go `validFilenameRune`
/// (`feature/taildrop/taildrop.go:130-143`).
fn is_valid_filename_char(ch: char) -> bool {
    match ch {
        '/' | '\\' | ':' | '*' | '"' | '<' | '>' | '|' | '\0' => false,
        // Line/paragraph separators and bidi/zero-width format controls rejected by Go's
        // `unicode.IsGraphic`.
        '\u{200B}'..='\u{200F}'
        | '\u{2028}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{FEFF}' => false,
        c if c.is_control() => false,
        // Only ASCII space is permitted among whitespace characters (non-ASCII spaces such as
        // NBSP U+00A0 or ideographic space U+3000 are rejected, matching Go).
        c if c.is_whitespace() && c != ' ' => false,
        _ => true,
    }
}

/// Validate a Taildrop base name, mirroring Go `taildrop.validateBaseName`
/// (`feature/taildrop/taildrop.go:130-185`).
///
/// Returns the name unchanged when it is a safe, single, local path component; otherwise `None`.
/// Rejection rules (any one fails): empty or `> 255` bytes; leading/trailing whitespace (ASCII or
/// Unicode); contains `/`, `\`, `:`, `*`, `"`, `<`, `>`, `|`, NUL, control chars, non-ASCII
/// spaces, or zero-width/bidi format runes; is `.` or `..`; does not normalize to a single path
/// component; or ends in `.partial` / `.deleted` (matched case-insensitively).
pub fn validate_base_name(name: &str) -> Option<&str> {
    if name.is_empty() || name.len() > MAX_BASE_NAME_LEN {
        return None;
    }
    if name.trim() != name {
        return None;
    }
    if name == "." || name == ".." {
        return None;
    }
    if ends_with_ignore_ascii_case(name, PARTIAL_SUFFIX)
        || ends_with_ignore_ascii_case(name, DELETED_SUFFIX)
    {
        return None;
    }
    // Reject any separator, Windows-disallowed rune, NUL, control, or non-graphic character.
    if !name.chars().all(is_valid_filename_char) {
        return None;
    }
    // Defense in depth: a name that does not survive `Path` normalization as a single normal
    // component is rejected (catches `..`, absolute paths, and any platform-specific oddity).
    let p = Path::new(name);
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(c)), None) if c == name => Some(name),
        _ => None,
    }
}

/// Advance a conflict name as in Go v1.106.0 feature/taildrop/taildrop.go:271-292.
fn next_filename(name: &str) -> String {
    // Keep the entire chain of extensions, ignoring a leading dot. Each segment must
    // contain an ASCII letter with at most three ASCII alphanumerics on either side.
    let mut stem = name;
    while let Some((prefix, segment)) = stem.rsplit_once('.') {
        if prefix.is_empty()
            || !segment.bytes().all(|b| b.is_ascii_alphanumeric())
            || !segment
                .bytes()
                .enumerate()
                .any(|(i, b)| b.is_ascii_alphabetic() && i <= 3 && i + 4 >= segment.len())
        {
            break;
        }
        stem = prefix;
    }
    let ext = &name[stem.len()..];

    if let Some((prefix, digits)) = stem.strip_suffix(')').and_then(|s| s.rsplit_once(" ("))
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        // Go's ParseUint saturates on overflow, then the uint64 increment wraps.
        let n = digits.parse::<u64>().unwrap_or(u64::MAX);
        if n > 0 {
            return format!("{prefix} ({}){ext}", n.wrapping_add(1));
        }
    }
    format!("{stem} (1){ext}")
}

/// Stream-hash a regular file at `path` with SHA-256, refusing symlinks atomically via
/// [`open_nofollow`] (Go `fsFileOps.sha256File`, `feature/taildrop/fileops_fs.go:167-182`).
fn sha256_file(path: &Path) -> io::Result<([u8; 32], File)> {
    let mut f = open_nofollow(std::fs::OpenOptions::new().read(true), path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "taildrop path is not a regular file",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((hasher.finalize().into(), f))
}

/// Whether the file at `path` is still `compared`, unchanged since `seen` was read. `compared` is
/// open, so no other file can have its identity.
fn is_still_there(path: &Path, seen: &std::fs::Metadata, compared: File) -> io::Result<bool> {
    let now = std::fs::symlink_metadata(path)?;
    if !now.is_file() || now.len() != seen.len() || now.modified().ok() != seen.modified().ok() {
        return Ok(false);
    }
    let now = open_nofollow(std::fs::OpenOptions::new().read(true), path)?;
    Ok(Handle::from_file(now)? == Handle::from_file(compared)?)
}

/// An upload that has all its bytes and is not published yet.
struct Upload<'a> {
    /// The receive folder as configured, so with its links.
    root: &'a Path,
    /// The partial file, in the folder that `root` was when the upload started.
    partial: &'a Path,
    /// The open partial file. No other file can have its identity while it is open.
    file: Handle,
}

impl Upload<'_> {
    /// Fail if the receive folder or the partial file was replaced since the upload started. Nobody
    /// would look for the file in the old folder, and a new folder can have another partial file with
    /// the same name. The sender must not take the file as delivered then (Go fails for a missing one,
    /// `feature/taildrop/fileops_fs.go:114-124`).
    fn check_not_replaced(&self) -> io::Result<()> {
        let now = open_nofollow(std::fs::OpenOptions::new().read(true), self.partial)?;
        if self.partial.parent() == Some(self.root.canonicalize()?.as_path())
            && Handle::from_file(now)? == self.file
        {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the receive folder was replaced during the upload",
        ))
    }
}

/// Rename the partial file to `base` (or a numbered conflict name up to 10 retries) in its directory,
/// deduplicating against any existing candidate with the same size and SHA-256 digest by removing
/// the partial file instead of creating a numbered copy (Go `fsFileOps.Rename`,
/// `feature/taildrop/fileops_fs.go:109-165`).
///
/// Count even dangling symlinks as occupied, and never follow a symlink when comparing or renaming.
///
/// A comparison can take long, so [`Upload::check_not_replaced`] runs directly before each step that
/// publishes or drops the partial file.
fn finalize_rename_or_dedup(upload: &Upload<'_>, base: &str, want_size: u64) -> io::Result<()> {
    finalize_rename_or_dedup_inner(upload, base, want_size, || {})
}

/// [`finalize_rename_or_dedup`] with a hook that runs after a waiting file was found to be equal,
/// so a test can take that file exactly then.
fn finalize_rename_or_dedup_inner(
    upload: &Upload<'_>,
    base: &str,
    want_size: u64,
    mut after_equal: impl FnMut(),
) -> io::Result<()> {
    // Distinct uploads like "a.txt" and "a (1).txt" can converge on the same candidate.
    // Serialize the existence check and rename across stores, after fsync, like Go
    // feature/taildrop/fileops_fs.go:22,126-143. Release the lock before hashing so slow
    // SHA-256 reads never stall unrelated renames.
    static RENAME_MU: Mutex<()> = Mutex::new(());

    let partial = upload.partial;
    let mut dst_name = base.to_owned();
    let mut partial_hash: Option<[u8; 32]> = None;

    for _ in 0..10 {
        let dst_path = partial.with_file_name(&dst_name);
        let seen = {
            let _rename_guard = RENAME_MU.lock().unwrap_or_else(|p| p.into_inner());
            match std::fs::symlink_metadata(&dst_path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    upload.check_not_replaced()?;
                    std::fs::rename(partial, &dst_path)?;
                    return Ok(());
                }
                Err(e) => return Err(e),
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        None
                    } else {
                        Some(meta)
                    }
                }
            }
        };

        if let Some(seen) = seen
            && seen.len() == want_size
        {
            let sum_partial = match partial_hash {
                Some(h) => h,
                None => {
                    let (h, _) = sha256_file(partial)?;
                    partial_hash = Some(h);
                    h
                }
            };
            match sha256_file(&dst_path) {
                Ok((sum_dst, compared)) if sum_dst == sum_partial => {
                    after_equal();
                    // The compared file can be taken from the inbox while it is read. Drop the new
                    // copy only if that file is still there.
                    let _rename_guard = RENAME_MU.lock().unwrap_or_else(|p| p.into_inner());
                    if is_still_there(&dst_path, &seen, compared).unwrap_or(false) {
                        upload.check_not_replaced()?;
                        std::fs::remove_file(partial)?;
                        return Ok(());
                    }
                    continue;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Destination was drained between stat and hash; retry the loop.
                    continue;
                }
                Err(_) => {
                    // Refused (e.g. swapped to a symlink) or unreadable; treat as occupied.
                }
            }
        }

        dst_name = next_filename(&dst_name);
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "too many retries trying to rename taildrop file",
    ))
}

/// Reject a path that is (or whose final component is) a symlink. This is hardening **beyond**
/// upstream Go, whose taildrop (`feature/taildrop/fileops_fs.go` at v1.106.0) opens with a plain
/// `os.OpenFile(O_CREATE|O_RDWR)` / `os.Open` and refuses symlinks nowhere — it relies on name
/// validation (`joinDir`) alone. `validate_base_name` already blocks a traversing *name*,
/// but not a symlink **component already planted in the store root** by a local attacker, which a
/// plain `open`/`rename`/`remove` would follow. Uses `symlink_metadata` (lstat — does NOT follow
/// the final symlink); a non-existent path is fine (returns `Ok(())`), only an existing symlink is
/// refused.
///
/// This is a check-then-act guard, so it is not atomic with the open/rename/remove that follows.
/// All paths that open a store file — offset-0 puts, resumed `offset > 0` puts, partial-file
/// hashers, and waiting-file reads — additionally open with `O_NOFOLLOW | O_NONBLOCK`
/// ([`open_nofollow`]) and verify on the opened descriptor that it is a regular file (refusing
/// FIFOs, sockets, and device nodes without blocking) and, for partial files
/// ([`open_partial_safe`]), that its hard-link count is 1 before any truncation or write.
/// `refuse_symlink` is retained ahead of them as a portable defense-in-depth check that also
/// covers non-opening ops (`rename`/`remove_file`).
fn refuse_symlink(path: &Path) -> Result<(), TaildropError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(TaildropError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "taildrop path is a symlink; refusing to follow it",
        ))),
        Ok(_) => Ok(()),
        // Not present yet (the common case for a fresh partial / final name) — nothing to refuse.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Open a store file with the given [`OpenOptions`](std::fs::OpenOptions), refusing a
/// final-component symlink **atomically** in the kernel while still allowing a symlink at the
/// receive root itself (matching Go `feature/taildrop/fileops_fs.go` after `os.Root` confinement
/// and symlinked-root support).
///
/// - On Unix: sets `O_NOFOLLOW | O_NONBLOCK` so a final-component symlink fails with `ELOOP` and
///   a planted FIFO never blocks.
/// - On Windows: sets `FILE_FLAG_OPEN_REPARSE_POINT` so `CreateFileW` opens a final-component
///   reparse point directly without following its target, then inspects the opened handle's
///   attributes and rejects any reparse point (`FILE_ATTRIBUTE_REPARSE_POINT`) or non-regular file.
///   Callers never pass `.truncate(true)`, so a planted reparse point cannot be truncated before
///   the handle check runs.
fn open_nofollow(opts: &mut std::fs::OpenOptions, path: &Path) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        opts.open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "taildrop path is a reparse point; refusing to follow it",
            ));
        }
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "taildrop path is not a regular file",
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        opts.open(path)
    }
}

/// Open a partial file with `O_NOFOLLOW | O_NONBLOCK` and verify on the opened descriptor that it
/// is a regular file with link count 1 (preventing planted FIFOs from blocking and planted hard
/// links from having an external target overwritten or hashed).
fn open_partial_safe(opts: &mut std::fs::OpenOptions, path: &Path) -> io::Result<std::fs::File> {
    let f = open_nofollow(opts, path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "taildrop partial path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "taildrop partial path has multiple hard links",
            ));
        }
    }
    Ok(f)
}

/// The partial file's name for an already-validated `(client_id, base)`.
fn partial_name_for(client_id: &str, base: &str) -> String {
    format!("{base}{}", partial_suffix_for_client(client_id))
}

/// A Taildrop file store rooted at a fixed directory. All operations are confined to this root by
/// joining only [`validate_base_name`]-validated names.
#[derive(Debug, Clone)]
pub struct TaildropStore {
    root: PathBuf,
    /// Active partial-file hash streams per `client_id`, enforcing
    /// [`MAX_CONCURRENT_HASHES_PER_PEER`] and [`MAX_CONCURRENT_HASHES_TOTAL`].
    active_hashes: Arc<Mutex<HashMap<String, usize>>>,
    /// Woken (`notify_waiters`) each time `put_file` commits a received file under its final name,
    /// so [`await_waiting_files`](Self::await_waiting_files) can wait without polling. This is Go's
    /// `fileWaiters` set, woken after a completed put (`feature/taildrop/send.go:163`,
    /// `ext.go:257-260`). Clones share the same waiters. A commit with no live waiter leaves
    /// no permit for a later one.
    arrivals: Arc<tokio::sync::Notify>,
}

/// The partial files that a put is writing, in this process (Go `incomingFileKey`,
/// `feature/taildrop/send.go:18-21`). A put holds its entry for the whole receive, so two puts never
/// interleave `set_len`/`seek`/`write_all` in one file. The key is the path, not the client and the
/// name: two stores can share a directory, and `doc.nA` without a client is the same file as `doc`
/// from client `nA`.
static IN_FLIGHT: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Mutex::default);

fn in_flight() -> MutexGuard<'static, HashSet<PathBuf>> {
    IN_FLIGHT.lock().unwrap_or_else(|p| p.into_inner())
}

/// RAII claim on an [`IN_FLIGHT`] partial file, released on drop: also on an early return, an error
/// or a panic in `put_file_for_client`.
struct InFlightGuard(PathBuf);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        in_flight().remove(&self.0);
    }
}

/// Create `path` (and any missing parents) with mode `0700` on Unix (Go
/// `feature/taildrop/fileops_fs.go:35,49`), without changing the permissions of an existing
/// directory.
fn create_dir_all_private(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

impl TaildropStore {
    /// Create a store rooted at `root`, creating the directory (and parents) with mode `0700` on
    /// Unix if needed, without altering an existing directory's permissions.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, TaildropError> {
        let root = root.into();
        create_dir_all_private(&root)?;
        Ok(Self {
            root,
            active_hashes: Arc::new(Mutex::new(HashMap::new())),
            arrivals: Arc::new(tokio::sync::Notify::new()),
        })
    }

    /// Ensure the receive directory exists before writing a partial file, recreating it with mode
    /// `0700` on Unix if it was removed after construction (Go `fsFileOps.root`,
    /// `feature/taildrop/fileops_fs.go:46-58`). Uses `symlink_metadata` so a dangling symlink at
    /// `self.root` never creates its target.
    fn ensure_root(&self) -> Result<(), TaildropError> {
        if std::fs::symlink_metadata(&self.root).is_err() {
            create_dir_all_private(&self.root)?;
        }
        Ok(())
    }

    /// Acquire a concurrency permit for hashing one partial file for `client_id`.
    fn acquire_hash_permit(&self, client_id: &str) -> Result<HashPermit, TaildropError> {
        let mut map = self.active_hashes.lock().unwrap_or_else(|p| p.into_inner());
        let total: usize = map.values().sum();
        let peer_count = map.get(client_id).copied().unwrap_or(0);
        if peer_count >= MAX_CONCURRENT_HASHES_PER_PEER || total >= MAX_CONCURRENT_HASHES_TOTAL {
            return Err(TaildropError::Busy);
        }
        *map.entry(client_id.to_owned()).or_insert(0) += 1;
        Ok(HashPermit {
            active: self.active_hashes.clone(),
            client_id: client_id.to_owned(),
        })
    }

    /// Claim the partial file of `(client_id, base)`, returning an RAII guard that frees it on drop.
    /// The guard has the path of the file with the links in `root` resolved now, so every store on
    /// one directory uses the same [`IN_FLIGHT`] keys, also after the directory was replaced.
    /// Returns [`TaildropError::FileExists`] if another transfer already holds it (Go
    /// `feature/taildrop/send.go:106-123`).
    fn claim_in_flight_for(
        &self,
        client_id: &str,
        base: &str,
    ) -> Result<InFlightGuard, TaildropError> {
        let key = self
            .root
            .canonicalize()?
            .join(partial_name_for(client_id, base));
        if !in_flight().insert(key.clone()) {
            return Err(TaildropError::FileExists);
        }
        Ok(InFlightGuard(key))
    }

    #[cfg(test)]
    fn claim_in_flight(&self, base: &str) -> Result<InFlightGuard, TaildropError> {
        self.claim_in_flight_for("", base)
    }

    /// The partial-file path for an already-validated `(client_id, base)`.
    fn partial_path_for(&self, client_id: &str, base: &str) -> PathBuf {
        self.root.join(partial_name_for(client_id, base))
    }

    /// List partial filenames in the store root belonging to `client_id`, sorted by name (Go
    /// `manager.PartialFiles`, `feature/taildrop/resume.go:50-69`). Symlinks are skipped.
    pub fn partial_files(&self, client_id: &str) -> Result<Vec<String>, TaildropError> {
        validate_client_id(client_id)?;
        let suffix = partial_suffix_for_client(client_id);
        let entries = match std::fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !name.ends_with(&suffix) {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            out.push(name);
        }
        out.sort();
        Ok(out)
    }

    /// Open a streaming [`PartialFileHasher`] for `name`'s partial file owned by `client_id`
    /// (Go `manager.HashPartialFile`, `feature/taildrop/resume.go:71-103`).
    ///
    /// Validates both `client_id` and `name`, enforces per-peer and global hash concurrency caps
    /// ([`TaildropError::Busy`]), refuses symlinks, FIFOs, and hard links (`O_NOFOLLOW |
    /// O_NONBLOCK`, regular file, `nlink == 1`), and returns an empty hasher when no partial file
    /// exists yet.
    pub fn open_partial_hasher(
        &self,
        client_id: &str,
        name: &str,
    ) -> Result<PartialFileHasher, TaildropError> {
        validate_client_id(client_id)?;
        let base = validate_base_name(name).ok_or(TaildropError::InvalidFileName)?;
        let permit = self.acquire_hash_permit(client_id)?;
        let partial = self.partial_path_for(client_id, base);
        refuse_symlink(&partial)?;
        let file = match open_partial_safe(std::fs::OpenOptions::new().read(true), &partial) {
            Ok(f) => Some(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(PartialFileHasher {
            file,
            buf: vec![0u8; BLOCK_SIZE],
            _permit: permit,
        })
    }

    /// Compute all block checksums of `name`'s partial file for `client_id`. Returns an empty
    /// vector when no partial file exists.
    pub fn hash_partial_file(
        &self,
        client_id: &str,
        name: &str,
    ) -> Result<Vec<BlockChecksum>, TaildropError> {
        let mut hasher = self.open_partial_hasher(client_id, name)?;
        let mut out = Vec::new();
        while let Some(cs) = hasher.next_block()? {
            out.push(cs);
        }
        Ok(out)
    }

    /// Reap abandoned `.partial` files: delete every `<base>.partial` in the store root whose last
    /// modification is older than `delete_delay` relative to `now` AND whose base name has no
    /// in-flight transfer. Returns the number deleted. Mirrors Go `feature/taildrop/delete.go`'s
    /// `fileDeleter`, which GCs a partial `deleteDelay` (1h) after it was last touched, sparing one
    /// that an active put is still writing.
    ///
    /// This fork has no per-file timer queue (the store is a passive `Arc`, not an actor); instead a
    /// periodic background sweep — see [`spawn_partial_reaper`] — calls this. The two Go cancellation
    /// signals are both honored: an **active** transfer's base name is in `in_flight` (skipped here,
    /// the analog of Go's "no active put" check), and a **resumed** transfer advances the partial's
    /// mtime on every write (so a partial resumed within the window looks recent and is spared). A
    /// permanently-abandoned partial is neither, so it ages out and is deleted, reclaiming the disk.
    ///
    /// `now` and `delete_delay` are parameters (not read from the clock here) so the reap logic is
    /// deterministically testable. A partial whose mtime is unreadable or in the future is treated as
    /// fresh (kept) — fail-safe toward never deleting a file that might still be live.
    pub fn reap_abandoned_partials(&self, now: SystemTime, delete_delay: Duration) -> usize {
        // With links resolved, so that the paths are those of the claims.
        let listing = self
            .root
            .canonicalize()
            .and_then(|root| Ok((std::fs::read_dir(&root)?, root)));
        let (entries, root) = match listing {
            Ok(found) => found,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return 0,
            Err(e) => {
                tracing::warn!(error = %e, "taildrop reaper: cannot read store dir");
                return 0;
            }
        };
        let mut deleted = 0usize;
        for entry in entries.flatten() {
            // `metadata()` here is lstat-based (does not follow symlinks); a symlink is never a
            // partial we created, so `is_file()` is false for it and it is skipped — consistent with
            // the symlink refusal elsewhere in this store.
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let is_partial = name.strip_suffix(PARTIAL_SUFFIX);
            let is_deleted_marker = name.strip_suffix(DELETED_SUFFIX);
            if is_partial.is_none() && is_deleted_marker.is_none() {
                continue;
            }
            // Hold `IN_FLIGHT` from the check to `remove_file`, so a starting put cannot claim this
            // partial and have it unlinked. An active transfer owns its partial: never reap it (Go
            // "no active put", `feature/taildrop/delete.go:88-96`).
            let _in_flight_guard = if is_partial.is_some() {
                let guard = in_flight();
                if guard.contains(&root.join(&name)) {
                    continue;
                }
                Some(guard)
            } else {
                None
            };
            // Age check: keep anything modified within `delete_delay` of `now`. Read the time here,
            // with the claim excluded: a put may have written and ended since the listing. An
            // unreadable or future mtime is treated as fresh (kept) — fail-safe toward not deleting
            // a live file.
            let age_ok = std::fs::symlink_metadata(entry.path())
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age >= delete_delay);
            if !age_ok {
                continue;
            }
            // For `.deleted` tombstones (Go `feature/taildrop/delete.go:152-163`), remove the
            // target file first (refusing symlinks) before removing the tombstone itself.
            if let Some(target_name) = is_deleted_marker
                && validate_base_name(target_name).is_some()
            {
                let target_path = root.join(target_name);
                if refuse_symlink(&target_path).is_err() {
                    continue;
                }
                match std::fs::remove_file(&target_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        tracing::warn!(error = %e, target = %target_name, "taildrop reaper: target delete failed");
                        continue;
                    }
                }
            }
            match std::fs::remove_file(entry.path()) {
                Ok(()) => {
                    deleted += 1;
                    tracing::info!(file = %name, "taildrop reaper: deleted abandoned file");
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {} // already gone, fine
                Err(e) => {
                    tracing::warn!(error = %e, file = %name, "taildrop reaper: delete failed")
                }
            }
        }
        deleted
    }

    /// Receive a file named `name` from `reader`, writing to `<name>.partial` then atomically
    /// renaming to a non-clobbering final name on success. Mirrors Go `manager.PutFile`.
    ///
    /// `offset` lets a resumed transfer append past already-written bytes (the partial is opened, the
    /// write starts at `offset`, and any bytes already on disk past `offset` are truncated away).
    /// `expected_len` is the declared total length of the completed file (the request's
    /// `Content-Length` plus `offset`); the transfer is finalized only if exactly that many bytes are
    /// present. Returns the total number of bytes in the completed file.
    ///
    /// Fail-closed: an invalid name is rejected before any path is built; an active transfer of the
    /// same name yields [`TaildropError::FileExists`]; an out-of-range resume `offset` (past the
    /// current partial length) is rejected; an I/O error mid-transfer — or a body that ends before
    /// `expected_len` (a short/interrupted stream) — leaves the `.partial` on disk and the final name
    /// is never created. This matches Go `feature/taildrop/send.go`, which errors when the copied
    /// length does not equal the declared length rather than publishing a truncated file.
    ///
    /// A later `offset > 0` put resumes the retained `.partial`, and an `offset == 0` put overwrites
    /// it. One that is never picked up again is deleted by the background reaper after
    /// [`DELETE_DELAY`] (Go's `fileDeleter`; see
    /// [`reap_abandoned_partials`](Self::reap_abandoned_partials) and [`spawn_partial_reaper`]).
    pub async fn put_file<R>(
        &self,
        name: &str,
        reader: R,
        offset: u64,
        expected_len: u64,
    ) -> Result<u64, TaildropError>
    where
        R: AsyncRead + Unpin,
    {
        self.put_file_for_client("", name, reader, offset, expected_len)
            .await
    }

    /// Like [`put_file`](Self::put_file), scoped to `client_id` so each sending peer owns its own
    /// `<name>.<client_id>.partial` file (Go `feature/taildrop/send.go:73,93`, `peerapi.go:125`).
    pub async fn put_file_for_client<R>(
        &self,
        client_id: &str,
        name: &str,
        reader: R,
        offset: u64,
        expected_len: u64,
    ) -> Result<u64, TaildropError>
    where
        R: AsyncRead + Unpin,
    {
        self.put_file_for_client_with_length(client_id, name, reader, offset, Some(expected_len))
            .await
    }

    /// Like [`put_file_for_client`](Self::put_file_for_client), accepting an optional declared
    /// total length (`None` when the sender streams a chunked body of unknown length, mirroring Go
    /// `manager.PutFile` with `length < 0`, `feature/taildrop/send.go:73,142`).
    pub async fn put_file_for_client_with_length<R>(
        &self,
        client_id: &str,
        name: &str,
        mut reader: R,
        offset: u64,
        expected_len: Option<u64>,
    ) -> Result<u64, TaildropError>
    where
        R: AsyncRead + Unpin,
    {
        validate_client_id(client_id)?;
        let base = validate_base_name(name).ok_or(TaildropError::InvalidFileName)?;

        // Recreate the receive directory if it was deleted after store construction (matching Go
        // `feature/taildrop/fileops_fs.go:46-58`), without creating a dangling symlink's target.
        self.ensure_root()?;

        // Claim `(client_id, base)` for the whole transfer before the open, so two concurrent
        // PUTs for the same peer and base name cannot interleave their `set_len`/`seek`/`write_all`
        // and corrupt the shared partial (Go `incomingFiles.LoadOrInit`,
        // `feature/taildrop/send.go:106-123`).
        let claim = self.claim_in_flight_for(client_id, base)?;
        // The whole transfer uses the directory of the claim, also if `root` is replaced.
        let partial = claim.0.clone();

        // Refuse to follow a symlink planted in the store root (fork hardening, no upstream-Go
        // equivalent): the partial must be a regular file we create/own, never a pre-existing
        // symlink to elsewhere.
        refuse_symlink(&partial)?;

        // Open the partial file with `O_NOFOLLOW` so a symlink swapped in after `refuse_symlink`
        // is refused atomically by the kernel.
        //
        // For `offset == 0`: open or create the partial and truncate to 0, matching Go
        // `feature/taildrop/fileops_fs.go:42-70` (`O_CREATE|O_RDWR`) so a sender whose resume check
        // yields offset 0 (for example after a 0-byte failure or a changed file) can overwrite its
        // own abandoned partial rather than failing with 409 for an hour. Active transfers are
        // already serialized by `claim_in_flight_for` above.
        //
        // For `offset > 0`: reopen the existing partial, verify `offset <= current_len`, truncate
        // any stale tail past `offset`, and seek to `offset` (Go `fileops_fs.go:53-69`).
        let mut file = if offset == 0 {
            let f = open_partial_safe(
                std::fs::OpenOptions::new().write(true).create(true),
                &partial,
            )?;
            f.set_len(0)?;
            f
        } else {
            let mut f = open_partial_safe(std::fs::OpenOptions::new().write(true), &partial)?;
            let current = f.metadata()?.len();
            if offset > current {
                return Err(TaildropError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "taildrop resume offset is past the end of the partial file",
                )));
            }
            f.set_len(offset)?;
            f.seek(io::SeekFrom::Start(offset))?;
            f
        };

        // Heap-allocate the 64 KiB copy buffer only for the duration of the copy loop so it is
        // not embedded in the async task future for idle or non-upload PeerAPI connections.
        let mut copied: u64 = 0;
        {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                // Each `write_all` only pushes the chunk into the page cache (microseconds); the
                // genuinely blocking cost is the terminal `flush`/`sync_all`/`rename` below, which
                // we hand to a blocking thread so a flood of concurrent transfers can't starve the
                // tokio worker pool on fsync (see `peerapi::MAX_INFLIGHT`).
                file.write_all(&buf[..n])?;
                copied += n as u64;
            }
        }

        // Length check (Go `send.go:142`: error when `length >= 0 && copyLength != length`). When
        // `expected_len` is `Some`, a body that ended before the declared length — an
        // interrupted/short stream — must NOT be finalized as a complete file; leave the `.partial`
        // on disk so a Range-capable peer can resume it. When `expected_len` is `None` (chunked
        // transfer of unknown length), the framing reader itself errors with `UnexpectedEof` if the
        // stream is cut off before the terminating zero-length chunk, so reaching EOF here means
        // the stream completed cleanly.
        let total = match (offset.checked_add(copied), expected_len) {
            (Some(t), Some(want)) if t == want => t,
            (Some(t), None) => t,
            (_, Some(want)) => {
                return Err(TaildropError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "taildrop body ended early: got {copied} of {want} expected bytes \
                         at offset {offset}; leaving partial for resume"
                    ),
                )));
            }
            (None, None) => {
                return Err(TaildropError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "taildrop file length overflow",
                )));
            }
        };

        // Finalize off the async runtime: `sync_all` (fsync), SHA-256 deduplication, and `rename`
        // are the dominant blocking operations, so run them on a blocking thread. The `File` and
        // both paths are owned by the closure (`Send + 'static`), and `finalize_rename_or_dedup`
        // (which `stat`s and hashes candidates) goes with them. An I/O error before publication
        // leaves the partial available for a later resume.
        let base = base.to_string();
        let root = self.root.clone();
        let arrivals = self.arrivals.clone();
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            file.flush()?;
            file.sync_all()?;
            let upload = Upload {
                root: &root,
                partial: &partial,
                file: Handle::from_file(file)?,
            };
            finalize_rename_or_dedup(&upload, &base, total)?;
            // The blocking task can outlive a cancelled put. Keep the name claimed until rename
            // so a concurrent resume cannot truncate the partial during finalization.
            drop(claim);
            // Broadcast from this task even if the caller has gone away. Release the rename
            // lock first, before calling arbitrary wakers (Go feature/taildrop/fileops_fs.go:111-116,
            // send.go:155-163 and ext.go:257-260). A failed put never reaches this point.
            arrivals.notify_waiters();
            Ok(())
        })
        .await
        .map_err(|join_err| {
            // Surface a panicked or cancelled finalize task as I/O so the caller maps it to a 500.
            TaildropError::Io(io::Error::other(format!(
                "taildrop finalize task failed: {join_err}"
            )))
        })??;

        Ok(total)
    }

    /// List fully-received (non-partial) files, sorted by name (Go `WaitingFiles`).
    pub fn waiting_files(&self) -> Result<Vec<WaitingFile>, TaildropError> {
        let entries = match std::fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        Self::collect_waiting_files(entries)
    }

    fn collect_waiting_files(
        entries: impl IntoIterator<Item = io::Result<std::fs::DirEntry>>,
    ) -> Result<Vec<WaitingFile>, TaildropError> {
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.ends_with(PARTIAL_SUFFIX) || name.ends_with(DELETED_SUFFIX) {
                continue;
            }
            // `entry.metadata()` does NOT follow symlinks (it is `lstat`-based), so a planted
            // symlink has `is_file() == false` here and is skipped — a symlink in the store root is
            // never reported as a waiting file (fork hardening, beyond Go), even one pointing at a real
            // regular file elsewhere.
            // A competing consumer may drain a file between read_dir and metadata. Skip that
            // entry just as Go does (feature/taildrop/retrieve.go:77-88), leaving other errors visible.
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            out.push(WaitingFile {
                name,
                size: meta.len(),
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Wait until at least one fully-received file is waiting, then return the waiting files, sorted
    /// by name (Go `AwaitWaitingFiles`, `feature/taildrop/ext.go:293-328`).
    ///
    /// Returns at once when a file is already waiting. Otherwise it waits for `put_file` to commit
    /// a file, then lists the inbox again; if another consumer took the file first, it keeps
    /// waiting. On return the list is non-empty, or the error from listing the inbox.
    ///
    /// There is no built-in deadline. Go passes a `context.Context`; here the caller bounds the
    /// wait by dropping the future, for example with `tokio::time::timeout` or in a `select!`
    /// against a client disconnect. Dropping it is safe at any point: the waiter deregisters
    /// itself and leaves no state behind.
    ///
    /// Each pass registers for the wakeup *before* it lists the inbox, so a file committed between
    /// the listing and the wait is never missed (the race Go closes at `ext.go:306-317`). Go also
    /// lists once before it registers (`ext.go:299-301`); here every listing already follows a
    /// registration, so that extra pass is not needed.
    ///
    /// The listing is a synchronous `read_dir`, like [`waiting_files`](Self::waiting_files).
    /// Only commits through this store or its clones wake a pending wait. Changes made by other
    /// writers are visible on the next listing.
    pub async fn await_waiting_files(&self) -> Result<Vec<WaitingFile>, TaildropError> {
        self.await_waiting_files_inner(|| {}).await
    }

    /// [`await_waiting_files`](Self::await_waiting_files) with a hook that runs after each empty
    /// listing and before the wait, so a test can commit a file exactly in that gap.
    async fn await_waiting_files_inner(
        &self,
        mut after_empty_check: impl FnMut(),
    ) -> Result<Vec<WaitingFile>, TaildropError> {
        loop {
            // Register first (ext.go:306-310). `enable` puts this waiter on the list now, so a
            // `notify_waiters` that runs after this line and before the `.await` below still
            // completes it. Dropping `notified` (each loop pass, or when the caller drops the
            // future) removes it from the list.
            let notified = self.arrivals.notified();
            let mut notified = std::pin::pin!(notified);
            notified.as_mut().enable();

            // Then check (ext.go:299-301, 312-317, 321-323).
            let files = self.waiting_files()?;
            if !files.is_empty() {
                return Ok(files);
            }
            after_empty_check();

            // Then wait (ext.go:319-326); loop to check again.
            notified.await;
        }
    }

    /// Delete a fully-received file by base name (Go `DeleteFile`). The name is validated first, so a
    /// traversal attempt can never escape the store root, and a symlink at the target is refused
    /// (fork hardening, beyond Go) rather than followed — a planted `root/foo.txt -> /etc/passwd`
    /// must not let a `delete foo.txt` remove the link's target. (`remove_file` unlinks the symlink
    /// itself rather than its referent, so the advisory `refuse_symlink` is sufficient here.)
    pub fn delete_file(&self, name: &str) -> Result<(), TaildropError> {
        let base = validate_base_name(name).ok_or(TaildropError::InvalidFileName)?;
        let path = self.root.join(base);
        refuse_symlink(&path)?;
        std::fs::remove_file(path)?;
        Ok(())
    }

    /// Open a fully-received file by base name for reading, returning the handle and its size (Go
    /// `OpenFile`). The name is validated first, and a symlink at the target is refused — advisorily
    /// by `refuse_symlink` and then atomically by `O_NOFOLLOW` on the open itself (fork hardening
    /// with no upstream-Go equivalent) — so a planted (or race-swapped) symlink cannot redirect the
    /// read to an arbitrary file.
    pub fn open_file(&self, name: &str) -> Result<(std::fs::File, u64), TaildropError> {
        let base = validate_base_name(name).ok_or(TaildropError::InvalidFileName)?;
        let path = self.root.join(base);
        refuse_symlink(&path)?;
        // `O_NOFOLLOW` so a symlink swapped in after the `refuse_symlink` lstat is refused atomically
        // by the kernel rather than followed, never redirecting the read to an arbitrary file.
        let f = open_nofollow(std::fs::OpenOptions::new().read(true), &path)?;
        let size = f.metadata()?.len();
        Ok((f, size))
    }
}

/// Spawn the background reaper that periodically GCs abandoned `.partial` files (Go
/// `feature/taildrop/delete.go`'s `fileDeleter`). It sweeps every [`DELETE_DELAY`], deleting partials
/// older than `DELETE_DELAY` that have no in-flight transfer (see
/// [`TaildropStore::reap_abandoned_partials`]), and exits when `shutdown` flips to `true`.
///
/// Returns a [`JoinHandle`](tokio::task::JoinHandle) the caller should abort on drop so the task
/// never outlives the runtime (the established `reauth_bridge` / `DerpLatencyMeasurer` pattern). An
/// `Arc<TaildropStore>` is held (cheap clone), so the sweep sees live `in_flight` state.
///
/// The first sweep is deferred one full `DELETE_DELAY` (not run at startup): a partial on disk at
/// boot is by definition at least 0s old, and Go likewise only deletes after the delay elapses, so
/// waiting one interval avoids reaping a partial a just-restarted node might still resume.
pub fn spawn_partial_reaper(
    store: Arc<TaildropStore>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(DELETE_DELAY);
        // `interval` fires immediately on the first `tick()`; consume that so the first real sweep is
        // one `DELETE_DELAY` out (no startup reap — a partial must age the full delay first).
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let n = store.reap_abandoned_partials(SystemTime::now(), DELETE_DELAY);
                    if n > 0 {
                        tracing::info!(deleted = n, "taildrop reaper: swept abandoned partials");
                    }
                }
                _ = shutdown.wait_for(|x| *x) => break,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root() -> PathBuf {
        // A per-call atomic counter guarantees uniqueness across tests that run concurrently in the
        // same binary. A timestamp alone is NOT enough: `SystemTime` resolution is coarse on some
        // platforms, so two tests starting in the same tick would collide on one dir and stomp each
        // other's files (the cause of intermittent taildrop-test flakiness under parallel runs).
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut p = std::env::temp_dir();
        p.push(format!("taildrop-test-{}-{n}", std::process::id()));
        p
    }

    #[test]
    fn validate_rejects_traversal_and_reserved() {
        // Valid leaf names.
        assert_eq!(validate_base_name("photo.jpg"), Some("photo.jpg"));
        assert_eq!(
            validate_base_name("a file with spaces.txt"),
            Some("a file with spaces.txt")
        );
        assert_eq!(validate_base_name(".bashrc"), Some(".bashrc"));

        // Traversal / separators.
        assert_eq!(validate_base_name("../etc/passwd"), None);
        assert_eq!(validate_base_name("a/b"), None);
        assert_eq!(validate_base_name("a\\b"), None);
        assert_eq!(validate_base_name("/abs"), None);
        assert_eq!(validate_base_name(".."), None);
        assert_eq!(validate_base_name("."), None);

        // NUL / control.
        assert_eq!(validate_base_name("a\0b"), None);
        assert_eq!(validate_base_name("a\nb"), None);

        // Reserved suffixes.
        assert_eq!(validate_base_name("x.partial"), None);
        assert_eq!(validate_base_name("x.deleted"), None);

        // Edges.
        assert_eq!(validate_base_name(""), None);
        assert_eq!(validate_base_name(" leading"), None);
        assert_eq!(validate_base_name("trailing "), None);
        assert_eq!(validate_base_name(&"a".repeat(256)), None);
        assert_eq!(
            validate_base_name(&"a".repeat(255)).map(|s| s.len()),
            Some(255)
        );
    }

    #[tokio::test]
    async fn put_file_writes_then_atomically_renames() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        let data = b"hello taildrop";
        let n = store
            .put_file("greeting.txt", &data[..], 0, data.len() as u64)
            .await
            .unwrap();
        assert_eq!(n, data.len() as u64);

        // The final file exists; no .partial remains.
        let body = std::fs::read(root.join("greeting.txt")).unwrap();
        assert_eq!(body, data);
        assert!(!root.join("greeting.txt.partial").exists());

        let wf = store.waiting_files().unwrap();
        assert_eq!(wf.len(), 1);
        assert_eq!(wf[0].name, "greeting.txt");
        assert_eq!(wf[0].size, data.len() as u64);

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_resumes_from_offset() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // Pre-write a prefix into the `.partial` directly, simulating bytes already received by an
        // earlier (interrupted) transfer.
        let prefix = b"the first half ";
        let partial = root.join("resume.txt.partial");
        std::fs::write(&partial, prefix).unwrap();

        // Resume at offset == the prefix length: `put_file` opens the existing partial, seeks past
        // the prefix, and appends the rest.
        let rest = b"and the second half";
        let total = store
            .put_file(
                "resume.txt",
                &rest[..],
                prefix.len() as u64,
                (prefix.len() + rest.len()) as u64,
            )
            .await
            .unwrap();

        // The returned count is offset + freshly-copied bytes, and the final file is the prefix and
        // the resumed bytes concatenated (the seek positioned the write correctly).
        assert_eq!(total, (prefix.len() + rest.len()) as u64);
        let body = std::fs::read(root.join("resume.txt")).unwrap();
        let mut expected = prefix.to_vec();
        expected.extend_from_slice(rest);
        assert_eq!(body, expected);
        assert!(!partial.exists());

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_short_body_leaves_partial_not_truncated_final() {
        // F2: a body that ends before the declared length must NOT be finalized as a complete (but
        // truncated) file under the real name. Go errors when copyLength != length; we leave the
        // `.partial` in place for resume.
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // Reader yields 5 bytes but we declare 10 expected (a short/interrupted stream).
        let err = store
            .put_file("short.txt", &b"world"[..], 0, 10)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TaildropError::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof),
            "a short body must error, got {err:?}"
        );
        // The final name was NEVER created; the partial remains with the bytes received so far.
        assert!(!root.join("short.txt").exists(), "no truncated final file");
        let partial = std::fs::read(root.join("short.txt.partial")).unwrap();
        assert_eq!(
            partial, b"world",
            "partial holds the received prefix for resume"
        );
        assert!(store.waiting_files().unwrap().is_empty());

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_resume_offset_past_end_is_rejected() {
        // F3: a resume offset beyond the current partial length must be rejected (Go errors
        // "offset out of range"), not produce a zero-filled sparse hole.
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::write(root.join("sparse.txt.partial"), b"abc").unwrap(); // 3 bytes on disk

        let err = store
            .put_file("sparse.txt", &b"xyz"[..], 99, 102)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TaildropError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput),
            "offset past end must be rejected, got {err:?}"
        );
        // The partial is untouched (still 3 bytes), no final file.
        assert_eq!(
            std::fs::read(root.join("sparse.txt.partial")).unwrap(),
            b"abc"
        );
        assert!(!root.join("sparse.txt").exists());

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_resume_truncates_stale_tail() {
        // F3: resuming at an offset LESS than the current partial length must truncate the bytes
        // past the offset (Go `Truncate(offset)`), so a stale tail from a prior attempt cannot
        // survive past the newly-written end.
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        // A prior attempt left 20 bytes; we resume at offset 5 with a 3-byte tail ⇒ final is 8 bytes.
        std::fs::write(root.join("retry.txt.partial"), b"KEEPme-STALE-TAILxxx").unwrap();

        let total = store
            .put_file("retry.txt", &b"NEW"[..], 5, 8)
            .await
            .unwrap();
        assert_eq!(total, 8);
        let body = std::fs::read(root.join("retry.txt")).unwrap();
        assert_eq!(
            body, b"KEEPmNEW",
            "bytes past offset 5 truncated, then NEW appended"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_conflict_picks_non_clobbering_name() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        store
            .put_file("dup.txt", &b"first"[..], 0, 5)
            .await
            .unwrap();
        store
            .put_file("dup.txt", &b"second"[..], 0, 6)
            .await
            .unwrap();
        store
            .put_file("dup.txt", &b"third"[..], 0, 5)
            .await
            .unwrap();

        // Original plus two non-clobbering renames.
        assert!(root.join("dup.txt").exists());
        assert!(root.join("dup (1).txt").exists());
        assert!(root.join("dup (2).txt").exists());

        let wf = store.waiting_files().unwrap();
        assert_eq!(wf.len(), 3);

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_continues_numbering_before_compound_extension() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::write(root.join("backup (7).tar.gz"), b"one").unwrap();
        std::fs::write(root.join("backup (8).tar.gz"), b"two").unwrap();

        store
            .put_file("backup (7).tar.gz", &b"three"[..], 0, 5)
            .await
            .unwrap();

        assert_eq!(
            std::fs::read(root.join("backup (7).tar.gz")).unwrap(),
            b"one"
        );
        assert_eq!(
            std::fs::read(root.join("backup (8).tar.gz")).unwrap(),
            b"two"
        );
        assert_eq!(
            std::fs::read(root.join("backup (9).tar.gz")).unwrap(),
            b"three"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_overwrites_abandoned_partial_at_offset_zero() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // An abandoned (not in-flight) partial from a prior failed transfer can be overwritten by
        // a fresh offset-0 put, matching Go `fileops_fs.go:42-70` and `resume_test.go`.
        std::fs::write(root.join("retry0.txt.partial"), b"stale-longer-partial").unwrap();

        let n = store
            .put_file("retry0.txt", &b"fresh"[..], 0, 5)
            .await
            .unwrap();
        assert_eq!(n, 5);
        assert_eq!(std::fs::read(root.join("retry0.txt")).unwrap(), b"fresh");
        assert!(!root.join("retry0.txt.partial").exists());

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_rejects_bad_name_before_any_io() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        let err = store
            .put_file("../escape", &b"x"[..], 0, 1)
            .await
            .unwrap_err();
        assert!(matches!(err, TaildropError::InvalidFileName));
        // Nothing was written anywhere.
        assert!(store.waiting_files().unwrap().is_empty());

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn delete_and_open_roundtrip() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        store.put_file("doc.bin", &b"abc"[..], 0, 3).await.unwrap();
        let (_f, size) = store.open_file("doc.bin").unwrap();
        assert_eq!(size, 3);

        store.delete_file("doc.bin").unwrap();
        assert!(store.waiting_files().unwrap().is_empty());

        // Traversal can't reach outside the root.
        assert!(matches!(
            store.delete_file("../../etc/passwd"),
            Err(TaildropError::InvalidFileName)
        ));

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn concurrent_resume_for_same_name_is_serialized() {
        // The in-flight name guard: while one transfer holds a base name, a second PUT for the SAME
        // name (the resume-race the lock closes) is rejected with FileExists rather than interleaving
        // writes into the shared `.partial`. We hold the first transfer open with a reader that never
        // completes until we let it, then fire the second concurrently.
        let root = tmp_root();
        let store = Arc::new(TaildropStore::new(&root).unwrap());

        // A reader that delivers a byte, then blocks until released — keeps transfer #1 in flight
        // (and thus the name claimed) while we attempt transfer #2.
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        struct BlockingReader {
            sent: bool,
            release: Option<tokio::sync::oneshot::Receiver<()>>,
        }
        impl AsyncRead for BlockingReader {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                if !self.sent {
                    buf.put_slice(b"x");
                    self.sent = true;
                    return std::task::Poll::Ready(Ok(()));
                }
                // After the first byte, park until released, then report EOF.
                match self.release.as_mut() {
                    Some(rx) => match std::pin::Pin::new(rx).poll(cx) {
                        std::task::Poll::Ready(_) => {
                            self.release = None;
                            std::task::Poll::Ready(Ok(())) // EOF (no bytes written)
                        }
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    },
                    None => std::task::Poll::Ready(Ok(())),
                }
            }
        }

        let s1 = store.clone();
        let t1 = tokio::spawn(async move {
            let reader = BlockingReader {
                sent: false,
                release: Some(release_rx),
            };
            // expected_len 1: completes once the single byte is read and the reader returns EOF.
            s1.put_file("race.bin", reader, 0, 1).await
        });

        // Wait until transfer #1 has actually claimed the name (its partial exists).
        let partial = root.join("race.bin.partial");
        for _ in 0..200 {
            if partial.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            partial.exists(),
            "transfer #1 should have created the partial"
        );

        // Transfer #2 for the SAME name, while #1 still holds the claim → FileExists, no interleave.
        let err = store
            .put_file("race.bin", &b"yy"[..], 1, 3)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TaildropError::FileExists),
            "a concurrent transfer for an in-flight name must be rejected, got {err:?}"
        );

        // Release #1 so it finalizes cleanly, and confirm the name frees afterward.
        release_tx.send(()).unwrap();
        t1.await.unwrap().unwrap();
        // Now the name is free: a fresh transfer succeeds (the guard was released on drop).
        store.put_file("race.bin", &b"z"[..], 0, 1).await.unwrap();

        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_in_store_root_is_refused_not_followed() {
        use std::os::unix::fs::symlink;

        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // An attacker-planted symlink in the store root, pointing at a sensitive file OUTSIDE it.
        let outside = tmp_root();
        std::fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret");
        std::fs::write(&secret, b"TOP SECRET").unwrap();

        // (a) open_file must refuse a symlink target, never read through it.
        let link = root.join("link.txt");
        symlink(&secret, &link).unwrap();
        let open_err = store.open_file("link.txt").unwrap_err();
        assert!(
            matches!(open_err, TaildropError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput),
            "open_file must refuse a symlink, got {open_err:?}"
        );

        // (b) delete_file must refuse the symlink, leaving BOTH the link and its target intact.
        let del_err = store.delete_file("link.txt").unwrap_err();
        assert!(
            matches!(del_err, TaildropError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput),
            "delete_file must refuse a symlink, got {del_err:?}"
        );
        assert!(
            secret.exists(),
            "the symlink target must NOT have been deleted"
        );
        assert_eq!(std::fs::read(&secret).unwrap(), b"TOP SECRET");

        // (c) waiting_files must not report the symlink as a waiting file.
        assert!(
            store.waiting_files().unwrap().is_empty(),
            "a symlink in the store root must not be listed as a waiting file"
        );

        // (d) put_file onto a symlinked partial must refuse rather than write through the link.
        let link_partial = root.join("evil.bin.partial");
        symlink(&secret, &link_partial).unwrap();
        let put_err = store
            .put_file("evil.bin", &b"data"[..], 0, 4)
            .await
            .unwrap_err();
        assert!(
            matches!(put_err, TaildropError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput),
            "put_file must refuse a symlinked partial, got {put_err:?}"
        );
        assert_eq!(
            std::fs::read(&secret).unwrap(),
            b"TOP SECRET",
            "the symlink target must NOT have been written through"
        );

        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    /// `open_nofollow` must refuse a final-component symlink **atomically in the kernel**, not merely
    /// via the advisory `refuse_symlink` lstat. This is the property that closes the TOCTOU window an
    /// external process could otherwise win by swapping the path for a symlink after the lstat: the
    /// open itself fails (`ELOOP`) on a symlinked final component. The test deliberately bypasses
    /// `refuse_symlink` and points `open_nofollow` straight at a symlink, so it would PASS-by-reading
    /// the target if the flag were dropped — i.e. it is a real regression guard for the `O_NOFOLLOW`
    /// wiring, not just a re-test of the advisory check.
    #[cfg(unix)]
    #[test]
    fn open_nofollow_refuses_a_symlinked_target_atomically() {
        use std::os::unix::fs::symlink;

        let root = tmp_root();
        std::fs::create_dir_all(&root).unwrap();
        let outside = tmp_root();
        std::fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret");
        std::fs::write(&secret, b"TOP SECRET").unwrap();

        let link = root.join("link.bin");
        symlink(&secret, &link).unwrap();

        // Read open through the symlink must fail at the kernel (ELOOP), never returning a handle to
        // the target. `ErrorKind::FilesystemLoop` is the mapped kind on current platforms; assert on
        // the raw `ELOOP` errno too so the guard holds even if the mapping changes.
        let read_err =
            open_nofollow(std::fs::OpenOptions::new().read(true), &link).expect_err("read open");
        assert_eq!(
            read_err.raw_os_error(),
            Some(libc::ELOOP),
            "O_NOFOLLOW read open of a symlink must fail with ELOOP, got {read_err:?}"
        );

        // Write open (the resume path) likewise refuses the symlink atomically.
        let write_err =
            open_nofollow(std::fs::OpenOptions::new().write(true), &link).expect_err("write open");
        assert_eq!(
            write_err.raw_os_error(),
            Some(libc::ELOOP),
            "O_NOFOLLOW write open of a symlink must fail with ELOOP, got {write_err:?}"
        );

        // The target was never opened/written through.
        assert_eq!(std::fs::read(&secret).unwrap(), b"TOP SECRET");

        // A real (non-symlink) file at the same final name opens fine — O_NOFOLLOW only rejects a
        // symlinked final component, so the normal store path is unaffected.
        let regular = root.join("regular.bin");
        std::fs::write(&regular, b"hello").unwrap();
        let mut f = open_nofollow(std::fs::OpenOptions::new().read(true), &regular)
            .expect("O_NOFOLLOW open of a regular file must succeed");
        let mut got = String::new();
        std::io::Read::read_to_string(&mut f, &mut got).unwrap();
        assert_eq!(got, "hello");

        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[cfg(windows)]
    #[test]
    fn open_nofollow_refuses_a_symlinked_target_atomically() {
        use std::os::windows::fs::symlink_file;

        let root = tmp_root();
        std::fs::create_dir_all(&root).unwrap();
        let outside = tmp_root();
        std::fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret");
        std::fs::write(&secret, b"TOP SECRET").unwrap();

        let link = root.join("link.bin");
        if let Err(e) = symlink_file(&secret, &link) {
            // Creating symlinks on Windows requires Developer Mode or SeCreateSymbolicLinkPrivilege.
            // Never pass silently in CI; only skip on unprivileged local developer machines.
            if std::env::var_os("CI").is_none()
                && (e.kind() == io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1314))
            {
                std::fs::remove_dir_all(&root).ok();
                std::fs::remove_dir_all(&outside).ok();
                return;
            }
            panic!("failed to create file symlink: {e}");
        }

        let read_err =
            open_nofollow(std::fs::OpenOptions::new().read(true), &link).expect_err("read open");
        assert_eq!(read_err.kind(), io::ErrorKind::InvalidInput);

        let write_err =
            open_nofollow(std::fs::OpenOptions::new().write(true), &link).expect_err("write open");
        assert_eq!(write_err.kind(), io::ErrorKind::InvalidInput);

        assert_eq!(std::fs::read(&secret).unwrap(), b"TOP SECRET");

        let regular = root.join("regular.bin");
        std::fs::write(&regular, b"hello").unwrap();
        let mut f = open_nofollow(std::fs::OpenOptions::new().read(true), &regular)
            .expect("open_nofollow on a regular file must succeed");
        let mut got = String::new();
        std::io::Read::read_to_string(&mut f, &mut got).unwrap();
        assert_eq!(got, "hello");

        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_receive_root_is_allowed_but_dangling_root_and_inner_links_are_refused() {
        use std::os::unix::fs::symlink;

        let base = tmp_root();
        std::fs::create_dir_all(&base).unwrap();
        let share = base.join("share");
        std::fs::create_dir_all(&share).unwrap();
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret.txt");
        std::fs::write(&secret, b"SECRET").unwrap();

        // A dangling symlink at the receive root must fail without creating its target.
        let dangling_root = base.join("dangling");
        let missing_target = base.join("missing");
        symlink(&missing_target, &dangling_root).unwrap();
        assert!(TaildropStore::new(&dangling_root).is_err());
        assert!(
            !missing_target.exists(),
            "dangling root target must never be created"
        );

        // A symlinked receive root pointing to an existing directory is allowed.
        let root = base.join("taildrop-link");
        symlink(&share, &root).unwrap();
        let store = TaildropStore::new(&root).unwrap();
        store.put_file("ok.txt", &b"hello"[..], 0, 5).await.unwrap();
        assert_eq!(std::fs::read(share.join("ok.txt")).unwrap(), b"hello");

        // Symlinks inside the symlinked root are still refused.
        let inner_link = share.join("escape.txt");
        symlink(&secret, &inner_link).unwrap();
        assert!(store.open_file("escape.txt").is_err());

        std::fs::remove_dir_all(&base).ok();
    }

    /// The receive folder was a link when the store was made, and is a real directory now.
    #[cfg(unix)]
    #[tokio::test]
    async fn one_partial_file_has_one_writer_after_the_root_is_replaced() {
        let base = tmp_root();
        let target = base.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let root = base.join("receive");
        std::os::unix::fs::symlink(&target, &root).unwrap();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::remove_file(&root).unwrap();

        let (mut sender, body) = tokio::io::duplex(64);
        let first = store.put_file("a.txt", body, 0, 6);
        let during = async {
            tokio::io::AsyncWriteExt::write_all(&mut sender, b"abc")
                .await
                .unwrap();
            let partial = root.join("a.txt.partial");
            while std::fs::read(&partial).unwrap_or_default() != b"abc" {
                tokio::task::yield_now().await;
            }

            let second = TaildropStore::new(&root).unwrap();
            assert!(matches!(
                second.put_file("a.txt", &b"x"[..], 0, 1).await,
                Err(TaildropError::FileExists)
            ));
            let later = SystemTime::now() + Duration::from_secs(48 * 3600);
            assert_eq!(second.reap_abandoned_partials(later, DELETE_DELAY), 0);
            tokio::io::AsyncWriteExt::write_all(&mut sender, b"def")
                .await
                .unwrap();
            drop(sender);
        };
        let (first, ()) = tokio::join!(first, during);
        first.unwrap();
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"abcdef");
        assert!(std::fs::read_dir(&target).unwrap().next().is_none());

        std::fs::remove_dir_all(&base).ok();
    }

    /// The file would be in the old folder, where nobody looks for it.
    #[cfg(unix)]
    #[tokio::test]
    async fn upload_fails_when_the_root_is_replaced_meanwhile() {
        let base = tmp_root();
        let target = base.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let root = base.join("receive");
        std::os::unix::fs::symlink(&target, &root).unwrap();
        let store = TaildropStore::new(&root).unwrap();

        let (mut sender, body) = tokio::io::duplex(64);
        let upload = store.put_file("a.txt", body, 0, 6);
        let replace = async {
            tokio::io::AsyncWriteExt::write_all(&mut sender, b"abc")
                .await
                .unwrap();
            while !target.join("a.txt.partial").exists() {
                tokio::task::yield_now().await;
            }
            std::fs::remove_file(&root).unwrap();
            std::fs::create_dir(&root).unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut sender, b"def")
                .await
                .unwrap();
            drop(sender);
        };
        let (upload, ()) = tokio::join!(upload, replace);
        assert!(matches!(upload, Err(TaildropError::Io(_))), "{upload:?}");
        assert!(store.waiting_files().unwrap().is_empty());
        assert!(!target.join("a.txt").exists());

        std::fs::remove_dir_all(&base).ok();
    }

    /// A new folder at the same path has another partial file with the same name. The upload must not
    /// publish that one as its own.
    #[cfg(unix)]
    #[tokio::test]
    async fn upload_fails_when_its_partial_file_is_another_one_now() {
        let base = tmp_root();
        let (root, old) = (base.join("receive"), base.join("old"));
        let store = TaildropStore::new(&root).unwrap();
        let partial = root.join("a.txt.partial");

        let (mut sender, body) = tokio::io::duplex(64);
        let upload = store.put_file("a.txt", body, 0, 6);
        let replace = async {
            tokio::io::AsyncWriteExt::write_all(&mut sender, b"abc")
                .await
                .unwrap();
            while !partial.exists() {
                tokio::task::yield_now().await;
            }
            std::fs::rename(&root, &old).unwrap();
            std::fs::create_dir(&root).unwrap();
            std::fs::write(&partial, b"other!").unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut sender, b"def")
                .await
                .unwrap();
            drop(sender);
        };
        let (upload, ()) = tokio::join!(upload, replace);
        assert!(matches!(upload, Err(TaildropError::Io(_))), "{upload:?}");
        assert!(store.waiting_files().unwrap().is_empty());
        assert_eq!(std::fs::read(&partial).unwrap(), b"other!");
        assert_eq!(std::fs::read(old.join("a.txt.partial")).unwrap(), b"abcdef");

        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn put_file_converging_names_keep_both_uploads() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"old").unwrap();

        let (first, second) = tokio::join!(
            store.put_file("a.txt", &b"one"[..], 0, 3),
            store.put_file("a (1).txt", &b"two"[..], 0, 3),
        );
        first.unwrap();
        second.unwrap();

        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"old");
        let mut bodies = [
            std::fs::read(root.join("a (1).txt")).unwrap(),
            std::fs::read(root.join("a (2).txt")).unwrap(),
        ];
        bodies.sort();
        assert_eq!(bodies, [b"one", b"two"]);
        std::fs::remove_dir_all(&root).ok();
    }

    // Go v1.106.0 feature/taildrop/taildrop_test.go:11-39, plus suffix boundaries.
    #[test]
    fn next_filename_preserves_extensions_and_advances_existing_numbers() {
        for (name, want) in [
            ("foo", "foo (1)"),
            ("foo(1)", "foo(1) (1)"),
            ("foo.tar.gz", "foo (1).tar.gz"),
            ("foo (1).tar.gz", "foo (2).tar.gz"),
            (".bashrc", ".bashrc (1)"),
            (".env.local", ".env (1).local"),
            ("fizz buzz.torrent", "fizz buzz (1).torrent"),
            ("rawr 2023.12.15.txt", "rawr 2023.12.15 (1).txt"),
            ("IMG_7934.JPEG", "IMG_7934 (1).JPEG"),
            ("my song.mp3", "my song (1).mp3"),
            ("archive.7z", "archive (1).7z"),
            ("文法.pdf", "文法 (1).pdf"),
            ("file.123a456", "file (1).123a456"),
            ("file.a1234", "file.a1234 (1)"),
            ("file.1234a", "file.1234a (1)"),
            ("file (0).txt", "file (0) (1).txt"),
            ("file (009).txt", "file (10).txt"),
            ("file (18446744073709551616)", "file (0)"),
        ] {
            assert_eq!(next_filename(name), want, "{name}");
        }
    }

    #[tokio::test]
    async fn put_file_leaves_partial_when_all_ten_names_are_taken() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::write(root.join("full.txt"), b"old").unwrap();
        for n in 1..10 {
            std::fs::write(root.join(format!("full ({n}).txt")), b"old").unwrap();
        }

        let mut notified = std::pin::pin!(store.arrivals.notified());
        notified.as_mut().enable();
        let err = store
            .put_file("full.txt", &b"new"[..], 0, 3)
            .await
            .unwrap_err();
        assert!(matches!(err, TaildropError::Io(e) if e.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(
            std::fs::read(root.join("full.txt.partial")).unwrap(),
            b"new"
        );
        assert_eq!(store.waiting_files().unwrap().len(), 10);
        assert!(
            poll_once(notified).is_pending(),
            "failed rename must not wake"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// The reaper deletes a `.partial` older than `delete_delay` and keeps a fresh one. Aging is
    /// driven by the passed-in `now` (the partial's real mtime is ~now): `now + 2h` with a 1h delay
    /// makes an existing partial look 2h old (reaped); `now` with a 1h delay keeps it (~0s old).
    #[test]
    fn reaper_deletes_aged_partial_keeps_fresh_and_final() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        std::fs::write(root.join("abandoned.bin.partial"), b"half").unwrap();
        std::fs::write(root.join("done.bin"), b"complete").unwrap(); // a finished file, not a partial

        let now = SystemTime::now();
        let delay = Duration::from_secs(3600);

        // Fresh: nothing is older than the delay yet.
        assert_eq!(
            store.reap_abandoned_partials(now, delay),
            0,
            "nothing aged out"
        );
        assert!(root.join("abandoned.bin.partial").exists());

        // Aged: 2h in the future vs a 1h delay → the partial is reaped, the final file is untouched.
        let reaped = store.reap_abandoned_partials(now + Duration::from_secs(2 * 3600), delay);
        assert_eq!(reaped, 1, "the aged partial is reaped");
        assert!(
            !root.join("abandoned.bin.partial").exists(),
            "aged partial deleted"
        );
        assert!(
            root.join("done.bin").exists(),
            "a completed (non-partial) file must never be reaped"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    /// An in-flight transfer's partial is NEVER reaped, even when aged (Go's "no active put" check):
    /// while a base name is claimed, the reaper skips its partial regardless of mtime.
    /// The claim follows the file on disk, not the store or the way its name is made.
    #[test]
    fn one_partial_file_has_one_writer() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        let second = TaildropStore::new(root.join("sub/..")).unwrap();

        let claim = store.claim_in_flight_for("nA", "doc").unwrap();
        for (other, client, name) in [(&second, "nA", "doc"), (&store, "", "doc.nA")] {
            assert!(matches!(
                other.claim_in_flight_for(client, name),
                Err(TaildropError::FileExists)
            ));
        }
        assert!(second.claim_in_flight_for("nB", "doc").is_ok());

        std::fs::write(root.join("doc.nA.partial"), b"in progress").unwrap();
        let later = SystemTime::now() + Duration::from_secs(48 * 3600);
        assert_eq!(second.reap_abandoned_partials(later, DELETE_DELAY), 0);
        drop(claim);
        assert_eq!(second.reap_abandoned_partials(later, DELETE_DELAY), 1);

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn reaper_spares_in_flight_partial() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // Pre-write an (old) partial and claim its base name as in-flight.
        std::fs::write(root.join("live.bin.partial"), b"in progress").unwrap();
        let _claim = store.claim_in_flight("live.bin").expect("claim");

        // Even with a far-future `now` (well past the delay), the in-flight partial is spared.
        let reaped = store.reap_abandoned_partials(
            SystemTime::now() + Duration::from_secs(48 * 3600),
            Duration::from_secs(3600),
        );
        assert_eq!(reaped, 0, "an in-flight partial must not be reaped");
        assert!(
            root.join("live.bin.partial").exists(),
            "the in-flight partial survives the sweep"
        );

        // Once the claim drops, the same aged partial IS reaped.
        drop(_claim);
        let reaped = store.reap_abandoned_partials(
            SystemTime::now() + Duration::from_secs(48 * 3600),
            Duration::from_secs(3600),
        );
        assert_eq!(
            reaped, 1,
            "after the claim drops, the aged partial is reaped"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    /// The background reaper task: (1) does NOT reap at startup, and (2) terminates when shutdown
    /// flips true. With the real DELETE_DELAY (1h) interval, the first real sweep is an hour out, so
    /// within this millisecond-scale test no sweep ever fires — which is exactly what proves both
    /// "the startup tick is skipped" (an aged partial present at start survives) and "the task is
    /// parked on the interval, woken only by shutdown". (`test-util`/paused-time is intentionally not
    /// pulled into this crate's deps, so this uses real time and the fact that 1h >> the test.)
    #[tokio::test]
    async fn reaper_task_skips_startup_then_terminates_on_shutdown() {
        let root = tmp_root();
        let store = Arc::new(TaildropStore::new(&root).unwrap());
        // A partial present at boot — it must survive (no startup reap fires within the test window).
        std::fs::write(root.join("boot.bin.partial"), b"x").unwrap();

        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = spawn_partial_reaper(store.clone(), rx);

        // Give the task a moment to reach its select!; the first real sweep is DELETE_DELAY (1h) out,
        // so nothing is reaped here.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            root.join("boot.bin.partial").exists(),
            "no reap before the first real sweep (startup tick is skipped; first sweep is 1h out)"
        );

        // Flip shutdown: the task must terminate via its select! shutdown arm, not hang on the 1h
        // interval. If the shutdown arm were broken this `timeout` would elapse (the next tick is ~1h
        // away), so the timeout firing IS the regression signal.
        tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("reaper must terminate on shutdown (not wait for the 1h interval)")
            .expect("reaper task must not panic");

        std::fs::remove_dir_all(&root).ok();
    }

    /// A reaper spawned when shutdown is ALREADY true terminates on its first loop iteration
    /// (`watch::Receiver::wait_for` returns immediately when the predicate already holds), rather
    /// than waiting a full DELETE_DELAY (1h) for the first tick.
    #[tokio::test]
    async fn reaper_task_terminates_when_shutdown_already_set() {
        let root = tmp_root();
        let store = Arc::new(TaildropStore::new(&root).unwrap());
        let (_tx, rx) = tokio::sync::watch::channel(true); // already shut down
        let handle = spawn_partial_reaper(store, rx);
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("a reaper spawned post-shutdown must exit promptly, not wait the 1h interval")
            .expect("reaper task must not panic");
        std::fs::remove_dir_all(&root).ok();
    }

    // --- Waiting for files (Go v1.106.0 feature/taildrop/ext.go:293-328 `AwaitWaitingFiles`) ---
    //
    // Most tests poll by hand to fix the order of registration, commit and recheck.

    /// Poll a pinned future exactly once.
    fn poll_once<F: Future>(fut: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        fut.poll(&mut cx)
    }

    fn names(files: &[WaitingFile]) -> Vec<&str> {
        files.iter().map(|f| f.name.as_str()).collect()
    }

    /// ext.go:299-301: a file already waiting is returned at once, without waiting.
    #[tokio::test]
    async fn await_returns_a_file_already_waiting_at_once() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::write(root.join("ready.txt"), b"abc").unwrap();

        let fut = std::pin::pin!(store.await_waiting_files());
        match poll_once(fut) {
            std::task::Poll::Ready(Ok(files)) => {
                assert_eq!(
                    files,
                    vec![WaitingFile {
                        name: "ready.txt".into(),
                        size: 3
                    }]
                );
            }
            other => panic!("a waiting file must be returned on the first poll, got {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
    }

    /// Capture the file at wake time. Manually polling again alone would miss a broken waker
    /// or a broadcast that runs before the rename.
    struct ArrivalProbe {
        path: PathBuf,
        observed: Mutex<Vec<u8>>,
    }

    impl std::task::Wake for ArrivalProbe {
        fn wake(self: Arc<Self>) {
            *self.observed.lock().unwrap() = std::fs::read(&self.path).unwrap();
        }
    }

    /// One commit wakes all live waiters (Go ext.go:257-260), including on a store clone.
    #[tokio::test]
    async fn await_wakes_every_live_waiter_after_rename() {
        use std::task::{Context, Waker};

        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        let clone = store.clone();
        let probe = || {
            Arc::new(ArrivalProbe {
                path: root.join("a.txt"),
                observed: Mutex::default(),
            })
        };
        let (first, second, cancelled) = (probe(), probe(), probe());
        let mut a = std::pin::pin!(store.await_waiting_files());
        let mut b = std::pin::pin!(clone.await_waiting_files());
        for (wait, observer) in [(a.as_mut(), &first), (b.as_mut(), &second)] {
            let waker = Waker::from(observer.clone());
            assert!(wait.poll(&mut Context::from_waker(&waker)).is_pending());
        }
        {
            let waker = Waker::from(cancelled.clone());
            let wait = std::pin::pin!(store.await_waiting_files());
            assert!(wait.poll(&mut Context::from_waker(&waker)).is_pending());
        }

        store.put_file("a.txt", &b"hi"[..], 0, 2).await.unwrap();
        assert!(cancelled.observed.lock().unwrap().is_empty());
        for observer in [first, second] {
            assert_eq!(*observer.observed.lock().unwrap(), b"hi");
        }
        // The late waiter missed the broadcast. Its first listing must see the commit.
        let late = std::pin::pin!(store.await_waiting_files());
        for wait in [a.as_mut(), b.as_mut(), late] {
            match poll_once(wait) {
                std::task::Poll::Ready(Ok(files)) => {
                    assert_eq!(names(&files), ["a.txt"]);
                    assert_eq!(files[0].size, 2);
                }
                other => panic!("each waiter must see the commit, got {other:?}"),
            }
        }
        std::fs::remove_dir_all(&root).ok();
    }

    /// Queue finalization behind a blocked worker, then drop the put future. The detached
    /// finalizer must retain its claim and wake the waiter once it publishes the file.
    #[test]
    fn await_survives_cancellation_of_a_queued_put() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = tmp_root();
            let store = TaildropStore::new(&root).unwrap();
            let mut wait = std::pin::pin!(store.await_waiting_files());
            assert!(poll_once(wait.as_mut()).is_pending());

            let (release, blocked) = std::sync::mpsc::channel::<()>();
            let (started, ready) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                blocked.recv()
            });
            ready.await.unwrap();
            {
                let put = std::pin::pin!(store.put_file("a.txt", &b"hi"[..], 0, 2));
                assert!(poll_once(put).is_pending());
            }
            assert!(matches!(
                store.claim_in_flight("a.txt"),
                Err(TaildropError::FileExists)
            ));
            assert!(poll_once(wait.as_mut()).is_pending());
            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            let files = tokio::time::timeout(Duration::from_secs(30), wait)
                .await
                .expect("detached commit must wake the waiter")
                .unwrap();
            assert_eq!(names(&files), ["a.txt"]);
            assert!(store.claim_in_flight("a.txt").is_ok());
            std::fs::remove_dir_all(&root).ok();
        });
    }

    /// Unix DirEntry::metadata performs a separate lookup. Reproduce a concurrent drain
    /// between enumeration and that lookup without a scheduling race.
    #[cfg(unix)]
    #[test]
    fn waiting_files_skips_a_file_drained_during_listing() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::write(root.join("gone"), b"1").unwrap();
        std::fs::write(root.join("kept"), b"2").unwrap();
        let entries: Vec<_> = std::fs::read_dir(&root).unwrap().collect();
        store.delete_file("gone").unwrap();
        let files = TaildropStore::collect_waiting_files(entries).unwrap();
        assert_eq!(names(&files), ["kept"]);
        std::fs::remove_dir_all(&root).ok();
    }

    /// Make the spawned waiter confirm registration before the put. The timeout only guards
    /// against a broken wait hanging the test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn await_in_a_spawned_task_wakes_on_commit() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        let (registered, ready) = tokio::sync::oneshot::channel();
        let waiter = {
            let store = store.clone();
            tokio::spawn(async move {
                let mut registered = Some(registered);
                store
                    .await_waiting_files_inner(|| {
                        if let Some(tx) = registered.take() {
                            tx.send(()).unwrap();
                        }
                    })
                    .await
            })
        };
        let files = tokio::time::timeout(Duration::from_secs(30), async {
            ready.await.unwrap();
            store.put_file("b.bin", &b"xyz"[..], 0, 3).await.unwrap();
            waiter.await.unwrap().unwrap()
        })
        .await
        .expect("waiter must wake on commit");
        assert_eq!(names(&files), ["b.bin"]);
        std::fs::remove_dir_all(&root).ok();
    }

    /// A short transfer leaves only `<name>.partial`. It must neither notify existing waiters nor
    /// appear in a fresh listing (Go feature/taildrop/retrieve.go:77-80).
    #[tokio::test]
    async fn await_ignores_a_partial_file() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        let mut fut = std::pin::pin!(store.await_waiting_files());
        assert!(poll_once(fut.as_mut()).is_pending());

        // Also watch the notification itself: a short transfer must not fire it at all.
        let notified = store.arrivals.notified();
        let mut notified = std::pin::pin!(notified);
        notified.as_mut().enable();

        let err = store
            .put_file("big.iso", &b"only"[..], 0, 100)
            .await
            .unwrap_err();
        assert!(matches!(err, TaildropError::Io(_)), "{err:?}");
        assert!(root.join("big.iso.partial").exists());
        assert!(poll_once(std::pin::pin!(store.await_waiting_files())).is_pending());

        assert!(
            poll_once(notified.as_mut()).is_pending(),
            "a partial file must not notify"
        );
        assert!(
            poll_once(fut.as_mut()).is_pending(),
            "a partial file must not end the wait"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// The lost-wakeup race that ext.go:306-317 closes by registering before it rechecks: a file
    /// committed after the inbox check but before the wait sleeps must still end the wait. The
    /// hook runs exactly in that gap and commits a file the way `put_file` does (final name on
    /// disk, then notify).
    #[tokio::test]
    async fn await_sees_a_commit_between_the_check_and_the_wait() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        let mut hook_runs = 0;
        let fut = store.await_waiting_files_inner(|| {
            hook_runs += 1;
            if hook_runs == 1 {
                std::fs::write(root.join("late.txt"), b"z").unwrap();
                store.arrivals.notify_waiters();
            }
        });
        let fut = std::pin::pin!(fut);
        match poll_once(fut) {
            std::task::Poll::Ready(Ok(files)) => assert_eq!(names(&files), ["late.txt"]),
            other => panic!("a commit in the check-to-wait gap was lost: {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
    }

    /// ext.go:319-323: after a wake the inbox is checked again, and an empty inbox means wait
    /// again. Covers a wake with nothing new and a file another consumer took first.
    #[tokio::test]
    async fn await_keeps_waiting_after_a_wake_that_finds_nothing() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        let mut fut = std::pin::pin!(store.await_waiting_files());
        assert!(poll_once(fut.as_mut()).is_pending());

        // A wake with an empty inbox.
        store.arrivals.notify_waiters();
        assert!(
            poll_once(fut.as_mut()).is_pending(),
            "an empty inbox after a wake must not return"
        );

        // A file arrives, but another consumer deletes it before this waiter runs.
        store.put_file("gone.txt", &b"1"[..], 0, 1).await.unwrap();
        store.delete_file("gone.txt").unwrap();
        assert!(
            poll_once(fut.as_mut()).is_pending(),
            "a file taken by another consumer must not end the wait"
        );

        // The waiter is still registered and wakes for the next file.
        store.put_file("kept.txt", &b"2"[..], 0, 1).await.unwrap();
        match poll_once(fut.as_mut()) {
            std::task::Poll::Ready(Ok(files)) => assert_eq!(names(&files), ["kept.txt"]),
            other => panic!("the waiter must still wake after looping, got {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
    }

    /// Dropping a waiting future (a client that went away) leaves nothing behind: no stored
    /// wakeup that would end a later wait early, and a later waiter still wakes normally.
    #[tokio::test]
    async fn dropping_a_wait_leaves_no_stale_state() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        {
            let mut fut = std::pin::pin!(store.await_waiting_files());
            assert!(poll_once(fut.as_mut()).is_pending());
        } // dropped while waiting

        // A commit with no live waiter must not leave a stored wakeup behind.
        store.put_file("x.txt", &b"x"[..], 0, 1).await.unwrap();
        store.delete_file("x.txt").unwrap();

        let notified = store.arrivals.notified();
        let mut notified = std::pin::pin!(notified);
        assert!(
            poll_once(notified.as_mut()).is_pending(),
            "no wakeup may be stored for a later waiter"
        );

        let mut fut = std::pin::pin!(store.await_waiting_files());
        assert!(poll_once(fut.as_mut()).is_pending());
        store.put_file("y.txt", &b"y"[..], 0, 1).await.unwrap();
        match poll_once(fut.as_mut()) {
            std::task::Poll::Ready(Ok(files)) => assert_eq!(names(&files), ["y.txt"]),
            other => panic!("a later waiter must still wake, got {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
    }

    /// The daemon wraps the wait in a deadline, as Go wraps it in `context.WithDeadline`
    /// (localapi.go:428-433). With the clock paused, the deadline fires without real waiting and
    /// the store keeps working afterwards.
    #[tokio::test(start_paused = true)]
    async fn await_under_a_timeout_returns_cleanly() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        let res =
            tokio::time::timeout(Duration::from_secs(3600), store.await_waiting_files()).await;
        assert!(res.is_err(), "an empty inbox must hit the deadline");

        store.put_file("after.txt", &b"ok"[..], 0, 2).await.unwrap();
        let files = tokio::time::timeout(Duration::from_secs(3600), store.await_waiting_files())
            .await
            .expect("a waiting file must return before the deadline")
            .unwrap();
        assert_eq!(names(&files), ["after.txt"]);
        std::fs::remove_dir_all(&root).ok();
    }

    /// ext.go:299-301, 312-317: an error listing the inbox ends the wait with that error.
    #[tokio::test]
    async fn await_returns_a_listing_error() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::write(&root, b"not a directory").unwrap();

        let fut = std::pin::pin!(store.await_waiting_files());
        match poll_once(fut) {
            std::task::Poll::Ready(Err(TaildropError::Io(_))) => {}
            other => panic!("a listing error must end the wait, got {other:?}"),
        }
        std::fs::remove_file(&root).ok();
    }

    #[test]
    fn hash_partial_file_streams_64k_sha256_blocks_and_isolates_clients() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // Missing partial returns empty list of checksums (Go `resume.go:84-86`).
        assert!(
            store
                .hash_partial_file("nPeerA", "doc.bin")
                .unwrap()
                .is_empty()
        );

        // Write 1.5 blocks (96 KiB) for Peer A.
        let mut data = vec![0u8; BLOCK_SIZE + 32_768];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        std::fs::write(root.join("doc.bin.nPeerA.partial"), &data).unwrap();

        let blocks = store.hash_partial_file("nPeerA", "doc.bin").unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].algo, HASH_ALGORITHM);
        assert_eq!(blocks[0].size, BLOCK_SIZE as u64);
        assert_eq!(blocks[0].checksum, sha256_hex(&data[..BLOCK_SIZE]));
        assert_eq!(blocks[1].algo, HASH_ALGORITHM);
        assert_eq!(blocks[1].size, 32_768);
        assert_eq!(blocks[1].checksum, sha256_hex(&data[BLOCK_SIZE..]));

        // Peer B cannot see or hash Peer A's partial file.
        assert!(
            store
                .hash_partial_file("nPeerB", "doc.bin")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.partial_files("nPeerA").unwrap(),
            vec!["doc.bin.nPeerA.partial"]
        );
        assert!(store.partial_files("nPeerB").unwrap().is_empty());

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn hash_partial_file_rejects_hostile_names_and_client_ids() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        for bad_name in [
            "../escape",
            "a/b",
            "a\\b",
            ".",
            "..",
            "foo.partial",
            "foo.deleted",
            "bad\0name",
            " leading",
        ] {
            assert!(
                matches!(
                    store.hash_partial_file("nPeerA", bad_name),
                    Err(TaildropError::InvalidFileName)
                ),
                "expected InvalidFileName for {bad_name:?}"
            );
        }

        for bad_client in ["../evil", "a/b", "peer.dot", "a b", "peer\0id"] {
            assert!(
                matches!(
                    store.hash_partial_file(bad_client, "ok.txt"),
                    Err(TaildropError::InvalidFileName)
                ),
                "expected InvalidFileName for client_id {bad_client:?}"
            );
            assert!(
                matches!(
                    store.partial_files(bad_client),
                    Err(TaildropError::InvalidFileName)
                ),
                "expected InvalidFileName in partial_files for client_id {bad_client:?}"
            );
        }

        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn hash_partial_file_refuses_symlink() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();
        let outside = tmp_root();
        std::fs::write(&outside, b"secret-outside").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link.txt.nPeerA.partial")).unwrap();

        assert!(matches!(
            store.hash_partial_file("nPeerA", "link.txt"),
            Err(TaildropError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(store.partial_files("nPeerA").unwrap().is_empty());

        std::fs::remove_file(&outside).ok();
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn reap_handles_client_scoped_partials_and_deleted_tombstones() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        let partial = root.join("video.mp4.nPeerA.partial");
        std::fs::write(&partial, b"part").unwrap();

        // Active transfer for (nPeerA, video.mp4) must be spared even if aged.
        let claim = store.claim_in_flight_for("nPeerA", "video.mp4").unwrap();
        let future = SystemTime::now() + Duration::from_secs(7200);
        assert_eq!(store.reap_abandoned_partials(future, DELETE_DELAY), 0);
        assert!(partial.exists());

        // Once the transfer ends, the aged client-scoped partial is reaped.
        drop(claim);
        assert_eq!(store.reap_abandoned_partials(future, DELETE_DELAY), 1);
        assert!(!partial.exists());

        // Aged `.deleted` tombstone removes both the target and the tombstone (Go `delete.go:152-163`).
        let target = root.join("old.txt");
        let tombstone = root.join("old.txt.deleted");
        std::fs::write(&target, b"gone").unwrap();
        std::fs::write(&tombstone, b"").unwrap();
        assert_eq!(store.reap_abandoned_partials(future, DELETE_DELAY), 1);
        assert!(!target.exists());
        assert!(!tombstone.exists());

        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn put_and_hash_refuse_hardlink_and_fifo() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // Hardlink to a test-created temp file must never be truncated or overwritten.
        let victim = tmp_root();
        std::fs::write(&victim, b"victim-content").unwrap();
        std::fs::hard_link(&victim, root.join("hl.bin.nA.partial")).unwrap();
        let res = store
            .put_file_for_client("nA", "hl.bin", &b"EVIL"[..], 0, 4)
            .await;
        assert!(
            matches!(res, Err(TaildropError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidInput),
            "hardlink must be refused, got {res:?}"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim-content");
        assert!(matches!(
            store.open_partial_hasher("nA", "hl.bin"),
            Err(TaildropError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        std::fs::remove_file(&victim).ok();

        // FIFO at partial path must fail immediately without blocking on both hash and put.
        let fifo = root.join("fifo.bin.nA.partial");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(store.open_partial_hasher("nA", "fifo.bin").is_err());
        assert!(
            store
                .put_file_for_client("nA", "fifo.bin", &b"x"[..], 0, 1)
                .await
                .is_err()
        );

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validate_rejects_case_folded_suffixes_and_go_disallowed_runes() {
        for bad in [
            "report.nB.PARTIAL",
            "foo.Partial",
            "foo.DELETED",
            "a:b",
            "a*b",
            "a\"b",
            "a<b",
            "a>b",
            "a|b",
            "a\u{202e}b",
            "a\u{200b}b",
            "a\u{2028}b",
            "a\u{00a0}",
            "\u{3000}a",
        ] {
            assert_eq!(
                validate_base_name(bad),
                None,
                "expected validate_base_name to reject {bad:?}"
            );
        }
    }

    #[test]
    fn hash_concurrency_caps_enforce_per_peer_and_total_limits() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        let h1 = store.open_partial_hasher("peerA", "a.bin").unwrap();
        // Second concurrent hash for the same peer is refused with Busy.
        assert!(matches!(
            store.open_partial_hasher("peerA", "b.bin"),
            Err(TaildropError::Busy)
        ));
        // Dropping the first releases the permit.
        drop(h1);
        let _h2 = store.open_partial_hasher("peerA", "b.bin").unwrap();

        // Fill up the global cap across distinct peers.
        let mut guards = Vec::new();
        for i in 1..MAX_CONCURRENT_HASHES_TOTAL {
            guards.push(
                store
                    .open_partial_hasher(&format!("peer{i}"), "x.bin")
                    .unwrap(),
            );
        }
        assert!(matches!(
            store.open_partial_hasher("peerOverflow", "x.bin"),
            Err(TaildropError::Busy)
        ));
        drop(guards);
        drop(store.open_partial_hasher("peerOverflow", "x.bin").unwrap());

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_file_deduplicates_identical_file_and_keeps_same_size_different_bytes() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // Receiving the same bytes under the same name twice leaves one waiting file and no partial.
        store
            .put_file("report.txt", &b"same content"[..], 0, 12)
            .await
            .unwrap();
        store
            .put_file("report.txt", &b"same content"[..], 0, 12)
            .await
            .unwrap();
        let names: Vec<String> = store
            .waiting_files()
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(names, vec!["report.txt"]);
        assert!(!root.join("report.txt.partial").exists());

        // Different bytes of equal size create a numbered copy.
        store
            .put_file("report.txt", &b"diff content"[..], 0, 12)
            .await
            .unwrap();
        let names: Vec<String> = store
            .waiting_files()
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(names, vec!["report (1).txt", "report.txt"]);

        // Re-sending the second copy deduplicates against `report (1).txt`.
        store
            .put_file("report.txt", &b"diff content"[..], 0, 12)
            .await
            .unwrap();
        let names: Vec<String> = store
            .waiting_files()
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(names, vec!["report (1).txt", "report.txt"]);
        assert!(!root.join("report.txt.partial").exists());

        // A resumed partial whose completed contents match `report.txt` also deduplicates and
        // removes the partial file.
        std::fs::write(root.join("report.txt.partial"), b"same ").unwrap();
        store
            .put_file("report.txt", &b"content"[..], 5, 12)
            .await
            .unwrap();
        let names: Vec<String> = store
            .waiting_files()
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(names, vec!["report (1).txt", "report.txt"]);
        assert!(!root.join("report.txt.partial").exists());

        std::fs::remove_dir_all(&root).ok();
    }

    /// The waiting copy is taken, or taken and replaced, after its bytes were compared. The new
    /// copy must not be dropped then.
    #[test]
    fn duplicate_is_kept_when_the_waiting_copy_goes_away() {
        for replaced in [false, true] {
            let root = tmp_root();
            std::fs::create_dir_all(&root).unwrap();
            let partial = root.join("a.txt.partial");
            let waiting = root.join("a.txt");
            let next = root.join("next");
            let old = SystemTime::now() - Duration::from_secs(60);
            for (path, bytes) in [(&waiting, b"hello"), (&next, b"other")] {
                let mut file = std::fs::File::create(path).unwrap();
                file.write_all(bytes).unwrap();
                file.set_modified(old).unwrap();
            }
            std::fs::write(&partial, b"hello").unwrap();

            let root = root.canonicalize().unwrap();
            let partial = root.join("a.txt.partial");
            let upload = Upload {
                root: &root,
                partial: &partial,
                file: Handle::from_path(&partial).unwrap(),
            };
            finalize_rename_or_dedup_inner(&upload, "a.txt", 5, || {
                std::fs::remove_file(&waiting).unwrap();
                if replaced {
                    std::fs::rename(&next, &waiting).unwrap();
                }
            })
            .unwrap();

            let kept = if replaced { "a (1).txt" } else { "a.txt" };
            assert_eq!(
                std::fs::read(root.join(kept)).ok().as_deref(),
                Some(&b"hello"[..]),
                "replaced: {replaced}"
            );
            assert!(!partial.exists());
            std::fs::remove_dir_all(&root).ok();
        }
    }

    /// Another file is at the path of the partial file. This runs on every system.
    #[test]
    fn another_partial_file_at_the_same_path_is_not_published() {
        let root = tmp_root();
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let (partial, aside) = (root.join("a.txt.partial"), root.join("aside"));
        std::fs::write(&partial, b"hello").unwrap();
        let upload = Upload {
            root: &root,
            partial: &partial,
            file: Handle::from_path(&partial).unwrap(),
        };
        std::fs::rename(&partial, &aside).unwrap();
        std::fs::write(&partial, b"other").unwrap();

        assert!(finalize_rename_or_dedup(&upload, "a.txt", 5).is_err());
        assert!(!root.join("a.txt").exists());
        assert_eq!(std::fs::read(&partial).unwrap(), b"other");

        // The file of the upload is back.
        std::fs::rename(&aside, &partial).unwrap();
        finalize_rename_or_dedup(&upload, "a.txt", 5).unwrap();
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"hello");
        std::fs::remove_dir_all(&root).ok();
    }

    /// The link to the receive folder gets another target while the bytes of a waiting copy are
    /// compared. The waiting copy is still there, or taken.
    #[cfg(unix)]
    #[test]
    fn upload_fails_when_the_root_is_replaced_during_the_comparison() {
        for taken in [false, true] {
            let base = tmp_root();
            for folder in ["first", "second"] {
                std::fs::create_dir_all(base.join(folder)).unwrap();
            }
            let base = base.canonicalize().unwrap();
            let (first, second) = (base.join("first"), base.join("second"));
            let root = base.join("receive");
            std::os::unix::fs::symlink(&first, &root).unwrap();
            let (partial, waiting) = (first.join("a.txt.partial"), first.join("a.txt"));
            std::fs::write(&partial, b"hello").unwrap();
            std::fs::write(&waiting, b"hello").unwrap();

            let upload = Upload {
                root: &root,
                partial: &partial,
                file: Handle::from_path(&partial).unwrap(),
            };
            let result = finalize_rename_or_dedup_inner(&upload, "a.txt", 5, || {
                std::fs::remove_file(&root).unwrap();
                std::os::unix::fs::symlink(&second, &root).unwrap();
                if taken {
                    std::fs::remove_file(&waiting).unwrap();
                }
            });
            assert!(result.is_err(), "taken: {taken}");
            assert!(partial.exists(), "taken: {taken}");
            assert_eq!(waiting.exists(), !taken);
            std::fs::remove_dir_all(&base).ok();
        }
    }

    #[tokio::test]
    async fn put_file_recreates_deleted_receive_folder() {
        let root = tmp_root();
        let store = TaildropStore::new(&root).unwrap();

        // Remove the receive directory after store construction, then upload a file.
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());

        store
            .put_file("recovered.txt", &b"content"[..], 0, 7)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(root.join("recovered.txt")).unwrap(),
            b"content"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn receive_folder_created_and_recreated_with_mode_0700_preserving_existing() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let base = tmp_root();
        let root = base.join("nested").join("taildrop");
        let store = TaildropStore::new(&root).unwrap();
        assert_eq!(
            std::fs::metadata(&root).unwrap().mode() & 0o777,
            0o700,
            "new receive dir must have mode 0700"
        );

        // Recreating a deleted receive directory on the next upload also uses 0700.
        std::fs::remove_dir_all(&root).unwrap();
        store
            .put_file("after-delete.txt", &b"hi"[..], 0, 2)
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&root).unwrap().mode() & 0o777,
            0o700,
            "recreated receive dir must have mode 0700"
        );

        // An existing directory keeps its permissions untouched.
        let existing = base.join("existing");
        std::fs::create_dir_all(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o750)).unwrap();
        let store2 = TaildropStore::new(&existing).unwrap();
        assert_eq!(
            std::fs::metadata(&existing).unwrap().mode() & 0o777,
            0o750,
            "TaildropStore::new must not alter mode of an existing directory"
        );
        store2.put_file("keep.txt", &b"ok"[..], 0, 2).await.unwrap();
        assert_eq!(
            std::fs::metadata(&existing).unwrap().mode() & 0o777,
            0o750,
            "put_file must not alter mode of an existing directory"
        );

        std::fs::remove_dir_all(&base).ok();
    }
}

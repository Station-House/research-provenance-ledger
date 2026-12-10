//! A directory-backed checkpoint mirror (the `native` feature): the reference [`Mirror`], and
//! the mirror format. A Git working tree or a bucket sync can sit on top of the directory.
//!
//! # Layout (the mirror format, version 1)
//!
//! ```text
//! <dir>/checkpoints/<size>   one signed checkpoint note per mirrored checkpoint, immutable
//! <dir>/checkpoint           the head: a copy of the largest entry
//! ```
//!
//! - `<size>` is the checkpoint's tree size in decimal, zero-padded to 20 digits (so names sort
//!   in size order), and the file holds the note verbatim, as the log served it (its signature
//!   lines included).
//! - An entry is written once and never modified or deleted. Every entry extends every smaller
//!   one (the publisher proves it from the log's tiles, and [`check_update`] checks the proof
//!   again before anything is written).
//! - `checkpoint` is byte-identical to the largest entry after every completed publish. The
//!   **largest entry is authoritative**: after a crash between writing an entry and replacing
//!   `checkpoint`, the head is that entry, and the next run rewrites `checkpoint`
//!   ([`Mirror::repair_head`], which `seal_once` calls on every run, idle or not). An
//!   interrupted publish leaves `checkpoint` missing or byte-identical to an earlier entry and
//!   nothing else: a `checkpoint` that is byte-identical to no entry (or present with no entries)
//!   is never overwritten. Every write refuses it ([`MirrorRefusal::ForeignHeadCopy`], a safety
//!   alarm) and leaves it for a person to look at.
//! - Nothing else may be in `checkpoints/`: any other name is refused as corruption.
//!
//! A reader verifies each note under the log's genesis policy and the consistency between
//! consecutive entries (`rpl-publisher check-mirror` does both against the log, and checks that
//! `checkpoint` is the largest entry).
//!
//! The directory also holds two kinds of bookkeeping files, which are not part of the format (a
//! sync on top of the directory should ignore them, for example in `.gitignore`):
//! `.rpl-publisher.lock` (empty; the writers' lock, never deleted) and, only while a write is in
//! progress or after a crash, `.rpl-publisher-tmp-*` (removed by the next writer).
//!
//! # Atomicity and concurrency
//!
//! Every write ([`Mirror::publish`], [`Mirror::repair_head`]) runs under an exclusive advisory
//! lock on `<dir>/.rpl-publisher.lock` (`flock` on Unix, `LockFileEx` on Windows, through the
//! `fs4` crate), taken without waiting: a second writer is refused with
//! [`DirMirrorError::Locked`], never queued. Under the lock the writer re-reads the head from the
//! entries, so the compare-and-swap ([`check_update`]) compares against the true current head, and
//! two overlapping runs can't both pass it: the head never regresses and no fork is mirrored.
//! Readers ([`Mirror::head`], [`Mirror::history`]) take no lock: entries appear atomically (a hard
//! link) and never change.
//!
//! Every file is written to a temporary file in `<dir>` with an unpredictable name, flushed to
//! disk, then linked into place: an entry with a hard link, which fails if the name exists (never
//! overwriting), and the head with a rename (replacing it). The directory is flushed after each.
//! A temporary file is removed if anything fails before it is linked; one left by a crash is
//! removed by the next writer, under the lock.

use std::{
    fmt::Write as _,
    fs, io,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};

use thiserror::Error;

use crate::mirror::{HeadUpdate, Mirror, MirrorRefusal, check_update, note_checkpoint};

/// The head file's name.
pub const HEAD_FILE: &str = "checkpoint";

/// The entries' directory.
pub const ENTRIES_DIR: &str = "checkpoints";

/// The writers' lock file, in the mirror's root (not part of the format).
pub const LOCK_FILE: &str = ".rpl-publisher.lock";

/// The prefix of the writers' temporary files, in the mirror's root (not part of the format).
pub const TMP_PREFIX: &str = ".rpl-publisher-tmp-";

/// The largest note read back from the mirror (as the publisher's own read cap).
const MAX_NOTE_LEN: u64 = crate::log::MAX_CHECKPOINT_NOTE_LEN as u64;

/// Why a [`DirMirror`] operation failed.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum DirMirrorError {
    /// A filesystem error.
    #[error("{path}: {error}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        error: io::Error,
    },
    /// The update was refused.
    #[error("refused: {0}")]
    Refused(#[from] MirrorRefusal),
    /// The directory isn't a well-formed mirror.
    #[error("corrupt mirror: {0}")]
    Corrupt(String),
    /// Another writer holds the mirror's lock (an overlapping run): nothing was written.
    #[error("another publisher is writing to {0} (its lock is held); nothing written")]
    Locked(PathBuf),
    /// The mirror's directory (or its `checkpoints/`) doesn't exist or isn't a directory.
    #[error("{0} is not an existing mirror directory")]
    NotADirectory(PathBuf),
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> DirMirrorError + '_ {
    move |error| DirMirrorError::Io {
        path: path.to_owned(),
        error,
    }
}

/// The name of the entry for `size`.
#[must_use]
pub fn entry_name(size: u64) -> String {
    format!("{size:020}")
}

/// A mirror in a local directory (see the [module documentation](self)).
#[derive(Debug)]
pub struct DirMirror {
    dir: PathBuf,
}

/// The writers' lock, held until dropped (closing the file releases it).
struct WriteLock {
    _file: fs::File,
}

/// A temporary file, removed on drop unless it was renamed into place ([`TempFile::renamed`]).
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl TempFile {
    /// The file was renamed away: nothing to remove.
    fn renamed(mut self) {
        self.armed = false;
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn is_dir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_dir())
}

impl DirMirror {
    /// A mirror rooted at `dir`, which must exist; `checkpoints/` is created in it if missing
    /// (the first run). The root itself is never created, so a mistyped or unmounted path is an
    /// error rather than a new, empty mirror.
    ///
    /// # Errors
    ///
    /// [`DirMirrorError::NotADirectory`] or [`DirMirrorError::Io`].
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, DirMirrorError> {
        let dir = dir.into();
        if !is_dir(&dir) {
            return Err(DirMirrorError::NotADirectory(dir));
        }
        let entries = dir.join(ENTRIES_DIR);
        if !is_dir(&entries) {
            match fs::create_dir(&entries) {
                Ok(()) => {}
                // Another first run created it meanwhile: opening is idempotent.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && is_dir(&entries) => {}
                Err(e) => return Err(io_err(&entries)(e)),
            }
        }
        Ok(Self { dir })
    }

    /// An existing mirror rooted at `dir`, for reading (`check-mirror`): `dir` and
    /// `dir/checkpoints` must both exist and be directories. Creates nothing.
    ///
    /// # Errors
    ///
    /// [`DirMirrorError::NotADirectory`].
    pub fn open_existing(dir: impl Into<PathBuf>) -> Result<Self, DirMirrorError> {
        let dir = dir.into();
        if !is_dir(&dir) {
            return Err(DirMirrorError::NotADirectory(dir));
        }
        let entries = dir.join(ENTRIES_DIR);
        if !is_dir(&entries) {
            return Err(DirMirrorError::NotADirectory(entries));
        }
        Ok(Self { dir })
    }

    /// The mirror's root directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The head copy (`checkpoint`), if present: normally the largest entry's note, but stale
    /// or missing after a publish interrupted between the entry and the head copy. At most one
    /// byte more than the largest note is read, so an oversize file reads as one that matches no
    /// entry.
    ///
    /// # Errors
    ///
    /// [`DirMirrorError::Io`].
    pub fn head_copy(&self) -> Result<Option<Vec<u8>>, DirMirrorError> {
        let path = self.dir.join(HEAD_FILE);
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(&path)(e)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_NOTE_LEN + 1)
            .read_to_end(&mut bytes)
            .map_err(io_err(&path))?;
        Ok(Some(bytes))
    }

    fn read_capped(path: &Path) -> Result<Vec<u8>, DirMirrorError> {
        let meta = fs::metadata(path).map_err(io_err(path))?;
        if meta.len() > MAX_NOTE_LEN {
            return Err(DirMirrorError::Corrupt(format!(
                "{} is larger than a checkpoint note",
                path.display()
            )));
        }
        fs::read(path).map_err(io_err(path))
    }

    /// The entries' sizes, in increasing order.
    fn sizes(&self) -> Result<Vec<u64>, DirMirrorError> {
        let entries = self.dir.join(ENTRIES_DIR);
        let mut sizes = Vec::new();
        for item in fs::read_dir(&entries).map_err(io_err(&entries))? {
            let item = item.map_err(io_err(&entries))?;
            let name = item.file_name();
            let size = name
                .to_str()
                .filter(|n| n.len() == 20 && n.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or_else(|| {
                    DirMirrorError::Corrupt(format!(
                        "unexpected name {:?} in {ENTRIES_DIR}/",
                        name.to_string_lossy()
                    ))
                })?;
            sizes.push(size);
        }
        sizes.sort_unstable();
        Ok(sizes)
    }

    /// The entry for `size`, checked to state a checkpoint of that size.
    fn entry(&self, size: u64) -> Result<Vec<u8>, DirMirrorError> {
        let path = self.dir.join(ENTRIES_DIR).join(entry_name(size));
        let note = Self::read_capped(&path)?;
        match note_checkpoint(&note) {
            Some(cp) if cp.size == size => Ok(note),
            _ => Err(DirMirrorError::Corrupt(format!(
                "{} doesn't hold a checkpoint of size {size}",
                path.display()
            ))),
        }
    }

    /// The authoritative head: the largest entry (`None`: no entries). The head copy plays no
    /// part: a copy with no entries is refused by every write ([`Self::head_copy_entry`]) and
    /// reported by `check_mirror` as a safety alarm.
    fn largest(&self) -> Result<Option<Vec<u8>>, DirMirrorError> {
        match self.sizes()?.last() {
            Some(&size) => self.entry(size).map(Some),
            None => Ok(None),
        }
    }

    /// The head copy, checked to be what a completed or interrupted publish leaves: missing
    /// (`None`), or byte-identical to the entry of the size it states (`Some(size)`).
    ///
    /// # Errors
    ///
    /// [`MirrorRefusal::ForeignHeadCopy`] for any other copy (byte-identical to no entry, or
    /// present with no entries); [`DirMirrorError::Io`] or [`DirMirrorError::Corrupt`].
    fn head_copy_entry(&self) -> Result<Option<u64>, DirMirrorError> {
        let Some(copy) = self.head_copy()? else {
            return Ok(None);
        };
        let foreign = MirrorRefusal::ForeignHeadCopy { len: copy.len() };
        let Some(size) = note_checkpoint(&copy).map(|c| c.size) else {
            return Err(foreign.into());
        };
        if self.sizes()?.contains(&size) && self.entry(size)? == copy {
            Ok(Some(size))
        } else {
            Err(foreign.into())
        }
    }

    /// Takes the writers' lock without waiting, then removes any temporary file a crashed
    /// writer left (only a lock holder writes them, so every one found under the lock is stale).
    fn lock(&self) -> Result<WriteLock, DirMirrorError> {
        let path = self.dir.join(LOCK_FILE);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(io_err(&path))?;
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => {}
            Err(fs4::TryLockError::WouldBlock) => {
                return Err(DirMirrorError::Locked(self.dir.clone()));
            }
            Err(fs4::TryLockError::Error(e)) => return Err(io_err(&path)(e)),
        }
        let lock = WriteLock { _file: file };
        for item in fs::read_dir(&self.dir).map_err(io_err(&self.dir))? {
            let item = item.map_err(io_err(&self.dir))?;
            if item
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(TMP_PREFIX))
            {
                let stale = item.path();
                fs::remove_file(&stale).map_err(io_err(&stale))?;
            }
        }
        Ok(lock)
    }

    /// Writes `bytes` to a new temporary file in the mirror's root with an unpredictable name,
    /// flushed to disk; removed again (on drop) if anything fails before it is linked.
    fn temp_file(&self, bytes: &[u8]) -> Result<TempFile, DirMirrorError> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| DirMirrorError::Io {
            path: self.dir.clone(),
            error: io::Error::other(format!("no randomness for a temporary name: {e}")),
        })?;
        let name = nonce.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        let path = self.dir.join(format!("{TMP_PREFIX}{name}"));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(io_err(&path))?;
        let tmp = TempFile { path, armed: true };
        f.write_all(bytes).map_err(io_err(&tmp.path))?;
        f.sync_all().map_err(io_err(&tmp.path))?;
        Ok(tmp)
    }

    /// Flushes a directory's entries to disk (Unix; elsewhere a no-op).
    fn sync_dir(path: &Path) -> Result<(), DirMirrorError> {
        #[cfg(unix)]
        fs::File::open(path)
            .and_then(|d| d.sync_all())
            .map_err(io_err(path))?;
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }

    /// Creates the entry for `size` with `note`, never overwriting: the hard link fails if the
    /// name exists.
    fn create_entry(&self, size: u64, note: &[u8]) -> Result<(), DirMirrorError> {
        let entries = self.dir.join(ENTRIES_DIR);
        let path = entries.join(entry_name(size));
        let tmp = self.temp_file(note)?;
        let linked = fs::hard_link(&tmp.path, &path);
        drop(tmp);
        match linked {
            Ok(()) => Self::sync_dir(&entries),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(MirrorRefusal::SizeTaken(size).into())
            }
            Err(e) => Err(io_err(&path)(e)),
        }
    }

    /// Replaces the head copy with `note`.
    fn write_head(&self, note: &[u8]) -> Result<(), DirMirrorError> {
        let path = self.dir.join(HEAD_FILE);
        let tmp = self.temp_file(note)?;
        fs::rename(&tmp.path, &path).map_err(io_err(&path))?;
        tmp.renamed();
        Self::sync_dir(&self.dir)
    }

    fn publish_sync(&self, update: &HeadUpdate<'_>) -> Result<(), DirMirrorError> {
        let _lock = self.lock()?;
        // A head copy no publish left is evidence: refuse rather than overwrite it.
        self.head_copy_entry()?;
        // Re-read under the lock: the compare-and-swap is against the true current head.
        let current_note = self.largest()?;
        let current = match &current_note {
            Some(note) => Some(note_checkpoint(note).ok_or_else(|| {
                DirMirrorError::Corrupt("the head isn't a checkpoint note".into())
            })?),
            None => None,
        };
        check_update(current.as_ref(), update)?;
        let size = update.checkpoint.size;
        let head_note = if self.sizes()?.contains(&size) {
            // Only the head's own size can already be present (the update extends the head, and
            // the head is the largest entry). The entry is immutable: keep it, even if this
            // note's signature lines differ (the log's hedged composite signatures differ each
            // time a checkpoint is signed).
            let existing = self.entry(size)?;
            if note_checkpoint(&existing).as_ref() != Some(update.checkpoint) {
                return Err(MirrorRefusal::SizeTaken(size).into());
            }
            existing
        } else {
            self.create_entry(size, update.note)?;
            update.note.to_vec()
        };
        self.write_head(&head_note)
    }

    /// [`Mirror::repair_head`]: under the lock, the head (the largest entry) must still be
    /// exactly `verified`; the head copy is rewritten if it is missing or an earlier entry (an
    /// interrupted publish), and refused, never overwritten, if it is byte-identical to no
    /// entry ([`MirrorRefusal::ForeignHeadCopy`]).
    fn repair_head_sync(&self, verified: &[u8]) -> Result<bool, DirMirrorError> {
        let _lock = self.lock()?;
        let current = self.largest()?;
        let verified_size = note_checkpoint(verified).map(|c| c.size);
        if current.as_deref() != Some(verified) {
            return Err(MirrorRefusal::HeadMoved {
                expected: verified_size,
                found: current.as_deref().and_then(note_checkpoint).map(|c| c.size),
            }
            .into());
        }
        match self.head_copy_entry()? {
            // Byte-identical to the largest entry, which is `verified`.
            Some(size) if Some(size) == verified_size => Ok(false),
            // Missing, or an earlier entry.
            _ => {
                self.write_head(verified)?;
                Ok(true)
            }
        }
    }
}

impl Mirror for DirMirror {
    type Error = DirMirrorError;

    // Blocking file I/O, done in place: the CLI runs one publisher on one thread.
    fn head(&self) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> {
        core::future::ready(self.largest())
    }

    fn history(&self) -> impl Future<Output = Result<Vec<Vec<u8>>, Self::Error>> {
        core::future::ready(
            self.sizes()
                .and_then(|sizes| sizes.into_iter().map(|s| self.entry(s)).collect()),
        )
    }

    fn publish(&self, update: &HeadUpdate<'_>) -> impl Future<Output = Result<(), Self::Error>> {
        core::future::ready(self.publish_sync(update))
    }

    fn refusal(error: &DirMirrorError) -> Option<&MirrorRefusal> {
        match error {
            DirMirrorError::Refused(r) => Some(r),
            _ => None,
        }
    }

    fn published_head(&self) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> {
        core::future::ready(self.head_copy())
    }

    fn repair_head(&self, verified: &[u8]) -> impl Future<Output = Result<bool, Self::Error>> {
        core::future::ready(self.repair_head_sync(verified))
    }
}

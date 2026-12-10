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
//! - `checkpoint` equals the largest entry after every completed publish. The **largest entry
//!   is authoritative**: after a crash between writing an entry and replacing `checkpoint`, the
//!   head is that entry, and the next publish rewrites `checkpoint`.
//! - Nothing else may be in `checkpoints/`: any other name is refused as corruption.
//!
//! A reader verifies each note under the log's genesis policy and the consistency between
//! consecutive entries (`rpl-publisher check-mirror` does both against the log).
//!
//! # Atomicity
//!
//! Every file is written to a temporary file in `<dir>`, flushed to disk, then linked into place:
//! an entry with a hard link, which fails if the name exists (never overwriting), and the head
//! with a rename (replacing it). The directory is flushed after each. One publisher at a time per
//! directory: the head's compare-and-swap ([`check_update`]) refuses a stale writer, and the
//! host's scheduler must not run two publishers over one directory at once.

use std::{
    fs, io,
    io::Write as _,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use thiserror::Error;

use crate::mirror::{HeadUpdate, Mirror, MirrorRefusal, check_update, note_checkpoint};

/// The head file's name.
pub const HEAD_FILE: &str = "checkpoint";

/// The entries' directory.
pub const ENTRIES_DIR: &str = "checkpoints";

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

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl DirMirror {
    /// A mirror rooted at `dir`, created (with `checkpoints/`) if missing.
    ///
    /// # Errors
    ///
    /// [`DirMirrorError::Io`].
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, DirMirrorError> {
        let dir = dir.into();
        let entries = dir.join(ENTRIES_DIR);
        fs::create_dir_all(&entries).map_err(io_err(&entries))?;
        Ok(Self { dir })
    }

    /// The mirror's root directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The head copy (`checkpoint`), if present: normally the largest entry's note, but stale
    /// after a publish interrupted between the entry and the head copy.
    ///
    /// # Errors
    ///
    /// [`DirMirrorError`].
    pub fn head_copy(&self) -> Result<Option<Vec<u8>>, DirMirrorError> {
        let path = self.dir.join(HEAD_FILE);
        if !path.exists() {
            return Ok(None);
        }
        Self::read_capped(&path).map(Some)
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

    /// The authoritative head: the largest entry.
    fn largest(&self) -> Result<Option<Vec<u8>>, DirMirrorError> {
        if let Some(&size) = self.sizes()?.last() {
            return self.entry(size).map(Some);
        }
        if self.dir.join(HEAD_FILE).exists() {
            return Err(DirMirrorError::Corrupt(format!(
                "{HEAD_FILE} exists but {ENTRIES_DIR}/ is empty"
            )));
        }
        Ok(None)
    }

    /// Writes `bytes` to a new temporary file in the mirror's root, flushed to disk.
    fn temp_file(&self, bytes: &[u8]) -> Result<PathBuf, DirMirrorError> {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = self
            .dir
            .join(format!(".rpl-publisher-tmp-{}-{n}", std::process::id()));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(io_err(&path))?;
        f.write_all(bytes).map_err(io_err(&path))?;
        f.sync_all().map_err(io_err(&path))?;
        Ok(path)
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
        let linked = fs::hard_link(&tmp, &path);
        let _ = fs::remove_file(&tmp);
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
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(io_err(&path)(e));
        }
        Self::sync_dir(&self.dir)
    }

    fn publish_sync(&self, update: &HeadUpdate<'_>) -> Result<(), DirMirrorError> {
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
            // note's signature lines differ (Azul's grease lines change on every checkpoint).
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
}

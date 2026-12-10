//! A [`ScanStateStore`] in one file (the `native` feature; the CLI's `--state <path>`).

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use crate::scan_state::{ScanStateEvent, ScanStateStore};

/// The largest state file read: about 40 years of seals every 10 minutes at 32 bytes each.
/// A larger file is a load error (the run scans from leaf 0).
pub const MAX_STATE_FILE_LEN: u64 = 64 << 20;

/// A distinct temporary name per save in this process.
static SAVES: AtomicU64 = AtomicU64::new(0);

/// The saved scan state in one file. [`ScanStateStore::save`] writes a temporary file next to
/// it, syncs it, renames it over the file and syncs the directory, so a reader sees the old
/// state or the new one, never a torn write. A missing file is "nothing saved"; the directory
/// must exist.
#[derive(Debug)]
pub struct FileScanState {
    path: PathBuf,
    report: fn(&ScanStateEvent),
}

impl FileScanState {
    /// The state at `path`, reporting events to `report` (the CLI prints them).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, report: fn(&ScanStateEvent)) -> Self {
        Self {
            path: path.into(),
            report,
        }
    }

    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_now(&self) -> io::Result<Option<Vec<u8>>> {
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        file.take(MAX_STATE_FILE_LEN + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_STATE_FILE_LEN {
            return Err(io::Error::other(format!(
                "the state file is larger than {MAX_STATE_FILE_LEN} bytes"
            )));
        }
        Ok(Some(bytes))
    }

    fn save_now(&self, state: &[u8]) -> io::Result<()> {
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_owned(),
            _ => PathBuf::from("."),
        };
        let name = self
            .path
            .file_name()
            .ok_or_else(|| io::Error::other("the state path names no file"))?;
        let mut tmp_name = name.to_owned();
        tmp_name.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            SAVES.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = dir.join(tmp_name);
        let written = (|| {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(state)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &self.path)
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        // The rename is durable once the directory is synced (where a directory can be opened).
        if let Ok(d) = File::open(&dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }
}

impl ScanStateStore for FileScanState {
    type Error = io::Error;

    fn load(&self) -> impl Future<Output = Result<Option<Vec<u8>>, io::Error>> {
        core::future::ready(self.load_now())
    }

    fn save(&self, state: &[u8]) -> impl Future<Output = Result<(), io::Error>> {
        core::future::ready(self.save_now(state))
    }

    fn event(&self, event: &ScanStateEvent) {
        (self.report)(event);
    }
}

//! A [`ScanStateStore`] in one file (the `native` feature; the CLI's `--state <path>`).

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use crate::scan_state::{ScanStateEvent, ScanStateStore};

/// The largest state file read: about 40 years of seals every 10 minutes at 32 bytes each.
/// A larger file is a load error (the run stops, transient: an operator must look).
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
        write_atomically(&dir.join(tmp_name), &self.path, &dir, state)
    }
}

/// Writes `state` to the new file `tmp`, syncs it, renames it over `path` and syncs `dir`. `tmp`
/// is removed on failure only if this call created it: an existing `tmp` (`create_new` refuses
/// it) is left alone.
fn write_atomically(tmp: &Path, path: &Path, dir: &Path, state: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(tmp)?;
    let written = (move || {
        f.write_all(state)?;
        f.sync_all()?;
        drop(f);
        fs::rename(tmp, path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    // The rename is durable once the directory is synced (where a directory can be opened).
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static DIRS: AtomicU64 = AtomicU64::new(0);

    /// A fresh empty directory under the system's temporary directory, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "rpl-publisher-file-state-{}-{}",
                std::process::id(),
                DIRS.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn store(path: impl Into<PathBuf>) -> FileScanState {
        FileScanState::new(path, |_| {})
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_missing_file_is_nothing_saved() {
        let dir = TempDir::new();
        assert_eq!(store(dir.0.join("state")).load_now().unwrap(), None);
    }

    #[test]
    fn a_save_loads_back_and_an_overwrite_leaves_no_temporary_file() {
        let dir = TempDir::new();
        let s = store(dir.0.join("state"));
        s.save_now(b"first").unwrap();
        assert_eq!(s.load_now().unwrap().as_deref(), Some(&b"first"[..]));
        s.save_now(b"second, longer").unwrap();
        s.save_now(b"third").unwrap();
        assert_eq!(s.load_now().unwrap().as_deref(), Some(&b"third"[..]));
        assert_eq!(entries(&dir.0), ["state"]);
        assert_eq!(s.path(), dir.0.join("state"));
    }

    #[test]
    fn an_oversized_file_is_a_load_error() {
        let dir = TempDir::new();
        let path = dir.0.join("state");
        let f = File::create(&path).unwrap();
        f.set_len(MAX_STATE_FILE_LEN + 1).unwrap();
        let err = store(&path).load_now().unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        // At the limit it loads.
        f.set_len(MAX_STATE_FILE_LEN).unwrap();
        let bytes = store(&path).load_now().unwrap().unwrap();
        assert_eq!(bytes.len() as u64, MAX_STATE_FILE_LEN);
    }

    #[test]
    fn a_missing_directory_is_a_save_error_and_writes_nothing() {
        let dir = TempDir::new();
        let s = store(dir.0.join("absent").join("state"));
        assert_eq!(
            s.save_now(b"x").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(entries(&dir.0), Vec::<String>::new());
    }

    #[test]
    fn a_path_naming_no_file_is_a_save_error() {
        for path in ["/", ".."] {
            let err = store(path).save_now(b"x").unwrap_err();
            assert!(err.to_string().contains("names no file"), "{path}: {err}");
        }
    }

    /// m3: a temporary file this save didn't create (`create_new` refused it) is left alone.
    #[test]
    fn an_existing_temporary_file_is_not_removed() {
        let dir = TempDir::new();
        let (tmp, path) = (dir.0.join("state.tmp"), dir.0.join("state"));
        fs::write(&tmp, b"someone else's").unwrap();
        let err = write_atomically(&tmp, &path, &dir.0, b"new").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&tmp).unwrap(), b"someone else's");
        assert!(!path.exists());
        // A failure after this call created the file removes it: the rename onto a directory.
        fs::remove_file(&tmp).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("inside"), b"").unwrap();
        write_atomically(&tmp, &path, &dir.0, b"new").unwrap_err();
        assert!(!tmp.exists());
    }
}

//! The CLI's configuration file (TOML), shared by every native tool that reads the log and the
//! checkpoint mirror: `rpl-publisher` (`seal-once`, `check-mirror`, `bootstrap-worker-state`)
//! and the relying party's `rpl-verify`. The `native` feature.
//!
//! ```toml
//! log_url = "https://log.example"   # https, or http to a loopback host
//! origin = "log.example/rpl"        # must be the genesis's origin
//! genesis_file = "genesis.bin"      # the log's genesis entry (format 3, or 2)
//! mirror_dir = "mirror"             # the DirMirror directory
//! seal_token_env = "SEAL_TOKEN"     # optional; seal-once only
//! [options]                         # optional
//! [[authority]]                     # seal-once only
//! ```
//!
//! Relative paths are relative to the file's directory. Unknown keys are refused. The crate's
//! README documents every key.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{LogConfig, Options};

/// The configuration file, as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// The log's base URL (`https://`, or `http://` to a loopback host).
    pub log_url: String,
    /// The log's origin; must be the genesis's.
    pub origin: String,
    /// The genesis entry's bytes (format 3, or 2).
    pub genesis_file: PathBuf,
    /// The mirror directory (`DirMirror`).
    pub mirror_dir: PathBuf,
    /// The environment variable holding the operator's seal token (default `SEAL_TOKEN`).
    #[serde(default = "default_token_env")]
    pub seal_token_env: String,
    /// The `[options]` table.
    #[serde(default)]
    pub options: FileOptions,
    /// The `[[authority]]` tables.
    #[serde(default, rename = "authority")]
    pub authorities: Vec<FileAuthority>,
}

/// The `[options]` table: each absent key takes [`Options::default`]'s value.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FileOptions {
    /// [`Options::tsa_timeout_ms`].
    pub tsa_timeout_ms: Option<u64>,
    /// [`Options::http_timeout_ms`].
    pub http_timeout_ms: Option<u64>,
    /// [`Options::poll_interval_ms`].
    pub poll_interval_ms: Option<u64>,
    /// [`Options::poll_attempts`].
    pub poll_attempts: Option<u32>,
    /// [`Options::max_entry_size`].
    pub max_entry_size: Option<usize>,
    /// [`Options::tile_concurrency`].
    pub tile_concurrency: Option<usize>,
}

/// One `[[authority]]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileAuthority {
    /// Its name, exactly as in the genesis's `P_tsa_list`.
    pub name: String,
    /// Its RFC 3161 endpoint.
    pub url: String,
}

fn default_token_env() -> String {
    "SEAL_TOKEN".into()
}

impl FileOptions {
    /// The options, with defaults for the keys not given.
    #[must_use]
    pub fn resolve(&self) -> Options {
        let d = Options::default();
        Options {
            tsa_timeout_ms: self.tsa_timeout_ms.unwrap_or(d.tsa_timeout_ms),
            http_timeout_ms: self.http_timeout_ms.unwrap_or(d.http_timeout_ms),
            poll_interval_ms: self.poll_interval_ms.unwrap_or(d.poll_interval_ms),
            poll_attempts: self.poll_attempts.unwrap_or(d.poll_attempts),
            max_entry_size: self.max_entry_size.unwrap_or(d.max_entry_size),
            tile_concurrency: self.tile_concurrency.unwrap_or(d.tile_concurrency),
        }
    }
}

/// A loaded configuration: the file, the validated log configuration and options, and the
/// mirror directory resolved against the file's directory.
#[derive(Debug)]
pub struct Loaded {
    /// The file as written.
    pub file: FileConfig,
    /// The log (its URL, origin and genesis policy).
    pub log: LogConfig,
    /// The options, checked ([`Options::check`]).
    pub options: Options,
    /// The mirror directory.
    pub mirror_dir: PathBuf,
}

fn resolve(base: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_owned()
    } else {
        base.join(p)
    }
}

/// Reads and validates the configuration file at `path`, and the genesis it names.
///
/// # Errors
///
/// A message naming the file: it can't be read, isn't valid TOML of this shape, names a genesis
/// that can't be read or doesn't open, or has an option out of range.
pub fn load(path: &Path) -> Result<Loaded, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file: FileConfig = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let genesis_path = resolve(base, &file.genesis_file);
    let genesis =
        std::fs::read(&genesis_path).map_err(|e| format!("{}: {e}", genesis_path.display()))?;
    let log = LogConfig::new(&file.log_url, &file.origin, &genesis).map_err(|e| e.to_string())?;
    let options = file.options.resolve();
    options.check().map_err(|e| e.to_string())?;
    let mirror_dir = resolve(base, &file.mirror_dir);
    Ok(Loaded {
        file,
        log,
        options,
        mirror_dir,
    })
}

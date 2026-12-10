//! The Worker's per-environment configuration, `config.<DEPLOY_ENV>.json`.
//!
//! `build.rs` reads, validates and embeds it (this file is compiled into both). Every number is a
//! named field; the values in `config.dev.json` are **development values only**, chosen for a
//! quick local loop, not proposals for the SPEC's parameters. In particular SPEC Appendix A leaves
//! `P_seal` and `P_mmd` TBD, and how `P_seal` maps onto `sequence_interval_millis` and the
//! mirror's seal cadence is an open spec item.

use serde::Deserialize;

/// The largest entry a `tlog-tiles` entry bundle can hold (a big-endian `u16` length prefix).
pub const MAX_ENTRY_LEN: u32 = 65_535;

/// The Worker's configuration for one deployment (one log).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The log's name: it names the Durable Objects and selects the Worker bindings
    /// `public_<name>` (the public R2 bucket) and `cache_<name>` (the KV deduplication cache).
    /// Lowercase ASCII letters and digits, 1 to 32 characters.
    pub name: String,
    /// The log's origin line and signing-key name. Must equal the embedded genesis's origin.
    pub origin: String,
    /// The log level for Worker logs (`error`, `warn`, `info`, `debug` or `trace`).
    #[serde(default)]
    pub logging_level: Option<String>,
    /// `P_mmd`, the maximum merge delay, in milliseconds: every receipt batch states
    /// `merge_deadline = sequenced_at + p_mmd_millis` (SPEC §7.1). SPEC Appendix A: TBD.
    pub p_mmd_millis: u64,
    /// How often the sequencer runs a sequencing round, in milliseconds (Azul's
    /// `sequence_interval`). Each non-empty round produces one checkpoint and one receipt batch,
    /// so this bounds how long a submission waits for its receipt. Its relation to `P_seal` is an
    /// open spec item.
    pub sequence_interval_millis: u64,
    /// Azul's `max_sequence_skips`: how many rounds entries that would only fill a partial tile
    /// may be held back (0 sequences every round).
    pub max_sequence_skips: usize,
    /// Azul's `sequence_skip_threshold_millis`: entries waiting longer than this are sequenced
    /// even when skipping (`null` for no threshold).
    #[serde(default)]
    pub sequence_skip_threshold_millis: Option<u64>,
    /// The largest entry accepted, in bytes: 1 to [`MAX_ENTRY_LEN`].
    pub max_entry_size: u32,
    /// Azul's `num_batchers`: Batcher Durable Objects in front of the sequencer (0 submits
    /// directly to the sequencer). With batchers, a full pool surfaces as the batcher's `503`
    /// rather than the sequencer's `429`.
    pub num_batchers: u8,
    /// Azul's `max_batch_entries`: a batcher submits its batch once it holds this many entries.
    pub max_batch_entries: usize,
    /// Azul's `batch_timeout_millis`: a batcher submits its batch after this long.
    pub batch_timeout_millis: u64,
    /// How often the Cleaner deletes partial tiles that full tiles have superseded, in seconds.
    pub clean_interval_secs: u64,
    /// A Durable Object location hint, or `null`.
    #[serde(default)]
    pub location_hint: Option<String>,
}

impl Config {
    /// Checks the fields' ranges.
    ///
    /// # Errors
    ///
    /// A message naming the first field out of range.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 32
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err("name: 1 to 32 lowercase ASCII letters and digits".into());
        }
        if self.p_mmd_millis == 0 {
            return Err("p_mmd_millis must be positive".into());
        }
        if self.sequence_interval_millis == 0 {
            return Err("sequence_interval_millis must be positive".into());
        }
        if self.max_entry_size == 0 || self.max_entry_size > MAX_ENTRY_LEN {
            return Err(format!("max_entry_size must be 1 to {MAX_ENTRY_LEN}"));
        }
        if self.max_batch_entries == 0 {
            return Err("max_batch_entries must be positive".into());
        }
        if self.batch_timeout_millis == 0 {
            return Err("batch_timeout_millis must be positive".into());
        }
        if self.clean_interval_secs == 0 {
            return Err("clean_interval_secs must be positive".into());
        }
        if let Some(level) = &self.logging_level
            && !["error", "warn", "info", "debug", "trace"].contains(&level.as_str())
        {
            return Err("logging_level: error, warn, info, debug or trace".into());
        }
        if let Some(hint) = &self.location_hint
            && ![
                "wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me",
            ]
            .contains(&hint.as_str())
        {
            return Err(format!("location_hint: unknown location {hint:?}"));
        }
        Ok(())
    }
}

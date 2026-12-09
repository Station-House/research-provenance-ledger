//! The sequencer's submission API. Reading uses the C2SP `tlog-tiles` paths (`checkpoint`,
//! `tile/...`); submitting is this crate's.
//!
//! `POST <prefix>/add-entry` with the entry's bytes as the body returns `200` and the
//! [`crate::receipt::Receipt`] as the body, `400` for an entry over [`MAX_ENTRY_LEN`], and `503`
//! when the sequencer sheds load (retry with backoff; no receipt, so no fault).

/// The submission endpoint, relative to the log's prefix.
pub const ADD_ENTRY_PATH: &str = "add-entry";

/// The largest entry: `tlog-tiles` entry bundles prefix each entry with a big-endian `u16`
/// length. Content belongs off the log (SPEC §7.1); entries carry metadata and digests.
pub const MAX_ENTRY_LEN: usize = 65_535;

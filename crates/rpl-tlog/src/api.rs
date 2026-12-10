//! The sequencer's submission API. Reading uses the C2SP `tlog-tiles` paths (`checkpoint`,
//! `tile/...`); submitting is this crate's.
//!
//! `POST <prefix>/add-entry` with the entry's bytes as the body returns `200` and the entry's
//! receipt once its sequencing batch is signed: the signed `rpl-receipt-batch/v1` note, the
//! entry's leaf index and leaf hash, and its inclusion proof into the batch root, in the wire
//! format `rpl-entry-receipt/v1` ([`crate::receipt::Receipt::from_wire`] parses and verifies it). It
//! returns `400` for an empty entry or one over the sequencer's size limit (at most
//! [`MAX_ENTRY_LEN`]), and `429` or `503` when the sequencer sheds load or the receipt isn't
//! readable yet (retry with backoff; no receipt, so no fault). The sequencer
//! (`crates/rpl-log-worker`) documents its full HTTP API, including authentication and
//! `GET <prefix>/receipt/<index>`.

/// The submission endpoint, relative to the log's prefix.
///
/// It refuses any entry that starts with [`crate::seal::SEAL_RECORD_PREFIX`]
/// (`"rpl-seal-record/"`): only [`SEAL_PATH`] appends seal records. It also refuses any entry that
/// starts with [`crate::seal::SEAL_NUDGE_PREFIX`] (`"rpl-seal-nudge/"`): only
/// [`SEAL_NUDGE_PATH`] appends a nudge.
pub const ADD_ENTRY_PATH: &str = "add-entry";

/// The operator's seal endpoint, relative to the log's prefix (timestamp-authority phase only,
/// D57): `POST <prefix>/seal` with an `rpl-seal-request/v1` body ([`crate::seal::SealRequest`])
/// appends one seal record and returns its receipt in the `rpl-entry-receipt/v1` wire format,
/// like [`ADD_ENTRY_PATH`]. It is operator-only, with its own credential; the sequencer
/// (`crates/rpl-log-worker`) documents its statuses.
pub const SEAL_PATH: &str = "seal";

/// The response header on a `409` from [`SEAL_PATH`] that refused `size(S) ≤` the sequencer's
/// seal floor: its value is the floor, in decimal. A `409` without it is another refusal (a seal
/// in progress, or a seal record still in the pool).
pub const SEAL_FLOOR_HEADER: &str = "rpl-seal-floor";

/// The operator's seal-nudge endpoint, relative to the log's prefix (timestamp-authority phase
/// only): `POST <prefix>/seal/nudge`, with the seal endpoint's credential and an empty body,
/// appends one seal nudge ([`crate::seal::seal_nudge_entry`] of the sequencer's seal floor) and
/// returns its receipt like [`SEAL_PATH`], but only while the log's size is at most the floor;
/// otherwise `409`. It lets a seal be taken after a seal record was lost on an idle log.
pub const SEAL_NUDGE_PATH: &str = "seal/nudge";

/// The largest entry: `tlog-tiles` entry bundles prefix each entry with a big-endian `u16`
/// length. Content belongs off the log (SPEC §7.1); entries carry metadata and digests.
pub const MAX_ENTRY_LEN: usize = 65_535;

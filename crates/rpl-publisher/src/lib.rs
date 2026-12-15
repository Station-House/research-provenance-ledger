//! # rpl-publisher
//!
//! The Research Provenance Ledger's **seal publisher** for the timestamp-authority phase (SPEC
//! §7.1 Seals, §7.2, §7.3, D57, D59): every `P_seal` the host runs [`seal_once`], which takes
//! the log's latest checkpoint as a seal `S`, fetches RFC 3161 tokens over it from the
//! configured authorities, has the sequencer append the seal record (`POST /seal`), verifies
//! that the record **counts** and that the checkpoint covering it is consistent with the
//! mirror, and only then publishes that checkpoint to the checkpoint mirror.
//!
//! **Host-agnostic.** Where the publisher runs (a Cron Worker, a scheduled CI job, a VM) and
//! where the mirror lives (a Git repository, an R2 bucket) are open, so every effect goes
//! through a trait: [`Http`], [`Clock`], [`Entropy`], [`Mirror`] and, optionally,
//! [`ScanStateStore`]. The library has no
//! runtime, network or filesystem dependency and builds for wasm32. The `native` feature adds
//! `native::ReqwestHttp`, `native::TokioClock`, the directory-backed `DirMirror` (whose
//! layout is the mirror format), the configuration file ([`file_config`], shared with
//! `rpl-verify`) and the `rpl-publisher` CLI (`seal-once`, `check-mirror`; see the crate's
//! README). There is no daemon loop: the host's scheduler runs one
//! [`seal_once`] per tick.
//!
//! # API
//!
//! - [`LogConfig`], [`PublisherConfig`], [`AuthorityEndpoint`], [`SecretToken`], [`Options`]:
//!   the validated configuration (authorities must be in the genesis's `P_tsa_list`, at least
//!   `P_k_tsa` of them; the log URL must be `https`, or `http` to a loopback host).
//! - [`fetch_tokens`]: one RFC 3161 request per authority, concurrently, each under a timeout,
//!   each with a fresh nonce and `certReq`; a token counts only if it verifies under **that
//!   authority's** genesis pins with the nonce sent; then [`fit_budget`].
//! - [`seal_once`]: one run, returning a [`SealOutcome`] (`Idle`, `CaughtUp` or `Sealed`) or a
//!   [`PublishError`] whose [`ErrorClass`] says how serious it is; [`seal_once_with_state`] the
//!   same, keeping the seal scan's progress between runs in a [`ScanStateStore`] (the `native`
//!   feature's `FileScanState` is one file, written atomically).
//! - [`check_mirror`]: re-verifies every mirrored checkpoint against the log, and the mirror's
//!   readers' copy of its head; [`check_mirror_with_state`] also returns the scan's state at the
//!   mirror's head (a host's bootstrap); [`check_mirror_scan`] keeps the whole scan and the log's
//!   authenticated entries, for a relying party that reads them (`rpl-verify`).
//! - [`audit_step`]: one bounded step of the rolling audit of a saved scan state (a scan from
//!   leaf 0 spread over many runs, [`audit`]).
//! - [`worker_state`]: a Worker host's state objects, authenticated (HMAC-SHA256).
//!
//! # Safety argument
//!
//! **The mirror never receives a fork.** A checkpoint is mirrored only over the head `H` the
//! run read and opened under the genesis policy, with a consistency proof from `H` computed
//! from the new checkpoint's tiles (every tile checked against its log-signed root) and checked
//! again with `verify_extends`; the mirror re-checks the proof and refuses unless its head is
//! still `H` ([`mirror::check_update`]). Every mirrored checkpoint therefore extends every
//! earlier one. A rollback (`size(S) < size(H)`) or a missing proof (tiles authenticated against
//! the new checkpoint's root that don't prove `H`) is a [`ErrorClass::Safety`] stop before any
//! token is fetched. A tile that doesn't authenticate is no proof either way: the run stops
//! with [`PublishError::TileRead`] ([`ErrorClass::Transient`]), and nothing is mirrored after
//! it.
//!
//! **The mirror never receives a checkpoint whose seal record didn't count.** In a sealing run,
//! `M` is mirrored only if a scan of **every** entry of `M` (`rpl-tlog`'s
//! [`rpl_tlog::SealScanner`], the same scan relying parties run) counts the record at the
//! receipt's index, that entry hashes to the receipt's entry hash and is a seal record of
//! exactly `S` with the tokens this run sent, and the scan raised no alarm. In a catch-up
//! mirror (below), the checkpoint mirrored covers the latest record the scan counted. So every
//! mirrored checkpoint covers a counted seal record, which [`check_mirror`] re-verifies.
//!
//! **Resumed scans.** "Every entry" is read once, not once per run: the scan of `M` resumes the
//! run's complete scan of `S` (with the consistency proof from `S` to `M`), and with a
//! [`ScanStateStore`] ([`seal_once_with_state`]) the scan of `S` resumes the last run's saved
//! scan. `rpl-tlog`'s [`rpl_tlog::SealScanner::resume`] gives exactly the verdicts of a scan from
//! leaf 0: they depend only on the floor and the counted sizes, which the state carries. A state
//! is saved only for a checkpoint the mirror holds (its head `H` once the scan has reached it
//! clean, a caught-up `S`, a mirrored `M`), so nothing past an error or an alarm is ever saved; a
//! state of another log, verifier or policy, one above the mirror's head, or one that doesn't
//! decode, means a scan from leaf 0; and a log that doesn't extend the saved head (a checkpoint it
//! signed, which an earlier run verified and mirrored) is a safety stop, never a fallback. The saved state is
//! trusted like the configuration (see [`scan_state`]); [`check_mirror`] never reads it and
//! always scans from leaf 0.
//!
//! **Idempotence.** The skip rule reads the floor from the **log's scan**, not from the
//! mirror: with `C` the latest counted seal (size `s`), a run seals only if some entry at an
//! index `≥ s` isn't a seal record. A seal record is final once a mirrored checkpoint covers
//! it and needs no seal of its own, so without new entries a second run finds only `C`'s record
//! past `s` and does nothing ([`SealOutcome::Idle`]: no request to any authority, no `POST`, no
//! write). The rule is fail-safe: it is computed only from a complete, authenticated scan (any
//! read or tile failure stops the run), and an error in either direction is harmless: a seal
//! taken needlessly is refused by the sequencer's floor (`409`) or adds one counted record, and
//! a seal is skipped only when every entry is already sealed or is itself a seal record.
//!
//! **Crash at each step.** Nothing before the `POST` writes anything. A crash
//!
//! - before or during token fetching: nothing was sent; the next run starts over;
//! - after the `POST` was sent: the sequencer may or may not have appended the record (it
//!   writes its durable floor first). If it did, the next run's scan counts it, the mirror's head
//!   doesn't cover it, so the run mirrors the log's checkpoint (step 4 of [`seal_once`], after
//!   the same consistency and scan checks) and returns [`SealOutcome::CaughtUp`]. If it didn't
//!   (the floor moved and the record was lost), the next run seals again and gets a `409` naming
//!   the floor (`rpl-seal-floor`); it then recovers **in the same run**, once: the log's
//!   checkpoint if it has grown past the floor, else one `POST /seal/nudge` (the sequencer
//!   appends one ordinary entry, only while its size is at most the floor) and a bounded wait for
//!   a checkpoint past the floor; that checkpoint `S'` must extend `S` and `H` and pass the scan,
//!   and is sealed and mirrored with every check of steps 6 to 8. A nudge is not a seal record:
//!   it can't count, alarm or move the floor, so even if the "lost" record was in fact
//!   sequenced, a nudge only adds one ordinary entry, and the next seal is for a larger size;
//! - while polling for `M`, or during verification: as above; nothing was mirrored;
//! - inside [`Mirror::publish`]: `DirMirror` writes the immutable entry with a no-overwrite
//!   link and then renames the head copy, under an exclusive lock; the largest entry is
//!   authoritative, so a crash between the two leaves a head the next run reads and extends, and
//!   the next run (even an idle one) rewrites the head copy ([`Mirror::repair_head`]).
//!
//! A run that hits a safety stop ([`ErrorClass::Safety`]) mirrors nothing, and every later run
//! hits it again: a fork, an alarm or an uncounted record needs a person.

pub mod audit;
pub mod config;
#[cfg(feature = "native")]
pub mod dir_mirror;
pub mod error;
#[cfg(feature = "native")]
pub mod file_config;
#[cfg(feature = "native")]
pub mod file_state;
pub mod io;
mod log;
pub mod mirror;
#[cfg(feature = "native")]
pub mod native;
pub mod scan_state;
pub mod seal;
pub mod tokens;
pub mod worker_state;

pub use audit::{AuditBounds, AuditOutcome, AuditState, AuditStateError, AuditStep, audit_step};
pub use config::{
    AuthorityEndpoint, ConfigError, LogConfig, Options, PublisherConfig, SecretToken,
};
#[cfg(feature = "native")]
pub use dir_mirror::{DirMirror, DirMirrorError};
pub use error::{ErrorClass, PublishError};
#[cfg(feature = "native")]
pub use file_state::FileScanState;
pub use io::{Clock, Entropy, Http, HttpError, HttpResponse, OsEntropy};
pub use log::MAX_CHECKPOINT_NOTE_LEN;
pub use mirror::{HeadUpdate, Mirror, MirrorRefusal};
pub use scan_state::{NoScanState, ScanStateEvent, ScanStateStore};
pub use seal::{
    FloorRecovery, MirrorReport, MirrorScan, SealOutcome, SealSummary, check_mirror,
    check_mirror_scan, check_mirror_with_state, seal_once, seal_once_with_state,
};
pub use tokens::{
    AuthorityFailure, DroppedTokens, FetchedToken, TokenError, TokenSet, fetch_tokens, fit_budget,
};

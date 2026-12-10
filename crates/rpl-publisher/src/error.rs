//! What can stop a run, and how serious it is.

use rpl_tlog::{
    Checkpoint, LeafIndex, ReceiptError, SealAlarm, SealError, TileError, WitnessError,
};
use thiserror::Error;

use crate::{config::ConfigError, io::HttpError, tokens::TokenError};

/// How serious a [`PublishError`] is, and what the host should do (the CLI's exit codes,
/// [`ErrorClass::exit_code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorClass {
    /// The configuration (an option out of range): nothing was read or sent. Exit code 1.
    Config,
    /// Something transient (the network, an authority, the log's availability, a tile that
    /// doesn't authenticate against the log's signed root, [`PublishError::TileRead`], a saved
    /// scan state that can't be read, [`PublishError::ScanStateUnreadable`]): nothing
    /// unsafe happened, and the next scheduled run tries again. Exit code 2. A persistent one is
    /// still an operator alert: while runs keep failing, receipted entries stay unsealed and can
    /// pass `P_mmd`, so monitoring should page on consecutive exit-2 runs.
    Transient,
    /// The sequencer refused the seal request (`409`, `422`, `401`, …) or the nudge: reported,
    /// not retried beyond the one floor recovery ([`crate::seal_once`]). A `409` is expected now
    /// and then (a concurrent run); a repeated one, or a `422`, needs an operator. Exit code 3.
    Refused,
    /// **A safety alarm**: the log served something inconsistent with the mirror, with the
    /// publisher's saved scan state or with itself, a seal record didn't count, the log's scan raised an alarm, or the mirror's
    /// readers' copy of the head is something no publish wrote. Nothing was mirrored after it
    /// (a step-4 catch-up of [`crate::seal_once`], fully verified, may have been mirrored before
    /// it); a person must look before anything else is published. Exit code 4.
    Safety,
    /// The mirror couldn't be read or written, refused an update, is locked by another run, or
    /// its readers' copy of the head is stale (an interrupted publish; the next `seal_once`
    /// repairs it). Exit code 5.
    Mirror,
}

impl ErrorClass {
    /// The CLI's exit code for this class (0 is success, 1 a usage or configuration error).
    #[must_use]
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Config => 1,
            Self::Transient => 2,
            Self::Refused => 3,
            Self::Safety => 4,
            Self::Mirror => 5,
        }
    }
}

/// Why [`crate::seal_once`] or [`crate::check_mirror`] stopped. Whatever the error, nothing was
/// mirrored **after** it. A run can mirror before a later step fails: the catch-up of step 4 of
/// [`crate::seal_once`] mirrors `S` (fully verified) before tokens are fetched, so an error at
/// steps 6 to 8 can follow a successful catch-up. Every checkpoint mirrored passed every check
/// first.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum PublishError {
    /// A request to the log failed or timed out.
    #[error("{what}: {error}")]
    Http {
        /// What was requested.
        what: String,
        /// Why it failed.
        error: HttpError,
    },
    /// The log answered with an unexpected status (a missing tile, `503`, …).
    #[error("{what}: http status {status}")]
    LogStatus {
        /// What was requested.
        what: String,
        /// The status.
        status: u16,
    },
    /// An option is out of range. Nothing was read or sent.
    #[error("configuration: {0}")]
    Config(#[from] ConfigError),
    /// No valid token set: too few authorities (each one's failure is listed), or too large a
    /// record. Nothing was sent.
    #[error("tokens: {0}")]
    Tokens(#[from] TokenError),
    /// The seal record was appended (its receipt names `index`), but no checkpoint covering it
    /// appeared within the polling bound. The next run finds the record in its scan and mirrors
    /// a checkpoint that covers it.
    #[error("no checkpoint covers the seal record at {index} after {attempts} polls")]
    NotCovered {
        /// The seal record's leaf index.
        index: LeafIndex,
        /// Polls made.
        attempts: u32,
    },
    /// The sequencer refused the seal request (a `4xx` other than `429`). Not retried, except
    /// once after a floor refusal ([`crate::seal_once`]'s recovery).
    #[error("POST /seal refused with {status}: {message}")]
    SealRefused {
        /// The status: `409` (a seal or nudge in progress, or `size(S)` not above the
        /// sequencer's floor), `422` (the request failed the sequencer's checks), `401`, …
        status: u16,
        /// The sequencer's message (its first line, at most 200 characters).
        message: String,
        /// On a `409` refusing `size(S) ≤ floor`, the floor (the `rpl-seal-floor` header);
        /// `None` for any other refusal.
        floor: Option<u64>,
    },
    /// The sequencer refused the seal nudge (a `4xx` other than `409` and `429`).
    #[error("POST /seal/nudge refused with {status}: {message}")]
    NudgeRefused {
        /// The status (`401`, `404`, `413`, …).
        status: u16,
        /// The sequencer's message (its first line, at most 200 characters).
        message: String,
    },
    /// After a floor refusal (and a nudge, if the log was idle), no checkpoint above the floor
    /// appeared within the polling bound. Nothing was mirrored after it; the next run seals the
    /// larger tree once it shows up.
    #[error("no checkpoint above the seal floor {floor} after {attempts} polls")]
    FloorNotPassed {
        /// The sequencer's floor.
        floor: u64,
        /// Polls made.
        attempts: u32,
    },
    /// The log served a checkpoint that doesn't open under the genesis policy.
    #[error("checkpoint: {0}")]
    BadCheckpoint(WitnessError),
    /// The mirror's head doesn't open under the genesis policy.
    #[error("mirror head: {0}")]
    BadMirrorHead(WitnessError),
    /// The log's checkpoint is smaller than the mirror's head: a rollback.
    #[error("the log's checkpoint (size {}) is behind the mirror's head (size {})", .served.size, .mirrored.size)]
    Rollback {
        /// The mirror's head.
        mirrored: Box<Checkpoint>,
        /// What the log served.
        served: Box<Checkpoint>,
    },
    /// No consistency proof from `old` to `new`: a fork. Tiles authenticated against `new`'s
    /// signed root show another root at `old`'s size (or the two name different logs). A tile
    /// that doesn't authenticate is [`PublishError::TileRead`] instead, never this.
    #[error("size {} (root mismatch) is not a prefix of size {}", .old.size, .new.size)]
    Inconsistent {
        /// The older checkpoint (the mirror's head, or the sealed checkpoint).
        old: Box<Checkpoint>,
        /// The newer.
        new: Box<Checkpoint>,
    },
    /// The log's checkpoint doesn't extend the head of the publisher's saved scan state
    /// ([`crate::ScanStateStore`]): a checkpoint the log signed earlier, an earlier run
    /// verified and the mirror held, at most the mirror's head. Proven from tiles authenticated
    /// against the log's signed root (a tile that doesn't authenticate is
    /// [`PublishError::TileRead`]): the saved head and the mirror's are on different branches
    /// of the log, or the state was rewritten. Never a reason to fall back to a full scan.
    #[error(
        "the log's checkpoint (size {}) doesn't extend the saved scan's head (size {}): a fork, or a rewritten state",
        .served.size, .saved.size
    )]
    ScanStateFork {
        /// The saved scan's head.
        saved: Box<Checkpoint>,
        /// What the log served.
        served: Box<Checkpoint>,
    },
    /// The publisher's saved scan state couldn't be read ([`crate::ScanStateStore::load`]
    /// failed: a storage error, not "nothing saved" and not bytes that don't decode). The run
    /// stops before anything is sent ([`ErrorClass::Transient`]) rather than scanning from leaf
    /// 0, which on a large log one run (a Worker invocation) may not finish; the next run reads
    /// the store again. A persistent one is an operator alert, as any transient error.
    #[error("the saved scan state couldn't be read: {0}")]
    ScanStateUnreadable(String),
    /// The rolling audit ([`crate::audit_step`]) disagrees with the publisher's saved scan
    /// state: a scan from leaf 0 to the audit's target counts other seals below the target than
    /// the saved state does. The saved state was rewritten, or a verifier is wrong: a safety
    /// stop.
    #[error("the rolling audit disagrees with the saved scan state: {0}")]
    AuditMismatch(String),
    /// The log's tiles couldn't be planned or read as planned (a tile still missing after it
    /// was fetched, an invalid range, a `tlog` error). A tile that doesn't authenticate against
    /// the signed checkpoint, or a malformed entry bundle, is [`PublishError::TileRead`].
    #[error("tiles: {0}")]
    Tiles(TileError),
    /// A tile the log served doesn't authenticate against its signed checkpoint
    /// ([`TileError::InconsistentRoot`]), or is a malformed entry bundle
    /// ([`TileError::MalformedBundle`]): unauthenticated bytes, which any party on the path (a
    /// CDN, a cache, storage) can corrupt, so a read fault and no evidence about the log
    /// ([`ErrorClass::Transient`], exit 2; the next run fetches again). Nothing is mirrored
    /// after it. A persistent `TileRead` is an operator alert: receipted entries stay unsealed
    /// and can pass `P_mmd`, so monitoring should page on consecutive exit-2 runs. It won't
    /// clear by itself: the log serves tiles as immutable, so a cache keeps a corrupted copy
    /// until an operator purges it (or repairs the log's storage).
    #[error("unauthenticated tile: {0}")]
    TileRead(TileError),
    /// The seal scan failed (for example, leaf 0 isn't the genesis).
    #[error("seal scan: {0}")]
    Scan(SealError),
    /// The seal scan couldn't complete for another reason.
    #[error("seal scan: {0}")]
    ScanFailed(String),
    /// The seal scan raised alarms: seal records signed by the log key with structural defects
    /// or non-increasing sizes (SPEC §7.2, D59).
    #[error("the seal scan raised {} alarm(s): {:?}", .0.len(), .0)]
    ScanAlarms(Vec<SealAlarm>),
    /// The sequencer's receipt for the seal record doesn't verify, or doesn't fit the request.
    #[error("seal receipt: {0}")]
    BadReceipt(String),
    /// The receipt's wire format or signature failed.
    #[error("seal receipt: {0}")]
    Receipt(#[from] ReceiptError),
    /// The entry at the receipt's index isn't the seal record this run requested.
    #[error("entry {index} is not the requested seal record: {reason}")]
    RecordMismatch {
        /// The leaf index.
        index: LeafIndex,
        /// What differs.
        reason: &'static str,
    },
    /// The seal record is in the log but the scan didn't count it.
    #[error("the seal record at {index} doesn't count: {}", .reason.as_ref().map_or_else(|| "valid, yet not counted".to_owned(), ToString::to_string))]
    RecordNotCounted {
        /// The record's leaf index.
        index: LeafIndex,
        /// Why it isn't valid ([`rpl_tlog::SealRecord::verify`] against the covering checkpoint),
        /// or `None` if it is valid and the scan still didn't count it.
        reason: Option<SealError>,
    },
    /// A mirrored checkpoint covers no counted seal record ([`crate::check_mirror`]).
    #[error("the mirrored checkpoint of size {size} covers no counted seal record")]
    MirroredWithoutSeal {
        /// The mirrored checkpoint's size.
        size: u64,
    },
    /// The mirror's own files disagree ([`crate::check_mirror`]).
    #[error("mirror: {0}")]
    MirrorCorrupt(String),
    /// The readers' copy of the mirror's head ([`crate::Mirror::published_head`]) is missing, or
    /// is an earlier mirrored note: a publish was interrupted between the entry and the copy.
    /// The next [`crate::seal_once`] repairs it ([`crate::Mirror::repair_head`]).
    #[error(
        "the mirror's published head is {}, not the head (size {head}): an interrupted publish; \
         the next seal-once run repairs it",
        .copy.map_or_else(|| "missing".to_owned(), |s| format!("the earlier entry of size {s}"))
    )]
    StaleHeadCopy {
        /// The earlier entry's size the copy equals, or `None` if the copy is missing.
        copy: Option<u64>,
        /// The head's size.
        head: u64,
    },
    /// The readers' copy of the mirror's head is not byte-identical to any mirrored entry (a
    /// changed signature, another checkpoint, garbage), or exists with no entries: nothing the
    /// publisher wrote. [`crate::check_mirror`] reports it; [`crate::seal_once`] refuses to run
    /// over it (the mirror refuses to overwrite it, [`crate::MirrorRefusal::ForeignHeadCopy`]).
    #[error("the mirror's published head matches no mirrored entry: {0}")]
    BadHeadCopy(String),
    /// The mirror failed or refused the update.
    #[error("mirror: {0}")]
    Mirror(String),
}

impl PublishError {
    /// How serious it is.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Config(_) => ErrorClass::Config,
            Self::Http { .. }
            | Self::LogStatus { .. }
            | Self::Tokens(_)
            | Self::NotCovered { .. }
            | Self::FloorNotPassed { .. }
            | Self::TileRead(_)
            | Self::ScanStateUnreadable(_) => ErrorClass::Transient,
            Self::SealRefused { .. } | Self::NudgeRefused { .. } => ErrorClass::Refused,
            Self::BadCheckpoint(_)
            | Self::BadMirrorHead(_)
            | Self::Rollback { .. }
            | Self::Inconsistent { .. }
            | Self::ScanStateFork { .. }
            | Self::AuditMismatch(_)
            | Self::Tiles(_)
            | Self::Scan(_)
            | Self::ScanFailed(_)
            | Self::ScanAlarms(_)
            | Self::BadReceipt(_)
            | Self::Receipt(_)
            | Self::RecordMismatch { .. }
            | Self::RecordNotCounted { .. }
            | Self::MirroredWithoutSeal { .. }
            | Self::MirrorCorrupt(_)
            | Self::BadHeadCopy(_) => ErrorClass::Safety,
            Self::Mirror(_) | Self::StaleHeadCopy { .. } => ErrorClass::Mirror,
        }
    }
}

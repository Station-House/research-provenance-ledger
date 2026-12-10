//! What can stop a run, and how serious it is.

use rpl_tlog::{
    Checkpoint, LeafIndex, ReceiptError, SealAlarm, SealError, SealVerdict, TileError, WitnessError,
};
use thiserror::Error;

use crate::{io::HttpError, tokens::TokenError};

/// How serious a [`PublishError`] is, and what the host should do (the CLI's exit codes,
/// [`ErrorClass::exit_code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorClass {
    /// Something transient (the network, an authority, the log's availability): nothing unsafe
    /// happened, and the next scheduled run tries again. Exit code 2.
    Transient,
    /// The sequencer refused the seal request (`409`, `422`, …): reported, not retried. A `409`
    /// is expected now and then (a concurrent run, or a seal lost after the floor moved); a
    /// repeated one, or a `422`, needs an operator. Exit code 3.
    Refused,
    /// **A safety alarm**: the log served something inconsistent with the mirror or with
    /// itself, a seal record didn't count, or the log's scan raised an alarm. Nothing was
    /// mirrored; a person must look before anything else is published. Exit code 4.
    Safety,
    /// The mirror couldn't be read or written, or refused an update. Exit code 5.
    Mirror,
}

impl ErrorClass {
    /// The CLI's exit code for this class (0 is success, 1 a usage or configuration error).
    #[must_use]
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Transient => 2,
            Self::Refused => 3,
            Self::Safety => 4,
            Self::Mirror => 5,
        }
    }
}

/// Why [`crate::seal_once`] or [`crate::check_mirror`] stopped. Whatever the error, nothing was
/// mirrored after it: the mirror is written only as a run's last step, after every check.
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
    /// No valid token set: too few authorities, or too large a record. Nothing was sent.
    #[error("tokens: {0}")]
    Tokens(#[from] TokenError),
    /// No randomness.
    #[error("entropy: {0}")]
    Entropy(String),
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
    /// The sequencer refused the seal request. Not retried.
    #[error("POST /seal refused with {status}: {message}")]
    SealRefused {
        /// The status: `409` (a seal in progress, or `size(S)` not above the sequencer's floor),
        /// `422` (the request failed the sequencer's checks), or another non-`200`, non-`503`.
        status: u16,
        /// The sequencer's message (its first line, at most 200 characters).
        message: String,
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
    /// No consistency proof from `old` to `new` (from `new`'s tiles): a fork, or tiles that
    /// don't match `new`'s signed root.
    #[error("size {} (root mismatch) is not a prefix of size {}", .old.size, .new.size)]
    Inconsistent {
        /// The older checkpoint (the mirror's head, or the sealed checkpoint).
        old: Box<Checkpoint>,
        /// The newer.
        new: Box<Checkpoint>,
    },
    /// The log's tiles are inconsistent with its signed checkpoint, or malformed.
    #[error("tiles: {0}")]
    Tiles(TileError),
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
    #[error("the seal record at {index} doesn't count: {verdict:?}")]
    RecordNotCounted {
        /// The record's leaf index.
        index: LeafIndex,
        /// What the scan made of it (`None`: the scan found no counted record there).
        verdict: Option<Box<SealVerdict>>,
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
    /// The mirror failed or refused the update.
    #[error("mirror: {0}")]
    Mirror(String),
}

impl PublishError {
    /// How serious it is.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Http { .. }
            | Self::LogStatus { .. }
            | Self::Tokens(_)
            | Self::Entropy(_)
            | Self::NotCovered { .. } => ErrorClass::Transient,
            Self::SealRefused { .. } => ErrorClass::Refused,
            Self::BadCheckpoint(_)
            | Self::BadMirrorHead(_)
            | Self::Rollback { .. }
            | Self::Inconsistent { .. }
            | Self::Tiles(_)
            | Self::Scan(_)
            | Self::ScanFailed(_)
            | Self::ScanAlarms(_)
            | Self::BadReceipt(_)
            | Self::Receipt(_)
            | Self::RecordMismatch { .. }
            | Self::RecordNotCounted { .. }
            | Self::MirroredWithoutSeal { .. }
            | Self::MirrorCorrupt(_) => ErrorClass::Safety,
            Self::Mirror(_) => ErrorClass::Mirror,
        }
    }
}

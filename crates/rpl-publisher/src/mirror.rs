//! The checkpoint mirror the publisher writes (SPEC §7.3): where it lives is the host's choice
//! (a directory under a Git working tree, an R2 bucket, both), so it is a trait.
//!
//! # Contract
//!
//! A mirror holds signed checkpoint notes, at most one per tree size, never modified or
//! deleted, and a **head**: the latest. [`Mirror::publish`] must be atomic and must refuse,
//! changing nothing,
//!
//! - unless the current head is exactly [`HeadUpdate::previous`] (compare and swap: a concurrent
//!   writer, or a head edited behind the publisher's back, is refused, not overwritten);
//! - unless [`HeadUpdate::consistency`] proves that the new checkpoint extends the previous head
//!   ([`check_update`]; the publisher has already checked it against the log's tiles, and the
//!   mirror checks it again, so no caller can append a fork);
//! - a note whose text isn't the update's checkpoint;
//! - a different checkpoint at a size the mirror already holds.
//!
//! The compare and swap must hold against concurrent writers too: two overlapping publishes over
//! the same `previous` must not both succeed (a lock, or a conditional write). The immutable
//! entry for the new size must be durable before the head moves to it. A mirror need not verify
//! signatures (the publisher opens every note under the genesis policy before publishing it and
//! when reading the head back).
//!
//! A mirror that keeps a separate copy of the head for readers (`DirMirror`'s `checkpoint` file)
//! exposes it through [`Mirror::published_head`] and brings it back in line with the
//! authoritative head in [`Mirror::repair_head`], after a publish interrupted between the entry
//! and the copy. An interrupted publish leaves the copy missing or byte-identical to an earlier
//! entry, nothing else; a copy that is neither (a changed signature, another checkpoint, garbage,
//! a copy with no entries) is evidence of tampering, which [`Mirror::repair_head`] and
//! [`Mirror::publish`] must refuse to overwrite ([`MirrorRefusal::ForeignHeadCopy`], a safety
//! alarm: see [`Mirror::refusal`]). The defaults suit a mirror whose head has no separate copy.
//!
//! `DirMirror` (the `native` feature) is the reference implementation; its layout is the
//! mirror format.

use core::fmt;

use rpl_tlog::{Checkpoint, Hash, Note, verify_extends};
use thiserror::Error;
use tlog_checkpoint::CheckpointText;

/// A new head for the mirror, and the proof that it extends the current one.
#[derive(Clone, Copy, Debug)]
pub struct HeadUpdate<'a> {
    /// The head the publisher read and verified (`None`: the mirror is empty).
    pub previous: Option<&'a Checkpoint>,
    /// The new head's checkpoint.
    pub checkpoint: &'a Checkpoint,
    /// The new head's signed note, verbatim as the log served it.
    pub note: &'a [u8],
    /// The consistency proof from `previous` to `checkpoint` (empty with no previous head).
    pub consistency: &'a [Hash],
}

/// Why a mirror refused an update.
#[non_exhaustive]
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MirrorRefusal {
    /// The current head isn't the update's `previous`.
    #[error("the mirror's head moved (expected size {expected:?}, found size {found:?})")]
    HeadMoved {
        /// The update's `previous` size.
        expected: Option<u64>,
        /// The current head's size.
        found: Option<u64>,
    },
    /// The proof doesn't show the new checkpoint extending the head.
    #[error("the new checkpoint doesn't extend the head")]
    NotAnExtension,
    /// The note's text isn't the update's checkpoint.
    #[error("the note isn't the update's checkpoint")]
    NoteMismatch,
    /// A different checkpoint is already mirrored at this size.
    #[error("a different checkpoint is already mirrored at size {0}")]
    SizeTaken(u64),
    /// The readers' copy of the head is present but byte-identical to no mirrored entry (or
    /// there is no entry): not what an interrupted publish leaves, so it is kept as evidence,
    /// not overwritten. A safety alarm ([`crate::PublishError::BadHeadCopy`]).
    #[error(
        "the readers' copy of the head ({len} bytes) is byte-identical to no mirrored entry: \
         refusing to overwrite it"
    )]
    ForeignHeadCopy {
        /// The copy's length (as read, capped just above the largest note).
        len: usize,
    },
}

/// A checkpoint mirror. See the [module documentation](self) for the contract.
#[allow(async_fn_in_trait)]
pub trait Mirror {
    /// A storage error or a refusal.
    type Error: fmt::Display;

    /// The head's signed note, or `None` for an empty mirror.
    ///
    /// # Errors
    ///
    /// A storage error.
    async fn head(&self) -> Result<Option<Vec<u8>>, Self::Error>;

    /// Every mirrored note, in increasing size.
    ///
    /// # Errors
    ///
    /// A storage error.
    async fn history(&self) -> Result<Vec<Vec<u8>>, Self::Error>;

    /// Publishes a new head, atomically, or refuses. A mirror with a readers' copy of the head
    /// refuses with [`MirrorRefusal::ForeignHeadCopy`] if that copy is present and
    /// byte-identical to no entry.
    ///
    /// # Errors
    ///
    /// A storage error or a [`MirrorRefusal`].
    async fn publish(&self, update: &HeadUpdate<'_>) -> Result<(), Self::Error>;

    /// The [`MirrorRefusal`] `error` carries, if it is one, so the publisher can classify it
    /// ([`MirrorRefusal::ForeignHeadCopy`] is a safety alarm; any other mirror error is a mirror
    /// fault). A mirror whose errors can carry [`MirrorRefusal::ForeignHeadCopy`] must
    /// implement it. The default is `None`.
    fn refusal(error: &Self::Error) -> Option<&MirrorRefusal> {
        let _ = error;
        None
    }

    /// The head as readers of the mirror see it, if the mirror keeps a copy separate from its
    /// entries (`DirMirror`: the `checkpoint` file), or `None` if there is none. It should be
    /// byte-identical to [`Mirror::head`]; [`crate::check_mirror`] checks that it is. The default
    /// is [`Mirror::head`] itself.
    ///
    /// # Errors
    ///
    /// A storage error.
    async fn published_head(&self) -> Result<Option<Vec<u8>>, Self::Error> {
        self.head().await
    }

    /// Makes the readers' copy of the head ([`Mirror::published_head`]) byte-identical to
    /// `verified`, the head the publisher read from [`Mirror::head`] and opened under the genesis
    /// policy, if it is missing or byte-identical to an earlier entry (a publish interrupted
    /// between the entry and the copy). Must be atomic like [`Mirror::publish`], and refuse,
    /// changing nothing, if the head is no longer exactly `verified`, or if the copy is present
    /// and byte-identical to no entry (tampering, not an interruption: never overwritten).
    /// Returns whether anything was rewritten. The default does nothing.
    ///
    /// # Errors
    ///
    /// A storage error, [`MirrorRefusal::HeadMoved`] or [`MirrorRefusal::ForeignHeadCopy`].
    async fn repair_head(&self, verified: &[u8]) -> Result<bool, Self::Error> {
        let _ = verified;
        Ok(false)
    }
}

/// The checkpoint a signed note states, **without** verifying any signature: for a mirror's own
/// bookkeeping only.
#[must_use]
pub fn note_checkpoint(note: &[u8]) -> Option<Checkpoint> {
    let note = Note::from_bytes(note).ok()?;
    let text = CheckpointText::from_bytes(note.text()).ok()?;
    Some(Checkpoint::from_text(&text))
}

/// The checks every [`Mirror::publish`] makes against its current head `current`: the head is
/// the update's `previous`, the note states the update's checkpoint, and the proof shows the new
/// checkpoint extending the head (any first head is accepted into an empty mirror).
///
/// # Errors
///
/// [`MirrorRefusal::HeadMoved`], [`MirrorRefusal::NoteMismatch`] or
/// [`MirrorRefusal::NotAnExtension`].
pub fn check_update(
    current: Option<&Checkpoint>,
    update: &HeadUpdate<'_>,
) -> Result<(), MirrorRefusal> {
    if current != update.previous {
        return Err(MirrorRefusal::HeadMoved {
            expected: update.previous.map(|c| c.size),
            found: current.map(|c| c.size),
        });
    }
    if note_checkpoint(update.note).as_ref() != Some(update.checkpoint) {
        return Err(MirrorRefusal::NoteMismatch);
    }
    if let Some(prev) = update.previous
        && !verify_extends(prev, update.checkpoint, update.consistency)
    {
        return Err(MirrorRefusal::NotAnExtension);
    }
    Ok(())
}

//! The checkpoint mirror (SPEC §7.3): an append-only, public list of signed checkpoint notes.
//!
//! Readers open each entry with their [`crate::WitnessPolicy`] and hand the slice (full from `0`,
//! or incremental from the pinned head) to [`crate::ClientState::compare`], which pins what it has
//! seen. Who operates the mirror matters: the guarantees assume the log's operator has submit
//! rights at most (A-mirror). A mirror the operator administers (for example a Git repository it
//! owns) is detectable only by clients that pinned an earlier head; a first-time reader can't tell
//! a rewrite.

/// Reading a mirror.
pub trait CheckpointMirror {
    /// A transport or storage error.
    type Error;

    /// The signed checkpoint notes at positions `start..`, in publication order.
    ///
    /// # Errors
    ///
    /// A transport or storage error.
    fn entries_from(&self, start: u64) -> Result<Vec<Vec<u8>>, Self::Error>;
}

/// Publishing to a mirror.
pub trait MirrorPublisher {
    /// A transport or storage error.
    type Error;

    /// Appends a signed checkpoint note and returns its position.
    ///
    /// # Errors
    ///
    /// A transport or storage error.
    fn publish(&self, signed_checkpoint: &[u8]) -> Result<u64, Self::Error>;
}

/// The path of the mirror entry at `position` in a Git-hosted mirror: one file per entry, never
/// modified or deleted, so the repository's history shows any rewrite.
#[must_use]
pub fn git_entry_path(position: u64) -> String {
    format!("checkpoints/{position:012}")
}

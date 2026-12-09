//! Checkpoints and consistency between them.

use tlog_checkpoint::CheckpointText;
use tlog_core::{EMPTY_HASH, Hash, verify_consistency_proof};

/// A log checkpoint: the log's origin line, its tree size and its Merkle root (RFC 6962).
///
/// The model's `Cp` is `(size, root)` with the root an ideal hash of the history; here the root is
/// a real SHA-256 Merkle root, and the consistency relation is a checked proof
/// ([`verify_extends`]).
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Checkpoint {
    /// The log's origin line (C2SP `tlog-checkpoint`), which names the log.
    pub origin: String,
    /// The number of entries in the tree.
    pub size: u64,
    /// The Merkle tree hash of the first `size` entries.
    #[cfg_attr(feature = "serde", serde(with = "crate::hash_serde"))]
    pub root: Hash,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for Checkpoint {}

impl Checkpoint {
    /// The empty tree of the log named `origin` (the model's `GENESIS`).
    #[must_use]
    pub fn genesis(origin: &str) -> Self {
        Self {
            origin: origin.to_owned(),
            size: 0,
            root: EMPTY_HASH,
        }
    }

    /// The checkpoint a parsed checkpoint note's text states.
    #[must_use]
    pub fn from_text(text: &CheckpointText) -> Self {
        Self {
            origin: text.origin().to_owned(),
            size: text.size(),
            root: *text.hash(),
        }
    }
}

/// Whether `proof` shows that `new` extends `old`: both name the same log, `old.size ≤ new.size`,
/// and the first `old.size` entries of `new`'s tree hash to `old.root`.
///
/// This is the model's `proof(old, new)` (`prefixOf`). Equal sizes need equal roots and an empty
/// proof; an empty tree (`size == 0`) must have root [`EMPTY_HASH`] and is extended by every valid
/// checkpoint of its log.
#[must_use]
pub fn verify_extends(old: &Checkpoint, new: &Checkpoint, proof: &[Hash]) -> bool {
    if old.origin != new.origin || old.size > new.size {
        return false;
    }
    verify_consistency_proof(proof, new.size, new.root, old.size, old.root).is_ok()
}

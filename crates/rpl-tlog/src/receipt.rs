//! Signed inclusion receipts and the maximum merge delay (SPEC §7.1, O9a).
//!
//! A receipt is the sequencer's signed promise that an entry has leaf index `leaf_index` and will
//! be in a mirrored checkpoint by `merge_deadline`. An entry receipted but not included by then is
//! an attributable fault: the receipt is the evidence.

use signed_note::NoteVerifier;
use tlog_core::{Hash, LeafIndex, verify_inclusion_proof};

use crate::{UnixMillis, checkpoint::Checkpoint};

/// A signed inclusion receipt.
#[derive(Clone, Debug, PartialEq)]
pub struct Receipt {
    /// The log's origin line.
    pub origin: String,
    /// The entry's leaf index.
    pub leaf_index: LeafIndex,
    /// The entry's leaf hash (RFC 6962 `record_hash` of its bytes).
    pub entry_hash: Hash,
    /// When the sequencer accepted it.
    pub sequenced_at: UnixMillis,
    /// When it must be in a mirrored checkpoint: `sequenced_at + P_mmd`.
    pub merge_deadline: UnixMillis,
    /// The sequencer's signature over [`Receipt::signed_text`].
    pub signature: Vec<u8>,
}

impl Receipt {
    /// The text the sequencer signs (format `rpl-receipt/v1`; fixed by the first release).
    #[must_use]
    pub fn signed_text(&self) -> Vec<u8> {
        todo!("rpl-receipt/v1 encoding")
    }

    /// Whether the log's key signed this receipt.
    #[must_use]
    pub fn verify(&self, _log: &dyn NoteVerifier) -> bool {
        todo!("rpl-receipt/v1 signature check")
    }
}

/// Where a receipted entry stands against a checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptStatus {
    /// The checkpoint includes the entry (the inclusion proof verified).
    Included,
    /// Not shown included yet, and the deadline hasn't passed.
    Pending,
    /// Not shown included and the deadline has passed: an attributable fault, if `cp` is the
    /// latest mirrored checkpoint.
    Overdue,
}

/// Whether `cp`, with `inclusion` (an inclusion proof of the receipt's leaf in `cp`), includes
/// the receipted entry; if not, whether its deadline has passed at `now`.
#[must_use]
pub fn receipt_status(
    receipt: &Receipt,
    cp: &Checkpoint,
    inclusion: Option<&[Hash]>,
    now: UnixMillis,
) -> ReceiptStatus {
    let included = receipt.origin == cp.origin
        && receipt.leaf_index < cp.size
        && inclusion.is_some_and(|proof| {
            verify_inclusion_proof(
                &proof.to_vec(),
                cp.size,
                cp.root,
                receipt.leaf_index,
                receipt.entry_hash,
            )
            .is_ok()
        });
    if included {
        ReceiptStatus::Included
    } else if now > receipt.merge_deadline {
        ReceiptStatus::Overdue
    } else {
        ReceiptStatus::Pending
    }
}

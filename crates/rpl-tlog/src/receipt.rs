//! Signed inclusion receipts and the maximum merge delay (SPEC §7.1, O9a).
//!
//! A receipt is the sequencer's signed promise (`rpl-receipt/v1`, encoded as a C2SP signed note
//! signed by a log key) that an entry has leaf index `leaf_index` and will be in a mirrored
//! checkpoint by `merge_deadline`. An entry receipted but not included by then is an attributable
//! fault: the signed receipt note is the evidence.

use base64::{Engine, prelude::BASE64_STANDARD};
use signed_note::{Note, NoteError, NoteSigner};
use thiserror::Error;
use tlog_core::{Hash, LeafIndex, verify_inclusion_proof};

use crate::{
    UnixMillis,
    witness::{CosignedCheckpoint, WitnessPolicy},
};

const RECEIPT_VERSION: &str = "rpl-receipt/v1";

/// Why signing or opening a [`Receipt`] failed.
#[derive(Debug, Error)]
pub enum ReceiptError {
    /// The signed note failed to parse or sign.
    #[error("signed note: {0}")]
    Note(#[from] NoteError),
    /// The receipt text does not conform to `rpl-receipt/v1`.
    #[error("malformed receipt text")]
    MalformedReceipt,
    /// The receipt names another log.
    #[error("origin mismatch: expected {expected}, got {got}")]
    OriginMismatch {
        /// The origin the policy is for.
        expected: String,
        /// The origin the receipt states.
        got: String,
    },
    /// No valid signature from any of the policy's log keys is present.
    #[error("missing the log's signature")]
    MissingLogSignature,
}

/// A signed inclusion receipt (`rpl-receipt/v1`).
///
/// Receivers obtain a `Receipt` through [`Receipt::open`], which verifies the log's signature
/// against a [`WitnessPolicy`] before returning it. Sequencers build the fields and call
/// [`Receipt::sign`] to produce the C2SP signed note bytes.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Receipt {
    /// The log's origin line.
    pub origin: String,
    /// The entry's leaf index.
    pub leaf_index: LeafIndex,
    /// The entry's leaf hash (RFC 6962 `record_hash` of its bytes).
    #[cfg_attr(feature = "serde", serde(with = "crate::hash_serde"))]
    pub entry_hash: Hash,
    /// When the sequencer accepted it.
    pub sequenced_at: UnixMillis,
    /// When it must be in a mirrored checkpoint: at most `sequenced_at + P_mmd`.
    pub merge_deadline: UnixMillis,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for Receipt {}

fn parse_decimal_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

impl Receipt {
    /// The `rpl-receipt/v1` note text signed by the log:
    ///
    /// ```text
    /// rpl-receipt/v1
    /// <origin>
    /// <leaf_index>
    /// <base64 entry_hash>
    /// <sequenced_at ms>
    /// <merge_deadline ms>
    /// ```
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{RECEIPT_VERSION}\n{}\n{}\n{}\n{}\n{}\n",
            self.origin,
            self.leaf_index,
            BASE64_STANDARD.encode(self.entry_hash.0),
            self.sequenced_at,
            self.merge_deadline,
        )
    }

    /// Encodes and signs this receipt as a C2SP signed note using `signer`.
    ///
    /// # Errors
    ///
    /// [`ReceiptError::MalformedReceipt`] if `origin` is empty or contains a newline, or
    /// [`ReceiptError::Note`] if note construction or signing fails.
    pub fn sign(&self, signer: &dyn NoteSigner) -> Result<Vec<u8>, ReceiptError> {
        if self.origin.is_empty() || self.origin.contains('\n') || self.origin.contains('\r') {
            return Err(ReceiptError::MalformedReceipt);
        }
        let text = self.to_text();
        let mut note = Note::new(text.as_bytes(), &[])?;
        note.add_sigs(&[signer])?;
        Ok(note.to_bytes())
    }

    /// Parses a `rpl-receipt/v1` signed note and verifies it against `policy`'s log keys.
    ///
    /// # Errors
    ///
    /// [`ReceiptError::Note`] if the signed note framing is invalid,
    /// [`ReceiptError::MalformedReceipt`] if the text is not valid `rpl-receipt/v1`,
    /// [`ReceiptError::OriginMismatch`] if the receipt names another log, or
    /// [`ReceiptError::MissingLogSignature`] if no configured log key validly signed the note.
    pub fn open(bytes: &[u8], policy: &WitnessPolicy) -> Result<Self, ReceiptError> {
        let note = Note::from_bytes(bytes)?;
        let text = std::str::from_utf8(note.text()).map_err(|_| ReceiptError::MalformedReceipt)?;
        let body = text
            .strip_suffix('\n')
            .ok_or(ReceiptError::MalformedReceipt)?;
        let mut lines = body.split('\n');
        let version = lines.next().ok_or(ReceiptError::MalformedReceipt)?;
        let origin = lines.next().ok_or(ReceiptError::MalformedReceipt)?;
        let leaf_str = lines.next().ok_or(ReceiptError::MalformedReceipt)?;
        let hash_str = lines.next().ok_or(ReceiptError::MalformedReceipt)?;
        let seq_str = lines.next().ok_or(ReceiptError::MalformedReceipt)?;
        let deadline_str = lines.next().ok_or(ReceiptError::MalformedReceipt)?;
        if lines.next().is_some() || version != RECEIPT_VERSION || origin.is_empty() {
            return Err(ReceiptError::MalformedReceipt);
        }
        let leaf_index = parse_decimal_u64(leaf_str).ok_or(ReceiptError::MalformedReceipt)?;
        let hash_bytes = BASE64_STANDARD
            .decode(hash_str)
            .map_err(|_| ReceiptError::MalformedReceipt)?;
        let entry_hash = Hash(
            hash_bytes
                .try_into()
                .map_err(|_| ReceiptError::MalformedReceipt)?,
        );
        let sequenced_at = parse_decimal_u64(seq_str).ok_or(ReceiptError::MalformedReceipt)?;
        let merge_deadline =
            parse_decimal_u64(deadline_str).ok_or(ReceiptError::MalformedReceipt)?;

        if origin != policy.origin() {
            return Err(ReceiptError::OriginMismatch {
                expected: policy.origin().to_owned(),
                got: origin.to_owned(),
            });
        }
        if !policy.verify_log_note(&note) {
            return Err(ReceiptError::MissingLogSignature);
        }
        Ok(Self {
            origin: origin.to_owned(),
            leaf_index,
            entry_hash,
            sequenced_at,
            merge_deadline,
        })
    }

    /// Checks the sequencer's receipt terms at issuance time: `merge_deadline ≤ sequenced_at +
    /// p_mmd_ms` and `|sequenced_at − now| ≤ skew_ms`.
    ///
    /// Submitters should reject a receipt that fails this check before relying on it: otherwise a
    /// misbehaving sequencer could set `merge_deadline` arbitrarily far in the future.
    #[must_use]
    pub fn check_terms(&self, p_mmd_ms: u64, now: UnixMillis, skew_ms: u64) -> bool {
        u128::from(self.merge_deadline) <= u128::from(self.sequenced_at) + u128::from(p_mmd_ms)
            && self.sequenced_at.abs_diff(now) <= skew_ms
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
/// the receipted entry; if not, whether its deadline has passed.
///
/// For a witnessed `cp`, [`ReceiptStatus::Overdue`] is returned only when `cp` does not include
/// the entry **and** witness time has passed the deadline (`cp.latest_cosign_time() >
/// receipt.merge_deadline`), preventing false alarms against older checkpoints. For an unwitnessed
/// `cp` (v1, no cosignatures), `Overdue` is judged by `now > receipt.merge_deadline`; in that case
/// the caller must ensure `cp` is the latest mirrored checkpoint. A checkpoint from another log
/// always yields [`ReceiptStatus::Pending`].
#[must_use]
pub fn receipt_status(
    receipt: &Receipt,
    cp: &CosignedCheckpoint,
    inclusion: Option<&[Hash]>,
    now: UnixMillis,
) -> ReceiptStatus {
    let head = cp.checkpoint();
    if receipt.origin != head.origin {
        return ReceiptStatus::Pending;
    }
    let included = receipt.leaf_index < head.size
        && inclusion.is_some_and(|proof| {
            verify_inclusion_proof(
                &proof.to_vec(),
                head.size,
                head.root,
                receipt.leaf_index,
                receipt.entry_hash,
            )
            .is_ok()
        });
    if included {
        return ReceiptStatus::Included;
    }
    let past_deadline = match cp.latest_cosign_time() {
        Some(t) => t > receipt.merge_deadline,
        None => now > receipt.merge_deadline,
    };
    if past_deadline {
        ReceiptStatus::Overdue
    } else {
        ReceiptStatus::Pending
    }
}

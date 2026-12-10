//! Signed inclusion receipts, signed once per sequencing batch, and the maximum merge delay
//! (SPEC §7.1, O9a).
//!
//! The sequencer accepts entries in batches. For each batch it signs one **receipt batch**
//! (`rpl-receipt-batch/v1`, a C2SP signed note with a kind-2 composite log signature under the
//! log's [`crate::LogBinding`], the same `ctx` as its checkpoints, [`crate::composite`]) over the
//! batch's Merkle root, and each entry's [`Receipt`] is that signed
//! batch plus the entry's index, its leaf hash and an inclusion proof into the batch root. This
//! keeps the slow SLH-DSA signing off each entry's path. The receipt is the sequencer's signed
//! promise that the entry has its leaf index and will be in a mirrored checkpoint by
//! `merge_deadline`; an entry receipted but not included by then is an attributable fault, and
//! the signed batch note with the inclusion proof is the evidence.
//!
//! # The batch note
//!
//! The note's text, signed with kind 2:
//!
//! ```text
//! rpl-receipt-batch/v1
//! <origin>
//! <first_index>
//! <count>
//! <base64 batch_root>
//! <sequenced_at ms>
//! <merge_deadline ms>
//! ```
//!
//! Each line ends with a newline (so the text ends with one). Numbers are unsigned decimal
//! without leading zeros (`0` itself is allowed), at most `u64::MAX`; `base64` is the standard
//! alphabet with padding, of exactly 32 bytes. `count ≥ 1`, and `first_index + count` doesn't
//! overflow a `u64`.
//!
//! # The batch root
//!
//! `batch_root` is the RFC 6962 Merkle tree hash (RFC 9162 §2.1.1) over the leaf hashes of the
//! batch's entries `first_index .. first_index + count`, in order: an independent tree of `count`
//! leaves, not a subtree of the log. A leaf hash is the entry's `tlog-tiles` leaf hash,
//! `SHA-256(0x00 ‖ entry)`, used as the tree's leaf as it is (not hashed again); interior nodes
//! are `SHA-256(0x01 ‖ left ‖ right)`. Entry `i`'s inclusion proof is the RFC 9162 §2.1.3 audit
//! path for leaf `i − first_index` in that tree. [`BatchTree`] builds both.
//!
//! # The receipt wire format (`rpl-entry-receipt/v1`)
//!
//! How one entry's receipt travels, for example as the sequencer's `add-entry` response body
//! ([`Receipt::to_wire`], [`Receipt::from_wire`], [`ReceiptWire`]):
//!
//! ```text
//! rpl-entry-receipt/v1
//! <leaf_index>
//! <base64 entry_hash>
//! <n>
//! <base64 proof[0]>
//! …
//! <base64 proof[n − 1]>
//!
//! <the signed rpl-receipt-batch/v1 note, verbatim>
//! ```
//!
//! - Every header line ends with a newline; after the `n` proof lines comes one empty line (a
//!   single `\n`), and the rest of the bytes, to the end, are the signed batch note exactly as the
//!   sequencer signed it (its text, the blank line, its signature lines, each ending with a
//!   newline).
//! - `leaf_index` and `n` are unsigned decimal without leading zeros (`0` itself is allowed);
//!   `leaf_index` is at most `u64::MAX`, and `0 ≤ n ≤ 64` ([`MAX_WIRE_PROOF_LEN`], the longest RFC
//!   9162 inclusion proof in a tree of up to `u64::MAX` leaves, and the bound [`Receipt::open`]
//!   applies).
//! - `entry_hash` (the entry's leaf hash, `SHA-256(0x00 ‖ entry)`) and each `proof[i]` are 32
//!   bytes in standard base64 with padding: exactly 44 characters, canonical (they re-encode to
//!   the same characters).
//! - The note must parse as a C2SP signed note that re-serializes to the same bytes, so there is
//!   no trailing byte, missing newline or alternative encoding anywhere, and its text must be a
//!   well-formed `rpl-receipt-batch/v1` batch ([`ReceiptBatch::from_text`]: at most
//!   [`MAX_BODY_LEN`] bytes, all a composite signature covers). The whole note is at most
//!   [`MAX_WIRE_NOTE_LEN`] bytes (`signed_note`'s own limit), so a wire receipt is at most
//!   [`MAX_RECEIPT_WIRE_LEN`] bytes.
//!
//! Parsing ([`ReceiptWire::from_bytes`]) checks only this syntax; opening
//! ([`ReceiptWire::open`], [`Receipt::from_wire`]) then verifies the batch note's kind-2 log
//! signature against a [`WitnessPolicy`] and the inclusion proof into the batch root, exactly as
//! [`Receipt::open`] does. `crates/rpl-tlog/tests/vectors/entry-receipt-v1.txt` holds a full
//! vector.

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_sig::rand_core::CryptoRng;
use signed_note::{Note, NoteError};
use thiserror::Error;
use tlog_core::{
    Hash, HashReader, LeafIndex, Proof, TlogError, inclusion_proof, stored_hashes_for_record_hash,
    tree_hash, verify_inclusion_proof,
};

use crate::{
    UnixMillis,
    composite::{CompositeError, LogBinding, LogSigner, MAX_BODY_LEN, SignatureKind},
    genesis::MAX_PROOF_LEN,
    time::{AttestedTimes, checkpoint_time},
    witness::WitnessPolicy,
};

/// The first line of a receipt-batch note.
pub const RECEIPT_BATCH_VERSION: &str = "rpl-receipt-batch/v1";

/// The first line of a wire receipt ([`ReceiptWire`]).
pub const RECEIPT_WIRE_VERSION: &str = "rpl-entry-receipt/v1";

/// The most proof hashes a wire receipt carries: the longest RFC 9162 inclusion proof in a tree
/// of up to `u64::MAX` leaves, and the bound [`Receipt::open`] applies.
pub const MAX_WIRE_PROOF_LEN: usize = MAX_PROOF_LEN;

/// The longest signed batch note a wire receipt carries (`signed_note`'s own limit on a note).
pub const MAX_WIRE_NOTE_LEN: usize = 1_000_000;

/// The longest wire receipt: the longest header (version, a 20-digit index, the entry hash, a
/// two-digit count, [`MAX_WIRE_PROOF_LEN`] hashes, the empty line) plus [`MAX_WIRE_NOTE_LEN`].
pub const MAX_RECEIPT_WIRE_LEN: usize =
    RECEIPT_WIRE_VERSION.len() + 1 + 21 + 45 + 3 + 45 * MAX_WIRE_PROOF_LEN + 1 + MAX_WIRE_NOTE_LEN;

/// Why building, signing or opening a receipt failed.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ReceiptError {
    /// The signed note failed to parse or build.
    #[error("signed note: {0}")]
    Note(#[from] NoteError),
    /// Signing failed.
    #[error("signing: {0}")]
    Sign(#[from] CompositeError),
    /// The batch text doesn't conform to `rpl-receipt-batch/v1`, or the batch is empty.
    #[error("malformed receipt batch")]
    MalformedBatch,
    /// The batch names another log.
    #[error("origin mismatch: expected {expected}, got {got}")]
    OriginMismatch {
        /// The origin the policy is for.
        expected: String,
        /// The origin the batch states.
        got: String,
    },
    /// No valid kind-2 signature from any of the log's keys is present.
    #[error("missing the log's signature")]
    MissingLogSignature,
    /// The entry's index isn't in the batch's range.
    #[error("index {index} is outside the batch")]
    NotInBatch {
        /// The entry's index.
        index: LeafIndex,
    },
    /// The inclusion proof doesn't lead from the entry's leaf hash to the batch root.
    #[error("invalid inclusion proof into the batch root")]
    InvalidProof,
    /// The bytes don't conform to the receipt wire format (`rpl-entry-receipt/v1`).
    #[error("malformed wire receipt")]
    MalformedWire,
}

/// A receipt batch: the sequencer's signed statement over one batch of entries.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ReceiptBatch {
    /// The log's origin line.
    pub origin: String,
    /// The batch's first leaf index.
    pub first_index: LeafIndex,
    /// The number of entries in the batch (at least 1).
    pub count: u64,
    /// The RFC 6962 Merkle tree hash of the batch's leaf hashes.
    #[cfg_attr(feature = "serde", serde(with = "crate::hash_serde"))]
    pub batch_root: Hash,
    /// When the sequencer accepted the batch.
    pub sequenced_at: UnixMillis,
    /// When its entries must be in a mirrored checkpoint: at most `sequenced_at + P_mmd`.
    pub merge_deadline: UnixMillis,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for ReceiptBatch {}

fn parse_decimal_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

fn valid_origin(origin: &str) -> bool {
    !origin.is_empty() && !origin.contains('\n') && !origin.contains('\r')
}

impl ReceiptBatch {
    /// The batch note's text (see the [module documentation](self)).
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{RECEIPT_BATCH_VERSION}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.origin,
            self.first_index,
            self.count,
            BASE64_STANDARD.encode(self.batch_root.0),
            self.sequenced_at,
            self.merge_deadline,
        )
    }

    /// Parses a batch note's text, strictly.
    ///
    /// # Errors
    ///
    /// [`ReceiptError::MalformedBatch`].
    pub fn from_text(text: &[u8]) -> Result<Self, ReceiptError> {
        let bad = || ReceiptError::MalformedBatch;
        // Longer than a composite signature can cover: never a valid batch.
        if text.len() > MAX_BODY_LEN {
            return Err(bad());
        }
        let text = std::str::from_utf8(text).map_err(|_| bad())?;
        let body = text.strip_suffix('\n').ok_or_else(bad)?;
        // Seven lines, read lazily: nothing is allocated for a text with more.
        let mut lines = body.split('\n');
        let mut next = || lines.next().ok_or_else(bad);
        let [version, origin, first, count, root, seq, deadline] = [
            next()?,
            next()?,
            next()?,
            next()?,
            next()?,
            next()?,
            next()?,
        ];
        if lines.next().is_some() || version != RECEIPT_BATCH_VERSION || !valid_origin(origin) {
            return Err(bad());
        }
        // 32 bytes are 44 base64 characters with padding.
        if root.len() != 44 {
            return Err(bad());
        }
        let root = BASE64_STANDARD.decode(root).map_err(|_| bad())?;
        let batch = Self {
            origin: origin.to_owned(),
            first_index: parse_decimal_u64(first).ok_or_else(bad)?,
            count: parse_decimal_u64(count).ok_or_else(bad)?,
            batch_root: Hash(root.try_into().map_err(|_| bad())?),
            sequenced_at: parse_decimal_u64(seq).ok_or_else(bad)?,
            merge_deadline: parse_decimal_u64(deadline).ok_or_else(bad)?,
        };
        batch.check_shape()?;
        Ok(batch)
    }

    fn check_shape(&self) -> Result<(), ReceiptError> {
        if !valid_origin(&self.origin)
            || self.count == 0
            || self.first_index.checked_add(self.count).is_none()
        {
            return Err(ReceiptError::MalformedBatch);
        }
        Ok(())
    }

    /// Signs this batch with the log's `signer` (kind 2) and returns the signed note.
    ///
    /// # Errors
    ///
    /// [`ReceiptError::MalformedBatch`] if the origin is empty or multi-line, `count` is 0, or
    /// `first_index + count` overflows; [`ReceiptError::OriginMismatch`] if `signer` is another
    /// log's; or a signing or note error.
    pub fn sign<R: CryptoRng>(&self, signer: &LogSigner<R>) -> Result<Vec<u8>, ReceiptError> {
        self.check_shape()?;
        if signer.name().as_str() != self.origin {
            return Err(ReceiptError::OriginMismatch {
                expected: signer.name().as_str().to_owned(),
                got: self.origin.clone(),
            });
        }
        let text = self.to_text();
        let line = signer.sign_line(SignatureKind::ReceiptBatch, text.as_bytes())?;
        Ok(Note::new(text.as_bytes(), &[line])?.to_bytes())
    }

    /// Parses a signed batch note and verifies it against `policy`'s log keys (kind 2).
    ///
    /// # Errors
    ///
    /// [`ReceiptError::Note`], [`ReceiptError::MalformedBatch`], [`ReceiptError::OriginMismatch`]
    /// or [`ReceiptError::MissingLogSignature`].
    pub fn open(note_bytes: &[u8], policy: &WitnessPolicy) -> Result<Self, ReceiptError> {
        let note = Note::from_bytes(note_bytes)?;
        let batch = Self::from_text(note.text())?;
        if batch.origin != policy.origin() {
            return Err(ReceiptError::OriginMismatch {
                expected: policy.origin().to_owned(),
                got: batch.origin,
            });
        }
        if !policy.verify_log_note(&note, SignatureKind::ReceiptBatch) {
            return Err(ReceiptError::MissingLogSignature);
        }
        Ok(batch)
    }

    /// Checks the sequencer's terms at issuance time: `merge_deadline ≤ sequenced_at + p_mmd_ms`
    /// and `|sequenced_at − now| ≤ skew_ms`.
    #[must_use]
    pub fn check_terms(&self, p_mmd_ms: u64, now: UnixMillis, skew_ms: u64) -> bool {
        u128::from(self.merge_deadline) <= u128::from(self.sequenced_at) + u128::from(p_mmd_ms)
            && self.sequenced_at.abs_diff(now) <= skew_ms
    }
}

/// The sequencer's side of a batch: the Merkle tree over its leaf hashes, giving the batch root
/// and each entry's inclusion proof (built with `tlog_core`'s RFC 6962 tree).
#[derive(Clone, Debug)]
pub struct BatchTree {
    stored: Vec<Hash>,
    count: u64,
}

impl HashReader for BatchTree {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|&i| {
                usize::try_from(i)
                    .ok()
                    .and_then(|i| self.stored.get(i).copied())
                    .ok_or(TlogError::BadMath)
            })
            .collect()
    }
}

impl BatchTree {
    /// The tree over `leaf_hashes`, in order.
    ///
    /// # Errors
    ///
    /// [`ReceiptError::MalformedBatch`] if `leaf_hashes` is empty.
    pub fn new(leaf_hashes: &[Hash]) -> Result<Self, ReceiptError> {
        if leaf_hashes.is_empty() {
            return Err(ReceiptError::MalformedBatch);
        }
        let mut tree = Self {
            stored: Vec::with_capacity(2 * leaf_hashes.len()),
            count: 0,
        };
        for &h in leaf_hashes {
            let new = stored_hashes_for_record_hash(tree.count, h, &tree)
                .map_err(|_| ReceiptError::MalformedBatch)?;
            tree.stored.extend(new);
            tree.count += 1;
        }
        Ok(tree)
    }

    /// The number of leaves (at least 1).
    #[must_use]
    pub fn len(&self) -> u64 {
        self.count
    }

    /// Always `false`: a batch has at least one entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The batch root.
    ///
    /// # Panics
    ///
    /// Only on an internal error of `tlog_core`'s hash storage.
    #[must_use]
    pub fn root(&self) -> Hash {
        tree_hash(self.count, self).expect("tree hash of an in-memory batch")
    }

    /// The inclusion proof of the leaf at `offset` (`index − first_index`).
    ///
    /// # Errors
    ///
    /// [`ReceiptError::NotInBatch`] if `offset` is out of range.
    pub fn proof(&self, offset: u64) -> Result<Proof, ReceiptError> {
        if offset >= self.count {
            return Err(ReceiptError::NotInBatch { index: offset });
        }
        inclusion_proof(self.count, offset, self).map_err(|_| ReceiptError::InvalidProof)
    }

    /// The batch these leaves form, for entries starting at `first_index`.
    #[must_use]
    pub fn batch(
        &self,
        origin: &str,
        first_index: LeafIndex,
        sequenced_at: UnixMillis,
        merge_deadline: UnixMillis,
    ) -> ReceiptBatch {
        ReceiptBatch {
            origin: origin.to_owned(),
            first_index,
            count: self.count,
            batch_root: self.root(),
            sequenced_at,
            merge_deadline,
        }
    }
}

/// One entry's verified receipt: the opened batch, the entry's index and leaf hash, and its
/// inclusion proof into the batch root.
///
/// Only [`Receipt::open`] makes one.
#[derive(Clone, Debug, PartialEq)]
pub struct Receipt {
    batch: ReceiptBatch,
    binding: LogBinding,
    genesis_pin: Hash,
    leaf_index: LeafIndex,
    entry_hash: Hash,
    proof: Proof,
    batch_note: Vec<u8>,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for Receipt {}

impl Receipt {
    /// Opens entry `index`'s receipt: verifies the batch note against `policy` (kind 2), that
    /// `index` is in the batch, and that `proof` leads from `entry_hash` at offset `index −
    /// first_index` to the batch root.
    ///
    /// # Errors
    ///
    /// As [`ReceiptBatch::open`], or [`ReceiptError::NotInBatch`] or
    /// [`ReceiptError::InvalidProof`].
    pub fn open(
        batch_note: &[u8],
        index: LeafIndex,
        entry_hash: Hash,
        proof: &[Hash],
        policy: &WitnessPolicy,
    ) -> Result<Self, ReceiptError> {
        let batch = ReceiptBatch::open(batch_note, policy)?;
        let offset = index
            .checked_sub(batch.first_index)
            .filter(|&o| o < batch.count)
            .ok_or(ReceiptError::NotInBatch { index })?;
        if proof.len() > MAX_PROOF_LEN {
            return Err(ReceiptError::InvalidProof);
        }
        let proof = proof.to_vec();
        verify_inclusion_proof(&proof, batch.count, batch.batch_root, offset, entry_hash)
            .map_err(|_| ReceiptError::InvalidProof)?;
        Ok(Self {
            batch,
            binding: policy.binding().clone(),
            genesis_pin: *policy.genesis_pin(),
            leaf_index: index,
            entry_hash,
            proof,
            batch_note: batch_note.to_vec(),
        })
    }

    /// The opened batch.
    #[must_use]
    pub fn batch(&self) -> &ReceiptBatch {
        &self.batch
    }

    /// The log's origin line.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.batch.origin
    }

    /// The pin of the genesis the receipt was opened under.
    #[must_use]
    pub fn genesis_pin(&self) -> &Hash {
        &self.genesis_pin
    }

    /// The binding the receipt was opened under (prefix, key-ID domain, origin, pin).
    #[must_use]
    pub fn binding(&self) -> &LogBinding {
        &self.binding
    }

    /// The entry's leaf index.
    #[must_use]
    pub fn leaf_index(&self) -> LeafIndex {
        self.leaf_index
    }

    /// The entry's leaf hash (`record_hash` of its bytes).
    #[must_use]
    pub fn entry_hash(&self) -> Hash {
        self.entry_hash
    }

    /// The inclusion proof into the batch root.
    #[must_use]
    pub fn proof(&self) -> &[Hash] {
        &self.proof
    }

    /// The signed batch note, as received: with the index, entry hash and proof, the evidence of
    /// a missed deadline.
    #[must_use]
    pub fn batch_note(&self) -> &[u8] {
        &self.batch_note
    }

    /// When the sequencer accepted the entry's batch.
    #[must_use]
    pub fn sequenced_at(&self) -> UnixMillis {
        self.batch.sequenced_at
    }

    /// When the entry must be in a mirrored checkpoint.
    #[must_use]
    pub fn merge_deadline(&self) -> UnixMillis {
        self.batch.merge_deadline
    }

    /// Checks the batch's terms at issuance time ([`ReceiptBatch::check_terms`]):
    /// `merge_deadline ≤ sequenced_at + p_mmd_ms` and `|sequenced_at − now| ≤ skew_ms`.
    ///
    /// Submitters should reject a receipt that fails this check before relying on it: otherwise a
    /// misbehaving sequencer could set `merge_deadline` arbitrarily far in the future.
    #[must_use]
    pub fn check_terms(&self, p_mmd_ms: u64, now: UnixMillis, skew_ms: u64) -> bool {
        self.batch.check_terms(p_mmd_ms, now, skew_ms)
    }
}

impl Receipt {
    /// This receipt in the wire format (`rpl-entry-receipt/v1`, see the
    /// [module documentation](self)): the entry's index, leaf hash and inclusion proof, then the
    /// signed batch note exactly as it was opened.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        // `open` checked that the batch note parses and that the proof has at most
        // `MAX_PROOF_LEN` hashes, so the encoding can't fail.
        encode_wire(
            self.leaf_index,
            self.entry_hash,
            &self.proof,
            &self.batch_note,
        )
    }

    /// Parses a wire receipt strictly ([`ReceiptWire::from_bytes`]) and opens it against `policy`
    /// ([`Receipt::open`]).
    ///
    /// # Errors
    ///
    /// [`ReceiptError::MalformedWire`], or as [`Receipt::open`].
    pub fn from_wire(bytes: &[u8], policy: &WitnessPolicy) -> Result<Self, ReceiptError> {
        ReceiptWire::from_bytes(bytes)?.open(policy)
    }
}

/// A receipt in the wire format (`rpl-entry-receipt/v1`, see the [module documentation](self)),
/// parsed but not verified: what the sequencer assembles and sends, and what a client parses
/// before [`ReceiptWire::open`].
#[derive(Clone, Debug, PartialEq)]
pub struct ReceiptWire {
    /// The entry's leaf index.
    pub leaf_index: LeafIndex,
    /// The entry's leaf hash, `SHA-256(0x00 ‖ entry)`.
    pub entry_hash: Hash,
    /// The entry's inclusion proof into the batch root (at most [`MAX_WIRE_PROOF_LEN`] hashes).
    pub proof: Vec<Hash>,
    /// The signed `rpl-receipt-batch/v1` note, verbatim.
    pub batch_note: Vec<u8>,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for ReceiptWire {}

fn encode_wire(leaf_index: LeafIndex, entry_hash: Hash, proof: &[Hash], note: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 24 + 45 * (proof.len() + 1) + 4 + note.len());
    out.extend_from_slice(RECEIPT_WIRE_VERSION.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(leaf_index.to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(BASE64_STANDARD.encode(entry_hash.0).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(proof.len().to_string().as_bytes());
    out.push(b'\n');
    for h in proof {
        out.extend_from_slice(BASE64_STANDARD.encode(h.0).as_bytes());
        out.push(b'\n');
    }
    out.push(b'\n');
    out.extend_from_slice(note);
    out
}

/// A canonical base64 hash: 44 characters that decode to 32 bytes and re-encode to themselves.
fn parse_wire_hash(line: &[u8]) -> Option<Hash> {
    if line.len() != 44 {
        return None;
    }
    let bytes: [u8; 32] = BASE64_STANDARD.decode(line).ok()?.try_into().ok()?;
    (BASE64_STANDARD.encode(bytes).as_bytes() == line).then_some(Hash(bytes))
}

impl ReceiptWire {
    /// The wire encoding.
    ///
    /// # Errors
    ///
    /// [`ReceiptError::MalformedWire`] if the proof has more than [`MAX_WIRE_PROOF_LEN`] hashes,
    /// or the batch note doesn't parse as a signed note that re-serializes to the same bytes
    /// with a well-formed batch as its text, or is longer than [`MAX_WIRE_NOTE_LEN`]. (The
    /// signature, the origin and the proof are checked only by [`ReceiptWire::open`].)
    pub fn to_bytes(&self) -> Result<Vec<u8>, ReceiptError> {
        if self.proof.len() > MAX_WIRE_PROOF_LEN || !canonical_note(&self.batch_note) {
            return Err(ReceiptError::MalformedWire);
        }
        Ok(encode_wire(
            self.leaf_index,
            self.entry_hash,
            &self.proof,
            &self.batch_note,
        ))
    }

    /// Parses a wire receipt, strictly (see the [module documentation](self)). Nothing is
    /// verified: use [`ReceiptWire::open`].
    ///
    /// # Errors
    ///
    /// [`ReceiptError::MalformedWire`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ReceiptError> {
        let bad = || ReceiptError::MalformedWire;
        if bytes.len() > MAX_RECEIPT_WIRE_LEN {
            return Err(bad());
        }
        let mut rest = bytes;
        // One header line, without its newline; a line must end with one.
        let mut line = || -> Result<&[u8], ReceiptError> {
            let end = rest.iter().position(|&b| b == b'\n').ok_or_else(bad)?;
            let (l, r) = rest.split_at(end);
            rest = &r[1..];
            Ok(l)
        };
        if line()? != RECEIPT_WIRE_VERSION.as_bytes() {
            return Err(bad());
        }
        let decimal = |l: &[u8]| std::str::from_utf8(l).ok().and_then(parse_decimal_u64);
        let leaf_index = decimal(line()?).ok_or_else(bad)?;
        let entry_hash = parse_wire_hash(line()?).ok_or_else(bad)?;
        let n = decimal(line()?)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n <= MAX_WIRE_PROOF_LEN)
            .ok_or_else(bad)?;
        let mut proof = Vec::with_capacity(n);
        for _ in 0..n {
            proof.push(parse_wire_hash(line()?).ok_or_else(bad)?);
        }
        if !line()?.is_empty() {
            return Err(bad());
        }
        let batch_note = rest;
        if !canonical_note(batch_note) {
            return Err(bad());
        }
        Ok(Self {
            leaf_index,
            entry_hash,
            proof,
            batch_note: batch_note.to_vec(),
        })
    }

    /// Opens the receipt against `policy`: [`Receipt::open`] with this receipt's batch note,
    /// index, entry hash and proof.
    ///
    /// # Errors
    ///
    /// As [`Receipt::open`].
    pub fn open(&self, policy: &WitnessPolicy) -> Result<Receipt, ReceiptError> {
        Receipt::open(
            &self.batch_note,
            self.leaf_index,
            self.entry_hash,
            &self.proof,
            policy,
        )
    }
}

/// Whether `note` is at most [`MAX_WIRE_NOTE_LEN`] bytes, parses as a signed note whose text is
/// a well-formed `rpl-receipt-batch/v1` batch ([`ReceiptBatch::from_text`], which also bounds it
/// by [`MAX_BODY_LEN`]), and re-serializes to exactly the same bytes.
fn canonical_note(note: &[u8]) -> bool {
    note.len() <= MAX_WIRE_NOTE_LEN
        && Note::from_bytes(note)
            .is_ok_and(|n| ReceiptBatch::from_text(n.text()).is_ok() && n.to_bytes() == note)
}

/// Where a receipted entry stands against a seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptStatus {
    /// The seal includes the entry (the inclusion proof verified).
    Included,
    /// Not shown included yet, and the deadline hasn't passed (or the seal doesn't show it).
    Pending,
    /// Not included and overdue, or replaced: an attributable fault (O9a), if the seal is a
    /// mirrored seal.
    Overdue,
}

/// Whether the seal `cp`, with `inclusion` (an inclusion proof of the receipt's leaf in `cp`),
/// includes the receipted entry; if not, whether it is overdue (SPEC §7.1, §7.2, O9a, D54).
///
/// `cp` is any attested seal ([`AttestedTimes`]): a witnessed [`crate::CosignedCheckpoint`], or,
/// in the timestamp-authority phase, a seal counted by the log-order scan of seal records
/// ([`crate::SealAttestedCheckpoint`], D57). [`ReceiptStatus::Overdue`] accuses the operator, so it
/// is judged on the seal's **median** attestation time `T_ckpt`
/// ([`crate::time::checkpoint_time`], the lower middle `t_{⌊(m−1)/2⌋}`), only when `cp` doesn't
/// include the entry **and**
///
/// ```text
/// T_ckpt − 1 s > merge_deadline + skew_ms
/// ```
///
/// While `2f < k` (faulty witnesses or authorities), `T_ckpt` lies between honest attestation
/// times (O23), so faulty attesters can cause neither a false accusation nor a suppressed one; the
/// `− 1 s` covers timestamp rounding (floored seconds, or round-to-nearest authorities), making
/// the left side a lower bound on when an honest attester saw `cp` without the entry. `skew_ms` is
/// `P_clock_skew` (pass the skew used with [`Receipt::check_terms`]). Use
/// [`receipt_status_with_leaf`] to also catch a **replaced** entry before the deadline.
///
/// **Warning: an unattested checkpoint falls back to the caller's own clock.** For a checkpoint
/// with **no attestations** (opened with `k = 0`, so not a seal: for example a batch checkpoint in
/// the timestamp-authority phase, opened on its own rather than through a seal record),
/// `Overdue` means only that `now >
/// merge_deadline + skew_ms` on the caller's clock: exactly [`local_overdue_alarm`]. That is the
/// relying party's **local stall alarm**, **not third-party-verifiable evidence**, and must never
/// be presented as an O9a accusation. Raising it is the caller's job: when no mirrored seal
/// includes the record and either no seal exists yet or the latest mirrored seal doesn't cross the
/// deadline (this function returns [`ReceiptStatus::Pending`] for it), alarm once
/// [`local_overdue_alarm`] holds.
///
/// v0.3 judged on the earliest attestation time, which one backdating attester could use to
/// suppress every accusation (D54). A checkpoint of another log (any other [`LogBinding`]: prefix,
/// key-ID domain, origin or pin) always yields [`ReceiptStatus::Pending`]. An inclusion proof
/// longer than 64 hashes is rejected as invalid, so it never shows inclusion and can't suppress
/// [`ReceiptStatus::Overdue`].
#[must_use]
pub fn receipt_status(
    receipt: &Receipt,
    cp: &(impl AttestedTimes + ?Sized),
    inclusion: Option<&[Hash]>,
    now: UnixMillis,
    skew_ms: u64,
) -> ReceiptStatus {
    receipt_status_with_leaf(receipt, cp, inclusion, None, now, skew_ms)
}

/// The relying party's **local stall alarm** (SPEC §7.1): whether the caller's own clock `now` is
/// past the receipt's `merge_deadline + skew_ms`. Raise it when no mirrored seal includes the
/// record and either no seal exists yet or the latest mirrored seal doesn't cross the deadline.
/// It is **not** evidence a third party can check (the clock is the caller's); an O9a accusation
/// comes only from [`receipt_status`] on an attested seal.
#[must_use]
pub fn local_overdue_alarm(receipt: &Receipt, now: UnixMillis, skew_ms: u64) -> bool {
    u128::from(now) > u128::from(receipt.merge_deadline()) + u128::from(skew_ms)
}

/// [`receipt_status`], and also the **replacement** case: `leaf_at_index` is the leaf hash the
/// seal actually holds at the receipt's `leaf_index`, with its inclusion proof in `cp`.
///
/// - If it verifies and **equals** the receipted entry's hash, it proves inclusion: the result is
///   [`ReceiptStatus::Included`], whatever the deadline (so it can never yield a false
///   accusation).
/// - If it verifies and **differs**, the seal already has `size > leaf_index` with another entry
///   there, which no consistent extension can undo (O27): the result is [`ReceiptStatus::Overdue`]
///   immediately, even before `merge_deadline` (SPEC §7.1). This holds even on an **unattested**
///   log-signed checkpoint: the log's own kind-2 receipt signature and kind-1 checkpoint signature
///   prove the contradiction, whatever the attestations.
///
/// A `leaf_at_index` that doesn't verify (or a proof longer than 64 hashes) is ignored, and the
/// result is [`receipt_status`]'s.
#[must_use]
pub fn receipt_status_with_leaf(
    receipt: &Receipt,
    cp: &(impl AttestedTimes + ?Sized),
    inclusion: Option<&[Hash]>,
    leaf_at_index: Option<(&Hash, &[Hash])>,
    now: UnixMillis,
    skew_ms: u64,
) -> ReceiptStatus {
    let head = cp.attested_checkpoint();
    if receipt.binding != *cp.attested_binding() || receipt.origin() != head.origin {
        return ReceiptStatus::Pending;
    }
    let proves = |leaf: &Hash, proof: &[Hash]| {
        receipt.leaf_index < head.size
            && proof.len() <= MAX_PROOF_LEN
            && verify_inclusion_proof(
                &proof.to_vec(),
                head.size,
                head.root,
                receipt.leaf_index,
                *leaf,
            )
            .is_ok()
    };
    if inclusion.is_some_and(|proof| proves(&receipt.entry_hash, proof)) {
        return ReceiptStatus::Included;
    }
    if let Some((leaf, proof)) = leaf_at_index
        && proves(leaf, proof)
    {
        return if *leaf == receipt.entry_hash {
            ReceiptStatus::Included
        } else {
            ReceiptStatus::Overdue
        };
    }
    let bound = u128::from(receipt.merge_deadline()) + u128::from(skew_ms);
    let past_deadline = match checkpoint_time(cp) {
        Some(t) => u128::from(t.saturating_sub(1000)) > bound,
        // Unattested: the caller's clock (the local alarm), never evidence.
        None => local_overdue_alarm(receipt, now, skew_ms),
    };
    if past_deadline {
        ReceiptStatus::Overdue
    } else {
        ReceiptStatus::Pending
    }
}

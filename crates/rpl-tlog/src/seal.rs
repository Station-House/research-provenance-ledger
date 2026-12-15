//! Seal records: a seal's RFC 3161 tokens, in one log entry signed by the log key (SPEC §7.2,
//! D57).
//!
//! In the timestamp-authority phase a seal's time comes from RFC 3161 tokens by at least
//! `P_k_tsa` distinct authorities, and **only tokens in the seal record count**. After taking a
//! seal `S` (a batch checkpoint), the operator fetches its tokens and hands them to the sequencer
//! in a [`SealRequest`]. The sequencer checks them ([`SealRequest::check_for_append`]) and appends
//! one **seal record** ([`SealRecord`]): `S`'s checkpoint and its tokens, signed with the log key
//! under signature kind 3 ([`SignatureKind::SealRecord`]). Only the log key signs kind 3, so
//! nobody else can create one.
//!
//! This page is the normative description of the three formats, precise enough for an
//! independent implementation; `crates/rpl-tlog/tests/vectors/seal-record-v1.txt` holds a full
//! vector.
//!
//! # Validity (SPEC §7.2)
//!
//! A seal record at leaf index `i` is **valid** when all of these hold ([`SealRecord::verify`]):
//!
//! 1. its kind-3 signature verifies under one of the log's keys and the log's [`LogBinding`];
//! 2. `0 < size(S) ≤ i`;
//! 3. `S` is consistent with the log: its root is the log's root at `size(S)` (O27, checked with a
//!    consistency proof from `S` to a trusted checkpoint `M` that covers the record);
//! 4. it carries at most `|P_tsa_list|` tokens, their SHA-256 hashes are pairwise distinct and
//!    each equals the hash its signed note lists;
//! 5. at least `P_k_tsa` distinct authorities verify under their pins (of the policy's pin kind,
//!    [`WitnessPolicy::tsa_pin_kind`]: issuing CAs for a format-3 genesis, signing certificates
//!    for format 2), taking the **first valid token per authority, by name**
//!    ([`rpl_tsa::attestations_with_pin_kind`], in the record's order); invalid tokens, and
//!    further tokens of an authority already counted, are ignored.
//!
//! **Which records count.** Scanning valid seal records in log order, the first for a size is the
//! one that counts, and each must name a size strictly larger than every earlier valid record's
//! ([`SealScanner`]). **`S` is a seal exactly when its record counts**, so relying parties scan
//! the log in order against a trusted checkpoint `M`, reading **every** entry from leaf 0 (the
//! genesis) with no gaps, each authenticated against `M` (a verifier and a mirror already hold
//! the tiles: [`SealScanner::scan_tiles`]), and take a seal's times only from the scan's
//! [`SealAttestedCheckpoint`]. The tree has no index of its seal records: only an authenticated
//! read of every earlier leaf shows that no earlier record for the size exists. A party that
//! scanned the log before may resume from its own saved progress instead
//! ([`SealScanner::resume`], [`crate::scan_state`]): a consistency proof from the checkpoint it
//! completed to `M`, then every entry after it. That is the same scan, exactly as strict, since
//! the verdicts on later entries depend only on the floor and the counted sizes it saved; a scan
//! that raised an alarm saves nothing. [`SealRecord::verify`] checks one record's validity and
//! finality but returns a [`VerifiedSealRecord`], which has no [`crate::time::AttestedTimes`]:
//! two valid records for one `S` carry different tokens, and parties that each took "a" valid
//! record could reach different O3 or O9a verdicts. Agreement needs the counted one.
//!
//! **Alarms.** A record whose kind-3 signature verifies is the operator's, so every structural
//! defect in it raises a [`SealAlarm`] and the record is ignored: a malformed record or note, a
//! note naming another origin, `size(S) = 0` or `size(S) > i`, a root inconsistent with the log
//! (judged on the log's own root at `size(S)`, proven against `M`), more tokens than
//! `|P_tsa_list|`, duplicate tokens, a carried token that isn't the one its note lists, and a
//! size not above the largest size of an earlier valid record (the sequencer never appends two
//! kind-3 records with non-increasing sizes). A record without a valid kind-3 signature is
//! ignored without an alarm (it proves nothing). A **structurally sound record whose tokens
//! don't reach `P_k_tsa` valid authorities is ignored without an alarm** and doesn't move the
//! floor: tokens can stop verifying with no fault by the operator (a stricter `rpl-tsa`, a
//! compromised pin removed later). Seal records exist only in the timestamp-authority phase:
//! every check here refuses a policy in another phase.
//!
//! **Finality.** A seal is final once a mirrored checkpoint `M` covers its record (`i <
//! size(M)`). [`SealRecord::verify`] takes a trusted `M` (opened under the log's policy and checked
//! against the mirror), the record's inclusion proof in `M` and the consistency proof from `S` to
//! `M`: no full tree is needed to check one record. Deciding that it counts needs the earlier
//! seal records, which the scan reads.
//!
//! **Times.** A counted seal, [`SealAttestedCheckpoint`] (made only by the scan), implements
//! [`crate::time::AttestedTimes`]: its attestation times are the `genTime`s of the counted
//! tokens, one per authority, so [`crate::checkpoint_time`] (`T_ckpt`, the lower median, D54),
//! [`crate::latest_time`] (`T_late`) and [`crate::receipt_status`] work on it unchanged. Tokens
//! anywhere else in the log, or supplied out of band, never count.
//!
//! # The seal note (`rpl-seal/v1`), signed with kind 3
//!
//! ```text
//! rpl-seal/v1
//! <origin>
//! <size>
//! <base64 root>
//! <n>
//! <base64 SHA-256(token[0])>
//! …
//! <base64 SHA-256(token[n − 1])>
//! ```
//!
//! Lines 2 to 4 are exactly the canonical checkpoint text the tokens attest
//! (`<origin>\n<size>\n<base64(root)>\n`, [`rpl_tsa::checkpoint_text`]). Every line ends with a
//! newline. Numbers are unsigned decimal without leading zeros (`0` itself parses, but is never
//! valid as a size); `base64` is the standard alphabet with padding, of exactly 32 bytes (44
//! characters, canonical). The origin is non-empty and has no `\r` or `\n`. `1 ≤ n ≤ 64`
//! ([`MAX_SEAL_TOKENS`], `rpl-tsa`'s and the genesis's limit on authorities). The text is at most
//! [`MAX_BODY_LEN`] bytes. The token hashes, not the tokens, are signed, so the signed body stays
//! small however large the tokens are.
//!
//! The signed note is this text, the blank line, and **exactly one** signature line: the log's
//! composite signature of kind 3 in the `signed-note` embedding of [`crate::composite`]
//! (`— <origin> base64(u32be(note_key_id) ‖ signature)`). It must re-serialize to the same bytes.
//!
//! # The seal record (`rpl-seal-record/v1`), one log entry
//!
//! ```text
//! rpl-seal-record/v1
//! <n>
//! <len(token[0])>
//! …
//! <len(token[n − 1])>
//!
//! <token[0] DER> … <token[n − 1] DER><the signed rpl-seal/v1 note, to the end>
//! ```
//!
//! - The entry starts with the magic line [`SEAL_RECORD_MAGIC`] (`"rpl-seal-record/v1\n"`).
//! - `n` is the token count, `1 ≤ n ≤ 64`, and must equal the note's `n`; each length is
//!   unsigned decimal without leading zeros, `1 ≤ len ≤ MAX_TOKEN_LEN`
//!   ([`rpl_tsa::limits::MAX_TOKEN_LEN`]). After the lengths comes one empty line (a single `\n`).
//! - Then the tokens' DER bytes, concatenated in order, exactly `Σ len` bytes; then the signed
//!   note, to the end of the entry. Nothing follows it.
//! - The whole entry is at most [`MAX_SEAL_RECORD_LEN`] = 65 535 bytes (one `tlog-tiles` entry, a
//!   big-endian `u16` length prefix); a deployment may set a lower `max_entry_size`.
//!
//! Parsing ([`SealRecord::from_bytes`]) checks only this syntax; [`SealRecord::verify`] checks
//! validity.
//!
//! # The seal request (`rpl-seal-request/v1`), the operator's `POST /seal` body
//!
//! The record's framing without the signature: `S`'s checkpoint and the tokens.
//!
//! ```text
//! rpl-seal-request/v1
//! <origin>
//! <size>
//! <base64 root>
//! <n>
//! <len(token[0])>
//! …
//! <len(token[n − 1])>
//!
//! <token[0] DER> … <token[n − 1] DER>
//! ```
//!
//! with the same rules for each field, exactly `Σ len` bytes after the empty line, and at most
//! [`MAX_SEAL_RECORD_LEN`] bytes in all ([`SealRequest::from_bytes`], [`SealRequest::to_bytes`]).
//!
//! # The seal nudge (`rpl-seal-nudge/v1`), an ordinary entry the operator appends
//!
//! ```text
//! rpl-seal-nudge/v1
//! <floor>
//! ```
//!
//! Two lines, each ending with a newline; `<floor>` is unsigned decimal without leading zeros
//! ([`seal_nudge_entry`]). The sequencer writes its **seal floor** (the size of the last seal it
//! accepted) before the record enters its pool, and refuses any seal with `size(S) ≤ floor`. If
//! the record is then lost (a crash before its sequencing round) and the log stays idle, the log's
//! size stays at the floor and every later seal is refused. The operator's
//! `POST <prefix>/seal/nudge` ([`crate::api::SEAL_NUDGE_PATH`]) appends this one entry, and only
//! while the log's size is at most the floor, so that a seal of the larger tree can be taken.
//!
//! A nudge is **not** a seal record: it doesn't start with [`SEAL_RECORD_PREFIX`], it carries no
//! signature, and the scan ([`SealScanner`]) treats it like any other entry. It never raises an
//! alarm and moves no floor, and it needs a seal like any other entry. Readers ignore its content.
//! The sequencer's `add-entry` refuses entries starting with [`SEAL_NUDGE_PREFIX`]
//! ([`is_seal_nudge`]), so only the operator's endpoint appends one, and a nudge always means "the
//! operator moved an idle log past a stuck seal floor".
//!
//! # Records
//!
//! Records ([`crate::record`], entries starting with [`crate::record::RECORD_PREFIX`],
//! `rpl-record/`) are ordinary entries to the scan, like nudges: neither prefix is a prefix of
//! [`SEAL_RECORD_PREFIX`] or the other way round, so a record is never read as a seal record,
//! never counted, never moves the floor and never raises an alarm, and it needs a seal like any
//! other entry.
//!
//! # The size budget
//!
//! The record must fit one entry, so its tokens share 65 535 bytes with the signature. With the
//! log's code-1 key (ML-DSA-87 + SLH-DSA-SHA2-128s, a 12 483-byte composite signature, 16 652
//! base64 characters in the signature line), the fixed part (magic, note lines, signature line)
//! is 16 800 bytes for a 19-byte origin and a 20-digit size, and each token costs its length plus
//! at most 51 bytes (its length line and its 45-byte hash line); [`SealRequest::record_len`] is
//! exact. That leaves 48 735 bytes for the tokens and their lines: 4.3 KB tokens fit eleven to a
//! record, 5.5 KB tokens eight, and 7.8 KB tokens six (real public tokens with certificates are
//! 4.2 to 7.6 KiB), comfortably above the minimum `P_k_tsa = 3`. **The worst case deployed:** one
//! token from each of six public authorities (measured responses of 5 996, 6 625, 7 650,
//! 6 153, 6 154 and 4 517 bytes, 37 095 in all) makes a 54 413-byte record with a 128-byte origin
//! and a 20-digit size (54 195 with a 19-byte origin), 11 122 bytes under the limit. Tokens are
//! carried as raw DER, and nothing per token but its length line and its hash line is added.
//! A code-3 key (a 21 715-byte
//! signature) costs 12 312 bytes more. [`SealRequest::sign`] refuses a record over the limit with
//! [`SealError::TooLarge`] before signing, and the sequencer refuses one over its own
//! `max_entry_size`.

use std::{collections::BTreeMap, ops::Bound};

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_sig::{Algorithm, rand_core::CryptoRng};
use rpl_tsa::{TimeAttestation, TsaError};
use sha2::{Digest, Sha256};
use signed_note::Note;
use thiserror::Error;
use tlog_core::{Hash, LeafIndex, record_hash, verify_inclusion_proof};

use crate::{
    UnixMillis,
    api::MAX_ENTRY_LEN,
    checkpoint::{Checkpoint, verify_extends},
    composite::{LogBinding, LogSigner, MAX_BODY_LEN, SignatureKind},
    genesis::{BootstrapPhase, MAX_PROOF_LEN},
    scan_state::{MAX_BINDING_FIELD_LEN, SealScanState, scan_state_verifier},
    tiles::{TileError, TileSet},
    time::AttestedTimes,
    witness::{CosignedCheckpoint, WitnessPolicy},
};

/// The first line of a seal record, with its newline: every seal record starts with these bytes,
/// and the sequencer's `add-entry` refuses any submission that starts with
/// [`SEAL_RECORD_PREFIX`].
pub const SEAL_RECORD_MAGIC: &[u8] = b"rpl-seal-record/v1\n";

/// What `add-entry` refuses at the start of a submission: the seal record's magic without its
/// version, so no version of a seal record can be appended except through `/seal`.
pub const SEAL_RECORD_PREFIX: &[u8] = b"rpl-seal-record/";

/// The first line of a seal record.
pub const SEAL_RECORD_VERSION: &str = "rpl-seal-record/v1";

/// The first line of the kind-3 seal note.
pub const SEAL_NOTE_VERSION: &str = "rpl-seal/v1";

/// The first line of a seal request.
pub const SEAL_REQUEST_VERSION: &str = "rpl-seal-request/v1";

/// The most tokens a record or request carries: `rpl-tsa`'s and the genesis's limit on the
/// number of authorities (a valid record carries at most `|P_tsa_list|`).
pub const MAX_SEAL_TOKENS: usize = rpl_tsa::limits::MAX_AUTHORITIES;

/// The longest seal record (and request): one `tlog-tiles` entry.
pub const MAX_SEAL_RECORD_LEN: usize = MAX_ENTRY_LEN;

/// The longest token: `rpl-tsa`'s limit.
pub const MAX_SEAL_TOKEN_LEN: usize = rpl_tsa::limits::MAX_TOKEN_LEN;

/// Whether `entry` starts with [`SEAL_RECORD_PREFIX`]: the sequencer's `add-entry` refuses such
/// submissions, so only `/seal` appends seal records (otherwise anyone could append a copy of a
/// valid record, which would read as a duplicate seal: operator misbehaviour).
#[must_use]
pub fn is_reserved_entry(entry: &[u8]) -> bool {
    entry.starts_with(SEAL_RECORD_PREFIX)
}

/// The first line of a seal nudge, with its newline (see the [module documentation](self)).
pub const SEAL_NUDGE_MAGIC: &[u8] = b"rpl-seal-nudge/v1\n";

/// What `add-entry` also refuses at the start of a submission: the seal nudge's magic without
/// its version, so only the operator's `seal/nudge` endpoint appends a nudge.
pub const SEAL_NUDGE_PREFIX: &[u8] = b"rpl-seal-nudge/";

/// The canonical seal nudge for a stuck seal floor `floor`: `rpl-seal-nudge/v1\n<floor>\n`.
///
/// It is an ordinary entry (not [`is_reserved_entry`]): it doesn't start with
/// [`SEAL_RECORD_PREFIX`], so the scan ignores it, and it needs a seal like any other entry.
#[must_use]
pub fn seal_nudge_entry(floor: u64) -> Vec<u8> {
    let mut entry = SEAL_NUDGE_MAGIC.to_vec();
    entry.extend_from_slice(floor.to_string().as_bytes());
    entry.push(b'\n');
    entry
}

/// Whether `entry` starts with [`SEAL_NUDGE_PREFIX`]: the sequencer's `add-entry` refuses such
/// submissions (as it refuses [`is_reserved_entry`] ones), so only the operator appends a nudge.
/// Unlike a seal record, a copy of a nudge would prove nothing; the refusal keeps a nudge's
/// meaning clean.
#[must_use]
pub fn is_seal_nudge(entry: &[u8]) -> bool {
    entry.starts_with(SEAL_NUDGE_PREFIX)
}

/// Why a seal request or record was refused, or a seal record isn't valid.
#[non_exhaustive]
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SealError {
    /// The bytes don't conform to the format (`rpl-seal-request/v1`, `rpl-seal-record/v1` or
    /// `rpl-seal/v1`).
    #[error("malformed seal {0}")]
    Malformed(&'static str),
    /// The record would be longer than the entry limit.
    #[error("seal record of {len} bytes exceeds the limit of {max}")]
    TooLarge {
        /// The record's length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The policy isn't in the timestamp-authority phase: seal records don't exist outside it.
    #[error("the log isn't in the timestamp-authority phase")]
    NotTimestampAuthorityPhase,
    /// The checkpoint names another log.
    #[error("origin mismatch: expected {expected}, got {got}")]
    OriginMismatch {
        /// The log's origin.
        expected: String,
        /// The origin the seal names.
        got: String,
    },
    /// The trusted checkpoint was opened under another binding than the policy's.
    #[error("the trusted checkpoint is another log's")]
    BindingMismatch,
    /// No valid kind-3 signature by one of the log's keys.
    #[error("missing the log's kind-3 signature")]
    MissingLogSignature,
    /// `size(S)` is 0 or beyond its bound (the record's leaf index, or the current tree size for
    /// a request).
    #[error("sealed size {size} is not in 1..={bound}")]
    SizeOutOfRange {
        /// `size(S)`.
        size: u64,
        /// The bound.
        bound: u64,
    },
    /// `S`'s root isn't the log's root at its size (the consistency proof to the trusted
    /// checkpoint fails).
    #[error("the sealed checkpoint is inconsistent with the log")]
    InconsistentRoot,
    /// The trusted checkpoint doesn't cover the record (`i ≥ size(M)`): not final yet.
    #[error("leaf {leaf_index} is not covered by a checkpoint of size {size}")]
    NotCovered {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// The trusted checkpoint's size.
        size: u64,
    },
    /// The record's inclusion proof in the trusted checkpoint fails.
    #[error("invalid inclusion proof for the seal record")]
    InvalidInclusion,
    /// More tokens than authorities in the list.
    #[error("{count} tokens for {max} authorities")]
    TooManyTokens {
        /// The token count.
        count: usize,
        /// `|P_tsa_list|`.
        max: usize,
    },
    /// Two tokens are identical (their hashes coincide).
    #[error("token {index} repeats an earlier token")]
    DuplicateToken {
        /// The later token's index.
        index: usize,
    },
    /// A carried token's SHA-256 isn't the hash the signed note lists for it.
    #[error("token {index} doesn't match its signed hash")]
    TokenHashMismatch {
        /// The token's index.
        index: usize,
    },
    /// A token failed verification (refused by the sequencer; a verifier ignores it instead).
    #[error("token {index} is invalid: {error}")]
    InvalidToken {
        /// The token's index.
        index: usize,
        /// Why `rpl-tsa` rejected it.
        error: TsaError,
    },
    /// A token is from an authority an earlier token already covers (refused by the sequencer;
    /// a verifier ignores it instead).
    #[error("token {index} repeats the authority {name}")]
    RepeatedAuthority {
        /// The token's index.
        index: usize,
        /// The authority's name.
        name: String,
    },
    /// Fewer than `P_k_tsa` distinct authorities verified.
    #[error("{have} of the {need} distinct authorities required")]
    InsufficientAuthorities {
        /// Distinct authorities with a valid token.
        have: usize,
        /// `P_k_tsa`.
        need: usize,
    },
    /// A scanner was fed an entry other than the next one: a scan observes every entry, from
    /// leaf 0, contiguously.
    #[error("entry {leaf_index} observed where entry {expected} was expected")]
    OutOfOrder {
        /// The entry's leaf index.
        leaf_index: LeafIndex,
        /// The leaf index the scan needs next (0 for a new scanner).
        expected: LeafIndex,
    },
    /// Leaf 0 of the trusted checkpoint's tree isn't the log's genesis (SPEC §7.8): the tree
    /// isn't this log's.
    #[error("leaf 0 is not the log's genesis")]
    GenesisMismatch,
    /// A scanner needed the log's root at a seal's size and wasn't given one its proof proves.
    #[error("the log's root at the sealed size is missing or not proven")]
    InvalidLogRoot,
    /// [`SealScanner::state`] on a scan that raised alarms: alarms are evidence, and a resumed
    /// scan must never forget them, so a log with an alarm gets a full scan every time.
    #[error("the scan raised {alarms} alarm(s): its state is not exported")]
    ScanAlarmed {
        /// How many alarms.
        alarms: usize,
    },
    /// [`SealScanner::state`] on a scan that hasn't read every entry of its trusted checkpoint.
    #[error("the scan has read {observed} of the {size} entries: its state is not exported")]
    ScanIncomplete {
        /// [`SealScanner::observed`].
        observed: LeafIndex,
        /// The trusted checkpoint's size.
        size: u64,
    },
    /// The bytes aren't a canonical, consistent `rpl-seal-scan-state/v1` encoding
    /// ([`crate::scan_state::SealScanState::from_bytes`]).
    #[error("malformed seal scan state: {0}")]
    MalformedScanState(&'static str),
    /// A saved scan state is for another log (another [`LogBinding`]: origin, genesis pin,
    /// context prefix or key-ID domain) or was reached by another verifier
    /// ([`crate::scan_state::scan_state_verifier`]): it is not resumed (the caller scans from
    /// leaf 0).
    #[error("the saved seal scan state is for another {0}")]
    ScanStateMismatch(&'static str),
    /// A saved scan state was reached under a policy with another digest
    /// ([`WitnessPolicy::policy_digest`]: other log keys, timestamp authorities, pins or pin
    /// kind, `k_tsa` or phase): it is not resumed (the caller scans from leaf 0).
    #[error("the saved seal scan state was reached under another policy")]
    ScanStatePolicyMismatch,
    /// [`SealScanner::state`] under a binding whose field (named) is longer than
    /// [`crate::scan_state::MAX_BINDING_FIELD_LEN`]: its state wouldn't decode, so none is
    /// exported.
    #[error("the scan state can't be encoded: the {0} is too long")]
    UnencodableScanState(&'static str),
    /// The trusted checkpoint doesn't extend the saved scan's head (no consistency proof from
    /// the saved head, a smaller size, or another root at the same size): a fork or a rollback
    /// of the log. A safety event, never a reason to fall back to a full scan.
    #[error(
        "the checkpoint of size {} doesn't extend the saved scan's head of size {}: a fork or a rollback",
        .new.size, .saved.size
    )]
    ResumeInconsistent {
        /// The saved scan's head.
        saved: Box<Checkpoint>,
        /// The trusted checkpoint the scan was to resume to.
        new: Box<Checkpoint>,
    },
    /// The counted seal asked for was counted before this scanner resumed: the scanner knows
    /// its size and leaf index, not its attestations ([`SealScanner::reverify_counted`]
    /// re-verifies it from its entry).
    #[error("the seal of size {size} counted at leaf {leaf_index}, before the scan resumed")]
    CountedBeforeResume {
        /// The seal's size.
        size: u64,
        /// Its record's leaf index.
        leaf_index: LeafIndex,
    },
    /// [`SealScanner::reverify_counted`] on a record that isn't the one the scan counted for
    /// its size.
    #[error("the record at leaf {leaf_index} for size {size} is not the one the scan counted")]
    NotCounted {
        /// The record's `size(S)`.
        size: u64,
        /// The record's leaf index.
        leaf_index: LeafIndex,
    },
    /// Signing failed.
    #[error("signing: {0}")]
    Sign(String),
}

/// A canonical base64 32-byte value: 44 characters that decode and re-encode to themselves.
pub(crate) fn parse_b64_32(line: &[u8]) -> Option<[u8; 32]> {
    if line.len() != 44 {
        return None;
    }
    let bytes: [u8; 32] = BASE64_STANDARD.decode(line).ok()?.try_into().ok()?;
    (BASE64_STANDARD.encode(bytes).as_bytes() == line).then_some(bytes)
}

/// Unsigned decimal without leading zeros.
pub(crate) fn parse_decimal(line: &[u8]) -> Option<u64> {
    if line.is_empty() || !line.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if line.len() > 1 && line[0] == b'0' {
        return None;
    }
    std::str::from_utf8(line).ok()?.parse().ok()
}

fn valid_origin(origin: &str) -> bool {
    !origin.is_empty() && !origin.contains('\n') && !origin.contains('\r')
}

/// Splits newline-terminated header lines off the front of a byte string.
pub(crate) struct Lines<'a> {
    pub(crate) rest: &'a [u8],
}

impl<'a> Lines<'a> {
    pub(crate) fn next(&mut self, what: &'static str) -> Result<&'a [u8], SealError> {
        let end = self
            .rest
            .iter()
            .position(|&b| b == b'\n')
            .ok_or(SealError::Malformed(what))?;
        let (line, rest) = self.rest.split_at(end);
        self.rest = &rest[1..];
        Ok(line)
    }

    pub(crate) fn decimal(&mut self, what: &'static str) -> Result<u64, SealError> {
        parse_decimal(self.next(what)?).ok_or(SealError::Malformed(what))
    }

    fn count(&mut self, what: &'static str) -> Result<usize, SealError> {
        usize::try_from(self.decimal(what)?)
            .ok()
            .filter(|n| (1..=MAX_SEAL_TOKENS).contains(n))
            .ok_or(SealError::Malformed(what))
    }

    /// `n` token lengths, each `1..=MAX_SEAL_TOKEN_LEN`, then the empty line.
    fn lengths(&mut self, n: usize) -> Result<Vec<usize>, SealError> {
        let mut lens = Vec::with_capacity(n);
        for _ in 0..n {
            let len = usize::try_from(self.decimal("token length")?)
                .ok()
                .filter(|l| (1..=MAX_SEAL_TOKEN_LEN).contains(l))
                .ok_or(SealError::Malformed("token length"))?;
            lens.push(len);
        }
        if !self.next("separator")?.is_empty() {
            return Err(SealError::Malformed("separator"));
        }
        Ok(lens)
    }

    /// The tokens: exactly `Σ lens` bytes, split; returns the bytes after them.
    fn tokens(self, lens: &[usize]) -> Result<(Vec<Vec<u8>>, &'a [u8]), SealError> {
        let mut rest = self.rest;
        let mut tokens = Vec::with_capacity(lens.len());
        for &len in lens {
            let (token, after) = rest
                .split_at_checked(len)
                .ok_or(SealError::Malformed("tokens"))?;
            tokens.push(token.to_vec());
            rest = after;
        }
        Ok((tokens, rest))
    }
}

/// The checkpoint lines (origin, size, root), strictly.
fn parse_checkpoint_lines(lines: &mut Lines<'_>) -> Result<Checkpoint, SealError> {
    let origin = std::str::from_utf8(lines.next("origin")?)
        .ok()
        .filter(|o| valid_origin(o))
        .ok_or(SealError::Malformed("origin"))?
        .to_owned();
    let size = lines.decimal("size")?;
    let root = parse_b64_32(lines.next("root")?).ok_or(SealError::Malformed("root"))?;
    Ok(Checkpoint {
        origin,
        size,
        root: Hash(root),
    })
}

fn checkpoint_shape(cp: &Checkpoint) -> Result<(), SealError> {
    if valid_origin(&cp.origin) {
        Ok(())
    } else {
        Err(SealError::Malformed("origin"))
    }
}

fn tokens_shape(tokens: &[Vec<u8>]) -> Result<(), SealError> {
    if tokens.is_empty() || tokens.len() > MAX_SEAL_TOKENS {
        return Err(SealError::Malformed("token count"));
    }
    if tokens
        .iter()
        .any(|t| t.is_empty() || t.len() > MAX_SEAL_TOKEN_LEN)
    {
        return Err(SealError::Malformed("token length"));
    }
    Ok(())
}

/// The token-length lines and the empty line.
fn push_lengths(out: &mut Vec<u8>, tokens: &[Vec<u8>]) {
    out.extend_from_slice(tokens.len().to_string().as_bytes());
    out.push(b'\n');
    for t in tokens {
        out.extend_from_slice(t.len().to_string().as_bytes());
        out.push(b'\n');
    }
    out.push(b'\n');
}

/// The SHA-256 of a token: what the signed note lists.
#[must_use]
pub fn token_hash(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// The `rpl-seal/v1` note text for `cp` and token hashes `hashes`.
fn note_text(cp: &Checkpoint, hashes: &[[u8; 32]]) -> String {
    let mut text = format!(
        "{SEAL_NOTE_VERSION}\n{}{}\n",
        rpl_tsa::checkpoint_text(&cp.origin, cp.size, &cp.root.0),
        hashes.len()
    );
    for h in hashes {
        text.push_str(&BASE64_STANDARD.encode(h));
        text.push('\n');
    }
    text
}

/// Parses an `rpl-seal/v1` note text, strictly: the checkpoint and the token hashes.
fn parse_note_text(text: &[u8]) -> Result<(Checkpoint, Vec<[u8; 32]>), SealError> {
    if text.len() > MAX_BODY_LEN {
        return Err(SealError::Malformed("note text"));
    }
    let mut lines = Lines { rest: text };
    if lines.next("note version")? != SEAL_NOTE_VERSION.as_bytes() {
        return Err(SealError::Malformed("note version"));
    }
    let cp = parse_checkpoint_lines(&mut lines)?;
    let n = lines.count("note token count")?;
    let mut hashes = Vec::with_capacity(n);
    for _ in 0..n {
        hashes.push(
            parse_b64_32(lines.next("token hash")?).ok_or(SealError::Malformed("token hash"))?,
        );
    }
    if !lines.rest.is_empty() {
        return Err(SealError::Malformed("note text"));
    }
    Ok((cp, hashes))
}

/// The length of a base64 encoding with padding of `n` bytes.
const fn b64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// The length of the decimal representation of `n`.
fn decimal_len(n: u64) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

/// A token-hash line of the note: 44 base64 characters and a newline.
const HASH_LINE_LEN: usize = 45;

/// The length of the canonical checkpoint text `<origin>\n<size>\n<base64 root>\n`.
fn checkpoint_text_len(cp: &Checkpoint) -> usize {
    cp.origin
        .len()
        .saturating_add(1)
        .saturating_add(decimal_len(cp.size))
        .saturating_add(1)
        .saturating_add(HASH_LINE_LEN)
}

/// The length of what [`push_lengths`] writes: the count line, one line per token length, and
/// the empty line.
fn lengths_len(tokens: &[Vec<u8>]) -> usize {
    tokens.iter().fold(
        decimal_len(tokens.len() as u64).saturating_add(2),
        |acc, t| {
            acc.saturating_add(decimal_len(t.len() as u64))
                .saturating_add(1)
        },
    )
}

/// The tokens' total length.
fn tokens_len(tokens: &[Vec<u8>]) -> usize {
    tokens.iter().fold(0, |acc, t| acc.saturating_add(t.len()))
}

/// The length of the `rpl-seal/v1` note text for `cp` with `n` token hashes.
fn note_text_len(cp: &Checkpoint, n: usize) -> usize {
    (SEAL_NOTE_VERSION.len() + 1)
        .saturating_add(checkpoint_text_len(cp))
        .saturating_add(decimal_len(n as u64))
        .saturating_add(1)
        .saturating_add(n.saturating_mul(HASH_LINE_LEN))
}

fn too_large(len: usize) -> Result<(), SealError> {
    if len > MAX_SEAL_RECORD_LEN {
        Err(SealError::TooLarge {
            len,
            max: MAX_SEAL_RECORD_LEN,
        })
    } else {
        Ok(())
    }
}

/// `S`'s checkpoint and its tokens, as the operator hands them to the sequencer (`POST /seal`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealRequest {
    /// The seal `S`: a batch checkpoint of the log.
    pub checkpoint: Checkpoint,
    /// Its RFC 3161 tokens (DER `ContentInfo`s), in the order they are to be logged.
    pub tokens: Vec<Vec<u8>>,
}

impl SealRequest {
    /// The request's wire encoding (`rpl-seal-request/v1`, see the [module documentation](self)).
    ///
    /// # Errors
    ///
    /// [`SealError::Malformed`] if the origin is empty or multi-line, there are no tokens or more
    /// than [`MAX_SEAL_TOKENS`], or a token is empty or longer than [`MAX_SEAL_TOKEN_LEN`];
    /// [`SealError::TooLarge`] if the encoding exceeds [`MAX_SEAL_RECORD_LEN`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, SealError> {
        checkpoint_shape(&self.checkpoint)?;
        tokens_shape(&self.tokens)?;
        let cp = &self.checkpoint;
        // The length, checked before anything is allocated.
        let len = (SEAL_REQUEST_VERSION.len() + 1)
            .saturating_add(checkpoint_text_len(cp))
            .saturating_add(lengths_len(&self.tokens))
            .saturating_add(tokens_len(&self.tokens));
        too_large(len)?;
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(SEAL_REQUEST_VERSION.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(rpl_tsa::checkpoint_text(&cp.origin, cp.size, &cp.root.0).as_bytes());
        push_lengths(&mut out, &self.tokens);
        for t in &self.tokens {
            out.extend_from_slice(t);
        }
        debug_assert_eq!(out.len(), len);
        Ok(out)
    }

    /// Parses a request, strictly. Nothing is verified: see [`SealRequest::check_for_append`].
    ///
    /// # Errors
    ///
    /// [`SealError::TooLarge`] for more than [`MAX_SEAL_RECORD_LEN`] bytes, or
    /// [`SealError::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealError> {
        too_large(bytes.len())?;
        let mut lines = Lines { rest: bytes };
        if lines.next("request version")? != SEAL_REQUEST_VERSION.as_bytes() {
            return Err(SealError::Malformed("request version"));
        }
        let checkpoint = parse_checkpoint_lines(&mut lines)?;
        let n = lines.count("token count")?;
        let lens = lines.lengths(n)?;
        let (tokens, rest) = lines.tokens(&lens)?;
        if !rest.is_empty() {
            return Err(SealError::Malformed("trailing bytes"));
        }
        Ok(Self { checkpoint, tokens })
    }

    /// The `rpl-seal/v1` note text the sequencer signs with kind 3 for this request.
    #[must_use]
    pub fn note_text(&self) -> String {
        let hashes: Vec<[u8; 32]> = self.tokens.iter().map(|t| token_hash(t)).collect();
        note_text(&self.checkpoint, &hashes)
    }

    /// The exact length of the seal record this request becomes when signed by a key of `alg`
    /// (every composite signature of one algorithm has the same length), so a sequencer can
    /// refuse an oversize record before signing. Computed from the lengths alone (no token is
    /// hashed), saturating at `usize::MAX`.
    #[must_use]
    pub fn record_len(&self, alg: Algorithm) -> usize {
        let origin = self.checkpoint.origin.len();
        // "— " (U+2014 is three bytes, then a space), the name, a space, base64(key ID ‖ sig), "\n".
        let line = origin
            .saturating_add(4 + 1 + 1)
            .saturating_add(b64_len(4 + alg.signature_len()));
        [
            SEAL_RECORD_MAGIC.len(),
            lengths_len(&self.tokens),
            tokens_len(&self.tokens),
            note_text_len(&self.checkpoint, self.tokens.len()),
            1,
            line,
        ]
        .into_iter()
        .fold(0, usize::saturating_add)
    }

    /// Signs this request into a seal record with the log's `signer` (kind 3). This is the
    /// mechanical step: the sequencer first runs [`SealRequest::check_for_append`].
    ///
    /// # Errors
    ///
    /// [`SealError::OriginMismatch`] if `signer` is another log's; the shape errors of
    /// [`SealRequest::to_bytes`]; [`SealError::TooLarge`] if the record would exceed
    /// [`MAX_SEAL_RECORD_LEN`] (checked before signing); or [`SealError::Sign`].
    pub fn sign<R: CryptoRng>(&self, signer: &LogSigner<R>) -> Result<SealRecord, SealError> {
        checkpoint_shape(&self.checkpoint)?;
        tokens_shape(&self.tokens)?;
        if signer.name().as_str() != self.checkpoint.origin {
            return Err(SealError::OriginMismatch {
                expected: signer.name().as_str().to_owned(),
                got: self.checkpoint.origin.clone(),
            });
        }
        let len = self.record_len(signer.public_key().algorithm());
        too_large(len)?;
        let text = self.note_text();
        let line = signer
            .sign_line(SignatureKind::SealRecord, text.as_bytes())
            .map_err(|e| SealError::Sign(e.to_string()))?;
        let note = Note::new(text.as_bytes(), &[line])
            .map_err(|e| SealError::Sign(e.to_string()))?
            .to_bytes();
        let record = SealRecord::from_parts(&note, &self.tokens)?;
        debug_assert_eq!(record.as_bytes().len(), len);
        Ok(record)
    }

    /// The sequencer's checks before it appends a seal record (SPEC §7.2): stricter than a
    /// verifier's, since it refuses rather than ignores.
    ///
    /// `head` is the log's current checkpoint (its own, trusted), and `consistency` the
    /// consistency proof from `S` to `head`, computed from the tiles the log has written (never
    /// from the request). Checks, in order: the policy is in the timestamp-authority phase; `S`
    /// and `head` name the policy's origin; `0 < size(S) ≤ size(head)`; `S`'s root is the log's
    /// root at its size; at most `|P_tsa_list|` tokens, pairwise distinct; **every** token valid
    /// over `S` under the policy's authorities; no authority repeated; at least `P_k_tsa`
    /// authorities. Returns the attestations, one per token.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn check_for_append(
        &self,
        policy: &WitnessPolicy,
        head: &Checkpoint,
        consistency: &[Hash],
    ) -> Result<Vec<TimeAttestation>, SealError> {
        check_phase(policy)?;
        checkpoint_shape(&self.checkpoint)?;
        tokens_shape(&self.tokens)?;
        for cp in [&self.checkpoint, head] {
            check_origin(policy, cp)?;
        }
        let size = self.checkpoint.size;
        if size == 0 || size > head.size {
            return Err(SealError::SizeOutOfRange {
                size,
                bound: head.size,
            });
        }
        if consistency.len() > MAX_PROOF_LEN || !verify_extends(&self.checkpoint, head, consistency)
        {
            return Err(SealError::InconsistentRoot);
        }
        let hashes: Vec<[u8; 32]> = self.tokens.iter().map(|t| token_hash(t)).collect();
        check_token_list(policy, &hashes)?;
        let imprint = imprint(&self.checkpoint);
        let authorities = policy.timestamp_authorities();
        let mut out: Vec<TimeAttestation> = Vec::with_capacity(self.tokens.len());
        for (index, token) in self.tokens.iter().enumerate() {
            let att = rpl_tsa::verify_token_with_pin_kind(
                token,
                &imprint,
                authorities,
                policy.tsa_pin_kind(),
                None,
                &[],
            )
            .map_err(|error| SealError::InvalidToken { index, error })?;
            if out.iter().any(|a| a.authority_name == att.authority_name) {
                return Err(SealError::RepeatedAuthority {
                    index,
                    name: att.authority_name,
                });
            }
            out.push(att);
        }
        let need = usize::from(policy.k_tsa());
        if out.len() < need {
            return Err(SealError::InsufficientAuthorities {
                have: out.len(),
                need,
            });
        }
        Ok(out)
    }
}

fn check_phase(policy: &WitnessPolicy) -> Result<(), SealError> {
    if policy.bootstrap() == BootstrapPhase::TimestampAuthority {
        Ok(())
    } else {
        Err(SealError::NotTimestampAuthorityPhase)
    }
}

fn check_origin(policy: &WitnessPolicy, cp: &Checkpoint) -> Result<(), SealError> {
    if cp.origin == policy.origin() {
        Ok(())
    } else {
        Err(SealError::OriginMismatch {
            expected: policy.origin().to_owned(),
            got: cp.origin.clone(),
        })
    }
}

/// At most `|P_tsa_list|` tokens, with pairwise distinct hashes.
fn check_token_list(policy: &WitnessPolicy, hashes: &[[u8; 32]]) -> Result<(), SealError> {
    let max = policy.timestamp_authorities().len();
    if hashes.len() > max {
        return Err(SealError::TooManyTokens {
            count: hashes.len(),
            max,
        });
    }
    for (index, h) in hashes.iter().enumerate() {
        if hashes[..index].contains(h) {
            return Err(SealError::DuplicateToken { index });
        }
    }
    Ok(())
}

fn imprint(cp: &Checkpoint) -> [u8; 32] {
    rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0)
}

/// A seal record (`rpl-seal-record/v1`), parsed but not verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealRecord {
    checkpoint: Checkpoint,
    token_hashes: Vec<[u8; 32]>,
    tokens: Vec<Vec<u8>>,
    note: Vec<u8>,
    bytes: Vec<u8>,
}

impl SealRecord {
    /// Frames a signed `rpl-seal/v1` note and the tokens it lists into a record. The note is
    /// checked for format, not signature; the tokens only for count and length.
    ///
    /// # Errors
    ///
    /// [`SealError::Malformed`] if the note isn't a canonical `rpl-seal/v1` signed note with one
    /// signature line, or the token count or a length is out of range or differs from the
    /// note's; [`SealError::TooLarge`] if the record exceeds [`MAX_SEAL_RECORD_LEN`].
    pub fn from_parts(note: &[u8], tokens: &[Vec<u8>]) -> Result<Self, SealError> {
        tokens_shape(tokens)?;
        // The length, checked before anything is allocated.
        let len = SEAL_RECORD_MAGIC
            .len()
            .saturating_add(lengths_len(tokens))
            .saturating_add(tokens_len(tokens))
            .saturating_add(note.len());
        too_large(len)?;
        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(SEAL_RECORD_MAGIC);
        push_lengths(&mut bytes, tokens);
        for t in tokens {
            bytes.extend_from_slice(t);
        }
        bytes.extend_from_slice(note);
        Self::from_bytes(&bytes)
    }

    /// Parses a seal record, strictly (see the [module documentation](self)). Nothing is
    /// verified: see [`SealRecord::verify`] and [`SealScanner`].
    ///
    /// # Errors
    ///
    /// [`SealError::TooLarge`] for more than [`MAX_SEAL_RECORD_LEN`] bytes, or
    /// [`SealError::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealError> {
        too_large(bytes.len())?;
        let body = bytes
            .strip_prefix(SEAL_RECORD_MAGIC)
            .ok_or(SealError::Malformed("record magic"))?;
        let mut lines = Lines { rest: body };
        let n = lines.count("token count")?;
        let lens = lines.lengths(n)?;
        let (tokens, note) = lines.tokens(&lens)?;
        let parsed = Note::from_bytes(note).map_err(|_| SealError::Malformed("signed note"))?;
        if parsed.to_bytes() != note || parsed.signatures().len() != 1 {
            return Err(SealError::Malformed("signed note"));
        }
        let (checkpoint, token_hashes) = parse_note_text(parsed.text())?;
        if token_hashes.len() != n {
            return Err(SealError::Malformed("token count differs from the note's"));
        }
        Ok(Self {
            checkpoint,
            token_hashes,
            tokens,
            note: note.to_vec(),
            bytes: bytes.to_vec(),
        })
    }

    /// The record's bytes: the log entry.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The record's `tlog-tiles` leaf hash, `SHA-256(0x00 ‖ record)`.
    #[must_use]
    pub fn leaf_hash(&self) -> Hash {
        record_hash(&self.bytes)
    }

    /// The sealed checkpoint `S`, as the signed note states it.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// The carried tokens, in order.
    #[must_use]
    pub fn tokens(&self) -> &[Vec<u8>] {
        &self.tokens
    }

    /// The token hashes the signed note lists, in order.
    #[must_use]
    pub fn token_hashes(&self) -> &[[u8; 32]] {
        &self.token_hashes
    }

    /// The signed `rpl-seal/v1` note.
    #[must_use]
    pub fn note(&self) -> &[u8] {
        &self.note
    }

    /// Whether the kind-3 signature verifies under one of `policy`'s log keys and its binding.
    #[must_use]
    pub fn signature_verifies(&self, policy: &WitnessPolicy) -> bool {
        Note::from_bytes(&self.note)
            .is_ok_and(|note| policy.verify_log_note(&note, SignatureKind::SealRecord))
    }

    /// Rules 2 and 3: `0 < size(S) ≤ leaf_index`, and `S` consistent with `head`.
    fn check_in_log(
        &self,
        leaf_index: LeafIndex,
        head: &Checkpoint,
        consistency: &[Hash],
    ) -> Result<(), SealError> {
        let size = self.checkpoint.size;
        if size == 0 || size > leaf_index {
            return Err(SealError::SizeOutOfRange {
                size,
                bound: leaf_index,
            });
        }
        if consistency.len() > MAX_PROOF_LEN || !verify_extends(&self.checkpoint, head, consistency)
        {
            return Err(SealError::InconsistentRoot);
        }
        Ok(())
    }

    /// Rule 4: at most `|P_tsa_list|` tokens, pairwise distinct, each matching its signed hash.
    /// Structural: the sequencer never appends a record that fails it.
    fn check_token_structure(&self, policy: &WitnessPolicy) -> Result<(), SealError> {
        check_token_list(policy, &self.token_hashes)?;
        for (index, (token, h)) in self.tokens.iter().zip(&self.token_hashes).enumerate() {
            if token_hash(token) != *h {
                return Err(SealError::TokenHashMismatch { index });
            }
        }
        Ok(())
    }

    /// Rule 5: at least `P_k_tsa` authorities, the first valid token per authority. Not
    /// structural: tokens can stop verifying with no fault by the operator.
    fn attest(&self, policy: &WitnessPolicy) -> Result<Counted, SealError> {
        let (attestations, ignored) = rpl_tsa::attestations_with_pin_kind(
            &self.tokens,
            &imprint(&self.checkpoint),
            policy.timestamp_authorities(),
            policy.tsa_pin_kind(),
        );
        let need = usize::from(policy.k_tsa());
        if attestations.len() < need {
            return Err(SealError::InsufficientAuthorities {
                have: attestations.len(),
                need,
            });
        }
        Ok(Counted {
            attestations,
            ignored,
        })
    }

    fn verified(
        &self,
        policy: &WitnessPolicy,
        leaf_index: LeafIndex,
        counted: Counted,
    ) -> VerifiedSealRecord {
        VerifiedSealRecord {
            checkpoint: self.checkpoint.clone(),
            binding: policy.binding().clone(),
            leaf_index,
            record_hash: self.leaf_hash().0,
            attestations: counted.attestations,
            ignored_tokens: counted.ignored,
        }
    }

    /// Verifies that this record, at `leaf_index`, is a **valid** seal record (rules 1 to 5 of the
    /// [module documentation](self)) and **final**: covered by `mirrored`, a checkpoint the
    /// caller trusts (opened under `policy` and checked against the mirror), with `inclusion`
    /// its inclusion proof in `mirrored` and `consistency` the consistency proof from `S` to
    /// `mirrored` (O27).
    ///
    /// The result is a [`VerifiedSealRecord`], which deliberately does **not** implement
    /// [`AttestedTimes`]: `S` is a seal only when its record **counts** (the first valid record
    /// for its size, larger than every earlier valid record's), and only a log-order scan of
    /// every earlier seal record ([`SealScanner`]) can tell. Two valid records for one `S` carry
    /// different tokens, so relying parties that each took "a" valid record could reach
    /// different `T_ckpt`-based verdicts (O3, O9a); agreement needs the counted one.
    ///
    /// # Errors
    ///
    /// [`SealError::NotTimestampAuthorityPhase`], [`SealError::BindingMismatch`],
    /// [`SealError::OriginMismatch`], [`SealError::NotCovered`], [`SealError::InvalidInclusion`],
    /// [`SealError::MissingLogSignature`], [`SealError::SizeOutOfRange`],
    /// [`SealError::InconsistentRoot`], [`SealError::TooManyTokens`],
    /// [`SealError::DuplicateToken`], [`SealError::TokenHashMismatch`] or
    /// [`SealError::InsufficientAuthorities`], in that order.
    pub fn verify(
        &self,
        leaf_index: LeafIndex,
        policy: &WitnessPolicy,
        mirrored: &CosignedCheckpoint,
        inclusion: &[Hash],
        consistency: &[Hash],
    ) -> Result<VerifiedSealRecord, SealError> {
        let head = trusted_head(policy, mirrored)?;
        check_origin(policy, &self.checkpoint)?;
        check_covered(head, leaf_index, &self.leaf_hash(), inclusion)?;
        if !self.signature_verifies(policy) {
            return Err(SealError::MissingLogSignature);
        }
        self.check_in_log(leaf_index, head, consistency)?;
        self.check_token_structure(policy)?;
        let counted = self.attest(policy)?;
        Ok(self.verified(policy, leaf_index, counted))
    }
}

/// Whether a malformed seal record still carries a signed note with a valid kind-3 signature by
/// the log key, found where the format puts it: after the magic, the token count, the lengths,
/// the empty line and the tokens, to the end. The count, lengths and separator must parse (the
/// note can't be found otherwise); nothing else is required of the note but that it parses as a
/// signed note and one of its signature lines verifies over its text.
fn signed_note_in(entry: &[u8], policy: &WitnessPolicy) -> bool {
    let Some(body) = entry.strip_prefix(SEAL_RECORD_MAGIC) else {
        return false;
    };
    let mut lines = Lines { rest: body };
    let Ok(n) = lines.count("token count") else {
        return false;
    };
    let Ok(lens) = lines.lengths(n) else {
        return false;
    };
    let Ok((_, note)) = lines.tokens(&lens) else {
        return false;
    };
    Note::from_bytes(note)
        .is_ok_and(|note| policy.verify_log_note(&note, SignatureKind::SealRecord))
}

/// The trusted checkpoint `M`, after checking the phase and that `M` is this log's.
fn trusted_head<'a>(
    policy: &WitnessPolicy,
    mirrored: &'a CosignedCheckpoint,
) -> Result<&'a Checkpoint, SealError> {
    check_phase(policy)?;
    if mirrored.binding() != policy.binding() {
        return Err(SealError::BindingMismatch);
    }
    Ok(mirrored.checkpoint())
}

/// `consistency` proves that `new` extends `old`: within [`MAX_PROOF_LEN`], and empty when
/// there is nothing to prove (equal sizes, or an empty `old`), whatever
/// [`verify_extends`] makes of extra hashes.
fn extends(old: &Checkpoint, new: &Checkpoint, consistency: &[Hash]) -> bool {
    if (old.size == new.size || old.size == 0) && !consistency.is_empty() {
        return false;
    }
    consistency.len() <= MAX_PROOF_LEN && verify_extends(old, new, consistency)
}

/// Leaf 0 is the log's genesis (SPEC §7.8).
fn check_genesis(policy: &WitnessPolicy, entry: &[u8]) -> Result<(), SealError> {
    if record_hash(entry) == *policy.genesis_pin() {
        Ok(())
    } else {
        Err(SealError::GenesisMismatch)
    }
}

/// `leaf_index < size(head)` and the inclusion proof of `leaf` at `leaf_index` in `head`.
fn check_covered(
    head: &Checkpoint,
    leaf_index: LeafIndex,
    leaf: &Hash,
    inclusion: &[Hash],
) -> Result<(), SealError> {
    if leaf_index >= head.size {
        return Err(SealError::NotCovered {
            leaf_index,
            size: head.size,
        });
    }
    if inclusion.len() > MAX_PROOF_LEN
        || verify_inclusion_proof(&inclusion.to_vec(), head.size, head.root, leaf_index, *leaf)
            .is_err()
    {
        return Err(SealError::InvalidInclusion);
    }
    Ok(())
}

struct Counted {
    attestations: Vec<TimeAttestation>,
    ignored: Vec<(usize, TsaError)>,
}

/// A seal record that is **valid** and **final** at its leaf index ([`SealRecord::verify`]):
/// `S`'s checkpoint and the authorities its tokens attest by (the first valid token per
/// authority).
///
/// It does **not** implement [`AttestedTimes`], and it exposes no token times, so it can't be passed to
/// [`crate::checkpoint_time`] or [`crate::receipt_status`]: whether it **counts** for `S` needs
/// the log-order scan ([`SealScanner`], whose [`SealAttestedCheckpoint`]s do). There is no way to
/// turn one into the other outside the scan.
///
/// ```compile_fail
/// fn t_ckpt(v: &rpl_tlog::seal::VerifiedSealRecord) -> Option<u64> {
///     rpl_tlog::checkpoint_time(v) // VerifiedSealRecord isn't AttestedTimes
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSealRecord {
    checkpoint: Checkpoint,
    binding: LogBinding,
    leaf_index: LeafIndex,
    record_hash: [u8; 32],
    attestations: Vec<TimeAttestation>,
    ignored_tokens: Vec<(usize, TsaError)>,
}

impl VerifiedSealRecord {
    /// The sealed checkpoint `S`.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// The binding it was verified under.
    #[must_use]
    pub fn binding(&self) -> &LogBinding {
        &self.binding
    }

    /// The seal record's leaf index.
    #[must_use]
    pub fn leaf_index(&self) -> LeafIndex {
        self.leaf_index
    }

    /// The seal record's leaf hash.
    #[must_use]
    pub fn record_hash(&self) -> Hash {
        Hash(self.record_hash)
    }

    /// The names of the authorities that met rule 5 (the first valid token per authority), in
    /// the order they first verified.
    ///
    /// Deliberately names only: this record hasn't been shown to **count** (it may be a later
    /// duplicate of the one that does), so its tokens' times must not be used for `T_ckpt`,
    /// `T_late`, O3 or O9a. The attestations and their times are on the scan's
    /// [`SealAttestedCheckpoint`] ([`SealAttestedCheckpoint::attestations`]).
    #[must_use]
    pub fn authorities(&self) -> Vec<&str> {
        self.attestations
            .iter()
            .map(|a| a.authority_name.as_str())
            .collect()
    }

    /// The tokens that were ignored as invalid, by index, with why (valid tokens of an authority
    /// already counted are dropped silently, as `rpl-tsa` does).
    #[must_use]
    pub fn ignored_tokens(&self) -> &[(usize, TsaError)] {
        &self.ignored_tokens
    }
}

/// A seal that **counts**: the record the log-order scan counted for `S` (the first valid record
/// for its size, larger than every earlier valid record's), with its attestations. The
/// timestamp-authority phase's attested seal (SPEC §7.2, D57).
///
/// Made only by [`SealScanner`]. It implements [`crate::time::AttestedTimes`] with the counted
/// tokens' `genTime`s, one per authority, so [`crate::checkpoint_time`], [`crate::latest_time`],
/// [`crate::time::committed_before`] and [`crate::receipt_status`] work on it as on a witnessed
/// checkpoint. Its [`AttestedTimes::attested_checkpoint`] is `S`: entries past `size(S)` are
/// covered by the mirrored checkpoint but not sealed by `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealAttestedCheckpoint(VerifiedSealRecord);

impl SealAttestedCheckpoint {
    /// The counted record.
    #[must_use]
    pub fn record(&self) -> &VerifiedSealRecord {
        &self.0
    }

    /// The sealed checkpoint `S`.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.0.checkpoint
    }

    /// The counted seal record's leaf index.
    #[must_use]
    pub fn leaf_index(&self) -> LeafIndex {
        self.0.leaf_index
    }

    /// The counted attestations: the first valid token per authority, in the order their
    /// authorities first verified.
    #[must_use]
    pub fn attestations(&self) -> &[TimeAttestation] {
        &self.0.attestations
    }

    /// The counted `genTime`s by authority name.
    #[must_use]
    pub fn times_by_authority(&self) -> BTreeMap<&str, UnixMillis> {
        self.0
            .attestations
            .iter()
            .map(|a| (a.authority_name.as_str(), a.gen_time_ms))
            .collect()
    }
}

impl AttestedTimes for SealAttestedCheckpoint {
    fn attestation_times_ms(&self) -> Vec<UnixMillis> {
        let mut t: Vec<UnixMillis> = self.0.attestations.iter().map(|a| a.gen_time_ms).collect();
        t.sort_unstable();
        t
    }

    fn attested_checkpoint(&self) -> &Checkpoint {
        &self.0.checkpoint
    }

    fn attested_binding(&self) -> &LogBinding {
        &self.0.binding
    }
}

/// Evidence of operator misbehaviour: a seal record in the log with a valid kind-3 signature by
/// the log key, which the sequencer would never have appended. Each is ignored by the scan. With
/// the record's bytes, its inclusion proof and the trusted checkpoint, anyone can check it.
///
/// Most alarms are about what the kind-3 signature itself covers (the note text: `S`, the token
/// count and hashes) and need nothing else. [`SealAlarm::TokenHashMismatch`] and
/// [`SealAlarm::Malformed`] (outside the signed text) are about bytes the signature doesn't
/// cover; they are attributable to the operator because the entry is in its log and the
/// sequencer appends seal records only through `/seal` (it refuses `add-entry` bodies starting
/// with [`SEAL_RECORD_PREFIX`]).
///
/// A record that is structurally fine but whose tokens don't reach `P_k_tsa` valid authorities
/// is **not** an alarm ([`SealVerdict::Ignored`] with [`SealError::InsufficientAuthorities`]):
/// tokens can stop verifying with no fault by the operator, for example under a stricter
/// `rpl-tsa` or after a compromised pin is removed.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealAlarm {
    /// The record doesn't conform to `rpl-seal-record/v1` or `rpl-seal/v1`, yet its note's
    /// kind-3 signature verifies.
    Malformed {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// What is malformed.
        reason: SealError,
    },
    /// The signed note names another origin than the log's.
    OriginMismatch {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// The sealed checkpoint.
        checkpoint: Checkpoint,
    },
    /// More tokens than authorities in `P_tsa_list`.
    TooManyTokens {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// The sealed checkpoint.
        checkpoint: Checkpoint,
        /// The token count.
        count: usize,
        /// `|P_tsa_list|`.
        max: usize,
    },
    /// Two tokens with the same hash.
    DuplicateToken {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// The sealed checkpoint.
        checkpoint: Checkpoint,
        /// The later token's index.
        index: usize,
    },
    /// A carried token isn't the one the signed note lists.
    TokenHashMismatch {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// The sealed checkpoint.
        checkpoint: Checkpoint,
        /// The token's index.
        index: usize,
    },
    /// `size(S) = 0` or `size(S) > i`: a seal of a tree the record isn't in.
    SizeOutOfRange {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// The sealed checkpoint.
        checkpoint: Checkpoint,
    },
    /// `S`'s root isn't the log's root at its size.
    InconsistentRoot {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// The sealed checkpoint.
        checkpoint: Checkpoint,
    },
    /// A second record for a size that already has a counted one.
    DuplicateSize {
        /// The later record's leaf index.
        leaf_index: LeafIndex,
        /// The sealed checkpoint.
        checkpoint: Checkpoint,
        /// The leaf index of the record that counts for this size.
        counted_at: LeafIndex,
    },
    /// A record whose size is smaller than an earlier valid record's.
    NonIncreasing {
        /// The record's leaf index.
        leaf_index: LeafIndex,
        /// The sealed checkpoint.
        checkpoint: Checkpoint,
        /// The largest size of an earlier valid record.
        floor: u64,
    },
}

/// What the scan made of one entry.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealVerdict {
    /// The entry isn't a seal record: the genesis at leaf 0, or an entry that doesn't start with
    /// [`SEAL_RECORD_MAGIC`].
    NotASealRecord,
    /// A valid record that counts: the first valid one for its size, larger than every earlier
    /// valid record's.
    Counted(Box<SealAttestedCheckpoint>),
    /// Not counted, and no evidence: no valid kind-3 signature by the log key (or none that can
    /// be found), or, with [`SealError::InsufficientAuthorities`], a structurally sound record
    /// whose tokens don't reach `P_k_tsa` valid authorities (no fault by the operator is implied;
    /// see [`SealAlarm`]). It doesn't move the floor.
    Ignored(SealError),
    /// Signed with kind 3 by the log key, but not counted: evidence of operator misbehaviour.
    Alarm(SealAlarm),
}

/// Scans a log's seal records in log order (SPEC §7.2, D57): the first valid record for a size
/// counts, each must name a size strictly larger than every earlier valid record's, and
/// misbehaviour raises a [`SealAlarm`].
///
/// The scan is against one trusted checkpoint `M` (opened under the policy and checked against
/// the mirror) and reads **every** entry of `M`'s tree from leaf 0, contiguously, each
/// authenticated against `M`: leaf 0 must be the log's genesis, and every entry, seal record or
/// not, must come with its inclusion proof in `M`. A tree has no index of its seal records, so
/// only an authenticated read of every earlier leaf shows that no earlier record exists; a
/// skipped or substituted entry could change which record counts. [`SealScanner::observe`]
/// enforces this one entry at a time, and [`SealScanner::scan_tiles`] reads the whole tree from
/// tiles. Either way a [`SealAttestedCheckpoint`] exists only for a record whose every
/// predecessor has been read and authenticated.
///
/// # Resuming from a saved scan
///
/// A complete scan with no alarm exports its progress ([`SealScanner::state`], a
/// [`SealScanState`]): the log's binding, the checkpoint it scanned, its floor, and the size and
/// leaf index of every seal it counted. [`SealScanner::resume`] (and
/// [`SealScanner::scan_tiles_from`]) continues from it to a newer trusted checkpoint `M`, after
/// checking a consistency proof from the saved head to `M`, and reads only the entries past the
/// saved head. This is exactly as strict as a scan of `M` from leaf 0: the verdict on an entry
/// at `i ≥ 1` depends only on the policy, the log's roots (the same at every size in any
/// checkpoint that extends the saved one), the floor and the counted sizes, and alarmed or
/// ignored records change neither, so the saved state determines every later verdict. A scan
/// that raised an alarm exports nothing (alarms are evidence, so such a log is scanned in full
/// every time), and a saved state reached by another verifier
/// ([`crate::scan_state::scan_state_verifier`]) is not resumed.
///
/// A resumed scanner knows the seals counted before it resumed only by size and leaf index:
/// [`SealScanner::counted`] holds the seals counted since ([`SealScanner::started_at`]),
/// [`SealScanner::latest_counted`] and [`SealScanner::counted_at`] cover all of them,
/// [`SealScanner::seal_for`] and [`SealScanner::first_seal_including`] answer
/// [`SealError::CountedBeforeResume`] for an earlier one, and
/// [`SealScanner::reverify_counted`] re-verifies one from its entry.
#[derive(Debug)]
pub struct SealScanner<'p> {
    policy: &'p WitnessPolicy,
    head: Checkpoint,
    /// The first leaf this scanner read: 0, or the saved head's size after a resume.
    start: LeafIndex,
    /// The entries observed so far are exactly `0..next`.
    next: LeafIndex,
    floor: u64,
    counted_at: BTreeMap<u64, LeafIndex>,
    /// The seals counted at leaves `start..next`.
    counted: Vec<SealAttestedCheckpoint>,
    alarms: Vec<SealAlarm>,
}

impl<'p> SealScanner<'p> {
    /// A scanner of the log `policy` describes, against the trusted checkpoint `mirrored`.
    ///
    /// # Errors
    ///
    /// [`SealError::NotTimestampAuthorityPhase`] or [`SealError::BindingMismatch`].
    pub fn new(
        policy: &'p WitnessPolicy,
        mirrored: &CosignedCheckpoint,
    ) -> Result<Self, SealError> {
        let head = trusted_head(policy, mirrored)?.clone();
        Ok(Self {
            policy,
            head,
            start: 0,
            next: 0,
            floor: 0,
            counted_at: BTreeMap::new(),
            counted: Vec::new(),
            alarms: Vec::new(),
        })
    }

    /// Observes the entry `entry` at `leaf_index`, with its inclusion proof in the trusted
    /// checkpoint `M`. Entries are observed in order from leaf 0 (or, on a resumed scanner, from
    /// the saved head's size), with no gaps: `leaf_index` must be [`SealScanner::observed`]. Every entry's inclusion proof is checked before
    /// anything else is looked at, and leaf 0 must be the log's genesis
    /// ([`WitnessPolicy::genesis_pin`]). After an error nothing has changed, so the entry can be
    /// observed again with the right proofs.
    ///
    /// If the entry is a seal record signed with kind 3 by the log key, with `0 < size(S) ≤
    /// leaf_index`, the scan needs **the log's own root** at `size(S)` to tell a consistent seal
    /// from an inconsistent one: `log_root` is that root with the consistency proof from
    /// `(size(S), root)` to `M` (from the log's tiles, [`TileSet::root_at`] and
    /// [`TileSet::consistency_proof`]). [`TileSet::consistency_proof`] is safe here because the
    /// root comes from [`TileSet::root_at`], authenticated against `M`'s root: authenticated
    /// tiles always prove it, so its `InconsistentRoot` can only be a tile read fault: an error
    /// to retry, never a verdict. Elsewhere, where the older root
    /// isn't already authenticated, use [`TileSet::prove_consistency`], which separates the
    /// two. An alarm is raised only on a root proven to be the log's, so a wrong proof is the
    /// caller's error, never evidence. Other entries ignore `log_root`.
    ///
    /// # Errors
    ///
    /// [`SealError::OutOfOrder`] if `leaf_index` isn't the next entry (0 first);
    /// [`SealError::NotCovered`] or [`SealError::InvalidInclusion`] if the entry isn't proven at
    /// `leaf_index` in `M`; [`SealError::GenesisMismatch`] if leaf 0 isn't the log's genesis
    /// (the tree isn't this log's); [`SealError::InvalidLogRoot`] if `log_root` is needed and
    /// missing, for another size, or not proven by its proof. Apart from `GenesisMismatch`, these
    /// are the caller's mistakes, not verdicts.
    pub fn observe(
        &mut self,
        leaf_index: LeafIndex,
        entry: &[u8],
        inclusion: &[Hash],
        log_root: Option<(Hash, &[Hash])>,
    ) -> Result<SealVerdict, SealError> {
        if leaf_index != self.next {
            return Err(SealError::OutOfOrder {
                leaf_index,
                expected: self.next,
            });
        }
        // Every entry, seal record or not, is authenticated against M first: a substituted
        // entry or an index beyond M fails here.
        check_covered(&self.head, leaf_index, &record_hash(entry), inclusion)?;
        // leaf_index < size(M) ≤ u64::MAX, so this never fails.
        let next = leaf_index.checked_add(1).ok_or(SealError::NotCovered {
            leaf_index,
            size: self.head.size,
        })?;
        if leaf_index == 0 {
            check_genesis(self.policy, entry)?;
            self.next = next;
            return Ok(SealVerdict::NotASealRecord);
        }
        if !entry.starts_with(SEAL_RECORD_MAGIC) {
            self.next = next;
            return Ok(SealVerdict::NotASealRecord);
        }
        let head = self.head.clone();
        let verdict = self.judge(leaf_index, entry, |size| {
            let (root, proof) = log_root.ok_or(SealError::InvalidLogRoot)?;
            let at = Checkpoint {
                origin: head.origin.clone(),
                size,
                root,
            };
            if proof.len() > MAX_PROOF_LEN || !verify_extends(&at, &head, proof) {
                return Err(SealError::InvalidLogRoot);
            }
            Ok(root)
        })?;
        self.next = next;
        Ok(verdict)
    }

    /// How many entries have been observed: the scan has read and authenticated exactly the
    /// leaves `0..observed()`, and the next entry to observe is `observed()`. The scan is
    /// complete for `M` when this is `size(M)`.
    #[must_use]
    pub fn observed(&self) -> LeafIndex {
        self.next
    }

    /// The verdict on a seal record already proven at `leaf_index` in the trusted checkpoint;
    /// `log_root(size)` gives the log's own root at `size` (`0 < size ≤ leaf_index`), proven
    /// against the trusted checkpoint, or the caller's error.
    fn judge<E>(
        &mut self,
        leaf_index: LeafIndex,
        entry: &[u8],
        log_root: impl FnOnce(u64) -> Result<Hash, E>,
    ) -> Result<SealVerdict, E> {
        let record = match SealRecord::from_bytes(entry) {
            Ok(r) => r,
            Err(e) => {
                return Ok(if signed_note_in(entry, self.policy) {
                    self.alarm(SealAlarm::Malformed {
                        leaf_index,
                        reason: e,
                    })
                } else {
                    SealVerdict::Ignored(e)
                });
            }
        };
        if !record.signature_verifies(self.policy) {
            return Ok(SealVerdict::Ignored(SealError::MissingLogSignature));
        }
        // From here on the log key signed it: every structural refusal below is evidence.
        let checkpoint = record.checkpoint.clone();
        let size = checkpoint.size;
        let structural = if check_origin(self.policy, &checkpoint).is_err() {
            Some(SealAlarm::OriginMismatch {
                leaf_index,
                checkpoint: checkpoint.clone(),
            })
        } else if size == 0 || size > leaf_index {
            Some(SealAlarm::SizeOutOfRange {
                leaf_index,
                checkpoint: checkpoint.clone(),
            })
        } else if log_root(size)? != checkpoint.root {
            Some(SealAlarm::InconsistentRoot {
                leaf_index,
                checkpoint: checkpoint.clone(),
            })
        } else {
            match record.check_token_structure(self.policy) {
                Ok(()) => None,
                Err(SealError::TooManyTokens { count, max }) => Some(SealAlarm::TooManyTokens {
                    leaf_index,
                    checkpoint: checkpoint.clone(),
                    count,
                    max,
                }),
                Err(SealError::DuplicateToken { index }) => Some(SealAlarm::DuplicateToken {
                    leaf_index,
                    checkpoint: checkpoint.clone(),
                    index,
                }),
                Err(SealError::TokenHashMismatch { index }) => Some(SealAlarm::TokenHashMismatch {
                    leaf_index,
                    checkpoint: checkpoint.clone(),
                    index,
                }),
                Err(reason) => Some(SealAlarm::Malformed { leaf_index, reason }),
            }
        };
        let alarm = structural.or_else(|| {
            (size <= self.floor).then(|| match self.counted_at.get(&size) {
                Some(&counted_at) => SealAlarm::DuplicateSize {
                    leaf_index,
                    checkpoint: checkpoint.clone(),
                    counted_at,
                },
                None => SealAlarm::NonIncreasing {
                    leaf_index,
                    checkpoint: checkpoint.clone(),
                    floor: self.floor,
                },
            })
        });
        if let Some(a) = alarm {
            return Ok(self.alarm(a));
        }
        // Structurally sound and in order: whether it counts now depends only on its tokens,
        // which can fail with no fault by the operator (no alarm).
        Ok(match record.attest(self.policy) {
            Ok(counted) => {
                let seal =
                    SealAttestedCheckpoint(record.verified(self.policy, leaf_index, counted));
                self.floor = size;
                self.counted_at.insert(size, leaf_index);
                self.counted.push(seal.clone());
                SealVerdict::Counted(Box::new(seal))
            }
            Err(e) => SealVerdict::Ignored(e),
        })
    }

    fn alarm(&mut self, a: SealAlarm) -> SealVerdict {
        self.alarms.push(a.clone());
        SealVerdict::Alarm(a)
    }

    /// The counted seals this scanner holds, in log order (so in strictly increasing size): on
    /// a full scan every one, on a resumed scanner those counted at leaves from
    /// [`SealScanner::started_at`] on (the earlier ones are in [`SealScanner::counted_at`], by
    /// size and leaf index only).
    #[must_use]
    pub fn counted(&self) -> &[SealAttestedCheckpoint] {
        &self.counted
    }

    /// Every counted seal's size and its record's leaf index, before a resume or after, by size
    /// (both strictly increase together).
    #[must_use]
    pub fn counted_at(&self) -> &BTreeMap<u64, LeafIndex> {
        &self.counted_at
    }

    /// The latest counted seal, before a resume or after: its size and its record's leaf index.
    #[must_use]
    pub fn latest_counted(&self) -> Option<(u64, LeafIndex)> {
        self.counted_at.last_key_value().map(|(s, i)| (*s, *i))
    }

    /// The first leaf this scanner read: 0 for a full scan, the saved head's size for a resumed
    /// one ([`SealScanner::resume`]). [`SealScanner::counted`] holds the seals counted from here
    /// on.
    #[must_use]
    pub fn started_at(&self) -> LeafIndex {
        self.start
    }

    /// The alarms so far, in log order. A resumed scanner starts with none: a saved state comes
    /// only from a scan that raised none.
    #[must_use]
    pub fn alarms(&self) -> &[SealAlarm] {
        &self.alarms
    }

    /// The largest size of a valid record so far (0 before any).
    #[must_use]
    pub fn floor(&self) -> u64 {
        self.floor
    }

    /// The trusted checkpoint `M` this scanner reads against.
    #[must_use]
    pub fn head(&self) -> &Checkpoint {
        &self.head
    }

    /// The held seal counted at `leaf_index` for `size`, or [`SealError::CountedBeforeResume`].
    fn held(&self, size: u64, leaf_index: LeafIndex) -> Result<&SealAttestedCheckpoint, SealError> {
        self.counted
            .iter()
            .find(|s| s.leaf_index() == leaf_index)
            .ok_or(SealError::CountedBeforeResume { size, leaf_index })
    }

    /// The counted seal for exactly `size`, if any.
    ///
    /// # Errors
    ///
    /// [`SealError::CountedBeforeResume`] if a seal for `size` counted before this scanner
    /// resumed (never on a full scan): it exists, but its attestations are not held
    /// ([`SealScanner::reverify_counted`]).
    pub fn seal_for(&self, size: u64) -> Result<Option<&SealAttestedCheckpoint>, SealError> {
        self.counted_at
            .get(&size)
            .map(|&i| self.held(size, i))
            .transpose()
    }

    /// The first counted seal that includes leaf `index` (`index < size(S)`): the seal whose
    /// times are an entry's `T_ckpt` and `T_late` (SPEC §7.2, D53).
    ///
    /// # Errors
    ///
    /// [`SealError::CountedBeforeResume`] if that seal counted before this scanner resumed
    /// (never on a full scan): it exists, but its attestations are not held
    /// ([`SealScanner::reverify_counted`]).
    pub fn first_seal_including(
        &self,
        index: LeafIndex,
    ) -> Result<Option<&SealAttestedCheckpoint>, SealError> {
        self.counted_at
            .range((Bound::Excluded(index), Bound::Unbounded))
            .next()
            .map(|(&size, &i)| self.held(size, i))
            .transpose()
    }

    /// Re-verifies a seal this scan counted, typically one counted before a resume, whose
    /// attestations the scanner doesn't hold: `entry` at `leaf_index`, with its inclusion proof
    /// in the trusted checkpoint `M` and `consistency`, the consistency proof from the record's
    /// `S` to `M`. Returns its [`SealAttestedCheckpoint`] only if the scan counted exactly this
    /// record for its size (`counted_at[size(S)] = leaf_index`) and the record is valid now
    /// (rules 1 to 5 of the [module documentation](self), as [`SealRecord::verify`] checks them).
    ///
    /// Counting needed the earlier records, which the scan read; validity is re-checked here.
    /// Under a stricter verifier a record that counted when it was scanned can fail now: that
    /// is an error, never an alarm (and a saved state is never resumed under another verifier).
    ///
    /// # Errors
    ///
    /// [`SealError::NotCovered`] or [`SealError::InvalidInclusion`] if the entry isn't proven
    /// at `leaf_index` in `M`; [`SealError::Malformed`] or [`SealError::TooLarge`] if it isn't a
    /// seal record; [`SealError::NotCounted`] if the scan didn't count it for its size; then
    /// [`SealError::MissingLogSignature`], [`SealError::OriginMismatch`],
    /// [`SealError::SizeOutOfRange`], [`SealError::InconsistentRoot`],
    /// [`SealError::TooManyTokens`], [`SealError::DuplicateToken`],
    /// [`SealError::TokenHashMismatch`] or [`SealError::InsufficientAuthorities`], in that order.
    pub fn reverify_counted(
        &self,
        leaf_index: LeafIndex,
        entry: &[u8],
        inclusion: &[Hash],
        consistency: &[Hash],
    ) -> Result<SealAttestedCheckpoint, SealError> {
        check_covered(&self.head, leaf_index, &record_hash(entry), inclusion)?;
        let record = SealRecord::from_bytes(entry)?;
        let size = record.checkpoint.size;
        if self.counted_at.get(&size) != Some(&leaf_index) {
            return Err(SealError::NotCounted { size, leaf_index });
        }
        if !record.signature_verifies(self.policy) {
            return Err(SealError::MissingLogSignature);
        }
        check_origin(self.policy, &record.checkpoint)?;
        record.check_in_log(leaf_index, &self.head, consistency)?;
        record.check_token_structure(self.policy)?;
        let counted = record.attest(self.policy)?;
        Ok(SealAttestedCheckpoint(record.verified(
            self.policy,
            leaf_index,
            counted,
        )))
    }

    /// The scan's progress, to resume from later ([`SealScanner::resume`]): the log's binding,
    /// the verifier ([`crate::scan_state::scan_state_verifier`]), the policy's digest
    /// ([`WitnessPolicy::policy_digest`]), the trusted checkpoint, the floor and every counted
    /// seal's size and leaf index.
    ///
    /// # Errors
    ///
    /// [`SealError::ScanAlarmed`] if the scan raised any alarm (a resumed scan must never
    /// forget one: such a log gets a full scan); [`SealError::ScanIncomplete`] unless the scan
    /// has read every entry of its trusted checkpoint (`observed() = size(M)`);
    /// [`SealError::UnencodableScanState`] if a field of the binding is longer than
    /// [`MAX_BINDING_FIELD_LEN`], so that every exported state decodes.
    pub fn state(&self) -> Result<SealScanState, SealError> {
        if !self.alarms.is_empty() {
            return Err(SealError::ScanAlarmed {
                alarms: self.alarms.len(),
            });
        }
        if self.next != self.head.size {
            return Err(SealError::ScanIncomplete {
                observed: self.next,
                size: self.head.size,
            });
        }
        self.export(self.head.clone())
    }

    /// The state with head `head` (already checked against the scan): refused if the binding
    /// can't round-trip through the encoding.
    fn export(&self, head: Checkpoint) -> Result<SealScanState, SealError> {
        let binding = self.policy.binding();
        for (what, len) in [
            ("context prefix", binding.ctx_prefix().len()),
            ("key-ID domain", binding.key_id_domain().len()),
            ("origin", binding.origin().len()),
        ] {
            if len > MAX_BINDING_FIELD_LEN {
                return Err(SealError::UnencodableScanState(what));
            }
        }
        Ok(SealScanState {
            binding: binding.clone(),
            verifier: scan_state_verifier(),
            policy: self.policy.policy_digest().0,
            head,
            floor: self.floor,
            counted_at: self.counted_at.clone(),
        })
    }

    /// The state of this scan at `earlier`, a checkpoint its trusted checkpoint `M` extends
    /// (`consistency` is the proof from `earlier` to `M`), once the scan has read exactly
    /// `earlier`'s entries (`observed() = size(earlier)`, [`SealScanner::scan_tiles_to`]). The
    /// verdict on an entry reads only the log's roots at sizes up to its own index, the same in
    /// `earlier`'s tree and in `M`'s, so this is the state a complete scan of `earlier` would
    /// export.
    ///
    /// # Errors
    ///
    /// As [`SealScanner::state`] ([`SealError::ScanIncomplete`] unless `observed() =
    /// size(earlier)`), or [`SealError::ResumeInconsistent`] if `consistency` doesn't prove
    /// that `M` extends `earlier` (the caller's error).
    pub fn state_at(
        &self,
        earlier: &Checkpoint,
        consistency: &[Hash],
    ) -> Result<SealScanState, SealError> {
        if !self.alarms.is_empty() {
            return Err(SealError::ScanAlarmed {
                alarms: self.alarms.len(),
            });
        }
        if self.next != earlier.size {
            return Err(SealError::ScanIncomplete {
                observed: self.next,
                size: earlier.size,
            });
        }
        if !extends(earlier, &self.head, consistency) {
            return Err(SealError::ResumeInconsistent {
                saved: Box::new(earlier.clone()),
                new: Box::new(self.head.clone()),
            });
        }
        self.export(earlier.clone())
    }

    /// A scanner of the log `policy` describes, resumed from `state` and reading against the
    /// newer trusted checkpoint `mirrored`, with `consistency` the consistency proof from the
    /// saved head to `mirrored`. It needs the entries from the saved head's size on
    /// ([`SealScanner::observed`]), observed as on a new scanner or read from tiles
    /// ([`SealScanner::scan_tiles_from`]); its floor and counted sizes are the saved ones, and it
    /// holds no counted seal and no alarm yet (see the [type documentation](Self)). Equal sizes
    /// need equal roots.
    ///
    /// # Errors
    ///
    /// [`SealError::NotTimestampAuthorityPhase`] or [`SealError::BindingMismatch`] as
    /// [`SealScanner::new`]; [`SealError::ScanStateMismatch`] if `state` is another log's or
    /// another verifier's, or [`SealError::ScanStatePolicyMismatch`] if it was reached under
    /// a policy with another digest (scan from leaf 0 instead); [`SealError::ResumeInconsistent`] if
    /// `consistency` doesn't prove that `mirrored` extends the saved head (a fork or a
    /// rollback, if the proof came from the log's own tiles: a safety event, not a reason to
    /// scan from leaf 0).
    pub fn resume(
        policy: &'p WitnessPolicy,
        state: &SealScanState,
        mirrored: &CosignedCheckpoint,
        consistency: &[Hash],
    ) -> Result<Self, SealError> {
        let head = trusted_head(policy, mirrored)?.clone();
        if state.binding != *policy.binding() {
            return Err(SealError::ScanStateMismatch("log"));
        }
        if state.verifier != scan_state_verifier() {
            return Err(SealError::ScanStateMismatch("verifier"));
        }
        if state.policy != policy.policy_digest().0 {
            return Err(SealError::ScanStatePolicyMismatch);
        }
        if !extends(&state.head, &head, consistency) {
            return Err(SealError::ResumeInconsistent {
                saved: Box::new(state.head.clone()),
                new: Box::new(head),
            });
        }
        Ok(Self {
            policy,
            head,
            start: state.head.size,
            next: state.head.size,
            floor: state.floor,
            counted_at: state.counted_at.clone(),
            counted: Vec::new(),
            alarms: Vec::new(),
        })
    }

    /// Scans every entry of the trusted checkpoint `mirrored` from `tiles`: the entries are read
    /// and checked against its root ([`TileSet::entries`]), so the scan is complete, leaf 0 must
    /// be the log's genesis, and the log's root at each seal record's size is computed from the
    /// hash tiles ([`TileSet::root_at`]).
    ///
    /// The caller fetches the entry bundles and hash tiles for the whole tree
    /// ([`crate::tiles::entry_tiles`]`(0..size, size)`) and, for each seal record, the tiles of
    /// [`crate::tiles::root_tiles`]`(size(S), size(M))`; a tile that is still missing is
    /// returned as [`TileError::MissingTile`], to fetch and retry.
    ///
    /// # Errors
    ///
    /// [`ScanError::Seal`] as [`SealScanner::new`] or with [`SealError::GenesisMismatch`] if
    /// leaf 0 isn't the log's genesis, or [`ScanError::Tile`] if a tile is missing or the tiles
    /// are inconsistent with `mirrored`.
    pub fn scan_tiles(
        policy: &'p WitnessPolicy,
        mirrored: &CosignedCheckpoint,
        tiles: &TileSet,
    ) -> Result<Self, ScanError> {
        let mut scanner = Self::new(policy, mirrored)?;
        scanner.scan_rest(tiles)?;
        Ok(scanner)
    }

    /// [`SealScanner::resume`] from `state` to `mirrored`, then reads the entries from the saved
    /// head's size to `size(mirrored)` from `tiles`, checked against `mirrored`'s root, judging
    /// each seal record as [`SealScanner::scan_tiles`] does (the log's root at its size from
    /// the hash tiles of `mirrored`). Only those entries are read.
    ///
    /// The caller fetches [`crate::tiles::entry_tiles`]`(size(saved)..size, size)` and, for each
    /// seal record, the tiles of [`crate::tiles::root_tiles`]`(size(S), size(M))`; a tile that is
    /// still missing is returned as [`TileError::MissingTile`], to fetch and retry.
    ///
    /// # Errors
    ///
    /// [`ScanError::Seal`] as [`SealScanner::resume`] (or with [`SealError::GenesisMismatch`]
    /// if the saved head is empty and leaf 0 isn't the genesis), or [`ScanError::Tile`] if a
    /// tile is missing or the tiles are inconsistent with `mirrored`.
    pub fn scan_tiles_from(
        policy: &'p WitnessPolicy,
        state: &SealScanState,
        mirrored: &CosignedCheckpoint,
        consistency: &[Hash],
        tiles: &TileSet,
    ) -> Result<Self, ScanError> {
        let mut scanner = Self::resume(policy, state, mirrored, consistency)?;
        scanner.scan_rest(tiles)?;
        Ok(scanner)
    }

    /// Reads the entries `observed()..size(M)` from `tiles` and judges them.
    fn scan_rest(&mut self, tiles: &TileSet) -> Result<(), ScanError> {
        self.scan_tiles_to(tiles, self.head.size)
    }

    /// Reads the entries `observed()..end` of the trusted checkpoint `M` from `tiles`, checked
    /// against `M`'s root, and judges them as [`SealScanner::scan_tiles`] does: leaf 0 must be
    /// the genesis, and every seal record is judged with the log's root from `M`'s hash tiles.
    /// Each entry is observed in turn, so after an error the scanner has observed exactly the
    /// entries before the one that failed, and a call after fetching the missing tile goes on
    /// from there. `end = observed()` reads nothing.
    ///
    /// With `end < size(M)`, the scanner can then export the state of the earlier checkpoint of
    /// size `end` ([`SealScanner::state_at`]) and go on to `size(M)`, all from `M`'s tiles.
    ///
    /// # Errors
    ///
    /// [`ScanError::Seal`] with [`SealError::OutOfOrder`] if `end < observed()`,
    /// [`SealError::NotCovered`] if `end > size(M)`, or [`SealError::GenesisMismatch`] if
    /// leaf 0 isn't the log's genesis; [`ScanError::Tile`] if a tile is missing or the tiles are
    /// inconsistent with `M`.
    pub fn scan_tiles_to(&mut self, tiles: &TileSet, end: u64) -> Result<(), ScanError> {
        let start = self.next;
        if end < start {
            return Err(SealError::OutOfOrder {
                leaf_index: end,
                expected: start,
            }
            .into());
        }
        if end > self.head.size {
            return Err(SealError::NotCovered {
                leaf_index: end - 1,
                size: self.head.size,
            }
            .into());
        }
        if start == end {
            return Ok(());
        }
        let head = self.head.clone();
        let entries = tiles.entries(&head, start..end)?;
        for (index, entry) in (start..).zip(&entries) {
            if index == 0 {
                check_genesis(self.policy, entry)?;
            } else if entry.starts_with(SEAL_RECORD_MAGIC) {
                // `judge` changes nothing before it fails (only `root_at` can fail it).
                self.judge(index, entry, |size| tiles.root_at(&head, size))?;
            }
            self.next = index + 1;
        }
        Ok(())
    }
}

/// Why [`SealScanner::scan_tiles`] failed.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ScanError {
    /// The scanner couldn't be built.
    #[error("seal scan: {0}")]
    Seal(#[from] SealError),
    /// A tile is missing (fetch it and retry) or inconsistent.
    #[error("seal scan: {0}")]
    Tile(#[from] TileError),
}

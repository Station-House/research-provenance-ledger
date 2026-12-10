//! Timestamp-authority attestations of a seal: logged RFC 3161 tokens (SPEC §7.2, D48, D56, D57).
//!
//! In the timestamp-authority phase a seal's time comes from RFC 3161 tokens, by at least `k_tsa`
//! distinct authorities of the genesis's list, over the SHA-256 of the seal's canonical checkpoint
//! text ([`rpl_tsa::checkpoint_imprint`]). **Only logged tokens count (D57):** each token is
//! appended to the log as a [token record](#the-token-record-rpl-tsa-tokenv1), and a seal `S`'s
//! attestations are exactly the valid token records for `S` at log indices
//! `[size(S), size(next seal))`, in log order, the first valid one per authority name.
//!
//! Public authorities are stateless: they timestamp an old checkpoint whenever asked. A token
//! fetched later, or handed over out of band, would let anyone push `T_ckpt` and `T_late` later,
//! and frame an honest operator under O9a. The window makes the set of counted tokens a function of
//! the log alone, so every verifier computes the same attestations, `T_ckpt` and `T_late` for a
//! seal; and it bounds how late the operator can fetch tokens to one seal period, which only makes
//! the times later (SPEC §7.2).
//!
//! # The token record (`rpl-tsa-token/v1`)
//!
//! A log entry, normative:
//!
//! ```text
//! rpl-tsa-token/v1
//! <origin>
//! <size>
//! <base64 root>
//! <authority name>
//!
//! <DER token bytes>
//! ```
//!
//! - Each of the five header lines ends with a newline; then comes one empty line (a single
//!   `\n`), and every remaining byte, to the end of the entry, is the token: a DER CMS
//!   `ContentInfo` exactly as the authority issued it (the `timeStampToken` of its
//!   `TimeStampResp`, [`rpl_tsa::token_from_response`]). The token is at least one byte.
//! - `origin`, `size` and `root` name the seal the token attests: `origin` is 1 to 255 bytes of
//!   UTF-8 without control characters; `size` is unsigned decimal without leading zeros (`0`
//!   itself is allowed), at most `u64::MAX`; `root` is 32 bytes in standard base64 with padding,
//!   exactly 44 characters, canonical.
//! - `authority name` is the genesis name of the authority that issued the token (1 to 255 bytes
//!   of UTF-8 without control characters). It must equal the name the token verifies under; a
//!   mismatch makes the record invalid.
//! - The whole record is at most [`MAX_ENTRY_LEN`] (65 535) bytes: one log entry.
//!
//! An entry is a token record if it starts with the version line `rpl-tsa-token/v1\n`; parsing
//! ([`TokenRecord::from_bytes`]) is then strict, and a record that doesn't parse is reported as a
//! failure. `crates/rpl-tlog/tests/vectors/tsa-token-record-v1.txt` holds a vector.
//!
//! # Attestation
//!
//! [`WitnessPolicy::attest_tsa`] takes the seal `S` (opened by [`WitnessPolicy::open`] under a
//! timestamp-authority-phase policy, so `k = 0`), the next mirrored seal's size, and the log's
//! entries at `[size(S), next_size)` with their indices. The caller must have proven those entries
//! to be the log's, against a checkpoint it has already accepted that extends `S` (the next seal,
//! or a later one): by inclusion proofs, or through the tiles with [`window_entries`]. It checks:
//!
//! 1. the policy is in the timestamp-authority phase, and `S` was opened under it (same binding);
//! 2. `next_size > size(S)`, and the entries are **exactly** the indices
//!    `size(S), size(S) + 1, …, next_size − 1`, once each, in order (so no record can be dropped
//!    or reordered to change which token counts first);
//! 3. each entry that is a token record naming `S` (same origin, size and root) is verified with
//!    [`rpl_tsa::verify_token`] against the genesis's authorities (any of an authority's pins) and
//!    `S`'s imprint, without a nonce; its record must name the authority it verifies under;
//! 4. per authority name, the first valid record in log order counts; later ones are dropped;
//! 5. at least `k_tsa` authorities count.
//!
//! Entries that aren't token records, and token records naming another checkpoint, are skipped
//! silently. Token records that don't parse, don't verify, or name the wrong authority are
//! skipped and reported ([`TsaAttestedCheckpoint::failures`], or in the error).
//!
//! The cutover `ParamChange` to witness phase 2 or 3 (after which TSA-only seals are rejected) is
//! out of scope for this release: a policy comes from the genesis alone.

use std::fmt;

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_sig::Algorithm;
use thiserror::Error;
use tlog_core::Hash;

use crate::{
    api::MAX_ENTRY_LEN,
    checkpoint::Checkpoint,
    composite::LogBinding,
    genesis::BootstrapPhase,
    tiles::{TileError, TileSet},
    witness::{CosignedCheckpoint, WitnessPolicy},
};

/// The token record's version line, without its newline.
pub const TOKEN_RECORD_VERSION: &str = "rpl-tsa-token/v1";

/// Why a token record didn't encode or parse.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TokenRecordError {
    /// The bytes don't start with the version line.
    #[error("not a token record")]
    NotATokenRecord,
    /// A header line or the token is missing, or a field isn't in its canonical form.
    #[error("malformed token record: {0}")]
    Malformed(&'static str),
    /// The record is longer than one log entry.
    #[error("token record of {0} bytes is longer than one log entry")]
    TooLong(usize),
}

/// A parsed token record: an RFC 3161 token and the seal and authority it is for.
#[derive(Clone, PartialEq)]
pub struct TokenRecord {
    /// The attested seal's origin.
    pub origin: String,
    /// The attested seal's size.
    pub size: u64,
    /// The attested seal's root.
    pub root: Hash,
    /// The issuing authority's genesis name.
    pub authority: String,
    /// The token: a DER CMS `ContentInfo`.
    pub token: Vec<u8>,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for TokenRecord {}

impl fmt::Debug for TokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRecord")
            .field("origin", &self.origin)
            .field("size", &self.size)
            .field("root", &BASE64_STANDARD.encode(self.root.0))
            .field("authority", &self.authority)
            .field("token_len", &self.token.len())
            .finish()
    }
}

fn valid_text_field(s: &str) -> bool {
    (1..=255).contains(&s.len()) && !s.chars().any(char::is_control)
}

/// Canonical unsigned decimal: no leading zeros (but `0`), at most `u64::MAX`.
fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn parse_hash(s: &str) -> Option<Hash> {
    if s.len() != 44 {
        return None;
    }
    let bytes = BASE64_STANDARD.decode(s).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    (BASE64_STANDARD.encode(arr) == s).then_some(Hash(arr))
}

impl TokenRecord {
    /// A record of `token` for the seal `cp`, issued by `authority`.
    #[must_use]
    pub fn new(cp: &Checkpoint, authority: impl Into<String>, token: Vec<u8>) -> Self {
        Self {
            origin: cp.origin.clone(),
            size: cp.size,
            root: cp.root,
            authority: authority.into(),
            token,
        }
    }

    /// Whether `entry` is a token record (starts with the version line); it may still be
    /// malformed.
    #[must_use]
    pub fn is_token_record(entry: &[u8]) -> bool {
        entry
            .strip_prefix(TOKEN_RECORD_VERSION.as_bytes())
            .is_some_and(|rest| rest.first() == Some(&b'\n'))
    }

    /// Whether the record names the seal `cp` (same origin, size and root).
    #[must_use]
    pub fn names(&self, cp: &Checkpoint) -> bool {
        self.origin == cp.origin && self.size == cp.size && self.root == cp.root
    }

    /// The record's encoding: one log entry.
    ///
    /// # Errors
    ///
    /// [`TokenRecordError::Malformed`] if the origin or authority name isn't 1 to 255 bytes without
    /// control characters, or the token is empty; [`TokenRecordError::TooLong`] if the record is
    /// longer than [`MAX_ENTRY_LEN`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, TokenRecordError> {
        if !valid_text_field(&self.origin) {
            return Err(TokenRecordError::Malformed("origin"));
        }
        if !valid_text_field(&self.authority) {
            return Err(TokenRecordError::Malformed("authority name"));
        }
        if self.token.is_empty() {
            return Err(TokenRecordError::Malformed("empty token"));
        }
        let header = format!(
            "{TOKEN_RECORD_VERSION}\n{}\n{}\n{}\n{}\n\n",
            self.origin,
            self.size,
            BASE64_STANDARD.encode(self.root.0),
            self.authority
        );
        let len = header.len() + self.token.len();
        if len > MAX_ENTRY_LEN {
            return Err(TokenRecordError::TooLong(len));
        }
        let mut out = header.into_bytes();
        out.extend_from_slice(&self.token);
        Ok(out)
    }

    /// Parses a token record strictly (see the [module documentation](self)). The token itself
    /// isn't decoded: [`rpl_tsa::verify_token`] does that.
    ///
    /// # Errors
    ///
    /// [`TokenRecordError::NotATokenRecord`] if `entry` doesn't start with the version line,
    /// [`TokenRecordError::TooLong`] past [`MAX_ENTRY_LEN`], and [`TokenRecordError::Malformed`]
    /// for anything else.
    pub fn from_bytes(entry: &[u8]) -> Result<Self, TokenRecordError> {
        if !Self::is_token_record(entry) {
            return Err(TokenRecordError::NotATokenRecord);
        }
        if entry.len() > MAX_ENTRY_LEN {
            return Err(TokenRecordError::TooLong(entry.len()));
        }
        let mut rest = entry;
        let mut lines = [""; 6];
        for (i, line) in lines.iter_mut().enumerate() {
            let end = rest
                .iter()
                .position(|&b| b == b'\n')
                .ok_or(TokenRecordError::Malformed("missing header line"))?;
            *line = std::str::from_utf8(&rest[..end]).map_err(|_| {
                TokenRecordError::Malformed(if i < 5 {
                    "a header line isn't UTF-8"
                } else {
                    "missing the empty line"
                })
            })?;
            rest = &rest[end + 1..];
        }
        let [version, origin, size, root, authority, empty] = lines;
        if version != TOKEN_RECORD_VERSION {
            return Err(TokenRecordError::NotATokenRecord);
        }
        if !valid_text_field(origin) {
            return Err(TokenRecordError::Malformed("origin"));
        }
        let size = parse_decimal(size).ok_or(TokenRecordError::Malformed("size"))?;
        let root = parse_hash(root).ok_or(TokenRecordError::Malformed("root"))?;
        if !valid_text_field(authority) {
            return Err(TokenRecordError::Malformed("authority name"));
        }
        if !empty.is_empty() {
            return Err(TokenRecordError::Malformed("missing the empty line"));
        }
        if rest.is_empty() {
            return Err(TokenRecordError::Malformed("empty token"));
        }
        Ok(Self {
            origin: origin.to_owned(),
            size,
            root,
            authority: authority.to_owned(),
            token: rest.to_vec(),
        })
    }
}

/// One counted attestation: a verified token and the log index of its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedAttestation {
    /// The token record's log index.
    pub index: u64,
    /// What the token attests ([`rpl_tsa::TimeAttestation::gen_time_ms`] is the attestation
    /// time).
    pub attestation: rpl_tsa::TimeAttestation,
}

/// Why a token record in the window didn't count.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TokenFailure {
    /// The entry starts like a token record but doesn't parse.
    #[error("malformed token record: {0}")]
    Record(TokenRecordError),
    /// The token didn't verify ([`rpl_tsa::verify_token`]).
    #[error("token: {0}")]
    Token(rpl_tsa::TsaError),
    /// The token verified, under a different authority than the record names.
    #[error("the record names {record} but the token verifies under {verified}")]
    AuthorityMismatch {
        /// The name in the record.
        record: String,
        /// The authority the token verifies under.
        verified: String,
    },
}

/// Why a seal couldn't be TSA-attested.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TsaAttestError {
    /// The policy isn't in the timestamp-authority phase.
    #[error("the policy isn't in the timestamp-authority phase")]
    WrongPhase,
    /// The seal was opened under another policy (another binding).
    #[error("the seal was opened under another log binding")]
    BindingMismatch,
    /// `next_size` isn't larger than the seal's size, so the window is empty.
    #[error("the next seal's size {next_size} isn't larger than the seal's {size}")]
    EmptyWindow {
        /// The seal's size.
        size: u64,
        /// The next seal's size.
        next_size: u64,
    },
    /// An entry's index isn't the next index of the window.
    #[error("entry index {got}, expected {expected}")]
    UnexpectedIndex {
        /// The index the window needs next.
        expected: u64,
        /// The index given.
        got: u64,
    },
    /// The entries end before the window does.
    #[error("the entries end at {next}, before the window's end {end}")]
    MissingEntries {
        /// The first index not given.
        next: u64,
        /// The window's end (the next seal's size).
        end: u64,
    },
    /// Fewer than `k_tsa` authorities have a valid token record in the window.
    #[error("{have} of the {need} timestamp authorities required")]
    InsufficientAttestations {
        /// Distinct authorities with a valid token record.
        have: usize,
        /// `k_tsa`.
        need: usize,
        /// Every token record that failed, with its index.
        failures: Vec<(u64, TokenFailure)>,
    },
}

/// A seal whose log signature verified and which carries at least `k_tsa` logged TSA attestations
/// (D57). Only [`WitnessPolicy::attest_tsa`] makes one.
#[derive(Clone, Debug, PartialEq)]
pub struct TsaAttestedCheckpoint {
    checkpoint: Checkpoint,
    binding: LogBinding,
    genesis_pin: Hash,
    log_algorithms: Vec<Algorithm>,
    note: Vec<u8>,
    next_size: u64,
    attestations: Vec<LoggedAttestation>,
    failures: Vec<(u64, TokenFailure)>,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for TsaAttestedCheckpoint {}

impl TsaAttestedCheckpoint {
    /// The seal.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// The binding the seal was opened under.
    #[must_use]
    pub fn binding(&self) -> &LogBinding {
        &self.binding
    }

    /// The pin of the genesis the seal was opened under.
    #[must_use]
    pub fn genesis_pin(&self) -> &Hash {
        &self.genesis_pin
    }

    /// The algorithms of the log keys whose signature verified, in code order.
    #[must_use]
    pub fn log_algorithms(&self) -> &[Algorithm] {
        &self.log_algorithms
    }

    /// The seal's signed note, as received.
    #[must_use]
    pub fn note(&self) -> &[u8] {
        &self.note
    }

    /// The end of the window: the next seal's size.
    #[must_use]
    pub fn next_size(&self) -> u64 {
        self.next_size
    }

    /// The counted attestations, one per authority, in log order.
    #[must_use]
    pub fn attestations(&self) -> &[LoggedAttestation] {
        &self.attestations
    }

    /// Token records in the window that failed, with their log indices.
    #[must_use]
    pub fn failures(&self) -> &[(u64, TokenFailure)] {
        &self.failures
    }
}

impl WitnessPolicy {
    /// Attests the seal `seal` from the token records logged in its window (see the
    /// [module documentation](self)): `entries` are the log's entries at
    /// `[seal size, next_size)`, with their indices, which the caller has proven against a
    /// checkpoint it accepted that extends `seal` (for example with [`window_entries`]).
    ///
    /// # Errors
    ///
    /// Any [`TsaAttestError`].
    pub fn attest_tsa<E: AsRef<[u8]>>(
        &self,
        seal: &CosignedCheckpoint,
        next_size: u64,
        entries: impl IntoIterator<Item = (u64, E)>,
    ) -> Result<TsaAttestedCheckpoint, TsaAttestError> {
        if self.bootstrap() != BootstrapPhase::TimestampAuthority {
            return Err(TsaAttestError::WrongPhase);
        }
        if seal.binding() != self.binding() {
            return Err(TsaAttestError::BindingMismatch);
        }
        let cp = seal.checkpoint();
        if next_size <= cp.size {
            return Err(TsaAttestError::EmptyWindow {
                size: cp.size,
                next_size,
            });
        }
        let imprint = rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
        let authorities = self.timestamp_authorities();
        let mut expected = cp.size;
        let mut attestations: Vec<LoggedAttestation> = Vec::new();
        let mut failures = Vec::new();
        for (index, entry) in entries {
            if index != expected || index >= next_size {
                return Err(TsaAttestError::UnexpectedIndex {
                    expected,
                    got: index,
                });
            }
            expected += 1;
            let entry = entry.as_ref();
            if !TokenRecord::is_token_record(entry) {
                continue;
            }
            let record = match TokenRecord::from_bytes(entry) {
                Ok(r) => r,
                Err(e) => {
                    failures.push((index, TokenFailure::Record(e)));
                    continue;
                }
            };
            if !record.names(cp) {
                continue;
            }
            match rpl_tsa::verify_token(&record.token, &imprint, authorities, None) {
                Err(e) => failures.push((index, TokenFailure::Token(e))),
                Ok(att) if att.authority_name != record.authority => {
                    failures.push((
                        index,
                        TokenFailure::AuthorityMismatch {
                            record: record.authority,
                            verified: att.authority_name,
                        },
                    ));
                }
                Ok(att) => {
                    if !attestations
                        .iter()
                        .any(|a| a.attestation.authority_name == att.authority_name)
                    {
                        attestations.push(LoggedAttestation {
                            index,
                            attestation: att,
                        });
                    }
                }
            }
        }
        if expected != next_size {
            return Err(TsaAttestError::MissingEntries {
                next: expected,
                end: next_size,
            });
        }
        let need = usize::from(self.k_tsa());
        if attestations.len() < need {
            return Err(TsaAttestError::InsufficientAttestations {
                have: attestations.len(),
                need,
                failures,
            });
        }
        Ok(TsaAttestedCheckpoint {
            checkpoint: cp.clone(),
            binding: seal.binding().clone(),
            genesis_pin: *seal.genesis_pin(),
            log_algorithms: seal.log_algorithms().to_vec(),
            note: seal.note().to_vec(),
            next_size,
            attestations,
            failures,
        })
    }
}

/// The log's entries `[seal_size, next_size)`, with their indices, read from `tiles` and proven
/// against `accepted`: a checkpoint the client has already accepted (verified and consistent with
/// the seal), of size at least `next_size`. The input [`WitnessPolicy::attest_tsa`] needs.
///
/// # Errors
///
/// As [`TileSet::entries`]: [`TileError::MissingTile`] (fetch it and retry),
/// [`TileError::InconsistentRoot`], [`TileError::InvalidRange`] (an empty window, or
/// `next_size > accepted.size`), [`TileError::MalformedBundle`] or [`TileError::Tlog`].
pub fn window_entries(
    tiles: &TileSet,
    accepted: &Checkpoint,
    seal_size: u64,
    next_size: u64,
) -> Result<Vec<(u64, Vec<u8>)>, TileError> {
    let entries = tiles.entries(accepted, seal_size..next_size)?;
    Ok((seal_size..).zip(entries).collect())
}

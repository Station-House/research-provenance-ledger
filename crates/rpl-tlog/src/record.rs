//! Records (`rpl-record/v1`): log entries that carry a typed statement by a named writer, and the
//! rules by which readers classify every entry of the log.
//!
//! Most of the log's entries are opaque to this crate (its genesis, the seal machinery's
//! entries, and whatever else a tenant appends). A **record** is the first kind of entry with a
//! meaning readers agree on: a fixed, strictly canonical text that names its kind, its trust tier
//! (SPEC D68), the writer that appended it, the context it belongs to, and the kind's own fields.
//! The sequencer appends records only through its validated route (`POST /add-record` in
//! `crates/rpl-log-worker`), for a writer authenticated by its own bearer token and allowed that
//! kind and context, and it refuses `add-entry` submissions that start with [`RECORD_PREFIX`], so
//! every `rpl-record/` entry in the log went through that route.
//!
//! This page is the normative description of the format, precise enough for an independent
//! implementation; `crates/rpl-tlog/tests/vectors/record-v1.txt` holds test vectors of valid
//! records, and `record-classify-v1.txt` beside it entries of every class ([`classify`]) with
//! the class each gets.
//!
//! # The entry (`rpl-record/v1`)
//!
//! ```text
//! rpl-record/v1
//! kind <kind>
//! tier <tier>
//! writer <writer>
//! context <context>
//! <the kind's fields>
//! ```
//!
//! The first five lines are the **envelope**, common to every record kind: the magic line
//! [`RECORD_MAGIC`], then the fields `kind`, `tier`, `writer` and `context`, in that order. The
//! kind's own fields follow, in the order the kind fixes. Every byte is ASCII; every line, the
//! last included, ends with `\n` (never `\r\n`); each field line is `<name> <value>`, with
//! exactly one space and a non-empty value. Nothing follows the last field. The entry is at most
//! [`MAX_RECORD_LEN`] = 1024 bytes.
//!
//! The value grammars:
//!
//! - `kind`: `<name>/<version>`, the name `[a-z][a-z0-9-]{0,62}`, the version a decimal
//!   `[1-9][0-9]{0,8}` (no leading zeros) ([`valid_kind`]);
//! - `tier` (SPEC D68): one of `self-reported`, `platform-recorded` or `replicated` ([`Tier`]),
//!   and each kind fixes which tiers it may carry;
//! - `writer`: `[a-z][a-z0-9-]{0,31}` ([`valid_writer`]);
//! - `context`: 1 to 128 bytes, one or more segments separated by `/`, each segment `[a-z0-9]`
//!   or `[a-z0-9][a-z0-9.-]*[a-z0-9]` ([`valid_context`]): no empty segment, so no leading,
//!   trailing or doubled `/`.
//!
//! # The kind `assessment-commitment/1`
//!
//! ```text
//! rpl-record/v1
//! kind assessment-commitment/1
//! tier platform-recorded
//! writer <writer>
//! context <context>
//! incident <incident>
//! commitment-version 1
//! commitment <64 lowercase hex digits>
//! ```
//!
//! A commitment to one blinded incident assessment ([`AssessmentCommitment`]). The platform that
//! runs the assessments computes, when an assessment is submitted, a salted SHA-256 commitment to
//! it under its commitment scheme version 1 (domain `stationhouse/assessment-commitment/1`; the
//! scheme is the platform's, not this crate's), and appends it as this record. Once the
//! assessments of an incident are revealed, anyone holding a revealed assessment and its salt
//! recomputes the commitment, finds this record in the log, and so learns that the assessment
//! was fixed no later than the first seal that covers the record. The record holds no
//! assessment, no salt and no identifier of a person or an assessment: the salted commitment is
//! itself the per-assessment handle.
//!
//! - `tier` must be `platform-recorded`.
//! - `incident`: the incident's public slug, `[a-z0-9][a-z0-9-]{0,99}` ([`valid_incident`]).
//! - `commitment-version`: the platform's commitment scheme version, the same decimal grammar
//!   as a kind's version, and exactly `1` for this kind.
//! - `commitment`: the 32-byte SHA-256 commitment as exactly 64 lowercase hex digits
//!   (`[0-9a-f]{64}`).
//!
//! Example (a test vector):
//!
//! ```text
//! rpl-record/v1
//! kind assessment-commitment/1
//! tier platform-recorded
//! writer platform
//! context stationhouse/incident-assessments/pilot-1
//! incident hugging-face
//! commitment-version 1
//! commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
//! ```
//!
//! With the longest values allowed (a 32-byte writer, a 128-byte context and a 100-byte
//! incident) the entry is 450 bytes, well under [`MAX_RECORD_LEN`].
//!
//! **What a record proves.** Like any entry, its bytes and its position in the log (G1, G6),
//! and so the time bound of the seal that first covers it. The `writer` field is the
//! sequencer's statement that the writer of that name, authenticated by its token, appended the
//! record: the entry carries no signature by the writer, so a reader takes the writer's identity
//! on the operator's word, as it does the tier `platform-recorded`. The log doesn't check the
//! commitment against anything: it can't, since it never sees the assessment or the salt.
//!
//! # Strictness and canonicity
//!
//! Parsing ([`Record::from_bytes`]) refuses anything else: uppercase hex, a leading zero in a
//! version, an extra or missing space, a missing, extra, reordered or repeated line, a `\r`, a
//! byte outside ASCII, an empty value, a missing final newline, trailing bytes, an entry over
//! [`MAX_RECORD_LEN`], a tier the kind doesn't allow, and a commitment version the kind doesn't
//! know. So every record has exactly one encoding: if `Record::from_bytes(b)` is `Ok(r)`, then
//! `r.to_bytes() == b`, and `Record::from_bytes(&r.to_bytes())` is `Ok(r)` for every `r`.
//!
//! # How readers classify an entry ([`classify`])
//!
//! Leaf 0 is the log's genesis (format byte `0x03`, or `0x02`), identified by its index, never
//! by its bytes: the caller handles it. Every other entry is classified by its first bytes:
//!
//! 1. it starts with [`SEAL_RECORD_PREFIX`] (`rpl-seal-record/`): [`EntryClass::SealRecord`], a
//!    log-level entry for the seal scan ([`crate::seal`]), which record readers skip;
//! 2. it starts with [`SEAL_NUDGE_PREFIX`] (`rpl-seal-nudge/`): [`EntryClass::SealNudge`],
//!    log-level, skipped;
//! 3. it starts with [`RECORD_PREFIX`] (`rpl-record/`):
//!    - its first line is exactly `rpl-record/v<N>\n` with `<N>` a decimal `[1-9][0-9]{0,8}`
//!      other than `1`: [`EntryClass::UnknownRecordVersion`], skipped (a later format this build
//!      doesn't read; nothing after the first line is looked at);
//!    - its first line is [`RECORD_MAGIC`] (`rpl-record/v1\n`) and its second a well-formed
//!      `kind` line (with its newline) naming a kind this build doesn't know:
//!      [`EntryClass::UnknownRecordKind`], skipped (a later kind; deliberately, the rest of the
//!      envelope isn't checked, nor the length, since a later kind may have its own);
//!    - a known kind that parses: [`EntryClass::Record`];
//!    - anything else, including any other first line (`rpl-record/v1\r\n`, `rpl-record/v01\n`,
//!      `rpl-record/vX\n`, `rpl-record/\n`, no newline at all) and a `v1` entry whose `kind`
//!      line is malformed: [`EntryClass::MalformedRecord`]. Only the sequencer's validated route
//!      appends `rpl-record/` entries, so a malformed one is evidence against the operator (or
//!      a bug in the sequencer): readers report it as an anomaly and never crash or panic on it,
//!      and a verifier whose check relies on record counts fails that check on it (as
//!      `rpl-verify` does: the count needs every record to have come through the route);
//! 4. anything else: [`EntryClass::Other`], an opaque entry.
//!
//! **Skipped isn't vouched for.** A reader skips an unknown version or kind because it can't read
//! it, not because it is harmless: a later kind may carry what the reader is counting (a second
//! commitment for an incident, say). A reader whose check needs every record of its kind or
//! context therefore can't pass while the log holds one (`rpl-verify` reports it apart and never
//! exits 0), and must be upgraded when the log learns a version or kind.
//!
//! **The prefixes are disjoint.** None of `rpl-record/`, `rpl-seal-record/` and
//! `rpl-seal-nudge/` is a prefix of another (`rpl-record/` differs from the other two at its
//! fifth byte, `r` against `s`, and the other two differ at their tenth, `r` against `n`), and
//! none starts with a genesis format byte (`0x02`, `0x03`). So at most one rule above applies
//! to any entry, and the order of the rules doesn't matter. The crate checks these facts at
//! compile time.
//!
//! **The seal scan ignores records.** [`crate::SealScanner`] reads only entries that start with
//! the seal record's magic; a record is never counted, never moves the seal floor, and never
//! raises an alarm. A record needs a seal like any other entry.

use std::{fmt, str::FromStr};

use thiserror::Error;
use tlog_core::{Hash, record_hash};

use crate::seal::{SEAL_NUDGE_PREFIX, SEAL_RECORD_PREFIX};

/// What every record starts with: the magic line without its version. The sequencer's
/// `add-entry` refuses submissions that start with it, so records come only through the
/// validated `add-record` route.
pub const RECORD_PREFIX: &[u8] = b"rpl-record/";

/// The first line of an `rpl-record/v1` record, with its newline.
pub const RECORD_MAGIC: &[u8] = b"rpl-record/v1\n";

/// The longest record, in bytes.
pub const MAX_RECORD_LEN: usize = 1024;

/// The kind of an [`AssessmentCommitment`].
pub const ASSESSMENT_COMMITMENT_KIND: &str = "assessment-commitment/1";

/// The only commitment scheme version an [`AssessmentCommitment`] carries (the platform's
/// commitment version 1).
pub const ASSESSMENT_COMMITMENT_VERSION: u32 = 1;

/// The record kinds this build reads.
pub const KNOWN_KINDS: &[&str] = &[ASSESSMENT_COMMITMENT_KIND];

/// The longest writer name.
pub const MAX_WRITER_LEN: usize = 32;

/// The longest context.
pub const MAX_CONTEXT_LEN: usize = 128;

/// The longest incident slug.
pub const MAX_INCIDENT_LEN: usize = 100;

/// The longest kind name (before the `/`).
pub const MAX_KIND_NAME_LEN: usize = 63;

/// The most digits in a version (a kind's or a commitment scheme's).
pub const MAX_VERSION_DIGITS: usize = 9;

/// Whether `a` is a prefix of `b` (for the compile-time checks).
const fn is_prefix(a: &[u8], b: &[u8]) -> bool {
    if a.len() > b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Neither of `a` and `b` is a prefix of the other.
const fn disjoint(a: &[u8], b: &[u8]) -> bool {
    !is_prefix(a, b) && !is_prefix(b, a)
}

// The classification's facts (module documentation): the three prefixes are pairwise disjoint,
// none starts with a genesis format byte, and the magic starts with the prefix.
const _: () = {
    assert!(disjoint(RECORD_PREFIX, SEAL_RECORD_PREFIX));
    assert!(disjoint(RECORD_PREFIX, SEAL_NUDGE_PREFIX));
    assert!(disjoint(SEAL_RECORD_PREFIX, SEAL_NUDGE_PREFIX));
    assert!(RECORD_PREFIX[0] != 0x02 && RECORD_PREFIX[0] != 0x03);
    assert!(SEAL_RECORD_PREFIX[0] != 0x02 && SEAL_RECORD_PREFIX[0] != 0x03);
    assert!(SEAL_NUDGE_PREFIX[0] != 0x02 && SEAL_NUDGE_PREFIX[0] != 0x03);
    assert!(is_prefix(RECORD_PREFIX, RECORD_MAGIC));
};

/// Whether `entry` starts with [`RECORD_PREFIX`]: a record of any version, well-formed or not.
#[must_use]
pub fn is_record_entry(entry: &[u8]) -> bool {
    entry.starts_with(RECORD_PREFIX)
}

/// A record's trust tier (SPEC D68), in ascending order: the derived ordering is the tiers'.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    /// `self-reported`: declared by its author; the log proves who claimed what and when, not
    /// that the work ran as described.
    SelfReported,
    /// `platform-recorded`: recorded by the platform.
    PlatformRecorded,
    /// `replicated`: confirmed by replication (SPEC §12).
    Replicated,
}

impl Tier {
    /// Every tier, in ascending order.
    pub const ALL: [Tier; 3] = [Tier::SelfReported, Tier::PlatformRecorded, Tier::Replicated];

    /// The tier's name in a record: `self-reported`, `platform-recorded` or `replicated`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::SelfReported => "self-reported",
            Tier::PlatformRecorded => "platform-recorded",
            Tier::Replicated => "replicated",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Tier {
    type Err = RecordError;

    /// Exactly one of the three names, nothing else (no other case, no spaces).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Tier::ALL
            .into_iter()
            .find(|t| t.as_str() == s)
            .ok_or(RecordError::InvalidValue { field: "tier" })
    }
}

/// Why bytes aren't a record this build reads, or a record can't be built.
#[non_exhaustive]
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RecordError {
    /// The entry doesn't start with [`RECORD_PREFIX`].
    #[error("not a record (no rpl-record/ prefix)")]
    NotARecord,
    /// The first line is `rpl-record/v<N>` (with its newline) for a well-formed version `<N>`
    /// other than 1 (`[1-9][0-9]{0,8}`): a record format this build doesn't read.
    #[error("a record format other than rpl-record/v1")]
    UnknownVersion,
    /// The entry starts with [`RECORD_PREFIX`] but its first line isn't `rpl-record/v<N>\n` for
    /// a well-formed version `<N>` (a `\r`, a leading zero, no digits, other bytes, or no newline
    /// at all).
    #[error("a record whose first line isn't rpl-record/v<N>")]
    MalformedVersion,
    /// A well-formed `kind` line naming a kind this build doesn't know (not in [`KNOWN_KINDS`]).
    #[error("unknown record kind {0}")]
    UnknownKind(String),
    /// Longer than [`MAX_RECORD_LEN`].
    #[error("record of {len} bytes exceeds the limit of {MAX_RECORD_LEN}")]
    TooLong {
        /// The entry's length.
        len: usize,
    },
    /// A carriage return (`\r`) anywhere.
    #[error("carriage return in a record")]
    CarriageReturn,
    /// A byte outside ASCII.
    #[error("non-ASCII byte in a record")]
    NotAscii,
    /// The last line doesn't end with `\n`.
    #[error("record without a final newline")]
    MissingFinalNewline,
    /// The entry ends before the field `field`.
    #[error("record without its {field} field")]
    MissingField {
        /// The missing field's name.
        field: &'static str,
    },
    /// Line `line` (1-based) isn't the field `expected` (`<name> ` doesn't start it): a
    /// missing, extra, reordered or repeated line, or a missing space.
    #[error("record line {line}: expected the {expected} field")]
    UnexpectedField {
        /// The line, counting the magic line as 1.
        line: usize,
        /// The field due there.
        expected: &'static str,
    },
    /// The value of `field` doesn't satisfy its grammar (including an empty value or an extra
    /// space).
    #[error("invalid {field} in a record")]
    InvalidValue {
        /// The field's name.
        field: &'static str,
    },
    /// The kind doesn't allow this tier.
    #[error("a {kind} record must have the tier {required}, not {found}")]
    WrongTier {
        /// The record's kind.
        kind: &'static str,
        /// The tier the kind requires.
        required: Tier,
        /// The record's tier.
        found: Tier,
    },
    /// A commitment scheme version the kind doesn't know.
    #[error("a {kind} record must have commitment-version {required}, not {found}")]
    WrongCommitmentVersion {
        /// The record's kind.
        kind: &'static str,
        /// The version the kind requires.
        required: u32,
        /// The record's version.
        found: u32,
    },
    /// Bytes after the kind's last field, starting at line `line`.
    #[error("record line {line}: bytes after the last field")]
    TrailingBytes {
        /// The first extra line, counting the magic line as 1.
        line: usize,
    },
}

/// Whether `s` is a decimal version: `[1-9][0-9]{0,8}`.
fn valid_version(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_VERSION_DIGITS).contains(&b.len()) && b[0] != b'0' && b.iter().all(u8::is_ascii_digit)
}

/// Whether `s` is a record kind: `<name>/<version>`, the name `[a-z][a-z0-9-]{0,62}`, the
/// version `[1-9][0-9]{0,8}`.
#[must_use]
pub fn valid_kind(s: &str) -> bool {
    let Some((name, version)) = s.split_once('/') else {
        return false;
    };
    let n = name.as_bytes();
    (1..=MAX_KIND_NAME_LEN).contains(&n.len())
        && n[0].is_ascii_lowercase()
        && n.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && valid_version(version)
}

/// Whether `s` is a writer name: `[a-z][a-z0-9-]{0,31}`.
#[must_use]
pub fn valid_writer(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_WRITER_LEN).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Whether `s` is a context: 1 to 128 bytes, `/`-separated segments, each `[a-z0-9]` or
/// `[a-z0-9][a-z0-9.-]*[a-z0-9]`.
#[must_use]
pub fn valid_context(s: &str) -> bool {
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=MAX_CONTEXT_LEN).contains(&s.len())
        && s.split('/').all(|seg| {
            let b = seg.as_bytes();
            match (b.first(), b.last()) {
                (Some(&first), Some(&last)) => {
                    alnum(first)
                        && alnum(last)
                        && b.iter().all(|&c| alnum(c) || c == b'.' || c == b'-')
                }
                _ => false,
            }
        })
}

/// Whether `s` is an incident slug: `[a-z0-9][a-z0-9-]{0,99}`.
#[must_use]
pub fn valid_incident(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_INCIDENT_LEN).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// 64 lowercase hex digits as 32 bytes.
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    let (pairs, _) = b.as_chunks::<2>();
    for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
        *o = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(out)
}

/// 32 bytes as 64 lowercase hex digits.
fn hex32(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

/// Appends the field line `<name> <value>\n`.
fn push_field(out: &mut Vec<u8>, name: &str, value: &str) {
    out.extend_from_slice(name.as_bytes());
    out.push(b' ');
    out.extend_from_slice(value.as_bytes());
    out.push(b'\n');
}

/// A commitment to one blinded incident assessment (kind `assessment-commitment/1`, tier
/// `platform-recorded`; see the [module documentation](self)). Built only with valid fields
/// ([`AssessmentCommitment::new`], [`Record::from_bytes`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssessmentCommitment {
    writer: String,
    context: String,
    incident: String,
    commitment: [u8; 32],
}

impl AssessmentCommitment {
    /// A commitment record by `writer`, in `context`, for the incident `incident`, carrying the
    /// platform's 32-byte `commitment` (commitment scheme version 1).
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidValue`] naming the first of `writer`, `context` and `incident`
    /// that doesn't satisfy its grammar ([`valid_writer`], [`valid_context`],
    /// [`valid_incident`]).
    pub fn new(
        writer: &str,
        context: &str,
        incident: &str,
        commitment: [u8; 32],
    ) -> Result<Self, RecordError> {
        if !valid_writer(writer) {
            return Err(RecordError::InvalidValue { field: "writer" });
        }
        if !valid_context(context) {
            return Err(RecordError::InvalidValue { field: "context" });
        }
        if !valid_incident(incident) {
            return Err(RecordError::InvalidValue { field: "incident" });
        }
        Ok(Self {
            writer: writer.to_owned(),
            context: context.to_owned(),
            incident: incident.to_owned(),
            commitment,
        })
    }

    /// The writer that appended the record.
    #[must_use]
    pub fn writer(&self) -> &str {
        &self.writer
    }

    /// The record's context.
    #[must_use]
    pub fn context(&self) -> &str {
        &self.context
    }

    /// The incident's public slug.
    #[must_use]
    pub fn incident(&self) -> &str {
        &self.incident
    }

    /// The commitment scheme version: always [`ASSESSMENT_COMMITMENT_VERSION`] (1).
    #[must_use]
    pub fn commitment_version(&self) -> u32 {
        ASSESSMENT_COMMITMENT_VERSION
    }

    /// The 32-byte commitment.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    /// The canonical entry bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(450);
        out.extend_from_slice(RECORD_MAGIC);
        push_field(&mut out, "kind", ASSESSMENT_COMMITMENT_KIND);
        push_field(&mut out, "tier", Tier::PlatformRecorded.as_str());
        push_field(&mut out, "writer", &self.writer);
        push_field(&mut out, "context", &self.context);
        push_field(&mut out, "incident", &self.incident);
        push_field(
            &mut out,
            "commitment-version",
            &ASSESSMENT_COMMITMENT_VERSION.to_string(),
        );
        push_field(&mut out, "commitment", &hex32(&self.commitment));
        out
    }

    /// The entry's `tlog-tiles` leaf hash, `SHA-256(0x00 ‖ to_bytes())`: what its receipt and
    /// its inclusion proofs name.
    #[must_use]
    pub fn leaf_hash(&self) -> Hash {
        record_hash(&self.to_bytes())
    }
}

/// A record this build reads (see the [module documentation](self)). New kinds are new
/// variants.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Record {
    /// Kind `assessment-commitment/1`.
    AssessmentCommitment(AssessmentCommitment),
}

impl From<AssessmentCommitment> for Record {
    fn from(r: AssessmentCommitment) -> Self {
        Record::AssessmentCommitment(r)
    }
}

/// The field lines after the kind line, read in order.
struct Fields<'a> {
    lines: std::str::Split<'a, char>,
    /// The number of the next line (the magic line is 1).
    line: usize,
}

impl<'a> Fields<'a> {
    /// The value of the next line, which must be the field `name` with a non-empty value
    /// satisfying `valid`.
    fn next(
        &mut self,
        name: &'static str,
        valid: fn(&str) -> bool,
    ) -> Result<&'a str, RecordError> {
        let line = self
            .lines
            .next()
            .ok_or(RecordError::MissingField { field: name })?;
        let value = line
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or(RecordError::UnexpectedField {
                line: self.line,
                expected: name,
            })?;
        self.line += 1;
        if valid(value) {
            Ok(value)
        } else {
            Err(RecordError::InvalidValue { field: name })
        }
    }

    /// Nothing follows the last field.
    fn end(mut self) -> Result<(), RecordError> {
        match self.lines.next() {
            None => Ok(()),
            Some(_) => Err(RecordError::TrailingBytes { line: self.line }),
        }
    }
}

/// The longest first line after [`RECORD_PREFIX`] that can be well formed, with its newline:
/// `v` and [`MAX_VERSION_DIGITS`] digits.
const MAX_VERSION_LINE: usize = 1 + MAX_VERSION_DIGITS + 1;

/// The longest well-formed `kind` line, with its newline: `kind `, a name of
/// [`MAX_KIND_NAME_LEN`], `/` and a version of [`MAX_VERSION_DIGITS`] digits (79 bytes).
const MAX_KIND_LINE: usize = "kind ".len() + MAX_KIND_NAME_LEN + 1 + MAX_VERSION_DIGITS + 1;

/// The index of the first `\n` among the first `max` bytes of `bytes`, if any: a well-formed
/// line is never longer, so the search never reads further.
fn newline_within(bytes: &[u8], max: usize) -> Option<usize> {
    bytes[..bytes.len().min(max)]
        .iter()
        .position(|&b| b == b'\n')
}

/// The record's kind, from the line after the magic: `kind <kind>\n`, well-formed. Reads at
/// most [`MAX_KIND_LINE`] bytes.
fn kind_line(after_magic: &[u8]) -> Result<&str, RecordError> {
    if after_magic.is_empty() {
        return Err(RecordError::MissingField { field: "kind" });
    }
    let Some(end) = newline_within(after_magic, MAX_KIND_LINE) else {
        // The entry ends without a newline; or the line is longer than any well-formed one.
        return Err(if after_magic.len() < MAX_KIND_LINE {
            RecordError::MissingFinalNewline
        } else if after_magic.starts_with(b"kind ") {
            RecordError::InvalidValue { field: "kind" }
        } else {
            RecordError::UnexpectedField {
                line: 2,
                expected: "kind",
            }
        });
    };
    let value = after_magic[..end]
        .strip_prefix(b"kind ")
        .ok_or(RecordError::UnexpectedField {
            line: 2,
            expected: "kind",
        })?;
    std::str::from_utf8(value)
        .ok()
        .filter(|k| valid_kind(k))
        .ok_or(RecordError::InvalidValue { field: "kind" })
}

impl Record {
    /// Parses a record, strictly: see the [module documentation](self). Refuses kinds this
    /// build doesn't know.
    ///
    /// # Errors
    ///
    /// [`RecordError::NotARecord`] without [`RECORD_PREFIX`]; [`RecordError::UnknownVersion`]
    /// for a first line `rpl-record/v<N>\n` with a well-formed `<N>` other than 1, and
    /// [`RecordError::MalformedVersion`] for any other first line but [`RECORD_MAGIC`]'s;
    /// [`RecordError::UnknownKind`] for a well-formed
    /// `kind` line naming an unknown kind; otherwise the first defect found:
    /// [`RecordError::TooLong`], [`RecordError::CarriageReturn`], [`RecordError::NotAscii`],
    /// [`RecordError::MissingFinalNewline`], then field by field
    /// [`RecordError::MissingField`], [`RecordError::UnexpectedField`],
    /// [`RecordError::InvalidValue`], [`RecordError::WrongTier`] and
    /// [`RecordError::WrongCommitmentVersion`], and [`RecordError::TrailingBytes`].
    pub fn from_bytes(entry: &[u8]) -> Result<Record, RecordError> {
        let Some(after_prefix) = entry.strip_prefix(RECORD_PREFIX) else {
            return Err(RecordError::NotARecord);
        };
        // A first line longer than any well-formed one is malformed: the search stops there.
        let Some(end) = newline_within(after_prefix, MAX_VERSION_LINE) else {
            return Err(RecordError::MalformedVersion);
        };
        let after_magic = &after_prefix[end + 1..];
        match after_prefix[..end].strip_prefix(b"v") {
            Some(b"1") => {}
            Some(version) if std::str::from_utf8(version).is_ok_and(valid_version) => {
                return Err(RecordError::UnknownVersion);
            }
            _ => return Err(RecordError::MalformedVersion),
        }
        let kind = kind_line(after_magic)?;
        if kind != ASSESSMENT_COMMITMENT_KIND {
            return Err(RecordError::UnknownKind(kind.to_owned()));
        }
        if entry.len() > MAX_RECORD_LEN {
            return Err(RecordError::TooLong { len: entry.len() });
        }
        if entry.contains(&b'\r') {
            return Err(RecordError::CarriageReturn);
        }
        if !entry.is_ascii() {
            return Err(RecordError::NotAscii);
        }
        let body = entry
            .strip_suffix(b"\n")
            .ok_or(RecordError::MissingFinalNewline)?;
        // ASCII, so UTF-8.
        let text = std::str::from_utf8(body).map_err(|_| RecordError::NotAscii)?;
        let mut lines = text.split('\n');
        // The magic and kind lines, checked above.
        lines.next();
        lines.next();
        let mut fields = Fields { lines, line: 3 };
        let tier: Tier = fields
            .next("tier", |v| v.parse::<Tier>().is_ok())?
            .parse()?;
        if tier != Tier::PlatformRecorded {
            return Err(RecordError::WrongTier {
                kind: ASSESSMENT_COMMITMENT_KIND,
                required: Tier::PlatformRecorded,
                found: tier,
            });
        }
        let writer = fields.next("writer", valid_writer)?;
        let context = fields.next("context", valid_context)?;
        let incident = fields.next("incident", valid_incident)?;
        let version: u32 = fields
            .next("commitment-version", valid_version)?
            .parse()
            .map_err(|_| RecordError::InvalidValue {
                field: "commitment-version",
            })?;
        if version != ASSESSMENT_COMMITMENT_VERSION {
            return Err(RecordError::WrongCommitmentVersion {
                kind: ASSESSMENT_COMMITMENT_KIND,
                required: ASSESSMENT_COMMITMENT_VERSION,
                found: version,
            });
        }
        let commitment = parse_hex32(fields.next("commitment", |v| parse_hex32(v).is_some())?)
            .ok_or(RecordError::InvalidValue {
                field: "commitment",
            })?;
        fields.end()?;
        Ok(Record::AssessmentCommitment(AssessmentCommitment {
            writer: writer.to_owned(),
            context: context.to_owned(),
            incident: incident.to_owned(),
            commitment,
        }))
    }

    /// The canonical entry bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Record::AssessmentCommitment(r) => r.to_bytes(),
        }
    }

    /// The entry's `tlog-tiles` leaf hash, `SHA-256(0x00 ‖ to_bytes())`.
    #[must_use]
    pub fn leaf_hash(&self) -> Hash {
        record_hash(&self.to_bytes())
    }

    /// The record's kind, as its `kind` line names it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Record::AssessmentCommitment(_) => ASSESSMENT_COMMITMENT_KIND,
        }
    }

    /// The record's trust tier.
    #[must_use]
    pub fn tier(&self) -> Tier {
        match self {
            Record::AssessmentCommitment(_) => Tier::PlatformRecorded,
        }
    }

    /// The writer that appended the record.
    #[must_use]
    pub fn writer(&self) -> &str {
        match self {
            Record::AssessmentCommitment(r) => r.writer(),
        }
    }

    /// The record's context.
    #[must_use]
    pub fn context(&self) -> &str {
        match self {
            Record::AssessmentCommitment(r) => r.context(),
        }
    }
}

/// What an entry other than leaf 0 is, to a reader ([`classify`]; leaf 0, the genesis, is
/// identified by its index). Later versions may add classes (a later log-level entry), so match
/// with a wildcard arm and treat an unknown class as opaque.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryClass {
    /// Starts with [`SEAL_RECORD_PREFIX`]: a seal record (or what claims to be one), for the
    /// seal scan; record readers skip it.
    SealRecord,
    /// Starts with [`SEAL_NUDGE_PREFIX`]: a seal nudge; record readers skip it.
    SealNudge,
    /// A record this build reads.
    Record(Record),
    /// A first line `rpl-record/v<N>\n`, `<N>` a well-formed version other than 1: a later
    /// record format; skipped.
    UnknownRecordVersion,
    /// An `rpl-record/v1` record of a kind this build doesn't know (the kind, from a well-formed
    /// `kind` line); skipped.
    UnknownRecordKind(String),
    /// Starts with [`RECORD_PREFIX`] but isn't a well-formed record: an anomaly to report
    /// (only the sequencer's validated route appends records). Readers never crash or panic on
    /// it; a verifier that relies on record counts fails its check on it (as `rpl-verify` does).
    MalformedRecord(RecordError),
    /// Anything else: an opaque entry.
    Other,
}

/// Classifies an entry other than leaf 0: see the [module documentation](self).
#[must_use]
pub fn classify(entry: &[u8]) -> EntryClass {
    if entry.starts_with(SEAL_RECORD_PREFIX) {
        return EntryClass::SealRecord;
    }
    if entry.starts_with(SEAL_NUDGE_PREFIX) {
        return EntryClass::SealNudge;
    }
    if !is_record_entry(entry) {
        return EntryClass::Other;
    }
    match Record::from_bytes(entry) {
        Ok(r) => EntryClass::Record(r),
        Err(RecordError::UnknownVersion) => EntryClass::UnknownRecordVersion,
        Err(RecordError::UnknownKind(kind)) => EntryClass::UnknownRecordKind(kind),
        Err(e) => EntryClass::MalformedRecord(e),
    }
}

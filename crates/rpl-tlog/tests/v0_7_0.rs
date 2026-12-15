//! Tests for v0.7.0 (additive): records (`rpl-record/v1`), the kind `assessment-commitment/1`,
//! the classification of entries, the prefix facts, the vector file `record-v1.txt`, and the
//! seal scan ignoring records.
//!
//! The timestamp tokens are TEST-ONLY tokens signed with the fixture authorities in
//! `tests/fixtures/tsa` (`common::tsa`).

mod common;

/// The operator's receipt checker (`examples/open_receipt.rs`), tested here.
#[allow(dead_code, reason = "its `main` runs only as the example")]
#[path = "../examples/open_receipt.rs"]
mod open_receipt;

use std::{fmt::Write as _, mem::discriminant, path::PathBuf};

use rand::{Rng, RngExt, SeedableRng, rngs::StdRng};
use rpl_tlog::{
    BootstrapPhase, Genesis, GenesisParams, Hash, LogSigner, SealRecord, SealRequest, SealScanner,
    SealVerdict, WitnessPolicy,
    memlog::MemLog,
    record::{
        ASSESSMENT_COMMITMENT_KIND, ASSESSMENT_COMMITMENT_VERSION, AssessmentCommitment,
        EntryClass, KNOWN_KINDS, MAX_CONTEXT_LEN, MAX_INCIDENT_LEN, MAX_RECORD_LEN, MAX_WRITER_LEN,
        RECORD_MAGIC, RECORD_PREFIX, Record, RecordError, Tier, classify, is_record_entry,
        valid_context, valid_incident, valid_kind, valid_writer,
    },
    seal::{
        SEAL_NUDGE_PREFIX, SEAL_RECORD_MAGIC, SEAL_RECORD_PREFIX, is_reserved_entry, is_seal_nudge,
        seal_nudge_entry,
    },
    tiles::TileSet,
};
use sha2::{Digest, Sha256};

use common::{CODE3, composite_key, rng, tsa};

/// The example entry of the format (RECORD-FORMAT, the module documentation).
const EXAMPLE: &[u8] = b"rpl-record/v1\n\
kind assessment-commitment/1\n\
tier platform-recorded\n\
writer platform\n\
context stationhouse/incident-assessments/pilot-1\n\
incident hugging-face\n\
commitment-version 1\n\
commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\n";

const EXAMPLE_COMMITMENT: [u8; 32] = [
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];

const PILOT: &str = "stationhouse/incident-assessments/pilot-1";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `SHA-256(0x00 ‖ entry)`, computed here without `tlog_core`.
fn leaf_hash(entry: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0u8])
        .chain_update(entry)
        .finalize()
        .into()
}

fn example() -> AssessmentCommitment {
    AssessmentCommitment::new("platform", PILOT, "hugging-face", EXAMPLE_COMMITMENT).unwrap()
}

/// `EXAMPLE` with line `n` (1-based) replaced by `with` (no newline); `None` deletes it.
fn with_line(n: usize, with: Option<&str>) -> Vec<u8> {
    let text = std::str::from_utf8(EXAMPLE).unwrap();
    let mut out = String::new();
    for (i, line) in text.lines().enumerate() {
        if i + 1 == n {
            if let Some(w) = with {
                out.push_str(w);
                out.push('\n');
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.into_bytes()
}

#[test]
fn the_example_record() {
    let r = Record::from_bytes(EXAMPLE).unwrap();
    let Record::AssessmentCommitment(ac) = &r else {
        panic!("an assessment commitment")
    };
    assert_eq!(ac, &example());
    assert_eq!(ac.writer(), "platform");
    assert_eq!(ac.context(), PILOT);
    assert_eq!(ac.incident(), "hugging-face");
    assert_eq!(ac.commitment_version(), 1);
    assert_eq!(ac.commitment(), EXAMPLE_COMMITMENT);
    assert_eq!(r.kind(), ASSESSMENT_COMMITMENT_KIND);
    assert_eq!(r.tier(), Tier::PlatformRecorded);
    assert_eq!(r.writer(), "platform");
    assert_eq!(r.context(), PILOT);
    assert_eq!(r.to_bytes(), EXAMPLE);
    assert_eq!(example().to_bytes(), EXAMPLE);
    assert_eq!(Record::from(example()), r);
    assert_eq!(r.leaf_hash().0, leaf_hash(EXAMPLE));
    assert_eq!(example().leaf_hash().0, leaf_hash(EXAMPLE));
    assert_eq!(rpl_tlog::record_hash(EXAMPLE), r.leaf_hash());
    assert_eq!(classify(EXAMPLE), EntryClass::Record(r));
    assert!(is_record_entry(EXAMPLE));
    assert_eq!(KNOWN_KINDS, [ASSESSMENT_COMMITMENT_KIND]);
    assert_eq!(ASSESSMENT_COMMITMENT_VERSION, 1);
}

/// The longest record of the kind is 450 bytes, under the limit with room for later envelopes.
#[test]
fn the_longest_assessment_commitment() {
    let writer = format!("w{}", "-".repeat(MAX_WRITER_LEN - 1));
    let context = format!("a{}", "/b".repeat((MAX_CONTEXT_LEN - 1) / 2));
    assert_eq!(context.len(), MAX_CONTEXT_LEN - 1);
    let context = format!("{context}c");
    let incident = "9".repeat(MAX_INCIDENT_LEN);
    let r = AssessmentCommitment::new(&writer, &context, &incident, [0xff; 32]).unwrap();
    let bytes = r.to_bytes();
    assert_eq!(bytes.len(), 450);
    const { assert!(450 < MAX_RECORD_LEN) };
    assert_eq!(Record::from_bytes(&bytes).unwrap(), Record::from(r));
    // One byte more in any field is refused.
    for (w, c, i) in [
        (format!("{writer}x"), context.clone(), incident.clone()),
        (writer.clone(), format!("{context}x"), incident.clone()),
        (writer.clone(), context.clone(), format!("{incident}x")),
    ] {
        assert!(AssessmentCommitment::new(&w, &c, &i, [0; 32]).is_err());
    }
}

#[test]
fn new_checks_every_field() {
    let c = [7; 32];
    assert_eq!(
        AssessmentCommitment::new("Platform", PILOT, "x", c).unwrap_err(),
        RecordError::InvalidValue { field: "writer" }
    );
    assert_eq!(
        AssessmentCommitment::new("platform", "a//b", "x", c).unwrap_err(),
        RecordError::InvalidValue { field: "context" }
    );
    assert_eq!(
        AssessmentCommitment::new("platform", PILOT, "-x", c).unwrap_err(),
        RecordError::InvalidValue { field: "incident" }
    );
    // The first bad field is named.
    assert_eq!(
        AssessmentCommitment::new("", "", "", c).unwrap_err(),
        RecordError::InvalidValue { field: "writer" }
    );
}

#[test]
fn the_value_grammars() {
    for ok in [
        "platform",
        "a",
        "a1",
        "a-b",
        "a-",
        &format!("a{}", "b".repeat(31)),
    ] {
        assert!(valid_writer(ok), "{ok:?}");
    }
    for bad in [
        "",
        "1a",
        "-a",
        "A",
        "aB",
        "a_b",
        "a.b",
        "a b",
        " a",
        "a\n",
        "é",
        &format!("a{}", "b".repeat(32)),
    ] {
        assert!(!valid_writer(bad), "{bad:?}");
    }

    for ok in [
        PILOT,
        "a",
        "0",
        "a/b",
        "a.b/c-d",
        "example.org/dev.e2e/v1.2",
        "a1.-2b",
        "0/0/0",
        &"a".repeat(128),
    ] {
        assert!(valid_context(ok), "{ok:?}");
    }
    for bad in [
        "",
        "/",
        "/a",
        "a/",
        "a//b",
        ".a",
        "a.",
        "-a",
        "a-",
        "a/.b",
        "a/b-",
        "A",
        "a_b",
        "a b",
        "a\\b",
        "a\n",
        "é",
        &"a".repeat(129),
    ] {
        assert!(!valid_context(bad), "{bad:?}");
    }

    for ok in ["hugging-face", "a", "0", "0-day", "a-", &"a".repeat(100)] {
        assert!(valid_incident(ok), "{ok:?}");
    }
    for bad in ["", "-a", "A", "a_b", "a.b", "a/b", "a b", &"a".repeat(101)] {
        assert!(!valid_incident(bad), "{bad:?}");
    }

    for ok in [
        ASSESSMENT_COMMITMENT_KIND,
        "a/1",
        "a-b/10",
        "a1/123456789",
        &format!("a{}/1", "b".repeat(62)),
    ] {
        assert!(valid_kind(ok), "{ok:?}");
    }
    for bad in [
        "",
        "a",
        "a/",
        "/1",
        "a/0",
        "a/01",
        "a/1234567890",
        "a/-1",
        "a/+1",
        "a/1/2",
        "1a/1",
        "-a/1",
        "A/1",
        "a_b/1",
        "a.b/1",
        "a /1",
        "a/1 ",
        &format!("a{}/1", "b".repeat(63)),
    ] {
        assert!(!valid_kind(bad), "{bad:?}");
    }
}

#[test]
fn tiers() {
    assert_eq!(
        Tier::ALL.map(Tier::as_str),
        ["self-reported", "platform-recorded", "replicated"]
    );
    for t in Tier::ALL {
        assert_eq!(t.as_str().parse::<Tier>().unwrap(), t);
        assert_eq!(t.to_string(), t.as_str());
    }
    // Ascending (D68).
    assert!(Tier::SelfReported < Tier::PlatformRecorded);
    assert!(Tier::PlatformRecorded < Tier::Replicated);
    for bad in [
        "",
        "Platform-recorded",
        "platform_recorded",
        " replicated",
        "replicated ",
        "verified",
    ] {
        assert_eq!(
            bad.parse::<Tier>().unwrap_err(),
            RecordError::InvalidValue { field: "tier" },
            "{bad:?}"
        );
    }
}

/// Every refusal class, each on its own.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn every_refusal() {
    use RecordError as E;
    let invalid = |field| E::InvalidValue { field };
    let unexpected = |line, expected| E::UnexpectedField { line, expected };
    let concat = |parts: &[&[u8]]| parts.concat();
    let cases: Vec<(&str, Vec<u8>, E)> =
        vec![
        // The magic and the version.
        ("empty", vec![], E::NotARecord),
        ("opaque", b"hello".to_vec(), E::NotARecord),
        ("seal record", SEAL_RECORD_MAGIC.to_vec(), E::NotARecord),
        ("no slash", b"rpl-record".to_vec(), E::NotARecord),
        ("leading space", concat(&[b" ", EXAMPLE]), E::NotARecord),
        ("prefix only", RECORD_PREFIX.to_vec(), E::MalformedVersion),
        (
            "v2",
            b"rpl-record/v2\nkind a/1\n".to_vec(),
            E::UnknownVersion,
        ),
        ("v10", b"rpl-record/v10\n".to_vec(), E::UnknownVersion),
        ("v9 digits", b"rpl-record/v999999999\n\xff".to_vec(), E::UnknownVersion),
        // Any other first line is malformed, not a later version.
        ("V1", b"rpl-record/V1\n".to_vec(), E::MalformedVersion),
        ("v01", b"rpl-record/v01\n".to_vec(), E::MalformedVersion),
        ("v0", b"rpl-record/v0\n".to_vec(), E::MalformedVersion),
        ("v10 digits", b"rpl-record/v1000000000\n".to_vec(), E::MalformedVersion),
        ("vX", b"rpl-record/vX\n".to_vec(), E::MalformedVersion),
        ("v", b"rpl-record/v\n".to_vec(), E::MalformedVersion),
        ("empty first line", b"rpl-record/\n".to_vec(), E::MalformedVersion),
        ("v+2", b"rpl-record/v+2\n".to_vec(), E::MalformedVersion),
        ("v-2", b"rpl-record/v-2\n".to_vec(), E::MalformedVersion),
        ("space v2", b"rpl-record/ v2\n".to_vec(), E::MalformedVersion),
        ("v2 space", b"rpl-record/v2 \n".to_vec(), E::MalformedVersion),
        ("v2 \\r", b"rpl-record/v2\r\n".to_vec(), E::MalformedVersion),
        ("v1x", b"rpl-record/v1x\n".to_vec(), E::MalformedVersion),
        (
            "v1 without newline",
            b"rpl-record/v1".to_vec(),
            E::MalformedVersion,
        ),
        ("v2 without newline", b"rpl-record/v2".to_vec(), E::MalformedVersion),
        (
            "v1 then \\r",
            b"rpl-record/v1\r\n".to_vec(),
            E::MalformedVersion,
        ),
        // The kind line.
        (
            "magic only",
            RECORD_MAGIC.to_vec(),
            E::MissingField { field: "kind" },
        ),
        (
            "kind without newline",
            b"rpl-record/v1\nkind assessment-commitment/1".to_vec(),
            E::MissingFinalNewline,
        ),
        ("no kind line", with_line(2, None), unexpected(2, "kind")),
        (
            "kind without space",
            with_line(2, Some("kindassessment-commitment/1")),
            unexpected(2, "kind"),
        ),
        (
            "Kind",
            with_line(2, Some("Kind assessment-commitment/1")),
            unexpected(2, "kind"),
        ),
        (
            "kind, two spaces",
            with_line(2, Some("kind  assessment-commitment/1")),
            invalid("kind"),
        ),
        (
            "kind, trailing space",
            with_line(2, Some("kind assessment-commitment/1 ")),
            invalid("kind"),
        ),
        (
            "kind \\r",
            with_line(2, Some("kind assessment-commitment/1\r")),
            invalid("kind"),
        ),
        (
            "kind, leading zero",
            with_line(2, Some("kind assessment-commitment/01")),
            invalid("kind"),
        ),
        (
            "kind, uppercase",
            with_line(2, Some("kind Assessment-commitment/1")),
            invalid("kind"),
        ),
        ("kind empty", with_line(2, Some("kind ")), invalid("kind")),
        (
            "kind non-ASCII",
            with_line(2, Some("kind assessment-commitmént/1")),
            invalid("kind"),
        ),
        (
            "unknown kind",
            with_line(2, Some("kind assessment-commitment/2")),
            E::UnknownKind("assessment-commitment/2".into()),
        ),
        (
            "unknown kind, nothing else",
            b"rpl-record/v1\nkind future-kind/7\n".to_vec(),
            E::UnknownKind("future-kind/7".into()),
        ),
        // Whole-entry rules.
        (
            "over-length",
            concat(&[EXAMPLE, &[b'x'; MAX_RECORD_LEN]]),
            E::TooLong {
                len: EXAMPLE.len() + MAX_RECORD_LEN,
            },
        ),
        (
            "\\r\\n",
            EXAMPLE
                .iter()
                .flat_map(|&b| {
                    if b == b'\n' {
                        vec![b'\r', b'\n']
                    } else {
                        vec![b]
                    }
                })
                .collect(),
            E::MalformedVersion,
        ),
        (
            "\\r in a value",
            with_line(6, Some("incident hugging-face\r")),
            E::CarriageReturn,
        ),
        (
            "\\r at the end",
            concat(&[EXAMPLE, b"\r"]),
            E::CarriageReturn,
        ),
        (
            "non-ASCII in a value",
            with_line(6, Some("incident hugging-fäce")),
            E::NotAscii,
        ),
        ("non-ASCII after", concat(&[EXAMPLE, &[0x80]]), E::NotAscii),
        (
            "missing final newline",
            EXAMPLE[..EXAMPLE.len() - 1].to_vec(),
            E::MissingFinalNewline,
        ),
        // Fields: missing, reordered, repeated, extra.
        ("no tier", with_line(3, None), unexpected(3, "tier")),
        ("no writer", with_line(4, None), unexpected(4, "writer")),
        ("no context", with_line(5, None), unexpected(5, "context")),
        ("no incident", with_line(6, None), unexpected(6, "incident")),
        (
            "no commitment-version",
            with_line(7, None),
            unexpected(7, "commitment-version"),
        ),
        (
            "no commitment",
            with_line(8, None),
            E::MissingField {
                field: "commitment",
            },
        ),
        (
            "cut after the tier",
            EXAMPLE
                [..b"rpl-record/v1\nkind assessment-commitment/1\ntier platform-recorded\n".len()]
                .to_vec(),
            E::MissingField { field: "writer" },
        ),
        (
            "swapped writer and context",
            {
                let s = std::str::from_utf8(EXAMPLE).unwrap();
                s.replace(
                    "writer platform\ncontext stationhouse/incident-assessments/pilot-1\n",
                    "context stationhouse/incident-assessments/pilot-1\nwriter platform\n",
                )
                .into_bytes()
            },
            unexpected(4, "writer"),
        ),
        (
            "tier twice",
            with_line(4, Some("tier platform-recorded")),
            unexpected(4, "writer"),
        ),
        (
            "kind twice",
            with_line(3, Some("kind assessment-commitment/1")),
            unexpected(3, "tier"),
        ),
        (
            "commitment twice",
            concat(&[
                EXAMPLE,
                b"commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\n",
            ]),
            E::TrailingBytes { line: 9 },
        ),
        (
            "an extra field",
            concat(&[EXAMPLE, b"note x\n"]),
            E::TrailingBytes { line: 9 },
        ),
        (
            "an empty line after",
            concat(&[EXAMPLE, b"\n"]),
            E::TrailingBytes { line: 9 },
        ),
        (
            "an empty line inside",
            with_line(5, Some("")),
            unexpected(5, "context"),
        ),
        (
            "trailing bytes without newline",
            concat(&[EXAMPLE, b"x"]),
            E::MissingFinalNewline,
        ),
        // Values.
        (
            "writer without space",
            with_line(4, Some("writerplatform")),
            unexpected(4, "writer"),
        ),
        (
            "writer, two spaces",
            with_line(4, Some("writer  platform")),
            invalid("writer"),
        ),
        (
            "writer, trailing space",
            with_line(4, Some("writer platform ")),
            invalid("writer"),
        ),
        (
            "writer empty",
            with_line(4, Some("writer ")),
            invalid("writer"),
        ),
        (
            "writer uppercase",
            with_line(4, Some("writer Platform")),
            invalid("writer"),
        ),
        (
            "context empty segment",
            with_line(5, Some("context stationhouse//pilot-1")),
            invalid("context"),
        ),
        (
            "context trailing slash",
            with_line(5, Some("context stationhouse/")),
            invalid("context"),
        ),
        (
            "context empty",
            with_line(5, Some("context ")),
            invalid("context"),
        ),
        (
            "incident empty",
            with_line(6, Some("incident ")),
            invalid("incident"),
        ),
        (
            "incident uppercase",
            with_line(6, Some("incident Hugging-face")),
            invalid("incident"),
        ),
        (
            "incident, a tab",
            with_line(6, Some("incident hugging\tface")),
            invalid("incident"),
        ),
        (
            "incident too long",
            with_line(6, Some(&format!("incident {}", "a".repeat(101)))),
            invalid("incident"),
        ),
        (
            "tier unknown",
            with_line(3, Some("tier verified")),
            invalid("tier"),
        ),
        (
            "tier uppercase",
            with_line(3, Some("tier Platform-recorded")),
            invalid("tier"),
        ),
        (
            "commitment-version leading zero",
            with_line(7, Some("commitment-version 01")),
            invalid("commitment-version"),
        ),
        (
            "commitment-version 0",
            with_line(7, Some("commitment-version 0")),
            invalid("commitment-version"),
        ),
        (
            "commitment-version empty",
            with_line(7, Some("commitment-version ")),
            invalid("commitment-version"),
        ),
        (
            "commitment-version +1",
            with_line(7, Some("commitment-version +1")),
            invalid("commitment-version"),
        ),
        (
            "commitment-version 10 digits",
            with_line(7, Some("commitment-version 1000000000")),
            invalid("commitment-version"),
        ),
        (
            "commitment uppercase",
            with_line(
                8,
                Some("commitment 0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0"),
            ),
            invalid("commitment"),
        ),
        (
            "commitment one uppercase digit",
            with_line(
                8,
                Some("commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1F0"),
            ),
            invalid("commitment"),
        ),
        (
            "commitment short",
            with_line(8, Some("commitment 0f1e")),
            invalid("commitment"),
        ),
        (
            "commitment long",
            with_line(
                8,
                Some(
                    "commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f000",
                ),
            ),
            invalid("commitment"),
        ),
        (
            "commitment 0x",
            with_line(
                8,
                Some("commitment 0x1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"),
            ),
            invalid("commitment"),
        ),
        (
            "commitment empty",
            with_line(8, Some("commitment ")),
            invalid("commitment"),
        ),
        // The kind's constraints.
        (
            "tier self-reported",
            with_line(3, Some("tier self-reported")),
            E::WrongTier {
                kind: ASSESSMENT_COMMITMENT_KIND,
                required: Tier::PlatformRecorded,
                found: Tier::SelfReported,
            },
        ),
        (
            "tier replicated",
            with_line(3, Some("tier replicated")),
            E::WrongTier {
                kind: ASSESSMENT_COMMITMENT_KIND,
                required: Tier::PlatformRecorded,
                found: Tier::Replicated,
            },
        ),
        (
            "commitment-version 2",
            with_line(7, Some("commitment-version 2")),
            E::WrongCommitmentVersion {
                kind: ASSESSMENT_COMMITMENT_KIND,
                required: 1,
                found: 2,
            },
        ),
        (
            "commitment-version max",
            with_line(7, Some("commitment-version 999999999")),
            E::WrongCommitmentVersion {
                kind: ASSESSMENT_COMMITMENT_KIND,
                required: 1,
                found: 999_999_999,
            },
        ),
    ];
    for (name, bytes, want) in cases {
        let got = Record::from_bytes(&bytes);
        assert_eq!(got, Err(want.clone()), "{name}");
        // The classification follows the error.
        let class = classify(&bytes);
        match want {
            E::NotARecord => assert!(
                matches!(class, EntryClass::Other | EntryClass::SealRecord),
                "{name}: {class:?}"
            ),
            E::UnknownVersion => assert_eq!(class, EntryClass::UnknownRecordVersion, "{name}"),
            E::UnknownKind(k) => assert_eq!(class, EntryClass::UnknownRecordKind(k), "{name}"),
            e => assert_eq!(class, EntryClass::MalformedRecord(e), "{name}"),
        }
    }
}

/// The error messages name fields, never a value from the entry (other than an unknown kind,
/// which has a grammar).
#[test]
fn error_messages() {
    let e = Record::from_bytes(&with_line(6, Some("incident secret-ish-Value"))).unwrap_err();
    assert_eq!(e.to_string(), "invalid incident in a record");
    assert!(!e.to_string().contains("secret"));
    assert_eq!(
        RecordError::UnknownKind("future/1".into()).to_string(),
        "unknown record kind future/1"
    );
}

/// A random valid record: writer, context, incident and commitment drawn from their grammars.
fn random_record(rng: &mut StdRng) -> AssessmentCommitment {
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    const ALNUM_DASH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
    const ALNUM_DOT_DASH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789.-";
    let pick = |rng: &mut StdRng, set: &[u8]| char::from(set[rng.random_range(0..set.len())]);
    let mut writer = String::from(pick(rng, LOWER));
    for _ in 0..rng.random_range(0..MAX_WRITER_LEN) {
        writer.push(pick(rng, ALNUM_DASH));
    }
    let mut context = String::new();
    for i in 0..rng.random_range(1..5) {
        if i > 0 {
            context.push('/');
        }
        context.push(pick(rng, ALNUM));
        let middle = rng.random_range(0..12);
        if middle > 0 || rng.random_bool(0.5) {
            for _ in 0..middle {
                context.push(pick(rng, ALNUM_DOT_DASH));
            }
            context.push(pick(rng, ALNUM));
        }
    }
    let mut incident = String::from(pick(rng, ALNUM));
    for _ in 0..rng.random_range(0..MAX_INCIDENT_LEN) {
        incident.push(pick(rng, ALNUM_DASH));
    }
    let mut commitment = [0u8; 32];
    rng.fill_bytes(&mut commitment);
    AssessmentCommitment::new(&writer, &context, &incident, commitment).unwrap()
}

/// Canonicity, by mutation: for random valid records, `parse(encode(r)) == r`, and every
/// single-byte substitution (all 256 values), deletion and insertion either fails to parse or
/// parses to a record that encodes back to exactly the mutated bytes.
#[test]
fn canonical_under_every_single_byte_mutation() {
    let mut rng = StdRng::seed_from_u64(0x7265_636f_7264);
    let mut records: Vec<Vec<u8>> = vec![EXAMPLE.to_vec()];
    for _ in 0..24 {
        let r = random_record(&mut rng);
        let bytes = r.to_bytes();
        assert_eq!(Record::from_bytes(&bytes).unwrap(), Record::from(r));
        records.push(bytes);
    }
    let check = |m: &[u8], parsed: &mut usize| {
        if let Ok(r) = Record::from_bytes(m) {
            assert_eq!(r.to_bytes(), m, "a mutation parsed to another encoding");
            *parsed += 1;
        }
    };
    let (mut tried, mut parsed) = (0usize, 0usize);
    for bytes in &records {
        for i in 0..bytes.len() {
            for v in 0..=u8::MAX {
                if v == bytes[i] {
                    continue;
                }
                let mut m = bytes.clone();
                m[i] = v;
                check(&m, &mut parsed);
                tried += 1;
            }
            let mut deleted = bytes.clone();
            deleted.remove(i);
            check(&deleted, &mut parsed);
            for v in [b'a', b'0', b'-', b'/', b' ', b'\n', b'\r', 0x80] {
                let mut inserted = bytes.clone();
                inserted.insert(i, v);
                check(&inserted, &mut parsed);
                tried += 2;
            }
        }
    }
    // Some mutations are other valid records (another hex digit, another slug letter): those
    // must still be canonical, and there must be some, or the loop checks nothing.
    assert!(parsed > 1000, "{parsed} of {tried}");
    assert!(parsed < tried / 2, "{parsed} of {tried}");
}

#[test]
fn classification() {
    // Seal records and nudges are log-level, whatever follows the prefix.
    assert_eq!(classify(SEAL_RECORD_MAGIC), EntryClass::SealRecord);
    assert_eq!(
        classify(b"rpl-seal-record/v9\nanything"),
        EntryClass::SealRecord
    );
    assert_eq!(classify(&seal_nudge_entry(7)), EntryClass::SealNudge);
    assert_eq!(classify(b"rpl-seal-nudge/"), EntryClass::SealNudge);
    // A genesis is Other by its bytes: leaf 0 is identified by its index.
    let key = composite_key(CODE3, 70);
    let genesis = Genesis::new(GenesisParams {
        origin: "records.example/log".into(),
        log_keys: vec![key.public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: tsa::authorities(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    })
    .unwrap();
    assert_eq!(genesis.as_bytes()[0], 0x03);
    assert_eq!(classify(genesis.as_bytes()), EntryClass::Other);
    assert_eq!(classify(&[0x02, b'r', b'p', b'l']), EntryClass::Other);
    // Opaque entries.
    for other in [
        &b""[..],
        b"entry 1",
        b"rpl-record",
        b"rpl-recordx/v1\n",
        b"RPL-RECORD/v1\n",
        b" rpl-record/v1\n",
        b"rpl-seal-record",
        b"rpl-seal-nudge",
        b"rpl-seal/v1\n",
    ] {
        assert_eq!(classify(other), EntryClass::Other, "{other:?}");
    }
    // Records: unknown versions and kinds are skipped, malformed ones reported.
    assert_eq!(
        classify(b"rpl-record/"),
        EntryClass::MalformedRecord(RecordError::MalformedVersion)
    );
    for malformed in [
        &b"rpl-record/v1\r\nkind assessment-commitment/1\n"[..],
        b"rpl-record/v01\n",
        b"rpl-record/vX\n",
        b"rpl-record/\n",
        b"rpl-record/v2",
    ] {
        assert_eq!(
            classify(malformed),
            EntryClass::MalformedRecord(RecordError::MalformedVersion),
            "{malformed:?}"
        );
    }
    assert_eq!(
        classify(b"rpl-record/v2\nanything at all \xff"),
        EntryClass::UnknownRecordVersion
    );
    assert_eq!(
        classify(b"rpl-record/v1\nkind future-kind/3\nwhatever \xff\r\n"),
        EntryClass::UnknownRecordKind("future-kind/3".into())
    );
    // A later kind may be longer than this kind's limit.
    let long = [&b"rpl-record/v1\nkind later/1\n"[..], &[b'x'; 4000]].concat();
    assert_eq!(
        classify(&long),
        EntryClass::UnknownRecordKind("later/1".into())
    );
    assert_eq!(
        classify(b"rpl-record/v1\nkind Bad/1\n"),
        EntryClass::MalformedRecord(RecordError::InvalidValue { field: "kind" })
    );
    assert_eq!(
        classify(b"rpl-record/v1\nkind assessment-commitment/1\n"),
        EntryClass::MalformedRecord(RecordError::MissingField { field: "tier" })
    );
    assert_eq!(
        classify(RECORD_MAGIC),
        EntryClass::MalformedRecord(RecordError::MissingField { field: "kind" })
    );
    assert!(matches!(classify(EXAMPLE), EntryClass::Record(_)));
}

/// The prefixes are pairwise disjoint, none starts with a genesis format byte, and the seal
/// helpers don't claim records (nor the record helper seal entries).
#[test]
fn the_prefixes_are_disjoint() {
    let prefixes = [RECORD_PREFIX, SEAL_RECORD_PREFIX, SEAL_NUDGE_PREFIX];
    for (i, a) in prefixes.iter().enumerate() {
        assert!(![0x02, 0x03].contains(&a[0]));
        for (j, b) in prefixes.iter().enumerate() {
            if i != j {
                assert!(!a.starts_with(b), "{a:?} starts with {b:?}");
            }
        }
    }
    assert_eq!(RECORD_PREFIX[4], b'r');
    assert_eq!(SEAL_RECORD_PREFIX[4], b's');
    assert_eq!(SEAL_NUDGE_PREFIX[4], b's');
    assert!(RECORD_MAGIC.starts_with(RECORD_PREFIX));
    assert!(!is_reserved_entry(EXAMPLE));
    assert!(!is_seal_nudge(EXAMPLE));
    assert!(!is_record_entry(SEAL_RECORD_MAGIC));
    assert!(!is_record_entry(&seal_nudge_entry(3)));
    assert!(is_record_entry(b"rpl-record/"));
    assert!(!is_record_entry(b"rpl-record"));
}

fn vectors_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

/// The fixed public string whose SHA-256 is the production smoke-test record's commitment
/// (docs/DEPLOY.md, "Deploying records to production").
const SMOKE_TEST_STRING: &str =
    "rpl-smoke-test: the production records deploy, rpl-log-worker 0.6.0";

/// The vector records: the example, a 100-character incident, a context with dots, the longest
/// record of the kind, and the production smoke-test record.
fn vector_records() -> Vec<(&'static str, AssessmentCommitment)> {
    let digest = |s: &str| -> [u8; 32] { Sha256::digest(s.as_bytes()).into() };
    let incident = format!("{}0123456789", "abcdefghi-".repeat(9));
    assert_eq!(incident.len(), 100);
    vec![
        ("example", example()),
        (
            "long-incident",
            AssessmentCommitment::new(
                "platform",
                PILOT,
                &incident,
                digest("record-v1 vector long-incident"),
            )
            .unwrap(),
        ),
        (
            "dotted-context",
            AssessmentCommitment::new(
                "ci-writer-2",
                "example.org/dev.e2e/v1.2",
                "0-day",
                digest("record-v1 vector dotted-context"),
            )
            .unwrap(),
        ),
        (
            "longest",
            AssessmentCommitment::new(
                &format!("w{}", "-".repeat(31)),
                &format!("a{}c", "/b".repeat(63)),
                &"9".repeat(100),
                [0xff; 32],
            )
            .unwrap(),
        ),
        (
            "production-smoke-test",
            AssessmentCommitment::new(
                "platform",
                PILOT,
                "rpl-smoke-test",
                digest(SMOKE_TEST_STRING),
            )
            .unwrap(),
        ),
    ]
}

/// `record-v1.txt`: every vector's entry and leaf hash, checked against the file (rewritten
/// with `RPL_REGEN_VECTORS=1`), and the file read back independently: each entry parses to its
/// fields, re-encodes to itself, and its leaf hash is `SHA-256(0x00 ‖ entry)`.
#[test]
fn record_test_vectors() {
    let mut file = String::from(
        "# rpl-tlog rpl-record/v1 record test vectors. See crates/rpl-tlog/src/record.rs.\n\
         # Hex unless named otherwise. Each vector: its fields, the canonical entry bytes, and\n\
         # the entry's tlog-tiles leaf hash, SHA-256(0x00 || entry). Kind\n\
         # assessment-commitment/1, tier platform-recorded, commitment-version 1. The vector\n\
         # production-smoke-test is docs/DEPLOY.md's smoke-test record: its commitment is\n\
         # SHA-256 of the ASCII string (no newline)\n\
         # \"rpl-smoke-test: the production records deploy, rpl-log-worker 0.6.0\".\n",
    );
    assert!(file.contains(&format!("\"{SMOKE_TEST_STRING}\"")));
    for (name, r) in vector_records() {
        let entry = r.to_bytes();
        write!(
            file,
            "\nvector: {name}\nwriter: {}\ncontext: {}\nincident: {}\ncommitment: {}\n\
             entry: {}\nleaf_hash: {}\n",
            r.writer(),
            r.context(),
            r.incident(),
            hex(&r.commitment()),
            hex(&entry),
            hex(&leaf_hash(&entry)),
        )
        .unwrap();
    }
    let path = vectors_path("record-v1.txt");
    if std::env::var("RPL_REGEN_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &file).unwrap();
    }
    let want = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        file, want,
        "record-v1.txt differs; regenerate with RPL_REGEN_VECTORS=1 if intended"
    );

    // Read back, independently of the writer above.
    let mut vectors = Vec::new();
    let mut current: Vec<(String, String)> = Vec::new();
    for line in want.lines().filter(|l| !l.starts_with('#')) {
        if line.is_empty() {
            if !current.is_empty() {
                vectors.push(std::mem::take(&mut current));
            }
            continue;
        }
        let (k, v) = line.split_once(": ").unwrap();
        current.push((k.to_owned(), v.to_owned()));
    }
    vectors.push(current);
    assert_eq!(vectors.len(), 5);
    for v in &vectors {
        let get = |k: &str| v.iter().find(|(n, _)| n == k).unwrap().1.clone();
        let entry = unhex(&get("entry"));
        let Record::AssessmentCommitment(r) = Record::from_bytes(&entry).unwrap() else {
            panic!("an assessment commitment")
        };
        assert_eq!(r.writer(), get("writer"));
        assert_eq!(r.context(), get("context"));
        assert_eq!(r.incident(), get("incident"));
        assert_eq!(hex(&r.commitment()), get("commitment"));
        assert_eq!(r.to_bytes(), entry);
        assert_eq!(hex(&leaf_hash(&entry)), get("leaf_hash"));
        assert_eq!(hex(&r.leaf_hash().0), get("leaf_hash"));
    }
    // The first vector is the format's example, byte for byte.
    assert_eq!(vectors[0][0].1, "example");
    assert_eq!(unhex(&vectors[0][5].1), EXAMPLE);
}

/// A class's name in `record-classify-v1.txt`.
fn class_name(c: &EntryClass) -> &'static str {
    match c {
        EntryClass::Record(_) => "record",
        EntryClass::UnknownRecordVersion => "unknown-version",
        EntryClass::UnknownRecordKind(_) => "unknown-kind",
        EntryClass::MalformedRecord(_) => "malformed",
        EntryClass::SealRecord => "seal-record",
        EntryClass::SealNudge => "seal-nudge",
        EntryClass::Other => "other",
        _ => panic!("a class the vector file doesn't name"),
    }
}

/// The classification vectors: (name, entry, expected class). Every class, and the edges where
/// an independent implementation could drift: the version line, the kind line (before the
/// length check, and at its longest), every whole-entry rule and the reserved prefixes.
#[allow(clippy::too_many_lines, reason = "one table of vectors")]
fn classify_vectors() -> Vec<(String, Vec<u8>, &'static str)> {
    let concat = |parts: &[&[u8]]| parts.concat();
    let after_magic = &EXAMPLE[RECORD_MAGIC.len()..];
    let mut v: Vec<(String, Vec<u8>, &'static str)> = vector_records()
        .into_iter()
        .map(|(name, r)| (format!("record-{name}"), r.to_bytes(), "record"))
        .collect();
    // A record 1025 bytes long, otherwise of the right shape: its incident line padded.
    let pad = MAX_RECORD_LEN + 1 - EXAMPLE.len();
    let too_long = with_line(
        6,
        Some(&format!("incident hugging-face{}", "x".repeat(pad))),
    );
    assert_eq!(too_long.len(), MAX_RECORD_LEN + 1);
    // The longest well-formed kind line: a 63-byte name and a 9-digit version (79 bytes with
    // its newline); one byte longer in the name is malformed.
    let longest_kind = format!("kind {}/999999999\n", "k".repeat(63));
    assert_eq!(longest_kind.len(), 79);
    let mut upper = EXAMPLE.to_vec();
    let n = upper.len();
    upper[n - 2] = b'F';
    let more: Vec<(&str, Vec<u8>, &'static str)> = vec![
        // The version line.
        (
            "v1-crlf",
            concat(&[b"rpl-record/v1\r\n", after_magic]),
            "malformed",
        ),
        (
            "v01",
            concat(&[b"rpl-record/v01\n", after_magic]),
            "malformed",
        ),
        ("v0", b"rpl-record/v0\n".to_vec(), "malformed"),
        ("vx", b"rpl-record/vX\n".to_vec(), "malformed"),
        ("empty-version-line", b"rpl-record/\n".to_vec(), "malformed"),
        ("prefix-only", RECORD_PREFIX.to_vec(), "malformed"),
        ("v1-no-newline", b"rpl-record/v1".to_vec(), "malformed"),
        (
            "ten-digit-version",
            b"rpl-record/v1000000000\n".to_vec(),
            "malformed",
        ),
        (
            "long-version-line",
            concat(&[b"rpl-record/v", &[b'1'; 2000], b"\n"]),
            "malformed",
        ),
        (
            "v2-junk",
            b"rpl-record/v2\n\xff\r\x00junk".to_vec(),
            "unknown-version",
        ),
        ("v10", b"rpl-record/v10\n".to_vec(), "unknown-version"),
        (
            "v999999999",
            b"rpl-record/v999999999\n".to_vec(),
            "unknown-version",
        ),
        // The kind line: an unknown kind is decided before anything else is checked.
        (
            "unknown-kind-junk",
            b"rpl-record/v1\nkind future-kind/3\n\xff junk\r\n".to_vec(),
            "unknown-kind",
        ),
        (
            "unknown-kind-long-body",
            concat(&[b"rpl-record/v1\nkind later/1\n", &[b'x'; 2000]]),
            "unknown-kind",
        ),
        (
            "unknown-kind-next-version",
            concat(&[
                b"rpl-record/v1\nkind assessment-commitment/2\n",
                &after_magic[29..],
            ]),
            "unknown-kind",
        ),
        (
            "unknown-kind-longest-line",
            concat(&[RECORD_MAGIC, longest_kind.as_bytes()]),
            "unknown-kind",
        ),
        (
            "kind-name-too-long",
            concat(&[
                RECORD_MAGIC,
                format!("kind {}/1\n", "k".repeat(64)).as_bytes(),
            ]),
            "malformed",
        ),
        (
            "kind-line-without-newline",
            concat(&[RECORD_MAGIC, b"kind ", &[b'k'; 2000]]),
            "malformed",
        ),
        (
            "kind-uppercase",
            b"rpl-record/v1\nkind Bad/1\n".to_vec(),
            "malformed",
        ),
        (
            "kind-two-spaces",
            with_line(2, Some("kind  assessment-commitment/1")),
            "malformed",
        ),
        ("magic-only", RECORD_MAGIC.to_vec(), "malformed"),
        // Whole-entry rules and fields, for the known kind.
        (
            "non-ascii-value",
            with_line(6, Some("incident hugging-f\u{e4}ce")),
            "malformed",
        ),
        ("non-ascii-after", concat(&[EXAMPLE, &[0x80]]), "malformed"),
        (
            "cr-in-value",
            with_line(6, Some("incident hugging-face\r")),
            "malformed",
        ),
        (
            "missing-final-newline",
            EXAMPLE[..EXAMPLE.len() - 1].to_vec(),
            "malformed",
        ),
        ("too-long-1025", too_long, "malformed"),
        ("uppercase-hex", upper, "malformed"),
        (
            "wrong-tier",
            with_line(3, Some("tier self-reported")),
            "malformed",
        ),
        (
            "wrong-commitment-version",
            with_line(7, Some("commitment-version 2")),
            "malformed",
        ),
        (
            "two-spaces-after-field",
            with_line(4, Some("writer  platform")),
            "malformed",
        ),
        (
            "trailing-line",
            concat(&[EXAMPLE, b"extra x\n"]),
            "malformed",
        ),
        ("missing-field", with_line(5, None), "malformed"),
        // Log-level and opaque entries.
        (
            "seal-record",
            concat(&[SEAL_RECORD_MAGIC, b"anything"]),
            "seal-record",
        ),
        (
            "seal-record-prefix",
            SEAL_RECORD_PREFIX.to_vec(),
            "seal-record",
        ),
        ("seal-nudge", seal_nudge_entry(7), "seal-nudge"),
        (
            "seal-nudge-prefix",
            SEAL_NUDGE_PREFIX.to_vec(),
            "seal-nudge",
        ),
        ("genesis-format-3", vec![0x03, b'r', b'p', b'l'], "other"),
        ("genesis-format-2", vec![0x02, b'r', b'p', b'l'], "other"),
        ("opaque", b"entry 1".to_vec(), "other"),
        ("no-slash", b"rpl-record".to_vec(), "other"),
        ("prefix-lookalike", b"rpl-recordx/v1\n".to_vec(), "other"),
    ];
    v.extend(more.into_iter().map(|(n, e, c)| (n.to_owned(), e, c)));
    v
}

/// `record-classify-v1.txt`: the classification vectors, checked against the file (rewritten
/// with `RPL_REGEN_VECTORS=1`), then the file read back strictly, as the Lean checker reads it:
/// every vector is exactly the lines `vector:`, `entry:` (lowercase hex) and `class:`, blank-line
/// separated, and `classify` gives each entry its class.
#[test]
fn record_classification_vectors() {
    let mut file = String::from(
        "# rpl-tlog record classification vectors (rpl-record/v1). See\n\
         # crates/rpl-tlog/src/record.rs, \"How readers classify an entry\".\n\
         # Each vector is three lines: its name, the entry bytes (lowercase hex), and the class\n\
         # rpl_tlog::record::classify gives an entry other than leaf 0: record, unknown-version,\n\
         # unknown-kind, malformed, seal-record, seal-nudge or other. Vectors are separated by a\n\
         # blank line; lines starting with '#' are comments.\n",
    );
    for (name, entry, class) in classify_vectors() {
        assert_eq!(class_name(&classify(&entry)), class, "{name}");
        write!(
            file,
            "\nvector: {name}\nentry: {}\nclass: {class}\n",
            hex(&entry)
        )
        .unwrap();
    }
    let path = vectors_path("record-classify-v1.txt");
    if std::env::var("RPL_REGEN_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &file).unwrap();
    }
    let want = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        file, want,
        "record-classify-v1.txt differs; regenerate with RPL_REGEN_VECTORS=1 if intended"
    );

    // Read back strictly, independently of the writer above.
    let body: Vec<&str> = want.lines().filter(|l| !l.starts_with('#')).collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    let mut count = 0;
    for chunk in body.split(|l| l.is_empty()).filter(|c| !c.is_empty()) {
        let [name, entry, class] = chunk else {
            panic!("a vector of {} lines: {chunk:?}", chunk.len())
        };
        let name = name.strip_prefix("vector: ").unwrap();
        let entry = entry.strip_prefix("entry: ").unwrap();
        let class = class.strip_prefix("class: ").unwrap();
        assert!(names.insert(name.to_owned()), "{name} twice");
        assert!(
            !entry.is_empty()
                && entry.len() % 2 == 0
                && entry
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{name}"
        );
        assert_eq!(class_name(&classify(&unhex(entry))), class, "{name}");
        seen.insert(class.to_owned());
        count += 1;
    }
    assert_eq!(count, classify_vectors().len());
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [
            "malformed",
            "other",
            "record",
            "seal-nudge",
            "seal-record",
            "unknown-kind",
            "unknown-version"
        ]
    );
}

/// The newline searches are bounded by the longest well-formed line: a longer first or kind
/// line is malformed whatever follows, and the search never reads past the bound.
#[test]
fn line_searches_are_bounded() {
    // A first line one byte longer than the longest well-formed one (`v` and nine digits).
    assert_eq!(
        Record::from_bytes(b"rpl-record/v1234567890\n"),
        Err(RecordError::MalformedVersion)
    );
    assert_eq!(
        Record::from_bytes(b"rpl-record/v123456789\n"),
        Err(RecordError::UnknownVersion)
    );
    // A kind line longer than 79 bytes, with or without a newline after it.
    let long = format!("kind {}/1", "k".repeat(200));
    for tail in ["", "\n"] {
        let entry = [RECORD_MAGIC, long.as_bytes(), tail.as_bytes()].concat();
        assert_eq!(
            Record::from_bytes(&entry),
            Err(RecordError::InvalidValue { field: "kind" }),
            "{tail:?}"
        );
    }
    let entry = [RECORD_MAGIC, &[b'x'; 200][..], b"\n"].concat();
    assert_eq!(
        Record::from_bytes(&entry),
        Err(RecordError::UnexpectedField {
            line: 2,
            expected: "kind"
        })
    );
    // A short kind line without a newline: the entry ends.
    assert_eq!(
        Record::from_bytes(b"rpl-record/v1\nkind a/1"),
        Err(RecordError::MissingFinalNewline)
    );
}

const ORIGIN: &str = "records.example/log";
/// A `genTime` inside the fixture certificates' validity.
const T0: u64 = 1_800_000_000;

/// What the scan made of one entry, without the roots (which differ between the two logs).
fn shape(v: &SealVerdict) -> String {
    match v {
        SealVerdict::NotASealRecord => "not a seal record".into(),
        SealVerdict::Counted(c) => format!("counted {}@{}", c.checkpoint().size, c.leaf_index()),
        SealVerdict::Ignored(e) => format!("ignored {e}"),
        SealVerdict::Alarm(a) => format!("alarm {:?}", discriminant(a)),
        other => format!("{other:?}"),
    }
}

/// A log with seal records, and `between` entries around and between them: records (every
/// class of `rpl-record/` entry) or ordinary entries. The scan's verdict on every entry, from
/// `SealScanner::observe` with honest proofs, and `scan_tiles`'s counted seals and alarms.
#[allow(
    clippy::type_complexity,
    clippy::too_many_lines,
    reason = "one scenario"
)]
fn scan_with(records: bool) -> (Vec<String>, Vec<(u64, u64)>, usize, Vec<u64>) {
    let key = composite_key(CODE3, 71);
    let genesis = Genesis::new(GenesisParams {
        origin: ORIGIN.into(),
        log_keys: vec![key.public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: tsa::authorities(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    })
    .unwrap();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let signer = LogSigner::new(&genesis, key, rng(71)).unwrap();
    let mut log = MemLog::new(ORIGIN);
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut between_at = Vec::new();
    let append = |log: &mut MemLog, entries: &mut Vec<Vec<u8>>, e: Vec<u8>| {
        log.append(&e);
        entries.push(e);
    };
    append(&mut log, &mut entries, genesis.as_bytes().to_vec());
    let seal = |log: &MemLog, size: u64| -> Vec<u8> {
        let cp = log.checkpoint_at(size);
        let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
        SealRequest {
            checkpoint: cp,
            tokens: ["a", "b", "c"]
                .iter()
                .map(|c| tsa::token(c, &imprint, T0))
                .collect(),
        }
        .sign(&signer)
        .unwrap()
        .as_bytes()
        .to_vec()
    };
    let record_entries: Vec<Vec<u8>> = vec![
        EXAMPLE.to_vec(),
        AssessmentCommitment::new("platform", PILOT, "another-incident", [9; 32])
            .unwrap()
            .to_bytes(),
        b"rpl-record/v1\nkind future-kind/2\nx\n".to_vec(),
        b"rpl-record/v2\n".to_vec(),
        b"rpl-record/v1\nkind assessment-commitment/1\n".to_vec(),
        with_line(8, Some("commitment 00")),
    ];
    let mut between = record_entries.into_iter().enumerate().map(|(i, r)| {
        if records {
            r
        } else {
            format!("ordinary entry {i}").into_bytes()
        }
    });
    // Leaves: 0 genesis, 1..=3 entries, 4 between, 5 seal of size 5, 6 and 7 between, 8 seal of
    // size 8, 9 between, 10 the first seal again, 11 and 12 between, 13 an entry.
    for i in 1..4u8 {
        append(&mut log, &mut entries, format!("entry {i}").into_bytes());
    }
    let mut next_between = |log: &mut MemLog, entries: &mut Vec<Vec<u8>>| {
        between_at.push(log.size());
        append(log, entries, between.next().unwrap());
    };
    next_between(&mut log, &mut entries);
    let first = seal(&log, log.size());
    append(&mut log, &mut entries, first.clone());
    next_between(&mut log, &mut entries);
    next_between(&mut log, &mut entries);
    let second = seal(&log, log.size());
    append(&mut log, &mut entries, second);
    next_between(&mut log, &mut entries);
    // A second record for the first seal's size: an alarm, with or without records.
    append(&mut log, &mut entries, first);
    next_between(&mut log, &mut entries);
    next_between(&mut log, &mut entries);
    append(&mut log, &mut entries, b"cover".to_vec());

    let size = log.size();
    let m = policy
        .open(&signer.sign_checkpoint(&log.checkpoint()).unwrap())
        .unwrap();
    let mut scanner = SealScanner::new(&policy, &m).unwrap();
    let mut shapes = Vec::new();
    for (i, entry) in (0..).zip(&entries) {
        let inclusion = log.inclusion_proof(i, size).unwrap();
        let root = SealRecord::from_bytes(entry).ok().map(|r| {
            let s = r.checkpoint().size;
            let proof: Vec<Hash> = if s < size {
                tlog_core::consistency_proof(size, s, &log).unwrap()
            } else {
                Vec::new()
            };
            (log.checkpoint_at(s).root, proof)
        });
        let verdict = scanner
            .observe(
                i,
                entry,
                &inclusion,
                root.as_ref().map(|(r, p)| (*r, p.as_slice())),
            )
            .unwrap();
        shapes.push(shape(&verdict));
    }
    assert_eq!(scanner.observed(), size);

    let mut tiles = TileSet::default();
    for (p, b) in log.tiles_for(size) {
        tiles.insert(p, b);
    }
    let scan = SealScanner::scan_tiles(&policy, &m, &tiles).unwrap();
    let counted = scan
        .counted()
        .iter()
        .map(|c| (c.checkpoint().size, c.leaf_index()))
        .collect();
    assert_eq!(scan.alarms(), scanner.alarms());
    (shapes, counted, scan.alarms().len(), between_at)
}

/// The seal scan ignores records entirely: with records (of every class) around and between
/// seal records, every entry gets the same verdict as with ordinary entries in their place,
/// the same seals count, and the same single alarm (a second record for a sealed size) is
/// raised; every record itself is "not a seal record".
#[test]
fn the_seal_scan_ignores_records() {
    let (with, counted_with, alarms_with, at) = scan_with(true);
    let (without, counted_without, alarms_without, at_without) = scan_with(false);
    assert_eq!(at, at_without);
    assert_eq!(with, without);
    assert_eq!(counted_with, counted_without);
    assert_eq!(counted_with, [(5, 5), (8, 8)]);
    assert_eq!((alarms_with, alarms_without), (1, 1));
    for i in &at {
        assert_eq!(with[usize::try_from(*i).unwrap()], "not a seal record");
    }
    assert_eq!(at, [4, 6, 7, 9, 11, 12]);
    assert_eq!(
        with[10],
        format!(
            "alarm {:?}",
            discriminant(&rpl_tlog::SealAlarm::DuplicateSize {
                leaf_index: 0,
                checkpoint: rpl_tlog::Checkpoint {
                    origin: String::new(),
                    size: 0,
                    root: Hash([0; 32])
                },
                counted_at: 0,
            })
        )
    );
}

/// `examples/open_receipt.rs`, the runbook's check (docs/DEPLOY.md, R5): a receipt opens under its
/// genesis for its entry, and the entry is classified; a record's fields are printed; a
/// malformed record, another entry, another log's genesis and a tampered receipt are refused.
#[test]
fn open_receipt_checks_and_classifies() {
    use rpl_tlog::{BatchTree, ReceiptWire, record_hash};

    let genesis_with = |seed: u8| {
        let key = composite_key(CODE3, seed);
        let genesis = Genesis::new(GenesisParams {
            origin: ORIGIN.into(),
            log_keys: vec![key.public_key().clone()],
            witnesses: vec![],
            k: 0,
            timestamp_authorities: tsa::authorities(),
            k_tsa: 3,
            bootstrap: BootstrapPhase::TimestampAuthority,
        })
        .unwrap();
        let signer = LogSigner::new(&genesis, key, rng(u64::from(seed))).unwrap();
        (genesis, signer)
    };
    let (genesis, signer) = genesis_with(72);
    let (other_genesis, _) = genesis_with(73);
    let malformed = b"rpl-record/v1\nkind assessment-commitment/1\n".to_vec();
    // Leaves 0..4: the genesis, the example record, an opaque entry, a malformed record; one
    // batch.
    let entries = [
        genesis.as_bytes().to_vec(),
        EXAMPLE.to_vec(),
        b"an opaque entry".to_vec(),
        malformed.clone(),
    ];
    let leaves: Vec<Hash> = entries.iter().map(|e| record_hash(e)).collect();
    let tree = BatchTree::new(&leaves).unwrap();
    let note = tree
        .batch(ORIGIN, 0, 1_800_000_000_000, 1_800_003_600_000)
        .sign(&signer)
        .unwrap();
    let wire = |i: u64| {
        ReceiptWire {
            leaf_index: i,
            entry_hash: leaves[usize::try_from(i).unwrap()],
            proof: tree.proof(i).unwrap(),
            batch_note: note.clone(),
        }
        .to_bytes()
        .unwrap()
    };
    let g = genesis.as_bytes();

    let lines = open_receipt::open(g, &wire(1), EXAMPLE).unwrap();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with(&format!(
        "receipt ok: origin {ORIGIN}, genesis pin {}, leaf 1, leaf hash {}, sequenced_at \
         1800000000000 ms, merge_deadline 1800003600000 ms",
        hex(&genesis.pin().0),
        hex(&leaf_hash(EXAMPLE))
    )));
    assert_eq!(
        lines[1],
        "entry: record kind assessment-commitment/1, tier platform-recorded, writer platform, \
         context stationhouse/incident-assessments/pilot-1, incident hugging-face, \
         commitment-version 1, commitment \
         0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
    );
    assert_eq!(
        open_receipt::open(g, &wire(0), g).unwrap()[1],
        "entry: the genesis (leaf 0)"
    );
    assert_eq!(
        open_receipt::open(g, &wire(2), b"an opaque entry").unwrap()[1],
        "entry: Other"
    );
    let e = open_receipt::open(g, &wire(3), &malformed).unwrap_err();
    assert!(e.starts_with("entry: a malformed record"), "{e}");
    let e = open_receipt::open(g, &wire(1), b"an opaque entry").unwrap_err();
    assert!(e.starts_with("the receipt is for another entry"), "{e}");
    let e = open_receipt::open(other_genesis.as_bytes(), &wire(1), EXAMPLE).unwrap_err();
    assert!(
        e.starts_with("the receipt doesn't open under this genesis"),
        "{e}"
    );
    let mut tampered = wire(1);
    let last = tampered.len() - 2;
    tampered[last] ^= 1;
    assert!(open_receipt::open(g, &tampered, EXAMPLE).is_err());
    assert!(open_receipt::open(b"not a genesis", &wire(1), EXAMPLE).is_err());
}

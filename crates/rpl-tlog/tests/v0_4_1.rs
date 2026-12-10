//! Tests for v0.4.1 (additive): seal records (D57). The codec (`rpl-seal-request/v1`,
//! `rpl-seal-record/v1`, `rpl-seal/v1`) with a pinned vector and the size budget; validity at a
//! leaf index; the sequencer's append checks; the log-order scan (which records count, and the
//! alarms); finality; and times on a verified seal.
//!
//! The timestamp tokens are TEST-ONLY tokens signed with the fixture authorities in
//! `tests/fixtures/tsa` (`common::tsa`).

mod common;

use std::fmt::Write as _;

use base64::{Engine, prelude::BASE64_STANDARD};
use rand::rngs::StdRng;
use rpl_tlog::{
    BatchTree, BootstrapPhase, Checkpoint, CosignedCheckpoint, Genesis, GenesisParams, Hash,
    KeyName, LogBinding, LogSigner, Receipt, ReceiptStatus, SealAlarm, SealAttestedCheckpoint,
    SealError, SealRecord, SealRequest, SealScanner, SealVerdict, SignatureKind,
    VerifiedSealRecord, WitnessPolicy, checkpoint_time,
    composite::{note_key_id, signed_message},
    latest_time,
    memlog::MemLog,
    receipt_status, receipt_status_with_leaf, record_hash,
    rpl_sig::SigningKey,
    seal::{
        MAX_SEAL_RECORD_LEN, MAX_SEAL_TOKEN_LEN, MAX_SEAL_TOKENS, SEAL_RECORD_MAGIC,
        is_reserved_entry, token_hash,
    },
    tiles::{TileSet, consistency_tiles, entry_tiles, root_tiles},
    time::{AttestedTimes, committed_before, lower_median},
};
use sha2::{Digest, Sha256};
use signed_note::{Note, NoteSignature};
use tlog_checkpoint::CheckpointText;
use tlog_core::EMPTY_HASH;

use common::{CODE1, CODE3, composite_key, rng, tsa};

const ORIGIN: &str = "seal.example/log";
/// A `genTime` base inside the fixture certificates' validity (2026 to 2036): 2027-01-15.
const T0: u64 = 1_800_000_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn tsa_params(key: &SigningKey, origin: &str) -> GenesisParams {
    GenesisParams {
        origin: origin.into(),
        log_keys: vec![key.public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: tsa::authorities(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    }
}

fn tsa_genesis(key: &SigningKey, origin: &str) -> Genesis {
    Genesis::new(tsa_params(key, origin)).unwrap()
}

/// A format-2 genesis (signing-certificate pins), as the seal-record vector was made under.
fn legacy_tsa_genesis(key: &SigningKey, origin: &str) -> Genesis {
    tsa::legacy_genesis(GenesisParams {
        timestamp_authorities: tsa::legacy_authorities(),
        ..tsa_params(key, origin)
    })
}

/// A log in the timestamp-authority phase (code-3 key, the fixture authorities `tsa-a` to
/// `tsa-d`, `k_tsa = 3`), with its genesis and four entries.
struct World {
    policy: WitnessPolicy,
    signer: LogSigner<StdRng>,
    log: MemLog,
}

impl World {
    fn new() -> Self {
        let key = composite_key(CODE3, 91);
        let genesis = tsa_genesis(&key, ORIGIN);
        let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
        let signer = LogSigner::new(&genesis, key, rng(91)).unwrap();
        let mut log = MemLog::new(ORIGIN);
        log.append(genesis.as_bytes());
        for i in 1..5u8 {
            log.append(format!("entry {i}").as_bytes());
        }
        Self {
            policy,
            signer,
            log,
        }
    }

    fn cp(&self, size: u64) -> Checkpoint {
        self.log.checkpoint_at(size)
    }

    /// TEST-ONLY tokens over `cp`: `(certificate, genTime offset in seconds from T0)`.
    fn tokens(cp: &Checkpoint, spec: &[(&str, u64)]) -> Vec<Vec<u8>> {
        let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
        spec.iter()
            .map(|(cert, dt)| tsa::token(cert, &imprint, T0 + dt))
            .collect()
    }

    fn request(&self, size: u64, spec: &[(&str, u64)]) -> SealRequest {
        let checkpoint = self.cp(size);
        SealRequest {
            tokens: Self::tokens(&checkpoint, spec),
            checkpoint,
        }
    }

    /// A signed record for `size` with tokens `spec` (no checks).
    fn record(&self, size: u64, spec: &[(&str, u64)]) -> SealRecord {
        self.request(size, spec).sign(&self.signer).unwrap()
    }

    fn append(&mut self, record: &SealRecord) -> u64 {
        self.log.append(record.as_bytes())
    }

    /// The log's current head, signed and opened under the policy: the trusted `M`.
    fn mirror(&self) -> CosignedCheckpoint {
        self.mirror_at(self.log.size())
    }

    fn mirror_at(&self, size: u64) -> CosignedCheckpoint {
        let note = self.signer.sign_checkpoint(&self.cp(size)).unwrap();
        self.policy.open(&note).unwrap()
    }

    fn consistency(&self, old: u64, new: u64) -> Vec<Hash> {
        if old == 0 || old >= new {
            return Vec::new();
        }
        tlog_core::consistency_proof(new, old, &self.log).unwrap()
    }

    /// `record` at `index` verified against the head.
    fn verify(&self, index: u64, record: &SealRecord) -> Result<VerifiedSealRecord, SealError> {
        let m = self.mirror();
        let size = m.checkpoint().size;
        let inclusion = self.log.inclusion_proof(index, size).unwrap();
        let consistency = self.consistency(record.checkpoint().size.min(size), size);
        record.verify(index, &self.policy, &m, &inclusion, &consistency)
    }

    /// Appends `record` and verifies it once the next entry covers it.
    fn append_and_verify(&mut self, record: &SealRecord) -> Result<VerifiedSealRecord, SealError> {
        let i = self.append(record);
        self.log.append(format!("after {i}").as_bytes());
        self.verify(i, record)
    }

    /// Appends `record`, covers it, scans the log, and returns the seal the scan counted for it.
    fn append_and_count(&mut self, record: &SealRecord) -> SealAttestedCheckpoint {
        let i = self.append(record);
        self.log.append(format!("after {i}").as_bytes());
        let (_, alarms, counted) = scan(self);
        assert_eq!(alarms, []);
        counted
            .into_iter()
            .find(|s| s.leaf_index() == i)
            .expect("the record counts")
    }

    /// A note over `text` signed with `kind` by `signer`.
    fn note(signer: &LogSigner<StdRng>, kind: SignatureKind, text: &str) -> Vec<u8> {
        let line = signer.sign_line(kind, text.as_bytes()).unwrap();
        Note::new(text.as_bytes(), &[line]).unwrap().to_bytes()
    }

    /// The `rpl-seal/v1` text for `cp` listing `hashes`.
    fn text(cp: &Checkpoint, hashes: &[[u8; 32]]) -> String {
        let mut t = format!(
            "rpl-seal/v1\n{}\n{}\n{}\n{}\n",
            cp.origin,
            cp.size,
            BASE64_STANDARD.encode(cp.root.0),
            hashes.len()
        );
        for h in hashes {
            t.push_str(&BASE64_STANDARD.encode(h));
            t.push('\n');
        }
        t
    }

    /// A record whose note (signed with `kind` by the log) states `cp` and lists `listed`, while
    /// carrying `carried`.
    fn forged(
        &self,
        kind: SignatureKind,
        cp: &Checkpoint,
        listed: &[Vec<u8>],
        carried: &[Vec<u8>],
    ) -> SealRecord {
        let hashes: Vec<[u8; 32]> = listed.iter().map(|t| token_hash(t)).collect();
        let note = Self::note(&self.signer, kind, &Self::text(cp, &hashes));
        SealRecord::from_parts(&note, carried).unwrap()
    }
}

const ABC: &[(&str, u64)] = &[("a", 30), ("b", 10), ("c", 20)];

// =========================================================================
// Codec
// =========================================================================

#[test]
fn request_and_record_round_trip() {
    let w = World::new();
    let req = w.request(3, ABC);
    let bytes = req.to_bytes().unwrap();
    assert!(bytes.starts_with(b"rpl-seal-request/v1\nseal.example/log\n3\n"));
    assert_eq!(SealRequest::from_bytes(&bytes).unwrap(), req);

    let record = req.sign(&w.signer).unwrap();
    assert!(record.as_bytes().starts_with(SEAL_RECORD_MAGIC));
    assert_eq!(record.as_bytes().len(), req.record_len(CODE3));
    let back = SealRecord::from_bytes(record.as_bytes()).unwrap();
    assert_eq!(back, record);
    assert_eq!(back.checkpoint(), &req.checkpoint);
    assert_eq!(back.tokens(), req.tokens.as_slice());
    let hashes: Vec<[u8; 32]> = req.tokens.iter().map(|t| token_hash(t)).collect();
    assert_eq!(back.token_hashes(), hashes.as_slice());
    assert_eq!(back.leaf_hash(), record_hash(record.as_bytes()));
    assert_eq!(
        SealRecord::from_parts(record.note(), record.tokens()).unwrap(),
        record
    );
    // The note is the rpl-seal/v1 text plus one kind-3 signature line.
    let note = Note::from_bytes(record.note()).unwrap();
    assert_eq!(note.text(), req.note_text().as_bytes());
    assert_eq!(note.signatures().len(), 1);
    // Lines 2 to 4 of the note are the canonical checkpoint text the tokens attest.
    let cp = &req.checkpoint;
    let ck = rpl_tlog::rpl_tsa::checkpoint_text(&cp.origin, cp.size, &cp.root.0);
    assert!(
        req.note_text()
            .starts_with(&format!("rpl-seal/v1\n{ck}3\n"))
    );
    // The header: magic, n, the lengths, an empty line, then the tokens.
    let mut header = String::from("rpl-seal-record/v1\n3\n");
    for t in &req.tokens {
        writeln!(header, "{}", t.len()).unwrap();
    }
    header.push('\n');
    assert!(record.as_bytes().starts_with(header.as_bytes()));
    let after = &record.as_bytes()[header.len()..];
    assert_eq!(&after[..req.tokens.concat().len()], req.tokens.concat());
    assert_eq!(&after[req.tokens.concat().len()..], record.note());
}

#[test]
fn reserved_entries() {
    assert!(is_reserved_entry(b"rpl-seal-record/v1\n"));
    assert!(is_reserved_entry(b"rpl-seal-record/v2\nanything"));
    assert!(is_reserved_entry(b"rpl-seal-record/"));
    assert!(!is_reserved_entry(b"rpl-seal-record"));
    assert!(!is_reserved_entry(b" rpl-seal-record/v1\n"));
    assert!(!is_reserved_entry(b"rpl-seal-request/v1\n"));
    assert!(!is_reserved_entry(b""));
}

/// Replaces the first occurrence of `from` in `bytes` with `to`.
fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = bytes
        .windows(from.len())
        .position(|w| w == from)
        .unwrap_or_else(|| panic!("{:?} not found", String::from_utf8_lossy(from)));
    [&bytes[..at], to, &bytes[at + from.len()..]].concat()
}

#[test]
fn requests_parse_strictly() {
    let w = World::new();
    let req = w.request(3, ABC);
    let good = req.to_bytes().unwrap();
    let root = BASE64_STANDARD.encode(req.checkpoint.root.0);
    let len0 = format!("\n{}\n", req.tokens[0].len());
    let bad_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "version",
            replace(&good, b"rpl-seal-request/v1", b"rpl-seal-request/v2"),
        ),
        (
            "record magic",
            replace(&good, b"rpl-seal-request/v1", b"rpl-seal-record/v1"),
        ),
        ("empty origin", replace(&good, b"seal.example/log\n", b"\n")),
        ("size leading zero", replace(&good, b"\n3\n", b"\n03\n")),
        ("size sign", replace(&good, b"\n3\n", b"\n+3\n")),
        (
            "size overflow",
            replace(&good, b"\n3\n", b"\n18446744073709551616\n"),
        ),
        (
            "root short",
            replace(&good, root.as_bytes(), &root.as_bytes()[..43]),
        ),
        (
            "root unpadded",
            replace(
                &good,
                root.as_bytes(),
                root.trim_end_matches('=').as_bytes(),
            ),
        ),
        (
            "n zero",
            replace(
                &good,
                format!("{root}\n3\n").as_bytes(),
                format!("{root}\n0\n").as_bytes(),
            ),
        ),
        (
            "n leading zero",
            replace(
                &good,
                format!("{root}\n3\n").as_bytes(),
                format!("{root}\n03\n").as_bytes(),
            ),
        ),
        (
            "n too large",
            replace(
                &good,
                format!("{root}\n3\n").as_bytes(),
                format!("{root}\n65\n").as_bytes(),
            ),
        ),
        (
            "n more than given",
            replace(
                &good,
                format!("{root}\n3\n").as_bytes(),
                format!("{root}\n4\n").as_bytes(),
            ),
        ),
        ("length zero", replace(&good, len0.as_bytes(), b"\n0\n")),
        (
            "length leading zero",
            replace(
                &good,
                len0.as_bytes(),
                format!("\n0{}\n", req.tokens[0].len()).as_bytes(),
            ),
        ),
        (
            "length too large",
            replace(&good, len0.as_bytes(), b"\n65536\n"),
        ),
        ("trailing byte", [&good[..], b"x"].concat()),
        ("truncated", good[..good.len() - 1].to_vec()),
        ("no separator", replace(&good, b"\n\n", b"\n")),
        ("separator not empty", replace(&good, b"\n\n", b"\n \n")),
        (
            "CRLF",
            replace(&good, b"seal.example/log\n", b"seal.example/log\r\n"),
        ),
        ("empty", Vec::new()),
    ];
    for (what, bytes) in bad_cases {
        assert!(SealRequest::from_bytes(&bytes).is_err(), "{what} accepted");
    }
    // Too large, before decoding.
    let big = vec![b'x'; MAX_SEAL_RECORD_LEN + 1];
    assert!(matches!(
        SealRequest::from_bytes(&big),
        Err(SealError::TooLarge { .. })
    ));
}

#[test]
fn requests_encode_strictly() {
    let w = World::new();
    let req = w.request(3, ABC);
    // Encoding refuses what parsing refuses.
    let mut r = req.clone();
    r.tokens.clear();
    assert!(r.to_bytes().is_err());
    let mut r = req.clone();
    r.tokens[0].clear();
    assert!(r.to_bytes().is_err());
    let mut r = req.clone();
    r.tokens = vec![vec![1]; MAX_SEAL_TOKENS + 1];
    assert!(r.to_bytes().is_err());
    let mut r = req.clone();
    r.tokens[0] = vec![1; MAX_SEAL_TOKEN_LEN + 1];
    assert!(r.to_bytes().is_err());
    let mut r = req;
    r.checkpoint.origin = "two\nlines".into();
    assert!(r.to_bytes().is_err());
}

#[test]
fn records_parse_strictly() {
    let w = World::new();
    let record = w.record(3, ABC);
    let good = record.as_bytes().to_vec();
    let note = record.note().to_vec();
    let text_end = note.windows(2).position(|p| p == b"\n\n").unwrap() + 1;
    let text = std::str::from_utf8(&note[..text_end]).unwrap().to_owned();
    let line = &note[text_end + 1..];
    let first_hash = BASE64_STANDARD.encode(record.token_hashes()[0]);
    let with_note = |n: &[u8]| [&good[..good.len() - note.len()], n].concat();
    let resign = |t: &str| World::note(&w.signer, SignatureKind::SealRecord, t);
    let bad_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "magic",
            replace(&good, b"rpl-seal-record/v1", b"rpl-seal-record/v2"),
        ),
        ("no magic", good[SEAL_RECORD_MAGIC.len()..].to_vec()),
        ("n leading zero", replace(&good, b"v1\n3\n", b"v1\n03\n")),
        ("n zero", replace(&good, b"v1\n3\n", b"v1\n0\n")),
        (
            "n differs from the note's",
            replace(&good, b"v1\n3\n", b"v1\n2\n"),
        ),
        ("trailing byte", [&good[..], b"\n"].concat()),
        ("truncated", good[..good.len() - 1].to_vec()),
        (
            "no signature",
            with_note(&[text.as_bytes(), b"\n"].concat()),
        ),
        ("two signatures", with_note(&[&note[..], line].concat())),
        (
            "note text extra line",
            with_note(&resign(&format!("{text}extra\n"))),
        ),
        (
            "note version",
            with_note(&resign(&text.replace("rpl-seal/v1", "rpl-seal/v2"))),
        ),
        (
            "note hash not base64",
            with_note(&resign(
                &text.replace(&first_hash, &first_hash.replace('=', "A")),
            )),
        ),
        (
            "note n leading zero",
            with_note(&resign(&text.replace("\n3\n", "\n03\n"))),
        ),
        (
            "note size leading zero",
            with_note(&resign(&text.replacen("\n3\n", "\n03\n", 1))),
        ),
        ("empty", Vec::new()),
    ];
    for (what, bytes) in bad_cases {
        assert!(SealRecord::from_bytes(&bytes).is_err(), "{what} accepted");
    }
    // A note text with more hashes than tokens, or fewer.
    let two = World::text(record.checkpoint(), &record.token_hashes()[..2]);
    assert!(SealRecord::from_parts(&resign(&two), record.tokens()).is_err());
    assert!(SealRecord::from_parts(&note, &record.tokens()[..2]).is_err());
    // Too large, before decoding.
    assert!(matches!(
        SealRecord::from_bytes(&vec![b'x'; MAX_SEAL_RECORD_LEN + 1]),
        Err(SealError::TooLarge { .. })
    ));
}

#[test]
fn the_size_budget_at_the_edge() {
    // The production algorithm (code 1) with the dev Worker's origin length.
    let key = composite_key(CODE1, 5);
    let genesis = tsa_genesis(&key, "rpl-dev.example/log");
    let signer = LogSigner::new(&genesis, key, rng(5)).unwrap();
    let cp = Checkpoint {
        origin: "rpl-dev.example/log".into(),
        size: u64::MAX,
        root: Hash([7; 32]),
    };
    let request = |lens: &[usize]| SealRequest {
        checkpoint: cp.clone(),
        tokens: lens
            .iter()
            .enumerate()
            .map(|(i, &l)| vec![u8::try_from(i).unwrap(); l])
            .collect(),
    };
    // The fixed part: one 1-byte token minus that token's byte, its "1\n" length line and its
    // 45-byte hash line.
    let one = request(&[1]).record_len(CODE1);
    let fixed = one - 1 - 2 - 45;
    println!(
        "code 1, 19-byte origin, 20-digit size: fixed part {fixed} bytes; {} bytes left for \
         tokens and their lines",
        MAX_SEAL_RECORD_LEN - fixed
    );
    // Three tokens filling the budget exactly: grow the last one until the record is 65 535.
    let mut lens = vec![20_000usize, 20_000, 1];
    lens[2] += MAX_SEAL_RECORD_LEN - request(&lens).record_len(CODE1);
    while request(&lens).record_len(CODE1) > MAX_SEAL_RECORD_LEN {
        lens[2] -= 1;
    }
    let exact = request(&lens);
    assert_eq!(exact.record_len(CODE1), MAX_SEAL_RECORD_LEN);
    let record = exact.sign(&signer).unwrap();
    assert_eq!(record.as_bytes().len(), MAX_SEAL_RECORD_LEN);
    assert_eq!(SealRecord::from_bytes(record.as_bytes()).unwrap(), record);
    // One byte more: refused before signing.
    lens[2] += 1;
    let over = request(&lens);
    assert_eq!(over.record_len(CODE1), MAX_SEAL_RECORD_LEN + 1);
    assert_eq!(
        over.sign(&signer).unwrap_err(),
        SealError::TooLarge {
            len: MAX_SEAL_RECORD_LEN + 1,
            max: MAX_SEAL_RECORD_LEN
        }
    );
    // A request that fits but whose record wouldn't is still a valid request.
    assert!(over.to_bytes().is_ok());
    // How many real-size tokens fit (4.2 to 7.6 KiB with certificates, rpl-tsa's fixtures).
    for (len, want) in [(4_300usize, 11usize), (5_500, 8), (7_800, 6)] {
        let fits = (1..=MAX_SEAL_TOKENS)
            .take_while(|&n| request(&vec![len; n]).record_len(CODE1) <= MAX_SEAL_RECORD_LEN)
            .count();
        println!("{len}-byte tokens: {fits} fit (code 1)");
        assert_eq!(fits, want, "{len}-byte tokens");
    }
    // A code-3 signature is 9 232 bytes longer, 12 312 in base64.
    assert_eq!(
        request(&[1]).record_len(CODE3) - one,
        (4 + CODE3.signature_len()).div_ceil(3) * 4 - (4 + CODE1.signature_len()).div_ceil(3) * 4
    );
    assert_eq!(CODE1.signature_len(), 12_483);
}

/// The worst case the deployment needs: one token from each of the six compliant public
/// authorities, at their measured `TimeStampResp` sizes (each token is a little smaller), with
/// the code-1 key, the longest origin (128 bytes) and a 20-digit size.
#[test]
fn six_real_authorities_fit_one_record() {
    // DigiCert, Sectigo, GlobalSign, Microsoft, Certum, IdenTrust.
    const SIZES: [usize; 6] = [5_996, 6_625, 7_650, 6_153, 6_154, 4_517];
    let origin = format!("{}/log", "a".repeat(124));
    assert_eq!(origin.len(), 128);
    let key = composite_key(CODE1, 6);
    let genesis = tsa_genesis(&key, &origin);
    let signer = LogSigner::new(&genesis, key, rng(6)).unwrap();
    let request = SealRequest {
        checkpoint: Checkpoint {
            origin,
            size: u64::MAX,
            root: Hash([7; 32]),
        },
        tokens: SIZES
            .iter()
            .enumerate()
            .map(|(i, &l)| vec![u8::try_from(i).unwrap(); l])
            .collect(),
    };
    let len = request.record_len(CODE1);
    let tokens: usize = SIZES.iter().sum();
    println!(
        "six real authorities: {tokens} token bytes, record {len} bytes, {} bytes to spare",
        MAX_SEAL_RECORD_LEN - len
    );
    assert_eq!(tokens, 37_095);
    assert_eq!(len, 54_413);
    // Exactly the tokens, their length and hash lines, and the fixed part: nothing else per token.
    let one = SealRequest {
        tokens: vec![vec![0; 1]],
        ..request.clone()
    };
    let per_token_lines: usize = SIZES.iter().map(|l| l.to_string().len() + 1 + 45).sum();
    assert_eq!(
        len,
        one.record_len(CODE1) - 1 - 2 - 45 + tokens + per_token_lines
    );
    let record = request.sign(&signer).unwrap();
    assert_eq!(record.as_bytes().len(), len);
    assert_eq!(SealRecord::from_bytes(record.as_bytes()).unwrap(), record);
}

// =========================================================================
// The pinned vector
// =========================================================================

fn seq(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start + u8::try_from(i).unwrap()).collect()
}

/// The composite-v1 vector key (code 1).
fn vector_key() -> SigningKey {
    let n = CODE1.slh_dsa_n();
    let xi: [u8; 32] = seq(0x00, 32).try_into().unwrap();
    SigningKey::from_seeds(CODE1, &xi, &seq(0x20, n), &seq(0x30, n), &seq(0x40, n)).unwrap()
}

const VECTOR_ORIGIN: &str = "example.org/rpl-vector-log";

#[test]
fn seal_record_test_vector() {
    // Made before format 3 (rpl-tlog 0.6.0), and still byte-identical: a format-2 genesis, and
    // tokens carrying only their (pinned) signing certificate.
    let key = vector_key();
    let genesis = legacy_tsa_genesis(&key, VECTOR_ORIGIN);
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let mut log = MemLog::new(VECTOR_ORIGIN);
    log.append(genesis.as_bytes());
    log.append(b"rpl seal vector entry 1");
    log.append(b"rpl seal vector entry 2");
    let s = log.checkpoint_at(3);
    let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&s.origin, s.size, &s.root.0);
    let request = SealRequest {
        tokens: [("a", 3), ("b", 1), ("d2", 2)]
            .iter()
            .map(|(cert, dt)| tsa::legacy_token(cert, &imprint, T0 + dt))
            .collect(),
        checkpoint: s.clone(),
    };
    // Signed deterministically (sign_deterministic), so an independent implementation can
    // reproduce the bytes; the log signs hedged, so only verification is portable.
    let binding = LogBinding::rpl(VECTOR_ORIGIN, genesis.pin()).unwrap();
    let text = request.note_text();
    let m = signed_message(
        CODE1,
        SignatureKind::SealRecord,
        &binding.key_id(key.public_key()),
        text.as_bytes(),
    )
    .unwrap();
    let sig = key.sign_deterministic(&m, &binding.context()).unwrap();
    let name = KeyName::new(VECTOR_ORIGIN.into()).unwrap();
    let id = note_key_id(&name, key.public_key());
    let note = Note::new(text.as_bytes(), &[NoteSignature::new(name, id, sig)])
        .unwrap()
        .to_bytes();
    let record = SealRecord::from_parts(&note, &request.tokens).unwrap();
    assert_eq!(record.as_bytes().len(), request.record_len(CODE1));
    let index = log.append(record.as_bytes());
    assert_eq!(index, 3);
    log.append(b"rpl seal vector entry 4");
    let m_cp = log.checkpoint();
    let signer = LogSigner::new(&genesis, key, rng(1)).unwrap();
    let mirrored = policy
        .open(&signer.sign_checkpoint(&m_cp).unwrap())
        .unwrap();
    let inclusion = log.inclusion_proof(3, m_cp.size).unwrap();
    let consistency = tlog_core::consistency_proof(m_cp.size, 3, &log).unwrap();
    let seal = record
        .verify(3, &policy, &mirrored, &inclusion, &consistency)
        .unwrap();
    assert_eq!(seal.authorities().len(), 3);
    // Its times, from the log-order scan that counts it.
    let mut tiles = TileSet::default();
    for (p, b) in log.tiles_for(m_cp.size) {
        tiles.insert(p, b);
    }
    let scan = SealScanner::scan_tiles(&policy, &mirrored, &tiles).unwrap();
    assert_eq!(scan.counted().len(), 1);
    let seal = &scan.counted()[0];
    assert_eq!(seal.record().leaf_index(), 3);
    assert_eq!(checkpoint_time(seal), Some((T0 + 2) * 1000));

    let file = vector_file(&VectorParts {
        genesis: &genesis,
        s: &s,
        request: &request,
        text: &text,
        m: &m,
        note: &note,
        record: &record,
        m_cp: &m_cp,
        inclusion: &inclusion,
        consistency: &consistency,
        seal,
    });
    check_vector_file("seal-record-v1.txt", &file);
}

struct VectorParts<'a> {
    genesis: &'a Genesis,
    s: &'a Checkpoint,
    request: &'a SealRequest,
    text: &'a str,
    m: &'a [u8],
    note: &'a [u8],
    record: &'a SealRecord,
    m_cp: &'a Checkpoint,
    inclusion: &'a [Hash],
    consistency: &'a [Hash],
    seal: &'a SealAttestedCheckpoint,
}

fn vector_file(v: &VectorParts<'_>) -> String {
    let VectorParts {
        genesis,
        s,
        request,
        text,
        m,
        note,
        record,
        m_cp,
        inclusion,
        consistency,
        seal,
    } = *v;
    let mut file = String::from(
        "# rpl-tlog rpl-seal-record/v1 seal record test vector. See crates/rpl-tlog/src/seal.rs.\n\
         # Hex unless named otherwise. The kind-3 note is signed with sign_deterministic by the\n\
         # composite-v1 vector key (code 1; see composite-v1.txt); the log signs hedged, so only\n\
         # verification is portable. The tokens are TEST-ONLY tokens by the fixture authorities\n\
         # of tests/fixtures/tsa (P-384, deterministic ECDSA), over S = the first 3 entries.\n\
         # The record is entry 3 of a 5-entry log; M is that log's checkpoint.\n\n",
    );
    writeln!(file, "genesis: {}", hex(genesis.as_bytes())).unwrap();
    writeln!(file, "genesis_pin: {}", hex(&genesis.pin().0)).unwrap();
    writeln!(file, "seal_origin: {}", s.origin).unwrap();
    writeln!(file, "seal_size: {}", s.size).unwrap();
    writeln!(file, "seal_root: {}", hex(&s.root.0)).unwrap();
    for (i, t) in request.tokens.iter().enumerate() {
        writeln!(file, "token_{i}: {}", hex(t)).unwrap();
        writeln!(file, "token_{i}_sha256: {}", hex(&token_hash(t))).unwrap();
    }
    writeln!(
        file,
        "request_base64: {}",
        BASE64_STANDARD.encode(request.to_bytes().unwrap())
    )
    .unwrap();
    writeln!(file, "note_text_base64: {}", BASE64_STANDARD.encode(text)).unwrap();
    writeln!(file, "signed_message_sha256: {}", hex(&Sha256::digest(m))).unwrap();
    writeln!(file, "note_base64: {}", BASE64_STANDARD.encode(note)).unwrap();
    writeln!(
        file,
        "record_base64: {}",
        BASE64_STANDARD.encode(record.as_bytes())
    )
    .unwrap();
    writeln!(file, "record_len: {}", record.as_bytes().len()).unwrap();
    writeln!(
        file,
        "record_sha256: {}",
        hex(&Sha256::digest(record.as_bytes()))
    )
    .unwrap();
    writeln!(file, "record_leaf_hash: {}", hex(&record.leaf_hash().0)).unwrap();
    writeln!(file, "record_leaf_index: 3").unwrap();
    writeln!(file, "m_size: {}", m_cp.size).unwrap();
    writeln!(file, "m_root: {}", hex(&m_cp.root.0)).unwrap();
    for (i, h) in inclusion.iter().enumerate() {
        writeln!(file, "inclusion_{i}: {}", hex(&h.0)).unwrap();
    }
    for (i, h) in consistency.iter().enumerate() {
        writeln!(file, "consistency_{i}: {}", hex(&h.0)).unwrap();
    }
    writeln!(file, "t_ckpt_ms: {}", checkpoint_time(seal).unwrap()).unwrap();
    writeln!(file, "t_late_ms: {}", latest_time(seal).unwrap()).unwrap();
    file
}

fn check_vector_file(name: &str, got: &str) {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    if std::env::var("RPL_REGEN_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        got, want,
        "{name} differs; regenerate with RPL_REGEN_VECTORS=1 if intended"
    );
}

// =========================================================================
// Validity at a leaf index
// =========================================================================

#[test]
fn a_valid_record_verifies() {
    let mut w = World::new();
    let record = w.record(3, ABC);
    let seal = w.append_and_verify(&record).unwrap();
    assert_eq!(seal.checkpoint(), &w.cp(3));
    assert_eq!(seal.leaf_index(), 5);
    assert_eq!(seal.record_hash(), record.leaf_hash());
    assert_eq!(seal.binding(), w.policy.binding());
    assert_eq!(seal.authorities(), ["tsa-a", "tsa-b", "tsa-c"]);
    assert_eq!(seal.ignored_tokens(), []);
    // Its times come only from the scan that counts it.
    let (_, alarms, counted) = scan(&w);
    assert_eq!(alarms, []);
    assert_eq!(counted[0].record(), &seal);
    assert_eq!(counted[0].times_by_authority()["tsa-b"], (T0 + 10) * 1000);
    assert_eq!(
        counted[0]
            .attestations()
            .iter()
            .map(|a| a.authority_name.as_str())
            .collect::<Vec<_>>(),
        seal.authorities()
    );
}

fn verify_err(w: &mut World, record: &SealRecord) -> SealError {
    w.append_and_verify(record).unwrap_err()
}

#[test]
fn wrong_kind_key_or_binding_is_unsigned() {
    let mut w = World::new();
    let cp = w.cp(3);
    let tokens = World::tokens(&cp, ABC);
    // A kind-1 or kind-2 signature over the same body.
    for kind in [SignatureKind::Checkpoint, SignatureKind::ReceiptBatch] {
        let r = w.forged(kind, &cp, &tokens, &tokens);
        assert_eq!(verify_err(&mut w, &r), SealError::MissingLogSignature);
    }
    // Another key, under the same binding.
    let other = LogSigner::with_binding(
        w.policy.binding().clone(),
        composite_key(CODE3, 92),
        rng(92),
    );
    let req = SealRequest {
        checkpoint: cp.clone(),
        tokens: tokens.clone(),
    };
    let r = req.sign(&other).unwrap();
    assert_eq!(verify_err(&mut w, &r), SealError::MissingLogSignature);
    // The log's key under another binding (another genesis pin).
    let elsewhere = LogSigner::with_binding(
        LogBinding::rpl(ORIGIN, Hash([9; 32])).unwrap(),
        composite_key(CODE3, 91),
        rng(93),
    );
    let r = req.sign(&elsewhere).unwrap();
    assert_eq!(verify_err(&mut w, &r), SealError::MissingLogSignature);
    // A trusted checkpoint of another log.
    let record = w.record(3, ABC);
    let i = w.append(&record);
    w.log.append(b"cover");
    let other_genesis = tsa_genesis(&composite_key(CODE3, 94), ORIGIN);
    let other_policy = WitnessPolicy::from_genesis(&other_genesis).unwrap();
    let other_signer = LogSigner::new(&other_genesis, composite_key(CODE3, 94), rng(94)).unwrap();
    let foreign_m = other_policy
        .open(&other_signer.sign_checkpoint(&w.log.checkpoint()).unwrap())
        .unwrap();
    let size = w.log.size();
    assert_eq!(
        record
            .verify(
                i,
                &w.policy,
                &foreign_m,
                &w.log.inclusion_proof(i, size).unwrap(),
                &w.consistency(3, size)
            )
            .unwrap_err(),
        SealError::BindingMismatch
    );
    // A request for another origin can't be signed by this log.
    let mut foreign = w.request(3, ABC);
    foreign.checkpoint.origin = "other.example/log".into();
    assert!(matches!(
        foreign.sign(&w.signer),
        Err(SealError::OriginMismatch { .. })
    ));
}

#[test]
fn sizes_out_of_range_and_inconsistent_roots() {
    let mut w = World::new();
    // size(S) = 0.
    let empty = Checkpoint::genesis(ORIGIN);
    let r = w.forged(
        SignatureKind::SealRecord,
        &empty,
        &World::tokens(&empty, ABC),
        &World::tokens(&empty, ABC),
    );
    assert_eq!(
        verify_err(&mut w, &r),
        SealError::SizeOutOfRange { size: 0, bound: 5 }
    );
    // size(S) > i: the record at index 7 claims a tree of 8.
    let i = w.log.size();
    let ahead = Checkpoint {
        origin: ORIGIN.into(),
        size: i + 1,
        root: Hash([3; 32]),
    };
    let tokens = World::tokens(&ahead, ABC);
    let r = w.forged(SignatureKind::SealRecord, &ahead, &tokens, &tokens);
    assert_eq!(
        verify_err(&mut w, &r),
        SealError::SizeOutOfRange {
            size: i + 1,
            bound: i
        }
    );
    // size(S) = i is fine (every entry before the record).
    let i = w.log.size();
    let r = w.record(i, ABC);
    assert!(w.append_and_verify(&r).is_ok());
    // An inconsistent root at a valid size, with tokens over it.
    let bad = Checkpoint {
        root: Hash([4; 32]),
        ..w.cp(3)
    };
    let tokens = World::tokens(&bad, ABC);
    let r = w.forged(SignatureKind::SealRecord, &bad, &tokens, &tokens);
    assert_eq!(verify_err(&mut w, &r), SealError::InconsistentRoot);
}

#[test]
fn token_list_rules() {
    let mut w = World::new();
    let cp = w.cp(3);
    let tokens = World::tokens(&cp, ABC);
    // A carried token that isn't the one the note lists.
    let mut carried = tokens.clone();
    carried[1] = World::tokens(&cp, &[("b", 11)]).remove(0);
    let r = w.forged(SignatureKind::SealRecord, &cp, &tokens, &carried);
    assert_eq!(
        verify_err(&mut w, &r),
        SealError::TokenHashMismatch { index: 1 }
    );
    // A duplicate token.
    let dup = vec![
        tokens[0].clone(),
        tokens[0].clone(),
        tokens[1].clone(),
        tokens[2].clone(),
    ];
    let r = w.forged(SignatureKind::SealRecord, &cp, &dup, &dup);
    assert_eq!(
        verify_err(&mut w, &r),
        SealError::DuplicateToken { index: 1 }
    );
    // More tokens than authorities (four authorities).
    let five = World::tokens(&cp, &[("a", 1), ("b", 1), ("c", 1), ("d", 1), ("d2", 1)]);
    let r = w
        .request(3, &[("a", 1), ("b", 1), ("c", 1), ("d", 1), ("d2", 1)])
        .sign(&w.signer)
        .unwrap();
    assert_eq!(r.tokens(), five.as_slice());
    assert_eq!(
        verify_err(&mut w, &r),
        SealError::TooManyTokens { count: 5, max: 4 }
    );
    // Four, one per authority, is fine.
    let r = w.record(3, &[("a", 1), ("b", 1), ("c", 1), ("d2", 1)]);
    assert_eq!(w.append_and_verify(&r).unwrap().authorities().len(), 4);
}

#[test]
fn counting_authorities() {
    let mut w = World::new();
    let insufficient = |have| SealError::InsufficientAuthorities { have, need: 3 };
    // Fewer than k_tsa valid authorities.
    let r = w.record(3, &[("a", 1), ("b", 2)]);
    assert_eq!(verify_err(&mut w, &r), insufficient(2));
    // An invalid token is ignored while the rest still meet k_tsa.
    let mut req = w.request(3, ABC);
    req.tokens.insert(0, b"not a token".to_vec());
    let seal = w.append_and_verify(&req.sign(&w.signer).unwrap()).unwrap();
    assert_eq!(seal.authorities().len(), 3);
    assert_eq!(seal.ignored_tokens().len(), 1);
    assert_eq!(seal.ignored_tokens()[0].0, 0);
    // ...but not when it leaves too few.
    let mut req = w.request(3, &[("a", 1), ("b", 2)]);
    req.tokens.push(b"not a token".to_vec());
    let r = req.sign(&w.signer).unwrap();
    assert_eq!(verify_err(&mut w, &r), insufficient(2));
    // Which token of an authority counted shows in its time, which only a counted seal gives:
    // each case is counted again in a fresh log of its own.
    let counted_time = |r: &SealRecord, authority: &str| {
        World::new().append_and_count(r).times_by_authority()[authority]
    };
    // Two tokens from one authority: the first valid one counts.
    let r = w.record(3, &[("a", 100), ("a", 200), ("b", 1), ("c", 2)]);
    let seal = w.append_and_verify(&r).unwrap();
    assert_eq!(seal.authorities(), ["tsa-a", "tsa-b", "tsa-c"]);
    assert_eq!(counted_time(&r, "tsa-a"), (T0 + 100) * 1000);
    assert!(
        seal.ignored_tokens().is_empty(),
        "a repeat is dropped, not invalid"
    );
    // ...even when the earlier one is invalid: the first *valid* one.
    let mut req = w.request(3, &[("a", 200), ("b", 1), ("c", 2)]);
    let s_other = w.cp(2);
    req.tokens
        .insert(0, World::tokens(&s_other, &[("a", 100)]).remove(0));
    let r = req.sign(&w.signer).unwrap();
    let seal = w.append_and_verify(&r).unwrap();
    assert_eq!(seal.ignored_tokens()[0].0, 0);
    assert_eq!(counted_time(&r, "tsa-a"), (T0 + 200) * 1000);
    // An authority with two pins counts once.
    let r = w.record(3, &[("d", 5), ("d2", 6), ("a", 1)]);
    assert_eq!(verify_err(&mut w, &r), insufficient(2));
    let r = w.record(3, &[("d2", 6), ("d", 5), ("a", 1), ("b", 2)]);
    let seal = w.append_and_verify(&r).unwrap();
    assert_eq!(seal.authorities(), ["tsa-d", "tsa-a", "tsa-b"]);
    assert_eq!(counted_time(&r, "tsa-d"), (T0 + 6) * 1000);
    // A token over another checkpoint is ignored.
    let mut req = w.request(3, &[("b", 1), ("c", 2), ("d", 3)]);
    req.tokens
        .insert(0, World::tokens(&w.cp(4), &[("a", 0)]).remove(0));
    let seal = w.append_and_verify(&req.sign(&w.signer).unwrap()).unwrap();
    assert_eq!(seal.ignored_tokens()[0].0, 0);
    assert!(!seal.authorities().contains(&"tsa-a"));
    let mut req = w.request(3, &[("b", 1), ("c", 2)]);
    req.tokens
        .insert(0, World::tokens(&w.cp(4), &[("a", 0)]).remove(0));
    let r = req.sign(&w.signer).unwrap();
    assert_eq!(verify_err(&mut w, &r), insufficient(2));
}

#[test]
fn not_in_the_timestamp_authority_phase() {
    let keys = common::TestKeys::new("witnessed.example/log", 3, 40);
    let policy = keys.policy(2);
    let w = World::new();
    let record = w.record(3, ABC);
    let m = keys.cosigned(&Checkpoint::genesis("witnessed.example/log"), &[0, 1], 1000);
    assert_eq!(
        record.verify(0, &policy, &m, &[], &[]).unwrap_err(),
        SealError::NotTimestampAuthorityPhase
    );
    assert!(matches!(
        SealScanner::new(&policy, &m),
        Err(SealError::NotTimestampAuthorityPhase)
    ));
    assert_eq!(
        w.request(3, ABC)
            .check_for_append(&policy, &Checkpoint::genesis("witnessed.example/log"), &[])
            .unwrap_err(),
        SealError::NotTimestampAuthorityPhase
    );
}

// =========================================================================
// Finality
// =========================================================================

#[test]
fn finality_needs_a_covering_checkpoint_and_both_proofs() {
    let mut w = World::new();
    let record = w.record(3, ABC);
    let i = w.append(&record);
    // size(M) = i: not covered.
    let m = w.mirror_at(i);
    assert_eq!(
        record
            .verify(i, &w.policy, &m, &[], &w.consistency(3, i))
            .unwrap_err(),
        SealError::NotCovered {
            leaf_index: i,
            size: i
        }
    );
    // size(M) = i + 1: final.
    let m = w.mirror();
    assert_eq!(m.checkpoint().size, i + 1);
    let inclusion = w.log.inclusion_proof(i, i + 1).unwrap();
    let consistency = w.consistency(3, i + 1);
    assert!(
        record
            .verify(i, &w.policy, &m, &inclusion, &consistency)
            .is_ok()
    );
    // A bad inclusion proof, or one for another index.
    let mut bad = inclusion.clone();
    bad[0].0[0] ^= 1;
    assert_eq!(
        record
            .verify(i, &w.policy, &m, &bad, &consistency)
            .unwrap_err(),
        SealError::InvalidInclusion
    );
    assert_eq!(
        record
            .verify(i - 1, &w.policy, &m, &inclusion, &consistency)
            .unwrap_err(),
        SealError::InvalidInclusion
    );
    assert_eq!(
        record
            .verify(i, &w.policy, &m, &vec![Hash([0; 32]); 65], &consistency)
            .unwrap_err(),
        SealError::InvalidInclusion
    );
    // A bad consistency proof.
    let mut bad = consistency.clone();
    bad[0].0[0] ^= 1;
    assert_eq!(
        record
            .verify(i, &w.policy, &m, &inclusion, &bad)
            .unwrap_err(),
        SealError::InconsistentRoot
    );
    assert_eq!(
        record
            .verify(i, &w.policy, &m, &inclusion, &[])
            .unwrap_err(),
        SealError::InconsistentRoot
    );
    // A later M covers it too.
    w.log.append(b"more");
    w.log.append(b"and more");
    assert!(w.verify(i, &record).is_ok());
}

// =========================================================================
// The scan: which records count
// =========================================================================

/// Scans `w`'s whole log with `observe`, with honest proofs.
fn scan(
    w: &World,
) -> (
    Vec<SealVerdict>,
    Vec<SealAlarm>,
    Vec<SealAttestedCheckpoint>,
) {
    let m = w.mirror();
    let size = m.checkpoint().size;
    let mut scanner = SealScanner::new(&w.policy, &m).unwrap();
    let mut verdicts = Vec::new();
    for i in 0..size {
        let entry = w.log_entry(i);
        let inclusion = w.log.inclusion_proof(i, size).unwrap();
        let root_proof = SealRecord::from_bytes(&entry).ok().and_then(|r| {
            let s = r.checkpoint().size;
            (s > 0 && s <= size).then(|| (w.cp(s).root, w.consistency(s, size)))
        });
        let v = scanner
            .observe(
                i,
                &entry,
                &inclusion,
                root_proof.as_ref().map(|(r, p)| (*r, p.as_slice())),
            )
            .unwrap();
        verdicts.push(v);
    }
    // scan_tiles agrees.
    let mut tiles = TileSet::default();
    for (p, b) in w.log.tiles_for(size) {
        tiles.insert(p, b);
    }
    let by_tiles = SealScanner::scan_tiles(&w.policy, &m, &tiles).unwrap();
    assert_eq!(by_tiles.counted(), scanner.counted());
    assert_eq!(by_tiles.alarms(), scanner.alarms());
    assert_eq!(by_tiles.floor(), scanner.floor());
    assert_eq!(scanner.observed(), size);
    assert_eq!(by_tiles.observed(), size);
    (
        verdicts,
        scanner.alarms().to_vec(),
        scanner.counted().to_vec(),
    )
}

impl World {
    /// Entry `i`, reconstructed: the tests keep the entries they append.
    fn log_entry(&self, i: u64) -> Vec<u8> {
        let mut tiles = TileSet::default();
        let size = self.log.size();
        for (p, b) in self.log.tiles_for(size) {
            tiles.insert(p, b);
        }
        tiles
            .entries(&self.log.checkpoint(), i..i + 1)
            .unwrap()
            .remove(0)
    }
}

#[test]
fn the_first_record_per_size_counts_and_duplicates_alarm() {
    let mut w = World::new();
    let first = w.record(3, ABC);
    let i3 = w.append(&first);
    // A second valid record for size 3, with other tokens: ignored, alarm.
    let second = w.record(3, &[("a", 500), ("b", 500), ("c", 500)]);
    let i3b = w.append(&second);
    // A larger seal counts.
    let r6 = w.record(6, &[("b", 40), ("c", 50), ("d", 60)]);
    let i6 = w.append(&r6);
    // A smaller one after it: alarm.
    let r4 = w.record(4, ABC);
    let i4 = w.append(&r4);
    w.log.append(b"cover");
    let (verdicts, alarms, counted) = scan(&w);
    assert!(matches!(verdicts[0], SealVerdict::NotASealRecord));
    assert!(
        matches!(&verdicts[usize::try_from(i3).unwrap()], SealVerdict::Counted(s) if s.leaf_index() == i3)
    );
    assert_eq!(
        alarms,
        [
            SealAlarm::DuplicateSize {
                leaf_index: i3b,
                checkpoint: w.cp(3),
                counted_at: i3
            },
            SealAlarm::NonIncreasing {
                leaf_index: i4,
                checkpoint: w.cp(4),
                floor: 6
            },
        ]
    );
    let sizes: Vec<(u64, u64)> = counted
        .iter()
        .map(|s| (s.checkpoint().size, s.leaf_index()))
        .collect();
    assert_eq!(sizes, [(3, i3), (6, i6)]);
    // The counted record's times, not the duplicate's.
    assert_eq!(checkpoint_time(&counted[0]), Some((T0 + 20) * 1000));
}

#[test]
fn invalid_records_neither_count_nor_move_the_floor() {
    let mut w = World::new();
    // Signed, but too few authorities: ignored, no alarm, floor stays 0.
    let weak = w.record(4, &[("a", 1), ("b", 1)]);
    let i_weak = w.append(&weak);
    // A valid record for the same size then counts.
    let good = w.record(4, ABC);
    let i_good = w.append(&good);
    // Not signed by the log key: ignored, no alarm.
    let other = LogSigner::with_binding(
        w.policy.binding().clone(),
        composite_key(CODE3, 95),
        rng(95),
    );
    let foreign = w.request(5, ABC).sign(&other).unwrap();
    let i_foreign = w.append(&foreign);
    // Malformed (but with the magic): ignored.
    let mut broken = good.as_bytes().to_vec();
    broken.push(b'x');
    let i_broken = w.log.append(&broken);
    // Signed but inconsistent: alarm, floor unchanged.
    let bad_cp = Checkpoint {
        root: Hash([5; 32]),
        ..w.cp(5)
    };
    let t = World::tokens(&bad_cp, ABC);
    let inconsistent = w.forged(SignatureKind::SealRecord, &bad_cp, &t, &t);
    let i_bad = w.append(&inconsistent);
    // Signed, out of range: alarm.
    let zero = Checkpoint::genesis(ORIGIN);
    let t0 = World::tokens(&zero, ABC);
    let r0 = w.forged(SignatureKind::SealRecord, &zero, &t0, &t0);
    let i_zero = w.append(&r0);
    // A valid record for size 5 still counts after all that.
    let r5 = w.record(5, ABC);
    let i5 = w.append(&r5);
    w.log.append(b"cover");
    let (verdicts, alarms, counted) = scan(&w);
    let v = |i: u64| &verdicts[usize::try_from(i).unwrap()];
    assert_eq!(
        v(i_weak),
        &SealVerdict::Ignored(SealError::InsufficientAuthorities { have: 2, need: 3 })
    );
    assert!(matches!(v(i_good), SealVerdict::Counted(_)));
    assert_eq!(
        v(i_foreign),
        &SealVerdict::Ignored(SealError::MissingLogSignature)
    );
    assert!(matches!(
        v(i_broken),
        SealVerdict::Ignored(SealError::Malformed(_))
    ));
    assert_eq!(
        alarms,
        [
            SealAlarm::InconsistentRoot {
                leaf_index: i_bad,
                checkpoint: bad_cp
            },
            SealAlarm::SizeOutOfRange {
                leaf_index: i_zero,
                checkpoint: zero
            },
        ]
    );
    let sizes: Vec<(u64, u64)> = counted
        .iter()
        .map(|s| (s.checkpoint().size, s.leaf_index()))
        .collect();
    assert_eq!(sizes, [(4, i_good), (5, i5)]);
}

/// A record's bytes with header count `n`, the lengths and bytes of `toks`, then `note`.
fn frame(n: usize, toks: &[Vec<u8>], note: &[u8]) -> Vec<u8> {
    let mut b = format!("rpl-seal-record/v1\n{n}\n").into_bytes();
    for t in toks {
        b.extend_from_slice(format!("{}\n", t.len()).as_bytes());
    }
    b.push(b'\n');
    for t in toks {
        b.extend_from_slice(t);
    }
    b.extend_from_slice(note);
    b
}

/// Every structural defect under a valid kind-3 signature is an alarm; token failures in a
/// structurally sound record are not.
#[test]
fn structural_defects_under_the_log_signature_alarm() {
    let mut w = World::new();
    let cp = w.cp(3);
    let tokens = World::tokens(&cp, ABC);
    let kind3 = SignatureKind::SealRecord;
    let mut at = Vec::new();
    // Duplicate tokens.
    let dup = vec![tokens[0].clone(), tokens[1].clone(), tokens[0].clone()];
    at.push(w.append(&w.forged(kind3, &cp, &dup, &dup)));
    // More tokens than authorities (five for four).
    let five = World::tokens(&cp, &[("a", 1), ("b", 1), ("c", 1), ("d", 1), ("d2", 1)]);
    at.push(w.append(&w.forged(kind3, &cp, &five, &five)));
    // A carried token that isn't the one the signed note lists.
    let mut carried = tokens.clone();
    carried[2] = World::tokens(&cp, &[("c", 77)]).remove(0);
    at.push(w.append(&w.forged(kind3, &cp, &tokens, &carried)));
    // The signed note names another origin.
    let foreign = Checkpoint {
        origin: "other.example/log".into(),
        ..cp.clone()
    };
    at.push(w.append(&w.forged(kind3, &foreign, &tokens, &tokens)));
    // Malformed under a valid signature: a note text with an extra line...
    let hashes: Vec<[u8; 32]> = tokens.iter().map(|t| token_hash(t)).collect();
    let bad_text = format!("{}extra\n", World::text(&cp, &hashes));
    let note = World::note(&w.signer, kind3, &bad_text);
    at.push(w.log.append(&frame(3, &tokens, &note)));
    // ...a header count that disagrees with the signed note's...
    let good_note = World::note(&w.signer, kind3, &World::text(&cp, &hashes));
    at.push(w.log.append(&frame(2, &tokens[..2], &good_note)));
    // ...and a second signature line after the log's.
    let line = &good_note[good_note.windows(2).position(|p| p == b"\n\n").unwrap() + 2..];
    at.push(
        w.log
            .append(&frame(3, &tokens, &[&good_note[..], line].concat())),
    );
    // Not alarms: the same defects without a valid kind-3 signature.
    let unsigned = World::note(
        &w.signer,
        SignatureKind::Checkpoint,
        &World::text(&cp, &hashes),
    );
    let i_unsigned_dup = w.append(&w.forged(SignatureKind::Checkpoint, &cp, &dup, &dup));
    let i_unsigned_malformed = w.log.append(&frame(2, &tokens[..2], &unsigned));
    // Not an alarm: structurally sound, but only two of its tokens verify (one is over another
    // checkpoint, one is junk). No fault by the operator is implied.
    let mut weak = w.request(3, &[("a", 1), ("b", 1)]);
    weak.tokens
        .push(World::tokens(&w.cp(2), &[("c", 1)]).remove(0));
    let i_weak = w.append(&weak.sign(&w.signer).unwrap());
    // ...and it doesn't move the floor: a valid record for size 3 still counts.
    let good = w.record(3, ABC);
    let i_good = w.append(&good);
    w.log.append(b"cover");

    let (verdicts, alarms, counted) = scan(&w);
    let v = |i: u64| verdicts[usize::try_from(i).unwrap()].clone();
    let alarm_at = |i: u64| match v(i) {
        SealVerdict::Alarm(a) => a,
        other => panic!("entry {i}: {other:?}"),
    };
    let expected = [
        SealAlarm::DuplicateToken {
            leaf_index: at[0],
            checkpoint: cp.clone(),
            index: 2,
        },
        SealAlarm::TooManyTokens {
            leaf_index: at[1],
            checkpoint: cp.clone(),
            count: 5,
            max: 4,
        },
        SealAlarm::TokenHashMismatch {
            leaf_index: at[2],
            checkpoint: cp.clone(),
            index: 2,
        },
        SealAlarm::OriginMismatch {
            leaf_index: at[3],
            checkpoint: foreign,
        },
    ];
    assert_eq!(
        at[..4].iter().map(|&i| alarm_at(i)).collect::<Vec<_>>(),
        expected
    );
    for &i in &at[4..] {
        assert!(
            matches!(alarm_at(i), SealAlarm::Malformed { leaf_index, .. } if leaf_index == i),
            "entry {i}"
        );
    }
    assert_eq!(alarms.len(), at.len());
    assert_eq!(
        v(i_unsigned_dup),
        SealVerdict::Ignored(SealError::MissingLogSignature)
    );
    assert!(matches!(
        v(i_unsigned_malformed),
        SealVerdict::Ignored(SealError::Malformed(_))
    ));
    assert_eq!(
        v(i_weak),
        SealVerdict::Ignored(SealError::InsufficientAuthorities { have: 2, need: 3 })
    );
    assert_eq!(counted.len(), 1);
    assert_eq!(counted[0].leaf_index(), i_good);
}

impl World {
    /// Observes entry `i` of the log with honest proofs against `m`.
    fn observe(
        &self,
        scanner: &mut SealScanner<'_>,
        m: &CosignedCheckpoint,
        i: u64,
    ) -> Result<SealVerdict, SealError> {
        let size = m.checkpoint().size;
        let entry = self.log_entry(i);
        let inclusion = self.log.inclusion_proof(i, size).unwrap();
        let root = SealRecord::from_bytes(&entry).ok().and_then(|r| {
            let s = r.checkpoint().size;
            (s > 0 && s <= size).then(|| (self.cp(s).root, self.consistency(s, size)))
        });
        scanner.observe(
            i,
            &entry,
            &inclusion,
            root.as_ref().map(|(r, p)| (*r, p.as_slice())),
        )
    }
}

#[test]
fn a_scan_is_fed_in_order_with_proven_roots() {
    let mut w = World::new();
    let record = w.record(3, ABC);
    let index = w.append(&record);
    w.log.append(b"cover");
    let mirrored = w.mirror();
    let size = mirrored.checkpoint().size;
    let inclusion = w.log.inclusion_proof(index, size).unwrap();
    let mut scanner = SealScanner::new(&w.policy, &mirrored).unwrap();
    for i in 0..index {
        assert_eq!(
            w.observe(&mut scanner, &mirrored, i).unwrap(),
            SealVerdict::NotASealRecord
        );
    }
    assert_eq!(scanner.observed(), index);
    // A wrong or missing proof of the log's root is the caller's error, never an alarm.
    let wrong = Hash([1; 32]);
    let proof = w.consistency(3, size);
    for bad in [
        None,
        Some((wrong, proof.as_slice())),
        Some((w.cp(3).root, &[][..])),
    ] {
        assert_eq!(
            scanner
                .observe(index, record.as_bytes(), &inclusion, bad)
                .unwrap_err(),
            SealError::InvalidLogRoot
        );
    }
    assert_eq!(scanner.alarms(), []);
    // A wrong inclusion proof is the caller's error too; nothing has moved.
    assert_eq!(
        scanner
            .observe(index, record.as_bytes(), &[], Some((w.cp(3).root, &proof)))
            .unwrap_err(),
        SealError::InvalidInclusion
    );
    assert_eq!(scanner.observed(), index);
    let verdict = scanner
        .observe(
            index,
            record.as_bytes(),
            &inclusion,
            Some((w.cp(3).root, &proof)),
        )
        .unwrap();
    assert!(matches!(verdict, SealVerdict::Counted(_)));
    // In order only: the same index again is refused.
    assert_eq!(
        scanner.observe(index, b"x", &[], None).unwrap_err(),
        SealError::OutOfOrder {
            leaf_index: index,
            expected: index + 1
        }
    );
    assert_eq!(
        w.observe(&mut scanner, &mirrored, index + 1).unwrap(),
        SealVerdict::NotASealRecord
    );
    assert_eq!(scanner.observed(), size);
    // 0.5.0: both answer a `Result` (a resumed scanner may not hold the seal); a full scan
    // never errs.
    assert_eq!(scanner.seal_for(3).unwrap().unwrap().leaf_index(), index);
    assert!(scanner.seal_for(4).unwrap().is_none());
    assert_eq!(
        scanner
            .first_seal_including(2)
            .unwrap()
            .unwrap()
            .leaf_index(),
        index
    );
    assert!(scanner.first_seal_including(3).unwrap().is_none());
}

/// B1: every entry is authenticated against `M`, from leaf 0 (the genesis), with no gaps, so
/// nobody can hide the record that counts or start a scan at a later duplicate.
#[test]
fn every_entry_is_authenticated_from_the_genesis_on() {
    let mut w = World::new();
    let first = w.record(3, &[("a", 10), ("b", 10), ("c", 10)]);
    let second = w.record(3, &[("a", 90), ("b", 90), ("c", 90)]);
    let at_first = w.append(&first);
    let at_second = w.append(&second);
    w.log.append(b"cover");
    let m = w.mirror();
    let size = m.checkpoint().size;
    let honest_root = (w.cp(3).root, w.consistency(3, size));
    let root = Some((honest_root.0, honest_root.1.as_slice()));

    // Suppression: a non-seal entry substituted for the counted record, with a bad (or an
    // empty) inclusion proof, is refused, so the later duplicate can never be reached as if it
    // were the first.
    let mut scanner = SealScanner::new(&w.policy, &m).unwrap();
    for i in 0..at_first {
        w.observe(&mut scanner, &m, i).unwrap();
    }
    let real_proof = w.log.inclusion_proof(at_first, size).unwrap();
    for proof in [&real_proof[..], &[][..], &real_proof[1..]] {
        assert_eq!(
            scanner
                .observe(at_first, b"not a seal", proof, None)
                .unwrap_err(),
            SealError::InvalidInclusion
        );
    }
    // Another entry's honest proof doesn't fit either.
    let other_proof = w.log.inclusion_proof(at_second, size).unwrap();
    assert_eq!(
        scanner
            .observe(at_first, second.as_bytes(), &other_proof, root)
            .unwrap_err(),
        SealError::InvalidInclusion
    );
    assert_eq!(scanner.observed(), at_first);
    // With the real entry the scan counts the first and alarms on the second.
    assert!(matches!(
        w.observe(&mut scanner, &m, at_first).unwrap(),
        SealVerdict::Counted(_)
    ));
    assert!(matches!(
        w.observe(&mut scanner, &m, at_second).unwrap(),
        SealVerdict::Alarm(SealAlarm::DuplicateSize { .. })
    ));
    w.observe(&mut scanner, &m, at_second + 1).unwrap();
    // Past the end of M: not covered, for a non-seal entry too.
    assert_eq!(scanner.observed(), size);
    assert_eq!(
        scanner.observe(size, b"not a seal", &[], None).unwrap_err(),
        SealError::NotCovered {
            leaf_index: size,
            size
        }
    );
    assert_eq!(
        scanner
            .observe(u64::MAX, b"not a seal", &[], None)
            .unwrap_err(),
        SealError::OutOfOrder {
            leaf_index: u64::MAX,
            expected: size
        }
    );
}

/// B1: a scan starts at leaf 0 and has no gaps, so nobody can start one at a later duplicate.
#[test]
fn a_scan_starts_at_leaf_zero_with_no_gaps() {
    let mut w = World::new();
    let first = w.record(3, &[("a", 10), ("b", 10), ("c", 10)]);
    let second = w.record(3, &[("a", 90), ("b", 90), ("c", 90)]);
    w.append(&first);
    let at_second = w.append(&second);
    w.log.append(b"cover");
    let m = w.mirror();
    let size = m.checkpoint().size;
    let proof = w.consistency(3, size);
    let root = Some((w.cp(3).root, proof.as_slice()));
    // Starting at the duplicate (skipping everything before it) is refused, so no
    // SealAttestedCheckpoint comes from an uncounted record.
    let mut fresh = SealScanner::new(&w.policy, &m).unwrap();
    assert_eq!(
        fresh
            .observe(
                at_second,
                second.as_bytes(),
                &w.log.inclusion_proof(at_second, size).unwrap(),
                root,
            )
            .unwrap_err(),
        SealError::OutOfOrder {
            leaf_index: at_second,
            expected: 0
        }
    );
    // Skipping index 0.
    assert_eq!(
        fresh
            .observe(
                1,
                &w.log_entry(1),
                &w.log.inclusion_proof(1, size).unwrap(),
                None
            )
            .unwrap_err(),
        SealError::OutOfOrder {
            leaf_index: 1,
            expected: 0
        }
    );
    // A gap.
    for i in 0..3 {
        w.observe(&mut fresh, &m, i).unwrap();
    }
    assert_eq!(
        fresh
            .observe(
                4,
                &w.log_entry(4),
                &w.log.inclusion_proof(4, size).unwrap(),
                None
            )
            .unwrap_err(),
        SealError::OutOfOrder {
            leaf_index: 4,
            expected: 3
        }
    );
    assert_eq!(fresh.counted(), []);
    assert_eq!(fresh.observed(), 3);
}

/// B1 and m1: leaf 0 must be the log's genesis, for `observe` and for `scan_tiles`; a tree whose
/// leaf 0 is anything else (here signed by the log key, with a seal record that would count)
/// isn't scanned.
#[test]
fn leaf_zero_must_be_the_genesis() {
    let w = World::new();
    let mut log = MemLog::new(ORIGIN);
    log.append(b"not the genesis");
    for i in 1..5u8 {
        log.append(format!("entry {i}").as_bytes());
    }
    let cp3 = log.checkpoint_at(3);
    let record = SealRequest {
        tokens: World::tokens(&cp3, ABC),
        checkpoint: cp3,
    }
    .sign(&w.signer)
    .unwrap();
    log.append(record.as_bytes());
    log.append(b"cover");
    let m = w
        .policy
        .open(&w.signer.sign_checkpoint(&log.checkpoint()).unwrap())
        .unwrap();
    let size = m.checkpoint().size;
    let mut scanner = SealScanner::new(&w.policy, &m).unwrap();
    assert_eq!(
        scanner
            .observe(
                0,
                b"not the genesis",
                &log.inclusion_proof(0, size).unwrap(),
                None
            )
            .unwrap_err(),
        SealError::GenesisMismatch
    );
    assert_eq!(scanner.observed(), 0);
    let mut tiles = TileSet::default();
    for (p, b) in log.tiles_for(size) {
        tiles.insert(p, b);
    }
    assert!(matches!(
        SealScanner::scan_tiles(&w.policy, &m, &tiles),
        Err(rpl_tlog::seal::ScanError::Seal(SealError::GenesisMismatch))
    ));
    // The real genesis at leaf 0 is accepted (and is not a seal record).
    let honest = w.mirror();
    let mut scanner = SealScanner::new(&w.policy, &honest).unwrap();
    assert_eq!(
        w.observe(&mut scanner, &honest, 0).unwrap(),
        SealVerdict::NotASealRecord
    );
}

#[test]
fn scan_tiles_asks_for_missing_tiles() {
    let mut w = World::new();
    for i in 0..300u32 {
        w.log.append(format!("bulk {i}").as_bytes());
    }
    let r = w.record(260, ABC);
    w.append(&r);
    w.log.append(b"cover");
    let m = w.mirror();
    let size = m.checkpoint().size;
    let all: std::collections::BTreeMap<String, Vec<u8>> =
        w.log.tiles_for(size).into_iter().collect();
    // From nothing, fetching each tile scan_tiles reports missing.
    let mut tiles = TileSet::default();
    let mut fetched = std::collections::BTreeSet::new();
    let scanner = loop {
        match SealScanner::scan_tiles(&w.policy, &m, &tiles) {
            Ok(s) => break s,
            Err(rpl_tlog::seal::ScanError::Tile(rpl_tlog::TileError::MissingTile(p))) => {
                assert!(fetched.insert(p.clone()), "{p} asked for twice");
                tiles.insert(p.clone(), all[&p].clone());
            }
            Err(e) => panic!("{e}"),
        }
    };
    assert_eq!(scanner.counted().len(), 1);
    // The planners name exactly what it needed.
    let mut planned: std::collections::BTreeSet<String> =
        entry_tiles(0..size, size).unwrap().into_iter().collect();
    planned.extend(root_tiles(260, size).unwrap());
    assert_eq!(fetched, planned);
    // root_at agrees with the log.
    assert_eq!(tiles.root_at(m.checkpoint(), 260).unwrap(), w.cp(260).root);
    assert_eq!(tiles.root_at(m.checkpoint(), 0).unwrap(), EMPTY_HASH);
    assert!(tiles.root_at(m.checkpoint(), size + 1).is_err());
    assert_ne!(consistency_tiles(260, size).unwrap(), Vec::<String>::new());
}

// =========================================================================
// The sequencer's checks before appending
// =========================================================================

#[test]
fn check_for_append_refuses_what_a_verifier_would_ignore() {
    let w = World::new();
    let head = w.log.checkpoint();
    let proof = |s: u64| w.consistency(s, head.size);
    let check = |req: &SealRequest| {
        let s = req.checkpoint.size.min(head.size);
        req.check_for_append(&w.policy, &head, &proof(s))
    };
    let ok = check(&w.request(3, ABC)).unwrap();
    assert_eq!(ok.len(), 3);
    // S = the head itself (empty proof).
    assert!(check(&w.request(head.size, ABC)).is_ok());

    let mut r = w.request(3, ABC);
    r.checkpoint.origin = "other.example/log".into();
    assert!(matches!(check(&r), Err(SealError::OriginMismatch { .. })));
    let empty = Checkpoint::genesis(ORIGIN);
    let r = SealRequest {
        tokens: World::tokens(&empty, ABC),
        checkpoint: empty,
    };
    assert_eq!(
        check(&r).unwrap_err(),
        SealError::SizeOutOfRange { size: 0, bound: 5 }
    );
    let ahead = Checkpoint { size: 6, ..w.cp(5) };
    let r = SealRequest {
        tokens: World::tokens(&ahead, ABC),
        checkpoint: ahead,
    };
    assert_eq!(
        check(&r).unwrap_err(),
        SealError::SizeOutOfRange { size: 6, bound: 5 }
    );
    let bad = Checkpoint {
        root: Hash([2; 32]),
        ..w.cp(3)
    };
    let r = SealRequest {
        tokens: World::tokens(&bad, ABC),
        checkpoint: bad,
    };
    assert_eq!(check(&r).unwrap_err(), SealError::InconsistentRoot);
    // The proof must be the log's: a proof for the wrong size fails.
    assert_eq!(
        w.request(3, ABC)
            .check_for_append(&w.policy, &head, &proof(2))
            .unwrap_err(),
        SealError::InconsistentRoot
    );
    let r = w.request(3, &[("a", 1), ("b", 1), ("c", 1), ("d", 1), ("d2", 1)]);
    assert_eq!(
        check(&r).unwrap_err(),
        SealError::TooManyTokens { count: 5, max: 4 }
    );
    let mut r = w.request(3, ABC);
    r.tokens.push(r.tokens[0].clone());
    assert_eq!(
        check(&r).unwrap_err(),
        SealError::DuplicateToken { index: 3 }
    );
    // Every token must be valid (a verifier would ignore the bad one).
    let mut r = w.request(3, ABC);
    r.tokens.insert(1, b"junk".to_vec());
    assert!(matches!(
        check(&r),
        Err(SealError::InvalidToken { index: 1, .. })
    ));
    let mut r = w.request(3, ABC);
    r.tokens
        .push(World::tokens(&w.cp(4), &[("d", 1)]).remove(0));
    assert!(matches!(
        check(&r),
        Err(SealError::InvalidToken { index: 3, .. })
    ));
    // No authority twice, by name (a verifier would take the first).
    let r = w.request(3, &[("a", 1), ("b", 1), ("a", 2)]);
    assert_eq!(
        check(&r).unwrap_err(),
        SealError::RepeatedAuthority {
            index: 2,
            name: "tsa-a".into()
        }
    );
    let r = w.request(3, &[("d", 1), ("b", 1), ("d2", 2)]);
    assert_eq!(
        check(&r).unwrap_err(),
        SealError::RepeatedAuthority {
            index: 2,
            name: "tsa-d".into()
        }
    );
    let r = w.request(3, &[("a", 1), ("b", 1)]);
    assert_eq!(
        check(&r).unwrap_err(),
        SealError::InsufficientAuthorities { have: 2, need: 3 }
    );
    // A head of another log.
    let other_head = Checkpoint {
        origin: "other.example/log".into(),
        ..head.clone()
    };
    assert!(matches!(
        w.request(3, ABC)
            .check_for_append(&w.policy, &other_head, &proof(3)),
        Err(SealError::OriginMismatch { .. })
    ));
}

// =========================================================================
// Times
// =========================================================================

#[test]
fn times_come_from_the_counted_tokens() {
    // Counted: tsa-a at +300, tsa-b at +100, tsa-d (via d2) at +200. Ignored: an invalid token
    // claiming +50 (over another checkpoint).
    let mut w = World::new();
    let mut req = w.request(3, &[("a", 300), ("b", 100), ("d2", 200)]);
    req.tokens
        .insert(0, World::tokens(&w.cp(2), &[("c", 50)]).remove(0));
    let seal = w.append_and_count(&req.sign(&w.signer).unwrap());
    let mut want = vec![(T0 + 100) * 1000, (T0 + 200) * 1000, (T0 + 300) * 1000];
    assert_eq!(seal.attestation_times_ms(), want);
    assert_eq!(checkpoint_time(&seal), lower_median(&want));
    assert_eq!(checkpoint_time(&seal), Some((T0 + 200) * 1000));
    assert_eq!(latest_time(&seal), Some((T0 + 300) * 1000));
    want.reverse();
    assert_eq!(lower_median(&want), Some((T0 + 200) * 1000));
    // A repeat of tsa-a (+900) and tsa-d's other pin (+1) are dropped, not counted.
    let mut w = World::new();
    let r = w.record(3, &[("a", 300), ("b", 100), ("d2", 200), ("a", 900)]);
    let seal = w.append_and_count(&r);
    assert_eq!(
        seal.attestation_times_ms(),
        [(T0 + 100) * 1000, (T0 + 200) * 1000, (T0 + 300) * 1000]
    );
    assert_eq!(latest_time(&seal), Some((T0 + 300) * 1000));
    let mut w = World::new();
    let r = w.record(3, &[("d2", 200), ("a", 300), ("d", 1), ("b", 100)]);
    assert_eq!(
        checkpoint_time(&w.append_and_count(&r)),
        Some((T0 + 200) * 1000)
    );
    // Four counted: the lower middle of four.
    let mut w = World::new();
    let r = w.record(3, &[("a", 40), ("b", 10), ("c", 30), ("d", 20)]);
    let seal4 = w.append_and_count(&r);
    assert_eq!(checkpoint_time(&seal4), Some((T0 + 20) * 1000));
    assert_eq!(seal4.attested_checkpoint(), &w.cp(3));
    assert_eq!(seal4.attested_binding(), w.policy.binding());
    assert_eq!(seal4.record().binding(), w.policy.binding());
}

/// Only the scan's counted seal has times: of two valid records for one `S`, the first counts
/// and the second, valid on its own, raises an alarm and gives no times.
#[test]
fn only_the_counted_record_gives_times() {
    let mut w = World::new();
    let first = w.record(3, &[("a", 10), ("b", 10), ("c", 10)]);
    let second = w.record(3, &[("a", 90), ("b", 90), ("c", 90)]);
    let at_first = w.append(&first);
    let at_second = w.append(&second);
    w.log.append(b"cover");
    // Each verifies on its own (valid and final), as a VerifiedSealRecord without times.
    let first_ok = w.verify(at_first, &first).unwrap();
    let second_ok = w.verify(at_second, &second).unwrap();
    assert_eq!(first_ok.checkpoint(), second_ok.checkpoint());
    assert_eq!(first_ok.authorities(), second_ok.authorities());
    assert_ne!(first.tokens(), second.tokens());
    // The scan counts the first, alarms on the second.
    let (_, alarms, counted) = scan(&w);
    assert_eq!(counted.len(), 1);
    assert_eq!(counted[0].record(), &first_ok);
    assert_eq!(checkpoint_time(&counted[0]), Some((T0 + 10) * 1000));
    assert!(matches!(
        alarms[..],
        [SealAlarm::DuplicateSize { leaf_index, counted_at, .. }] if leaf_index == at_second && counted_at == at_first
    ));
}

#[test]
fn receipt_status_on_a_counted_seal() {
    // A receipt for entry 5, with merge_deadline = T0 + 60 s, and a seal over `size` with tokens
    // `times`, in a fresh log.
    let status = |size: u64, times: &[(&str, u64)]| {
        let mut w = World::new();
        let entry = b"receipted entry";
        assert_eq!(w.log.append(entry), 5);
        let leaf = record_hash(entry);
        let note = BatchTree::new(&[leaf])
            .unwrap()
            .batch(ORIGIN, 5, T0 * 1000, (T0 + 60) * 1000)
            .sign(&w.signer)
            .unwrap();
        let receipt = Receipt::open(&note, 5, leaf, &[], &w.policy).unwrap();
        let seal = w.append_and_count(&w.record(size, times));
        let proof = (size > 5).then(|| w.log.inclusion_proof(5, size).unwrap());
        receipt_status(&receipt, &seal, proof.as_deref(), 0, 0)
    };
    // A seal of size 5 doesn't include it; its T_ckpt decides. T_ckpt − 1 s > deadline + skew:
    // T_ckpt = deadline + 1 s isn't yet overdue.
    assert_eq!(
        status(5, &[("a", 61), ("b", 61), ("c", 61)]),
        ReceiptStatus::Pending
    );
    assert_eq!(
        status(5, &[("a", 62), ("b", 62), ("c", 62)]),
        ReceiptStatus::Overdue
    );
    // One backdating authority can't suppress it; one far-future one can't trigger it.
    assert_eq!(
        status(5, &[("a", 0), ("b", 62), ("c", 63)]),
        ReceiptStatus::Overdue
    );
    assert_eq!(
        status(5, &[("a", 1), ("b", 61), ("c", 9_999)]),
        ReceiptStatus::Pending
    );
    // A seal that includes the entry: Included, whatever the times.
    assert_eq!(
        status(6, &[("a", 99), ("b", 99), ("c", 99)]),
        ReceiptStatus::Included
    );
    // The checkpoint text the tokens attest is S's.
    let w = World::new();
    let cp = w.cp(5);
    let text = CheckpointText::new(ORIGIN, 5, cp.root, &[]).unwrap();
    assert_eq!(
        text.to_bytes(),
        rpl_tlog::rpl_tsa::checkpoint_text(ORIGIN, 5, &cp.root.0).into_bytes()
    );
}

// =========================================================================
// Review round (m4): root_at edges, parsing, O3 and replacement on a counted seal
// =========================================================================

#[test]
fn root_at_edges() {
    use rpl_tlog::TileError;
    let mut w = World::new();
    for i in 0..302u32 {
        w.log.append(format!("bulk {i}").as_bytes());
    }
    assert_eq!(w.log.size(), 307);
    let tiles_at = |size: u64| {
        let mut tiles = TileSet::default();
        for (p, b) in w.log.tiles_for(size) {
            tiles.insert(p, b);
        }
        tiles
    };
    // A 307-entry tree: tile edges, the head itself, and 0.
    let cp = w.cp(307);
    let tiles = tiles_at(307);
    for size in [1, 2, 255, 256, 257, 300, 306, 307] {
        assert_eq!(
            tiles.root_at(&cp, size).unwrap(),
            w.cp(size).root,
            "size {size}"
        );
    }
    assert_eq!(tiles.root_at(&cp, 0).unwrap(), EMPTY_HASH);
    assert!(matches!(
        tiles.root_at(&cp, 308),
        Err(TileError::InvalidRange)
    ));
    // size == cp.size needs no tile at all.
    assert_eq!(TileSet::default().root_at(&cp, 307).unwrap(), cp.root);
    // A full-tile tree of 256 entries (no partial tile).
    let full = w.cp(256);
    let tiles256 = tiles_at(256);
    for size in [1, 128, 255, 256] {
        assert_eq!(
            tiles256.root_at(&full, size).unwrap(),
            w.cp(size).root,
            "size {size} of 256"
        );
    }
    // An empty checkpoint must have the empty root (m2).
    let empty = Checkpoint {
        origin: ORIGIN.into(),
        size: 0,
        root: Hash([1; 32]),
    };
    assert!(matches!(
        tiles.root_at(&empty, 0),
        Err(TileError::InconsistentRoot)
    ));
    assert_eq!(
        tiles.root_at(&Checkpoint::genesis(ORIGIN), 0).unwrap(),
        EMPTY_HASH
    );
    // A tampered hash tile: every tile root_at reads is checked against cp.root.
    for size in [1, 255, 256, 257] {
        let needed = root_tiles(size, 307).unwrap();
        assert_ne!(needed, Vec::<String>::new());
        for path in needed {
            let mut bad = tiles_at(307);
            let mut bytes = bad.get(&path).unwrap().to_vec();
            bytes[0] ^= 1;
            bad.insert(path.clone(), bytes);
            assert!(
                matches!(bad.root_at(&cp, size), Err(TileError::InconsistentRoot)),
                "size {size}, tampered {path}"
            );
        }
    }
    // A checkpoint whose root isn't the tiles' root.
    let wrong = Checkpoint {
        root: Hash([2; 32]),
        ..cp
    };
    assert!(matches!(
        tiles.root_at(&wrong, 257),
        Err(TileError::InconsistentRoot)
    ));
}

/// `b64` (canonical, 32 bytes) with a non-zero unused bit in its last character: it decodes to
/// the same bytes under a lenient decoder, but isn't canonical.
fn noncanonical(b64: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = b64.as_bytes().to_vec();
    assert_eq!(bytes.len(), 44);
    assert_eq!(bytes[43], b'=');
    let v = ALPHABET.iter().position(|&c| c == bytes[42]).unwrap();
    assert_eq!(v & 3, 0, "canonical: the two unused bits are zero");
    bytes[42] = ALPHABET[v | 1];
    let lenient = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    assert_eq!(
        lenient.decode(&bytes).unwrap(),
        BASE64_STANDARD.decode(b64).unwrap()
    );
    String::from_utf8(bytes).unwrap()
}

#[test]
fn noncanonical_base64_and_crlf_are_refused() {
    let w = World::new();
    let req = w.request(3, ABC);
    let good = req.to_bytes().unwrap();
    let root = BASE64_STANDARD.encode(req.checkpoint.root.0);
    // The request's root.
    let bad = replace(&good, root.as_bytes(), noncanonical(&root).as_bytes());
    assert_eq!(
        SealRequest::from_bytes(&bad).unwrap_err(),
        SealError::Malformed("root")
    );
    // CRLF on each kind of request line.
    let len0 = req.tokens[0].len();
    for (what, from, to) in [
        ("size", "\n3\n".to_owned(), "\n3\r\n".to_owned()),
        ("root", format!("{root}\n"), format!("{root}\r\n")),
        ("count", format!("{root}\n3\n"), format!("{root}\n3\r\n")),
        ("length", format!("\n{len0}\n"), format!("\n{len0}\r\n")),
        ("separator", "\n\n".to_owned(), "\n\r\n".to_owned()),
    ] {
        let bad = replace(&good, from.as_bytes(), to.as_bytes());
        assert!(SealRequest::from_bytes(&bad).is_err(), "request {what}");
    }

    let record = w.record(3, ABC);
    let bytes = record.as_bytes().to_vec();
    // CRLF in the record's header lines: the magic, the count, a length, the separator.
    let header_end = SEAL_RECORD_MAGIC.len() + 2 + 3 * (len0.to_string().len() + 1) + 1;
    let header = &bytes[..header_end];
    assert!(header.ends_with(b"\n\n"));
    for (what, from, to) in [
        (
            "magic",
            b"rpl-seal-record/v1\n".to_vec(),
            b"rpl-seal-record/v1\r\n".to_vec(),
        ),
        ("count", b"v1\n3\n".to_vec(), b"v1\n3\r\n".to_vec()),
        (
            "length",
            format!("3\n{len0}\n").into_bytes(),
            format!("3\n{len0}\r\n").into_bytes(),
        ),
    ] {
        let bad = replace(&bytes, &from, &to);
        assert!(SealRecord::from_bytes(&bad).is_err(), "record {what}");
    }
    let mut bad = header[..header.len() - 1].to_vec();
    bad.extend_from_slice(b"\r\n");
    bad.extend_from_slice(&bytes[header_end..]);
    assert!(SealRecord::from_bytes(&bad).is_err(), "record separator");

    // Inside the signed note (re-signed, so only the encoding is wrong): the root and a token
    // hash, non-canonical; and CRLF line ends.
    let note = record.note();
    let text_end = note.windows(2).position(|p| p == b"\n\n").unwrap() + 1;
    let text = std::str::from_utf8(&note[..text_end]).unwrap().to_owned();
    let resign = |t: &str| {
        let n = World::note(&w.signer, SignatureKind::SealRecord, t);
        SealRecord::from_parts(&n, record.tokens())
    };
    let first_hash = BASE64_STANDARD.encode(record.token_hashes()[0]);
    for (what, t) in [
        ("root", text.replace(&root, &noncanonical(&root))),
        (
            "token hash",
            text.replace(&first_hash, &noncanonical(&first_hash)),
        ),
    ] {
        assert!(
            matches!(resign(&t), Err(SealError::Malformed(_))),
            "note {what}"
        );
    }
    // A CR in the note: signed_note refuses to make a note whose text has one, and a record
    // carrying one (spliced into the signed bytes, in the text or before the signature line)
    // doesn't parse.
    for t in [
        text.replacen("\n3\n", "\n3\r\n", 1),
        text.replacen("rpl-seal/v1\n", "rpl-seal/v1\r\n", 1),
    ] {
        assert!(Note::new(t.as_bytes(), &[]).is_err());
    }
    for (what, from, to) in [
        ("size", &b"\n3\n"[..], &b"\n3\r\n"[..]),
        ("version", b"rpl-seal/v1\n", b"rpl-seal/v1\r\n"),
        (
            "blank line",
            "\n\n\u{2014}".as_bytes(),
            "\n\r\n\u{2014}".as_bytes(),
        ),
    ] {
        let spliced = replace(note, from, to);
        assert!(
            SealRecord::from_parts(&spliced, record.tokens()).is_err(),
            "note {what}"
        );
        let mut whole = bytes[..bytes.len() - note.len()].to_vec();
        whole.extend_from_slice(&spliced);
        assert!(
            SealRecord::from_bytes(&whole).is_err(),
            "record, note {what}"
        );
    }
    // The canonical record still parses.
    assert_eq!(SealRecord::from_bytes(&bytes).unwrap(), record);
}

/// O3 (`committed_before`) and the replacement case (`receipt_status_with_leaf`) on a counted
/// seal: both take the counted record's times.
#[test]
fn o3_and_replacement_on_a_counted_seal() {
    // O3: committed before `deadline` when T_late + 999 + margin < deadline; T_late is the
    // counted record's latest time, not a later duplicate's.
    let mut w = World::new();
    let first = w.record(3, &[("a", 10), ("b", 20), ("c", 30)]);
    let late_dup = w.record(3, &[("a", 900), ("b", 900), ("c", 900)]);
    w.append(&first);
    w.append(&late_dup);
    w.log.append(b"cover");
    let (_, alarms, counted) = scan(&w);
    assert_eq!(alarms.len(), 1);
    let seal = &counted[0];
    let t_late = (T0 + 30) * 1000;
    assert_eq!(latest_time(seal), Some(t_late));
    assert_eq!(committed_before(seal, t_late + 1000, 0), Some(true));
    assert_eq!(committed_before(seal, t_late + 999, 0), Some(false));
    assert_eq!(committed_before(seal, t_late + 1000, 1), Some(false));
    assert_eq!(committed_before(seal, t_late + 1001, 1), Some(true));

    // Replacement: a receipt for entry 5 (deadline T0 + 60 s), and a log that holds another
    // entry at 5. A counted seal of size 6 whose times are well before the deadline proves the
    // replacement at once; the receipted entry itself proves inclusion.
    let check = |held: &[u8]| {
        let mut w = World::new();
        let receipted = b"receipted entry";
        assert_eq!(w.log.append(held), 5);
        let leaf = record_hash(receipted);
        let note = BatchTree::new(&[leaf])
            .unwrap()
            .batch(ORIGIN, 5, T0 * 1000, (T0 + 60) * 1000)
            .sign(&w.signer)
            .unwrap();
        let receipt = Receipt::open(&note, 5, leaf, &[], &w.policy).unwrap();
        let seal = w.append_and_count(&w.record(6, &[("a", 1), ("b", 2), ("c", 3)]));
        let proof = w.log.inclusion_proof(5, 6).unwrap();
        let held_leaf = record_hash(held);
        (
            receipt_status_with_leaf(&receipt, &seal, None, Some((&held_leaf, &proof)), 0, 0),
            receipt_status(&receipt, &seal, None, 0, 0),
            // A held leaf whose proof doesn't verify is ignored.
            receipt_status_with_leaf(&receipt, &seal, None, Some((&held_leaf, &[])), 0, 0),
        )
    };
    assert_eq!(
        check(b"another entry"),
        (
            ReceiptStatus::Overdue,
            ReceiptStatus::Pending,
            ReceiptStatus::Pending
        )
    );
    assert_eq!(
        check(b"receipted entry"),
        (
            ReceiptStatus::Included,
            ReceiptStatus::Pending,
            ReceiptStatus::Pending
        )
    );
}

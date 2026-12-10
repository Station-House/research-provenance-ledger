//! Tests for v0.4.0: genesis format 2 (one to four pins per timestamp authority, D56), the token
//! record `rpl-tsa-token/v1` and logged TSA attestations (D57), the median `T_ckpt` (O23) and
//! `receipt_status` on it, with the replacement case (D54).

mod common;

use std::fmt::Write as _;

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_tlog::{
    AttestedTimes, BatchTree, BootstrapPhase, Checkpoint, CosignedCheckpoint, Genesis,
    GenesisError, GenesisParams, Hash, LogSigner, Receipt, ReceiptStatus, TimestampAuthority,
    TokenFailure, TokenRecord, TokenRecordError, TsaAttestError, TsaAttestedCheckpoint,
    WitnessPolicy,
    api::MAX_ENTRY_LEN,
    checkpoint_time,
    genesis::{GENESIS_FORMAT, MAX_TSA_PINS},
    latest_time,
    memlog::MemLog,
    receipt_status, receipt_status_with_leaf, record_hash,
    rpl_tsa::TsaError,
    tiles::TileSet,
    time::{committed_before, lower_median},
    tsa::{TOKEN_RECORD_VERSION, window_entries},
};
use signed_note::Note;
use tlog_checkpoint::{CheckpointSigner, CheckpointText};

use common::{CODE3, TestKeys, composite_key, rng, tsa};

const ORIGIN: &str = "example.org/rpl-tsa-log";

// =========================================================================
// A timestamp-authority-phase log with the TEST-ONLY fixture authorities
// =========================================================================

struct TsaLog {
    genesis: Genesis,
    signer: LogSigner<rand::rngs::StdRng>,
    policy: WitnessPolicy,
    log: MemLog,
}

impl TsaLog {
    fn new() -> Self {
        Self::with(tsa::authorities(), 3)
    }

    fn with(authorities: Vec<TimestampAuthority>, k_tsa: u16) -> Self {
        let key = composite_key(CODE3, 77);
        let genesis = Genesis::new(GenesisParams {
            origin: ORIGIN.into(),
            log_keys: vec![key.public_key().clone()],
            witnesses: vec![],
            k: 0,
            timestamp_authorities: authorities,
            k_tsa,
            bootstrap: BootstrapPhase::TimestampAuthority,
        })
        .unwrap();
        let signer = LogSigner::new(&genesis, key, rng(77)).unwrap();
        let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
        let mut log = MemLog::new(ORIGIN);
        log.append(genesis.as_bytes());
        Self {
            genesis,
            signer,
            policy,
            log,
        }
    }

    /// Appends `n` ordinary entries.
    fn records(&mut self, n: u8) {
        for i in 0..n {
            self.log
                .append(format!("record {i} at {}", self.log.size()).as_bytes());
        }
    }

    /// The current tree as a seal, signed by the log and opened under the policy (`k = 0`).
    fn seal(&self) -> CosignedCheckpoint {
        let cp = self.log.checkpoint();
        self.policy
            .open(&self.signer.sign_checkpoint(&cp).unwrap())
            .unwrap()
    }

    /// Logs a token record for `cp` by `cert`'s authority (named `name`), at `secs`.
    fn log_token(&mut self, cp: &Checkpoint, cert: &str, name: &str, secs: u64) -> u64 {
        let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
        let record = TokenRecord::new(cp, name, tsa::token(cert, &imprint, secs));
        self.log.append(&record.to_bytes().unwrap())
    }

    /// The log's entries `[from, to)`, with their indices.
    fn window(&self, from: u64, to: u64) -> Vec<(u64, Vec<u8>)> {
        let tiles = self.tiles(to);
        window_entries(&tiles, &self.log.checkpoint_at(to), from, to).unwrap()
    }

    fn tiles(&self, size: u64) -> TileSet {
        let mut set = TileSet::default();
        for (path, bytes) in self.log.tiles_for(size) {
            set.insert(path, bytes);
        }
        set
    }

    fn attest(
        &self,
        seal: &CosignedCheckpoint,
        next: u64,
    ) -> Result<TsaAttestedCheckpoint, TsaAttestError> {
        self.policy
            .attest_tsa(seal, next, self.window(seal.checkpoint().size, next))
    }
}

/// 2026-12-10T00:00:00Z, inside the fixture certificates' validity.
const T0: u64 = 1_796_860_800;

// =========================================================================
// Genesis format 2 (D56)
// =========================================================================

fn tsa_params() -> GenesisParams {
    TsaLog::new().genesis.params().clone()
}

fn invalid(p: GenesisParams) -> bool {
    matches!(Genesis::new(p), Err(GenesisError::InvalidPolicy(_)))
}

#[test]
fn genesis_v2_pins() {
    assert_eq!(GENESIS_FORMAT, 2);
    assert_eq!(MAX_TSA_PINS, 4);
    let base = tsa_params();
    let g = Genesis::new(base.clone()).unwrap();
    assert_eq!(Genesis::from_bytes(g.as_bytes()).unwrap(), g);
    assert_eq!(g.timestamp_authorities()[3].pins.len(), 2);

    // Four pins round-trip; zero or five don't validate.
    let mut four = base.clone();
    four.timestamp_authorities[0].pins = (0..4u8).map(|i| [0xa0 + i; 32]).collect();
    let g4 = Genesis::new(four).unwrap();
    assert_eq!(Genesis::from_bytes(g4.as_bytes()).unwrap(), g4);
    let mut none = base.clone();
    none.timestamp_authorities[0].pins.clear();
    assert!(invalid(none));
    let mut five = base.clone();
    five.timestamp_authorities[0].pins = (0..5u8).map(|i| [0xa0 + i; 32]).collect();
    assert!(invalid(five));
    // A pin repeated within one authority, or across two.
    let mut within = base.clone();
    within.timestamp_authorities[3].pins = vec![[0xb0; 32], [0xb0; 32]];
    assert!(invalid(within));
    let mut across = base.clone();
    across.timestamp_authorities[1].pins = vec![across.timestamp_authorities[3].pins[1]];
    assert!(invalid(across));
    // More than 64 authorities.
    let mut many = base;
    many.timestamp_authorities = (0..65u8)
        .map(|i| TimestampAuthority::single(format!("t{i}"), [i; 32]))
        .collect();
    assert!(invalid(many));
}

#[test]
fn genesis_v2_strict_decoding() {
    let g = Genesis::new(tsa_params()).unwrap();
    let bytes = g.to_bytes();
    // Format 1 is retired.
    let mut v1 = bytes.clone();
    v1[0] = 1;
    assert_eq!(
        Genesis::from_bytes(&v1),
        Err(GenesisError::UnsupportedFormat(1))
    );
    // The first authority's pin count is the byte after its name: set it to 0 and to 5.
    let name = b"tsa-a";
    let at = bytes
        .windows(name.len() + 1)
        .position(|w| w[0] == 5 && &w[1..] == name)
        .unwrap()
        + 1
        + name.len();
    assert_eq!(bytes[at], 1);
    for count in [0u8, 5] {
        let mut b = bytes.clone();
        b[at] = count;
        assert!(
            matches!(Genesis::from_bytes(&b), Err(GenesisError::Malformed(_))),
            "{count}"
        );
    }
    // A count of 2 reads the next authority's bytes as a pin: no longer a valid encoding.
    let mut two = bytes.clone();
    two[at] = 2;
    assert!(Genesis::from_bytes(&two).is_err());
    // A duplicate pin in an encoding that otherwise decodes is an invalid policy: replace tsa-d's
    // second pin (d2) with its first (d).
    let mut enc = bytes;
    let pos = enc.windows(32).position(|w| w == tsa::pin("d2")).unwrap();
    enc[pos..pos + 32].copy_from_slice(&tsa::pin("d"));
    assert!(matches!(
        Genesis::from_bytes(&enc),
        Err(GenesisError::InvalidPolicy(_))
    ));
}

#[test]
fn timestamp_authority_is_a_pinned_authority() {
    use rpl_tlog::rpl_tsa::PinnedAuthority;
    let t = &tsa::authorities()[3];
    assert_eq!(PinnedAuthority::name(t), "tsa-d");
    assert_eq!(t.cert_sha256s(), &[tsa::pin("d"), tsa::pin("d2")]);
    assert!(rpl_tlog::rpl_tsa::validate_authorities(&tsa::authorities()).is_ok());
}

/// The consensus engine's call shape, with an empty authority list, still compiles and works.
#[test]
fn from_parts_with_no_authorities_still_compiles() {
    let key = composite_key(CODE3, 78);
    let binding = rpl_tlog::LogBinding::rpl("engine.example/log", Hash([4; 32])).unwrap();
    let policy = WitnessPolicy::from_parts(
        binding,
        std::slice::from_ref(key.public_key()),
        &[],
        0,
        &[],
        0,
        BootstrapPhase::Unattested,
    )
    .unwrap();
    assert_eq!(policy.timestamp_authorities(), &[]);
}

// =========================================================================
// The token record (rpl-tsa-token/v1)
// =========================================================================

fn sample_record() -> TokenRecord {
    TokenRecord {
        origin: "example.org/rpl-vector-log".into(),
        size: 42,
        root: Hash([0x5a; 32]),
        authority: "tsa.example".into(),
        token: vec![0x30, 0x03, 0x02, 0x01, 0x01],
    }
}

#[test]
fn token_record_round_trip_and_layout() {
    let r = sample_record();
    let bytes = r.to_bytes().unwrap();
    let root = BASE64_STANDARD.encode([0x5a; 32]);
    let mut want =
        format!("rpl-tsa-token/v1\nexample.org/rpl-vector-log\n42\n{root}\ntsa.example\n\n")
            .into_bytes();
    want.extend_from_slice(&[0x30, 0x03, 0x02, 0x01, 0x01]);
    assert_eq!(bytes, want);
    assert_eq!(TokenRecord::from_bytes(&bytes).unwrap(), r);
    assert!(TokenRecord::is_token_record(&bytes));
    assert!(TokenRecord::names(
        &r,
        &Checkpoint {
            origin: r.origin.clone(),
            size: 42,
            root: Hash([0x5a; 32]),
        }
    ));
    // A token containing newlines and an empty line round-trips: everything after the header is
    // the token.
    let mut tricky = sample_record();
    tricky.token = b"\n\nrpl-tsa-token/v1\n\n".to_vec();
    assert_eq!(
        TokenRecord::from_bytes(&tricky.to_bytes().unwrap()).unwrap(),
        tricky
    );
}

#[test]
fn token_record_vector() {
    let r = sample_record();
    let bytes = r.to_bytes().unwrap();
    let mut file = String::from(
        "# rpl-tlog rpl-tsa-token/v1 token record test vector. See crates/rpl-tlog/src/tsa.rs.\n\
         # The token is a placeholder DER value (not a real timestamp token): the vector pins the\n\
         # record layout, not token verification.\n\n",
    );
    writeln!(file, "origin: {}", r.origin).unwrap();
    writeln!(file, "size: {}", r.size).unwrap();
    writeln!(file, "root_base64: {}", BASE64_STANDARD.encode(r.root.0)).unwrap();
    writeln!(file, "authority: {}", r.authority).unwrap();
    writeln!(file, "token_hex: {}", hex(&r.token)).unwrap();
    writeln!(file, "record_hex: {}", hex(&bytes)).unwrap();
    writeln!(file, "record_base64: {}", BASE64_STANDARD.encode(&bytes)).unwrap();
    writeln!(file, "leaf_hash: {}", hex(&record_hash(&bytes).0)).unwrap();
    common::check_vector("tsa-token-record-v1.txt", &file);
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

#[test]
fn token_record_parsing_is_strict() {
    let good = sample_record().to_bytes().unwrap();
    let text = String::from_utf8(good[..good.len() - 5].to_vec()).unwrap();
    let with = |t: &str| {
        let mut b = t.as_bytes().to_vec();
        b.extend_from_slice(&[0x30, 0x03, 0x02, 0x01, 0x01]);
        TokenRecord::from_bytes(&b)
    };
    let root = BASE64_STANDARD.encode([0x5a; 32]);
    let malformed = |t: &str| matches!(with(t), Err(TokenRecordError::Malformed(_)));
    assert!(with(&text).is_ok());
    // Not token records at all.
    assert_eq!(
        TokenRecord::from_bytes(b"rpl-tsa-token/v2\nx"),
        Err(TokenRecordError::NotATokenRecord)
    );
    assert_eq!(
        TokenRecord::from_bytes(TOKEN_RECORD_VERSION.as_bytes()),
        Err(TokenRecordError::NotATokenRecord)
    );
    assert!(!TokenRecord::is_token_record(b"rpl-tsa-token/v1"));
    assert!(!TokenRecord::is_token_record(b"an ordinary record"));
    // Header fields.
    for bad in [
        format!("rpl-tsa-token/v1\n\n42\n{root}\ntsa.example\n\n"), // empty origin
        format!("rpl-tsa-token/v1\no\x07\n42\n{root}\ntsa.example\n\n"), // control character
        format!("rpl-tsa-token/v1\no\n042\n{root}\ntsa.example\n\n"), // leading zero
        format!("rpl-tsa-token/v1\no\n+42\n{root}\ntsa.example\n\n"), // sign
        format!("rpl-tsa-token/v1\no\n18446744073709551616\n{root}\ntsa.example\n\n"), // > u64
        "rpl-tsa-token/v1\no\n42\nWlpa\ntsa.example\n\n".to_string(), // short root
        format!(
            "rpl-tsa-token/v1\no\n42\n{}\ntsa.example\n\n",
            root[..43].replace('=', "")
        ), // unpadded
        format!("rpl-tsa-token/v1\no\n42\n{root}\n\n\n"),           // empty authority
        format!("rpl-tsa-token/v1\no\n42\n{root}\ntsa.example\r\n\n"), // CR
        format!("rpl-tsa-token/v1\no\n42\n{root}\ntsa.example\nx\n"), // no empty line
        format!("rpl-tsa-token/v1\no\n42\n{root}\n"),               // truncated header
    ] {
        assert!(malformed(&bad), "{bad:?}");
    }
    // Non-canonical base64 (the last character's spare bits set).
    let mut nc = root.clone();
    nc.replace_range(42..43, "b");
    assert!(malformed(&format!(
        "rpl-tsa-token/v1\no\n42\n{nc}\ntsa.example\n\n"
    )));
    // An empty token.
    assert_eq!(
        TokenRecord::from_bytes(text.as_bytes()),
        Err(TokenRecordError::Malformed("empty token"))
    );
}

#[test]
fn token_record_size_limit() {
    let mut r = sample_record();
    let header = r.to_bytes().unwrap().len() - r.token.len();
    r.token = vec![0x30; MAX_ENTRY_LEN - header];
    let max = r.to_bytes().unwrap();
    assert_eq!(max.len(), MAX_ENTRY_LEN);
    assert_eq!(TokenRecord::from_bytes(&max).unwrap(), r);
    r.token.push(0);
    assert_eq!(
        r.to_bytes(),
        Err(TokenRecordError::TooLong(MAX_ENTRY_LEN + 1))
    );
    let mut over = max;
    over.push(0);
    assert_eq!(
        TokenRecord::from_bytes(&over),
        Err(TokenRecordError::TooLong(MAX_ENTRY_LEN + 1))
    );
    // Encoding refuses bad fields too.
    let mut bad = sample_record();
    bad.authority = "a\nb".into();
    assert!(bad.to_bytes().is_err());
    bad = sample_record();
    bad.token.clear();
    assert!(bad.to_bytes().is_err());
}

// =========================================================================
// Logged TSA attestations (D57)
// =========================================================================

#[test]
fn k_tsa_met_from_logged_tokens() {
    let mut l = TsaLog::new();
    l.records(3);
    let seal = l.seal();
    let cp = seal.checkpoint().clone();
    l.records(1);
    l.log_token(&cp, "c", "tsa-c", T0 + 30);
    l.log_token(&cp, "a", "tsa-a", T0 + 10);
    l.records(1);
    l.log_token(&cp, "b", "tsa-b", T0 + 20);
    let next = l.log.size();
    let att = l.attest(&seal, next).unwrap();
    let names: Vec<&str> = att
        .attestations()
        .iter()
        .map(|a| a.attestation.authority_name.as_str())
        .collect();
    assert_eq!(names, ["tsa-c", "tsa-a", "tsa-b"], "log order");
    assert_eq!(att.attestations()[0].index, cp.size + 1);
    assert_eq!(att.failures(), &[]);
    assert_eq!(att.checkpoint(), &cp);
    assert_eq!(att.binding(), l.policy.binding());
    assert_eq!(att.genesis_pin(), &l.genesis.pin());
    assert_eq!(att.note(), seal.note());
    assert_eq!(att.log_algorithms(), seal.log_algorithms());
    assert_eq!(att.next_size(), next);
    assert_eq!(
        att.attestation_times_ms(),
        [(T0 + 10) * 1000, (T0 + 20) * 1000, (T0 + 30) * 1000]
    );
    assert_eq!(checkpoint_time(&att), Some((T0 + 20) * 1000));
    assert_eq!(latest_time(&att), Some((T0 + 30) * 1000));
    assert_eq!(committed_before(&att, (T0 + 31) * 1000, 0), Some(true));
    assert_eq!(
        committed_before(&att, (T0 + 30) * 1000 + 999, 0),
        Some(false)
    );
}

#[test]
fn k_tsa_not_met() {
    let mut l = TsaLog::new();
    l.records(2);
    let seal = l.seal();
    let cp = seal.checkpoint().clone();
    l.log_token(&cp, "a", "tsa-a", T0);
    l.log_token(&cp, "b", "tsa-b", T0);
    let next = l.log.size();
    assert!(matches!(
        l.attest(&seal, next),
        Err(TsaAttestError::InsufficientAttestations {
            have: 2,
            need: 3,
            ..
        })
    ));
}

#[test]
fn first_token_per_authority_in_log_order_counts() {
    let mut l = TsaLog::new();
    l.records(2);
    let seal = l.seal();
    let cp = seal.checkpoint().clone();
    l.log_token(&cp, "a", "tsa-a", T0 + 100);
    l.log_token(&cp, "a", "tsa-a", T0 + 1); // a later, earlier-dated token from the same authority
    l.log_token(&cp, "b", "tsa-b", T0 + 100);
    l.log_token(&cp, "c", "tsa-c", T0 + 100);
    let att = l.attest(&seal, l.log.size()).unwrap();
    assert_eq!(att.attestations().len(), 3);
    assert_eq!(
        att.attestations()[0].attestation.gen_time_ms,
        (T0 + 100) * 1000
    );
    assert!(
        att.failures().is_empty(),
        "a duplicate is dropped, not a failure"
    );
    assert_eq!(checkpoint_time(&att), Some((T0 + 100) * 1000));
}

#[test]
fn tokens_for_another_checkpoint_are_skipped_or_fail() {
    let mut l = TsaLog::new();
    l.records(2);
    let seal = l.seal();
    let cp = seal.checkpoint().clone();
    let other = l.log.checkpoint_at(cp.size - 1);
    // A record naming another checkpoint: skipped silently.
    l.log_token(&other, "a", "tsa-a", T0);
    // A record naming this seal, whose token is over another size: the token fails.
    let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size + 1, &cp.root.0);
    let bad = TokenRecord::new(&cp, "tsa-b", tsa::token("b", &imprint, T0));
    let bad_at = l.log.append(&bad.to_bytes().unwrap());
    // A malformed record, and one naming the wrong authority.
    let mut broken = TokenRecord::new(&cp, "tsa-c", vec![1]).to_bytes().unwrap();
    broken.truncate(broken.len() - 2);
    let broken_at = l.log.append(&broken);
    let mismatch_at = l.log_token(&cp, "c", "tsa-a", T0);
    // Three valid ones.
    l.log_token(&cp, "a", "tsa-a", T0);
    l.log_token(&cp, "b", "tsa-b", T0);
    l.log_token(&cp, "c", "tsa-c", T0);
    let att = l.attest(&seal, l.log.size()).unwrap();
    assert_eq!(att.attestations().len(), 3);
    let failures = att.failures();
    assert_eq!(failures.len(), 3, "{failures:?}");
    assert_eq!(
        failures[0],
        (bad_at, TokenFailure::Token(TsaError::ImprintMismatch))
    );
    assert!(matches!(failures[1], (i, TokenFailure::Record(_)) if i == broken_at));
    assert_eq!(
        failures[2],
        (
            mismatch_at,
            TokenFailure::AuthorityMismatch {
                record: "tsa-a".into(),
                verified: "tsa-c".into()
            }
        )
    );
}

#[test]
fn tokens_outside_the_window_never_count() {
    let mut l = TsaLog::new();
    l.records(2);
    let seal = l.seal();
    let cp = seal.checkpoint().clone();
    l.log_token(&cp, "a", "tsa-a", T0);
    l.log_token(&cp, "b", "tsa-b", T0);
    let next = l.log.size(); // the next seal
    l.log_token(&cp, "c", "tsa-c", T0); // logged after the next seal: outside the window
    assert!(matches!(
        l.attest(&seal, next),
        Err(TsaAttestError::InsufficientAttestations { have: 2, .. })
    ));
    // Passing entries past the window, or before it, is refused.
    let past = l.window(cp.size, l.log.size());
    assert!(matches!(
        l.policy.attest_tsa(&seal, next, past),
        Err(TsaAttestError::UnexpectedIndex { got, .. }) if got == next
    ));
    let before = l.window(cp.size - 1, next);
    assert!(matches!(
        l.policy.attest_tsa(&seal, next, before),
        Err(TsaAttestError::UnexpectedIndex { expected, .. }) if expected == cp.size
    ));
}

/// Tokens that aren't in the log can't be supplied at all: the only input is the log's window, in
/// full and in order. A valid out-of-band token changes nothing.
#[test]
fn out_of_band_tokens_never_count() {
    let mut l = TsaLog::new();
    l.records(2);
    let seal = l.seal();
    let cp = seal.checkpoint().clone();
    l.log_token(&cp, "a", "tsa-a", T0);
    l.log_token(&cp, "b", "tsa-b", T0);
    let next = l.log.size();
    let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
    let oob = TokenRecord::new(&cp, "tsa-c", tsa::token("c", &imprint, T0))
        .to_bytes()
        .unwrap();
    // Appending it to the proven window shifts the indices: refused.
    let mut window = l.window(cp.size, next);
    window.push((next, oob.clone()));
    assert!(matches!(
        l.policy.attest_tsa(&seal, next, window),
        Err(TsaAttestError::UnexpectedIndex { .. })
    ));
    // Substituting it for a window entry: tiles of a log with that entry replaced don't prove
    // against the accepted checkpoint, so window_entries refuses them.
    let mut forged = MemLog::new(ORIGIN);
    for (i, e) in l.window(0, next) {
        forged.append(if i == cp.size { &oob } else { &e });
    }
    let forged_tiles = {
        let mut set = TileSet::default();
        for (path, bytes) in forged.tiles_for(next) {
            set.insert(path, bytes);
        }
        set
    };
    assert!(window_entries(&forged_tiles, &l.log.checkpoint_at(next), cp.size, next).is_err());
    // A gap (a dropped entry) or a short window is refused too.
    let mut gap = l.window(cp.size, next);
    gap.remove(0);
    assert!(matches!(
        l.policy.attest_tsa(&seal, next, gap),
        Err(TsaAttestError::UnexpectedIndex { .. })
    ));
    let mut short = l.window(cp.size, next);
    short.pop();
    assert!(matches!(
        l.policy.attest_tsa(&seal, next, short),
        Err(TsaAttestError::MissingEntries { .. })
    ));
    assert!(matches!(
        l.policy
            .attest_tsa(&seal, cp.size, Vec::<(u64, Vec<u8>)>::new()),
        Err(TsaAttestError::EmptyWindow { .. })
    ));
}

#[test]
fn an_authority_with_two_pins() {
    let mut l = TsaLog::new();
    l.records(2);
    let seal = l.seal();
    let cp = seal.checkpoint().clone();
    // tsa-d signs with its second certificate, then with its first: it counts once.
    l.log_token(&cp, "d2", "tsa-d", T0 + 5);
    l.log_token(&cp, "d", "tsa-d", T0 + 6);
    l.log_token(&cp, "a", "tsa-a", T0);
    l.log_token(&cp, "b", "tsa-b", T0);
    let att = l.attest(&seal, l.log.size()).unwrap();
    assert_eq!(att.attestations().len(), 3);
    let d = &att.attestations()[0].attestation;
    assert_eq!(d.authority_name, "tsa-d");
    assert_eq!(d.cert_sha256, tsa::pin("d2"));
    assert_eq!(d.gen_time_ms, (T0 + 5) * 1000);
    // With only the first pin listed, the d2 token fails and the d token counts.
    let mut auths = tsa::authorities();
    auths[3].pins.truncate(1);
    let mut l1 = TsaLog::with(auths, 3);
    l1.records(2);
    let seal1 = l1.seal();
    let cp1 = seal1.checkpoint().clone();
    l1.log_token(&cp1, "d2", "tsa-d", T0 + 5);
    l1.log_token(&cp1, "d", "tsa-d", T0 + 6);
    l1.log_token(&cp1, "a", "tsa-a", T0);
    l1.log_token(&cp1, "b", "tsa-b", T0);
    let att1 = l1.attest(&seal1, l1.log.size()).unwrap();
    assert_eq!(
        att1.attestations()[0].attestation.gen_time_ms,
        (T0 + 6) * 1000
    );
    assert!(matches!(
        att1.failures()[0].1,
        TokenFailure::Token(TsaError::UnpinnedCertificate { .. })
    ));
}

#[test]
fn wrong_phase_and_wrong_binding() {
    // A witnessed policy can't attest with tokens.
    let keys = TestKeys::new("w.example/log", 3, 40);
    let log = common::log_of("w.example/log", &[1, 2, 3]);
    let cp = keys.cosigned(&log.checkpoint(), &[0, 1], 1_000);
    assert_eq!(
        keys.policy(2)
            .attest_tsa(&cp, 4, Vec::<(u64, Vec<u8>)>::new()),
        Err(TsaAttestError::WrongPhase)
    );
    // A seal opened under another TSA-phase policy (another genesis).
    let l = TsaLog::new();
    let mut other = TsaLog::with(tsa::authorities(), 4);
    other.records(1);
    let foreign = other.seal();
    assert_eq!(
        l.policy
            .attest_tsa(&foreign, 10, Vec::<(u64, Vec<u8>)>::new()),
        Err(TsaAttestError::BindingMismatch)
    );
}

#[test]
fn window_entries_reads_proven_tiles() {
    let mut l = TsaLog::new();
    l.records(3);
    let from = l.log.size();
    l.records(4);
    let to = l.log.size();
    let w = l.window(from, to);
    assert_eq!(w.len(), 4);
    assert_eq!(w[0].0, from);
    for (i, e) in &w {
        assert_eq!(record_hash(e), l.log.leaf_hash(*i));
    }
    // Missing tiles are reported, so the caller can fetch them.
    assert!(window_entries(&TileSet::default(), &l.log.checkpoint(), from, to).is_err());
}

// =========================================================================
// The median T_ckpt (O23)
// =========================================================================

#[test]
fn lower_median_for_m_1_to_7() {
    assert_eq!(lower_median(&[]), None);
    let cases: [(&[u64], u64); 7] = [
        (&[5], 5),
        (&[9, 1], 1), // even m: the lower middle
        (&[3, 1, 2], 2),
        (&[4, 1, 3, 2], 2), // t_1 of 1 2 3 4
        (&[5, 4, 3, 2, 1], 3),
        (&[6, 1, 5, 2, 4, 3], 3),
        (&[7, 1, 6, 2, 5, 3, 4], 4),
    ];
    for (times, want) in cases {
        assert_eq!(lower_median(times), Some(want), "{times:?}");
    }
}

/// O23, checked exhaustively for small `m`: with `f` faulty values among `m` and `2f < k ≤ m`,
/// the lower middle lies within `[min honest, max honest]`. (The Lean proof of O23 follows.)
#[test]
fn lower_median_lies_between_honest_times() {
    // Honest values from {1..=4}; faulty values anywhere in {0..=5}, below and above them.
    fn all(len: usize, lo: u64, hi: u64) -> Vec<Vec<u64>> {
        let mut out = vec![vec![]];
        for _ in 0..len {
            out = out
                .into_iter()
                .flat_map(|v| {
                    (lo..=hi).map(move |x| {
                        let mut w = v.clone();
                        w.push(x);
                        w
                    })
                })
                .collect();
        }
        out
    }
    let mut checked = 0u64;
    for m in 1..=7usize {
        for k in 1..=m {
            for f in (0..=m).filter(|f| 2 * f < k) {
                let honest_sets = all(m - f, 1, 4);
                let faulty_sets = all(f, 0, 5);
                for honest in &honest_sets {
                    let (lo, hi) = (*honest.iter().min().unwrap(), *honest.iter().max().unwrap());
                    for faulty in &faulty_sets {
                        let mut times = honest.clone();
                        times.extend_from_slice(faulty);
                        let med = lower_median(&times).unwrap();
                        assert!((lo..=hi).contains(&med), "m={m} f={f} {times:?}");
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 100_000);
}

// =========================================================================
// receipt_status on the median (D54), and the replacement case
// =========================================================================

/// A witnessed seal of `log`'s head cosigned by witnesses 0..3 at the given times (ms, whole
/// seconds), opened under `k = 2` of `n = 3`.
fn witnessed(keys: &TestKeys, cp: &Checkpoint, times: [u64; 3]) -> CosignedCheckpoint {
    let text = CheckpointText::new(&cp.origin, cp.size, cp.root, &[]).unwrap();
    let mut sigs = vec![keys.log_sig(2, &text)];
    for (i, t) in times.into_iter().enumerate() {
        sigs.push(keys.witnesses[i].sign(t, &text).unwrap());
    }
    let note = Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes();
    keys.policy(2).open(&note).unwrap()
}

#[test]
fn receipt_status_on_the_witnessed_median() {
    let origin = "median.example/log";
    let keys = TestKeys::new(origin, 3, 60);
    let mut log = common::log_of(origin, &[1, 2]);
    let policy = keys.policy(2);
    // A receipt for entry 2 (not in the seal yet) with merge_deadline 60 s.
    log.append(b"receipted");
    let leaf = log.leaf_hash(2);
    let tree = BatchTree::new(&[leaf]).unwrap();
    let note = tree
        .batch(origin, 2, 1_000, 60_000)
        .sign(&keys.bound(2).signer)
        .unwrap();
    let receipt = Receipt::open(&note, 2, leaf, &[], &policy).unwrap();
    let seal_cp = log.checkpoint_at(2); // excludes entry 2
    let status = |times: [u64; 3]| {
        let cp = witnessed(&keys, &seal_cp, times);
        receipt_status(&receipt, &cp, None, 0, 0)
    };
    // T_ckpt − 1 s > deadline + skew: exactly deadline + skew + 1 s is not yet overdue.
    assert_eq!(status([61_000, 61_000, 61_000]), ReceiptStatus::Pending);
    assert_eq!(status([62_000, 62_000, 62_000]), ReceiptStatus::Overdue);
    // One backdating witness can't suppress it (the earliest time would have).
    assert_eq!(status([1_000, 62_000, 63_000]), ReceiptStatus::Overdue);
    // One far-future witness can't trigger it.
    assert_eq!(status([60_000, 61_000, 999_000]), ReceiptStatus::Pending);
    // With skew, the boundary moves by the skew.
    let cp = witnessed(&keys, &seal_cp, [62_000; 3]);
    assert_eq!(
        receipt_status(&receipt, &cp, None, 0, 1_000),
        ReceiptStatus::Pending
    );
    assert_eq!(
        receipt_status(&receipt, &cp, None, 0, 999),
        ReceiptStatus::Overdue
    );
    assert_eq!(checkpoint_time(&cp), Some(62_000));

    // The replacement case: a seal that has another entry at the receipt's index is overdue
    // immediately, before the deadline.
    let mut other = common::log_of(origin, &[1, 2]);
    other.append(b"something else");
    let replaced = witnessed(&keys, &other.checkpoint(), [2_000; 3]);
    let their_leaf = other.leaf_hash(2);
    let their_proof = other.inclusion_proof(2, 3).unwrap();
    assert_eq!(
        receipt_status(&receipt, &replaced, None, 0, 0),
        ReceiptStatus::Pending
    );
    assert_eq!(
        receipt_status_with_leaf(
            &receipt,
            &replaced,
            None,
            Some((&their_leaf, &their_proof)),
            0,
            0
        ),
        ReceiptStatus::Overdue
    );
    // A leaf claim that doesn't verify is ignored; the receipt's own leaf is not a replacement.
    assert_eq!(
        receipt_status_with_leaf(
            &receipt,
            &replaced,
            None,
            Some((&Hash([9; 32]), &their_proof)),
            0,
            0
        ),
        ReceiptStatus::Pending
    );
    let included = witnessed(&keys, &log.checkpoint(), [2_000; 3]);
    let proof = log.inclusion_proof(2, 3).unwrap();
    assert_eq!(
        receipt_status_with_leaf(
            &receipt,
            &included,
            Some(&proof),
            Some((&leaf, &proof)),
            0,
            0
        ),
        ReceiptStatus::Included
    );
    assert_eq!(
        receipt_status_with_leaf(&receipt, &included, None, Some((&leaf, &proof)), 0, 0),
        ReceiptStatus::Pending
    );
}

#[test]
fn receipt_status_on_a_tsa_attested_seal() {
    let mut l = TsaLog::new();
    l.records(2);
    let seal = l.seal();
    let cp = seal.checkpoint().clone();
    // A receipt for the next entry, deadline T0 + 60 s.
    l.log.append(b"receipted");
    let leaf = l.log.leaf_hash(cp.size);
    let tree = BatchTree::new(&[leaf]).unwrap();
    let deadline = (T0 + 60) * 1000;
    let note = tree
        .batch(ORIGIN, cp.size, T0 * 1000, deadline)
        .sign(&l.signer)
        .unwrap();
    let receipt = Receipt::open(&note, cp.size, leaf, &[], &l.policy).unwrap();
    // Medians: one far-future authority and two at deadline + 1 s: Pending.
    l.log_token(&cp, "a", "tsa-a", T0 + 61);
    l.log_token(&cp, "b", "tsa-b", T0 + 61);
    l.log_token(&cp, "c", "tsa-c", T0 + 100_000);
    let att = l.attest(&seal, l.log.size()).unwrap();
    assert_eq!(checkpoint_time(&att), Some((T0 + 61) * 1000));
    assert_eq!(
        receipt_status(&receipt, &att, None, 0, 0),
        ReceiptStatus::Pending
    );

    let mut l2 = TsaLog::new();
    l2.records(2);
    let seal2 = l2.seal();
    let cp2 = seal2.checkpoint().clone();
    assert_eq!(cp2, cp);
    l2.log.append(b"receipted");
    l2.log_token(&cp2, "a", "tsa-a", T0); // one backdated authority
    l2.log_token(&cp2, "b", "tsa-b", T0 + 62);
    l2.log_token(&cp2, "c", "tsa-c", T0 + 63);
    let att2 = l2.attest(&seal2, l2.log.size()).unwrap();
    assert_eq!(
        receipt_status(&receipt, &att2, None, 0, 0),
        ReceiptStatus::Overdue
    );
}

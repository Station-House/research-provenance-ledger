//! Tests for v0.6.0 (an additive API, two behaviour changes): genesis format 3, whose timestamp
//! authorities are pinned by issuing CA (`rpl_tsa::PinKind::IssuingCa`), beside format 2
//! (signing certificates), which still decodes with its own meaning; the policy's pin kind, in its
//! digest; seal records verified under the genesis's kind; and the seal-record budget with the
//! six real authorities' tokens.
//!
//! The timestamp tokens are TEST-ONLY tokens signed with the fixture authorities in
//! `tests/fixtures/tsa` (`common::tsa`).

mod common;

use std::{fmt::Write as _, path::PathBuf};

use rand::rngs::StdRng;
use rpl_tlog::{
    BootstrapPhase, Checkpoint, Genesis, GenesisError, GenesisParams, GenesisWitness, Hash,
    LogSigner, SealError, SealRecord, SealRequest, SealScanner, TimestampAuthority, TsaPinKind,
    WitnessAlg, WitnessPolicy, checkpoint_time,
    genesis::{GENESIS_FORMAT, GENESIS_FORMAT_CA_PINS},
    memlog::MemLog,
    rpl_sig::{Algorithm, SigningKey},
    rpl_tsa::{self, TsaError},
    seal::MAX_SEAL_RECORD_LEN,
    tiles::TileSet,
};

use common::{CODE1, CODE3, composite_key, mldsa44_key, mldsa44_public, rng, tsa};

const ORIGIN: &str = "ca-pins.example/log";
/// A `genTime` base inside the fixture certificates' validity (2026 to 2036): 2027-01-15.
const T0: u64 = 1_800_000_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn params(key: &SigningKey, authorities: Vec<TimestampAuthority>) -> GenesisParams {
    GenesisParams {
        origin: ORIGIN.into(),
        log_keys: vec![key.public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: authorities,
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    }
}

// =========================================================================
// Genesis format 3, and format 2 beside it
// =========================================================================

#[test]
fn new_genesis_bytes_are_format_3_and_format_2_still_decodes() {
    let key = composite_key(CODE3, 1);
    let g3 = Genesis::new(params(&key, tsa::authorities())).unwrap();
    assert_eq!(g3.format(), GENESIS_FORMAT_CA_PINS);
    assert_eq!(g3.as_bytes()[0], 3);
    assert_eq!(g3.tsa_pin_kind(), TsaPinKind::IssuingCa);
    assert_eq!(Genesis::from_bytes(g3.as_bytes()).unwrap(), g3);

    // Format 2: the same layout, byte 0 = 2, signing-certificate pins.
    let mut bytes = g3.to_bytes();
    bytes[0] = GENESIS_FORMAT;
    let g2 = Genesis::from_bytes(&bytes).unwrap();
    assert_eq!(GENESIS_FORMAT, 2);
    assert_eq!(g2.format(), 2);
    assert_eq!(g2.tsa_pin_kind(), TsaPinKind::SigningCertificate);
    assert_eq!(g2.params(), g3.params());
    assert_eq!(g2.to_bytes(), bytes, "format 2 re-encodes as format 2");
    // Another entry 0, so another pin: one genesis never verifies the other's signatures.
    assert_ne!(g2.pin(), g3.pin());
    assert_ne!(g2, g3);
    // Neither 1 (retired) nor 4.
    for format in [1u8, 4] {
        bytes[0] = format;
        assert_eq!(
            Genesis::from_bytes(&bytes),
            Err(GenesisError::UnsupportedFormat(format))
        );
    }
}

#[test]
fn format_3_pins_are_distinct_within_and_across_authorities() {
    let key = composite_key(CODE3, 2);
    let mut within = tsa::authorities();
    within[3].pins = vec![tsa::pin("d"), tsa::pin("d")];
    let mut across = tsa::authorities();
    across[1].pins = vec![tsa::pin("a")];
    let mut five = tsa::authorities();
    five[0].pins = vec![[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
    for (what, authorities) in [("within", within), ("across", across), ("five", five)] {
        assert!(
            matches!(
                Genesis::new(params(&key, authorities)),
                Err(GenesisError::InvalidPolicy(_))
            ),
            "{what}"
        );
    }
}

/// The format-2 vector's parameters (`genesis-v2.txt`, `tests/v0_3_0.rs`) in format 3.
fn vector_params() -> GenesisParams {
    let n = CODE1.slh_dsa_n();
    let seq = |start: u8, len: usize| -> Vec<u8> {
        (0..len).map(|i| start + u8::try_from(i).unwrap()).collect()
    };
    let xi: [u8; 32] = seq(0x00, 32).try_into().unwrap();
    let vector_key =
        SigningKey::from_seeds(CODE1, &xi, &seq(0x20, n), &seq(0x30, n), &seq(0x40, n)).unwrap();
    GenesisParams {
        origin: "example.org/rpl-vector-log".into(),
        log_keys: vec![
            vector_key.public_key().clone(),
            composite_key(CODE3, 9).public_key().clone(),
        ],
        witnesses: (0..3u8)
            .map(|i| GenesisWitness {
                name: format!("w{i}.example"),
                alg: WitnessAlg::SubtreeV1MlDsa44,
                key: mldsa44_public(&mldsa44_key(0x60 + i)),
            })
            .collect(),
        k: 2,
        timestamp_authorities: (0..3u8)
            .map(|i| TimestampAuthority {
                name: format!("tsa-{i}.example"),
                pins: if i == 0 {
                    vec![[0x70; 32], [0x73; 32]]
                } else {
                    vec![[0x70 + i; 32]]
                },
            })
            .collect(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::Witnessed,
    }
}

#[test]
fn genesis_format_3_test_vector() {
    let g = Genesis::new(vector_params()).unwrap();
    let bytes = g.to_bytes();
    let v2 = std::fs::read_to_string(vectors_path("genesis-v2.txt")).unwrap();
    let v2_hex = v2
        .lines()
        .find_map(|l| l.strip_prefix("genesis: "))
        .unwrap();
    // Format 3's bytes are format 2's with byte 0 set to 3.
    assert_eq!(&v2_hex[..2], "02");
    assert_eq!(format!("03{}", &v2_hex[2..]), hex(&bytes));
    let file = format!(
        "# rpl-tlog genesis format 3 test vector. See crates/rpl-tlog/src/genesis.rs.\n\
         # The parameters of genesis-v2.txt (log keys: the composite-v1 vector key (code 1) and a\n\
         # code-3 key; witnesses w0..w2 are ML-DSA-44 keys from seeds 0x60..0x62 (32 equal bytes\n\
         # each); k = 2; three timestamp authorities: tsa-0 with pins 32 x 0x70 and 32 x 0x73,\n\
         # tsa-1 with 32 x 0x71, tsa-2 with 32 x 0x72; k_tsa = 3; witnessed phase), the pins read\n\
         # as issuing-CA certificate hashes. Only the format byte differs.\n\
         genesis: {}\n\
         genesis_pin: {}\n",
        hex(&bytes),
        hex(&g.pin().0)
    );
    check_vector_file("genesis-v3.txt", &file);
}

fn vectors_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

/// Compares `got` with the vector file `name`, or rewrites it when `RPL_REGEN_VECTORS=1`.
fn check_vector_file(name: &str, got: &str) {
    let path = vectors_path(name);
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
// The policy's pin kind
// =========================================================================

#[test]
fn the_policy_takes_the_genesis_pin_kind_and_its_digest_binds_it() {
    let key = composite_key(CODE3, 3);
    let g3 = Genesis::new(params(&key, tsa::authorities())).unwrap();
    let p3 = WitnessPolicy::from_genesis(&g3).unwrap();
    assert_eq!(p3.tsa_pin_kind(), TsaPinKind::IssuingCa);
    let g2 = tsa::legacy_genesis(params(&key, tsa::legacy_authorities()));
    let p2 = WitnessPolicy::from_genesis(&g2).unwrap();
    assert_eq!(p2.tsa_pin_kind(), TsaPinKind::SigningCertificate);

    // from_parts starts with signing-certificate pins, as before; with_tsa_pin_kind sets them.
    let parts = |kind: Option<TsaPinKind>| {
        let p = WitnessPolicy::from_parts(
            p3.binding().clone(),
            g3.log_keys(),
            &[],
            0,
            g3.timestamp_authorities(),
            3,
            BootstrapPhase::TimestampAuthority,
        )
        .unwrap();
        match kind {
            Some(k) => p.with_tsa_pin_kind(k),
            None => p,
        }
    };
    assert_eq!(parts(None).tsa_pin_kind(), TsaPinKind::SigningCertificate);
    assert_eq!(
        parts(Some(TsaPinKind::IssuingCa)).policy_digest(),
        p3.policy_digest()
    );
    // The same pins under the other kind: another digest, so a saved scan never resumes.
    assert_ne!(parts(None).policy_digest(), p3.policy_digest());
    assert_ne!(
        parts(Some(TsaPinKind::SigningCertificate)).policy_digest(),
        p3.policy_digest()
    );
    // The engine's policy (no authorities, unattested) builds as before.
    let engine = WitnessPolicy::from_parts(
        p3.binding().clone(),
        g3.log_keys(),
        &[],
        0,
        &[],
        0,
        BootstrapPhase::Unattested,
    )
    .unwrap();
    assert_eq!(engine.tsa_pin_kind(), TsaPinKind::SigningCertificate);
}

// =========================================================================
// Seal records under each format
// =========================================================================

/// A log in the timestamp-authority phase under `genesis` (code-3 key), with three entries.
struct World {
    policy: WitnessPolicy,
    signer: LogSigner<StdRng>,
    log: MemLog,
}

impl World {
    fn new(key: SigningKey, genesis: &Genesis) -> Self {
        let policy = WitnessPolicy::from_genesis(genesis).unwrap();
        let signer = LogSigner::new(genesis, key, rng(5)).unwrap();
        let mut log = MemLog::new(ORIGIN);
        log.append(genesis.as_bytes());
        log.append(b"entry 1");
        log.append(b"entry 2");
        Self {
            policy,
            signer,
            log,
        }
    }

    fn format_3() -> Self {
        let key = composite_key(CODE3, 4);
        let genesis = Genesis::new(params(&key, tsa::authorities())).unwrap();
        Self::new(key, &genesis)
    }

    fn format_2() -> Self {
        let key = composite_key(CODE3, 4);
        let genesis = tsa::legacy_genesis(params(&key, tsa::legacy_authorities()));
        Self::new(key, &genesis)
    }

    /// A seal request over the first three entries with tokens by `make`.
    fn request(&self, make: fn(&str, &[u8; 32], u64) -> Vec<u8>, certs: &[&str]) -> SealRequest {
        let checkpoint = self.log.checkpoint_at(3);
        let imprint =
            rpl_tsa::checkpoint_imprint(&checkpoint.origin, checkpoint.size, &checkpoint.root.0);
        SealRequest {
            tokens: certs
                .iter()
                .zip(1u64..)
                .map(|(c, dt)| make(c, &imprint, T0 + dt))
                .collect(),
            checkpoint,
        }
    }

    /// Appends the signed record of `request`, mirrors the log, and scans it from leaf 0.
    fn scan(&mut self, request: &SealRequest) -> SealScanner<'_> {
        let record = request.sign(&self.signer).unwrap();
        self.log.append(record.as_bytes());
        let head = self.log.checkpoint();
        let mirrored = self
            .policy
            .open(&self.signer.sign_checkpoint(&head).unwrap())
            .unwrap();
        let mut tiles = TileSet::default();
        for (p, b) in self.log.tiles_for(head.size) {
            tiles.insert(p, b);
        }
        SealScanner::scan_tiles(&self.policy, &mirrored, &tiles).unwrap()
    }

    fn head(&self) -> (Checkpoint, Vec<Hash>) {
        (self.log.checkpoint_at(3), Vec::new())
    }
}

#[test]
fn format_3_counts_tokens_under_their_issuing_cas() {
    let mut w = World::format_3();
    let req = w.request(tsa::token, &["a", "b", "d2"]);
    let (head, proof) = w.head();
    let atts = req.check_for_append(&w.policy, &head, &proof).unwrap();
    let names: Vec<&str> = atts.iter().map(|a| a.authority_name.as_str()).collect();
    assert_eq!(names, ["tsa-a", "tsa-b", "tsa-d"]);
    // The attestation names the signing certificate, not the pinned CA.
    assert_ne!(atts[0].cert_sha256, tsa::pin("a"));
    let scan = w.scan(&req);
    assert_eq!(scan.counted().len(), 1);
    assert_eq!(checkpoint_time(&scan.counted()[0]), Some((T0 + 2) * 1000));
    assert_eq!(scan.alarms(), []);

    // Tokens without their CA (as before format 3) count for nothing under format 3.
    let legacy = w.request(tsa::legacy_token, &["a", "b", "c"]);
    assert!(matches!(
        legacy.check_for_append(&w.policy, &head, &proof),
        Err(SealError::InvalidToken {
            index: 0,
            error: TsaError::NoPinnedIssuer
        })
    ));
}

#[test]
fn format_2_still_counts_tokens_under_their_signing_certificates() {
    let mut w = World::format_2();
    let req = w.request(tsa::legacy_token, &["a", "b", "d2"]);
    let (head, proof) = w.head();
    let atts = req.check_for_append(&w.policy, &head, &proof).unwrap();
    assert_eq!(atts[2].authority_name, "tsa-d");
    assert_eq!(atts[2].cert_sha256, tsa::legacy_pin("d2"));
    let scan = w.scan(&req);
    assert_eq!(scan.counted().len(), 1);
    assert_eq!(scan.alarms(), []);

    // Tokens by the format-3 signing certificates aren't pinned here.
    let new = w.request(tsa::token, &["a", "b", "c"]);
    assert!(matches!(
        new.check_for_append(&w.policy, &head, &proof),
        Err(SealError::InvalidToken {
            index: 0,
            error: TsaError::UnpinnedCertificate { .. }
        })
    ));
}

#[test]
fn a_record_whose_tokens_fail_under_the_genesis_kind_is_ignored_without_an_alarm() {
    // A structurally sound record with tokens of the other kind: no authority counts, so the
    // record doesn't count, and nothing alarms (D59).
    let mut w = World::format_3();
    let req = w.request(tsa::legacy_token, &["a", "b", "c"]);
    let record: SealRecord = req.sign(&w.signer).unwrap();
    assert_eq!(SealRecord::from_bytes(record.as_bytes()).unwrap(), record);
    let scan = w.scan(&req);
    assert_eq!(scan.counted().len(), 0);
    assert_eq!(scan.alarms(), []);
}

// =========================================================================
// The seal-record budget with real tokens (SPEC §7.2, D59)
// =========================================================================

/// The six D61 authorities' real tokens (`crates/rpl-tsa/tests/fixtures/public`): each carries
/// its signing certificate, its issuing CA (which format 3 needs) and, for most, more of the
/// chain. Each is the largest token its authority returned on 2026-12-10 (the public fixture,
/// and six more each sampled later that day; `crates/rpl-tsa/tests/fixtures/README.md`).
fn real_tokens() -> Vec<(&'static str, Vec<u8>)> {
    let responses: [(&str, &[u8]); 6] = [
        (
            "digicert",
            include_bytes!("../../rpl-tsa/tests/fixtures/public/digicert.tsr"),
        ),
        (
            "sectigo",
            include_bytes!("../../rpl-tsa/tests/fixtures/public/sectigo.tsr"),
        ),
        (
            "globalsign",
            include_bytes!("../../rpl-tsa/tests/fixtures/public/globalsign.tsr"),
        ),
        (
            "microsoft",
            include_bytes!("../../rpl-tsa/tests/fixtures/public/microsoft.tsr"),
        ),
        (
            "certum",
            include_bytes!("../../rpl-tsa/tests/fixtures/public/certum.tsr"),
        ),
        (
            "identrust",
            include_bytes!("../../rpl-tsa/tests/fixtures/public/identrust.tsr"),
        ),
    ];
    responses
        .into_iter()
        .map(|(n, r)| (n, rpl_tsa::token_from_response(r).unwrap()))
        .collect()
}

#[test]
fn six_real_authorities_tokens_fit_one_record_with_their_cas() {
    let tokens = real_tokens();
    let lens: Vec<usize> = tokens.iter().map(|(_, t)| t.len()).collect();
    assert_eq!(lens, [5_987, 6_616, 7_641, 6_144, 6_145, 4_508]);
    let total: usize = lens.iter().sum();
    assert_eq!(total, 37_041);
    // The longest origin and size, and the code-1 log key (the Worker's).
    let origin = format!("{}/log", "a".repeat(124));
    let request = SealRequest {
        checkpoint: Checkpoint {
            origin,
            size: u64::MAX,
            root: Hash([7; 32]),
        },
        tokens: tokens.into_iter().map(|(_, t)| t).collect(),
    };
    let len = request.record_len(Algorithm::MlDsa87SlhDsaSha2_128s);
    println!(
        "six real authorities with their issuing CAs: {total} token bytes, record {len} bytes, \
         {} bytes to spare",
        MAX_SEAL_RECORD_LEN - len
    );
    assert_eq!(len, 54_359);
    assert!(len <= MAX_SEAL_RECORD_LEN);
}

//! Tests for v0.3.0: the genesis entry, composite log signatures bound to it, `subtree/v1`
//! witnesses with Ed25519 ignored, and per-batch receipts (D51).

mod common;

use std::{fmt::Write as _, path::PathBuf};

use base64::{Engine, prelude::BASE64_STANDARD};
use ed25519_dalek::SigningKey as Ed25519Key;
use rpl_tlog::{
    BatchTree, BootstrapPhase, Checkpoint, CompositeNoteVerifier, Genesis, GenesisError,
    GenesisParams, GenesisWitness, Hash, KeyName, LogBinding, LogSigner, Receipt, ReceiptBatch,
    ReceiptError, ReceiptStatus, SignatureKind, TimestampAuthority, WitnessAlg, WitnessError,
    WitnessPolicy,
    composite::{
        self, CompositeError, RPL_CONTEXT_PREFIX, encode_vkey, note_identifier, note_key_id,
        parse_vkey, rpl_key_id, signed_message,
    },
    memlog::MemLog,
    receipt_status, record_hash,
    rpl_sig::{self, Algorithm, SigningKey},
    time::committed_before,
};
use sha2::{Digest, Sha256};
use signed_note::{Ed25519NoteSigner, Note, NoteSignature, NoteVerifier};
use tlog_checkpoint::{CheckpointSigner, Ed25519CheckpointSigner};
use tlog_cosignature::CosignatureV1CheckpointSigner;

use common::{
    CODE1, CODE3, ORIGIN, OTHER_ORIGIN, TestKeys, composite_key, log_of, mldsa44_key,
    mldsa44_public, rng, text_of,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn seq(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start + u8::try_from(i).unwrap()).collect()
}

/// The vector key: `ξ = 00..1f`, `SK.seed = 20..`, `SK.prf = 30..`, `PK.seed = 40..` (n = 16).
fn vector_key(alg: Algorithm) -> SigningKey {
    let n = alg.slh_dsa_n();
    let xi: [u8; 32] = seq(0x00, 32).try_into().unwrap();
    SigningKey::from_seeds(alg, &xi, &seq(0x20, n), &seq(0x30, n), &seq(0x40, n)).unwrap()
}

const ENGINE_CTX_PREFIX: &[u8] = b"stationhouse/engine-tlog/1/";
const ENGINE_KEY_ID_DOMAIN: &[u8] = b"stationhouse/key/1";

/// The binding a consensus engine running its own log on this crate uses.
fn engine_binding(origin: &str, pin: Hash) -> LogBinding {
    LogBinding::new(ENGINE_CTX_PREFIX, ENGINE_KEY_ID_DOMAIN, origin, pin).unwrap()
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

/// The fixed genesis of the vectors: the code-1 vector key and a code-3 key, three `subtree/v1`
/// witnesses (`k = 2`), three timestamp authorities (`k_tsa = 3`), witnessed phase. In format 2
/// (signing-certificate pins), as these vectors were made before format 3 (0.6.0);
/// `Genesis::new` encodes format 3, which differs only in the format byte.
fn vector_genesis() -> Genesis {
    let mut bytes = vector_params_genesis().to_bytes();
    bytes[0] = rpl_tlog::genesis::GENESIS_FORMAT;
    Genesis::from_bytes(&bytes).unwrap()
}

fn vector_params_genesis() -> Genesis {
    Genesis::new(GenesisParams {
        origin: "example.org/rpl-vector-log".into(),
        log_keys: vec![
            vector_key(CODE1).public_key().clone(),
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
                // tsa-0 has a second pin (D56).
                pins: if i == 0 {
                    vec![[0x70; 32], [0x73; 32]]
                } else {
                    vec![[0x70 + i; 32]]
                },
            })
            .collect(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::Witnessed,
    })
    .unwrap()
}

// =========================================================================
// Genesis
// =========================================================================

#[test]
fn genesis_round_trip_and_accessors() {
    let g = vector_genesis();
    let bytes = g.to_bytes();
    assert_eq!(bytes, g.as_bytes());
    let back = Genesis::from_bytes(&bytes).unwrap();
    assert_eq!(back, g);
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(back.origin(), "example.org/rpl-vector-log");
    assert_eq!(back.log_keys().len(), 2);
    assert_eq!(back.log_keys()[0].algorithm(), CODE1);
    assert_eq!(back.witnesses().len(), 3);
    assert_eq!(back.k(), 2);
    assert_eq!(back.timestamp_authorities().len(), 3);
    assert_eq!(back.k_tsa(), 3);
    assert_eq!(back.bootstrap(), BootstrapPhase::Witnessed);
    assert_eq!(back.params(), g.params());
    // The layout's head: format 2, origin length, origin, two log keys, the first of code 1.
    assert_eq!(bytes[0], 2);
    assert_eq!(usize::from(bytes[1]), "example.org/rpl-vector-log".len());
    assert_eq!(&bytes[2..28], b"example.org/rpl-vector-log");
    assert_eq!(&bytes[28..30], &[0, 2]);
    assert_eq!(&bytes[30..32], &[0, 1]);
    assert_eq!(&bytes[32..34], &2624u16.to_be_bytes());
    // The last byte is the bootstrap phase.
    assert_eq!(bytes.last(), Some(&2));
}

#[test]
fn genesis_strict_decoding() {
    let bytes = vector_genesis().to_bytes();
    // Every proper prefix fails, and cutting inside a field is `Truncated`.
    for len in 0..bytes.len() {
        assert!(
            Genesis::from_bytes(&bytes[..len]).is_err(),
            "prefix of {len} bytes decoded"
        );
    }
    assert_eq!(
        Genesis::from_bytes(&bytes[..bytes.len() - 1]),
        Err(GenesisError::Truncated)
    );
    assert_eq!(Genesis::from_bytes(&[]), Err(GenesisError::Truncated));
    assert_eq!(
        Genesis::from_bytes(&bytes[..40]),
        Err(GenesisError::Truncated)
    );
    // A trailing byte.
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        Genesis::from_bytes(&trailing),
        Err(GenesisError::TrailingBytes)
    );
    // A wrong format byte, including the retired format 1.
    for format in [0u8, 1, 4, 0xff] {
        let mut wrong = bytes.clone();
        wrong[0] = format;
        assert_eq!(
            Genesis::from_bytes(&wrong),
            Err(GenesisError::UnsupportedFormat(format))
        );
    }
    // An unknown log-key algorithm code (4).
    let mut alg = bytes.clone();
    alg[31] = 4;
    assert!(matches!(
        Genesis::from_bytes(&alg),
        Err(GenesisError::Malformed(_))
    ));
    // A log key one byte short: its declared length no longer matches its code.
    let mut short = bytes.clone();
    short[33] -= 1;
    assert!(Genesis::from_bytes(&short).is_err());
    // An unknown bootstrap phase.
    let mut phase = bytes.clone();
    *phase.last_mut().unwrap() = 3;
    assert!(matches!(
        Genesis::from_bytes(&phase),
        Err(GenesisError::Malformed(_))
    ));
    // A decodable genesis that breaks a policy rule is rejected too (k_tsa = 2).
    let mut k_tsa = bytes.clone();
    let i = k_tsa.len() - 2;
    k_tsa[i] = 2;
    assert!(matches!(
        Genesis::from_bytes(&k_tsa),
        Err(GenesisError::InvalidPolicy(_))
    ));
}

/// Asserts that `p` is a valid genesis, or an invalid policy.
fn check_genesis(p: GenesisParams, ok: bool) {
    let got = Genesis::new(p);
    if ok {
        assert!(got.is_ok(), "expected valid: {got:?}");
    } else {
        assert!(
            matches!(got, Err(GenesisError::InvalidPolicy(_))),
            "expected invalid: {got:?}"
        );
    }
}

#[test]
fn genesis_policy_validation() {
    let base = vector_genesis().params().clone();
    let check = check_genesis;
    let with_origin = |o: &str| GenesisParams {
        origin: o.into(),
        ..base.clone()
    };
    // Origin: 1..=128 printable ASCII bytes other than '+'.
    check(with_origin(&"a".repeat(128)), true);
    check(with_origin(&"a".repeat(129)), false);
    check(with_origin(""), false);
    check(with_origin("a b"), false);
    check(with_origin("a+b"), false);
    check(with_origin("a\tb"), false);
    check(with_origin("caf\u{e9}"), false);
    // Witnesses: 2k > n (n = 3), k <= n, k = 0 only with n = 0.
    for (k, ok) in [(0, false), (1, false), (2, true), (3, true), (4, false)] {
        check(GenesisParams { k, ..base.clone() }, ok);
    }
    check(
        GenesisParams {
            witnesses: Vec::new(),
            k: 0,
            ..base.clone()
        },
        false, // the witnessed phase needs k >= 1
    );
    check(
        GenesisParams {
            witnesses: Vec::new(),
            k: 0,
            bootstrap: BootstrapPhase::TimestampAuthority,
            ..base.clone()
        },
        true,
    );
    check(
        GenesisParams {
            witnesses: Vec::new(),
            k: 1,
            ..base.clone()
        },
        false,
    );
    // Witness names: valid key names, distinct, not the origin; keys of the right length.
    let mut bad = base.clone();
    bad.witnesses[0].name = "w 0".into();
    check(bad, false);
    let mut bad = base.clone();
    bad.witnesses[1].name = bad.witnesses[0].name.clone();
    check(bad, false);
    let mut bad = base.clone();
    bad.witnesses[2].name = base.origin.clone();
    check(bad, false);
    let mut bad = base.clone();
    bad.witnesses[0].key.pop();
    check(bad, false);
}

#[test]
fn genesis_policy_validation_tsa_keys_and_size() {
    let base = vector_genesis().params().clone();
    let check = check_genesis;
    // Timestamp authorities: 3 <= k_tsa <= m when m > 0, k_tsa = 0 when m = 0, distinct names.
    for (k_tsa, ok) in [(0, false), (2, false), (3, true), (4, false)] {
        check(
            GenesisParams {
                k_tsa,
                ..base.clone()
            },
            ok,
        );
    }
    check(
        GenesisParams {
            timestamp_authorities: Vec::new(),
            k_tsa: 0,
            ..base.clone()
        },
        true,
    );
    check(
        GenesisParams {
            timestamp_authorities: Vec::new(),
            k_tsa: 3,
            ..base.clone()
        },
        false,
    );
    let mut bad = base.clone();
    bad.timestamp_authorities[1].name = bad.timestamp_authorities[0].name.clone();
    check(bad, false);
    let mut bad = base.clone();
    bad.timestamp_authorities[1].name = "tsa\n".into();
    check(bad, false);
    // Log keys: at least one, no duplicate bytes even under another code of the same length.
    check(
        GenesisParams {
            log_keys: Vec::new(),
            ..base.clone()
        },
        false,
    );
    let code1 = base.log_keys[0].clone();
    let same_bytes_code3 = rpl_sig::PublicKey::from_bytes(CODE3, code1.as_bytes()).unwrap();
    check(
        GenesisParams {
            log_keys: vec![code1, same_bytes_code3],
            ..base.clone()
        },
        false,
    );
    // The whole genesis must fit in one entry (65 535 bytes): 50 witnesses don't.
    let many: Vec<GenesisWitness> = (0..50u8)
        .map(|i| GenesisWitness {
            name: format!("m{i}.example"),
            alg: WitnessAlg::SubtreeV1MlDsa44,
            key: vec![i; 1312],
        })
        .collect();
    check(
        GenesisParams {
            witnesses: many,
            k: 26,
            ..base.clone()
        },
        false,
    );
    // A composite witness (reserved) is a valid genesis, refused by the policy.
    let mut composite_witness = base.clone();
    composite_witness.witnesses[0] = GenesisWitness {
        name: "w0.example".into(),
        alg: WitnessAlg::Composite(CODE1),
        key: composite_key(CODE1, 5).public_key().as_bytes().to_vec(),
    };
    let g = Genesis::new(composite_witness).unwrap();
    assert_eq!(Genesis::from_bytes(&g.to_bytes()).unwrap(), g);
    assert!(matches!(
        WitnessPolicy::from_genesis(&g),
        Err(WitnessError::UnsupportedWitnessAlgorithm(_))
    ));
    assert_eq!(
        WitnessAlg::from_wire(2, 1),
        Ok(WitnessAlg::Composite(CODE1))
    );
    assert!(WitnessAlg::from_wire(1, 1).is_err());
    assert!(WitnessAlg::from_wire(2, 4).is_err());
    assert!(WitnessAlg::from_wire(3, 0).is_err());
}

#[test]
fn genesis_pin_is_stable_and_is_entry_zero() {
    let g = vector_genesis();
    let bytes = g.to_bytes();
    // The pin is the tlog-tiles leaf hash of the encoding: SHA-256(0x00 ‖ bytes).
    let mut prefixed = vec![0u8];
    prefixed.extend_from_slice(&bytes);
    assert_eq!(g.pin().0.to_vec(), Sha256::digest(&prefixed).to_vec());
    assert_eq!(g.pin(), record_hash(&bytes));

    // The full encoding and pin are pinned in the vector file.
    let file = format!(
        "# rpl-tlog genesis format 2 test vector. See crates/rpl-tlog/src/genesis.rs.\n\
         # Log keys: the composite-v1 vector key (code 1) and a code-3 key; witnesses w0..w2 are\n\
         # ML-DSA-44 keys from seeds 0x60..0x62 (32 equal bytes each); k = 2; three timestamp\n\
         # authorities: tsa-0 with pins 32 x 0x70 and 32 x 0x73, tsa-1 with 32 x 0x71, tsa-2 with\n\
         # 32 x 0x72; k_tsa = 3; witnessed phase.\n\
         genesis: {}\n\
         genesis_pin: {}\n",
        hex(&bytes),
        hex(&g.pin().0)
    );
    check_vector_file("genesis-v2.txt", &file);
    assert_eq!(
        hex(&g.pin().0),
        "dac8cc4b2344bdb7e14dfe8ce34731571c8bfcf947d30d58cf0c3d18b5f70ffe",
        "the genesis pin moved"
    );

    // Entry 0 of a log.
    let mut log = MemLog::new(g.origin());
    log.append(&bytes);
    for e in 1..5u8 {
        log.append(&[e]);
    }
    let cp = log.checkpoint();
    let proof = log.inclusion_proof(0, cp.size).unwrap();
    assert!(g.is_entry_zero_of(&cp, &proof));
    let other = Genesis::new(GenesisParams {
        k_tsa: 0,
        timestamp_authorities: Vec::new(),
        ..g.params().clone()
    })
    .unwrap();
    assert!(!other.is_entry_zero_of(&cp, &proof));
    assert!(!g.is_entry_zero_of(&Checkpoint::genesis(g.origin()), &[]));
    let proof1 = log.inclusion_proof(1, cp.size).unwrap();
    assert!(!g.is_entry_zero_of(&cp, &proof1));
}

// =========================================================================
// Composite signatures: vectors and encodings
// =========================================================================

fn vector_block(alg: Algorithm, kind: SignatureKind, binding: &LogBinding, body: &[u8]) -> String {
    let key = vector_key(alg);
    let origin = binding.origin();
    let pin = binding.genesis_pin();
    let key_id = binding.key_id(key.public_key());
    let m = signed_message(alg, kind, &key_id, body).unwrap();
    let ctx = binding.context();
    let sig = key.sign_deterministic(&m, &ctx).unwrap();
    assert!(rpl_sig::verify(alg, key.public_key().as_bytes(), &m, &ctx, &sig).is_ok());
    let name = KeyName::new(origin.into()).unwrap();
    let id = note_key_id(&name, key.public_key());
    let note = Note::new(body, &[NoteSignature::new(name.clone(), id, sig.clone())])
        .unwrap()
        .to_bytes();
    let verifier =
        CompositeNoteVerifier::new(name.clone(), key.public_key().clone(), kind, binding);
    assert!(verifier.verify(body, &sig));
    let n = alg.slh_dsa_n();
    format!(
        "ctx_prefix: {}\n\
         key_id_domain: {}\n\
         alg_code: {}\n\
         seed_xi: {}\n\
         seed_slh_sk_seed: {}\n\
         seed_slh_sk_prf: {}\n\
         seed_slh_pk_seed: {}\n\
         public_key: {}\n\
         key_id: {}\n\
         origin: {origin}\n\
         genesis_pin: {}\n\
         kind: {}\n\
         body: {}\n\
         ctx: {}\n\
         message: {}\n\
         signature_deterministic: {}\n\
         note_identifier: {}\n\
         note_key_id: {id:08x}\n\
         vkey: {}\n\
         signed_note_base64: {}\n\
         sha256_public_key: {}\n\
         sha256_message: {}\n\
         sha256_signature: {}\n",
        String::from_utf8_lossy(binding.ctx_prefix()),
        String::from_utf8_lossy(binding.key_id_domain()),
        alg.code(),
        hex(&seq(0x00, 32)),
        hex(&seq(0x20, n)),
        hex(&seq(0x30, n)),
        hex(&seq(0x40, n)),
        hex(key.public_key().as_bytes()),
        hex(&key_id),
        hex(&pin.0),
        kind.code(),
        hex(body),
        hex(&ctx),
        hex(&m),
        hex(&sig),
        note_identifier(alg),
        encode_vkey(&name, key.public_key()),
        BASE64_STANDARD.encode(&note),
        sha256_hex(key.public_key().as_bytes()),
        sha256_hex(&m),
        sha256_hex(&sig),
    )
}

#[test]
fn composite_test_vectors() {
    let origin = "example.org/rpl-vector-log";
    let cp_body = format!("{origin}\n1\n{}\n", BASE64_STANDARD.encode([0u8; 32]));
    let batch_body = format!(
        "rpl-receipt-batch/v1\n{origin}\n0\n1\n{}\n1000\n2000\n",
        BASE64_STANDARD.encode([0u8; 32])
    );
    let rpl = LogBinding::rpl(origin, Hash([0xa5; 32])).unwrap();
    let engine = engine_binding(origin, Hash([0xa5; 32]));
    let file = format!(
        "# rpl-tlog composite-v1 signature test vectors. See crates/rpl-tlog/src/composite.rs.\n\
         # Hex unless named otherwise. Signatures are from sign_deterministic (FIPS 204 rnd = 0,\n\
         # FIPS 205 opt_rand = PK.seed); the log signs hedged, so only verification is portable.\n\
         # ctx_prefix and key_id_domain are text; the first two vectors are RPL's binding, the\n\
         # third a consensus engine's (another tenant of this crate).\n\
         \n{}\n{}\n{}",
        vector_block(CODE1, SignatureKind::Checkpoint, &rpl, cp_body.as_bytes()),
        vector_block(
            CODE3,
            SignatureKind::ReceiptBatch,
            &rpl,
            batch_body.as_bytes()
        ),
        vector_block(
            CODE1,
            SignatureKind::Checkpoint,
            &engine,
            cp_body.as_bytes()
        ),
    );
    check_vector_file("composite-v1.txt", &file);

    // The small values, as the module documentation states them.
    let key = vector_key(CODE1);
    let pin = Hash([0xa5; 32]);
    let key_id = rpl_key_id(key.public_key());
    let m = signed_message(
        CODE1,
        SignatureKind::Checkpoint,
        &key_id,
        cp_body.as_bytes(),
    )
    .unwrap();
    let ctx = composite::context(RPL_CONTEXT_PREFIX, origin, &pin);
    let name = KeyName::new(origin.into()).unwrap();
    assert_eq!(
        sha256_hex(key.public_key().as_bytes()),
        "464c6aabeaa82161f534ac37eca522f34970b03a7a37f1e96da95ec37d625c4e"
    );
    assert_eq!(
        hex(&key_id),
        "b594edf84cf305a94911c19ddfc472f30d27b2f46aeef3bb73cf3493c292dc29"
    );
    assert_eq!(
        format!("{:08x}", note_key_id(&name, key.public_key())),
        "46d51348"
    );
    assert_eq!(
        hex(&ctx),
        "73746174696f6e686f7573652f72706c2f312f6578616d706c652e6f72672f72706c2d766563746f722d6c6f67a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"
    );
    assert_eq!(
        sha256_hex(&m),
        "3d0b3c077b57bd0d4f83aff872ae32f8088383557d3e609d7743029711d31f9d"
    );
    assert_eq!(
        sha256_hex(&key.sign_deterministic(&m, &ctx).unwrap()),
        "1a44db33c75b47c3ed88e1e8759407f818525fc52779cc8c1e4e84231d10888c"
    );
}

#[test]
fn composite_encodings_by_hand() {
    let key = vector_key(CODE1);
    let pk = key.public_key();
    // RPL key ID.
    let mut h = Sha256::new();
    h.update(b"stationhouse/rpl-key/1\x00\x00\x01");
    h.update(2624u16.to_be_bytes());
    h.update(pk.as_bytes());
    assert_eq!(rpl_key_id(pk).to_vec(), h.finalize().to_vec());
    // M.
    let id = [7u8; 32];
    let m = signed_message(CODE1, SignatureKind::ReceiptBatch, &id, b"hi\n").unwrap();
    let mut want = vec![1, 0, 1, 0, 2];
    want.extend_from_slice(&id);
    want.extend_from_slice(&[0, 3]);
    want.extend_from_slice(b"hi\n");
    assert_eq!(m, want);
    assert!(matches!(
        signed_message(CODE1, SignatureKind::Checkpoint, &id, &vec![0; 65_536]),
        Err(CompositeError::BodyTooLong)
    ));
    assert!(signed_message(CODE1, SignatureKind::Checkpoint, &id, &vec![0; 65_535]).is_ok());
    // ctx.
    let ctx = composite::context(RPL_CONTEXT_PREFIX, "o.example", &Hash([9; 32]));
    let mut want = b"stationhouse/rpl/1/o.example".to_vec();
    want.extend_from_slice(&[9; 32]);
    assert_eq!(ctx, want);
    // Note key ID and verifier key.
    let name = KeyName::new("o.example".into()).unwrap();
    let mut ty = vec![0xff];
    ty.extend_from_slice(b"stationhouse.ai/rpl/composite-v1/1\n");
    let mut h = Sha256::new();
    h.update(b"o.example\n");
    h.update(&ty);
    h.update(pk.as_bytes());
    let digest = h.finalize();
    let want_id = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    assert_eq!(note_key_id(&name, pk), want_id);
    let mut raw = ty.clone();
    raw.extend_from_slice(pk.as_bytes());
    let vkey = encode_vkey(&name, pk);
    assert_eq!(
        vkey,
        format!("o.example+{want_id:08x}+{}", BASE64_STANDARD.encode(&raw))
    );
    let (n2, pk2) = parse_vkey(&vkey).unwrap();
    assert_eq!((n2, &pk2), (name.clone(), pk));
    assert_eq!(note_identifier(CODE3), "stationhouse.ai/rpl/composite-v1/3");
}

#[test]
fn composite_vkeys_reject_malformed_input() {
    let key = vector_key(CODE1);
    let pk = key.public_key();
    let name = KeyName::new("o.example".into()).unwrap();
    let want_id = note_key_id(&name, pk);
    let mut raw = composite::note_signature_type(CODE1);
    raw.extend_from_slice(pk.as_bytes());
    // Malformed verifier keys.
    let id_hex = format!("{want_id:08x}");
    let bad = |raw: &[u8]| format!("o.example+{id_hex}+{}", BASE64_STANDARD.encode(raw));
    let mut ed = vec![0x01];
    ed.extend_from_slice(&[0; 32]);
    assert!(matches!(
        parse_vkey(&bad(&ed)),
        Err(CompositeError::MalformedVerifierKey(_))
    ));
    for ident in [
        &b"\xffstationhouse.ai/rpl/composite-v1/01\n"[..],
        b"\xffstationhouse.ai/rpl/composite-v1/4\n",
        b"\xffstationhouse.ai/rpl/composite-v2/1\n",
        b"\xffstationhouse.ai/rpl/composite-v1/\n",
        b"\xffstationhouse.ai/rpl/composite-v1/1",
    ] {
        let mut r = ident.to_vec();
        r.extend_from_slice(pk.as_bytes());
        assert!(
            matches!(
                parse_vkey(&bad(&r)),
                Err(CompositeError::MalformedVerifierKey(_))
            ),
            "{ident:?}"
        );
    }
    let mut short = raw.clone();
    short.pop();
    assert!(parse_vkey(&bad(&short)).is_err());
    assert!(matches!(
        parse_vkey(&format!(
            "o.example+00000000+{}",
            BASE64_STANDARD.encode(&raw)
        )),
        Err(CompositeError::KeyIdMismatch)
    ));
    assert!(parse_vkey(&format!("o.example+{id_hex}")).is_err());
    assert!(
        parse_vkey(&format!(
            "o.example+{}+{}",
            &id_hex[..7],
            BASE64_STANDARD.encode(&raw)
        ))
        .is_err()
    );
}

#[test]
fn composite_signer_and_verifier_in_notes() {
    // A verifier from the vkey verifies the signer's lines, through `Note::add_sigs`.
    let g = vector_genesis();
    let signer = LogSigner::new(&g, vector_key(CODE1), rng(3)).unwrap();
    assert!(format!("{signer:?}").contains("LogSigner"));
    let vkey = encode_vkey(signer.name(), signer.public_key());
    let verifier =
        CompositeNoteVerifier::from_vkey(&vkey, SignatureKind::Checkpoint, signer.binding())
            .unwrap();
    assert_eq!(verifier.key_id(), signer.key_id());
    assert_eq!(verifier.log_key_id(), &rpl_key_id(signer.public_key()));
    assert_eq!(verifier.extract_timestamp_millis(&[]).unwrap(), None);
    let text = text_of(&log_of(g.origin(), &[1]).checkpoint()).to_bytes();
    let mut note = Note::new(&text, &[]).unwrap();
    note.add_sigs(&[&signer.note_signer(SignatureKind::Checkpoint)])
        .unwrap();
    let line = &note.signatures()[0];
    assert_eq!(line.signature().len(), CODE1.signature_len());
    assert!(verifier.verify(&text, line.signature()));
    assert!(
        !signer
            .verifier(SignatureKind::ReceiptBatch)
            .verify(&text, line.signature())
    );
    // A key the genesis doesn't list can't sign for it.
    assert!(matches!(
        LogSigner::new(&g, composite_key(CODE3, 1), rng(4)),
        Err(CompositeError::KeyNotInGenesis)
    ));
}

// =========================================================================
// Code 1 end to end, and cross-log replay
// =========================================================================

#[test]
fn code1_checkpoint_and_receipt_end_to_end() {
    let keys = TestKeys::with_alg(ORIGIN, 3, 21, CODE1);
    let policy = keys.policy(2);
    let log = log_of(ORIGIN, &[1, 2, 3]);
    let cp = keys.cosigned(&log.checkpoint(), &[0, 2], 1_700_000_000_000);
    assert_eq!(cp.log_algorithms(), &[CODE1]);
    assert_eq!(cp.genesis_pin(), policy.genesis_pin());
    assert_eq!(cp.latest_cosign_time(), Some(1_700_000_000_000));
    assert_eq!(committed_before(&cp, 1_700_000_001_000, 0), Some(true));

    // The signer's whole note opens under a k = 0 genesis.
    let note = keys
        .bound(0)
        .signer
        .sign_checkpoint(&log.checkpoint())
        .unwrap();
    assert_eq!(
        keys.policy_v1().open(&note).unwrap().checkpoint(),
        &log.checkpoint()
    );
    assert!(matches!(
        keys.bound(0)
            .signer
            .sign_checkpoint(&log_of(OTHER_ORIGIN, &[1]).checkpoint()),
        Err(CompositeError::OriginMismatch { .. })
    ));

    let tree = BatchTree::new(&[log.leaf_hash(1), log.leaf_hash(2)]).unwrap();
    let batch = tree.batch(ORIGIN, 1, 1_000, 2_000);
    let batch_note = batch.sign(&keys.bound(2).signer).unwrap();
    let receipt = Receipt::open(
        &batch_note,
        2,
        log.leaf_hash(2),
        &tree.proof(1).unwrap(),
        &policy,
    )
    .unwrap();
    let inclusion = log.inclusion_proof(2, 3).unwrap();
    assert_eq!(
        receipt_status(&receipt, &cp, Some(&inclusion), 0, 0),
        ReceiptStatus::Included
    );
}

#[test]
fn cross_log_replay_is_rejected() {
    // Two geneses with the same key and origin, differing only in their TSA policy: different
    // pins.
    let keys = TestKeys::new(ORIGIN, 0, 31);
    let genesis_a = keys.genesis(0);
    let genesis_b = Genesis::new(GenesisParams {
        timestamp_authorities: (0..3u8)
            .map(|i| TimestampAuthority {
                name: format!("tsa{i}"),
                pins: vec![[i; 32]],
            })
            .collect(),
        k_tsa: 3,
        ..genesis_a.params().clone()
    })
    .unwrap();
    assert_ne!(genesis_a.pin(), genesis_b.pin());
    let policy_a = WitnessPolicy::from_genesis(&genesis_a).unwrap();
    let policy_b = WitnessPolicy::from_genesis(&genesis_b).unwrap();

    let cp = log_of(ORIGIN, &[1, 2]).checkpoint();
    let note_a = keys.bound(0).signer.sign_checkpoint(&cp).unwrap();
    assert!(policy_a.open(&note_a).is_ok());
    // Same key, same origin, another pin: the line is the listed key's, and it fails.
    let err = policy_b.open(&note_a).unwrap_err();
    assert!(matches!(err, WitnessError::MissingLogSignature));
    let signer_b = LogSigner::new(&genesis_b, keys.log_key(), rng(5)).unwrap();
    let note_b = signer_b.sign_checkpoint(&cp).unwrap();
    assert!(policy_b.open(&note_b).is_ok());
    assert!(matches!(
        policy_a.open(&note_b).unwrap_err(),
        WitnessError::MissingLogSignature
    ));

    // Another origin in the context: the same signature doesn't verify.
    let text = text_of(&cp).to_bytes();
    let sig = keys
        .bound(0)
        .signer
        .sign_body(SignatureKind::Checkpoint, &text)
        .unwrap();
    let name = KeyName::new(ORIGIN.into()).unwrap();
    let pk = keys.log_key().public_key().clone();
    let pin = genesis_a.pin();
    let here = CompositeNoteVerifier::new(
        name.clone(),
        pk.clone(),
        SignatureKind::Checkpoint,
        &LogBinding::rpl(ORIGIN, pin).unwrap(),
    );
    let elsewhere = CompositeNoteVerifier::new(
        name,
        pk,
        SignatureKind::Checkpoint,
        &LogBinding::rpl(OTHER_ORIGIN, pin).unwrap(),
    );
    assert!(here.verify_body(&text, &sig));
    assert!(!elsewhere.verify_body(&text, &sig));
    // A genesis for another origin with the same key doesn't open this log's checkpoints.
    let other = Genesis::new(GenesisParams {
        origin: OTHER_ORIGIN.into(),
        ..genesis_a.params().clone()
    })
    .unwrap();
    assert!(matches!(
        WitnessPolicy::from_genesis(&other).unwrap().open(&note_a),
        Err(WitnessError::OriginMismatch { .. })
    ));

    // A kind-2 signature doesn't verify as kind 1, nor kind 1 as kind 2.
    let kind2 = keys
        .bound(0)
        .signer
        .sign_line(SignatureKind::ReceiptBatch, &text)
        .unwrap();
    let note = Note::new(&text, &[kind2]).unwrap().to_bytes();
    assert!(matches!(
        policy_a.open(&note).unwrap_err(),
        WitnessError::MissingLogSignature
    ));
    let batch = BatchTree::new(&[Hash([1; 32])])
        .unwrap()
        .batch(ORIGIN, 0, 1, 2);
    let batch_text = batch.to_text();
    let kind1 = keys
        .bound(0)
        .signer
        .sign_line(SignatureKind::Checkpoint, batch_text.as_bytes())
        .unwrap();
    let batch_note = Note::new(batch_text.as_bytes(), &[kind1])
        .unwrap()
        .to_bytes();
    assert!(matches!(
        ReceiptBatch::open(&batch_note, &policy_a).unwrap_err(),
        ReceiptError::MissingLogSignature
    ));
    assert!(ReceiptBatch::open(&batch.sign(&keys.bound(0).signer).unwrap(), &policy_a).is_ok());
}

// =========================================================================
// Ed25519 counts for nothing
// =========================================================================

fn ed25519(seed: u8) -> Ed25519Key {
    Ed25519Key::from_bytes(&[seed; 32])
}

#[test]
fn ed25519_cosignatures_are_ignored() {
    let keys = TestKeys::new(ORIGIN, 3, 41);
    let policy = keys.policy(2);
    let cp = log_of(ORIGIN, &[1]).checkpoint();
    let text = text_of(&cp);
    // Valid Ed25519 `cosignature/v1` lines from the listed witness names, later than any
    // subtree/v1 cosignature.
    let ed_lines: Vec<NoteSignature> = (0..3)
        .map(|i| {
            CosignatureV1CheckpointSigner::new(
                keys.witness_names[i].clone(),
                ed25519(50 + u8::try_from(i).unwrap()),
            )
            .sign(999_000, &text)
            .unwrap()
        })
        .collect();
    let mut sigs = vec![keys.log_sig(2, &text)];
    sigs.extend(ed_lines.iter().cloned());
    sigs.push(keys.witnesses[0].sign(10_000, &text).unwrap());
    sigs.push(keys.witnesses[1].sign(20_000, &text).unwrap());
    let opened = policy
        .open(&Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes())
        .unwrap();
    assert_eq!(opened.cosign_times().len(), 2);
    assert_eq!(opened.latest_cosign_time(), Some(20_000));
    assert_eq!(
        opened.ignored_signers(),
        &["w0.example", "w1.example", "w2.example"]
    );
    assert_eq!(opened.invalid_signers(), &[] as &[String]);
    assert!(!opened.cosign_times().contains_key("w2.example"));

    // Ed25519 alone counts for nothing toward k.
    let mut only_ed = vec![keys.log_sig(2, &text)];
    only_ed.extend(ed_lines.iter().cloned());
    only_ed.push(keys.witnesses[0].sign(10_000, &text).unwrap());
    assert!(matches!(
        policy
            .open(&Note::new(&text.to_bytes(), &only_ed).unwrap().to_bytes())
            .unwrap_err(),
        WitnessError::InsufficientCosignatures { have: 1, need: 2 }
    ));
}

#[test]
fn ed25519_log_signature_is_ignored() {
    let keys = TestKeys::new(ORIGIN, 0, 51);
    let policy = keys.policy_v1();
    let cp = log_of(ORIGIN, &[1]).checkpoint();
    let text = text_of(&cp);
    let name = KeyName::new(ORIGIN.into()).unwrap();
    let ed_line = Ed25519CheckpointSigner::new(name.clone(), ed25519(60))
        .sign(0, &text)
        .unwrap();
    // An Ed25519 log signature alone: missing the log's signature.
    let alone = Note::new(&text.to_bytes(), std::slice::from_ref(&ed_line))
        .unwrap()
        .to_bytes();
    assert!(matches!(
        policy.open(&alone).unwrap_err(),
        WitnessError::MissingLogSignature
    ));
    // Next to the composite signature it is ignored, and reported as such.
    let both = Note::new(&text.to_bytes(), &[ed_line, keys.log_sig(0, &text)])
        .unwrap()
        .to_bytes();
    let opened = policy.open(&both).unwrap();
    assert_eq!(opened.ignored_signers(), &[ORIGIN]);
    assert_eq!(opened.invalid_signers(), &[] as &[String]);
    // An Ed25519-signed receipt batch is refused too.
    let batch = BatchTree::new(&[Hash([1; 32])])
        .unwrap()
        .batch(ORIGIN, 0, 1, 2);
    let mut note = Note::new(batch.to_text().as_bytes(), &[]).unwrap();
    note.add_sigs(&[&Ed25519NoteSigner::new(name, ed25519(60))])
        .unwrap();
    assert!(matches!(
        ReceiptBatch::open(&note.to_bytes(), &policy).unwrap_err(),
        ReceiptError::MissingLogSignature
    ));
}

// =========================================================================
// subtree/v1 witnesses
// =========================================================================

#[test]
fn subtree_k_of_n_with_a_corrupted_line() {
    let keys = TestKeys::new(ORIGIN, 3, 61);
    let policy = keys.policy(2);
    let cp = log_of(ORIGIN, &[1, 2]).checkpoint();
    let text = text_of(&cp);
    let w2 = keys.witnesses[2].sign(30_000, &text).unwrap();
    let mut corrupted = w2.signature().to_vec();
    corrupted[100] ^= 0x40;
    let w2_bad = NoteSignature::new(w2.name().clone(), w2.id(), corrupted);
    // A corrupted timestamp (the signature then doesn't verify either).
    let w1 = keys.witnesses[1].sign(20_000, &text).unwrap();
    let mut late = w1.signature().to_vec();
    late[7] ^= 1;
    let w1_late = NoteSignature::new(w1.name().clone(), w1.id(), late);
    let sigs = vec![
        w2_bad,
        keys.log_sig(2, &text),
        w1_late,
        keys.witnesses[0].sign(10_000, &text).unwrap(),
        w1,
    ];
    let opened = policy
        .open(&Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes())
        .unwrap();
    assert_eq!(opened.cosign_times().len(), 2);
    assert_eq!(opened.latest_cosign_time(), Some(20_000));
    assert_eq!(opened.invalid_signers(), &["w1.example", "w2.example"]);
    // A corrupted log line among valid witnesses: missing the log's signature, reported invalid.
    let log = keys.log_sig(2, &text);
    let mut bad = log.signature().to_vec();
    bad[0] ^= 1;
    let sigs = vec![
        NoteSignature::new(log.name().clone(), log.id(), bad),
        keys.witnesses[0].sign(10_000, &text).unwrap(),
        keys.witnesses[1].sign(10_000, &text).unwrap(),
    ];
    assert!(matches!(
        policy
            .open(&Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes())
            .unwrap_err(),
        WitnessError::MissingLogSignature
    ));
}

// =========================================================================
// Receipt batches
// =========================================================================

/// RFC 6962 MTH over leaf hashes, written out independently of `tlog_core`.
fn mth(leaves: &[Hash]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0].0,
        n => {
            let k = n.next_power_of_two() / 2;
            let mut h = Sha256::new();
            h.update([1u8]);
            h.update(mth(&leaves[..k]));
            h.update(mth(&leaves[k..]));
            h.finalize().into()
        }
    }
}

#[test]
fn receipt_batches_of_every_size() {
    let keys = TestKeys::new(ORIGIN, 0, 71);
    let policy = keys.policy_v1();
    let signer = &keys.bound(0).signer;
    for &count in &[1u64, 2, 3, 7, 256] {
        let first_index = 5u64;
        let mut log = MemLog::new(ORIGIN);
        for i in 0..first_index + count {
            log.append(format!("entry-{i}").as_bytes());
        }
        let leaves: Vec<Hash> = (first_index..first_index + count)
            .map(|i| log.leaf_hash(i))
            .collect();
        let tree = BatchTree::new(&leaves).unwrap();
        assert_eq!(tree.len(), count);
        assert!(!tree.is_empty());
        // The batch root is the RFC 6962 tree hash of the batch alone.
        assert_eq!(tree.root().0, mth(&leaves));
        let mut alone = MemLog::new(ORIGIN);
        for i in first_index..first_index + count {
            alone.append(format!("entry-{i}").as_bytes());
        }
        assert_eq!(tree.root(), alone.checkpoint().root);

        let batch = tree.batch(ORIGIN, first_index, 10_000, 70_000);
        let note = batch.sign(signer).unwrap();
        for (offset, leaf) in leaves.iter().enumerate() {
            let offset = u64::try_from(offset).unwrap();
            let proof = tree.proof(offset).unwrap();
            let r = Receipt::open(&note, first_index + offset, *leaf, &proof, &policy).unwrap();
            assert_eq!(r.leaf_index(), first_index + offset);
            assert_eq!(r.proof(), proof.as_slice());
            assert_eq!(r.origin(), ORIGIN);
            assert_eq!(r.genesis_pin(), policy.genesis_pin());
            assert_eq!((r.sequenced_at(), r.merge_deadline()), (10_000, 70_000));
        }
        assert!(matches!(
            tree.proof(count),
            Err(ReceiptError::NotInBatch { .. })
        ));
        assert!(matches!(
            Receipt::open(&note, first_index + count, leaves[0], &[], &policy),
            Err(ReceiptError::NotInBatch { .. })
        ));
        assert!(matches!(
            Receipt::open(&note, first_index - 1, leaves[0], &[], &policy),
            Err(ReceiptError::NotInBatch { .. })
        ));
    }
}

#[test]
fn tampered_receipts_are_rejected() {
    let keys = TestKeys::new(ORIGIN, 0, 81);
    let policy = keys.policy_v1();
    let leaves: Vec<Hash> = (0..7u8).map(|i| record_hash(&[i])).collect();
    let tree = BatchTree::new(&leaves).unwrap();
    let batch = tree.batch(ORIGIN, 100, 5_000, 6_000);
    let note = batch.sign(&keys.bound(0).signer).unwrap();
    let proof = tree.proof(3).unwrap();
    assert!(Receipt::open(&note, 103, leaves[3], &proof, &policy).is_ok());

    // A tampered proof, entry hash, or index.
    let mut bad_proof = proof.clone();
    bad_proof[1].0[0] ^= 1;
    assert!(matches!(
        Receipt::open(&note, 103, leaves[3], &bad_proof, &policy),
        Err(ReceiptError::InvalidProof)
    ));
    assert!(matches!(
        Receipt::open(&note, 103, leaves[3], &proof[..proof.len() - 1], &policy),
        Err(ReceiptError::InvalidProof)
    ));
    assert!(matches!(
        Receipt::open(&note, 103, leaves[4], &proof, &policy),
        Err(ReceiptError::InvalidProof)
    ));
    assert!(matches!(
        Receipt::open(&note, 104, leaves[3], &proof, &policy),
        Err(ReceiptError::InvalidProof)
    ));

    // A tampered batch note: changed text, or a changed signature byte.
    let tampered_text = String::from_utf8(note.clone())
        .unwrap()
        .replacen("\n5000\n", "\n5001\n", 1);
    assert!(matches!(
        Receipt::open(tampered_text.as_bytes(), 103, leaves[3], &proof, &policy),
        Err(ReceiptError::MissingLogSignature)
    ));
    let parsed = Note::from_bytes(&note).unwrap();
    let line = &parsed.signatures()[0];
    let mut sig = line.signature().to_vec();
    sig[5000] ^= 1;
    let bad_sig = Note::new(
        parsed.text(),
        &[NoteSignature::new(line.name().clone(), line.id(), sig)],
    )
    .unwrap()
    .to_bytes();
    assert!(matches!(
        Receipt::open(&bad_sig, 103, leaves[3], &proof, &policy),
        Err(ReceiptError::MissingLogSignature)
    ));
    // Opened under another genesis of the same key and origin.
    let other_keys = TestKeys::new(ORIGIN, 3, 81);
    assert!(matches!(
        Receipt::open(&note, 103, leaves[3], &proof, &other_keys.policy(2)),
        Err(ReceiptError::MissingLogSignature)
    ));
}

#[test]
fn receipt_batch_text_is_strict() {
    let root = BASE64_STANDARD.encode([3u8; 32]);
    let ok = format!("rpl-receipt-batch/v1\n{ORIGIN}\n0\n1\n{root}\n7\n8\n");
    let batch = ReceiptBatch::from_text(ok.as_bytes()).unwrap();
    assert_eq!(batch.to_text(), ok);
    assert_eq!(batch.batch_root, Hash([3; 32]));
    for bad in [
        format!("rpl-receipt-batch/v1\n{ORIGIN}\n0\n0\n{root}\n7\n8\n"), // empty batch
        format!("rpl-receipt-batch/v1\n{ORIGIN}\n01\n1\n{root}\n7\n8\n"), // leading zero
        format!("rpl-receipt-batch/v1\n{ORIGIN}\n0\n1\n{root}\n7\n8"),   // no final newline
        format!("rpl-receipt-batch/v1\n{ORIGIN}\n0\n1\n{root}\n7\n8\n\n"), // extra line
        format!("rpl-receipt-batch/v1\n{ORIGIN}\n0\n1\n{root}\n7\n"),    // missing line
        format!("rpl-receipt-batch/v1\n{ORIGIN}\n0\n1\nAAAA\n7\n8\n"),   // short root
        format!("rpl-receipt-batch/v1\n{ORIGIN}\n0\n+1\n{root}\n7\n8\n"), // sign
        format!("rpl-receipt/v1\n{ORIGIN}\n0\n1\n{root}\n7\n8\n"),       // v0.2 receipt
        format!("rpl-receipt-batch/v1\n\n0\n1\n{root}\n7\n8\n"),         // empty origin
        format!(
            "rpl-receipt-batch/v1\n{ORIGIN}\n{}\n1\n{root}\n7\n8\n",
            u64::MAX
        ), // index overflow
        format!("rpl-receipt-batch/v1\n{ORIGIN}\n0\n18446744073709551616\n{root}\n7\n8\n"),
    ] {
        assert!(
            matches!(
                ReceiptBatch::from_text(bad.as_bytes()),
                Err(ReceiptError::MalformedBatch)
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        BatchTree::new(&[]),
        Err(ReceiptError::MalformedBatch)
    ));
    // The signer refuses an empty batch or an overflowing range.
    let keys = TestKeys::new(ORIGIN, 0, 91);
    let empty = ReceiptBatch {
        count: 0,
        ..batch.clone()
    };
    assert!(matches!(
        empty.sign(&keys.bound(0).signer),
        Err(ReceiptError::MalformedBatch)
    ));
    let overflow = ReceiptBatch {
        first_index: u64::MAX,
        ..batch
    };
    assert!(matches!(
        overflow.sign(&keys.bound(0).signer),
        Err(ReceiptError::MalformedBatch)
    ));
}

// =========================================================================
// from_parts: a log whose leaf 0 is another tenant's genesis record
// =========================================================================

/// An Unattested policy (no witnesses, no timestamp authorities) for `key` under `binding`.
fn unattested(binding: LogBinding, key: &rpl_sig::PublicKey) -> WitnessPolicy {
    WitnessPolicy::from_parts(
        binding,
        std::slice::from_ref(key),
        &[],
        0,
        &[],
        0,
        BootstrapPhase::Unattested,
    )
    .unwrap()
}

#[test]
fn from_parts_engine_binding_round_trips() {
    let origin = "engine.example/log";
    // The engine computes its pin over its own genesis record; it is taken as given.
    let pin = record_hash(b"an engine genesis record, in the engine's own format");
    let key = composite_key(CODE1, 101);
    let pk = key.public_key().clone();
    let policy = unattested(engine_binding(origin, pin), &pk);
    assert_eq!(policy.genesis_pin(), &pin);
    assert_eq!(policy.binding().ctx_prefix(), ENGINE_CTX_PREFIX);
    assert_eq!((policy.k(), policy.n()), (0, 0));
    assert_eq!(policy.bootstrap(), BootstrapPhase::Unattested);
    let signer = LogSigner::with_binding(engine_binding(origin, pin), key, rng(101));
    assert_eq!(signer.genesis_pin(), pin);

    // Checkpoints round-trip.
    let mut log = MemLog::new(origin);
    log.append(b"an engine genesis record, in the engine's own format");
    for e in 1..4u8 {
        log.append(&[e]);
    }
    let cp = policy
        .open(&signer.sign_checkpoint(&log.checkpoint()).unwrap())
        .unwrap();
    assert_eq!(cp.checkpoint(), &log.checkpoint());
    assert_eq!(cp.log_algorithms(), &[CODE1]);
    assert_eq!(cp.genesis_pin(), &pin);
    assert_eq!(cp.latest_cosign_time(), None);
    assert_eq!(log.leaf_hash(0), pin);

    // Receipts round-trip, with the same binding.
    let leaves = [log.leaf_hash(1), log.leaf_hash(2), log.leaf_hash(3)];
    let tree = BatchTree::new(&leaves).unwrap();
    let note = tree.batch(origin, 1, 1_000, 2_000).sign(&signer).unwrap();
    let receipt = Receipt::open(&note, 3, leaves[2], &tree.proof(2).unwrap(), &policy).unwrap();
    assert_eq!(receipt.genesis_pin(), &pin);
    let inclusion = log.inclusion_proof(3, 4).unwrap();
    assert_eq!(
        receipt_status(&receipt, &cp, Some(&inclusion), 0, 0),
        ReceiptStatus::Included
    );
    assert_eq!(
        receipt_status(&receipt, &cp, None, 2_001, 0),
        ReceiptStatus::Overdue
    );

    // The key ID is the engine's: SHA-256("stationhouse/key/1" ‖ 0x00 ‖ u16be alg ‖ u16be len ‖ pk).
    let mut h = Sha256::new();
    h.update(b"stationhouse/key/1\x00\x00\x01");
    h.update(2624u16.to_be_bytes());
    h.update(pk.as_bytes());
    assert_eq!(signer.binding().key_id(&pk).to_vec(), h.finalize().to_vec());
    let ctx = signer.binding().context();
    assert!(ctx.starts_with(b"stationhouse/engine-tlog/1/engine.example/log"));
    assert!(ctx.ends_with(&pin.0));
}

#[test]
fn bindings_separate_signature_spaces() {
    let origin = "shared.example/log";
    let pin = record_hash(b"one leaf 0 for both");
    let key = composite_key(CODE3, 111);
    let pk = key.public_key().clone();
    let rpl = LogBinding::rpl(origin, pin).unwrap();
    let engine = engine_binding(origin, pin);
    // Same prefix, another key-ID domain: also a separate space (the key ID is in M).
    let domain_only =
        LogBinding::new(RPL_CONTEXT_PREFIX, ENGINE_KEY_ID_DOMAIN, origin, pin).unwrap();
    let rpl_policy = unattested(rpl.clone(), &pk);
    let engine_policy = unattested(engine.clone(), &pk);
    let domain_policy = unattested(domain_only, &pk);
    let rpl_signer = LogSigner::with_binding(rpl, composite_key(CODE3, 111), rng(1));
    let engine_signer = LogSigner::with_binding(engine, key, rng(2));

    let cp = log_of(origin, &[1, 2]).checkpoint();
    let rpl_note = rpl_signer.sign_checkpoint(&cp).unwrap();
    let engine_note = engine_signer.sign_checkpoint(&cp).unwrap();
    assert!(rpl_policy.open(&rpl_note).is_ok());
    assert!(engine_policy.open(&engine_note).is_ok());
    for (policy, note) in [
        (&rpl_policy, &engine_note),
        (&engine_policy, &rpl_note),
        (&domain_policy, &rpl_note),
        (&domain_policy, &engine_note),
    ] {
        assert!(matches!(
            policy.open(note).unwrap_err(),
            WitnessError::MissingLogSignature
        ));
    }
    // The engine's line is the same key (same name and note key ID): before the valid line it is
    // reported invalid (and tolerated); after it, it is skipped without verifying again.
    let line = |note: &[u8]| {
        String::from_utf8(note.to_vec())
            .unwrap()
            .rsplit_once("\n\n")
            .unwrap()
            .1
            .to_owned()
    };
    let invalid_first = format!(
        "{}{}",
        String::from_utf8(engine_note.clone()).unwrap(),
        line(&rpl_note)
    );
    let opened = rpl_policy.open(invalid_first.as_bytes()).unwrap();
    assert_eq!(opened.invalid_signers(), &[origin]);
    let valid_first = format!(
        "{}{}",
        String::from_utf8(rpl_note.clone()).unwrap(),
        line(&engine_note)
    );
    let opened = rpl_policy.open(valid_first.as_bytes()).unwrap();
    assert_eq!(opened.invalid_signers(), &[] as &[String]);

    // Receipt batches, both ways.
    let batch = BatchTree::new(&[Hash([5; 32])])
        .unwrap()
        .batch(origin, 0, 1, 2);
    let rpl_batch = batch.sign(&rpl_signer).unwrap();
    let engine_batch = batch.sign(&engine_signer).unwrap();
    assert!(ReceiptBatch::open(&rpl_batch, &rpl_policy).is_ok());
    assert!(ReceiptBatch::open(&engine_batch, &engine_policy).is_ok());
    assert!(matches!(
        ReceiptBatch::open(&engine_batch, &rpl_policy),
        Err(ReceiptError::MissingLogSignature)
    ));
    assert!(matches!(
        ReceiptBatch::open(&rpl_batch, &engine_policy),
        Err(ReceiptError::MissingLogSignature)
    ));

    // from_genesis is from_parts with RPL's binding (and the genesis's pin kind): the same
    // policy opens the same notes.
    let keys = TestKeys::new(ORIGIN, 3, 121);
    let g = keys.genesis(2);
    let p = g.params();
    let by_parts = WitnessPolicy::from_parts(
        LogBinding::rpl(g.origin(), g.pin()).unwrap(),
        &p.log_keys,
        &p.witnesses,
        p.k,
        &p.timestamp_authorities,
        p.k_tsa,
        p.bootstrap,
    )
    .unwrap()
    .with_tsa_pin_kind(g.tsa_pin_kind());
    let note = keys.note(2, &log_of(ORIGIN, &[7]).checkpoint(), &[0, 1], 5_000);
    assert_eq!(
        by_parts.open(&note).unwrap(),
        keys.policy(2).open(&note).unwrap()
    );
    assert_eq!(by_parts.policy_digest(), keys.policy(2).policy_digest());
}

#[test]
fn log_binding_validation_and_ctx_limit() {
    let pin = Hash([1; 32]);
    // 27 + 196 + 32 = 255 fits; one more byte doesn't.
    let fits = "o".repeat(255 - ENGINE_CTX_PREFIX.len() - 32);
    let b = LogBinding::new(ENGINE_CTX_PREFIX, ENGINE_KEY_ID_DOMAIN, &fits, pin).unwrap();
    assert_eq!(b.context().len(), 255);
    let key = composite_key(CODE3, 131);
    let signer = LogSigner::with_binding(b, key, rng(3));
    assert!(signer.sign_body(SignatureKind::Checkpoint, b"x\n").is_ok());
    let over = format!("{fits}o");
    for (prefix, domain, origin) in [
        (ENGINE_CTX_PREFIX, ENGINE_KEY_ID_DOMAIN, over.as_str()),
        (&b""[..], ENGINE_KEY_ID_DOMAIN, "o.example"),
        (ENGINE_CTX_PREFIX, &b""[..], "o.example"),
        (ENGINE_CTX_PREFIX, &b"stationhouse\x00key"[..], "o.example"),
        (ENGINE_CTX_PREFIX, ENGINE_KEY_ID_DOMAIN, ""),
        (ENGINE_CTX_PREFIX, ENGINE_KEY_ID_DOMAIN, "a b"),
        (ENGINE_CTX_PREFIX, ENGINE_KEY_ID_DOMAIN, "a+b"),
        (ENGINE_CTX_PREFIX, ENGINE_KEY_ID_DOMAIN, "a\u{1}b"),
    ] {
        assert!(
            matches!(
                LogBinding::new(prefix, domain, origin, pin),
                Err(CompositeError::InvalidBinding(_))
            ),
            "{origin:?}"
        );
    }
    // The RPL binding's longest origin (128 bytes) gives a 179-byte ctx.
    let rpl = LogBinding::rpl(&"o".repeat(128), pin).unwrap();
    assert_eq!(rpl.context().len(), 179);
}

#[test]
fn bootstrap_phase_rules_from_parts() {
    use BootstrapPhase::{TimestampAuthority as Tsa, Unattested, Witnessed};
    let pk = composite_key(CODE3, 141).public_key().clone();
    let witnesses: Vec<GenesisWitness> = (0..3u8)
        .map(|i| GenesisWitness {
            name: format!("w{i}.example"),
            alg: WitnessAlg::SubtreeV1MlDsa44,
            key: mldsa44_public(&mldsa44_key(0x90 + i)),
        })
        .collect();
    let tsas = common::tsas();
    let parts = |w: &[GenesisWitness], k: u16, t: &[TimestampAuthority], k_tsa: u16, phase| {
        WitnessPolicy::from_parts(
            engine_binding("p.example", Hash([2; 32])),
            std::slice::from_ref(&pk),
            w,
            k,
            t,
            k_tsa,
            phase,
        )
    };
    let ok = [
        parts(&[], 0, &[], 0, Unattested),
        parts(&[], 0, &tsas, 3, Tsa),
        parts(&witnesses, 2, &[], 0, Witnessed),
        parts(&witnesses, 3, &tsas, 3, Witnessed),
    ];
    for r in ok {
        assert!(r.is_ok(), "{r:?}");
    }
    let bad = [
        parts(&[], 0, &tsas, 3, Unattested), // unattested with authorities
        parts(&witnesses, 2, &[], 0, Unattested), // unattested with witnesses
        parts(&[], 0, &[], 0, Tsa),          // TSA phase without authorities
        parts(&[], 0, &tsas, 2, Tsa),        // k_tsa below the hard bound
        parts(&[], 0, &tsas, 4, Tsa),        // k_tsa above m
        parts(&[], 0, &[], 0, Witnessed),    // witnessed with k = 0
        parts(&witnesses, 1, &[], 0, Witnessed), // 2k <= n
        parts(&witnesses, 4, &[], 0, Witnessed), // k > n
    ];
    for r in bad {
        assert!(matches!(r, Err(WitnessError::InvalidPolicy(_))), "{r:?}");
    }
    assert!(matches!(
        WitnessPolicy::from_parts(
            engine_binding("p.example", Hash([2; 32])),
            &[],
            &[],
            0,
            &[],
            0,
            Unattested
        ),
        Err(WitnessError::InvalidPolicy(_))
    ));
    let composite_witness = [GenesisWitness {
        name: "c.example".into(),
        alg: WitnessAlg::Composite(CODE1),
        key: composite_key(CODE1, 5).public_key().as_bytes().to_vec(),
    }];
    assert!(matches!(
        parts(&composite_witness, 1, &[], 0, Witnessed),
        Err(WitnessError::UnsupportedWitnessAlgorithm(_))
    ));
}

#[test]
fn bootstrap_phase_rules_genesis() {
    use BootstrapPhase::{TimestampAuthority as Tsa, Unattested, Witnessed};
    // A genesis: the first two rules apply, and it can't start unattested.
    let base = vector_genesis().params().clone();
    check_genesis(
        GenesisParams {
            witnesses: Vec::new(),
            k: 0,
            timestamp_authorities: Vec::new(),
            k_tsa: 0,
            bootstrap: Unattested,
            ..base.clone()
        },
        false,
    );
    check_genesis(
        GenesisParams {
            timestamp_authorities: Vec::new(),
            k_tsa: 0,
            bootstrap: Tsa,
            ..base.clone()
        },
        false,
    );
    check_genesis(
        GenesisParams {
            bootstrap: Tsa,
            ..base.clone()
        },
        false, // the TSA phase has no witnesses
    );
    check_genesis(
        GenesisParams {
            witnesses: Vec::new(),
            k: 0,
            bootstrap: Tsa,
            ..base.clone()
        },
        true,
    );
    check_genesis(
        GenesisParams {
            witnesses: Vec::new(),
            k: 0,
            bootstrap: Witnessed,
            ..base.clone()
        },
        false,
    );
    assert_eq!(Unattested.code(), None);
    assert_eq!(Tsa.code(), Some(1));
    assert_eq!(Witnessed.code(), Some(2));
}

// =========================================================================
// Review fixes (M1–M4, m1–m7)
// =========================================================================

#[test]
fn genesis_decoding_bounds_allocation_and_size() {
    // 7 bytes claiming 65 535 witnesses: refused as truncated, without reserving for them.
    assert_eq!(
        Genesis::from_bytes(&[0x02, 0x01, b'a', 0x00, 0x00, 0xff, 0xff]),
        Err(GenesisError::Truncated)
    );
    assert_eq!(
        Genesis::from_bytes(&[0x02, 0x01, b'a', 0xff, 0xff]),
        Err(GenesisError::Truncated)
    );
    // Longer than one entry: refused right after the format byte.
    let mut big = vec![0x02];
    big.resize(65_536, 0);
    assert!(matches!(
        Genesis::from_bytes(&big),
        Err(GenesisError::InvalidPolicy(_))
    ));
    big[0] = 1;
    assert_eq!(
        Genesis::from_bytes(&big),
        Err(GenesisError::UnsupportedFormat(1))
    );
}

#[test]
fn duplicate_witness_keys_and_tsa_certificates_are_rejected() {
    let base = vector_genesis().params().clone();
    let mut same_key = base.clone();
    same_key.witnesses[1].key = same_key.witnesses[0].key.clone();
    check_genesis(same_key.clone(), false);
    let mut same_cert = base.clone();
    same_cert.timestamp_authorities[2].pins = same_cert.timestamp_authorities[0].pins.clone();
    check_genesis(same_cert, false);
    // from_parts too.
    let binding = engine_binding("d.example", Hash([3; 32]));
    assert!(matches!(
        WitnessPolicy::from_parts(
            binding,
            &same_key.log_keys,
            &same_key.witnesses,
            2,
            &[],
            0,
            BootstrapPhase::Witnessed
        ),
        Err(WitnessError::InvalidPolicy(_))
    ));
}

#[test]
fn names_with_control_characters_and_binding_delimiters() {
    let mut bad = vector_genesis().params().clone();
    bad.witnesses[0].name = "w0\u{1}.example".into();
    check_genesis(bad, false);
    let mut bad = vector_genesis().params().clone();
    bad.witnesses[0].name = "w0\u{7f}.example".into();
    check_genesis(bad, false);
    // parse_vkey refuses a control character in the name.
    let key = vector_key(CODE1);
    let name = KeyName::new("v\u{1}.example".into()).unwrap();
    assert!(matches!(
        parse_vkey(&encode_vkey(&name, key.public_key())),
        Err(CompositeError::MalformedVerifierKey(_))
    ));
    // The binding: a prefix ends with '/', an origin doesn't start with one.
    let pin = Hash([4; 32]);
    assert!(matches!(
        LogBinding::new(
            b"stationhouse/engine-tlog/1",
            ENGINE_KEY_ID_DOMAIN,
            "o.example",
            pin
        ),
        Err(CompositeError::InvalidBinding(_))
    ));
    assert!(matches!(
        LogBinding::new(ENGINE_CTX_PREFIX, ENGINE_KEY_ID_DOMAIN, "/o.example", pin),
        Err(CompositeError::InvalidBinding(_))
    ));
    check_genesis(
        GenesisParams {
            origin: "/o.example".into(),
            ..vector_genesis().params().clone()
        },
        false,
    );
}

#[test]
fn receipt_status_compares_the_whole_binding() {
    // Two tenants sharing origin and pin, separated by prefix and key-ID domain.
    let origin = "shared.example/log";
    let pin = record_hash(b"shared leaf 0");
    let key = composite_key(CODE3, 151);
    let pk = key.public_key().clone();
    let rpl_policy = unattested(LogBinding::rpl(origin, pin).unwrap(), &pk);
    let engine_policy = unattested(engine_binding(origin, pin), &pk);
    let rpl_signer = LogSigner::with_binding(
        LogBinding::rpl(origin, pin).unwrap(),
        composite_key(CODE3, 151),
        rng(1),
    );
    let engine_signer = LogSigner::with_binding(engine_binding(origin, pin), key, rng(2));

    let log = log_of(origin, &[1, 2]);
    let tree = BatchTree::new(&[log.leaf_hash(1)]).unwrap();
    let note = tree.batch(origin, 1, 10, 20).sign(&rpl_signer).unwrap();
    let receipt = Receipt::open(&note, 1, log.leaf_hash(1), &[], &rpl_policy).unwrap();
    assert_eq!(receipt.binding(), rpl_policy.binding());
    let inclusion = log.inclusion_proof(1, 2).unwrap();

    let rpl_cp = rpl_policy
        .open(&rpl_signer.sign_checkpoint(&log.checkpoint()).unwrap())
        .unwrap();
    let engine_cp = engine_policy
        .open(&engine_signer.sign_checkpoint(&log.checkpoint()).unwrap())
        .unwrap();
    assert_eq!(rpl_cp.genesis_pin(), engine_cp.genesis_pin());
    assert_eq!(
        receipt_status(&receipt, &rpl_cp, Some(&inclusion), 1_000, 0),
        ReceiptStatus::Included
    );
    // Another tenant's checkpoint: Pending, whether it would include or be overdue.
    assert_eq!(
        receipt_status(&receipt, &engine_cp, Some(&inclusion), 1_000, 0),
        ReceiptStatus::Pending
    );
    assert_eq!(
        receipt_status(&receipt, &engine_cp, None, 1_000, 0),
        ReceiptStatus::Pending
    );
    // Proofs longer than 64 hashes are refused before they are copied.
    let oversized_proof = vec![Hash([0; 32]); 65];
    assert!(matches!(
        Receipt::open(&note, 1, log.leaf_hash(1), &oversized_proof, &rpl_policy),
        Err(ReceiptError::InvalidProof)
    ));
    assert_eq!(
        receipt_status(&receipt, &rpl_cp, Some(&oversized_proof), 0, 0),
        ReceiptStatus::Pending
    );
}

#[test]
fn oversized_notes_are_refused_early() {
    let keys = TestKeys::new(ORIGIN, 0, 161);
    let policy = keys.policy_v1();
    // A checkpoint text past 65 535 bytes (long extension lines) can't carry a log signature.
    let cp = log_of(ORIGIN, &[1]).checkpoint();
    let ext = "x".repeat(1000);
    let exts: Vec<&str> = (0..70).map(|_| ext.as_str()).collect();
    let text = tlog_checkpoint::CheckpointText::new(ORIGIN, cp.size, cp.root, &exts)
        .unwrap()
        .to_bytes();
    assert!(text.len() > 65_535);
    let fake = NoteSignature::new(KeyName::new(ORIGIN.into()).unwrap(), 1, vec![0; 64]);
    let note = Note::new(&text, std::slice::from_ref(&fake))
        .unwrap()
        .to_bytes();
    assert!(matches!(
        policy.open(&note),
        Err(WitnessError::MalformedCheckpoint)
    ));
    // A batch text of many short lines is refused without collecting them.
    let many = format!("rpl-receipt-batch/v1\n{}", "\n".repeat(100_000));
    assert!(matches!(
        ReceiptBatch::from_text(many.as_bytes()),
        Err(ReceiptError::MalformedBatch)
    ));
    let lines = format!(
        "rpl-receipt-batch/v1\n{ORIGIN}\n0\n1\n{}\n7\n8\n",
        "A".repeat(44)
    );
    assert!(ReceiptBatch::from_text(lines.as_bytes()).is_err());
}

#[test]
fn from_parts_parity_helpers() {
    let keys = TestKeys::new(ORIGIN, 0, 171);
    let g = keys.genesis(0);
    let policy = keys.policy_v1();
    assert_eq!(policy.timestamp_authorities(), g.timestamp_authorities());
    assert_eq!(policy.k_tsa(), 3);
    // LogBinding::is_entry_zero_of, for a tenant without a Genesis.
    let pin = record_hash(b"the engine's leaf 0");
    let binding = engine_binding("e.example", pin);
    let mut log = MemLog::new("e.example");
    log.append(b"the engine's leaf 0");
    log.append(b"x");
    let cp = log.checkpoint();
    let proof = log.inclusion_proof(0, 2).unwrap();
    assert!(binding.is_entry_zero_of(&cp, &proof));
    assert!(!engine_binding("e.example", Hash([0; 32])).is_entry_zero_of(&cp, &proof));
    assert!(!binding.is_entry_zero_of(&cp, &vec![Hash([0; 32]); 65]));
    assert!(!g.is_entry_zero_of(&cp, &vec![Hash([0; 32]); 65]));
    // from_vkey: the key's name must be the binding's origin.
    let key = composite_key(CODE3, 171);
    let other = KeyName::new("not-the-origin.example".into()).unwrap();
    assert!(matches!(
        CompositeNoteVerifier::from_vkey(
            &encode_vkey(&other, key.public_key()),
            SignatureKind::Checkpoint,
            &binding
        ),
        Err(CompositeError::NameMismatch { .. })
    ));
    let own = KeyName::new("e.example".into()).unwrap();
    assert!(
        CompositeNoteVerifier::from_vkey(
            &encode_vkey(&own, key.public_key()),
            SignatureKind::Checkpoint,
            &binding
        )
        .is_ok()
    );
    // Re-exported signed-note types.
    let _: Option<rpl_tlog::NoteSignature> = None;
    let _: Option<rpl_tlog::NoteError> = None;
    let _: Option<rpl_tlog::Note> = None;
}

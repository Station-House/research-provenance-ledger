//! Tests for v0.2.0 fixes (B1–B7, M1–M7, Minors 1–7) and mutation coverage.

use base64::{Engine, prelude::BASE64_STANDARD};
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rpl_tlog::{
    Alarm, Checkpoint, ClientState, CompareError, CompareVerdict, ConsistencyProofs,
    CosignedCheckpoint, EMPTY_HASH, Gate, Hash, KeyName, ProofCache, Receipt, ReceiptError,
    ReceiptStatus, ServeOutcome, TileError, WitnessError, WitnessPolicy,
    checkpoint::verify_extends,
    client::{consistent, extends},
    memlog::MemLog,
    mirror::git_entry_path,
    receipt_status,
    tiles::TileSet,
    time::committed_before,
};
use signed_note::{
    Ed25519NoteSigner, Ed25519NoteVerifier, Note, NoteSignature, SignatureType, compute_key_id,
    new_encoded_ed25519_verifier_key,
};
use tlog_checkpoint::{CheckpointSigner, CheckpointText, Ed25519CheckpointSigner};
use tlog_cosignature::CosignatureV1CheckpointSigner;

const ORIGIN: &str = "example.org/rpl-test-log";
const OTHER_ORIGIN: &str = "other.example/log";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn encode_cosig_vkey(name: &KeyName, sk: &SigningKey) -> String {
    let pk = sk.verifying_key().to_bytes();
    let id = compute_key_id(name, &[SignatureType::CosignatureV1 as u8], pk.as_slice());
    let mut raw = vec![SignatureType::CosignatureV1 as u8];
    raw.extend_from_slice(&pk);
    format!("{name}+{id:08x}+{}", BASE64_STANDARD.encode(raw))
}

fn log_of(origin: &str, entries: &[u8]) -> MemLog {
    let mut log = MemLog::new(origin);
    for e in entries {
        log.append(&[*e]);
    }
    log
}

struct TestKeys {
    origin: String,
    log: Ed25519CheckpointSigner,
    log_note_signer: Ed25519NoteSigner,
    log_vkey: String,
    witnesses: Vec<CosignatureV1CheckpointSigner>,
    witness_sks: Vec<SigningKey>,
    witness_vkeys: Vec<String>,
}

impl TestKeys {
    fn new(origin: &str, n: usize, seed_base: u8) -> Self {
        let log_name = KeyName::new(origin.into()).unwrap();
        let log_sk = key(seed_base);
        let log_vkey = new_encoded_ed25519_verifier_key(&log_name, &log_sk.verifying_key());
        let log = Ed25519CheckpointSigner::new(log_name.clone(), log_sk.clone());
        let log_note_signer = Ed25519NoteSigner::new(log_name, log_sk);
        let mut witnesses = Vec::with_capacity(n);
        let mut witness_sks = Vec::with_capacity(n);
        let mut witness_vkeys = Vec::with_capacity(n);
        for i in 0..n {
            let name = KeyName::new(format!("w{i}.example")).unwrap();
            let sk = key(seed_base + 10 + u8::try_from(i).unwrap());
            witness_vkeys.push(encode_cosig_vkey(&name, &sk));
            witnesses.push(CosignatureV1CheckpointSigner::new(name, sk.clone()));
            witness_sks.push(sk);
        }
        Self {
            origin: origin.to_owned(),
            log,
            log_note_signer,
            log_vkey,
            witnesses,
            witness_sks,
            witness_vkeys,
        }
    }

    fn policy(&self, k: usize) -> WitnessPolicy {
        let w: Vec<&str> = self.witness_vkeys.iter().map(String::as_str).collect();
        WitnessPolicy::from_vkeys(&self.origin, &[&self.log_vkey], &w, k).unwrap()
    }

    fn policy_v1(&self) -> WitnessPolicy {
        WitnessPolicy::from_vkeys(&self.origin, &[&self.log_vkey], &[], 0).unwrap()
    }

    fn issued(&self, cp: &Checkpoint) -> CosignedCheckpoint {
        let text = CheckpointText::new(&cp.origin, cp.size, cp.root, &[]).unwrap();
        let sig = self.log.sign(0, &text).unwrap();
        let bytes = Note::new(&text.to_bytes(), &[sig]).unwrap().to_bytes();
        self.policy_v1().open(&bytes).unwrap()
    }

    fn cosigned(&self, cp: &Checkpoint, cosigners: &[usize], time_ms: u64) -> CosignedCheckpoint {
        let text = CheckpointText::new(&cp.origin, cp.size, cp.root, &[]).unwrap();
        let mut sigs = vec![self.log.sign(time_ms, &text).unwrap()];
        for &i in cosigners {
            sigs.push(self.witnesses[i].sign(time_ms, &text).unwrap());
        }
        let bytes = Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes();
        self.policy(cosigners.len()).open(&bytes).unwrap()
    }
}

// =========================================================================
// B1: committed_before 999 ms truncation, strict <, and overflow
// =========================================================================

#[test]
fn b1_committed_before_strict_and_truncation_and_overflow() {
    let keys = TestKeys::new(ORIGIN, 3, 1);
    let cp_raw = log_of(ORIGIN, &[1]).checkpoint();
    // Signed at 100_999 ms -> cosignature/v1 stores 100 s -> 100_000 ms.
    let cp = keys.cosigned(&cp_raw, &[0, 1], 100_999);
    assert_eq!(cp.latest_cosign_time(), Some(100_000));

    // Upper bound on witness clock is 100_999. With margin 5_000, bound = 105_999.
    // Must be strictly `< deadline`.
    assert_eq!(committed_before(&cp, 105_000, 5_000), Some(false));
    assert_eq!(committed_before(&cp, 105_999, 5_000), Some(false));
    assert_eq!(committed_before(&cp, 106_000, 5_000), Some(true));

    // Overflow in `t + 999 + margin_ms` gives Some(false), never Some(true).
    assert_eq!(committed_before(&cp, u64::MAX, u64::MAX), Some(false));
    assert_eq!(
        committed_before(&cp, u64::MAX, u64::MAX - 100_999),
        Some(false)
    );
    assert_eq!(
        committed_before(&cp, u64::MAX, u64::MAX - 101_000),
        Some(true)
    );

    // Unwitnessed returns None.
    let unwitnessed = keys.issued(&cp_raw);
    assert_eq!(committed_before(&unwitnessed, u64::MAX, 0), None);
}

// =========================================================================
// B2: crafted huge cosignature/v1 timestamp must not panic or wrap
// =========================================================================

fn craft_cosig_v1_sig(
    name: &KeyName,
    sk: &SigningKey,
    text: &CheckpointText,
    ts_secs: u64,
) -> NoteSignature {
    let vk = sk.verifying_key();
    let id = compute_key_id(
        name,
        &[SignatureType::CosignatureV1 as u8],
        vk.to_bytes().as_slice(),
    );
    let mut msg = format!("cosignature/v1\ntime {ts_secs}\n").into_bytes();
    msg.extend(text.to_bytes());
    let sig = sk.sign(&msg);
    let mut payload = Vec::with_capacity(72);
    payload.extend_from_slice(&ts_secs.to_be_bytes());
    payload.extend_from_slice(&sig.to_bytes());
    NoteSignature::new(name.clone(), id, payload)
}

#[test]
fn b2_crafted_overflowing_timestamp_is_skipped_not_panicking() {
    let keys = TestKeys::new(ORIGIN, 3, 1);
    let policy = keys.policy(2);
    let cp_raw = log_of(ORIGIN, &[7]).checkpoint();
    let text = CheckpointText::new(ORIGIN, cp_raw.size, cp_raw.root, &[]).unwrap();

    // Smallest u64 seconds value that overflows `ts * 1000`.
    let huge_ts = (u64::MAX / 1000) + 1;
    let w2_name = KeyName::new("w2.example".into()).unwrap();
    let bad_sig = craft_cosig_v1_sig(&w2_name, &keys.witness_sks[2], &text, huge_ts);

    // With 2 honest witnesses + 1 overflowing witness: opens cleanly, skipping w2.
    let sigs = vec![
        keys.log.sign(0, &text).unwrap(),
        bad_sig.clone(),
        keys.witnesses[0].sign(10_000, &text).unwrap(),
        keys.witnesses[1].sign(20_000, &text).unwrap(),
    ];
    let note_bytes = Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes();
    let opened = policy.open(&note_bytes).unwrap();
    assert_eq!(opened.cosign_times().len(), 2);
    assert_eq!(opened.latest_cosign_time(), Some(20_000));
    assert_eq!(opened.invalid_signers(), &["w2.example"]);

    // With only 1 honest witness + 1 overflowing witness: rejected as insufficient.
    let sigs_short = vec![
        keys.log.sign(0, &text).unwrap(),
        bad_sig,
        keys.witnesses[0].sign(10_000, &text).unwrap(),
    ];
    let note_short = Note::new(&text.to_bytes(), &sigs_short).unwrap().to_bytes();
    assert!(matches!(
        policy.open(&note_short).unwrap_err(),
        WitnessError::InsufficientCosignatures { have: 1, need: 2 }
    ));
}

// =========================================================================
// B3: ClientState::gate records sticky Alarm::Clash
// =========================================================================

#[test]
fn b3_gate_records_sticky_clash() {
    let keys = TestKeys::new(ORIGIN, 0, 1);
    let a = log_of(ORIGIN, &[0]);
    let b = log_of(ORIGIN, &[1]);
    let world = [a.clone(), b.clone()];
    let cp_a = keys.issued(&a.checkpoint());
    let cp_b = keys.issued(&b.checkpoint());

    let mut runner = ClientState::new(ORIGIN);
    runner
        .compare(0, std::slice::from_ref(&cp_a), &world[..])
        .unwrap();

    // Branch B clashes against mirrored branch A -> Refused AND alarm recorded.
    assert!(matches!(
        runner.gate(&cp_b, &world[..]).unwrap(),
        Gate::Refuse(Alarm::Clash { .. })
    ));
    assert!(runner.is_alarmed());
    assert_eq!(runner.alarms().len(), 1);

    // Subsequent gate on previously valid branch A must now also refuse!
    assert!(matches!(
        runner.gate(&cp_a, &world[..]).unwrap(),
        Gate::Refuse(Alarm::Clash { .. })
    ));
    // Persisted snapshot retains the sticky alarm.
    let restored = ClientState::restore(runner.snapshot());
    assert_eq!(restored.alarms().len(), 1);
    assert!(restored.is_alarmed());

    // Clash when decision checkpoint is LARGER than mirror_max also records sticky Clash.
    let b_long = log_of(ORIGIN, &[1, 1, 1]);
    let world2 = [a.clone(), b_long.clone()];
    let mut runner2 = ClientState::new(ORIGIN);
    runner2
        .compare(0, std::slice::from_ref(&cp_a), &world2[..])
        .unwrap();
    let cp_b_long = keys.issued(&b_long.checkpoint());
    assert!(matches!(
        runner2.gate(&cp_b_long, &world2[..]).unwrap(),
        Gate::Refuse(Alarm::Clash { .. })
    ));
    assert!(runner2.is_alarmed());
    assert!(matches!(
        runner2.gate(&cp_a, &world2[..]).unwrap(),
        Gate::Refuse(Alarm::Clash { .. })
    ));
}

// =========================================================================
// B4: Compact hash chain pin, incremental compare, CompareError, planners
// =========================================================================

#[test]
fn b4_incremental_compare_and_chain_pin_and_range_errors() {
    let keys = TestKeys::new(ORIGIN, 0, 1);
    let log = log_of(ORIGIN, &[1, 2, 3, 4, 5]);
    let m: Vec<CosignedCheckpoint> = (1..=5)
        .map(|s| keys.issued(&log.checkpoint_at(s)))
        .collect();

    let mut c = ClientState::new(ORIGIN);
    assert_eq!(c.origin(), ORIGIN);
    assert_eq!(c.mirror_len(), 0);
    assert_eq!(c.mirror_head(), None);
    assert_eq!(c.mirror_chain(), [0u8; 32]);

    // start > 0 when nothing is pinned -> caller Range error, not an alarm.
    assert!(matches!(
        c.compare(1, &m[1..2], &log),
        Err(CompareError::Range {
            start: 1,
            entries_len: 1,
            pinned_len: 0
        })
    ));
    assert!(!c.is_alarmed());

    // Initial full compare of entries 0..3.
    c.serve(&m[1], 100, &log).unwrap();
    assert_eq!(
        c.compare(0, &m[0..3], &log).unwrap(),
        CompareVerdict::Verified
    );
    assert_eq!(c.mirror_len(), 3);
    assert_eq!(c.mirror_head(), Some(m[2].checkpoint()));
    assert_eq!(c.mirror_max(), Some(m[2].checkpoint()));
    assert_ne!(c.mirror_chain(), [0u8; 32]);

    // start == mirror_len does not cover mirror_len - 1 -> Range error.
    assert!(matches!(
        c.compare(3, &m[3..5], &log),
        Err(CompareError::Range {
            start: 3,
            entries_len: 2,
            pinned_len: 3
        })
    ));
    // start > mirror_len -> Range error.
    assert!(matches!(
        c.compare(4, &m[4..5], &log),
        Err(CompareError::Range {
            start: 4,
            entries_len: 1,
            pinned_len: 3
        })
    ));
    // entries not reaching mirror_len - 1 -> Range error.
    assert!(matches!(
        c.compare(1, &m[1..2], &log),
        Err(CompareError::Range {
            start: 1,
            entries_len: 1,
            pinned_len: 3
        })
    ));
    assert!(!c.is_alarmed());

    // Incremental fetch starting at pinned head (mirror_len - 1 = 2) succeeds and extends chain.
    c.serve(&m[4], 200, &log).unwrap();
    let start = c.mirror_len().saturating_sub(1);
    assert_eq!(start, 2);
    assert_eq!(
        c.compare(start, &m[2..5], &log).unwrap(),
        CompareVerdict::Verified
    );
    assert_eq!(c.mirror_len(), 5);
    assert_eq!(c.mirror_head(), Some(m[4].checkpoint()));

    // Verify incremental chain matches a fresh client's full compare(0, &m[0..5]).
    let mut fresh = ClientState::new(ORIGIN);
    fresh.compare(0, &m[0..5], &log).unwrap();
    assert_eq!(c.mirror_chain(), fresh.mirror_chain());
    assert_eq!(c.mirror_head(), fresh.mirror_head());
    assert_eq!(c.mirror_len(), fresh.mirror_len());

    // Full check catches an earlier (non-head) entry modification via mirror_chain!
    let mut tampered = m.clone();
    tampered[0] = m[1].clone();
    let mut c_full = c.clone();
    assert!(matches!(
        c_full.compare(0, &tampered, &log).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorRewritten {
            pinned_len: 5,
            len: 5
        })
    ));

    // Partial check catches a changed head!
    let mut c_partial = c.clone();
    assert!(matches!(
        c_partial.compare(4, &[m[3].clone()], &log).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorRewritten {
            pinned_len: 5,
            len: 5
        })
    ));
}

#[test]
fn b4_compare_plan_and_serve_plan_and_gate_plan_eliminate_missing_proof() {
    let keys = TestKeys::new(ORIGIN, 0, 1);
    let log = log_of(ORIGIN, &[10, 20, 30, 40, 50]);
    let cp0 = keys.issued(&Checkpoint::genesis(ORIGIN));
    let cp1 = keys.issued(&log.checkpoint_at(1));
    let cp2 = keys.issued(&log.checkpoint_at(2));
    let cp3 = keys.issued(&log.checkpoint_at(3));
    let cp5 = keys.issued(&log.checkpoint_at(5));

    let mut c = ClientState::new(ORIGIN);

    // serve_plan from genesis needs no proof.
    assert_eq!(c.serve_plan(&cp2), []);
    assert_eq!(
        c.serve(&cp2, 100, &ProofCache::default()).unwrap(),
        ServeOutcome::Accepted
    );

    // serve_plan for equal size needs no proof.
    assert_eq!(c.serve_plan(&cp2), []);

    // serve_plan for larger checkpoint plans (cp2, cp3).
    let plan = c.serve_plan(&cp3);
    assert_eq!(plan.len(), 1);
    let mut cache = ProofCache::default();
    for mp in &plan {
        let proof = log.consistency_proof(&mp.old, &mp.new).unwrap();
        cache.insert(&mp.old, &mp.new, proof);
    }
    assert_eq!(c.serve(&cp3, 200, &cache).unwrap(), ServeOutcome::Accepted);

    // serve_plan for stale smaller checkpoint plans (cp1, cp3).
    let stale_plan = c.serve_plan(&cp1);
    assert_eq!(stale_plan.len(), 1);
    let mut stale_cache = ProofCache::default();
    for mp in &stale_plan {
        let proof = log.consistency_proof(&mp.old, &mp.new).unwrap();
        stale_cache.insert(&mp.old, &mp.new, proof);
    }
    assert_eq!(
        c.serve(&cp1, 250, &stale_cache).unwrap(),
        ServeOutcome::Stale
    );

    // compare_plan over mixed sizes including size 0, equal sizes, out-of-order smaller, and growth.
    let mirror = vec![
        cp0.clone(),
        cp2.clone(),
        cp2.clone(),
        cp1.clone(),
        cp5.clone(),
        cp3.clone(),
    ];
    let cplan = c.compare_plan(0, &mirror);
    // Size 0 and equal sizes must be skipped.
    assert!(
        cplan
            .iter()
            .all(|mp| mp.old.size > 0 && mp.old.size < mp.new.size)
    );
    let mut compare_cache = ProofCache::default();
    for mp in &cplan {
        let proof = log.consistency_proof(&mp.old, &mp.new).unwrap();
        compare_cache.insert(&mp.old, &mp.new, proof);
    }
    // Single compare call succeeds with ZERO MissingProof errors!
    assert_eq!(
        c.compare(0, &mirror, &compare_cache).unwrap(),
        CompareVerdict::Verified
    );

    // gate_plan for cp2 vs mirror_max(cp5) fills ProofCache in one shot.
    let gplan = c.gate_plan(&cp2);
    assert_eq!(gplan.len(), 1);
    let mut gcache = ProofCache::default();
    for mp in &gplan {
        let proof = log.consistency_proof(&mp.old, &mp.new).unwrap();
        gcache.insert(&mp.old, &mp.new, proof);
    }
    assert_eq!(c.gate(&cp2, &gcache).unwrap(), Gate::Act);
}

// =========================================================================
// B5 & Minor 1: TileSet::{contains, get} and TileError
// =========================================================================

#[test]
fn b5_tileset_contains_get_and_tile_error() {
    let mut set = TileSet::default();
    assert!(!set.contains("tile/0/000"));
    assert_eq!(set.get("tile/0/000"), None);

    set.insert("tile/0/000".into(), vec![1, 2, 3]);
    assert!(set.contains("tile/0/000"));
    assert_eq!(set.get("tile/0/000"), Some(&[1, 2, 3][..]));

    let err = TileError::MissingTile("tile/0/001".into());
    assert!(err.to_string().contains("tile/0/001"));
    let _: &dyn std::error::Error = &err;
}

// =========================================================================
// B6: Send + Sync, key rotation, from_vkeys, validation, Debug & accessors
// =========================================================================

#[test]
fn b6_witness_policy_send_sync_rotation_and_vkeys() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<WitnessPolicy>();
    assert_send_sync::<CosignedCheckpoint>();

    // Two log keys (rotation), and witness w0 with two rotated keys + w1 + w2 (n = 3, k = 2).
    let log_name = KeyName::new(ORIGIN.into()).unwrap();
    let log_sk1 = key(1);
    let log_sk2 = key(2);
    let log_vkey1 = new_encoded_ed25519_verifier_key(&log_name, &log_sk1.verifying_key());
    let log_vkey2 = new_encoded_ed25519_verifier_key(&log_name, &log_sk2.verifying_key());

    let w0_name = KeyName::new("w0.example".into()).unwrap();
    let w1_name = KeyName::new("w1.example".into()).unwrap();
    let w2_name = KeyName::new("w2.example".into()).unwrap();
    let w0_sk1 = key(10);
    let w0_sk2 = key(11);
    let w1_sk = key(12);
    let w2_sk = key(13);

    let policy = WitnessPolicy::from_vkeys(
        ORIGIN,
        &[&log_vkey1, &log_vkey2],
        &[
            &encode_cosig_vkey(&w0_name, &w0_sk1),
            &encode_cosig_vkey(&w0_name, &w0_sk2),
            &encode_cosig_vkey(&w1_name, &w1_sk),
            &encode_cosig_vkey(&w2_name, &w2_sk),
        ],
        2,
    )
    .unwrap();
    assert_eq!(policy.origin(), ORIGIN);
    assert_eq!(policy.k(), 2);
    assert_eq!(policy.n(), 3); // distinct witness names!
    assert!(format!("{policy:?}").contains(ORIGIN));

    let cp = log_of(ORIGIN, &[1]).checkpoint();
    let text = CheckpointText::new(ORIGIN, cp.size, cp.root, &[]).unwrap();
    let log_signer1 = Ed25519CheckpointSigner::new(log_name.clone(), log_sk1);
    let log_signer2 = Ed25519CheckpointSigner::new(log_name, log_sk2);
    let w0_signer_a = CosignatureV1CheckpointSigner::new(w0_name.clone(), w0_sk1);
    let w0_signer_b = CosignatureV1CheckpointSigner::new(w0_name, w0_sk2);
    let w1_signer = CosignatureV1CheckpointSigner::new(w1_name, w1_sk);

    // w0 signing with BOTH rotated keys still counts only ONCE!
    let note_w0_only = Note::new(
        &text.to_bytes(),
        &[
            log_signer1.sign(0, &text).unwrap(),
            w0_signer_a.sign(10_000, &text).unwrap(),
            w0_signer_b.sign(20_000, &text).unwrap(),
        ],
    )
    .unwrap()
    .to_bytes();
    assert!(matches!(
        policy.open(&note_w0_only).unwrap_err(),
        WitnessError::InsufficientCosignatures { have: 1, need: 2 }
    ));

    // Rotated log key #2 + rotated witness key w0_signer_b + w1_signer opens cleanly!
    let note_rotated = Note::new(
        &text.to_bytes(),
        &[
            log_signer2.sign(0, &text).unwrap(),
            w0_signer_b.sign(20_000, &text).unwrap(),
            w1_signer.sign(15_000, &text).unwrap(),
        ],
    )
    .unwrap()
    .to_bytes();
    let opened = policy.open(&note_rotated).unwrap();
    assert_eq!(opened.latest_cosign_time(), Some(20_000));
    assert_eq!(opened.invalid_signers(), &[] as &[String]);

    // When the same witness signs with two keys at different timestamps, max timestamp is kept
    // regardless of line order (conservative for committed_before).
    let note_dual_ab = Note::new(
        &text.to_bytes(),
        &[
            log_signer1.sign(0, &text).unwrap(),
            w0_signer_a.sign(10_000, &text).unwrap(),
            w0_signer_b.sign(25_000, &text).unwrap(),
            w1_signer.sign(15_000, &text).unwrap(),
        ],
    )
    .unwrap()
    .to_bytes();
    let note_dual_ba = Note::new(
        &text.to_bytes(),
        &[
            log_signer1.sign(0, &text).unwrap(),
            w0_signer_b.sign(25_000, &text).unwrap(),
            w0_signer_a.sign(10_000, &text).unwrap(),
            w1_signer.sign(15_000, &text).unwrap(),
        ],
    )
    .unwrap()
    .to_bytes();
    assert_eq!(
        policy.open(&note_dual_ab).unwrap().cosign_times()["w0.example"],
        25_000
    );
    assert_eq!(
        policy.open(&note_dual_ba).unwrap().cosign_times()["w0.example"],
        25_000
    );
}

#[test]
fn b6_witness_policy_validation() {
    let log_name = KeyName::new(ORIGIN.into()).unwrap();
    let log_vkey1 = new_encoded_ed25519_verifier_key(&log_name, &key(1).verifying_key());

    // Invalid policy checks (B6, Minor 6, M7 mutant #10):
    // Empty origin and multi-line origin
    assert!(matches!(
        WitnessPolicy::from_vkeys("", &[&log_vkey1], &[], 0),
        Err(WitnessError::InvalidPolicy(_))
    ));
    assert!(matches!(
        WitnessPolicy::from_vkeys("a\nb", &[&log_vkey1], &[], 0),
        Err(WitnessError::InvalidPolicy(_))
    ));
    // Empty log keys
    assert!(matches!(
        WitnessPolicy::from_vkeys(ORIGIN, &[], &[], 0),
        Err(WitnessError::InvalidPolicy(_))
    ));
    // Duplicate log key
    assert!(matches!(
        WitnessPolicy::from_vkeys(ORIGIN, &[&log_vkey1, &log_vkey1], &[], 0),
        Err(WitnessError::InvalidPolicy(_))
    ));
    // Duplicate witness key
    let w1_encoded_vkey = encode_cosig_vkey(&KeyName::new("w1.example".into()).unwrap(), &key(12));
    assert!(matches!(
        WitnessPolicy::from_vkeys(
            ORIGIN,
            &[&log_vkey1],
            &[&w1_encoded_vkey, &w1_encoded_vkey],
            1
        ),
        Err(WitnessError::InvalidPolicy(_))
    ));
    // Witness shares log name
    let bad_witness_vk = encode_cosig_vkey(&KeyName::new(ORIGIN.into()).unwrap(), &key(99));
    assert!(matches!(
        WitnessPolicy::from_vkeys(ORIGIN, &[&log_vkey1], &[&bad_witness_vk], 1),
        Err(WitnessError::InvalidPolicy(_))
    ));
    // k > n
    assert!(matches!(
        WitnessPolicy::from_vkeys(ORIGIN, &[&log_vkey1], &[&w1_encoded_vkey], 2),
        Err(WitnessError::InvalidPolicy(_))
    ));
    // Malformed vkey
    assert!(matches!(
        WitnessPolicy::from_vkeys(ORIGIN, &["not-a-vkey"], &[], 0),
        Err(WitnessError::Note(_))
    ));
}

// =========================================================================
// B7: Empty tree must have EMPTY_HASH
// =========================================================================

#[test]
fn b7_empty_tree_requires_empty_hash() {
    let keys = TestKeys::new(ORIGIN, 0, 1);
    let log = log_of(ORIGIN, &[1, 2, 3]);
    let genesis = Checkpoint::genesis(ORIGIN);
    let bad_empty = Checkpoint {
        origin: ORIGIN.into(),
        size: 0,
        root: Hash([0xAB; 32]),
    };
    let cp1 = log.checkpoint_at(1);
    let cp3 = log.checkpoint_at(3);

    // WitnessPolicy::open rejects size 0 with non-EMPTY_HASH, accepts EMPTY_HASH.
    let bad_text = CheckpointText::new(ORIGIN, 0, bad_empty.root, &[]).unwrap();
    let bad_sig = keys.log.sign(0, &bad_text).unwrap();
    let bad_note = Note::new(&bad_text.to_bytes(), &[bad_sig])
        .unwrap()
        .to_bytes();
    assert!(matches!(
        keys.policy_v1().open(&bad_note).unwrap_err(),
        WitnessError::MalformedCheckpoint
    ));
    assert_eq!(keys.issued(&genesis).checkpoint().root, EMPTY_HASH);

    // verify_extends checks size-0 EMPTY_HASH and equal sizes with empty vs non-empty proof.
    assert!(verify_extends(&genesis, &genesis, &[]));
    assert!(verify_extends(&genesis, &cp1, &[]));
    assert!(!verify_extends(&bad_empty, &bad_empty, &[]));
    assert!(!verify_extends(&genesis, &bad_empty, &[]));
    assert!(!verify_extends(&bad_empty, &cp1, &[]));
    assert!(verify_extends(&cp1, &cp1, &[]));
    assert!(verify_extends(&cp3, &cp3, &[]));
    assert!(!verify_extends(&cp1, &cp1, &[EMPTY_HASH]));
    assert!(!verify_extends(&cp3, &cp3, &[EMPTY_HASH]));

    // client::extends enforces the exact same size-0 rules.
    assert!(extends(&genesis, &genesis, &log).unwrap());
    assert!(extends(&genesis, &cp1, &log).unwrap());
    assert!(!extends(&bad_empty, &bad_empty, &log).unwrap());
    assert!(!extends(&genesis, &bad_empty, &log).unwrap());
    assert!(!extends(&bad_empty, &cp1, &log).unwrap());
}

// =========================================================================
// M1: k-of-n fault tolerance over corrupted witness lines & order independence
// =========================================================================

#[test]
fn m1_corrupted_witness_line_skipped_order_independent_and_grease_ignored() {
    let keys = TestKeys::new(ORIGIN, 5, 1);
    let policy = keys.policy(4);
    let cp = log_of(ORIGIN, &[1]).checkpoint();
    let text = CheckpointText::new(ORIGIN, cp.size, cp.root, &[]).unwrap();

    let log_sig = keys.log.sign(0, &text).unwrap();
    let w0_valid = keys.witnesses[0].sign(10_000, &text).unwrap();
    let w1_valid = keys.witnesses[1].sign(20_000, &text).unwrap();
    let w2_valid = keys.witnesses[2].sign(30_000, &text).unwrap();
    let w3_valid = keys.witnesses[3].sign(40_000, &text).unwrap();
    let w4_orig = keys.witnesses[4].sign(50_000, &text).unwrap();

    // Corrupt w4's signature bytes.
    let mut bad_bytes = w4_orig.signature().to_vec();
    bad_bytes[70] ^= 0xFF;
    let w4_corrupt = NoteSignature::new(w4_orig.name().clone(), w4_orig.id(), bad_bytes);

    // Also add an unknown/grease signature line.
    let grease = NoteSignature::new(
        KeyName::new("grease.example".into()).unwrap(),
        0xDEAD_BEEF,
        vec![0x42; 64],
    );

    // Corrupted w4 before valid witnesses.
    let note_a = Note::new(
        &text.to_bytes(),
        &[
            w4_corrupt.clone(),
            grease.clone(),
            log_sig.clone(),
            w0_valid.clone(),
            w1_valid.clone(),
            w2_valid.clone(),
            w3_valid.clone(),
        ],
    )
    .unwrap()
    .to_bytes();
    let open_a = policy.open(&note_a).unwrap();
    assert_eq!(open_a.cosign_times().len(), 4);
    assert_eq!(open_a.latest_cosign_time(), Some(40_000));
    assert_eq!(open_a.invalid_signers(), &["w4.example"]);

    // Corrupted w0 before valid w0, plus w4 after: order does not matter!
    let mut bad_w0 = w0_valid.signature().to_vec();
    bad_w0[65] ^= 0x01;
    let w0_corrupt = NoteSignature::new(w0_valid.name().clone(), w0_valid.id(), bad_w0);
    let note_b = Note::new(
        &text.to_bytes(),
        &[
            w0_corrupt, w3_valid, w2_valid, w1_valid, w0_valid, log_sig, w4_corrupt, grease,
        ],
    )
    .unwrap()
    .to_bytes();
    let open_b = policy.open(&note_b).unwrap();
    assert_eq!(open_b.cosign_times(), open_a.cosign_times());
    assert_eq!(open_b.invalid_signers(), &["w0.example", "w4.example"]);
}

// =========================================================================
// M2: WrongLog in serve/compare/gate, sticky alarms in compare, checked rules
// =========================================================================

#[test]
fn m2_wrong_log_and_sticky_alarm_in_compare() {
    let keys_a = TestKeys::new(ORIGIN, 0, 1);
    let keys_b = TestKeys::new(OTHER_ORIGIN, 0, 50);
    let log_a = log_of(ORIGIN, &[1, 2]);
    let log_b = log_of(OTHER_ORIGIN, &[9]);
    let cp_primary = keys_a.issued(&log_a.checkpoint_at(1));
    let cp_foreign = keys_b.issued(&log_b.checkpoint());

    // WrongLog in serve.
    let mut c_serve = ClientState::new(ORIGIN);
    assert!(matches!(
        c_serve.serve(&cp_foreign, 100, &log_a).unwrap(),
        ServeOutcome::Alarm(Alarm::WrongLog { .. })
    ));
    assert!(c_serve.is_alarmed());

    // WrongLog in compare (even on the very first mirror entry at genesis!).
    let mut c_cmp = ClientState::new(ORIGIN);
    assert!(matches!(
        c_cmp
            .compare(0, std::slice::from_ref(&cp_foreign), &log_a)
            .unwrap(),
        CompareVerdict::Alarm(Alarm::WrongLog { .. })
    ));
    assert!(!c_cmp.checked()); // latest.size == 0 -> checked stays false!

    // WrongLog in gate.
    let mut c_gate = ClientState::new(ORIGIN);
    assert!(matches!(
        c_gate.gate(&cp_foreign, &log_a).unwrap(),
        Gate::Refuse(Alarm::WrongLog { .. })
    ));
    assert!(c_gate.is_alarmed());

    // Sticky MirrorFork prevents subsequent compare(&[cp_primary]) from returning Verified!
    let x = log_of(ORIGIN, &[0, 0]);
    let y = log_of(ORIGIN, &[0, 1]);
    let world = [x.clone(), y.clone()];
    let mut c = ClientState::new(ORIGIN);
    c.serve(&keys_a.issued(&x.checkpoint_at(1)), 10, &world[..])
        .unwrap();
    assert!(matches!(
        c.compare(
            0,
            &[
                keys_a.issued(&x.checkpoint()),
                keys_a.issued(&y.checkpoint())
            ],
            &world[..]
        )
        .unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorFork { .. })
    ));
    // Mirror drops y and serves only x: must still report sticky MirrorFork, never Verified!
    assert!(matches!(
        c.compare(0, &[keys_a.issued(&x.checkpoint())], &world[..])
            .unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorFork { .. })
    ));

    // MirrorRewritten sets checked = true when latest.size > 0, and keeps false at genesis.
    let mut c_gen = ClientState::new(ORIGIN);
    c_gen
        .compare(0, std::slice::from_ref(&cp_primary), &log_a)
        .unwrap();
    assert!(matches!(
        c_gen.compare(0, &[], &log_a).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorRewritten { .. })
    ));
    assert!(!c_gen.checked());

    let mut c_held = ClientState::new(ORIGIN);
    c_held.serve(&cp_primary, 10, &log_a).unwrap();
    c_held.compare(0, &[cp_primary], &log_a).unwrap();
    let cp_a2 = keys_a.issued(&log_a.checkpoint_at(2));
    c_held.serve(&cp_a2, 20, &log_a).unwrap();
    assert!(!c_held.checked());
    assert!(matches!(
        c_held.compare(0, &[], &log_a).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorRewritten { .. })
    ));
    assert!(c_held.checked());
}

// =========================================================================
// M4: Receipt wire format, sign/open, check_terms, receipt_status
// =========================================================================

#[test]
fn m4_receipt_sign_open_terms_and_status() {
    let keys = TestKeys::new(ORIGIN, 3, 1);
    let other_keys = TestKeys::new(OTHER_ORIGIN, 0, 80);
    let policy = keys.policy(2);
    let log = log_of(ORIGIN, &[10, 20, 30]);

    let receipt = Receipt {
        origin: ORIGIN.into(),
        leaf_index: 1,
        entry_hash: log.leaf_hash(1),
        sequenced_at: 100_000,
        merge_deadline: 160_000,
    };

    let expected_text = format!(
        "rpl-receipt/v1\n{ORIGIN}\n1\n{}\n100000\n160000\n",
        BASE64_STANDARD.encode(receipt.entry_hash.0)
    );
    assert_eq!(receipt.to_text(), expected_text);

    // Sign with Ed25519NoteSigner and open against WitnessPolicy.
    let signed_bytes = receipt.sign(&keys.log_note_signer).unwrap();
    let opened = Receipt::open(&signed_bytes, &policy).unwrap();
    assert_eq!(opened, receipt);

    // Signed by wrong key -> MissingLogSignature.
    let bad_sig_bytes = receipt.sign(&other_keys.log_note_signer).unwrap();
    assert!(matches!(
        Receipt::open(&bad_sig_bytes, &policy).unwrap_err(),
        ReceiptError::MissingLogSignature
    ));

    // Wrong origin -> OriginMismatch.
    let foreign_receipt = Receipt {
        origin: OTHER_ORIGIN.into(),
        ..receipt.clone()
    };
    let foreign_bytes = foreign_receipt.sign(&other_keys.log_note_signer).unwrap();
    assert!(matches!(
        Receipt::open(&foreign_bytes, &policy).unwrap_err(),
        ReceiptError::OriginMismatch { .. }
    ));

    // Malformed text -> MalformedReceipt.
    let mut bad_note = Note::new(b"rpl-receipt/v2\nfoo\n0\nAAAA\n1\n2\n", &[]).unwrap();
    bad_note.add_sigs(&[&keys.log_note_signer]).unwrap();
    assert!(matches!(
        Receipt::open(&bad_note.to_bytes(), &policy).unwrap_err(),
        ReceiptError::MalformedReceipt
    ));

    // check_terms boundary cases.
    assert!(receipt.check_terms(60_000, 100_000, 5_000));
    assert!(receipt.check_terms(60_000, 105_000, 5_000));
    assert!(receipt.check_terms(60_000, 95_000, 5_000));
    assert!(!receipt.check_terms(59_999, 100_000, 5_000)); // deadline > seq + p_mmd
    assert!(!receipt.check_terms(60_000, 105_001, 5_000)); // |seq - now| > skew
    assert!(!receipt.check_terms(60_000, 94_999, 5_000)); // |seq - now| > skew

    // receipt_status against witnessed checkpoints:
    // 1. Older checkpoint (size 1, cosign time 120_000 <= deadline 160_000), even if now = 200_000 -> Pending!
    let cp_old = keys.cosigned(&log.checkpoint_at(1), &[0, 1], 120_000);
    assert_eq!(
        receipt_status(&opened, &cp_old, None, 200_000),
        ReceiptStatus::Pending
    );

    // 2. Witnessed checkpoint at exact deadline (160_000) not including leaf -> still Pending.
    let cp_at_deadline = keys.cosigned(&log.checkpoint_at(1), &[0, 1], 160_000);
    assert_eq!(
        receipt_status(&opened, &cp_at_deadline, None, 200_000),
        ReceiptStatus::Pending
    );

    // 3. Witnessed checkpoint past deadline (161_000 > 160_000) not including leaf -> Overdue!
    let cp_past = keys.cosigned(&log.checkpoint_at(1), &[0, 1], 161_000);
    assert_eq!(
        receipt_status(&opened, &cp_past, None, 150_000),
        ReceiptStatus::Overdue
    );

    // 4. Witnessed checkpoint past deadline WITH valid inclusion proof -> Included!
    let cp_full = keys.cosigned(&log.checkpoint_at(3), &[0, 1], 170_000);
    let proof = log.inclusion_proof(1, 3).unwrap();
    assert_eq!(
        receipt_status(&opened, &cp_full, Some(&proof), 170_000),
        ReceiptStatus::Included
    );

    // 5. Unwitnessed checkpoint falls back to `now > merge_deadline`.
    let cp_v1 = keys.issued(&log.checkpoint_at(1));
    assert_eq!(
        receipt_status(&opened, &cp_v1, None, 160_000),
        ReceiptStatus::Pending
    );
    assert_eq!(
        receipt_status(&opened, &cp_v1, None, 160_001),
        ReceiptStatus::Overdue
    );

    // 6. Foreign log checkpoint is always Pending, never Overdue.
    let foreign_cp = other_keys.issued(&log_of(OTHER_ORIGIN, &[1]).checkpoint());
    assert_eq!(
        receipt_status(&opened, &foreign_cp, None, 999_999),
        ReceiptStatus::Pending
    );
}

// =========================================================================
// M5: Timer-reset attack prevented + alarm deduplication
// =========================================================================

#[test]
fn m5_unverified_since_not_reset_and_alarms_deduplicated() {
    let keys = TestKeys::new(ORIGIN, 0, 1);
    let log = log_of(ORIGIN, &[1, 2, 3, 4]);
    let mut c = ClientState::new(ORIGIN);

    // Genesis: check_overdue is None.
    assert!(c.check_overdue(10_000, 100).is_none());

    // First acceptance anchors unverified_since = 100.
    c.serve(&keys.issued(&log.checkpoint_at(1)), 100, &log)
        .unwrap();
    assert_eq!(c.unverified_since(), Some(100));

    // Second acceptance while still unverified does NOT reset unverified_since!
    c.serve(&keys.issued(&log.checkpoint_at(2)), 180, &log)
        .unwrap();
    assert_eq!(c.unverified_since(), Some(100));
    assert!(c.check_overdue(200, 100).is_none()); // 200 - 100 == 100 <= 100

    // At 201, overdue fires even though latest was just served at 180!
    let a1 = c.check_overdue(201, 100);
    assert!(matches!(a1, Some(Alarm::UnmirroredOverdue { .. })));
    // Calling again does not push a duplicate alarm.
    let a2 = c.check_overdue(250, 100);
    assert_eq!(a1, a2);
    assert_eq!(c.alarms().len(), 1);

    // On a clean client, Verified clears unverified_since, and check_overdue returns None.
    let mut c2 = ClientState::new(ORIGIN);
    let cp1 = keys.issued(&log.checkpoint_at(1));
    let cp2 = keys.issued(&log.checkpoint_at(2));
    c2.serve(&cp1, 100, &log).unwrap();
    assert_eq!(
        c2.compare(0, std::slice::from_ref(&cp1), &log).unwrap(),
        CompareVerdict::Verified
    );
    assert_eq!(c2.unverified_since(), None);
    assert!(c2.check_overdue(999_999, 10).is_none());

    // Next acceptance after Verified starts a fresh unverified_since.
    c2.serve(&cp2, 500, &log).unwrap();
    assert_eq!(c2.unverified_since(), Some(500));
    assert!(!c2.checked());
    assert!(c2.check_overdue(600, 100).is_none());
    assert!(matches!(
        c2.check_overdue(601, 100),
        Some(Alarm::UnmirroredOverdue { .. })
    ));

    // Once checked becomes true via a Clash alarm (where unverified_since is still Some),
    // check_overdue must return None instead of firing UnmirroredOverdue.
    let fork = log_of(ORIGIN, &[9]);
    let world = [log, fork.clone()];
    let mut c3 = ClientState::new(ORIGIN);
    c3.serve(&cp1, 100, &world[..]).unwrap();
    assert!(matches!(
        c3.compare(0, &[keys.issued(&fork.checkpoint())], &world[..])
            .unwrap(),
        CompareVerdict::Alarm(Alarm::Clash { .. })
    ));
    assert!(c3.checked());
    assert!(c3.check_overdue(999_999, 10).is_none());
}

// =========================================================================
// M7: Targeted mutant-killer tests (covering all 13 gaps from REVIEW.md)
// =========================================================================

#[test]
fn m7_serve_unchanged_keeps_checked_and_accepted_clears_checked() {
    let keys = TestKeys::new(ORIGIN, 0, 1);
    let log = log_of(ORIGIN, &[1, 2]);
    let cp1 = keys.issued(&log.checkpoint_at(1));
    let cp2 = keys.issued(&log.checkpoint_at(2));

    let mut c = ClientState::new(ORIGIN);
    assert_eq!(c.serve(&cp1, 10, &log).unwrap(), ServeOutcome::Accepted);
    assert_eq!(
        c.compare(0, std::slice::from_ref(&cp1), &log).unwrap(),
        CompareVerdict::Verified
    );
    assert!(c.checked());

    // Mutant 1: serving cp == latest returns Unchanged and preserves checked == true.
    assert_eq!(c.serve(&cp1, 20, &log).unwrap(), ServeOutcome::Unchanged);
    assert!(c.checked());
    assert_eq!(c.unverified_since(), None);

    // Mutant 2: serving extending cp2 clears checked back to false.
    assert_eq!(c.serve(&cp2, 30, &log).unwrap(), ServeOutcome::Accepted);
    assert!(!c.checked());
    assert_eq!(c.unverified_since(), Some(30));
}

#[test]
fn m7_compare_fork_on_larger_and_smaller_out_of_order_entries() {
    let keys = TestKeys::new(ORIGIN, 0, 1);
    let x = log_of(ORIGIN, &[0, 0, 0]);
    let y = log_of(ORIGIN, &[1, 1, 1]);
    let world = [x.clone(), y.clone()];

    // Mutant 3: mirror grows to a LARGER entry on a forked branch (size 1 -> size 3).
    let mut c1 = ClientState::new(ORIGIN);
    c1.serve(&keys.issued(&x.checkpoint_at(1)), 10, &world[..])
        .unwrap();
    let mirror_grow_fork = [
        keys.issued(&x.checkpoint_at(1)),
        keys.issued(&y.checkpoint_at(3)),
    ];
    assert!(matches!(
        c1.compare(0, &mirror_grow_fork, &world[..]).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorFork { .. })
    ));
    assert!(c1.checked());

    // Mutant 4a: consistent out-of-order smaller entry (size 3 then size 1 on same branch) passes.
    let mut c2 = ClientState::new(ORIGIN);
    c2.serve(&keys.issued(&x.checkpoint_at(2)), 10, &world[..])
        .unwrap();
    let mirror_ooo_ok = [
        keys.issued(&x.checkpoint_at(3)),
        keys.issued(&x.checkpoint_at(1)),
    ];
    assert_eq!(
        c2.compare(0, &mirror_ooo_ok, &world[..]).unwrap(),
        CompareVerdict::Verified
    );

    // Mutant 4b: inconsistent out-of-order smaller entry (size 3 on x then size 1 on y) forks!
    let mut c3 = ClientState::new(ORIGIN);
    c3.serve(&keys.issued(&x.checkpoint_at(2)), 10, &world[..])
        .unwrap();
    let mirror_ooo_fork = [
        keys.issued(&x.checkpoint_at(3)),
        keys.issued(&y.checkpoint_at(1)),
    ];
    assert!(matches!(
        c3.compare(0, &mirror_ooo_fork, &world[..]).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorFork { .. })
    ));
}

#[test]
fn m7_clash_across_different_sizes() {
    let keys = TestKeys::new(ORIGIN, 0, 1);
    let a = log_of(ORIGIN, &[0, 0, 0]);
    let b = log_of(ORIGIN, &[1, 1, 1]);
    let world = [a.clone(), b.clone()];

    // Mutant 7: mirror_max (size 1 on b) < latest (size 3 on a) -> Clash, NOT Pending!
    let mut c1 = ClientState::new(ORIGIN);
    c1.serve(&keys.issued(&a.checkpoint_at(3)), 10, &world[..])
        .unwrap();
    assert!(matches!(
        c1.compare(0, &[keys.issued(&b.checkpoint_at(1))], &world[..])
            .unwrap(),
        CompareVerdict::Alarm(Alarm::Clash { .. })
    ));

    // Reverse direction: mirror_max (size 3 on b) > latest (size 1 on a) -> Clash!
    let mut c2 = ClientState::new(ORIGIN);
    c2.serve(&keys.issued(&a.checkpoint_at(1)), 10, &world[..])
        .unwrap();
    assert!(matches!(
        c2.compare(0, &[keys.issued(&b.checkpoint_at(3))], &world[..])
            .unwrap(),
        CompareVerdict::Alarm(Alarm::Clash { .. })
    ));
}

#[test]
fn m7_witness_origin_mismatch_malformed_and_untimed() {
    let keys = TestKeys::new(ORIGIN, 1, 1);
    let other_keys = TestKeys::new(OTHER_ORIGIN, 0, 50);
    let policy = keys.policy(1);

    // Mutant 11: OriginMismatch in WitnessPolicy::open.
    let foreign_cp = log_of(OTHER_ORIGIN, &[1]).checkpoint();
    let foreign_text =
        CheckpointText::new(OTHER_ORIGIN, foreign_cp.size, foreign_cp.root, &[]).unwrap();
    let sig = other_keys.log.sign(0, &foreign_text).unwrap();
    let foreign_note = Note::new(&foreign_text.to_bytes(), &[sig])
        .unwrap()
        .to_bytes();
    assert!(matches!(
        policy.open(&foreign_note).unwrap_err(),
        WitnessError::OriginMismatch { .. }
    ));

    // Mutant 12a: MalformedCheckpoint text.
    let mut bad_text_note = Note::new(b"not a checkpoint\n", &[]).unwrap();
    bad_text_note.add_sigs(&[&keys.log_note_signer]).unwrap();
    assert!(matches!(
        policy.open(&bad_text_note.to_bytes()).unwrap_err(),
        WitnessError::MalformedCheckpoint
    ));

    // Mutant 12b: Untimed witness verifier (Ed25519NoteVerifier used as witness).
    let untimed_name = KeyName::new("untimed.example".into()).unwrap();
    let untimed_sk = key(77);
    let untimed_signer = Ed25519NoteSigner::new(untimed_name.clone(), untimed_sk.clone());
    let untimed_verifier = Ed25519NoteVerifier::new(untimed_name, untimed_sk.verifying_key());
    let log_vk = Ed25519NoteVerifier::new_from_encoded_key(&keys.log_vkey).unwrap();
    let untimed_policy = WitnessPolicy::new(
        ORIGIN,
        vec![Box::new(log_vk)],
        vec![Box::new(untimed_verifier)],
        1,
    )
    .unwrap();
    let cp = log_of(ORIGIN, &[1]).checkpoint();
    let text = CheckpointText::new(ORIGIN, cp.size, cp.root, &[]).unwrap();
    let mut note = Note::new(&text.to_bytes(), &[keys.log.sign(0, &text).unwrap()]).unwrap();
    note.add_sigs(&[&untimed_signer]).unwrap();
    assert!(matches!(
        untimed_policy.open(&note.to_bytes()).unwrap_err(),
        WitnessError::UntimedCosignature(name) if name == "untimed.example"
    ));
}

#[test]
fn m7_proof_cache_withheld_origin_isolation_consistent_and_git_path() {
    let keys_a = TestKeys::new(ORIGIN, 0, 1);
    let log_a = log_of(ORIGIN, &[1, 2, 3]);
    let log_b = log_of(OTHER_ORIGIN, &[1, 2, 3]);

    // consistent() for equal, ascending, descending, and forked checkpoints.
    let a1 = log_a.checkpoint_at(1);
    let a3 = log_a.checkpoint_at(3);
    let fork = log_of(ORIGIN, &[9, 9]);
    let f2 = fork.checkpoint_at(2);
    let world = [log_a.clone(), fork];
    assert!(consistent(&a1, &a3, &world[..]).unwrap());
    assert!(consistent(&a3, &a1, &world[..]).unwrap());
    assert!(consistent(&a1, &a1, &world[..]).unwrap());
    assert!(!consistent(&a1, &f2, &world[..]).unwrap());
    assert!(!consistent(&a3, &f2, &world[..]).unwrap());

    // ProofCache key includes origin: inserting None for OTHER_ORIGIN does not collide with ORIGIN.
    let mut cache = ProofCache::default();
    let b1 = log_b.checkpoint_at(1);
    let b3 = log_b.checkpoint_at(3);
    cache.insert(&b1, &b3, None);
    let proof_a = log_a.consistency_proof(&a1, &a3).unwrap();
    cache.insert(&a1, &a3, proof_a);
    assert!(extends(&a1, &a3, &cache).unwrap());
    assert!(!extends(&b1, &b3, &cache).unwrap());

    // ProofCache::insert(..., None) (withheld proof) causes serve/compare/gate to alarm!
    let mut withheld = ProofCache::default();
    withheld.insert(&a1, &a3, None);
    let mut c = ClientState::new(ORIGIN);
    c.serve(&keys_a.issued(&a1), 10, &withheld).unwrap();
    assert!(matches!(
        c.serve(&keys_a.issued(&a3), 20, &withheld).unwrap(),
        ServeOutcome::Alarm(Alarm::Rollback { .. })
    ));

    // git_entry_path formatting with u64.
    assert_eq!(git_entry_path(0), "checkpoints/000000000000");
    assert_eq!(git_entry_path(42), "checkpoints/000000000042");

    // Alarm Display & Error impls.
    let alarm = Alarm::MirrorRewritten {
        pinned_len: 5,
        len: 3,
    };
    assert!(alarm.to_string().contains('5'));
    let _: &dyn std::error::Error = &alarm;
}

// =========================================================================
// M6: Optional `serde` round-trip test (self-contained, no serde_json needed)
// =========================================================================

#[cfg(feature = "serde")]
mod serde_roundtrip {
    use super::*;
    use serde::{
        Deserialize, Serialize,
        de::{
            self, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess, VariantAccess, Visitor,
        },
        ser::{
            self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
            SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
        },
    };
    use std::fmt;

    #[derive(Clone, Debug, PartialEq)]
    enum Val {
        Bool(bool),
        U64(u64),
        Str(String),
        None,
        Some(Box<Val>),
        Seq(Vec<Val>),
        Map(Vec<(Val, Val)>),
        Enum { variant: String, payload: Box<Val> },
        Unit,
    }

    #[derive(Debug)]
    struct SerDeErr(String);
    impl fmt::Display for SerDeErr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for SerDeErr {}
    impl ser::Error for SerDeErr {
        fn custom<T: fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }
    impl de::Error for SerDeErr {
        fn custom<T: fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    struct ValSer;
    struct SeqSer(Vec<Val>);
    struct StructSer(Vec<(Val, Val)>);
    struct VariantStructSer(String, Vec<(Val, Val)>);
    struct VariantTupleSer(String, Vec<Val>);

    impl SerializeSeq for SeqSer {
        type Ok = Val;
        type Error = SerDeErr;
        fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerDeErr> {
            self.0.push(value.serialize(ValSer)?);
            Ok(())
        }
        fn end(self) -> Result<Val, SerDeErr> {
            Ok(Val::Seq(self.0))
        }
    }
    impl SerializeTuple for SeqSer {
        type Ok = Val;
        type Error = SerDeErr;
        fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerDeErr> {
            self.0.push(value.serialize(ValSer)?);
            Ok(())
        }
        fn end(self) -> Result<Val, SerDeErr> {
            Ok(Val::Seq(self.0))
        }
    }
    impl SerializeTupleStruct for SeqSer {
        type Ok = Val;
        type Error = SerDeErr;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerDeErr> {
            self.0.push(value.serialize(ValSer)?);
            Ok(())
        }
        fn end(self) -> Result<Val, SerDeErr> {
            Ok(Val::Seq(self.0))
        }
    }
    impl SerializeTupleVariant for VariantTupleSer {
        type Ok = Val;
        type Error = SerDeErr;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerDeErr> {
            self.1.push(value.serialize(ValSer)?);
            Ok(())
        }
        fn end(self) -> Result<Val, SerDeErr> {
            Ok(Val::Enum {
                variant: self.0,
                payload: Box::new(Val::Seq(self.1)),
            })
        }
    }
    impl SerializeMap for StructSer {
        type Ok = Val;
        type Error = SerDeErr;
        fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), SerDeErr> {
            self.0.push((key.serialize(ValSer)?, Val::Unit));
            Ok(())
        }
        fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), SerDeErr> {
            self.0.last_mut().unwrap().1 = value.serialize(ValSer)?;
            Ok(())
        }
        fn end(self) -> Result<Val, SerDeErr> {
            Ok(Val::Map(self.0))
        }
    }
    impl SerializeStruct for StructSer {
        type Ok = Val;
        type Error = SerDeErr;
        fn serialize_field<T: ?Sized + Serialize>(
            &mut self,
            key: &'static str,
            value: &T,
        ) -> Result<(), SerDeErr> {
            self.0
                .push((Val::Str(key.to_owned()), value.serialize(ValSer)?));
            Ok(())
        }
        fn end(self) -> Result<Val, SerDeErr> {
            Ok(Val::Map(self.0))
        }
    }
    impl SerializeStructVariant for VariantStructSer {
        type Ok = Val;
        type Error = SerDeErr;
        fn serialize_field<T: ?Sized + Serialize>(
            &mut self,
            key: &'static str,
            value: &T,
        ) -> Result<(), SerDeErr> {
            self.1
                .push((Val::Str(key.to_owned()), value.serialize(ValSer)?));
            Ok(())
        }
        fn end(self) -> Result<Val, SerDeErr> {
            Ok(Val::Enum {
                variant: self.0,
                payload: Box::new(Val::Map(self.1)),
            })
        }
    }

    impl ser::Serializer for ValSer {
        type Ok = Val;
        type Error = SerDeErr;
        type SerializeSeq = SeqSer;
        type SerializeTuple = SeqSer;
        type SerializeTupleStruct = SeqSer;
        type SerializeTupleVariant = VariantTupleSer;
        type SerializeMap = StructSer;
        type SerializeStruct = StructSer;
        type SerializeStructVariant = VariantStructSer;

        fn serialize_bool(self, v: bool) -> Result<Val, SerDeErr> {
            Ok(Val::Bool(v))
        }
        fn serialize_i8(self, _: i8) -> Result<Val, SerDeErr> {
            unimplemented!()
        }
        fn serialize_i16(self, _: i16) -> Result<Val, SerDeErr> {
            unimplemented!()
        }
        fn serialize_i32(self, _: i32) -> Result<Val, SerDeErr> {
            unimplemented!()
        }
        fn serialize_i64(self, _: i64) -> Result<Val, SerDeErr> {
            unimplemented!()
        }
        fn serialize_u8(self, v: u8) -> Result<Val, SerDeErr> {
            Ok(Val::U64(u64::from(v)))
        }
        fn serialize_u16(self, v: u16) -> Result<Val, SerDeErr> {
            Ok(Val::U64(u64::from(v)))
        }
        fn serialize_u32(self, v: u32) -> Result<Val, SerDeErr> {
            Ok(Val::U64(u64::from(v)))
        }
        fn serialize_u64(self, v: u64) -> Result<Val, SerDeErr> {
            Ok(Val::U64(v))
        }
        fn serialize_f32(self, _: f32) -> Result<Val, SerDeErr> {
            unimplemented!()
        }
        fn serialize_f64(self, _: f64) -> Result<Val, SerDeErr> {
            unimplemented!()
        }
        fn serialize_char(self, _: char) -> Result<Val, SerDeErr> {
            unimplemented!()
        }
        fn serialize_str(self, v: &str) -> Result<Val, SerDeErr> {
            Ok(Val::Str(v.to_owned()))
        }
        fn serialize_bytes(self, v: &[u8]) -> Result<Val, SerDeErr> {
            Ok(Val::Seq(
                v.iter().map(|&b| Val::U64(u64::from(b))).collect(),
            ))
        }
        fn serialize_none(self) -> Result<Val, SerDeErr> {
            Ok(Val::None)
        }
        fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<Val, SerDeErr> {
            Ok(Val::Some(Box::new(v.serialize(Self)?)))
        }
        fn serialize_unit(self) -> Result<Val, SerDeErr> {
            Ok(Val::Unit)
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<Val, SerDeErr> {
            Ok(Val::Unit)
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            variant: &'static str,
        ) -> Result<Val, SerDeErr> {
            Ok(Val::Enum {
                variant: variant.to_owned(),
                payload: Box::new(Val::Unit),
            })
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            v: &T,
        ) -> Result<Val, SerDeErr> {
            v.serialize(Self)
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: u32,
            variant: &'static str,
            v: &T,
        ) -> Result<Val, SerDeErr> {
            Ok(Val::Enum {
                variant: variant.to_owned(),
                payload: Box::new(v.serialize(Self)?),
            })
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<SeqSer, SerDeErr> {
            Ok(SeqSer(Vec::new()))
        }
        fn serialize_tuple(self, _: usize) -> Result<SeqSer, SerDeErr> {
            Ok(SeqSer(Vec::new()))
        }
        fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<SeqSer, SerDeErr> {
            Ok(SeqSer(Vec::new()))
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            variant: &'static str,
            _: usize,
        ) -> Result<VariantTupleSer, SerDeErr> {
            Ok(VariantTupleSer(variant.to_owned(), Vec::new()))
        }
        fn serialize_map(self, _: Option<usize>) -> Result<StructSer, SerDeErr> {
            Ok(StructSer(Vec::new()))
        }
        fn serialize_struct(self, _: &'static str, _: usize) -> Result<StructSer, SerDeErr> {
            Ok(StructSer(Vec::new()))
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            variant: &'static str,
            _: usize,
        ) -> Result<VariantStructSer, SerDeErr> {
            Ok(VariantStructSer(variant.to_owned(), Vec::new()))
        }
    }

    struct ValSeq(std::vec::IntoIter<Val>);
    impl<'de> SeqAccess<'de> for ValSeq {
        type Error = SerDeErr;
        fn next_element_seed<T: DeserializeSeed<'de>>(
            &mut self,
            seed: T,
        ) -> Result<Option<T::Value>, SerDeErr> {
            self.0.next().map(|v| seed.deserialize(v)).transpose()
        }
    }

    struct ValMap(std::vec::IntoIter<(Val, Val)>, Option<Val>);
    impl<'de> MapAccess<'de> for ValMap {
        type Error = SerDeErr;
        fn next_key_seed<K: DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, SerDeErr> {
            match self.0.next() {
                Some((k, v)) => {
                    self.1 = Some(v);
                    seed.deserialize(k).map(Some)
                }
                None => Ok(None),
            }
        }
        fn next_value_seed<V: DeserializeSeed<'de>>(
            &mut self,
            seed: V,
        ) -> Result<V::Value, SerDeErr> {
            seed.deserialize(self.1.take().unwrap())
        }
    }

    struct ValEnum(String, Val);
    impl<'de> de::EnumAccess<'de> for ValEnum {
        type Error = SerDeErr;
        type Variant = ValVariant;
        fn variant_seed<V: DeserializeSeed<'de>>(
            self,
            seed: V,
        ) -> Result<(V::Value, Self::Variant), SerDeErr> {
            let v = seed.deserialize(self.0.into_deserializer())?;
            Ok((v, ValVariant(self.1)))
        }
    }

    struct ValVariant(Val);
    impl<'de> VariantAccess<'de> for ValVariant {
        type Error = SerDeErr;
        fn unit_variant(self) -> Result<(), SerDeErr> {
            Ok(())
        }
        fn newtype_variant_seed<T: DeserializeSeed<'de>>(
            self,
            seed: T,
        ) -> Result<T::Value, SerDeErr> {
            seed.deserialize(self.0)
        }
        fn tuple_variant<V: Visitor<'de>>(
            self,
            _: usize,
            visitor: V,
        ) -> Result<V::Value, SerDeErr> {
            de::Deserializer::deserialize_seq(self.0, visitor)
        }
        fn struct_variant<V: Visitor<'de>>(
            self,
            _: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, SerDeErr> {
            de::Deserializer::deserialize_map(self.0, visitor)
        }
    }

    impl<'de> de::Deserializer<'de> for Val {
        type Error = SerDeErr;
        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerDeErr> {
            match self {
                Self::Bool(b) => visitor.visit_bool(b),
                Self::U64(n) => visitor.visit_u64(n),
                Self::Str(s) => visitor.visit_string(s),
                Self::None => visitor.visit_none(),
                Self::Some(v) => visitor.visit_some(*v),
                Self::Seq(s) => visitor.visit_seq(ValSeq(s.into_iter())),
                Self::Map(m) => visitor.visit_map(ValMap(m.into_iter(), None)),
                Self::Enum { variant, payload } => visitor.visit_enum(ValEnum(variant, *payload)),
                Self::Unit => visitor.visit_unit(),
            }
        }
        fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, SerDeErr> {
            match self {
                Self::None => visitor.visit_none(),
                Self::Some(v) => visitor.visit_some(*v),
                other => Err(SerDeErr(format!("expected option, got {other:?}"))),
            }
        }
        fn deserialize_enum<V: Visitor<'de>>(
            self,
            _: &'static str,
            _: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, SerDeErr> {
            match self {
                Self::Enum { variant, payload } => visitor.visit_enum(ValEnum(variant, *payload)),
                other => Err(SerDeErr(format!("expected enum, got {other:?}"))),
            }
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
            unit unit_struct newtype_struct seq tuple tuple_struct map struct identifier ignored_any
        }
    }

    fn roundtrip<T: Serialize + for<'de> Deserialize<'de> + PartialEq + fmt::Debug>(value: &T) {
        let encoded = value.serialize(ValSer).unwrap();
        let decoded = T::deserialize(encoded).unwrap();
        assert_eq!(&decoded, value);
    }

    #[test]
    fn m6_serde_roundtrip_all_types() {
        let keys = TestKeys::new(ORIGIN, 0, 1);
        let other_keys = TestKeys::new(OTHER_ORIGIN, 0, 50);
        let log = log_of(ORIGIN, &[1, 2, 3]);
        let cp1 = log.checkpoint_at(1);
        let cp2 = log.checkpoint_at(2);
        let cp3 = log.checkpoint_at(3);

        roundtrip(&cp1);

        let receipt = Receipt {
            origin: ORIGIN.into(),
            leaf_index: 2,
            entry_hash: log.leaf_hash(2),
            sequenced_at: 1000,
            merge_deadline: 2000,
        };
        roundtrip(&receipt);

        for alarm in [
            Alarm::Rollback {
                held: cp1.clone(),
                served: cp2.clone(),
            },
            Alarm::Clash {
                held: cp1.clone(),
                mirrored: cp2.clone(),
            },
            Alarm::MirrorFork {
                a: cp1.clone(),
                b: cp2.clone(),
            },
            Alarm::MirrorRewritten {
                pinned_len: 5,
                len: 3,
            },
            Alarm::UnmirroredOverdue {
                checkpoint: cp3.clone(),
            },
            Alarm::WrongLog {
                checkpoint: log_of(OTHER_ORIGIN, &[9]).checkpoint(),
            },
        ] {
            roundtrip(&alarm);
        }

        let mut c = ClientState::new(ORIGIN);
        c.serve(&keys.issued(&cp1), 100, &log).unwrap();
        c.compare(0, &[keys.issued(&cp1), keys.issued(&cp2)], &log)
            .unwrap();
        c.serve(&keys.issued(&cp3), 250, &log).unwrap();
        c.serve(
            &other_keys.issued(&log_of(OTHER_ORIGIN, &[7]).checkpoint()),
            300,
            &log,
        )
        .unwrap();
        let snap = c.snapshot();
        roundtrip(&snap);
        let encoded = snap.serialize(ValSer).unwrap();
        let restored =
            ClientState::restore(rpl_tlog::ClientSnapshot::deserialize(encoded).unwrap());
        assert_eq!(restored.snapshot(), snap);
    }
}

//! The log model's run tests (`spec/quint/log.qnt`), replayed on real Merkle trees, real
//! signatures and real consistency proofs. Each test names the Quint run it follows. The model's
//! histories are lists of 0s and 1s; here entry `v` is the byte `v`.

use ed25519_dalek::SigningKey;
use rpl_tlog::{
    Alarm, ClientState, CompareError, CompareVerdict, CosignedCheckpoint, Gate, KeyName,
    NoteVerifier, ServeOutcome, WitnessError, WitnessPolicy, checkpoint::Checkpoint,
    memlog::MemLog, time::committed_before,
};
use signed_note::{Ed25519NoteVerifier, Note, NoteSignature};
use tlog_checkpoint::{CheckpointSigner, CheckpointText, Ed25519CheckpointSigner};
use tlog_cosignature::{CosignatureV1CheckpointSigner, CosignatureV1NoteVerifier};

const ORIGIN: &str = "example.org/rpl-test-log";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct Keys {
    log: Ed25519CheckpointSigner,
    log_vk: Ed25519NoteVerifier,
    witnesses: Vec<CosignatureV1CheckpointSigner>,
    witness_vks: Vec<CosignatureV1NoteVerifier>,
}

impl Keys {
    fn new(n: usize) -> Self {
        let log_name = KeyName::new(ORIGIN.into()).unwrap();
        let signing_key = key(1);
        let log_vk = Ed25519NoteVerifier::new(log_name.clone(), signing_key.verifying_key());
        let log = Ed25519CheckpointSigner::new(log_name, signing_key);
        let mut witnesses = Vec::with_capacity(n);
        let mut witness_vks = Vec::with_capacity(n);
        for i in 0..n {
            let name = KeyName::new(format!("witness-{i}.example")).unwrap();
            let sk = key(10 + u8::try_from(i).unwrap());
            witness_vks.push(CosignatureV1NoteVerifier::new(
                name.clone(),
                sk.verifying_key(),
            ));
            witnesses.push(CosignatureV1CheckpointSigner::new(name, sk));
        }
        Self {
            log,
            log_vk,
            witnesses,
            witness_vks,
        }
    }

    fn policy(&self, k: usize) -> WitnessPolicy {
        let witnesses: Vec<Box<dyn NoteVerifier + Send + Sync>> = self
            .witness_vks
            .iter()
            .cloned()
            .map(|v| Box::new(v) as Box<dyn NoteVerifier + Send + Sync>)
            .collect();
        WitnessPolicy::new(ORIGIN, vec![Box::new(self.log_vk.clone())], witnesses, k).unwrap()
    }

    /// The note for `cp`, signed by the log and cosigned by `cosigners` at `time` (ms).
    fn note(&self, cp: &Checkpoint, cosigners: &[usize], time: u64) -> Vec<u8> {
        let text = CheckpointText::new(ORIGIN, cp.size, cp.root, &[]).unwrap();
        let mut sigs: Vec<NoteSignature> = vec![self.log.sign(time, &text).unwrap()];
        for &i in cosigners {
            sigs.push(self.witnesses[i].sign(time, &text).unwrap());
        }
        Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes()
    }

    /// `cp` signed by the log alone, opened under a k = 0 policy (v1).
    fn issued(&self, cp: &Checkpoint) -> CosignedCheckpoint {
        self.policy_v1().open(&self.note(cp, &[], 0)).unwrap()
    }

    fn policy_v1(&self) -> WitnessPolicy {
        WitnessPolicy::new(ORIGIN, vec![Box::new(self.log_vk.clone())], Vec::new(), 0).unwrap()
    }
}

fn log_of(entries: &[u8]) -> MemLog {
    let mut log = MemLog::new(ORIGIN);
    for e in entries {
        log.append(&[*e]);
    }
    log
}

// rollbackTest: a client accepts [0], then is served a rewritten history [1]: it alarms; comparing
// with an empty mirror surfaces the sticky rollback alarm (never Pending); once [1] is mirrored,
// comparing detects and records the clash too.
#[test]
fn rollback() {
    let keys = Keys::new(0);
    let a = log_of(&[0]);
    let b = log_of(&[1]);
    let world = [a.clone(), b.clone()];
    let mut c = ClientState::new(ORIGIN);
    assert_eq!(
        c.serve(&keys.issued(&a.checkpoint()), 10, &world[..])
            .unwrap(),
        ServeOutcome::Accepted
    );
    let out = c
        .serve(&keys.issued(&b.checkpoint()), 20, &world[..])
        .unwrap();
    assert!(matches!(out, ServeOutcome::Alarm(Alarm::Rollback { .. })));
    assert_eq!(c.latest(), &a.checkpoint());
    assert!(matches!(
        c.compare(0, &[], &world[..]).unwrap(),
        CompareVerdict::Alarm(Alarm::Rollback { .. })
    ));
    assert!(!c.checked());
    let mirror = [keys.issued(&b.checkpoint())];
    assert!(matches!(
        c.compare(0, &mirror, &world[..]).unwrap(),
        CompareVerdict::Alarm(Alarm::Clash { .. })
    ));
    assert!(c.checked());
    assert_eq!(c.alarms().len(), 2);
}

// A shorter rewrite is a rollback too, and a stale (older, consistent) checkpoint is ignored.
#[test]
fn stale_and_shorter_rewrite() {
    let keys = Keys::new(0);
    let long = log_of(&[0, 0, 0]);
    let other = log_of(&[1]);
    let world = [long.clone(), other.clone()];
    let mut c = ClientState::new(ORIGIN);
    c.serve(&keys.issued(&long.checkpoint()), 10, &world[..])
        .unwrap();
    assert_eq!(
        c.serve(&keys.issued(&long.checkpoint_at(1)), 20, &world[..])
            .unwrap(),
        ServeOutcome::Stale
    );
    assert_eq!(c.alarms(), &[]);
    let out = c
        .serve(&keys.issued(&other.checkpoint()), 30, &world[..])
        .unwrap();
    assert!(matches!(out, ServeOutcome::Alarm(Alarm::Rollback { .. })));
}

// intermediateVerifiedTest: the client's [0] is covered by the mirrored [0, 0] and verifies without
// an alarm; before the mirror reaches it, comparing gives no verdict.
#[test]
fn intermediate_verified() {
    let keys = Keys::new(0);
    let log = log_of(&[0, 0]);
    let mut c = ClientState::new(ORIGIN);
    c.serve(&keys.issued(&log.checkpoint_at(1)), 10, &log)
        .unwrap();
    assert_eq!(c.compare(0, &[], &log).unwrap(), CompareVerdict::Pending);
    assert!(!c.checked());
    let mirror = [keys.issued(&log.checkpoint())];
    assert_eq!(
        c.compare(0, &mirror, &log).unwrap(),
        CompareVerdict::Verified
    );
    assert!(c.checked() && c.alarms().is_empty());
}

// splitTest: two clients on a forked log, both views mirrored: each comparison alarms.
#[test]
fn split_view() {
    let keys = Keys::new(0);
    let a = log_of(&[0]);
    let b = log_of(&[1]);
    let world = [a.clone(), b.clone()];
    let mut c1 = ClientState::new(ORIGIN);
    let mut c2 = ClientState::new(ORIGIN);
    c1.serve(&keys.issued(&a.checkpoint()), 10, &world[..])
        .unwrap();
    c2.serve(&keys.issued(&b.checkpoint()), 10, &world[..])
        .unwrap();
    let mirror = [keys.issued(&a.checkpoint()), keys.issued(&b.checkpoint())];
    assert!(matches!(
        c1.compare(0, &mirror, &world[..]).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorFork { .. })
    ));
    assert!(matches!(
        c2.compare(0, &mirror, &world[..]).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorFork { .. })
    ));
}

// The split view with only one side mirrored: the other side's client sees a clash.
#[test]
fn split_view_one_side_mirrored() {
    let keys = Keys::new(0);
    let a = log_of(&[0]);
    let b = log_of(&[1]);
    let world = [a.clone(), b.clone()];
    let mut c1 = ClientState::new(ORIGIN);
    let mut c2 = ClientState::new(ORIGIN);
    c1.serve(&keys.issued(&a.checkpoint()), 10, &world[..])
        .unwrap();
    c2.serve(&keys.issued(&b.checkpoint()), 10, &world[..])
        .unwrap();
    let mirror = [keys.issued(&a.checkpoint())];
    assert_eq!(
        c1.compare(0, &mirror, &world[..]).unwrap(),
        CompareVerdict::Verified
    );
    assert!(matches!(
        c2.compare(0, &mirror, &world[..]).unwrap(),
        CompareVerdict::Alarm(Alarm::Clash { .. })
    ));
}

// mirrorForkTest: the client holds [0], mirrored and consistent with every mirrored checkpoint,
// but the mirror holds [0, 0] and [0, 1]: comparing alarms.
#[test]
fn mirror_fork() {
    let keys = Keys::new(0);
    let x = log_of(&[0, 0]);
    let y = log_of(&[0, 1]);
    let world = [x.clone(), y.clone()];
    let mut c = ClientState::new(ORIGIN);
    c.serve(&keys.issued(&x.checkpoint_at(1)), 10, &world[..])
        .unwrap();
    let mirror = [
        keys.issued(&x.checkpoint_at(1)),
        keys.issued(&x.checkpoint()),
        keys.issued(&y.checkpoint()),
    ];
    assert!(matches!(
        c.compare(0, &mirror, &world[..]).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorFork { .. })
    ));
    assert!(c.checked());
}

// Beyond the model: the head pin. A mirror that drops or changes an entry this client saw alarms.
#[test]
fn mirror_rewritten() {
    let keys = Keys::new(0);
    let log = log_of(&[0, 0, 0]);
    let mut c = ClientState::new(ORIGIN);
    c.serve(&keys.issued(&log.checkpoint_at(1)), 10, &log)
        .unwrap();
    let m1 = keys.issued(&log.checkpoint_at(1));
    let m2 = keys.issued(&log.checkpoint_at(2));
    assert_eq!(
        c.compare(0, &[m1.clone(), m2], &log).unwrap(),
        CompareVerdict::Verified
    );
    let out = c.compare(0, &[m1], &log).unwrap();
    assert!(matches!(
        out,
        CompareVerdict::Alarm(Alarm::MirrorRewritten {
            pinned_len: 2,
            len: 1
        })
    ));
}

// noFalseAlarm: an honest log, served and mirrored as it grows, never alarms.
#[test]
fn honest_log_never_alarms() {
    let keys = Keys::new(0);
    let mut log = MemLog::new(ORIGIN);
    let mut c = ClientState::new(ORIGIN);
    let mut mirror = Vec::new();
    for i in 0..40u8 {
        log.append(&[i]);
        let cp = keys.issued(&log.checkpoint());
        c.serve(&cp, u64::from(i) * 1000, &log).unwrap();
        if i % 3 == 0 {
            mirror.push(cp);
        }
        let v = c.compare(0, &mirror, &log).unwrap();
        assert!(matches!(
            v,
            CompareVerdict::Verified | CompareVerdict::Pending
        ));
        if i > 0 && i % 5 == 0 {
            c.serve(
                &keys.issued(&log.checkpoint_at(u64::from(i) / 2)),
                u64::from(i) * 1000,
                &log,
            )
            .unwrap();
        }
    }
    assert_eq!(c.alarms(), &[]);
}

// equivThreeTest (4-of-5): three compromised witnesses, plus one honest witness on each side, give
// both sides of a fork k cosignatures.
#[test]
fn equivocation_needs_three_of_five() {
    let keys = Keys::new(5);
    let policy = keys.policy(4);
    let a = log_of(&[0]).checkpoint();
    let b = log_of(&[1]).checkpoint();
    assert!(policy.open(&keys.note(&a, &[0, 1, 2, 3], 1000)).is_ok());
    assert!(policy.open(&keys.note(&b, &[0, 1, 2, 4], 1000)).is_ok());
}

// equivTwoTest / stallTest (4-of-5): three cosignatures don't make a checkpoint.
#[test]
fn three_cosignatures_are_not_enough() {
    let keys = Keys::new(5);
    let policy = keys.policy(4);
    let b = log_of(&[1]).checkpoint();
    let err = policy.open(&keys.note(&b, &[0, 1, 4], 1000)).unwrap_err();
    assert!(matches!(
        err,
        WitnessError::InsufficientCosignatures { have: 3, need: 4 }
    ));
}

// equivNoKeyTest: 2k ≤ n is refused by construction.
#[test]
fn policy_requires_majority() {
    let keys = Keys::new(2);
    let witnesses: Vec<Box<dyn NoteVerifier + Send + Sync>> = keys
        .witness_vks
        .iter()
        .cloned()
        .map(|v| Box::new(v) as Box<dyn NoteVerifier + Send + Sync>)
        .collect();
    assert!(WitnessPolicy::new(ORIGIN, vec![Box::new(keys.log_vk.clone())], witnesses, 1).is_err());
}

// A witness's duplicate signatures count once; the log's own signature is required.
#[test]
fn cosigners_are_distinct_and_log_signs() {
    let keys = Keys::new(3);
    let policy = keys.policy(2);
    let a = log_of(&[0]).checkpoint();
    let err = policy.open(&keys.note(&a, &[0, 0], 1000)).unwrap_err();
    assert!(matches!(
        err,
        WitnessError::InsufficientCosignatures { have: 1, need: 2 }
    ));
    let text = CheckpointText::new(ORIGIN, a.size, a.root, &[]).unwrap();
    let sigs: Vec<NoteSignature> = [0, 1]
        .iter()
        .map(|&i| keys.witnesses[i].sign(1000, &text).unwrap())
        .collect();
    let unsigned = Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes();
    assert!(matches!(
        policy.open(&unsigned).unwrap_err(),
        WitnessError::MissingLogSignature
    ));
}

// dispatchDelayedTest / dispatchWithheldTest: the relying party waits while its checkpoint is
// unmirrored, and acts once a mirrored checkpoint extends it.
#[test]
fn gate_waits_for_mirror() {
    let keys = Keys::new(0);
    let log = log_of(&[0, 0]);
    let decision = keys.issued(&log.checkpoint_at(1));
    let mut runner = ClientState::new(ORIGIN);
    assert_eq!(
        runner.compare(0, &[], &log).unwrap(),
        CompareVerdict::NothingHeld
    );
    assert_eq!(runner.gate(&decision, &log).unwrap(), Gate::Wait);
    assert_eq!(
        runner
            .compare(0, &[keys.issued(&log.checkpoint())], &log)
            .unwrap(),
        CompareVerdict::NothingHeld
    );
    assert_eq!(runner.gate(&decision, &log).unwrap(), Gate::Act);
}

// dispatchForkedTest: the decision's checkpoint is covered, but the mirror is forked: refuse.
#[test]
fn gate_refuses_forked_mirror() {
    let keys = Keys::new(0);
    let x = log_of(&[0, 0]);
    let y = log_of(&[0, 1]);
    let world = [x.clone(), y.clone()];
    let decision = keys.issued(&x.checkpoint_at(1));
    let mut runner = ClientState::new(ORIGIN);
    runner
        .compare(
            0,
            &[keys.issued(&x.checkpoint()), keys.issued(&y.checkpoint())],
            &world[..],
        )
        .unwrap();
    assert!(!runner.checked());
    assert!(matches!(
        runner.gate(&decision, &world[..]).unwrap(),
        Gate::Refuse(Alarm::MirrorFork { .. })
    ));
}

// The unmirrored bound (timing, assumed in the model).
#[test]
fn unmirrored_overdue() {
    let keys = Keys::new(0);
    let log = log_of(&[0]);
    let mut c = ClientState::new(ORIGIN);
    c.serve(&keys.issued(&log.checkpoint()), 0, &log).unwrap();
    assert!(c.check_overdue(100, 100).is_none());
    assert!(matches!(
        c.check_overdue(101, 100),
        Some(Alarm::UnmirroredOverdue { .. })
    ));
}

// The beacon margin (SPEC §7.6, O3): judged strictly on the latest cosignature timestamp + 999 ms.
#[test]
fn beacon_margin_uses_latest_cosignature() {
    let keys = Keys::new(3);
    let policy = keys.policy(2);
    let a = log_of(&[0]).checkpoint();
    let text = CheckpointText::new(ORIGIN, a.size, a.root, &[]).unwrap();
    let sigs = vec![
        keys.log.sign(0, &text).unwrap(),
        keys.witnesses[0].sign(10_000, &text).unwrap(),
        keys.witnesses[1].sign(50_000, &text).unwrap(),
    ];
    let cp = policy
        .open(&Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes())
        .unwrap();
    assert_eq!(cp.latest_cosign_time(), Some(50_000));
    // 50_000 + 999 + 60_000 = 110_999 < 111_000 -> true; <= 110_999 -> false.
    assert_eq!(committed_before(&cp, 111_000, 60_000), Some(true));
    assert_eq!(committed_before(&cp, 110_999, 60_000), Some(false));
    assert_eq!(committed_before(&keys.issued(&a), 111_000, 60_000), None);
}

// The head pin catches a replaced entry, not only a dropped one.
#[test]
fn mirror_entry_replaced() {
    let keys = Keys::new(0);
    let log = log_of(&[0, 0, 0]);
    let mut c = ClientState::new(ORIGIN);
    c.serve(&keys.issued(&log.checkpoint_at(1)), 10, &log)
        .unwrap();
    let m1 = keys.issued(&log.checkpoint_at(1));
    assert_eq!(
        c.compare(0, &[m1, keys.issued(&log.checkpoint_at(2))], &log)
            .unwrap(),
        CompareVerdict::Verified
    );
    let swapped = [
        keys.issued(&log.checkpoint_at(1)),
        keys.issued(&log.checkpoint_at(3)),
    ];
    assert!(matches!(
        c.compare(0, &swapped, &log).unwrap(),
        CompareVerdict::Alarm(Alarm::MirrorRewritten { .. })
    ));
}

// The relying party waits when its checkpoint is ahead of the mirror.
#[test]
fn gate_waits_when_ahead_of_mirror() {
    let keys = Keys::new(0);
    let log = log_of(&[0, 0]);
    let mut runner = ClientState::new(ORIGIN);
    runner
        .compare(0, &[keys.issued(&log.checkpoint_at(1))], &log)
        .unwrap();
    assert_eq!(
        runner.gate(&keys.issued(&log.checkpoint()), &log).unwrap(),
        Gate::Wait
    );
}

// The async pattern: a ProofCache that starts empty is filled from the log until the call
// succeeds, and agrees with the log itself.
#[test]
fn proof_cache_fetch_and_retry() {
    use rpl_tlog::{ConsistencyProofs, MissingProof, ProofCache};
    let keys = Keys::new(0);
    let log = log_of(&[0, 0, 0]);
    let mut cache = ProofCache::default();
    let mut c = ClientState::new(ORIGIN);
    let served = [
        keys.issued(&log.checkpoint_at(1)),
        keys.issued(&log.checkpoint()),
    ];
    for cp in &served {
        let outcome = loop {
            match c.serve(cp, 100, &cache) {
                Ok(outcome) => break outcome,
                Err(MissingProof { old, new }) => {
                    let proof = log.consistency_proof(&old, &new).unwrap();
                    cache.insert(&old, &new, proof);
                }
            }
        };
        assert_eq!(outcome, ServeOutcome::Accepted);
    }
    let mirror = [
        keys.issued(&log.checkpoint_at(1)),
        keys.issued(&log.checkpoint()),
    ];
    let verdict = loop {
        match c.compare(0, &mirror, &cache) {
            Ok(v) => break v,
            Err(CompareError::Proof(MissingProof { old, new })) => {
                let proof = log.consistency_proof(&old, &new).unwrap();
                cache.insert(&old, &new, proof);
            }
            Err(CompareError::Range { .. }) => panic!("unexpected range error"),
        }
    };
    assert_eq!(verdict, CompareVerdict::Verified);
    let snapshot = c.snapshot();
    assert_eq!(ClientState::restore(snapshot.clone()).snapshot(), snapshot);
}

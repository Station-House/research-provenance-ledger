//! Tests for v0.4.0: genesis format 2 (one to four pins per timestamp authority, D56), the median
//! `T_ckpt` (O23), and `receipt_status` on it, with the replacement case (D54). Counting a seal's
//! logged TSA tokens (D57) is being redesigned and comes in a later release.

mod common;

use rpl_tlog::{
    AttestedTimes, BatchTree, BootstrapPhase, Checkpoint, CosignedCheckpoint, Genesis,
    GenesisError, GenesisParams, Hash, Receipt, ReceiptStatus, TimestampAuthority, WitnessPolicy,
    checkpoint_time,
    genesis::{GENESIS_FORMAT, MAX_TSA_PINS},
    latest_time, local_overdue_alarm, receipt_status, receipt_status_with_leaf,
    time::{committed_before, lower_median},
};
use signed_note::Note;
use tlog_checkpoint::{CheckpointSigner, CheckpointText};

use common::{CODE3, TestKeys, composite_key};

// =========================================================================
// Genesis format 2 (D56)
// =========================================================================

/// A timestamp-authority-phase genesis with four authorities, the last with two pins.
fn tsa_params() -> GenesisParams {
    GenesisParams {
        origin: "example.org/rpl-tsa-log".into(),
        log_keys: vec![composite_key(CODE3, 77).public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: vec![
            TimestampAuthority::single("tsa-a", [0xa1; 32]),
            TimestampAuthority::single("tsa-b", [0xb1; 32]),
            TimestampAuthority::single("tsa-c", [0xc1; 32]),
            TimestampAuthority {
                name: "tsa-d".into(),
                pins: vec![[0xd1; 32], [0xd2; 32]],
            },
        ],
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    }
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
    assert_eq!(g.timestamp_authorities()[3].pins, [[0xd1; 32], [0xd2; 32]]);
    // The layout of the last authority: str8 name, u8 pin count, the pins, then k_tsa and the
    // phase.
    let tail: Vec<u8> = [
        &[5u8][..],
        b"tsa-d",
        &[2],
        &[0xd1; 32],
        &[0xd2; 32],
        &[0, 3],
        &[1],
    ]
    .concat();
    assert!(g.as_bytes().ends_with(&tail));

    // Four pins round-trip; zero or five don't validate.
    let mut four = base.clone();
    four.timestamp_authorities[0].pins = (0..4u8).map(|i| [0xe0 + i; 32]).collect();
    let g4 = Genesis::new(four).unwrap();
    assert_eq!(Genesis::from_bytes(g4.as_bytes()).unwrap(), g4);
    let mut none = base.clone();
    none.timestamp_authorities[0].pins.clear();
    assert!(invalid(none));
    let mut five = base.clone();
    five.timestamp_authorities[0].pins = (0..5u8).map(|i| [0xe0 + i; 32]).collect();
    assert!(invalid(five));
    // A pin repeated within one authority, or across two.
    let mut within = base.clone();
    within.timestamp_authorities[3].pins = vec![[0xd1; 32], [0xd1; 32]];
    assert!(invalid(within));
    let mut across = base.clone();
    across.timestamp_authorities[1].pins = vec![[0xd2; 32]];
    assert!(invalid(across));
    // Exactly 64 authorities round-trip through new and from_bytes; 65 are rejected by both.
    let mut sixty_four = base.clone();
    sixty_four.timestamp_authorities = (0..64u8)
        .map(|i| TimestampAuthority::single(format!("t{i}"), [i; 32]))
        .collect();
    let g64 = Genesis::new(sixty_four.clone()).unwrap();
    assert_eq!(Genesis::from_bytes(g64.as_bytes()).unwrap(), g64);
    let mut many = base;
    many.timestamp_authorities = (0..65u8)
        .map(|i| TimestampAuthority::single(format!("t{i}"), [i; 32]))
        .collect();
    assert!(invalid(many));
    // The 65-authority encoding, built from the 64 one: count 64 -> 65, and one more entry
    // (str8 "t64", one pin) before the trailing k_tsa (u16) and phase (u8).
    let mut bytes = g64.to_bytes();
    let first = bytes.windows(3).position(|w| w == [2, b't', b'0']).unwrap();
    assert_eq!(&bytes[first - 2..first], &64u16.to_be_bytes());
    bytes[first - 2..first].copy_from_slice(&65u16.to_be_bytes());
    let mut extra = vec![3, b't', b'6', b'4', 1];
    extra.extend_from_slice(&[64; 32]);
    let at = bytes.len() - 3;
    bytes.splice(at..at, extra);
    assert!(matches!(
        Genesis::from_bytes(&bytes),
        Err(GenesisError::InvalidPolicy(_))
    ));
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
    // A duplicate pin in an encoding that otherwise decodes is an invalid policy: replace
    // tsa-d's second pin with its first.
    let mut enc = bytes;
    let pos = enc.windows(32).position(|w| w == [0xd2; 32]).unwrap();
    enc[pos..pos + 32].copy_from_slice(&[0xd1; 32]);
    assert!(matches!(
        Genesis::from_bytes(&enc),
        Err(GenesisError::InvalidPolicy(_))
    ));
}

#[test]
fn timestamp_authority_is_a_pinned_authority() {
    use rpl_tlog::rpl_tsa::PinnedAuthority;
    let auths = tsa_params().timestamp_authorities;
    let d = &auths[3];
    assert_eq!(PinnedAuthority::name(d), "tsa-d");
    assert_eq!(d.cert_sha256s(), &[[0xd1; 32], [0xd2; 32]]);
    // A valid genesis list is a valid rpl-tsa authority list.
    assert!(rpl_tlog::rpl_tsa::validate_authorities(&auths).is_ok());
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
    // lower_median depends only on (m, f): `2f < k ≤ m` for some k exactly when f ≤ ⌊(m−1)/2⌋.
    let mut checked = 0u64;
    for m in 1..=7usize {
        for f in 0..=(m - 1) / 2 {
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
    // The bound is tight: with 2f = m the lower middle can be a faulty value below every honest
    // one (m = 2, f = 1: honest [2], faulty [0]).
    assert_eq!(lower_median(&[2, 0]), Some(0));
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
    // A verified leaf_at_index equal to the receipt's own leaf proves inclusion (M1): Included,
    // before the deadline and after it, never a false Overdue.
    let included_late = witnessed(&keys, &log.checkpoint(), [62_000; 3]);
    assert_eq!(
        receipt_status_with_leaf(&receipt, &included_late, None, Some((&leaf, &proof)), 0, 0),
        ReceiptStatus::Included
    );
    assert_eq!(
        receipt_status(&receipt, &included_late, None, 0, 0),
        ReceiptStatus::Overdue,
        "without any proof the median alone decides"
    );
    assert_eq!(
        receipt_status_with_leaf(&receipt, &included, None, Some((&leaf, &proof)), 0, 0),
        ReceiptStatus::Included
    );
}

#[test]
fn committed_before_and_latest_time_on_a_witnessed_seal() {
    let origin = "late.example/log";
    let keys = TestKeys::new(origin, 3, 61);
    let cp = witnessed(
        &keys,
        &common::log_of(origin, &[1]).checkpoint(),
        [5_000, 1_000, 9_000],
    );
    assert_eq!(cp.attestation_times_ms(), [1_000, 5_000, 9_000]);
    assert_eq!(checkpoint_time(&cp), Some(5_000));
    assert_eq!(latest_time(&cp), Some(9_000));
    assert_eq!(latest_time(&cp), cp.latest_cosign_time());
    assert_eq!(committed_before(&cp, 10_000, 0), Some(true));
    assert_eq!(committed_before(&cp, 9_999, 0), Some(false));
    // The functions take unsized implementors too (m4): a `&dyn AttestedTimes`.
    let dyn_cp: &dyn AttestedTimes = &cp;
    assert_eq!(checkpoint_time(dyn_cp), Some(5_000));
    assert_eq!(latest_time(dyn_cp), Some(9_000));
    assert_eq!(committed_before(dyn_cp, 10_000, 0), Some(true));
    // Unattested (k = 0): no time at all.
    let unattested = keys.issued(&common::log_of(origin, &[1]).checkpoint());
    assert_eq!(checkpoint_time(&unattested), None);
    assert_eq!(latest_time(&unattested), None);
    assert_eq!(committed_before(&unattested, u64::MAX, 0), None);
}

#[test]
fn unattested_checkpoints_fall_back_to_the_local_alarm() {
    let origin = "alarm.example/log";
    let keys = TestKeys::new(origin, 3, 62);
    let policy = keys.policy(2);
    let mut log = common::log_of(origin, &[1]);
    log.append(b"receipted");
    let leaf = log.leaf_hash(1);
    let note = BatchTree::new(&[leaf])
        .unwrap()
        .batch(origin, 1, 1_000, 60_000)
        .sign(&keys.bound(2).signer)
        .unwrap();
    let receipt = Receipt::open(&note, 1, leaf, &[], &policy).unwrap();
    // The helper: strictly past deadline + skew on the caller's clock.
    assert!(!local_overdue_alarm(&receipt, 60_000, 0));
    assert!(local_overdue_alarm(&receipt, 60_001, 0));
    assert!(!local_overdue_alarm(&receipt, 61_000, 1_000));
    // No overflow: deadline + skew is computed without wrapping.
    assert!(!local_overdue_alarm(&receipt, u64::MAX, u64::MAX));
    // An unattested checkpoint (k = 0, under the k = 2 genesis's binding): receipt_status is
    // exactly the local alarm.
    let text = CheckpointText::new(origin, 1, log.checkpoint_at(1).root, &[]).unwrap();
    let note = Note::new(&text.to_bytes(), &[keys.log_sig(2, &text)])
        .unwrap()
        .to_bytes();
    let unattested = WitnessPolicy::from_parts(
        policy.binding().clone(),
        &keys.genesis(2).params().log_keys,
        &[],
        0,
        &[],
        0,
        BootstrapPhase::Unattested,
    )
    .unwrap()
    .open(&note)
    .unwrap();
    assert_eq!(checkpoint_time(&unattested), None);
    for now in [0, 60_000, 60_001, 120_000] {
        let want = if local_overdue_alarm(&receipt, now, 0) {
            ReceiptStatus::Overdue
        } else {
            ReceiptStatus::Pending
        };
        assert_eq!(receipt_status(&receipt, &unattested, None, now, 0), want);
    }
}

/// m5: a verified replacement is Overdue even on an unattested log-signed checkpoint, before the
/// deadline: the log's own kind-2 and kind-1 signatures prove the contradiction.
#[test]
fn replacement_on_an_unattested_checkpoint() {
    let origin = "replace.example/log";
    let keys = TestKeys::new(origin, 3, 63);
    let policy = keys.policy(2);
    let mut log = common::log_of(origin, &[1]);
    log.append(b"receipted");
    let leaf = log.leaf_hash(1);
    let note = BatchTree::new(&[leaf])
        .unwrap()
        .batch(origin, 1, 1_000, 60_000)
        .sign(&keys.bound(2).signer)
        .unwrap();
    let receipt = Receipt::open(&note, 1, leaf, &[], &policy).unwrap();
    let mut other = common::log_of(origin, &[1]);
    other.append(b"something else");
    let text = CheckpointText::new(origin, 2, other.checkpoint().root, &[]).unwrap();
    let signed = Note::new(&text.to_bytes(), &[keys.log_sig(2, &text)])
        .unwrap()
        .to_bytes();
    let unattested = WitnessPolicy::from_parts(
        policy.binding().clone(),
        &keys.genesis(2).params().log_keys,
        &[],
        0,
        &[],
        0,
        BootstrapPhase::Unattested,
    )
    .unwrap()
    .open(&signed)
    .unwrap();
    assert_eq!(checkpoint_time(&unattested), None);
    let theirs = other.leaf_hash(1);
    let proof = other.inclusion_proof(1, 2).unwrap();
    assert_eq!(
        receipt_status_with_leaf(&receipt, &unattested, None, Some((&theirs, &proof)), 0, 0),
        ReceiptStatus::Overdue
    );
    assert_eq!(
        receipt_status(&receipt, &unattested, None, 0, 0),
        ReceiptStatus::Pending
    );
}

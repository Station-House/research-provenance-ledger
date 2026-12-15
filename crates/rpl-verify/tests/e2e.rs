//! End to end over `rpl-publisher`'s offline fixtures (its tests/common, included by path): an
//! in-memory sequencer (`MemLog`) behind a mock `Http`, TEST-ONLY timestamp authorities, a virtual
//! clock and an in-memory mirror, sealed by the real `seal_once`. Record entries are appended to
//! the log as the validated route would; `verify` then reads the log and the mirror as the CLI
//! does. Covers pass, pending (unsealed, and sealed but not mirrored), not proven, an extra
//! commitment, a missing one, a mismatch, an anomaly, duplicates, receipts, the agreement of `E`
//! with `rpl_tlog::time::committed_before`, and no verdict on a fork.

#[path = "../../rpl-publisher/tests/common/mod.rs"]
mod common;
mod support;

use std::collections::BTreeMap;

use common::{
    MemMirror, MockClock, MockHttp, ORIGIN, P_MMD_MS, START_MS, World, config, log_config, options,
    run,
};
use rpl_publisher::{ErrorClass, check_mirror_scan};
use rpl_tlog::{BatchTree, ReceiptWire, memlog::MemLog, time::committed_before};
use rpl_verify::{
    input::{Incident, hex},
    verify::{
        DEFAULT_CONTEXT, DEFAULT_WRITER, IncidentVerdict, Params, Report, UnknownRecord, Verdict,
        VerifyError, verify,
    },
};
use support::{Spec, incidents, record, record_by, served_incident, spec};

const SKEW: u64 = 2000;

fn params() -> Params {
    Params {
        context: DEFAULT_CONTEXT.into(),
        writer: DEFAULT_WRITER.into(),
        clock_skew_ms: SKEW,
        revealed_at: None,
        revealed_at_by_incident: BTreeMap::new(),
        p_mmd_ms: P_MMD_MS,
        reveal_margin_ms: 300_000,
    }
}

/// Appends `entry` to the log and publishes it; its leaf index.
fn append(world: &World, entry: &[u8]) -> u64 {
    let i = world.state.borrow_mut().log.append(entry);
    world.publish();
    i
}

/// Appends the expected entry of each of `specs` of `incident`; their leaves.
fn append_all(world: &World, incident: &str, specs: &[Spec]) -> Vec<u64> {
    specs
        .iter()
        .map(|s| append(world, &record(incident, s).to_bytes()))
        .collect()
}

/// One sealing run: tokens at the world's clock (whole seconds), the record, the mirror.
async fn seal(world: &World, mirror: &MemMirror) {
    run(world, &config(world), mirror).await.unwrap();
}

/// Serves a receipt for the entry at `index`, sequenced at `at` (the operator's clock).
fn serve_receipt(world: &World, index: u64, entry: &[u8], at: u64) {
    let tree = BatchTree::new(&[rpl_tlog::record_hash(entry)]).unwrap();
    let note = tree
        .batch(ORIGIN, index, at, at + P_MMD_MS)
        .sign(&world.signer)
        .unwrap();
    let wire = ReceiptWire {
        leaf_index: index,
        entry_hash: rpl_tlog::record_hash(entry),
        proof: tree.proof(0).unwrap(),
        batch_note: note,
    }
    .to_bytes()
    .unwrap();
    world.state.borrow_mut().receipts.insert(index, wire);
}

async fn check(
    world: &World,
    mirror: &MemMirror,
    incidents: &[Incident],
    params: &Params,
) -> Result<Report, VerifyError> {
    let cfg = log_config(world);
    verify(
        &cfg,
        &options(),
        &MockHttp(world),
        mirror,
        &MockClock(world),
        incidents,
        params,
    )
    .await
}

fn by_name<'r>(r: &'r Report, name: &str) -> &'r rpl_verify::verify::IncidentReport {
    r.incidents.iter().find(|i| i.incident == name).unwrap()
}

/// One log, one run, every verdict.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
async fn every_verdict_from_one_log() {
    let world = World::new();
    let mirror = MemMirror::default();
    let t0 = START_MS;
    // pass: three assessments; the first two sealed before the third's submission (which
    // revealed them, the default reveal time), the third after it.
    let pass = vec![spec(t0, 1), spec(t0 + 1000, 2), spec(t0 + 30_000, 3)];
    let pass_leaves = append_all(&world, "pass-incident", &pass[..2]);
    // late: two assessments sealed after the reveal time given for it.
    let late = vec![spec(t0, 4), spec(t0 + 1000, 5)];
    append_all(&world, "late-incident", &late);
    // extra: the log holds three, the input two.
    let extra = vec![spec(t0, 6), spec(t0 + 1, 7), spec(t0 + 2, 8)];
    append_all(&world, "extra-incident", &extra);
    // missing: the input has two, the log one.
    let missing = vec![spec(t0, 9), spec(t0 + 1, 10)];
    append_all(&world, "missing-incident", &missing[..1]);
    // mismatch: the served answers aren't those committed to.
    let mut changed = spec(t0, 11);
    append_all(&world, "mismatch-incident", std::slice::from_ref(&changed));
    changed.tamper = true;
    // Noise: a duplicate, another context, an unknown kind, a malformed record, an opaque entry.
    let dup_leaf = append(&world, &record("pass-incident", &pass[0]).to_bytes());
    append(
        &world,
        &record_by(
            DEFAULT_WRITER,
            "example/other-context",
            "pass-incident",
            [1; 32],
        )
        .to_bytes(),
    );
    let unknown_leaf = append(&world, b"rpl-record/v1\nkind future-kind/1\n");
    let bad_leaf = append(
        &world,
        b"rpl-record/v1\nkind assessment-commitment/1\ntier x\n",
    );
    append(&world, b"an opaque entry");
    // First seal at t0: T_late = t0, E = t0 + 3 s.
    seal(&world, &mirror).await;
    // The third pass assessment, then the second seal at t0 + 60 s.
    world.now.set(t0 + 60_000);
    let third = append_all(&world, "pass-incident", &pass[2..]);
    seal(&world, &mirror).await;
    // pending: appended after the last seal.
    let pending = vec![spec(t0 + 61_000, 12)];
    append_all(&world, "pending-incident", &pending);

    let files = [
        served_incident("pass-incident", &pass),
        served_incident("late-incident", &late),
        served_incident("extra-incident", &extra[..2]),
        served_incident("missing-incident", &missing),
        served_incident("mismatch-incident", &[changed]),
        served_incident("pending-incident", &pending),
    ];
    let incidents = incidents(&files);
    let mut p = params();
    // late: revealed before E = t0 + 3 s.
    p.revealed_at_by_incident
        .insert("late-incident".into(), t0 + 2_999);
    // the rest: at t0 + 90 s, after every submission and before the verifier's clock at the
    // second check (a reveal time after the verifier's clock is from the future, and fails); the
    // pass incident keeps its own default.
    p.revealed_at_by_incident
        .insert("extra-incident".into(), t0 + 90_000);
    p.revealed_at_by_incident
        .insert("missing-incident".into(), t0 + 90_000);
    p.revealed_at_by_incident
        .insert("mismatch-incident".into(), t0 + 90_000);
    p.revealed_at_by_incident
        .insert("pending-incident".into(), t0 + 90_000);
    // Within P_mmd of its submission, the missing commitment is pending (the platform may still be
    // appending it); once P_mmd has passed, it fails.
    let r = check(&world, &mirror, &incidents, &p).await.unwrap();
    assert_eq!(r.checked_at_ms, world.now.get());
    let i = by_name(&r, "missing-incident");
    assert_eq!(i.assessments[1].verdict, Verdict::Pending);
    world.now.set(t0 + 2 * P_MMD_MS);
    let r = check(&world, &mirror, &incidents, &p).await.unwrap();

    assert_eq!(r.schema, "rpl-verify/assessments/v1");
    assert_eq!(r.counted_seals, 2);
    assert_eq!(r.log_size, world.checkpoint().size);
    assert_eq!(r.mirror_head_size, mirror.head_checkpoint().map(|c| c.size));
    assert_eq!(r.unknown_records, 1);
    assert_eq!(
        r.unknown,
        vec![UnknownRecord {
            leaf: unknown_leaf,
            class: "unknown-kind",
            kind: Some("future-kind/1".into())
        }]
    );
    assert_eq!(r.anomalies.len(), 1);
    assert_eq!(r.anomalies[0].leaf, bad_leaf);

    let i = by_name(&r, "pass-incident");
    assert_eq!(i.verdict, IncidentVerdict::Pass, "{i:#?}");
    assert_eq!(i.revealed_at_ms, t0 + 30_000);
    assert_eq!(
        i.assessments.iter().map(|a| a.verdict).collect::<Vec<_>>(),
        vec![
            Verdict::CommittedBeforeReveal,
            Verdict::CommittedBeforeReveal,
            Verdict::Revealing
        ]
    );
    assert_eq!(i.assessments[0].leaf, Some(pass_leaves[0]));
    assert_eq!(i.assessments[0].duplicate_leaves, vec![dup_leaf]);
    assert_eq!(i.assessments[0].existence_bound_ms, Some(t0 + 1000 + SKEW));
    assert_eq!(i.assessments[2].leaf, Some(third[0]));
    let s = i.assessments[2].seal.as_ref().unwrap();
    assert_eq!(s.t_late_ms, Some(t0 + 60_000));
    assert!(s.mirrored);

    let i = by_name(&r, "late-incident");
    assert_eq!(i.verdict, IncidentVerdict::NotProven);
    assert!(
        i.assessments
            .iter()
            .all(|a| a.verdict == Verdict::NotProven)
    );
    assert_eq!(i.assessments[0].margin_ms, Some(-1));

    let i = by_name(&r, "extra-incident");
    assert_eq!(i.verdict, IncidentVerdict::Fail);
    assert_eq!(
        i.unopened_commitments,
        vec![hex(&support::commitment("extra-incident", &extra[2]))]
    );

    let i = by_name(&r, "missing-incident");
    assert_eq!(i.verdict, IncidentVerdict::Fail);
    assert_eq!(i.assessments[1].verdict, Verdict::NotInLog);

    let i = by_name(&r, "mismatch-incident");
    assert_eq!(i.verdict, IncidentVerdict::Fail);
    assert_eq!(i.assessments[0].verdict, Verdict::Mismatch);

    let i = by_name(&r, "pending-incident");
    assert_eq!(i.verdict, IncidentVerdict::Pending, "{i:#?}");
    assert_eq!(i.assessments[0].verdict, Verdict::Pending);

    assert_eq!(r.exit_code, 3);
    // The readable summary and the JSON never carry a salt or an answer.
    let text = rpl_verify::text::render(&r);
    let json = serde_json::to_string(&r).unwrap();
    for out in [&text, &json] {
        assert!(!out.contains("Synthetic summary"));
        for seed in 1..=12 {
            assert!(!out.contains(&support::salt(seed)));
        }
    }
    assert!(text.contains("ANOMALY"));
    assert!(text.contains("result: FAILED: the log holds a malformed record"));
}

/// A malformed record anywhere fails the run (O28), though every incident passes.
#[tokio::test]
async fn an_anomaly_fails_an_otherwise_clean_run() {
    let world = World::new();
    let mirror = MemMirror::default();
    let specs = vec![spec(START_MS, 1)];
    append_all(&world, "fine", &specs);
    append(&world, b"rpl-record/v1\ngarbage\n");
    seal(&world, &mirror).await;
    let incs = incidents(&[served_incident("fine", &specs)]);
    let mut p = params();
    p.revealed_at = Some(START_MS + 3_000);
    // The verifier runs after the reveal (a reveal time after its clock is from the future).
    world.now.set(START_MS + 10_000);
    let r = check(&world, &mirror, &incs, &p).await.unwrap();
    assert_eq!(r.incidents[0].verdict, IncidentVerdict::Pass);
    assert_eq!(r.anomalies.len(), 1);
    assert_eq!(r.exit_code, 3);
}

/// A record this build can't read (an unknown version or kind) keeps an otherwise clean run from
/// passing: exit 4, reported apart from the incidents (a newer verifier may read it).
#[tokio::test]
async fn an_unreadable_record_keeps_a_clean_run_from_passing() {
    for entry in [
        &b"rpl-record/v2\nanything\n"[..],
        &b"rpl-record/v1\nkind assessment-commitment/2\nwhatever follows\n"[..],
    ] {
        let world = World::new();
        let mirror = MemMirror::default();
        let specs = vec![spec(START_MS, 1)];
        append_all(&world, "fine", &specs);
        let leaf = append(&world, entry);
        seal(&world, &mirror).await;
        let incs = incidents(&[served_incident("fine", &specs)]);
        let mut p = params();
        p.revealed_at = Some(START_MS + 3_000);
        world.now.set(START_MS + 10_000);
        let r = check(&world, &mirror, &incs, &p).await.unwrap();
        assert_eq!(r.incidents[0].verdict, IncidentVerdict::Pass);
        assert_eq!(r.anomalies.len(), 0);
        assert_eq!(r.unknown.len(), 1);
        assert_eq!(r.unknown[0].leaf, leaf);
        assert_eq!(r.exit_code, 4);
        let text = rpl_verify::text::render(&r);
        assert!(text.contains("UNREADABLE RECORD"), "{text}");
        assert!(text.contains("NOT A PASS"), "{text}");
    }
}

/// A clean log: exit 0, with the operator's receipt time beside each found entry.
#[tokio::test]
async fn a_clean_pass_with_operator_times() {
    let world = World::new();
    let mirror = MemMirror::default();
    let t0 = START_MS;
    let specs = vec![spec(t0, 1), spec(t0 + 1, 2), spec(t0 + 2, 3)];
    let leaves = append_all(&world, "clean", &specs);
    serve_receipt(
        &world,
        leaves[0],
        &record("clean", &specs[0]).to_bytes(),
        t0 + 7,
    );
    // A receipt for another entry at the second leaf.
    serve_receipt(&world, leaves[1], b"another entry", t0 + 8);
    seal(&world, &mirror).await;
    let incs = incidents(&[served_incident("clean", &specs)]);
    let mut p = params();
    p.revealed_at = Some(t0 + 3_000);
    world.now.set(t0 + 10_000);
    let r = check(&world, &mirror, &incs, &p).await.unwrap();
    assert_eq!(r.exit_code, 0, "{r:#?}");
    let a = &r.incidents[0].assessments;
    assert_eq!(
        a[0].operator_time.as_ref().unwrap().sequenced_at_ms,
        Some(t0 + 7)
    );
    let other = a[1].operator_time.as_ref().unwrap();
    assert_eq!(other.sequenced_at_ms, None);
    assert!(other.note.as_deref().unwrap().contains("another entry"));
    let none = a[2].operator_time.as_ref().unwrap();
    assert!(none.note.as_deref().unwrap().contains("404"));
}

/// `E ≤ revealed_at` is exactly `rpl_tlog`'s `committed_before(seal, revealed_at, skew)` on the
/// counted seal: at the boundary, and one millisecond either side.
#[tokio::test]
async fn the_boundary_agrees_with_committed_before() {
    let world = World::new();
    let mirror = MemMirror::default();
    let t0 = START_MS + 123_456; // the seal's genTime floors this to whole seconds
    world.now.set(t0);
    let specs = vec![spec(START_MS, 1)];
    let leaf = append_all(&world, "edge", &specs)[0];
    seal(&world, &mirror).await;
    let e = t0 / 1000 * 1000 + 1000 + SKEW;
    let incs = incidents(&[served_incident("edge", &specs)]);
    let cfg = log_config(&world);
    let opts = options();
    let (http, clock) = (MockHttp(&world), MockClock(&world));
    let scan = check_mirror_scan(&cfg, &opts, &http, &mirror, &clock)
        .await
        .unwrap();
    let counted = scan.scan().first_seal_including(leaf).unwrap().unwrap();
    for (revealed, want) in [
        (e - 1, Verdict::NotProven),
        (e, Verdict::CommittedBeforeReveal),
        (e + 1, Verdict::CommittedBeforeReveal),
    ] {
        let mut p = params();
        p.revealed_at = Some(revealed);
        let r = check(&world, &mirror, &incs, &p).await.unwrap();
        let a = &r.incidents[0].assessments[0];
        assert_eq!(a.existence_bound_ms, Some(e));
        assert_eq!(a.verdict, want, "revealed {revealed}");
        assert_eq!(
            committed_before(counted, revealed, SKEW),
            Some(want == Verdict::CommittedBeforeReveal)
        );
    }
}

/// A seal record the mirror doesn't cover yet: pending, exit 4.
#[tokio::test]
async fn sealed_but_not_mirrored_is_pending() {
    let world = World::new();
    let mirror = MemMirror::default();
    let specs = vec![spec(START_MS, 1)];
    append_all(&world, "early", &specs);
    seal(&world, &mirror).await;
    let late = vec![spec(START_MS + 1, 2)];
    append_all(&world, "later", &late);
    // The run appends its seal record, then fails to mirror.
    mirror.fail_next.set(1);
    assert!(run(&world, &config(&world), &mirror).await.is_err());
    let incs = incidents(&[served_incident("later", &late)]);
    let mut p = params();
    p.revealed_at = Some(START_MS + 3_000);
    world.now.set(START_MS + 10_000);
    let r = check(&world, &mirror, &incs, &p).await.unwrap();
    assert_eq!(r.counted_seals, 2);
    let a = &r.incidents[0].assessments[0];
    assert_eq!(a.verdict, Verdict::Pending, "{a:#?}");
    assert!(!a.seal.as_ref().unwrap().mirrored);
    assert_eq!(r.exit_code, 4);
}

/// A mirror holding a checkpoint of another tree: no verdict at all.
#[tokio::test]
async fn no_verdict_on_a_fork() {
    let world = World::new();
    let mirror = MemMirror::default();
    let specs = vec![spec(START_MS, 1)];
    append_all(&world, "forked", &specs);
    seal(&world, &mirror).await;
    // The log grows past the mirror's head; the mirror then gets a checkpoint of that size from
    // another tree, signed by the log key (entry 1 rewritten).
    world.add_entries(1);
    let mut fork = MemLog::new(ORIGIN);
    fork.append(world.genesis.as_bytes());
    fork.append(b"forked entry 1");
    while fork.size() < world.checkpoint().size {
        fork.append(b"more");
    }
    mirror
        .notes
        .borrow_mut()
        .push(world.sign(&fork.checkpoint()));
    let incs = incidents(&[served_incident("forked", &specs)]);
    let mut p = params();
    p.revealed_at = Some(START_MS + 3_600_000);
    match check(&world, &mirror, &incs, &p).await {
        Err(VerifyError::Log(e)) => assert_eq!(e.class(), ErrorClass::Safety, "{e:?}"),
        Ok(_) => panic!("a verdict over a forked mirror"),
        Err(e) => panic!("{e}"),
    }
}

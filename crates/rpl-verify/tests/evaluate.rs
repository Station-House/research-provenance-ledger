//! The pure check ([`evaluate`]) over a hand-built log: the verdicts and their boundaries, the
//! count rules, duplicates, the reveal time's sources, and the exit codes.

mod support;

use std::collections::BTreeMap;

use rpl_tlog::AssessmentCommitment;
use rpl_verify::{
    input::{Incident, hex},
    verify::{
        DEFAULT_CONTEXT, DEFAULT_WRITER, IncidentReport, IncidentVerdict, LogRecords, Params,
        RevealSource, SealInfo, Verdict, evaluate, exit_code,
    },
};
use serde_json::json;
use support::{Spec, commitment, incidents, record, record_by, served_incident, spec};

/// 2026-12-10T00:00:00Z.
const T0: u64 = 1_796_860_800_000;
const SKEW: u64 = 2000;

fn params() -> Params {
    Params {
        context: DEFAULT_CONTEXT.into(),
        writer: DEFAULT_WRITER.into(),
        clock_skew_ms: SKEW,
        revealed_at: None,
        revealed_at_by_incident: BTreeMap::new(),
    }
}

/// A log holding `records` at leaves 1, 2, …
fn log_of(records: &[AssessmentCommitment]) -> LogRecords {
    LogRecords {
        log_size: records.len() as u64 + 1,
        mirror_head_size: Some(records.len() as u64 + 1),
        records: records
            .iter()
            .enumerate()
            .map(|(i, r)| (i as u64 + 1, r.clone()))
            .collect(),
        ..LogRecords::default()
    }
}

/// Every leaf sealed by one mirrored seal with `T_late = t_late`.
fn sealed_at(t_late: u64) -> impl Fn(u64) -> Option<SealInfo> {
    move |leaf| {
        Some(SealInfo {
            size: leaf + 1,
            record_leaf: 100 + leaf,
            t_late_ms: Some(t_late),
            t_ckpt_ms: Some(t_late),
            mirrored: true,
        })
    }
}

fn check(
    incident: &Incident,
    log: &LogRecords,
    seal_of: &dyn Fn(u64) -> Option<SealInfo>,
    params: &Params,
) -> IncidentReport {
    evaluate(incident, log, seal_of, params).unwrap()
}

fn three() -> Vec<Spec> {
    vec![spec(T0, 1), spec(T0 + 10_000, 2), spec(T0 + 20_000, 3)]
}

fn verdicts(r: &IncidentReport) -> Vec<Verdict> {
    r.assessments.iter().map(|a| a.verdict).collect()
}

#[test]
fn every_assessment_committed_before_the_reveal() {
    let specs = three();
    let inc = &incidents(&[served_incident("a", &specs)])[0];
    let log = log_of(&specs.iter().map(|s| record("a", s)).collect::<Vec<_>>());
    let mut p = params();
    p.revealed_at = Some(T0 + 60_000);
    let r = check(inc, &log, &sealed_at(T0 + 30_000), &p);
    assert_eq!(r.verdict, IncidentVerdict::Pass);
    assert_eq!(r.revealed_at_source, RevealSource::Flag);
    assert_eq!(
        serde_json::to_value(r.revealed_at_source).unwrap(),
        json!(r.revealed_at_source.as_str())
    );
    assert_eq!(verdicts(&r), vec![Verdict::CommittedBeforeReveal; 3]);
    let a = &r.assessments[0];
    assert_eq!(a.leaf, Some(1));
    assert_eq!(a.existence_bound_ms, Some(T0 + 30_000 + 1000 + SKEW));
    assert_eq!(a.margin_ms, Some(60_000 - 33_000));
    assert_eq!(
        a.leaf_hash.as_deref(),
        Some(hex(&record("a", &specs[0]).leaf_hash().0).as_str())
    );
    assert_eq!(r.log_commitments.len(), 3);
    assert_eq!(r.unopened_commitments, Vec::<String>::new());
    assert_eq!(exit_code(&[r]), 0);
}

/// `E ≤ revealed_at` passes, at the boundary too; one millisecond later is not proven.
#[test]
fn the_boundary() {
    let specs = vec![spec(T0, 1), spec(T0 + 1, 2)];
    let inc = &incidents(&[served_incident("b", &specs)])[0];
    let log = log_of(&specs.iter().map(|s| record("b", s)).collect::<Vec<_>>());
    let t_late = T0 + 5_000;
    let e = t_late + 1000 + SKEW;
    let mut p = params();
    for (revealed, want, iv) in [
        (e, Verdict::CommittedBeforeReveal, IncidentVerdict::Pass),
        (e + 1, Verdict::CommittedBeforeReveal, IncidentVerdict::Pass),
        (e - 1, Verdict::NotProven, IncidentVerdict::NotProven),
    ] {
        p.revealed_at = Some(revealed);
        let r = check(inc, &log, &sealed_at(t_late), &p);
        assert_eq!(
            verdicts(&r),
            vec![want; 2],
            "revealed at E{:+}",
            revealed.cast_signed() - e.cast_signed()
        );
        assert_eq!(r.verdict, iv);
    }
    // E == revealed_at + 1 ms, by the seal's time: not proven, 1 ms over.
    p.revealed_at = Some(e);
    let r = check(inc, &log, &sealed_at(t_late + 1), &p);
    assert_eq!(r.assessments[0].verdict, Verdict::NotProven);
    assert_eq!(r.assessments[0].margin_ms, Some(-1));
    assert_eq!(exit_code(&[r]), 4);
    // The skew is part of the bound.
    p.clock_skew_ms = 0;
    p.revealed_at = Some(t_late + 1000);
    let r = check(inc, &log, &sealed_at(t_late), &p);
    assert_eq!(r.verdict, IncidentVerdict::Pass);
}

/// With the default reveal time (the latest submission), the third assessment, whose submission
/// revealed the others, is `revealing` (not a failure); the first two must still precede it.
#[test]
fn the_revealing_submission() {
    let specs = three();
    let inc = &incidents(&[served_incident("c", &specs)])[0];
    let log = log_of(&specs.iter().map(|s| record("c", s)).collect::<Vec<_>>());
    let p = params();
    // Leaves 1 and 2 sealed before the third submission (T0 + 20 s), leaf 3 after.
    let seal_of = |leaf: u64| {
        Some(SealInfo {
            size: leaf + 1,
            record_leaf: 10 + leaf,
            t_late_ms: Some(if leaf < 3 { T0 + 15_000 } else { T0 + 40_000 }),
            t_ckpt_ms: None,
            mirrored: true,
        })
    };
    let r = check(inc, &log, &seal_of, &p);
    assert_eq!(r.revealed_at_source, RevealSource::LatestSubmission);
    assert_eq!(r.revealed_at_ms, T0 + 20_000);
    assert_eq!(
        verdicts(&r),
        vec![
            Verdict::CommittedBeforeReveal,
            Verdict::CommittedBeforeReveal,
            Verdict::Revealing
        ]
    );
    assert_eq!(r.verdict, IncidentVerdict::Pass);
    assert_eq!(r.assessments[2].margin_ms, Some(-23_000));
    // A second assessment sealed late is not proven: only the revealing one is excused.
    let late = |leaf: u64| sealed_at(T0 + 40_000)(leaf);
    let r = check(inc, &log, &late, &p);
    assert_eq!(
        verdicts(&r),
        vec![Verdict::NotProven, Verdict::NotProven, Verdict::Revealing]
    );
    assert_eq!(r.verdict, IncidentVerdict::NotProven);
    // Fewer than three assessments: no revealing one.
    let inc2 = &incidents(&[served_incident("c", &specs[..2])])[0];
    let r = check(inc2, &log, &late, &p);
    assert_eq!(r.revealed_at_ms, T0 + 10_000);
    assert_eq!(verdicts(&r)[1], Verdict::NotProven);
    // Two at the latest time: neither is the revealing one.
    let tied = vec![spec(T0, 1), spec(T0 + 20_000, 2), spec(T0 + 20_000, 3)];
    let inc3 = &incidents(&[served_incident("c", &tied)])[0];
    let log3 = log_of(&tied.iter().map(|s| record("c", s)).collect::<Vec<_>>());
    let r = check(inc3, &log3, &late, &p);
    assert_eq!(verdicts(&r)[1..], [Verdict::NotProven, Verdict::NotProven]);
}

#[test]
fn reveal_time_sources_in_order() {
    let specs = three();
    let mut v = served_incident("d", &specs);
    let inc_plain = incidents(&[v.clone()]).remove(0);
    v["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T00:01:00.000Z");
    let inc = incidents(&[v]).remove(0);
    let log = log_of(&specs.iter().map(|s| record("d", s)).collect::<Vec<_>>());
    let seal = sealed_at(T0);
    let mut p = params();
    let r = check(&inc_plain, &log, &seal, &p);
    assert_eq!(
        (r.revealed_at_source, r.revealed_at_ms),
        (RevealSource::LatestSubmission, T0 + 20_000)
    );
    let r = check(&inc, &log, &seal, &p);
    assert_eq!(
        (r.revealed_at_source, r.revealed_at_ms),
        (RevealSource::Served, T0 + 60_000)
    );
    p.revealed_at = Some(T0 + 70_000);
    let r = check(&inc, &log, &seal, &p);
    assert_eq!(
        (r.revealed_at_source, r.revealed_at_ms),
        (RevealSource::Flag, T0 + 70_000)
    );
    p.revealed_at_by_incident.insert("d".into(), T0 + 80_000);
    let r = check(&inc, &log, &seal, &p);
    assert_eq!(
        (r.revealed_at_source, r.revealed_at_ms),
        (RevealSource::FlagForIncident, T0 + 80_000)
    );
    // A stated reveal before a submission: the times contradict each other.
    p.revealed_at_by_incident.insert("d".into(), T0 + 15_000);
    let r = check(&inc, &log, &seal, &p);
    assert_eq!(r.assessments[2].verdict, Verdict::SubmittedAfterReveal);
    assert_eq!(r.verdict, IncidentVerdict::Fail);
}

#[test]
fn pending_until_sealed_and_mirrored() {
    let specs = vec![spec(T0, 1), spec(T0 + 1, 2)];
    let inc = &incidents(&[served_incident("e", &specs)])[0];
    let log = log_of(&specs.iter().map(|s| record("e", s)).collect::<Vec<_>>());
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    let seal_of = |leaf: u64| {
        (leaf == 2).then_some(SealInfo {
            size: 3,
            record_leaf: 3,
            t_late_ms: Some(T0),
            t_ckpt_ms: Some(T0),
            mirrored: false,
        })
    };
    let r = check(inc, &log, &seal_of, &p);
    assert_eq!(verdicts(&r), vec![Verdict::Pending, Verdict::Pending]);
    assert!(r.assessments[1].detail.contains("isn't mirrored"));
    assert_eq!(r.verdict, IncidentVerdict::Pending);
    assert_eq!(exit_code(&[r]), 4);
}

#[test]
fn not_in_the_log() {
    let specs = vec![spec(T0, 1), spec(T0 + 1, 2)];
    let inc = &incidents(&[served_incident("f", &specs)])[0];
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    // The second only under another writer; nothing of a third context counts.
    let log = log_of(&[
        record("f", &specs[0]),
        record_by(
            "other-writer",
            DEFAULT_CONTEXT,
            "f",
            commitment("f", &specs[1]),
        ),
        record_by(
            DEFAULT_WRITER,
            "other/context",
            "f",
            commitment("f", &specs[1]),
        ),
    ]);
    let mut log = log;
    log.records.retain(|(_, r)| r.context() == DEFAULT_CONTEXT);
    let r = check(inc, &log, &sealed_at(T0), &p);
    assert_eq!(
        verdicts(&r),
        vec![Verdict::CommittedBeforeReveal, Verdict::NotInLog]
    );
    assert!(r.assessments[1].detail.contains("another writer"));
    assert_eq!(r.verdict, IncidentVerdict::Fail);
    let r = check(inc, &log_of(&[]), &sealed_at(T0), &p);
    assert_eq!(verdicts(&r), vec![Verdict::NotInLog; 2]);
    assert_eq!(exit_code(&[r]), 3);
}

#[test]
fn a_mismatch_fails() {
    let mut s = spec(T0, 1);
    s.tamper = true;
    let inc = &incidents(&[served_incident("g", &[s.clone()])])[0];
    // The log holds the served (original) commitment; the revealed answers open another.
    let log = log_of(&[record("g", &s)]);
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    let r = check(inc, &log, &sealed_at(T0), &p);
    assert_eq!(r.assessments[0].verdict, Verdict::Mismatch);
    assert_eq!(
        r.assessments[0].served_commitment.as_deref(),
        Some(hex(&commitment("g", &s)).as_str())
    );
    // The log's commitment is one no revealed assessment opens.
    assert_eq!(r.unopened_commitments.len(), 1);
    assert_eq!(r.verdict, IncidentVerdict::Fail);
}

#[test]
fn an_uncheckable_assessment_fails() {
    let mut v = served_incident("h", &[spec(T0, 1)]);
    v["incident"]["assessment"]["assessments"][0]["provenance"] = serde_json::Value::Null;
    let inc = &incidents(&[v])[0];
    let r = check(inc, &log_of(&[]), &sealed_at(T0), &params());
    assert_eq!(r.assessments[0].verdict, Verdict::Uncheckable);
    assert!(r.assessments[0].detail.contains("no commitment"));
    assert_eq!(r.verdict, IncidentVerdict::Fail);
}

#[test]
fn the_count_rules() {
    let specs = three();
    let extra = spec(T0 + 30_000, 9);
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    // An extra commitment for the incident fails, whether or not the input has every assessment.
    let inc = &incidents(&[served_incident("i", &specs[..2])])[0];
    let log = log_of(&specs.iter().map(|s| record("i", s)).collect::<Vec<_>>());
    let r = check(inc, &log, &sealed_at(T0), &p);
    assert_eq!(r.verdict, IncidentVerdict::Fail);
    assert_eq!(
        r.unopened_commitments,
        vec![hex(&commitment("i", &specs[2]))]
    );
    assert_eq!(verdicts(&r), vec![Verdict::CommittedBeforeReveal; 2]);
    // An extra one under another writer counts too: it's a commitment for the incident.
    let inc = &incidents(&[served_incident("i", &specs)])[0];
    let mut records: Vec<_> = specs.iter().map(|s| record("i", s)).collect();
    records.push(record_by(
        "w2",
        DEFAULT_CONTEXT,
        "i",
        commitment("i", &extra),
    ));
    let r = check(inc, &log_of(&records), &sealed_at(T0), &p);
    assert_eq!(r.verdict, IncidentVerdict::Fail);
    assert_eq!(r.log_commitments.len(), 4);
    assert!(r.notes.iter().any(|n| n.contains("more than the 3")));
    // Another incident's records don't count.
    let mut records: Vec<_> = specs.iter().map(|s| record("i", s)).collect();
    records.push(record("j", &extra));
    let r = check(inc, &log_of(&records), &sealed_at(T0), &p);
    assert_eq!(r.verdict, IncidentVerdict::Pass);
    // Four revealed (more than an incident takes), all in the log: the cap fails it.
    let four: Vec<Spec> = (1..=4).map(|i| spec(T0 + u64::from(i), i)).collect();
    let inc = &incidents(&[served_incident("k", &four)])[0];
    let log = log_of(&four.iter().map(|s| record("k", s)).collect::<Vec<_>>());
    let r = check(inc, &log, &sealed_at(T0), &p);
    assert_eq!(r.verdict, IncidentVerdict::Fail);
    assert_eq!(r.unopened_commitments, Vec::<String>::new());
}

/// From the export, which leaves out excluded assessments without saying whose, an unopened
/// commitment is not proven rather than failed; from a served incident it fails.
#[test]
fn the_export_leaves_excluded_assessments_out() {
    let specs = three();
    let log = log_of(&specs.iter().map(|s| record("l", s)).collect::<Vec<_>>());
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    let mut inc = incidents(&[served_incident("l", &specs[..2])]).remove(0);
    inc.served = false;
    inc.export_excluded = Some(1);
    let r = check(&inc, &log, &sealed_at(T0), &p);
    assert_eq!(r.verdict, IncidentVerdict::NotProven);
    assert!(r.notes.iter().any(|n| n.contains("excluded")));
    inc.export_excluded = Some(0);
    assert_eq!(
        check(&inc, &log, &sealed_at(T0), &p).verdict,
        IncidentVerdict::Fail
    );
    inc.export_excluded = Some(1);
    inc.served = true;
    assert_eq!(
        check(&inc, &log, &sealed_at(T0), &p).verdict,
        IncidentVerdict::Fail
    );
}

/// Identical bytes at several leaves: the first counts, the rest are listed.
#[test]
fn duplicates() {
    let specs = vec![spec(T0, 1)];
    let inc = &incidents(&[served_incident("m", &specs)])[0];
    let r0 = record("m", &specs[0]);
    let log = log_of(&[r0.clone(), record("n", &spec(T0, 2)), r0.clone(), r0]);
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    // The seal including leaf 1 is the first; a later leaf would be sealed later.
    let seal_of = |leaf: u64| sealed_at(if leaf == 1 { T0 } else { T0 + 10_000_000 })(leaf);
    let r = check(inc, &log, &seal_of, &p);
    assert_eq!(r.assessments[0].leaf, Some(1));
    assert_eq!(r.assessments[0].duplicate_leaves, vec![3, 4]);
    assert_eq!(r.assessments[0].verdict, Verdict::CommittedBeforeReveal);
    assert_eq!(r.log_commitments.len(), 1);
}

#[test]
fn records_are_classified() {
    let mut log = LogRecords::default();
    let mine = record("o", &spec(T0, 1));
    log.observe(1, &mine.to_bytes(), DEFAULT_CONTEXT);
    log.observe(
        2,
        &record_by(DEFAULT_WRITER, "other/ctx", "o", [7; 32]).to_bytes(),
        DEFAULT_CONTEXT,
    );
    log.observe(
        3,
        b"rpl-record/v1\nkind assessment-commitment/1\n",
        DEFAULT_CONTEXT,
    );
    log.observe(4, b"rpl-record/v2\nwhatever\n", DEFAULT_CONTEXT);
    log.observe(5, b"rpl-record/v1\nkind future-kind/1\n", DEFAULT_CONTEXT);
    log.observe(6, b"an opaque entry", DEFAULT_CONTEXT);
    log.observe(7, b"rpl-seal-nudge/v1\nfloor 3\n", DEFAULT_CONTEXT);
    let mut upper = mine.to_bytes();
    let n = upper.len();
    upper[n - 2] = b'F';
    log.observe(8, &upper, DEFAULT_CONTEXT);
    assert_eq!(log.records, vec![(1, mine)]);
    assert_eq!(log.unknown_records, 2);
    assert_eq!(
        log.anomalies.iter().map(|a| a.leaf).collect::<Vec<_>>(),
        vec![3, 8]
    );
}

#[test]
fn exit_codes() {
    let specs = vec![spec(T0, 1)];
    let inc = &incidents(&[served_incident("p", &specs)])[0];
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    let pass = check(inc, &log_of(&[record("p", &specs[0])]), &sealed_at(T0), &p);
    let pending = check(inc, &log_of(&[record("p", &specs[0])]), &|_| None, &p);
    let fail = check(inc, &log_of(&[]), &sealed_at(T0), &p);
    assert_eq!(exit_code(std::slice::from_ref(&pass)), 0);
    assert_eq!(exit_code(&[pass.clone(), pending.clone()]), 4);
    assert_eq!(exit_code(&[pending, fail, pass]), 3);
    assert_eq!(exit_code(&[]), 0);
}

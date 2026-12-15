//! The pure check ([`evaluate`]) over a hand-built log: the verdicts and their boundaries, the
//! count rules, duplicates, the reveal time's sources, and the exit codes.

mod support;

use std::collections::BTreeMap;

use rpl_tlog::AssessmentCommitment;
use rpl_verify::{
    input::{Incident, hex},
    verify::{
        Anomaly, DEFAULT_CONTEXT, DEFAULT_WRITER, IncidentReport, IncidentVerdict, LogRecords,
        Params, RevealSource, SealInfo, UnknownRecord, Verdict, evaluate, exit_code,
    },
};
use serde_json::json;
use support::{Spec, commitment, incidents, record, record_by, served_incident, spec};

/// 2026-12-10T00:00:00Z.
const T0: u64 = 1_796_860_800_000;
const SKEW: u64 = 2000;
const P_MMD: u64 = 3_600_000;
const MARGIN: u64 = 300_000;
/// The verifier's clock in most tests: long past every submission plus `P_mmd`.
const LATER: u64 = T0 + 10 * P_MMD;

fn params() -> Params {
    Params {
        context: DEFAULT_CONTEXT.into(),
        writer: DEFAULT_WRITER.into(),
        clock_skew_ms: SKEW,
        revealed_at: None,
        revealed_at_by_incident: BTreeMap::new(),
        p_mmd_ms: P_MMD,
        reveal_margin_ms: MARGIN,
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
    check_at(incident, log, seal_of, params, LATER)
}

fn check_at(
    incident: &Incident,
    log: &LogRecords,
    seal_of: &dyn Fn(u64) -> Option<SealInfo>,
    params: &Params,
    now: u64,
) -> IncidentReport {
    evaluate(incident, log, seal_of, params, now).unwrap()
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
    assert_eq!(exit_code(&[r], &[], &[]), 0);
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
    assert_eq!(exit_code(&[r], &[], &[]), 4);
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
    assert_eq!(exit_code(&[r], &[], &[]), 4);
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
    assert_eq!(exit_code(&[r], &[], &[]), 3);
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
        log.unknown,
        vec![
            UnknownRecord {
                leaf: 4,
                class: "unknown-version",
                kind: None
            },
            UnknownRecord {
                leaf: 5,
                class: "unknown-kind",
                kind: Some("future-kind/1".into())
            },
        ]
    );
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
    assert_eq!(exit_code(std::slice::from_ref(&pass), &[], &[]), 0);
    assert_eq!(exit_code(&[pass.clone(), pending.clone()], &[], &[]), 4);
    assert_eq!(
        exit_code(&[pending, fail.clone(), pass.clone()], &[], &[]),
        3
    );
    assert_eq!(exit_code(&[], &[], &[]), 0);
    // A malformed record anywhere fails the run, whatever the incidents' verdicts (O28).
    let anomaly = Anomaly {
        leaf: 9,
        error: "malformed".into(),
    };
    assert_eq!(
        exit_code(
            std::slice::from_ref(&pass),
            std::slice::from_ref(&anomaly),
            &[]
        ),
        3
    );
    assert_eq!(exit_code(&[], std::slice::from_ref(&anomaly), &[]), 3);
    // A record this build can't read: never a pass (exit 4 at best); a failure still wins.
    let unknown = UnknownRecord {
        leaf: 10,
        class: "unknown-kind",
        kind: Some("assessment-commitment/2".into()),
    };
    let u = std::slice::from_ref(&unknown);
    assert_eq!(exit_code(std::slice::from_ref(&pass), &[], u), 4);
    assert_eq!(exit_code(&[], &[], u), 4);
    assert_eq!(exit_code(&[pass.clone(), fail.clone()], &[], u), 3);
    assert_eq!(exit_code(std::slice::from_ref(&pass), &[anomaly], u), 3);
}

/// A reveal time (served or given) or a submission time later than the verifier's clock plus
/// `P_clock_skew` is from the future: it fails. At the bound it doesn't.
#[test]
fn times_from_the_future_fail() {
    let specs = three();
    let log = log_of(&specs.iter().map(|s| record("ft", s)).collect::<Vec<_>>());
    let seal = sealed_at(T0);
    let now = T0 + 600_000;
    // A given reveal time: at now + skew it stands; 1 ms later it fails the incident.
    let inc = incidents(&[served_incident("ft", &specs)]).remove(0);
    let mut p = params();
    p.revealed_at = Some(now + SKEW);
    let r = check_at(&inc, &log, &seal, &p, now);
    assert_eq!(r.verdict, IncidentVerdict::Pass);
    p.revealed_at = Some(now + SKEW + 1);
    let r = check_at(&inc, &log, &seal, &p, now);
    assert_eq!(r.verdict, IncidentVerdict::Fail);
    assert!(r.notes.iter().any(|n| n.contains("from the future")));
    assert_eq!(verdicts(&r), vec![Verdict::CommittedBeforeReveal; 3]);
    // A served one, likewise.
    let mut v = served_incident("ft", &specs);
    v["incident"]["assessment"]["revealedAt"] = json!("2030-01-01T00:00:00Z");
    let inc = incidents(&[v]).remove(0);
    let r = check_at(&inc, &log, &seal, &params(), now);
    assert_eq!(r.revealed_at_source, RevealSource::Served);
    assert_eq!(r.verdict, IncidentVerdict::Fail);
    // A submission time: at now + skew it stands (the default reveal time is that submission);
    // 1 ms later it fails the assessment.
    let late = vec![spec(T0, 1), spec(T0 + 10_000, 2), spec(now + SKEW, 3)];
    let log = log_of(&late.iter().map(|s| record("fs", s)).collect::<Vec<_>>());
    let inc = incidents(&[served_incident("fs", &late)]).remove(0);
    let r = check_at(&inc, &log, &seal, &params(), now);
    assert_eq!(r.verdict, IncidentVerdict::Pass, "{r:#?}");
    let later = vec![spec(T0, 1), spec(T0 + 10_000, 2), spec(now + SKEW + 1, 3)];
    let log = log_of(&later.iter().map(|s| record("fs", s)).collect::<Vec<_>>());
    let inc = incidents(&[served_incident("fs", &later)]).remove(0);
    let r = check_at(&inc, &log, &seal, &params(), now);
    assert_eq!(r.assessments[2].verdict, Verdict::SubmittedInFuture);
    assert!(r.assessments[2].detail.contains("from the future"));
    assert_eq!(r.verdict, IncidentVerdict::Fail);
    assert_eq!(exit_code(&[r], &[], &[]), 3);
}

/// `T_late + 1 s + P_clock_skew` overflowing reports an out-of-range clock skew, not a seal
/// without attested time; still not proven.
#[test]
fn an_overflowing_bound_names_the_skew() {
    let specs = vec![spec(T0, 1)];
    let inc = &incidents(&[served_incident("ov", &specs)])[0];
    let log = log_of(&[record("ov", &specs[0])]);
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    p.clock_skew_ms = u64::MAX - T0;
    let r = check_at(inc, &log, &sealed_at(T0), &p, LATER);
    assert_eq!(r.assessments[0].verdict, Verdict::NotProven);
    assert!(
        r.assessments[0].detail.contains("out of range"),
        "{}",
        r.assessments[0].detail
    );
    assert_eq!(r.assessments[0].existence_bound_ms, None);
    let none = |leaf: u64| {
        let mut s = sealed_at(T0)(leaf)?;
        s.t_late_ms = None;
        Some(s)
    };
    let r = check_at(inc, &log, &none, &params(), LATER);
    assert!(r.assessments[0].detail.contains("no attested time"));
}

/// The revealing submission passes only within `submitted_at + P_mmd + P_reveal_margin`: an
/// append made promptly at submission. Later, it is not proven (appended late).
#[test]
fn the_revealing_submission_is_bounded() {
    let specs = three();
    let inc = &incidents(&[served_incident("q", &specs)])[0];
    let log = log_of(&specs.iter().map(|s| record("q", s)).collect::<Vec<_>>());
    let p = params();
    let bound = T0 + 20_000 + P_MMD + MARGIN;
    let early = |leaf: u64| sealed_at(T0)(leaf);
    for (t_late_third, want) in [
        (bound - 1000 - SKEW, Verdict::Revealing),
        (bound - 1000 - SKEW + 1, Verdict::NotProven),
    ] {
        let seal_of = |leaf: u64| {
            if leaf == 3 {
                sealed_at(t_late_third)(leaf)
            } else {
                early(leaf)
            }
        };
        let r = check(inc, &log, &seal_of, &p);
        let a = &r.assessments[2];
        assert_eq!(a.revealing_bound_ms, Some(bound));
        assert_eq!(
            a.verdict,
            want,
            "E = bound{:+}",
            (t_late_third + 1000 + SKEW).cast_signed() - bound.cast_signed()
        );
        if want == Verdict::NotProven {
            assert!(a.detail.contains("appended late"), "{}", a.detail);
            assert_eq!(r.verdict, IncidentVerdict::NotProven);
        } else {
            assert_eq!(r.verdict, IncidentVerdict::Pass);
        }
    }
    // The margin and P_mmd are parameters.
    let mut p2 = params();
    p2.reveal_margin_ms = 0;
    let seal_of = |leaf: u64| {
        if leaf == 3 {
            sealed_at(bound - 1000 - SKEW)(leaf)
        } else {
            early(leaf)
        }
    };
    assert_eq!(
        check(inc, &log, &seal_of, &p2).assessments[2].verdict,
        Verdict::NotProven
    );
}

/// An explicit reveal time (served, or a flag) is the reveal: every commitment, the last
/// submission's too, must precede it. No revealing exemption.
#[test]
fn no_revealing_exemption_against_an_explicit_reveal_time() {
    let specs = three();
    let log = log_of(&specs.iter().map(|s| record("r", s)).collect::<Vec<_>>());
    let seal_of = |leaf: u64| sealed_at(if leaf == 3 { T0 + 40_000 } else { T0 })(leaf);
    // Served: the platform held the reveal until T0 + 30 s; the third's E is T0 + 43 s.
    let mut v = served_incident("r", &specs);
    v["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T00:00:30.000Z");
    let inc = incidents(&[v]).remove(0);
    let r = check(&inc, &log, &seal_of, &params());
    assert_eq!(r.revealed_at_source, RevealSource::Served);
    assert_eq!(
        verdicts(&r),
        vec![
            Verdict::CommittedBeforeReveal,
            Verdict::CommittedBeforeReveal,
            Verdict::NotProven
        ]
    );
    assert_eq!(r.assessments[2].revealing_bound_ms, None);
    // Served at T0 + 43 s: all three pass.
    let mut v = served_incident("r", &specs);
    v["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T00:00:43.000Z");
    let inc = incidents(&[v]).remove(0);
    assert_eq!(
        check(&inc, &log, &seal_of, &params()).verdict,
        IncidentVerdict::Pass
    );
    // A flag, likewise.
    let inc = incidents(&[served_incident("r", &specs)]).remove(0);
    let mut p = params();
    p.revealed_at = Some(T0 + 20_000);
    let r = check(&inc, &log, &seal_of, &p);
    assert_eq!(r.assessments[2].verdict, Verdict::NotProven);
}

/// A commitment missing from the log is pending while less than `P_mmd` has passed since its
/// submission (the platform may still be retrying), then a failure.
#[test]
fn missing_is_pending_until_p_mmd() {
    let specs = vec![spec(T0, 1), spec(T0 + 1000, 2)];
    let inc = &incidents(&[served_incident("s", &specs)])[0];
    let log = log_of(&[record("s", &specs[0])]);
    let mut p = params();
    p.revealed_at = Some(T0 + 600_000);
    let at = |now| check_at(inc, &log, &sealed_at(T0), &p, now);
    let r = at(T0 + 1000 + P_MMD - 1);
    assert_eq!(
        verdicts(&r),
        vec![Verdict::CommittedBeforeReveal, Verdict::Pending]
    );
    assert!(r.assessments[1].detail.contains("pending until"));
    assert_eq!(r.verdict, IncidentVerdict::Pending);
    let r = at(T0 + 1000 + P_MMD);
    assert_eq!(verdicts(&r)[1], Verdict::NotInLog);
    assert!(r.assessments[1].detail.contains("P_mmd has passed"));
    assert_eq!(r.verdict, IncidentVerdict::Fail);
    // A mismatch fails at once, missing or not.
    let mut t = spec(T0, 3);
    t.tamper = true;
    let inc = &incidents(&[served_incident("s", &[t])])[0];
    let r = check_at(inc, &log_of(&[]), &sealed_at(T0), &p, T0 + 1);
    assert_eq!(r.assessments[0].verdict, Verdict::Mismatch);
}

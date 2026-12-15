//! The checks: each assessment's commitment against the log's records, its first counted seal
//! and the reveal time; each incident's count of commitments. [`evaluate`] is pure (the log as a
//! [`LogRecords`] and a seal lookup); [`verify`] reads the log and the mirror and calls it.

use std::collections::{BTreeMap, BTreeSet};

use rpl_publisher::{Clock, Http, LogConfig, Mirror, Options, PublishError, check_mirror_scan};
use rpl_tlog::{
    AssessmentCommitment, EntryClass, Receipt, Record, checkpoint_time, latest_time,
    receipt::MAX_RECEIPT_WIRE_LEN, record::classify,
};
use serde::Serialize;

use crate::{
    input::{Incident, hex},
    time::{UnixMillis, format_rfc3339, parse_rfc3339},
};

/// The production context (`--context`'s default).
pub const DEFAULT_CONTEXT: &str = "stationhouse/incident-assessments/pilot-1";

/// The production writer (`--writer`'s default).
pub const DEFAULT_WRITER: &str = "platform";

/// `P_clock_skew` (SPEC Appendix A), `--clock-skew-ms`'s default, in milliseconds.
pub const DEFAULT_CLOCK_SKEW_MS: u64 = 2000;

/// How many assessments an incident takes, the last revealing them all (the platform's rule):
/// the most distinct commitments the log may hold for one incident.
pub const ASSESSMENTS_PER_INCIDENT: usize = 3;

/// A whole attested second: a `genTime` of `t` s means a clock reading strictly below `t + 1 s`.
const ONE_SECOND_MS: u64 = 1000;

/// Entries read from the scan's tiles at a time.
const READ_CHUNK: u64 = 4096;

/// What the check runs with.
#[derive(Clone, Debug)]
pub struct Params {
    /// The records' context.
    pub context: String,
    /// The writer of the expected entries.
    pub writer: String,
    /// `P_clock_skew`, in milliseconds.
    pub clock_skew_ms: u64,
    /// `--revealed-at <time>`: for every incident without its own.
    pub revealed_at: Option<UnixMillis>,
    /// `--revealed-at <incident>=<time>`.
    pub revealed_at_by_incident: BTreeMap<String, UnixMillis>,
}

/// A record entry that isn't well formed: an anomaly, reported, never a failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Anomaly {
    /// Its leaf index.
    pub leaf: u64,
    /// Why it doesn't parse (`RecordError`'s message: it names fields, never values).
    pub error: String,
}

/// What the log holds that the check reads: its records for the context, in log order.
#[derive(Clone, Debug, Default)]
pub struct LogRecords {
    /// The log's checkpoint size (every entry was read).
    pub log_size: u64,
    /// The mirror's head size, if the mirror has one.
    pub mirror_head_size: Option<u64>,
    /// Every `assessment-commitment/1` record for the context (any writer, any incident), with
    /// its leaf index, in log order.
    pub records: Vec<(u64, AssessmentCommitment)>,
    /// Malformed record entries, in log order (any context: a malformed one has none).
    pub anomalies: Vec<Anomaly>,
    /// Entries of a record version or kind this build doesn't read (skipped).
    pub unknown_records: u64,
}

impl LogRecords {
    /// Classifies `entry` at `leaf` (not leaf 0) and keeps it if it is a record for `context`.
    pub fn observe(&mut self, leaf: u64, entry: &[u8], context: &str) {
        match classify(entry) {
            EntryClass::Record(Record::AssessmentCommitment(r)) => {
                if r.context() == context {
                    self.records.push((leaf, r));
                }
            }
            EntryClass::Record(_)
            | EntryClass::UnknownRecordVersion
            | EntryClass::UnknownRecordKind(_) => {
                self.unknown_records += 1;
            }
            EntryClass::MalformedRecord(e) => self.anomalies.push(Anomaly {
                leaf,
                error: e.to_string(),
            }),
            _ => {}
        }
    }
}

/// The first counted seal including a leaf, as the check reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SealInfo {
    /// The sealed checkpoint's size.
    pub size: u64,
    /// The seal record's leaf index.
    pub record_leaf: u64,
    /// `T_late`, Unix ms.
    pub t_late_ms: Option<UnixMillis>,
    /// `T_ckpt`, Unix ms.
    pub t_ckpt_ms: Option<UnixMillis>,
    /// Whether a mirrored checkpoint covers the seal record (`record_leaf < size(mirror head)`).
    pub mirrored: bool,
}

/// Where an incident's reveal time came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevealSource {
    /// `--revealed-at <incident>=<time>`.
    FlagForIncident,
    /// `--revealed-at <time>`.
    Flag,
    /// The platform's served `revealedAt`.
    Served,
    /// The latest `submittedAt` among the incident's assessments in the input.
    LatestSubmission,
}

impl RevealSource {
    /// Its name, as in the JSON report.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FlagForIncident => "flag-for-incident",
            Self::Flag => "flag",
            Self::Served => "served",
            Self::LatestSubmission => "latest-submission",
        }
    }
}

/// One assessment's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// In a sealed, mirrored log before the reveal: `E ≤ revealed_at`.
    CommittedBeforeReveal,
    /// The assessment whose submission revealed the others (the unique latest of a full set),
    /// sealed but with `E > revealed_at`: attested time can't place it before its own reveal;
    /// the gap is reported. Not a failure.
    Revealing,
    /// In the log, but no counted seal including it is mirrored yet. Not a failure.
    Pending,
    /// Sealed and mirrored, but `E > revealed_at` (or the seal has no attested time): it may
    /// have been appended in time, but attested time can't show it.
    NotProven,
    /// Submitted after the reveal time it's checked against: the times contradict each other.
    SubmittedAfterReveal,
    /// The expected entry isn't in the log's checkpoint.
    NotInLog,
    /// The recomputed commitment differs from the served one.
    Mismatch,
    /// No commitment to recompute (see the detail).
    Uncheckable,
}

impl Verdict {
    /// A failed check (exit 3).
    #[must_use]
    pub fn fails(self) -> bool {
        self >= Self::SubmittedAfterReveal
    }

    /// Nothing failed, but nothing is proven yet (exit 4).
    #[must_use]
    pub fn incomplete(self) -> bool {
        matches!(self, Self::Pending | Self::NotProven)
    }
}

/// One incident's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IncidentVerdict {
    /// Every check passed.
    Pass,
    /// Nothing failed, something is pending.
    Pending,
    /// Nothing failed, something isn't proven.
    NotProven,
    /// A check failed.
    Fail,
}

/// The operator's `sequenced_at` from the entry's receipt: informational only (SPEC §7.2: no
/// guarantee reads a time the operator wrote).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OperatorTime {
    /// `sequenced_at`, Unix ms, on the operator's clock; `None` if the receipt couldn't be had.
    pub sequenced_at_ms: Option<UnixMillis>,
    /// `sequenced_at` as RFC 3339.
    pub sequenced_at: Option<String>,
    /// Why there is none, or what's odd about it.
    pub note: Option<String>,
}

/// One assessment's result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AssessmentReport {
    /// The commitment it opens (recomputed; lowercase hex), if any.
    pub commitment: Option<String>,
    /// The commitment served, if one was and it differs from the recomputed one.
    pub served_commitment: Option<String>,
    /// `submittedAt`, as served.
    pub submitted_at: String,
    /// The expected entry's leaf hash (hex), if there is an expected entry.
    pub leaf_hash: Option<String>,
    /// The leaf of its first occurrence in the log.
    pub leaf: Option<u64>,
    /// Further leaves holding identical bytes (they don't count).
    pub duplicate_leaves: Vec<u64>,
    /// The first counted seal including the leaf.
    pub seal: Option<SealInfo>,
    /// `T_late` as RFC 3339.
    pub t_late: Option<String>,
    /// The existence bound `E = T_late + 1 s + P_clock_skew` (exclusive), Unix ms.
    pub existence_bound_ms: Option<UnixMillis>,
    /// `E` as RFC 3339.
    pub existence_bound: Option<String>,
    /// `revealed_at − E`, in ms (negative: `E` is after the reveal).
    pub margin_ms: Option<i128>,
    /// The verdict.
    pub verdict: Verdict,
    /// Why, in words.
    pub detail: String,
    /// The receipt's operator time (informational).
    pub operator_time: Option<OperatorTime>,
}

/// One incident's result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IncidentReport {
    /// The incident's id.
    pub incident: String,
    /// The reveal time checked against, Unix ms.
    pub revealed_at_ms: UnixMillis,
    /// It, as RFC 3339.
    pub revealed_at: String,
    /// Where it came from.
    pub revealed_at_source: RevealSource,
    /// The verdict.
    pub verdict: IncidentVerdict,
    /// The incident-level failures and notes, in words.
    pub notes: Vec<String>,
    /// The distinct commitments the log holds for (context, incident), hex, in log order.
    pub log_commitments: Vec<String>,
    /// Those no revealed assessment opens.
    pub unopened_commitments: Vec<String>,
    /// Each assessment's result.
    pub assessments: Vec<AssessmentReport>,
}

/// The whole report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    /// This report's schema (`rpl-verify/assessments/v1`).
    pub schema: &'static str,
    /// The log's origin.
    pub origin: String,
    /// The log's checkpoint size.
    pub log_size: u64,
    /// The mirror's head size.
    pub mirror_head_size: Option<u64>,
    /// Counted seals in the log.
    pub counted_seals: usize,
    /// The context checked.
    pub context: String,
    /// The writer expected.
    pub writer: String,
    /// `P_clock_skew` used, ms.
    pub clock_skew_ms: u64,
    /// Records for the context.
    pub context_records: usize,
    /// Record entries of an unknown version or kind (skipped).
    pub unknown_records: u64,
    /// Malformed record entries.
    pub anomalies: Vec<Anomaly>,
    /// Each incident's result.
    pub incidents: Vec<IncidentReport>,
    /// The exit code: 0 all passed, 3 something failed, 4 something pending or not proven.
    pub exit_code: u8,
}

/// The report schema's name.
pub const REPORT_SCHEMA: &str = "rpl-verify/assessments/v1";

/// Whether `verdicts` fail, are incomplete, or pass, as an exit code.
#[must_use]
pub fn exit_code(incidents: &[IncidentReport]) -> u8 {
    match incidents.iter().map(|i| i.verdict).max() {
        Some(IncidentVerdict::Fail) => 3,
        Some(IncidentVerdict::NotProven | IncidentVerdict::Pending) => 4,
        _ => 0,
    }
}

fn reveal_of(incident: &Incident, params: &Params) -> Result<(UnixMillis, RevealSource), String> {
    if let Some(&t) = params.revealed_at_by_incident.get(&incident.incident) {
        return Ok((t, RevealSource::FlagForIncident));
    }
    if let Some(t) = params.revealed_at {
        return Ok((t, RevealSource::Flag));
    }
    if let Some(s) = &incident.served_revealed_at {
        return parse_rfc3339(s)
            .map(|t| (t, RevealSource::Served))
            .ok_or_else(|| {
                format!(
                    "incident {}: the served revealedAt isn't an RFC 3339 time",
                    incident.incident
                )
            });
    }
    incident
        .assessments
        .iter()
        .map(|a| a.submitted_at_ms)
        .max()
        .map(|t| (t, RevealSource::LatestSubmission))
        .ok_or_else(|| format!("incident {}: no assessments", incident.incident))
}

/// Checks one incident against the log's records. `seal_of(leaf)` is the first counted seal
/// including `leaf`.
///
/// # Errors
///
/// A message if the incident has no reveal time (no assessments, or a served one that doesn't
/// parse).
pub fn evaluate(
    incident: &Incident,
    log: &LogRecords,
    seal_of: &dyn Fn(u64) -> Option<SealInfo>,
    params: &Params,
) -> Result<IncidentReport, String> {
    let (revealed_at_ms, revealed_at_source) = reveal_of(incident, params)?;
    let mut notes = Vec::new();
    // The records for this incident, in log order; the leaves of each distinct entry.
    let mine: Vec<&(u64, AssessmentCommitment)> = log
        .records
        .iter()
        .filter(|(_, r)| r.incident() == incident.incident)
        .collect();
    let mut log_commitments: Vec<[u8; 32]> = Vec::new();
    for (_, r) in &mine {
        if !log_commitments.contains(&r.commitment()) {
            log_commitments.push(r.commitment());
        }
    }
    let revealing_index = revealing_index(incident);
    let valid_incident = rpl_tlog::record::valid_incident(&incident.incident);
    if !valid_incident {
        notes
            .push("the incident id isn't a valid record incident: no entry can name it".to_owned());
    }
    let assessments = incident
        .assessments
        .iter()
        .enumerate()
        .map(|(i, a)| {
            assess(
                a,
                &incident.incident,
                &mine,
                revealed_at_ms,
                revealing_index == Some(i),
                seal_of,
                params,
            )
        })
        .collect::<Vec<_>>();
    let (unopened, count_fails, count_not_proven) =
        count_check(incident, &log_commitments, &mut notes);
    let incident_fails = !valid_incident || count_fails;
    let incident_not_proven = count_not_proven;
    if incident.assessments.len() < ASSESSMENTS_PER_INCIDENT {
        notes.push(format!(
            "{} assessment(s) in the input, of the {} an incident takes",
            incident.assessments.len(),
            ASSESSMENTS_PER_INCIDENT
        ));
    }
    let verdict = if incident_fails || assessments.iter().any(|a| a.verdict.fails()) {
        IncidentVerdict::Fail
    } else if incident_not_proven || assessments.iter().any(|a| a.verdict == Verdict::NotProven) {
        IncidentVerdict::NotProven
    } else if assessments.iter().any(|a| a.verdict == Verdict::Pending) {
        IncidentVerdict::Pending
    } else {
        IncidentVerdict::Pass
    };
    Ok(IncidentReport {
        incident: incident.incident.clone(),
        revealed_at_ms,
        revealed_at: format_rfc3339(revealed_at_ms),
        revealed_at_source,
        verdict,
        notes,
        log_commitments: log_commitments.iter().map(|c| hex(c)).collect(),
        unopened_commitments: unopened.iter().map(|c| hex(c)).collect(),
        assessments,
    })
}

/// The revealing assessment's index: the unique latest submission of a full set (the platform
/// reveals on the last of [`ASSESSMENTS_PER_INCIDENT`]), if there is one.
fn revealing_index(incident: &Incident) -> Option<usize> {
    if incident.assessments.len() < ASSESSMENTS_PER_INCIDENT {
        return None;
    }
    let latest = incident.assessments.iter().map(|a| a.submitted_at_ms).max();
    let mut at_latest = incident
        .assessments
        .iter()
        .enumerate()
        .filter(|(_, a)| Some(a.submitted_at_ms) == latest)
        .map(|(i, _)| i);
    match (at_latest.next(), at_latest.next()) {
        (Some(i), None) => Some(i),
        _ => None,
    }
}

/// The count: the log's distinct commitments for the incident must be exactly the revealed
/// ones, and at most [`ASSESSMENTS_PER_INCIDENT`]. Returns the unopened commitments, whether the
/// count fails, and whether it is only not proven (an export that leaves assessments out).
fn count_check(
    incident: &Incident,
    log_commitments: &[[u8; 32]],
    notes: &mut Vec<String>,
) -> (Vec<[u8; 32]>, bool, bool) {
    let opened: BTreeSet<[u8; 32]> = incident
        .assessments
        .iter()
        .filter_map(super::input::Assessment::commitment)
        .collect();
    let unopened: Vec<[u8; 32]> = log_commitments
        .iter()
        .filter(|c| !opened.contains(*c))
        .copied()
        .collect();
    let (mut fails, mut not_proven) = (false, false);
    if !unopened.is_empty() {
        match incident.export_excluded {
            Some(n) if n > 0 && !incident.served => {
                not_proven = true;
                notes.push(format!(
                    "the log holds {} commitment(s) for this incident that no assessment in the \
                     input opens; the export leaves out {n} excluded assessment(s) (it doesn't say \
                     whose), so check with the served incident, which shows them all",
                    unopened.len()
                ));
            }
            _ => {
                fails = true;
                notes.push(format!(
                    "the log holds {} commitment(s) for this incident that no revealed assessment opens",
                    unopened.len()
                ));
            }
        }
    }
    if log_commitments.len() > ASSESSMENTS_PER_INCIDENT {
        fails = true;
        notes.push(format!(
            "the log holds {} distinct commitments for this incident, more than the {} an incident takes",
            log_commitments.len(),
            ASSESSMENTS_PER_INCIDENT
        ));
    }
    (unopened, fails, not_proven)
}

/// One assessment's checks: its commitment, its entry, its first counted seal, and the time.
fn assess(
    a: &crate::input::Assessment,
    incident: &str,
    mine: &[&(u64, AssessmentCommitment)],
    revealed_at_ms: UnixMillis,
    revealing: bool,
    seal_of: &dyn Fn(u64) -> Option<SealInfo>,
    params: &Params,
) -> AssessmentReport {
    let mut r = AssessmentReport {
        commitment: a.commitment().map(|c| hex(&c)),
        served_commitment: None,
        submitted_at: a.submitted_at.clone(),
        leaf_hash: None,
        leaf: None,
        duplicate_leaves: Vec::new(),
        seal: None,
        t_late: None,
        existence_bound_ms: None,
        existence_bound: None,
        margin_ms: None,
        verdict: Verdict::Uncheckable,
        detail: String::new(),
        operator_time: None,
    };
    let commitment = match &a.recomputed {
        Err(e) => {
            r.served_commitment.clone_from(&a.served_commitment);
            r.detail = e.to_string();
            return r;
        }
        Ok(c) => *c,
    };
    let mut failures: Vec<(Verdict, String)> = Vec::new();
    if let Some(served) = &a.served_commitment
        && *served != hex(&commitment)
    {
        r.served_commitment = Some(served.clone());
        failures.push((
            Verdict::Mismatch,
            "the commitment recomputed from what's revealed differs from the served one".into(),
        ));
    }
    if a.submitted_at_ms > revealed_at_ms {
        failures.push((
            Verdict::SubmittedAfterReveal,
            format!(
                "submitted at {} (as served), after the reveal time {}",
                a.submitted_at,
                format_rfc3339(revealed_at_ms)
            ),
        ));
    }
    find_entry(incident, commitment, mine, params, &mut r, &mut failures);
    if let Some(leaf) = r.leaf {
        r.seal = seal_of(leaf);
    }
    let (verdict, detail) = if let Some(f) = failures.iter().max_by_key(|(v, _)| *v) {
        (
            f.0,
            failures
                .iter()
                .map(|(_, d)| d.as_str())
                .collect::<Vec<_>>()
                .join("; "),
        )
    } else {
        match r.seal.clone() {
            None => (
                Verdict::Pending,
                "in the log, not yet in a counted seal".to_owned(),
            ),
            Some(s) if !s.mirrored => (
                Verdict::Pending,
                format!(
                    "in the log and sealed (size {}), but the seal record at {} isn't mirrored yet",
                    s.size, s.record_leaf
                ),
            ),
            Some(s) => time_verdict(&s, revealed_at_ms, params.clock_skew_ms, revealing, &mut r),
        }
    };
    r.verdict = verdict;
    r.detail = detail;
    r
}

/// Finds the expected entry for `commitment` among the incident's records `mine`: its leaf hash,
/// its first leaf and any duplicates into `r`, or a [`Verdict::NotInLog`] failure.
fn find_entry(
    incident: &str,
    commitment: [u8; 32],
    mine: &[&(u64, AssessmentCommitment)],
    params: &Params,
    r: &mut AssessmentReport,
    failures: &mut Vec<(Verdict, String)>,
) {
    let expected = AssessmentCommitment::new(&params.writer, &params.context, incident, commitment);
    match expected {
        Err(e) => failures.push((
            Verdict::NotInLog,
            format!("no entry can hold this assessment: {e}"),
        )),
        Ok(expected) => {
            r.leaf_hash = Some(hex(&expected.leaf_hash().0));
            let mut leaves = mine
                .iter()
                .filter(|(_, rec)| *rec == expected)
                .map(|(l, _)| *l);
            r.leaf = leaves.next();
            r.duplicate_leaves = leaves.collect();
            if r.leaf.is_none() {
                let other_writer = mine.iter().any(|(_, rec)| rec.commitment() == commitment);
                failures.push((
                    Verdict::NotInLog,
                    if other_writer {
                        format!(
                            "the log's checkpoint holds this commitment only under another writer than {}",
                            params.writer
                        )
                    } else {
                        "the log's checkpoint holds no entry for this commitment".into()
                    },
                ));
            }
        }
    }
}

/// The time check of an entry whose first counted seal `s` is mirrored: `E = T_late + 1 s +
/// P_clock_skew` against the reveal time. Fills in the times of `r`.
fn time_verdict(
    s: &SealInfo,
    revealed_at_ms: UnixMillis,
    clock_skew_ms: u64,
    revealing: bool,
    r: &mut AssessmentReport,
) -> (Verdict, String) {
    let bound = s
        .t_late_ms
        .and_then(|t| t.checked_add(ONE_SECOND_MS)?.checked_add(clock_skew_ms));
    r.t_late = s.t_late_ms.map(format_rfc3339);
    r.existence_bound_ms = bound;
    r.existence_bound = bound.map(format_rfc3339);
    r.margin_ms = bound.map(|e| i128::from(revealed_at_ms) - i128::from(e));
    match bound {
        None => (
            Verdict::NotProven,
            "the seal carries no attested time".to_owned(),
        ),
        Some(e) if e <= revealed_at_ms => (
            Verdict::CommittedBeforeReveal,
            "existed strictly before E, at or before the reveal".to_owned(),
        ),
        Some(e) if revealing => (
            Verdict::Revealing,
            format!(
                "the submission that revealed the others: E is {} ms after the reveal time, as it \
                 must be for the revealing submission (its entry is appended at the reveal)",
                e - revealed_at_ms
            ),
        ),
        Some(e) => (
            Verdict::NotProven,
            format!(
                "E is {} ms after the reveal time: attested time can't show it was appended \
                 before the reveal",
                e - revealed_at_ms
            ),
        ),
    }
}

/// Why [`verify`] gave no verdict.
#[derive(Debug)]
pub enum VerifyError {
    /// Reading or verifying the log and the mirror (its class gives the exit code).
    Log(PublishError),
    /// An incident without a reveal time.
    Input(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Log(e) => write!(f, "{e}"),
            Self::Input(e) => f.write_str(e),
        }
    }
}

/// Runs `check-mirror`'s verification (refusing any verdict on a scan alarm, a fork or a
/// mirror that doesn't verify), reads every entry of the log's checkpoint, checks every
/// incident, and fetches each found entry's receipt for its operator time.
///
/// # Errors
///
/// [`VerifyError::Log`] as [`check_mirror_scan`]; [`VerifyError::Input`] for an incident
/// without a reveal time.
pub async fn verify<H: Http, M: Mirror, C: Clock>(
    log_config: &LogConfig,
    options: &Options,
    http: &H,
    mirror: &M,
    clock: &C,
    incidents: &[Incident],
    params: &Params,
) -> Result<Report, VerifyError> {
    let scan = check_mirror_scan(log_config, options, http, mirror, clock)
        .await
        .map_err(VerifyError::Log)?;
    let report = scan.report();
    let size = report.log.size;
    let head = scan.mirror_head().map(|h| h.size);
    let mut log = LogRecords {
        log_size: size,
        mirror_head_size: head,
        ..LogRecords::default()
    };
    let mut start = 1;
    while start < size {
        let end = size.min(start + READ_CHUNK);
        for (leaf, entry) in (start..).zip(scan.entries(start..end).map_err(VerifyError::Log)?) {
            log.observe(leaf, &entry, &params.context);
        }
        start = end;
    }
    let seal_of = |leaf: u64| -> Option<SealInfo> {
        // A complete scan from leaf 0: `first_seal_including` never reports a seal counted before
        // a resume.
        let s = scan.scan().first_seal_including(leaf).ok().flatten()?;
        Some(SealInfo {
            size: s.checkpoint().size,
            record_leaf: s.leaf_index(),
            t_late_ms: latest_time(s),
            t_ckpt_ms: checkpoint_time(s),
            mirrored: head.is_some_and(|h| s.leaf_index() < h),
        })
    };
    let mut out = Vec::with_capacity(incidents.len());
    for incident in incidents {
        let mut r = evaluate(incident, &log, &seal_of, params).map_err(VerifyError::Input)?;
        for a in &mut r.assessments {
            if let (Some(leaf), Some(hash)) = (a.leaf, &a.leaf_hash) {
                a.operator_time = Some(operator_time(log_config, http, leaf, hash).await);
            }
        }
        out.push(r);
    }
    let exit_code = exit_code(&out);
    Ok(Report {
        schema: REPORT_SCHEMA,
        origin: report.log.origin.clone(),
        log_size: size,
        mirror_head_size: head,
        counted_seals: report.seals.len(),
        context: params.context.clone(),
        writer: params.writer.clone(),
        clock_skew_ms: params.clock_skew_ms,
        context_records: log.records.len(),
        unknown_records: log.unknown_records,
        anomalies: log.anomalies,
        incidents: out,
        exit_code,
    })
}

/// `GET /receipt/<leaf>`, opened under the genesis policy: its `sequenced_at`, on the
/// operator's clock. Never a failure: whatever goes wrong is a note.
async fn operator_time<H: Http>(
    log_config: &LogConfig,
    http: &H,
    leaf: u64,
    leaf_hash_hex: &str,
) -> OperatorTime {
    let unavailable = |note: String| OperatorTime {
        sequenced_at_ms: None,
        sequenced_at: None,
        note: Some(note),
    };
    let url = format!("{}/receipt/{leaf}", log_config.url());
    let resp = match http.get(&url, MAX_RECEIPT_WIRE_LEN).await {
        Ok(r) => r,
        Err(e) => return unavailable(format!("receipt not fetched: {e}")),
    };
    if resp.status != 200 {
        return unavailable(format!("receipt not fetched: http status {}", resp.status));
    }
    let receipt = match Receipt::from_wire(&resp.body, log_config.policy()) {
        Ok(r) => r,
        Err(e) => {
            return unavailable(format!(
                "the receipt doesn't open under the genesis policy: {e}"
            ));
        }
    };
    let at = receipt.sequenced_at();
    let note = if receipt.leaf_index() != leaf || hex(&receipt.entry_hash().0) != leaf_hash_hex {
        Some(format!(
            "the receipt is for another entry (leaf {}): its time is not this entry's",
            receipt.leaf_index()
        ))
    } else {
        None
    };
    if note.is_some() {
        return OperatorTime {
            sequenced_at_ms: None,
            sequenced_at: None,
            note,
        };
    }
    OperatorTime {
        sequenced_at_ms: Some(at),
        sequenced_at: Some(format_rfc3339(at)),
        note: None,
    }
}

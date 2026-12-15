//! The readable summary of a [`Report`].

use std::fmt::Write as _;

use crate::verify::{AssessmentReport, IncidentVerdict, Report, Verdict};

fn verdict_word(v: Verdict) -> &'static str {
    match v {
        Verdict::CommittedBeforeReveal => "committed before reveal",
        Verdict::Revealing => "revealing submission",
        Verdict::Pending => "PENDING",
        Verdict::NotProven => "NOT PROVEN",
        Verdict::SubmittedAfterReveal => "FAIL (submitted after the reveal)",
        Verdict::SubmittedInFuture => "FAIL (submitted in the future)",
        Verdict::NotInLog => "FAIL (not in the log)",
        Verdict::Mismatch => "FAIL (commitment mismatch)",
        Verdict::Uncheckable => "FAIL (uncheckable)",
    }
}

fn incident_word(v: IncidentVerdict) -> &'static str {
    match v {
        IncidentVerdict::Pass => "pass",
        IncidentVerdict::Pending => "PENDING",
        IncidentVerdict::NotProven => "NOT PROVEN",
        IncidentVerdict::Fail => "FAIL",
    }
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "-".into(), |v| v.to_string())
}

/// The summary: the log, then per incident and assessment the leaf, the seal, `T_late`, `E`, the
/// reveal time and the verdict. Commitments only (salted, so they reveal nothing); never a salt,
/// an answer, a task id or a GitHub id.
#[must_use]
pub fn render(r: &Report) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "log {}: size {}, mirrored head {}, {} counted seal(s); context {}, writer {}, {} record(s) \
         in the context; P_clock_skew {} ms, P_mmd {} ms, P_reveal_margin {} ms; checked at {}",
        r.origin,
        r.log_size,
        opt(r.mirror_head_size),
        r.counted_seals,
        r.context,
        r.writer,
        r.context_records,
        r.clock_skew_ms,
        r.p_mmd_ms,
        r.reveal_margin_ms,
        r.checked_at
    );
    for u in &r.unknown {
        let _ = writeln!(
            s,
            "UNREADABLE RECORD (keeps the run from passing): a record of {} at leaf {}: the log \
             holds records this verifier can't read, so the commitment counts can't be vouched \
             for; a newer verifier may read them",
            u.kind.as_deref().map_or_else(
                || "an unknown record version".to_owned(),
                |k| format!("the unknown kind {k}")
            ),
            u.leaf
        );
    }
    for a in &r.anomalies {
        let _ = writeln!(
            s,
            "ANOMALY (fails the run): a malformed record at leaf {} ({}): only the validated route \
             appends records (O28), so the commitment counts can't be relied on",
            a.leaf, a.error
        );
    }
    for inc in &r.incidents {
        let _ = writeln!(
            s,
            "\nincident {}: {} (revealed_at {} from {})",
            inc.incident,
            incident_word(inc.verdict),
            inc.revealed_at,
            inc.revealed_at_source.as_str()
        );
        for n in &inc.notes {
            let _ = writeln!(s, "  note: {n}");
        }
        for c in &inc.unopened_commitments {
            let _ = writeln!(s, "  unopened commitment in the log: {c}");
        }
        for a in &inc.assessments {
            render_assessment(&mut s, a, &inc.revealed_at);
        }
    }
    let _ = writeln!(
        s,
        "\n{}",
        match r.exit_code {
            0 => "result: every check passed",
            3 if !r.anomalies.is_empty() => {
                "result: FAILED: the log holds a malformed record (see ANOMALY above), whatever \
                 the incidents' verdicts"
            }
            3 => "result: a check FAILED",
            4 if !r.unknown.is_empty()
                && r.incidents
                    .iter()
                    .all(|i| i.verdict == IncidentVerdict::Pass) =>
            {
                "result: NOT A PASS: every incident's checks passed, but the log holds records \
                 this verifier can't read (see UNREADABLE RECORD above): a newer verifier may"
            }
            _ => "result: nothing failed, but something is pending or not proven",
        }
    );
    s
}

/// One assessment's lines.
fn render_assessment(s: &mut String, a: &AssessmentReport, revealed_at: &str) {
    let _ = writeln!(
        s,
        "  assessment {} (submitted {}): {}",
        a.commitment.as_deref().unwrap_or("-"),
        a.submitted_at,
        verdict_word(a.verdict)
    );
    if let Some(served) = &a.served_commitment {
        let _ = writeln!(s, "    served commitment {served}");
    }
    let _ = writeln!(
        s,
        "    leaf {}{}; seal {}; T_late {}; E {}; revealed_at {}",
        opt(a.leaf),
        if a.duplicate_leaves.is_empty() {
            String::new()
        } else {
            format!(
                " (duplicates at {})",
                a.duplicate_leaves
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        a.seal.as_ref().map_or_else(
            || "-".into(),
            |x| format!(
                "size {} record leaf {}{}",
                x.size,
                x.record_leaf,
                if x.mirrored {
                    ""
                } else {
                    " (not mirrored yet)"
                }
            )
        ),
        a.t_late.as_deref().unwrap_or("-"),
        a.existence_bound.as_deref().unwrap_or("-"),
        revealed_at
    );
    let _ = writeln!(s, "    {}", a.detail);
    if let Some(op) = &a.operator_time {
        match (&op.sequenced_at, &op.note) {
            (Some(t), _) => {
                let _ = writeln!(
                    s,
                    "    operator's clock (receipt sequenced_at, no guarantee reads it): {t}"
                );
            }
            (None, Some(n)) => {
                let _ = writeln!(s, "    operator's clock: {n}");
            }
            (None, None) => {}
        }
    }
}

//! Synthetic revealed incidents for the tests: served JSON built from a few parameters, their
//! commitments (recomputed with `rpl_verify::input::commitment_of`, which `tests/inputs.rs`
//! checks against Python's) and their expected log entries. Every value is synthetic.

#![allow(dead_code)]

use rpl_tlog::AssessmentCommitment;
use rpl_verify::{
    input::{Incident, commitment_of, group, hex, parse},
    time::format_rfc3339,
    verify::{DEFAULT_CONTEXT, DEFAULT_WRITER},
};
use serde_json::{Value, json};

/// One synthetic assessment.
#[derive(Clone, Debug)]
pub struct Spec {
    /// Its submission time, Unix ms.
    pub submitted_ms: u64,
    /// Seeds the salt, the task's ids and the answers.
    pub seed: u32,
    /// Serve answers other than those committed to (a changed assessment).
    pub tamper: bool,
}

pub fn spec(submitted_ms: u64, seed: u32) -> Spec {
    Spec {
        submitted_ms,
        seed,
        tamper: false,
    }
}

/// The salt of the assessment seeded `seed`.
pub fn salt(seed: u32) -> String {
    format!("{:064x}", u128::from(seed) * 0x9e37_79b9_7f4a_7c15)
}

fn payload(incident: &str, s: &Spec) -> Value {
    json!({
        "domain": "stationhouse/assessment-commitment/1",
        "incident_id": incident,
        "task_id": format!("00000000-0000-4000-8000-{:012}", 100),
        "github_id": format!("{}", 2_000_000 + s.seed),
        "schema_version": 1,
        "answers": answers(s.seed, "low"),
        "submitted_at": format_rfc3339(s.submitted_ms),
        "via": "cli",
        "agent": "other",
        "agent_name": null,
        "model": format!("model {} \u{e9}\u{1f642}", s.seed),
        "salt": salt(s.seed),
    })
}

fn answers(seed: u32, risk: &str) -> Value {
    json!({
        "risk": risk,
        "summary": format!("Synthetic summary {seed}: \"quoted\", a\\b, line\nbreak, \u{2028}."),
        "strawman": "Strawman.", "steelman": "Steelman.", "reproduction": "Reproduction.",
        "novelty": "Novelty.", "antiNovelty": "Anti-novelty.", "openQuestions": "Open questions.",
    })
}

/// The commitment of the assessment `s` of `incident`.
pub fn commitment(incident: &str, s: &Spec) -> [u8; 32] {
    commitment_of(&payload(incident, s)).unwrap().0
}

/// The served Assessment object for `s`.
pub fn served_assessment(incident: &str, s: &Spec) -> Value {
    let p = payload(incident, s);
    let c = hex(&commitment(incident, s));
    let answers = if s.tamper {
        answers(s.seed, "high")
    } else {
        p["answers"].clone()
    };
    json!({
        "id": format!("a-{}", s.seed),
        "taskId": p["task_id"],
        "incidentId": incident,
        "githubLogin": "synthetic",
        "githubId": p["github_id"],
        "schemaVersion": 1,
        "answers": answers,
        "submittedAt": p["submitted_at"],
        "provenance": {
            "via": "cli", "agent": "other", "agentName": null, "model": p["model"],
            "traceModel": null, "commitmentVersion": 1, "commitmentSalt": p["salt"],
            "commitment": c,
        },
    })
}

/// `GET /api/v1/incidents/:taskId`'s body for `incident`, revealed, with `specs`.
pub fn served_incident(incident: &str, specs: &[Spec]) -> Value {
    json!({ "incident": {
        "taskId": "00000000-0000-4000-8000-000000000100", "number": 1, "title": "Assess: synthetic",
        "url": "https://example.org/t/1", "body": "Synthetic.", "form": [],
        "assessment": {
            "submitted": specs.len(), "needed": 3, "revealed": true, "mine": null,
            "blocked": "closed", "source": null,
            "assessments": specs.iter().map(|s| served_assessment(incident, s)).collect::<Vec<_>>(),
        },
    }})
}

/// The incidents, parsed and grouped as the CLI does.
pub fn incidents(files: &[Value]) -> Vec<Incident> {
    group(
        files
            .iter()
            .enumerate()
            .map(|(i, v)| parse(&serde_json::to_vec(v).unwrap(), &format!("input {i}")).unwrap())
            .collect(),
    )
    .unwrap()
}

/// The expected entry for `s` of `incident` (the default writer and context).
pub fn record(incident: &str, s: &Spec) -> AssessmentCommitment {
    record_by(
        DEFAULT_WRITER,
        DEFAULT_CONTEXT,
        incident,
        commitment(incident, s),
    )
}

pub fn record_by(
    writer: &str,
    context: &str,
    incident: &str,
    commitment: [u8; 32],
) -> AssessmentCommitment {
    AssessmentCommitment::new(writer, context, incident, commitment).unwrap()
}

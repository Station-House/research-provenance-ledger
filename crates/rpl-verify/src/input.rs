//! The input: revealed incident assessments, as the platform serves them or as its admins export
//! them, rebuilt into each assessment's commitment payload and grouped by incident.
//!
//! Three shapes are detected (the crate's README is the input contract, field by field):
//!
//! - **A served incident**: `{"incident": {…, "assessment": View}}`, the body of
//!   `GET /api/v1/incidents/:taskId`;
//! - **a served view**: `{"assessment": View}`, the body of the site's
//!   `GET /api/tasks/:taskId/assessment`;
//!
//!   where `View.revealed` must be `true` and each of `View.assessments[]` carries `incidentId`,
//!   `taskId`, `githubId`, `schemaVersion`, `answers`, `submittedAt` and `provenance` (`null`, or
//!   `via`, `agent`, `agentName`, `model`, `commitmentVersion`, `commitmentSalt`, `commitment`),
//!   and the reveal time, if the platform serves it, is `View.revealedAt` (or
//!   `incident.revealedAt`, or an assessment's own `revealedAt`);
//! - **the admins' JSON export**: `{"assessments": [row, …], "excluded": n, …}`, the body of
//!   `GET /api/admin/incidents/export?format=json`, each row carrying `incident_id`, `task_id`,
//!   `github_id`, `schema_version`, `submitted_at`, the answer columns (`risk` and the seven
//!   written answers, [`EXPORT_ANSWER_KEYS`]), `via`, `agent`, `agent_name`, `model`,
//!   `commitment_version`, `commitment_salt` and `commitment` (the last seven `null` for an
//!   assessment from before provenance was kept), and the reveal time, if served, as
//!   `revealed_at`. The export **omits excluded assessments**: check an incident from its served
//!   JSON, which shows every revealed assessment.
//!
//! Every value that enters the commitment is kept as the JSON value served (never coerced), so the
//! canonical JSON is of exactly what the platform hashed. The salt and the answers stay in the
//! payload, which is never printed ([`Assessment`] has no `Debug`).

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    canonical::{CanonError, canonical},
    time::{UnixMillis, parse_rfc3339},
};

/// The only commitment version this verifier recomputes (the platform's version 1).
pub const COMMITMENT_VERSION: i64 = 1;

/// The payload's `domain` for [`COMMITMENT_VERSION`].
pub const COMMITMENT_DOMAIN: &str = "stationhouse/assessment-commitment/1";

/// The export's answer columns for `schema_version` 1, from which `answers` is rebuilt: `risk` and
/// the seven written answers, the assessment form's fields.
pub const EXPORT_ANSWER_KEYS: [&str; 8] = [
    "risk",
    "summary",
    "strawman",
    "steelman",
    "reproduction",
    "novelty",
    "antiNovelty",
    "openQuestions",
];

/// Which shape an input file was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `GET /api/v1/incidents/:taskId` or the site's view: every revealed assessment, excluded or
    /// not.
    Served,
    /// The admins' JSON export: revealed assessments an admin excluded are left out.
    Export,
}

/// Why an assessment's commitment can't be recomputed (a failed check, never a usage error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Uncheckable {
    /// No provenance: an assessment from before commitments were kept.
    NoCommitment,
    /// A commitment version this verifier doesn't recompute.
    UnknownVersion(String),
    /// With provenance, the served commitment is missing (`null`) or isn't 64 lowercase hex
    /// digits.
    MalformedCommitment,
    /// A value in the payload has no canonical form ([`CanonError`]).
    Canonical(CanonError),
    /// The export's answers can't be rebuilt for this schema version.
    ExportSchema(String),
}

impl std::fmt::Display for Uncheckable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCommitment => {
                f.write_str("no commitment served (an assessment from before provenance was kept)")
            }
            Self::UnknownVersion(v) => write!(
                f,
                "commitment version {v} isn't one this verifier recomputes"
            ),
            Self::MalformedCommitment => {
                f.write_str("the served commitment is missing or isn't 64 lowercase hex digits")
            }
            Self::Canonical(e) => write!(f, "the payload has no canonical JSON: {e}"),
            Self::ExportSchema(v) => write!(
                f,
                "the export's answers can't be rebuilt for schema version {v}: use the served incident"
            ),
        }
    }
}

/// One revealed assessment, ready to check. No `Debug`: the payload holds the salt and the answers.
pub struct Assessment {
    /// The incident's id (the record's `incident`).
    pub incident: String,
    /// `submittedAt` as served.
    pub submitted_at: String,
    /// `submittedAt` in Unix milliseconds.
    pub submitted_at_ms: UnixMillis,
    /// The commitment as served (lowercase hex), if one is.
    pub served_commitment: Option<String>,
    /// The recomputed commitment, or why there is none.
    pub recomputed: Result<[u8; 32], Uncheckable>,
    /// The canonical payload (holds the salt and the answers: never printed), when there is one;
    /// for deduplication across files.
    payload: Option<String>,
    /// The reveal time the platform served with it, if any: the view's or its own `revealedAt`,
    /// or the export row's `revealed_at`.
    pub revealed_at: Option<String>,
}

impl Assessment {
    /// The commitment this assessment opens: the recomputed one.
    #[must_use]
    pub fn commitment(&self) -> Option<[u8; 32]> {
        self.recomputed.as_ref().ok().copied()
    }

    /// How this assessment is named in reports: its served commitment, else its recomputed one,
    /// else its submission time.
    #[must_use]
    pub fn label(&self) -> String {
        self.served_commitment
            .clone()
            .or_else(|| self.commitment().map(|c| hex(&c)))
            .unwrap_or_else(|| format!("submitted {}", self.submitted_at))
    }
}

/// An incident's revealed assessments, from one or more inputs.
pub struct Incident {
    /// The incident's id.
    pub incident: String,
    /// The reveal time the platform served, if it served one (`revealedAt` on the view or an
    /// assessment, `revealed_at` in an export row); every one served for the incident agrees.
    pub served_revealed_at: Option<String>,
    /// Its assessments, in input order, deduplicated.
    pub assessments: Vec<Assessment>,
    /// Whether any input was the export, and how many assessments the export left out as
    /// excluded (over all incidents: the export doesn't say which).
    pub export_excluded: Option<u64>,
    /// Whether any input was a served incident or view (which shows every assessment).
    pub served: bool,
}

/// Why an input file is refused (exit 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputError(pub String);

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InputError {}

fn err<T>(msg: impl Into<String>) -> Result<T, InputError> {
    Err(InputError(msg.into()))
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `s` as 32 bytes, if it is exactly 64 lowercase hex digits.
#[must_use]
pub fn parse_commitment_hex(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 || !b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks(2).enumerate() {
        let v = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
        out[i] = (v(pair[0]) << 4) | v(pair[1]);
    }
    Some(out)
}

/// The commitment of `payload`: SHA-256 of its canonical JSON's UTF-8 bytes.
///
/// # Errors
///
/// [`CanonError`] if it has no canonical form.
pub fn commitment_of(payload: &Value) -> Result<([u8; 32], String), CanonError> {
    let text = canonical(payload)?;
    Ok((Sha256::digest(text.as_bytes()).into(), text))
}

/// The fields of one assessment, wherever they came from.
struct Fields<'a> {
    incident_id: &'a Value,
    task_id: &'a Value,
    github_id: &'a Value,
    schema_version: &'a Value,
    answers: Value,
    submitted_at: &'a Value,
    via: &'a Value,
    agent: &'a Value,
    agent_name: &'a Value,
    model: &'a Value,
    salt: &'a Value,
    commitment: &'a Value,
    commitment_version: &'a Value,
    /// No provenance at all.
    no_provenance: bool,
}

fn field<'a>(obj: &'a Map<String, Value>, key: &str, at: &str) -> Result<&'a Value, InputError> {
    obj.get(key)
        .map_or_else(|| err(format!("{at}: no \"{key}\"")), Ok)
}

fn string<'a>(v: &'a Value, key: &str, at: &str) -> Result<&'a str, InputError> {
    v.as_str()
        .map_or_else(|| err(format!("{at}: \"{key}\" isn't a string")), Ok)
}

/// The commitment payload, every value as served.
fn payload_of(f: &Fields<'_>) -> Value {
    let mut p = Map::new();
    p.insert("domain".into(), Value::from(COMMITMENT_DOMAIN));
    p.insert("incident_id".into(), f.incident_id.clone());
    p.insert("task_id".into(), f.task_id.clone());
    p.insert("github_id".into(), f.github_id.clone());
    p.insert("schema_version".into(), f.schema_version.clone());
    p.insert("answers".into(), f.answers.clone());
    p.insert("submitted_at".into(), f.submitted_at.clone());
    p.insert("via".into(), f.via.clone());
    p.insert("agent".into(), f.agent.clone());
    p.insert("agent_name".into(), f.agent_name.clone());
    p.insert("model".into(), f.model.clone());
    p.insert("salt".into(), f.salt.clone());
    Value::Object(p)
}

/// One assessment from its fields.
fn assessment(f: &Fields<'_>, at: &str) -> Result<Assessment, InputError> {
    let incident = string(f.incident_id, "incident id", at)?.to_owned();
    let submitted_at = string(f.submitted_at, "submitted at", at)?.to_owned();
    let Some(submitted_at_ms) = parse_rfc3339(&submitted_at) else {
        return err(format!("{at}: the submission time isn't an RFC 3339 time"));
    };
    let served_commitment = match f.commitment {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        _ => return err(format!("{at}: \"commitment\" isn't a string or null")),
    };
    let recomputed = if f.no_provenance {
        Err(Uncheckable::NoCommitment)
    } else if f.commitment_version.as_i64() != Some(COMMITMENT_VERSION) {
        Err(Uncheckable::UnknownVersion(
            f.commitment_version.to_string(),
        ))
    } else if served_commitment
        .as_deref()
        .and_then(parse_commitment_hex)
        .is_none()
    {
        // With provenance, a commitment must be served: a missing (`null`) one is as uncheckable
        // as a malformed one, never a pass on the recomputed commitment alone.
        Err(Uncheckable::MalformedCommitment)
    } else {
        Ok(())
    };
    let (recomputed, payload) = match recomputed.map(|()| commitment_of(&payload_of(f))) {
        Err(e) => (Err(e), None),
        Ok(Ok((c, text))) => (Ok(c), Some(text)),
        Ok(Err(e)) => (Err(Uncheckable::Canonical(e)), None),
    };
    Ok(Assessment {
        incident,
        submitted_at,
        submitted_at_ms,
        served_commitment,
        recomputed,
        payload,
        revealed_at: None,
    })
}

/// An optional reveal time, `key` of `obj`: absent or `null` is none.
fn reveal_field(
    obj: &Map<String, Value>,
    key: &str,
    at: &str,
) -> Result<Option<String>, InputError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => err(format!("{at}: \"{key}\" isn't a string")),
    }
}

/// Whether two served reveal times differ (as times, else as text).
fn differ(a: &str, b: &str) -> bool {
    match (parse_rfc3339(a), parse_rfc3339(b)) {
        (Some(x), Some(y)) => x != y,
        _ => a != b,
    }
}

const NULL: Value = Value::Null;

/// A served `Assessment` object.
fn served_assessment(a: &Value, at: &str) -> Result<Assessment, InputError> {
    let Some(obj) = a.as_object() else {
        return err(format!("{at}: not an object"));
    };
    let provenance = field(obj, "provenance", at)?;
    let (no_provenance, prov) = match provenance {
        Value::Null => (true, None),
        Value::Object(p) => (false, Some(p)),
        _ => return err(format!("{at}: \"provenance\" isn't an object or null")),
    };
    let at_p = format!("{at}.provenance");
    let pf = |key: &str| -> Result<&Value, InputError> {
        match prov {
            None => Ok(&NULL),
            Some(p) => field(p, key, &at_p),
        }
    };
    let answers = field(obj, "answers", at)?;
    if !answers.is_object() {
        return err(format!("{at}: \"answers\" isn't an object"));
    }
    let revealed_at = reveal_field(obj, "revealedAt", at)?;
    let mut a = assessment(
        &Fields {
            incident_id: field(obj, "incidentId", at)?,
            task_id: field(obj, "taskId", at)?,
            github_id: field(obj, "githubId", at)?,
            schema_version: field(obj, "schemaVersion", at)?,
            answers: answers.clone(),
            submitted_at: field(obj, "submittedAt", at)?,
            via: pf("via")?,
            agent: pf("agent")?,
            agent_name: pf("agentName")?,
            model: pf("model")?,
            salt: pf("commitmentSalt")?,
            commitment: pf("commitment")?,
            commitment_version: pf("commitmentVersion")?,
            no_provenance,
        },
        at,
    )?;
    a.revealed_at = revealed_at;
    Ok(a)
}

/// An export row.
fn export_row(row: &Value, at: &str) -> Result<Assessment, InputError> {
    let Some(obj) = row.as_object() else {
        return err(format!("{at}: not an object"));
    };
    let commitment = field(obj, "commitment", at)?;
    // The export writes every provenance column null when there is none.
    let no_provenance = commitment.is_null();
    let schema_version = field(obj, "schema_version", at)?;
    let mut answers = Map::new();
    let mut export_schema = None;
    if schema_version.as_i64() == Some(1) {
        for key in EXPORT_ANSWER_KEYS {
            answers.insert(key.into(), field(obj, key, at)?.clone());
        }
    } else {
        export_schema = Some(schema_version.to_string());
    }
    let mut a = assessment(
        &Fields {
            incident_id: field(obj, "incident_id", at)?,
            task_id: field(obj, "task_id", at)?,
            github_id: field(obj, "github_id", at)?,
            schema_version,
            answers: Value::Object(answers),
            submitted_at: field(obj, "submitted_at", at)?,
            via: field(obj, "via", at)?,
            agent: field(obj, "agent", at)?,
            agent_name: field(obj, "agent_name", at)?,
            model: field(obj, "model", at)?,
            salt: field(obj, "commitment_salt", at)?,
            commitment,
            commitment_version: field(obj, "commitment_version", at)?,
            no_provenance,
        },
        at,
    )?;
    a.revealed_at = reveal_field(obj, "revealed_at", at)?;
    if let Some(v) = export_schema
        && a.recomputed.is_ok()
    {
        a.recomputed = Err(Uncheckable::ExportSchema(v));
        a.payload = None;
    }
    Ok(a)
}

/// What one input file holds.
pub struct Parsed {
    /// Its shape.
    pub shape: Shape,
    /// Its assessments.
    pub assessments: Vec<Assessment>,
    /// A served `revealedAt`, if any.
    pub revealed_at: Option<String>,
    /// The export's `excluded` count.
    pub excluded: Option<u64>,
}

/// Parses one input file (`name` for messages).
///
/// # Errors
///
/// [`InputError`] for bytes that aren't JSON (or hold a lone surrogate), a shape that isn't one of
/// the three, an incident not yet revealed, or an assessment missing a field or with a field of
/// the wrong type.
pub fn parse(bytes: &[u8], name: &str) -> Result<Parsed, InputError> {
    let v: Value =
        serde_json::from_slice(bytes).map_err(|e| InputError(format!("{name}: not JSON: {e}")))?;
    let Some(top) = v.as_object() else {
        return err(format!("{name}: not a JSON object"));
    };
    // The served incident's own `revealedAt`, if any (a JSON `null` is none).
    let (view, incident_revealed_at, at) = if let Some(inc) = top.get("incident") {
        let Some(inc) = inc.as_object() else {
            return err(format!("{name}: \"incident\" isn't an object"));
        };
        let view = field(inc, "assessment", &format!("{name}: incident"))?;
        let ra = reveal_field(inc, "revealedAt", &format!("{name}: incident"))?;
        (view, ra, format!("{name}: incident.assessment"))
    } else if let Some(view) = top.get("assessment") {
        (view, None, format!("{name}: assessment"))
    } else if let Some(rows) = top.get("assessments") {
        let Some(rows) = rows.as_array() else {
            return err(format!("{name}: \"assessments\" isn't an array"));
        };
        let assessments = rows
            .iter()
            .enumerate()
            .map(|(i, r)| export_row(r, &format!("{name}: assessments[{i}]")))
            .collect::<Result<Vec<_>, _>>()?;
        let excluded = match top.get("excluded") {
            None => None,
            Some(n) => Some(
                n.as_u64()
                    .map_or_else(|| err(format!("{name}: \"excluded\" isn't a count")), Ok)?,
            ),
        };
        return Ok(Parsed {
            shape: Shape::Export,
            assessments,
            revealed_at: None,
            excluded,
        });
    } else {
        return err(format!(
            "{name}: neither a served incident (\"incident\"), a served view (\"assessment\") nor \
             the admins' export (\"assessments\")"
        ));
    };
    let Some(view) = view.as_object() else {
        return err(format!("{at}: not an object"));
    };
    if field(view, "revealed", &at)? != &Value::Bool(true) {
        return err(format!("{at}: not revealed: nothing to check yet"));
    }
    let Some(list) = field(view, "assessments", &at)?.as_array() else {
        return err(format!("{at}: \"assessments\" isn't an array"));
    };
    // A revealed view always has assessments (the third revealed them); an empty list would
    // silently drop the input from every incident.
    if list.is_empty() {
        return err(format!("{at}: revealed, but \"assessments\" is empty"));
    }
    // The view's and the incident's reveal times: either may be served (a `null` is none); both
    // served must agree.
    let view_revealed_at = reveal_field(view, "revealedAt", &at)?;
    let revealed_at = match (incident_revealed_at, view_revealed_at) {
        (Some(a), Some(b)) if differ(&a, &b) => {
            return err(format!(
                "{at}: two different reveal times (incident.revealedAt and incident.assessment.revealedAt)"
            ));
        }
        (a, b) => a.or(b),
    };
    let mut assessments = list
        .iter()
        .enumerate()
        .map(|(i, a)| served_assessment(a, &format!("{at}.assessments[{i}]")))
        .collect::<Result<Vec<_>, _>>()?;
    // The view's reveal time applies to each of its assessments (one served with its own must
    // agree with it).
    if let Some(r) = &revealed_at {
        for a in &mut assessments {
            match &a.revealed_at {
                Some(own) if differ(own, r) => {
                    return err(format!("{at}: two different reveal times"));
                }
                _ => a.revealed_at = Some(r.clone()),
            }
        }
    }
    Ok(Parsed {
        shape: Shape::Served,
        assessments,
        revealed_at,
        excluded: None,
    })
}

/// Groups the parsed inputs by incident (in order of first appearance), dropping an assessment
/// that appears twice (the same canonical payload and the same served commitment; or, with no
/// payload, the same served commitment and submission time).
///
/// # Errors
///
/// [`InputError`] if the inputs serve different reveal times for one incident.
pub fn group(inputs: Vec<Parsed>) -> Result<Vec<Incident>, InputError> {
    let mut order: Vec<String> = Vec::new();
    let mut by: BTreeMap<String, Incident> = BTreeMap::new();
    for p in inputs {
        for a in p.assessments {
            let inc = by.entry(a.incident.clone()).or_insert_with(|| {
                order.push(a.incident.clone());
                Incident {
                    incident: a.incident.clone(),
                    served_revealed_at: None,
                    assessments: Vec::new(),
                    export_excluded: None,
                    served: false,
                }
            });
            match p.shape {
                Shape::Served => inc.served = true,
                Shape::Export => {
                    inc.export_excluded = Some(
                        inc.export_excluded
                            .unwrap_or(0)
                            .max(p.excluded.unwrap_or(0)),
                    );
                }
            }
            if let Some(r) = &a.revealed_at {
                match &inc.served_revealed_at {
                    Some(old) if differ(old, r) => {
                        return err(format!(
                            "incident {}: two different served reveal times",
                            inc.incident
                        ));
                    }
                    _ => inc.served_revealed_at = Some(r.clone()),
                }
            }
            // The same assessment twice only if the served commitments agree too: otherwise both
            // are kept, so a differing served commitment surfaces as a mismatch.
            let dup = inc
                .assessments
                .iter()
                .any(|b| match (&a.payload, &b.payload) {
                    (Some(x), Some(y)) => x == y && a.served_commitment == b.served_commitment,
                    _ => {
                        a.served_commitment.is_some()
                            && a.served_commitment == b.served_commitment
                            && a.submitted_at == b.submitted_at
                    }
                });
            if !dup {
                inc.assessments.push(a);
            }
        }
    }
    Ok(order.into_iter().filter_map(|k| by.remove(&k)).collect())
}

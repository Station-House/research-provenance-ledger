//! Canonical JSON and commitment recomputation against Python's (tests/vectors/commitments-v1.json,
//! from `gen_commitments.py`: `json.dumps(payload, sort_keys=True, separators=(",", ":"),
//! ensure_ascii=False)`; every key ASCII, where Python's code-point order and RFC 8785's UTF-16
//! order agree), from both input shapes, and the input contract's refusals and grouping.

mod support;

use rpl_verify::{
    canonical::canonical,
    input::{Shape, Uncheckable, commitment_of, group, hex, parse},
};
use serde_json::{Value, json};
use support::{served_incident, spec};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/commitments-v1.json")).unwrap()
}

#[test]
fn canonical_json_matches_python() {
    let v = vectors();
    let vectors = v["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 4);
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        let text = canonical(&vector["payload"]).unwrap();
        assert_eq!(text, vector["canonical"].as_str().unwrap(), "{name}");
        let (digest, text2) = commitment_of(&vector["payload"]).unwrap();
        assert_eq!(text2, text);
        assert_eq!(hex(&digest), vector["sha256"].as_str().unwrap(), "{name}");
    }
    // The unicode vector really exercises the escapes and literals.
    let text = vectors[1]["canonical"].as_str().unwrap();
    for piece in [
        "\\\"double\\\"",
        "\\\\ and \\\\\\\\ two",
        "\\n",
        "\\r\\n",
        "\\t",
        "\\b",
        "\\f",
        "\\u0000",
        "\\u0001",
        "\\u001f",
        "\u{7f}",
        "\u{2028}",
        "\u{2029}",
        "\u{1f642}",
        "\u{10fffd}",
        "</script>",
    ] {
        assert!(text.contains(piece), "{piece:?}");
    }
}

#[test]
fn served_incident_recomputes() {
    let v = vectors();
    let p = parse(
        &serde_json::to_vec(&v["served_incident"]).unwrap(),
        "served",
    )
    .unwrap();
    assert_eq!(p.shape, Shape::Served);
    assert_eq!(p.assessments.len(), 3);
    for (a, vector) in p.assessments.iter().zip(v["vectors"].as_array().unwrap()) {
        assert_eq!(a.incident, "example-incident");
        let want = vector["sha256"].as_str().unwrap();
        assert_eq!(hex(&a.commitment().unwrap()), want);
        assert_eq!(a.served_commitment.as_deref(), Some(want));
        assert_eq!(
            a.submitted_at,
            vector["payload"]["submitted_at"].as_str().unwrap()
        );
    }
}

#[test]
fn export_recomputes_and_groups() {
    let v = vectors();
    let p = parse(&serde_json::to_vec(&v["export"]).unwrap(), "export").unwrap();
    assert_eq!(p.shape, Shape::Export);
    assert_eq!(p.excluded, Some(0));
    for (a, vector) in p.assessments.iter().zip(v["vectors"].as_array().unwrap()) {
        assert_eq!(
            hex(&a.commitment().unwrap()),
            vector["sha256"].as_str().unwrap()
        );
    }
    let incidents = group(vec![p]).unwrap();
    assert_eq!(incidents.len(), 2);
    assert_eq!(incidents[0].incident, "example-incident");
    assert_eq!(incidents[0].assessments.len(), 3);
    assert_eq!(incidents[1].incident, "another-incident-2");
    assert_eq!(incidents[0].export_excluded, Some(0));
    assert!(!incidents[0].served);
}

/// The served incident and the export of the same assessments group into one incident, each
/// assessment once (the same canonical payload).
#[test]
fn the_same_assessments_from_two_inputs_count_once() {
    let v = vectors();
    let served = parse(&serde_json::to_vec(&v["served_incident"]).unwrap(), "s").unwrap();
    let served2 = parse(&serde_json::to_vec(&v["served_incident"]).unwrap(), "s2").unwrap();
    let export = parse(&serde_json::to_vec(&v["export"]).unwrap(), "e").unwrap();
    let incidents = group(vec![served, export, served2]).unwrap();
    assert_eq!(incidents.len(), 2);
    assert_eq!(incidents[0].assessments.len(), 3);
    assert!(incidents[0].served);
    assert_eq!(incidents[0].export_excluded, Some(0));
}

#[test]
fn the_site_view_shape() {
    let mut v = served_incident("view-incident", &[spec(1_796_860_800_000, 1)]);
    let view = v["incident"]["assessment"].take();
    let p = parse(
        &serde_json::to_vec(&json!({ "assessment": view })).unwrap(),
        "view",
    )
    .unwrap();
    assert_eq!(p.shape, Shape::Served);
    assert_eq!(p.assessments.len(), 1);
    assert!(p.assessments[0].commitment().is_some());
}

#[test]
fn a_served_reveal_time_is_read() {
    let mut v = served_incident("r", &[spec(1_796_860_800_000, 1)]);
    v["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T00:00:05.000Z");
    let p = parse(&serde_json::to_vec(&v).unwrap(), "r").unwrap();
    assert_eq!(p.revealed_at.as_deref(), Some("2026-12-10T00:00:05.000Z"));
    let mut other = v.clone();
    other["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T00:00:06.000Z");
    let q = parse(&serde_json::to_vec(&other).unwrap(), "q").unwrap();
    assert!(
        group(vec![p, q]).is_err(),
        "two different served reveal times"
    );
}

/// A changed answer: the recomputed commitment differs from the served one.
#[test]
fn a_changed_answer_changes_the_commitment() {
    let mut s = spec(1_796_860_800_000, 1);
    s.tamper = true;
    let v = served_incident("t", &[s]);
    let p = parse(&serde_json::to_vec(&v).unwrap(), "t").unwrap();
    let a = &p.assessments[0];
    assert_ne!(
        a.served_commitment.as_deref(),
        Some(hex(&a.commitment().unwrap()).as_str())
    );
}

fn first(v: &Value) -> Result<rpl_verify::input::Assessment, String> {
    parse(&serde_json::to_vec(v).unwrap(), "x")
        .map(|mut p| p.assessments.remove(0))
        .map_err(|e| e.0)
}

fn at(v: &mut Value) -> &mut Value {
    &mut v["incident"]["assessment"]["assessments"][0]
}

#[test]
fn uncheckable_assessments() {
    let base = served_incident("u", &[spec(1_796_860_800_000, 1)]);

    let mut v = base.clone();
    at(&mut v)["provenance"] = Value::Null;
    assert_eq!(
        first(&v).unwrap().recomputed,
        Err(Uncheckable::NoCommitment)
    );

    let mut v = base.clone();
    at(&mut v)["provenance"]["commitmentVersion"] = json!(2);
    assert!(matches!(
        first(&v).unwrap().recomputed,
        Err(Uncheckable::UnknownVersion(_))
    ));

    for bad in ["ABCD", "", &"A".repeat(64), &"g".repeat(64)] {
        let mut v = base.clone();
        at(&mut v)["provenance"]["commitment"] = json!(bad);
        assert_eq!(
            first(&v).unwrap().recomputed,
            Err(Uncheckable::MalformedCommitment)
        );
    }

    let mut v = base.clone();
    at(&mut v)["schemaVersion"] = serde_json::from_str("1.0").unwrap();
    assert!(matches!(
        first(&v).unwrap().recomputed,
        Err(Uncheckable::Canonical(_))
    ));
}

#[test]
fn export_rows_without_provenance_or_of_another_schema() {
    let v = vectors();
    let mut export = v["export"].clone();
    for key in [
        "via",
        "agent",
        "agent_name",
        "model",
        "trace_model",
        "commitment_version",
        "commitment_salt",
        "commitment",
    ] {
        export["assessments"][0][key] = Value::Null;
    }
    export["assessments"][1]["schema_version"] = json!(2);
    export["excluded"] = json!(2);
    let p = parse(&serde_json::to_vec(&export).unwrap(), "e").unwrap();
    assert_eq!(p.excluded, Some(2));
    assert_eq!(p.assessments[0].recomputed, Err(Uncheckable::NoCommitment));
    assert!(matches!(
        p.assessments[1].recomputed,
        Err(Uncheckable::ExportSchema(_))
    ));
    assert!(p.assessments[2].recomputed.is_ok());
}

#[test]
fn refused_inputs() {
    let base = served_incident("u", &[spec(1_796_860_800_000, 1)]);
    let refuse = |v: &Value| parse(&serde_json::to_vec(v).unwrap(), "x").is_err();
    assert!(refuse(&json!([])));
    assert!(refuse(&json!({"nothing": 1})));
    let mut v = base.clone();
    v["incident"]["assessment"]["revealed"] = json!(false);
    assert!(refuse(&v), "not revealed");
    for (path, key) in [
        ("", "incidentId"),
        ("", "taskId"),
        ("", "githubId"),
        ("", "schemaVersion"),
        ("", "answers"),
        ("", "submittedAt"),
        ("", "provenance"),
        ("provenance", "agentName"),
        ("provenance", "model"),
        ("provenance", "commitmentSalt"),
        ("provenance", "commitment"),
    ] {
        let mut v = base.clone();
        let a = &mut v["incident"]["assessment"]["assessments"][0];
        let obj = if path.is_empty() { a } else { &mut a[path] };
        obj.as_object_mut().unwrap().remove(key);
        assert!(refuse(&v), "without {path}.{key}");
    }
    for (key, value) in [
        ("incidentId", json!(7)),
        ("submittedAt", json!("yesterday")),
        ("answers", json!("risk: low")),
        ("provenance", json!("cli")),
    ] {
        let mut v = base.clone();
        v["incident"]["assessment"]["assessments"][0][key] = value;
        assert!(refuse(&v), "{key}");
    }
    // A lone surrogate in an escape (the platform refuses one in every committed text).
    let text = serde_json::to_string(&base)
        .unwrap()
        .replace("Strawman.", "Straw\\ud800man.");
    assert!(parse(text.as_bytes(), "x").is_err());
    assert!(parse(b"\xff", "x").is_err());
    // An export row without an answer column.
    let v = vectors();
    let mut export = v["export"].clone();
    export["assessments"][0]
        .as_object_mut()
        .unwrap()
        .remove("antiNovelty");
    assert!(refuse(&export));
}

/// The reveal time, when the platform serves it: `revealedAt` on the view (or an assessment), and
/// `revealed_at` in export rows; they must agree for an incident.
#[test]
fn reveal_times_from_both_shapes() {
    let v = vectors();
    let mut export = v["export"].clone();
    for i in 0..3 {
        export["assessments"][i]["revealed_at"] = json!("2026-12-10T01:00:01Z");
    }
    let incs = group(vec![
        parse(&serde_json::to_vec(&export).unwrap(), "e").unwrap(),
    ])
    .unwrap();
    assert_eq!(
        incs[0].served_revealed_at.as_deref(),
        Some("2026-12-10T01:00:01Z")
    );
    assert_eq!(incs[1].served_revealed_at, None);
    // The served incident agrees (the same time, written differently): fine.
    let mut served = v["served_incident"].clone();
    served["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T01:00:01.000Z");
    let both = group(vec![
        parse(&serde_json::to_vec(&export).unwrap(), "e").unwrap(),
        parse(&serde_json::to_vec(&served).unwrap(), "s").unwrap(),
    ])
    .unwrap();
    assert_eq!(both[0].assessments.len(), 3);
    // Disagreeing: refused.
    served["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T01:00:02.000Z");
    assert!(
        group(vec![
            parse(&serde_json::to_vec(&export).unwrap(), "e").unwrap(),
            parse(&serde_json::to_vec(&served).unwrap(), "s").unwrap(),
        ])
        .is_err()
    );
    let mut rows = export.clone();
    rows["assessments"][1]["revealed_at"] = json!("2026-12-10T01:00:09Z");
    assert!(
        group(vec![
            parse(&serde_json::to_vec(&rows).unwrap(), "e").unwrap()
        ])
        .is_err()
    );
    // An assessment's own revealedAt, and one disagreeing with its view's.
    let mut own = v["served_incident"].clone();
    own["incident"]["assessment"]["assessments"][0]["revealedAt"] = json!("2026-12-10T01:00:03Z");
    let incs = group(vec![
        parse(&serde_json::to_vec(&own).unwrap(), "o").unwrap(),
    ])
    .unwrap();
    assert_eq!(
        incs[0].served_revealed_at.as_deref(),
        Some("2026-12-10T01:00:03Z")
    );
    own["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T01:00:04Z");
    assert!(parse(&serde_json::to_vec(&own).unwrap(), "o").is_err());
    // Not a string: refused.
    let mut bad = v["export"].clone();
    bad["assessments"][0]["revealed_at"] = json!(5);
    assert!(parse(&serde_json::to_vec(&bad).unwrap(), "b").is_err());
}

/// The served incident's `revealedAt` and its view's: a JSON `null` in either is none (the other
/// still counts); both served must agree; a non-string is refused.
#[test]
fn incident_and_view_reveal_times() {
    let base = served_incident("rv", &[spec(1_796_860_800_000, 1)]);
    let read = |v: &Value| parse(&serde_json::to_vec(v).unwrap(), "x").map(|p| p.revealed_at);
    // The incident's null doesn't hide the view's.
    let mut v = base.clone();
    v["incident"]["revealedAt"] = Value::Null;
    v["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T00:00:05Z");
    assert_eq!(read(&v).unwrap().as_deref(), Some("2026-12-10T00:00:05Z"));
    // Nor the view's null the incident's.
    let mut v = base.clone();
    v["incident"]["revealedAt"] = json!("2026-12-10T00:00:05Z");
    v["incident"]["assessment"]["revealedAt"] = Value::Null;
    assert_eq!(read(&v).unwrap().as_deref(), Some("2026-12-10T00:00:05Z"));
    // Both, the same time written differently: fine.
    let mut v = base.clone();
    v["incident"]["revealedAt"] = json!("2026-12-10T00:00:05Z");
    v["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T00:00:05.000Z");
    assert!(read(&v).unwrap().is_some());
    // Disagreeing: an input error.
    v["incident"]["assessment"]["revealedAt"] = json!("2026-12-10T00:00:06Z");
    let e = read(&v).unwrap_err();
    assert!(e.0.contains("two different reveal times"), "{e}");
    // A non-string in either: an input error, whatever the other says.
    let mut v = base.clone();
    v["incident"]["revealedAt"] = json!("2026-12-10T00:00:05Z");
    v["incident"]["assessment"]["revealedAt"] = json!(5);
    assert!(read(&v).is_err());
    let mut v = base.clone();
    v["incident"]["revealedAt"] = json!(true);
    assert!(read(&v).is_err());
    // Both null: none (the default reveal time applies).
    let mut v = base;
    v["incident"]["revealedAt"] = Value::Null;
    v["incident"]["assessment"]["revealedAt"] = Value::Null;
    assert_eq!(read(&v).unwrap(), None);
}

/// With provenance, a missing (`null`) served commitment is uncheckable: never a pass on the
/// recomputed commitment alone.
#[test]
fn provenance_without_a_commitment_is_uncheckable() {
    let mut v = served_incident("nc", &[spec(1_796_860_800_000, 1)]);
    at(&mut v)["provenance"]["commitment"] = Value::Null;
    let a = first(&v).unwrap();
    assert_eq!(a.recomputed, Err(Uncheckable::MalformedCommitment));
    assert_eq!(a.served_commitment, None);
}

/// Across inputs, the same payload counts once only if the served commitments agree too:
/// otherwise both are kept, so the differing one surfaces as a mismatch.
#[test]
fn a_differing_served_commitment_is_kept() {
    let v = served_incident("dc", &[spec(1_796_860_800_000, 1)]);
    let mut w = v.clone();
    at(&mut w)["provenance"]["commitment"] = json!("ab".repeat(32));
    let both = group(vec![
        parse(&serde_json::to_vec(&v).unwrap(), "v").unwrap(),
        parse(&serde_json::to_vec(&w).unwrap(), "w").unwrap(),
    ])
    .unwrap();
    assert_eq!(both[0].assessments.len(), 2);
    assert_eq!(
        both[0].assessments[1].served_commitment.as_deref(),
        Some("ab".repeat(32).as_str())
    );
    let same = group(vec![
        parse(&serde_json::to_vec(&v).unwrap(), "v").unwrap(),
        parse(&serde_json::to_vec(&v).unwrap(), "v2").unwrap(),
    ])
    .unwrap();
    assert_eq!(same[0].assessments.len(), 1);
}

/// A revealed served view with no assessments is an input error (it would silently drop out).
#[test]
fn a_revealed_view_without_assessments_is_refused() {
    let mut v = served_incident("empty", &[spec(1_796_860_800_000, 1)]);
    v["incident"]["assessment"]["assessments"] = json!([]);
    let e = parse(&serde_json::to_vec(&v).unwrap(), "x").err().unwrap();
    assert!(e.0.contains("empty"), "{e}");
    let view = v["incident"]["assessment"].take();
    assert!(
        parse(
            &serde_json::to_vec(&json!({ "assessment": view })).unwrap(),
            "y"
        )
        .is_err()
    );
}

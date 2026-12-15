# Changelog

## 0.1.0 (2026-12-14)

The relying party's verifier, first release.

### Added

- `rpl-verify assessments`: checks that each revealed incident assessment's commitment was in a
  sealed, mirrored log before the reveal, on attested time. Recomputes each commitment (RFC 8785
  canonical JSON, SHA-256) from a served incident, a served view or the admins' JSON export;
  builds the expected `assessment-commitment/1` entry (`rpl-tlog` 0.7.0); runs `rpl-publisher
  check-mirror`'s whole verification and scan from leaf 0 (`check_mirror_scan`, no verdict on an
  alarm, a fork or a mirror that doesn't verify); classifies every entry; takes each entry's first
  counted, mirrored seal and checks `E = T_late + 1 s + P_clock_skew ≤ revealed_at`; checks that
  the log holds no commitment for the incident that no revealed assessment opens, and at most
  three; reports each entry's receipt time as the operator's clock (informational). Verdicts
  `committed-before-reveal`, `revealing`, `pending`, `not-proven`, `submitted-after-reveal`,
  `submitted-in-future`, `not-in-log`, `mismatch` and `uncheckable`; a readable summary or a JSON report (schema
  `rpl-verify/assessments/v1`); exit codes 0 to 4. The README is the input contract.
- The orchestrator's rulings of 2026-12-14 (to be confirmed by the CTO): `revealing` only against the
  default reveal time, and only within `submitted_at + P_mmd + P_reveal_margin` (flags
  `--p-mmd-ms`, 60 min, and `--reveal-margin-ms`, 5 min; beyond it, not proven, "appended late");
  a served `revealedAt` (view or assessment) or exported `revealed_at` is the reveal time, with no
  exemption; a commitment missing from the log is pending until `submitted_at + P_mmd`, then a
  failure; a malformed record anywhere in the log fails the run (exit 3, reported apart from the
  incidents), since the count check relies on O28.
- The review's fixes (2026-12-14; the orchestrator's rulings): the served incident's and its
  view's `revealedAt` are both read (`null` is absent) and must agree; a served commitment
  missing (`null`) under provenance is `uncheckable`; the same payload in two inputs counts once
  only if the served commitments agree too; a revealed view with no assessments is an input
  error; a record of an unknown version or kind keeps the run from passing (exit 4 at best,
  reported apart as `unknown` / `UNREADABLE RECORD`; a newer verifier may read it); a reveal or
  submission time later than the verifier's clock plus `P_clock_skew` fails
  (`submitted-in-future`, or an incident note); an overflowing `E` names the clock skew.
- The library: `canonical` (RFC 8785 as `JSON.stringify` writes it, keys in UTF-16 order),
  `input`, `time` (RFC 3339), `verify` (`evaluate`, the pure check, and `verify`), `text`.
- Test vectors from Python's `json.dumps(..., sort_keys=True, separators=(",", ":"),
  ensure_ascii=False)` (`tests/vectors/commitments-v1.json`, `gen_commitments.py`).

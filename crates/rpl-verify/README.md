# rpl-verify

The Research Provenance Ledger's **relying-party verifier**. One check so far:
`rpl-verify assessments`, for **incident assessments**.

A platform runs blinded incident assessments: at most three independent assessments per incident,
the third revealing all three. When an assessment is submitted, the platform computes a salted
SHA-256 **commitment** to it and appends it to this log as an `assessment-commitment/1` record
(`rpl_tlog::record`). After the reveal, anyone can take the revealed assessments, recompute each
commitment, and check with this tool that the log held it, sealed and mirrored, **before the
reveal**, on attested time.

## What it proves, and what it doesn't

**It proves**, for each revealed assessment that passes:

- the revealed content (answers, provenance, salt and the rest of the payload) opens the
  commitment the platform served;
- an entry naming exactly that commitment, for that incident, by the expected writer and
  context, is in the log, covered by a checkpoint the mirror holds, and verified as
  `rpl-publisher check-mirror` verifies it: every mirrored checkpoint opens under the genesis
  policy and is consistent with the log, and a scan of every entry from leaf 0 raises no alarm;
- the entry existed strictly before `E = T_late + 1 s + P_clock_skew`, where `T_late` is the latest
  attestation time of the **first counted seal including it** (SPEC §7.2: the RFC 3161 `genTime`s
  of that seal's record, from at least `P_k_tsa` distinct authorities, so the bound holds while
  fewer than `P_k_tsa` of them are faulty), and that `E ≤ revealed_at`, **except for a
  `revealing` verdict**: with no served or given reveal time, the incident's third submission is
  itself the reveal, and its commitment is shown to exist only by `E ≤ submitted_at + P_mmd +
  P_reveal_margin`, not before the reveal (see `revealing` below). That is the most the log can
  show without a served `revealedAt`: the reveal happens when the third assessment is submitted,
  its record is appended after that, and attested time comes from the next seal, minutes later;
  only a reveal held until the seal (and served as `revealedAt`) puts all three commitments
  before it;
- the log holds no other commitment for the incident: none that no revealed assessment opens, and
  at most three. This count relies on every `rpl-record/` entry having come through the
  sequencer's validated route (O28), so a malformed record anywhere in the log fails the run, and
  on this build reading every record kind the log holds: a record of a version or kind it doesn't
  know (a later kind may carry a commitment too) keeps the run from passing (exit 4 at best). **A
  verifier must be upgraded when the log learns a record version or kind.**

**It doesn't prove:**

- **the blinding.** That no assessor saw another's answers before submitting, or that the platform
  didn't leak them, is outside what a commitment can show. The log shows only that each answer was
  fixed at its commitment's time.
- **when the reveal actually happened.** `revealed_at` is the platform's statement (a served
  `revealedAt` or exported `revealed_at`, or by default the last submission's `submittedAt`) or
  yours (`--revealed-at`). The third assessor and readers can compare it with what they saw; the
  tool checks the log against whatever time it is given, refusing only a time provably false: a
  reveal or submission time later than the verifier's own clock plus `P_clock_skew` (the revealed
  data is being read now) fails. The platform should hold the reveal and
  serve `revealedAt`: then every commitment, the last submission's too, can be shown to precede
  it. Without it, the last submission is only shown to have been appended promptly
  (`revealing`, below).
- **anything from the operator's clock.** Receipt times (`sequenced_at`) are printed beside each
  entry, labelled as the operator's clock, and never decide a verdict (SPEC §7.2).
- **against a rewritten mirror.** The checkpoint mirror is operator-hosted (SPEC §7.3, D61): a
  check of a clone's working tree, like `check-mirror`'s, doesn't detect a mirror rewritten at its
  branch tip, and first-time readers can't detect a split view. Pin the mirror head you saw, or read
  the branch's history.

## Running it

```sh
git clone https://github.com/Station-House/rpl-checkpoints mirror   # a clean clone of the mirror
cargo run -p rpl-verify -- assessments --config verify.toml --assessments incident.json
cargo run -p rpl-verify -- assessments --config verify.toml \
    --assessments export.json --revealed-at example-incident=2026-12-14T10:00:00Z --json
```

```text
rpl-verify assessments --config <file.toml> --assessments <file.json> [--assessments <file.json> ...]
    [--context <context>] [--writer <writer>]
    [--revealed-at <time> | --revealed-at <incident>=<time> ...]
    [--clock-skew-ms <ms>] [--p-mmd-ms <ms>] [--reveal-margin-ms <ms>] [--json]
```

| Option | Meaning | Default |
|---|---|---|
| `--config` | The configuration file (below) | required |
| `--assessments` | An input file (below); repeat for several. Assessments are grouped by incident across files, each counted once | at least one |
| `--context` | The records' context | `stationhouse/incident-assessments/pilot-1` |
| `--writer` | The writer of the expected entries | `platform` |
| `--revealed-at <time>` | The reveal time (RFC 3339) for every incident without its own | none |
| `--revealed-at <incident>=<time>` | One incident's reveal time; repeatable | none |
| `--clock-skew-ms` | `P_clock_skew` (SPEC Appendix A) | `2000` |
| `--p-mmd-ms` | `P_mmd` (SPEC Appendix A): how long after its submission a commitment missing from the log stays `pending`; part of the revealing submission's bound | `3600000` (60 min) |
| `--reveal-margin-ms` | `P_reveal_margin`: the rest of the revealing submission's bound | `300000` (5 min) |
| `--json` | Print the machine report (below) instead of the summary | off |

An incident's reveal time is, in order: its own `--revealed-at <incident>=<time>`; `--revealed-at
<time>`; the reveal time the platform served for it (`revealedAt` on the served incident, on its
view or on an assessment, or `revealed_at` in export rows: whichever is present, a JSON `null`
counting as absent; all present must agree, else the input is refused; not served yet); else, the **default**, the latest `submittedAt` among its assessments in the input (the
third submission, which revealed them). A fraction of a
second finer than a millisecond is truncated, the safe direction for a deadline.

### Configuration

`rpl-publisher check-mirror`'s file, read by the same code (`rpl_publisher::file_config`); see
[`crates/rpl-publisher`'s README](../rpl-publisher/README.md#configuration). Only these keys are
used, and a publisher's file works as it is (`seal_token_env` and `[[authority]]` are ignored):

```toml
log_url = "https://rpl.example"       # https, or http to a loopback host
origin = "rpl.example/log"            # must be the genesis's origin
genesis_file = "genesis.bin"          # the log's genesis entry (format 3, or 2)
mirror_dir = "mirror"                 # a clean clone of the checkpoint mirror
[options]                             # optional: http_timeout_ms, tile_concurrency, …
```

The whole log's tiles are read once and held in memory for the run (see the limits below).

## The input contract

Each `--assessments` file is one of three shapes, detected by its top-level key. Every value that
enters a commitment is taken **as served**, as its JSON value (never coerced), so the canonical
JSON is of exactly what the platform hashed.

**A served incident** (`{"incident": …}`): the body of the platform's
`GET /api/v1/incidents/:taskId`. **A served view** (`{"assessment": …}`): the body of the site's
`GET /api/tasks/:taskId/assessment`. Both hold the same view:

| Field | Use |
|---|---|
| `incident.assessment` / `assessment` | the view |
| `.revealed` | must be `true` (else the input is refused: nothing to check yet) |
| `.revealedAt` (and `incident.revealedAt`, and an assessment's own `[].revealedAt`) | the reveal time, if the platform serves one (optional; not served yet; the platform should serve it): each a string or `null` (`null` is absent); all present must agree (else the input is refused) |
| `.assessments[]` | the revealed assessments, every one (an admin's exclusion doesn't hide one here); never empty (an empty list in a revealed view is refused) |
| `[].incidentId` | the payload's `incident_id`; the record's `incident`; the grouping key |
| `[].taskId`, `[].githubId`, `[].schemaVersion`, `[].answers`, `[].submittedAt` | the payload's `task_id`, `github_id`, `schema_version`, `answers`, `submitted_at`; `submittedAt` is also parsed (RFC 3339) |
| `[].provenance` | `null` for an assessment from before provenance was kept (verdict `uncheckable`), else: |
| `.via`, `.agent`, `.agentName`, `.model` | the payload's `via`, `agent`, `agent_name`, `model` (`agentName`, `model` may be `null`, but must be present) |
| `.commitmentVersion` | must be `1` (else `uncheckable`) |
| `.commitmentSalt` | the payload's `salt` |
| `.commitment` | the served commitment: 64 lowercase hex digits (else, `null` or missing included, `uncheckable`) |
| `[].id`, `[].githubLogin`, `.traceModel` | not used (not in the commitment) |

**The admins' JSON export** (`{"assessments": [row, …], "excluded": n, "in_progress": […]}`): the
body of `GET /api/admin/incidents/export?format=json`. Not the CSV, which quotes cells a
spreadsheet would run as formulas, so its text isn't always the committed text. **The export omits
the assessments an admin excluded, and doesn't say from which incident: to check an incident, use
its served JSON**, which shows every revealed assessment, excluded ones included.

| Column | Use |
|---|---|
| `incident_id`, `task_id`, `github_id`, `schema_version`, `submitted_at` | as above |
| `risk`, `summary`, `strawman`, `steelman`, `reproduction`, `novelty`, `antiNovelty`, `openQuestions` | `answers`, rebuilt from exactly these eight columns, for `schema_version` 1 only (another version is `uncheckable` from the export: use the served incident). The platform's form requires all eight, and it commits and exports each as served, so the rebuild has every key; still, **a `mismatch` found from the export alone should be rechecked against the served incident**, whose `answers` is the committed object itself |
| `via`, `agent`, `agent_name`, `model`, `commitment_salt`, `commitment_version`, `commitment` | as above; all `null` when the assessment has no provenance (`commitment` `null` means none) |
| `revealed_at` | the reveal time, if the platform exports one (optional; every row of an incident, and any served `revealedAt`, must agree) |
| `excluded` | how many revealed assessments the export leaves out, over all incidents (it doesn't say which) |
| `incident_title`, `assessment_id`, `github_login`, `trace_model`, `in_progress` | not used |

**The commitment** (the platform's version 1): the lowercase hex SHA-256 of the UTF-8 bytes of the
RFC 8785 canonical JSON of

```text
{ domain: "stationhouse/assessment-commitment/1", incident_id, task_id, github_id, schema_version,
  answers, submitted_at, via, agent, agent_name, model, salt }
```

Canonical JSON here (`src/canonical.rs`): keys sorted by UTF-16 code units; no whitespace; strings
escaped exactly as ECMAScript's `JSON.stringify` escapes them (`\"`, `\\`, `\b \f \n \r \t`, other
controls below U+0020 as lowercase `\u00xx`, everything else literally, U+007F, U+2028 and U+2029
included); integers as plain decimals within ±(2^53 − 1). A fraction, an exponent, `-0`, a larger
integer and a lone surrogate are refused. The platform's documented Python recipe,
`json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, gives the same
bytes for this payload (its keys are ASCII); it would differ only for keys with characters above
U+FFFF against keys with characters in U+E000 to U+FFFF.

Never printed: salts, answers, task ids, GitHub ids. Assessments are named by their (salted)
commitments and submission times.

## The checks

For each incident, against one complete verification of the log and the mirror:

1. **Recompute** each assessment's commitment; it must equal the served one. The same assessment
   in several inputs counts once only if its payload and its served commitment are both the same;
   otherwise each is kept, so a differing served commitment surfaces as a `mismatch`.
2. **The expected entry**: `AssessmentCommitment::new(writer, context, incident, commitment)`.
3. **The scan**: `check-mirror`'s whole verification (`rpl_publisher::check_mirror_scan`); then
   every entry of the log's checkpoint is classified (`rpl_tlog::record::classify`). Records for the
   context are collected; identical bytes at several leaves are duplicates (the first counts, the
   rest are listed); a malformed record (`rpl-record/` but not well formed) is reported as an
   **anomaly**, apart from the incidents, and **fails the run** (exit 3) whatever their verdicts:
   only the validated route appends records (O28), and the count check (5) relies on it, so a
   malformed one means a commitment could be hidden. A record of an unknown version or kind
   (well formed as far as this build reads it) is reported apart too, as **unreadable**: this
   build can't tell whether it carries a commitment for an incident, so it **keeps the run from
   passing** (exit 4 at best, never 0); a newer verifier may read it.
4. **The time**: the entry's first leaf; the first counted seal including it, which must be
   **mirrored** (its seal record below the mirror head's size); its `T_late`; `E = T_late + 1 s +
   P_clock_skew` (exclusive). `E ≤ revealed_at` is exactly `rpl_tlog::time::committed_before`.
   A commitment missing from the log is `pending` while less than `P_mmd` has passed since its
   submission (the platform may still be appending it, or retrying), and fails after that.
5. **The count**: the distinct commitments the log holds for (context, incident), under any
   writer, must all be opened by revealed assessments, and be at most three.
6. **Operator time** (informational): `GET /receipt/<leaf>`, opened under the genesis policy; its
   `sequenced_at` is printed as the operator's clock. A failure to fetch it is a note.

| Verdict | When | Exit |
|---|---|---|
| `committed-before-reveal` | sealed, mirrored, `E ≤ revealed_at` | 0 |
| `revealing` | **only with the default reveal time** (no served or given one): the incident's **revealing submission** (the unique latest `submittedAt` of three or more assessments), sealed and mirrored, with `E > revealed_at` but `E ≤ submitted_at + P_mmd + P_reveal_margin` (`revealing_bound_ms`), which an append made promptly at submission achieves. Its entry is appended when it is submitted, which is then the reveal, so attested time can't place it before the reveal; the gap `E − revealed_at` is reported. Against an explicit reveal time there is no such case: every commitment must meet `E ≤ revealed_at` | 0 |
| `pending` | in the log, but no counted seal including it is mirrored yet (`P_seal` is 10 minutes); or not in the log yet, while less than `P_mmd` has passed since its submission | 4 |
| `not-proven` | sealed and mirrored, but `E > revealed_at`: it may have been appended in time, but attested time can't show it (for instance, the third assessment came within a seal period of the second); the gap is reported. For the revealing submission: `E` past its bound, **appended late** | 4 |
| `submitted-after-reveal` | its `submittedAt` is after the reveal time it is checked against: the times contradict each other | 3 |
| `submitted-in-future` | its `submittedAt` is after the verifier's clock plus `P_clock_skew`: provably false | 3 |
| `not-in-log` | the log's checkpoint holds no such entry, and `P_mmd` has passed since its submission (the detail says if it holds the commitment under another writer) | 3 |
| `mismatch` | the recomputed commitment differs from the served one | 3 |
| `uncheckable` | no provenance (no commitment kept), an unknown commitment version, a served commitment missing or malformed, a value with no canonical form, or export answers of another schema version | 3 |

An incident is `fail` if any assessment fails, the count fails, or its served or given reveal time
is after the verifier's clock plus `P_clock_skew` (a note says so), else `not-proven` or `pending`
if any assessment is, else `pass`. From the export, a commitment no assessment in the input opens
is `not-proven` (not `fail`) when the export says it excluded assessments and no served incident
for it is in the input: the excluded one may be it. Check with the served incident, which shows
every revealed assessment. The run's exit code is 3 if any incident fails **or the log holds a
malformed record**, else 4 if any is `pending` or `not-proven` **or the log holds a record this
build can't read**, else 0.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | every check passed |
| 1 | usage, configuration or input error (including a mirror directory that can't be opened, an input file not one of the shapes, an incident not yet revealed, a missing field) |
| 2 | transient: the network, the log unavailable, a tile that doesn't authenticate; run again |
| 3 | a check failed; or the log holds a **malformed record** (printed as `ANOMALY`, and `result: FAILED: the log holds a malformed record`); or **no verdict**: the log and the mirror didn't verify (a scan alarm, a fork, a rollback, a mirrored checkpoint without a counted seal, a stale or foreign head copy), printed as `no verdict:` |
| 4 | nothing failed, but something is pending or not proven; or the log holds a record of a version or kind this build can't read (printed as `UNREADABLE RECORD`, and, if nothing else kept the run from passing, `result: NOT A PASS`): run a newer verifier |

## The JSON report (`--json`)

One object, schema `rpl-verify/assessments/v1`; fields are added, never renamed or removed, within
a schema version. Times are Unix milliseconds (`*_ms`) with an RFC 3339 copy beside them.

```text
{
  "schema": "rpl-verify/assessments/v1",
  "origin": string, "log_size": int, "mirror_head_size": int | null, "counted_seals": int,
  "context": string, "writer": string, "clock_skew_ms": int,
  "p_mmd_ms": int, "reveal_margin_ms": int,
  "checked_at_ms": int, "checked_at": string,   // the verifier's clock (pending against P_mmd)
  "context_records": int,                 // records for the context
  "unknown_records": int,                 // records of an unknown version or kind: how many
  "unknown": [ { "leaf": int, "class": "unknown-version" | "unknown-kind",
                 "kind": string | null } ],      // those records: any one makes the exit code 4 at best
  "anomalies": [ { "leaf": int, "error": string } ],   // malformed records: any one fails the run
  "incidents": [ {
    "incident": string,
    "revealed_at_ms": int, "revealed_at": string,
    "revealed_at_source": "flag-for-incident" | "flag" | "served" | "latest-submission",
    "verdict": "pass" | "pending" | "not-proven" | "fail",
    "notes": [string],
    "log_commitments": [hex],             // distinct, in log order
    "unopened_commitments": [hex],        // of those, opened by no assessment in the input
    "assessments": [ {
      "commitment": hex | null,           // recomputed
      "served_commitment": hex | null,    // only when it differs, or can't be recomputed
      "submitted_at": string,             // as served
      "leaf_hash": hex | null,            // the expected entry's
      "leaf": int | null, "duplicate_leaves": [int],
      "seal": { "size": int, "record_leaf": int, "t_late_ms": int | null,
                "t_ckpt_ms": int | null, "mirrored": bool } | null,
      "t_late": string | null,
      "existence_bound_ms": int | null, "existence_bound": string | null,   // E
      "margin_ms": int | null,            // revealed_at − E; negative: E is after the reveal
      "revealing_bound_ms": int | null,   // the revealing submission's (default reveal time only):
                                          // submitted_at + P_mmd + P_reveal_margin
      "verdict": "committed-before-reveal" | "revealing" | "pending" | "not-proven"
               | "submitted-after-reveal" | "submitted-in-future" | "not-in-log" | "mismatch"
               | "uncheckable",
      "detail": string,
      "operator_time": { "sequenced_at_ms": int | null, "sequenced_at": string | null,
                         "note": string | null } | null
    } ]
  } ],
  "exit_code": 0 | 3 | 4
}
```

## Limits

- `check_mirror_scan` holds the whole log's tiles in memory for the run: fine at pilot scale; a
  large log would need a streaming read or the resumable audit's scan.
- The mirror is read from a clone's working tree (see "against a rewritten mirror" above).
- `pending` and `not-in-log` read the verifier's own clock against `submitted_at + P_mmd`, and a
  reveal or submission time after that clock plus `P_clock_skew` fails; a wrong clock only moves
  those lines, never makes a commitment pass.

## Tests

- `src/canonical.rs`: escapes, numbers and their refusals, and the UTF-16 key order (RFC 8785
  §3.2.3's example, and a key above U+FFFF against one in U+E000 to U+FFFF, where Python's order
  differs). `src/time.rs`: RFC 3339 parsing, truncation and refusals.
- `tests/inputs.rs`: canonical JSON and commitments against Python's (`tests/vectors/
  commitments-v1.json`, generated by `gen_commitments.py`, stdlib only: unicode, quotes,
  backslashes, line breaks, control characters, emoji, U+2028; also cross-checked against
  `JSON.stringify` under Node while it was written); recomputation from a served incident, a served
  view and the export; grouping and deduplication (a differing served commitment kept); every
  refusal (a revealed view with no assessments too); a missing served commitment `uncheckable`.
- `tests/inputs.rs` also: the reveal time from the served incident, its view, an assessment and
  export rows, `null` as absent, and their disagreements.
- `tests/evaluate.rs`: the pure check: every verdict, `E == revealed_at` passing and
  `E == revealed_at + 1 ms` not, the revealing submission (default reveal time only, at its bound
  and 1 ms past it: appended late), no exemption against a served or given reveal time, a missing
  commitment pending until `submitted_at + P_mmd` and failing at it, the reveal time's sources,
  the count rules (an extra commitment, under another writer too; more than three; the export's
  excluded assessments), duplicates, record classification, exit codes (an anomaly is 3, an
  unreadable record 4 at best), reveal and submission times from the future (at `now +
  P_clock_skew` and 1 ms past it), an overflowing `E` naming the clock skew.
- `tests/e2e.rs`: over `rpl-publisher`'s offline fixtures (an in-memory sequencer, TEST-ONLY
  timestamp authorities, the real `seal_once`, an in-memory mirror): one log with pass, pending,
  not proven, an extra commitment, a missing one (pending, then failing once `P_mmd` has passed),
  a mismatch, an anomaly and a duplicate; an anomaly failing an otherwise clean run; an unknown
  version or kind keeping an otherwise clean run at exit 4; receipts; a
  seal not yet mirrored; `E` against `committed_before` at the boundary; no verdict on a fork.

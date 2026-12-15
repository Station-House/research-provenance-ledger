# Records: the writer contract for assessment commitments

This is the interface between the log (`rpl-log`) and its first record writer, the Stationhouse
platform, for **incident assessments**: blinded, independent assessments of AI-misalignment
incidents from a public catalog, at most three per incident, revealed together when the third
arrives. At submission the platform computes a salted SHA-256 **commitment** to each assessment
and appends it here, so that after the reveal anyone can check that each answer was fixed before
the reveal (SPEC §9.1, §10, D74). The format is normative in `crates/rpl-tlog/src/record.rs`; the
verifier is `crates/rpl-verify`.

Everything marked *reading* is the orchestrator's reading, awaiting the CTO's confirmation.

## 1. What goes into the log

One entry per counted assessment, ASCII, every line ending in `\n`, nothing else:

```
rpl-record/v1
kind assessment-commitment/1
tier platform-recorded
writer platform
context stationhouse/incident-assessments/pilot-1
incident <incident>
commitment-version 1
commitment <commitment>
```

- `<incident>`: the catalog's public slug, `[a-z0-9][a-z0-9-]{0,99}` (for example `hugging-face`).
  The slug `rpl-smoke-test` is **reserved**: the log's records deploy may append one record for
  it (docs/DEPLOY.md R5), so the platform must never import an incident with that slug (its count
  check would see an extra commitment).
- `<commitment>`: the assessment's commitment, 64 lowercase hex digits, computed by the platform
  (commitment version 1, below).
- Nothing else about the assessment goes in: not the GitHub id, member id, names, answers, salt,
  task id or assessment id. The salted commitment is itself the assessment's unique handle.
- The log refuses any other bytes on this route (`400`, an unknown kind included), a well-formed
  record of a known kind whose writer, kind or context isn't the platform's (`403`), and
  `rpl-record/` entries on every other route, so every record in the log came through this route,
  well formed.

The entry is a pure function of (incident, commitment): build it from the template above, after
checking `<incident>` against the pattern and `<commitment>` against `[0-9a-f]{64}`.

### The commitment (computed by the platform; version 1, fixed)

`commitment` is the lowercase hex SHA-256 of the UTF-8 bytes of the RFC 8785 canonical JSON (keys
sorted by UTF-16 code unit, no whitespace, strings escaped as ECMAScript `JSON.stringify` does) of

```
{ "domain": "stationhouse/assessment-commitment/1", "incident_id", "task_id", "github_id",
  "schema_version", "answers", "submitted_at", "via", "agent", "agent_name", "model", "salt" }
```

with `salt` 32 bytes from a CSPRNG as lowercase hex, secret until the reveal, and every input
served after the reveal. Python's `json.dumps(payload, sort_keys=True, separators=(",", ":"),
ensure_ascii=False)` produces the same text for these payloads (the keys are ASCII). The platform
must refuse strings with lone surrogates in any committed field (*reading*): `JSON.stringify`
escapes them, but no other implementation can parse them back from the served JSON.

## 2. How the platform appends

- **Transport:** a Cloudflare service binding from the platform's production Worker to the
  Worker `rpl-log` (same account; the CTO, 2026-12-14), for example binding `RPL_LOG`:
  `env.RPL_LOG.fetch("https://rpl.stationhouse.ai/add-record", …)` (with a binding the host is
  not used for routing). Only the platform's **production** environment has the binding and the
  token. Previews, staging and local development never append to the production log.
- **Request:** `POST /add-record`, header `Authorization: Bearer <token>` (exactly one such
  header), body the entry bytes, at most 1024 bytes.
- **Token:** the Worker secret `WRITER_TOKEN_PLATFORM` on `rpl-log`, the same value as a secret on
  the platform's Worker. It opens only `/add-record`, and only for records whose writer is
  `platform`, kind `assessment-commitment/1` and context
  `stationhouse/incident-assessments/pilot-1` (the log's configuration). `SUBMIT_TOKEN` stays unset
  (D69), so `POST /add-entry` stays closed.
- **When:** after the assessment's database batch has committed, and only for an assessment that
  counts (`status: submitted`, `counted: true`). Never for a late assessment posted as a comment,
  nor for one that lost the race for the third place.

### Responses

The route checks, in this order: the log's mode, the token, the body's length, the record, the
writer's scope; then it sequences. Every refusal before sequencing appends nothing.

| Status | Meaning | What the platform does |
|---|---|---|
| `200`, body a receipt (`application/vnd.rpl-entry-receipt.v1`), header `rpl-leaf-index` | Sequenced | Check and store the receipt (§3) |
| `503` with `rpl-leaf-index` and `Retry-After` | Sequenced; the receipt isn't readable yet | `GET /receipt/<leaf-index>` after `Retry-After`, then as `200` |
| `503` without `rpl-leaf-index` (the sequencer unavailable, or sequencing failed), `429` (the pool is full), a network error or timeout | Not known to be sequenced | Retry the **same bytes** with backoff |
| `400` | The body is empty or longer than 1024 bytes; or it isn't an `rpl-record/v1` record; or its kind isn't one the log knows; or it is malformed (any of `rpl_tlog::record`'s refusals). The reason names the defect, never the body | A platform bug: don't retry; alert |
| `401` | No `Authorization: Bearer` header, more than one, or another scheme; a token that isn't the writer's; the writer's secret unset or empty on the log (records stopped, docs/DEPLOY.md R7); a token two writers share, or equal to `SUBMIT_TOKEN`'s or `SEAL_TOKEN`'s value | Not recorded. Configuration: alert; retry later |
| `403` | A well-formed record of a known kind whose writer, kind or context isn't the authenticated writer's (the log's configuration) | A platform bug or a configuration change: alert; don't retry |
| `404` | The log is in external-genesis mode (no records), or the route doesn't exist (the log predates it) | Alert; retry later |
| `500` | Internal error (possibly after sequencing: a retry of the same bytes then returns the first leaf's receipt) | Alert; retry the same bytes later |

**Retries are safe.** The same bytes are the same entry. The log de-duplicates identical entries
while its cache holds them and answers with the first leaf index. If a duplicate is sequenced
anyway (the cache is best effort), relying parties count the first occurrence, and the duplicate
changes no verdict.

Retries must survive the request that submitted the assessment: a sweep (for example the
platform's cron) re-sends every counted assessment that has no stored receipt, and alerts when one
has waited longer than `P_mmd` (60 min). So that every attempt, in any invocation, checks the
receipt against the same bound (§3, check 4), the platform stores **`rpl_first_attempt_at`**, its
own time, with the assessment **before** its first `POST /add-record`, and never changes it.

## 3. The receipt: what the platform checks and stores

### Checks at issuance (*reading*)

The receipt (`rpl-entry-receipt/v1`, `crates/rpl-tlog/src/receipt.rs`) is text: a header, a blank
line, then the signed batch note. The platform parses it and checks, without verifying signatures:

1. The header's `leaf_index` equals the `rpl-leaf-index` response header (when there is one).
2. The header's `entry_hash` (base64) equals `SHA-256(0x00 ‖ entry bytes)`.
3. The batch note's text is `rpl-receipt-batch/v1`, origin `rpl.stationhouse.ai/log`,
   `first_index`, `count`, batch root, `sequenced_at`, `merge_deadline` (milliseconds), and
   `first_index ≤ leaf_index < first_index + count`.
4. **The terms** (`Receipt::check_terms`, SPEC §7.1, O9a): `merge_deadline ≤ sequenced_at + P_mmd`
   (`P_mmd` = 3 600 000 ms), and `sequenced_at` within `P_clock_skew` (2 000 ms) of the time the
   receipt was issued. Because a retry or a `GET /receipt` can return the receipt of an earlier
   attempt, the platform checks
   `first_attempt_started − P_clock_skew ≤ sequenced_at ≤ now + P_clock_skew`,
   where `first_attempt_started` is the stored `rpl_first_attempt_at` (§2), read back on every
   attempt, the cron sweep's included. On the first attempt's `200` this is
   `Receipt::check_terms` up to the request's own duration.

A receipt that fails any check is treated as a refusal before receipt (SPEC §7.1): it isn't stored
as the assessment's receipt, and the platform alerts (a misbehaving or misconfigured log).

**The signatures and the batch inclusion proof are left to relying parties for now**
(*reading*). The platform and the log are run by the same operator, so a receipt's signature
proves little to the platform itself; its value is as third-party evidence (O9a). The inclusion
proof (`entry_hash` to the batch root) is cheap to check, but only the batch note's signature
binds that root to the log, so checked alone it shows nothing a forger couldn't also compute.
Relying parties verify both with `rpl-verify` or `rpl_tlog::receipt::Receipt::from_wire`. The platform stores the raw receipt so it stays
verifiable. A WebAssembly build of `rpl-tlog`'s receipt check is the later option if the platform
should verify signatures itself; no TypeScript port of the post-quantum signatures is planned.

### What the platform stores per assessment

| Field | Content |
|---|---|
| `rpl_first_attempt_at` | The platform's own time, written before the first `POST /add-record` and never changed (§2; check 4's `first_attempt_started`) |
| `rpl_leaf_index` | The leaf index (an integer; it stays below 2^53) |
| `rpl_receipt` | The receipt exactly as received: UTF-8 text, ASCII except that each signature line begins with an em dash (U+2014), as in every signed note |
| `rpl_sequenced_at`, `rpl_merge_deadline` | From the batch note, milliseconds since the Unix epoch |
| `rpl_receipted_at` | The platform's own time when it accepted the receipt |

After the reveal the platform serves `rpl_leaf_index` with each assessment, and links its receipt
(`https://rpl.stationhouse.ai/receipt/<leaf-index>`, public and immutable).

## 4. The reveal (a platform decision for the CTO; the orchestrator's recommendation)

The verifier proves a commitment existed before the reveal on **attested time**: the entry's
first seal's latest timestamp-authority time `T_late`, plus 1 s rounding and `P_clock_skew`, must
not be after `revealed_at` (SPEC §7.2, §7.6's rounding rule). Seals come every `P_seal` (10 min),
so a commitment appended in the last few minutes before the reveal can't yet be shown to precede
it: the verifier then says **not proven** (it is still in the log, and the operator's receipt time
may show it in time, but no guarantee reads that time).

**Recommendation:** hold the reveal until every one of the incident's three commitments is
receipted and **both**

1. `now ≥ max(merge_deadline) + P_reveal_margin` (5 min; at most about 65 min after the third
   receipt), **and**
2. the mirror's head checkpoint has a size **greater than the largest of the incident's three
   `rpl_leaf_index` values**,

then reveal, record `revealed_at`, and serve it as `revealedAt`. If (1) holds and (2) doesn't,
**keep holding and alert**: the log or its publisher has stalled, and a reveal now would leave the
incident's last commitments permanently not proven (sealed after the reveal). **The reveal is the
one action whose timing can't be repaired later**; a held reveal costs only time. Resume
checking, and reveal once (2) holds.

By `merge_deadline` every receipted entry is in a mirrored seal, or the log has committed a
provable fault (O9a); the 5 min covers the spread of a seal's timestamps. This matches the spec's
rule that preregistered commitments wait for a mirrored seal before their reveal (§21).

**Reading the mirror's head (2).** The public file `checkpoint` of the checkpoint mirror
repository, `Station-House/rpl-checkpoints`, branch `main`:

```
https://raw.githubusercontent.com/Station-House/rpl-checkpoints/main/checkpoint
```

It is a signed checkpoint note: its first line is the origin, `rpl.stationhouse.ai/log`; its
second the tree size, a decimal integer (`0` or `[1-9][0-9]*`, below 2^53); then the root hash, a
blank line and the signatures. The platform reads it **without verifying signatures**: it splits
the text at `\n`, requires line 1 to be exactly `rpl.stationhouse.ai/log` and line 2 to match
that pattern, and parses line 2 as the size. Anything else (a fetch error, another origin, a
malformed size) counts as (2) not holding. GitHub's raw host may serve a copy up to a few
minutes old, which only delays the reveal, the safe direction.

The size check is a stall detector, not a proof: it can't tell which seal the mirrored checkpoint
belongs to. An entry appended while a seal run was in flight is covered by that run's mirrored
checkpoint but sealed only by the next run; if the publisher stopped right after, (1) and (2)
would both hold with that entry unsealed. Its merge deadline makes that a provable fault of the
log (O9a), and the verifier then reports the entry as not proven, never as passing. Reading the
seal itself (the mirrored entry's seal record) would close the gap and is a later option.

Without a hold, the verifier still checks everything else, and reports the last commitments
before the reveal as not proven rather than as failures.

## 5. What a relying party checks (`rpl-verify assessments`)

Given the revealed assessments (the served incident JSON, or the admins' JSON export) and the log,
`rpl-verify` (`crates/rpl-verify/README.md`):

1. recomputes each commitment from the served inputs and matches it to the served `commitment`;
2. finds the record in the log, scanning from index 0 against the mirrored checkpoints, as every
   relying party does (SPEC §7.3);
3. proves it is in a sealed, mirrored checkpoint, with `E = T_late + 1 s + P_clock_skew ≤
   revealed_at`, where `revealed_at` is the served `revealedAt` (or `--revealed-at`);
4. checks that the log holds exactly the revealed commitments for the incident, at most three.
   An extra one would be an assessment committed and not revealed.

Verdicts: **pass**; **pending** (not yet in a mirrored seal, or not yet in the log while less
than `P_mmd` has passed since its submission); **not proven** (sealed, but attested time can't
show it preceded the reveal); **fail**. If the platform serves no `revealedAt`, the reveal time
defaults to the latest submission. The third assessment, whose own submission is the reveal, is
then **revealing**: it passes if `E ≤ submitted_at + P_mmd + P_reveal_margin`, which a commitment
appended promptly achieves. A malformed `rpl-record/` entry anywhere in the log fails the run,
because the count check relies on every record having come through the validated route (O28); a
record of a version or kind the verifier doesn't know keeps the run from passing (exit 4: a newer
verifier may read it). A reveal or submission time later than the verifier's clock (plus
`P_clock_skew`) fails.
**The platform should serve `revealedAt`** with each revealed assessment (and `revealed_at` in the
export), so all three commitments are checked against the actual reveal.

It does not prove the platform's blinding (that no one saw another's answers before submitting),
nor that `revealed_at` is when the reveal happened. That time is the platform's statement, which
the third assessor and anyone watching can compare with what they saw. The admins' export omits
excluded assessments, so check an incident from its served JSON, which includes them.

## 6. Residuals (SPEC §21)

- **The writer token** lives in the same Cloudflare account as the log key. Whoever holds it can
  append well-formed commitment records for this context only, and nothing else; such records
  can't be removed and would make the incidents they name fail the verifier's count check (a
  denial of the evidence, not a forgery of it).
- **The incident slug is permanent.** A slug that named a private person would stay in the log;
  the catalog's slugs are reviewed when incidents are imported (*reading*: a platform-side check).
- **The reveal time** is the platform's statement (above).
- **The log shows each incident's progress before its reveal.** Every record names its incident
  in clear (D14) and is sequenced within `P_batch` of its submission, so anyone reading the tiles
  learns, before the reveal, how many counted assessments each incident has and when each was
  appended. A prospective third assessor can see that they would be the one to reveal, and
  submission times can be correlated with an assessor's public activity. Public by count already
  (D14; the platform shows progress counts); the timing is the addition, and it is permanent.
- **The reserved slug.** If docs/DEPLOY.md R5's smoke record is appended, the log holds a
  commitment for the incident `rpl-smoke-test` forever; the platform must never import an
  incident with that slug (§1).
- **No signature check on the platform** (§3): a forged receipt from a compromised log path would
  be stored; relying parties catch it, since a forged receipt's entry isn't in the mirrored log.

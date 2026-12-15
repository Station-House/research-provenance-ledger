# Cross-model review: SPEC v0.3.12 (the first record kind: assessment commitments)

**Reviewer:** Neon
**Scope:** `git diff base...HEAD -- SPEC.md` (`94e1fd4...76dfe9d`) checked against `docs/RECORDS.md`, `crates/rpl-tlog/src/record.rs` (and `CHANGELOG.md`), `crates/rpl-log-worker/` (`README.md`, `src/config.rs`, `src/frontend.rs`, `src/lib.rs`, `CHANGELOG.md`, `Cargo.toml`), `crates/rpl-verify/` (`README.md`, `src/verify.rs`, `src/bin/rpl-verify.rs`, `CHANGELOG.md`, `Cargo.toml`), `crates/rpl-alert-worker/` (`README.md`, `src/classify.rs`, `wrangler.jsonc`, `CHANGELOG.md`, `Cargo.toml`), `crates/rpl-publisher/`, `crates/rpl-publisher-worker/`, `crates/rpl-ops/`, `docs/DEPLOY.md`, `docs/DEPLOYMENTS.md`, `spec/quint/README.md`, `spec/quint/records.qnt`, `lean/README.md`, `lean/ProvenanceLedger/Records.lean`, `lean/ProvenanceLedger/RecordFormat.lean`, `lean/ProvenanceLedger/Witness/Records.lean`, `lean/ProvenanceLedger/Witness/RecordFormat.lean`, `lean/RecordVectors.lean`, `lean/AxiomCheck.lean`, and CI workflows.

## Verdict

**Request changes.**

There are no blockers and no public-repository hygiene leaks: no private details appear, and neither the platform's client nor its catalog is named anywhere in `SPEC.md`. All §20.1 vacuity witnesses for O28 and O29 correspond to real checks in `spec/quint/records.qnt`, `lean/ProvenanceLedger/Witness/Records.lean`, `lean/ProvenanceLedger/Witness/RecordFormat.lean`, and `lean/RecordVectors.lean`.

Five **Major** findings require fixes before merge:
1. §9.1 misstates how shared or reused writer token values are enforced (request-time `401`, not startup refusal).
2. Attribution of CTO rulings vs. *the orchestrator's reading* is over-broad in §9.1 ("The writer", "Nothing that could ever have to be removed") and §7.9 (`SUBMIT_TOKEN`), omits `rpl-verify`'s readings completely, and disagrees across the Header, §9.1, §22 D74, and Appendix O.
3. §20 marks O28 and O29 as unproved (`Quint → Lean` / `Lean`) instead of `**Proved**`, and O28 misstates leaf-0 genesis append as "only `/init` appends it" and says the seal scan "counts" rather than "reads".
4. §9.1 ("The verifier") uses an undefined symbol `E`, omits `+ P_clock_skew` on future-time rejection, and omits `--revealed-at`, `revealing` preconditions, export-exclusion `not-proven`, and exit codes.
5. §7.1's Import bullet still names `crates/rpl-log-worker` `v0.5.0` instead of `v0.6.0`.

---

## Findings

### Blocker

None.

---

### Major

#### M1. §9.1 "The writer" misstates how shared/reused writer token values are enforced (startup refusal vs. request-time `401`)

- **Location:** `SPEC.md` §9.1, line 421
- **Evidence:** Line 421 states:
  > The sequencer refuses to start on a configuration whose writers share a token value, or reuse the value of `SUBMIT_TOKEN` or `SEAL_TOKEN`, or name a kind its build doesn't know (*the orchestrator's reading*).
  In `crates/rpl-log-worker`:
  - `config.<env>.json` holds only Worker secret **names** (`writers[].secret`), never token values. At **build and startup**, `config::validate_writers` (`src/config.rs:213-274`) refuses invalid writer/secret/context names, empty or duplicate kinds/contexts, unknown kinds, duplicate writer names or duplicate secret **names**, a secret **name** in `OTHER_SECRETS` (`LOG_SIGNING_KEY`, `SUBMIT_TOKEN`, `SEAL_TOKEN`), and any writer in external-genesis mode.
  - Token **values** are read from `Env` only at **request time** (`frontend::authenticated_writer`, `src/frontend.rs:169-224`, documented in `crates/rpl-log-worker/README.md:540-545`). If two writers' secrets hold the same value, or a writer's token equals `SUBMIT_TOKEN`'s or `SEAL_TOKEN`'s value, the Worker still starts and serves; `POST /add-record` refuses those requests with `401` and logs an error.
  - `LOG_SIGNING_KEY` is also omitted from the forbidden secret names checked at startup.
- **Concrete fix (`SPEC.md` line 421):** Separate the build/startup configuration checks (on secret names, including `LOG_SIGNING_KEY`, `SUBMIT_TOKEN`, and `SEAL_TOKEN`, plus unknown kinds and invalid/duplicate writers/contexts/kinds) from the request-time `401` refusal (on shared or reused token values). See combined replacement in M2 below.

---

#### M2. Attribution errors: unconfirmed readings presented under CTO headings, `rpl-verify` unmarked, and inconsistent reading lists across Header, §7.9, §9.1, §22 D74, and Appendix O

- **Location:** `SPEC.md` lines 5, 296, 401, 417–418, 421, 423, 425, 815, 1104–1112
- **Evidence:** The CTO's 2026-12-14 rulings are strictly: (a) the writer mechanism (a per-writer token on a validated route with a Cloudflare service binding, the platform's Worker being in the log's account; platform-signed submission deferred), (b) the incident slug in clear with no task or assessment identifier, and (c) shipping this kind before the §9 legal review. Everything else is *the orchestrator's reading*.
  1. **§9.1 line 421 (`**The writer** (the CTO, 2026-12-14).`):** Putting `(the CTO, 2026-12-14)` on the paragraph heading presents the whole paragraph as hers except one sentence marked `(*the orchestrator's reading*)`, attributing to the CTO implementation details she did not rule (`POST /add-record`'s path and `404` under external genesis, the `writers` config schema with kind/context allowlists, constant-time comparison across all writers, `add-entry` refusing `rpl-record/`, and production-only binding/token scoping).
  2. **§9.1 line 425 (`**The verifier**`):** Carries **no** `*the orchestrator's reading*` mark at all, and is absent from the reading lists in Header (L5), §22 D74 (L815), and Appendix O (L1108), even though `crates/rpl-verify/CHANGELOG.md` (lines 21–35) explicitly labels its verdict rules (`revealing` bound `submitted_at + P_mmd + P_reveal_margin`, default reveal time = latest submission, missing entry `pending` until `P_mmd`, malformed record failing the run, unknown version/kind keeping exit at 4, future time `> now + P_clock_skew`) as *"The orchestrator's rulings of 2026-12-14 (to be confirmed by the CTO)"*.
  3. **Header (L5) and §7.9 (L296) on `SUBMIT_TOKEN`:** Both place `` `SUBMIT_TOKEN` stays unset `` inside a sentence attributed to the CTO (`2026-12-14`), conflicting with Header L7 and the immediately preceding sentence of §7.9 L296, which keep `SUBMIT_TOKEN` staying unset as *the orchestrator's reading* under D69.
  4. **§9.1 lines 417–418:** Line 417 (incident slug in clear) sits inside the `**The entry** (*the orchestrator's reading*)` block without noting that the incident slug in clear is the CTO's ruling (2026-12-14), while line 418 attributes only the "no task or assessment identifier" half to her and cites `(D67)` on `**Nothing that could ever have to be removed**` without marking that formulation as *the orchestrator's reading* of D67's condition (as §9 L378 and §22 D67 L808 do).
  5. **§9.1 line 401 & line 423:** Line 401's `It is interaction model 2 (non-experiment contributions, D67)` is unmarked, and line 423 writes `(the orchestrator's recommendation: ...)` in roman rather than italics.
  6. **Cross-section inconsistencies (Header L5 vs. §22 D74 L815 vs. Appendix O L1104–L1112):**
     - Header L5 omits the writer name `platform`, what the platform stores, `P_reveal_margin`, the route/config/classification/alerting details, and the verifier's rules.
     - D74 L815 omits the route/config/classification/alerting details, the verifier's rules, and the platform-side slug import check.
     - Appendix O has no intro sentence giving the CTO ruling date (`2026-12-14`) and no date in its rows (unlike Appendices L–N), omits what the platform stores / route-config-alerting / verifier rules from L1108, and leaves the §21 residuals row (L1110, which includes the `IGNORED_KINDS` alerting change and the platform-side slug check) without reading attribution.
- **Concrete fixes:**
  - **Header (`SPEC.md` line 5):** Move `` `SUBMIT_TOKEN` stays unset `` out of the CTO-ruled colon list (keep it with D69's reading), and make the final reading list match D74 and Appendix O:
    ```markdown
    **v0.3.12** (D74, Appendix O) adds the records layer's **first record kind**, the assessment commitment (§9.1), ahead of the full §9 schema. A platform that runs blinded, independent assessments of AI-misalignment incidents (at most three per incident, revealed together when the third arrives) computes a salted SHA-256 commitment to each assessment at submission and appends it to the log, so that after the reveal anyone can check that each answer was fixed before it (§10, D14). The CTO ruled on 2026-12-14: the platform appends via a per-writer token on a validated route called through a Cloudflare service binding (the platform's Worker being in the log's Cloudflare account; platform-signed submission deferred); the entry names the catalog's public incident slug in clear, and neither a task nor an assessment id; and this one kind ships before the §9 legal review (D67), which still gates the rest of the records layer. `SUBMIT_TOKEN` stays unset (D69, *the orchestrator's reading*). The record envelope (`rpl-record/v1`: kind, tier, writer, context) is designed for the §9 schema to take in. Every `rpl-record/` entry comes through `POST /add-record`, so a record can't pose as a log-level entry and readers classify every entry into disjoint classes (O28, O29, §20). `rpl-verify` checks a revealed assessment against the log on attested time. The envelope and entry format, the tier, the writer and context names, the route's validation/classification/alerting rules, the platform contract (receipt checks, stored fields, recommended reveal hold and `P_reveal_margin`), and the verifier's verdict rules are *the orchestrator's reading* (`docs/RECORDS.md`).
    ```
  - **§7.9 (`SPEC.md` line 296):** Keep `SUBMIT_TOKEN` staying unset outside the CTO-attributed clause:
    ```markdown
    **The one exception is the first record kind** (D74, §9.1): assessment commitments, appended only through a validated route with a per-writer token (the CTO, 2026-12-14; `POST /add-record`, configured per writer, *the orchestrator's reading*), while `SUBMIT_TOKEN` stays unset and `POST /add-entry` stays closed (D69, *the orchestrator's reading*).
    ```
  - **§9.1 (`SPEC.md` lines 401, 417–418, 421, 423, 425):**
    - L401: mark `It is interaction model 2 (non-experiment contributions, D67; *the orchestrator's reading*).`
    - L417–418: attribute the incident slug in clear together with no task or assessment identifier to `(the CTO, 2026-12-14)`, and cite `(D67, *the orchestrator's reading*)` on `Nothing that could ever have to be removed`.
    - L421 (`**The writer**`): replace the heading attribution so only the CTO's ruling is in roman with her date, and the route/config/token-check/external-genesis details are *the orchestrator's reading* (also fixing M1 and m4):
      ```markdown
      **The writer.** The CTO ruled on 2026-12-14 on the writer mechanism: a per-writer token on a validated route, called by the platform's production Worker through a Cloudflare service binding (it is in the log's Cloudflare account, so the token never crosses the internet), deferring a platform-signed submission under a key registered in the log (§17: the platform and the log have one operator, so a signature would add little now, at several kilobytes per entry and a key-registration design not yet made). *The orchestrator's reading* of the route and configuration: the sequencer's configuration lists writers, each with a Worker secret name holding its token, its allowed kinds and its allowed contexts. `POST /add-record` (RPL mode only; under an external genesis, D72, it answers `404` and that log's entries stay opaque with no prefix reserved) authenticates the bearer token in constant time against every writer's (`401` if missing, wrong, unset, shared by two writers, or equal to `SUBMIT_TOKEN`'s or `SEAL_TOKEN`'s value), parses the body strictly as a known record kind of 1 to `min(MAX_RECORD_LEN, max_entry_size)` bytes (`400` otherwise, including unknown versions or kinds), checks that the record names that writer and an allowlisted kind and context (`403` otherwise), and then sequences and receipts it exactly as `POST /add-entry` would. Every other append path refuses entries beginning with `rpl-record/` (`400` on `/add-entry`), so no record can be appended unvalidated, and no route but `/seal` and `/seal/nudge` appends a log-level entry (O28). Only the platform's production environment holds the binding and the token. The build and startup refuse a configuration with duplicate writer names or secret names, a writer secret named `LOG_SIGNING_KEY`, `SUBMIT_TOKEN` or `SEAL_TOKEN`, an unknown kind, an invalid writer/context name, an empty or duplicate kind/context list, or any writer in external-genesis mode; shared or reused token *values* are refused with `401` at request time and logged.
      ```
    - L423: italicize `*the orchestrator's reading*` / `*recommendation*` consistently.
    - L425: mark `**The verifier** (\`crates/rpl-verify\`, \`rpl-verify assessments\`; *the orchestrator's reading*).`
  - **§22 D74 (`SPEC.md` line 815):** Align the `By` column's `*The orchestrator's reading:*` list with Header, §9.1, and Appendix O: add the route/config/classification/alerting details (`POST /add-record` codes, external-genesis `404`, `IGNORED_KINDS`), the verifier's verdict rules, and the platform-side slug import check.
  - **Appendix O (`SPEC.md` lines 1104–1112):** Add an intro line (matching Appendices L–N) stating that CTO rulings here are dated 2026-12-14 and everything else is *the orchestrator's reading*, put `2026-12-14` in the CTO rows, align the reading list in L1108 with D74 (including verifier rules, route/config/alerting, and stored fields), and attribute the §21 residuals row (L1110) accurately.

---

#### M3. §20 marks O28 and O29 as unproved, and O28 misstates leaf-0 genesis append (`/init`) and seal-scan scope (`counts` vs. `reads`)

- **Location:** `SPEC.md` §20, lines 689–690
- **Evidence:**
  1. **Proved status omitted:** Both O28 and O29 are already proved and verified in CI (`.github/workflows/quint.yml`, `.github/workflows/lean.yml`, `lean/AxiomCheck.lean`), yet their `Where` column says `Quint → Lean` and `Lean` — identical to unproved future obligations O1–O22, O24–O25 — instead of `**Proved** (...)` like O23, O26, and O27.
  2. **O28 "`only /init appends it`" is false against both the model and the code:** Neither `spec/quint/records.qnt` nor `lean/ProvenanceLedger/Records.lean` models `/init`; both model the sequencer's start action (`start` / `Route.start`, leaf 0 on an empty log). In `rpl-log-worker`, Azul's `initialize` queues the genesis as leaf 0 on its first request or alarm (`add-entry`, `add-record`, or `POST /init`), not exclusively `/init` (see `records.qnt:8-10` and `SPEC.md` §7.9).
  3. **O28 "`the seal scan counts only entries the seal request appended`" overstates what is modelled:** `spec/quint/README.md:178` explicitly states: *"The seal scan's validity checks and counting are `rpl-tlog`'s (§7.2); this model shows only which entries it reads."* Both `records.qnt:138-140,228-231` and `Records.lean:248-250,641-653` prove `scanned → route = .sealReq` (which entries the seal scan **reads** as seal records, so records are never counted and never raise its alarm).
  4. **O28 omits key modelling assumptions and proved conjuncts:** Unlike O26 and O27, O28 does not state its modelling assumptions (pairwise distinct token values by construction in `Cred`, `SEAL_TOKEN` never leaks, readers know the same kinds as the sequencer) and omits parts of `inv_sealRoutes` (operator-only), `inv_records` (configured writer, `rpl-record/v1` head, and `/add-record` appends nothing else), `inv_leak` (a leaked writer token adds only its own writer's records; a record naming an unleaked writer came from that writer), and `inv_reader` (`Record` **iff** `/add-record`, log-level **iff** leaf 0 or `/seal`/`/seal/nudge`, never an anomaly).
  5. **O29 omits the proved bridge to O28 and Rust conformance:** `lean/ProvenanceLedger/RecordFormat.lean` also proves `encode_injective`, `classify_record_iff`, and the byte-to-model bridge (`classify_abstract`, `isRecordPrefix_headOf`, `entryRoute_iff`, and `recordRoute_sound` — soundness only, under a build knowing only `assessment-commitment/1`), and CI checks conformance against `crates/rpl-tlog` (`record-v1.txt`, `record-classify-v1.txt` via `lake exe record-vectors`, plus `rust_classification_table` in `Witness/RecordFormat.lean`).
- **Concrete fix (`SPEC.md` lines 689–690):**
  ```markdown
  | O28 | Record append paths (D74, §9.1; over `records.qnt`'s abstracted entries, assuming pairwise distinct token values by construction, uncompromised `SEAL_TOKEN`, and readers knowing the sequencer's kinds): in RPL mode leaf 0 is the genesis and only the sequencer's start appends it (at leaf 0 only); every `rpl-seal-record/` entry was appended by `/seal` and every `rpl-seal-nudge/` by `/seal/nudge`, both for the operator only; every `rpl-record/` entry was appended by `POST /add-record` for a configured writer, is a well-formed `rpl-record/v1` record of a known kind naming the authenticated writer with an allowlisted kind and context, and `/add-record` appends nothing else; a leaked writer token adds only its own writer's records, and any record naming an unleaked writer came from that writer; with `SUBMIT_TOKEN` unset, `POST /add-entry` appends nothing; readers yield `Record` iff `/add-record` appended the entry, a log-level class iff leaf 0 or `/seal`/`/seal/nudge`, and never an anomaly; and the seal scan reads only `/seal`'s entries (records are never counted and never raise its alarm) | **Proved** (Quint + Lean, `spec/quint/records.qnt`, `lean/ProvenanceLedger/Records.lean`; vacuity witnesses in `lean/ProvenanceLedger/Witness/Records.lean`) |
  | O29 | Record encoding (D74, §9.1): over bytes, the `rpl-record/v1` `assessment-commitment/1` encoding is canonical (`parse b = some r → encode r = b`), round-trips (`valid r → parse (encode r) = some r`), and is injective on valid records; the prefixes `rpl-record/`, `rpl-seal-record/` and `rpl-seal-nudge/` are pairwise non-prefixes and none starts with a genesis format byte (`0x02`/`0x03`); an encoded record starts with `rpl-record/v1\n` and neither seal prefix nor a genesis byte, and `classify b = .record r ↔ parse b = some r`; bridging to O28 under a build knowing only `assessment-commitment/1`, byte-level `classify`, `is_record_entry`, and `/add-entry`'s prefix refusal match `Records.lean`, and what `/add-record` accepts on bytes passes `Records.recordOk` (soundness only). Conformance with `crates/rpl-tlog` is checked in CI (`record-v1.txt`, `record-classify-v1.txt` via `lean/RecordVectors.lean`, and `rust_classification_table`) | **Proved** (Lean, `lean/ProvenanceLedger/RecordFormat.lean`; vacuity witnesses in `lean/ProvenanceLedger/Witness/RecordFormat.lean`) |
  ```

---

#### M4. §9.1 "The verifier" uses undefined `E`, omits `+ P_clock_skew` on future-time failure, and omits `--revealed-at`, `revealing` preconditions, export exclusions, and exit codes

- **Location:** `SPEC.md` §9.1, line 425
- **Evidence:** Comparing line 425 against `crates/rpl-verify/src/verify.rs`, `src/bin/rpl-verify.rs`, and `crates/rpl-verify/README.md`:
  1. **Undefined `E`:** Sentence 1 writes `T_late + 1 s + P_clock_skew ≤ revealed_at` without naming it `E`, and sentence 3 then writes `if E ≤ submitted_at + P_mmd + P_reveal_margin`. `E` is never defined anywhere in `SPEC.md`.
  2. **Missing `+ P_clock_skew` on future-time rejection:** Line 425 says `a reveal or submission time later than the verifier's clock fails`. `verify.rs:449-451,641` and `rpl-verify/README.md:50,209` check `> now_ms + P_clock_skew` (otherwise normal clock drift on a freshly revealed incident would fail).
  3. **Omitted `--revealed-at` and `revealing` preconditions:** Line 425 says `revealed_at is the platform's served reveal time` and `Without a served reveal time, revealed_at defaults to the latest submission, and that assessment ... passes as revealing`. In `verify.rs:378-402,436-440,515-530`, `revealed_at` may also be supplied via `--revealed-at` (which likewise disables the `revealing` exemption), and `revealing` applies only to the **unique** latest submission of at least three assessments (and if `E` exceeds `submitted_at + P_mmd + P_reveal_margin`, it is *not proven*, not a failure).
  4. **Export-exclusion rule and count scope:** Under `verify.rs:552-561`, when checking from the admins' JSON export with `excluded > 0` (and no served incident for it in the input), an unopened log commitment is *not proven* (exit 4), not a failure (exit 3), because the export omits excluded assessments without naming their incident; and the count check spans all writers for `(context, incident)` while the entry check matches the expected writer.
  5. **Exit behaviour omitted:** Line 425 leaves "keeps the run from passing" vague without stating the exit-code distinction (`0` pass; `1` usage/config/input error; `2` transient; `3` check failed, malformed record, or log/mirror verification failed with **no verdict**; `4` pending, *not proven*, or an unreadable record of unknown version or kind).
- **Concrete fix (`SPEC.md` line 425):**
  ```markdown
  **The verifier** (`crates/rpl-verify`, `rpl-verify assessments`; *the orchestrator's reading*). Given the revealed assessments (as the platform serves them, or its JSON export) and the log, it recomputes each commitment, runs `rpl-publisher check-mirror`'s verification and scans the log from index 0 against the mirror (§7.3; any scan alarm, fork, rollback or mirror verification failure gives no verdict, exit 3), finds each record and its first counted, mirrored seal, and passes it when `E = T_late + 1 s + P_clock_skew ≤ revealed_at` (§7.2's rounding rule; `revealed_at` is given via `--revealed-at` or taken from the platform's served reveal time). A commitment not yet in a mirrored seal is *pending*, and so is one not yet in the log while less than `P_mmd` has passed since its submission (failing as `not-in-log` once `P_mmd` passes); one sealed too late to show it preceded the reveal is *not proven* (a distinct verdict, never a pass). Only when neither `--revealed-at` nor a served reveal time is present does `revealed_at` default to the latest submission, and the unique latest submission of a full set (at least three assessments, whose own submission is the reveal) passes as *revealing* if `E ≤ submitted_at + P_mmd + P_reveal_margin` (and is *not proven* if appended late). It also checks that the log holds, for `(context, incident)` under any writer, at most three distinct commitments and none unopened by a revealed assessment (from the admins' JSON export alone, an unopened commitment is *not proven* rather than a failure when `excluded > 0`, since the export omits excluded assessments). A malformed `rpl-record/` entry anywhere in the log fails the run (exit 3), since the count check rests on O28; a record of a version or kind the verifier can't read keeps the run from passing (exit 4 at best: it may hold a commitment the verifier can't see); and a reveal or submission time later than the verifier's clock plus `P_clock_skew` fails (exit 3; other exit codes: `0` pass, `1` usage/config/input error, `2` transient, `4` pending or *not proven*). It reports the receipt's `sequenced_at` beside them, as the operator's time, which no guarantee reads (§7.2). It doesn't prove the platform's blinding, nor that `revealed_at` is when the reveal happened: that time is the platform's statement.
  ```

---

#### M5. §7.1 Import bullet still names `crates/rpl-log-worker` `v0.5.0` instead of `v0.6.0` (and omits `records.qnt`/O28–O29, `rpl-ops` `v0.2.1`, and `rpl-alert-worker`'s `IGNORED_KINDS` update)

- **Location:** `SPEC.md` §7.1, line 193
- **Evidence:**
  1. Line 193 says `the sequencer is crates/rpl-log-worker v0.5.0, with ... and the validated record route POST /add-record with per-writer tokens (v0.6.0, D74)`. `crates/rpl-log-worker/Cargo.toml` is `version = "0.6.0"`.
  2. The opening clause says `the log model, its non-equivocation proofs, the Merkle bridge and the time-accuracy proof are in spec/quint/log.qnt and lean/ (O23, O26, O27)` without mentioning `spec/quint/records.qnt` and O28/O29 (`Records.lean`, `RecordFormat.lean`).
  3. `crates/rpl-ops/Cargo.toml` is `0.2.1` (rebuilt on `rpl-tlog` 0.7.0, no code change), and `crates/rpl-alert-worker` (still `0.1.0` in `Cargo.toml`, `## Unreleased` in `CHANGELOG.md`) adds `writer token is unset` to production's `IGNORED_KINDS` in `wrangler.jsonc` (taking effect at the records deploy, `docs/DEPLOY.md` R3).
- **Concrete fix (`SPEC.md` line 193):** Change `crates/rpl-log-worker v0.5.0` to `crates/rpl-log-worker v0.6.0`; add `spec/quint/records.qnt` and O28/O29 to the opening formal-models list; note `crates/rpl-alert-worker`'s `wrangler.jsonc` `IGNORED_KINDS` update for `writer token is unset` (D74) and `crates/rpl-ops` `v0.2.1` (rebuilt on `rpl-tlog` 0.7.0). (Also fix the missing comma and wording in N1 below.)

---

### Minor

#### m1. `MAX_RECORD_LEN` (1,024 bytes) is missing from Appendix A, and `P_reveal_margin` conflicts with §7.5's `P_*` rule and omits its verifier role

- **Location:** `SPEC.md` §7.5 line 229, §9.1 line 403, Appendix A line 829
- **Evidence:**
  1. By SPEC conventions ("Every number this design introduces is a named parameter in Appendix A"), `MAX_RECORD_LEN` = 1,024 bytes (§9.1 L403, `crates/rpl-tlog/src/record.rs:169`, `crates/rpl-log-worker/src/frontend.rs:416`) is a new encoding cap and HTTP body limit directly analogous to `max_entry_size`, `MAX_VERIFIER_LEN`, and `MAX_BINDING_FIELD_LEN`, all of which live in Appendix A.
  2. §7.5 L229 states: `**Every P_* parameter in Appendix A needs cosignatures from P_k_cust custodians as well as the operator**, except a narrow operational allowlist: P_seal, P_batch, P_cert, P_budget.` Every other non-`ParamChange` setting in Appendix A avoids the `P_` prefix, whereas `P_reveal_margin` uses `P_` while saying `(not a ParamChange parameter, §7.5)`.
  3. Appendix A L829 describes `P_reveal_margin` only as the platform's reveal-hold margin, omitting its second use in `rpl-verify` (`--reveal-margin-ms`, default 5 min, entering the default-reveal-time `revealing` bound `submitted_at + P_mmd + P_reveal_margin`, §9.1 L425).
- **Concrete fixes:**
  - Add a row for `MAX_RECORD_LEN` (`1,024` bytes, implementation limit / encoding cap of `rpl-record/v1` and `/add-record` body cap, *the orchestrator's reading*, D74) to Appendix A (and, optionally, note the grammar caps 32/128/100/63/9 in `record.rs`).
  - In §7.5 L229's parenthetical, write `(Deployment settings such as max_entry_size, the Workers' limits and the paging thresholds, and platform settings such as P_reveal_margin (Appendix A, D64, D71, D73, D74) are operational or platform configuration, not ParamChange parameters.)`
  - In Appendix A L829 (`P_reveal_margin`), add `; also enters rpl-verify's default-reveal-time bound submitted_at + P_mmd + P_reveal_margin`.

---

#### m2. §9.1 broadens D68's `platform-recorded` tier beyond §11 runs without noting the departure

- **Location:** `SPEC.md` §9 line 373, §9.1 line 416, §11 line 440, §22 D68 line 809
- **Evidence:** §5 L131, §9 L373, §11 L440, and §22 D68 L809 all define `platform-recorded` specifically as `run through the platform's recording (§11)` (the logging fetch proxy in record mode). §9.1 L416 uses `platform-recorded` for assessment commitments (interaction model 2, non-experiment contributions) to mean `the platform recorded the submission when it was made`, with no §11 run or lockfile.
- **Concrete fix (`SPEC.md` line 416):** State explicitly that assigning `platform-recorded` here (*the orchestrator's reading*) extends the tier beyond §11 experiment runs to platform-recorded non-experiment submissions, pending the §9 tier contracts (Q12).

---

#### m3. Residuals and contract gaps in §9.1 and §21 (reserved smoke-test slug, alerting blind spot, unverified batch inclusion proof, no writer signature)

- **Location:** `SPEC.md` §9.1 lines 421–423, §21 lines 726, 730–731
- **Evidence:**
  1. **Reserved slug `rpl-smoke-test`:** `docs/RECORDS.md` §1 (L29–31) and §6 (L249–251) document that if `docs/DEPLOY.md` R5's smoke record is appended, the log holds a commitment for `rpl-smoke-test` forever and the platform must never import an incident with that slug. `SPEC.md` §9.1 and §21 omit this residual.
  2. **Alerting blind spot (`writer token is unset`):** §21 L730 notes that `rpl-alert` ignores `writer token is unset` when deleting the token to stop records, but neither §21 L726 (`Paging blind spots`) nor L730 states the consequence: accidentally unsetting or deleting a writer's token will not page on the log side, leaving detection to the platform alerting on `401`s (`crates/rpl-log-worker/README.md:244`, `crates/rpl-alert-worker/README.md:23`), nor that this `IGNORED_KINDS` entry is *the orchestrator's reading* and takes effect on the next `rpl-alert` deploy (`docs/DEPLOY.md` R3).
  3. **Batch inclusion proof omitted alongside receipt signatures:** §9.1 L423 and §21 L731 say only that receipt *signatures* are left to relying parties; `docs/RECORDS.md` §3 (L129–134) explicitly leaves both signatures **and the batch inclusion proof** to relying parties.
  4. **No writer signature (`writer` and `tier` on operator's word):** `crates/rpl-tlog/src/record.rs:94-97` and `crates/rpl-log-worker/README.md:182-185` emphasize that records carry no writer signature, so readers take `writer` and `tier` on the operator's word. §21 L731 says "the log proves ... that the log holds exactly the revealed commitments for an incident" without noting this (nor cross-referencing the operator-hosted mirror residual in L734 for ephemeral `rpl-verify` runs).
- **Concrete fixes:**
  - In §9.1 L423 and §21 L731: change `signatures` to `signatures and batch inclusion proofs`.
  - In §21 L730: add that ignoring `writer token is unset` (*the orchestrator's reading*, deployed with the records change, `docs/DEPLOY.md` R3) also means an accidental deletion or omission of the token doesn't page on the log side — detection rests on the platform alerting on `401`s (and cross-reference in L726 `Paging blind spots`).
  - In §21 L731: add the `rpl-smoke-test` reserved-slug residual (`docs/DEPLOY.md` R5), note that `writer` and `tier` carry no writer signature and rest on the operator's word, and note that `rpl-verify` reads the operator-hosted mirror's working tree (covered by the operator-hosted mirror residual below).

---

#### m4. §9.1 omits `POST /add-record`'s HTTP refusal codes (`400`, `401`, `403`)

- **Location:** `SPEC.md` §9.1, line 421
- **Evidence:** §9.1 L421 specifies `404` for external-genesis mode (and §7.9 specifies `401` for `/add-entry`), but omits `POST /add-record`'s other refusal codes (`401` auth/unset/shared/reused token, `400` empty/oversize/malformed/unknown-version/unknown-kind, `403` out-of-scope writer/kind/context) documented in `docs/RECORDS.md` §2 and `crates/rpl-log-worker/README.md:199-203`.
- **Concrete fix:** Include `401`, `400`, and `403` inline in §9.1 L421 (incorporated in the replacement in M2 above).

---

#### m5. Cross-reference drift in Header, §9, and §22 D67/D69

- **Location:** `SPEC.md` lines 27, 363, 381, 387, 808, 810
- **Evidence:**
  1. Header L27 still says `Appendices B–N map each round's changes` (now `Appendices B–O`).
  2. §9 L363 still says `The records layer is deployed after the log substrate (D69, §7.9)` without noting the one record kind (§9.1, D74).
  3. §9 L381 still lists `how the record envelope carries the tier` as open without pointing to §9.1's `rpl-record/v1` envelope (*the orchestrator's reading*).
  4. §9 L387 (the legal-review open item) does not note the D74 exception for assessment commitments, unlike §21 Q12 L750.
  5. §22 D67 (L808) and D69 (L810) do not cross-reference D74's narrow exception (compare D56 → D66 and D59 → D62).
- **Concrete fixes:** Update L27 to `Appendices B–O`; add brief `(except assessment commitments, §9.1, D74)` notes at L363, L387, L808, and L810; and at L381 add `(candidate envelope in §9.1, *the orchestrator's reading*)`.

---

### Nit

#### N1. Punctuation and wording slips in §21 Q12 and §7.1 Import

- **Location:** `SPEC.md` lines 193, 750
- **Evidence:**
  - Line 750 (Q12): missing period between `)` and `One`: `... *the orchestrator's reading*) One record kind, ...`.
  - Line 193 (§7.1): missing comma between `(v0.4.3, the version deployed, D71)` and `an external-genesis mode`; and `means a deployed publisher is rebuilt with bootstrap-worker-state` — `bootstrap-worker-state` rebuilds the publisher's **saved state** (`scan-state` and `mirror-tip`), not the publisher binary/Worker itself.
- **Concrete fixes:** Add the period at L750 (`... *the orchestrator's reading*). One record kind, ...`), add the comma at L193, and change `a deployed publisher is rebuilt` to `a deployed publisher's saved state is rebuilt`.

---

#### N2. Classification wording in §9.1 line 419 ("by its leaf index and prefix")

- **Location:** `SPEC.md` §9.1, line 419
- **Evidence:** For `rpl-record/` entries, `rpl_tlog::record::classify` looks past the prefix to the first line's canonical version, the second line's `kind`, and full parsing for known kinds.
- **Concrete fix (`SPEC.md` line 419):** Change `by its leaf index and prefix` to `by its leaf index, prefix and (for rpl-record/) version, kind and syntax`.

---

#### N3. Off-log commitment payload summary in §9.1 line 401 omits `task_id`, `schema_version`, and `domain`

- **Location:** `SPEC.md` §9.1, line 401
- **Evidence:** Line 401 summarizes the commitment preimage as `its answers, the incident, the author's identifier, the submission time, its provenance and a 32-byte secret salt`. Per `docs/RECORDS.md` L50–51, the canonical JSON also binds `domain` (`stationhouse/assessment-commitment/1`), `task_id`, and `schema_version`. Naming `task_id` here (or saying "its identifiers") makes clear that `task_id` is excluded from the on-log entry (L418), not from the off-log commitment.
- **Concrete fix (`SPEC.md` line 401):** Change `the incident, the author's identifier` to `the domain, the incident, task and author identifiers, the schema version`.

---

## Verification checklist summary

- **Public-repo hygiene:** Checked all added/modified lines in `SPEC.md`. No private details, secrets, internal IDs, client name, or catalog name appear.
- **§20.1 vacuity witnesses (lines 706–707):** All checked and real:
  - O28 Must fail: `addEntryRecordTest` / `Witness/Records.lean:156` (`/add-entry` accepting `rpl-record/`), `leakOtherWriterTest` & `leakForgedWriterTest` (wrong writer), `otherKnownKindTest` / `unknownKindTest` / `leakOtherContextTest` (kind/context outside allowlists), `malformedTest` / `malformedKindTest` / `badVersionTest` (malformed), `recordRouteSealTest` & `scan_skips_records.drop_h` (record read as seal record).
  - O28 Must pass: `leakTest`, `wit_leakedRecord`, `wit_sealAfterRecord`, `Witness/Records.lean` `leakSt`/`leakReach`.
  - O29 Must fail: `Witness/RecordFormat.lean` `rejects_two_spaces`, `rejects_uppercase_hex`, `rejects_kind_leading_zero` / `rejects_version_leading_zero` / `rejects_magic_leading_zero`, `hypothetical_rpl_seal`.
  - O29 Must pass: `RecordFormat.lean` `example_parse`/`example_encode` and `RecordVectors.lean` (`record-v1.txt`, `record-classify-v1.txt`).
- **Format, prefix disjointness, and §10/D14 & §17 consistency:** Verified accurate against `crates/rpl-tlog/src/record.rs` and `SPEC.md` §10, §17.

# Confirmation round: SPEC v0.3.12 (`fix round 1`, `a89b664`)

**Reviewer:** Neon
**Scope:** `git diff 4c3814c..a89b664 -- SPEC.md` (and `crates/rpl-log-worker/src/{config,frontend}.rs`) checked against `review/REVIEW.md`, `review/FIX-REPORT.md`, `docs/RECORDS.md`, the Rust crates, `spec/quint/records.qnt`, and `lean/ProvenanceLedger/{Records,RecordFormat}.lean`.

## Verdict

**Approve.**

All 13 findings from `review/REVIEW.md` (M1–M5, m1–m5, N1–N3) are cleanly and accurately fixed, with no regressions, no attribution drift, no Appendix A violations, and no public-repository hygiene leaks. Keeping `POST /add-record` inside the CTO's 2026-12-14 ruling (M2.3) matches her stated wording, and the later `WriterConfig` field rename (`secret` → `binding` with `#[serde(rename = "secret")]`) requires no spec change because `SPEC.md` refers only to the Worker secret's name, not the Rust field.

---

## Finding-by-finding status

### Major

- **M1 (startup vs. request-time token-value checks) — Fixed.** `SPEC.md` §9.1 (L425) now cleanly separates build/startup validation of `writers` (invalid writer/secret/context names, empty or duplicate kinds/contexts, unknown kinds, duplicate writer or secret names, forbidden secret names `LOG_SIGNING_KEY`, `SUBMIT_TOKEN`, and `SEAL_TOKEN`, and any writer under external genesis; matching `config.rs:validate_writers`) from request-time `401` enforcement of token values (shared across writers or equal to `SUBMIT_TOKEN` or `SEAL_TOKEN`, each logged; matching `frontend.rs:authenticated_writer`).
- **M2 (attribution across Header, §7.9, §9.1, §22 D74, and Appendix O) — Fixed.**
  - Header (L5), §9.1 (`Who decided what`, L403; `The writer`, L423–L425; `The contract`, L427; `The verifier`, L429; `Legal review`, L431), §22 D74 (L819), and Appendix O (L1110–L1127) now align on the exact four CTO rulings of 2026-12-14 and the same reading set, with `SUBMIT_TOKEN` staying unset cleanly kept outside the CTO's clause as D69's reading (Header L5, §7.9 L296, §9.1 L403, D74 L819, Appendix O L1112).
  - Keeping `POST /add-record` in the CTO's ruling matches her 2026-12-14 wording, while the route's configuration, allowlists, refusal codes, prefix refusals, and external-genesis `404` are all explicitly marked *the orchestrator's reading*.
  - §9.1 L431 also helpfully splits the CTO's legal-review ruling from the factual rationale sentence so no unconfirmed rationale is attributed to her.
  - Header L3 date is now `2026-12-14`, matching the changelogs and CTO ruling date.
- **M3 (§20 O28 and O29 proved status, statement accuracy, and assumptions) — Fixed.** Both O28 (L693) and O29 (L694) are now marked `**Proved**` with their Quint/Lean and vacuity-witness paths. O28 accurately states sequencer start (not `/init`) for leaf 0, seal-scan `reads` (not `counts`), all seven conjuncts of `records.qnt`/`Records.lean`, and all modelling assumptions (unforgeable tokens, pairwise distinct token values by construction, uncompromised `SEAL_TOKEN`, readers knowing the sequencer's kinds, external-genesis out of model). O29 adds `encode_injective`, `classify_record_iff`, the one-way byte-to-model bridge to O28 (`classify_abstract`, `isRecordPrefix_headOf`, `entryRoute_iff`, `recordRoute_sound`), and the CI vector/table conformance checks (`record-v1.txt`, `record-classify-v1.txt`, `Witness/RecordFormat.lean`).
- **M4 (§9.1 "The verifier" accuracy and completeness) — Fixed.** §9.1 L429 defines `E = T_late + 1 s + P_clock_skew`, adds `+ P_clock_skew` on future reveal/submission times, states the reveal-time precedence (`--revealed-at`, served, default latest submission), states `revealing`'s preconditions (unique latest of at least `ASSESSMENTS_PER_INCIDENT`, default reveal time only, *not proven* if late) and `submitted-after-reveal` failure, states the cross-writer count check and export-exclusion *not proven* rule, notes no verdict on scan alarm/fork/rollback/unverified mirror, and gives exit codes `0`–`4`. Verified against `crates/rpl-verify/src/{verify.rs,bin/rpl-verify.rs}`.
- **M5 (§7.1 Import versions and scope) — Fixed.** §7.1 L193 now lists `crates/rpl-log-worker` `v0.6.0`, `spec/quint/records.qnt` with O28/O29, `crates/rpl-alert-worker`'s `IGNORED_KINDS` update (`writer token is unset`), and `crates/rpl-ops` `v0.2.1`. All crate versions match `crates/*/Cargo.toml`.

### Minor

- **m1 (Appendix A `MAX_RECORD_LEN` and §7.5 `P_reveal_margin`) — Fixed.** Appendix A adds `MAX_RECORD_LEN` (1,024 bytes) with all five `record.rs` field limits (`32`, `128`, `100`, `63`, `9`) and the verified 450-byte `encode_length` bound (`RecordFormat.lean:558`), plus `ASSESSMENTS_PER_INCIDENT` (`3`, `verify.rs:39`), both marked *the orchestrator's reading*. `P_reveal_margin` (L833) includes its `rpl-verify` default-reveal-time role, and §7.5 (L229) explicitly excludes `P_reveal_margin` from `ParamChange` alongside deployment settings.
- **m2 (departure from D68's `platform-recorded` tier) — Fixed.** §9.1 L418 (and Header L5, D74 L819, Appendix O L1117) explicitly notes that using `platform-recorded` for a non-experiment submission departs from D68's §11 definition and awaits the §9/Q12 tier contracts.
- **m3 (residuals and contract gaps) — Fixed.** §9.1 L427 and §21 L735 now cover both receipt signatures and batch inclusion proofs; §9.1 L427 and §21 L735 include the `rpl-smoke-test` reserved slug (`docs/DEPLOY.md` R5); §21 L730 and L734 cover the `IGNORED_KINDS` alerting blind spot (*the orchestrator's reading*, deployed at R3); and §21 L735 notes the absence of a writer signature (`writer`/`tier` on the operator's word) and `rpl-verify`'s reliance on the operator-hosted mirror.
- **m4 (`POST /add-record` refusal codes) — Fixed.** §9.1 L425 states `400`, `401`, `403`, and `404`, matching `crates/rpl-log-worker/README.md` and `docs/RECORDS.md`.
- **m5 (cross-reference drift) — Fixed.** Header L27 (`v0.3.2–v0.3.12`, `Appendices B–O`), §9 (L363, L381, L387), and §22 D67/D69 (L812, L814) are all updated consistently.

### Nit

- **N1 — Fixed.** Missing period in §21 Q12 (L754), missing comma in §7.1 (L193), and `a deployed publisher's saved state (scan-state and mirror-tip) is rebuilt` (L193) all fixed.
- **N2 — Fixed.** §9.1 L421 now reads `by its leaf index, its prefix and, for rpl-record/, its version line, its kind and whether it parses`.
- **N3 — Fixed.** §9.1 L401 now lists the domain string, incident, task and author identifiers, schema version, answers, submission time, provenance, and 32-byte secret salt.

---

## Remaining or new findings

### Blocker

None.

### Major

None.

### Minor

None.

### Nit

None.

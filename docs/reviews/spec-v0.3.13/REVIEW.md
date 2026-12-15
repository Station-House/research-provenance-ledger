# Cross-model review: SPEC v0.3.13 (`spec/v0.3.13`, `3fa4cd8`)

**Reviewer:** Neon
**Scope:** `git diff HEAD~1 -- SPEC.md` (base = `main` / `spec-v0.3.12`; head = `spec/v0.3.13`, compared against `review/SPEC-v0.3.11.md`)

## Verdict

**Request changes.**

There are **no Blockers**, **no Majors**, and **no public-repository hygiene leaks**. Every reading mark v0.3.12 added for D74 is removed or updated to confirmed in plain roman (with no stale italic `*the orchestrator's reading*` marker or "awaiting confirmation" sentence left on any confirmed item), no unconfirmed reading mark changed (D69's `SUBMIT_TOKEN` mechanism, D67's general reading and legal review, and every reading older than v0.3.12 are untouched), the Frozen line names `docs/reviews/spec-v0.3.13/` and Appendices B–P, and no other content or code changed.

Two **Minor** findings and one **Nit** need small text fixes so Appendix O, Appendix P, §7.9, and the Header agree completely:

1. Appendix O's platform-contract row still refers to `the recommended reveal hold`, disagreeing with Appendix P's statement that the hold is no longer marked as a recommendation in Appendix O (and with the Header, §9.1, D74, and Appendix A, where `recommended` was removed) (**m1**).
2. Appendix P's `Where` column puts `§7.9` on row 1 (envelope, entry format, interaction model 2, tier `platform-recorded`, writer name `platform`, context) instead of row 2 (the route's configuration and checks), disagreeing with §7.9 line 298 (`by the writer the configuration names`) and Appendix O lines 1119–1120 (**m2**).
3. Header line 7 (the v0.3.12 paragraph) omits `and \`ASSESSMENTS_PER_INCIDENT\`` from its confirmed-readings list, whereas v0.3.13 added it to the parallel lists in §9.1 (line 405) and D74 (line 821) (**n1**).

---

## Summary of checks

1. **Reading marks (against `review/SPEC-v0.3.11.md` and `spec-v0.3.12`):**
   - Verified every reading mark v0.3.12 added for D74 across the entire document: Header line 7, §7.9 (line 298), §9 (line 383), §9.1 (lines 403, 405, 407, 422, 427, 429, 431), §21 (lines 736–737), §22 D74 (line 821), Appendix A (lines 835, 851–852), and Appendix O (lines 1114, 1119–1124, 1127). Every one is removed or marked confirmed.
   - Verified no other reading mark changed: D69's `SUBMIT_TOKEN` mechanism (Header line 7, §7.9 line 298, §22 D69 line 816, Appendix L line 1078), D67's general reading and legal review (§9 lines 380 & 389, §21 Q12 line 756, §22 D67 line 814, Appendix L lines 1073 & 1076, plus Appendix P line 1142 noting they stay *the orchestrator's reading*), and every reading older than v0.3.12 (D62, D63, D64 beyond HMAC and limits, D69's `ParamChange` priority, tile read-fault reading, O3 `+ 1 s` bound, O23 lower-middle median) are completely untouched.
2. **Stale provisional markers:**
   - No confirmed item retains an italic `*the orchestrator's reading*` marker or an "awaiting confirmation" sentence (per Conventions, line 32). All confirmed references in Header line 7, §9.1 lines 405 & 427, D74 line 821, and Appendix O lines 1114, 1119–1124, 1127 use plain roman.
   - One stale `recommended` remains in Appendix O line 1121 (**m1**).
3. **Cross-section agreement and scope:**
   - Only `SPEC.md` changed (no code or other doc changes), and only the expected sections changed: Header (lines 3, 5, 7, 29), §7.9 (line 298), §9 (line 383), §9.1 (lines 403, 405, 407, 422, 427, 429, 431), §21 (lines 736–737), §22 D74 (line 821), Appendix A (lines 835, 851–852), Appendix O (lines 1114, 1119–1124, 1127), and Appendix P (lines 1131–1143).
   - Every confirmed reading and all three agreed platform decisions (`docs/RECORDS.md` §4–§5: hold the reveal, serve `revealedAt`, reserve `rpl-smoke-test`) match the CTO's 2026-12-14 confirmation, with two minor cross-reference/wording disagreements (**m1**, **m2**) and one small omission (**n1**).
4. **Frozen line:**
   - Line 29 names `v0.3.2–v0.3.13`, `docs/reviews/spec-v0.3.13/`, and `Appendices B–P`. Clean.
5. **Public-repository hygiene:**
   - Clean. Checked all newly added tokens and lines in `SPEC.md`: no private names, paths, emails, account IDs, or forbidden phrases appear.

---

## Findings

### Blocker

None.

---

### Major

None.

---

### Minor

#### m1. Appendix O line 1121 still calls the reveal hold "recommended", disagreeing with Appendix P line 1139

- **Location:** `SPEC.md` line 1121
- **Problem:** Line 1121 still reads `; the recommended reveal hold and \`P_reveal_margin\``. Yet v0.3.13 removed `recommended` from Header line 7, §9.1 lines 405 & 429, §22 D74 line 821, and Appendix A line 835, and Appendix P line 1139 explicitly states `and the hold and the margin no longer marked as recommendations` with `Appendix O` in its `Where` column (`Header, §9.1, §22 (D74), Appendix A, Appendix O`). Removing `recommended` from line 1121 brings Appendix O into agreement with Appendix P and the rest of the document.
- **Exact replacement text (`SPEC.md` line 1121):**

```markdown
| The contract with the platform: when to append, retries, the receipt checks at issuance, what the platform stores, the slug check at import and the reserved smoke-test slug; the reveal hold and `P_reveal_margin` | Header, §7.5, §9.1, §22 (D74), Appendix A | D74, the orchestrator's reading; confirmed by the CTO (2026-12-14, v0.3.13) |
```

---

#### m2. Appendix P's `Where` column places `§7.9` on row 1 instead of row 2

- **Location:** `SPEC.md` lines 1137–1138
- **Problem:** In Appendix P, row 1 (line 1137: the record envelope, entry format, interaction model 2, tier `platform-recorded`, writer name `platform`, context) lists `§7.9` in its `Where` column, while row 2 (line 1138: the route's configuration and checks) omits `§7.9`. The only edit in §7.9 (line 298) is `by the writer the configuration names (confirmed by the CTO, 2026-12-14)`, which names none of row 1's items and belongs to the route's writer configuration. Appendix O already maps `§7.9` this way: line 1119 (envelope, format, writer name `platform`, context) omits `§7.9`, and line 1120 (route's configuration and checks) includes `§7.9`. Moving `§7.9` from line 1137 to line 1138 makes Appendix P agree with both §7.9 and Appendix O.
- **Exact replacement text (`SPEC.md` lines 1137–1138):**

```markdown
| The record envelope and the entry's format (`MAX_RECORD_LEN` and the field limits); the kind as interaction model 2 and its tier `platform-recorded`, extending D68's tiers; the writer name `platform` and the context `stationhouse/incident-assessments/pilot-1` confirmed; their reading marks removed | Header, §9, §9.1, §22 (D74), Appendix A, Appendix O | D74, the CTO |
| The route's configuration and checks (the writers' allowlists, the token-value rules, the refusal codes, `rpl-record/` refused on every other append path, `404` under an external genesis) confirmed; their reading marks removed | Header, §7.9, §9.1, §22 (D74), Appendix O | D74, the CTO |
```

---

### Nit

#### n1. Header v0.3.12 paragraph omits `and \`ASSESSMENTS_PER_INCIDENT\`` from its confirmed-readings list

- **Location:** `SPEC.md` line 7
- **Problem:** In v0.3.13, both §9.1 (`Who decided what`, line 405) and §22 D74 (line 821) updated `` `rpl-verify`'s verdict rules; `` to `` `rpl-verify`'s verdict rules and `ASSESSMENTS_PER_INCIDENT`; `` so they match Header line 5, Appendix O line 1122, and Appendix P line 1140. Header line 7 kept the identical v0.3.12 list and was edited in v0.3.13 (dropping italics and `recommended`, adding `confirmed by the CTO on 2026-12-14 (v0.3.13)`), but did not add `and \`ASSESSMENTS_PER_INCIDENT\``.
- **Exact replacement text (`SPEC.md` line 7):**

```markdown
**v0.3.12** (D74, Appendix O) adds the records layer's **first record kind**, the assessment commitment (§9.1), ahead of the full §9 schema. A platform that runs blinded, independent assessments of AI-misalignment incidents (at most three per incident, revealed together when the third arrives) computes a salted SHA-256 commitment to each assessment at submission and appends it to the log, so that after the reveal anyone can check that each answer was fixed before it (§10, D14). The CTO ruled on 2026-12-14: the writer mechanism, a per-writer token on a new validated route, `POST /add-record`, called through a Cloudflare service binding, with a platform-signed submission deferred; that the platform's Worker is in the log's Cloudflare account; that the entry names the catalog's public incident slug, and neither a task nor an assessment identifier; and that this one kind ships before the §9 legal review (D67), which still gates the rest of the records layer. `SUBMIT_TOKEN` stays unset, so `POST /add-entry` stays closed (D69, *the orchestrator's reading*). The record envelope (`rpl-record/v1`: kind, tier, writer, context) is designed for the §9 schema to take in. Every `rpl-record/` entry comes through the validated route, so a record can't pose as a log-level entry and readers classify every entry into disjoint classes (O28, O29, proved, §20). `rpl-verify` checks a revealed assessment against the log on attested time. The orchestrator's reading (`docs/RECORDS.md`), confirmed by the CTO on 2026-12-14 (v0.3.13): the record envelope and the entry's format (with `MAX_RECORD_LEN`); the kind as interaction model 2 and its tier `platform-recorded`, which extends D68's tiers, defined for results, to a submission the platform recorded; the writer name `platform` and the context `stationhouse/incident-assessments/pilot-1`; the route's configuration and checks (the writers' allowlists, the token-value rules, the refusal codes, `rpl-record/` refused on every other append path, `404` under an external genesis); the receipt checks at issuance and what the platform stores; the reveal hold and `P_reveal_margin`; `rpl-verify`'s verdict rules and `ASSESSMENTS_PER_INCIDENT`; the alerting change (`IGNORED_KINDS`); and D67's existing reading, applied to this kind, that nothing goes into the log that could ever have to be removed (with the platform's slug check at import).
```

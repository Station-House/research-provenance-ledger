# Confirmation of SPEC v0.3.9 fixes (`spec/v0.3.9`, head `2598763`)

**Reviewer:** Neon
**Scope:** `git diff 28f0efa..2598763 -- SPEC.md` (following `review/REVIEW.md`)
**Verdict:** **Approve**

Every finding from `review/REVIEW.md` is resolved (with `m1` cleanly superseded by the CTO's closed-labs ruling), all four departures are verified accurate, attribution is exact, and the erasure rule is honest. Two optional Nits remain; neither blocks merge.

---

## Verification of checks

1. **Resolution of review findings:**
   - **M1:** Resolved in §2 (line 60), §5 (line 125), §9 (line 342), §21 (line 657), §22 D67 (line 740), and Appendix L (lines 980, 983). Curated public science's trust limits (what the curator recorded and when; neither how the originating lab ran the work nor that the lab authored/endorsed the record) are stated consistently everywhere without pre-empting its §9 tier assignment.
   - **m1 (superseded by CTO ruling):** The closed-labs non-goal and every "closed labs stay out" statement are cleanly replaced by the CTO's ruling (2026-12-10) in Header (line 5), §1 (line 40), §2 (line 61), §8 (line 298), §9 (line 342), §22 D67 (line 740), and Appendix L (lines 980–981). No leftover closed-labs exclusion remains anywhere in `SPEC.md`.
   - **m2:** Resolved in §7.3 (line 207): `(HMAC confirmed by the CTO, 2026-12-10)`.
   - **m3:** Resolved in §21 (line 657): `unmitigated XB, without O1's live run-family count or §10's plan visibility`.
   - **m4:** Resolved in Appendix L (lines 977, 979, 980, 983): `§7.3`, `Header`, and `§5` added to the respective `Where` cells, and the closed-labs reading caveat is moot under the CTO's ruling.
   - **N1:** Resolved in §11 (line 382): `Every platform run`.
   - **N2:** Resolved in §7.9 (line 293): `(for example §8.3)`.
   - **N3:** Resolved in §5 (line 125) and §9 (line 344): `(in ascending order)`.

2. **Attribution:**
   - Closed-labs ruling (curated recording of closed labs' published work when it creates no licensing or legal exposure, because log records can't be expunged): attributed to the CTO (2026-12-10) across Header (line 5), §1 (line 40), §2 (line 61), §8 (line 298), §9 (line 342), D67 (line 740), and Appendix L (line 981).
   - Erasure rule ("nothing goes into the log that could ever have to be removed") and the pre-ship legal review: marked *the orchestrator's reading* across Header (line 5), §2 (line 61), §9 (lines 351, 361), §21 Q12 (line 682), D67 By (line 740), and Appendix L (lines 982, 985).
   - `ParamChange` priority (near-term build after the records layer, within months, not a 2032 deadline): marked *the orchestrator's reading* across Header (line 5), §7.9 (line 293), §21 (line 658, kept in its own bullet separate from the CTO-accepted classical-TSA residual on line 660), D69 By (line 742), and Appendix L (line 988).
   - No unintended attribution changes elsewhere in the diff.

3. **Verification of the four departures:**
   - **Four pinned CAs carrying a year in their names:** Verified directly against `crates/rpl-tsa/tests/fixtures/README.md` (lines 143–148): `DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1` (`2025`), `GlobalSign Offline R45 Timestamping CA 2025` (`2025`), `Microsoft Public RSA Timestamping CA 2020` (`2020`), and `Certum Timestamping 2021 CA` (`2021`); Sectigo (`R41`) and IdenTrust (`CA 6`) carry none. Writing "four of the six pinned CAs carry a year in their names, two of them 2025" corrects a real factual slip in the fix brief.
   - **Liveness margin vs. safety:** Verified against §4 (line 88), §7.2 (lines 193–195), O23 (line 626), §21 (line 660), and Appendix A (`P_k_tsa`, line 774). The safety guarantees (`2·f_tsa < P_k_tsa` for `T_ckpt`, `f_tsa < P_k_tsa` for `T_late`) depend on `P_k_tsa`, not on how many of the six authorities count (a seal is valid with any `P_k_tsa = 3` authorities). What shrinks as authorities rotate away from pinned CAs is the liveness margin (how many more authorities can be unavailable before sealing stalls). The fixer's wording in §7.9 (line 293) and §21 (line 658) is strictly more accurate.
   - **Digest caveat:** Adding `(though anyone who already holds the content, or can guess it, can check it against the digest)` in §9 (line 351) is strictly more honest than claiming a hash reveals nothing, especially for unsalted or low-entropy content.
   - **Legal review scope:** Explicitly including `whether pseudonymous keys (§17) and digests of personal data themselves count as personal data` in §9 (line 361) catches a real data-protection nuance and prevents the reading from promising legal compliance it hasn't yet verified.

4. **Honesty of the erasure rule:** No false promise is made about expunging records from a public append-only log, nor about digests hiding known or guessable content, and the GDPR-style edge cases of pseudonymous keys and digests are routed to the pre-ship legal review before the records layer ships. (One optional Nit below on "removes the content where it lives" vs. third-party copies, and repository URLs that contain personal handles.)

5. **New issues & naming:** No stale "to confirm" marks; no new outside organisation or person names, emails, or local paths; table formatting intact.

---

## Remaining findings

### Blocker / Major / Minor

None.

---

### Nit

#### CN1. Appendix L line 990 omits `D64` from `Decision` and `§22` from `Where`

- **Where:** `SPEC.md` line 990 (Appendix L).
- **Problem:** The "Review fixes (Neon's review of v0.3.9)" row includes `the §7.3 confirmation scoped to the HMAC` (which is **D64**, not D67–D69), and M1's curated-work limit also updated D67 in `§22` (line 740).
- **Exact replacement text (`SPEC.md` line 990):**
```markdown
| Review fixes (Neon's review of v0.3.9): curated public science's limits in §2, §5 and §21; the §7.3 confirmation scoped to the HMAC; the §21 off-platform selective-reporting defection is XB, not XB′; "every platform run" in §11; registry changes cited as "for example §8.3"; the tiers' ascending order | §2, §5, §7.3, §7.9, §9, §11, §21, §22 | D64, D67–D69 (review fix) |
```

---

#### CN2. §9 lines 351 and 361: tighten "removes the content where it lives" to the platform's copy and mention repository links in the legal review

- **Where:** `SPEC.md` lines 351 and 361 (§9).
- **Problem:** For public off-log files, a takedown removes the platform's copy off the log (the operator cannot recall copies already fetched or mirrored elsewhere), and a repository link (`<host>/<user>/<repo>`) can itself embed an individual's handle or real name. Mentioning both makes the already-honest erasure rule airtight.
- **Exact replacement text (`SPEC.md` line 351):**
```markdown
**Nothing goes into the log that could ever have to be removed** (*the orchestrator's reading* of D67's condition, awaiting the CTO's confirmation; a constraint on the schema). Records in the log can't be expunged, so a record holds only digests, stable identifiers and links (for example a DOI, a preprint ID, or a repository and revision), the platform's own factual statements (such as "this result cites that work"), and pseudonymous keys (§17). It never holds copies of third-party content (text, figures, weights) and never personal data, including authors' names, emails or affiliations: those live in an off-log display layer, keyed by identifier, that can be corrected or erased. Contributors' own files likewise live off the log (§7.1), with only their digests and links in it, so a takedown removes the platform's copy off the log (copies already mirrored or cached elsewhere can't be recalled) and leaves in the log a digest that doesn't reveal it (though anyone who already holds the content, or can guess it, can check it against the digest).
```

- **Exact replacement text (`SPEC.md` line 361):**
```markdown
- **a legal review (data protection and licensing) of the schema before the records layer ships** (*the orchestrator's reading*), including whether pseudonymous keys (§17), digests of personal data, or links such as repository paths themselves count as personal data.
```

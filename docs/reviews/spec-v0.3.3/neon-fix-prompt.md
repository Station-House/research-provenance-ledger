# Fix round: SPEC v0.3.3, from your review (`review/REVIEW.md`)

The orchestrator's triage of your review:

- **B1 (single backdating attester suppresses O9a): held for a CTO ruling.** Don't apply B1 or the B1 parts of B2's wording. Leave D54's "earliest attestation" text as it is for now, **but** delete the phrase "(a missed accusation, a liveness cost)" from §7.1, since you're right that it's wrong. The orchestrator will put two options to the CTO:
  - O9a judged on the median `T_ckpt`, as D47 already says for "every other deadline";
  - keeping `t_early` with your discrepancy alert.

  The resulting edits follow after the ruling.
- **B2: accept these parts**:
  - the issuance-time term checks (`merge_deadline ≤ sequenced_at + P_mmd`, `|sequenced_at − now| ≤ P_clock_skew`, matching `Receipt::check_terms`);
  - the replacement case (a mirrored seal with `size > leaf_index` and a different leaf at `leaf_index`, attributable immediately, by O27);
  - the local stall alarm (no mirrored seal includes the record, and either no seal exists yet or the latest mirrored seal doesn't cross the deadline, while the relying party's clock is past `merge_deadline + P_clock_skew`).

  Word the O9a row so that the "judged on" time is a single named term, for example "the seal's overdue time (D54)". Then whichever option the CTO picks changes one definition. For now, define that term as `t_early` in §7.2's new bullet, without the suppression claims.
- **M1, M2, M3, M4, m1–m5: accept** with your wording. Three of them aren't CTO rulings, so mark each *the orchestrator's reading* wherever it appears:
  - M2's same-seal tie-break by `leaf_index`;
  - M3's new hard bound `P_seal_max < P_mmd`;
  - M3's `P_beacon_lag` liveness bound.

  For `P_beacon_lag`, state the bound against `P_seal_max` (the ideal `P_mmd` variant can be a note). Don't attribute anything new to the CTO.
- Keep Appendix F in step with everything above.

Apply the fixes to `SPEC.md` in this clone. Commit on a new branch, `fix/v0.3.3-r1`, and write `review/FIX-REPORT.md`, which maps each finding to what changed. Before you finish, run a self-check:
- grep for leftover "checkpoint" that should now read "seal";
- grep for broken table rows;
- confirm every D-number cited exists in §22.

Commit `SPEC.md` and `review/FIX-REPORT.md`.

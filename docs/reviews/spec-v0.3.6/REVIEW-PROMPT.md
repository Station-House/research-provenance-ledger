# Review: SPEC v0.3.6 (branch `spec/v0.3.6`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD -- SPEC.md`. It is a patch release that records the seal nudge and the publisher's mirror rules (D60, Appendix I).

**Context:**
- The code is on main (PR #17, merged). Read:
  - `crates/rpl-log-worker/src/seal.rs` and `frontend.rs` (`/seal/nudge`, the `rpl-seal-floor` header, the prefix refusals);
  - `crates/rpl-publisher/src/seal.rs` (`seal_once`, `recover`) and `dir_mirror.rs`;
  - `crates/rpl-tlog/src/seal.rs` (the nudge constants).
- Your own reviews of that code are in `docs/reviews/rpl-publisher/`. Item 4 and the `/seal/nudge` recommendation are there.
- D60 is *the orchestrator's reading*, which the CTO hasn't confirmed. It must never be attributed to the CTO.

**Check:**
1. **Code fidelity.** Does every new sentence match the code? Cover:
   - the nudge's conditions (including the refusal for an unset floor or a size-0 log);
   - its format;
   - the `/add-entry` refusal;
   - the header;
   - the same-run recovery bounds;
   - the mirror's head-copy rules.
2. **Soundness.** Can a nudge ever cause an alarm, or a non-increasing seal? Is "ordinary entry, sealed like any other" consistent with D59's alarm list and the scanner?
3. **Consistency** with the rest of SPEC.md:
   - §6, especially A-mirror;
   - §7.1–§7.8;
   - §9 (the new "log-level entries" line);
   - §20, and §21: should D60 add or change a residual?
   - §22;
   - Appendix A;
   - the header, the version line, and the appendix range "B–I".
4. **Staleness.** Is there any text that D60 now contradicts?
5. **Clarity.**

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked, each with the line and **exact replacement wording**.

Don't edit other files. Don't push.

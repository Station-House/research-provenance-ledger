# Confirmation: SPEC v0.3.4 after your review

Your review is `review/REVIEW.md`. The latest commit on this branch applies the fixes; see `git show HEAD -- SPEC.md`.

**Path for B1–B3: the CTO chose a variant of your Path A ("A′").** Instead of boundary records with separate token records and a window, each seal gets **one seal record**: a single log entry signed by the log key under a new signature kind 3. The sequencer appends it on an operator-only request after verifying the tokens. The record carries the seal's checkpoint and all its tokens.
- The first valid record per size counts, and record sizes must strictly increase.
- A seal is final once a mirrored checkpoint covers its record.
- There is no window, so `P_mmd > P_seal_max` (with margin) is kept and no 2·`P_seal` coupling is needed.
- D57's §22 row and §7.2 say this, and the record's byte layout is left to `crates/rpl-tlog`.

**M1–M3 and m1–m3:** applied with your wording, adapted to seal records. The §7.1 coverage note assumes `rpl-tlog` 0.4.0 (PR #12: genesis v2, the median `T_ckpt`) is merged; it is about to be.

Read `SPEC.md` in full and confirm:
1. **A′ is sound.** Look for remaining attacks:
   - a seal record for an inconsistent root;
   - two records for one size;
   - a record whose tokens are partly invalid;
   - the operator withholding or delaying records;
   - a mirror that advances without records;
   - non-operators (who can't sign kind 3).

   Also confirm it closes B1, B2 and B3, and that the latency claim ("final shortly after the seal is taken") and `P_mmd > P_seal_max` hold. If a margin needs stating (token fetch time plus `P_batch` plus mirroring), give the exact wording.
2. **Each finding is resolved**, and the text is consistent: §7.1–§7.3, §7.5, §7.6, §7.8 (signature kinds 1–3), A-clock, A-tsa, O23, §21, §22 and Appendix G.
3. **Nothing is stale:** no leftover window language, token records, or "next mirrored seal" used as a token boundary.

Write `review/CONFIRM.md`:
- blockers;
- minors, each with exact wording;
- a verdict.

Commit only that file.

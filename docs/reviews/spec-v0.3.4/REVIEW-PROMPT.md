# Review: SPEC v0.3.4 (timestamp-authority rulings)

This branch patches `SPEC.md` from v0.3.3 (tag `spec-v0.3.3`, which you reviewed and confirmed). See the diff with `git diff origin/main -- SPEC.md`. The CTO ruled on 2026-12-10, following your `rpl-tsa` review (`docs/reviews/rpl-tsa/`):

- **D55:** `P_tsa_list` holds at most one authority per organisation.
- **D56:** an authority is pinned by one to four certificate hashes and counted once by name. Genesis moves to format 2, and format 1 is retired before any deployment.
- **D57:** only **logged** tokens count. A seal `S`'s attestations are the valid token records for `S` at log indices `[size(S), size(next mirrored seal))`, first valid per authority in log order. `S` is a seal only if there are at least `P_k_tsa` of them, and its time is final once the next seal is mirrored. The window rule is the orchestrator's reading.
- **D58:** `P_clock_skew` is at least the largest accuracy any listed authority states. The CTO also confirmed the earlier readings: `P_seal_max < P_mmd`, the `P_beacon_lag` bound, the `leaf_index` tie-break, and the `rpl-tsa` DER tolerances.

Read `SPEC.md` in full and check:

1. **D57's window rule, adversarially.** Can an operator or anyone else bias `T_ckpt`/`T_late` beyond what the text admits? Consider:
   - choosing which tokens to log;
   - logging tokens for `S` after the next seal;
   - logging tokens for two different checkpoints at the same size;
   - withholding tokens so that `S` never becomes a seal;
   - a mirror that lists a seal whose window has fewer than `P_k_tsa` tokens;
   - what "next mirrored seal" means when the mirror is operator-hosted (D49).

   Does the "final once the next seal is mirrored" latency break O9a's `P_mmd` budget (`P_seal_max < P_mmd`), the relying-party gate, or the O3 bounds? If a parameter coupling must change (for example `P_mmd > 2·P_seal_max + margin`), give the exact wording.
2. **D56 and the §7.8 text:**
   - Is "no hash appears twice anywhere in the list" right?
   - Does multi-pin interact badly with `ParamChange`, or with removing a compromised certificate? (Removing a pin needs a `ParamChange`; until then a compromised certificate still counts. Is that stated, and is it acceptable as a residual?)
3. **D55 and D58:** consistent in `A-tsa`, §7.2, §7.8, Appendix A, §21?
4. **Staleness and consistency:** the header, §22 ordering, Appendix G, the confirmed-reading markers, and anything still claiming format 1.

Write `review/REVIEW.md`:
- blockers (B), majors (M) and minors (m), each with exact replacement wording;
- a verdict.

Commit only that file. Don't edit `SPEC.md`.

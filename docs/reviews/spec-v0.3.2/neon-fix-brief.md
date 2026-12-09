# Fix round: SPEC v0.3.2 (your review, triaged)

Apply these to `SPEC.md` on branch `fix/spec-v0.3.2`; commit `SPEC.md` and `review/FIX-REPORT.md`. Your suggested wordings are good: use them unless this brief says otherwise. Keep the spec's voice: short sentences, no undefined internal labels.

## Decisions
- **B1:** accept.
  - A-tsa: `2·f_tsa < P_k_tsa` for `T_ckpt`, and `f_tsa < P_k_tsa` for `T_late`; at least `P_k_tsa` are live.
  - `P_k_tsa ≥ 3` is a **hard bound** (§7.5's list and Appendix A).
- **B2 (1), operator fork pre-timestamping:** write it as a stated residual of the timestamp-authority phase. O3 binds contributors, not an adversarial operator, in that phase. Use your wording in §7.2, §7.6 and §21, and in §5.1's scope header (M5). Mark it *pending the CTO's choice of mitigation*; the CTO may choose to close it instead.
- **B2 (2):** accept. Held-out custody and attested evaluation need witness phase 2 or 3 and an independent mirror. State it as a log prerequisite in §16.1.
- **B3:** accept your O27 wording and A-log's "proved at the model level; O27 (pending) completes it".
- **M1:** accept your wording. D49 stays marked *the orchestrator's reading*.
- **M2:** accept.
  - The genesis verifier configuration pins `P_tsa_list` and `P_k_tsa`.
  - Before custodians exist, changes are operator-signed with `P_param_delay` notice, a bootstrap residual.
  - Once custodians exist, §7.5 applies.
  - A cutover `ParamChange` moves to witness phase 2 or 3; after it, TSA-only checkpoints are rejected.
- **M3:**
  - Fix the inverted prose.
  - The TSA preimage is SHA-256 of the canonical checkpoint text (`<origin>\n<size>\n<base64(root)>\n`).
  - Authorities are distinct and each counted once.
  - `genTime` is floored to whole seconds.
  - **Boundary:** write O3's lower bound as `round_time(r) ≥ T_late + 1 s + P_clock_skew`, matching `crates/rpl-tlog` (`t + 999 ms + margin < deadline` on millisecond integers is the same bound). It is sound because an honest clock reading lies below `t + 1 s`, so the existence time is strictly below `T_late + 1 s + P_clock_skew ≤ round_time(r)`. Use the same form in §7.6, O3, §20.1, Appendix E and the conventions.
  - **Even-count median:** the **lower middle** element, `t_{⌊(m−1)/2⌋}` of the sorted attestation times. Mark it *the orchestrator's reading*, to be pinned by O23's proof.
- **M4, M5, M6:** accept your wordings.
- **m1–m6:** accept.
  - m6: PR #2 is **merged** now, so `spec/quint/` and `lean/` are on `main`. Keep only the §7.1 note on what `crates/rpl-tlog` doesn't implement yet.
  - m5: renumber the order in the table only; IDs stay.
- **Appendix E:** add one row per item above.
- **§22:** add nothing new except where a D-entry's text must change. The median rule and the boundary form are the orchestrator's readings, noted inline.

Then reread the whole diff once for consistency: every `T_ckpt`, `T_late`, A-tsa and A-mirror mention. List any place you were unsure of in the report.

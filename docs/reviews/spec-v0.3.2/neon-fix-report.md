# Fix Report: `SPEC.md` v0.3.2 review round

**Branch:** `fix/spec-v0.3.2`
**Input:** `review/FIX-BRIEF.md` (triage of `review/REVIEW.md`)
**Files changed:** `SPEC.md`, `review/FIX-REPORT.md`

---

## Summary of applied changes

| Brief item | Applied in `SPEC.md` | Notes |
|---|---|---|
| **B1** | §4 (`Timestamp authorities`), §6 (`A-tsa`), §7.2 (`T_ckpt`), §7.5 (hard bounds), Appendix A (`P_k_tsa`) | `A-tsa` now requires `2·f_tsa < P_k_tsa` for median `T_ckpt`, `f_tsa < P_k_tsa` for `T_late`, and at least `P_k_tsa` live. `P_k_tsa ≥ 3` added as a **hard bound** in §7.5 and Appendix A (omitting the earlier "if 2 is ever used" parenthetical so it does not contradict the hard bound). |
| **B2 (1)** | §5 (G3), §5.1 (scope header), §6 (`A-tsa`), §7.2 (`Attestations`), §7.6, §20 (O3), §21 (`Timestamp-authority phase`) | Stated operator multi-fork pre-timestamping as a residual of the TSA phase (O3 binds contributors only) and marked it *pending the CTO's choice of mitigation* everywhere it is stated as a residual. |
| **B2 (2)** | §7.2 (`Attestations`), §16.1 (`Log prerequisite`), §21 (`Timestamp-authority phase`) | Added explicit log prerequisite in §16.1: held-out custody and attested evaluation require witness bootstrap phase 2 or 3 and an independent mirror, and do not run in the TSA or operator-hosted-mirror phases. |
| **B3** | Header, §6 (`A-log`), §20 (O27) | Scoped Header and `A-log` to *"proved at the model level; O27 (pending) completes the discharge of A-log"*. Restated O27 over an abstract domain-separated injective hash (or collision extraction), covering both concrete entry lists and arbitrary well-formed tree heads (`Log.lean`'s `prefixOf` axioms + unique entry binding), with `crates/rpl-tlog` / `tlog_core` conformance checked by tests. Used `i < len(L)` in O27 so raw `|` does not split the Markdown table cell. |
| **M1** | §6 (`A-mirror`), §7.3, §21, §22 (D49) | Scoped operator-hosted mirror strictly to the **checkpoint mirror** (never `A-storage`) and stated the full loss of `A-mirror` and O26's split-view / relying-party gate guarantees against an adversarial operator for first-time readers, ephemeral verifiers, and non-gossiping clients/relying parties. D49 stays marked *the orchestrator's reading*. |
| **M2** | §7.2 (`Attestations`), §7.4 (`Bootstrap`), §7.5, §20 (O16), §21, Appendix A (`P_tsa_list`, `P_k_tsa`) | Pinned initial `P_tsa_list` and `P_k_tsa` in genesis verifier config; stated pre-custodian operator-signed `ParamChange` with `P_param_delay` notice as a bootstrap residual; once custodians exist, §7.5 applies; added downgrade-proof cutover `ParamChange` to witness phase 2 or 3 after which TSA-only checkpoints are rejected. |
| **M3** | Conventions, §7.2 (`Attestations`, `Granularity`, `T_ckpt`), §7.6, §20 (O3, O23), §20.1 (O3), Appendix E | Fixed inverted granularity prose; pinned TSA preimage to SHA-256 of canonical checkpoint text (`<origin>\n<size>\n<base64(root)>\n`), distinct-authority counting, and floored `genTime`; aligned O3 lower bound to `round_time(r) ≥ T_late + 1 s + P_clock_skew` (*the orchestrator's reading*, matching `crates/rpl-tlog`'s `t + 999 ms + margin < deadline`) across Conventions, §7.2, §7.6, O3, §20.1, and Appendix E; defined `T_ckpt` as the lower middle element `t_{⌊(m−1)/2⌋}` (*the orchestrator's reading*, to be pinned by O23's proof). |
| **M4** | §7.4 (`Bootstrap`), §21 (`Self-run witness fallback`), Appendix A (`P_k_wit / P_n_wit`) | Added D48's self-run witness fallback and stated its residual risk (no independence from the operator). |
| **M5** | §4, §5 (G1, G3, G6), §5.1, §6 (`A-mirror`, `A-witness`, `A-clock`) | Added TSA row and `T_late` bound to §4; updated G1/G3/G6 "Rests on" to cite `A-log (theorem O26 + O27: A-mirror, A-witness)` and D48/D49 residuals; added §5.1 scope header and updated line 113 to *"witness or TSA timestamps"*; updated `A-mirror`, `A-witness`, and `A-clock` (including `+ 1 s` truncation slack, `T_late`, `O9b`, `O21`, `O23`, and `A-tsa` fallback). |
| **M6** | §20 (O26) | Tightened O26 clauses to match `lean/ProvenanceLedger/Log.lean` (`log_mirror` comparison timing, `relyMirrored` non-genesis & unforked-when-acted, `log_stall` non-genesis, `honest_consistent`) and explicitly listed the four G1 exclusions. |
| **m1** | §20 (O23), §20.1 (O3) | Extended O23 to cover both witness cosignatures and TSA tokens with `m ≥ k` distinct attestations and the lower-middle median rule; updated §20.1 O3 vacuity witnesses for `T_late`, the D47 gap, the upper bound, and the `≥` lower boundary. |
| **m2** | Header, §6 (`A-log`), §20 (O27), Appendix E | Unified Merkle RFC citation as `RFC 6962 (RFC 9162 §2.1)`. |
| **m3** | §7.2 (`T_late`, final bullet) | Added true-time bound (`T_late + 1 s + P_clock_skew`) alongside signer-clock bound and updated the record-time bullet to define both `T_ckpt` and `T_late` of a record. |
| **m4** | §22 (D47) | Removed undefined label `, World A`. |
| **m5** | §20 table | Reordered rows numerically (`O23, O24, O25, O26, O27`); IDs unchanged. |
| **m6** | §7.1 (`Import`) | Added note that tile-reading, median `T_ckpt`, and RFC 3161 TSA verification follow in later `crates/rpl-tlog` releases (PR #2 is merged, so no merge-blocker note was needed). |
| **Appendix E** | Appendix E | Updated the five base v0.3.2 rows for consistency and added one row per fix-round item above (16 rows), with no undefined internal labels. |
| **§22** | §22 (D47, D49) | Added no new D-entries; removed `, World A` from D47 and clarified `checkpoint mirror (never A-storage)` in D49. |

---

## Consistency audit

Reread the full `git diff SPEC.md` and checked every mention of `T_ckpt`, `T_late`, `A-tsa`, `A-mirror`, `A-log`, `A-witness`, `A-clock`, `round_time`, and `RFC` across `SPEC.md`, and validated Markdown table column counts across the whole file:

- **`T_ckpt`:** Consistently defined as the lower-middle median `t_{⌊(m−1)/2⌋}` (*the orchestrator's reading*) in §7.2 and O23; protected by `2·f_wit < P_k_wit` or `2·f_tsa < P_k_tsa` in §4, §6 (`A-witness`, `A-clock`, `A-tsa`), §7.2, §7.4, O23, and Appendix A; used for O3's upper bound (`≤ T_ckpt + P_beacon_lag`), O9b, O21, and deadlines.
- **`T_late`:** Consistently defined in Conventions, §7.2, §7.6, O3, O23, and §20.1; protected by `f_wit < P_k_wit` or `f_tsa < P_k_tsa`; strictly upper-bounds existence time as `t_exist < T_late + 1 s + P_clock_skew ≤ round_time(r)`; every O3 lower-bound occurrence uses `round_time(r) ≥ T_late + 1 s + P_clock_skew` (*the orchestrator's reading*).
- **`A-tsa`:** Consistently carries `2·f_tsa < P_k_tsa` for `T_ckpt`, `f_tsa < P_k_tsa` for `T_late`, liveness `≥ P_k_tsa`, and the O3 contributor-only scope in §4, §6, §7.2, §7.6, O3, and §21; `P_k_tsa ≥ 3` is a hard bound in §7.5 and Appendix A.
- **`A-mirror`:** Consistently scoped to the checkpoint mirror (never `A-storage`) across §6, §7.3, §16.1, §21, and D49; loss of O26 split-view and relying-party gate guarantees under an operator-hosted checkpoint mirror is stated consistently in §7.3 and §21.
- **Formatting / stale labels:** Zero remaining bare `O9` (outside historical Appendix B), zero bare `RFC 9162`, zero `World A`, zero `at least 2`, and zero Markdown table column-count mismatches.

---

## Places where judgement calls were made / items to double-check

1. **D49 wording edit in §22:** The brief instructed *"§22: add nothing new except where a D-entry's text must change."* Alongside removing `, World A` from D47 (m4), I tightened D49 from *"Before independent mirrors, the mirror..."* to *"Before independent checkpoint mirrors, the checkpoint mirror (never A-storage)..."* so D49 itself cannot be misread as relaxing `A-storage`. Worth checking that you want that wording change in D49.
2. **O16 parenthetical for pre-custodian TSA bootstrap:** To keep §20's O16 consistent with M2 (§7.2 and §7.5's pre-custodian operator-signed `ParamChange` residual for `P_tsa_list` / `P_k_tsa`), I added `(once custodians exist; pre-custodian TSA-parameter changes follow §7.2's bootstrap residual)` to O16. If O16 is meant to specify only the steady-state custodian-governed model, that parenthetical can be dropped.
3. **`Log.lean` identifier names in §7.3:** In §7.3 (M1), I kept `log_split`, `log_mirror`, `relyMirrored` from our accepted wording but qualified them as `(`Log.lean`'s `log_split`, `log_mirror`, `relyMirrored`)` so they are not undefined internal labels in `SPEC.md`. If you prefer keeping Lean theorem names out of §7 prose entirely (matching §21), that parenthetical can be removed.
4. **RFC 3161 `TSTInfo.accuracy` vs. `P_clock_skew`:** Under M3, flooring `genTime` to whole seconds with `round_time(r) ≥ T_late + 1 s + P_clock_skew` is sound for both floored and round-to-nearest TSAs because an honest clock reading lies strictly below `t + 1 s` in both cases. When RFC 3161 verification is later implemented in `crates/rpl-tlog`, confirm whether `TSTInfo.accuracy` (if present in a token) is treated as part of `P_clock_skew` or enforced as a verifier cap.
5. **Appendix E decision column style:** For the 16 new review-fix rows in Appendix E, I used `D46`–`D49 (review fix)` in the `Decision` column rather than introducing undefined review IDs (`B1`, `M1`, etc.). Note that Appendix E now has 21 rows (the 5 original v0.3.2 rows updated for consistency + 16 fix-round rows); let me know if you prefer collapsing any closely coupled rows.
6. **Open CTO confirmations carried inline:**
   - **B2 (1):** Operator multi-fork pre-timestamping residual on O3 in the TSA phase (*pending the CTO's choice of mitigation*).
   - **D49:** Operator-hosted checkpoint mirror before independent mirrors (*the orchestrator's reading*).
   - **M3:** O3 boundary form `round_time(r) ≥ T_late + 1 s + P_clock_skew` and lower-middle median `t_{⌊(m−1)/2⌋}` (*the orchestrator's reading*, median to be pinned by O23's proof).

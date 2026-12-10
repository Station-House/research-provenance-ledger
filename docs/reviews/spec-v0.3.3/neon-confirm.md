# Confirmation: SPEC v0.3.3

**Target:** `SPEC.md` at commit `ecb2228` on branch `fix/v0.3.3-r1` (including commit `040e8d8`, CTO ruling D54 option A)
**Prior review:** `review/REVIEW.md`, `review/FIX-REPORT.md`

## Verdict

**Confirmed — ready to tag `spec-v0.3.3` (no further review round needed).**

There are **no blockers** and **no majors**. All prior findings (B1, B2, M1–M4, m1–m5) are resolved, and D54 option A (judging O9a on median `T_ckpt`) is mathematically sound and written consistently across `SPEC.md`. Two non-blocking minors (`Cm1`, `Cm2`) are listed below with exact replacement wording.

---

## Verification checklist

### 1. Resolution of prior findings (B1, B2, M1–M4, m1–m5)

- **B1:** Resolved by the CTO's option A ruling (D54). O9a is judged on median `T_ckpt`, eliminating the `f = 1` censorship-suppression gap and bringing O9a under the same `2·f < k` fault bound as every other deadline (D47). Zero remnants of `t_early` remain in `SPEC.md`.
- **B2:** Resolved in §7.1 and O9a: submitters validate `merge_deadline ≤ sequenced_at + P_mmd` and `|sequenced_at − now| ≤ P_clock_skew` at issuance; a mirrored seal with `size > leaf_index` carrying a different entry at `leaf_index` is immediately attributable by O27; and the local-clock alarm covers both no-seal-yet and stalled-sealing/mirroring cases.
- **M1:** Resolved across §7.3, §12.1, §16.4 steps 3–4, §16.6, O10, O12 (`seal_seq`), and §20.1 O10.
- **M2:** Resolved across §4.1 (XF), §5.1, §7.1 (Batches), and §21, with same-seal `leaf_index` tie-breaking marked *the orchestrator's reading*.
- **M3:** Resolved across §7.5, §7.6, and Appendix A (`0 < P_batch ≤ P_seal_min`, `P_seal_max < P_mmd` and `P_beacon_lag > P_seal_max + 2·P_clock_skew + 1 s` marked *the orchestrator's reading*, and `P_release_sla` aligned).
- **M4:** Resolved in §7.8, accurately matching `crates/rpl-tlog/src/genesis.rs` and its tests (conditional witness/TSA bounds, 65,535-byte limit, origin/name/key/cert uniqueness rules, list-order significance, unattested-phase ban, `size > 0` / proof length `≤ 64` leaf-0 check, `(D48, D51)` citation, and normative pointers to `rpl-sig`, `composite.rs`, `composite-v1.txt`, and `receipt.rs`).
- **m1–m5:** Resolved in Header, Conventions, §5 (G6), §6 (`A-clock`), §7.1, §7.2, §7.4, O23, Appendix A, and Appendix F.

### 2. Soundness and consistency of D54 option A

- **Lower-middle median `t_{⌊(m−1)/2⌋}` under `2·f < k` with `m ≥ k ≥ 1`:** Verified for all `m` (both odd and even).
  Let `idx = ⌊(m − 1) / 2⌋`. Since `2·f < k ≤ m`, we have `2·f ≤ m − 1`, so `f ≤ ⌊(m − 1) / 2⌋ = idx`.
  - Elements at indices `{0, …, idx}` (i.e., `≤ T_ckpt`): count is `idx + 1 ≥ f + 1 > f`, so at least one is honest ⇒ **`t_honest_min ≤ T_ckpt`**.
  - Elements at indices `{idx, …, m − 1}` (i.e., `≥ T_ckpt`): count is `m − idx ≥ idx + 1 ≥ f + 1 > f` (since `2·⌊(m − 1) / 2⌋ ≤ m − 1`), so at least one is honest ⇒ **`T_ckpt ≤ t_honest_max`**.
  (For single-witness bootstrap `k = 1`, `2·f < 1` forces `f = 0`, matching §7.2's stated bootstrap residual.)
- **No false accusation (`T_ckpt − 1 s > merge_deadline + P_clock_skew`):** Verified.
  By O23, `T_ckpt ≤ t_h` for some honest attester `h` with clock reading `C_h` at true time `T_h` (`|C_h − T_h| ≤ P_clock_skew`). Both floored timestamps (`C_h ∈ [t_h, t_h + 1 s)`) and round-to-nearest authorities (`C_h ∈ [t_h − 0.5 s, t_h + 0.5 s]`) satisfy `t_h − 1 s < C_h`. Hence `T_ckpt − 1 s > merge_deadline + P_clock_skew` implies `T_h + P_clock_skew ≥ C_h > t_h − 1 s ≥ T_ckpt − 1 s > merge_deadline + P_clock_skew`, so **`T_h > merge_deadline`**.
- **No suppression (`merge_deadline + 2·P_clock_skew + 2 s`):** Verified tight and sufficient.
  Suppose every honest attester `h` saw the seal at true time `T_h > merge_deadline + 2·P_clock_skew + 2 s`. Then `C_h ≥ T_h − P_clock_skew > merge_deadline + P_clock_skew + 2 s`. For both floored (`t_h = ⌊C_h⌋ > C_h − 1 s`) and round-to-nearest (`t_h ≥ C_h − 0.5 s > C_h − 1 s`) attesters, `t_h > merge_deadline + P_clock_skew + 1 s`, so `t_h − 1 s > merge_deadline + P_clock_skew` for every honest attester — and thus for `t_honest_min ≤ T_ckpt`. Therefore **`T_ckpt − 1 s > merge_deadline + P_clock_skew`** holds unconditionally. (The `2 s` term is tight: `1 s` for worst-case whole-second flooring plus `1 s` for the `- 1 s` accusation guard.)
- **Consistency across §4, §5.1, §6, §7.1, §7.2, Conventions, O9a, O23, D54, Appendix F:**
  - **§4 (Threat model):** Both Witnesses (`2·f_wit < P_k_wit` for median `T_ckpt`) and Timestamp authorities (`2·f_tsa < P_k_tsa` for median `T_ckpt`) already state the exact bound O9a now uses; no change needed.
  - **§5.1 (Operator honesty statement):** `drop an outcome after a receipt (O9a)` now holds cleanly under `A-witness` / `A-tsa` with no suppression residual; no change needed.
  - **§6 (`A-witness`, `A-clock`, `A-tsa`):** Assumptions themselves are accurate for option A, but `O9a` is missing from their `Used by` columns even though `O9b` is listed explicitly (**Cm1**).
  - **Conventions, §7.1, §7.2, O9a, O23, D54, Appendix F:** All aligned on `T_ckpt`, `2·f < k`, and the `− 1 s` rounding; automated checks confirm 0 `t_early` remnants, 0 broken Markdown table rows, and all 54 cited `D`-numbers defined in §22.

---

## Blockers (B)

None.

---

## Minors (m)

### Cm1. Add `O9a` to the `Used by` column of `A-witness`, `A-clock`, and `A-tsa` in §6 (and `§6` to Appendix F row 3)

**Where:** §6 (lines 141–143), Appendix F (line 770).

**Reason:** Now that O9a relies on `T_ckpt` (via O23 under `2·f < k`), `A-witness`, `A-clock`, and `A-tsa` list `O9b` explicitly in `Used by` while omitting `O9a`.

**Exact replacement wording:**
- **§6 `A-witness` (line 141, `Used by` column):**
  > `` G1, A-log (O26), A-clock, O3 (lower bound needs only `f_wit < P_k_wit`), O9a, O9b, O10, O15, O21, O23, §16 ``
- **§6 `A-clock` (line 142, `Used by` column):**
  > `` G6, O3, O9a, O9b, O15, O21, every deadline ``
- **§6 `A-tsa` (line 143, `Used by` column):**
  > `` A-clock, G6, O3 (against contributors only; see §7.2, §21), O9a, O9b, O15, O21, every deadline during the timestamp-authority phase ``
- **Appendix F row 3 (line 770, `Where` column):**
  > `Header, Conventions, §6, §7.1, §7.2, O9a, §22, Appendix A`

---

### Cm2. Note in §7.1's `crates/rpl-tlog` coverage note that `receipt_status` still needs migration to `T_ckpt` (optional)

**Where:** §7.1 (line 170).

**Reason:** `crates/rpl-tlog` v0.3.0 currently implements `receipt_status` on `earliest_cosign_time()` (the rejected first proposal for D54). Clarifying that switching `receipt_status` onto median `T_ckpt` follows alongside `T_ckpt` keeps the code-status note aligned with the final D54 ruling.

**Exact replacement wording (parenthetical in §7.1 line 170):**
> `(tile reading, post-quantum composite and subtree/v1 verification, the genesis entry and per-batch receipts are implemented (v0.3.0); median T_ckpt (and moving receipt_status onto it), RFC 3161 TSA verification, reserved composite witness cosignatures, post-genesis ParamChange, and the sequencer follow)`

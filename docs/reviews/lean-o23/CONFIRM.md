# Confirmation Review: O23 Lean Proof (commit `605edcc`, branch `lean/o23-median`)

**Verdict: Confirm**

All six findings from `review/REVIEW.md` are cleanly resolved in commit `605edcc`. Re-running `lake build --wfail` and `lake env lean AxiomCheck.lean` in `lean/` succeeds cleanly (`782 theorems checked: propext and Quot.sound only`, including `O23_ckpt`, `O23_late`, `ckpt_tight`, and `tCkpt_eq_lowerMedian`). No new blocking, major, or minor issues were found.

---

## Per-Finding Status

| # | Severity | Finding | Status | Verification |
|---|---|---|---|---|
| 1 | Major | Unmodelled attester distinctness / conflating faulty attesters with faulty attestations | **Resolved** | `Time.lean:206-311` introduces `Signed` (`id`, `time`), per-attester `honest : Nat → Bool`, `view`, constructive `nodup_length_le` (via `dropAll`), and `faulty_view_le`. `O23_ckpt` and `O23_late` now require `hdup : (l.map (·.id)).Nodup`, `hbad`, and `hf : bad.length ≤ f`, reducing faulty attesters to faulty attestations via `faulty_view_le`. `Witness/Time.lean:155-157, 184-186` add `O23_ckpt.drop_hdup` and `O23_late.drop_hdup`. |
| 2 | Major | `Witness/Time.lean` `.sat` drift and `README.md:16` overclaim | **Resolved** | `Witness/Time.lean:51-62, 148-152, 179-181` replace `.sat` with `.wit` theorems that directly apply `ckpt_between_honest`, `late_after_honest`, `O23_ckpt`, and `O23_late` on seals containing a faulty attester (`oneFaulty`, `sOne`). `lean/README.md:16-17` separates `Witness/Time.lean` into its own accurately scoped row covering O23's four results (excluding sorting/counting helpers). |
| 3 | Minor | Unproved equivalence between `tCkpt` and `lower_median` on bare times | **Resolved** | `Time.lean:57-68` defines `lowerMedian (ts : List Nat)` and proves `tCkpt_eq_lowerMedian : tCkpt l = lowerMedian (l.map (·.time))` via `List.map_mergeSort`, and `AxiomCheck.lean:75-76` prints its axioms (`propext`, `Quot.sound`). |
| 4 | Minor | Empty-seal `drop_hm` witnesses | **Resolved** | `Witness/Time.lean:175-177` (`O23_ckpt.drop_hm`) uses `sBack` (`m = 2 < k = 3`, `f = 1`, `2·f < k`, `T_ckpt = some 0 < 10`) and `Witness/Time.lean:201-203` (`O23_late.drop_hm`) uses `sLone` (`m = 1 < k = 2`, `f = 1`, `f < k`, no honest attester). |
| 5 | Minor | D54 misattribution and *"two honest times"* phrasing | **Resolved** | `Time.lean:9-10` attributes `t_{⌊(m−1)/2⌋}` to SPEC §7.2 (noting O9a uses it under D54). `Time.lean:18, 107, 285-286` and `lean/README.md:15` consistently say *"between the minimum and maximum honest [attestation] times"*. |
| 6 | Nit | Unused `lone_ckpt`/`lone_late` and stale `AxiomCheck.lean` docstring | **Resolved** | `lone_ckpt` and `lone_late` are removed from `Witness/Time.lean`; all remaining definitions and helper lemmas are used. `AxiomCheck.lean:6-7` now mentions O23's (`ProvenanceLedger.Time`) main theorems. |

---

## Adversarial Checks

1. **Statement fidelity of `O23_ckpt` and `O23_late` (`hbad` + `hf`):**
   - `hbad : ∀ a ∈ l, honest a.id = false → a.id ∈ bad` together with `hf : bad.length ≤ f` and `hdup : (l.map (·.id)).Nodup` faithfully captures *"at most `f` faulty attesters"* under both `A-witness` (`SPEC.md:141`) and `A-tsa` (`SPEC.md:143`): taking `bad` to be the list of faulty attesters in the configured pool (`P_n_wit` or `P_tsa_list`) satisfies `bad.length ≤ f` and `hbad` for every verified seal `l` without fixing a pool size `n` or constraining `honest` on unconfigured IDs.
   - `nodup_length_le` (`Time.lean:252-264`) does not require `bad.Nodup`: removing all occurrences of `x` via `dropAll` strictly shrinks `bad.length` whenever `x ∈ bad`, so duplicate entries in `bad` can never weaken soundness.
   - Although the conclusions write `tCkpt (view honest l)` and `tLate (view honest l)`, `(view honest l).map (·.time) = l.map (·.time)` is definitional and `tCkpt_eq_lowerMedian` proves `tCkpt (view honest l) = lowerMedian (l.map (·.time))`, so neither computed timestamp depends on `honest`.

2. **Boundary tightness of all 12 `drop_` counterexamples (`Witness/Time.lean`):**
   - Every hypothesis of `ckpt_between_honest` (1), `late_after_honest` (1), `O23_ckpt` (5), and `O23_late` (5) has a `drop_` proof using a nonempty seal at a minimal violation boundary:
     - `ckpt_between_honest.drop_h`: `2·faulty = m = 2` (`backdated`).
     - `late_after_honest.drop_h`: `faulty = m = 1` (`lone`).
     - `O23_ckpt`: `drop_hdup` (1 attester duplicated once, `f = 1, k = m = 3`), `drop_hbad` (`bad = []` missing 1 faulty attester), `drop_hf` (`|bad| = 1 > f = 0`), `drop_hk` (`2·f = k = m = 2`), `drop_hm` (`m = 2 < k = 3`, `f = 1`).
     - `O23_late`: `drop_hdup` (1 attester duplicated once, `f = 1, k = m = 2`), `drop_hbad` (`bad = []` missing 1 faulty attester), `drop_hf` (`|bad| = 1 > f = 0`), `drop_hk` (`f = k = m = 1`), `drop_hm` (`m = 1 < k = 2`, `f = 1`).

3. **Soundness and axioms of the Boolean-reflection helpers (`Witness/Time.lean:105-146`):**
   - `memN_sound`, `hbad_of`, `not_between`, and `no_honest` are proved constructively from `List.all_eq_true`, `Nat.eq_of_beq_eq_true`, `Nat.le_of_ble_eq_true`, `Bool.noConfusion`, and `omega`, and evaluated by kernel reduction (`rfl`), introducing no `Classical.choice`, `Lean.ofReduceBool`, or extra assumptions. Confirmed by `AxiomCheck.lean` (`782 theorems checked: propext and Quot.sound only`).

4. **Docs and README accuracy:**
   - The module docs in `Time.lean:1-31`, `Witness/Time.lean:4-13`, `AxiomCheck.lean:6-9`, and the table rows in `lean/README.md:15-17` accurately match the definitions, theorem statements, witness coverage, and out-of-scope boundaries (clock skew and whole-second truncation).

---

## New Findings

None.

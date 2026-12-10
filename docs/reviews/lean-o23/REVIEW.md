# Review of O23 Lean Proof (commit `23f308f`, branch `lean/o23-median`)

**Verdict: Request changes**

The core combinatorial proofs in `lean/ProvenanceLedger/Time.lean` are mathematically sound, non-vacuous, and check cleanly under `propext` and `Quot.sound` only (`lake build --wfail` and `lake env lean AxiomCheck.lean` both pass; 759 theorems checked). No **blocker** bugs were found in the median/maximum logic itself.

However, there are **two major statement-fidelity / witness-integrity gaps** that should be resolved before merge: (1) attester distinctness (`m ≥ k` distinct attesters, bridging `A-witness`/`A-tsa` from faulty *attesters* to faulty *attestations*) is omitted from the model while the theorem docstrings claim `hf` bounds faulty *attesters*, and (2) `Witness/Time.lean` contradicts `lean/README.md:16` and its `.sat` theorems do not invoke `O23_ckpt`/`O23_late`, so they do not guard against statement drift the way `.wit` witnesses in `Witness/Log.lean` and `Witness/Merkle.lean` do.

---

## Statement-Fidelity Assessment (Review Checklist)

### 1. Does `tCkpt` compute exactly what `lower_median` computes?
**Yes, extensionally — though the equivalence to sorting bare times is currently unproved.**
- **Index `(m - 1) / 2`:** `midIdx m := (m - 1) / 2` (`Time.lean:39`) matches `sorted[(m - 1) / 2]` (`crates/rpl-tlog/src/time.rs:79`) for all `m ≥ 1` (floor division `⌊(m−1)/2⌋`, giving index `0` for `m ∈ {1, 2}`, `1` for `m ∈ {3, 4}`, etc.).
- **Empty case:** For `l = []`, `sorted [] = []`, `midIdx 0 = 0`, `[][0]? = none`, so `tCkpt [] = none`, matching `if m == 0 { return None; }` in `lower_median` (`time.rs:76-78`). Likewise `tLate [] = none`, matching `latest_time` (`time.rs:92`).
- **Ties and sorting pairs vs. sorting times:** `lower_median` sorts bare `UnixMillis` (`Vec<u64>`) via `sort_unstable()`, whereas `tCkpt` sorts `List Att` via `mergeSort byTime` and then projects `.time` (`Time.lean:30-33, 42`). Because `(sorted l).map (·.time)` is a `Pairwise (· ≤ ·)` permutation of `l.map (·.time)` and `≤` on `Nat` is antisymmetric, the sorted list of timestamps is unique regardless of tie-breaking between equal-time `Att` values (including ties between an honest and a faulty attestation). Hence `tCkpt l` yields the exact same timestamp as `lower_median` on `l.map (·.time)` for every input (with `Nat` seconds order-isomorphic to `u64` whole-second milliseconds, since `witness.rs:395` rejects overflow on `× 1000`). Note that `Time.lean` does not yet prove this equivalence lemma (see Minor #3).

### 2. Do `O23_ckpt` and `O23_late` state what O23 and §7.2 claim?
- **Honest per attestation vs. per attester:** Sound **only** under the external invariant that each attester contributes at most one attestation to the seal (`SPEC.md:174`, enforced for witnesses by `BTreeMap<String, UnixMillis>` in `crates/rpl-tlog/src/witness.rs:373, 400-403`, and not yet implemented for TSA seals). Under injectivity from attestations to attesters, labelling each attestation with its attester's honesty is well-defined and at most `f` faulty attesters implies `faulty l ≤ f`. Without that invariant, a single faulty attester counted twice breaks `O23_ckpt` even when `2·f < k ≤ m`. Because `Time.lean` models `List Att` without attester identities or `Nodup`, the attester-to-attestation step is outside the proof (see Major #1).
- **"Between the minimum and maximum honest times":** Faithfully expressed by the two existentials `(∃ a, a ∈ l ∧ a.honest = true ∧ a.time ≤ t) ∧ (∃ b, b ∈ l ∧ b.honest = true ∧ t ≤ b.time)` (`Time.lean:144-145`). For any finite set `H` of honest times in `l`, this conjunction is logically equivalent to `H ≠ ∅ ∧ min(H) ≤ t ≤ max(H)`, including the edge case of a single honest attestation (`a = b`, `min(H) = max(H) = t`).
- **`O23_late`:** `∃ t, tLate l = some t ∧ ∃ a, a ∈ l ∧ a.honest = true ∧ a.time ≤ t` (`Time.lean:192`) matches `SPEC.md` O23 (`line 531`) verbatim (*"`T_late` is no earlier than some honest attestation time"*) and suffices for §7.2's existence upper bound (`line 177`). (Note: `crates/rpl-tlog/src/time.rs:95` uses the stronger phrasing *"every honest attester's clock"*, which also holds for `tLate` via `le_max?_of_mem`.)
- **`f` as an upper bound:** `hf : faulty l ≤ f` correctly treats `f` as an upper bound (not an exact count) on faulty entries in the seal, since a seal may omit some faulty attesters. The strict integer bounds `2 * f < k` (`O23_ckpt`) and `f < k` (`O23_late`) faithfully encode `f < k / 2` (in `ℝ`, avoiding `Nat` floor-division pitfalls at odd `k`) and `f < k` from `A-witness` (`SPEC.md:141`) and `A-tsa` (`SPEC.md:143`), and automatically rule out `k = 0`.

### 3. Hypotheses, `drop_` witnesses, and `sat` witnesses
- **Vacuity / missing hypotheses:** None of the hypotheses of `O23_ckpt`, `O23_late`, `ckpt_between_honest`, or `late_after_honest` are vacuous. As theorems over already-deduplicated `List Att`, no hypothesis is missing; relative to `SPEC.md:531`, the missing structural hypothesis is attester distinctness (Major #1).
- **Do the `drop_` witnesses show each hypothesis is needed?**
  - `ckpt_between_honest.drop_h`, `O23_ckpt.drop_hf`, `O23_ckpt.drop_hk`, `late_after_honest.drop_h`, `O23_late.drop_hf`, `O23_late.drop_hk`: **Yes**, and all six hit tight boundaries on nonempty seals (`backdated` with `2·f = m = 2`, `lone` with `f = m = 1`).
  - `O23_ckpt.drop_hm` and `O23_late.drop_hm`: They logically prove `hm` cannot be dropped, but by using `l = []` (`f = 0, k = 1`) they only show the theorem fails on an **empty** seal (`tCkpt [] = none` / `tLate [] = none`), not that an under-quorum **nonempty** seal (`0 < m < k`) breaks the safety bound (see Minor #4).
- **Do the `sat` witnesses exercise a faulty attester?**
  - **Yes**: `oneFaulty := [⟨5, true⟩, ⟨7, true⟩, ⟨1000, false⟩]` has `faulty oneFaulty = 1 = f`, `k = 3`, `m = 3`, with the faulty attester strictly outside `[5, 7]` (shifting `T_ckpt` to `7` and pushing `T_late` to `1000`).
  - **However**, `O23_ckpt.sat` and `O23_late.sat` do not actually apply `O23_ckpt` or `O23_late`, and `Witness/Time.lean` does not match `lean/README.md:16` (see Major #2).

### 4. Gaps between this model and the spec
| Gap | Spec sentences carrying it | Should Lean O23 cover it? |
|---|---|---|
| **`≥ k` distinctness** (at most one attestation per attester) | §7.2 `Attestations` (`SPEC.md:174`: *"each witness counted at most once"*, *"from at least `P_k_tsa` **distinct** authorities in `P_tsa_list` (each counted at most once, A-tsa)"*); §20 O23 (`SPEC.md:531`: *"for a seal carrying `m ≥ k` distinct attestations"*); Appendix E (`SPEC.md:753`: *"O23 extended to TSA attestations and `≥ k` distinctness"*); §6 `A-witness`/`A-tsa` (`SPEC.md:141, 143`: bounds on faulty *attesters*). | **Yes** — O23 explicitly names `m ≥ k` distinct attestations, and `A-witness`/`A-tsa` bound faulty *attesters*, not *attestations*. Closing this in `Time.lean` takes ~10–15 lines (an attester ID field + `Nodup` + a faulty-attester bound reducing to `faulty l ≤ f`) and lets `Witness/Time.lean` demonstrate why deduplication is security-critical (especially before TSA seals are implemented). See Major #1. |
| **Clock skew (`P_clock_skew`)** | §6 `A-witness` (`SPEC.md:141`: *"honest witnesses' clocks are within `P_clock_skew` of true time"*); §6 `A-tsa` (`SPEC.md:143`: *"honest authorities' clocks are within `P_clock_skew` of true time"*); §6 `A-clock` (`SPEC.md:142`: *"derived via O23 from A-witness (or A-tsa...)"*); §7.2 `Granularity`, `T_late`, `Overdue receipts` (`SPEC.md:175, 177, 178`). | **Leaving to the surrounding argument is right.** O23 (`SPEC.md:531`) intentionally stops at the combinatorial relation between `T_ckpt`/`T_late` and honest attestation times; `A-clock` and §7.2 compose O23 with physical-clock skew. |
| **Whole-second truncation (`+ 1 s` / `− 1 s`)** | Conventions (`SPEC.md:15`: *"Whole-second timestamps round in the safe direction..."*); §6 `A-clock` (`SPEC.md:142`: *"(+ 1 s whole-second truncation)"*); §7.2 `Granularity` (`SPEC.md:175`: floored `[t, t + 1)` and round-to-nearest `[t − 0.5, t + 0.5]`, `round_time(r) ≥ T_late + 1 s + P_clock_skew`, `T_ckpt − 1 s > merge_deadline + P_clock_skew`); §7.2 `T_late` and `Overdue receipts` (`SPEC.md:177, 178`). | **Leaving to the surrounding argument is right.** Whole-second truncation relates integer timestamps `t` to real-valued clock readings (and maps into `committed_before` in `time.rs:115-119` and `receipt_status` in `receipt.rs:828`). O23 itself is purely order-theoretic over integer timestamps. |

### 5. Misleading docs and README claims
Found in `lean/README.md:15-16`, `lean/ProvenanceLedger/Time.lean:8, 13-14, 83-84, 139, 188`, and `lean/AxiomCheck.lean:6-7`; detailed in Findings #1, #2, #5, and #6 below.

---

## Findings

### Major

#### 1. Attester distinctness is unmodelled, while docstrings describe `faulty l ≤ f` as a bound on faulty *attesters*
- **Locations:** `lean/ProvenanceLedger/Time.lean:4`, `lean/ProvenanceLedger/Time.lean:24-27`, `lean/ProvenanceLedger/Time.lean:36`, `lean/ProvenanceLedger/Time.lean:139-142`, `lean/ProvenanceLedger/Time.lean:188-191`, `lean/README.md:15`
- **Issue:** `SPEC.md` O23 (`line 531`) explicitly states *"for a seal carrying `m ≥ k` distinct attestations"*, and `A-witness`/`A-tsa` (`SPEC.md:141, 143`) bound faulty **attesters**. In `Time.lean`, `Att` has only `{ time : Nat, honest : Bool }` with no attester identity and no `Nodup` hypothesis, so `hf : faulty l ≤ f` bounds faulty **attestations** in `l`. Yet the docstrings at `Time.lean:139` and `Time.lean:188` claim *"At most `f` faulty attesters"*, and `Time.lean:4` mentions *"from distinct attesters"* only in prose. If deduplication is ever violated (for example in the upcoming TSA seal implementation), a single faulty attester counted twice satisfies `f = 1`, `2·f < k = 3`, `k ≤ m = 3`, while breaking `O23_ckpt`.
- **Concrete fix:**
  - *Recommended:* Model attester identity and distinctness in `Time.lean` (e.g., `Att (α : Type)` with `id : α`, `time : Nat`, an attester-level predicate `honest : α → Bool`, `hdup : (l.map (·.id)).Nodup`, and a bound on faulty attesters in `l` or in a finite pool `0..n-1` matching `Log.lean`'s `cnt`). Prove the reduction lemma to `faulty l ≤ f`, derive `O23_ckpt` and `O23_late` from `ckpt_between_honest`/`late_after_honest`, and add `drop_hdup` to `Witness/Time.lean` showing a duplicate faulty attester (`[⟨0, 0⟩, ⟨0, 0⟩, ⟨1, 10⟩]`, `f = 1, k = 3`) breaks `T_ckpt`.
  - *Minimum fallback (if distinctness is deliberately kept out of scope):* Revise `Time.lean:4, 139, 188` and `lean/README.md:15` to state clearly that `hf : faulty l ≤ f` bounds faulty **attestations** in `l`, and that distinct-attester deduplication (`SPEC.md:174`, `witness.rs:373-403`) is an external assumption bridging `A-witness`/`A-tsa` to `hf`.

#### 2. `Witness/Time.lean` contradicts `lean/README.md:16` and its `.sat` witnesses do not invoke `O23_ckpt` or `O23_late`
- **Locations:** `lean/ProvenanceLedger/Witness/Time.lean:55`, `lean/ProvenanceLedger/Witness/Time.lean:75-77`, `lean/ProvenanceLedger/Witness/Time.lean:81`, `lean/ProvenanceLedger/Witness/Time.lean:103-105`, `lean/README.md:16`
- **Issue:** `lean/README.md:16` groups `Witness/Time.lean` with `Witness/Log.lean` and `Witness/Merkle.lean` under the claim: *"For **every** theorem with hypotheses, a satisfying instance (`wit`) and a counterexample for each dropped hypothesis (`drop_`, built with `weaken%`)."* In `Witness/Time.lean`:
  1. `O23_ckpt.sat` (`lines 75-77`) and `O23_late.sat` (`lines 103-105`) are named `.sat` instead of `.wit`, and **never call `O23_ckpt` or `O23_late`** — they prove a manually copied conjunction of inequalities. Unlike `Witness/Log.lean` and `Witness/Merkle.lean` (where `.wit` invokes the theorem directly), `.sat` would silently keep compiling if `O23_ckpt` or `O23_late` gained a contradictory hypothesis.
  2. `ckpt_between_honest` and `late_after_honest` have `drop_h` (`lines 55, 81`) but no satisfying witness.
  3. The five helper theorems with hypotheses in `Time.lean` (`byTime_trans`, `sorted_mono`, `faulty_of_all`, `foldl_max_ge_mem`, `le_max?_of_mem`) have neither `.wit` nor `.drop_`.
- **Concrete fix:**
  - Rename `O23_ckpt.sat` / `O23_late.sat` to `O23_ckpt.wit` / `O23_late.wit` and prove them by directly applying `O23_ckpt oneFaulty 1 3 (by decide) (by decide) (by decide)` and `O23_late oneFaulty 1 3 (by decide) (by decide) (by decide)` (keeping `oneFaulty_ckpt` and `tLate oneFaulty = some 1000` as `#guard`s or accompanying lemmas to pin the concrete median/max values).
  - Add `ckpt_between_honest.wit` and `late_after_honest.wit`.
  - Either add `.wit` and `.drop_` for `byTime_trans`, `sorted_mono`, `faulty_of_all`, `foldl_max_ge_mem`, and `le_max?_of_mem` to match `Witness/Log.lean` and `Witness/Merkle.lean`, or update `lean/README.md:16` so it accurately describes which theorems are covered.

---

### Minor

#### 3. Equivalence between `tCkpt` (sorting `List Att`) and `lower_median` (sorting bare timestamps) is claimed in docs but not proved
- **Locations:** `lean/ProvenanceLedger/Time.lean:8-10`, `lean/ProvenanceLedger/Time.lean:42`, `lean/README.md:15`
- **Issue:** `Time.lean:9-10` and `README.md:15` state that `tCkpt` computes the lower middle the way `rpl_tlog::time::lower_median` does, yet `tCkpt` sorts `List Att` by `byTime` and then maps `.time`, while `lower_median` (`crates/rpl-tlog/src/time.rs:72-80`) sorts bare timestamps (and `tLate` at `Time.lean:45` already maps `.time` first). The two agree on all inputs, including ties, only because sorted permutations of `List Nat` are unique by antisymmetry of `≤`.
- **Concrete fix:** Define `def lowerMedian (ts : List Nat) : Option Nat := (ts.mergeSort (· ≤ ·))[midIdx ts.length]?` and prove `theorem tCkpt_eq_lowerMedian (l : List Att) : tCkpt l = lowerMedian (l.map (·.time))` (via a 6-line lemma that `xs.Perm ys → xs.Pairwise (· ≤ ·) → ys.Pairwise (· ≤ ·) → xs = ys` on `List Nat`), or define `tCkpt l := lowerMedian (l.map (·.time))` directly.

#### 4. `O23_ckpt.drop_hm` and `O23_late.drop_hm` use the empty seal `[]` instead of an under-quorum nonempty seal
- **Locations:** `lean/ProvenanceLedger/Witness/Time.lean:68-72`, `lean/ProvenanceLedger/Witness/Time.lean:96-99`
- **Issue:** Both `drop_hm` proofs instantiate `l = []`, `f = 0`, `k = 1`, which only shows that `tCkpt [] = none` / `tLate [] = none` (i.e., `l` must be nonempty), rather than showing that a nonempty seal with `0 < m < k` attestations can return `some t` and still violate the honest-time bound.
- **Concrete fix:** Instantiate `drop_hm` on nonempty under-quorum seals:
  - `O23_ckpt.drop_hm`: `fun H => backdated_not_between (H backdated 1 3 (by decide) (by decide))` (`m = 2 < k = 3`, `f = 1`, `2·f < k`, `tCkpt = some 0 < 10`).
  - `O23_late.drop_hm`: `H lone 1 2 (by decide) (by decide)` followed by `lone_no_honest` (`m = 1 < k = 2`, `f = 1`, `f < k`, `tLate = some 0`).

#### 5. Docstring misattributes the lower-middle definition to D54 and says "two honest times"
- **Locations:** `lean/ProvenanceLedger/Time.lean:8`, `lean/ProvenanceLedger/Time.lean:13-14`, `lean/ProvenanceLedger/Time.lean:83-84`, `lean/README.md:15`
- **Issue:**
  - `Time.lean:8` writes `(D54; the orchestrator's reading pinned here)` for `T_ckpt` being the lower middle element `t_{⌊(m−1)/2⌋}`. In `SPEC.md:627`, D54 is the decision to judge overdue receipts (O9a) on `T_ckpt` rather than the earliest attestation time; the lower-middle definition `t_{⌊(m−1)/2⌋}` was specified earlier under D47/D48 review fixes (`SPEC.md:176`, Appendix E `SPEC.md:749`).
  - `Time.lean:13-14, 83-84` and `README.md:15` say `T_ckpt` lies *"between two honest [attestation] times"*, which is inaccurate when `f = 0, k = 1, m = 1` (single-witness bootstrap: only one honest attestation exists, so `a = b`).
- **Concrete fix:**
  - At `Time.lean:8`, change `(D54; the orchestrator's reading pinned here)` to `(SPEC §7.2; the orchestrator's reading pinned here; used for O9a under D54)`.
  - At `Time.lean:13-14, 83-84` and `README.md:15`, change *"between two honest [attestation] times"* to *"between the minimum and maximum honest attestation times"* (or *"between honest attestation times"*).

---

### Nit

#### 6. Unused theorems in `Witness/Time.lean` and stale module docstring in `AxiomCheck.lean`
- **Locations:** `lean/ProvenanceLedger/Witness/Time.lean:29-31`, `lean/ProvenanceLedger/Witness/Time.lean:37`, `lean/AxiomCheck.lean:6-7`
- **Issue:**
  - `lone_ckpt` (`Witness/Time.lean:29-31`) and `lone_late` (`Witness/Time.lean:37`) are never referenced.
  - `AxiomCheck.lean:6-7` still says *"prints the axioms of the log's and the Merkle bridge's main theorems"*, omitting `ProvenanceLedger.Time`'s theorems added at `lines 69-74`.
- **Concrete fix:** Remove the unused `lone_ckpt` and `lone_late` theorems from `Witness/Time.lean` (or keep `lone_late` only if referenced by a witness/guard), and update `AxiomCheck.lean:6-7` to mention the O23 time theorems (`ProvenanceLedger.Time`).

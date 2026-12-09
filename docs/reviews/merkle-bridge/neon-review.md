# Review: PR #3, the Merkle bridge (O27)

**Build & axiom check:** `cd lean && lake build --wfail && lake env lean AxiomCheck.lean` succeeds cleanly (0 warnings; 544 theorems checked: `propext` and `Quot.sound` only).

---

## Summary by check item

1. **Port fidelity — PASS (no blockers).**
   Both verifiers match `review/azul-tlog_core/src/lib.rs` line by line:
   - `verifyInclusion` / `evaluateSubtreeInclusion` / `inclusionLoop` / `shiftUntilLsbF` (`lean/ProvenanceLedger/Merkle.lean:250-302`) match `verify_inclusion_proof` / `evaluate_subtree_inclusion_proof` (`lib.rs:526-545, 586-641, 1115-1117`).
   - `verifyConsistency` / `verifySubtreeConsistency` / `consistencyFrom` / `consistencyLoop` / `shiftUntilEq` / `shiftWhileLsb` / `shiftUntilLsbS` (`Merkle.lean:306-392`) match `verify_consistency_proof` / `verify_subtree_consistency_proof` (`lib.rs:985-1112`).
   - Every special case (`m = 0` with `n = 0` or `n > 0`, `m = n`, `m > n`, `n = 0` for inclusion, `index ≥ size`, empty proof, extra proof elements) agrees identically.
   - Every difference listed in `Merkle.lean:27-39` is complete and harmless:
     - `Subtree::new(0, k)` (`lib.rs:1143-1164`) always succeeds for every `k : u64` (including `k = 0` and `k > 2^63`), so omitting the general `Subtree` invariant is exact for both top-level verifiers.
     - Neither `while !lsb_set(f_n)` (`lib.rs:622`) nor `while !lsb_set(s_n)` (`lib.rs:1090`) can ever be entered with `0` (`s_n ≠ 0` / `t_n ≠ 0` was just checked, and the branch condition requires either LSB set or equality to `s_n` / `t_n`), so the totalizing `= 0` guards in `shiftUntilLsbF` and `shiftUntilLsbS` are unreachable dead code.
     - No `u64` subtraction or shift in either verifier can underflow or overflow, so `Nat` agrees identically on `< 2^64`.
   - The proof builders (`mth`, `path`, `subproof`, `consistencyProof`, `maxPow2`) also match RFC 6962 §2.1 and Azul's `m = 0` convention.

2. **Statements vs SPEC.md §20 O27 & `Log.lean` bridge — PARTIAL (Blocker B1, Major M1).**
   - **O27 (1)** (tree heads of entry lists `L_a, L_b`) is fully and cleanly proved (`consistency_sound`, `consistency_complete`, `rfcProof_complete`, `consistency_iff`, `inclusion_sound`, `inclusion_complete`, `inclusion_iff`).
   - The bridge theorems (`accepts_iff_prefixOf`, `accepts_iff_prefixOf_cp`, `accepts_iff_consistent`, `accepts_iff_prefixOf_of_collisionFree`) connect directly to `Log.lean`'s `Cp`, `cpOf`, `Wf`, `prefixOf`, and `consistent` for history-backed checkpoints.
   - **O27 (2)** (*"for arbitrary well-formed tree heads, proof-existence satisfies `Log.lean`'s `prefixOf` axioms (reflexivity, transitivity, `prefix_chain`) and unique entry binding per index"*) is **missing** (see **B1**).
   - **`origin` equality** (*"as modelled from `crates/rpl-tlog`, including origin equality and `size = 0 ⇒ root = EMPTY_HASH`"*) is **not modelled** (see **M1**).

3. **The domain-separation finding — RIGHT FOR SIZE-BOUND HISTORIES, INCOMPLETE FOR WIRE CHECKPOINTS (Major M2).**
   - Mathematically, the finding is **correct** for the statements in `Merkle.lean`: once `m = |Dm|` and `n = |Dn|` are bound to the histories, `LeafInj` and `NodeInj` alone suffice (and in fact also suffice for O27 (2)'s wire-head axioms).
   - However, the PR misses/understates two real points:
     1. **Arbitrary wire checkpoints from a malicious sequencer (connects to B1):** In `Log.lean`, `Action.sign` only produces `cpOf b`, so `Wf` holds by construction. On the wire, a malicious sequencer can sign any `(size, root)` whose `root` is not `mth H L` for any `L` of length `size` (for instance `(1, arbitrary_hash)` or `(1, H.node x y)`), and `verify_consistency_proof` accepts `([], 1, root, 0, EMPTY_HASH)` and accepts extending it to `(2, H.node root (H.leaf d))`.
        - Without domain separation (`leaf_ne_node`), signing `(1, node(leaf(d0), leaf(d1)))` lets an adversary open the synthetic 64-byte concatenation `leaf(d0) || leaf(d1)` as a valid leaf at index `0`, and makes `mth` non-injective across sizes (`[d0, d1]` collides with `[leaf(d0) || leaf(d1)]`; `[]` collides with `[""]`), breaking any root-only commitment or cache.
        - With domain separation (`CollisionFree`), `mth H` is globally injective across all tree sizes (`mth H D₁ = mth H D₂ → D₁ = D₂`), which also makes `ha : Wf a` redundant in `accepts_iff_prefixOf_of_collisionFree` (contrary to the open caveat in `Witness/Merkle.lean:19-20`). Note that even with domain separation, a sequencer can still commit an unopenable/phantom root `(1, arbitrary_hash)` that passes consistency proofs from genesis; availability of the underlying leaves is enforced by monitors/tile downloads, not consistency verification.
     2. **SPEC wording:**
        - **SPEC §6 `A-hash`** ("SHA-256 is collision-resistant") needs **no change** — combined with RFC 6962's `0x00`/`0x01`/empty framing it already entails all five clauses of `CollisionFree` (the preimage sets `""`, `0x00 || d`, and `0x01 || 32B || 32B` are pairwise disjoint).
        - **SPEC §20 O27** should **keep** domain separation for the protocol and global root-injectivity guarantees; proving the size-indexed theorems under `LeafInj + NodeInj` is strictly stronger than O27 requires (and can be noted briefly in O27 without weakening the hash assumption).

4. **Witnesses and `#guard` cross-check — STRONG (one minor, one open redundancy).**
   - Every theorem in `Merkle.lean` with hypotheses has a `.wit` and a `drop_` via `weaken%` for every hypothesis except the two documented ones (`inclusion_complete`'s dependent `hi`, and `accepts_iff_prefixOf_of_collisionFree`'s `ha`, which is in fact redundant — see **M2**).
   - Every main theorem `.wit` is non-vacuous (`True ↔ True` on every `Iff` theorem, non-trivial trees on soundness/completeness), and every `drop_` counterexample (`leafCollide`, `nodeCollide`, `noSep`, `no_proof_5_56`) is genuine and evaluated in the kernel (`decide +kernel`, zero extra axioms). One minor helper-lemma witness (`consistencyFrom_pos.wit`) is `False ↔ False` (**m5**).
   - The `#guard` check exhaustively tests `{0, 1}^n` for `n ≤ 8` over `Term` and establishes what `Witness/Merkle.lean:33-46` claims (Lean-to-Lean self-consistency on honest proof builders; see **m6** regarding Rust conformance tests).

5. **Public quality — CLEAN, A FEW DOC FIXES NEEDED (Minors m1–m4, m7).**
   The Lean code, proof structure (`pair` / `mth_pair` bottom-up induction), and naming are exceptionally clean and idiomatic. A few doc inaccuracies (wrong draft/section citation, `m = 0` overstatement in `lean/README.md`, internal "Brief item" label, overstated `Wf` prose) should be fixed before merge.

---

## Blockers

### B1. O27 (2) is unproved: arbitrary well-formed tree heads `(size, root : Nat × β)`
- **Where:** `lean/ProvenanceLedger/Merkle.lean:1409-1457` (compare `origin/spec/v0.3.2:SPEC.md:519`)
- **Problem:** SPEC §20 O27 requires both:
  1. equivalence on tree heads of entry lists `L_a, L_b` — **proved**; and
  2. *"for arbitrary well-formed tree heads, proof-existence satisfies `Log.lean`'s `prefixOf` axioms (reflexivity, transitivity, `prefix_chain`) and unique entry binding per index"* — **unproved**.

  Every soundness and bridge theorem in `Merkle.lean` (`consistency_sound`, `inclusion_sound`, `accepts_iff_prefixOf`, `accepts_iff_prefixOf_cp`, `accepts_iff_consistent`, `accepts_iff_prefixOf_of_collisionFree`) assumes every checkpoint's root is `mth H L` for an entry list `L` with `L.length = size`. On the wire (`crates/rpl-tlog`), a malicious sequencer is not constrained to compute `mth` over an actual history: it can sign any `(size, root)` (e.g., `(1, arbitrary_root)`), get it accepted from genesis (`m = 0` accepts any `rootHash` when `n > 0`), and extend it. Because `Merkle.lean` says nothing about arbitrary wire tree heads `(size, root : Nat × β)` (where wire well-formedness is only `size = 0 → root = H.empty`), this PR does not yet discharge O27.
- **Fix:** Add a wire tree-head definition (e.g., `(origin, size, root)` or `(size, root) : Nat × β`) with wire well-formedness `size = 0 → root = H.empty`, define `Extends h₁ h₂ := ∃ proof, verifyConsistency H proof h₂.size h₂.root h₁.size h₁.root = true` (plus `h₁.origin = h₂.origin`, see **M1**), and prove over arbitrary well-formed heads (without assuming `∃ L, root = mth H L`):
  - `extends_refl` (reflexivity);
  - `extends_trans` (transitivity, under `NodeInj`);
  - `extends_prefix_chain` (`Extends h₁ h₃ → Extends h₂ h₃ → Extends h₁ h₂ ∨ Extends h₂ h₁`, under `NodeInj`);
  - `inclusion_unique` (unique entry binding per index within a head, under `LeafInj` + `NodeInj`) and consistency-preserving entry binding across heads (`Extends h₁ h₂ → i < h₁.size → ... → d₁ = d₂`).
  (All four follow from the same `pair` / `tree_inj` machinery already in `Merkle.lean`.) Alternatively, if O27 (2) is intentionally left to a follow-up PR, scope the PR docs explicitly to O27 (1) so O27 is not prematurely marked discharged.

---

## Majors

### M1. `origin` equality from `crates/rpl-tlog` / O27 is not modelled
- **Where:** `lean/ProvenanceLedger/Merkle.lean:298-302, 389-392, 1416-1457` (compare `origin/spec/v0.3.2:SPEC.md:519` and `crates/rpl-tlog/src/checkpoint.rs:55-60`, `client.rs:68`, `receipt.rs:211`)
- **Problem:** O27 explicitly specifies *"as modelled from `crates/rpl-tlog`, including origin equality and `size = 0 ⇒ root = EMPTY_HASH`"*. `rpl-tlog` gates consistency (`verify_extends`, `extends`) and inclusion (`receipt_status`) on `origin` equality before calling `tlog_core`. `Merkle.lean` ports `tlog_core` directly without an `origin` field and does not document the omission.
- **Fix:** Add a thin `rpl-tlog`-level wrapper over `(origin, size, root)` that checks `old.origin == new.origin` / `receipt.origin == head.origin` before calling `verifyConsistency` / `verifyInclusion`, and state the O27 (2) axioms over it (or explicitly document single-log scoping and reconcile O27's wording).

### M2. Domain-separation discussion overstates "`Wf` stands in for domain separation" and leaves `ha` unexamined in `accepts_iff_prefixOf_of_collisionFree`
- **Where:** `lean/ProvenanceLedger/Merkle.lean:48-54, 1451-1455`; `lean/ProvenanceLedger/Witness/Merkle.lean:15-20, 344-363`; `lean/README.md:42-45`
- **Problem:**
  1. `Merkle.lean:53-54` says *"In the bridge, `Wf` (size = history length) is what stands in for domain separation."* In fact, `hb : Wf b` is needed **even under `CollisionFree`** (`accepts_iff_prefixOf_of_collisionFree.drop_hb`, `Witness/Merkle.lean:356-363`). Only `ha : Wf a` is made redundant by `CollisionFree` — because `CollisionFree` implies global injectivity of `mth` across all lengths (`mth H D₁ = mth H D₂ → D₁ = D₂`), forcing `a.root = b.root.take a.size` and thus `Wf a`.
  2. `Merkle.lean:1451` keeps the redundant `ha : Wf a` hypothesis on `accepts_iff_prefixOf_of_collisionFree`, and `Witness/Merkle.lean:19-20` leaves its redundancy open (the only non-dependent hypothesis in the package without a `drop_` or `redundant_` proof).
  3. In the real protocol, `Wf` is an ideal-model invariant (`Log.lean`), not enforced on wire checkpoints. Without RFC 6962 `0x00`/`0x01` domain separation, `mth` collides across sizes (`[d0, d1]` vs `[leaf(d0) || leaf(d1)]`, `[]` vs `[""]`) and a malicious sequencer signing `(1, node(leaf(d0), leaf(d1)))` enables a valid inclusion proof for the synthetic 64-byte leaf `leaf(d0) || leaf(d1)` at index 0.
- **Fix:**
  - Prove `mth_inj` under `H.CollisionFree` (~10 lines) and remove `ha : Wf a` from `accepts_iff_prefixOf_of_collisionFree` (closing the open caveat in `Witness/Merkle.lean:19-20` and cleanly showing the exact theorem-level effect of domain separation).
  - Revise `Merkle.lean:48-54` and `lean/README.md:42-45` to clarify that (a) `LeafInj + NodeInj` suffice when sizes are bound (`Wf`), (b) `CollisionFree` additionally gives global root-to-history injectivity (dropping `ha` and preventing leaf/node aliasing on wire checkpoints or root-indexed commitments), and (c) `Wf` on `b` is still required because `Cp` pairs a `size` with an arbitrary `List Int`.

---

## Minors

### m1. Incorrect IETF draft / section citation for `verify_subtree_consistency_proof`
- **Where:** `lean/README.md:22-25`; `lean/ProvenanceLedger/Merkle.lean:19-25`
- **Problem:** `lean/README.md:23` cites `draft-ietf-plants-merkle-tree-certs §4.3.2` for `verify_subtree_consistency_proof`, and `Merkle.lean:24` says *"in the same draft"* (referring to `draft-ietf-plants-merkle-tree-certs`). In `tlog_core`, `evaluate_subtree_inclusion_proof` cites `draft-ietf-plants-merkle-tree-certs-03 §4.3.2` (`lib.rs:572`), whereas `verify_subtree_consistency_proof` cites the earlier `draft-davidben-tls-merkle-tree-certs-06 §4.3.2` (`lib.rs:1004`). In `plants-03`, §4.3.2 is inclusion proof evaluation, not consistency verification.
- **Fix:** Cite `draft-davidben-tls-merkle-tree-certs-06 §4.3.2` for `verify_subtree_consistency_proof` and `draft-ietf-plants-merkle-tree-certs-03 §4.3.2` for `evaluate_subtree_inclusion_proof`.

### m2. `lean/README.md:36` overstates `PROOF(m, Dn)` completeness at `m = 0`
- **Where:** `lean/README.md:36`
- **Problem:** States *"consistency completeness: `PROOF(m, Dn)` is accepted for every `m ≤ n`"*. For `m = 0` and `n ≥ 2`, RFC 6962's `PROOF(0, Dn)` is non-empty and rejected (as proved by `rfcProof_complete.drop_h0`, `Witness/Merkle.lean:155-159`); what is accepted for every `m ≤ n` is Azul's `consistencyProof` (`[]` for `m = 0`, `PROOF(m, Dn)` for `0 < m`).
- **Fix:** Change line 36 to match `Merkle.lean:61` (`consistencyProof` for every `m ≤ n`, `PROOF(m, Dn)` for `0 < m ≤ n`).

### m3. Internal "Brief item" reference in public module doc
- **Where:** `lean/ProvenanceLedger/Merkle.lean:58-64`
- **Problem:** The theorem table header reads `Brief item` with items `(1)`–`(4)` from an off-repo brief whose numbering does not match `SPEC.md §20 O27`'s `(1)`–`(2)`.
- **Fix:** Replace `Brief item` with `O27 / Property` and cross-reference `SPEC.md §20 O27`.

### m4. `AxiomCheck.lean` omits four public theorems from `#print axioms`
- **Where:** `lean/AxiomCheck.lean:30-44`
- **Problem:** `#print axioms` lists 7 of the 11 top-level Merkle theorems, omitting `consistency_iff`, `inclusion_iff`, `accepts_iff_prefixOf`, and `accepts_iff_prefixOf_of_collisionFree`. (All 544 theorems are still verified by `#check_axioms` at line 66.)
- **Fix:** Add `#print axioms` lines for those four theorems so the printed summary matches the public API.

### m5. `consistencyFrom_pos.wit` instantiates `False ↔ False`
- **Where:** `lean/ProvenanceLedger/Witness/Merkle.lean:790-793`
- **Problem:** While the hypothesis `hs : 1 ≠ 0` is satisfied (not vacuous as a hypothesis check), `proof := [lf 0]` on `(0, 1, 1)` makes both sides of the `↔` `False`.
- **Fix:** Use an accepting instance, e.g. `proof := [lf 1, lf 0]` with `subtreeHash := rootHash := .node (lf 0) (lf 1)`.

### m6. `#guard` checks Lean-to-Lean self-consistency, not Rust conformance
- **Where:** `lean/ProvenanceLedger/Witness/Merkle.lean:31-78`; `lean/README.md:47-48`
- **Problem:** `#guard` exhaustively checks Lean's ported verifiers against Lean's own `consistencyProof`/`path` builders over `{0, 1}^n` (`n ≤ 8`), which is accurately described in the docstring, but does not test malformed proofs (truncated/extended/out-of-range — covered by theorems) or Rust-vs-Lean vector agreement (O27's final sentence relies on `tlog_core`'s own tests and `crates/rpl-tlog/tests/v0_2_0.rs:674-683`).
- **Fix:** Note in `lean/README.md` how Rust conformance to the modelled algorithm is tested (referencing `tlog_core`'s MTC test vectors and `crates/rpl-tlog/tests/v0_2_0.rs`), or add a small shared vector check if desired.

### m7. Minor path inconsistency in `lean/README.md`
- **Where:** `lean/README.md:15, 44, 47`
- **Problem:** Line 15 uses `ProvenanceLedger/Witness/*.lean`, while lines 44 and 47 use `Witness/Merkle.lean`.
- **Fix:** Use `ProvenanceLedger/Witness/Merkle.lean` consistently.

---

## Verdict

**Request changes (do not close O27 yet).**

The verifier port itself is **completely faithful** to Azul's `tlog_core`, the proofs are clean, modular, and axiom-clean (`propext` and `Quot.sound` only), the witnesses are thorough and non-vacuous, and **O27 (1)** is fully discharged. However, to satisfy **SPEC.md §20 O27** as written, the PR needs **B1** (O27 (2): `prefixOf` axioms and unique entry binding over arbitrary well-formed wire tree heads, covering a malicious sequencer signing checkpoints not backed by `mth`), **M1** (`origin` equality matching `crates/rpl-tlog`), and **M2** (dropping the redundant `ha` from `accepts_iff_prefixOf_of_collisionFree` via `mth_inj` and tightening the domain-separation prose), plus the minor doc fixes **m1–m7**.

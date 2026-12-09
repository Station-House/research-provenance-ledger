import ProvenanceLedger.Log

/-!
# The Merkle bridge: RFC 6962 / RFC 9162 proofs give the log model's prefix relation

A model of the Merkle proofs the Rust verifier (`crates/rpl-tlog`) checks with Cloudflare Azul's
`tlog_core` (the revision `Cargo.toml` pins), proved sound and complete under a collision-free
hash model, and connected to the log model's `prefixOf` (`Log.lean`, `log.qnt`), where a
checkpoint's root is idealised as its history. SPEC §6's A-hash is the assumption.

## What is ported

- `mth`: RFC 6962 §2.1's `MTH` (`k` the largest power of two below `n`, `maxPow2`, computed as
  Azul's `maxpow2` computes it).
- `path`, `subproof`, `rfcProof`: RFC 6962 §2.1.1's `PATH` and §2.1.2's `SUBPROOF` / `PROOF`,
  read literally. `consistencyProof` is Azul's `consistency_proof` convention: the empty proof for
  `m = 0`, `PROOF(m, D[n])` otherwise.
- `verifyInclusion`: Azul's `verify_inclusion_proof`, which evaluates
  `evaluate_subtree_inclusion_proof` (RFC 9162 §2.1.3.2, as generalised in
  draft-ietf-plants-merkle-tree-certs §4.3.2) over the subtree `[0, tree_size)` and compares the
  result with the root (`evaluateSubtreeInclusion`, `inclusionLoop`, `shiftUntilLsbF`).
- `verifyConsistency`: Azul's `verify_consistency_proof`, its `m = 0` case and then
  `verify_subtree_consistency_proof` over the subtree `[0, m)` (RFC 9162 §2.1.4.2's bit
  manipulation, as generalised in the same draft) (`verifySubtreeConsistency`, `shiftUntilEq`,
  `shiftWhileLsb`, `consistencyFrom`, `consistencyLoop`, `shiftUntilLsbS`).

The Lean follows the Rust line by line, with the Rust's step comments. Where it differs:

- Each `while` loop is a recursive function, and each `for` loop over the proof a recursion on the
  list. Two of the Rust's `while` loops (`while !lsb_set(..)`) would run forever on `0`; the
  verifiers never reach them there, and the Lean functions stop instead (they must be total).
- The check after each `for` loop (inclusion's step 5, `s_n != 0`; consistency's `t_n == 0`) is
  in the recursion's base case, so `inclusionLoop` returns the derived hash and
  `consistencyLoop` returns `(f_r, s_r)` for the final comparisons.
- `u64` is `Nat`. The verifiers shift right, compare, and subtract only where the Rust has
  checked that the subtraction cannot underflow, so no `u64` operation in them wraps.
- `Result` is `Bool` (`verify_*`) or `Option` (`evaluate_*`). The validity of a general subtree
  `[start, end)`, a type invariant of Azul's `Subtree`, is not modelled: both entry points pass a
  subtree starting at `0`, which `Subtree::new` always accepts.

## The hash model

`HashModel α β` is `empty`, `leaf` and `node`. `CollisionFree` bundles what RFC 6962's `0x00` /
`0x01` domain separation gives once collisions are excluded: `leaf` injective, `node` injective,
`leaf a ≠ node x y`, and `empty` unlike every `leaf` and `node`. The free algebra `Term` is an
instance (`Term.collisionFree`), so the hypotheses are satisfiable.

**Only `LeafInj` and `NodeInj` are used.** Both verifiers are given the tree sizes, and the
statements bind each size to its history (`m = |Dm|`, `n = |Dn|`); the sizes fix the trees'
shapes, so injectivity alone peels a root back to its leaves. Domain separation is what makes a
root determine its size; here the sizes are given. `Witness/Merkle.lean` shows where that matters:
in an injective model without domain separation (`noSep`, where a leaf hashes as a node), a
checkpoint whose size is not its history's length passes (`accepts_iff_prefixOf_cp.drop_ha`). In
the bridge, `Wf` (size = history length) is what stands in for domain separation.

## Theorems

| Brief item | Lean | Hypotheses |
|---|---|---|
| (1) consistency soundness | `consistency_sound`: an accepted proof for `(|Dm|, MTH Dm)` against `(|Dn|, MTH Dn)` gives `Dm = Dn.take |Dm|` (so `|Dm| ≤ |Dn|`; `m = 0` and `m = n`, Azul's special cases, are covered) | `LeafInj`, `NodeInj` |
| (2) consistency completeness | `consistency_complete` (Azul's convention, every `m ≤ n`), `rfcProof_complete` (RFC 6962's `PROOF`, `0 < m ≤ n`) | none |
| (3) inclusion soundness, completeness | `inclusion_sound` (an accepted proof of `(i, leaf d)` against `(|Dn|, MTH Dn)` gives `Dn[i]? = some d`, so `i < |Dn|`), `inclusion_complete` (`PATH(i, Dn)` is accepted) | `LeafInj`, `NodeInj`; none |
| (4) the bridge | `accepts_iff_prefixOf` (histories: a proof from `cpOf a` to `cpOf b` is accepted iff `prefixOf (cpOf a) (cpOf b)`), `accepts_iff_prefixOf_cp` (well-formed `Cp`s), `accepts_iff_consistent` (the model's `consistent`), `accepts_iff_prefixOf_of_collisionFree` (the bundled model) | `LeafInj`, `NodeInj`, `Wf` |

`consistency_iff` and `inclusion_iff` state (1)–(3) as equivalences over any leaf type.

## How the proofs go

The verifiers walk the tree bottom-up, one level per right shift; RFC 6962's definitions are
top-down. `pair` maps a level's hashes to the level above, and `mth_pair` says the tree hash is
the same at every level, so each verifier is proved by induction on the levels, with no separate
recursive verifier: at each level, the loop's state is a node of the level (`inclusionLoop_sound`,
`inclusionLoop_complete`, `consistencyLoop_sound`, `consistencyLoop_complete`). On the
definitions' side, `path_step`, `subproof_pair` and `subproof_odd` express `PATH` and `SUBPROOF`
level by level: a consistency proof is, after the shifts over the trailing ones of `m − 1`, the
old tree's last full node (omitted when it is the whole old tree) followed by that node's
audit path in the new tree.

Core Lean and `Std` only, no Mathlib. Every theorem depends on `propext` and `Quot.sound` only
(`AxiomCheck.lean`); `natLawfulBEq` keeps `Nat`'s `==` lemmas off `Classical.choice`.
-/

namespace ProvenanceLedger.Merkle

/-- `Nat`'s `==` is lawful without `Classical.choice`. (The instance found by default goes through
`Std`'s `Ord` instances, which use it; this keeps the proofs on `propext` and `Quot.sound`.) -/
scoped instance (priority := high) natLawfulBEq : LawfulBEq Nat where
  eq_of_beq h := Nat.eq_of_beq_eq_true h
  rfl {a} := Nat.beq_refl a

scoped instance (priority := high) natReflBEq : ReflBEq Nat := natLawfulBEq.toReflBEq

/-! ## The hash model -/

/-- A hash model: the empty-tree hash, the leaf hash and the interior-node hash of RFC 6962 §2.1
(`SHA-256()`, `SHA-256(0x00 ‖ d)` and `SHA-256(0x01 ‖ l ‖ r)`), over leaves `α` and hashes
`β`. -/
structure HashModel (α β : Type) where
  empty : β
  leaf : α → β
  node : β → β → β

namespace HashModel

variable {α β : Type} (H : HashModel α β)

/-- `leaf` is injective. -/
def LeafInj : Prop := ∀ ⦃a b : α⦄, H.leaf a = H.leaf b → a = b

/-- `node` is injective in both arguments together. -/
def NodeInj : Prop := ∀ ⦃x y x' y' : β⦄, H.node x y = H.node x' y' → x = x' ∧ y = y'

/-- What RFC 6962's `0x00` / `0x01` domain separation gives once collisions are excluded (SPEC §6
A-hash). The theorems below use only `leafInj` and `nodeInj`; see the module doc. -/
structure CollisionFree : Prop where
  leafInj : H.LeafInj
  nodeInj : H.NodeInj
  leaf_ne_node : ∀ a x y, H.leaf a ≠ H.node x y
  empty_ne_leaf : ∀ a, H.empty ≠ H.leaf a
  empty_ne_node : ∀ x y, H.empty ≠ H.node x y

/-- The same model one level up: its leaves are hashes, and a leaf is its own hash. The proofs
work on lists of hashes (a tree's nodes at one level) through this model. -/
def lift : HashModel β β := ⟨H.empty, id, H.node⟩

end HashModel

/-- The free algebra of hashes: a term records how it was built. -/
inductive Term (α : Type) where
  | empty
  | leaf (a : α)
  | node (l r : Term α)
  deriving DecidableEq, Repr

/-- The free hash model: every hash is its own construction. -/
def Term.model (α : Type) : HashModel α (Term α) := ⟨.empty, .leaf, .node⟩

/-- The free model satisfies every hypothesis of the hash model. -/
theorem Term.collisionFree (α : Type) : (Term.model α).CollisionFree where
  leafInj _ _ h := Term.leaf.inj h
  nodeInj _ _ _ _ h := Term.node.inj h
  leaf_ne_node _ _ _ h := by cases h
  empty_ne_leaf _ h := by cases h
  empty_ne_node _ _ h := by cases h

/-! ## The Merkle tree hash (RFC 6962 §2.1) -/

/-- RFC 6962's `k`, the largest power of two less than `n` (for `n ≥ 2`), computed as Azul's
`maxpow2(n).0`: `1 << ilog2(n - 1)`. -/
def maxPow2 (n : Nat) : Nat := 1 <<< (n - 1).log2

theorem maxPow2_eq_pow (n : Nat) : maxPow2 n = 2 ^ (n - 1).log2 := Nat.one_shiftLeft _

theorem maxPow2_pos (n : Nat) : 0 < maxPow2 n := by
  rw [maxPow2_eq_pow]; exact Nat.two_pow_pos _

theorem maxPow2_lt {n : Nat} (h : 2 ≤ n) : maxPow2 n < n := by
  rw [maxPow2_eq_pow]; have := Nat.log2_self_le (n := n - 1) (by omega); omega

theorem le_two_mul_maxPow2 (n : Nat) : n ≤ 2 * maxPow2 n := by
  rw [maxPow2_eq_pow]; have := Nat.lt_log2_self (n := n - 1)
  rw [Nat.pow_succ] at this; omega

/-- `maxPow2 n` is the power of two `k` with `k < n ≤ 2k`. -/
theorem maxPow2_eq {n j : Nat} (h1 : 2 ^ j < n) (h2 : n ≤ 2 * 2 ^ j) : maxPow2 n = 2 ^ j := by
  rw [maxPow2_eq_pow]
  have hn : n - 1 ≠ 0 := by have := Nat.two_pow_pos j; omega
  have a : j ≤ (n - 1).log2 := (Nat.le_log2 hn).2 (by omega)
  have b : (n - 1).log2 < j + 1 := (Nat.log2_lt hn).2 (by rw [Nat.pow_succ]; omega)
  rw [show (n - 1).log2 = j by omega]

/-- One level up, the split point halves: for `n ≥ 3`, `maxPow2 n` is even and
`maxPow2 ⌈n/2⌉ = maxPow2 n / 2`. -/
theorem maxPow2_half {n : Nat} (h : 3 ≤ n) :
    maxPow2 n % 2 = 0 ∧ maxPow2 ((n + 1) / 2) = maxPow2 n / 2 := by
  have e := maxPow2_eq_pow n
  have h1 := maxPow2_lt (n := n) (by omega)
  have h2 := le_two_mul_maxPow2 n
  have hj : (n - 1).log2 ≠ 0 := by
    intro h0; rw [h0, Nat.pow_zero] at e; omega
  obtain ⟨j, hj⟩ : ∃ j, (n - 1).log2 = j + 1 := ⟨(n - 1).log2 - 1, by omega⟩
  rw [hj, Nat.pow_succ] at e
  have := maxPow2_eq (n := (n + 1) / 2) (j := j) (by omega) (by omega)
  exact ⟨by omega, by omega⟩

/-- `MTH`, RFC 6962 §2.1: `MTH({}) = empty`, `MTH({d}) = leaf d`, and for `n > 1`,
`MTH(D[n]) = node (MTH(D[0:k])) (MTH(D[k:n]))` with `k` the largest power of two less than `n`. -/
def mth {α β : Type} (H : HashModel α β) : List α → β
  | [] => H.empty
  | [d] => H.leaf d
  | d :: e :: rest =>
    H.node (mth H ((d :: e :: rest).take (maxPow2 (rest.length + 2))))
      (mth H ((d :: e :: rest).drop (maxPow2 (rest.length + 2))))
termination_by D => D.length
decreasing_by
  · have := maxPow2_lt (n := rest.length + 2) (by omega); simp; omega
  · have := maxPow2_pos (rest.length + 2); simp; omega

/-! ## Proofs (RFC 6962 §2.1.1, §2.1.2) -/

/-- `PATH(m, D[n])`, the audit path of leaf `m` (RFC 6962 §2.1.1): `PATH(0, {d0}) = {}`, and
for `n > 1`, `PATH(m, D[n]) = PATH(m, D[0:k]) : MTH(D[k:n])` if `m < k`, else
`PATH(m - k, D[k:n]) : MTH(D[0:k])`. (RFC 6962 defines it for `m < n` only.) -/
def path {α β : Type} (H : HashModel α β) (m : Nat) (D : List α) : List β :=
  if _h : D.length ≤ 1 then [] else
  if m < maxPow2 D.length then
    path H m (D.take (maxPow2 D.length)) ++ [mth H (D.drop (maxPow2 D.length))]
  else
    path H (m - maxPow2 D.length) (D.drop (maxPow2 D.length)) ++
      [mth H (D.take (maxPow2 D.length))]
termination_by D.length
decreasing_by
  · have := maxPow2_lt (n := D.length) (by omega); simp; omega
  · have := maxPow2_pos D.length; simp; omega

/-- `SUBPROOF(m, D[n], b)` (RFC 6962 §2.1.2): `SUBPROOF(m, D[m], true) = {}`,
`SUBPROOF(m, D[m], false) = {MTH(D[m])}`, and for `m < n`,
`SUBPROOF(m, D[n], b) = SUBPROOF(m, D[0:k], b) : MTH(D[k:n])` if `m ≤ k`, else
`SUBPROOF(m - k, D[k:n], false) : MTH(D[0:k])`. (RFC 6962 defines it for `0 < m ≤ n` only.) -/
def subproof {α β : Type} (H : HashModel α β) (m : Nat) (D : List α) (b : Bool) : List β :=
  if m = D.length then (if b then [] else [mth H D]) else
  if _h : D.length ≤ 1 then [] else
  if m ≤ maxPow2 D.length then
    subproof H m (D.take (maxPow2 D.length)) b ++ [mth H (D.drop (maxPow2 D.length))]
  else
    subproof H (m - maxPow2 D.length) (D.drop (maxPow2 D.length)) false ++
      [mth H (D.take (maxPow2 D.length))]
termination_by D.length
decreasing_by
  · have := maxPow2_lt (n := D.length) (by omega); simp; omega
  · have := maxPow2_pos D.length; simp; omega

/-- `PROOF(m, D[n]) = SUBPROOF(m, D[n], true)` (RFC 6962 §2.1.2). -/
def rfcProof {α β : Type} (H : HashModel α β) (m : Nat) (D : List α) : List β :=
  subproof H m D true

/-- Azul's `consistency_proof(n, m, _)`: the empty proof for `m = 0` (its empty-subtree case),
RFC 6962's `PROOF(m, D[n])` otherwise. -/
def consistencyProof {α β : Type} (H : HashModel α β) (m : Nat) (D : List α) : List β :=
  if m = 0 then [] else rfcProof H m D

/-! ## The verifiers, ported from Azul's `tlog_core`

Each Rust `while` loop is a structurally recursive function, and the `for` loop over the proof is
a recursion on the list. Rust's `u64` is `Nat` here: the verifiers only shift right, compare, and
subtract where Rust has checked the subtraction cannot underflow, so no `u64` arithmetic in them
wraps, and `Nat` changes nothing for sizes below `2^64`. -/

/-- `lsb_set(i)`: `(i & 1) == 1`. -/
def lsbSet (i : Nat) : Bool := i &&& 1 == 1

/-- `evaluate_subtree_inclusion_proof`'s inner loop
`while !lsb_set(f_n) { f_n >>= 1; s_n >>= 1; }`. The Rust loop runs forever at `f_n = 0`; the
verifier never reaches it there (it enters with `f_n = s_n ≠ 0` or `f_n` odd), and this function
stops instead, so that it is total. -/
def shiftUntilLsbF (fn sn : Nat) : Nat × Nat :=
  if _h : fn = 0 then (fn, sn)
  else if lsbSet fn then (fn, sn) else shiftUntilLsbF (fn >>> 1) (sn >>> 1)
termination_by fn
decreasing_by rw [Nat.shiftRight_eq_div_pow]; omega

/-- `evaluate_subtree_inclusion_proof`'s `for p in proof` loop (step 4), on the state
`(f_n, s_n, r)`, followed by step 5; `none` is `Err(InvalidProof)`, and `some r` is the derived
hash. -/
def inclusionLoop {α β : Type} (H : HashModel α β) :
    List β → Nat → Nat → β → Option β
  -- 5. If `s_n` is not zero, fail proof evaluation. 6. Return `r`.
  | [], _, sn, r => if sn = 0 then some r else none
  | p :: proof, fn, sn, r =>
    -- 4.1. If `s_n` is 0, then stop the iteration and fail proof evaluation.
    if sn = 0 then none
    -- 4.2. If `LSB(f_n)` is set, or if `f_n` is equal to `s_n`, then:
    else if lsbSet fn || fn == sn then
      -- set `r` to `node p r`, and until `LSB(f_n)` is set, right-shift `f_n` and `s_n`;
      let r := H.node p r
      let (fn, sn) := shiftUntilLsbF fn sn
      -- 4.3. Finally, right-shift both `f_n` and `s_n` one time.
      inclusionLoop H proof (fn >>> 1) (sn >>> 1) r
    -- Otherwise set `r` to `node r p`; 4.3.
    else inclusionLoop H proof (fn >>> 1) (sn >>> 1) (H.node r p)

/-- `evaluate_subtree_inclusion_proof(proof, [lo, hi), leaf_index, leaf_hash)`: `some` the derived
subtree hash, or `none` for `Err(InvalidProof)`. The validity of `[lo, hi)` is Azul's `Subtree`
type invariant; it is not checked here (the verifier below passes `[0, tree_size)`, which Azul's
`Subtree::new` always accepts). -/
def evaluateSubtreeInclusion {α β : Type} (H : HashModel α β) (proof : List β) (lo hi : Nat)
    (leafIndex : Nat) (leafHash : β) : Option β :=
  -- 1. `leaf_index.checked_sub(lo)`, and `index < tree_size`.
  if leafIndex < lo then none else
  let index := leafIndex - lo
  let treeSize := hi - lo
  if treeSize ≤ index then none else
  -- 2.–6.
  inclusionLoop H proof index (treeSize - 1) leafHash

/-- `verify_inclusion_proof(proof, tree_size, root_hash, leaf_index, leaf_hash)`: evaluate over
the subtree `[0, tree_size)` and compare with `root_hash`. `true` is `Ok(())`. -/
def verifyInclusion {α β : Type} [DecidableEq β] (H : HashModel α β) (proof : List β)
    (treeSize : Nat) (rootHash : β) (leafIndex : Nat) (leafHash : β) : Bool :=
  match evaluateSubtreeInclusion H proof 0 treeSize leafIndex leafHash with
  | some r => r == rootHash
  | none => false

/-- `verify_subtree_consistency_proof`'s `while f_n != s_n { f_n >>= 1; s_n >>= 1; t_n >>= 1; }`
(the `s_n == t_n` case). -/
def shiftUntilEq (fn sn tn : Nat) : Nat × Nat × Nat :=
  if _h : fn ≠ sn then shiftUntilEq (fn >>> 1) (sn >>> 1) (tn >>> 1) else (fn, sn, tn)
termination_by fn + sn
decreasing_by simp only [Nat.shiftRight_eq_div_pow]; omega

/-- `while lsb_set(s_n) && f_n != s_n { … }` (the `s_n ≠ t_n` case). -/
def shiftWhileLsb (fn sn tn : Nat) : Nat × Nat × Nat :=
  if _h : lsbSet sn && fn != sn then shiftWhileLsb (fn >>> 1) (sn >>> 1) (tn >>> 1)
  else (fn, sn, tn)
termination_by sn
decreasing_by
  simp only [lsbSet, Bool.and_eq_true, beq_iff_eq, Nat.and_one_is_mod] at _h
  simp only [Nat.shiftRight_eq_div_pow]; omega

/-- The loop's `while !lsb_set(s_n) { … }`. As for `shiftUntilLsbF`, the Rust loop runs forever
at `s_n = 0`, which the verifier never reaches (it enters with `s_n = t_n ≠ 0` or `s_n` odd);
this function stops there. -/
def shiftUntilLsbS (fn sn tn : Nat) : Nat × Nat × Nat :=
  if _h : sn = 0 then (fn, sn, tn)
  else if lsbSet sn then (fn, sn, tn) else shiftUntilLsbS (fn >>> 1) (sn >>> 1) (tn >>> 1)
termination_by sn
decreasing_by rw [Nat.shiftRight_eq_div_pow]; omega

/-- `verify_subtree_consistency_proof`'s `for &c in proof.iter().skip(proof_offset)` loop, on the
state `(f_n, s_n, t_n, f_r, s_r)`, followed by the final check that `t_n` is `0`; `none` is
`Err(InvalidProof)`, and `some (f_r, s_r)` is the state after the loop, for the final comparisons
with the subtree hash and the root hash. -/
def consistencyLoop {α β : Type} (H : HashModel α β) :
    List β → Nat → Nat → Nat → β → β → Option (β × β)
  | [], _, _, tn, fr, sr => if tn = 0 then some (fr, sr) else none
  | c :: proof, fn, sn, tn, fr, sr =>
    -- If `t_n` is `0`, then stop the iteration and fail the proof verification.
    if tn = 0 then none
    -- If `LSB(s_n)` is set, or if `s_n` is equal to `t_n`, then:
    else if lsbSet sn || sn == tn then
      -- if `f_n < s_n`, set `f_r` to `node c f_r`; set `s_r` to `node c s_r`;
      let fr := if fn < sn then H.node c fr else fr
      let sr := H.node c sr
      -- until `LSB(s_n)` is set, right-shift `f_n`, `s_n` and `t_n` equally.
      let (fn, sn, tn) := shiftUntilLsbS fn sn tn
      -- Right-shift `f_n`, `s_n` and `t_n` once more.
      consistencyLoop H proof (fn >>> 1) (sn >>> 1) (tn >>> 1) fr sr
    -- Otherwise set `s_r` to `node s_r c`; right-shift once more.
    else consistencyLoop H proof (fn >>> 1) (sn >>> 1) (tn >>> 1) fr (H.node sr c)

/-- `verify_subtree_consistency_proof` from the shifts on: the shifted state `(f_n, s_n, t_n)`,
the proof, the subtree hash and the root hash. -/
def consistencyFrom {α β : Type} [DecidableEq β] (H : HashModel α β) (proof : List β)
    (st : Nat × Nat × Nat) (subtreeHash rootHash : β) : Bool :=
  -- If `f_n` is `s_n`, set `f_r` and `s_r` to the subtree hash; otherwise remove the first
  -- value of `proof` (failing if there is none) and set `f_r` and `s_r` to it.
  let start : Option (β × List β) :=
    if st.1 = st.2.1 then some (subtreeHash, proof)
    else match proof with
      | [] => none
      | c :: rest => some (c, rest)
  match start with
  | none => false
  | some (r, rest) =>
    match consistencyLoop H rest st.1 st.2.1 st.2.2 r r with
    | none => false
    -- `t_n == 0` (checked in `consistencyLoop`) `&& f_r == subtree_hash && s_r == root_hash`
    | some (fr, sr) => fr == subtreeHash && sr == rootHash

/-- `verify_subtree_consistency_proof(proof, n, root_hash, [start, end), subtree_hash)`. The
validity of `[start, end)` is Azul's `Subtree` type invariant, not checked here (the verifier
below passes `[0, m)`, which Azul's `Subtree::new` always accepts). -/
def verifySubtreeConsistency {α β : Type} [DecidableEq β] (H : HashModel α β) (proof : List β)
    (n : Nat) (rootHash : β) (start end_ : Nat) (subtreeHash : β) : Bool :=
  -- `end <= n`
  if n < end_ then false
  -- The empty subtree.
  else if start = end_ then
    proof.isEmpty && subtreeHash == H.empty && (n != 0 || rootHash == H.empty)
  else
    -- Set `f_n` to `start`, `s_n` to `end - 1`, and `t_n` to `n - 1`; if `s_n` is `t_n`, shift
    -- until `f_n` is `s_n`; otherwise shift while `LSB(s_n)` is set and `f_n` is not `s_n`.
    let st := if end_ - 1 = n - 1 then shiftUntilEq start (end_ - 1) (n - 1)
      else shiftWhileLsb start (end_ - 1) (n - 1)
    consistencyFrom H proof st subtreeHash rootHash

/-- `verify_consistency_proof(proof, n, root_hash, m, m_hash)`: Azul's `m = 0` case, then the
subtree `[0, m)`. `true` is `Ok(())`. -/
def verifyConsistency {α β : Type} [DecidableEq β] (H : HashModel α β) (proof : List β)
    (n : Nat) (rootHash : β) (m : Nat) (mHash : β) : Bool :=
  if m = 0 then proof.isEmpty && mHash == H.empty && !(n == 0 && rootHash != H.empty)
  else verifySubtreeConsistency H proof n rootHash 0 m mHash

/-! ## One level up: `pair`

The verifiers walk the tree bottom-up, one level per right shift; RFC 6962's definitions are
top-down. `pair` is the bridge: it maps a level's hashes to the level above (`[a, b, c] ↦
[node a b, c]`; a last unpaired hash moves up unchanged), and `mth_pair` says the tree hash is the
same at every level. -/

section Pair

variable {α β : Type} (H : HashModel α β)

/-- The level above: adjacent hashes paired, a last odd one carried up. -/
def pair : List β → List β
  | a :: b :: r => H.node a b :: pair r
  | l => l

/-- The tree hash of a level's hashes: `MTH` over the lifted model. -/
abbrev tree (L : List β) : β := mth H.lift L

theorem shr1 (n : Nat) : n >>> 1 = n / 2 := by simp [Nat.shiftRight_eq_div_pow]

theorem lsbSet_iff (n : Nat) : lsbSet n = true ↔ n % 2 = 1 := by
  simp [lsbSet, Nat.and_one_is_mod]

theorem lsbSet_false (n : Nat) : lsbSet n = false ↔ n % 2 = 0 := by
  have := lsbSet_iff n; cases h : lsbSet n <;> simp_all <;> omega

theorem length_pair (L : List β) : (pair H L).length = (L.length + 1) / 2 := by
  fun_induction pair H L with
  | case1 a b r ih => simp [ih]; omega
  | case2 l h =>
    match l, h with
    | [], _ => simp
    | [_], _ => simp
    | _ :: _ :: _, h => exact absurd rfl (h _ _ _)

theorem pair_append {L₁ : List β} (L₂ : List β) (h : L₁.length % 2 = 0) :
    pair H (L₁ ++ L₂) = pair H L₁ ++ pair H L₂ := by
  induction L₁ using pair.induct with
  | case1 a b r ih => simp [pair]; exact ih (by simp at h; omega)
  | case2 l hl =>
    match l, hl with
    | [], _ => rfl
    | [_], _ => simp at h
    | _ :: _ :: _, hl => exact absurd rfl (hl _ _ _)

theorem take_pair (L : List β) (j : Nat) : (pair H L).take j = pair H (L.take (2 * j)) := by
  induction L using pair.induct generalizing j with
  | case1 a b r ih =>
    cases j with
    | zero => simp [pair]
    | succ j => simp [pair, show 2 * (j + 1) = 2 * j + 2 by omega, ih]
  | case2 l hl =>
    match l, hl with
    | [], _ => simp [pair]
    | [_], _ =>
      cases j with
      | zero => simp [pair]
      | succ j => simp [pair, show 2 * (j + 1) = 2 * j + 1 + 1 by omega]
    | _ :: _ :: _, hl => exact absurd rfl (hl _ _ _)

theorem drop_pair (L : List β) (j : Nat) : (pair H L).drop j = pair H (L.drop (2 * j)) := by
  induction L using pair.induct generalizing j with
  | case1 a b r ih =>
    cases j with
    | zero => simp
    | succ j => simp [pair, show 2 * (j + 1) = 2 * j + 2 by omega, ih]
  | case2 l hl =>
    match l, hl with
    | [], _ => simp [pair]
    | [_], _ =>
      cases j with
      | zero => simp [pair]
      | succ j => simp [pair, show 2 * (j + 1) = 2 * j + 1 + 1 by omega]
    | _ :: _ :: _, hl => exact absurd rfl (hl _ _ _)

/-- A full pair moves up as a node. -/
theorem getElem?_pair {L : List β} {i : Nat} {a b : β} (ha : L[2 * i]? = some a)
    (hb : L[2 * i + 1]? = some b) : (pair H L)[i]? = some (H.node a b) := by
  induction L using pair.induct generalizing i with
  | case1 x y r ih =>
    cases i with
    | zero => simp_all [pair]
    | succ i =>
      simp only [pair, List.getElem?_cons_succ]
      exact ih (by simpa [show 2 * (i + 1) = 2 * i + 1 + 1 by omega] using ha)
        (by simpa [show 2 * (i + 1) + 1 = 2 * i + 1 + 1 + 1 by omega] using hb)
  | case2 l hl =>
    match l, hl with
    | [], _ => simp at ha
    | [_], _ => simp at hb
    | _ :: _ :: _, hl => exact absurd rfl (hl _ _ _)

/-- A last unpaired hash moves up unchanged. -/
theorem getElem?_pair_last {L : List β} {i : Nat} (h : L.length = 2 * i + 1) :
    (pair H L)[i]? = L[2 * i]? := by
  induction L using pair.induct generalizing i with
  | case1 x y r ih =>
    cases i with
    | zero => simp only [List.length_cons] at h; exact (by omega : False).elim
    | succ i =>
      simp only [pair, List.getElem?_cons_succ, show 2 * (i + 1) = 2 * i + 1 + 1 by omega]
      exact ih (by simp only [List.length_cons] at h; omega)
  | case2 l hl =>
    match l, hl with
    | [], _ => simp only [List.length_nil] at h; exact (by omega : False).elim
    | [_], _ => obtain rfl : i = 0 := by simp only [List.length_cons, List.length_nil] at h; omega
                rfl
    | _ :: _ :: _, hl => exact absurd rfl (hl _ _ _)

theorem getElem?_pair_half {K : List β} {u : Nat} (hK : K.length = u + 1) (hu : u % 2 = 0) :
    (pair H K)[u / 2]? = K[u]? := by
  rw [getElem?_pair_last H (by omega), show 2 * (u / 2) = u by omega]

/-- `pair` is injective on lists of one length. -/
theorem pair_inj (hn : H.NodeInj) {A B : List β} (hl : A.length = B.length)
    (h : pair H A = pair H B) : A = B := by
  induction A using pair.induct generalizing B with
  | case1 a b r ih =>
    match B, hl, h with
    | a' :: b' :: r', hl, h =>
      simp only [pair, List.cons.injEq] at h
      obtain ⟨e1, e2⟩ := hn h.1
      rw [e1, e2, ih (by simp at hl; omega) h.2]
  | case2 l hl' =>
    match l, hl', B, hl, h with
    | [], _, [], _, _ => rfl
    | [_], _, [_], _, h => simpa [pair] using h
    | _ :: _ :: _, hl', _, _, _ => exact absurd rfl (hl' _ _ _)

theorem mth_nil : mth H ([] : List α) = H.empty := by simp [mth]

theorem mth_single (d : α) : mth H [d] = H.leaf d := by simp [mth]

theorem mth_split {D : List α} (h : 2 ≤ D.length) :
    mth H D = H.node (mth H (D.take (maxPow2 D.length))) (mth H (D.drop (maxPow2 D.length))) := by
  match D, h with
  | d :: e :: rest, _ => rw [mth]; simp

/-- `MTH` over leaves is the tree hash of the leaf hashes. -/
theorem mth_map (D : List α) : mth H D = tree H (D.map H.leaf) := by
  induction h : D.length using Nat.strongRecOn generalizing D with
  | _ n ih =>
    match D with
    | [] => simp [mth, HashModel.lift]
    | [d] => simp [mth, HashModel.lift]
    | d :: e :: rest =>
      generalize hD : d :: e :: rest = D at *
      have h2 : 2 ≤ D.length := by subst hD; simp
      have hk := maxPow2_lt h2
      have hk0 := maxPow2_pos D.length
      rw [tree, mth_split H h2, mth_split H.lift (D := D.map H.leaf) (by simp; omega)]
      simp only [List.length_map, ← List.map_take, ← List.map_drop]
      rw [ih (D.take _).length (by simp; omega) _ rfl, ih (D.drop _).length (by simp; omega) _ rfl]
      rfl

/-- The tree hash is the same one level up. -/
theorem mth_pair (L : List β) : tree H (pair H L) = tree H L := by
  induction h : L.length using Nat.strongRecOn generalizing L with
  | _ n ih =>
    match L with
    | [] => rfl
    | [_] => rfl
    | [a, b] =>
      simp [pair, tree, mth, maxPow2, HashModel.lift]
    | a :: b :: c :: rest =>
      have h3 : 3 ≤ (a :: b :: c :: rest).length := by simp
      obtain ⟨hev, hhalf⟩ := maxPow2_half h3
      have hk := maxPow2_lt (n := (a :: b :: c :: rest).length) (by omega)
      have h2k := le_two_mul_maxPow2 (a :: b :: c :: rest).length
      generalize hL : a :: b :: c :: rest = L at *
      have hlp := length_pair H L
      rw [tree, tree, mth_split H.lift (D := L) (by omega),
        mth_split H.lift (D := pair H L) (by omega), hlp,
        hhalf, take_pair, drop_pair, show 2 * (maxPow2 L.length / 2) = maxPow2 L.length by omega]
      have hk0 := maxPow2_pos L.length
      have i1 := ih (L.take (maxPow2 L.length)).length (by simp; omega) _ rfl
      have i2 := ih (L.drop (maxPow2 L.length)).length (by simp; omega) _ rfl
      simp only [tree] at i1 i2
      rw [i1, i2]

/-- The tree hash is injective on lists of one length. -/
theorem tree_inj (hn : H.NodeInj) {A B : List β} (hl : A.length = B.length)
    (h : tree H A = tree H B) : A = B := by
  induction hA : A.length using Nat.strongRecOn generalizing A B with
  | _ n ih =>
    match A, B, hl with
    | [], [], _ => rfl
    | [a], [b], _ => simpa [tree, mth, HashModel.lift] using h
    | a :: a' :: r, b :: b' :: r', hl =>
      generalize hA' : a :: a' :: r = A at *
      generalize hB' : b :: b' :: r' = B at *
      have h2 : 2 ≤ A.length := by subst hA'; simp
      have h2' : 2 ≤ B.length := by omega
      rw [tree, tree, mth_split H.lift (D := A) h2, mth_split H.lift (D := B) h2', hl] at h
      obtain ⟨e1, e2⟩ := hn h
      have hk := maxPow2_lt (n := B.length) (by omega)
      have hk0 := maxPow2_pos B.length
      have t1 := ih (A.take (maxPow2 B.length)).length (by simp; omega) (by simp; omega) e1 rfl
      have t2 := ih (A.drop (maxPow2 B.length)).length (by simp; omega) (by simp; omega) e2 rfl
      calc A = A.take (maxPow2 B.length) ++ A.drop (maxPow2 B.length) :=
            (List.take_append_drop _ _).symm
        _ = B.take (maxPow2 B.length) ++ B.drop (maxPow2 B.length) := by rw [t1, t2]
        _ = B := List.take_append_drop _ _
    | [], _ :: _, hl =>
      simp only [List.length_cons, List.length_nil] at hl; exact (by omega : False).elim
    | _ :: _, [], hl =>
      simp only [List.length_cons, List.length_nil] at hl; exact (by omega : False).elim
    | [_], _ :: _ :: _, hl =>
      simp only [List.length_cons, List.length_nil] at hl; exact (by omega : False).elim
    | _ :: _ :: _, [_], hl =>
      simp only [List.length_cons, List.length_nil] at hl; exact (by omega : False).elim

end Pair

/-! ## The audit path, level by level -/

section Path

variable {α β : Type} (H : HashModel α β)

theorem path_short {m : Nat} {D : List α} (h : D.length ≤ 1) : path H m D = [] := by
  rw [path]; simp [h]

theorem path_eq {m : Nat} {D : List α} (h : 2 ≤ D.length) :
    path H m D = if m < maxPow2 D.length then
      path H m (D.take (maxPow2 D.length)) ++ [mth H (D.drop (maxPow2 D.length))]
    else path H (m - maxPow2 D.length) (D.drop (maxPow2 D.length)) ++
      [mth H (D.take (maxPow2 D.length))] := by
  rw [path]; simp [show ¬ D.length ≤ 1 by omega]

/-- `PATH` over leaves is `PATH` over their hashes. -/
theorem path_map (m : Nat) (D : List α) : path H m D = path H.lift m (D.map H.leaf) := by
  induction h : D.length using Nat.strongRecOn generalizing m D with
  | _ n ih =>
    by_cases h1 : D.length ≤ 1
    · rw [path_short H h1, path_short H.lift (by simpa using h1)]
    · have h2 : 2 ≤ D.length := by omega
      have hk := maxPow2_lt h2
      have hk0 := maxPow2_pos D.length
      rw [path_eq H h2, path_eq H.lift (by simpa using h2)]
      simp only [List.length_map, ← List.map_take, ← List.map_drop]
      split
      · rw [ih (D.take _).length (by simp; omega) _ _ rfl, mth_map H (D.drop _)]
      · rw [ih (D.drop _).length (by simp; omega) _ _ rfl, mth_map H (D.take _)]

/-- The sibling at the bottom level of leaf `f`'s path: the left neighbour of an odd `f`, the
right neighbour of an even `f`, none for a last unpaired `f`. -/
def sib (f : Nat) (L : List β) : List β :=
  if f % 2 = 1 then L[f - 1]?.toList else L[f + 1]?.toList

/-- `PATH` bottom-up: the sibling at this level, then the path one level up. -/
theorem path_step {L : List β} {f : Nat} (hf : f < L.length) :
    path H.lift f L = sib f L ++ path H.lift (f / 2) (pair H L) := by
  induction h : L.length using Nat.strongRecOn generalizing L f with
  | _ n ih =>
    by_cases h1 : L.length ≤ 1
    · match L, h1, hf with
      | [x], _, hf =>
        obtain rfl : f = 0 := by simp only [List.length_cons, List.length_nil] at hf; omega
        rfl
    by_cases h2 : L.length = 2
    · match L, h2 with
      | [a, b], _ =>
        have hm : maxPow2 2 = 1 := rfl
        rcases (by simp at hf; omega : f = 0 ∨ f = 1) with rfl | rfl <;>
          simp [path_eq, path_short, hm, sib, pair, mth, HashModel.lift]
    · have h3 : 3 ≤ L.length := by omega
      obtain ⟨hev, hhalf⟩ := maxPow2_half h3
      have hk := maxPow2_lt (n := L.length) (by omega)
      have h2k := le_two_mul_maxPow2 L.length
      have hk0 := maxPow2_pos L.length
      have hlp := length_pair H L
      rw [path_eq H.lift (D := L) (by omega), path_eq H.lift (D := pair H L) (by omega), hlp, hhalf,
        take_pair, drop_pair, show 2 * (maxPow2 L.length / 2) = maxPow2 L.length by omega]
      generalize hK : maxPow2 L.length = k at *
      by_cases hfk : f < k
      · simp only [hfk, show f / 2 < k / 2 by omega, ite_true]
        rw [ih (L.take k).length (by simp; omega) (L := L.take k) (f := f) (by simp; omega) rfl]
        have hs : sib f (L.take k) = sib f L := by
          simp only [sib, List.getElem?_take]
          split
          · simp [show f - 1 < k by omega]
          · simp [show f + 1 < k by omega]
        have hm := mth_pair H (L.drop k)
        simp only [tree] at hm
        rw [hs, hm, List.append_assoc]
      · simp only [hfk, show ¬ f / 2 < k / 2 by omega, ite_false]
        have hm := mth_pair H (L.take k)
        simp only [tree] at hm
        by_cases hd : L.length - k = 1
        · have hd1 : (L.drop k).length ≤ 1 := by simp; omega
          have hd2 : (pair H (L.drop k)).length ≤ 1 := by rw [length_pair]; omega
          have hs : sib f L = [] := by
            simp [sib, show f % 2 = 0 by omega, show L.length ≤ f + 1 by omega]
          rw [path_short _ hd1, path_short _ hd2, hs, hm]; rfl
        · rw [ih (L.drop k).length (by simp; omega) (L := L.drop k) (f := f - k) (by simp; omega)
            rfl]
          have hs : sib (f - k) (L.drop k) = sib f L := by
            simp only [sib, List.getElem?_drop, show (f - k) % 2 = f % 2 by omega]
            split
            · rw [show k + (f - k - 1) = f - 1 by omega]
            · rw [show k + (f - k + 1) = f + 1 by omega]
          rw [hs, show (f - k) / 2 = f / 2 - k / 2 by omega, hm]; simp

end Path

/-! ## Inclusion: the verifier walks the audit path up the levels -/

section Inclusion

variable {α β : Type} (H : HashModel α β)

theorem inclusionLoop_nil (f s : Nat) (r : β) :
    inclusionLoop H [] f s r = if s = 0 then some r else none := rfl

theorem inclusionLoop_zero (c : β) (p : List β) (f : Nat) (r : β) :
    inclusionLoop H (c :: p) f 0 r = none := by simp [inclusionLoop]

/-- An odd `f`: the sibling is on the left. -/
theorem inclusionLoop_odd {c : β} {p : List β} {f s : Nat} {r : β} (hs : s ≠ 0)
    (hf : f % 2 = 1) :
    inclusionLoop H (c :: p) f s r = inclusionLoop H p (f / 2) (s / 2) (H.node c r) := by
  have hl : lsbSet f = true := (lsbSet_iff f).2 hf
  have hsh : shiftUntilLsbF f s = (f, s) := by rw [shiftUntilLsbF]; simp [hl]
  simp [inclusionLoop, hs, hl, hsh, shr1]

/-- An even `f` short of `s`: the sibling is on the right. -/
theorem inclusionLoop_right {c : β} {p : List β} {f s : Nat} {r : β} (hs : s ≠ 0)
    (hf : f % 2 = 0) (hfs : f ≠ s) :
    inclusionLoop H (c :: p) f s r = inclusionLoop H p (f / 2) (s / 2) (H.node r c) := by
  have hl : lsbSet f = false := (lsbSet_false f).2 hf
  simp [inclusionLoop, hs, hl, hfs, shr1]

/-- An even `f = s` is the last node of its level, unpaired: it moves up unchanged, and the
verifier is the same one level up. -/
theorem inclusionLoop_even {p : List β} {f s : Nat} {r : β} (hf : f % 2 = 0) (hfs : f = s) :
    inclusionLoop H p f s r = inclusionLoop H p (f / 2) (s / 2) r := by
  subst hfs
  by_cases hs : f = 0
  · subst hs; rfl
  cases p with
  | nil => simp [inclusionLoop, hs, show f / 2 ≠ 0 by omega]
  | cons c p =>
    have hl : lsbSet f = false := (lsbSet_false f).2 hf
    have hsh : shiftUntilLsbF f f = shiftUntilLsbF (f / 2) (f / 2) := by
      rw [shiftUntilLsbF]; simp [hs, hl, shr1]
    simp only [inclusionLoop, hs, show f / 2 ≠ 0 by omega, ite_false, beq_self_eq_true,
      Bool.or_true, ite_true, hsh]

/-- Soundness of the loop, at any level: if it accepts and derives the tree hash of a level `L`
with `s + 1` nodes, then `r` is `L`'s node `f`. -/
theorem inclusionLoop_sound (hn : H.NodeInj) :
    ∀ (s : Nat) (p : List β) (f : Nat) (r : β) (L : List β) (x : β), L.length = s + 1 →
      f ≤ s → inclusionLoop H p f s r = some x → x = tree H L → L[f]? = some r := by
  intro s
  induction s using Nat.strongRecOn with
  | _ s ih =>
    intro p f r L x hL hf hacc hx
    cases p with
    | nil =>
      rw [inclusionLoop_nil] at hacc
      split at hacc
      · subst s
        obtain rfl : f = 0 := by omega
        match L, hL with
        | [a], _ =>
          simp only [Option.some.injEq] at hacc
          rw [hacc, hx, tree, mth_single]; rfl
      · simp at hacc
    | cons c p =>
      by_cases hs : s = 0
      · subst hs; simp [inclusionLoop_zero] at hacc
      have hlp : (pair H L).length = s / 2 + 1 := by rw [length_pair]; omega
      have hx' : x = tree H (pair H L) := by rw [mth_pair, hx]
      by_cases hodd : f % 2 = 1
      · rw [inclusionLoop_odd H hs hodd] at hacc
        have := ih (s / 2) (by omega) p (f / 2) _ (pair H L) x hlp (by omega) hacc hx'
        obtain ⟨a, ha⟩ : ∃ a, L[f - 1]? = some a := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        obtain ⟨b, hb⟩ : ∃ b, L[f]? = some b := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        rw [getElem?_pair H (a := a) (b := b) (by rw [show 2 * (f / 2) = f - 1 by omega]; exact ha)
          (by rw [show 2 * (f / 2) + 1 = f by omega]; exact hb)] at this
        simp only [Option.some.injEq] at this
        rw [hb, (hn this).2]
      by_cases hfs : f = s
      · rw [inclusionLoop_even H (by omega) hfs] at hacc
        have := ih (s / 2) (by omega) _ (f / 2) r (pair H L) x hlp (by omega) hacc hx'
        rw [getElem?_pair_last H (by omega)] at this
        rwa [show 2 * (f / 2) = f by omega] at this
      · rw [inclusionLoop_right H hs (by omega) hfs] at hacc
        have := ih (s / 2) (by omega) p (f / 2) _ (pair H L) x hlp (by omega) hacc hx'
        obtain ⟨a, ha⟩ : ∃ a, L[f]? = some a := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        obtain ⟨b, hb⟩ : ∃ b, L[f + 1]? = some b := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        rw [getElem?_pair H (a := a) (b := b) (by rw [show 2 * (f / 2) = f by omega]; exact ha)
          (by rw [show 2 * (f / 2) + 1 = f + 1 by omega]; exact hb)] at this
        simp only [Option.some.injEq] at this
        rw [ha, (hn this).1]

/-- Completeness of the loop, at any level: the audit path of node `f` of a level `L` derives
`L`'s tree hash. -/
theorem inclusionLoop_complete :
    ∀ (s : Nat) (L : List β) (f : Nat) (r : β), L.length = s + 1 → L[f]? = some r →
      inclusionLoop H (path H.lift f L) f s r = some (tree H L) := by
  intro s
  induction s using Nat.strongRecOn with
  | _ s ih =>
    intro L f r hL hr
    have hf : f < L.length := by
      rcases Nat.lt_or_ge f L.length with h | h
      · exact h
      · simp [List.getElem?_eq_none h] at hr
    by_cases hs : s = 0
    · subst hs
      match L, hL with
      | [a], _ =>
        obtain rfl : f = 0 := by simp at hf; omega
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hr
        subst hr
        rw [path_short _ (by simp)]
        simp [inclusionLoop_nil, tree, mth_single, HashModel.lift]
    have hlp : (pair H L).length = s / 2 + 1 := by rw [length_pair]; omega
    rw [path_step H hf, ← mth_pair]
    by_cases hodd : f % 2 = 1
    · obtain ⟨a, ha⟩ : ∃ a, L[f - 1]? = some a := ⟨_, List.getElem?_eq_getElem (by omega)⟩
      simp only [sib, hodd, ite_true, ha, Option.toList_some, List.singleton_append]
      rw [inclusionLoop_odd H hs hodd]
      exact ih (s / 2) (by omega) _ _ _ hlp
        (getElem?_pair H (by rw [show 2 * (f / 2) = f - 1 by omega]; exact ha)
          (by rw [show 2 * (f / 2) + 1 = f by omega]; exact hr))
    by_cases hfs : f = s
    · have hn : L[f + 1]? = none := List.getElem?_eq_none (by omega)
      simp only [sib, hodd, ite_false, hn, Option.toList_none, List.nil_append]
      rw [inclusionLoop_even H (by omega) hfs]
      exact ih (s / 2) (by omega) _ _ _ hlp
        (by rw [getElem?_pair_last H (by omega), show 2 * (f / 2) = f by omega, hr])
    · obtain ⟨b, hb⟩ : ∃ b, L[f + 1]? = some b := ⟨_, List.getElem?_eq_getElem (by omega)⟩
      simp only [sib, hodd, ite_false, hb, Option.toList_some, List.singleton_append]
      rw [inclusionLoop_right H hs (by omega) hfs]
      exact ih (s / 2) (by omega) _ _ _ hlp
        (getElem?_pair H (by rw [show 2 * (f / 2) = f by omega]; exact hr)
          (by rw [show 2 * (f / 2) + 1 = f + 1 by omega]; exact hb))

end Inclusion

/-! ## Consistency: the verifier walks the old tree's last node up the levels

With `start = 0`, `f_n` is `0` throughout, so `f_n == s_n` is `s_n = 0` and `f_n < s_n` is
`0 < s_n`. At each level, `s_n` and `t_n` index the last node of the old and the new tree; the
loop checks the new tree's audit path of node `s_n`, folding into `f_r` the siblings on the left
(which the old tree shares). -/

section Consistency

variable {α β : Type} (H : HashModel α β)

theorem consistencyLoop_nil (f s t : Nat) (fr sr : β) :
    consistencyLoop H [] f s t fr sr = if t = 0 then some (fr, sr) else none := rfl

theorem consistencyLoop_zero (c : β) (p : List β) (f s : Nat) (fr sr : β) :
    consistencyLoop H (c :: p) f s 0 fr sr = none := by simp [consistencyLoop]

theorem zero_shr1 : (0 : Nat) >>> 1 = 0 := rfl

/-- An odd `s`: the sibling is on the left, in both trees. -/
theorem consistencyLoop_odd {c : β} {p : List β} {s t : Nat} {fr sr : β} (ht : t ≠ 0)
    (hs : s % 2 = 1) :
    consistencyLoop H (c :: p) 0 s t fr sr =
      consistencyLoop H p 0 (s / 2) (t / 2) (H.node c fr) (H.node c sr) := by
  have hl : lsbSet s = true := (lsbSet_iff s).2 hs
  have hsh : shiftUntilLsbS 0 s t = (0, s, t) := by
    rw [shiftUntilLsbS]; simp [hl, show s ≠ 0 by omega]
  simp [consistencyLoop, ht, hl, hsh, shr1, show 0 < s by omega]

/-- An even `s` short of `t`: the sibling is on the right, in the new tree only. -/
theorem consistencyLoop_right {c : β} {p : List β} {s t : Nat} {fr sr : β} (ht : t ≠ 0)
    (hs : s % 2 = 0) (hst : s ≠ t) :
    consistencyLoop H (c :: p) 0 s t fr sr =
      consistencyLoop H p 0 (s / 2) (t / 2) fr (H.node sr c) := by
  have hl : lsbSet s = false := (lsbSet_false s).2 hs
  simp [consistencyLoop, ht, hl, hst, shr1]

/-- An even `s = t` is the last node of both trees' level, unpaired: the verifier is the same
one level up. -/
theorem consistencyLoop_even {p : List β} {s t : Nat} {fr sr : β} (hs : s % 2 = 0)
    (hst : s = t) :
    consistencyLoop H p 0 s t fr sr = consistencyLoop H p 0 (s / 2) (t / 2) fr sr := by
  subst hst
  by_cases ht : s = 0
  · subst ht; rfl
  cases p with
  | nil => simp [consistencyLoop, ht, show s / 2 ≠ 0 by omega]
  | cons c p =>
    have hl : lsbSet s = false := (lsbSet_false s).2 hs
    have hsh : shiftUntilLsbS 0 s s = shiftUntilLsbS 0 (s / 2) (s / 2) := by
      rw [shiftUntilLsbS]; simp [ht, hl, shr1]
    simp only [consistencyLoop, ht, show s / 2 ≠ 0 by omega, ite_false, beq_self_eq_true,
      Bool.or_true, ite_true, hsh, show 0 < s by omega, show 0 < s / 2 by omega]

theorem take_succ_eq {L : List β} {i : Nat} {a : β} (h : L[i]? = some a) :
    L.take (i + 1) = L.take i ++ [a] := by
  rw [List.take_add_one, h]; rfl

/-- Soundness of the loop, at any level: if it accepts, deriving the tree hashes of an old
level `M` (`s + 1` nodes) and a new level `L` (`t + 1` nodes), then `f_r` and `s_r` are their
nodes `s`, and they agree before `s`. -/
theorem consistencyLoop_sound (hn : H.NodeInj) :
    ∀ (t : Nat) (p : List β) (s : Nat) (fr sr : β) (M L : List β) (a b : β),
      M.length = s + 1 → L.length = t + 1 → s ≤ t →
      consistencyLoop H p 0 s t fr sr = some (a, b) → a = tree H M → b = tree H L →
      M[s]? = some fr ∧ L[s]? = some sr ∧ M.take s = L.take s := by
  intro t
  induction t using Nat.strongRecOn with
  | _ t ih =>
    intro p s fr sr M L a b hM hL hst hacc ha hb
    cases p with
    | nil =>
      rw [consistencyLoop_nil] at hacc
      split at hacc
      · subst t
        obtain rfl : s = 0 := by omega
        simp only [Option.some.injEq, Prod.mk.injEq] at hacc
        obtain ⟨rfl, rfl⟩ := hacc
        match M, L, hM, hL with
        | [x], [y], _, _ =>
          simp [ha, hb, tree, mth_single, HashModel.lift]
      · simp at hacc
    | cons c p =>
      by_cases ht : t = 0
      · subst ht; simp [consistencyLoop_zero] at hacc
      have hpM : (pair H M).length = s / 2 + 1 := by rw [length_pair]; omega
      have hpL : (pair H L).length = t / 2 + 1 := by rw [length_pair]; omega
      have ha' : a = tree H (pair H M) := by rw [mth_pair, ha]
      have hb' : b = tree H (pair H L) := by rw [mth_pair, hb]
      by_cases hodd : s % 2 = 1
      · rw [consistencyLoop_odd H ht hodd] at hacc
        obtain ⟨h1, h2, h3⟩ :=
          ih (t / 2) (by omega) p (s / 2) _ _ (pair H M) (pair H L) a b hpM hpL (by omega) hacc
            ha' hb'
        obtain ⟨x, hx⟩ : ∃ x, M[s - 1]? = some x := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        obtain ⟨y, hy⟩ : ∃ y, M[s]? = some y := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        obtain ⟨x', hx'⟩ : ∃ x, L[s - 1]? = some x := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        obtain ⟨y', hy'⟩ : ∃ y, L[s]? = some y := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        rw [getElem?_pair H (a := x) (b := y) (by rw [show 2 * (s / 2) = s - 1 by omega]; exact hx)
          (by rw [show 2 * (s / 2) + 1 = s by omega]; exact hy), Option.some.injEq] at h1
        rw [getElem?_pair H (a := x') (b := y')
          (by rw [show 2 * (s / 2) = s - 1 by omega]; exact hx')
          (by rw [show 2 * (s / 2) + 1 = s by omega]; exact hy'), Option.some.injEq] at h2
        obtain ⟨rfl, rfl⟩ := hn h1
        obtain ⟨rfl, rfl⟩ := hn h2
        rw [take_pair, take_pair, show 2 * (s / 2) = s - 1 by omega] at h3
        have h4 := pair_inj H hn (by simp; omega) h3
        refine ⟨hy, hy', ?_⟩
        rw [show s = s - 1 + 1 by omega, take_succ_eq hx, take_succ_eq hx', h4]
      have htake : (pair H M).take (s / 2) = (pair H L).take (s / 2) → M.take s = L.take s :=
        fun h3 => by
          rw [take_pair, take_pair, show 2 * (s / 2) = s by omega] at h3
          exact pair_inj H hn (by simp; omega) h3
      by_cases hseq : s = t
      · rw [consistencyLoop_even H (by omega) hseq] at hacc
        obtain ⟨h1, h2, h3⟩ :=
          ih (t / 2) (by omega) _ (s / 2) _ _ (pair H M) (pair H L) a b hpM hpL (by omega) hacc
            ha' hb'
        rw [getElem?_pair_half H hM (by omega)] at h1
        rw [getElem?_pair_half H (u := s) (by omega) (by omega)] at h2
        exact ⟨h1, h2, htake h3⟩
      · rw [consistencyLoop_right H ht (by omega) hseq] at hacc
        obtain ⟨h1, h2, h3⟩ :=
          ih (t / 2) (by omega) p (s / 2) _ _ (pair H M) (pair H L) a b hpM hpL (by omega) hacc
            ha' hb'
        rw [getElem?_pair_half H hM (by omega)] at h1
        obtain ⟨x', hx'⟩ : ∃ x, L[s]? = some x := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        obtain ⟨y', hy'⟩ : ∃ y, L[s + 1]? = some y := ⟨_, List.getElem?_eq_getElem (by omega)⟩
        rw [getElem?_pair H (a := x') (b := y') (by rw [show 2 * (s / 2) = s by omega]; exact hx')
          (by rw [show 2 * (s / 2) + 1 = s + 1 by omega]; exact hy'), Option.some.injEq] at h2
        obtain ⟨rfl, rfl⟩ := hn h2
        exact ⟨h1, hx', htake h3⟩

/-- Completeness of the loop, at any level: for an old level `M` that agrees with the new level
`L` before its last node `s`, the new tree's audit path of node `s` derives both tree hashes. -/
theorem consistencyLoop_complete :
    ∀ (t s : Nat) (M L : List β) (fr sr : β), M.length = s + 1 → L.length = t + 1 →
      M.take s = L.take s → M[s]? = some fr → L[s]? = some sr →
      consistencyLoop H (path H.lift s L) 0 s t fr sr = some (tree H M, tree H L) := by
  intro t
  induction t using Nat.strongRecOn with
  | _ t ih =>
    intro s M L fr sr hM hL htk hfr hsr
    have hst : s ≤ t := by
      rcases Nat.lt_or_ge t s with h | h
      · rw [List.getElem?_eq_none (by omega)] at hsr; cases hsr
      · exact h
    by_cases ht : t = 0
    · subst ht
      obtain rfl : s = 0 := by omega
      match M, L, hM, hL with
      | [x], [y], _, _ =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hfr hsr
        subst hfr hsr
        rw [path_short _ (by simp)]
        simp [consistencyLoop_nil, tree, mth_single, HashModel.lift]
    have hpM : (pair H M).length = s / 2 + 1 := by rw [length_pair]; omega
    have hpL : (pair H L).length = t / 2 + 1 := by rw [length_pair]; omega
    rw [path_step H (by omega), ← mth_pair H M, ← mth_pair H L]
    by_cases hodd : s % 2 = 1
    · obtain ⟨c, hc⟩ : ∃ c, L[s - 1]? = some c := ⟨_, List.getElem?_eq_getElem (by omega)⟩
      have hcM : M[s - 1]? = some c := by
        rw [← hc, ← List.getElem?_take_of_lt (show s - 1 < s by omega), htk,
          List.getElem?_take_of_lt (show s - 1 < s by omega)]
      simp only [sib, hodd, ite_true, hc, Option.toList_some, List.singleton_append]
      rw [consistencyLoop_odd H ht hodd]
      refine ih (t / 2) (by omega) (s / 2) _ _ _ _ hpM hpL ?_
        (getElem?_pair H (by rw [show 2 * (s / 2) = s - 1 by omega]; exact hcM)
          (by rw [show 2 * (s / 2) + 1 = s by omega]; exact hfr))
        (getElem?_pair H (by rw [show 2 * (s / 2) = s - 1 by omega]; exact hc)
          (by rw [show 2 * (s / 2) + 1 = s by omega]; exact hsr))
      rw [take_pair, take_pair, show 2 * (s / 2) = s - 1 by omega,
        show M.take (s - 1) = (M.take s).take (s - 1) by simp [List.take_take],
        show L.take (s - 1) = (L.take s).take (s - 1) by simp [List.take_take], htk]
    have htake : (pair H M).take (s / 2) = (pair H L).take (s / 2) := by
      rw [take_pair, take_pair, show 2 * (s / 2) = s by omega, htk]
    by_cases hseq : s = t
    · have hn : L[s + 1]? = none := List.getElem?_eq_none (by omega)
      simp only [sib, hodd, ite_false, hn, Option.toList_none, List.nil_append]
      rw [consistencyLoop_even H (by omega) hseq]
      exact ih (t / 2) (by omega) (s / 2) _ _ _ _ hpM hpL htake
        (by rw [getElem?_pair_half H hM (by omega), hfr])
        (by rw [getElem?_pair_half H (u := s) (by omega) (by omega), hsr])
    · obtain ⟨c, hc⟩ : ∃ c, L[s + 1]? = some c := ⟨_, List.getElem?_eq_getElem (by omega)⟩
      simp only [sib, hodd, ite_false, hc, Option.toList_some, List.singleton_append]
      rw [consistencyLoop_right H ht (by omega) hseq]
      exact ih (t / 2) (by omega) (s / 2) _ _ _ _ hpM hpL htake
        (by rw [getElem?_pair_half H hM (by omega), hfr])
        (getElem?_pair H (by rw [show 2 * (s / 2) = s by omega]; exact hsr)
          (by rw [show 2 * (s / 2) + 1 = s + 1 by omega]; exact hc))

end Consistency

/-! ## The consistency proof, level by level -/

section Subproof

variable {α β : Type} (H : HashModel α β)

theorem subproof_self {m : Nat} {D : List α} {b : Bool} (h : m = D.length) :
    subproof H m D b = if b then [] else [mth H D] := by
  rw [subproof]; simp [h]

theorem subproof_short {m : Nat} {D : List α} {b : Bool} (hm : m ≠ D.length)
    (h : D.length ≤ 1) : subproof H m D b = [] := by
  rw [subproof]; simp [hm, h]

theorem subproof_eq {m : Nat} {D : List α} {b : Bool} (hm : m ≠ D.length) (h : 2 ≤ D.length) :
    subproof H m D b = if m ≤ maxPow2 D.length then
      subproof H m (D.take (maxPow2 D.length)) b ++ [mth H (D.drop (maxPow2 D.length))]
    else subproof H (m - maxPow2 D.length) (D.drop (maxPow2 D.length)) false ++
      [mth H (D.take (maxPow2 D.length))] := by
  rw [subproof]; simp [hm, show ¬ D.length ≤ 1 by omega]

/-- `SUBPROOF` over leaves is `SUBPROOF` over their hashes. -/
theorem subproof_map (m : Nat) (D : List α) (b : Bool) :
    subproof H m D b = subproof H.lift m (D.map H.leaf) b := by
  induction h : D.length using Nat.strongRecOn generalizing m D b with
  | _ n ih =>
    by_cases hm : m = D.length
    · rw [subproof_self H hm, subproof_self H.lift (by simpa using hm), mth_map]
    by_cases h1 : D.length ≤ 1
    · rw [subproof_short H hm h1, subproof_short H.lift (by simpa using hm) (by simpa using h1)]
    have h2 : 2 ≤ D.length := by omega
    have hk := maxPow2_lt h2
    have hk0 := maxPow2_pos D.length
    rw [subproof_eq H hm h2, subproof_eq H.lift (by simpa using hm) (by simpa using h2)]
    simp only [List.length_map, ← List.map_take, ← List.map_drop]
    split
    · rw [ih (D.take _).length (by simp; omega) _ _ _ rfl, mth_map H (D.drop _)]
    · rw [ih (D.drop _).length (by simp; omega) _ _ _ rfl, mth_map H (D.take _)]

/-- An even `m`: `SUBPROOF` is the same one level up (the verifier's first shifts). -/
theorem subproof_pair {m : Nat} {L : List β} {b : Bool} (hm : m % 2 = 0) (h0 : 0 < m)
    (hmL : m ≤ L.length) : subproof H.lift m L b = subproof H.lift (m / 2) (pair H L) b := by
  induction h : L.length using Nat.strongRecOn generalizing m L b with
  | _ n ih =>
    have hlp := length_pair H L
    by_cases hmn : m = L.length
    · rw [subproof_self H.lift hmn, subproof_self H.lift (by omega)]
      have := mth_pair H L; simp only [tree] at this; rw [this]
    have h3 : 3 ≤ L.length := by omega
    obtain ⟨hev, hhalf⟩ := maxPow2_half h3
    have hk := maxPow2_lt (n := L.length) (by omega)
    have h2k := le_two_mul_maxPow2 L.length
    have hk0 := maxPow2_pos L.length
    rw [subproof_eq H.lift (D := L) hmn (by omega),
      subproof_eq H.lift (m := m / 2) (D := pair H L) (by omega) (by omega), hlp, hhalf,
      take_pair, drop_pair, show 2 * (maxPow2 L.length / 2) = maxPow2 L.length by omega]
    generalize hK : maxPow2 L.length = k at *
    have hmt := mth_pair H (L.take k)
    have hmd := mth_pair H (L.drop k)
    simp only [tree] at hmt hmd
    by_cases hmk : m ≤ k
    · simp only [hmk, show m / 2 ≤ k / 2 by omega, ite_true]
      rw [@ih (L.take k).length (by simp; omega) m (L.take k) b hm h0 (by simp; omega) rfl, hmd]
    · simp only [hmk, show ¬ m / 2 ≤ k / 2 by omega, ite_false]
      rw [@ih (L.drop k).length (by simp; omega) (m - k) (L.drop k) false (by omega) (by omega)
        (by simp; omega) rfl, hmt, show (m - k) / 2 = m / 2 - k / 2 by omega]

/-- An odd `m < n`: `SUBPROOF` is the node `m − 1` (unless it is the known first leaf) followed
by that node's audit path. -/
theorem subproof_odd {m : Nat} {L : List β} {b : Bool} (hm : m % 2 = 1) (hmL : m < L.length) :
    subproof H.lift m L b =
      (if m = 1 ∧ b = true then [] else L[m - 1]?.toList) ++ path H.lift (m - 1) L := by
  induction h : L.length using Nat.strongRecOn generalizing m L b with
  | _ n ih =>
    have h2 : 2 ≤ L.length := by omega
    have hk := maxPow2_lt h2
    have h2k := le_two_mul_maxPow2 L.length
    have hk0 := maxPow2_pos L.length
    rw [subproof_eq H.lift (D := L) (by omega) h2, path_eq H.lift (D := L) h2]
    by_cases hmk : m ≤ maxPow2 L.length
    · by_cases hmk' : m = maxPow2 L.length
      · -- `m` is an odd power of two: `m = 1`, and `n = 2`.
        have hn2 : L.length = 2 := by
          rcases Nat.lt_or_ge L.length 3 with h3 | h3
          · omega
          · have := (maxPow2_half h3).1; omega
        have hk1 : maxPow2 L.length = 1 := by rw [hn2]; rfl
        obtain rfl : m = 1 := by omega
        match L, hn2 with
        | [x, y], _ =>
          rw [hk1]
          cases b <;> simp [subproof_self, path_short, mth_single, HashModel.lift]
      · simp only [hmk, show m - 1 < maxPow2 L.length by omega, ite_true]
        rw [@ih (L.take (maxPow2 L.length)).length (by simp; omega) m (L.take (maxPow2 L.length)) b
          hm (by simp; omega) rfl,
          List.getElem?_take_of_lt (by omega), List.append_assoc]
    · have hk2 : 2 ≤ maxPow2 L.length := by
        rcases Nat.lt_or_ge L.length 3 with h3 | h3
        · have hk1 : maxPow2 L.length = 1 := by rw [show L.length = 2 by omega]; rfl
          omega
        · have := (maxPow2_half h3).1; omega
      simp only [hmk, show ¬ m - 1 < maxPow2 L.length by omega, ite_false]
      rw [@ih (L.drop (maxPow2 L.length)).length (by simp; omega) (m - maxPow2 L.length)
        (L.drop (maxPow2 L.length)) false
        (by have := (maxPow2_half (n := L.length) (by omega)).1; omega) (by simp; omega) rfl]
      have hm1 : ¬ (m = 1 ∧ b = true) := fun h => absurd h.1 (by omega)
      simp only [Bool.false_eq_true, and_false, ite_false, hm1, List.getElem?_drop,
        List.append_assoc]
      rw [show maxPow2 L.length + (m - maxPow2 L.length - 1) = m - 1 by omega,
        show m - maxPow2 L.length - 1 = m - 1 - maxPow2 L.length by omega]

end Subproof

/-! ## The verifiers, end to end -/

section Verifiers

variable {α β : Type} (H : HashModel α β)

theorem shiftWhileLsb_odd {s t : Nat} (hs : s % 2 = 1) :
    shiftWhileLsb 0 s t = shiftWhileLsb 0 (s / 2) (t / 2) := by
  have hl : lsbSet s = true := (lsbSet_iff s).2 hs
  rw [shiftWhileLsb]; simp [hl, show (0 : Nat) ≠ s by omega, shr1]

theorem shiftWhileLsb_even {s t : Nat} (hs : s % 2 = 0) : shiftWhileLsb 0 s t = (0, s, t) := by
  have hl : lsbSet s = false := (lsbSet_false s).2 hs
  rw [shiftWhileLsb]; simp [hl]

theorem shiftUntilEq_self (s : Nat) : shiftUntilEq 0 s s = (0, 0, 0) := by
  induction s using Nat.strongRecOn with
  | _ s ih =>
    rw [shiftUntilEq]
    by_cases hs : s = 0
    · simp [hs]
    · simp only [show (0 : Nat) ≠ s by omega, ne_eq, not_false_eq_true, dite_true, shr1,
        Nat.zero_div]
      exact ih (s / 2) (by omega)

theorem final_check_iff [DecidableEq β] (o : Option (β × β)) (mh rh : β) :
    (match o with
      | none => false
      | some (fr, sr) => fr == mh && sr == rh) = true ↔ o = some (mh, rh) := by
  cases o with
  | none => simp
  | some p => obtain ⟨a, b⟩ := p; simp

theorem consistencyFrom_zero [DecidableEq β] (proof : List β) (t : Nat) (mh rh : β) :
    consistencyFrom H proof (0, 0, t) mh rh = true ↔
      consistencyLoop H proof 0 0 t mh mh = some (mh, rh) := by
  simp only [consistencyFrom, ite_true]
  exact final_check_iff _ _ _

theorem consistencyFrom_pos [DecidableEq β] (proof : List β) {s : Nat} (t : Nat) (mh rh : β)
    (hs : s ≠ 0) :
    consistencyFrom H proof (0, s, t) mh rh = true ↔
      ∃ c rest, proof = c :: rest ∧ consistencyLoop H rest 0 s t c c = some (mh, rh) := by
  simp only [consistencyFrom, show (0 : Nat) ≠ s by omega, ite_false]
  cases proof with
  | nil => simp
  | cons c rest =>
    simp only [final_check_iff]
    constructor
    · intro h; exact ⟨c, rest, rfl, h⟩
    · rintro ⟨_, _, he, h⟩; cases he; exact h

/-- Equal sizes: the proof must be empty and the two hashes equal. -/
theorem consistencyFrom_eq_iff [DecidableEq β] (proof : List β) (s : Nat) (mh rh : β) :
    consistencyFrom H proof (shiftUntilEq 0 s s) mh rh = true ↔ proof = [] ∧ mh = rh := by
  rw [shiftUntilEq_self, consistencyFrom_zero]
  cases proof with
  | nil => simp [consistencyLoop_nil]
  | cons c p => simp [consistencyLoop_zero]

theorem verifyConsistency_pos [DecidableEq β] (proof : List β) {n m : Nat} (rh mh : β)
    (h0 : 0 < m) (hmn : m ≤ n) :
    verifyConsistency H proof n rh m mh = consistencyFrom H proof
      (if m - 1 = n - 1 then shiftUntilEq 0 (m - 1) (n - 1) else shiftWhileLsb 0 (m - 1) (n - 1))
      mh rh := by
  simp [verifyConsistency, verifySubtreeConsistency, show m ≠ 0 by omega, show ¬ n < m by omega,
    show (0 : Nat) ≠ m by omega]

theorem verifyConsistency_gt [DecidableEq β] (proof : List β) {n m : Nat} (rh mh : β)
    (h : n < m) : verifyConsistency H proof n rh m mh = false := by
  simp [verifyConsistency, verifySubtreeConsistency, show m ≠ 0 by omega, h]

/-- Soundness from the shifts on (`s < t`): an accepted proof gives `M = L.take (s + 1)`. -/
theorem consistencyFrom_sound [DecidableEq β] (hn : H.NodeInj) :
    ∀ (s t : Nat) (M L proof : List β), s < t → M.length = s + 1 → L.length = t + 1 →
      consistencyFrom H proof (shiftWhileLsb 0 s t) (tree H M) (tree H L) = true →
      M = L.take (s + 1) := by
  intro s
  induction s using Nat.strongRecOn with
  | _ s ih =>
    intro t M L proof hst hM hL hacc
    by_cases hodd : s % 2 = 1
    · rw [shiftWhileLsb_odd hodd, ← mth_pair H M, ← mth_pair H L] at hacc
      have := ih (s / 2) (by omega) (t / 2) (pair H M) (pair H L) proof (by omega)
        (by rw [length_pair]; omega) (by rw [length_pair]; omega) hacc
      rw [take_pair, show 2 * (s / 2 + 1) = s + 1 by omega] at this
      exact pair_inj H hn (by simp; omega) this
    rw [shiftWhileLsb_even (by omega)] at hacc
    by_cases hs : s = 0
    · subst hs
      rw [consistencyFrom_zero] at hacc
      obtain ⟨h1, h2, -⟩ :=
        consistencyLoop_sound H hn t proof 0 _ _ M L _ _ hM hL (by omega) hacc rfl rfl
      match M, hM with
      | [x], _ =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at h1
        rw [List.take_add_one, h2]
        simp [tree, mth_single, HashModel.lift]
    · obtain ⟨c, rest, -, hloop⟩ := (consistencyFrom_pos H proof t _ _ hs).1 hacc
      obtain ⟨h1, h2, h3⟩ :=
        consistencyLoop_sound H hn t rest s c c M L _ _ hM hL (by omega) hloop rfl rfl
      calc M = M.take (s + 1) := (List.take_of_length_le (by omega)).symm
        _ = L.take (s + 1) := by rw [take_succ_eq h1, take_succ_eq h2, h3]

/-- Completeness from the shifts on (`s < t`): RFC 6962's `PROOF(s + 1, L)` is accepted. -/
theorem consistencyFrom_complete [DecidableEq β] :
    ∀ (s t : Nat) (L : List β), s < t → L.length = t + 1 →
      consistencyFrom H (subproof H.lift (s + 1) L true) (shiftWhileLsb 0 s t)
        (tree H (L.take (s + 1))) (tree H L) = true := by
  intro s
  induction s using Nat.strongRecOn with
  | _ s ih =>
    intro t L hst hL
    by_cases hodd : s % 2 = 1
    · have e1 : pair H (L.take (s + 1)) = (pair H L).take (s / 2 + 1) := by
        rw [take_pair, show 2 * (s / 2 + 1) = s + 1 by omega]
      rw [shiftWhileLsb_odd hodd, subproof_pair H (by omega) (by omega) (by omega),
        ← mth_pair H (L.take (s + 1)), ← mth_pair H L, e1,
        show (s + 1) / 2 = s / 2 + 1 by omega]
      exact ih (s / 2) (by omega) (t / 2) (pair H L) (by omega) (by rw [length_pair]; omega)
    rw [shiftWhileLsb_even (by omega), subproof_odd H (by omega) (by omega)]
    have hM : (L.take (s + 1)).length = s + 1 := by simp; omega
    have htk : (L.take (s + 1)).take s = L.take s := by simp [List.take_take]
    obtain ⟨c, hc⟩ : ∃ c, L[s]? = some c := ⟨_, List.getElem?_eq_getElem (by omega)⟩
    have hcM : (L.take (s + 1))[s]? = some c := by
      rw [List.getElem?_take_of_lt (by omega), hc]
    by_cases hs : s = 0
    · subst hs
      simp only [Nat.zero_add, and_self, ite_true, List.nil_append, Nat.sub_self]
      rw [consistencyFrom_zero]
      have hc' : tree H (L.take 1) = c := by
        rw [List.take_add_one, hc]; simp [tree, mth_single, HashModel.lift]
      rw [hc']
      have := consistencyLoop_complete H t 0 (L.take 1) L c c hM hL htk hcM hc
      rwa [hc'] at this
    · simp only [show s + 1 ≠ 1 by omega, false_and, ite_false, hc, Option.toList_some,
        List.singleton_append, Nat.add_sub_cancel]
      rw [consistencyFrom_pos H _ t _ _ hs]
      exact ⟨c, _, rfl, consistencyLoop_complete H t s _ L c c hM hL htk hcM hc⟩

theorem map_leaf_inj (hl : H.LeafInj) :
    ∀ {A B : List α}, A.map H.leaf = B.map H.leaf → A = B
  | [], [], _ => rfl
  | a :: A, b :: B, h => by
    simp only [List.map_cons, List.cons.injEq] at h
    rw [hl h.1, map_leaf_inj hl h.2]
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h

end Verifiers

/-! ## The theorems -/

section Theorems

variable {α β : Type} [DecidableEq β] {H : HashModel α β}

/-- **Consistency soundness.** If Azul's `verify_consistency_proof` accepts a proof for
`(m, MTH Dm)` against `(n, MTH Dn)`, with `m = |Dm|` and `n = |Dn|`, then `Dm` is the first `m`
entries of `Dn`. (`m ≤ n` follows; `m = 0` and `m = n` are Azul's special cases, covered.) -/
theorem consistency_sound (hl : H.LeafInj) (hn : H.NodeInj) {proof : List β} {Dm Dn : List α}
    (hacc : verifyConsistency H proof Dn.length (mth H Dn) Dm.length (mth H Dm) = true) :
    Dm = Dn.take Dm.length := by
  by_cases h0 : Dm.length = 0
  · rw [List.length_eq_zero_iff.1 h0]; rfl
  by_cases hmn : Dn.length < Dm.length
  · rw [verifyConsistency_gt H _ _ _ hmn] at hacc; exact absurd hacc (by simp)
  rw [verifyConsistency_pos H _ _ _ (by omega) (by omega), mth_map H Dn, mth_map H Dm] at hacc
  apply map_leaf_inj H hl
  rw [List.map_take]
  split at hacc
  next hst =>
    have hlen : Dm.length = Dn.length := by omega
    rw [← hst] at hacc
    obtain ⟨-, he⟩ := (consistencyFrom_eq_iff H _ _ _ _).1 hacc
    rw [tree_inj H hn (by simp; omega) he, List.take_of_length_le (by simp; omega)]
  next =>
    have := consistencyFrom_sound H hn (Dm.length - 1) (Dn.length - 1) _ _ proof (by omega)
      (by simp; omega) (by simp; omega) hacc
    rwa [show Dm.length - 1 + 1 = Dm.length by omega] at this

/-- **Consistency completeness.** Azul's `consistency_proof` (RFC 6962's `PROOF(m, Dn)` for
`0 < m`) is accepted for `(m, MTH (Dn.take m))` against `(|Dn|, MTH Dn)`, for every
`m ≤ |Dn|`. -/
theorem consistency_complete (H : HashModel α β) {m : Nat} {Dn : List α} (hm : m ≤ Dn.length) :
    verifyConsistency H (consistencyProof H m Dn) Dn.length (mth H Dn) m
      (mth H (Dn.take m)) = true := by
  by_cases h0 : m = 0
  · subst h0
    cases Dn <;> simp [verifyConsistency, consistencyProof, mth_nil]
  rw [verifyConsistency_pos H _ _ _ (by omega) hm]
  simp only [consistencyProof, h0, ite_false, rfcProof]
  rw [subproof_map, mth_map H Dn, mth_map H, List.map_take]
  split
  next hst =>
    have hmn : m = Dn.length := by omega
    rw [← hst, consistencyFrom_eq_iff, subproof_self H.lift (by simp; omega)]
    exact ⟨by simp, by rw [List.take_of_length_le (by simp; omega)]⟩
  next =>
    have := consistencyFrom_complete H (m - 1) (Dn.length - 1) (Dn.map H.leaf) (by omega)
      (by simp; omega)
    rwa [show m - 1 + 1 = m by omega] at this

/-- Completeness for RFC 6962's `PROOF(m, D[n])` itself, `0 < m ≤ n`. -/
theorem rfcProof_complete (H : HashModel α β) {m : Nat} {Dn : List α} (h0 : 0 < m)
    (hm : m ≤ Dn.length) :
    verifyConsistency H (rfcProof H m Dn) Dn.length (mth H Dn) m (mth H (Dn.take m)) = true := by
  have := consistency_complete H hm
  simpa [consistencyProof, show m ≠ 0 by omega] using this

theorem verifyInclusion_iff (proof : List β) (n : Nat) (rh : β) (i : Nat) (lh : β) :
    verifyInclusion H proof n rh i lh = true ↔
      i < n ∧ inclusionLoop H proof i (n - 1) lh = some rh := by
  simp only [verifyInclusion, evaluateSubtreeInclusion, Nat.not_lt_zero, ite_false, Nat.sub_zero]
  by_cases h : n ≤ i
  · simp [h]; omega
  · simp only [h, ite_false]
    cases inclusionLoop H proof i (n - 1) lh <;> simp; omega

/-- **Inclusion soundness.** If Azul's `verify_inclusion_proof` accepts a proof of
`(i, leaf d)` against `(|Dn|, MTH Dn)`, then `i < |Dn|` and `Dn[i] = d`. -/
theorem inclusion_sound (hl : H.LeafInj) (hn : H.NodeInj) {proof : List β} {Dn : List α}
    {i : Nat} {d : α} (hacc : verifyInclusion H proof Dn.length (mth H Dn) i (H.leaf d) = true) :
    Dn[i]? = some d := by
  obtain ⟨hi, hloop⟩ := (verifyInclusion_iff _ _ _ _ _).1 hacc
  have := inclusionLoop_sound H hn (Dn.length - 1) proof i _ (Dn.map H.leaf) _ (by simp; omega)
    (by omega) hloop (mth_map H Dn)
  rw [List.getElem?_map] at this
  cases h : Dn[i]? with
  | none => simp [h] at this
  | some a => rw [h] at this; simp only [Option.map_some, Option.some.injEq] at this; rw [hl this]

/-- **Inclusion completeness.** RFC 6962's audit path `PATH(i, Dn)` is accepted for
`(i, leaf Dn[i])` against `(|Dn|, MTH Dn)`. -/
theorem inclusion_complete (H : HashModel α β) {Dn : List α} {i : Nat} (hi : i < Dn.length) :
    verifyInclusion H (path H i Dn) Dn.length (mth H Dn) i (H.leaf Dn[i]) = true := by
  rw [verifyInclusion_iff, path_map, mth_map]
  exact ⟨hi, inclusionLoop_complete H (Dn.length - 1) _ i _ (by simp; omega)
    (by rw [List.getElem?_map, List.getElem?_eq_getElem hi]; rfl)⟩

/-- A consistency proof from `a` to `b` exists iff `a` is a prefix of `b`. -/
theorem consistency_iff (hl : H.LeafInj) (hn : H.NodeInj) (a b : List α) :
    (∃ proof, verifyConsistency H proof b.length (mth H b) a.length (mth H a) = true) ↔
      a <+: b := by
  constructor
  · rintro ⟨proof, h⟩
    have := consistency_sound hl hn h
    rw [this]; exact List.take_prefix _ _
  · rintro ⟨c, rfl⟩
    refine ⟨consistencyProof H a.length (a ++ c), ?_⟩
    have := consistency_complete H (m := a.length) (Dn := a ++ c) (by simp)
    rwa [List.take_left] at this

/-- An inclusion proof of `(i, d)` in `D` exists iff `D[i] = d`. -/
theorem inclusion_iff (hl : H.LeafInj) (hn : H.NodeInj) (D : List α) (i : Nat) (d : α) :
    (∃ proof, verifyInclusion H proof D.length (mth H D) i (H.leaf d) = true) ↔
      D[i]? = some d := by
  constructor
  · rintro ⟨proof, h⟩; exact inclusion_sound hl hn h
  · intro h
    obtain ⟨hi, rfl⟩ := List.getElem?_eq_some_iff.1 h
    exact ⟨_, inclusion_complete H hi⟩

end Theorems

/-! ## The bridge to the log model (`Log.lean`)

The model's checkpoint `Cp` is `(size, root)` with the root the history itself. A real checkpoint
is `(size, MTH history)`. For well-formed checkpoints (`Wf`: the size is the history's length,
as every `cpOf` is), a consistency proof from `a` to `b` that the real verifier accepts exists
exactly when the model's `prefixOf a b` holds: the model's idealised `proof` is the real one. -/

section Bridge

open ProvenanceLedger.Log

variable {β : Type} [DecidableEq β] {H : HashModel Int β}

/-- **The bridge**, on histories: some proof from `cpOf a` to `cpOf b` is accepted iff
`prefixOf (cpOf a) (cpOf b)`. -/
theorem accepts_iff_prefixOf (hl : H.LeafInj) (hn : H.NodeInj) (a b : List Int) :
    (∃ proof, verifyConsistency H proof b.length (mth H b) a.length (mth H a) = true) ↔
      prefixOf (cpOf a) (cpOf b) := by
  rw [cpOf_prefixOf]; exact consistency_iff hl hn a b

/-- **The bridge**, on well-formed checkpoints: some proof from `a` to `b` is accepted, against
the Merkle roots of their histories, iff `prefixOf a b`. -/
theorem accepts_iff_prefixOf_cp (hl : H.LeafInj) (hn : H.NodeInj) {a b : Cp} (ha : Wf a)
    (hb : Wf b) :
    (∃ proof, verifyConsistency H proof b.size (mth H b.root) a.size (mth H a.root) = true) ↔
      prefixOf a b := by
  obtain ⟨_, ra⟩ := a
  obtain ⟨_, rb⟩ := b
  simp only [Wf] at ha hb
  subst ha hb
  exact accepts_iff_prefixOf hl hn ra rb

/-- And so the model's `consistent`: a proof one way or the other is accepted. -/
theorem accepts_iff_consistent (hl : H.LeafInj) (hn : H.NodeInj) {a b : Cp} (ha : Wf a)
    (hb : Wf b) :
    ((∃ proof, verifyConsistency H proof b.size (mth H b.root) a.size (mth H a.root) = true) ∨
      (∃ proof, verifyConsistency H proof a.size (mth H a.root) b.size (mth H b.root) = true)) ↔
      consistent a b := by
  rw [accepts_iff_prefixOf_cp hl hn ha hb, accepts_iff_prefixOf_cp hl hn hb ha]; rfl

/-- The bundled hash model of SPEC §6 A-hash gives the bridge (it needs only two of its five
clauses). -/
theorem accepts_iff_prefixOf_of_collisionFree (hH : H.CollisionFree) {a b : Cp} (ha : Wf a)
    (hb : Wf b) :
    (∃ proof, verifyConsistency H proof b.size (mth H b.root) a.size (mth H a.root) = true) ↔
      prefixOf a b :=
  accepts_iff_prefixOf_cp hH.leafInj hH.nodeInj ha hb

end Bridge

end ProvenanceLedger.Merkle

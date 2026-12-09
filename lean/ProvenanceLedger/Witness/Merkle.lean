import ProvenanceLedger.Merkle
import ProvenanceLedger.Witness.Weaken

/-!
# Witnesses: the Merkle bridge

Every hypothesis of every theorem in `Merkle.lean` is needed (`drop_`), with the two exceptions
below, and every theorem's hypotheses hold together on a small tree (`wit`), in the style of
`Witness/Log.lean`. The evaluations run in the kernel (`decide +kernel`), so they add no axiom.

The `drop_` counterexamples for the hash hypotheses are hash models with a collision:
`leafCollide` (every leaf hashes alike; `leaf` is not injective) and `nodeCollide` (every node
hashes alike; `node` is not injective). In each, the verifiers accept a proof the theorems
exclude: `[1]` against `[0]`, `[1, 1]` against `[0, 0]`, and so on. `noSep` is injective but not
domain-separated (a leaf hashes as a node), so it satisfies the theorems' hypotheses but not
`CollisionFree`; in it, an old checkpoint whose size is not its history's length passes
(`accepts_iff_prefixOf_cp.drop_ha`). The new checkpoint's `Wf` is needed even in the free model
(`drop_hb`: `[5]` is a model prefix of a size-`1` checkpoint whose history is `[5, 6]`, and no
proof is accepted). Whether `CollisionFree` alone makes the old checkpoint's `Wf` redundant is
not shown here (`accepts_iff_prefixOf_of_collisionFree` keeps it).

`inclusion_complete`'s `hi` has no `drop_`: its statement names `Dn[i]`, which needs `hi`.
-/

namespace ProvenanceLedger.Witness

open ProvenanceLedger.Merkle ProvenanceLedger.Log

namespace Merkle

/-! ## The executable cross-check

The ported verifiers run on the free model (`Term`, no collisions) over every history of length
`n ≤ 8` with entries in `{0, 1}`, and every pair of such histories `D`, `D'` of one length:

- **consistency**, every `m ≤ n`: the proof built from `D'`, checked against `D'`'s root and
  `D`'s old root, is accepted exactly when `D` and `D'` share their first `m` entries (so the
  honest proof is accepted, `D' = D`, and every proof from a history that rewrote the first `m`
  entries is rejected); and checked against `D`'s two roots, it is accepted exactly when `m = 0`,
  or `D' = D`, or `m` is `n` or a power of two and `D'` agrees with `D` after the first `m`
  entries (the proof then contains no hash of the first `m` entries, which `D`'s old root
  supplies);
- **inclusion**, every `i < n`: the audit path of `i` in `D'`, checked against `D'`'s root, is
  accepted for `D`'s entry `i` exactly when `D'[i] = D[i]`; checked against `D`'s root, it is
  accepted exactly when `D'` agrees with `D` everywhere except, perhaps, at `i`.
-/

/-- The free model over `Nat`. -/
abbrev F := Term.model Nat

/-- Every history of length `n` over `{0, 1}`. -/
def hists : Nat → List (List Nat)
  | 0 => [[]]
  | n + 1 => (hists n).flatMap fun h => [0 :: h, 1 :: h]

def isPow2 (m : Nat) : Bool := m != 0 && (m &&& (m - 1)) == 0

/-- The consistency cross-check at size `n`. -/
def consistencyCheck (n : Nat) : Bool :=
  (List.range (n + 1)).all fun m =>
    let tab := (hists n).map fun D => (D, consistencyProof F m D, mth F D, mth F (D.take m))
    tab.all fun (D, _, rD, oD) => tab.all fun (D', pD', rD', _) =>
      verifyConsistency F pD' n rD' m oD == (D.take m == D'.take m) &&
      verifyConsistency F pD' n rD m oD ==
        (m == 0 || D' == D || ((m == n || isPow2 m) && D'.drop m == D.drop m))

/-- The inclusion cross-check at size `n`. -/
def inclusionCheck (n : Nat) : Bool :=
  (List.range n).all fun i =>
    let tab := (hists n).map fun D => (D, path F i D, mth F D, F.leaf (D.getD i 0))
    tab.all fun (D, _, rD, lD) => tab.all fun (D', pD', rD', _) =>
      verifyInclusion F pD' n rD' i lD == (D'[i]? == D[i]?) &&
      verifyInclusion F pD' n rD i lD ==
        (List.range n).all fun j => j == i || D'[j]? == D[j]?

#guard (List.range 9).all consistencyCheck
#guard (List.range 9).all inclusionCheck

/-! ## Hash models with a collision, and one without domain separation -/

/-- Every leaf hashes alike (`leaf` is not injective). -/
def leafCollide (α : Type) (a₀ : α) : HashModel α (Term α) := ⟨.empty, fun _ => .leaf a₀, .node⟩

/-- Every node hashes alike (`node` is not injective). -/
def nodeCollide (α : Type) : HashModel α (Term α) := ⟨.empty, .leaf, fun _ _ => .empty⟩

theorem leafCollide_nodeInj (α : Type) (a₀ : α) : (leafCollide α a₀).NodeInj :=
  fun _ _ _ _ h => Term.node.inj h

theorem leafCollide_not_leafInj : ¬ (leafCollide Nat 0).LeafInj :=
  fun h => absurd (h (a := 0) (b := 1) rfl) (by decide)

theorem nodeCollide_leafInj (α : Type) : (nodeCollide α).LeafInj := fun _ _ h => Term.leaf.inj h

theorem nodeCollide_not_nodeInj : ¬ (nodeCollide Nat).NodeInj :=
  fun h => absurd (h (x := .leaf 0) (y := .leaf 0) (x' := .leaf 1) (y' := .leaf 1) rfl).1
    (by decide)

/-- Injective, but not domain-separated: leaf `99` hashes as the node `node (leaf 0) (leaf 1)`,
so the one-entry history `[99]` has the root of `[0, 1]`. -/
def noSep : HashModel Int (Term Int) :=
  ⟨.empty, fun a => if a = 99 then .node (.leaf 0) (.leaf 1) else .leaf a, .node⟩

theorem noSep_leafInj : noSep.LeafInj := by
  intro a b h
  simp only [noSep] at h
  by_cases ha : a = 99 <;> by_cases hb : b = 99 <;> simp_all

theorem noSep_nodeInj : noSep.NodeInj := fun _ _ _ _ h => Term.node.inj h

theorem noSep_not_collisionFree : ¬ noSep.CollisionFree :=
  fun h => h.leaf_ne_node 99 (.leaf 0) (.leaf 1) rfl

/-! ## The theorems -/

theorem consistency_sound.wit : ([0, 1] : List Nat) = [0, 1, 2].take 2 :=
  consistency_sound (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj
    (proof := consistencyProof F 2 [0, 1, 2]) (Dm := [0, 1]) (Dn := [0, 1, 2]) (by decide +kernel)

/-- Two one-entry histories with one root: `[1]` is accepted against `[0]`. -/
theorem consistency_sound.drop_hl : ¬ weaken% consistency_sound hl := by
  intro h
  have := h (H := leafCollide Nat 0) (leafCollide_nodeInj Nat 0) (proof := []) (Dm := [1])
    (Dn := [0]) (by decide +kernel)
  revert this; decide

/-- Two two-entry histories with one root: `[1, 1]` is accepted against `[0, 0]`. -/
theorem consistency_sound.drop_hn : ¬ weaken% consistency_sound hn := by
  intro h
  have := h (H := nodeCollide Nat) (nodeCollide_leafInj Nat) (proof := []) (Dm := [1, 1])
    (Dn := [0, 0]) (by decide +kernel)
  revert this; decide

theorem consistency_sound.drop_hacc : ¬ weaken% consistency_sound hacc := by
  intro h
  have := h (H := F) (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj
    (proof := []) (Dm := [1]) (Dn := [0])
  revert this; decide

theorem consistency_complete.wit :
    verifyConsistency F (consistencyProof F 2 [0, 1, 2]) 3 (mth F [0, 1, 2]) 2
      (mth F ([0, 1, 2].take 2)) = true :=
  consistency_complete F (Dn := [0, 1, 2]) (by decide)

theorem consistency_complete.drop_hm : ¬ weaken% consistency_complete hm := by
  intro h
  have := h F (m := 1) (Dn := [])
  revert this; decide +kernel

theorem rfcProof_complete.wit :
    verifyConsistency F (rfcProof F 2 [0, 1, 2]) 3 (mth F [0, 1, 2]) 2
      (mth F ([0, 1, 2].take 2)) = true :=
  rfcProof_complete F (Dn := [0, 1, 2]) (by decide) (by decide)

/-- RFC 6962's `PROOF(0, D[2])` is not empty, and `m = 0` needs the empty proof. -/
theorem rfcProof_complete.drop_h0 : ¬ weaken% rfcProof_complete h0 := by
  intro h
  have := h F (m := 0) (Dn := [0, 0]) (by decide)
  revert this; decide +kernel

theorem rfcProof_complete.drop_hm : ¬ weaken% rfcProof_complete hm := by
  intro h
  have := h F (m := 1) (Dn := []) (by decide)
  revert this; decide +kernel

theorem inclusion_sound.wit : ([0, 1, 2] : List Nat)[1]? = some 1 :=
  inclusion_sound (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj
    (proof := path F 1 [0, 1, 2]) (Dn := [0, 1, 2]) (i := 1) (d := 1) (by decide +kernel)

theorem inclusion_sound.drop_hl : ¬ weaken% inclusion_sound hl := by
  intro h
  have := h (H := leafCollide Nat 0) (leafCollide_nodeInj Nat 0) (proof := []) (Dn := [0])
    (i := 0) (d := 1) (by decide +kernel)
  revert this; decide

theorem inclusion_sound.drop_hn : ¬ weaken% inclusion_sound hn := by
  intro h
  have := h (H := nodeCollide Nat) (nodeCollide_leafInj Nat) (proof := [.leaf 0]) (Dn := [0, 0])
    (i := 0) (d := 1) (by decide +kernel)
  revert this; decide

theorem inclusion_sound.drop_hacc : ¬ weaken% inclusion_sound hacc := by
  intro h
  have := h (H := F) (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj
    (proof := []) (Dn := [0]) (i := 0) (d := 1)
  revert this; decide

/-- `inclusion_complete`'s `hi` cannot be dropped: the statement names `Dn[i]`, which needs
it. -/
theorem inclusion_complete.wit :
    verifyInclusion F (path F 1 [0, 1, 2]) 3 (mth F [0, 1, 2]) 1 (F.leaf 1) = true :=
  inclusion_complete F (Dn := [0, 1, 2]) (i := 1) (by decide)

theorem consistency_iff.wit :
    (∃ proof, verifyConsistency F proof 2 (mth F [0, 1]) 1 (mth F [0]) = true) ↔
      ([0] : List Nat) <+: [0, 1] :=
  consistency_iff (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj [0] [0, 1]

theorem consistency_iff.drop_hl : ¬ weaken% consistency_iff hl := by
  intro h
  have := (h (H := leafCollide Nat 0) (leafCollide_nodeInj Nat 0) [1] [0]).1
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem consistency_iff.drop_hn : ¬ weaken% consistency_iff hn := by
  intro h
  have := (h (H := nodeCollide Nat) (nodeCollide_leafInj Nat) [1, 1] [0, 0]).1
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem inclusion_iff.wit :
    (∃ proof, verifyInclusion F proof 2 (mth F [0, 1]) 1 (F.leaf 1) = true) ↔
      ([0, 1] : List Nat)[1]? = some 1 :=
  inclusion_iff (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj [0, 1] 1 1

theorem inclusion_iff.drop_hl : ¬ weaken% inclusion_iff hl := by
  intro h
  have := (h (H := leafCollide Nat 0) (leafCollide_nodeInj Nat 0) [0] 0 1).1
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem inclusion_iff.drop_hn : ¬ weaken% inclusion_iff hn := by
  intro h
  have := (h (H := nodeCollide Nat) (nodeCollide_leafInj Nat) [0, 0] 0 1).1
    ⟨[.leaf 0], by decide +kernel⟩
  revert this; decide

/-! ## The bridge -/

/-- The free model over the log model's `Int` entries. -/
abbrev FI := Term.model Int

def c0 : Cp := cpOf [0]
def c01 : Cp := cpOf [0, 1]

theorem accepts_iff_prefixOf.wit :
    (∃ proof, verifyConsistency FI proof 2 (mth FI [0, 1]) 1 (mth FI [0]) = true) ↔
      prefixOf (cpOf [0]) (cpOf [0, 1]) :=
  accepts_iff_prefixOf (Term.collisionFree Int).leafInj (Term.collisionFree Int).nodeInj [0] [0, 1]

theorem accepts_iff_prefixOf.drop_hl : ¬ weaken% accepts_iff_prefixOf hl := by
  intro h
  have := (h (H := leafCollide Int 0) (leafCollide_nodeInj Int 0) [1] [0]).1
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem accepts_iff_prefixOf.drop_hn : ¬ weaken% accepts_iff_prefixOf hn := by
  intro h
  have := (h (H := nodeCollide Int) (nodeCollide_leafInj Int) [1, 1] [0, 0]).1
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem accepts_iff_prefixOf_cp.wit :
    (∃ proof, verifyConsistency FI proof c01.size (mth FI c01.root) c0.size (mth FI c0.root)
      = true) ↔ prefixOf c0 c01 :=
  accepts_iff_prefixOf_cp (Term.collisionFree Int).leafInj (Term.collisionFree Int).nodeInj
    (cpOf_wf _) (cpOf_wf _)

theorem accepts_iff_prefixOf_cp.drop_hl : ¬ weaken% accepts_iff_prefixOf_cp hl := by
  intro h
  have := (h (H := leafCollide Int 0) (leafCollide_nodeInj Int 0) (a := cpOf [1]) (b := cpOf [0])
    (cpOf_wf _) (cpOf_wf _)).1 ⟨[], by decide +kernel⟩
  revert this; decide

theorem accepts_iff_prefixOf_cp.drop_hn : ¬ weaken% accepts_iff_prefixOf_cp hn := by
  intro h
  have := (h (H := nodeCollide Int) (nodeCollide_leafInj Int) (a := cpOf [1, 1])
    (b := cpOf [0, 0]) (cpOf_wf _) (cpOf_wf _)).1 ⟨[], by decide +kernel⟩
  revert this; decide

/-- Without domain separation, a checkpoint whose size is not its history's length can pass:
`(2, [99])` has the root of `[0, 1]`. -/
theorem accepts_iff_prefixOf_cp.drop_ha : ¬ weaken% accepts_iff_prefixOf_cp ha := by
  intro h
  have := (h (H := noSep) noSep_leafInj noSep_nodeInj (a := ⟨2, [99]⟩) (b := cpOf [0, 1])
    (cpOf_wf _)).1 ⟨[], by decide +kernel⟩
  revert this; decide

/-- The one-entry history `[5]` checked against a checkpoint of size `1` whose history is
`[5, 6]`: a prefix in the model, but the roots differ, so no proof is accepted. -/
theorem no_proof_5_56 (proof : List (Term Int)) :
    verifyConsistency FI proof 1 (mth FI [5, 6]) 1 (mth FI [5]) = false := by
  cases h : verifyConsistency FI proof 1 (mth FI [5, 6]) 1 (mth FI [5])
  · rfl
  · rw [verifyConsistency_pos FI _ _ _ (by decide) (by decide)] at h
    simp only [Nat.sub_self, ite_true] at h
    have := ((consistencyFrom_eq_iff FI _ _ _ _).1 h).2
    revert this; decide +kernel

theorem accepts_iff_prefixOf_cp.drop_hb : ¬ weaken% accepts_iff_prefixOf_cp hb := by
  intro h
  obtain ⟨proof, hp⟩ := (h (H := FI) (Term.collisionFree Int).leafInj
    (Term.collisionFree Int).nodeInj (a := cpOf [5]) (b := ⟨1, [5, 6]⟩) (cpOf_wf _)).2
    (by decide)
  change verifyConsistency FI proof 1 (mth FI [5, 6]) 1 (mth FI [5]) = true at hp
  rw [no_proof_5_56] at hp
  cases hp

theorem accepts_iff_consistent.wit :
    ((∃ proof, verifyConsistency FI proof c01.size (mth FI c01.root) c0.size (mth FI c0.root)
      = true) ∨
      (∃ proof, verifyConsistency FI proof c0.size (mth FI c0.root) c01.size (mth FI c01.root)
        = true)) ↔ consistent c0 c01 :=
  accepts_iff_consistent (Term.collisionFree Int).leafInj (Term.collisionFree Int).nodeInj
    (cpOf_wf _) (cpOf_wf _)

theorem accepts_iff_consistent.drop_hl : ¬ weaken% accepts_iff_consistent hl := by
  intro h
  have := (h (H := leafCollide Int 0) (leafCollide_nodeInj Int 0) (a := cpOf [1]) (b := cpOf [0])
    (cpOf_wf _) (cpOf_wf _)).1 (.inl ⟨[], by decide +kernel⟩)
  revert this; decide

theorem accepts_iff_consistent.drop_hn : ¬ weaken% accepts_iff_consistent hn := by
  intro h
  have := (h (H := nodeCollide Int) (nodeCollide_leafInj Int) (a := cpOf [1, 1])
    (b := cpOf [0, 0]) (cpOf_wf _) (cpOf_wf _)).1 (.inl ⟨[], by decide +kernel⟩)
  revert this; decide

theorem accepts_iff_consistent.drop_ha : ¬ weaken% accepts_iff_consistent ha := by
  intro h
  have := (h (H := noSep) noSep_leafInj noSep_nodeInj (a := ⟨2, [99]⟩) (b := cpOf [0, 1])
    (cpOf_wf _)).1 (.inl ⟨[], by decide +kernel⟩)
  revert this; decide

theorem no_proof_56_5 (proof : List (Term Int)) :
    verifyConsistency FI proof 1 (mth FI [5]) 1 (mth FI [5, 6]) = false := by
  cases h : verifyConsistency FI proof 1 (mth FI [5]) 1 (mth FI [5, 6])
  · rfl
  · rw [verifyConsistency_pos FI _ _ _ (by decide) (by decide)] at h
    simp only [Nat.sub_self, ite_true] at h
    have := ((consistencyFrom_eq_iff FI _ _ _ _).1 h).2
    revert this; decide +kernel

theorem accepts_iff_consistent.drop_hb : ¬ weaken% accepts_iff_consistent hb := by
  intro h
  rcases (h (H := FI) (Term.collisionFree Int).leafInj (Term.collisionFree Int).nodeInj
    (a := cpOf [5]) (b := ⟨1, [5, 6]⟩) (cpOf_wf _)).2 (by decide) with
    ⟨proof, hp⟩ | ⟨proof, hp⟩
  · change verifyConsistency FI proof 1 (mth FI [5, 6]) 1 (mth FI [5]) = true at hp
    rw [no_proof_5_56] at hp; cases hp
  · change verifyConsistency FI proof 1 (mth FI [5]) 1 (mth FI [5, 6]) = true at hp
    rw [no_proof_56_5] at hp; cases hp

theorem accepts_iff_prefixOf_of_collisionFree.wit :
    (∃ proof, verifyConsistency FI proof c01.size (mth FI c01.root) c0.size (mth FI c0.root)
      = true) ↔ prefixOf c0 c01 :=
  accepts_iff_prefixOf_of_collisionFree (Term.collisionFree Int) (cpOf_wf _) (cpOf_wf _)

theorem accepts_iff_prefixOf_of_collisionFree.drop_hH :
    ¬ weaken% accepts_iff_prefixOf_of_collisionFree hH := by
  intro h
  have := (h (H := leafCollide Int 0) (a := cpOf [1]) (b := cpOf [0]) (cpOf_wf _)
    (cpOf_wf _)).1 ⟨[], by decide +kernel⟩
  revert this; decide

theorem accepts_iff_prefixOf_of_collisionFree.drop_hb :
    ¬ weaken% accepts_iff_prefixOf_of_collisionFree hb := by
  intro h
  obtain ⟨proof, hp⟩ := (h (H := FI) (Term.collisionFree Int) (a := cpOf [5])
    (b := ⟨1, [5, 6]⟩) (cpOf_wf _)).2 (by decide)
  change verifyConsistency FI proof 1 (mth FI [5, 6]) 1 (mth FI [5]) = true at hp
  rw [no_proof_5_56] at hp
  cases hp

/-! ## The lemmas

Small trees in the free model; `lf n` is the leaf hash of `n`. Hypotheses left anonymous in a
statement (`∀ …, A → B`) are dropped by position. -/

abbrev lf (n : Nat) : Term Nat := .leaf n

theorem maxPow2_lt.wit : maxPow2 5 < 5 := maxPow2_lt (by decide)

theorem maxPow2_lt.drop_h : ¬ weaken% maxPow2_lt h := by
  intro h; have := h (n := 1); revert this; decide +kernel

theorem maxPow2_eq.wit : maxPow2 5 = 2 ^ 2 := maxPow2_eq (by decide) (by decide)

theorem maxPow2_eq.drop_h1 : ¬ weaken% maxPow2_eq h1 := by
  intro h; have := h (n := 1) (j := 1) (by decide); revert this; decide +kernel

theorem maxPow2_eq.drop_h2 : ¬ weaken% maxPow2_eq h2 := by
  intro h; have := h (n := 5) (j := 0) (by decide); revert this; decide +kernel

theorem maxPow2_half.wit : maxPow2 5 % 2 = 0 ∧ maxPow2 ((5 + 1) / 2) = maxPow2 5 / 2 :=
  maxPow2_half (by decide)

theorem maxPow2_half.drop_h : ¬ weaken% maxPow2_half h := by
  intro h; have := (h (n := 2)).1; revert this; decide +kernel

theorem pair_append.wit : pair F ([lf 0, lf 1] ++ [lf 2]) = pair F [lf 0, lf 1] ++ pair F [lf 2] :=
  pair_append F _ (by decide)

theorem pair_append.drop_h : ¬ weaken% pair_append h := by
  intro h; have := h F (L₁ := [lf 0]) [lf 1]; revert this; decide

theorem getElem?_pair.wit : (pair F [lf 0, lf 1])[0]? = some (F.node (lf 0) (lf 1)) :=
  getElem?_pair F (by decide) (by decide)

theorem getElem?_pair.drop_ha : ¬ weaken% getElem?_pair ha := by
  intro h; have := h F (L := [lf 0, lf 1]) (i := 0) (a := lf 5) (b := lf 1) (by decide)
  revert this; decide

theorem getElem?_pair.drop_hb : ¬ weaken% getElem?_pair hb := by
  intro h; have := h F (L := [lf 0, lf 1]) (i := 0) (a := lf 0) (b := lf 5) (by decide)
  revert this; decide

theorem getElem?_pair_last.wit : (pair F [lf 0])[0]? = [lf 0][2 * 0]? :=
  getElem?_pair_last F (by decide)

theorem getElem?_pair_last.drop_h : ¬ weaken% getElem?_pair_last h := by
  intro h; have := h F (L := [lf 0, lf 1]) (i := 0); revert this; decide

theorem getElem?_pair_half.wit : (pair F [lf 0, lf 1, lf 2])[2 / 2]? = [lf 0, lf 1, lf 2][2]? :=
  getElem?_pair_half F (by decide) (by decide)

theorem getElem?_pair_half.drop_hK : ¬ weaken% getElem?_pair_half hK := by
  intro h; have := h F (K := [lf 0, lf 1]) (u := 0) (by decide); revert this; decide

theorem getElem?_pair_half.drop_hu : ¬ weaken% getElem?_pair_half hu := by
  intro h; have := h F (K := [lf 0, lf 1]) (u := 1) (by decide); revert this; decide

theorem pair_inj.wit : [lf 0, lf 1] = [lf 0, lf 1] :=
  pair_inj F (Term.collisionFree Nat).nodeInj rfl rfl

theorem pair_inj.drop_hn : ¬ weaken% pair_inj hn := by
  intro h; have := h (nodeCollide Nat) (A := [lf 0, lf 0]) (B := [lf 1, lf 1]) rfl (by decide)
  revert this; decide

theorem pair_inj.drop_hl : ¬ weaken% pair_inj hl := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj (A := [lf 0, lf 1]) (B := [.node (lf 0) (lf 1)])
    (by decide)
  revert this; decide

theorem pair_inj.drop_h : ¬ weaken% pair_inj h := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj (A := [lf 0]) (B := [lf 1]) rfl
  revert this; decide

theorem tree_inj.wit : [lf 0, lf 1] = [lf 0, lf 1] :=
  tree_inj F (Term.collisionFree Nat).nodeInj rfl rfl

theorem tree_inj.drop_hn : ¬ weaken% tree_inj hn := by
  intro h
  have := h (nodeCollide Nat) (A := [lf 0, lf 0]) (B := [lf 1, lf 1]) rfl (by decide +kernel)
  revert this; decide

theorem tree_inj.drop_hl : ¬ weaken% tree_inj hl := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj (A := [lf 0, lf 1]) (B := [.node (lf 0) (lf 1)])
    (by decide +kernel)
  revert this; decide

theorem tree_inj.drop_h : ¬ weaken% tree_inj h := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj (A := [lf 0]) (B := [lf 1]) rfl
  revert this; decide

theorem mth_split.wit :
    mth F [0, 1] = F.node (mth F ([0, 1].take (maxPow2 2))) (mth F ([0, 1].drop (maxPow2 2))) :=
  mth_split F (D := [0, 1]) (by decide)

theorem mth_split.drop_h : ¬ weaken% mth_split h := by
  intro h; have := h F (D := [0]); revert this; decide +kernel

theorem path_short.wit : path F 0 [0] = [] := path_short F (by decide)

theorem path_short.drop_h : ¬ weaken% path_short h := by
  intro h; have := h F (m := 0) (D := [0, 1]); revert this; decide +kernel

theorem path_eq.wit :
    path F 1 [0, 1, 2] = if 1 < maxPow2 3 then
      path F 1 ([0, 1, 2].take (maxPow2 3)) ++ [mth F ([0, 1, 2].drop (maxPow2 3))]
    else path F (1 - maxPow2 3) ([0, 1, 2].drop (maxPow2 3)) ++
      [mth F ([0, 1, 2].take (maxPow2 3))] :=
  path_eq F (D := [0, 1, 2]) (by decide)

theorem path_eq.drop_h : ¬ weaken% path_eq h := by
  intro h; have := h F (m := 0) (D := [0]); revert this; decide +kernel

theorem path_step.wit :
    path F.lift 1 [lf 0, lf 1, lf 2] =
      sib 1 [lf 0, lf 1, lf 2] ++ path F.lift (1 / 2) (pair F [lf 0, lf 1, lf 2]) :=
  path_step F (by decide)

theorem path_step.drop_hf : ¬ weaken% path_step hf := by
  intro h; have := h F (L := [lf 0, lf 1]) (f := 5); revert this; decide +kernel

theorem inclusionLoop_odd.wit :
    inclusionLoop F [lf 0] 1 1 (lf 1) = inclusionLoop F [] (1 / 2) (1 / 2) (F.node (lf 0) (lf 1)) :=
  inclusionLoop_odd F (by decide) (by decide)

theorem inclusionLoop_odd.drop_hs : ¬ weaken% inclusionLoop_odd hs := by
  intro h; have := h F (c := lf 0) (p := []) (f := 1) (s := 0) (r := lf 1) (by decide)
  revert this; decide +kernel

theorem inclusionLoop_odd.drop_hf : ¬ weaken% inclusionLoop_odd hf := by
  intro h; have := h F (c := lf 0) (p := []) (f := 0) (s := 1) (r := lf 1) (by decide)
  revert this; decide +kernel

theorem inclusionLoop_right.wit :
    inclusionLoop F [lf 1] 0 1 (lf 0) = inclusionLoop F [] (0 / 2) (1 / 2) (F.node (lf 0) (lf 1)) :=
  inclusionLoop_right F (by decide) (by decide) (by decide)

theorem inclusionLoop_right.drop_hs : ¬ weaken% inclusionLoop_right hs := by
  intro h; have := h F (c := lf 1) (p := []) (f := 2) (s := 0) (r := lf 0) (by decide) (by decide)
  revert this; decide +kernel

theorem inclusionLoop_right.drop_hf : ¬ weaken% inclusionLoop_right hf := by
  intro h
  have := h F (c := lf 0) (p := [lf 2]) (f := 1) (s := 3) (r := lf 1) (by decide) (by decide)
  revert this; decide +kernel

theorem inclusionLoop_right.drop_hfs : ¬ weaken% inclusionLoop_right hfs := by
  intro h
  have := h F (c := lf 0) (p := [lf 2]) (f := 2) (s := 2) (r := lf 1) (by decide) (by decide)
  revert this; decide +kernel

theorem inclusionLoop_even.wit :
    inclusionLoop F [lf 0] 2 2 (lf 1) = inclusionLoop F [lf 0] (2 / 2) (2 / 2) (lf 1) :=
  inclusionLoop_even F (by decide) rfl

theorem inclusionLoop_even.drop_hf : ¬ weaken% inclusionLoop_even hf := by
  intro h; have := h F (p := []) (f := 1) (s := 1) (r := lf 0) rfl; revert this; decide +kernel

theorem inclusionLoop_even.drop_hfs : ¬ weaken% inclusionLoop_even hfs := by
  intro h; have := h F (p := [lf 1]) (f := 0) (s := 2) (r := lf 0) (by decide)
  revert this; decide +kernel

theorem inclusionLoop_sound.wit : [lf 0, lf 1][0]? = some (lf 0) :=
  inclusionLoop_sound F (Term.collisionFree Nat).nodeInj 1 [lf 1] 0 (lf 0) [lf 0, lf 1]
    (F.node (lf 0) (lf 1)) (by decide) (by decide) (by decide +kernel) (by decide +kernel)

theorem inclusionLoop_sound.drop_hn : ¬ weaken% inclusionLoop_sound hn := by
  intro h
  have := h (nodeCollide Nat) 1 [lf 1] 0 (lf 5) [lf 0, lf 1] .empty (by decide) (by decide)
    (by decide +kernel) (by decide +kernel)
  revert this; decide

theorem inclusionLoop_sound.drop_11 : ¬ weaken% inclusionLoop_sound 11 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj 0 [] 0 (.node (lf 1) (lf 2)) [lf 1, lf 2]
    (.node (lf 1) (lf 2)) (by decide) (by decide +kernel) (by decide +kernel)
  revert this; decide

theorem inclusionLoop_sound.drop_12 : ¬ weaken% inclusionLoop_sound 12 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj 0 [] 1 (lf 0) [lf 0] (lf 0) (by decide)
    (by decide +kernel) (by decide +kernel)
  revert this; decide

theorem inclusionLoop_sound.drop_13 : ¬ weaken% inclusionLoop_sound 13 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj 0 [] 0 (lf 1) [lf 0] (lf 0) (by decide)
    (by decide) (by decide +kernel)
  revert this; decide

theorem inclusionLoop_sound.drop_14 : ¬ weaken% inclusionLoop_sound 14 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj 0 [] 0 (lf 1) [lf 0] (lf 1) (by decide)
    (by decide) (by decide +kernel)
  revert this; decide

theorem inclusionLoop_complete.wit :
    inclusionLoop F (path F.lift 0 [lf 0, lf 1]) 0 1 (lf 0) = some (tree F [lf 0, lf 1]) :=
  inclusionLoop_complete F 1 [lf 0, lf 1] 0 (lf 0) (by decide) (by decide)

theorem inclusionLoop_complete.drop_8 : ¬ weaken% inclusionLoop_complete 8 := by
  intro h; have := h F 0 [lf 0, lf 1] 0 (lf 0) (by decide); revert this; decide +kernel

theorem inclusionLoop_complete.drop_9 : ¬ weaken% inclusionLoop_complete 9 := by
  intro h; have := h F 0 [lf 0] 0 (lf 1) (by decide); revert this; decide +kernel

theorem consistencyLoop_odd.wit :
    consistencyLoop F [lf 0] 0 1 1 (lf 1) (lf 1) =
      consistencyLoop F [] 0 (1 / 2) (1 / 2) (F.node (lf 0) (lf 1)) (F.node (lf 0) (lf 1)) :=
  consistencyLoop_odd F (by decide) (by decide)

theorem consistencyLoop_odd.drop_ht : ¬ weaken% consistencyLoop_odd ht := by
  intro h
  have := h F (c := lf 0) (p := []) (s := 1) (t := 0) (fr := lf 1) (sr := lf 1) (by decide)
  revert this; decide +kernel

theorem consistencyLoop_odd.drop_hs : ¬ weaken% consistencyLoop_odd hs := by
  intro h
  have := h F (c := lf 0) (p := []) (s := 0) (t := 1) (fr := lf 1) (sr := lf 1) (by decide)
  revert this; decide +kernel

theorem consistencyLoop_right.wit :
    consistencyLoop F [lf 1] 0 0 1 (lf 0) (lf 0) =
      consistencyLoop F [] 0 (0 / 2) (1 / 2) (lf 0) (F.node (lf 0) (lf 1)) :=
  consistencyLoop_right F (by decide) (by decide) (by decide)

theorem consistencyLoop_right.drop_ht : ¬ weaken% consistencyLoop_right ht := by
  intro h
  have := h F (c := lf 0) (p := []) (s := 2) (t := 0) (fr := lf 1) (sr := lf 1) (by decide)
    (by decide)
  revert this; decide +kernel

theorem consistencyLoop_right.drop_hs : ¬ weaken% consistencyLoop_right hs := by
  intro h
  have := h F (c := lf 0) (p := [lf 2]) (s := 1) (t := 2) (fr := lf 1) (sr := lf 1) (by decide)
    (by decide)
  revert this; decide +kernel

theorem consistencyLoop_right.drop_hst : ¬ weaken% consistencyLoop_right hst := by
  intro h
  have := h F (c := lf 0) (p := [lf 2]) (s := 2) (t := 2) (fr := lf 1) (sr := lf 1) (by decide)
    (by decide)
  revert this; decide +kernel

theorem consistencyLoop_even.wit :
    consistencyLoop F [lf 0] 0 2 2 (lf 1) (lf 1) =
      consistencyLoop F [lf 0] 0 (2 / 2) (2 / 2) (lf 1) (lf 1) :=
  consistencyLoop_even F (by decide) rfl

theorem consistencyLoop_even.drop_hs : ¬ weaken% consistencyLoop_even hs := by
  intro h
  have := h F (p := []) (s := 1) (t := 1) (fr := lf 0) (sr := lf 0) rfl
  revert this; decide +kernel

theorem consistencyLoop_even.drop_hst : ¬ weaken% consistencyLoop_even hst := by
  intro h
  have := h F (p := [lf 1]) (s := 0) (t := 2) (fr := lf 0) (sr := lf 0) (by decide)
  revert this; decide +kernel

theorem take_succ_eq.wit : [lf 0, lf 1].take (0 + 1) = [lf 0, lf 1].take 0 ++ [lf 0] :=
  take_succ_eq (by decide)

theorem take_succ_eq.drop_h : ¬ weaken% take_succ_eq h := by
  intro h; have := h (L := [lf 0]) (i := 0) (a := lf 1); revert this; decide

theorem consistencyLoop_sound.wit :
    [lf 0][0]? = some (lf 0) ∧ [lf 0, lf 1][0]? = some (lf 0) ∧
      [lf 0].take 0 = [lf 0, lf 1].take 0 :=
  consistencyLoop_sound F (Term.collisionFree Nat).nodeInj 1 [lf 1] 0 (lf 0) (lf 0) [lf 0]
    [lf 0, lf 1] (lf 0) (.node (lf 0) (lf 1)) (by decide) (by decide) (by decide)
    (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem consistencyLoop_sound.drop_hn : ¬ weaken% consistencyLoop_sound hn := by
  intro h
  have := (h (nodeCollide Nat) 1 [lf 1] 0 (lf 0) (lf 5) [lf 0] [lf 0, lf 1] (lf 0) .empty
    (by decide) (by decide) (by decide) (by decide +kernel) (by decide +kernel)
    (by decide +kernel)).2.1
  revert this; decide

theorem consistencyLoop_sound.drop_14 : ¬ weaken% consistencyLoop_sound 14 := by
  intro h
  have := (h F (Term.collisionFree Nat).nodeInj 0 [] 0 (.node (lf 0) (lf 1)) (.node (lf 0) (lf 1))
    [lf 0, lf 1] [.node (lf 0) (lf 1)] (.node (lf 0) (lf 1)) (.node (lf 0) (lf 1)) (by decide)
    (by decide) (by decide +kernel) (by decide +kernel) (by decide +kernel)).1
  revert this; decide

theorem consistencyLoop_sound.drop_15 : ¬ weaken% consistencyLoop_sound 15 := by
  intro h
  have := (h F (Term.collisionFree Nat).nodeInj 0 [] 0 (.node (lf 0) (lf 1)) (.node (lf 0) (lf 1))
    [.node (lf 0) (lf 1)] [lf 0, lf 1] (.node (lf 0) (lf 1)) (.node (lf 0) (lf 1)) (by decide)
    (by decide) (by decide +kernel) (by decide +kernel) (by decide +kernel)).2.1
  revert this; decide

theorem consistencyLoop_sound.drop_16 : ¬ weaken% consistencyLoop_sound 16 := by
  intro h
  have := (h F (Term.collisionFree Nat).nodeInj 0 [] 1 (.node (lf 0) (lf 1)) (lf 2)
    [lf 0, lf 1] [lf 2] (.node (lf 0) (lf 1)) (lf 2) (by decide) (by decide)
    (by decide +kernel) (by decide +kernel) (by decide +kernel)).1
  revert this; decide

theorem consistencyLoop_sound.drop_17 : ¬ weaken% consistencyLoop_sound 17 := by
  intro h
  have := (h F (Term.collisionFree Nat).nodeInj 0 [] 0 (lf 5) (lf 0) [lf 0] [lf 0] (lf 0) (lf 0)
    (by decide) (by decide) (by decide) (by decide +kernel) (by decide +kernel)).1
  revert this; decide

theorem consistencyLoop_sound.drop_18 : ¬ weaken% consistencyLoop_sound 18 := by
  intro h
  have := (h F (Term.collisionFree Nat).nodeInj 0 [] 0 (lf 5) (lf 0) [lf 0] [lf 0] (lf 5) (lf 0)
    (by decide) (by decide) (by decide) (by decide +kernel) (by decide +kernel)).1
  revert this; decide

theorem consistencyLoop_sound.drop_19 : ¬ weaken% consistencyLoop_sound 19 := by
  intro h
  have := (h F (Term.collisionFree Nat).nodeInj 0 [] 0 (lf 0) (lf 5) [lf 0] [lf 0] (lf 0) (lf 5)
    (by decide) (by decide) (by decide) (by decide +kernel) (by decide +kernel)).2.1
  revert this; decide

theorem consistencyLoop_complete.wit :
    consistencyLoop F (path F.lift 0 [lf 0, lf 1]) 0 0 1 (lf 0) (lf 0) =
      some (tree F [lf 0], tree F [lf 0, lf 1]) :=
  consistencyLoop_complete F 1 0 [lf 0] [lf 0, lf 1] (lf 0) (lf 0) (by decide) (by decide)
    (by decide) (by decide) (by decide)

theorem consistencyLoop_complete.drop_10 : ¬ weaken% consistencyLoop_complete 10 := by
  intro h
  have := h F 0 0 [lf 0, lf 1] [lf 0] (lf 0) (lf 0) (by decide) (by decide) (by decide)
    (by decide)
  revert this; decide +kernel

theorem consistencyLoop_complete.drop_11 : ¬ weaken% consistencyLoop_complete 11 := by
  intro h
  have := h F 0 0 [lf 0] [lf 0, lf 1] (lf 0) (lf 0) (by decide) (by decide) (by decide)
    (by decide)
  revert this; decide +kernel

theorem consistencyLoop_complete.drop_12 : ¬ weaken% consistencyLoop_complete 12 := by
  intro h
  have := h F 1 1 [lf 5, lf 1] [lf 0, lf 1] (lf 1) (lf 1) (by decide) (by decide) (by decide)
    (by decide)
  revert this; decide +kernel

theorem consistencyLoop_complete.drop_13 : ¬ weaken% consistencyLoop_complete 13 := by
  intro h
  have := h F 0 0 [lf 0] [lf 0] (lf 5) (lf 0) (by decide) (by decide) (by decide) (by decide)
  revert this; decide +kernel

theorem consistencyLoop_complete.drop_14 : ¬ weaken% consistencyLoop_complete 14 := by
  intro h
  have := h F 0 0 [lf 0] [lf 0] (lf 0) (lf 5) (by decide) (by decide) (by decide) (by decide)
  revert this; decide +kernel

theorem subproof_self.wit : subproof F 1 [0] true = if true then [] else [mth F [0]] :=
  subproof_self F rfl

theorem subproof_self.drop_h : ¬ weaken% subproof_self h := by
  intro h; have := h F (m := 0) (D := [0]) (b := false); revert this; decide +kernel

theorem subproof_short.wit : subproof F 0 [0] true = [] := subproof_short F (by decide) (by decide)

theorem subproof_short.drop_hm : ¬ weaken% subproof_short hm := by
  intro h; have := h F (m := 1) (D := [0]) (b := false) (by decide); revert this; decide +kernel

theorem subproof_short.drop_h : ¬ weaken% subproof_short h := by
  intro h; have := h F (m := 0) (D := [0, 1]) (b := true) (by decide); revert this; decide +kernel

theorem subproof_eq.wit :
    subproof F 1 [0, 1, 2] true = if 1 ≤ maxPow2 3 then
      subproof F 1 ([0, 1, 2].take (maxPow2 3)) true ++ [mth F ([0, 1, 2].drop (maxPow2 3))]
    else subproof F (1 - maxPow2 3) ([0, 1, 2].drop (maxPow2 3)) false ++
      [mth F ([0, 1, 2].take (maxPow2 3))] :=
  subproof_eq F (by decide) (by decide)

theorem subproof_eq.drop_hm : ¬ weaken% subproof_eq hm := by
  intro h; have := h F (m := 2) (D := [0, 1]) (b := true) (by decide); revert this; decide +kernel

theorem subproof_eq.drop_h : ¬ weaken% subproof_eq h := by
  intro h; have := h F (m := 0) (D := [0]) (b := true) (by decide); revert this; decide +kernel

theorem subproof_pair.wit :
    subproof F.lift 2 [lf 0, lf 1, lf 2] true =
      subproof F.lift (2 / 2) (pair F [lf 0, lf 1, lf 2]) true :=
  subproof_pair F (by decide) (by decide) (by decide)

theorem subproof_pair.drop_hm : ¬ weaken% subproof_pair hm := by
  intro h; have := h F (m := 1) (L := [lf 0, lf 1]) (b := true) (by decide) (by decide)
  revert this; decide +kernel

theorem subproof_pair.drop_h0 : ¬ weaken% subproof_pair h0 := by
  intro h; have := h F (m := 0) (L := [lf 0, lf 1]) (b := true) (by decide) (by decide)
  revert this; decide +kernel

theorem subproof_pair.drop_hmL : ¬ weaken% subproof_pair hmL := by
  intro h; have := h F (m := 4) (L := [lf 0, lf 1]) (b := true) (by decide) (by decide)
  revert this; decide +kernel

theorem subproof_odd.wit :
    subproof F.lift 1 [lf 0, lf 1] true =
      (if 1 = 1 ∧ true = true then [] else [lf 0, lf 1][1 - 1]?.toList) ++
        path F.lift (1 - 1) [lf 0, lf 1] :=
  subproof_odd F (by decide) (by decide)

theorem subproof_odd.drop_hm : ¬ weaken% subproof_odd hm := by
  intro h; have := h F (m := 2) (L := [lf 0, lf 1, lf 2]) (b := true) (by decide)
  revert this; decide +kernel

theorem subproof_odd.drop_hmL : ¬ weaken% subproof_odd hmL := by
  intro h; have := h F (m := 3) (L := [lf 0, lf 1, lf 2]) (b := true) (by decide)
  revert this; decide +kernel

theorem shiftWhileLsb_odd.wit : shiftWhileLsb 0 3 7 = shiftWhileLsb 0 (3 / 2) (7 / 2) :=
  shiftWhileLsb_odd (by decide)

theorem shiftWhileLsb_odd.drop_hs : ¬ weaken% shiftWhileLsb_odd hs := by
  intro h; have := h (s := 2) (t := 4); revert this; decide +kernel

theorem shiftWhileLsb_even.wit : shiftWhileLsb 0 2 4 = (0, 2, 4) := shiftWhileLsb_even (by decide)

theorem shiftWhileLsb_even.drop_hs : ¬ weaken% shiftWhileLsb_even hs := by
  intro h; have := h (s := 1) (t := 2); revert this; decide +kernel

theorem consistencyFrom_pos.wit :
    consistencyFrom F [lf 0] (0, 1, 1) (lf 1) (lf 1) = true ↔
      ∃ c rest, [lf 0] = c :: rest ∧ consistencyLoop F rest 0 1 1 c c = some (lf 1, lf 1) :=
  consistencyFrom_pos F _ _ _ _ (by decide)

theorem consistencyFrom_pos.drop_hs : ¬ weaken% consistencyFrom_pos hs := by
  intro h
  obtain ⟨c, rest, he, -⟩ := (h F [] (s := 0) 0 (lf 0) (lf 0)).1 (by decide +kernel)
  cases he

theorem verifyConsistency_pos.wit :
    verifyConsistency F [] 2 (lf 0) 1 (lf 0) = consistencyFrom F []
      (if 1 - 1 = 2 - 1 then shiftUntilEq 0 (1 - 1) (2 - 1) else shiftWhileLsb 0 (1 - 1) (2 - 1))
      (lf 0) (lf 0) :=
  verifyConsistency_pos F _ _ _ (by decide) (by decide)

theorem verifyConsistency_pos.drop_h0 : ¬ weaken% verifyConsistency_pos h0 := by
  intro h; have := h F [] (n := 0) (m := 0) (lf 0) (lf 0) (by decide); revert this; decide +kernel

theorem verifyConsistency_pos.drop_hmn : ¬ weaken% verifyConsistency_pos hmn := by
  intro h; have := h F [] (n := 1) (m := 2) (lf 0) (lf 0) (by decide); revert this; decide +kernel

theorem verifyConsistency_gt.wit : verifyConsistency F [] 1 (lf 0) 2 (lf 0) = false :=
  verifyConsistency_gt F _ _ _ (by decide)

theorem verifyConsistency_gt.drop_h : ¬ weaken% verifyConsistency_gt h := by
  intro h; have := h F [] (n := 1) (m := 1) (lf 0) (lf 0); revert this; decide +kernel

theorem consistencyFrom_sound.wit : [lf 0] = [lf 0, lf 1].take (0 + 1) :=
  consistencyFrom_sound F (Term.collisionFree Nat).nodeInj 0 1 [lf 0] [lf 0, lf 1] [lf 1]
    (by decide) (by decide) (by decide) (by decide +kernel)

theorem consistencyFrom_sound.drop_hn : ¬ weaken% consistencyFrom_sound hn := by
  intro h
  have := h (nodeCollide Nat) 0 1 [lf 5] [lf 0, lf 1] [lf 1] (by decide) (by decide) (by decide)
    (by decide +kernel)
  revert this; decide

theorem consistencyFrom_sound.drop_11 : ¬ weaken% consistencyFrom_sound 11 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj 1 0 [lf 0, lf 1] [.node (lf 0) (lf 1)] []
    (by decide) (by decide) (by decide +kernel)
  revert this; decide

theorem consistencyFrom_sound.drop_12 : ¬ weaken% consistencyFrom_sound 12 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj 0 1 [lf 0, lf 1] [.node (lf 0) (lf 1), lf 2]
    [lf 2] (by decide) (by decide) (by decide +kernel)
  revert this; decide

theorem consistencyFrom_sound.drop_13 : ¬ weaken% consistencyFrom_sound 13 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj 0 1 [lf 0] [.node (lf 0) (lf 1)] [lf 1]
    (by decide) (by decide) (by decide +kernel)
  revert this; decide

theorem consistencyFrom_sound.drop_14 : ¬ weaken% consistencyFrom_sound 14 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj 0 1 [lf 5] [lf 0, lf 1] [] (by decide)
    (by decide) (by decide)
  revert this; decide

theorem consistencyFrom_complete.wit :
    consistencyFrom F (subproof F.lift (0 + 1) [lf 0, lf 1] true) (shiftWhileLsb 0 0 1)
      (tree F ([lf 0, lf 1].take (0 + 1))) (tree F [lf 0, lf 1]) = true :=
  consistencyFrom_complete F 0 1 [lf 0, lf 1] (by decide) (by decide)

theorem consistencyFrom_complete.drop_8 : ¬ weaken% consistencyFrom_complete 8 := by
  intro h; have := h F 2 2 [lf 0, lf 1, lf 2] (by decide); revert this; decide +kernel

theorem consistencyFrom_complete.drop_9 : ¬ weaken% consistencyFrom_complete 9 := by
  intro h; have := h F 0 1 [lf 0] (by decide); revert this; decide +kernel

theorem map_leaf_inj.wit : ([0] : List Nat) = [0] :=
  map_leaf_inj F (Term.collisionFree Nat).leafInj (A := [0]) (B := [0]) rfl

theorem map_leaf_inj.drop_hl : ¬ weaken% map_leaf_inj hl := by
  intro h; have := h (leafCollide Nat 0) (A := [0]) (B := [1]) rfl; revert this; decide

theorem map_leaf_inj.drop_7 : ¬ weaken% map_leaf_inj 7 := by
  intro h
  have := h F (Term.collisionFree Nat).leafInj (A := [0]) (B := [1])
  revert this; decide

end Merkle

end ProvenanceLedger.Witness

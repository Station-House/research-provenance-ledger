import ProvenanceLedger.Merkle
import ProvenanceLedger.Witness.Weaken

/-!
# Witnesses: the Merkle bridge

Every hypothesis of every theorem in `Merkle.lean` is needed (`drop_`), with the exception
below, and every theorem's hypotheses hold together on a small tree (`wit`), in the style of
`Witness/Log.lean`. The evaluations run in the kernel (`decide +kernel`), so they add no axiom.

The `drop_` counterexamples for the hash hypotheses are hash models with a collision:
`leafCollide` (every leaf hashes alike; `leaf` is not injective), `nodeCollide` (every node
hashes alike; `node` is not injective) and `collide` (one `node` collision, so one root is the
root of two different trees of one size). In each, the verifiers accept a proof the theorems
exclude: `[1]` against `[0]`, `[1, 1]` against `[0, 0]`, and with `collide` a transitivity,
`prefix_chain` and entry-binding failure on wire heads. `noSep` is injective but not
domain-separated (a leaf hashes as a node), so it satisfies `LeafInj` and `NodeInj` but not
`CollisionFree`; in it, an old checkpoint whose size is not its history's length passes
(`accepts_iff_prefixOf_cp.drop_ha`), `[99]` and `[0, 1]` share a root (`mth_inj.drop_hH`), and a
signed head opens a synthetic entry (`noSep_alias`). The new checkpoint's `Wf` is needed even in
the free model (`drop_hb`: `[5]` is a model prefix of a size-`1` checkpoint whose history is
`[5, 6]`, and no proof is accepted).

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
  accepts_iff_prefixOf_of_collisionFree (Term.collisionFree Int) (cpOf_wf _)

theorem accepts_iff_prefixOf_of_collisionFree.drop_hH :
    ¬ weaken% accepts_iff_prefixOf_of_collisionFree hH := by
  intro h
  have := (h (H := leafCollide Int 0) (a := cpOf [1]) (b := cpOf [0]) (cpOf_wf _)).1
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem accepts_iff_prefixOf_of_collisionFree.drop_hb :
    ¬ weaken% accepts_iff_prefixOf_of_collisionFree hb := by
  intro h
  obtain ⟨proof, hp⟩ := (h (H := FI) (Term.collisionFree Int) (a := cpOf [5])
    (b := ⟨1, [5, 6]⟩)).2 (by decide)
  change verifyConsistency FI proof 1 (mth FI [5, 6]) 1 (mth FI [5]) = true at hp
  rw [no_proof_5_56] at hp
  cases hp

/-! ## The lemmas

Small trees in the free model; `lf n` is the leaf hash of `n`. Hypotheses left anonymous in a
statement (`∀ …, A → B`) are dropped by position. -/

abbrev lf (n : Nat) : Term Nat := .leaf n

abbrev N01 : Term Nat := .node (lf 0) (lf 1)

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

/-- An accepting instance: both sides hold. -/
theorem consistencyFrom_pos.wit :
    consistencyFrom F [lf 1, lf 0] (0, 1, 1) N01 N01 = true ↔
      ∃ c rest, [lf 1, lf 0] = c :: rest ∧ consistencyLoop F rest 0 1 1 c c = some (N01, N01) :=
  consistencyFrom_pos F _ _ _ _ (by decide)

#guard consistencyFrom F [lf 1, lf 0] (0, 1, 1) N01 N01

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

/-! ## Wire heads (arbitrary roots)

`collide` is `node`-injective except for one collision: `node (node (lf 1) (lf 2)) (lf 3)` and
`node (lf 7) (lf 8)` are both the term `node (lf 7) (lf 8)`. So the root `R₃` below is the root
of two different trees of size `3`: one with entries `1, 2, 3`, one whose left half is the opaque
hash `lf 7` and whose last entry is `8`. -/

/-- One `node` collision: `(node (lf 1) (lf 2), lf 3)` and `(lf 7, lf 8)`. -/
def collide : HashModel Nat (Term Nat) :=
  ⟨.empty, .leaf, fun x y =>
    if x = .node (lf 1) (lf 2) ∧ y = lf 3 then .node (lf 7) (lf 8) else .node x y⟩

theorem collide_leafInj : collide.LeafInj := fun _ _ h => Term.leaf.inj h

theorem collide_not_nodeInj : ¬ collide.NodeInj := fun h =>
  absurd (h (x := .node (lf 1) (lf 2)) (y := lf 3) (x' := lf 7) (y' := lf 8) rfl).2 (by decide)

/-- The doubly-decomposed root. -/
abbrev R₃ : Term Nat := .node (lf 7) (lf 8)

/-- Under `collide`, `node x y = node (lf 7) (lf 8 ++ …)` decides on terms. -/
theorem collide_node_eq {x y z : Term Nat} (h : collide.node x y = z) :
    (x = .node (lf 1) (lf 2) ∧ y = lf 3 ∧ z = R₃) ∨ (¬ (x = .node (lf 1) (lf 2) ∧ y = lf 3) ∧
      z = .node x y) := by
  simp only [collide] at h
  split at h
  next hc => exact .inl ⟨hc.1, hc.2, h.symm⟩
  next hc => exact .inr ⟨hc, h.symm⟩

/-- A head of the log `"o"`. -/
abbrev hd (n : Nat) (r : Term Nat) : Head (Term Nat) := ⟨"o", n, r⟩

theorem extends_refl.wit : Extends F (hd 2 (.node (lf 0) (lf 1))) (hd 2 (.node (lf 0) (lf 1))) :=
  extends_refl F (fun h => absurd h (by decide))

/-- An empty head whose root is not the empty hash extends nothing, not even itself. -/
theorem extends_refl.drop_ha : ¬ weaken% extends_refl ha := by
  intro h
  have := ((extends_iff F).1 (h F (a := hd 0 (lf 0)))).2
  rcases this with ⟨-, h, -⟩ | ⟨h, -⟩
  · cases h
  · exact absurd h (by decide)

/-- `[0]`, `[0, 1]`, `[0, 1, 2]` as wire heads. -/
abbrev h₁ : Head (Term Nat) := hd 1 (lf 0)
abbrev h₂ : Head (Term Nat) := hd 2 (.node (lf 0) (lf 1))
abbrev h₃ : Head (Term Nat) := hd 3 (.node (.node (lf 0) (lf 1)) (lf 2))

theorem ext_h₁h₂ : Extends F h₁ h₂ := ⟨rfl, [lf 1], by decide +kernel⟩
theorem ext_h₂h₃ : Extends F h₂ h₃ := ⟨rfl, [lf 2], by decide +kernel⟩
theorem ext_h₁h₃ : Extends F h₁ h₃ := ⟨rfl, [lf 1, lf 2], by decide +kernel⟩

theorem extends_trans.wit : Extends F h₁ h₃ :=
  extends_trans F (Term.collisionFree Nat).nodeInj ext_h₁h₂ ext_h₂h₃

/-- With the collision, `(2, node (lf 1) (lf 2))` extends to `(3, R₃)` along one decomposition
of `R₃`, `(3, R₃)` to a size-`4` head along the other, and the first does not extend to the
third. -/
theorem extends_trans.drop_hn : ¬ weaken% extends_trans hn := by
  intro h
  have := h collide (a := hd 2 (.node (lf 1) (lf 2))) (b := hd 3 R₃)
    (c := hd 4 (.node (lf 7) (.node (lf 8) (lf 9)))) ⟨rfl, [lf 3], by decide +kernel⟩
    ⟨rfl, [lf 8, lf 9, lf 7], by decide +kernel⟩
  obtain ⟨-, h⟩ := (extends_iff collide).1 this
  rcases h with ⟨h, -⟩ | ⟨-, -, he⟩
  · exact absurd h (by decide)
  · rw [show (4 : Nat) - 1 = 3 from rfl, show (2 : Nat) - 1 = 1 from rfl,
      extAt_lt collide (by decide), show maxPow2 (3 + 1) = 2 by decide +kernel] at he
    obtain ⟨x, y, hxy, ⟨-, hx⟩ | ⟨h, -⟩⟩ := he
    · rw [show (2 : Nat) - 1 = 1 from rfl, extAt_self] at hx
      subst hx
      rcases collide_node_eq hxy.symm with ⟨-, -, h⟩ | ⟨-, h⟩ <;> cases h
    · exact absurd h (by decide)

theorem extends_trans.drop_hab : ¬ weaken% extends_trans hab := by
  intro h
  have := (extends_headOf_iff F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj
    "o" "o" [5] [0, 1, 2]).1 (h F (Term.collisionFree Nat).nodeInj (b := h₂)
      (a := headOf F "o" [5]) (c := headOf F "o" [0, 1, 2])
      ⟨rfl, [lf 2], by decide +kernel⟩)
  revert this; decide

theorem extends_trans.drop_hbc : ¬ weaken% extends_trans hbc := by
  intro h
  have := (extends_headOf_iff F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj
    "o" "o" [0] [5, 1, 2]).1 (h F (Term.collisionFree Nat).nodeInj (b := h₂)
      (a := headOf F "o" [0]) (c := headOf F "o" [5, 1, 2])
      ⟨rfl, [lf 1], by decide +kernel⟩)
  revert this; decide

theorem extends_prefix_chain.wit : Extends F h₁ h₂ ∨ Extends F h₂ h₁ :=
  extends_prefix_chain F (Term.collisionFree Nat).nodeInj ext_h₁h₃ ext_h₂h₃

/-- With the collision, `(1, node (lf 1) (lf 2))` and `(1, lf 7)` both extend to `(2, R₃)`, and
neither extends the other. -/
theorem extends_prefix_chain.drop_hn : ¬ weaken% extends_prefix_chain hn := by
  intro h
  have := h collide (a := hd 1 (.node (lf 1) (lf 2))) (b := hd 1 (lf 7)) (c := hd 2 R₃)
    ⟨rfl, [lf 3], by decide +kernel⟩ ⟨rfl, [lf 8], by decide +kernel⟩
  rcases this with ⟨-, p, hp⟩ | ⟨-, p, hp⟩ <;>
  · rw [verifyConsistency_pos collide _ _ _ (by decide) (by decide)] at hp
    simp only [Nat.sub_self, ite_true] at hp
    have := ((consistencyFrom_eq_iff collide _ _ _ _).1 hp).2
    revert this; decide

theorem extends_prefix_chain.drop_hac : ¬ weaken% extends_prefix_chain hac := by
  intro h
  rcases h F (Term.collisionFree Nat).nodeInj (a := headOf F "o" [5]) (b := headOf F "o" [0])
    (c := h₁) ⟨rfl, [], by decide +kernel⟩ with h | h <;>
  · have := (extends_headOf_iff F (Term.collisionFree Nat).leafInj
      (Term.collisionFree Nat).nodeInj "o" "o" _ _).1 h
    revert this; decide

theorem extends_prefix_chain.drop_hbc : ¬ weaken% extends_prefix_chain hbc := by
  intro h
  rcases h F (Term.collisionFree Nat).nodeInj (a := headOf F "o" [0]) (b := headOf F "o" [5])
    (c := h₁) ⟨rfl, [], by decide +kernel⟩ with h | h <;>
  · have := (extends_headOf_iff F (Term.collisionFree Nat).leafInj
      (Term.collisionFree Nat).nodeInj "o" "o" _ _).1 h
    revert this; decide

theorem includes_unique.wit : (1 : Nat) = 1 :=
  includes_unique F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj
    (a := h₂) (i := 1) ⟨[lf 0], by decide +kernel⟩ ⟨[lf 0], by decide +kernel⟩

theorem includes_unique.drop_hl : ¬ weaken% includes_unique hl := by
  intro h
  have := h (leafCollide Nat 0) (leafCollide_nodeInj Nat 0) (a := hd 1 (lf 0)) (i := 0)
    (d₁ := 1) (d₂ := 2) ⟨[], by decide +kernel⟩ ⟨[], by decide +kernel⟩
  revert this; decide

/-- With the collision, index `2` of `(3, R₃)` opens as `3` and as `8`. -/
theorem includes_unique.drop_hn : ¬ weaken% includes_unique hn := by
  intro h
  have := h collide collide_leafInj (a := hd 3 R₃) (i := 2) (d₁ := 3) (d₂ := 8)
    ⟨[.node (lf 1) (lf 2)], by decide +kernel⟩ ⟨[lf 7], by decide +kernel⟩
  revert this; decide

theorem includes_unique.drop_h₁ : ¬ weaken% includes_unique h₁ := by
  intro h
  have := h F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj (a := h₂) (i := 1)
    (d₁ := 5) (d₂ := 1) ⟨[lf 0], by decide +kernel⟩
  revert this; decide

theorem includes_unique.drop_h₂ : ¬ weaken% includes_unique h₂ := by
  intro h
  have := h F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj (a := h₂) (i := 1)
    (d₁ := 1) (d₂ := 5) ⟨[lf 0], by decide +kernel⟩
  revert this; decide

theorem includes_of_extends.wit : Includes F h₃ 1 1 :=
  includes_of_extends F (Term.collisionFree Nat).nodeInj ext_h₂h₃ ⟨[lf 0], by decide +kernel⟩

/-- With the collision, `(3, R₃)` opens index `0` as `1`, and the size-`4` head it extends along
the other decomposition (left half the opaque `lf 7`) opens no index `0` as `1`. -/
theorem includes_of_extends.drop_hn : ¬ weaken% includes_of_extends hn := by
  intro h
  have := h collide (a := hd 3 R₃) (b := hd 4 (.node (lf 7) (.node (lf 8) (lf 9)))) (i := 0)
    (d := 1) ⟨rfl, [lf 8, lf 9, lf 7], by decide +kernel⟩ ⟨[lf 2, lf 3], by decide +kernel⟩
  obtain ⟨-, hn⟩ := (includes_iff collide).1 this
  rw [show (4 : Nat) - 1 = 3 from rfl, nodeAt_pos collide (by decide),
    show maxPow2 (3 + 1) = 2 by decide +kernel] at hn
  obtain ⟨x, y, hxy, ⟨-, hx⟩ | ⟨h, -⟩⟩ := hn
  · rcases collide_node_eq hxy.symm with ⟨-, -, h⟩ | ⟨-, h⟩
    · cases h
    · cases h
      rw [show (2 : Nat) - 1 = 1 from rfl, nodeAt_pos collide (by decide)] at hx
      obtain ⟨x', y', hxy', -⟩ := hx
      rcases collide_node_eq hxy'.symm with ⟨-, -, h⟩ | ⟨-, h⟩ <;> cases h
  · exact absurd h (by decide)

theorem includes_of_extends.drop_hab : ¬ weaken% includes_of_extends hab := by
  intro h
  have := (includes_headOf_iff F (Term.collisionFree Nat).leafInj
    (Term.collisionFree Nat).nodeInj "o" [5, 6] 0 0).1
    (h F (Term.collisionFree Nat).nodeInj (a := h₂) (b := headOf F "o" [5, 6]) (i := 0) (d := 0)
      ⟨[lf 1], by decide +kernel⟩)
  revert this; decide

theorem includes_of_extends.drop_h : ¬ weaken% includes_of_extends h := by
  intro h
  have := (includes_headOf_iff F (Term.collisionFree Nat).leafInj
    (Term.collisionFree Nat).nodeInj "o" [0, 1] 0 5).1
    (h F (Term.collisionFree Nat).nodeInj (a := h₁) (b := headOf F "o" [0, 1]) (i := 0) (d := 5)
      ⟨rfl, [lf 1], by decide +kernel⟩)
  revert this; decide

theorem extends_includes_unique.wit : (0 : Nat) = 0 :=
  extends_includes_unique F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj
    (i := 0) ext_h₁h₂ ⟨[], by decide +kernel⟩ ⟨[lf 1], by decide +kernel⟩

theorem extends_includes_unique.drop_hl : ¬ weaken% extends_includes_unique hl := by
  intro h
  have := h (leafCollide Nat 0) (leafCollide_nodeInj Nat 0) (a := hd 1 (lf 0)) (b := hd 1 (lf 0))
    (i := 0) (d₁ := 1) (d₂ := 2) ⟨rfl, [], by decide +kernel⟩ ⟨[], by decide +kernel⟩
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem extends_includes_unique.drop_hn : ¬ weaken% extends_includes_unique hn := by
  intro h
  have := h collide collide_leafInj (a := hd 3 R₃) (b := hd 3 R₃) (i := 2) (d₁ := 3) (d₂ := 8)
    ⟨rfl, [], by decide +kernel⟩ ⟨[.node (lf 1) (lf 2)], by decide +kernel⟩
    ⟨[lf 7], by decide +kernel⟩
  revert this; decide

theorem extends_includes_unique.drop_hab : ¬ weaken% extends_includes_unique hab := by
  intro h
  have := h F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj (a := hd 1 (lf 0))
    (b := hd 1 (lf 1)) (i := 0) (d₁ := 0) (d₂ := 1) ⟨[], by decide +kernel⟩
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem extends_includes_unique.drop_h₁ : ¬ weaken% extends_includes_unique h₁ := by
  intro h
  have := h F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj (i := 0) (d₁ := 5)
    (d₂ := 0) ext_h₁h₂ ⟨[lf 1], by decide +kernel⟩
  revert this; decide

theorem extends_includes_unique.drop_h₂ : ¬ weaken% extends_includes_unique h₂ := by
  intro h
  have := h F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj (i := 0) (d₁ := 0)
    (d₂ := 5) ext_h₁h₂ ⟨[], by decide +kernel⟩
  revert this; decide

theorem extends_headOf_iff.wit :
    Extends F (headOf F "o" [0]) (headOf F "o" [0, 1]) ↔ "o" = "o" ∧ [0] <+: [0, 1] :=
  extends_headOf_iff F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj _ _ _ _

theorem extends_headOf_iff.drop_hl : ¬ weaken% extends_headOf_iff hl := by
  intro h
  have := (h (leafCollide Nat 0) (leafCollide_nodeInj Nat 0) "o" "o" [1] [0]).1
    ⟨rfl, [], by decide +kernel⟩
  revert this; decide

theorem extends_headOf_iff.drop_hn : ¬ weaken% extends_headOf_iff hn := by
  intro h
  have := (h (nodeCollide Nat) (nodeCollide_leafInj Nat) "o" "o" [1, 1] [0, 0]).1
    ⟨rfl, [], by decide +kernel⟩
  revert this; decide

theorem includes_headOf_iff.wit : Includes F (headOf F "o" [0, 1]) 1 1 ↔ [0, 1][1]? = some 1 :=
  includes_headOf_iff F (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj _ _ _ _

theorem includes_headOf_iff.drop_hl : ¬ weaken% includes_headOf_iff hl := by
  intro h
  have := (h (leafCollide Nat 0) (leafCollide_nodeInj Nat 0) "o" [0] 0 1).1
    ⟨[], by decide +kernel⟩
  revert this; decide

theorem includes_headOf_iff.drop_hn : ¬ weaken% includes_headOf_iff hn := by
  intro h
  have := (h (nodeCollide Nat) (nodeCollide_leafInj Nat) "o" [0, 0] 0 1).1
    ⟨[.leaf 0], by decide +kernel⟩
  revert this; decide

theorem extends_headOf_iff_prefixOf.wit :
    Extends FI (headOf FI "o" [0]) (headOf FI "o" [0, 1]) ↔
      "o" = "o" ∧ prefixOf (cpOf [0]) (cpOf [0, 1]) :=
  extends_headOf_iff_prefixOf (Term.collisionFree Int).leafInj (Term.collisionFree Int).nodeInj
    _ _ _ _

theorem extends_headOf_iff_prefixOf.drop_hl : ¬ weaken% extends_headOf_iff_prefixOf hl := by
  intro h
  have := (h (H := leafCollide Int 0) (leafCollide_nodeInj Int 0) "o" "o" [1] [0]).1
    ⟨rfl, [], by decide +kernel⟩
  revert this; decide

theorem extends_headOf_iff_prefixOf.drop_hn : ¬ weaken% extends_headOf_iff_prefixOf hn := by
  intro h
  have := (h (H := nodeCollide Int) (nodeCollide_leafInj Int) "o" "o" [1, 1] [0, 0]).1
    ⟨rfl, [], by decide +kernel⟩
  revert this; decide

/-- Without domain separation (`noSep`, where leaf `99` hashes as `node (leaf 0) (leaf 1)`), the
head of `[0, 1]` signed as a one-entry head opens index `0` as the synthetic entry `99`. -/
theorem noSep_alias :
    Includes noSep (⟨"o", 1, mth noSep [0, 1]⟩ : Head (Term Int)) 0 99 :=
  ⟨[], by decide +kernel⟩

/-! ## The arbitrary-roots lemmas

Facts about `NodeAt`, `PathAt` and `ExtAt` on small trees come from accepted proofs, through the
characterisations (`inclusionLoop_iff`, `consistencyLoop_iff`, `verifyConsistency_iff`). -/

/-- Under the free model, `ExtAt` between the heads of two histories is the prefix order. -/
theorem extAt_hist {A B : List Nat} (h0 : 0 < A.length) (hle : A.length ≤ B.length)
    (h : ExtAt F (B.length - 1) (A.length - 1) (mth F A) (mth F B)) : A <+: B :=
  (consistency_iff (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj A B).1
    ((verifyConsistency_iff F h0 hle).2 h)

/-- Under the free model, `NodeAt` in the head of a history is the history's entry. -/
theorem nodeAt_hist {D : List Nat} {i d : Nat} (hi : i < D.length)
    (h : NodeAt F (D.length - 1) i (lf d) (mth F D)) : D[i]? = some d :=
  (inclusion_iff (Term.collisionFree Nat).leafInj (Term.collisionFree Nat).nodeInj D i d).1
    ((verifyInclusion_iff_nodeAt F).2 ⟨hi, h⟩)

theorem inclusionLoop_iff.wit : NodeAt F 1 0 (lf 0) (mth F [0, 1]) :=
  (inclusionLoop_iff F (by decide)).1 ⟨[lf 1], by decide +kernel⟩

theorem inclusionLoop_iff.drop_8 : ¬ weaken% inclusionLoop_iff 8 := by
  intro h
  have := ((nodeAt_zero F).1 ((h F (t := 0) (f := 1) (r := lf 0) (R := lf 0)).1 ⟨[], rfl⟩)).1
  revert this; decide

theorem consistencyLoop_iff.wit : PathAt F 1 0 (lf 0) (lf 0) (lf 0) (mth F [0, 1]) :=
  (consistencyLoop_iff F (by decide)).1 ⟨[lf 1], by decide +kernel⟩

theorem consistencyLoop_iff.drop_10 : ¬ weaken% consistencyLoop_iff 10 := by
  intro h
  have := ((pathAt_zero F).1 ((h F (t := 0) (s := 1) (fr := lf 0) (sr := lf 0) (ra := lf 0)
    (rb := lf 0)).1 ⟨[], rfl⟩)).1
  revert this; decide

theorem verifyConsistency_iff.wit : ExtAt F (2 - 1) (1 - 1) (mth F [0]) (mth F [0, 1]) :=
  (verifyConsistency_iff F (by decide) (by decide)).1 ⟨[lf 1], by decide +kernel⟩

theorem ext_01_012 : ExtAt F (3 - 1) (2 - 1) (mth F [0, 1]) (mth F [0, 1, 2]) :=
  (verifyConsistency_iff F (by decide) (by decide)).1 ⟨[lf 2], by decide +kernel⟩

theorem ext_0_012 : ExtAt F (3 - 1) (1 - 1) (mth F [0]) (mth F [0, 1, 2]) :=
  (verifyConsistency_iff F (by decide) (by decide)).1 ⟨[lf 1, lf 2], by decide +kernel⟩

theorem verifyConsistency_iff.drop_h0 : ¬ weaken% verifyConsistency_iff h0 := by
  intro h
  obtain ⟨p, hp⟩ := (h F (m := 0) (n := 0) (ra := lf 0) (rb := lf 0) (by decide)).2
    ((extAt_self F).2 rfl)
  have := ((verifyConsistency_zero_iff F).1 ⟨p, hp⟩).1
  cases this

theorem verifyConsistency_iff.drop_hmn : ¬ weaken% verifyConsistency_iff hmn := by
  intro h
  obtain ⟨p, hp⟩ := (h F (m := 1) (n := 0) (ra := lf 0) (rb := lf 0) (by decide)).2
    ((extAt_self F).2 rfl)
  rw [verifyConsistency_gt F _ _ _ (by decide)] at hp
  cases hp

theorem nodeAt_pos.wit : ∃ x y, mth F [0, 1] = F.node x y := by
  obtain ⟨x, y, h, -⟩ := (nodeAt_pos F (by decide)).1 inclusionLoop_iff.wit
  exact ⟨x, y, h⟩

theorem nodeAt_pos.drop_ht : ¬ weaken% nodeAt_pos ht := by
  intro h
  obtain ⟨x, y, he, -⟩ := (h F (t := 0) (f := 0) (r := lf 0) (R := lf 0)).1
    ((nodeAt_zero F).2 ⟨rfl, rfl⟩)
  cases he

theorem pathAt_pos.wit : ∃ x y, mth F [0, 1] = F.node x y := by
  obtain ⟨x, y, h, -⟩ := (pathAt_pos F (by decide)).1 consistencyLoop_iff.wit
  exact ⟨x, y, h⟩

theorem pathAt_pos.drop_ht : ¬ weaken% pathAt_pos ht := by
  intro h
  obtain ⟨x, y, he, -⟩ := (h F (t := 0) (s := 0) (fr := lf 0) (sr := lf 0) (ra := lf 0)
    (rb := lf 0)).1 ((pathAt_zero F).2 ⟨rfl, rfl, rfl⟩)
  cases he

theorem upStep_congr.wit : UpStep F 1 3 = UpStep F 3 5 :=
  upStep_congr F rfl (fun h => absurd h (by decide)) (fun h => absurd h (by decide))

theorem upStep_congr.drop_h1 : ¬ weaken% upStep_congr h1 := by
  intro h
  have e := congrFun (congrFun (h F (f := 0) (t := 5) (f' := 1) (t' := 5) (fun _ => by decide)
    (fun _ => by decide)) (lf 0)) N01
  have hu : UpStep F 0 5 (lf 0) N01 := .inr (.inl ⟨rfl, by decide, lf 1, rfl⟩)
  rw [e] at hu
  rcases hu with ⟨-, c, hc⟩ | ⟨h, -⟩ | ⟨h, -⟩
  · cases hc
  · exact absurd h (by decide)
  · exact absurd h (by decide)

theorem upStep_congr.drop_h2 : ¬ weaken% upStep_congr h2 := by
  intro h
  have e := congrFun (congrFun (h F (f := 2) (t := 1) (f' := 2) (t' := 5) rfl
    (fun _ => by decide)) (lf 0)) N01
  have hu : UpStep F 2 5 (lf 0) N01 := .inr (.inl ⟨rfl, by decide, lf 1, rfl⟩)
  rw [← e] at hu
  rcases hu with ⟨h, -⟩ | ⟨-, h, -⟩ | ⟨-, h, -⟩ <;> exact absurd h (by decide)

theorem upStep_congr.drop_h3 : ¬ weaken% upStep_congr h3 := by
  intro h
  have e := congrFun (congrFun (h F (f := 2) (t := 2) (f' := 2) (t' := 1) rfl
    (fun _ => by decide)) (lf 0)) (lf 0)
  have hu : UpStep F 2 2 (lf 0) (lf 0) := .inr (.inr ⟨rfl, rfl, rfl⟩)
  rw [e] at hu
  rcases hu with ⟨h, -⟩ | ⟨-, h, -⟩ | ⟨-, h, -⟩ <;> exact absurd h (by decide)

theorem upStep2_congr.wit : UpStep2 F 1 3 = UpStep2 F 3 5 :=
  upStep2_congr F rfl (fun h => absurd h (by decide)) (fun h => absurd h (by decide))

theorem upStep2_congr.drop_h1 : ¬ weaken% upStep2_congr h1 := by
  intro h
  have e := congrFun (congrFun (congrFun (congrFun (h F (s := 0) (t := 5) (s' := 1) (t' := 5)
    (fun _ => by decide) (fun _ => by decide)) (lf 0)) (lf 0)) (lf 0)) N01
  have hu : UpStep2 F 0 5 (lf 0) (lf 0) (lf 0) N01 := .inr (.inl ⟨rfl, by decide, rfl, lf 1, rfl⟩)
  rw [e] at hu
  rcases hu with ⟨-, c, hc, -⟩ | ⟨h, -⟩ | ⟨h, -⟩
  · cases hc
  · exact absurd h (by decide)
  · exact absurd h (by decide)

theorem upStep2_congr.drop_h2 : ¬ weaken% upStep2_congr h2 := by
  intro h
  have e := congrFun (congrFun (congrFun (congrFun (h F (s := 2) (t := 1) (s' := 2) (t' := 5) rfl
    (fun _ => by decide)) (lf 0)) (lf 0)) (lf 0)) N01
  have hu : UpStep2 F 2 5 (lf 0) (lf 0) (lf 0) N01 := .inr (.inl ⟨rfl, by decide, rfl, lf 1, rfl⟩)
  rw [← e] at hu
  rcases hu with ⟨h, -⟩ | ⟨-, h, -⟩ | ⟨-, h, -⟩ <;> exact absurd h (by decide)

theorem upStep2_congr.drop_h3 : ¬ weaken% upStep2_congr h3 := by
  intro h
  have e := congrFun (congrFun (congrFun (congrFun (h F (s := 2) (t := 2) (s' := 2) (t' := 1) rfl
    (fun _ => by decide)) (lf 0)) (lf 0)) (lf 0)) (lf 0)
  have hu : UpStep2 F 2 2 (lf 0) (lf 0) (lf 0) (lf 0) := .inr (.inr ⟨rfl, rfl, rfl, rfl⟩)
  rw [e] at hu
  rcases hu with ⟨h, -⟩ | ⟨-, h, -⟩ | ⟨-, h, -⟩ <;> exact absurd h (by decide)

theorem nodeAt_up.wit :
    ∃ r', UpStep F 0 1 (lf 0) r' ∧ NodeAt F (1 / 2) (0 / 2) r' (mth F [0, 1]) :=
  (nodeAt_up F (by decide)).1 inclusionLoop_iff.wit

theorem nodeAt_up.drop_8 : ¬ weaken% nodeAt_up 8 := by
  intro h
  have := ((nodeAt_zero F).1 ((h F (t := 0) (f := 1) (r := lf 1) (R := N01)).2
    ⟨N01, .inl ⟨rfl, lf 0, rfl⟩, (nodeAt_zero F).2 ⟨rfl, rfl⟩⟩)).1
  revert this; decide

theorem pathAt_up.wit : ∃ fr' sr', UpStep2 F 0 1 (lf 0) (lf 0) fr' sr' ∧
    PathAt F (1 / 2) (0 / 2) fr' sr' (lf 0) (mth F [0, 1]) :=
  (pathAt_up F (by decide)).1 consistencyLoop_iff.wit

theorem pathAt_up.drop_10 : ¬ weaken% pathAt_up 10 := by
  intro h
  have := ((pathAt_zero F).1 ((h F (t := 0) (s := 1) (fr := lf 1) (sr := lf 1) (ra := N01)
    (rb := N01)).2 ⟨N01, N01, .inl ⟨rfl, lf 0, rfl, rfl⟩, (pathAt_zero F).2 ⟨rfl, rfl, rfl⟩⟩)).1
  revert this; decide

theorem extAt_lt.wit : ∃ x y, mth F [0, 1] = F.node x y := by
  obtain ⟨x, y, h, -⟩ := (extAt_lt F (by decide)).1 verifyConsistency_iff.wit
  exact ⟨x, y, h⟩

theorem extAt_lt.drop_hst : ¬ weaken% extAt_lt hst := by
  intro h
  obtain ⟨x, y, he, -⟩ := (h F (t := 0) (s := 0) (ra := lf 0) (rb := lf 0)).1
    ((extAt_self F).2 rfl)
  cases he

theorem extAt_le.wit : 1 - 1 ≤ 2 - 1 := extAt_le F verifyConsistency_iff.wit

theorem extAt_le.drop_h : ¬ weaken% extAt_le h := by
  intro h; have := h F (t := 0) (s := 1) (ra := lf 0) (rb := lf 0); revert this; decide

theorem extAt_odd.wit : ExtAt F ((3 - 1) / 2) ((2 - 1) / 2) (mth F [0, 1]) (mth F [0, 1, 2]) :=
  (extAt_odd F (by decide) (by decide)).1 ext_01_012

theorem extAt_odd.drop_8 : ¬ weaken% extAt_odd 8 := by
  intro h
  have := (extAt_self F).1 ((h F (t := 1) (s := 0) (ra := mth F [0]) (rb := mth F [0, 1])
    (by decide)).1 verifyConsistency_iff.wit)
  revert this; decide +kernel

theorem extAt_odd.drop_9 : ¬ weaken% extAt_odd 9 := by
  intro h
  have := extAt_le F ((h F (t := 0) (s := 1) (ra := lf 0) (rb := lf 0) (by decide)).2
    ((extAt_self F).2 rfl))
  revert this; decide

theorem extAt_iff_pathAt.wit : ∃ h, PathAt F (2 - 1) (1 - 1) h h (mth F [0]) (mth F [0, 1]) :=
  (extAt_iff_pathAt F (by decide) (.inl (by decide))).1 verifyConsistency_iff.wit

/-- The tree of size `2` with the opaque root `lf 0` is a prefix of `node (lf 0) (lf 9)`, and no
loop state starting from one node of it reaches that root. -/
theorem extAt_iff_pathAt.drop_8 : ¬ weaken% extAt_iff_pathAt 8 := by
  intro h
  obtain ⟨g, hp⟩ := (h F (t := 2) (s := 1) (ra := lf 0) (rb := .node (lf 0) (lf 9))
    (.inl (by decide))).1 ((verifyConsistency_iff F (m := 2) (n := 3) (by decide)
      (by decide)).1 ⟨[lf 9], by decide +kernel⟩)
  rw [pathAt_pos F (by decide), show maxPow2 (2 + 1) = 2 by decide +kernel] at hp
  obtain ⟨x, y, he, ⟨-, hx⟩ | ⟨hlt, -⟩⟩ := hp
  · obtain ⟨rfl, rfl⟩ := Term.node.inj he
    rw [show (2 : Nat) - 1 = 1 from rfl, pathAt_pos F (by decide),
      show maxPow2 (1 + 1) = 1 by decide +kernel] at hx
    obtain ⟨x', y', -, ⟨hlt, -⟩ | ⟨-, ra', hra, -⟩⟩ := hx
    · exact absurd hlt (by decide)
    · cases hra
  · exact absurd hlt (by decide)

theorem extAt_iff_pathAt.drop_9 : ¬ weaken% extAt_iff_pathAt 9 := by
  intro h
  obtain ⟨g, hp⟩ := (h F (t := 2) (s := 2) (ra := lf 0) (rb := lf 0) (by decide)).1
    ((extAt_self F).2 rfl)
  rw [pathAt_pos F (by decide)] at hp
  obtain ⟨x, y, he, -⟩ := hp
  cases he

theorem pathAt_zero_fr.wit : lf 0 = lf 0 := pathAt_zero_fr F consistencyLoop_iff.wit

theorem pathAt_zero_fr.drop_9 : ¬ weaken% pathAt_zero_fr 9 := by
  intro h
  have := h F (t := 0) (fr := lf 0) (sr := lf 0) (ra := lf 1) (rb := lf 0)
  revert this; decide

theorem consistencyFrom_iff.wit :
    ∃ p, consistencyFrom F p (shiftWhileLsb 0 0 1) (mth F [0]) (mth F [0, 1]) = true :=
  (consistencyFrom_iff F (by decide)).2 verifyConsistency_iff.wit

/-- Equal sizes from the shifts on: an opaque root equals itself, but the loop needs a start
node below it. -/
theorem consistencyFrom_iff.drop_9 : ¬ weaken% consistencyFrom_iff 9 := by
  intro h
  obtain ⟨p, hp⟩ := (h F (s := 2) (t := 2) (ra := lf 0) (rb := lf 0)).2 ((extAt_self F).2 rfl)
  rw [shiftWhileLsb_even (by decide), consistencyFrom_pos F _ _ _ _ (by decide)] at hp
  obtain ⟨c, rest, -, hl⟩ := hp
  have hp := (consistencyLoop_iff F (by decide)).1 ⟨rest, hl⟩
  rw [pathAt_pos F (by decide)] at hp
  obtain ⟨x, y, he, -⟩ := hp
  cases he

theorem maxPow2_between.wit : maxPow2 5 = maxPow2 7 :=
  maxPow2_between (by decide +kernel) (by decide)

theorem maxPow2_between.drop_h1 : ¬ weaken% maxPow2_between h1 := by
  intro h; have := h (M := 3) (N := 7) (by decide); revert this; decide +kernel

theorem maxPow2_between.drop_h2 : ¬ weaken% maxPow2_between h2 := by
  intro h; have := h (M := 9) (N := 7) (by decide +kernel); revert this; decide +kernel

theorem extAt_trans.wit : ExtAt F (3 - 1) (1 - 1) (mth F [0]) (mth F [0, 1, 2]) :=
  extAt_trans F (Term.collisionFree Nat).nodeInj verifyConsistency_iff.wit ext_01_012

/-- Under `collide`, `node (lf 1) (lf 2)` (size `2`) is no prefix of the size-`4` head. -/
theorem not_ext_collide :
    ¬ ExtAt collide 3 1 (.node (lf 1) (lf 2)) (.node (lf 7) (.node (lf 8) (lf 9))) := by
  intro he
  rw [extAt_lt collide (by decide), show maxPow2 (3 + 1) = 2 by decide +kernel] at he
  obtain ⟨x, y, hxy, ⟨-, hx⟩ | ⟨h, -⟩⟩ := he
  · rw [show (2 : Nat) - 1 = 1 from rfl, extAt_self] at hx
    subst hx
    rcases collide_node_eq hxy.symm with ⟨-, -, h⟩ | ⟨-, h⟩ <;> cases h
  · exact absurd h (by decide)

theorem extAt_trans.drop_hn : ¬ weaken% extAt_trans hn := by
  intro h
  exact not_ext_collide (h collide
    ((verifyConsistency_iff collide (m := 2) (n := 3) (by decide) (by decide)).1
      ⟨[lf 3], by decide +kernel⟩ : ExtAt collide (3 - 1) (2 - 1) (.node (lf 1) (lf 2)) R₃)
    ((verifyConsistency_iff collide (m := 3) (n := 4) (by decide) (by decide)).1
      ⟨[lf 8, lf 9, lf 7], by decide +kernel⟩))

theorem extAt_trans.drop_11 : ¬ weaken% extAt_trans 11 := by
  intro h
  have := extAt_hist (A := [5]) (B := [0, 1, 2]) (by decide) (by decide)
    (h F (Term.collisionFree Nat).nodeInj (r1 := mth F [5]) ext_01_012)
  revert this; decide

theorem extAt_trans.drop_12 : ¬ weaken% extAt_trans 12 := by
  intro h
  have := extAt_hist (A := [0]) (B := [5, 1, 2]) (by decide) (by decide)
    (h F (Term.collisionFree Nat).nodeInj (t3 := 2) (r3 := mth F [5, 1, 2])
      verifyConsistency_iff.wit)
  revert this; decide

theorem extAt_chain.wit : ExtAt F (2 - 1) (1 - 1) (mth F [0]) (mth F [0, 1]) :=
  extAt_chain F (Term.collisionFree Nat).nodeInj ext_0_012 ext_01_012 (by decide)

/-- Under `collide`, `node (lf 1) (lf 2)` and `lf 7` are both size-`1` prefixes of `R₃`. -/
theorem extAt_chain.drop_hn : ¬ weaken% extAt_chain hn := by
  intro h
  have := (extAt_self collide).1 (h collide
    ((verifyConsistency_iff collide (m := 1) (n := 2) (by decide) (by decide)).1
      ⟨[lf 3], by decide +kernel⟩ : ExtAt collide (2 - 1) (1 - 1) (.node (lf 1) (lf 2)) R₃)
    ((verifyConsistency_iff collide (m := 1) (n := 2) (by decide) (by decide)).1
      ⟨[lf 8], by decide +kernel⟩ : ExtAt collide (2 - 1) (1 - 1) (lf 7) R₃) (Nat.le_refl _))
  cases this

theorem extAt_chain.drop_11 : ¬ weaken% extAt_chain 11 := by
  intro h
  have := (extAt_self F).1 (h F (Term.collisionFree Nat).nodeInj (r1 := mth F [5])
    verifyConsistency_iff.wit (Nat.le_refl _))
  revert this; decide +kernel

theorem extAt_chain.drop_12 : ¬ weaken% extAt_chain 12 := by
  intro h
  have := (extAt_self F).1 (h F (Term.collisionFree Nat).nodeInj (s2 := 0) (r2 := mth F [5])
    verifyConsistency_iff.wit (Nat.le_refl _))
  revert this; decide +kernel

theorem extAt_chain.drop_13 : ¬ weaken% extAt_chain 13 := by
  intro h
  have := extAt_le F (h F (Term.collisionFree Nat).nodeInj ((extAt_self F).2 rfl :
    ExtAt F (2 - 1) (2 - 1) (mth F [0, 1]) (mth F [0, 1])) verifyConsistency_iff.wit)
  revert this; decide

theorem nodeAt_unique.wit : lf 0 = lf 0 :=
  nodeAt_unique F (Term.collisionFree Nat).nodeInj inclusionLoop_iff.wit inclusionLoop_iff.wit

theorem nodeAt_unique.drop_hn : ¬ weaken% nodeAt_unique hn := by
  intro h
  have := h collide
    ((inclusionLoop_iff collide (t := 2) (f := 2) (r := lf 3) (R := R₃) (by decide)).1
      ⟨[.node (lf 1) (lf 2)], by decide +kernel⟩)
    ((inclusionLoop_iff collide (t := 2) (f := 2) (r := lf 8) (R := R₃) (by decide)).1
      ⟨[lf 7], by decide +kernel⟩)
  revert this; decide

theorem nodeAt_unique.drop_10 : ¬ weaken% nodeAt_unique 10 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj (r1 := lf 5) inclusionLoop_iff.wit
  revert this; decide

theorem nodeAt_unique.drop_11 : ¬ weaken% nodeAt_unique 11 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj (r2 := lf 5) inclusionLoop_iff.wit
  revert this; decide

theorem nodeAt_le.wit : 0 ≤ 1 := nodeAt_le F inclusionLoop_iff.wit

theorem nodeAt_le.drop_8 : ¬ weaken% nodeAt_le 8 := by
  intro h; have := h F (t := 0) (f := 1) (r := lf 0) (R := lf 0); revert this; decide

theorem nodeAt_of_extAt.wit : NodeAt F (3 - 1) 0 (lf 0) (mth F [0, 1, 2]) :=
  nodeAt_of_extAt F (Term.collisionFree Nat).nodeInj ext_01_012 inclusionLoop_iff.wit

/-- Under `collide`, index `0` of `(3, R₃)` is `1`, but not of the size-`4` head it extends along
the other decomposition. -/
theorem nodeAt_of_extAt.drop_hn : ¬ weaken% nodeAt_of_extAt hn := by
  intro h
  have hn := h collide
    ((verifyConsistency_iff collide (m := 3) (n := 4) (by decide) (by decide)).1
      ⟨[lf 8, lf 9, lf 7], by decide +kernel⟩ :
        ExtAt collide (4 - 1) (3 - 1) R₃ (.node (lf 7) (.node (lf 8) (lf 9))))
    ((inclusionLoop_iff collide (t := 2) (f := 0) (r := lf 1) (R := R₃) (by decide)).1
      ⟨[lf 2, lf 3], by decide +kernel⟩)
  rw [show (4 : Nat) - 1 = 3 from rfl, nodeAt_pos collide (by decide),
    show maxPow2 (3 + 1) = 2 by decide +kernel] at hn
  obtain ⟨x, y, hxy, ⟨-, hx⟩ | ⟨h, -⟩⟩ := hn
  · rcases collide_node_eq hxy.symm with ⟨-, -, h⟩ | ⟨-, h⟩
    · cases h
    · cases h
      rw [show (2 : Nat) - 1 = 1 from rfl, nodeAt_pos collide (by decide)] at hx
      obtain ⟨x', y', hxy', -⟩ := hx
      rcases collide_node_eq hxy'.symm with ⟨-, -, h⟩ | ⟨-, h⟩ <;> cases h
  · exact absurd h (by decide)

theorem nodeAt_of_extAt.drop_11 : ¬ weaken% nodeAt_of_extAt 11 := by
  intro h
  have := nodeAt_hist (D := [0, 1]) (i := 0) (d := 5) (by decide)
    (h F (Term.collisionFree Nat).nodeInj (t := 1) (s := 0) (ra := mth F [5])
      ((inclusionLoop_iff F (by decide)).1 ⟨[], by decide +kernel⟩))
  revert this; decide

theorem nodeAt_of_extAt.drop_12 : ¬ weaken% nodeAt_of_extAt 12 := by
  intro h
  have := nodeAt_hist (D := [0, 1]) (i := 0) (d := 5) (by decide)
    (h F (Term.collisionFree Nat).nodeInj (l := lf 5) verifyConsistency_iff.wit)
  revert this; decide

theorem extAt_mth.wit : mth F [0] = mth F ([0, 1].take (0 + 1)) :=
  extAt_mth F (Term.collisionFree Nat).nodeInj (L := [0, 1]) (by decide) verifyConsistency_iff.wit

theorem extAt_mth.drop_hn : ¬ weaken% extAt_mth hn := by
  intro h
  have := h (nodeCollide Nat) (t := 1) (L := [0, 0]) (s := 0) (ra := lf 1) (by decide)
    ((verifyConsistency_iff (nodeCollide Nat) (m := 1) (n := 2) (by decide) (by decide)).1
      ⟨[lf 5], by decide +kernel⟩)
  revert this; decide +kernel

theorem extAt_mth.drop_9 : ¬ weaken% extAt_mth 9 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj (t := 1) (L := [0, 1, 2]) (s := 0)
    (ra := N01) ((verifyConsistency_iff F (m := 1) (n := 2) (by decide) (by decide)).1
      ⟨[lf 2], by decide +kernel⟩)
  revert this; decide +kernel

theorem extAt_mth.drop_10 : ¬ weaken% extAt_mth 10 := by
  intro h
  have := h F (Term.collisionFree Nat).nodeInj (t := 1) (L := [0, 1]) (s := 0) (ra := lf 5)
    (by decide)
  revert this; decide +kernel

theorem mth_inj.wit : ([0, 1] : List Nat) = [0, 1] := mth_inj F (Term.collisionFree Nat) rfl

/-- Without domain separation, `[99]` and `[0, 1]` have one root. -/
theorem mth_inj.drop_hH : ¬ weaken% mth_inj hH := by
  intro h
  have := h noSep (A := [99]) (B := [0, 1]) (by decide +kernel)
  revert this; decide

theorem mth_inj.drop_7 : ¬ weaken% mth_inj 7 := by
  intro h
  have := h F (Term.collisionFree Nat) (A := [0]) (B := [1])
  revert this; decide

end Merkle

end ProvenanceLedger.Witness

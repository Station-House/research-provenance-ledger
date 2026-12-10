import ProvenanceLedger.Time
import ProvenanceLedger.Witness.Weaken

/-!
# Vacuity witnesses for O23 (`ProvenanceLedger.Time`)

For each of `ckpt_between_honest`, `late_after_honest`, `O23_ckpt` and `O23_late`: a satisfying
instance that applies the theorem itself (`wit`), with a faulty attester present, and for each
hypothesis a counterexample to the statement without it (`drop_`, built with `weaken%`). The
`drop_` seals are nonempty, and each sits at the boundary its hypothesis guards: in particular,
`O23_ckpt.drop_hdup` shows that one faulty attester counted twice moves `T_ckpt` below every
honest time, so the seal's distinctness is needed.
-/

namespace ProvenanceLedger.Witness.Time

open ProvenanceLedger.Time

/-! ## Per attestation -/

/-- Two attestations: one faulty and backdated to 0, one honest at 10. -/
def backdated : List Att := [⟨0, false⟩, ⟨10, true⟩]

/-- One faulty attestation at 0. -/
def lone : List Att := [⟨0, false⟩]

/-- Three attestations, one of them faulty and far in the future. -/
def oneFaulty : List Att := [⟨5, true⟩, ⟨7, true⟩, ⟨1000, false⟩]

theorem backdated_ckpt : tCkpt backdated = some 0 := by
  have : sorted backdated = backdated := List.mergeSort_of_pairwise (by decide)
  rw [tCkpt, this]; decide

theorem oneFaulty_ckpt : tCkpt oneFaulty = some 7 := by
  have : sorted oneFaulty = oneFaulty := List.mergeSort_of_pairwise (by decide)
  rw [tCkpt, this]; decide

theorem oneFaulty_late : tLate oneFaulty = some 1000 := by decide

/-- `backdated`'s lower median, 0, is below its only honest time. -/
theorem backdated_not_between :
    ¬ ∃ t, tCkpt backdated = some t ∧
      (∃ a, a ∈ backdated ∧ a.honest = true ∧ a.time ≤ t) ∧
      (∃ b, b ∈ backdated ∧ b.honest = true ∧ t ≤ b.time) := by
  rintro ⟨t, ht, ⟨a, ha, hh, hle⟩, -⟩
  rw [backdated_ckpt] at ht
  cases ht
  simp [backdated] at ha
  rcases ha with rfl | rfl <;> simp_all

theorem ckpt_between_honest.wit :
    ∃ t, tCkpt oneFaulty = some t ∧
      (∃ a, a ∈ oneFaulty ∧ a.honest = true ∧ a.time ≤ t) ∧
      (∃ b, b ∈ oneFaulty ∧ b.honest = true ∧ t ≤ b.time) :=
  ckpt_between_honest oneFaulty (by decide)

theorem ckpt_between_honest.drop_h : ¬ weaken% ckpt_between_honest h :=
  fun H => backdated_not_between (H backdated)

theorem late_after_honest.wit :
    ∃ t, tLate oneFaulty = some t ∧ ∃ a, a ∈ oneFaulty ∧ a.honest = true ∧ a.time ≤ t :=
  late_after_honest oneFaulty (by decide)

theorem late_after_honest.drop_h : ¬ weaken% late_after_honest h := by
  intro H
  obtain ⟨_, -, a, ha, hh, -⟩ := H lone
  revert a; decide

/-! ## Per attester -/

/-- Attester 0 is faulty; every other attester is honest. -/
def hon (i : Nat) : Bool := i != 0

/-- Attester 0 backdates to 0; attester 1 says 10. -/
def sBack : List Signed := [⟨0, 0⟩, ⟨1, 10⟩]

/-- Attesters 1 and 2 honest; attester 0 far in the future. -/
def sOne : List Signed := [⟨1, 5⟩, ⟨2, 7⟩, ⟨0, 1000⟩]

/-- Attester 0, faulty, counted twice. -/
def sDup : List Signed := [⟨0, 0⟩, ⟨0, 0⟩, ⟨1, 10⟩]

/-- Attester 0 alone. -/
def sLone : List Signed := [⟨0, 0⟩]

/-- Attester 0 alone, counted twice. -/
def sLoneDup : List Signed := [⟨0, 0⟩, ⟨0, 0⟩]

theorem sBack_ckpt : tCkpt (view hon sBack) = some 0 := by
  have : sorted (view hon sBack) = view hon sBack := List.mergeSort_of_pairwise (by decide)
  rw [tCkpt, this]; decide

theorem sDup_ckpt : tCkpt (view hon sDup) = some 0 := by
  have : sorted (view hon sDup) = view hon sDup := List.mergeSort_of_pairwise (by decide)
  rw [tCkpt, this]; decide

theorem sOne_ckpt : tCkpt (view hon sOne) = some 7 := by
  have : sorted (view hon sOne) = view hon sOne := List.mergeSort_of_pairwise (by decide)
  rw [tCkpt, this]; decide

/-! Closed hypotheses are checked by Boolean reflection through `List.all` and `memN`, because
`decide` on list membership goes through `Classical.choice`. -/

/-- Membership in a list of attester ids, by `Nat.beq`. -/
def memN (x : Nat) : List Nat → Bool
  | [] => false
  | y :: ys => Nat.beq y x || memN x ys

theorem memN_sound (x : Nat) : ∀ b : List Nat, memN x b = true → x ∈ b
  | [], h => nomatch h
  | y :: ys, h => by
    unfold memN at h
    cases hb : Nat.beq y x with
    | true => rw [Nat.eq_of_beq_eq_true hb]; exact List.mem_cons_self ..
    | false => rw [hb, Bool.false_or] at h; exact List.mem_cons_of_mem _ (memN_sound x ys h)

/-- `O23_*`'s `hbad`, checked: every attester in `l` is honest or in `bad`. -/
theorem hbad_of (bad : List Nat) (l : List Signed)
    (h : (l.all fun a => hon a.id || memN a.id bad) = true) :
    ∀ a ∈ l, hon a.id = false → a.id ∈ bad := by
  intro a ha hh
  have h1 := List.all_eq_true.mp h a ha
  rw [hh, Bool.false_or] at h1
  exact memN_sound _ _ h1

/-- A seal whose `T_ckpt` is `t₀`, strictly below every honest time, fails `O23_ckpt`'s
conclusion. -/
theorem not_between (l : List Signed) (t₀ : Nat) (h : tCkpt (view hon l) = some t₀)
    (hlow : (l.all fun a => !hon a.id || Nat.ble (t₀ + 1) a.time) = true) :
    ¬ ∃ t, tCkpt (view hon l) = some t ∧
      (∃ a, a ∈ l ∧ hon a.id = true ∧ a.time ≤ t) ∧
      (∃ b, b ∈ l ∧ hon b.id = true ∧ t ≤ b.time) := by
  rintro ⟨t, ht, ⟨a, ha, hh, hat⟩, -⟩
  rw [h] at ht; cases ht
  have h1 := List.all_eq_true.mp hlow a ha
  rw [hh, Bool.not_true, Bool.false_or] at h1
  have := Nat.le_of_ble_eq_true h1
  omega

/-- A seal with no honest attester fails `O23_late`'s conclusion. -/
theorem no_honest (l : List Signed) (h : (l.all fun a => !hon a.id) = true) :
    ¬ ∃ t, tLate (view hon l) = some t ∧ ∃ a, a ∈ l ∧ hon a.id = true ∧ a.time ≤ t := by
  rintro ⟨_, -, a, ha, hh, -⟩
  have h1 := List.all_eq_true.mp h a ha
  rw [hh] at h1
  exact Bool.noConfusion h1

theorem O23_ckpt.wit :
    ∃ t, tCkpt (view hon sOne) = some t ∧
      (∃ a, a ∈ sOne ∧ hon a.id = true ∧ a.time ≤ t) ∧
      (∃ b, b ∈ sOne ∧ hon b.id = true ∧ t ≤ b.time) :=
  O23_ckpt hon sOne [0] 1 3 (by decide) (hbad_of _ _ rfl) (by decide) (by decide) (by decide)

-- f = 1, k = 3, m = 3, bad = [0]: everything holds but distinctness.
theorem O23_ckpt.drop_hdup : ¬ weaken% O23_ckpt hdup :=
  fun H => not_between sDup 0 sDup_ckpt rfl
    (H hon sDup [0] 1 3 (hbad_of _ _ rfl) (by decide) (by decide) (by decide))

-- `bad` misses the faulty attester 0.
theorem O23_ckpt.drop_hbad : ¬ weaken% O23_ckpt hbad :=
  fun H => not_between sBack 0 sBack_ckpt rfl
    (H hon sBack [] 0 1 (by decide) (by decide) (by decide) (by decide))

-- One faulty attester, but f = 0 claimed.
theorem O23_ckpt.drop_hf : ¬ weaken% O23_ckpt hf :=
  fun H => not_between sBack 0 sBack_ckpt rfl
    (H hon sBack [0] 0 1 (by decide) (hbad_of _ _ rfl) (by decide) (by decide))

-- 2·f = k = m = 2.
theorem O23_ckpt.drop_hk : ¬ weaken% O23_ckpt hk :=
  fun H => not_between sBack 0 sBack_ckpt rfl
    (H hon sBack [0] 1 2 (by decide) (hbad_of _ _ rfl) (by decide) (by decide))

-- Under quorum: m = 2 < k = 3 with 2·f < k.
theorem O23_ckpt.drop_hm : ¬ weaken% O23_ckpt hm :=
  fun H => not_between sBack 0 sBack_ckpt rfl
    (H hon sBack [0] 1 3 (by decide) (hbad_of _ _ rfl) (by decide) (by decide))

theorem O23_late.wit :
    ∃ t, tLate (view hon sOne) = some t ∧ ∃ a, a ∈ sOne ∧ hon a.id = true ∧ a.time ≤ t :=
  O23_late hon sOne [0] 1 3 (by decide) (hbad_of _ _ rfl) (by decide) (by decide) (by decide)

-- f = 1 < k = 2 = m, but both attestations are attester 0's.
theorem O23_late.drop_hdup : ¬ weaken% O23_late hdup :=
  fun H => no_honest sLoneDup rfl
    (H hon sLoneDup [0] 1 2 (hbad_of _ _ rfl) (by decide) (by decide) (by decide))

theorem O23_late.drop_hbad : ¬ weaken% O23_late hbad :=
  fun H => no_honest sLone rfl
    (H hon sLone [] 0 1 (by decide) (by decide) (by decide) (by decide))

theorem O23_late.drop_hf : ¬ weaken% O23_late hf :=
  fun H => no_honest sLone rfl
    (H hon sLone [0] 0 1 (by decide) (hbad_of _ _ rfl) (by decide) (by decide))

theorem O23_late.drop_hk : ¬ weaken% O23_late hk :=
  fun H => no_honest sLone rfl
    (H hon sLone [0] 1 1 (by decide) (hbad_of _ _ rfl) (by decide) (by decide))

-- Under quorum: m = 1 < k = 2 with f < k.
theorem O23_late.drop_hm : ¬ weaken% O23_late hm :=
  fun H => no_honest sLone rfl
    (H hon sLone [0] 1 2 (by decide) (hbad_of _ _ rfl) (by decide) (by decide))

/-! The concrete values the witnesses rest on. -/

example : tCkpt oneFaulty = some 7 := oneFaulty_ckpt
example : tLate oneFaulty = some 1000 := oneFaulty_late
example : tCkpt (view hon sOne) = some 7 := sOne_ckpt

end ProvenanceLedger.Witness.Time

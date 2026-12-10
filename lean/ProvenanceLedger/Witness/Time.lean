import ProvenanceLedger.Time
import ProvenanceLedger.Witness.Weaken

/-!
# Vacuity witnesses for O23 (`ProvenanceLedger.Time`)

For each hypothesis of `O23_ckpt` and `O23_late`, a theorem that the statement **fails** without
it (`weaken%`), and a satisfying instance with a faulty attester, so neither theorem holds
vacuously.
-/

namespace ProvenanceLedger.Witness.Time

open ProvenanceLedger.Time

/-- Two attestations: one faulty and backdated to 0, one honest at 10. -/
def backdated : List Att := [⟨0, false⟩, ⟨10, true⟩]

/-- One faulty attestation at 0. -/
def lone : List Att := [⟨0, false⟩]

/-- Three attestations, one of them faulty and far in the future. -/
def oneFaulty : List Att := [⟨5, true⟩, ⟨7, true⟩, ⟨1000, false⟩]

theorem backdated_ckpt : tCkpt backdated = some 0 := by
  have : sorted backdated = backdated := List.mergeSort_of_pairwise (by decide)
  rw [tCkpt, this]; decide

theorem lone_ckpt : tCkpt lone = some 0 := by
  have : sorted lone = lone := List.mergeSort_of_pairwise (by decide)
  rw [tCkpt, this]; decide

theorem oneFaulty_ckpt : tCkpt oneFaulty = some 7 := by
  have : sorted oneFaulty = oneFaulty := List.mergeSort_of_pairwise (by decide)
  rw [tCkpt, this]; decide

theorem lone_late : tLate lone = some 0 := by decide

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

/-- `lone` has no honest attestation at all. -/
theorem lone_no_honest : ¬ ∃ a, a ∈ lone ∧ a.honest = true := by decide

-- `ckpt_between_honest`

theorem ckpt_between_honest.drop_h : ¬ weaken% ckpt_between_honest h :=
  fun H => backdated_not_between (H backdated)

-- `O23_ckpt`: each hypothesis is needed

theorem O23_ckpt.drop_hf : ¬ weaken% O23_ckpt hf :=
  -- f = 0 claimed, but `backdated` has one faulty attestation.
  fun H => backdated_not_between (H backdated 0 1 (by decide) (by decide))

theorem O23_ckpt.drop_hk : ¬ weaken% O23_ckpt hk :=
  -- 2·f = k = m = 2.
  fun H => backdated_not_between (H backdated 1 2 (by decide) (by decide))

theorem O23_ckpt.drop_hm : ¬ weaken% O23_ckpt hm := by
  -- The empty seal has no `T_ckpt`.
  intro H
  obtain ⟨t, ht, -⟩ := H [] 0 1 (by decide) (by decide)
  simp [tCkpt, sorted] at ht

/-- `O23_ckpt` is not vacuous: one faulty attester among three, `k = 3`. -/
theorem O23_ckpt.sat :
    faulty oneFaulty ≤ 1 ∧ 2 * 1 < 3 ∧ 3 ≤ oneFaulty.length ∧ tCkpt oneFaulty = some 7 :=
  ⟨by decide, by decide, by decide, oneFaulty_ckpt⟩

-- `late_after_honest` and `O23_late`

theorem late_after_honest.drop_h : ¬ weaken% late_after_honest h := by
  intro H
  obtain ⟨_, -, a, ha, hh, -⟩ := H lone
  exact lone_no_honest ⟨a, ha, hh⟩

theorem O23_late.drop_hf : ¬ weaken% O23_late hf := by
  intro H
  obtain ⟨_, -, a, ha, hh, -⟩ := H lone 0 1 (by decide) (by decide)
  exact lone_no_honest ⟨a, ha, hh⟩

theorem O23_late.drop_hk : ¬ weaken% O23_late hk := by
  intro H
  obtain ⟨_, -, a, ha, hh, -⟩ := H lone 1 1 (by decide) (by decide)
  exact lone_no_honest ⟨a, ha, hh⟩

theorem O23_late.drop_hm : ¬ weaken% O23_late hm := by
  intro H
  obtain ⟨t, ht, -⟩ := H [] 0 1 (by decide) (by decide)
  simp [tLate] at ht

/-- `O23_late` is not vacuous: a faulty attester pushes `T_late` to 1000, still after an honest
time. -/
theorem O23_late.sat :
    faulty oneFaulty ≤ 1 ∧ 1 < 3 ∧ 3 ≤ oneFaulty.length ∧ tLate oneFaulty = some 1000 :=
  ⟨by decide, by decide, by decide, by decide⟩

end ProvenanceLedger.Witness.Time

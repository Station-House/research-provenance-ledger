/-!
# O23: time accuracy of a seal's attestation times

SPEC §7.2 and O23. A seal carries `m` attestations from distinct attesters (witness cosignatures,
or RFC 3161 tokens in the timestamp-authority phase), each with a time in whole seconds. Some
attesters may be faulty and report any time they like.

* `T_ckpt` is the **lower middle** element `t_{⌊(m−1)/2⌋}` of the sorted times (D54; the
  orchestrator's reading pinned here). `tCkpt` computes it the way `rpl_tlog::time::lower_median`
  does: sort by time, then index.
* `T_late` is the latest time.

`ckpt_between_honest`: if `2·f < m` (in particular when `2·f < k ≤ m`), `T_ckpt` lies between two
honest attestation times. `late_after_honest`: if `f < m` (in particular when `f < k ≤ m`),
`T_late` is no earlier than some honest attestation time. `ckpt_tight` shows `2·f < m` cannot be
weakened to `2·f ≤ m`.

Stdlib only; the axiom check admits `propext` and `Quot.sound` only.
-/

namespace ProvenanceLedger.Time

/-- One attestation in a seal: its time (whole seconds) and whether its attester is honest. -/
structure Att where
  time : Nat
  honest : Bool
  deriving DecidableEq, Repr

/-- The order the median is taken in: by time. -/
def byTime (a b : Att) : Bool := decide (a.time ≤ b.time)

/-- The seal's attestations sorted by time. -/
def sorted (l : List Att) : List Att := l.mergeSort byTime

/-- The number of faulty attestations. -/
def faulty (l : List Att) : Nat := l.countP (fun a => !a.honest)

/-- The lower middle index `⌊(m−1)/2⌋`. -/
def midIdx (m : Nat) : Nat := (m - 1) / 2

/-- `T_ckpt`: the lower middle of the sorted times; `none` for an empty seal. -/
def tCkpt (l : List Att) : Option Nat := ((sorted l)[midIdx l.length]?).map (·.time)

/-- `T_late`: the latest time; `none` for an empty seal. -/
def tLate (l : List Att) : Option Nat := (l.map (·.time)).max?

theorem byTime_trans (a b c : Att) (h₁ : byTime a b = true) (h₂ : byTime b c = true) :
    byTime a c = true := by
  simp only [byTime, decide_eq_true_eq] at *; omega

theorem byTime_total (a b : Att) : (byTime a b || byTime b a) = true := by
  simp only [byTime, Bool.or_eq_true, decide_eq_true_eq]; omega

theorem sorted_perm (l : List Att) : (sorted l).Perm l := List.mergeSort_perm l byTime

theorem sorted_length (l : List Att) : (sorted l).length = l.length :=
  (sorted_perm l).length_eq

theorem sorted_faulty (l : List Att) : faulty (sorted l) = faulty l :=
  (sorted_perm l).countP_eq _

theorem sorted_pairwise (l : List Att) :
    (sorted l).Pairwise (fun a b => byTime a b = true) :=
  List.pairwise_mergeSort byTime_trans byTime_total l

/-- In a sorted list, an earlier-or-equal index has an earlier-or-equal time. -/
theorem sorted_mono (l : List Att) (i j : Nat) (hj : j < (sorted l).length) (hij : i ≤ j) :
    ((sorted l)[i]'(by omega)).time ≤ ((sorted l)[j]'hj).time := by
  rcases Nat.lt_or_eq_of_le hij with h | h
  · have := List.pairwise_iff_getElem.mp (sorted_pairwise l) i j (by omega) hj h
    simpa [byTime] using this
  · subst h; exact Nat.le_refl _

/-- If every element of a list is faulty, all of it counts toward `faulty`. -/
theorem faulty_of_all (l : List Att) (h : ∀ a ∈ l, a.honest = false) : faulty l = l.length :=
  List.countP_eq_length.mpr (fun a ha => by simp [h a ha])

theorem faulty_append (l₁ l₂ : List Att) : faulty (l₁ ++ l₂) = faulty l₁ + faulty l₂ :=
  List.countP_append

theorem faulty_le_length (l : List Att) : faulty l ≤ l.length := List.countP_le_length

/-- **O23, `T_ckpt`.** With fewer than half the attestations faulty, the lower median lies between
two honest attestation times. -/
theorem ckpt_between_honest (l : List Att) (h : 2 * faulty l < l.length) :
    ∃ t, tCkpt l = some t ∧
      (∃ a, a ∈ l ∧ a.honest = true ∧ a.time ≤ t) ∧
      (∃ b, b ∈ l ∧ b.honest = true ∧ t ≤ b.time) := by
  have hm : 0 < l.length := by omega
  have hslen := sorted_length l
  have hsf := sorted_faulty l
  let s := sorted l
  let j := midIdx l.length
  have hj : j < s.length := by
    show (l.length - 1) / 2 < (sorted l).length
    omega
  have hsl : s.length = l.length := hslen
  have hjd : j = (l.length - 1) / 2 := rfl
  refine ⟨(s[j]'hj).time, ?_, ?_, ?_⟩
  · simp [tCkpt, s, j, List.getElem?_eq_getElem hj]
  · -- Lower: otherwise `s[0..j]` is all faulty, so `faulty l ≥ j + 1 > f`.
    if hx : ∃ a, a ∈ l ∧ a.honest = true ∧ a.time ≤ (s[j]'hj).time then exact hx else
    exfalso
    have hall : ∀ a ∈ s.take (j + 1), a.honest = false := by
      intro a ha
      rcases List.mem_take_iff_getElem.mp ha with ⟨i, hi, rfl⟩
      have hi' := Nat.lt_min.mp hi
      have hle := sorted_mono l i j hj (by omega)
      cases hh : (s[i]'(by omega)).honest
      · rfl
      · exact absurd ⟨_, (sorted_perm l).mem_iff.mp (List.getElem_mem (by omega)), hh, hle⟩ hx
    have hcount := faulty_of_all _ hall
    have hsplit := faulty_append (s.take (j + 1)) (s.drop (j + 1))
    rw [List.take_append_drop] at hsplit
    have htl : (s.take (j + 1)).length = j + 1 := by simp; omega
    have := faulty_le_length (s.drop (j + 1))
    show False
    simp only [s, j, midIdx] at *
    omega
  · -- Upper: otherwise `s[j..m)` is all faulty, so `faulty l ≥ m − j > f`.
    if hx : ∃ b, b ∈ l ∧ b.honest = true ∧ (s[j]'hj).time ≤ b.time then exact hx else
    exfalso
    have hall : ∀ a ∈ s.drop j, a.honest = false := by
      intro a ha
      rcases List.mem_drop_iff_getElem.mp ha with ⟨i, hi, rfl⟩
      have hle := sorted_mono l j (j + i) (by omega) (by omega)
      cases hh : (s[j + i]'(by omega)).honest
      · rfl
      · exact absurd ⟨_, (sorted_perm l).mem_iff.mp (List.getElem_mem (by omega)), hh, hle⟩ hx
    have hcount := faulty_of_all _ hall
    have hsplit := faulty_append (s.take j) (s.drop j)
    rw [List.take_append_drop] at hsplit
    have hdl : (s.drop j).length = s.length - j := by simp
    have := faulty_le_length (s.take j)
    show False
    simp only [s, j, midIdx] at *
    omega

/-- **O23, `T_ckpt`, in the spec's terms.** At most `f` faulty attesters, `2·f < k` and at least
`k` attestations in the seal. -/
theorem O23_ckpt (l : List Att) (f k : Nat) (hf : faulty l ≤ f) (hk : 2 * f < k)
    (hm : k ≤ l.length) :
    ∃ t, tCkpt l = some t ∧
      (∃ a, a ∈ l ∧ a.honest = true ∧ a.time ≤ t) ∧
      (∃ b, b ∈ l ∧ b.honest = true ∧ t ≤ b.time) :=
  ckpt_between_honest l (by omega)

theorem foldl_max_ge_acc (xs : List Nat) (acc : Nat) : acc ≤ xs.foldl max acc := by
  induction xs generalizing acc with
  | nil => exact Nat.le_refl _
  | cons x xs ih => exact Nat.le_trans (Nat.le_max_left acc x) (ih (max acc x))

theorem foldl_max_ge_mem (xs : List Nat) (acc b : Nat) (hb : b ∈ xs) : b ≤ xs.foldl max acc := by
  induction xs generalizing acc with
  | nil => cases hb
  | cons x xs ih =>
    cases hb with
    | head => exact Nat.le_trans (Nat.le_max_right acc b) (foldl_max_ge_acc xs (max acc b))
    | tail _ h => exact ih (max acc x) h

/-- Every element of a nonempty list is at most its `max?`. -/
theorem le_max?_of_mem (xs : List Nat) (b : Nat) (hb : b ∈ xs) :
    ∃ t, xs.max? = some t ∧ b ≤ t := by
  cases xs with
  | nil => cases hb
  | cons x xs =>
    refine ⟨xs.foldl max x, rfl, ?_⟩
    cases hb with
    | head => exact foldl_max_ge_acc xs b
    | tail _ h => exact foldl_max_ge_mem xs x b h

/-- **O23, `T_late`.** With fewer faulty attestations than attestations, `T_late` is no earlier
than some honest attestation time. -/
theorem late_after_honest (l : List Att) (h : faulty l < l.length) :
    ∃ t, tLate l = some t ∧ ∃ a, a ∈ l ∧ a.honest = true ∧ a.time ≤ t := by
  have hex : ∃ a, a ∈ l ∧ a.honest = true := by
    if hx : ∃ a, a ∈ l ∧ a.honest = true then exact hx else
    exfalso
    have := faulty_of_all l (fun a ha => by
      cases hh : a.honest
      · rfl
      · exact absurd ⟨a, ha, hh⟩ hx)
    omega
  obtain ⟨a, ha, hh⟩ := hex
  obtain ⟨t, ht, hle⟩ := le_max?_of_mem (l.map (·.time)) a.time (List.mem_map_of_mem ha)
  exact ⟨t, ht, a, ha, hh, hle⟩

/-- **O23, `T_late`, in the spec's terms.** At most `f` faulty attesters, `f < k`, at least `k`
attestations. -/
theorem O23_late (l : List Att) (f k : Nat) (hf : faulty l ≤ f) (hk : f < k)
    (hm : k ≤ l.length) :
    ∃ t, tLate l = some t ∧ ∃ a, a ∈ l ∧ a.honest = true ∧ a.time ≤ t :=
  late_after_honest l (by omega)

/-- **Tightness.** With `2·f = m` the lower median can fall below every honest time: two
attestations, one faulty and backdated. -/
theorem ckpt_tight :
    ∃ l : List Att, 2 * faulty l = l.length ∧ ∃ t, tCkpt l = some t ∧
      ∀ a, a ∈ l → a.honest = true → t < a.time :=
  ⟨[⟨0, false⟩, ⟨10, true⟩], by decide, 0, by
    have : sorted [⟨0, false⟩, ⟨10, true⟩] = [⟨0, false⟩, ⟨10, true⟩] :=
      List.mergeSort_of_pairwise (by decide)
    simp [tCkpt, this, midIdx], by decide⟩

end ProvenanceLedger.Time

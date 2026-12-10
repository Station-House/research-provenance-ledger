/-!
# O23: time accuracy of a seal's attestation times

SPEC §7.2 and O23. A seal carries `m` attestations from **distinct** attesters (witness
cosignatures, or RFC 3161 tokens in the timestamp-authority phase), each with a time in whole
seconds. Faulty attesters may report any time they like; A-witness and A-tsa bound how many
attesters are faulty.

* `T_ckpt` is the **lower middle** element `t_{⌊(m−1)/2⌋}` of the sorted times (SPEC §7.2; the
  orchestrator's reading, pinned here; O9a is judged on it under D54). `tCkpt_eq_lowerMedian`
  shows `tCkpt` equals `lowerMedian` of the bare times, which is what
  `rpl_tlog::time::lower_median` computes: sort, then index.
* `T_late` is the latest time.

Two layers:

* **Per attestation.** `ckpt_between_honest`: if fewer than half the seal's attestations are
  faulty, `T_ckpt` lies between the minimum and maximum honest attestation times.
  `late_after_honest`: if not all are faulty, `T_late` is no earlier than some honest time.
  `ckpt_tight` shows the first bound fails at exactly half.
* **Per attester, in the spec's terms.** `O23_ckpt` and `O23_late` take attester identities, the
  seal's distinctness (`Nodup` ids, SPEC §7.2 "each counted at most once"), and a set of at most
  `f` faulty attesters, with `2·f < k ≤ m` (resp. `f < k ≤ m`). Distinctness is what reduces "at
  most `f` faulty attesters" to "at most `f` faulty attestations"; `Witness/Time.lean` shows a
  repeated faulty attester breaks the bound without it.

Clock skew (`P_clock_skew`) and whole-second truncation are not modelled: O23 is the order-theoretic
step, and §6 A-clock and §7.2 (Granularity, `T_late`, Overdue receipts) compose it with them.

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

/-- The lower middle of a list of bare times, as `rpl_tlog::time::lower_median` computes it. -/
def lowerMedian (ts : List Nat) : Option Nat :=
  (ts.mergeSort (fun a b => decide (a ≤ b)))[midIdx ts.length]?

/-- `T_late`: the latest time; `none` for an empty seal. -/
def tLate (l : List Att) : Option Nat := (l.map (·.time)).max?

/-- Sorting attestations by time and projecting gives the sorted times, so `tCkpt` is the lower
median of the bare times, whatever order ties between attestations take. -/
theorem tCkpt_eq_lowerMedian (l : List Att) : tCkpt l = lowerMedian (l.map (·.time)) := by
  have h : (sorted l).map (·.time) = (l.map (·.time)).mergeSort (fun a b => decide (a ≤ b)) :=
    List.map_mergeSort (fun _ _ _ _ => rfl)
  simp only [tCkpt, lowerMedian, ← h, List.length_map, List.getElem?_map]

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

/-- **`T_ckpt`, per attestation.** With fewer than half the attestations faulty, the lower median
lies between the minimum and maximum honest attestation times. -/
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

/-- **`T_late`, per attestation.** Unless every attestation is faulty, `T_late` is no earlier than
some honest attestation time. -/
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

/-! ## Per attester: O23 in the spec's terms -/

/-- An attestation with its attester's identity; whether the attester is honest is a property of
the attester (`honest : Nat → Bool`), not of the attestation. -/
structure Signed where
  id : Nat
  time : Nat
  deriving DecidableEq, Repr

/-- The per-attestation view of a seal under an honesty assignment. -/
def view (honest : Nat → Bool) (l : List Signed) : List Att :=
  l.map (fun a => ⟨a.time, honest a.id⟩)

/-- `b` without any copy of `x` (a constructive stand-in for `List.erase`, whose length lemmas
use `Classical.choice`). -/
def dropAll (x : Nat) : List Nat → List Nat
  | [] => []
  | y :: ys => if y = x then dropAll x ys else y :: dropAll x ys

theorem dropAll_len_le (x : Nat) : ∀ b : List Nat, (dropAll x b).length ≤ b.length
  | [] => Nat.le_refl _
  | y :: ys => by
    have := dropAll_len_le x ys
    unfold dropAll; split <;> simp only [List.length_cons] <;> omega

theorem dropAll_len_lt (x : Nat) : ∀ b : List Nat, x ∈ b → (dropAll x b).length < b.length
  | [], h => nomatch h
  | y :: ys, h => by
    unfold dropAll
    split
    · have := dropAll_len_le x ys; simp only [List.length_cons]; omega
    · rename_i hne
      cases h with
      | head => exact absurd rfl hne
      | tail _ h' => have := dropAll_len_lt x ys h'; simp only [List.length_cons]; omega

theorem mem_dropAll (x y : Nat) (hne : y ≠ x) : ∀ b : List Nat, y ∈ b → y ∈ dropAll x b
  | [], h => nomatch h
  | z :: zs, h => by
    unfold dropAll
    split
    · rename_i hz
      cases h with
      | head => exact absurd hz hne
      | tail _ h' => exact mem_dropAll x y hne zs h'
    · cases h with
      | head => exact List.mem_cons_self ..
      | tail _ h' => exact List.mem_cons_of_mem _ (mem_dropAll x y hne zs h')

/-- A duplicate-free list contained in `b` is no longer than `b`. -/
theorem nodup_length_le (l b : List Nat) (hl : l.Nodup) (hs : ∀ x ∈ l, x ∈ b) :
    l.length ≤ b.length := by
  induction l generalizing b with
  | nil => exact Nat.zero_le _
  | cons x xs ih =>
    have hx : x ∈ b := hs x (List.mem_cons_self ..)
    have hnd := List.nodup_cons.mp hl
    have hsub : ∀ y ∈ xs, y ∈ dropAll x b := fun y hy =>
      mem_dropAll x y (fun (h : y = x) => hnd.1 (h ▸ hy)) b (hs y (List.mem_cons_of_mem _ hy))
    have := ih (dropAll x b) hnd.2 hsub
    have := dropAll_len_lt x b hx
    simp only [List.length_cons]
    omega

/-- With distinct attesters, all of whose faulty ones lie in `bad`, the seal holds at most
`|bad|` faulty attestations. -/
theorem faulty_view_le (honest : Nat → Bool) (l : List Signed) (bad : List Nat)
    (hdup : (l.map (·.id)).Nodup) (hbad : ∀ a ∈ l, honest a.id = false → a.id ∈ bad) :
    faulty (view honest l) ≤ bad.length := by
  let fl := l.filter (fun a => !honest a.id)
  have hcount : faulty (view honest l) = fl.length := by
    simp only [faulty, view, fl, ← List.countP_eq_length_filter, List.countP_map]; rfl
  have hnd : (fl.map (·.id)).Nodup := hdup.sublist (List.filter_sublist.map _)
  have hsub : fl.map (·.id) ⊆ bad := by
    intro x hx
    obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hx
    have ⟨hal, hh⟩ := List.mem_filter.mp ha
    exact hbad a hal (by simpa using hh)
  have := nodup_length_le _ bad hnd hsub
  rw [List.length_map] at this
  omega

/-- **O23, `T_ckpt`.** A seal of `m ≥ k` attestations from distinct attesters, at most `f` of them
faulty (all faulty ones among `bad`, `|bad| ≤ f`), with `2·f < k`: `T_ckpt` lies between the
minimum and maximum honest attestation times. -/
theorem O23_ckpt (honest : Nat → Bool) (l : List Signed) (bad : List Nat) (f k : Nat)
    (hdup : (l.map (·.id)).Nodup) (hbad : ∀ a ∈ l, honest a.id = false → a.id ∈ bad)
    (hf : bad.length ≤ f) (hk : 2 * f < k) (hm : k ≤ l.length) :
    ∃ t, tCkpt (view honest l) = some t ∧
      (∃ a, a ∈ l ∧ honest a.id = true ∧ a.time ≤ t) ∧
      (∃ b, b ∈ l ∧ honest b.id = true ∧ t ≤ b.time) := by
  have hle := faulty_view_le honest l bad hdup hbad
  have hlen : (view honest l).length = l.length := List.length_map _
  obtain ⟨t, ht, ⟨a, ha, hh, hat⟩, ⟨b, hb, hh', hbt⟩⟩ :=
    ckpt_between_honest (view honest l) (by omega)
  obtain ⟨a', ha', rfl⟩ := List.mem_map.mp ha
  obtain ⟨b', hb', rfl⟩ := List.mem_map.mp hb
  exact ⟨t, ht, ⟨a', ha', hh, hat⟩, ⟨b', hb', hh', hbt⟩⟩

/-- **O23, `T_late`.** The same seal with `f < k`: `T_late` is no earlier than some honest
attestation time. -/
theorem O23_late (honest : Nat → Bool) (l : List Signed) (bad : List Nat) (f k : Nat)
    (hdup : (l.map (·.id)).Nodup) (hbad : ∀ a ∈ l, honest a.id = false → a.id ∈ bad)
    (hf : bad.length ≤ f) (hk : f < k) (hm : k ≤ l.length) :
    ∃ t, tLate (view honest l) = some t ∧ ∃ a, a ∈ l ∧ honest a.id = true ∧ a.time ≤ t := by
  have hle := faulty_view_le honest l bad hdup hbad
  have hlen : (view honest l).length = l.length := List.length_map _
  obtain ⟨t, ht, a, ha, hh, hat⟩ := late_after_honest (view honest l) (by omega)
  obtain ⟨a', ha', rfl⟩ := List.mem_map.mp ha
  exact ⟨t, ht, a', ha', hh, hat⟩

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

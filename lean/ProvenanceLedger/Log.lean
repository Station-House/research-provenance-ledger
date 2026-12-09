/-!
# The transparency log (SPEC §7; `spec/quint/log.qnt`)

A model of `log.qnt`'s `logCore`: its state, its nine actions and its seven `inv` conjuncts, with
the same names. Every conjunct is proved for **every reachable state of every run**, with no
bound on the run's length, the histories' lengths, the number of branches, clients or mirror
entries, or the witness parameters `N` and `K` (Quint's instances bound all of these, and its
simulator samples them). This is the model behind SPEC §6's A-log.

Two model layers are checked (not SPEC §5's RPL v1): the **unwitnessed layer** (labelled v1 below:
the sequencer's signature, the clients' consistency checks and the mirror, §7.3) and the
**witnessed layer** (v2: adding k-of-n witness cosignatures, §7.4). See `spec/quint/README.md`
("Assumptions and scope") for the full mapping to SPEC §6 assumptions and out-of-model items.

## The model (`logCore`, read literally)

- A checkpoint `Cp` is `(size, root)`, the root being the history itself (an ideal hash);
  `GENESIS`, `cpOf`, `prefixOf`, `consistent` and `last` are `log.qnt`'s. Quint's `proof` (what a
  client or witness verifies) is defined exactly as `prefixOf`, so the actions use `prefixOf`.
- `State` has `logCore`'s fifteen variables. Quint's sets (`branches`, `issued`, a client's
  `seen`) are lists read by membership; `compromised` and `withheld` are predicates on witnesses.
- Witnesses are `0, …, N−1` (Quint's `WITNESSES` is `1..N` in every instance, a relabelling), and
  a set of witnesses is counted by `cnt N`. Quint's instances pick `compromised` and `withheld`
  inside `WITNESSES`, so `cnt N` counts them exactly as `size()` does.
- `Enabled` and `apply` are the nine actions (`extend`, `fork`, `sign`, `publish`, `serve`,
  `compare`, `cosign`, `relyServe`, `act`) with `step`'s nondeterministic domains
  (`b ∈ branches`, `cp ∈ issued`, `wi ∈ WITNESSES`). `compare`'s and the invariants' index
  quantifiers over the mirror (`mirror.indices().exists(i => P(mirror[i]))`) are read as
  quantifiers over its elements, which is the same.
- **What the model drops, and why that only strengthens the results.** The instance bounds
  (`MAX_LEN`, `MAX_BRANCHES`, the mirror's 4 entries, `VALUES`, the two `CLIENTS`), the
  `WITHHELD_CHOICES` (any initial `withheld` is allowed) and the `RELYING` flag (the relying
  party's actions are always enabled; in an instance with `RELYING = false` they never fire). Each
  only removes behaviours, so every Quint run of every instance (its witnesses relabelled
  `0..N−1`) is a `Reachable` run here.
- `mirrored`, `mirrorForked` and `cosigners` are `log.qnt`'s; `upd` is Quint's `set`/`setBy`.
- `Reachable N` is the runs from `initWithW c w` (Quint's `init` picks `c` and `w`).

## Conjunct → theorem (each over every reachable state)

| `log.qnt` conjunct | Lean | Coverage |
|---|---|---|
| `inv_rollback` | `accepted_chain` (the checkpoints a client accepts form a prefix chain, `i ≤ j` as Quint states it), `log_rollback` (two seen checkpoints with no consistency proof between them ⇒ alarm) | full |
| `inv_split` | `log_split` | full |
| `inv_mirror` | `log_mirror` | full |
| `inv_equiv` | `log_equiv` (first conjunct), `honest_consistent` (second conjunct) | full |
| `inv_noFalseAlarm` | `noFalseAlarm` | full |
| `inv_v2_stall` | `log_stall` | full |
| `inv_relyMirrored` | `relyMirrored` (its four clauses, scoped to `mirror.take actLen`), `relyMirrored_now`, `rely_split` (relying party vs. checked client) | full |
| `inv` | `log_inv` (the seven conjuncts, stated as `log.qnt` states them: `inv_rollback` …) | full |

The step lemmas behind them: `chain_append` (accepting, or an honest witness cosigning, a
checkpoint that extends the latest keeps the list a prefix chain), `le_last` (a chain's entries
are prefixes of its latest), and `prefix_chain` (two prefixes of one checkpoint are consistent:
"a chain can't cover a fork"; on histories it is core's `List.prefix_or_prefix_of_prefix`, see
`cpOf_prefixOf`). The counting lemmas are `overlap` (two sets of at least `K` out of `N` share at
least `2K − N`), `equiv_bound` (so an equivocation needs `2K − N` compromised witnesses) and
`v2_stall`. `Inv` is the inductive strengthening (`Inv.init`, `Inv.step`, `reachable_inv`).
`equiv_bound_ok` ties the bound to SPEC §7.4's witness constraint (`WitnessOk`): at any
`WitnessParams` passing it, an equivocation needs more than `f` compromised witnesses.
`equiv_bound_of_lt` assumes only the clause of the constraint that this uses, `f < 2k − n`.

## What stays with Quint

**Nothing of `inv`'s statement.** The premise "an honest witness's cosigned list is pairwise
consistent" (the second conjunct of `inv_equiv`) is not assumed: it follows here from `cosign`'s
guard by the same chain lemma as a client's acceptance (`honest_consistent`), so the Quint tests
(`equivThreeTest`, `equivTwoTest`, `equivNoKeyTest`) witness it rather than carry it. What stays
with Quint is **the model's fidelity**: that these actions are `log.qnt`'s (its tests and
simulation exercise them, and `Witness/Log.lean` replays `rollbackTest`,
`intermediateVerifiedTest`, `splitTest`, `mirrorForkTest`, `equivThreeTest`, `equivTwoTest`,
`stallTest`, `equivNoKeyTest` and `actDelayedTest` here, and checks `actWithheldTest` and
`actForkedTest` on `Enabled`: all eleven of `log.qnt`'s `run` tests). Out-of-model assumptions
(timing `P_seal + P_mmd`, proof withholding, receipts, O23 median time, §7.5 parameter changes,
persistent client cache) are listed in `spec/quint/README.md` ("Assumptions and scope").

## How the statements read Quint's integers

- `v2_stall`'s threshold is `N < cnt N W + K`, the integer reading of Quint's
  `withheld.size() > N − K`; with truncated subtraction, `N − K < cnt N W` would be a stronger
  antecedent (so a weaker theorem) when `K > N`, where Quint's antecedent always holds.
- `equiv_bound`'s `2 * K - N ≤ …` truncates; for a count it is the same as Quint's integer
  `>= 2 * K - N` (the run-level `inv_equiv` states the integer form).
- `log_equiv` needs neither checkpoint to be issued (a checkpoint with a cosignature is issued;
  with `K = 0` the bound is `0`).
-/

namespace ProvenanceLedger.Log

/-! ## Checkpoints -/

/-- A checkpoint `(size, root)`; the root is the history itself (an ideal hash), so a consistency
proof from `a` to `b` exists iff `a`'s history is a prefix of `b`'s (`log.qnt`'s `Cp`). -/
structure Cp where
  size : Nat
  root : List Int
deriving DecidableEq, Repr

/-- `log.qnt`'s `GENESIS`. -/
def GENESIS : Cp := ⟨0, []⟩

/-- The checkpoint of a history (`cpOf`). -/
def cpOf (h : List Int) : Cp := ⟨h.length, h⟩

/-- `prefixOf(a, b)`: `a.size ≤ b.size` and `b.root.slice(0, a.size) == a.root`. Quint's `proof`
is the same definition. -/
def prefixOf (a b : Cp) : Prop := a.size ≤ b.size ∧ b.root.take a.size = a.root

instance (a b : Cp) : Decidable (prefixOf a b) := inferInstanceAs (Decidable (_ ∧ _))

/-- `consistent(a, b) = prefixOf(a, b) or prefixOf(b, a)`. -/
def consistent (a b : Cp) : Prop := prefixOf a b ∨ prefixOf b a

instance (a b : Cp) : Decidable (consistent a b) := inferInstanceAs (Decidable (_ ∨ _))

/-- `last(l) = l[l.length() - 1]` (every list it is applied to is non-empty). -/
def last (l : List Cp) : Cp := l.getLastD GENESIS

/-- A checkpoint whose size is its history's length: every checkpoint the model makes is
`cpOf h` (`Inv.wf`). -/
def Wf (a : Cp) : Prop := a.size = a.root.length

theorem cpOf_wf (h : List Int) : Wf (cpOf h) := rfl

theorem prefixOf_refl {a : Cp} (h : Wf a) : prefixOf a a :=
  ⟨Nat.le_refl _, by rw [h]; exact List.take_of_length_le (Nat.le_refl _)⟩

theorem prefixOf_trans {a b c : Cp} (hab : prefixOf a b) (hbc : prefixOf b c) : prefixOf a c := by
  refine ⟨Nat.le_trans hab.1 hbc.1, ?_⟩
  rw [← hab.2, ← hbc.2, List.take_take, Nat.min_eq_left hab.1]

/-- **A chain can't cover a fork**: two prefixes of one checkpoint are consistent. On histories
this is core's `List.prefix_or_prefix_of_prefix` (`a <+: c → b <+: c → a <+: b ∨ b <+: a`). -/
theorem prefix_chain {a b c : Cp} (hac : prefixOf a c) (hbc : prefixOf b c) : consistent a b := by
  by_cases h : a.size ≤ b.size
  · refine Or.inl ⟨h, ?_⟩
    rw [← hbc.2, List.take_take, Nat.min_eq_left h, hac.2]
  · refine Or.inr ⟨by omega, ?_⟩
    rw [← hac.2, List.take_take, Nat.min_eq_left (by omega), hbc.2]

/-- On histories, `prefixOf` is the list prefix order. -/
theorem cpOf_prefixOf (a b : List Int) : prefixOf (cpOf a) (cpOf b) ↔ a <+: b := by
  rw [List.prefix_iff_eq_take]
  apply Iff.intro
  · intro h; exact h.2.symm
  · intro h
    refine ⟨?_, h.symm⟩
    have := congrArg List.length h
    simp only [List.length_take] at this
    show a.length ≤ b.length
    omega

theorem consistent_comm (a b : Cp) : consistent a b ↔ consistent b a := Or.comm

/-- Every entry of a prefix chain is a prefix of its latest. -/
theorem le_last {l : List Cp} {x : Cp} (hc : l.Pairwise prefixOf) (hw : ∀ y ∈ l, Wf y)
    (hx : x ∈ l) : prefixOf x (last l) := by
  have hne : l ≠ [] := List.ne_nil_of_mem hx
  obtain ⟨l', a, rfl⟩ : ∃ l' a, l = l' ++ [a] :=
    ⟨l.dropLast, l.getLast hne, (List.dropLast_concat_getLast hne).symm⟩
  simp only [last, List.getLastD_concat]
  rw [List.pairwise_append] at hc
  rcases List.mem_append.1 hx with hx | hx
  · exact hc.2.2 x hx a (List.mem_singleton_self a)
  · rw [List.mem_singleton.1 hx]; exact prefixOf_refl (hw a (by simp))

/-- **The acceptance step**: appending a checkpoint that extends the latest keeps a prefix chain
one. A client accepts only such a checkpoint (`serve`), and so does an honest witness (`cosign`). -/
theorem chain_append {l : List Cp} {cp : Cp} (hc : l.Pairwise prefixOf)
    (hp : prefixOf (last l) cp) : (l ++ [cp]).Pairwise prefixOf := by
  rw [List.pairwise_append]
  refine ⟨hc, List.pairwise_singleton _ _, fun x hx b hb => ?_⟩
  rw [List.mem_singleton.1 hb]
  have hne : l ≠ [] := List.ne_nil_of_mem hx
  obtain ⟨l', a, rfl⟩ : ∃ l' a, l = l' ++ [a] :=
    ⟨l.dropLast, l.getLast hne, (List.dropLast_concat_getLast hne).symm⟩
  simp only [last, List.getLastD_concat] at hp
  rw [List.pairwise_append] at hc
  rcases List.mem_append.1 hx with hx | hx
  · exact prefixOf_trans (hc.2.2 x hx a (List.mem_singleton_self a)) hp
  · rw [List.mem_singleton.1 hx]; exact hp

/-- Two entries of a prefix chain are consistent. -/
theorem chain_consistent {l : List Cp} {x y : Cp} (hc : l.Pairwise prefixOf) (hw : ∀ z ∈ l, Wf z)
    (hx : x ∈ l) (hy : y ∈ l) : consistent x y :=
  prefix_chain (le_last hc hw hx) (le_last hc hw hy)

/-! ## Counting witnesses -/

/-- The number of witnesses `i < n` with `p i`: a set's `size()` over `WITNESSES`. -/
def cnt : Nat → (Nat → Bool) → Nat
  | 0, _ => 0
  | n + 1, p => cnt n p + if p n then 1 else 0

theorem cnt_le (n : Nat) (p : Nat → Bool) : cnt n p ≤ n := by
  induction n with
  | zero => exact Nat.le_refl _
  | succ n ih => simp only [cnt]; split <;> omega

theorem cnt_mono {n : Nat} {p q : Nat → Bool} (h : ∀ i < n, p i = true → q i = true) :
    cnt n p ≤ cnt n q := by
  induction n with
  | zero => exact Nat.le_refl _
  | succ n ih =>
    have ih := ih (fun i hi => h i (by omega))
    have hn := h n (by omega)
    simp only [cnt]
    cases hp : p n <;> cases hq : q n <;> simp_all <;> omega

/-- Inclusion–exclusion: `|A| + |B| = |A ∩ B| + |A ∪ B|`. -/
theorem cnt_inter_union (n : Nat) (p q : Nat → Bool) :
    cnt n p + cnt n q = cnt n (fun i => p i && q i) + cnt n (fun i => p i || q i) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [cnt]
    by_cases hp : p n = true <;> by_cases hq : q n = true <;> simp [hp, hq] <;> omega

theorem cnt_false (n : Nat) : cnt n (fun _ => false) = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => simp [cnt, ih]

/-- **Overlap**: two sets of at least `K` witnesses out of `N` share at least `2K − N`. -/
theorem overlap {N K : Nat} {A B : Nat → Bool} (hA : K ≤ cnt N A) (hB : K ≤ cnt N B) :
    2 * K - N ≤ cnt N (fun i => A i && B i) := by
  have := cnt_inter_union N A B
  have := cnt_le N (fun i => A i || B i)
  omega

/-- **The equivocation bound** (v2): if every witness that cosigned both of two checkpoints (`A`,
`B`) is compromised (`C`), and each has `K` cosignatures, at least `2K − N` witnesses are
compromised. -/
theorem equiv_bound {N K : Nat} {A B C : Nat → Bool} (hA : K ≤ cnt N A) (hB : K ≤ cnt N B)
    (hon : ∀ i < N, A i = true → B i = true → C i = true) : 2 * K - N ≤ cnt N C :=
  Nat.le_trans (overlap hA hB) (cnt_mono fun i hi h => by
    simp only [Bool.and_eq_true] at h; exact hon i hi h.1 h.2)

/-- **v2's stall bound**: if no withholding witness (`W`) is in `A`, and more than `N − K`
withhold (the integer reading, `N < |W| + K`), then `A` has fewer than `K`. -/
theorem v2_stall {N K : Nat} {A W : Nat → Bool} (hW : ∀ i < N, W i = true → A i = false)
    (hlt : N < cnt N W + K) : cnt N A < K := by
  have h1 := cnt_inter_union N A W
  have h2 := cnt_le N (fun i => A i || W i)
  have h3 : cnt N (fun i => A i && W i) ≤ cnt N (fun _ => false) :=
    cnt_mono fun i hi h => by
      simp only [Bool.and_eq_true] at h; rw [hW i hi h.2] at h; exact absurd h.1 (by simp)
  have h4 := cnt_false N
  omega

/-! ## The state and the actions (`logCore`) -/

/-- `logCore`'s variables. Clients and witnesses are numbers; Quint's sets are lists read by
membership. `cmpLen` and `actLen` are `-1` until set, as in Quint. -/
structure State where
  branches : List (List Int)
  issued : List Cp
  mirror : List Cp
  /-- client ↦ the checkpoints it accepted, in order (genesis first) -/
  held : Nat → List Cp
  /-- client ↦ every checkpoint served to it -/
  seen : Nat → List Cp
  alarm : Nat → Bool
  /-- compared with the mirror since its latest acceptance -/
  checked : Nat → Bool
  /-- the mirror's length at the client's latest comparison (`-1`: never compared) -/
  cmpLen : Nat → Int
  /-- witness ↦ the checkpoints it cosigned, in order (genesis first) -/
  cosigned : Nat → List Cp
  compromised : Nat → Bool
  withheld : Nat → Bool
  relyCp : Cp
  acted : Bool
  relyWaited : Bool
  actLen : Int

/-- A map with one key set (Quint's `set` / `setBy`). -/
def upd {α : Type} (f : Nat → α) (k : Nat) (v : α) : Nat → α := fun x => if x = k then v else f x

@[simp] theorem upd_same {α : Type} (f : Nat → α) (k : Nat) (v : α) : upd f k v k = v := by
  simp [upd]

/-- `mirrored(cp)`: a mirrored checkpoint extends `cp` (the CLI's "verified"). -/
def mirrored (s : State) (cp : Cp) : Prop := ∃ m ∈ s.mirror, prefixOf cp m

instance (s : State) (cp : Cp) : Decidable (mirrored s cp) :=
  inferInstanceAs (Decidable (∃ m ∈ s.mirror, prefixOf cp m))

/-- `mirrorForked`: two mirrored checkpoints are inconsistent (`compare`'s `forked`). -/
def mirrorForked (s : State) : Prop := ∃ m ∈ s.mirror, ∃ m' ∈ s.mirror, ¬ consistent m m'

instance (s : State) : Decidable (mirrorForked s) :=
  inferInstanceAs (Decidable (∃ m ∈ s.mirror, ∃ m' ∈ s.mirror, ¬ consistent m m'))

/-- `cosigners(cp)`: the witnesses that cosigned `cp` (counted with `cnt N`). -/
def cosigners (s : State) (cp : Cp) : Nat → Bool := fun wi => decide (cp ∈ s.cosigned wi)

/-- `initWithW(c, w)`: compromised witnesses `c`, withholding witnesses `w`. -/
def initWithW (c w : Nat → Bool) : State where
  branches := [[]]
  issued := [GENESIS]
  mirror := []
  held := fun _ => [GENESIS]
  seen := fun _ => []
  alarm := fun _ => false
  checked := fun _ => false
  cmpLen := fun _ => -1
  cosigned := fun _ => [GENESIS]
  compromised := c
  withheld := w
  relyCp := GENESIS
  acted := false
  relyWaited := false
  actLen := -1

/-- `logCore`'s actions, with their parameters. -/
inductive Action
  | extend (b : List Int) (v : Int)
  | fork (b : List Int) (n : Nat) (v : Int)
  | sign (b : List Int)
  | publish (cp : Cp)
  | serve (c : Nat) (cp : Cp)
  | compare (c : Nat)
  | cosign (wi : Nat) (cp : Cp)
  | relyServe (cp : Cp)
  | act
deriving DecidableEq, Repr

/-- Membership of a history in `branches`, decided through `DecidableEq` (core's `BEq`-based
instance on `List (List Int)` depends on `Classical.choice`). -/
instance memHist (b : List Int) (l : List (List Int)) : Decidable (b ∈ l) :=
  decidable_of_iff (∃ x ∈ l, x = b) ⟨fun ⟨_, hx, e⟩ => e ▸ hx, fun h => ⟨b, h, rfl⟩⟩

/-- Each action's guard, with `step`'s domains (`b ∈ branches`, `cp ∈ issued`,
`wi ∈ WITNESSES`), less the instance bounds (see the module docstring). -/
def Enabled (N : Nat) (s : State) : Action → Prop
  | .extend b _ => b ∈ s.branches
  | .fork b n _ => b ∈ s.branches ∧ n < b.length
  | .sign b => b ∈ s.branches
  | .publish cp => cp ∈ s.issued
  | .serve _ cp => cp ∈ s.issued
  | .compare c => last (s.held c) ≠ GENESIS
  | .cosign wi cp =>
    wi < N ∧ cp ∈ s.issued ∧ s.withheld wi = false ∧
      (s.compromised wi = true ∨ prefixOf (last (s.cosigned wi)) cp) ∧ cp ∉ s.cosigned wi
  | .relyServe cp => cp ∈ s.issued ∧ s.relyCp = GENESIS ∧ cp ≠ GENESIS
  | .act => s.relyCp ≠ GENESIS ∧ s.acted = false ∧ mirrored s s.relyCp ∧ ¬ mirrorForked s

instance (N : Nat) (s : State) (a : Action) : Decidable (Enabled N s a) := by
  cases a <;> unfold Enabled <;> infer_instance

/-- Each action's effect. `serve`: accept with a consistency proof from the latest (resetting
`checked` unless it is the latest), ignore an older one, alarm otherwise. `compare`: a verdict
(verified, a clash or a forked mirror) sets `checked`; a clash or a fork alarms. -/
def apply (s : State) : Action → State
  | .extend b v => { s with branches := (b ++ [v]) :: s.branches.filter (fun x => !decide (x = b)) }
  | .fork b n v => { s with branches := (b.take n ++ [v]) :: s.branches }
  | .sign b => { s with issued := cpOf b :: s.issued }
  | .publish cp => { s with mirror := s.mirror ++ [cp] }
  | .serve c cp =>
    if prefixOf (last (s.held c)) cp then
      { s with
        seen := upd s.seen c (cp :: s.seen c)
        held := upd s.held c (if cp = last (s.held c) then s.held c else s.held c ++ [cp])
        checked := upd s.checked c (s.checked c && decide (cp = last (s.held c))) }
    else if prefixOf cp (last (s.held c)) then
      { s with seen := upd s.seen c (cp :: s.seen c) }
    else
      { s with seen := upd s.seen c (cp :: s.seen c), alarm := upd s.alarm c true }
  | .compare c =>
    let l := last (s.held c)
    let mir := decide (∃ m ∈ s.mirror, prefixOf l m)
    let clash := decide (∃ m ∈ s.mirror, ¬ consistent m l)
    let forked := decide (mirrorForked s)
    { s with
      checked := upd s.checked c (s.checked c || mir || clash || forked)
      cmpLen := upd s.cmpLen c s.mirror.length
      alarm := if clash || forked then upd s.alarm c true else s.alarm }
  | .cosign wi cp => { s with cosigned := upd s.cosigned wi (s.cosigned wi ++ [cp]) }
  | .relyServe cp =>
    { s with relyCp := cp, acted := false, relyWaited := !decide (mirrored s cp) }
  | .act => { s with acted := true, actLen := s.mirror.length }

/-- The runs of `logCore` with `N` witnesses. -/
inductive Reachable (N : Nat) : State → Prop
  | init (c w : Nat → Bool) : Reachable N (initWithW c w)
  | step {s : State} (a : Action) : Reachable N s → Enabled N s a → Reachable N (apply s a)

/-! ## `log.qnt`'s invariants, as it states them -/

/-- `inv_rollback`. -/
def inv_rollback (s : State) : Prop :=
  ∀ c, (∀ i j (hi : i < (s.held c).length) (hj : j < (s.held c).length),
      i ≤ j → prefixOf (s.held c)[i] (s.held c)[j]) ∧
    ((∃ x ∈ s.seen c, ∃ y ∈ s.seen c, ¬ consistent x y) → s.alarm c = true)

/-- `inv_split`. -/
def inv_split (s : State) : Prop :=
  ∀ c1 c2, (s.checked c1 = true ∧ s.checked c2 = true ∧
      ∃ x ∈ s.held c1, ∃ y ∈ s.held c2, ¬ consistent x y) → s.alarm c1 = true ∨ s.alarm c2 = true

/-- `inv_equiv` (in Quint's integers: `compromised.size() >= 2 * K - N`). -/
def inv_equiv (N K : Nat) (s : State) : Prop :=
  (∀ x ∈ s.issued, ∀ y ∈ s.issued,
      (¬ consistent x y ∧ K ≤ cnt N (cosigners s x) ∧ K ≤ cnt N (cosigners s y)) →
        2 * (K : Int) - N ≤ cnt N s.compromised) ∧
    ∀ wi < N, s.compromised wi = false →
      ∀ i j (hi : i < (s.cosigned wi).length) (hj : j < (s.cosigned wi).length),
        consistent (s.cosigned wi)[i] (s.cosigned wi)[j]

/-- `inv_mirror`. -/
def inv_mirror (s : State) : Prop :=
  ∀ c, (0 ≤ s.cmpLen c ∧ ∃ i j, ∃ (hi : i < s.mirror.length) (hj : j < s.mirror.length),
      (i : Int) < s.cmpLen c ∧ (j : Int) < s.cmpLen c ∧ ¬ consistent s.mirror[i] s.mirror[j]) →
    s.alarm c = true

/-- `inv_noFalseAlarm`. -/
def inv_noFalseAlarm (s : State) : Prop :=
  (∀ x ∈ s.issued, ∀ y ∈ s.issued, consistent x y) → ∀ c, s.alarm c = false

/-- `inv_v2_stall` (in Quint's integers: `withheld.size() > N - K`). -/
def inv_v2_stall (N K : Nat) (s : State) : Prop :=
  (cnt N s.withheld : Int) > (N : Int) - K →
    ∀ cp ∈ s.issued, cp = GENESIS ∨ cnt N (cosigners s cp) < K

/-- `inv_relyMirrored`. -/
def inv_relyMirrored (s : State) : Prop :=
  s.acted = true → s.relyCp ≠ GENESIS ∧
    (∃ i, ∃ (hi : i < s.mirror.length), (i : Int) < s.actLen ∧ prefixOf s.relyCp s.mirror[i]) ∧
    0 ≤ s.actLen ∧
    ∀ i j (hi : i < s.mirror.length) (hj : j < s.mirror.length),
      (i : Int) < s.actLen → (j : Int) < s.actLen → consistent s.mirror[i] s.mirror[j]

/-- `inv`: the seven conjuncts. -/
def inv (N K : Nat) (s : State) : Prop :=
  inv_rollback s ∧ inv_split s ∧ inv_mirror s ∧ inv_equiv N K s ∧
    inv_noFalseAlarm s ∧ inv_v2_stall N K s ∧ inv_relyMirrored s

/-! ## The inductive strengthening -/

/-- What every reachable state satisfies; `inv` follows. `seenLe`: without an alarm, every
checkpoint served to a client is a prefix of its latest accepted one. `verified`: a checked client
without an alarm compared with a mirror prefix that covers its latest checkpoint and is a chain.
`alarmWhy`: an alarm has two inconsistent issued checkpoints behind it. -/
structure Inv (s : State) : Prop where
  wf : ∀ x ∈ s.issued, Wf x
  heldIss : ∀ c, ∀ x ∈ s.held c, x ∈ s.issued
  heldNe : ∀ c, s.held c ≠ []
  heldChain : ∀ c, (s.held c).Pairwise prefixOf
  seenLe : ∀ c, s.alarm c = false → ∀ x ∈ s.seen c, prefixOf x (last (s.held c))
  mirIss : ∀ x ∈ s.mirror, x ∈ s.issued
  cmpLe : ∀ c, (s.cmpLen c).toNat ≤ s.mirror.length
  verified : ∀ c, s.checked c = true → s.alarm c = false →
    (∃ m ∈ s.mirror.take (s.cmpLen c).toNat, prefixOf (last (s.held c)) m) ∧
      ∀ m ∈ s.mirror.take (s.cmpLen c).toNat, ∀ m' ∈ s.mirror.take (s.cmpLen c).toNat,
        consistent m m'
  forkAlarm : ∀ c, ∀ m ∈ s.mirror.take (s.cmpLen c).toNat,
    ∀ m' ∈ s.mirror.take (s.cmpLen c).toNat, ¬ consistent m m' → s.alarm c = true
  alarmWhy : ∀ c, s.alarm c = true → ∃ x ∈ s.issued, ∃ y ∈ s.issued, ¬ consistent x y
  cosIss : ∀ wi, ∀ x ∈ s.cosigned wi, x ∈ s.issued
  cosChain : ∀ wi, s.compromised wi = false → (s.cosigned wi).Pairwise prefixOf
  cosWithheld : ∀ wi, s.withheld wi = true → s.cosigned wi = [GENESIS]
  rely : s.acted = true → s.relyCp ≠ GENESIS ∧
    (∃ m ∈ s.mirror.take s.actLen.toNat, prefixOf s.relyCp m) ∧ 0 ≤ s.actLen ∧
    s.actLen.toNat ≤ s.mirror.length ∧
    ∀ m ∈ s.mirror.take s.actLen.toNat, ∀ m' ∈ s.mirror.take s.actLen.toNat, consistent m m'

theorem Inv.init (c w : Nat → Bool) : Inv (initWithW c w) where
  wf := by simp [initWithW, GENESIS, Wf]
  heldIss := by simp [initWithW]
  heldNe := by simp [initWithW]
  heldChain := by simp [initWithW]
  seenLe := by simp [initWithW]
  mirIss := by simp [initWithW]
  cmpLe := by simp [initWithW]
  verified := by simp [initWithW]
  forkAlarm := by simp [initWithW]
  alarmWhy := by simp [initWithW]
  cosIss := by simp [initWithW]
  cosChain := by simp [initWithW]
  cosWithheld := by simp [initWithW]
  rely := by simp [initWithW]

theorem last_mem {l : List Cp} (h : l ≠ []) : last l ∈ l := by
  obtain ⟨l', a, rfl⟩ : ∃ l' a, l = l' ++ [a] :=
    ⟨l.dropLast, l.getLast h, (List.dropLast_concat_getLast h).symm⟩
  simp [last]

theorem Inv.step {N : Nat} {s : State} {a : Action} (hI : Inv s) (he : Enabled N s a) :
    Inv (apply s a) := by
  cases a with
  | extend b v => exact ⟨hI.1, hI.2, hI.3, hI.4, hI.5, hI.6, hI.7, hI.8, hI.9, hI.10, hI.11,
      hI.12, hI.13, hI.14⟩
  | fork b n v => exact ⟨hI.1, hI.2, hI.3, hI.4, hI.5, hI.6, hI.7, hI.8, hI.9, hI.10, hI.11,
      hI.12, hI.13, hI.14⟩
  | sign b =>
    have sub : ∀ x ∈ s.issued, x ∈ cpOf b :: s.issued := fun x hx => List.mem_cons_of_mem _ hx
    refine ⟨?_, fun c x hx => sub x (hI.heldIss c x hx), hI.heldNe, hI.heldChain, hI.seenLe,
      fun x hx => sub x (hI.mirIss x hx), hI.cmpLe, hI.verified, hI.forkAlarm, ?_,
      fun wi x hx => sub x (hI.cosIss wi x hx), hI.cosChain, hI.cosWithheld, hI.rely⟩
    · intro x hx
      rcases List.mem_cons.1 hx with rfl | hx
      · exact cpOf_wf b
      · exact hI.wf x hx
    · intro c hc
      obtain ⟨x, hx, y, hy, hxy⟩ := hI.alarmWhy c hc
      exact ⟨x, sub x hx, y, sub y hy, hxy⟩
  | publish cp =>
    have tk : ∀ k, k ≤ s.mirror.length → (s.mirror ++ [cp]).take k = s.mirror.take k :=
      fun k hk => List.take_append_of_le_length hk
    simp only [apply]
    refine ⟨hI.wf, hI.heldIss, hI.heldNe, hI.heldChain, hI.seenLe, ?_, ?_, ?_, ?_, hI.alarmWhy,
      hI.cosIss, hI.cosChain, hI.cosWithheld, ?_⟩
    · intro x hx
      rcases List.mem_append.1 hx with hx | hx
      · exact hI.mirIss x hx
      · rw [List.mem_singleton.1 hx]; exact he
    · intro c; have := hI.cmpLe c; simp only [List.length_append]; omega
    · intro c h1 h2
      simp only [tk _ (hI.cmpLe c)]
      exact hI.verified c h1 h2
    · intro c
      simp only [tk _ (hI.cmpLe c)]
      exact hI.forkAlarm c
    · intro hd
      obtain ⟨h1, h2, h3, h4, h5⟩ := hI.rely hd
      refine ⟨h1, ?_, h3, ?_, ?_⟩
      · simp only [tk _ h4]; exact h2
      · simp only [List.length_append]; omega
      · simp only [tk _ h4]; exact h5
  | serve c cp =>
    have hl : last (s.held c) ∈ s.issued := hI.heldIss c _ (last_mem (hI.heldNe c))
    have hwc := hI.wf _ he
    simp only [apply]
    by_cases h1 : prefixOf (last (s.held c)) cp
    · simp only [h1, ↓reduceIte]
      have hlast : last (if cp = last (s.held c) then s.held c else s.held c ++ [cp]) = cp := by
        split
        · next h => exact h.symm
        · simp [last]
      refine ⟨hI.wf, ?_, ?_, ?_, ?_, hI.mirIss, hI.cmpLe, ?_, hI.forkAlarm, hI.alarmWhy,
        hI.cosIss, hI.cosChain, hI.cosWithheld, hI.rely⟩
      · intro c' x hx
        by_cases hc : c' = c
        · subst hc
          simp only [upd_same] at hx
          split at hx
          · exact hI.heldIss _ x hx
          · rcases List.mem_append.1 hx with hx | hx
            · exact hI.heldIss _ x hx
            · rw [List.mem_singleton.1 hx]; exact he
        · simp only [upd, hc, ↓reduceIte] at hx; exact hI.heldIss c' x hx
      · intro c'
        by_cases hc : c' = c
        · subst hc; simp only [upd_same]; split
          · exact hI.heldNe _
          · simp
        · simp only [upd, hc, ↓reduceIte]; exact hI.heldNe c'
      · intro c'
        by_cases hc : c' = c
        · subst hc; simp only [upd_same]; split
          · exact hI.heldChain _
          · exact chain_append (hI.heldChain _) h1
        · simp only [upd, hc, ↓reduceIte]; exact hI.heldChain c'
      · intro c' ha x hx
        by_cases hc : c' = c
        · subst hc
          simp only [upd_same] at hx ⊢
          rw [hlast]
          rcases List.mem_cons.1 hx with rfl | hx
          · exact prefixOf_refl hwc
          · exact prefixOf_trans (hI.seenLe _ ha x hx) h1
        · simp only [upd, hc, ↓reduceIte] at hx ⊢; exact hI.seenLe c' ha x hx
      · intro c' hch ha
        by_cases hc : c' = c
        · subst hc
          simp only [upd_same] at hch ⊢
          by_cases he2 : cp = last (s.held c')
          · simp only [he2, ↓reduceIte, decide_true, Bool.and_true] at hch ⊢
            exact hI.verified _ hch ha
          · simp [he2] at hch
        · simp only [upd, hc, ↓reduceIte] at hch ⊢; exact hI.verified c' hch ha
    · by_cases h2 : prefixOf cp (last (s.held c))
      · simp only [h1, h2, ↓reduceIte]
        refine ⟨hI.wf, hI.heldIss, hI.heldNe, hI.heldChain, ?_, hI.mirIss, hI.cmpLe, hI.verified,
          hI.forkAlarm, hI.alarmWhy, hI.cosIss, hI.cosChain, hI.cosWithheld, hI.rely⟩
        intro c' ha x hx
        by_cases hc : c' = c
        · subst hc
          simp only [upd_same] at hx
          rcases List.mem_cons.1 hx with rfl | hx
          · exact h2
          · exact hI.seenLe _ ha x hx
        · simp only [upd, hc, ↓reduceIte] at hx; exact hI.seenLe c' ha x hx
      · simp only [h1, h2, ↓reduceIte]
        refine ⟨hI.wf, hI.heldIss, hI.heldNe, hI.heldChain, ?_, hI.mirIss, hI.cmpLe, ?_, ?_, ?_,
          hI.cosIss, hI.cosChain, hI.cosWithheld, hI.rely⟩
        · intro c' ha x hx
          by_cases hc : c' = c
          · subst hc; simp at ha
          · simp only [upd, hc, ↓reduceIte] at ha hx; exact hI.seenLe c' ha x hx
        · intro c' hch ha
          by_cases hc : c' = c
          · subst hc; simp at ha
          · simp only [upd, hc, ↓reduceIte] at ha; exact hI.verified c' hch ha
        · intro c' m hm m' hm' hn
          by_cases hc : c' = c
          · subst hc; simp
          · simp only [upd, hc, ↓reduceIte]; exact hI.forkAlarm c' m hm m' hm' hn
        · intro c' ha
          by_cases hc : c' = c
          · exact ⟨cp, he, _, hl, fun h => h.elim h2 h1⟩
          · simp only [upd, hc, ↓reduceIte] at ha; exact hI.alarmWhy c' ha
  | compare c =>
    have hl : last (s.held c) ∈ s.issued := hI.heldIss c _ (last_mem (hI.heldNe c))
    have tk : s.mirror.take ((s.mirror.length : Int).toNat) = s.mirror := by
      rw [Int.toNat_natCast, List.take_length]
    simp only [apply]
    by_cases hA : (∃ m ∈ s.mirror, ¬ consistent m (last (s.held c))) ∨ mirrorForked s
    · have hb : (decide (∃ m ∈ s.mirror, ¬ consistent m (last (s.held c))) ||
          decide (mirrorForked s)) = true := by
        rcases hA with h | h <;> simp [h]
      simp only [hb, ↓reduceIte]
      refine ⟨hI.wf, hI.heldIss, hI.heldNe, hI.heldChain, ?_, hI.mirIss, ?_, ?_, ?_, ?_,
        hI.cosIss, hI.cosChain, hI.cosWithheld, hI.rely⟩
      · intro c' ha
        by_cases hc : c' = c
        · subst hc; simp at ha
        · simp only [upd, hc, ↓reduceIte] at ha; exact hI.seenLe c' ha
      · intro c'
        by_cases hc : c' = c
        · subst hc; simp
        · simp only [upd, hc, ↓reduceIte]; exact hI.cmpLe c'
      · intro c' hch ha
        by_cases hc : c' = c
        · subst hc; simp at ha
        · simp only [upd, hc, ↓reduceIte] at hch ha ⊢; exact hI.verified c' hch ha
      · intro c'
        by_cases hc : c' = c
        · subst hc; simp
        · simp only [upd, hc, ↓reduceIte]; exact hI.forkAlarm c'
      · intro c' ha
        by_cases hc : c' = c
        · rcases hA with ⟨m, hm, hn⟩ | ⟨m, hm, m', hm', hn⟩
          · exact ⟨m, hI.mirIss m hm, _, hl, hn⟩
          · exact ⟨m, hI.mirIss m hm, m', hI.mirIss m' hm', hn⟩
        · simp only [upd, hc, ↓reduceIte] at ha; exact hI.alarmWhy c' ha
    · have hb : (decide (∃ m ∈ s.mirror, ¬ consistent m (last (s.held c))) ||
          decide (mirrorForked s)) = false := by
        simp only [not_or] at hA; simp [hA.1, hA.2]
      have hcl : ¬ ∃ m ∈ s.mirror, ¬ consistent m (last (s.held c)) := fun h => hA (Or.inl h)
      have hfk : ¬ mirrorForked s := fun h => hA (Or.inr h)
      simp only [hb, Bool.false_eq_true, ↓reduceIte]
      refine ⟨hI.wf, hI.heldIss, hI.heldNe, hI.heldChain, hI.seenLe, hI.mirIss, ?_, ?_, ?_,
        hI.alarmWhy, hI.cosIss, hI.cosChain, hI.cosWithheld, hI.rely⟩
      · intro c'
        by_cases hc : c' = c
        · subst hc; simp
        · simp only [upd, hc, ↓reduceIte]; exact hI.cmpLe c'
      · intro c' hch ha
        by_cases hc : c' = c
        · subst hc
          simp only [upd_same, tk] at hch ⊢
          refine ⟨?_, fun m hm m' hm' => Decidable.byContradiction fun hn => hfk ⟨m, hm, m', hm', hn⟩⟩
          by_cases hmir : ∃ m ∈ s.mirror, prefixOf (last (s.held c')) m
          · exact hmir
          · have hch' : s.checked c' = true := by
              simpa [hmir, hcl, hfk] using hch
            obtain ⟨⟨m, hm, hp⟩, _⟩ := hI.verified _ hch' ha
            exact ⟨m, List.take_subset _ _ hm, hp⟩
        · simp only [upd, hc, ↓reduceIte] at hch ⊢; exact hI.verified c' hch ha
      · intro c'
        by_cases hc : c' = c
        · subst hc
          simp only [upd_same, tk]
          intro m hm m' hm' hn
          exact absurd ⟨m, hm, m', hm', hn⟩ hfk
        · simp only [upd, hc, ↓reduceIte]; exact hI.forkAlarm c'
  | cosign wi cp =>
    obtain ⟨_, hcp, hwh, hhon, _⟩ := he
    simp only [apply]
    refine ⟨hI.wf, hI.heldIss, hI.heldNe, hI.heldChain, hI.seenLe, hI.mirIss, hI.cmpLe,
      hI.verified, hI.forkAlarm, hI.alarmWhy, ?_, ?_, ?_, hI.rely⟩
    · intro w x hx
      by_cases hw : w = wi
      · subst hw
        simp only [upd_same] at hx
        rcases List.mem_append.1 hx with hx | hx
        · exact hI.cosIss _ x hx
        · rw [List.mem_singleton.1 hx]; exact hcp
      · simp only [upd, hw, ↓reduceIte] at hx; exact hI.cosIss w x hx
    · intro w hc
      by_cases hw : w = wi
      · subst hw
        simp only [upd_same]
        rcases hhon with h | h
        · rw [h] at hc; contradiction
        · exact chain_append (hI.cosChain _ hc) h
      · simp only [upd, hw, ↓reduceIte]; exact hI.cosChain w hc
    · intro w hwt
      by_cases hw : w = wi
      · subst hw; rw [hwh] at hwt; contradiction
      · simp only [upd, hw, ↓reduceIte]; exact hI.cosWithheld w hwt
  | relyServe cp =>
    obtain ⟨_, _, _⟩ := he
    exact ⟨hI.1, hI.2, hI.3, hI.4, hI.5, hI.6, hI.7, hI.8, hI.9, hI.10, hI.11,
      hI.12, hI.13, fun h => by simp [apply] at h⟩
  | act =>
    obtain ⟨h1, _, h3, h4⟩ := he
    refine ⟨hI.1, hI.2, hI.3, hI.4, hI.5, hI.6, hI.7, hI.8, hI.9, hI.10, hI.11,
      hI.12, hI.13, fun _ => ⟨h1, ?_, by simp [apply], by simp [apply], ?_⟩⟩
    · simp only [apply, Int.toNat_natCast, List.take_length]; exact h3
    · simp only [apply, Int.toNat_natCast, List.take_length]
      intro m hm m' hm'
      exact Decidable.byContradiction fun h => h4 ⟨m, hm, m', hm', h⟩

/-- Every reachable state satisfies `Inv`. -/
theorem reachable_inv {N : Nat} {s : State} (h : Reachable N s) : Inv s := by
  induction h with
  | init c w => exact Inv.init c w
  | step _ _ he ih => exact ih.step he

/-! ## The log's properties, conjunct by conjunct -/

/-- The checkpoints a client accepts form a prefix chain (`inv_rollback`'s first clause).
Quint quantifies `i <= j`: `Pairwise` is its `i < j` cases, the second conjunct its `i = j` ones. -/
theorem accepted_chain {N : Nat} {s : State} (h : Reachable N s) (c : Nat) :
    (s.held c).Pairwise prefixOf ∧ ∀ x ∈ s.held c, prefixOf x x :=
  have hI := reachable_inv h
  ⟨hI.heldChain c, fun x hx => prefixOf_refl (hI.wf x (hI.heldIss c x hx))⟩

/-- **Rollback** (v1; `inv_rollback`'s second clause): a client served two checkpoints with no
consistency proof between them (a rewritten history) has raised the alarm. -/
theorem log_rollback {N : Nat} {s : State} {c : Nat} {x y : Cp} (h : Reachable N s)
    (hx : x ∈ s.seen c) (hy : y ∈ s.seen c) (hxy : ¬ consistent x y) : s.alarm c = true := by
  have hI := reachable_inv h
  cases ha : s.alarm c with
  | true => rfl
  | false => exact absurd (prefix_chain (hI.seenLe c ha x hx) (hI.seenLe c ha y hy)) hxy

/-- **Split view** (v1; `inv_split`): two clients holding inconsistent checkpoints, each of
which has compared its latest with the mirror since accepting it: one has raised the alarm. -/
theorem log_split {N : Nat} {s : State} {c1 c2 : Nat} {x y : Cp} (h : Reachable N s)
    (h1 : s.checked c1 = true) (h2 : s.checked c2 = true) (hx : x ∈ s.held c1)
    (hy : y ∈ s.held c2) (hxy : ¬ consistent x y) : s.alarm c1 = true ∨ s.alarm c2 = true := by
  have hI := reachable_inv h
  cases ha1 : s.alarm c1 with
  | true => exact Or.inl rfl
  | false =>
    cases ha2 : s.alarm c2 with
    | true => exact Or.inr rfl
    | false =>
      exfalso
      obtain ⟨⟨m1, hm1, hp1⟩, hc1⟩ := hI.verified c1 h1 ha1
      obtain ⟨⟨m2, hm2, hp2⟩, hc2⟩ := hI.verified c2 h2 ha2
      have hx' := prefixOf_trans (le_last (hI.heldChain c1) (fun z hz => hI.wf z (hI.heldIss c1 z hz)) hx) hp1
      have hy' := prefixOf_trans (le_last (hI.heldChain c2) (fun z hz => hI.wf z (hI.heldIss c2 z hz)) hy) hp2
      -- core's `List.take_subset_take_left` depends on `Classical.choice`
      have sub : ∀ {i j : Nat} {m : Cp}, i ≤ j → m ∈ s.mirror.take i → m ∈ s.mirror.take j :=
        fun {i j m} hle hm => by
          rw [← Nat.min_eq_left hle, ← List.take_take] at hm
          exact List.take_subset _ _ hm
      have hm : consistent m1 m2 := by
        rcases Nat.le_total (s.cmpLen c1).toNat (s.cmpLen c2).toNat with hle | hle
        · exact hc2 m1 (sub hle hm1) m2 hm2
        · exact hc1 m1 hm1 m2 (sub hle hm2)
      rcases hm with hm | hm
      · exact hxy (prefix_chain (prefixOf_trans hx' hm) hy')
      · exact hxy (prefix_chain hx' (prefixOf_trans hy' hm))

/-- **A forked mirror** (v1; `inv_mirror`): a client that compared with the mirror after two
inconsistent checkpoints were on it has raised the alarm. -/
theorem log_mirror {N : Nat} {s : State} {c : Nat} {m m' : Cp} (h : Reachable N s)
    (hm : m ∈ s.mirror.take (s.cmpLen c).toNat) (hm' : m' ∈ s.mirror.take (s.cmpLen c).toNat)
    (hn : ¬ consistent m m') : s.alarm c = true :=
  (reachable_inv h).forkAlarm c m hm m' hm' hn

/-- An honest witness's cosigned checkpoints are pairwise consistent (`inv_equiv`'s second
conjunct): it cosigns only an extension of the last checkpoint it cosigned. -/
theorem honest_consistent {N : Nat} {s : State} {wi : Nat} {x y : Cp} (h : Reachable N s)
    (hc : s.compromised wi = false) (hx : x ∈ s.cosigned wi) (hy : y ∈ s.cosigned wi) :
    consistent x y :=
  have hI := reachable_inv h
  chain_consistent (hI.cosChain wi hc) (fun z hz => hI.wf z (hI.cosIss wi z hz)) hx hy

/-- **Equivocation** (v2; `inv_equiv`'s first conjunct): two inconsistent checkpoints that both
carry `K` cosignatures need at least `2K − N` compromised witnesses. -/
theorem log_equiv {N K : Nat} {s : State} {x y : Cp} (h : Reachable N s)
    (hxy : ¬ consistent x y) (hx : K ≤ cnt N (cosigners s x)) (hy : K ≤ cnt N (cosigners s y)) :
    2 * K - N ≤ cnt N s.compromised :=
  equiv_bound hx hy fun i _ hxi hyi => by
    cases hc : s.compromised i with
    | true => rfl
    | false =>
      exact absurd (honest_consistent h hc (of_decide_eq_true hxi) (of_decide_eq_true hyi)) hxy

/-- **Stall** (v2; `inv_v2_stall`): with more than `N − K` witnesses withholding, no checkpoint
past genesis gathers `K` cosignatures. -/
theorem log_stall {N K : Nat} {s : State} {cp : Cp} (h : Reachable N s)
    (hW : N < cnt N s.withheld + K) (hcp : cp ≠ GENESIS) : cnt N (cosigners s cp) < K :=
  v2_stall (fun i _ hw => by
    have := (reachable_inv h).cosWithheld i hw
    simp [cosigners, this, hcp]) hW

/-- No false alarm (`inv_noFalseAlarm`): while every two issued checkpoints are consistent (the
sequencer signed a single never-rewritten history), no client alarms. -/
theorem noFalseAlarm {N : Nat} {s : State} (h : Reachable N s)
    (hcons : ∀ x ∈ s.issued, ∀ y ∈ s.issued, consistent x y) (c : Nat) : s.alarm c = false := by
  cases ha : s.alarm c with
  | false => rfl
  | true =>
    obtain ⟨x, hx, y, hy, hn⟩ := (reachable_inv h).alarmWhy c ha
    exact absurd (hcons x hx y hy) hn

/-- The relying party (`inv_relyMirrored`, its four clauses): it acted only on a checkpoint
covered by the mirror prefix it saw when it acted (`mirror.take actLen`), having recorded that
length (`0 ≤ actLen`), and that prefix held no two inconsistent checkpoints. -/
theorem relyMirrored {N : Nat} {s : State} (h : Reachable N s) (hd : s.acted = true) :
    s.relyCp ≠ GENESIS ∧ (∃ m ∈ s.mirror.take s.actLen.toNat, prefixOf s.relyCp m) ∧
      0 ≤ s.actLen ∧
      ∀ m ∈ s.mirror.take s.actLen.toNat, ∀ m' ∈ s.mirror.take s.actLen.toNat, consistent m m' :=
  have r := (reachable_inv h).rely hd
  ⟨r.1, r.2.1, r.2.2.1, r.2.2.2.2⟩

/-- Corollary of `relyMirrored`: once the relying party has acted, its checkpoint is still covered
by the current mirror (`mirrored s s.relyCp`). -/
theorem relyMirrored_now {N : Nat} {s : State} (h : Reachable N s) (hd : s.acted = true) :
    mirrored s s.relyCp := by
  obtain ⟨_, ⟨m, hm, hp⟩, _, _⟩ := relyMirrored h hd
  exact ⟨m, List.take_subset _ _ hm, hp⟩

/-- **Relying party vs. client**: if the relying party acted on `relyCp` and a checked client
holds a checkpoint inconsistent with `relyCp`, that client has raised the alarm. -/
theorem rely_split {N : Nat} {s : State} {c : Nat} {x : Cp} (h : Reachable N s)
    (hd : s.acted = true) (hc : s.checked c = true) (hx : x ∈ s.held c)
    (hxy : ¬ consistent s.relyCp x) : s.alarm c = true := by
  have hI := reachable_inv h
  cases ha : s.alarm c with
  | true => rfl
  | false =>
    exfalso
    obtain ⟨_, ⟨m1, hm1, hp1⟩, _, _, hrm⟩ := hI.rely hd
    obtain ⟨⟨m2, hm2, hp2⟩, hcm⟩ := hI.verified c hc ha
    have hx' := prefixOf_trans
      (le_last (hI.heldChain c) (fun z hz => hI.wf z (hI.heldIss c z hz)) hx) hp2
    -- core's `List.take_subset_take_left` depends on `Classical.choice`
    have sub : ∀ {i j : Nat} {m : Cp}, i ≤ j → m ∈ s.mirror.take i → m ∈ s.mirror.take j :=
      fun {i j m} hle hm => by
        rw [← Nat.min_eq_left hle, ← List.take_take] at hm
        exact List.take_subset _ _ hm
    have hm : consistent m1 m2 := by
      rcases Nat.le_total s.actLen.toNat (s.cmpLen c).toNat with hle | hle
      · exact hcm m1 (sub hle hm1) m2 hm2
      · exact hrm m1 hm1 m2 (sub hle hm2)
    rcases hm with hm | hm
    · exact hxy (prefix_chain (prefixOf_trans hp1 hm) hx')
    · exact hxy (prefix_chain hp1 (prefixOf_trans hx' hm))

/-- **The log's invariant** (`log.qnt`'s `inv`): every reachable state satisfies the seven
conjuncts, as `log.qnt` states them. -/
theorem log_inv {N K : Nat} {s : State} (h : Reachable N s) : inv N K s := by
  have memTake : ∀ (l : List Cp) (k i : Nat) (hi : i < l.length), i < k → l[i] ∈ l.take k :=
    fun l k i hi hk => List.mem_iff_getElem.2
      ⟨i, by simp only [List.length_take]; omega, List.getElem_take⟩
  refine ⟨fun c => ⟨fun i j hi hj hij => ?_, fun ⟨x, hx, y, hy, hn⟩ => log_rollback h hx hy hn⟩,
    fun c1 c2 ⟨h1, h2, x, hx, y, hy, hn⟩ => log_split h h1 h2 hx hy hn, ?_, ?_,
    fun hc c => noFalseAlarm h hc c, ?_, ?_⟩
  · rcases Nat.lt_or_eq_of_le hij with hlt | rfl
    · exact List.pairwise_iff_getElem.1 (accepted_chain h c).1 i j hi hj hlt
    · exact (accepted_chain h c).2 _ (List.getElem_mem hi)
  · intro c ⟨_, i, j, hi, hj, hic, hjc, hn⟩
    exact log_mirror h (memTake _ _ i hi (by omega)) (memTake _ _ j hj (by omega)) hn
  · refine ⟨fun x _ y _ ⟨hn, hx, hy⟩ => ?_, fun wi _ hc i j hi hj =>
      honest_consistent h hc (List.getElem_mem hi) (List.getElem_mem hj)⟩
    have := log_equiv h hn hx hy
    omega
  · intro hW cp _
    by_cases hg : cp = GENESIS
    · exact Or.inl hg
    · exact Or.inr (log_stall h (by omega) hg)
  · intro hd
    obtain ⟨h1, ⟨m, hm, hp⟩, h3, h4⟩ := relyMirrored h hd
    obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.1 hm
    have hlen : (s.mirror.take s.actLen.toNat).length = min s.actLen.toNat s.mirror.length :=
      List.length_take
    have him : i < s.mirror.length := by omega
    have hiact : (i : Int) < s.actLen := by omega
    rw [List.getElem_take] at hp
    exact ⟨h1, ⟨i, him, hiact, hp⟩, h3, fun i j hi hj hid hjd =>
      h4 _ (memTake _ _ i hi (by omega)) _ (memTake _ _ j hj (by omega))⟩

/-! ## SPEC §7.4's witness constraint -/

/-- Witness parameters (SPEC §7.4: `P_n_wit`, `P_k_wit`, `f_wit`, and the unavailable witnesses
liveness tolerates). -/
structure WitnessParams where
  n : Nat   -- witnesses
  k : Nat   -- cosignatures a checkpoint needs
  f : Nat   -- colluding witnesses tolerated (safety)
  g : Nat   -- unavailable witnesses tolerated (liveness)
deriving Repr, DecidableEq

/-- SPEC §7.4: `2k > n`, `f < 2k − n` (equivocation needs more than f keys),
`2f < k` (the median cosignature time is between honest ones, O23), `n − k ≥ g` (as `k + g ≤ n`,
the integer reading: with `k > n` no checkpoint gathers `k` cosignatures, whatever `g` is).
Allows `f = 0` (the bootstrap case, 1-of-1). -/
def WitnessOk (w : WitnessParams) : Bool :=
  decide (w.n < 2 * w.k) && decide (w.f < 2 * w.k - w.n) &&
    decide (2 * w.f < w.k) && decide (w.k + w.g ≤ w.n)

/-- What `WitnessOk` gives: two inconsistent checkpoints, each with `k` cosignatures, share at
least `2k − n ≥ f + 1` witnesses (`log_equiv`), so they need more colluding witnesses than
tolerated; the median of `k` cosignature times is between honest ones; and `k` cosignatures can
be gathered with `g` witnesses unavailable. -/
theorem ok_WitnessOk {w : WitnessParams} (h : WitnessOk w = true) :
    w.f + 1 ≤ 2 * w.k - w.n ∧ 2 * w.f < w.k ∧ w.k + w.g ≤ w.n := by
  unfold WitnessOk at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨⟨_, h2⟩, h3⟩, h4⟩ := h
  exact ⟨by omega, h3, h4⟩

/-- `2k > n` follows from `f < 2k − n`, so it is never the only clause of `WitnessOk` that
fails. -/
theorem WitnessOk_majority_redundant (w : WitnessParams) (h : w.f < 2 * w.k - w.n) :
    w.n < 2 * w.k := by omega

/-- SPEC §7.4's bootstrap case (1-of-1): equivocation requires that witness's collusion (`f = 0`). -/
theorem witnessOk_bootstrap : WitnessOk ⟨1, 1, 0, 0⟩ = true := by decide

/-- SPEC §7.4's 4-of-5 example: one colluding and one unavailable witness tolerated. -/
theorem witnessOk_4of5 : WitnessOk ⟨5, 4, 1, 1⟩ = true := by decide

/-- 4-of-5 can't tolerate two colluding witnesses: `2f < k` fails, so two colluders can drag the
median cosignature time (equivocation alone would still need three keys). -/
theorem witnessOk_4of5_f2 : WitnessOk ⟨5, 4, 2, 1⟩ = false := by decide

/-- 2-of-3 can't tolerate even one colluding witness: `f < 2k − n` fails (`2k − n = 1`), and so
does `2f < k`. -/
theorem witnessOk_2of3 : WitnessOk ⟨3, 2, 1, 1⟩ = false := by decide

/-- An equivocation needs more than `f` compromised witnesses whenever `f < 2k − n`: the clause of
`WitnessOk` that the safety bound uses (the others are for time and liveness). -/
theorem equiv_bound_of_lt {w : WitnessParams} {s : State} {x y : Cp} (hf : w.f < 2 * w.k - w.n)
    (h : Reachable w.n s) (hxy : ¬ consistent x y) (hx : w.k ≤ cnt w.n (cosigners s x))
    (hy : w.k ≤ cnt w.n (cosigners s y)) : w.f < cnt w.n s.compromised := by
  have := log_equiv h hxy hx hy
  omega

/-- At any witness parameters passing SPEC §7.4's constraint (`WitnessOk`), an equivocation (two
inconsistent `k`-cosigned checkpoints) needs more than `f` compromised witnesses: at 4-of-5, more
than one (in fact three, `log_equiv`). -/
theorem equiv_bound_ok {w : WitnessParams} {s : State} {x y : Cp} (hw : WitnessOk w = true)
    (h : Reachable w.n s) (hxy : ¬ consistent x y) (hx : w.k ≤ cnt w.n (cosigners s x))
    (hy : w.k ≤ cnt w.n (cosigners s y)) : w.f < cnt w.n s.compromised := by
  have := (ok_WitnessOk hw).1
  have := log_equiv h hxy hx hy
  omega

end ProvenanceLedger.Log

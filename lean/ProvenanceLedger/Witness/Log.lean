import ProvenanceLedger.Log
import ProvenanceLedger.Witness.Weaken

/-!
# Witnesses: the transparency log

Every hypothesis is needed (`drop_`), and every theorem's hypotheses hold together (`wit`). The
reachable states are `log.qnt`'s own tests replayed action by action (`runFrom`, with every guard
checked by `runOk` and `reach_run`): `rollbackTest`, `intermediateVerifiedTest`, `splitTest`,
`mirrorForkTest` (instance `log`, 3 witnesses), `equivThreeTest`, `equivTwoTest`, `stallTest`
(`log_v2`, 4-of-5), `equivNoKeyTest` (`log_k1`, 1-of-2) and `actDelayedTest` (`log_rely`). Each
test's `assert`s are checked as `#guard`s (on the run's prefixes where a test asserts mid-run:
`rollbackTest`, `intermediateVerifiedTest`) or by the `.wit` and `drop_` theorems on its end state
(`splitTest`, `mirrorForkTest`, `equivThreeTest`, `equivNoKeyTest`). Quint's witnesses `1..N` are
`0..N−1` here. `actWithheldTest`, `actForkedTest` and `equivTwoTest`'s refused cosignature are
`#guard`s on `Enabled`. So all eleven of `log.qnt`'s `run` tests are replayed. Two more runs reach
what no test does: an honest witness cosigning two checkpoints past genesis (`honestTwoSt`, for
`honest_consistent`) and the relying party acting on a mirror of two checkpoints on one chain
(`actChainSt`, `log.qnt`'s `wit_actChain`).

The `drop_` counterexamples for the reachability hypothesis are unreachable states (`bad*`); those
for the other hypotheses are reachable, so the run theorems' antecedents are each needed on real
runs: a split view one of whose clients never compared (`splitHalfSt`), a fork published after
the client's comparison (`mirrorLateSt`), a compromised witness that cosigned both sides
(`compromisedSt`), two honest witnesses on either side of a 1-of-2 fork (`equivNoKeySt`:
`WitnessOk` is needed), and so on.
-/

namespace ProvenanceLedger.Witness

open ProvenanceLedger.Log

namespace Log

/-! ## Replaying runs -/

/-- The state after a list of actions. -/
def runFrom (s : State) : List Action → State
  | [] => s
  | a :: as => runFrom (apply s a) as

/-- Every action of the list is enabled in turn. -/
def runOk (N : Nat) (s : State) : List Action → Bool
  | [] => true
  | a :: as => decide (Enabled N s a) && runOk N (apply s a) as

theorem reach_run {N : Nat} {s : State} (h : Reachable N s) :
    ∀ {as : List Action}, runOk N s as = true → Reachable N (runFrom s as) := by
  intro as
  induction as generalizing s with
  | nil => intro _; exact h
  | cons a as ih =>
    intro hok
    simp only [runOk, Bool.and_eq_true, decide_eq_true_eq] at hok
    exact ih (Reachable.step a h hok.1) hok.2

def c0 : Cp := cpOf [0]
def c1 : Cp := cpOf [1]
def c00 : Cp := cpOf [0, 0]
def c01 : Cp := cpOf [0, 1]

/-- `init` with no compromised and no withholding witness. -/
def init0 : State := initWithW (fun _ => false) (fun _ => false)

/-- `rollbackTest`: client 1 accepts `[0]`, is served the rewritten `[1]` (alarm), compares
with an empty mirror (no verdict), then with `[1]` mirrored. -/
def rollbackActs : List Action :=
  [.extend [] 0, .sign [0], .serve 1 c0, .fork [0] 0 1, .sign [1], .serve 1 c1, .compare 1,
   .publish c1, .compare 1, .serve 2 c1]
def rollbackSt : State := runFrom init0 rollbackActs
theorem rollbackReach : Reachable 3 rollbackSt := reach_run (.init _ _) (by decide)
#guard let s := runFrom init0 (rollbackActs.take 6); s.alarm 1 && last (s.held 1) == c0
#guard let s := runFrom init0 (rollbackActs.take 7); s.alarm 1 && !s.checked 1
#guard let s := runFrom init0 (rollbackActs.take 9); s.alarm 1 && s.checked 1
#guard rollbackSt.alarm 1 && rollbackSt.checked 1 && last (rollbackSt.held 1) == c0

/-- `intermediateVerifiedTest`: an honest sequencer serves `[0]`; comparing
before the mirror reaches it gives no verdict; once `[0, 0]` is sealed and mirrored, comparing
verifies `[0]` with no alarm. -/
def intermediateActs : List Action :=
  [.extend [] 0, .sign [0], .serve 1 c0, .compare 1, .extend [0] 0, .sign [0, 0], .publish c00,
   .compare 1, .serve 2 c00]
def intermediateSt : State := runFrom init0 intermediateActs
theorem intermediateReach : Reachable 3 intermediateSt := reach_run (.init _ _) (by decide)
#guard let s := runFrom init0 (intermediateActs.take 4); !s.alarm 1 && !s.checked 1
#guard let s := runFrom init0 (intermediateActs.take 8); !s.alarm 1 && s.checked 1

/-- Client 1 accepted `[0]`, nothing else. -/
def servedSt : State := runFrom init0 [.extend [] 0, .sign [0], .serve 1 c0]
theorem servedReach : Reachable 3 servedSt := reach_run (.init _ _) (by decide)

/-- An honest sequencer: both clients accept `[0]`, it is mirrored, both compare (verified). -/
def honestSt : State := runFrom init0
  [.extend [] 0, .sign [0], .serve 1 c0, .serve 2 c0, .publish c0, .compare 1, .compare 2]
theorem honestReach : Reachable 3 honestSt := reach_run (.init _ _) (by decide)
#guard honestSt.checked 1 && honestSt.checked 2 && !honestSt.alarm 1 && !honestSt.alarm 2

/-- `splitTest`: two clients on a forked log, both views mirrored: each comparison alarms. -/
def splitSt : State := runFrom init0
  [.extend [] 0, .fork [0] 0 1, .sign [0], .sign [1], .serve 1 c0, .serve 2 c1, .publish c0,
   .publish c1, .compare 1, .compare 2, .compare 1]
theorem splitReach : Reachable 3 splitSt := reach_run (.init _ _) (by decide)

/-- A split view where only client 2 compared (its own view mirrored): no alarm yet. -/
def splitHalfSt : State := runFrom init0
  [.extend [] 0, .fork [0] 0 1, .sign [0], .sign [1], .serve 1 c0, .serve 2 c1, .publish c1,
   .compare 2]
theorem splitHalfReach : Reachable 3 splitHalfSt := reach_run (.init _ _) (by decide)

/-- `log.qnt`'s `wit_splitUnmirrored`: only client 2's view is mirrored, both clients compare;
only client 1 alarms (client 2 does not), showing `log_split`'s disjunction cannot be strengthened
to a conjunction. -/
def splitOneAlarmSt : State := runFrom init0
  [.extend [] 0, .fork [0] 0 1, .sign [0], .sign [1], .serve 1 c0, .serve 2 c1, .publish c1,
   .compare 2, .compare 1]
theorem splitOneAlarmReach : Reachable 3 splitOneAlarmSt := reach_run (.init _ _) (by decide)
#guard splitOneAlarmSt.alarm 1 && !splitOneAlarmSt.alarm 2 &&
  !(c0 ∈ splitOneAlarmSt.mirror)

/-- `mirrorForkTest`: client 1 holds `[0]`, mirrored and consistent with every mirrored
checkpoint, but the mirror holds `[0, 0]` and `[0, 1]`: comparing alarms. -/
def mirrorForkSt : State := runFrom init0
  [.extend [] 0, .sign [0], .extend [0] 0, .sign [0, 0], .fork [0, 0] 1 1, .sign [0, 1],
   .serve 1 c0, .publish c0, .publish c00, .publish c01, .compare 1, .compare 1]
theorem mirrorForkReach : Reachable 3 mirrorForkSt := reach_run (.init _ _) (by decide)

/-- Client 1 compared with `[0]` mirrored; `[1]` was published after. -/
def mirrorLateSt : State := runFrom init0
  [.extend [] 0, .fork [0] 0 1, .sign [0], .sign [1], .publish c0, .serve 1 c0, .compare 1,
   .publish c1]
theorem mirrorLateReach : Reachable 3 mirrorLateSt := reach_run (.init _ _) (by decide)

/-- The fork `[0]` / `[1]`, both signed. -/
def forkActs : List Action := [.extend [] 0, .fork [0] 0 1, .sign [0], .sign [1]]

/-- `equivThreeTest` (`log_v2`): three compromised witnesses (0, 1, 2) cosign both sides of a
fork, with one honest witness each. -/
def equivThreeSt : State := runFrom (initWithW (· < 3) (fun _ => false)) (forkActs ++
  [.cosign 0 c0, .cosign 1 c0, .cosign 2 c0, .cosign 3 c0,
   .cosign 0 c1, .cosign 1 c1, .cosign 2 c1, .cosign 4 c1])
theorem equivThreeReach : Reachable 5 equivThreeSt := reach_run (.init _ _) (by decide)

/-- `equivTwoTest`: two compromised; the honest witnesses that cosigned `[0]` refuse `[1]`,
which stays at three. -/
def equivTwoSt : State := runFrom (initWithW (· < 2) (fun _ => false)) (forkActs ++
  [.cosign 0 c0, .cosign 1 c0, .cosign 2 c0, .cosign 3 c0, .cosign 0 c1, .cosign 1 c1,
   .cosign 4 c1])
theorem equivTwoReach : Reachable 5 equivTwoSt := reach_run (.init _ _) (by decide)
#guard cnt 5 (cosigners equivTwoSt c1) == 3 && !decide (Enabled 5 equivTwoSt (.cosign 2 c1))

/-- `stallTest`: witnesses 3 and 4 withhold; the other three cosign `[0]`, which stays below 4. -/
def stallSt : State := runFrom (initWithW (fun _ => false) (· ≥ 3))
  [.extend [] 0, .sign [0], .cosign 0 c0, .cosign 1 c0, .cosign 2 c0]
theorem stallReach : Reachable 5 stallSt := reach_run (.init _ _) (by decide)
#guard !decide (Enabled 5 stallSt (.cosign 3 c0))

/-- Four honest witnesses of five cosign `[0]`. -/
def fourSt : State := runFrom init0
  [.extend [] 0, .sign [0], .cosign 0 c0, .cosign 1 c0, .cosign 2 c0, .cosign 3 c0]
theorem fourReach : Reachable 5 fourSt := reach_run (.init _ _) (by decide)

/-- `equivNoKeyTest` (`log_k1`, 1-of-2): one honest witness on each side of a fork. -/
def equivNoKeySt : State := runFrom init0 (forkActs ++ [.cosign 0 c0, .cosign 1 c1])
theorem equivNoKeyReach : Reachable 2 equivNoKeySt := reach_run (.init _ _) (by decide)

/-- One honest witness cosigned `[0]`. -/
def oneSt : State := runFrom init0 [.extend [] 0, .sign [0], .cosign 0 c0]
theorem oneReach : Reachable 1 oneSt := reach_run (.init _ _) (by decide)

/-- One honest witness cosigned `[0]`, then `[0, 0]`, which extends it. -/
def honestTwoSt : State := runFrom init0
  [.extend [] 0, .sign [0], .cosign 0 c0, .extend [0] 0, .sign [0, 0], .cosign 0 c00]
theorem honestTwoReach : Reachable 1 honestTwoSt := reach_run (.init _ _) (by decide)
#guard honestTwoSt.cosigned 0 == [GENESIS, c0, c00]

/-- One compromised witness cosigned both sides of a fork. -/
def compromisedSt : State :=
  runFrom (initWithW (fun _ => true) (fun _ => false)) (forkActs ++ [.cosign 0 c0, .cosign 0 c1])
theorem compromisedReach : Reachable 1 compromisedSt := reach_run (.init _ _) (by decide)

/-- `actDelayedTest` (`log_rely`): the relying party's `[0]` is withheld from the mirror; once
`[0, 0]`, which extends it, is mirrored, it acts. -/
def actSt : State := runFrom init0
  [.extend [] 0, .sign [0], .relyServe c0, .extend [0] 0, .sign [0, 0], .publish c00, .act]
theorem actReach : Reachable 1 actSt := reach_run (.init _ _) (by decide)
#guard actSt.acted && actSt.relyWaited

/-- The relying party was served `[0]`, which is not mirrored yet (has not acted). -/
def relyWaitSt : State := runFrom init0 [.extend [] 0, .sign [0], .relyServe c0]
theorem relyWaitReach : Reachable 1 relyWaitSt := reach_run (.init _ _) (by decide)

/-- The relying party acted on `[0]` (mirrored); client 1 holds `[1]` and compared (alarm). -/
def relySplitSt : State := runFrom init0
  (forkActs ++ [.relyServe c0, .publish c0, .act, .serve 1 c1, .compare 1])
theorem relySplitReach : Reachable 1 relySplitSt := reach_run (.init _ _) (by decide)

/-- The relying party holds `[0]` (not acted); client 1 holds `[1]` (mirrored) and compared cleanly. -/
def relyUnactedSt : State := runFrom init0
  (forkActs ++ [.relyServe c0, .serve 1 c1, .publish c1, .compare 1])
theorem relyUnactedReach : Reachable 1 relyUnactedSt := reach_run (.init _ _) (by decide)

/-- The relying party acted on `[0]` (mirrored); client 1 holds `[1]` but has not compared yet. -/
def relyUncheckedSt : State := runFrom init0
  (forkActs ++ [.relyServe c0, .publish c0, .act, .serve 1 c1])
theorem relyUncheckedReach : Reachable 1 relyUncheckedSt := reach_run (.init _ _) (by decide)

/-- Honest run: relying party acted on `[0]`, client 1 holds `[0]` and compared cleanly. -/
def relyHonestSt : State := runFrom init0
  [.extend [] 0, .sign [0], .relyServe c0, .publish c0, .act, .serve 1 c0, .compare 1]
theorem relyHonestReach : Reachable 1 relyHonestSt := reach_run (.init _ _) (by decide)

/-- `log.qnt`'s `wit_actChain`: the relying party acts with `[0]` and `[0, 0]` both mirrored
(`actLen = 2`), two distinct checkpoints on one chain. -/
def actChainSt : State := runFrom init0
  [.extend [] 0, .sign [0], .relyServe c0, .publish c0, .extend [0] 0, .sign [0, 0],
   .publish c00, .act]
theorem actChainReach : Reachable 1 actChainSt := reach_run (.init _ _) (by decide)
#guard actChainSt.acted && actChainSt.actLen == 2 &&
  actChainSt.mirror == [c0, c00] && c0 != c00

-- `actWithheldTest`: with `[0]` unmirrored the relying party can't act
#guard !decide (Enabled 1 (runFrom init0 [.extend [] 0, .sign [0], .relyServe c0]) .act)
-- `actForkedTest`: `[0]` is covered, but the mirror holds the fork `[0, 0]`, `[0, 1]`
#guard !decide (Enabled 1 (runFrom init0
  [.extend [] 0, .sign [0], .extend [0] 0, .sign [0, 0], .fork [0, 0] 1 1, .sign [0, 1],
   .relyServe c0, .publish c00, .publish c01]) .act)

/-! ## Unreachable states (for the reachability hypotheses) -/

def bad0 : Cp := ⟨0, [1]⟩
/-- An issued checkpoint whose size isn't its history's length. -/
def badWf : State := { init0 with issued := [bad0] }
/-- A client holding (and having been served) two inconsistent checkpoints, checked, no alarm;
a mirror holding a fork it compared with; an honest witness that cosigned both; an action with
no checkpoint. -/
def badSt : State :=
  { init0 with
    held := fun _ => [c0, c1], seen := fun _ => [c0, c1], checked := fun _ => true,
    mirror := [c0, c1], cmpLen := fun _ => 2, cosigned := fun _ => [c0, c1],
    withheld := fun _ => true, acted := true }
/-- An alarm with only genesis issued. -/
def badAlarm : State := { init0 with alarm := fun _ => true }

/-! ## Checkpoints -/

theorem prefixOf_refl.wit : prefixOf c0 c0 := prefixOf_refl (a := c0) rfl

theorem prefixOf_refl.drop_h : ¬ weaken% prefixOf_refl h := by
  intro h; have := h (a := bad0); revert this; decide

theorem prefixOf_trans.wit : prefixOf GENESIS c01 :=
  prefixOf_trans (a := GENESIS) (b := c0) (c := c01) (by decide) (by decide)

theorem prefixOf_trans.drop_hab : ¬ weaken% prefixOf_trans hab := by
  intro h; have := h (a := c1) (b := c0) (c := c0) (by decide); revert this; decide

theorem prefixOf_trans.drop_hbc : ¬ weaken% prefixOf_trans hbc := by
  intro h; have := h (a := c0) (b := c0) (c := c1) (by decide); revert this; decide

theorem prefix_chain.wit : consistent c0 c01 :=
  prefix_chain (a := c0) (b := c01) (c := cpOf [0, 1, 0]) (by decide) (by decide)

theorem prefix_chain.drop_hac : ¬ weaken% prefix_chain hac := by
  intro h; have := h (a := c1) (b := c0) (c := c0) (by decide); revert this; decide

theorem prefix_chain.drop_hbc : ¬ weaken% prefix_chain hbc := by
  intro h; have := h (a := c0) (b := c1) (c := c0) (by decide); revert this; decide

theorem le_last.wit : prefixOf c0 (last [GENESIS, c0, c01]) :=
  le_last (l := [GENESIS, c0, c01]) (by decide) (by simp [Wf, c0, c01, GENESIS, cpOf]) (by decide)

theorem le_last.drop_hc : ¬ weaken% le_last hc := by
  intro h
  have := h (l := [c0, c1]) (x := c0) (by simp [Wf, c0, c1, cpOf]) (by decide)
  revert this; decide

theorem le_last.drop_hw : ¬ weaken% le_last hw := by
  intro h; have := h (l := [bad0]) (x := bad0) (by decide) (by decide); revert this; decide

theorem le_last.drop_hx : ¬ weaken% le_last hx := by
  intro h
  have := h (l := [GENESIS]) (x := c0) (by decide) (by simp [Wf, GENESIS])
  revert this; decide

theorem chain_append.wit : ([GENESIS, c0] ++ [c01]).Pairwise prefixOf :=
  chain_append (l := [GENESIS, c0]) (cp := c01) (by decide) (by decide)

theorem chain_append.drop_hc : ¬ weaken% chain_append hc := by
  intro h; have := h (l := [c0, c1]) (cp := c1) (by decide); revert this; decide

theorem chain_append.drop_hp : ¬ weaken% chain_append hp := by
  intro h; have := h (l := [c0]) (cp := c1) (by decide); revert this; decide

theorem chain_consistent.wit : consistent c01 GENESIS :=
  chain_consistent (l := [GENESIS, c0, c01]) (by decide) (by simp [Wf, c0, c01, GENESIS, cpOf])
    (by decide) (by decide)

theorem chain_consistent.drop_hc : ¬ weaken% chain_consistent hc := by
  intro h
  have := h (l := [c0, c1]) (x := c0) (y := c1) (by simp [Wf, c0, c1, cpOf]) (by decide)
    (by decide)
  revert this; decide

theorem chain_consistent.drop_hw : ¬ weaken% chain_consistent hw := by
  intro h
  have := h (l := [bad0]) (x := bad0) (y := bad0) (by decide) (by decide) (by decide)
  revert this; decide

theorem chain_consistent.drop_hx : ¬ weaken% chain_consistent hx := by
  intro h
  have := h (l := [c0]) (x := c1) (y := c0) (by decide) (by simp [Wf, c0, cpOf]) (by decide)
  revert this; decide

theorem chain_consistent.drop_hy : ¬ weaken% chain_consistent hy := by
  intro h
  have := h (l := [c0]) (x := c0) (y := c1) (by decide) (by simp [Wf, c0, cpOf]) (by decide)
  revert this; decide

/-! ## Counting -/

theorem cnt_mono.wit : cnt 5 (· < 3) ≤ cnt 5 (· < 4) :=
  cnt_mono (n := 5) fun i _ h => by simp only [decide_eq_true_eq] at h ⊢; omega

theorem cnt_mono.drop_h : ¬ weaken% cnt_mono h := by
  intro h; have := h (n := 1) (p := fun _ => true) (q := fun _ => false); revert this; decide

/-- At 4-of-5, `{0,1,2,3}` and `{1,2,3,4}` share exactly `2·4 − 5 = 3`. -/
theorem overlap.wit : 2 * 4 - 5 ≤ cnt 5 (fun i => decide (i < 4) && decide (1 ≤ i)) :=
  overlap (N := 5) (K := 4) (A := (· < 4)) (B := (1 ≤ ·)) (by decide) (by decide)

theorem overlap.drop_hA : ¬ weaken% overlap hA := by
  intro h
  have := h (N := 2) (K := 2) (A := fun _ => false) (B := fun _ => true) (by decide)
  revert this; decide

theorem overlap.drop_hB : ¬ weaken% overlap hB := by
  intro h
  have := h (N := 2) (K := 2) (A := fun _ => true) (B := fun _ => false) (by decide)
  revert this; decide

theorem equiv_bound.wit : 2 * 4 - 5 ≤ cnt 5 (fun i => decide (i < 4) && decide (1 ≤ i)) :=
  equiv_bound (N := 5) (K := 4) (A := (· < 4)) (B := (1 ≤ ·)) (by decide) (by decide)
    (fun _ _ ha hb => by rw [ha, hb]; rfl)

theorem equiv_bound.drop_hA : ¬ weaken% equiv_bound hA := by
  intro h
  have := h (N := 2) (K := 2) (A := fun _ => false) (B := fun _ => true) (C := fun _ => false)
    (by decide) (by decide)
  revert this; decide

theorem equiv_bound.drop_hB : ¬ weaken% equiv_bound hB := by
  intro h
  have := h (N := 2) (K := 2) (A := fun _ => true) (B := fun _ => false) (C := fun _ => false)
    (by decide) (by decide)
  revert this; decide

theorem equiv_bound.drop_hon : ¬ weaken% equiv_bound hon := by
  intro h
  have := h (N := 1) (K := 1) (A := fun _ => true) (B := fun _ => true) (C := fun _ => false)
    (by decide) (by decide)
  revert this; decide

/-- 4-of-5 with two withholding: three cosign, below 4. -/
theorem v2_stall.wit : cnt 5 (· < 3) < 4 :=
  v2_stall (N := 5) (K := 4) (A := (· < 3)) (W := (· ≥ 3))
    (fun i _ hw => by simp only [decide_eq_true_eq] at hw; simp; omega) (by decide)

theorem v2_stall.drop_hW : ¬ weaken% v2_stall hW := by
  intro h
  have := h (N := 1) (K := 1) (A := fun _ => true) (W := fun _ => true) (by decide)
  revert this; decide

theorem v2_stall.drop_hlt : ¬ weaken% v2_stall hlt := by
  intro h
  have := h (N := 1) (K := 1) (A := fun _ => true) (W := fun _ => false) (by decide)
  revert this; decide

/-! ## The invariant -/

theorem last_mem.wit : last [GENESIS, c0] ∈ [GENESIS, c0] :=
  last_mem (l := [GENESIS, c0]) (by decide)

theorem last_mem.drop_h : ¬ weaken% last_mem h := by
  intro h; have := h (l := []); revert this; decide

/-- A serve that alarms (`rollbackTest`'s second serve). -/
theorem Inv.step.wit : Inv (apply (runFrom init0
    [.extend [] 0, .sign [0], .serve 1 c0, .fork [0] 0 1, .sign [1]]) (.serve 1 c1)) :=
  Inv.step (N := 3) (reachable_inv (reach_run (N := 3) (.init _ _) (by decide))) (by decide)

/-- Without `Inv`: a step from a state with a malformed checkpoint keeps it. -/
theorem Inv.step.drop_hI : ¬ weaken% Inv.step hI := by
  intro h
  have := (h (N := 0) (s := badWf) (a := .extend [] 0) (by decide)).wf bad0 (by decide)
  simp [Wf, bad0] at this

/-- Without the guard: serving an unissued checkpoint puts it in a client's accepted list. -/
theorem Inv.step.drop_he : ¬ weaken% Inv.step he := by
  intro h
  have := (h (N := 0) (s := init0) (a := .serve 1 c0) (Inv.init _ _)).heldIss 1 c0 (by decide)
  revert this; decide

theorem reachable_inv.wit : Inv splitSt := reachable_inv splitReach

theorem reachable_inv.drop_h : ¬ weaken% reachable_inv h := by
  intro h
  have := (h (N := 0) (s := badWf)).wf bad0 (by decide)
  simp [Wf, bad0] at this

/-! ## The log's properties -/

/-- `rollbackTest`: client 1 accepted genesis and `[0]`. -/
theorem accepted_chain.wit :
    (rollbackSt.held 1).Pairwise prefixOf ∧ ∀ x ∈ rollbackSt.held 1, prefixOf x x :=
  accepted_chain rollbackReach 1
#guard rollbackSt.held 1 == [GENESIS, c0]

theorem accepted_chain.drop_h : ¬ weaken% accepted_chain h := by
  intro h; have := h (N := 0) (s := badSt) 0; revert this; decide

/-- `rollbackTest`: client 1 was served `[0]` and the rewritten `[1]`. -/
theorem log_rollback.wit : rollbackSt.alarm 1 = true :=
  log_rollback (x := c1) (y := c0) rollbackReach (by decide) (by decide) (by decide)

theorem log_rollback.drop_h : ¬ weaken% log_rollback h := by
  intro h
  have := h (N := 0) (s := badSt) (c := 0) (x := c0) (y := c1) (by decide) (by decide) (by decide)
  revert this; decide

theorem log_rollback.drop_hx : ¬ weaken% log_rollback hx := by
  intro h
  have := h (N := 3) (s := servedSt) (c := 1) (x := c1) (y := c0) servedReach (by decide)
    (by decide)
  revert this; decide

theorem log_rollback.drop_hy : ¬ weaken% log_rollback hy := by
  intro h
  have := h (N := 3) (s := servedSt) (c := 1) (x := c0) (y := c1) servedReach (by decide)
    (by decide)
  revert this; decide

theorem log_rollback.drop_hxy : ¬ weaken% log_rollback hxy := by
  intro h
  have := h (N := 3) (s := servedSt) (c := 1) (x := c0) (y := c0) servedReach (by decide)
    (by decide)
  revert this; decide

/-- `splitTest`: both clients compared, holding `[0]` and `[1]`. -/
theorem log_split.wit : splitSt.alarm 1 = true ∨ splitSt.alarm 2 = true :=
  log_split (x := c0) (y := c1) splitReach (by decide) (by decide) (by decide) (by decide)
    (by decide)

/-- `wit_splitUnmirrored`: only client 2's view is mirrored, so only client 1 alarms (`∧` would
fail). -/
theorem log_split.wit_one_alarm : splitOneAlarmSt.alarm 1 = true ∨ splitOneAlarmSt.alarm 2 = true :=
  log_split (x := c0) (y := c1) splitOneAlarmReach (by decide) (by decide) (by decide) (by decide)
    (by decide)

theorem log_split.drop_h : ¬ weaken% log_split h := by
  intro h
  have := h (N := 0) (s := badSt) (c1 := 0) (c2 := 0) (x := c0) (y := c1) (by decide) (by decide)
    (by decide) (by decide) (by decide)
  revert this; decide

/-- Client 1 never compared: neither alarms. -/
theorem log_split.drop_h1 : ¬ weaken% log_split h1 := by
  intro h
  have := h (N := 3) (s := splitHalfSt) (c1 := 1) (c2 := 2) (x := c0) (y := c1) splitHalfReach
    (by decide) (by decide) (by decide) (by decide)
  revert this; decide

theorem log_split.drop_h2 : ¬ weaken% log_split h2 := by
  intro h
  have := h (N := 3) (s := splitHalfSt) (c1 := 2) (c2 := 1) (x := c1) (y := c0) splitHalfReach
    (by decide) (by decide) (by decide) (by decide)
  revert this; decide

theorem log_split.drop_hx : ¬ weaken% log_split hx := by
  intro h
  have := h (N := 3) (s := honestSt) (c1 := 1) (c2 := 2) (x := c1) (y := c0) honestReach
    (by decide) (by decide) (by decide) (by decide)
  revert this; decide

theorem log_split.drop_hy : ¬ weaken% log_split hy := by
  intro h
  have := h (N := 3) (s := honestSt) (c1 := 1) (c2 := 2) (x := c0) (y := c1) honestReach
    (by decide) (by decide) (by decide) (by decide)
  revert this; decide

theorem log_split.drop_hxy : ¬ weaken% log_split hxy := by
  intro h
  have := h (N := 3) (s := honestSt) (c1 := 1) (c2 := 2) (x := c0) (y := c0) honestReach
    (by decide) (by decide) (by decide) (by decide)
  revert this; decide

/-- `mirrorForkTest`: client 1 compared with `[0, 0]` and `[0, 1]` both on the mirror. -/
theorem log_mirror.wit : mirrorForkSt.alarm 1 = true :=
  log_mirror (m := c00) (m' := c01) mirrorForkReach (by decide) (by decide) (by decide)

theorem log_mirror.drop_h : ¬ weaken% log_mirror h := by
  intro h
  have := h (N := 0) (s := { badSt with alarm := fun _ => false }) (c := 0) (m := c0) (m' := c1)
    (by decide) (by decide) (by decide)
  revert this; decide

/-- `[1]` was published after client 1's comparison. -/
theorem log_mirror.drop_hm : ¬ weaken% log_mirror hm := by
  intro h
  have := h (N := 3) (s := mirrorLateSt) (c := 1) (m := c1) (m' := c0) mirrorLateReach
    (by decide) (by decide)
  revert this; decide

theorem log_mirror.drop_hm' : ¬ weaken% log_mirror hm' := by
  intro h
  have := h (N := 3) (s := mirrorLateSt) (c := 1) (m := c0) (m' := c1) mirrorLateReach
    (by decide) (by decide)
  revert this; decide

theorem log_mirror.drop_hn : ¬ weaken% log_mirror hn := by
  intro h
  have := h (N := 3) (s := mirrorLateSt) (c := 1) (m := c0) (m' := c0) mirrorLateReach
    (by decide) (by decide)
  revert this; decide

/-- `equivThreeTest`: honest witness 3 cosigned genesis and `[0]`. -/
theorem honest_consistent.wit : consistent GENESIS c0 :=
  honest_consistent (wi := 3) equivThreeReach (by decide) (by decide) (by decide)

/-- Honest witness 0 cosigned `[0]` and `[0, 0]`: two checkpoints past genesis. -/
theorem honest_consistent.wit_chain : consistent c0 c00 :=
  honest_consistent (wi := 0) honestTwoReach (by decide) (by decide) (by decide)

theorem honest_consistent.drop_h : ¬ weaken% honest_consistent h := by
  intro h
  have := h (N := 0) (s := { badSt with compromised := fun _ => false }) (wi := 0) (x := c0)
    (y := c1) (by decide) (by decide) (by decide)
  revert this; decide

/-- A compromised witness cosigned both sides. -/
theorem honest_consistent.drop_hc : ¬ weaken% honest_consistent hc := by
  intro h
  have := h (N := 1) (s := compromisedSt) (wi := 0) (x := c0) (y := c1) compromisedReach
    (by decide) (by decide)
  revert this; decide

theorem honest_consistent.drop_hx : ¬ weaken% honest_consistent hx := by
  intro h
  have := h (N := 1) (s := oneSt) (wi := 0) (x := c1) (y := c0) oneReach (by decide) (by decide)
  revert this; decide

theorem honest_consistent.drop_hy : ¬ weaken% honest_consistent hy := by
  intro h
  have := h (N := 1) (s := oneSt) (wi := 0) (x := c0) (y := c1) oneReach (by decide) (by decide)
  revert this; decide

/-- `equivThreeTest`: the bound met with equality, `3 = 2·4 − 5`. -/
theorem log_equiv.wit : 2 * 4 - 5 ≤ cnt 5 equivThreeSt.compromised :=
  log_equiv (x := c0) (y := c1) equivThreeReach (by decide) (by decide) (by decide)

theorem log_equiv.drop_h : ¬ weaken% log_equiv h := by
  intro h
  have := h (N := 1) (K := 1) (s := { badSt with compromised := fun _ => false }) (x := c0)
    (y := c1) (by decide) (by decide) (by decide)
  revert this; decide

theorem log_equiv.drop_hxy : ¬ weaken% log_equiv hxy := by
  intro h
  have := h (N := 1) (K := 1) (s := oneSt) (x := c0) (y := c0) oneReach (by decide) (by decide)
  revert this; decide

theorem log_equiv.drop_hx : ¬ weaken% log_equiv hx := by
  intro h
  have := h (N := 1) (K := 1) (s := oneSt) (x := c1) (y := c0) oneReach (by decide) (by decide)
  revert this; decide

theorem log_equiv.drop_hy : ¬ weaken% log_equiv hy := by
  intro h
  have := h (N := 1) (K := 1) (s := oneSt) (x := c0) (y := c1) oneReach (by decide) (by decide)
  revert this; decide

/-- `stallTest`: two withholding, `[0]` stays at three of four. -/
theorem log_stall.wit : cnt 5 (cosigners stallSt c0) < 4 :=
  log_stall stallReach (by decide) (by decide)

theorem log_stall.drop_h : ¬ weaken% log_stall h := by
  intro h
  have := h (N := 1) (K := 1) (s := badSt) (cp := c0) (by decide) (by decide)
  revert this; decide

/-- No one withholds: four cosign. -/
theorem log_stall.drop_hW : ¬ weaken% log_stall hW := by
  intro h
  have := h (N := 5) (K := 4) (s := fourSt) (cp := c0) fourReach (by decide)
  revert this; decide

/-- Genesis counts every witness's initial cosignature. -/
theorem log_stall.drop_hcp : ¬ weaken% log_stall hcp := by
  intro h
  have := h (N := 5) (K := 4) (s := stallSt) (cp := GENESIS) stallReach (by decide)
  revert this; decide

theorem noFalseAlarm.wit : honestSt.alarm 1 = false :=
  noFalseAlarm honestReach (by decide) 1

/-- `intermediateVerifiedTest`: client 1's `[0]` is verified by the mirrored `[0, 0]`, no alarm. -/
theorem noFalseAlarm.wit_intermediate : intermediateSt.alarm 1 = false :=
  noFalseAlarm intermediateReach (by decide) 1

theorem noFalseAlarm.drop_h : ¬ weaken% noFalseAlarm h := by
  intro h
  have := h (N := 0) (s := badAlarm) (by decide) 0
  revert this; decide

/-- `rollbackTest`: a rewritten history alarms. -/
theorem noFalseAlarm.drop_hcons : ¬ weaken% noFalseAlarm hcons := by
  intro h
  have := h (N := 3) (s := rollbackSt) rollbackReach 1
  revert this; decide

/-- `actDelayedTest`. -/
theorem relyMirrored.wit : actSt.relyCp ≠ GENESIS ∧
    (∃ m ∈ actSt.mirror.take actSt.actLen.toNat, prefixOf actSt.relyCp m) ∧
    0 ≤ actSt.actLen ∧
    ∀ m ∈ actSt.mirror.take actSt.actLen.toNat,
      ∀ m' ∈ actSt.mirror.take actSt.actLen.toNat, consistent m m' :=
  relyMirrored actReach (by decide)

/-- `wit_actChain`: the fork clause over `[0]` and `[0, 0]`, two distinct mirrored
checkpoints (`actLen = 2`). -/
theorem relyMirrored.wit_chain : actChainSt.relyCp ≠ GENESIS ∧
    (∃ m ∈ actChainSt.mirror.take actChainSt.actLen.toNat, prefixOf actChainSt.relyCp m) ∧
    0 ≤ actChainSt.actLen ∧
    ∀ m ∈ actChainSt.mirror.take actChainSt.actLen.toNat,
      ∀ m' ∈ actChainSt.mirror.take actChainSt.actLen.toNat, consistent m m' :=
  relyMirrored actChainReach (by decide)

theorem relyMirrored.drop_h : ¬ weaken% relyMirrored h := by
  intro h
  have := (h (N := 0) (s := badSt) (by decide)).1
  revert this; decide

theorem relyMirrored.drop_hd : ¬ weaken% relyMirrored hd := by
  intro h
  have := (h (N := 0) (s := init0) (.init _ _)).1
  revert this; decide

theorem relyMirrored_now.wit : mirrored actSt actSt.relyCp :=
  relyMirrored_now actReach (by decide)

theorem relyMirrored_now.drop_h : ¬ weaken% relyMirrored_now h := by
  intro h
  have := h (N := 0) (s := { badSt with relyCp := c0, mirror := [] }) (by decide)
  revert this; decide

theorem relyMirrored_now.drop_hd : ¬ weaken% relyMirrored_now hd := by
  intro h
  have := h (N := 1) (s := relyWaitSt) relyWaitReach
  revert this; decide

/-- Relying party acted on `[0]`, client 1 holds `[1]` and compared: client 1 alarmed. -/
theorem rely_split.wit : relySplitSt.alarm 1 = true :=
  rely_split (x := c1) relySplitReach (by decide) (by decide) (by decide) (by decide)

theorem rely_split.drop_h : ¬ weaken% rely_split h := by
  intro h
  have := h (N := 0) (s := { badSt with relyCp := c0 }) (c := 0) (x := c1)
    (by decide) (by decide) (by decide) (by decide)
  revert this; decide

/-- Relying party has not acted: client 1 compared cleanly with `[1]` mirrored. -/
theorem rely_split.drop_hd : ¬ weaken% rely_split hd := by
  intro h
  have := h (N := 1) (s := relyUnactedSt) (c := 1) (x := c1) relyUnactedReach
    (by decide) (by decide) (by decide)
  revert this; decide

/-- Client 1 has not compared yet: no alarm. -/
theorem rely_split.drop_hc : ¬ weaken% rely_split hc := by
  intro h
  have := h (N := 1) (s := relyUncheckedSt) (c := 1) (x := c1) relyUncheckedReach
    (by decide) (by decide) (by decide)
  revert this; decide

theorem rely_split.drop_hx : ¬ weaken% rely_split hx := by
  intro h
  have := h (N := 1) (s := relyHonestSt) (c := 1) (x := c1) relyHonestReach
    (by decide) (by decide) (by decide)
  revert this; decide

theorem rely_split.drop_hxy : ¬ weaken% rely_split hxy := by
  intro h
  have := h (N := 1) (s := relyHonestSt) (c := 1) (x := c0) relyHonestReach
    (by decide) (by decide) (by decide)
  revert this; decide

theorem log_inv.wit : inv 3 2 splitSt := log_inv splitReach

theorem log_inv.drop_h : ¬ weaken% log_inv h := by
  intro h
  have := (h (N := 0) (K := 0) (s := badAlarm)).2.2.2.2.1 (by decide) 0
  revert this; decide

/-! ## SPEC §7.4's witness constraint -/

/-- SPEC §7.4's 4-of-5 example, tolerating one colluding and one unavailable witness. -/
def witness4of5 : WitnessParams := ⟨5, 4, 1, 1⟩

-- Each clause of `WitnessOk` but `2k > n` (implied by `f < 2k − n`,
-- `WitnessOk_majority_redundant`) fails alone: `f < 2k − n`, `2f < k`, `k + g ≤ n`.
def clauses (w : WitnessParams) : List Bool :=
  [decide (w.n < 2 * w.k), decide (w.f < 2 * w.k - w.n), decide (2 * w.f < w.k),
   decide (w.k + w.g ≤ w.n)]
#guard WitnessOk witness4of5 && clauses witness4of5 == [true, true, true, true]
#guard WitnessOk ⟨1, 1, 0, 0⟩ && clauses ⟨1, 1, 0, 0⟩ == [true, true, true, true]
#guard !WitnessOk ⟨5, 3, 1, 1⟩ && clauses ⟨5, 3, 1, 1⟩ == [true, false, true, true]
#guard !WitnessOk ⟨5, 4, 2, 1⟩ && clauses ⟨5, 4, 2, 1⟩ == [true, true, false, true]
#guard !WitnessOk ⟨5, 4, 1, 2⟩ && clauses ⟨5, 4, 1, 2⟩ == [true, true, true, false]
#guard !WitnessOk ⟨3, 2, 1, 1⟩ && clauses ⟨3, 2, 1, 1⟩ == [true, false, false, true]

theorem ok_WitnessOk.wit : witness4of5.f + 1 ≤ 2 * witness4of5.k - witness4of5.n ∧
    2 * witness4of5.f < witness4of5.k ∧ witness4of5.k + witness4of5.g ≤ witness4of5.n :=
  ok_WitnessOk (by decide)

theorem ok_WitnessOk.drop_h : ¬ weaken% ok_WitnessOk h := by
  intro h; have := h (w := ⟨3, 2, 1, 1⟩); revert this; decide

theorem WitnessOk_majority_redundant.wit : witness4of5.n < 2 * witness4of5.k :=
  WitnessOk_majority_redundant witness4of5 (by decide)

theorem WitnessOk_majority_redundant.drop_h : ¬ weaken% WitnessOk_majority_redundant h := by
  intro h; have := h ⟨3, 1, 0, 0⟩; revert this; decide

/-- At SPEC §7.4's 4-of-5 example, three compromised witnesses equivocate (`equivThreeTest`): more
than `f = 1`. -/
theorem equiv_bound_ok.wit : witness4of5.f < cnt witness4of5.n equivThreeSt.compromised :=
  equiv_bound_ok (x := c0) (y := c1) (by decide) equivThreeReach (by decide) (by decide) (by decide)

/-- `equivNoKeyTest` (`log_k1`): at 1-of-2, which fails `WitnessOk`, two honest witnesses
equivocate. This drops the bundled `WitnessOk` predicate; see `equiv_bound_of_lt` below for the
minimal-hypothesis form (`f < 2k − n` alone). -/
theorem equiv_bound_ok.drop_hw : ¬ weaken% equiv_bound_ok hw := by
  intro h
  have := h (w := ⟨2, 1, 0, 0⟩) (s := equivNoKeySt) (x := c0) (y := c1) equivNoKeyReach
    (by decide) (by decide) (by decide)
  revert this; decide

theorem equiv_bound_ok.drop_h : ¬ weaken% equiv_bound_ok h := by
  intro h
  have := h (w := witness4of5) (s := { badSt with compromised := fun _ => false }) (x := c0)
    (y := c1) (by decide) (by decide) (by decide)
  revert this; decide

theorem equiv_bound_ok.drop_hxy : ¬ weaken% equiv_bound_ok hxy := by
  intro h
  have := h (w := witness4of5) (s := fourSt) (x := c0) (y := c0) (by decide) fourReach (by decide)
    (by decide)
  revert this; decide

theorem equiv_bound_ok.drop_hx : ¬ weaken% equiv_bound_ok hx := by
  intro h
  have := h (w := witness4of5) (s := fourSt) (x := c1) (y := c0) (by decide) fourReach (by decide)
    (by decide)
  revert this; decide

theorem equiv_bound_ok.drop_hy : ¬ weaken% equiv_bound_ok hy := by
  intro h
  have := h (w := witness4of5) (s := fourSt) (x := c0) (y := c1) (by decide) fourReach (by decide)
    (by decide)
  revert this; decide

/-- At 4-of-5 claiming `f = 2` (which passes `f < 2k − n` but fails `WitnessOk`'s `2f < k`), three
compromised witnesses equivocate: more than two, the bound met with equality. -/
theorem equiv_bound_of_lt.wit : (⟨5, 4, 2, 1⟩ : WitnessParams).f <
    cnt (⟨5, 4, 2, 1⟩ : WitnessParams).n equivThreeSt.compromised :=
  equiv_bound_of_lt (w := ⟨5, 4, 2, 1⟩) (x := c0) (y := c1) (by decide) equivThreeReach
    (by decide) (by decide) (by decide)

/-- `equivNoKeyTest` (`log_k1`): at 1-of-2, `f = 0` is not below `2k − n = 0`. -/
theorem equiv_bound_of_lt.drop_hf : ¬ weaken% equiv_bound_of_lt hf := by
  intro h
  have := h (w := ⟨2, 1, 0, 0⟩) (s := equivNoKeySt) (x := c0) (y := c1) equivNoKeyReach
    (by decide) (by decide) (by decide)
  revert this; decide

theorem equiv_bound_of_lt.drop_h : ¬ weaken% equiv_bound_of_lt h := by
  intro h
  have := h (w := witness4of5) (s := { badSt with compromised := fun _ => false }) (x := c0)
    (y := c1) (by decide) (by decide) (by decide)
  revert this; decide

theorem equiv_bound_of_lt.drop_hxy : ¬ weaken% equiv_bound_of_lt hxy := by
  intro h
  have := h (w := witness4of5) (s := fourSt) (x := c0) (y := c0) (by decide) fourReach (by decide)
    (by decide)
  revert this; decide

theorem equiv_bound_of_lt.drop_hx : ¬ weaken% equiv_bound_of_lt hx := by
  intro h
  have := h (w := witness4of5) (s := fourSt) (x := c1) (y := c0) (by decide) fourReach (by decide)
    (by decide)
  revert this; decide

theorem equiv_bound_of_lt.drop_hy : ¬ weaken% equiv_bound_of_lt hy := by
  intro h
  have := h (w := witness4of5) (s := fourSt) (x := c0) (y := c1) (by decide) fourReach (by decide)
    (by decide)
  revert this; decide

end Log

end ProvenanceLedger.Witness

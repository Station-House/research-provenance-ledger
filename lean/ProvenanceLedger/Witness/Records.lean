import ProvenanceLedger.Records
import ProvenanceLedger.Witness.Weaken

/-!
# Witnesses: the append paths and the record reader

Every hypothesis is needed (`drop_`), and every theorem's hypotheses hold together (`wit`). The
configurations are `records.qnt`'s two instances (`closedCfg`: `records_closed`, `SUBMIT_TOKEN`
unset, the platform's token leaked; `openCfg`: `records_open`, `SUBMIT_TOKEN` set, the lab's token
leaked; in both, the token of `eve`, a writer that isn't configured, leaked too). The reachable
states are `records.qnt`'s own tests replayed action by action (`runFrom`, with every guard checked
by `runOk` and `reach_run`): `productionTest` (`productionSt`), `leakTest` (`leakSt`),
`labOtherKnownKindTest` (`labAC2St`) and `opaqueTest` (`opaqueSt`), whose `assert`s are `#guard`s
here; every refusal test (`leakOtherWriterTest` … `genesisFirstTest`, `otherKnownKindTest`,
`unconfiguredWriterTest`, `addEntryRecordTest` … `noCredEntryTest`) is a `#guard` that the action
is not `Enabled`. So all of `records.qnt`'s `run` tests are replayed.

The `drop_` counterexamples for the reachability hypothesis are an unreachable state (`badSt`, one
leaf breaking each conjunct); those for the other hypotheses are reachable, so each antecedent is
needed on a real run.
-/

namespace ProvenanceLedger.Witness

open ProvenanceLedger.Records

namespace Records

/-! ## Replaying runs -/

/-- The state after a list of actions. -/
def runFrom (s : State) : List Action → State
  | [] => s
  | a :: as => runFrom (apply s a) as

/-- Every action of the list is enabled in turn. -/
def runOk (cfg : Config) (s : State) : List Action → Bool
  | [] => true
  | a :: as => decide (Enabled cfg s a) && runOk cfg (apply s a) as

theorem reach_run {cfg : Config} {s : State} (h : Reachable cfg s) :
    ∀ {as : List Action}, runOk cfg s as = true → Reachable cfg (runFrom s as) := by
  intro as
  induction as generalizing s with
  | nil => intro _; exact h
  | cons a as ih =>
    intro hok
    simp only [runOk, Bool.and_eq_true, decide_eq_true_eq] at hok
    exact ih (Reachable.step a h hok.1) hok.2

def AC1 : String := "assessment-commitment/1"
def AC2 : String := "other-known/1"
def FUTURE : String := "future-kind/1"

/-- `records.qnt`'s writers and allowlists, with `SUBMIT_TOKEN` set or not and a leaked set: the
build knows `AC1` and `AC2`; `AC2` is the lab's only; `eve` isn't a configured writer but has
allowlists (so only the configured-writer check refuses its token). -/
def baseCfg (submit : Bool) (leaked : String → Bool) : Config where
  submitSet := submit
  writers w := decide (w = "platform") || decide (w = "lab")
  known k := decide (k = AC1) || decide (k = AC2)
  kinds w k := (decide (w = "platform") && decide (k = AC1)) ||
    (decide (w = "lab") && (decide (k = AC1) || decide (k = AC2) || decide (k = FUTURE))) ||
    (decide (w = "eve") && decide (k = AC1))
  contexts w c := (decide (w = "platform") && decide (c = "ctx-a")) ||
    (decide (w = "lab") && decide (c = "ctx-b")) || (decide (w = "eve") && decide (c = "ctx-a"))
  leaked := leaked

/-- `records_closed`: `SUBMIT_TOKEN` unset, the platform's and eve's tokens leaked. -/
def closedCfg : Config := baseCfg false (fun w => decide (w = "platform") || decide (w = "eve"))
/-- `records_open`: `SUBMIT_TOKEN` set, the lab's and eve's tokens leaked. -/
def openCfg : Config := baseCfg true (fun w => decide (w = "lab") || decide (w = "eve"))

def recA : Entry := ⟨.recV1, "platform", some AC1, "ctx-a", true⟩
def recB : Entry := ⟨.recV1, "lab", some AC1, "ctx-b", true⟩
def opaqueE : Entry := ⟨.opaque, "", none, "", false⟩

def empty : State := ⟨[]⟩
def startedSt : State := runFrom empty [.start]

/-- `productionTest`: the platform and the lab record, the operator seals and nudges, then seals
again. -/
def productionActs : List Action :=
  [.start, .addRecord (.writer "platform") recA false, .addRecord (.writer "lab") recB false,
   .sealReq .sealTok false, .nudgeReq .sealTok false, .sealReq .sealTok false]
def productionSt : State := runFrom empty productionActs
theorem productionReach : Reachable closedCfg productionSt := reach_run .init (by decide)
#guard let s := runFrom empty (productionActs.take 5)
  readAt closedCfg s 0 == .genesis && readAt closedCfg s 1 == .record &&
  readAt closedCfg s 2 == .record && readAt closedCfg s 3 == .sealRecord &&
  readAt closedCfg s 4 == .sealNudge && !decide (scanned closedCfg s 1) &&
  !decide (scanned closedCfg s 2) && decide (scanned closedCfg s 3) &&
  !decide (scanned closedCfg s 4)

/-- `leakTest`: the adversary, with the platform's leaked token, appends a platform record. -/
def leakSt : State :=
  runFrom empty [.start, .addRecord (.writer "platform") recA true, .sealReq .sealTok false]
theorem leakReach : Reachable closedCfg leakSt := reach_run .init (by decide)
#guard (leakSt.log[1]?.map (·.adv)) == some true &&
  (leakSt.log[1]?.map (·.auth)) == some "platform" && readAt closedCfg leakSt 1 == .record

/-- `labOtherKnownKindTest`: the lab records a commitment of `AC2`, a known kind only it may write. -/
def labAC2St : State :=
  runFrom empty [.start, .addRecord (.writer "lab") { recB with kind := some AC2 } false,
    .sealReq .sealTok false]
theorem labAC2Reach : Reachable closedCfg labAC2St := reach_run .init (by decide)
#guard readAt closedCfg labAC2St 1 == .record

/-- `opaqueTest` (`records_open`): `/add-entry` appends an opaque entry and one starting with a
genesis format byte; both read as `other`, and the seal scan skips them. -/
def opaqueSt : State := runFrom empty
  [.start, .addEntry .submit opaqueE true, .addEntry .submit { opaqueE with head := .genesisFmt } true,
   .sealReq .sealTok false]
theorem opaqueReach : Reachable openCfg opaqueSt := reach_run .init (by decide)
#guard readAt openCfg opaqueSt 1 == .other && readAt openCfg opaqueSt 2 == .other &&
  !decide (scanned openCfg opaqueSt 2)

/-! ## The refusal tests, on `Enabled` -/

-- `records_closed`
#guard !decide (Enabled closedCfg startedSt (.addRecord (.writer "platform") recB true))
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "platform") { recA with writer := "lab" } true))
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "platform") { recA with context := "ctx-b" } true))
-- `otherKnownKindTest`, `unconfiguredWriterTest`
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "platform") { recA with kind := some AC2 } false))
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "eve") { recA with writer := "eve" } true))
-- the adversary holds eve's token and the record is within eve's allowlists: only the
-- configured-writer check refuses it; and the platform's `AC2` record fails only on its kinds
#guard Holds closedCfg true (.writer "eve") && recordOk closedCfg "eve" { recA with writer := "eve" }
#guard !closedCfg.kinds "platform" AC2 && closedCfg.known AC2 &&
  recordOk closedCfg "lab" { recB with kind := some AC2 }
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "platform") { recA with wf := false } false))
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "platform") { recA with head := .recOther } false))
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "platform") { recA with head := .recBadVersion } false))
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "lab") { recB with kind := some FUTURE } false))
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "platform") { recA with kind := none } false))
#guard !decide (Enabled closedCfg startedSt
  (.addRecord (.writer "platform") { recA with head := .sealRecord } false))
#guard !decide (Enabled closedCfg startedSt (.addEntry .submit { recA with head := .opaque } true))
#guard !decide (Enabled closedCfg startedSt (.sealReq (.writer "platform") true))
#guard !decide (Enabled closedCfg startedSt (.nudgeReq (.writer "platform") true))
#guard !decide (Enabled closedCfg startedSt (.addRecord .sealTok recA false))
#guard !decide (Enabled closedCfg startedSt (.sealReq .none true))
#guard !decide (Enabled closedCfg startedSt .start)
#guard !decide (Enabled closedCfg empty (.addRecord (.writer "platform") recA false))
-- `records_open`
#guard !decide (Enabled openCfg startedSt (.addEntry .submit recA true))
#guard !decide (Enabled openCfg startedSt (.addEntry .submit { recA with head := .recOther } true))
#guard !decide (Enabled openCfg startedSt
  (.addEntry .submit { recA with head := .recBadVersion } true))
#guard !decide (Enabled openCfg startedSt (.addEntry .submit { opaqueE with head := .sealRecord } true))
#guard !decide (Enabled openCfg startedSt (.addEntry .submit { opaqueE with head := .sealNudge } true))
#guard !decide (Enabled openCfg startedSt (.addRecord .submit recA true))
#guard !decide (Enabled openCfg startedSt (.sealReq .submit true))
#guard !decide (Enabled openCfg startedSt (.addEntry (.writer "lab") opaqueE true))
#guard !decide (Enabled openCfg startedSt (.addEntry .none opaqueE true))
-- and what the same tokens do open
#guard decide (Enabled openCfg startedSt (.addEntry .submit opaqueE true))
#guard decide (Enabled openCfg startedSt (.addRecord (.writer "lab") recB true))
#guard !decide (Enabled openCfg startedSt (.addRecord (.writer "platform") recA true))
#guard decide (Enabled openCfg startedSt (.addRecord (.writer "platform") recA false))

/-! ## An unreachable state (for the reachability hypotheses) -/

/-- One leaf breaking each conjunct: leaf 0 a seal record the adversary appended; seal records,
nudges and records through `/add-entry`; a malformed record and an opaque entry through
`/add-record`; a second start; an opaque entry through `/add-entry` with `SUBMIT_TOKEN` unset;
a seal record through `/add-record`. -/
def badSt : State := ⟨
  [⟨sealEntry, .sealReq, "", true⟩,
   ⟨sealEntry, .addEntry, "", true⟩,
   ⟨nudgeEntry, .addEntry, "", true⟩,
   ⟨recB, .addEntry, "", true⟩,
   ⟨{ recA with wf := false }, .addRecord, "platform", true⟩,
   ⟨genesisEntry, .start, "", false⟩,
   ⟨opaqueE, .addRecord, "lab", true⟩,
   ⟨opaqueE, .addEntry, "", false⟩,
   ⟨sealEntry, .addRecord, "platform", false⟩]⟩

/-! ## Leaves -/

def sealLeaf : Leaf := ⟨sealEntry, .sealReq, "", false⟩
def recLeafA : Leaf := ⟨recA, .addRecord, "platform", false⟩
def entryLeaf : Leaf := ⟨opaqueE, .addEntry, "", true⟩

theorem classify_admitted.wit : classify closedCfg recA = .record :=
  classify_admitted (l := recLeafA) (by decide)

theorem classify_admitted.drop_h : ¬ weaken% classify_admitted h := by
  intro h; have := h (cfg := closedCfg) (l := ⟨opaqueE, .addRecord, "platform", false⟩)
  revert this; decide

theorem Admitted.record.wit : recLeafA.route = .addRecord ∧ closedCfg.writers "platform" = true ∧
    recordOk closedCfg "platform" recA = true :=
  Admitted.record (l := recLeafA) (by decide) (by decide)

theorem Admitted.record.drop_h : ¬ weaken% Admitted.record h := by
  intro h; have := h (cfg := openCfg) (l := ⟨recA, .addEntry, "", true⟩) (by decide)
  revert this; decide

theorem Admitted.record.drop_hp : ¬ weaken% Admitted.record hp := by
  intro h; have := h (cfg := openCfg) (l := entryLeaf) (by decide)
  revert this; decide

theorem Admitted.addRecord.wit : closedCfg.writers "platform" = true ∧
    recordOk closedCfg "platform" recA = true ∧
    (false = true → closedCfg.leaked "platform" = true) :=
  Admitted.addRecord (l := recLeafA) (by decide) rfl

theorem Admitted.addRecord.drop_h : ¬ weaken% Admitted.addRecord h := by
  intro h; have := h (cfg := closedCfg) (l := ⟨opaqueE, .addRecord, "platform", false⟩) rfl
  revert this; decide

theorem Admitted.addRecord.drop_hr : ¬ weaken% Admitted.addRecord hr := by
  intro h; have := h (cfg := openCfg) (l := entryLeaf) (by decide)
  revert this; decide

theorem Admitted.operator.wit : sealLeaf.adv = false :=
  Admitted.operator (cfg := closedCfg) (by decide) (Or.inl rfl)

theorem Admitted.operator.drop_h : ¬ weaken% Admitted.operator h := by
  intro h; have := h (cfg := closedCfg) (l := ⟨sealEntry, .sealReq, "", true⟩) (Or.inl rfl)
  revert this; decide

theorem Admitted.operator.drop_hr : ¬ weaken% Admitted.operator hr := by
  intro h; have := h (cfg := closedCfg) (l := { recLeafA with adv := true }) (by decide)
  revert this; decide

theorem Admitted.submit.wit : openCfg.submitSet = true :=
  Admitted.submit (l := entryLeaf) (by decide) rfl

theorem Admitted.submit.drop_h : ¬ weaken% Admitted.submit h := by
  intro h; have := h (cfg := closedCfg) (l := entryLeaf) rfl
  revert this; decide

theorem Admitted.submit.drop_hr : ¬ weaken% Admitted.submit hr := by
  intro h; have := h (cfg := closedCfg) (l := sealLeaf) (by decide)
  revert this; decide

/-! ## The inductive strengthening -/

theorem Inv.append.wit : Inv closedCfg ⟨startedSt.log ++ [recLeafA]⟩ :=
  Inv.append (reachable_inv (reach_run .init (by decide) : Reachable closedCfg startedSt))
    (by decide) (by decide)

theorem Inv.append.drop_hI : ¬ weaken% Inv.append hI := by
  intro h
  have := (h (cfg := closedCfg) (s := badSt) (l := sealLeaf) (by decide) (by decide)).genesis
    (by decide)
  revert this; decide

theorem Inv.append.drop_hne : ¬ weaken% Inv.append hne := by
  intro h
  have := (h (cfg := closedCfg) (s := empty) (l := sealLeaf) (Inv.init _) (by decide)).genesis
    (by decide)
  revert this; decide

theorem Inv.append.drop_hl : ¬ weaken% Inv.append hl := by
  intro h
  have := (h (cfg := openCfg) (s := startedSt) (l := ⟨recA, .addEntry, "", true⟩)
    (reachable_inv (reach_run .init (by decide))) (by decide)).leaves 1 (by decide) (by decide)
  revert this; decide

theorem Inv.step.wit : Inv closedCfg (apply startedSt (.sealReq .sealTok false)) :=
  Inv.step (reachable_inv (reach_run .init (by decide))) (by decide)

theorem Inv.step.drop_hI : ¬ weaken% Inv.step hI := by
  intro h
  have := (h (cfg := closedCfg) (s := badSt) (a := .sealReq .sealTok false) (by decide)).genesis
    (by decide)
  revert this; decide

theorem Inv.step.drop_he : ¬ weaken% Inv.step he := by
  intro h
  have := (h (cfg := closedCfg) (s := startedSt) (a := .addEntry .submit opaqueE true)
    (reachable_inv (reach_run .init (by decide)))).leaves 1 (by decide) (by decide)
  revert this; decide

theorem reachable_inv.wit : Inv closedCfg productionSt := reachable_inv productionReach

theorem reachable_inv.drop_h : ¬ weaken% reachable_inv h := by
  intro h
  have := (h (cfg := closedCfg) (s := badSt)).genesis (by decide)
  revert this; decide

theorem route_start_iff.wit : productionSt.log[0].route = .start :=
  (route_start_iff (i := 0) productionReach (by decide)).2 rfl

theorem route_start_iff.drop_h : ¬ weaken% route_start_iff h := by
  intro h
  have := (h (cfg := closedCfg) (s := badSt) (i := 5) (by decide)).1 (by decide)
  revert this; decide

/-! ## The append paths -/

theorem genesis_leaf0.wit : productionSt.log[0] = genesisLeaf :=
  genesis_leaf0 productionReach (by decide)

theorem genesis_leaf0.drop_h : ¬ weaken% genesis_leaf0 h := by
  intro h; have := h (cfg := closedCfg) (s := badSt) (by decide); revert this; decide

theorem start_only_leaf0.wit : (0 : Nat) = 0 :=
  start_only_leaf0 (s := productionSt) (i := 0) productionReach (by decide) (by decide)

theorem start_only_leaf0.drop_h : ¬ weaken% start_only_leaf0 h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 5) (by decide) (by decide)
  revert this; decide

theorem start_only_leaf0.drop_hr : ¬ weaken% start_only_leaf0 hr := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 1) productionReach (by decide)
  revert this; decide

theorem admitted_or_genesis.wit :
    (3 = 0 ∧ productionSt.log[3] = genesisLeaf) ∨
      (0 < 3 ∧ Admitted closedCfg productionSt.log[3]) :=
  admitted_or_genesis productionReach (by decide)

theorem admitted_or_genesis.drop_h : ¬ weaken% admitted_or_genesis h := by
  intro h; have := h (cfg := closedCfg) (s := badSt) (i := 0) (by decide); revert this; decide

/-- `productionTest`: leaf 3 is the operator's seal record. -/
theorem sealRecord_by_seal.wit : productionSt.log[3].route = .sealReq :=
  sealRecord_by_seal productionReach (by decide) (by decide)

theorem sealRecord_by_seal.drop_h : ¬ weaken% sealRecord_by_seal h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 1) (by decide) (by decide)
  revert this; decide

theorem sealRecord_by_seal.drop_hd : ¬ weaken% sealRecord_by_seal hd := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 1) productionReach (by decide)
  revert this; decide

/-- `productionTest`: leaf 4 is the operator's nudge. -/
theorem sealNudge_by_nudge.wit : productionSt.log[4].route = .nudgeReq :=
  sealNudge_by_nudge productionReach (by decide) (by decide)

theorem sealNudge_by_nudge.drop_h : ¬ weaken% sealNudge_by_nudge h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 2) (by decide) (by decide)
  revert this; decide

theorem sealNudge_by_nudge.drop_hd : ¬ weaken% sealNudge_by_nudge hd := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 1) productionReach (by decide)
  revert this; decide

theorem seal_operator_only.wit : productionSt.log[3].adv = false :=
  seal_operator_only productionReach (by decide) (Or.inl (by decide))

theorem seal_operator_only.drop_h : ¬ weaken% seal_operator_only h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 0) (by decide) (Or.inl (by decide))
  revert this; decide

/-- `leakTest`: the adversary's record (leaf 1) has `adv = true`. -/
theorem seal_operator_only.drop_hr : ¬ weaken% seal_operator_only hr := by
  intro h
  have := h (cfg := closedCfg) (s := leakSt) (i := 1) leakReach (by decide)
  revert this; decide

/-- `productionTest`: the lab's record (leaf 2). -/
theorem record_by_addRecord.wit : productionSt.log[2].route = .addRecord ∧
    closedCfg.writers productionSt.log[2].auth = true ∧
    recordOk closedCfg productionSt.log[2].auth productionSt.log[2].entry = true :=
  record_by_addRecord productionReach (by decide) (by decide)

theorem record_by_addRecord.drop_h : ¬ weaken% record_by_addRecord h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 3) (by decide) (by decide)
  revert this; decide

theorem record_by_addRecord.drop_hp : ¬ weaken% record_by_addRecord hp := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 3) productionReach (by decide)
  revert this; decide

theorem record_fields.wit : productionSt.log[1].entry.writer = productionSt.log[1].auth :=
  (record_fields productionReach (by decide) (by decide)).2.2.2.2.2.1

theorem record_fields.drop_h : ¬ weaken% record_fields h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 3) (by decide) (by decide)
  revert this; decide

theorem record_fields.drop_hp : ¬ weaken% record_fields hp := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 3) productionReach (by decide)
  revert this; decide

theorem addRecord_appends_records.wit : isRecordPrefix productionSt.log[1].entry.head = true :=
  addRecord_appends_records productionReach (by decide) (by decide)

theorem addRecord_appends_records.drop_h : ¬ weaken% addRecord_appends_records h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 6) (by decide) (by decide)
  revert this; decide

theorem addRecord_appends_records.drop_hr : ¬ weaken% addRecord_appends_records hr := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 3) productionReach (by decide)
  revert this; decide

/-- `leakTest`: the adversary's record names the platform, whose token leaked. -/
theorem leaked_own_writer.wit : closedCfg.leaked leakSt.log[1].auth = true :=
  leaked_own_writer leakReach (by decide) (by decide) (by decide)

theorem leaked_own_writer.drop_h : ¬ weaken% leaked_own_writer h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 6) (by decide) (by decide) (by decide)
  revert this; decide

/-- `opaqueTest`: the adversary's opaque entry, through `/add-entry`. -/
theorem leaked_own_writer.drop_hr : ¬ weaken% leaked_own_writer hr := by
  intro h
  have := h (cfg := openCfg) (s := opaqueSt) (i := 1) opaqueReach (by decide) (by decide)
  revert this; decide

/-- `productionTest`: the lab's own record; its token didn't leak (`records_closed`). -/
theorem leaked_own_writer.drop_ha : ¬ weaken% leaked_own_writer ha := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 2) productionReach (by decide) (by decide)
  revert this; decide

/-! ## The reader -/

theorem readAt_eq.wit : readAt closedCfg productionSt 4 = .sealNudge :=
  readAt_eq productionReach (by decide)

theorem readAt_eq.drop_h : ¬ weaken% readAt_eq h := by
  intro h; have := h (cfg := closedCfg) (s := badSt) (i := 1) (by decide); revert this; decide

theorem reader_record_iff.wit : readAt closedCfg productionSt 1 = .record :=
  (reader_record_iff productionReach (by decide)).2 (by decide)

theorem reader_record_iff.drop_h : ¬ weaken% reader_record_iff h := by
  intro h; have := h (cfg := closedCfg) (s := badSt) (i := 3) (by decide); revert this; decide

theorem reader_logLevel_iff.wit : readAt closedCfg productionSt 3 = .genesis ∨
    readAt closedCfg productionSt 3 = .sealRecord ∨ readAt closedCfg productionSt 3 = .sealNudge :=
  (reader_logLevel_iff productionReach (by decide)).2 (Or.inr (Or.inl (by decide)))

theorem reader_logLevel_iff.drop_h : ¬ weaken% reader_logLevel_iff h := by
  intro h; have := h (cfg := closedCfg) (s := badSt) (i := 1) (by decide); revert this; decide

theorem reader_no_anomaly.wit : ¬ (readAt closedCfg productionSt 1 = .malformed ∨
    readAt closedCfg productionSt 1 = .unknownVersion ∨
    readAt closedCfg productionSt 1 = .unknownKind) :=
  reader_no_anomaly productionReach (by decide)

theorem reader_no_anomaly.drop_h : ¬ weaken% reader_no_anomaly h := by
  intro h; have := h (cfg := closedCfg) (s := badSt) (i := 4) (by decide); revert this; decide

/-- `productionTest`: the lab's record, in `records_closed` (the platform's token leaked). -/
theorem unleaked_honest.wit : productionSt.log[2].adv = false :=
  unleaked_honest productionReach (by decide) (by decide) (by decide)

theorem unleaked_honest.drop_h : ¬ weaken% unleaked_honest h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 3) (by decide) (by decide) (by decide)
  revert this; decide

/-- `opaqueTest`: the adversary's opaque entry names no leaked writer. -/
theorem unleaked_honest.drop_hrec : ¬ weaken% unleaked_honest hrec := by
  intro h
  have := h (cfg := openCfg) (s := opaqueSt) (i := 1) opaqueReach (by decide) (by decide)
  revert this; decide

/-- `leakTest`: the adversary's record names the leaked platform writer. -/
theorem unleaked_honest.drop_hl : ¬ weaken% unleaked_honest hl := by
  intro h
  have := h (cfg := closedCfg) (s := leakSt) (i := 1) leakReach (by decide) (by decide)
  revert this; decide

theorem scan_only_seal.wit : productionSt.log[5].route = .sealReq :=
  scan_only_seal productionReach (by decide) (by decide)

theorem scan_only_seal.drop_h : ¬ weaken% scan_only_seal h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 1) (by decide) (by decide)
  revert this; decide

theorem scan_only_seal.drop_hs : ¬ weaken% scan_only_seal hs := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 1) productionReach (by decide)
  revert this; decide

theorem scan_skips_records.wit : ¬ scanned closedCfg productionSt 1 :=
  scan_skips_records productionReach (by decide) (by decide)

theorem scan_skips_records.drop_h : ¬ weaken% scan_skips_records h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 8) (by decide) (by decide)
  revert this; decide

theorem scan_skips_records.drop_hr : ¬ weaken% scan_skips_records hr := by
  intro h
  have := h (cfg := closedCfg) (s := productionSt) (i := 3) productionReach (by decide)
  revert this; decide

theorem submit_unset.wit : productionSt.log[1].route ≠ .addEntry :=
  submit_unset productionReach rfl (by decide)

theorem submit_unset.drop_h : ¬ weaken% submit_unset h := by
  intro h
  have := h (cfg := closedCfg) (s := badSt) (i := 7) rfl (by decide)
  revert this; decide

/-- `opaqueTest`: with `SUBMIT_TOKEN` set, `/add-entry` appended leaf 1. -/
theorem submit_unset.drop_hu : ¬ weaken% submit_unset hu := by
  intro h
  have := h (cfg := openCfg) (s := opaqueSt) (i := 1) opaqueReach (by decide)
  revert this; decide

theorem records_inv.wit : inv closedCfg productionSt := records_inv productionReach
theorem records_inv.wit_open : inv openCfg opaqueSt := records_inv opaqueReach

theorem records_inv.drop_h : ¬ weaken% records_inv h := by
  intro h
  have := (h (cfg := closedCfg) (s := badSt)).1.1 (by decide)
  revert this; decide

end Records

end ProvenanceLedger.Witness

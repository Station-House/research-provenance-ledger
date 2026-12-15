/-!
# The append paths and the record reader (SPEC §20 O28; `spec/quint/records.qnt`)

A model of `records.qnt`'s `recordsCore`: the sequencer's append paths in RPL mode, an adversary
that submits any entry to every route, and how readers classify the log's entries. Every conjunct
of `records.qnt`'s `inv` is proved for **every reachable state of every run, under every
configuration**: no bound on the run's length, and any set of writers, allowlists, known kinds and
leaked writer tokens, with `SUBMIT_TOKEN` set or unset (Quint's two instances fix all of these,
and its simulator samples the runs).

## The model (`recordsCore`, read literally)

- An entry is abstracted as `records.qnt`'s `Entry`: its `head` (the byte prefix it starts with),
  the record fields `/add-record` checks, and `wf` (the whole entry parses as a record of its
  kind). Quint's kind `"!malformed"` (no well-formed kind line) is `none` here, as is its `""`
  on the entries the sequencer and the seal routes build themselves (no kind line at all); any
  other kind `k` is `some k`. `RecordFormat.lean` (O29) proves that this abstraction is faithful
  to the bytes: the prefixes are disjoint, an encoded record has head `recV1` and parses back, the
  byte-level `classify` is this module's `classify` of the entry's abstraction under any
  configuration whose build knows exactly `assessment-commitment/1`
  (`RecordFormat.classify_abstract`), and what `/add-record` accepts on bytes passes this module's
  `recordOk` (`RecordFormat.recordRoute_sound`).
- A `Config` is the deployment: whether `SUBMIT_TOKEN` is set, the configured writers, the kinds
  this build knows, each writer's allowed kinds and contexts, and the writers whose token has
  leaked. Quint's instances are two configurations (`records_closed`, `records_open`).
- `Enabled` and `apply` are `records.qnt`'s actions (`start`, `addEntry`, `addRecord`, `seal`,
  `nudge`), each with its party: the adversary (`adv = true`) presents only the credentials it
  holds (none, `SUBMIT_TOKEN`'s value, and leaked writers' tokens); an honest party (`adv =
  false`) may present any credential, on any route, with any entry. Quint's honest parties (the
  operator with `SEAL_TOKEN` on `/seal` and `/seal/nudge`, a configured writer with its own token
  on `/add-record`) are among these, and `MAX_LEN` is dropped, so every Quint run of either
  instance is a `Reachable` run here: the model drops only bounds and so only strengthens the
  results.
- Each leaf carries ghost fields no reader sees: the route that appended it, the writer whose
  token authenticated it, and whether the adversary submitted it.
- **Tokens are distinct by construction (a modelling assumption).** A credential (`Cred`) is a
  disjoint sum: no credential, `SUBMIT_TOKEN`'s value, `SEAL_TOKEN`, or writer `w`'s token. So the
  model assumes that the token values are pairwise distinct: every writer's, `SUBMIT_TOKEN` and
  `SEAL_TOKEN`. The code enforces this in `crates/rpl-log-worker`'s `authenticated_writer`
  rather than by construction: an unset or empty writer secret matches nothing, a value two
  writers share opens neither, and a writer token equal to `SUBMIT_TOKEN` or `SEAL_TOKEN` is
  refused. The opaque token values and that check are not modelled.

## Conjunct → theorem (each over every reachable state)

| `records.qnt` conjunct | Lean | Coverage |
|---|---|---|
| `inv_genesis` | `genesis_leaf0`, `start_only_leaf0` | full |
| `inv_sealRoutes` | `sealRecord_by_seal`, `sealNudge_by_nudge`, `seal_operator_only` | full |
| `inv_records` | `record_fields` (from `record_by_addRecord`: `recordOk`'s conditions, one by one), `addRecord_appends_records` | full |
| `inv_leak` | `leaked_own_writer`, `unleaked_honest` | full |
| `inv_reader` | `readAt_eq` (a leaf's class is fixed by the route that appended it), `reader_record_iff`, `reader_logLevel_iff`, `reader_no_anomaly` | full |
| `inv_sealScan` | `scan_only_seal`, `scan_skips_records` | full |
| `inv_submitUnset` | `submit_unset` | full |
| `inv` | `records_inv` (the seven conjuncts, stated as `records.qnt` states them) | full |

`Inv` is the inductive strengthening: leaf 0 is the genesis and every later leaf was admitted by
its route's guard (`Admitted`); `classify_admitted` gives an admitted leaf's class from its route.

## What stays with Quint

**Nothing of `inv`'s statement.** What stays with Quint is the model's fidelity to
`crates/rpl-log-worker`'s routes: `Witness/Records.lean` replays `records.qnt`'s `run` tests here
(`productionTest`, `leakTest`, `opaqueTest`) and checks every refusal test on `Enabled`.
-/

namespace ProvenanceLedger.Records

/-! ## Entries -/

/-- Which byte prefix an entry starts with (`records.qnt`'s `Head`): `genesisFmt`, the first byte
`0x02` or `0x03`; `recV1`, the first line `rpl-record/v1`; `recOther`, the first line
`rpl-record/v<N>` with `N` a canonical version other than 1; `recBadVersion`, `rpl-record/` with any
other first line; `sealRecord`, `rpl-seal-record/`; `sealNudge`, `rpl-seal-nudge/`; `opaque`,
anything else. -/
inductive Head
  | genesisFmt
  | recV1
  | recOther
  | recBadVersion
  | sealRecord
  | sealNudge
  | opaque
deriving DecidableEq, Repr

/-- An entry, abstracted: its head, the record fields `/add-record` checks (`kind = none`: no
well-formed kind line), and whether the whole entry parses as a record of its kind. -/
structure Entry where
  head : Head
  writer : String
  kind : Option String
  context : String
  wf : Bool
deriving DecidableEq, Repr

/-- The route that appended a leaf (ghost). -/
inductive Route
  | start
  | addEntry
  | addRecord
  | sealReq
  | nudgeReq
deriving DecidableEq, Repr

/-- A credential presented to a route: none, `SUBMIT_TOKEN`'s value, `SEAL_TOKEN`, or the token
of writer `w`. -/
inductive Cred
  | none
  | submit
  | sealTok
  | writer (w : String)
deriving DecidableEq, Repr

/-- A leaf: the entry, and (ghost) the route that appended it, the writer whose token
authenticated it (`""` for other routes), and whether the adversary submitted it. -/
structure Leaf where
  entry : Entry
  route : Route
  auth : String
  adv : Bool
deriving DecidableEq, Repr

/-- What a reader makes of an entry (`EntryClass`; `genesis` is leaf 0, by index). -/
inductive Class
  | genesis
  | sealRecord
  | sealNudge
  | record
  | unknownVersion
  | unknownKind
  | malformed
  | other
deriving DecidableEq, Repr

/-- The deployment: whether `SUBMIT_TOKEN` is set, the configured writers, the kinds this build
knows, each writer's allowed kinds and contexts, and the writers whose token has leaked. -/
structure Config where
  submitSet : Bool
  writers : String → Bool
  known : String → Bool
  kinds : String → String → Bool
  contexts : String → String → Bool
  leaked : String → Bool

/-- The entries the sequencer and the seal routes build themselves. -/
def genesisEntry : Entry := ⟨.genesisFmt, "", none, "", true⟩
def sealEntry : Entry := ⟨.sealRecord, "", none, "", true⟩
def nudgeEntry : Entry := ⟨.sealNudge, "", none, "", true⟩
def genesisLeaf : Leaf := ⟨genesisEntry, .start, "", false⟩

/-- Starts with `rpl-record/` (`is_record_entry`). -/
def isRecordPrefix : Head → Bool
  | .recV1 | .recOther | .recBadVersion => true
  | _ => false

/-- The prefixes `/add-entry` refuses. -/
def reserved : Head → Bool
  | .recV1 | .recOther | .recBadVersion | .sealRecord | .sealNudge => true
  | _ => false

/-- A kind this build knows and writer `w` may write. -/
def kindOk (cfg : Config) (w : String) : Option String → Bool
  | none => false
  | some k => cfg.known k && cfg.kinds w k

/-- `/add-record`'s check for writer `w`, whose token authenticated the request. -/
def recordOk (cfg : Config) (w : String) (e : Entry) : Bool :=
  decide (e.head = .recV1) && e.wf && kindOk cfg w e.kind && decide (e.writer = w) &&
    cfg.contexts w e.context

/-- `classify` (leaf 0 is handled by the caller, by index: `readAt`). -/
def classify (cfg : Config) (e : Entry) : Class :=
  match e.head with
  | .sealRecord => .sealRecord
  | .sealNudge => .sealNudge
  | .recOther => .unknownVersion
  | .recBadVersion => .malformed
  | .recV1 =>
    match e.kind with
    | none => .malformed
    | some k => if cfg.known k then (if e.wf then .record else .malformed) else .unknownKind
  | .genesisFmt | .opaque => .other

/-! ## The state and the actions (`recordsCore`) -/

structure State where
  log : List Leaf

/-- `records.qnt`'s actions, with their parameters (`adv`: the adversary submits). -/
inductive Action
  | start
  | addEntry (c : Cred) (e : Entry) (adv : Bool)
  | addRecord (c : Cred) (e : Entry) (adv : Bool)
  | sealReq (c : Cred) (adv : Bool)
  | nudgeReq (c : Cred) (adv : Bool)
deriving DecidableEq, Repr

/-- The credentials the adversary presents: none, `SUBMIT_TOKEN`'s value (when it is unset, the
route fails closed whatever is presented), and leaked writers' tokens; never `SEAL_TOKEN`. -/
def advHolds (cfg : Config) : Cred → Bool
  | .none | .submit => true
  | .sealTok => false
  | .writer w => cfg.leaked w

/-- Whether the party presents credential `c`: an honest party any, the adversary its own. -/
def Holds (cfg : Config) (adv : Bool) (c : Cred) : Bool := !adv || advHolds cfg c

/-- The writer a credential authenticates (`""` for others). -/
def authOf : Cred → String
  | .writer w => w
  | _ => ""

/-- `/add-record`'s gate: a configured writer's token, and the entry passes `recordOk` for it. -/
def recordGate (cfg : Config) : Cred → Entry → Bool
  | .writer w, e => cfg.writers w && recordOk cfg w e
  | _, _ => false

/-- Each action's guard, less `MAX_LEN`. -/
def Enabled (cfg : Config) (s : State) : Action → Prop
  | .start => s.log = []
  | .addEntry c e adv =>
    s.log ≠ [] ∧ Holds cfg adv c = true ∧ cfg.submitSet = true ∧ c = .submit ∧
      reserved e.head = false
  | .addRecord c e adv => s.log ≠ [] ∧ Holds cfg adv c = true ∧ recordGate cfg c e = true
  | .sealReq c adv => s.log ≠ [] ∧ Holds cfg adv c = true ∧ c = .sealTok
  | .nudgeReq c adv => s.log ≠ [] ∧ Holds cfg adv c = true ∧ c = .sealTok

instance (cfg : Config) (s : State) (a : Action) : Decidable (Enabled cfg s a) := by
  cases a <;> unfold Enabled <;> infer_instance

/-- Each action appends one leaf. -/
def apply (s : State) : Action → State
  | .start => ⟨s.log ++ [genesisLeaf]⟩
  | .addEntry _ e adv => ⟨s.log ++ [⟨e, .addEntry, "", adv⟩]⟩
  | .addRecord c e adv => ⟨s.log ++ [⟨e, .addRecord, authOf c, adv⟩]⟩
  | .sealReq _ adv => ⟨s.log ++ [⟨sealEntry, .sealReq, "", adv⟩]⟩
  | .nudgeReq _ adv => ⟨s.log ++ [⟨nudgeEntry, .nudgeReq, "", adv⟩]⟩

/-- The runs of `recordsCore` under configuration `cfg`. -/
inductive Reachable (cfg : Config) : State → Prop
  | init : Reachable cfg ⟨[]⟩
  | step {s : State} (a : Action) : Reachable cfg s → Enabled cfg s a → Reachable cfg (apply s a)

/-- How a reader classifies leaf `i`: leaf 0 by index, every other by its bytes. -/
def readAt (cfg : Config) (s : State) (i : Nat) : Class :=
  if i = 0 then .genesis else ((s.log[i]?).map (fun l => classify cfg l.entry)).getD .other

/-- The seal scan reads leaf `i` as a seal record (to count, or to alarm on) exactly when `i > 0`
and it starts with `rpl-seal-record/`. -/
def scanned (cfg : Config) (s : State) (i : Nat) : Prop := 0 < i ∧ readAt cfg s i = .sealRecord

instance (cfg : Config) (s : State) (i : Nat) : Decidable (scanned cfg s i) :=
  inferInstanceAs (Decidable (_ ∧ _))

/-! ## `records.qnt`'s invariants, as it states them -/

/-- `inv_genesis`. -/
def inv_genesis (s : State) : Prop :=
  (∀ h : 0 < s.log.length, s.log[0] = genesisLeaf) ∧
    ∀ i (h : i < s.log.length), s.log[i].route = .start → i = 0

/-- `inv_sealRoutes`. -/
def inv_sealRoutes (s : State) : Prop :=
  ∀ i (h : i < s.log.length),
    (s.log[i].entry.head = .sealRecord → s.log[i].route = .sealReq) ∧
    (s.log[i].entry.head = .sealNudge → s.log[i].route = .nudgeReq) ∧
    ((s.log[i].route = .sealReq ∨ s.log[i].route = .nudgeReq) → s.log[i].adv = false)

/-- `inv_records`, with `recordOk`'s conditions stated one by one (not through `recordOk`, which
the guard uses): head `recV1`, well-formed, a kind (`some k`) the build knows, the authenticated
writer as `writer`, and the kind and the context in that writer's allowlists. -/
def inv_records (cfg : Config) (s : State) : Prop :=
  ∀ i (h : i < s.log.length),
    (isRecordPrefix s.log[i].entry.head = true →
      s.log[i].route = .addRecord ∧ cfg.writers s.log[i].auth = true ∧
        s.log[i].entry.head = .recV1 ∧ s.log[i].entry.wf = true ∧
        (∃ k, s.log[i].entry.kind = some k ∧ cfg.known k = true ∧
          cfg.kinds s.log[i].auth k = true) ∧
        s.log[i].entry.writer = s.log[i].auth ∧
        cfg.contexts s.log[i].auth s.log[i].entry.context = true) ∧
    (s.log[i].route = .addRecord → isRecordPrefix s.log[i].entry.head = true)

/-- `inv_leak`. -/
def inv_leak (cfg : Config) (s : State) : Prop :=
  (∀ i (h : i < s.log.length), s.log[i].route = .addRecord ∧ s.log[i].adv = true →
      cfg.leaked s.log[i].auth = true) ∧
    ∀ i (h : i < s.log.length), readAt cfg s i = .record ∧
      cfg.leaked s.log[i].entry.writer = false → s.log[i].adv = false

/-- `inv_reader`. -/
def inv_reader (cfg : Config) (s : State) : Prop :=
  ∀ i (h : i < s.log.length),
    (readAt cfg s i = .record ↔ s.log[i].route = .addRecord) ∧
    ((readAt cfg s i = .genesis ∨ readAt cfg s i = .sealRecord ∨ readAt cfg s i = .sealNudge) ↔
      (i = 0 ∨ s.log[i].route = .sealReq ∨ s.log[i].route = .nudgeReq)) ∧
    ¬ (readAt cfg s i = .malformed ∨ readAt cfg s i = .unknownVersion ∨
      readAt cfg s i = .unknownKind)

/-- `inv_sealScan`. -/
def inv_sealScan (cfg : Config) (s : State) : Prop :=
  ∀ i (h : i < s.log.length),
    (scanned cfg s i → s.log[i].route = .sealReq) ∧
      (s.log[i].route = .addRecord → ¬ scanned cfg s i)

/-- `inv_submitUnset`. -/
def inv_submitUnset (cfg : Config) (s : State) : Prop :=
  cfg.submitSet = false → ∀ i (h : i < s.log.length), s.log[i].route ≠ .addEntry

/-- `inv`: the seven conjuncts. -/
def inv (cfg : Config) (s : State) : Prop :=
  inv_genesis s ∧ inv_sealRoutes s ∧ inv_records cfg s ∧ inv_leak cfg s ∧ inv_reader cfg s ∧
    inv_sealScan cfg s ∧ inv_submitUnset cfg s

/-! ## The inductive strengthening -/

/-- What a route's guard admits into a leaf past leaf 0. -/
def Admitted (cfg : Config) (l : Leaf) : Prop :=
  match l.route with
  | .start => False
  | .addEntry => cfg.submitSet = true ∧ reserved l.entry.head = false
  | .addRecord =>
    cfg.writers l.auth = true ∧ recordOk cfg l.auth l.entry = true ∧
      (l.adv = true → cfg.leaked l.auth = true)
  | .sealReq => l.entry = sealEntry ∧ l.adv = false
  | .nudgeReq => l.entry = nudgeEntry ∧ l.adv = false

instance (cfg : Config) (l : Leaf) : Decidable (Admitted cfg l) :=
  match l with
  | ⟨_, .start, _, _⟩ => isFalse id
  | ⟨_, .addEntry, _, _⟩ => inferInstanceAs (Decidable (_ ∧ _))
  | ⟨_, .addRecord, _, _⟩ => inferInstanceAs (Decidable (_ ∧ _))
  | ⟨_, .sealReq, _, _⟩ => inferInstanceAs (Decidable (_ ∧ _))
  | ⟨_, .nudgeReq, _, _⟩ => inferInstanceAs (Decidable (_ ∧ _))

/-- The class a reader gives a leaf the route appended. -/
def routeClass : Route → Class
  | .start => .genesis
  | .addEntry => .other
  | .addRecord => .record
  | .sealReq => .sealRecord
  | .nudgeReq => .sealNudge

/-- An admitted leaf's class is its route's. -/
theorem classify_admitted {cfg : Config} {l : Leaf} (h : Admitted cfg l) :
    classify cfg l.entry = routeClass l.route := by
  obtain ⟨e, r, a, adv⟩ := l
  cases r with
  | start => exact h.elim
  | addEntry =>
    have hr : reserved e.head = false := h.2
    simp only [classify, routeClass]
    revert hr; cases e.head <;> simp [reserved]
  | addRecord =>
    have hok : recordOk cfg a e = true := h.2.1
    simp only [recordOk, Bool.and_eq_true, decide_eq_true_eq] at hok
    obtain ⟨⟨⟨⟨hh, hwf⟩, hk⟩, _⟩, _⟩ := hok
    simp only [classify, routeClass, hh]
    revert hk; cases e.kind with
    | none => simp [kindOk]
    | some k =>
      simp only [kindOk, Bool.and_eq_true]
      intro hk; simp [hk.1, hwf]
  | sealReq => have he : e = sealEntry := h.1; subst he; rfl
  | nudgeReq => have he : e = nudgeEntry := h.1; subst he; rfl

/-- An admitted leaf starting with `rpl-record/` was appended by `/add-record`, for a configured
writer, and passes `recordOk` for it. -/
theorem Admitted.record {cfg : Config} {l : Leaf} (h : Admitted cfg l)
    (hp : isRecordPrefix l.entry.head = true) :
    l.route = .addRecord ∧ cfg.writers l.auth = true ∧ recordOk cfg l.auth l.entry = true := by
  obtain ⟨e, r, a, adv⟩ := l
  cases r with
  | start => exact h.elim
  | addEntry =>
    have hr : reserved e.head = false := h.2
    simp only at hp
    revert hr hp; cases e.head <;> simp [isRecordPrefix, reserved]
  | addRecord => exact ⟨rfl, h.1, h.2.1⟩
  | sealReq =>
    have he : e = sealEntry := h.1; subst he; simp [sealEntry, isRecordPrefix] at hp
  | nudgeReq =>
    have he : e = nudgeEntry := h.1; subst he; simp [nudgeEntry, isRecordPrefix] at hp

/-- An admitted leaf `/add-record` appended: its guard's facts. -/
theorem Admitted.addRecord {cfg : Config} {l : Leaf} (h : Admitted cfg l)
    (hr : l.route = .addRecord) :
    cfg.writers l.auth = true ∧ recordOk cfg l.auth l.entry = true ∧
      (l.adv = true → cfg.leaked l.auth = true) := by
  obtain ⟨e, r, a, adv⟩ := l
  simp only at hr; subst hr; exact h

/-- An admitted leaf of `/seal` or `/seal/nudge` is the operator's. -/
theorem Admitted.operator {cfg : Config} {l : Leaf} (h : Admitted cfg l)
    (hr : l.route = .sealReq ∨ l.route = .nudgeReq) : l.adv = false := by
  obtain ⟨e, r, a, adv⟩ := l
  simp only at hr
  rcases hr with hr | hr <;> subst hr <;> exact h.2

/-- An admitted leaf of `/add-entry` needs `SUBMIT_TOKEN` set. -/
theorem Admitted.submit {cfg : Config} {l : Leaf} (h : Admitted cfg l)
    (hr : l.route = .addEntry) : cfg.submitSet = true := by
  obtain ⟨e, r, a, adv⟩ := l
  simp only at hr; subst hr; exact h.1

/-- What every reachable state satisfies; `inv` follows. -/
structure Inv (cfg : Config) (s : State) : Prop where
  genesis : ∀ h : 0 < s.log.length, s.log[0] = genesisLeaf
  leaves : ∀ i (h : i < s.log.length), 0 < i → Admitted cfg s.log[i]

theorem Inv.init (cfg : Config) : Inv cfg ⟨[]⟩ where
  genesis h := absurd h (Nat.lt_irrefl 0)
  leaves _ h := absurd h (Nat.not_lt_zero _)

/-- Appending an admitted leaf to a started log keeps `Inv`. -/
theorem Inv.append {cfg : Config} {s : State} {l : Leaf} (hI : Inv cfg s) (hne : s.log ≠ [])
    (hl : Admitted cfg l) : Inv cfg ⟨s.log ++ [l]⟩ := by
  have hpos : 0 < s.log.length := List.length_pos_iff.2 hne
  refine ⟨fun _ => ?_, fun i hi hi0 => ?_⟩
  · simp only [List.getElem_append_left hpos]; exact hI.genesis hpos
  · simp only [List.length_append, List.length_singleton] at hi
    by_cases hlt : i < s.log.length
    · simp only [List.getElem_append_left hlt]; exact hI.leaves i hlt hi0
    · have : i = s.log.length := by omega
      subst this
      simp only [List.getElem_append_right (Nat.le_refl _), Nat.sub_self,
        List.getElem_cons_zero]
      exact hl

theorem Inv.step {cfg : Config} {s : State} {a : Action} (hI : Inv cfg s)
    (he : Enabled cfg s a) : Inv cfg (apply s a) := by
  cases a with
  | start =>
    simp only [Enabled] at he
    simp only [apply, he, List.nil_append]
    refine ⟨fun _ => rfl, fun i hi hi0 => ?_⟩
    simp only [List.length_singleton] at hi
    -- `omega` on a non-arithmetic goal goes through `Classical.byContradiction`
    exact absurd hi0 (by omega)
  | addEntry c e adv =>
    obtain ⟨hne, _, hs, _, hr⟩ := he
    exact hI.append hne ⟨hs, hr⟩
  | addRecord c e adv =>
    obtain ⟨hne, hh, hg⟩ := he
    cases c with
    | writer w =>
      simp only [recordGate, Bool.and_eq_true] at hg
      refine hI.append hne ⟨hg.1, hg.2, fun ha => ?_⟩
      simp only at ha
      subst ha
      exact hh
    | none => cases hg
    | submit => cases hg
    | sealTok => cases hg
  | sealReq c adv =>
    obtain ⟨hne, hh, hc⟩ := he
    subst hc
    refine hI.append hne ⟨rfl, ?_⟩
    cases adv with
    | false => rfl
    | true => cases hh
  | nudgeReq c adv =>
    obtain ⟨hne, hh, hc⟩ := he
    subst hc
    refine hI.append hne ⟨rfl, ?_⟩
    cases adv with
    | false => rfl
    | true => cases hh

/-- Every reachable state satisfies `Inv`. -/
theorem reachable_inv {cfg : Config} {s : State} (h : Reachable cfg s) : Inv cfg s := by
  induction h with
  | init => exact Inv.init cfg
  | step _ _ he ih => exact ih.step he

/-- A leaf's route is `start` exactly at leaf 0. -/
theorem route_start_iff {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) : s.log[i].route = .start ↔ i = 0 := by
  have hI := reachable_inv h
  constructor
  · intro hr
    rcases Nat.eq_zero_or_pos i with h0 | hpos
    · exact h0
    · have := hI.leaves i hi hpos
      simp only [Admitted, hr] at this
  · intro h0
    subst h0
    rw [hI.genesis hi]; rfl

/-! ## The append paths, conjunct by conjunct -/

/-- Leaf 0 is the genesis (`inv_genesis`). -/
theorem genesis_leaf0 {cfg : Config} {s : State} (h : Reachable cfg s) (hpos : 0 < s.log.length) :
    s.log[0] = genesisLeaf :=
  (reachable_inv h).genesis hpos

/-- Only the sequencer's start appends, and only at leaf 0 (`inv_genesis`). -/
theorem start_only_leaf0 {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hr : s.log[i].route = .start) : i = 0 :=
  (route_start_iff h hi).1 hr

/-- Every leaf past 0 was admitted by its route; leaf 0 is the start's. -/
theorem admitted_or_genesis {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) :
    (i = 0 ∧ s.log[i] = genesisLeaf) ∨ (0 < i ∧ Admitted cfg s.log[i]) := by
  have hI := reachable_inv h
  rcases Nat.eq_zero_or_pos i with h0 | hpos
  · subst h0; exact Or.inl ⟨rfl, hI.genesis hi⟩
  · exact Or.inr ⟨hpos, hI.leaves i hi hpos⟩

/-- **Only `/seal` appends seal records** (`inv_sealRoutes`). -/
theorem sealRecord_by_seal {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hd : s.log[i].entry.head = .sealRecord) : s.log[i].route = .sealReq := by
  rcases admitted_or_genesis h hi with ⟨_, hg⟩ | ⟨_, ha⟩
  · rw [hg] at hd; cases hd
  · have hc := classify_admitted ha
    simp only [classify, hd] at hc
    revert hc; cases s.log[i].route <;> simp [routeClass]

/-- **Only `/seal/nudge` appends seal nudges** (`inv_sealRoutes`). -/
theorem sealNudge_by_nudge {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hd : s.log[i].entry.head = .sealNudge) : s.log[i].route = .nudgeReq := by
  rcases admitted_or_genesis h hi with ⟨_, hg⟩ | ⟨_, ha⟩
  · rw [hg] at hd; cases hd
  · have hc := classify_admitted ha
    simp only [classify, hd] at hc
    revert hc; cases s.log[i].route <;> simp [routeClass]

/-- `/seal` and `/seal/nudge` append only for the operator (`inv_sealRoutes`): the adversary
never holds `SEAL_TOKEN`. -/
theorem seal_operator_only {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hr : s.log[i].route = .sealReq ∨ s.log[i].route = .nudgeReq) :
    s.log[i].adv = false := by
  rcases admitted_or_genesis h hi with ⟨_, hg⟩ | ⟨_, ha⟩
  · rw [hg] at hr ⊢; rfl
  · exact ha.operator hr

/-- **Every `rpl-record/` entry was appended by `/add-record`**, for a configured writer whose
token authenticated it, and passes `recordOk` for that writer: it is a well-formed v1 record of
a known kind, names that writer as `writer`, and its kind and context are in that writer's
allowlists (`inv_records`). -/
theorem record_by_addRecord {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hp : isRecordPrefix s.log[i].entry.head = true) :
    s.log[i].route = .addRecord ∧ cfg.writers s.log[i].auth = true ∧
      recordOk cfg s.log[i].auth s.log[i].entry = true := by
  rcases admitted_or_genesis h hi with ⟨_, hg⟩ | ⟨_, ha⟩
  · rw [hg] at hp; cases hp
  · exact ha.record hp

/-- `kindOk`, unfolded: a kind line naming a kind the build knows and writer `w` may write. -/
theorem kindOk_iff {cfg : Config} {w : String} {k? : Option String} :
    kindOk cfg w k? = true ↔ ∃ k, k? = some k ∧ cfg.known k = true ∧ cfg.kinds w k = true := by
  cases k? with
  | none => simp [kindOk]
  | some k => simp [kindOk]

/-- **`inv_records`, condition by condition**: an `rpl-record/` leaf was appended by
`/add-record` for a configured writer whose token authenticated it, and is a well-formed v1 record
of a known kind, names that writer as `writer`, and has a kind and a context in that writer's
allowlists (from `record_by_addRecord`). -/
theorem record_fields {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hp : isRecordPrefix s.log[i].entry.head = true) :
    s.log[i].route = .addRecord ∧ cfg.writers s.log[i].auth = true ∧
      s.log[i].entry.head = .recV1 ∧ s.log[i].entry.wf = true ∧
      (∃ k, s.log[i].entry.kind = some k ∧ cfg.known k = true ∧
        cfg.kinds s.log[i].auth k = true) ∧
      s.log[i].entry.writer = s.log[i].auth ∧
      cfg.contexts s.log[i].auth s.log[i].entry.context = true := by
  obtain ⟨hr, hw, hok⟩ := record_by_addRecord h hi hp
  simp only [recordOk, Bool.and_eq_true, decide_eq_true_eq] at hok
  obtain ⟨⟨⟨⟨hh, hwf⟩, hk⟩, he⟩, hc⟩ := hok
  exact ⟨hr, hw, hh, hwf, kindOk_iff.1 hk, he, hc⟩

/-- `/add-record` appends only `rpl-record/` entries (`inv_records`). -/
theorem addRecord_appends_records {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hr : s.log[i].route = .addRecord) :
    isRecordPrefix s.log[i].entry.head = true := by
  rcases admitted_or_genesis h hi with ⟨_, hg⟩ | ⟨_, ha⟩
  · rw [hg] at hr; cases hr
  · have := (ha.addRecord hr).2.1
    simp only [recordOk, Bool.and_eq_true, decide_eq_true_eq] at this
    rw [this.1.1.1.1]; rfl

/-- **A leaked token adds only its own writer's records** (`inv_leak`): every record the
adversary appended names, as the authenticated writer, a writer whose token leaked. -/
theorem leaked_own_writer {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hr : s.log[i].route = .addRecord) (ha : s.log[i].adv = true) :
    cfg.leaked s.log[i].auth = true := by
  rcases admitted_or_genesis h hi with ⟨_, hg⟩ | ⟨_, hd⟩
  · rw [hg] at hr; cases hr
  · exact (hd.addRecord hr).2.2 ha

/-! ## The reader -/

/-- **A leaf's class is fixed by the route that appended it**: the genesis at leaf 0, `other`
for `/add-entry`, `record` for `/add-record`, `sealRecord` for `/seal`, `sealNudge` for
`/seal/nudge`. -/
theorem readAt_eq {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) : readAt cfg s i = routeClass s.log[i].route := by
  rcases admitted_or_genesis h hi with ⟨h0, hg⟩ | ⟨hpos, ha⟩
  · subst h0; rw [hg]; rfl
  · have hne : i ≠ 0 := Nat.pos_iff_ne_zero.1 hpos
    simp only [readAt, hne, ↓reduceIte, List.getElem?_eq_getElem hi, Option.map_some,
      Option.getD_some]
    exact classify_admitted ha

/-- The reader yields `record` exactly for the entries `/add-record` appended (`inv_reader`). -/
theorem reader_record_iff {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) : readAt cfg s i = .record ↔ s.log[i].route = .addRecord := by
  rw [readAt_eq h hi]; cases s.log[i].route <;> simp [routeClass]

/-- The reader yields a log-level class (genesis, seal record, seal nudge) exactly for leaf 0 and
the seal routes' entries: never for a record (`inv_reader`). -/
theorem reader_logLevel_iff {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) :
    (readAt cfg s i = .genesis ∨ readAt cfg s i = .sealRecord ∨ readAt cfg s i = .sealNudge) ↔
      (i = 0 ∨ s.log[i].route = .sealReq ∨ s.log[i].route = .nudgeReq) := by
  rw [readAt_eq h hi, ← route_start_iff h hi]
  cases s.log[i].route <;> simp [routeClass]

/-- The reader never meets an anomaly: no malformed record, none of an unknown version or kind
(`inv_reader`). -/
theorem reader_no_anomaly {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) :
    ¬ (readAt cfg s i = .malformed ∨ readAt cfg s i = .unknownVersion ∨
      readAt cfg s i = .unknownKind) := by
  rw [readAt_eq h hi]; cases s.log[i].route <;> simp [routeClass]

/-- A record naming a writer whose token didn't leak was submitted by that writer, not the
adversary (`inv_leak`). -/
theorem unleaked_honest {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hrec : readAt cfg s i = .record)
    (hl : cfg.leaked s.log[i].entry.writer = false) : s.log[i].adv = false := by
  have hr := (reader_record_iff h hi).1 hrec
  have hw := (record_fields h hi (addRecord_appends_records h hi hr)).2.2.2.2.2.1
  cases ha : s.log[i].adv with
  | false => rfl
  | true =>
    have := leaked_own_writer h hi hr ha
    rw [← hw, hl] at this; cases this

/-- **The seal scan reads only entries `/seal` appended** (`inv_sealScan`). -/
theorem scan_only_seal {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hs : scanned cfg s i) : s.log[i].route = .sealReq := by
  have := hs.2
  rw [readAt_eq h hi] at this
  revert this; cases s.log[i].route <;> simp [routeClass]

/-- **Records are never counted by the seal scan and never raise its alarm** (`inv_sealScan`). -/
theorem scan_skips_records {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hi : i < s.log.length) (hr : s.log[i].route = .addRecord) : ¬ scanned cfg s i := by
  intro hs
  have := scan_only_seal h hi hs
  rw [hr] at this; cases this

/-- **With `SUBMIT_TOKEN` unset, `/add-entry` appends nothing** (`inv_submitUnset`). -/
theorem submit_unset {cfg : Config} {s : State} {i : Nat} (h : Reachable cfg s)
    (hu : cfg.submitSet = false) (hi : i < s.log.length) : s.log[i].route ≠ .addEntry := by
  intro hr
  rcases admitted_or_genesis h hi with ⟨_, hg⟩ | ⟨_, ha⟩
  · rw [hg] at hr; cases hr
  · rw [ha.submit hr] at hu; cases hu

/-- **The append paths' invariant** (`records.qnt`'s `inv`): every reachable state satisfies the
seven conjuncts, as `records.qnt` states them. -/
theorem records_inv {cfg : Config} {s : State} (h : Reachable cfg s) : inv cfg s := by
  refine ⟨⟨fun hp => genesis_leaf0 h hp, fun i hi hr => start_only_leaf0 h hi hr⟩,
    fun i hi => ⟨sealRecord_by_seal h hi, sealNudge_by_nudge h hi, seal_operator_only h hi⟩,
    fun i hi => ⟨record_fields h hi, addRecord_appends_records h hi⟩,
    ⟨fun i hi ⟨hr, ha⟩ => leaked_own_writer h hi hr ha,
      fun i hi ⟨hrec, hl⟩ => unleaked_honest h hi hrec hl⟩,
    fun i hi => ⟨reader_record_iff h hi, reader_logLevel_iff h hi, reader_no_anomaly h hi⟩,
    fun i hi => ⟨scan_only_seal h hi, scan_skips_records h hi⟩,
    fun hu i hi => submit_unset h hu hi⟩

end ProvenanceLedger.Records

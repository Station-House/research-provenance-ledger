import ProvenanceLedger

/-!
# Axiom check

`lake env lean AxiomCheck.lean` (after `lake build`) prints the axioms of the log's, the Merkle
bridge's, O23's (`ProvenanceLedger.Time`), the append paths' (O28, `ProvenanceLedger.Records`)
and the record encoding's (O29, `ProvenanceLedger.RecordFormat`) main theorems, then checks every
theorem of the `ProvenanceLedger` modules: each may depend on `propext` and `Quot.sound` only. It
fails on any other axiom (`Classical.choice`, `sorryAx`, `Lean.ofReduceBool`, …).
-/

open ProvenanceLedger.Log

#print axioms log_inv
#print axioms accepted_chain
#print axioms log_rollback
#print axioms log_split
#print axioms log_mirror
#print axioms honest_consistent
#print axioms log_equiv
#print axioms equiv_bound
#print axioms equiv_bound_of_lt
#print axioms equiv_bound_ok
#print axioms log_stall
#print axioms noFalseAlarm
#print axioms relyMirrored
#print axioms relyMirrored_now
#print axioms rely_split

open ProvenanceLedger.Merkle in
#print axioms consistency_sound
open ProvenanceLedger.Merkle in
#print axioms consistency_complete
open ProvenanceLedger.Merkle in
#print axioms rfcProof_complete
open ProvenanceLedger.Merkle in
#print axioms inclusion_sound
open ProvenanceLedger.Merkle in
#print axioms inclusion_complete
open ProvenanceLedger.Merkle in
#print axioms accepts_iff_prefixOf_cp
open ProvenanceLedger.Merkle in
#print axioms accepts_iff_consistent
open ProvenanceLedger.Merkle in
#print axioms consistency_iff
open ProvenanceLedger.Merkle in
#print axioms inclusion_iff
open ProvenanceLedger.Merkle in
#print axioms accepts_iff_prefixOf
open ProvenanceLedger.Merkle in
#print axioms accepts_iff_prefixOf_of_collisionFree
open ProvenanceLedger.Merkle in
#print axioms mth_inj
open ProvenanceLedger.Merkle in
#print axioms extends_refl
open ProvenanceLedger.Merkle in
#print axioms extends_trans
open ProvenanceLedger.Merkle in
#print axioms extends_prefix_chain
open ProvenanceLedger.Merkle in
#print axioms includes_unique
open ProvenanceLedger.Merkle in
#print axioms includes_of_extends
open ProvenanceLedger.Merkle in
#print axioms extends_includes_unique
open ProvenanceLedger.Merkle in
#print axioms extends_headOf_iff_prefixOf

open ProvenanceLedger.Time in
#print axioms O23_ckpt
open ProvenanceLedger.Time in
#print axioms O23_late
open ProvenanceLedger.Time in
#print axioms ckpt_tight
open ProvenanceLedger.Time in
#print axioms tCkpt_eq_lowerMedian

open ProvenanceLedger.Records in
#print axioms records_inv
open ProvenanceLedger.Records in
#print axioms readAt_eq
open ProvenanceLedger.Records in
#print axioms record_by_addRecord
open ProvenanceLedger.Records in
#print axioms leaked_own_writer
open ProvenanceLedger.Records in
#print axioms scan_only_seal
open ProvenanceLedger.Records in
#print axioms submit_unset
open ProvenanceLedger.Records in
#print axioms record_fields

open ProvenanceLedger.RecordFormat in
#print axioms parse_canonical
open ProvenanceLedger.RecordFormat in
#print axioms parse_encode
open ProvenanceLedger.RecordFormat in
#print axioms encode_injective
open ProvenanceLedger.RecordFormat in
#print axioms startsWith_disjoint
open ProvenanceLedger.RecordFormat in
#print axioms encode_prefixes
open ProvenanceLedger.RecordFormat in
#print axioms classify_record_iff
open ProvenanceLedger.RecordFormat in
#print axioms classify_abstract
open ProvenanceLedger.RecordFormat in
#print axioms recordRoute_sound
open ProvenanceLedger.RecordFormat in
#print axioms isRecordPrefix_headOf
open ProvenanceLedger.RecordFormat in
#print axioms entryRoute_iff
open ProvenanceLedger.RecordFormat in
#print axioms example_parse

open Lean Elab Command in
/-- Checks every theorem declared in a `ProvenanceLedger` module against the allowed axioms. -/
elab "#check_axioms" : command => do
  let env ← getEnv
  let allowed : List Name := [``propext, ``Quot.sound]
  let mut count : Nat := 0
  let mut bad : Array String := #[]
  for (mod, idx) in env.header.moduleNames.toList.zipIdx do
    unless (`ProvenanceLedger).isPrefixOf mod do continue
    for c in env.header.moduleData[idx]!.constNames do
      let some (.thmInfo _) := env.find? c | continue
      if c.isInternal then continue
      count := count + 1
      let axs ← liftCoreM (collectAxioms c)
      for a in axs do
        unless allowed.contains a do bad := bad.push s!"{c}: {a}"
  if count == 0 then throwError "no theorems found"
  unless bad.isEmpty do
    throwError "axioms outside propext and Quot.sound:\n{String.intercalate "\n" bad.toList}"
  logInfo m!"{count} theorems checked: propext and Quot.sound only"

#check_axioms

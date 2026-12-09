import Lean

/-!
# `weaken% X h`: a theorem's statement without one hypothesis

`weaken% X h` elaborates to the statement of theorem `X` with hypothesis `h` removed: `h` is the
binder's name, or its 1-based position for an anonymous binder. So

- `theorem X.drop_h : ¬ weaken% X h` states that `h` is needed, and
- `theorem X.redundant_h : weaken% X h` states that it is not,

without the weakened statement being copied out by hand (so it can't drift from `X`'s). Hover
over `weaken% X h` to read the statement. Core `Lean` only.
-/

namespace ProvenanceLedger.Witness

open Lean Elab Term Meta

/-- `X`'s statement with hypothesis `h` (a binder name or a 1-based position) removed. -/
syntax (name := weakenStx) "weaken% " ident (ident <|> num) : term

@[term_elab weakenStx] def elabWeaken : TermElab := fun stx _ => do
  let c ← realizeGlobalConstNoOverloadWithInfo stx[1]
  let ty ← inferType (← mkConstWithFreshMVarLevels c)
  forallTelescope ty fun xs body => do
    let lbl := stx[2]
    let idx? ← match lbl.isNatLit? with
      | some k => pure (if 0 < k && k ≤ xs.size then some (k - 1) else none)
      | none => do
        let mut r := none
        for j in [0:xs.size] do
          if (← xs[j]!.fvarId!.getUserName) == lbl.getId then
            r := some j
            break
        pure r
    let some i := idx? | throwErrorAt lbl "{c} has no binder {lbl}"
    let h := xs[i]!
    unless ← isProp (← inferType h) do throwErrorAt lbl "binder {lbl} of {c} is not a hypothesis"
    let rest := xs.toList.drop (i + 1)
    for y in rest do
      if (← inferType y).containsFVar h.fvarId! then
        throwErrorAt lbl "a later binder of {c} depends on {lbl}"
    if body.containsFVar h.fvarId! then throwErrorAt lbl "the conclusion of {c} depends on {lbl}"
    mkForallFVars (xs.toList.take i ++ rest).toArray body

end ProvenanceLedger.Witness

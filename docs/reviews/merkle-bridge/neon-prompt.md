# Review: PR #3, the Merkle bridge (O27)

`lean/ProvenanceLedger/Merkle.lean` ports two verifiers from Cloudflare Azul's `tlog_core` (copied in `review/azul-tlog_core/src/lib.rs`, for reference only) and proves things about them:
- `verify_consistency_proof`, through `verify_subtree_consistency_proof`;
- `verify_inclusion_proof`, through `evaluate_subtree_inclusion_proof`.

`Witness/Merkle.lean` holds the witnesses and an exhaustive `#guard` check. Read SPEC.md §20 O27 (on branch `origin/spec/v0.3.2`: `git show origin/spec/v0.3.2:SPEC.md`).

## Check
1. **Port fidelity.** Compare the Lean verifiers line by line with the Rust: the loop structure, every bit test and shift, the special cases (m = 0, m = n, n = 0, index ≥ size, empty proof, extra proof elements). Is every difference listed in the module doc, and harmless? Anything the port accepts that Rust rejects, or the reverse, is a blocker.
2. **Statements.** Do `consistency_sound`, `consistency_complete`, `consistency_iff`, `inclusion_sound`, `inclusion_complete`, `inclusion_iff`, `rfcProof_complete`, `accepts_iff_prefixOf`, `accepts_iff_prefixOf_cp`, `accepts_iff_consistent` and `accepts_iff_prefixOf_of_collisionFree` state what O27 asks? Do the bridge theorems connect to `Log.lean`'s `Cp`, `Wf` and `prefixOf` exactly?
3. **The finding** that domain separation isn't needed once sizes are bound to histories. Is it right? What does it imply for O27's and A-hash's wording? Is there a real attack surface it misses, for example a sequencer signing a checkpoint whose size doesn't match any history?
4. **Witnesses and the `#guard` cross-check.** Do they establish what the PR claims? Are any vacuous?
5. **Public quality:** the module docs, `lean/README.md`, and naming.

You may run `cd lean && lake build`.

## Output
Write `review/REVIEW.md` (blockers, majors, minors, each with its file and line and a fix; a verdict). Commit only that file.

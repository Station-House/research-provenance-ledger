# Review: the transparency-log model and its Lean proofs (PR #2)

This branch adds `spec/quint/log.qnt` (the log model) and `lean/` (package `ProvenanceLedger`: unbounded proofs of the model's invariants, plus witnesses). Read `SPEC.md` §6 (A-log, A-mirror, A-witness) and §7 (log substrate) for what the model is for, and `crates/rpl-tlog/src/client.rs` for the implementation that follows it.

## Check
1. **Model fidelity to the spec.** Does `log.qnt` capture §7.1–7.4: rollback detection by the client's cache, split views detected through the mirror (including the chain check), k-of-n witnesses with `2k > n`, compromised and withholding witnesses, and a relying party that acts only on mirrored checkpoints? What does the model assume rather than check? Is each assumption stated (in comments or the README) and matched to an SPEC assumption?
2. **The Lean statements.** For each theorem in `lean/ProvenanceLedger/Log.lean` (`log_inv`, `log_rollback`, `log_split`, `log_mirror`, `log_equiv`, `equiv_bound`, `equiv_bound_ok`, `equiv_bound_of_lt`, `log_stall`, `noFalseAlarm`, `relyMirrored`, `honest_consistent`, `accepted_chain`):
   - is the statement the property the docstring claims?
   - is any hypothesis stronger than needed, or vacuous?
   - is `Reachable` the right closure of the actions?
   - Is `WitnessOk` exactly SPEC §7.4's constraint (`f < min(2k − n, k/2)`, plus liveness `n − k ≥ g`)? Check the truncated-subtraction readings.
3. **Witnesses.** Does `lean/ProvenanceLedger/Witness/Log.lean` show every hypothesis satisfiable and necessary? Does `spec/quint/README.md` record every vacuity witness as reached?
4. **Gaps worth a follow-up obligation.** For example: the model's root is an ideal hash (the history itself), so real Merkle proofs need a separate bridge; receipts and the maximum merge delay are not modelled; the mirror is assumed to show every reader the same contents. List each gap with a one-line proposed obligation.
5. **Public quality.** Are the comments and docstrings clear to an outside reader? Do any refer to things not defined in this repository?
6. **CI.** Will `.github/workflows/lean.yml` and `quint.yml` work on `ubuntu-latest`?

You may run `cd lean && lake build`, and `quint test --main=<module> spec/quint/log.qnt` (Quint 0.35, which uses the Rust backend by default; never pass `--backend=typescript`).

## Output
Write `review/REVIEW.md`:
- blockers (B1…), major (M1…), minor and nits, each with its file and line and a suggested fix;
- the list of proposed follow-up obligations;
- a short verdict.

Commit only that file. Do not edit anything else.

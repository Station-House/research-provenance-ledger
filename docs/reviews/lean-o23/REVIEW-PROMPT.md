# Review: the Lean proof of O23 (branch `lean/o23-median`)

You are Neon, a cross-model reviewer. Review commit `23f308f` adversarially. The files are:
- `lean/ProvenanceLedger/Time.lean`
- `lean/ProvenanceLedger/Witness/Time.lean`
- the changes to `lean/ProvenanceLedger.lean`, `lean/AxiomCheck.lean` and `lean/README.md`.

Context:
- **What O23 says.** Read `SPEC.md`: the O23 row in §20, §7.2's `T_ckpt` and `T_late` bullets, the A-witness, A-tsa and A-clock rows in §6, and D54 in §22.
- **The Rust being modelled.** `crates/rpl-tlog/src/time.rs` (`lower_median`, `checkpoint_time`, `latest_time`).

The kernel has already checked the proofs (`lake build` passes, and `AxiomCheck.lean` reports propext and Quot.sound only). Your job is **statement fidelity**, not whether the proofs check. Specifically:
1. **Does `tCkpt` compute exactly what `lower_median` computes?** Check the index `(m−1)/2`, ties, the empty case, and that sorting pairs by time gives the same time value as sorting the times.
2. **Do `O23_ckpt` and `O23_late` state what O23 and §7.2 claim?**
   - Is modelling "honest" per attestation, rather than per attester, sound given that the seal counts each attester at most once?
   - Is "between the minimum and maximum honest times" faithfully expressed by the two existentials?
   - Is `f` an upper bound on faulty attestations in the seal, as A-tsa and A-witness intend?
3. **Hypotheses.**
   - Are any vacuous or missing?
   - Do the `drop_` witnesses really show that each hypothesis is needed?
   - Do the `sat` witnesses exercise a faulty attester?
4. **Gaps between this model and the spec.** Clock skew, whole-second truncation, and the `≥ k` distinctness. Should the proof cover any of these, or is leaving them to the surrounding argument right? Say which sentence of the spec carries each.
5. **Anything misleading** in the docs or the README row.

Write `review/REVIEW.md` with:
- a verdict (Approve, or Request changes);
- findings ranked as blocker, major, minor or nit, each with file:line and a concrete fix.

Don't edit any other file. Don't push. Run Lean only through `lake` in `lean/`, if needed.

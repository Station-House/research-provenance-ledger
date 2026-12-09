# Review: SPEC v0.3.2 patch

`review/spec-v0.3.2.diff` is the patch from v0.3.1 (frozen) to v0.3.2. Read it alongside the full `SPEC.md`. Context:
- the log model and its proofs are in PR #2, branch `models/log-lift`: `spec/quint/log.qnt` and `lean/`;
- the verifier is `crates/rpl-tlog` (on `main`).

The CTO's rulings are being written in:
- **D46:** A-log becomes a theorem.
- **D47:** O3's lower bound reads the *latest* attestation time, `T_late`, plus 1 s and the skew. The upper bound and the other deadlines keep the median `T_ckpt`.
- **D48:** before partner witnesses, time comes from public RFC 3161 timestamp authorities. The condition is that deployment never waits on partner agreements.
- **D49:** the orchestrator's reading: an operator-hosted mirror before independent mirrors, stated as a residual.

## Check
1. Is each ruling written in correctly and consistently everywhere it applies? Look at §6, §7.1–7.6, §20 (O3, O23, O26, O27), §21, §22 and Appendices A and E. Did any text that depends on `T_ckpt`, A-witness or A-mirror miss an update (for example G1/G6 in §5, A-witness's "Used by" list, O9b, O15, O21, §16's uses of witnessed checkpoints)?
2. **Soundness of the time rules.**
   - Is `T_late + 1 s + P_clock_skew < round_time(r)` the right lower bound under whole-second timestamps, with fewer than `P_k_wit` colluders (and in the timestamp-authority phase, fewer than `P_k_tsa` faulty authorities)?
   - Is keeping the median for the upper bound right?
   - Does anything break in the timestamp-authority phase, for example custody (§16.4 requires `P_k_wit` cosignatures from pinned witness keys) or the relying party's gate?
   - Say what the TSA phase can't provide.
3. Does O26 state exactly what the Lean proofs in PR #2 prove (compare with `lean/ProvenanceLedger/Log.lean` on that branch)? Is O27 well-posed?
4. Are there gaps a v0.3.2 reader would trip over? Keep to issues this patch introduces or exposes.

## Output
Write `review/REVIEW.md`:
- blockers, majors, minors, each with its section and a suggested wording;
- a verdict.

Commit only that file.

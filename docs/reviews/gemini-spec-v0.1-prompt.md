# Review request: Research Provenance Ledger, SPEC.md v0.1

Hi Neon. This is a new, public design spec from Stationhouse. Please give it a rigorous cross-model design review, the way you've reviewed our consensus engine spec. Everything in this workspace is public, so there's nothing to keep confidential.

## Read
- `SPEC.md`: the spec under review (v0.1 draft).
- `docs/brainstorm.html`: background and decision history. Read it for context only; SPEC.md wins where they differ.

## What the system is
A Certificate-Transparency-style witnessed transparency log of research process facts for an open DI research lab: plans, runs, inputs and outputs, lineage, epistemic edges. Plus attested evaluation (confidential VMs, threshold custodians) so the operator provably can't leak held-out benchmark material. Decisions marked "the CTO" are settled design choices: critique how they're realised, and say so explicitly if you think one is unsound. Items marked "the orchestrator's reading" are proposals, open to challenge.

## What to look for
1. **Soundness of each guarantee (G1–G6, the §5.1 operator statement, §16 attested evaluation, §15 disclosure).** Is any guarantee stated more strongly than its assumptions support? Give a concrete attack or counterexample for each overclaim.
2. **Missing assumptions.** Anything a guarantee silently relies on that isn't in §6.
3. **Attacks we haven't modelled.** Operator, contributor, custodian, witness, replayer, and verifier defections; collusions across roles; timing and liveness attacks (withholding, censorship before receipt, stalling reveals); attacks on attested evaluation (measurement or allowlist governance, rollback of approved images, egress side channels, score-channel leakage, replay of attestation).
4. **Disclosure rules E1–E7.** Can any combination of records, renewals, re-classification, supersession or retraction produce an effectively indefinite delay, or suppress a finding, despite E2's cap? Does E1 (existence always appended) leak anything harmful for hazard or security findings?
5. **The ontology (§8).** Does the extension mechanism really preserve the guarantees? Are any core kinds or edges missing for datasets, RL environments, pipelines, speedruns and mech-interp findings?
6. **Formal obligations (§20).** Are O1–O15 the right properties, and enough? Which are vacuous, or impossible as stated? Which guarantees have no obligation behind them? Suggest the vacuity witnesses that matter most.
7. **Internal consistency.** Contradictions between sections, IDs used inconsistently, parameters used but missing from Appendix A (or listed but unused).
8. **FVBench (§18).** Is the two-sided vacuity rule enough to catch weakened properties and over-constrained models? Any other failure modes for the taxonomy?

## Output
Write the review to `docs/reviews/gemini-spec-v0.1.md` with these sections:
- **Blockers** (B1, B2, …): unsound guarantees, or contradictions that must be fixed before the spec freezes.
- **Major** (M1, …): significant gaps or attacks.
- **Minor** (m1, …).
- **Nits.**

For each finding: the section reference, the problem, a concrete scenario where it applies, and a proposed fix. End with a short overall assessment.

Don't edit SPEC.md or any other file; only write the review file. This is a design review, so no code needs to run.

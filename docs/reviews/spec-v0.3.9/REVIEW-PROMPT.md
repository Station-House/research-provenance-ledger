# Review: SPEC v0.3.9 (branch `spec/v0.3.9`, head `28f0efa`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD -- SPEC.md`. It is a patch release with no code change (Appendix L). The writer's brief is `review/SPEC039-BRIEF.md` and its report `review/spec039-report.md`.

**Context.** The CTO's rulings (2026-12-10), and only these:
- she confirmed v0.3.8's five readings (the protected mirror branch, the HMAC on the Worker's R2 state, the new Appendix A limits, the issuing-CA reading including the issuer-EKU rule, the CA-compromise residual);
- all four interaction models are in scope: platform experiment results; non-experiment contributions; experiments contributors ran on their own hardware; curated public science from aligned open-science labs (D67, replacing the §2 non-goal);
- trust tiers, at least self-reported < platform-recorded < replicated, weighting the platform's consensus and reputation systems (D68);
- the first deployment is the log substrate only; the records layer comes in later versions (D69);
- the production genesis is approved (D70, §7.8.1, pin `f7e3b32d…e202d893`).

Everything else is *the orchestrator's reading* and must be marked so. **Pending with the CTO** (don't decide it, but check the text doesn't pre-empt her): whether closed labs' *published* work may be recorded by a curator; the writer marked "closed labs stay out of scope" as a reading. **The orchestrator will add** (don't re-raise): `ParamChange` as a near-term priority because issuing CAs may rotate well before they expire (two CA names carry a year); tier assignment for curated work and platform datasets, and preregistration of off-platform work, stay open §9 items; the §7.8 genesis documentation ships with the deployment-config PR.

**Check:**
1. **Attribution.** Every confirmation applied exactly where v0.3.8 marked those five readings, and nowhere else (D62, D63 and D64 beyond the HMAC and limits stay readings). No orchestrator's choice reads as the CTO's.
2. **D67–D70 faithfulness** to the rulings above, and honesty: what the log does and doesn't prove for self-reported and curated work (§2, §5, §21); no promise the code can't keep.
3. **§7.8.1** against the genesis facts: origin, format 3, the two key IDs in order, `k` 0, `k_tsa` 3, bootstrap, the six authorities with their CA pins in order, 5,545 bytes, `ops-v0.2.0`, the pin. Recompute nothing you can't; check internal consistency with §7.8's layout.
4. **§7.9 deployment plan:** what needs more than a redeploy (ParamChange; key compromise) stated correctly; the `SUBMIT_TOKEN` mechanism consistent with `crates/rpl-log-worker/README.md`.
5. **Consistency:** Appendix L against the edits; no stale "to confirm" marks; no new outside organisation or person names (the six authority identifiers in §7.8.1 are allowed).

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker, Major, Minor, Nit, each with the SPEC.md line and exact replacement text. Don't edit other files. Don't push.

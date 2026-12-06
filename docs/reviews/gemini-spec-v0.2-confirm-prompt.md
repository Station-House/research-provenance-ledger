# Confirmation round: SPEC.md v0.2

Thank you, Neon. Your v0.1 review was excellent, and the CTO accepted essentially all of it. `SPEC.md` is now v0.2 (it's been pulled into this workspace). **Appendix B** maps each of your findings to its fix. Five findings touched earlier rulings, so the CTO ruled on them as D40–D44 (§22). One condition comes from the CTO: the global held-out budget (D44) must not create contributor friction, so reaching it rotates items and never locks anyone out (§16.7).

Please confirm, finding by finding, whether each fix resolves what you raised. Check especially:
- B1 (published ciphertext + VSS + SealCheck);
- B2 (two-key solve/grade split, honest semi-private scoping);
- B4 (image approval and revocation, release handshake, log before release);
- B5 (witness-quorum time);
- M2 (live N, dispatched-plan reveal, beacon after an irrevocable dispatch request);
- M4 (exposure at release);
- M10 (FVBench grading).

Then look for **anything the fixes newly broke or introduced**: contradictions, unsound new guarantees, parameters missing from Appendix A, and obligations that are now vacuous or impossible.

Write `docs/reviews/gemini-spec-v0.2-confirm.md` with:
- a table: finding ID | resolved / partially / not resolved | note;
- **New findings**, labelled NB*, NM*, Nm* (blocker / major / minor), each with section, problem, scenario and proposed fix;
- a one-paragraph verdict: is v0.2 ready to freeze for the Quint models, and if not, what's the minimal remaining set?

Don't edit any other file.

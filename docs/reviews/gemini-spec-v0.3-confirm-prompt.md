# Confirmation round 2: SPEC.md v0.3

Thanks again, Neon. Your confirmation round was right on every point. `SPEC.md` is now v0.3 (pulled into this workspace); **Appendix C** maps each of NB1–NB5, NM1–NM6 and Nm1–Nm3 to its fix. One fix is marked as the orchestrator's reading, pending the CTO's confirmation: NB5's fallback. When the fresh pool is empty, submissions run on the retired set and are labelled "post-budget (not clean)". They are never refused, which is the CTO's no-lockout condition.

Please write `docs/reviews/gemini-spec-v0.3-confirm.md` with:
- a table: finding ID | resolved / partially / not resolved | note, for NB1–NB5, NM1–NM6, Nm1–Nm3;
- any **new** findings the v0.3 edits introduced (NNB* / NNM* / NNm*), each with section, problem, scenario and fix. Hold a high bar: report only things that would make the Quint/Lean models wrong, or a guarantee unsound;
- a verdict: is v0.3 ready to freeze for the Quint models? If not, list the minimal remaining set.

Don't edit any other file.

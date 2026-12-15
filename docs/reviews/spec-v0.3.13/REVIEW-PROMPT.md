# Review: SPEC v0.3.13 (branch `spec/v0.3.13`, head `3fa4cd8`)

You are Neon, a cross-model reviewer. Review `git diff HEAD~1 -- SPEC.md` (base = main, which is tag `spec-v0.3.12`; head = `spec/v0.3.13`). It is a patch release with no code change (Appendix P). `review/SPEC-v0.3.11.md` is the spec at tag `spec-v0.3.11`, so you can see exactly which reading marks v0.3.12 added (diff it against the base commit's SPEC.md).

**The CTO's confirmation (2026-12-14), and only this:** the CTO confirmed every reading v0.3.12 added for D74 (§9.1, the first record kind, assessment commitments):
- the record envelope and the entry's format (MAX_RECORD_LEN);
- the kind as interaction model 2 and its tier `platform-recorded`;
- the writer `platform` and the context;
- the route's configuration and checks (allowlists, token-value rules, refusal codes, `rpl-record/` refused elsewhere, 404 under an external genesis);
- the receipt checks at issuance and what the platform stores;
- the reveal hold and `P_reveal_margin`;
- `rpl-verify`'s verdict rules;
- the alerting change (`IGNORED_KINDS`);
- D67's existing reading as applied to this kind;
- `ASSESSMENTS_PER_INCIDENT` = 3.

The CTO also agreed the platform decisions in `docs/RECORDS.md` §4–§5: hold the reveal, serve `revealedAt`, reserve the slug `rpl-smoke-test`.

Nothing else is confirmed:
- D69's `SUBMIT_TOKEN` mechanism;
- D67's general reading and its legal review;
- every reading older than v0.3.12.

All of these stay *the orchestrator's reading*.

**Check:**
1. Every reading mark v0.3.12 added for D74 is removed or marked confirmed, and no other reading mark changed.
2. Confirmed items don't keep a stale italic `*the orchestrator's reading*` marker or an "awaiting confirmation" sentence (v0.3.11's review found exactly this: see the conventions near the top of SPEC.md).
3. These agree, and no other content changed: the header (v0.3.13 and v0.3.12 paragraphs, the Frozen line), §7.9, §9, §9.1, §21, D74, Appendix A, Appendix O and Appendix P.
4. The Frozen line names `docs/reviews/spec-v0.3.13/`, which this review creates.
5. No private names, paths or identifiers. The contract's forbidden phrase must not appear (the session prompt names it).

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes), with findings ranked Blocker, Major, Minor and Nit. Give each finding its SPEC.md line and exact replacement text. Don't edit other files. Don't push.

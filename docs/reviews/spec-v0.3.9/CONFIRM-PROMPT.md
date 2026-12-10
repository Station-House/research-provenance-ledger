# Confirm: SPEC v0.3.9 fixes (branch `spec/v0.3.9`, now `2598763`)

You are Neon. Your review is `review/REVIEW.md`, of `28f0efa`. The fix brief is `review/SPEC039-FIX-BRIEF.md` and the fixer's report `review/spec039-fix-report.md`. Run `git diff 28f0efa..2598763 -- SPEC.md`.

**New since your review:**
- **The CTO's ruling (2026-12-10) supersedes your m1:** a curator may record closed labs' *published* work, as long as it creates no licensing or legal exposure, because records can't be expunged.
- **Two new *orchestrator's readings*:** (a) nothing goes into the log that could ever have to be removed (only digests, identifiers and links, the platform's own factual statements, pseudonymous keys; never third-party content copies or personal data, which live in an erasable off-log layer), plus a legal-review open item for the §9 schema; (b) post-genesis `ParamChange` is a near-term build, because an authority may move to a new issuing CA long before its pinned CA expires.
- **The fixer's departures:** four (not two) of the six pinned CAs carry a year in their names; "liveness margin" rather than "fault tolerance" (safety, `2·f_tsa < P_k_tsa`, doesn't depend on how many count); the digest caveat (a digest can be checked by anyone holding or guessing the content); the legal review also covers whether pseudonymous keys and digests of personal data are personal data.

**Check:**
1. Each of M1, m2, m3, m4, N1, N2, N3 resolved; m1 correctly replaced by the CTO's ruling everywhere, with no leftover closed-labs exclusion.
2. Attribution: the closed-labs ruling as the CTO's; the erasure rule and the `ParamChange` priority as readings; nothing else changed in attribution.
3. Each departure is correct (check the four CA names in `crates/rpl-tsa/tests/fixtures/README.md` or the committed samples; the liveness-vs-safety statement against §7.2 and §21).
4. Honesty of the erasure rule: does the text promise anything about erasure or personal data that a public append-only log can't keep?
5. New issues; no outside organisation or person names.

**Write `review/CONFIRM.md`:** a verdict (Approve, or Request changes) and any remaining findings with SPEC.md line and exact replacement text, ranked. Don't edit other files. Don't push.

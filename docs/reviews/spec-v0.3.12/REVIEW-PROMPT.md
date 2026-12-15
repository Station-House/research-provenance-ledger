# Review: SPEC v0.3.12, the first record kind (assessment commitments)

You are Neon, a cross-model reviewer. Review `git diff base...HEAD -- SPEC.md` (the rest of the
diff is the code the spec describes, already reviewed separately: read it to check the spec
against it). Read `docs/RECORDS.md` (the platform contract), `crates/rpl-tlog/src/record.rs`'s
module docs, `crates/rpl-log-worker/README.md`'s records sections, `crates/rpl-verify/README.md`,
`spec/quint/README.md`'s records section and `lean/README.md`.

Conventions: decisions are attributed exactly (the CTO's rulings in roman with their date;
everything not ruled by the CTO is *the orchestrator's reading*, in italics); every new number is
a named Appendix A parameter or deployment setting; each version's changes are listed in an
appendix; §20 obligations have §20.1 vacuity witnesses; residuals go in §21.

The CTO ruled on 2026-12-14: the writer mechanism (a per-writer token on a validated route with a
Cloudflare service binding, the platform's Worker being in the log's account; a platform-signed
submission deferred), the incident slug in clear with no task or assessment identifier, and that
this kind ships before the §9 legal review. Everything else is the orchestrator's reading.

Check: (1) accuracy against the code and docs (routes, codes, classification, verifier verdicts
and exit behaviour, versions, the alerting change); (2) attribution (nothing the CTO didn't rule
presented as hers; confirmed vs. reading marks consistent across the header, §9.1, §22 D74 and
Appendix O); (3) consistency with the rest of the spec (§7.1–§7.3, §7.9, §9's rule that nothing
goes into the log that could ever have to be removed, §10/D14, D67, D68, D69, §17, §21 Q12);
(4) O28 and O29 statements match what `records.qnt`/`Records.lean`/`RecordFormat.lean` prove, and
their §20.1 witnesses are real; (5) residuals complete and honest; (6) clarity. Public repo: no
private details; the phrase the contract forbids must not appear (the spec never names the
platform's client or its catalog).

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker,
Major, Minor, Nit, each with section/line and a concrete fix. Don't edit other files. Commit only
that file. Don't push.

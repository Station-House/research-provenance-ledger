# Confirmation round: SPEC v0.3.12

Your review is `review/REVIEW.md` (Request changes: M1–M5, m1–m5, N1–N3). The fixer's report is
`review/FIX-REPORT.md`; the commit "fix round 1" holds the fixed `SPEC.md` (and the code as merged
for review, including one later code change: `rpl-log-worker`'s `WriterConfig` field for the
secret's name is now `binding`, its JSON key still `secret`, to avoid a CodeQL false positive).
Note the fixer kept `POST /add-record` inside the CTO's ruling (M2.3): the CTO chose "a scoped
token on a new validated route `POST /add-record`, called through a service binding" in those
words on 2026-12-14, so the route itself is her ruling.

For each finding, say whether it is fixed, and review the fixes as an adversary would: accuracy
against the code, attribution (rulings vs. readings, consistent across the header, §9.1, D74 and
Appendix O), consistency with the rest of the spec, Appendix A conventions, and hygiene. Write
`review/CONFIRM.md`: a verdict (Approve, or Request changes) and any remaining or new findings
ranked as before. Commit only that file. Don't push.

# Confirmation round: the records PR (Rust and docs)

Your review is `review/REVIEW.md` (Request changes: Major 1–2, Minor 3–6, Nit 7–9). The builders
fixed it, together with an independent Claude review's findings (its Minor m1–m7: unreadable
unknown-version/kind records make `rpl-verify` exit at best 4; a reveal or submission time in the
future fails; the README qualifies the `revealing` verdict; the reveal hold also waits for the
mirror's head and keeps holding during a stall; an unset writer token doesn't page per request;
negative classification vectors; a pre-reveal timing residual; plus nits, including dropping the
production `403` probe in DEPLOY.md R4). The new commit "fix round 1" holds the fixed tree; the
builder's report is `review/FIX-REPORT-code.md`.

Dependencies are vendored as before (`cargo --config review/vendor-config.toml <cmd> --offline`);
don't run e2e scripts or anything that opens ports.

For each of your findings, say whether it is fixed (and how you checked), and review the fixes
themselves and the Claude-review fixes as an adversary would: any regression, any new path for an
unvalidated or log-level-looking entry, any way the verifier now passes what it shouldn't, any
unsafe runbook step, anything the docs now claim that the code doesn't do. Write
`review/CONFIRM.md`: a verdict (Approve, or Request changes) and any remaining or new findings
ranked as before. Commit only that file. Don't push.

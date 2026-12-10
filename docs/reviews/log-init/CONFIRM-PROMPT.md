# Confirm: `POST /init` fixes (branch `rust/log-init`, now `5e5a2e5`)

You are Neon. Your review is `review/REVIEW.md`, of `51c769e` (Approve, with m1, n1, n2). The fixer's report is `review/loginit-fix-report.md`. Run `git diff 51c769e..5e5a2e5`.

**Check:**
1. m1: after a successful initialize, a missing checkpoint is `500` (not `/seal`'s `409`); `/seal` unchanged; the new unit test fails without the remap.
2. n1: the publisher's `scripts/e2e.sh` requires `SUBMIT_TOKEN` only outside `publisher_worker_first_start`, and the sequencer's script no longer passes it to that run (while its own `first_start_with_init` still checks the token is refused).
3. n2: the README runbook's `curl -sS -i -X POST -K -` with the header from `printf`: status shown, token off argv. Is it correct and safe (no token in shell history beyond the variable, no trailing-newline issue in the header)?
4. The CHANGELOG entry; no other behaviour change; new issues.

You may run `cargo test -p rpl-log-worker --all-features` here. Don't run the e2e or anything that opens ports.

**Write `review/CONFIRM.md`:** a verdict (Approve, or Request changes) and any remaining findings with file:line and concrete fixes, ranked. Don't edit other files. Don't push.

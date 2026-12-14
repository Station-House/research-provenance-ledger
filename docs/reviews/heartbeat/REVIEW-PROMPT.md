# Review: the outside heartbeat for the seal publisher Worker (`rpl-publisher-worker` 0.2.0)

You are Neon, a cross-model reviewer. Review `git diff base...HEAD` (one commit). Read the crate
README's new section "The outside heartbeat", the CHANGELOG 0.2.0 entry and `docs/DEPLOY.md` P10
first.

**Background.** The publisher is a Cloudflare cron Worker (every 10 min) that seals the log and
mirrors seals to GitHub. Its alerts travel through Cloudflare (a Tail Worker posting to Slack);
the only outside check was a scheduled GitHub Actions workflow, whose schedule proved unreliable.
The goal: the publisher pings its own Healthchecks.io check on each successful run; the ping URL
is a secret and must never be in the repository or a log line.

Dependencies are vendored: use `cargo --config review/vendor-config.toml <cmd> --offline`. You may
run `cargo --config review/vendor-config.toml test -p rpl-publisher-worker --offline` and clippy.
Don't run the e2e scripts or anything that opens ports; the builder ran them (full
`crates/rpl-log-worker/scripts/e2e.sh`, including the publisher e2e's new ping assertions: pass).

Review it as an adversary would. Check:

1. **Semantics.** Is "ping only on `Verdict::Done`" the right signal? Can a run that didn't seal
   what it should (e.g. an audit failure without evidence, a verified commit not saved, a run
   whose `failed()` path is taken late) still ping, or a healthy run fail to? Should
   safety stops also ping the check's `/fail` endpoint for an immediate page?
2. **Secret handling.** Can the URL leak: log lines, error texts (`HttpError`, the Workers
   runtime's fetch errors via `FetchHttp`), panics, the e2e's output, the runbook's commands
   (shell history, process lists)? Is `trim` of the secret right?
3. **Failure isolation.** Can the ping delay or break the run (timeouts: `FetchHttp`'s backstop;
   the cron's wall-clock limit), change the failure counter or the latch?
4. **URL validation.** `check_url`'s rules applied to Healthchecks ping URLs
   (`https://hc-ping.com/<uuid>` and `https://hc-ping.com/<ping-key>/<slug>`); is the refactor of
   `check_api_base` behaviour-preserving for the mirror's API base?
5. **Tests.** Do the unit tests and the e2e assertions (one ping per completed run, none for the
   stopped and latched runs) prove the properties? Race: the e2e waits for the `heartbeat:
   pinged` log line; is counting sound?
6. **Runbook (P10).** The check parameters (period 600 s, grace 2400 s, `POST` only, all
   integrations, `unique`), the order secret-then-deploy, the Healthchecks v3 API usage (field
   names, `ping_url` in the response), the read-only verification.
7. **Docs and public-repo hygiene.**

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker,
Major, Minor, Nit, each with file:line and a concrete fix. Don't edit other files. Commit only
that file. Don't push.

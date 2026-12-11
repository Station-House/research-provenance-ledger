# Review: Slack alerting for the RPL Workers (branch `rust/alerting`, head `b79484d`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD` (the branch is on `f71930c`; main has since gained `POST /init`, which doesn't touch this branch's files). The brief is `review/ALERTING-BRIEF.md` and the builder's report `review/alerting-report.md`.

**Context.** The CTO approved (2026-12-10): alerts page a Stationhouse Slack channel through an incoming webhook; a Tail Worker attached to both RPL Workers forwards `ALERT`s and abnormal outcomes; an independent freshness check outside Cloudflare runs as a scheduled GitHub Actions workflow in this repo (not the mirror repos, whose publisher latches on any commit outside `checkpoints/`). The first production deployment is substrate-only (SPEC §7.9, D69): the log may sit idle for long periods, and production's `SUBMIT_TOKEN` is unset.

**The orchestrator's decisions on the builder's open questions** (apply in the fix round; don't re-raise, comment only if you disagree): page at 30 min unsealed (`--early-minutes 30`, 3 × `P_seal`); keep the `RPL_FRESHNESS_SCHEDULE` repository-variable gate; keep the alert-side ignore of production's `SUBMIT_TOKEN is unset` line; a weekly heartbeat post; `unknown` outcomes judged in staging; Workers Paid is confirmed on the account.

**Check:**
1. **The Tail Worker** (`crates/rpl-alert-worker`): is the exported `tail` handler (worker-build 0.8.5, `cloudflare:workers` import) sound and supported? Does it match every alert the two Workers can emit (grep their `ALERT`, `SAFETY STOP`, `STOPPED` and error-level lines) and the abnormal outcomes? Can it ever affect the producing Workers? Is `SLACK_WEBHOOK_URL` kept out of every log and error string? Is the Slack payload safe (truncation, no injection of mentions such as `<!channel>` or link markup from log text)?
2. **De-duplication** (Durable Object state, 6 h repeat, "cleared", 24 h silent expiry for sequencer alerts, 20 messages per hour cap): correct, bounded, and unable to suppress a *new* kind of alert? What happens when the DO or Slack is down?
3. **The freshness check** (`tools/rpl-freshness`, `.github/workflows/rpl-freshness.yml`): is the rule sound (no page on an idle log; pages when an entry the mirror doesn't cover passes its deadline, when the log is behind or differs from the mirror, or when log or mirror is unreadable twice in a row)? Its latency and false-positive cases? The Actions-cache state: what if the cache is evicted? Workflow security: pinned SHAs, `permissions: contents: read`, secrets never echoed, behaviour without the secret, no injection from fetched data into shell. Do a careful manual actionlint-style review, since actionlint couldn't be run.
4. **The `tail_consumers` lines** for the deploy-config branch (wrangler: not inherited by environments).
5. **Tests:** do the unit tests, the local tail-event e2e with a fake webhook and the 24 freshness tests prove the properties?
6. **Public-repo hygiene:** no secrets, workspace or channel names, local paths.

You may run `cargo test -p rpl-alert-worker --all-features` and `python3 -m unittest` (or the script's own test command) for the freshness tool here. Don't run anything that opens ports or calls the network.

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker, Major, Minor, Nit, each with file:line and a concrete fix. Don't edit other files. Don't push.

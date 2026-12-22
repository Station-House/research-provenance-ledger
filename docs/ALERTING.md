# Alerting

How the operator is paged about the RPL log's Workers (SPEC §7.3, §7.9). Two independent parts
post to Slack through **incoming webhooks**, one channel per environment: staging's alerts go to
the staging channel, production's to the production channel. A third, the outside heartbeat
(below), pages through Healthchecks.io when the seal publisher stops completing runs.

| | Inside Cloudflare | Outside Cloudflare |
|---|---|---|
| What | The **Tail Worker** `crates/rpl-alert-worker` (`rpl-alert-staging`, `rpl-alert`) | The **freshness check** `tools/rpl-freshness`, run by `.github/workflows/rpl-freshness.yml` |
| Sees | Every invocation of the sequencer (`rpl-log-worker`) and the seal publisher (`rpl-publisher-worker`): their `ALERT`, `SAFETY STOP` and `STOPPED` lines, every error-level line, uncaught exceptions and abnormal outcomes (`exceededCpu`, ...) | The public endpoints only: the log's checkpoint and receipts, the mirror's head copy |
| Pages on | What the Workers report about themselves | What a relying party would notice, early: a receipted entry unsealed for 30 minutes (`EARLY_PAGE_MINUTES`, half of `P_mmd`), a log behind or forked from the mirror, a log or mirror that can't be read on two runs in a row |
| Latency | Seconds after the producer's invocation | 15 to 30 minutes plus GitHub's scheduling delay |
| Shows it is alive | Every alert it posts; its own errors are in Workers Logs | A weekly heartbeat post (Mondays, the first scheduled run from 09:00 UTC); a missing one means the schedule stopped |
| Survives | A bug in the Workers that they log | An outage of Cloudflare, the Workers, the Cron Trigger, or the Tail Worker itself |
| De-duplication | Durable Object state: first occurrence (a failed checkpoint write to R2: the third within 10 min), then at most every 6 h, `CLEARED` after a clean publisher run; a rate cap per script (the publisher's `SAFETY STOP` and `STOPPED` never capped) | State on the branch `rpl-freshness-state`: the same rule, `CLEARED` when the condition is evaluated and gone |

Neither part can page about an idle log: nothing in the first deployment is appended for long
periods (D69), and neither rule asks how old the newest seal is.

## The outside heartbeat

A third part, outside both Cloudflare and GitHub: the seal publisher pings its own check on
**Healthchecks.io** (a dead-man's switch) after every completed run, and reports a safety stop at
once to the check's `/fail` endpoint (`crates/rpl-publisher-worker/README.md`, "The outside
heartbeat"; `docs/DEPLOY.md` P10). The service pages the project's integrations (Slack and email)
when no ping has arrived for the check's period plus grace (10 + 40 minutes), or at once on a
`/fail`. It survives an outage of Cloudflare, the Tail Worker, Slack's webhook and GitHub's
scheduler, and it does page about an idle log's publisher that stopped running, though not about
the log's own endpoints (the freshness check's part). The ping URL is a Worker secret
(`HEALTHCHECK_PING_URL`), never in git or a log line; the service's API key stays with the
operator.

## The two webhooks and their secrets

The CTO creates Slack incoming webhooks, one for the staging channel and one for the
production channel, or one webhook for both (one channel; the first deployment's choice, the
CTO's on 2026-12-11), since every message names its environment. The URL is the credential; it
is set as three secrets, and is never in git, a log line or an error text.

| Secret | Holds | Set with |
|---|---|---|
| `SLACK_WEBHOOK_URL` of `rpl-alert-staging` | The **staging** webhook | `wrangler -e staging secret put SLACK_WEBHOOK_URL` in `crates/rpl-alert-worker` |
| `SLACK_WEBHOOK_URL` of `rpl-alert` | The **production** webhook | `wrangler -e production secret put SLACK_WEBHOOK_URL` in `crates/rpl-alert-worker` |
| `RPL_SLACK_WEBHOOK_URL` (this repository's Actions secrets) | The **production** webhook | `gh secret set RPL_SLACK_WEBHOOK_URL` (repository settings → Secrets and variables → Actions) |

The freshness workflow posts to production's channel only: a manual run for `staging` is always
a dry run (it prints the message it would post, and saves no state).

Both refuse a URL that doesn't start with `https://hooks.slack.com/services/` (the freshness job
then fails, exit 2). Without its secret the freshness job posts nothing and fails visibly
(exit 3).

The freshness workflow's scheduled runs stay off until the repository **variable**
`RPL_FRESHNESS_SCHEDULE` is `on` (set it once production is deployed, so an undeployed log
doesn't page every 15 minutes); a manual run (`workflow_dispatch`) always runs, for production
or staging, optionally as a dry run. Only scheduled runs post the weekly heartbeat. **If
Monday's heartbeat doesn't arrive**, the schedule stopped: GitHub disables scheduled workflows in
a public repository after 60 days without repository activity (a run posting to Slack doesn't
count), or Actions had an outage; re-enable the workflow (the Actions tab) and run it by hand.

## Deployment order

`docs/DEPLOY.md` is the full runbook (steps 0.8, S4, S11, P4, P9); in short:

1. Create the two webhooks; deploy `rpl-alert-staging` and set staging's webhook as its
   `SLACK_WEBHOOK_URL` (`walert deploy -e staging` and `walert secret put ...` in the runbook).
2. Deploy the staging RPL Workers: their `wrangler.jsonc` already name `rpl-alert-staging` in
   `tail_consumers`, so the alert Worker must exist first.
3. Test end to end in staging (below), then the same for production (`rpl-alert`, production's
   webhook as its `SLACK_WEBHOOK_URL`, deployed before the production Workers).
4. Set `RPL_SLACK_WEBHOOK_URL` (production's webhook), run the freshness workflow by hand
   (production, dry run first), then set `RPL_FRESHNESS_SCHEDULE` to `on`. The first scheduled
   run posts the heartbeat (it has no state yet), which shows the schedule, the secret and the
   channel work; then every Monday.

## Testing an alert end to end in staging

- **The Tail Worker:** stage the publisher's safety latch by hand (the crate README's
  "Testing an alert end to end in staging": put `rpl-publisher/stopped` in
  `rpl-publisher-state-staging`, wait for `FIRING ... STOPPED` in the **staging** channel,
  delete it, wait for `CLEARED`).
  It uses the publisher's own documented latch and runbook, so nothing in the code is
  test-specific, and staging sealing pauses only one or two triggers.
- **The freshness check:** run the workflow by hand with `environment: staging` (always a dry
  run): the job log shows the log and mirror sizes, and the message it would post if anything
  is active; nothing reaches Slack. Then, once production is deployed, run it for production:
  with nothing active it posts nothing and the job is green. A real `FIRING` needs a real
  condition (an entry unsealed for 30 minutes, which a test shouldn't cause on purpose); the
  script's tests cover every rule against fakes.

Locally, without Slack or Cloudflare: `cargo test -p rpl-alert-worker`,
`crates/rpl-alert-worker/scripts/e2e.sh`, and
`python3 -m unittest discover -s tools/rpl-freshness -p 'test_*.py'` (as CI runs them).

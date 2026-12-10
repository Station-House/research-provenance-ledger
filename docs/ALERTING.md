# Alerting

How the operator is paged about the RPL log's Workers (SPEC §7.3, §7.9). Two independent parts
post to one Slack channel through Slack **incoming webhooks**:

| | Inside Cloudflare | Outside Cloudflare |
|---|---|---|
| What | The **Tail Worker** `crates/rpl-alert-worker` (`rpl-alert-staging`, `rpl-alert`) | The **freshness check** `tools/rpl-freshness`, run by `.github/workflows/rpl-freshness.yml` |
| Sees | Every invocation of the sequencer (`rpl-log-worker`) and the seal publisher (`rpl-publisher-worker`): their `ALERT`, `SAFETY STOP` and `STOPPED` lines, every error-level line, uncaught exceptions and abnormal outcomes (`exceededCpu`, ...) | The public endpoints only: the log's checkpoint and receipts, the mirror's head copy |
| Pages on | What the Workers report about themselves | What a relying party would notice, early: a receipted entry unsealed for 30 minutes (`EARLY_PAGE_MINUTES`, half of `P_mmd`), a log behind or forked from the mirror, a log or mirror that can't be read on two runs in a row |
| Latency | Seconds after the producer's invocation | 15 to 30 minutes plus GitHub's scheduling delay |
| Shows it is alive | Every alert it posts; its own errors are in Workers Logs | A weekly heartbeat post (Mondays, the first scheduled run from 09:00 UTC); a missing one means the schedule stopped |
| Survives | A bug in the Workers that they log | An outage of Cloudflare, the Workers, the Cron Trigger, or the Tail Worker itself |
| De-duplication | Durable Object state: first occurrence, then at most every 6 h, `CLEARED` after a clean publisher run; a rate cap per script (the publisher's `SAFETY STOP` and `STOPPED` never capped) | Actions cache state: the same rule, `CLEARED` when the condition is evaluated and gone |

Neither part can page about an idle log: nothing in the first deployment is appended for long
periods (D69), and neither rule asks how old the newest seal is.

## The two secrets

Both hold a Slack incoming webhook URL (the URL is the credential). The CTO creates the webhook
(one, or one per environment) and sets them; neither is ever in git, a log line or an error text.

| Secret | Where | Set with |
|---|---|---|
| `SLACK_WEBHOOK_URL` | The Tail Worker, per environment | `wrangler -e staging secret put SLACK_WEBHOOK_URL` (and `-e production`) in `crates/rpl-alert-worker` |
| `RPL_SLACK_WEBHOOK_URL` | This repository's Actions secrets | Repository settings → Secrets and variables → Actions |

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

1. Create the webhook; set `SLACK_WEBHOOK_URL` and deploy `rpl-alert-staging`
   (`wrangler -e staging deploy` in `crates/rpl-alert-worker`).
2. Add the staging `tail_consumers` lines (the crate README lists them) to both RPL Workers and
   redeploy them.
3. Test end to end in staging (below), then the same for production.
4. Set `RPL_SLACK_WEBHOOK_URL`, run the freshness workflow by hand (production, dry run first),
   then set `RPL_FRESHNESS_SCHEDULE` to `on`. The first scheduled run posts the heartbeat (it has
   no state yet), which shows the schedule, the secret and the channel work; then every Monday.

## Testing an alert end to end in staging

- **The Tail Worker:** stage the publisher's safety latch by hand (the crate README's
  "Testing an alert end to end in staging": put `rpl-publisher/stopped` in
  `rpl-publisher-state-staging`, wait for `FIRING ... STOPPED`, delete it, wait for `CLEARED`).
  It uses the publisher's own documented latch and runbook, so nothing in the code is
  test-specific, and staging sealing pauses only one or two triggers.
- **The freshness check:** run the workflow by hand with `environment: staging` and
  `dry_run: true`: the job log shows the log and mirror sizes, and the message it would post
  if anything is active. Then run it without the dry run: with nothing active it posts nothing
  and the job is green. A real `FIRING` needs a real condition (an entry unsealed past `P_mmd`,
  which a test shouldn't cause on purpose); the script's tests cover every rule against fakes.

Locally, without Slack or Cloudflare: `cargo test -p rpl-alert-worker`,
`crates/rpl-alert-worker/scripts/e2e.sh`, and
`python3 -I tools/rpl-freshness/test_rpl_freshness.py`.

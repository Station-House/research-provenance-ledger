# rpl-freshness

The RPL log's **independent freshness check**: a small Python script (standard library only,
`rpl_freshness.py`) that `.github/workflows/rpl-freshness.yml` runs every 15 minutes from
GitHub Actions, outside Cloudflare, so an outage of the Workers, of the seal publisher's Cron
Trigger, or of the alerting Tail Worker (`crates/rpl-alert-worker`) still pages. See
`docs/ALERTING.md` for how the two fit together.

It pages **production's** Slack channel (the repository secret `RPL_SLACK_WEBHOOK_URL` is
production's webhook; staging's alert Worker has a webhook of its own). The workflow checks
production on its schedule; a manual run for staging is always a dry run, so staging never posts
to production's channel.

## The rule

Each run reads the mirror's head copy first (`checkpoint` on the mirror's branch, through the
GitHub contents API) and then the log's served checkpoint (`GET <log>/checkpoint`). Reading the
mirror first means an honest log's size `L` is never below the mirror's size `M`.

| Alarm | When |
|---|---|
| `unsealed-too-long` | `L > M` and **entry `M` has been unsealed for `EARLY_PAGE_MINUTES`** (30 minutes, 3 × `P_seal`; `--early-page-minutes`) **or is past its merge deadline**, whichever comes first. Both times come from its receipt (`GET <log>/receipt/<M>`, whose signed batch note carries `sequenced_at` and `merge_deadline = sequenced_at + P_mmd`). Entry `M` is the oldest entry no mirrored checkpoint covers, and every later entry is no older, so this pages while `P_mmd` can still be met, and at the latest exactly when "a receipted entry has stayed unsealed past `P_mmd`" (O9a). Before alarming, the mirror is read again; a seal mirrored meanwhile is no alarm |
| `log-behind-mirror` | `L < M`: a rollback, or a stale or foreign log |
| `fork` | `L = M` with different roots, or the log's origin isn't the mirror's |
| `log-unreachable` | The log's checkpoint (or the receipt) couldn't be read, after `ATTEMPTS` (3) tries 10 s and 30 s apart, on `--consecutive` (2) runs in a row |
| `mirror-unreadable` | Likewise for the GitHub contents API |

**No false alarm on an idle log.** The first deployment appends nothing for long periods (SPEC
§7.9, D69). Idle, `L = M` (the publisher mirrors the checkpoint covering its own seal record),
and no rule fires however long nothing happens: the check never asks "how old is the newest
seal", only "is any receipted entry past its deadline without a mirrored checkpoint".

A mirror without a head copy yet (`404`) counts as `M = 0`, so the genesis entry's receipt gives
the deadline for the first seal.

**De-duplication** (the state file, a few hundred bytes, kept between runs as `<environment>/state.json` on the branch `rpl-freshness-state`, committed only when it changes; not in the Actions cache, whose entries the repository's CI caches evict):
a new alarm posts `FIRING`; a persisting one `STILL FIRING` at most every `--repeat-hours` (6); an
alarm that was evaluated and is gone posts `CLEARED`. An alarm that couldn't be evaluated this run
(its endpoint unreachable) keeps its state: an unreachable log doesn't clear `unsealed-too-long`.
A failed post (or a missing webhook) puts the alarm back as it was before the notice, so the next
run posts it again: `FIRING` if nothing was delivered yet, else `STILL FIRING`; and `CLEARED`
still follows a delivered `FIRING`.

**Weekly heartbeat** (scheduled runs only, `--heartbeat`): the first run at or after
`HEARTBEAT_WEEKDAY` (Monday) `HEARTBEAT_HOUR_UTC` (09):00 UTC adds a "freshness check alive"
line (the active alarms, the log and mirror sizes) to its message, or posts it alone. A failed
post retries on the next run; a lost state posts one more. Manual runs never post it, so it shows
that the **schedule** is running: if Monday's heartbeat doesn't arrive, the schedule stopped
(GitHub disables scheduled workflows in a public repository after 60 days without repository
activity, and a run that posts to Slack doesn't count as activity), so re-enable the workflow.

**The webhook** must start with `--webhook-prefix` (`https://hooks.slack.com/services/`), after
trimming whitespace; otherwise nothing is posted and the run fails (exit 2). Errors never show
its URL or its path (redacted before any error text is cut).

**Exit status:** 0 when nothing is active; 1 while any alarm is active (the job shows red as
long as the condition lasts); 2 when the Slack post failed (or the webhook is outside the
prefix); 3 when `RPL_SLACK_WEBHOOK_URL` is
not set (nothing is posted, whatever the findings). Active alarms are also GitHub `::error`
annotations on the run.

Nothing here verifies a signature: this is an operator's liveness signal, not a trust decision.

## Detection latency

- `unsealed-too-long`: the first run after the oldest uncovered entry has been unsealed for
  `EARLY_PAGE_MINUTES` (30), so 30 minutes plus up to one schedule interval (15 min), plus
  GitHub's scheduling delay (usually minutes; at busy times longer, and GitHub may skip a
  scheduled run), plus at most about 7 minutes of retries: normally well before the merge
  deadline (`P_mmd` = 60 min), with time left to act.
- `log-unreachable`, `mirror-unreadable`: the second failing run, so 15 to 30 minutes after the
  outage starts, plus the same delays.
- `log-behind-mirror`, `fork`: the first run that sees it.

## False positives, and what this check can't see

- A **seal mirrored just after 30 minutes**, or the contents API serving a slightly stale copy
  just after a push, can alarm once (the re-read narrows this); `CLEARED` follows on the next
  run. With the publisher's trigger every `P_seal` (10 min), an entry is normally sealed and
  mirrored within 10 to 20 minutes, so 30 minutes unsealed means about two missed or failed
  publisher runs (the publisher's own `ALERT` comes at the third, `alert_after_failures`).
- Two consecutive runs failing to reach a log that is up (a network problem between GitHub's
  runners and Cloudflare) page `log-unreachable`. The retries make a short blip page nothing.
- A **lost state** (the cache evicted or not restored) re-posts an active alarm as `FIRING`, and
  delays `log-unreachable` by one run. Caches unused for 7 days are evicted; this one is written
  every 15 minutes.
- **Missed by design:** a GitHub-only writer that mirrors a genuine log-signed checkpoint the
  publisher never sealed (SPEC §7.3) makes its entries look covered (this reads the mirror's
  size, not the counted seals; the publisher's next run seals them anyway). And GitHub disables
  scheduled workflows in a public repository after 60 days without activity, silently; the
  weekly heartbeat is how its absence shows (a missing Monday post).

## Running it

```sh
python3 -m unittest discover -s tools/rpl-freshness -p 'test_*.py'   # the tests (no network; CI)

python3 -I tools/rpl-freshness/rpl_freshness.py --env staging --dry-run \
  --log-url https://rpl-staging.stationhouse.ai --mirror-repo Station-House/rpl-checkpoints-staging \
  --state /path/to/state.json [--now-ms <ms>]
```

`--dry-run` prints the message instead of posting it and doesn't write the state. `--now-ms`
fixes "now" (tests). `GITHUB_TOKEN`, if set, is sent to the GitHub API only (for its rate limit).

| Option | Default | Meaning |
|---|---|---|
| `--p-mmd-minutes` | 60 | `P_mmd`; only bounds `--early-page-minutes` (the deadline comes from the receipt) |
| `--early-page-minutes` | 30 (`EARLY_PAGE_MINUTES`) | Alarm once the oldest uncovered entry has been unsealed this long (or at its deadline, if earlier); `0 <` it `<= --p-mmd-minutes` |
| `--webhook-prefix` | `https://hooks.slack.com/services/` | What `RPL_SLACK_WEBHOOK_URL` must start with |
| `--heartbeat` | off | Post the weekly heartbeat when due (the workflow passes it on scheduled runs only) |
| `--consecutive` | 2 | Failing runs in a row before `log-unreachable` / `mirror-unreadable` |
| `--repeat-hours` | 6 | Hours between notices of a persisting alarm |
| `--attempts` | 3 | Tries per request in a run (`BACKOFF_SECONDS` 10 s, 30 s between them; `TIMEOUT_SECONDS` 20 s each) |
| `--branch` | `main` | The mirror's branch |

The tests cover: an idle log over 12 hours (no alarm), unsealed entries before, at and after
their deadline, the repeat window and `CLEARED`; early paging at 30 minutes unsealed (and at an
earlier deadline); a seal mirrored during the run; an unreachable log alarming on the second run
and clearing, without clearing an unsealed alarm; an unreadable receipt; retries (and no retry on
a `4xx`), with `http.client` protocol errors (`IncompleteRead`, `BadStatusLine`) counted as
failed attempts; an unreadable mirror; rollback, fork and origin mismatch; an empty mirror; the
GitHub token sent only to the API; non-ASCII digits; a branch with `/`; `HTTPError` responses
closed; a missing webhook (nothing posted, exit 3, posted once set); a webhook outside the prefix
(never called); a failed post (retried next run, the URL redacted), including `http.client` and
`ValueError` failures; a failed `STILL FIRING` (the next run posts `STILL FIRING`, or `CLEARED`);
Slack error bodies redacted before they are cut, and the URL's path redacted; Slack escaping, line
breaks and size; the weekly heartbeat (its slot, scheduled runs only, once a week, with notices,
retried after a failed post, never without a webhook); dry runs; a corrupt state file. The
receipt parser is also checked against `crates/rpl-tlog`'s `entry-receipt-v1` test vector.

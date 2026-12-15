# Changelog

## 0.2.1 (2026-12-14)

Built on `rpl-tlog` 0.7.0 (records, `rpl-record/v1`) and `rpl-publisher` 0.2.3. No change to
this crate's code: records are ordinary entries to the seal scan, sealed like any other.

### Changed

- **The saved scan state's verifier line changes** (`rpl-tlog/0.6.0 rpl-tsa/0.1.2` →
  `rpl-tlog/0.7.0 rpl-tsa/0.1.2`), so the deployed Worker's saved `scan-state` doesn't resume
  under this version: **before redeploying the Worker on this version, run
  `bootstrap-worker-state`** with `rpl-publisher` 0.2.3 and upload `scan-state` and `mirror-tip`
  (README, "A verifier upgrade"). Without it, the first run would scan from leaf 0 in one
  invocation. The records change (`rpl-log-worker` 0.6.0) doesn't redeploy this Worker
  (docs/DEPLOY.md, "Deploying records to production").
- `scripts/e2e.sh`: any exit before the script's last line is a failure (exit 1), even when bash
  reports `$?` = 0 to the `EXIT` trap, as it does after a syntax error (which the script used to
  report as a pass).

## 0.2.0 (2026-12-14)

### Added

- **The outside heartbeat** (README, "The outside heartbeat"; `src/heartbeat.rs`): after every
  completed run (`Verdict::Done`: sealed, caught up or idle), one empty, credential-free `POST` to
  the optional Worker secret `HEALTHCHECK_PING_URL`, the ping URL of a Healthchecks.io check,
  which pages from outside Cloudflare when the pings stop; a safety stop (`Verdict::Latched`)
  reports at once to `<url>/fail`. Latched (`STOPPED`), failed and state-less runs send nothing.
  The URL never appears in a log line (request errors are logged by kind only). It must be
  `https://` with a path and no query, fragment or user info (loopback `http://` only in the
  TEST-ONLY build); a secret that is set but blank or unacceptable is an `ALERT: heartbeat`
  line and nothing is sent. Absent: an info line. A failed request (10 s timeout of its own) is
  an info line and never changes the run's outcome; neither is a warning, so runs stay clean for
  the alert Worker's `CLEARED`.
- `config::check_ping_url` (the API base's URL rules plus a path, with an error that never
  contains the URL).
- Tests: unit tests for every verdict (including `/fail` on a safety stop), absent, blank and
  bad URLs, UUID and slug URLs, non-2xx answers, timeouts, oversize answers and transport errors
  quoting the URL in other forms (never logged); the end-to-end test serves a fake check
  (`POST /hc/...`) and checks one ping per completed run, one `/fail` per safety stop, nothing
  for the latched run, empty credential-free requests, and no trace of the URL's path in the
  Worker's log. `rpl-alert-worker`'s kind test covers `ALERT: heartbeat`.

## 0.1.2 (2026-12-10)

The staging and production environments (D61). No change to the Worker's code.

### Added

- `wrangler.jsonc`: `env.staging` (`rpl-publisher-staging`) and `env.production`
  (`rpl-publisher`): no route, the `*/10 * * * *` cron, `workers_dev` and `preview_urls` off,
  Workers Logs on, `limits.cpu_ms` 60 s, a dedicated private state bucket each
  (`rpl-publisher-state-staging`, `rpl-publisher-state`), and a build with that `DEPLOY_ENV` and
  no feature. No account ID. `dev` is unchanged; the top-level build still refuses.
- `config.staging.json` and `config.production.json`: the log's `https://` URL, the mirror
  (`Station-House/rpl-checkpoints-staging`, `Station-House/rpl-checkpoints`, branch `main`), the
  six D61 authorities and their RFC 3161 endpoints in genesis order, every option explicit
  (`tile_concurrency` 6, the runtime's simultaneous connections per invocation), and SPEC
  Appendix A's audit bounds and `alert_after_failures`. A unit test checks both against their
  geneses with the publisher's own checks.
- `wrangler.jsonc`: each deployed environment names its alert Tail Worker in `tail_consumers`
  (`rpl-alert-staging`, `rpl-alert`), which pages Slack (`docs/DEPLOY.md`).

### Changed

- `build.rs` refuses a build for any `DEPLOY_ENV` but `dev` while `wrangler.jsonc` still holds a
  placeholder `REPLACE_WITH_<ENV>_...` for that environment (none today; the same rule as the
  sequencer's).
- `build.rs` refuses, before reading anything, a build for any `DEPLOY_ENV` but `dev` while
  `RPL_PUBLISHER_CONFIG_FILE` or `RPL_GENESIS_FILE` is set (`config::check_overrides`,
  unit-tested): a deployed publisher embeds exactly its committed config and the sequencer's
  committed genesis, never an override left in the operator's shell.

## 0.1.1 (2026-12-10)

### Changed

- Builds on `rpl-tlog` 0.6.0 and `rpl-publisher` 0.2.2: the Worker opens the mirror's entries
  and seals under `WitnessPolicy::from_genesis`, so a format-3 genesis counts each authority's
  token through its issuing CA (carried in the token) and a format-2 genesis, as before, through
  its signing certificate. No code change in this crate; the dependency requirements were left
  at `rpl-tlog` 0.5.0 and `rpl-publisher` 0.2.1 by the merge and now name the versions it is
  built and tested with.

## 0.1.0 (2026-12-10)

The seal publisher as a Cloudflare Cron Trigger Worker, mirroring to a GitHub repository (SPEC
D61). Local development only: nothing is deployed.

### Added

- The scheduled handler (`*/10 * * * *`, `P_seal`): per trigger, the safety latch check, the
  mirror's history proven from its verified commit, one `rpl_publisher::seal_once_with_state`,
  one step of the rolling audit, and the outcome recorded in the state bucket (`src/run.rs`).
- `GitHubMirror`, `rpl_publisher::Mirror` over GitHub's REST API (`src/github.rs`): `DirMirror`'s
  mirror format; one commit per publish through the Git Data API (blob, tree with `base_tree`,
  commit on the commit read, `PATCH` of the ref with `force: false`), the ref update as the
  compare-and-swap (`HeadMoved` on `409` or `422` when the branch moved, a retryable error when
  the outcome is unknown); `SizeTaken` and `ForeignHeadCopy` as the contract says.
- **The verified commit** (`GitHubMirror::verify_tip`), so no run lists `checkpoints/`: from the
  commit the last run verified, a first-parent walk to the tip of at most `MAX_CATCHUP_COMMITS`
  (32) commits, each checked with `GET /commits/{sha}` against a strict allowlist (one new
  `checkpoints/<20 digits>`, `added`, above every entry so far; `checkpoint`, `added` or
  `modified`; a commit that changes nothing, or a file list that may be partial, fails closed),
  every added entry, intermediate or largest, read where it was added and opened under the
  genesis policy as a checkpoint of its path's size (the largest one's bytes reused at the tip),
  then at the tip `checkpoint` byte-identical to `checkpoints/<the largest>`, both regular files.
  Any violation (a deletion, a modified or renamed entry, an entry not above the head, an entry
  that isn't a regular file holding a log-signed note of its size, another path, a merge, a chain
  too long, a verified commit that isn't an ancestor, a foreign or oversize copy, a missing entry
  or copy) is a safety stop before the core runs. A contents-API answer that isn't JSON is a
  fault to retry, never evidence. With no verified commit the mirror must be empty (from
  its root tree alone), and that commit is recorded; a non-empty mirror needs the operator's
  `rpl-publisher bootstrap-worker-state`.
- Host I/O (`src/host.rs`): `FetchHttp` (`rpl_publisher::Http` and the mirror's `GitHubHttp`
  through Workers `fetch`: no redirects, the caller's size cap enforced while reading, a backstop
  timeout, every request aborted with its stream unless it completed, and `Authorization` values
  redacted from transport errors), `WorkerClock` (`Date.now()`, `setTimeout`); entropy is
  `rpl_publisher::OsEntropy` (`getrandom`'s `wasm_js` backend).
- The state in a dedicated R2 bucket (`publisher_state`): the scan state, the rolling audit's
  progress and the verified commit, each **authenticated** with HMAC-SHA256 under the Worker
  secret `STATE_HMAC_KEY` (one trailing line ending dropped, as `bootstrap-worker-state` drops
  it; a bad tag is a safety stop); the safety latch and the consecutive
  failure count. A state object that can't be read is a counted failure, never a scan from leaf 0
  (`rpl-publisher` 0.2.1's `ScanStateUnreadable`).
- The safety latch: a safety error writes `<prefix>stopped`; every later trigger only logs until
  an operator deletes it. Error-level log lines are exactly the page-worthy events (`SAFETY
  STOP`, `STOPPED`, `ALERT`).
- **The rolling audit** (`rpl_publisher::audit_step`): after every successful run, one bounded
  step of a scan from leaf 0 (`audit` in the config: entries, seal records and tile fetches per
  step), its target pinned at the saved state's head when a cycle starts, its progress in
  `audit-scan-state`, never in `scan-state`; a disagreement, a fork or an alarm latches; an
  unreadable or undecodable audit state pages, as does an audit with no progress for
  `stall_alert_hours` (6) or a cycle past its budget, `max(alert_after_hours (24), 2 × the hours
  its target's size needs)`.
- `config.<DEPLOY_ENV>.json` embedded and validated by `build.rs` against the sequencer's genesis
  (`RPL_PUBLISHER_CONFIG_FILE`, `RPL_GENESIS_FILE`); outside `DEPLOY_ENV=dev`, the mirror's API
  base must be `https://api.github.com` and the log's URL `https://`; the TEST-ONLY
  `test-only-fake-github` feature (dev builds only) for a loopback GitHub API; `wrangler.jsonc`
  with a `dev` environment only.
- Tests: unit tests against a fake GitHub with a real fast-forward compare-and-swap and GitHub's
  commit and contents APIs (pagination, the 1 MB contents limit), and whole triggers against
  `rpl-publisher`'s offline sequencer; `scripts/e2e.sh` and `tests/e2e.rs` under
  `wrangler dev --test-scheduled`, run from the sequencer's end-to-end script.

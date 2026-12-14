# rpl-publisher-worker

The Research Provenance Ledger's **seal publisher** as a Cloudflare **Cron Trigger Worker**
(SPEC §7.1 Seals, §7.3, D61): every `P_seal` (10 min, `*/10 * * * *`) it runs one
`rpl_publisher::seal_once_with_state` against the log, mirrors each new seal to a **public GitHub
repository** in one atomic commit, and keeps the seal scan's state in a dedicated R2 bucket so
each run reads only the new entries. It is an adapter: every safety decision stays in
`rpl-publisher`'s host-agnostic core.

**Status: in production since 2026-12-11** (`rpl-publisher`, first seal 2026-12-12 00:00 UTC;
[`docs/DEPLOYMENTS.md`](../../docs/DEPLOYMENTS.md)). `wrangler.jsonc` defines a local `dev` environment (its
`config.dev.json` names placeholder endpoints and a placeholder repository) and the two deployed
ones: `staging` (`rpl-publisher-staging`, sealing the staging log into
`Station-House/rpl-checkpoints-staging`; torn down after its rehearsal) and `production` (`rpl-publisher`, sealing
`https://rpl.stationhouse.ai` into `Station-House/rpl-checkpoints`), each with its committed
config, no route, the `*/10 * * * *` cron and its own private state bucket.
[`docs/DEPLOY.md`](../../docs/DEPLOY.md) is the operator's runbook; nothing in this repository
deploys.

## What a trigger does (`src/run.rs`)

1. Reads the **safety latch** (`<prefix>stopped` in the state bucket). If it is set, or the bucket
   can't be read, it logs at error level and stops: no request to the log, an authority or
   GitHub.
2. Builds the publisher's configuration (the embedded config and genesis, `SEAL_TOKEN`), the
   GitHub mirror (`GITHUB_TOKEN`) and the state key (`STATE_HMAC_KEY`).
3. Reads the mirror's **verified commit** (`mirror-tip`, authenticated) and **proves the branch's
   history** from it to the tip (`GitHubMirror::verify_tip`, below). A history the publisher
   couldn't have written is a safety stop, before anything else runs.
4. Reads the saved scan state (`scan-state`, authenticated) and runs `seal_once_with_state` with
   `FetchHttp` (Workers `fetch`: no redirects, the core's size caps enforced while reading, a
   backstop timeout, every unfinished request aborted), `WorkerClock` (`Date.now()`,
   `setTimeout`), `OsEntropy` (`getrandom`'s `wasm_js` backend, `crypto.getRandomValues`), the
   verified `GitHubMirror`, and the scan state in R2.
5. Saves the new verified commit, then takes **one step of the rolling audit** (below).
6. Records the outcome: on success, a reset failure count; on a **safety** error, the latch; on
   any other error (including a state object that can't be read or the verified commit that can't
   be saved), one more consecutive failure.

## The checkpoint mirror on GitHub (`src/github.rs`)

The branch holds `DirMirror`'s mirror format, version 1: `checkpoints/<size, 20 digits>` (one
immutable note per mirrored checkpoint) and `checkpoint` (the head copy, byte-identical to the
largest entry). The branch must exist with one commit (a `README`) before the first run; from then
on, nothing but those paths may change.

- **Atomic publish.** One commit per publish, through the Git Data API: a blob with the note, a
  tree with `base_tree` that adds `checkpoints/<size>` and points `checkpoint` at the same blob, a
  commit whose only parent is the commit read, then `PATCH /git/refs/heads/<branch>` with
  `force: false`. The entry and the copy change together or not at all; nothing is ever deleted
  or rewritten.
- **The ref is the compare-and-swap.** Every check (`check_update`, the head copy, an existing
  entry at the new size) is made against the head as of the exact commit the new one is built
  on. If the branch moved since, the fast-forward check fails (`409` or `422`) and the publish is
  refused with `MirrorRefusal::HeadMoved`; an unanswered ref update is a retryable error.
- **The head, from a verified commit, at a constant cost per run.** The contract's head is the
  largest entry. Listing `checkpoints/` grows with the mirror (and GitHub truncates a large
  listing), so no run lists it. The Worker keeps the mirror's **verified commit** (`mirror-tip`:
  a commit at which the copy is the largest entry, and that entry's size) and each run proves the
  history from it:
  - a **first-parent walk** from the tip back to the verified commit, at most
    `MAX_CATCHUP_COMMITS` (32) commits; a merge, a root reached without it, or a longer chain is a
    safety stop;
  - each commit read with `GET /commits/{sha}`, its files checked against a **strict
    allowlist**: at most one `checkpoints/<20 digits>`, `added` (not renamed), above every entry
    so far; `checkpoint`, `added` or `modified`. Anything else (a deletion, a modified entry, any
    other path, a commit that changes nothing) is a safety stop, as is a file list that may be
    partial (a `Link` with relation `next`, quoted or not, 300 files or more, or none) or a commit
    larger than the publisher writes. `/compare` is never used (it truncates its file list
    silently and shows only the net diff);
  - **every entry a walked commit adds** is read where it was added and must be a regular file
    holding a note that opens under the genesis policy (the log's signature) as a checkpoint of
    the size its path names. Junk, an unsigned or foreign-signed note, a note of another size, an
    oversize file or a symlink, at an intermediate size or the largest, is a safety stop. One
    request per intermediate entry; the largest entry's bytes are reused at the tip, so a
    one-commit catch-up costs nothing extra;
  - at the tip, `checkpoint` and `checkpoints/<the largest>` must be regular files and
    byte-identical, and the entry must open under the genesis policy; a copy that isn't the
    largest entry (including an oversize one, judged from its size in the tree) is
    `ForeignHeadCopy`, a safety stop.

  Then the head is the largest entry, literally, and the rest of the run reads from that commit
  (a branch that moves meanwhile is `TipMoved`, retried); a commit the Worker makes from it is
  verified by construction. A steady-state run costs about a dozen GitHub requests (the ref, the
  commit and root tree, the copy and the entry, the walk's one commit, the new entry's path check,
  the blob, the tree, the commit and the ref update), whatever the number of mirrored
  checkpoints. With **no verified commit** (the first run) the mirror must be empty, judged from
  its root tree alone, and that commit is recorded, so commits pushed before the first seal are
  checked too; a mirror that isn't empty needs the operator's bootstrap (below).
- **The token** goes only in `Authorization: Bearer`, only to the configured API base; it is
  redacted from every error and never logged.

**What this closes.** A GitHub-only writer (a leaked push token, with the branch protection on)
can't delete or rewrite a mirrored checkpoint, roll the head back, hide an entry above the head,
point the copy elsewhere, or plant an entry the log didn't sign without the next run latching.
What remains is SPEC §7.3's residual: such a writer can mirror a genuine log-signed checkpoint
that was never sealed (from the log's `GET /checkpoint`), which `rpl-publisher check-mirror`
reports (`MirroredWithoutSeal`); and between two runs the tip's files can be wrong for readers,
who verify every note; earlier checkpoints survive in earlier commits.

**Limit:** `history()` (`check_mirror`, audits only) lists `checkpoints/` and fails closed past
GitHub's listing limit (100 000 entries or 7 MB). Audit a large mirror from a clone with
`rpl-publisher check-mirror`.

## The state bucket

A dedicated R2 bucket (binding `publisher_state`), never the log's public tile bucket. Keys
under `state_prefix` (default `rpl-publisher/`):

| Key | Holds | Authenticated |
|---|---|---|
| `scan-state` | the seal scan's saved state (`rpl-seal-scan-state/v1`) | yes |
| `audit-scan-state` | the rolling audit's progress (`rpl-publisher-audit-state/v1`) | yes |
| `mirror-tip` | the mirror's verified commit and its head's size | yes |
| `stopped` | **the safety latch**: when set, the error that set it | no |
| `consecutive-failures` | failed runs in a row | no |

**Authentication.** Each authenticated object starts with a line `rpl-publisher-state/v1 <tag>`:
HMAC-SHA256 under the Worker secret `STATE_HMAC_KEY`, over a domain-separation string, the
object's full key and its payload (`rpl_publisher::worker_state`), verified in constant time
before use. A tag that doesn't verify is **evidence of tampering**: a safety stop, never a reason
to discard the object. This closes forgery by whoever can write the bucket without the key (a
leaked R2 token, a misconfigured binding). It doesn't close replay or deletion (an older object
the Worker wrote is still true of a prefix of the same log: it costs work, never a wrong
verdict), nor a Cloudflare account compromise, which holds the key with every other secret
(SPEC §21). The latch needs no tag: deleting it is the operator's action, and forging it only
stops the Worker.

A state object that **can't be read** is never a reason to start over: the run stops, counted
as a failure, and the next trigger reads it again (a scan from leaf 0 of a large log wouldn't
finish in one invocation).

## The safety latch and the operator alert

A **safety** error writes `<prefix>stopped` with the error and logs `SAFETY STOP` at error level:
`ErrorClass::Safety` from the core (a fork or rollback against the mirror or the saved scan, a
scan alarm, a seal record that doesn't count, a bad receipt, a head copy no publish wrote), a
mirror history the publisher couldn't have written, a non-empty mirror with no verified commit, a
state object that fails its tag, or a rolling audit that disagrees or meets a fork or an alarm.
Every later trigger reads it first and only logs `STOPPED` at error level.

Any other failure (transient, refused, mirror, configuration such as a missing secret, a state
object that can't be read) is logged at warning level, counted in `consecutive-failures`, and
retried by the next trigger; from `alert_after_failures` (3) in a row the line is `ALERT` at error
level.

**Page on any error-level line from this Worker** (Workers Logs or Logpush; the deployed
environments page through the alert Tail Worker, `docs/DEPLOY.md`). They are exactly:
`SAFETY STOP`, `STOPPED`, `ALERT: N consecutive failed runs` (with `P_seal` = 10 min and
`P_mmd` = 60 min, three failures leave about half of `P_mmd` to act), `ALERT: the state bucket
can't be read`, `ALERT: the rolling audit` (its state can't be read or doesn't decode, no
step has made progress for `audit.stall_alert_hours`, or a cycle has run past its size-scaled
budget; see the rolling audit below), and `ALERT: heartbeat` (the outside heartbeat's secret is
set but unacceptable; below).

### The outside heartbeat (`src/heartbeat.rs`)

The alerts above travel through Cloudflare (Workers Logs and the alert Tail Worker), so they can't
report a Worker that no longer runs, or Cloudflare itself failing. For that, every **completed**
run (sealed, caught up or idle: `Verdict::Done`) ends with one `POST` (empty body, no
credential) to the Worker secret `HEALTHCHECK_PING_URL`, the ping URL of a check on an outside
dead-man's switch (Healthchecks.io). The service pages (the project's integrations: Slack and
email) when no ping arrives within the check's period plus grace. A **safety stop**
(`Verdict::Latched`) instead reports to `<url>/fail`, the service's explicit failure signal, so
the outside page comes at once rather than after the grace time (and even for a check that has
never been pinged). A latched run (`STOPPED`) sends nothing, as it sends nothing anywhere; a
failed run or a run that couldn't read its state doesn't ping. So a publisher that stops sealing
pages from outside Cloudflare too, with no dependence on GitHub Actions' schedule (the freshness
workflow, `docs/ALERTING.md`).

- The URL is a secret (anyone holding it can ping the check): it never appears in a log line.
  Request errors are logged by kind only (timed out, transport error, answer too long), never by
  the runtime's text, which might quote the URL in some form.
- It must be `https://` with a path (the check's `/<uuid>` or `/<ping-key>/<slug>`) and no query,
  fragment or user info (loopback `http://` only in the TEST-ONLY build); one trailing line
  ending is tolerated. A secret that is set but blank or otherwise unacceptable is
  `ALERT: heartbeat: ...` at error level, and nothing is sent.
- Absent, the Worker doesn't ping and says so at **info** level after each completed run.
- A failed ping (a non-`2xx` answer, a redirect, which is never followed, a timeout of
  `heartbeat::TIMEOUT_MS`, 10 s) is logged at **info** level, never changes the run's outcome, and
  the next run that is due tries again. Neither line is a warning on purpose: a warning marks the
  run as not clean for the alert Tail Worker, which then couldn't post `CLEARED`; a missing ping
  is the outside service's to page on.
- The check: period 10 min (`P_seal`), grace 40 min, `POST` only; the service then pages about
  50 min after the last completed run, before an unsealed entry can pass `P_mmd` (60 min) by
  much. One check per deployed environment (`docs/DEPLOY.md` P10).

Overlapping triggers (a run longer than `P_seal`) are safe: the mirror's compare-and-swap lets
one publish win, either run saves only a scan state for a checkpoint the mirror holds, and a
verified commit saved by the slower run is an ancestor the next run walks from.

## Runbooks

**Clearing the latch.** Never just delete it.

1. Read it: `wrangler r2 object get <bucket>/<prefix>stopped --remote --pipe`.
2. Inspect the mirror's history since the last verified commit (`git log --stat` on a fresh
   clone) and run `rpl-publisher check-mirror` with `mirror_dir` that clone, against the log.
3. Resolve the cause. A forbidden commit (a deletion, a modified entry, another path) stays in the
   history between the verified commit and every later tip, so reverting it isn't enough: after a
   clean `check-mirror`, run the bootstrap below to move the verified commit past it. A tampered
   state object: put back a good copy (or bootstrap). A rewritten scan state caught by the audit:
   bootstrap.
4. Delete it: `wrangler r2 object delete <bucket>/<prefix>stopped --remote`.

**Bootstrap** (a first deployment on a mirror that isn't empty, after a forbidden commit, or to
rebuild the state). On a fresh, clean clone of the mirror branch, with a `publisher.toml` whose
`mirror_dir` is the clone:

```sh
umask 077                                  # the key file and the objects: owner-only
# the Worker's key in a file (never on the command line, so not in the shell's history)
rpl-publisher bootstrap-worker-state --config publisher.toml --state-key-file <key file> \
    --state-prefix rpl-publisher/ --out <empty dir>
wrangler r2 object put <bucket>/rpl-publisher/mirror-tip --file <dir>/mirror-tip --remote
wrangler r2 object put <bucket>/rpl-publisher/scan-state --file <dir>/scan-state --remote
```

Without `--state-key-file` it reads the environment variable `STATE_HMAC_KEY`. **The key rule:**
the Worker and the CLI both drop exactly one trailing `\n` or `\r\n` from the stored key and
nothing else (`rpl_publisher::worker_state::key_material`), so a key file written by
`openssl rand -hex 32 > key` and the same key put with `wrangler secret put` without the newline
give the same key. A key file over 4096 bytes is refused.

It runs the whole `check-mirror` (every entry against the log, a scan from leaf 0, the copy) and
writes the clone's `HEAD` with the head's size as the verified commit, and the scan's state at the
mirror's head, both authenticated. Push nothing to the branch between the clone and the upload;
if someone did, the next run walks from the bootstrapped commit and checks it.

**A verifier upgrade** (a new `rpl-tlog` or `rpl-tsa` that changes `scan_state_verifier()`): the
saved scan state no longer resumes, and the next run would scan from leaf 0 in one invocation.
Before deploying the new build, run the bootstrap above with the **new** `rpl-publisher` and
upload `scan-state` (and `mirror-tip`); the rolling audit restarts its cycle by itself.

## The rolling audit

The saved scan state is trusted by every resumed run, so it is audited: after every successful
run the Worker takes one step of `rpl_publisher::audit_step`, a scan from leaf 0 spread over many
runs. Each step reads at most `audit.max_entries` entries (a multiple of 256, so no bundle is read
twice), verifies at most `audit.max_seal_records` seal records, and stops after about
`audit.max_tile_fetches` tile fetches; its progress goes to `audit-scan-state`, never to
`scan-state`. A cycle's target is pinned to the saved state's head when it starts, so a busy log
can't starve it; each step proves that the log extends the target and the audit's own progress,
and any fork or scan alarm latches at once. At the target the counted seals below it must equal
the saved state's, or the run latches (`the rolling audit disagrees`). With the defaults (4096 entries,
64 seal records, 128 fetches) a step reads at most 16 bundles, so a cycle reads up to about 590 000
entries a day; on a slow log where half the entries are seal records, the 64-record bound binds
and a cycle reads about 9 000 seal records (about 18 000 entries) a day. Two alerts page on
every trigger:

- **the stall timer:** no step has made progress for `audit.stall_alert_hours` (6). Every
  successful run makes one, whatever the log's size, so 6 hours (36 missed steps) means the
  audit itself is failing or its progress can't be saved, while sealing goes on;
- **the cycle budget:** a cycle has run longer than `max(audit.alert_after_hours, 2 × expected)`
  hours, where `expected` is the steps its target needs at least (its size over `max_entries`,
  or its counted seals over `max_seal_records`, whichever is more) times 10 minutes, rounded up
  to an hour. The floor, `alert_after_hours` (24), is for small logs; the budget grows with the
  log, so a large log never pages for its size alone (a fixed 168 hours would have paged forever
  past about 64 000 seals, some 15 months at a seal every 10 minutes).

An audit state that can't be read pages and skips the step; one that doesn't decode pages and
restarts the cycle. One gap: if no step has ever saved progress, there is no time to measure a
stall from; each failed step still logs a warning.

## Configuration

`config.<DEPLOY_ENV>.json`, embedded by `build.rs` (`RPL_PUBLISHER_CONFIG_FILE` overrides the
path), validated with the publisher's own checks against the genesis, which is the sequencer's
`../rpl-log-worker/genesis.<DEPLOY_ENV>.bin` (`RPL_GENESIS_FILE` overrides it), so both Workers
of one environment are built against the same genesis. The two overrides are for local
development only: a build for any `DEPLOY_ENV` but `dev` refuses while either is set.

```jsonc
{
    "log_url": "https://log.example",              // https (loopback http in dev only)
    "origin": "log.example/rpl",                   // the genesis's origin
    "mirror": {
        "api_base": "https://api.github.com",      // exactly this outside DEPLOY_ENV=dev
        "owner": "<owner>",
        "repo": "<mirror repository>",
        "branch": "main"                           // must exist, with at least one commit
    },
    "authorities": [ { "name": "<as in P_tsa_list>", "url": "http://..." } ],
    "options": {},                                 // rpl_publisher::Options, each optional
    "state_prefix": "rpl-publisher/",
    "audit": {                                     // the rolling audit, per step
        "max_entries": 4096,                       // a multiple of 256
        "max_seal_records": 64,
        "max_tile_fetches": 128,
        "alert_after_hours": 24,                   // the cycle budget's floor, in hours
        "stall_alert_hours": 6                     // page when no step has progressed this long
    },
    "alert_after_failures": 3,
    "test_only_fake_github": false                 // TEST-ONLY; refused without the feature
}
```

`config.staging.json` and `config.production.json` carry D61's values (the six authorities in
genesis order, every option stated explicitly, `tile_concurrency` 6 to match the Workers runtime's
six simultaneous connections per invocation; `docs/DEPLOY.md` justifies each), and a unit test
checks both against their geneses on every run.

Secrets (`wrangler secret put`): `SEAL_TOKEN` (the sequencer's `POST /seal` and
`POST /seal/nudge`), `GITHUB_TOKEN` (the mirror's push token) and `STATE_HMAC_KEY` (at least 32
bytes after the key rule above, for example `openssl rand -hex 32`; keep a copy, in a file with
mode `0600`, for the bootstrap). Outside
`DEPLOY_ENV=dev`, `build.rs` refuses any API base but `https://api.github.com` and a log URL that
isn't `https://`. Optional: `HEALTHCHECK_PING_URL`, the outside heartbeat's ping URL ("The outside heartbeat",
above).

## GitHub settings (for the CTO to apply)

**The push token** is a fine-grained personal access token of a dedicated machine account with
the repository's **Write** role (not Maintain or Admin). For the first deployment it is one of
the CTO's own account (the CTO's decision, 2026-12-11: no machine account exists yet, and an
outside collaborator can't use a fine-grained token on an organization's repositories); a
fine-grained token gets only the permissions below, whatever its account's role. The planned
replacement is one GitHub App per environment, installed on its mirror alone, whose key the
Worker would use to mint a short-lived installation token each run (a code change). Either way:

- Resource owner: the mirror's owner; Repository access: **Only select repositories**, the mirror
  repository alone;
- Repository permissions: **Contents: Read and write**, nothing else (Metadata: Read-only is
  added by GitHub and can't be removed); no account or organisation permissions;
- an expiry, with rotation (`wrangler secret put GITHUB_TOKEN`) before it lapses: an expired token
  is a `401`, counted as failures, and pages after three.

**The mirror branch's protection** (a ruleset targeting the branch, enforcement **Active**):

- **Restrict deletions** and **Block force pushes** on;
- **no bypass actors** (or, with a classic branch protection rule: "Allow force pushes" and "Allow
  deletions" off, and "Do not allow bypassing the above settings" on);
- and nothing that would refuse the Worker's own commits: no "Require a pull request before
  merging", no required status checks or deployments, no "Require signed commits" (the Worker's commits
  are unsigned), no "Restrict updates" or "Restrict
  who can push" that excludes the machine account. "Require linear history" is compatible.

Under this protection the branch only moves forward, which also makes `force: false` an exact
compare-and-swap. The SPEC's §7.3 residual stands: a fast-forward commit by whoever holds the
token can still replace the tip's files; earlier checkpoints survive in earlier commits.

## Build and run locally

```sh
cd crates/rpl-publisher-worker
DEPLOY_ENV=dev worker-build --release      # against the committed config.dev.json
```

`scripts/e2e.sh` (run by `../rpl-log-worker/scripts/e2e.sh`, which CI's e2e job runs) starts this
Worker under `wrangler dev --test-scheduled` against the local sequencer, with a fake GitHub and
TEST-ONLY authorities served by `tests/e2e.rs` on loopback, and fires the cron through
`/__scheduled?time=<ms>`.

## Tests

- `src/tests.rs` (native): `GitHubMirror` against a fake GitHub on loopback
  (`tests/common/fake_github.rs`: content-addressed objects, `base_tree`, a real fast-forward
  compare-and-swap on the ref, GitHub's commits API with its 300-file pagination, and its
  contents API with the 1 MB limit): one commit per publish in the mirror format, walked by a
  later run; the constant cost from the verified commit (never listing `checkpoints/`, the same
  request count at every mirror size); a lost compare-and-swap on `422` and on `409` (`HeadMoved`,
  nothing written), a stale `previous`, and the branch moving after verification (`TipMoved`);
  `NotAnExtension` and `NoteMismatch`; every forbidden change as a safety stop (a deleted entry, a
  rolled-back head, a modified entry, the copy deleted, another path, a file in `checkpoints/`, an
  entry below the head, two entries in one commit, a merge, a chain over 32, a paginated or
  300-file list, a verified commit that isn't an ancestor); a stale, changed or missing-entry copy,
  a copy with no entries (`NotBootstrapped` or `ForeignHeadCopy`); a copy or an entry over 1 MB
  (judged from its size, never fetched; the contents API's `403`); a truncated listing failing
  closed while runs never list; corruption in `checkpoints/`; the token absent from every error
  and debug output, including errors that quote it, and never following a redirect; a ref update
  without an answer; renames, copies and mode changes refused by the allowlist (`github.rs`'s
  unit test). Whole triggers against `rpl-publisher`'s offline sequencer: a seal, then a resumed
  run, then idle, with the audit's first cycle; a safety stop setting the latch, the latch
  blocking every later run with no request, and runs resuming once it is deleted; a deleted entry
  latching, re-latching after a revert, and resuming after a bootstrap; a non-empty mirror without
  a verified commit, and a foreign copy on an empty mirror; a tampered `scan-state`, `mirror-tip`
  and `audit-scan-state` (another key, no tag) latching; an R2 read error on `scan-state` counted
  and retried, never a full scan; transient failures counted and alerting at the threshold; a
  missing secret; an unreadable bucket; mirror write failures (a protection `422`, a `502`, a lost
  race) counted, never latched; the rolling audit's cycle in steps, the scan state never written
  by it, and a rewritten scan state caught with the latch unwritable and the evidence kept; an
  unreadable, stale or undecodable audit state paging; the core and `check_mirror` over the
  GitHub mirror. `config.rs`'s unit tests: a deployed build takes only GitHub's API and an
  `https` log; the audit's bounds.
- `tests/e2e.rs` (ignored; `scripts/e2e.sh`): the Worker under `wrangler dev` against the local
  sequencer: a seal lands as one commit and the rolling audit completes a cycle; the next trigger
  resumes from the R2 state listing only the root tree; an idle trigger writes nothing; a
  forbidden commit (a deletion under `checkpoints/`) stops with the latch set; the latch blocks
  the next trigger with no request at all; the runbook (a revert alone re-latches; the
  bootstrap's `mirror-tip`, put with `wrangler r2 object put --local`, and the latch deleted:
  sealing resumes); a tampered `scan-state` stops, and resumes once put back.

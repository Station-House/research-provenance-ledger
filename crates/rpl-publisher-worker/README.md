# rpl-publisher-worker

The Research Provenance Ledger's **seal publisher** as a Cloudflare **Cron Trigger Worker**
(SPEC §7.1 Seals, §7.3, D61): every `P_seal` (10 min, `*/10 * * * *`) it runs one
`rpl_publisher::seal_once_with_state` against the log, mirrors each new seal to a **public GitHub
repository** in one atomic commit, and keeps the seal scan's state in a dedicated R2 bucket so
each run reads only the new entries. It is an adapter: every safety decision stays in
`rpl-publisher`'s host-agnostic core.

**Status: local development only. Nothing here is deployed**, and `wrangler.jsonc` defines only a
`dev` environment with no account and no routes. Its committed `config.dev.json` names
placeholder endpoints and a placeholder repository.

## What a trigger does (`src/run.rs`)

1. Reads the **safety latch** (`<prefix>stopped` in the state bucket). If it is set, or the bucket
   can't be read, it logs at error level and stops: no request to the log, an authority or
   GitHub.
2. Decides whether this is the day's **forced full rescan** (below).
3. Builds the publisher's configuration (the embedded config and genesis, `SEAL_TOKEN`) and the
   GitHub mirror (`GITHUB_TOKEN`); unless forced, gives the mirror the **trusted commit** saved by
   the last run.
4. Runs `seal_once_with_state` with `FetchHttp` (Workers `fetch`: no redirects, the core's size
   caps enforced while reading, a backstop timeout via `AbortController`), `WorkerClock`
   (`Date.now()`, `setTimeout`), `OsEntropy` (`getrandom`'s `wasm_js` backend,
   `crypto.getRandomValues`), the `GitHubMirror`, and the scan state in R2.
5. Records the outcome: on success, the trusted commit, a reset failure count and (after a forced
   rescan that passes its audit) the day; on a **safety** error, the latch; on any other error, one
   more consecutive failure.

## The checkpoint mirror on GitHub (`src/github.rs`)

The branch holds `DirMirror`'s mirror format, version 1: `checkpoints/<size, 20 digits>` (one
immutable note per mirrored checkpoint) and `checkpoint` (the head copy, byte-identical to the
largest entry). Other files at the root (a `README`) are left alone; nothing else may be in
`checkpoints/`.

- **Atomic publish.** One commit per publish, through the Git Data API: a blob with the note, a
  tree with `base_tree` that adds `checkpoints/<size>` and points `checkpoint` at the same blob, a
  commit whose only parent is the commit read, then `PATCH /git/refs/heads/<branch>` with
  `force: false`. The entry and the copy change together or not at all; nothing is ever deleted
  or rewritten.
- **The ref is the compare-and-swap.** Every check (`check_update`, the head copy, an existing
  entry at the new size) is made against the head as of the exact commit the new one is built
  on. If the branch moved since, the fast-forward check fails (`422`) and the publish is refused
  with `MirrorRefusal::HeadMoved`; an unanswered ref update is a retryable error.
- **The head, at a constant cost per run.** The contract's head is the largest entry. Listing
  `checkpoints/` grows with the mirror, so the Worker keeps a **trusted commit**: a commit at
  which the copy is known to be the largest entry, because the mirror listed it there or made
  it from a trusted commit. When the branch's tip is the trusted commit (every run after the
  Worker's own), the head is the copy, cross-checked byte for byte against
  `checkpoints/<its size>`: three requests, whatever the mirror's size. Otherwise (the first run,
  a commit pushed by someone else, the daily forced rescan) the mirror lists `checkpoints/`
  (failing closed on a truncated listing) and takes the largest entry, as `DirMirror` does.
- **The head copy.** A copy that is missing or an earlier entry (only a foreign commit can leave
  one) is rewritten in one commit (`repair_head`). A copy byte-identical to no entry is never
  overwritten: every write refuses it (`ForeignHeadCopy`, a safety stop).
- **The token** goes only in `Authorization: Bearer`, only to the configured API base; it is
  redacted from every error and never logged.

**The trust boundary.** The trusted commit lives in the state bucket, trusted like the
configuration. A forged one matters only if it names the branch's tip, and a tip that a listing
would judge differently takes a commit on the branch too; at such a tip a run can at most take an
earlier entry as the head (a stale copy that is its own entry) or miss a larger entry with no copy,
and still publishes only a checkpoint proven to extend the head it read. Mirroring a fork that
way would also take the log key: everything a Cloudflare account compromise gives, which can
already push a forged commit with the token (SPEC §7.3, §21). The daily forced rescan lists again,
and `rpl-publisher check-mirror` audits every entry.

A steady-state run costs about ten GitHub requests (three to read the head, one to re-read the
ref, one to check the new entry's path, the base tree, the blob, the tree, the commit and the ref
update), independent of the number of mirrored checkpoints.

**Limit:** GitHub truncates a tree listing at 100 000 entries or 7 MB. `history()` (audits) and
the untrusted-commit path fail closed past it. Audit a large mirror from a clone with
`rpl-publisher check-mirror`.

## The state bucket

A dedicated R2 bucket (binding `publisher_state`), never the log's public tile bucket. Keys
under `state_prefix` (default `rpl-publisher/`):

| Key | Holds |
|---|---|
| `scan-state` | the seal scan's saved state (`rpl-seal-scan-state/v1`) |
| `stopped` | **the safety latch**: when set, the error that set it |
| `mirror-tip` | the mirror's trusted commit |
| `consecutive-failures` | failed runs in a row |
| `last-full-scan` | the UTC day of the last completed forced rescan |

The bucket is **trusted like the configuration**: whoever can rewrite `scan-state` can make a
resumed scan count what a full scan wouldn't. Keep it private to the Worker.

## The safety latch and the operator alert

A **safety** error (`ErrorClass::Safety`: a fork or rollback against the mirror or the saved
scan, a scan alarm, a seal record that doesn't count, a bad receipt, a head copy no publish wrote)
or a failed rescan audit writes `<prefix>stopped` with the error and logs `SAFETY STOP` at error
level. Every later trigger reads it first and only logs `STOPPED` at error level. **Clear it only
after resolving the cause**, by deleting the object:
`wrangler r2 object delete <bucket>/<prefix>stopped` (with `--remote` in production).

Any other failure (transient, refused, mirror, configuration such as a missing secret) is logged at
warning level, counted in `consecutive-failures`, and retried by the next trigger; from
`alert_after_failures` (3) in a row the line is `ALERT` at error level.

**Page on any error-level line from this Worker** (Workers Logs or Logpush). They are exactly:
`SAFETY STOP`, `STOPPED`, `ALERT: N consecutive failed runs` (with `P_seal` = 10 min and
`P_mmd` = 60 min, three failures leave about half of `P_mmd` to act), and `ALERT: the state
bucket can't be read`.

Overlapping triggers (a run longer than `P_seal`) are safe: the mirror's compare-and-swap lets
one publish win, and either run saves only a scan state for a checkpoint the mirror holds.

## The daily forced full rescan

The first trigger whose scheduled time is at or after `full_rescan_hour_utc` (03:00 UTC) on a UTC
day not yet recorded in `last-full-scan` ignores the saved scan state (a scan from leaf 0) and the
trusted commit (the mirror lists `checkpoints/` and checks the largest-entry rule). After a
successful run it compares the counted seals of the state saved before it with the fresh scan's,
below the smaller head: they must be identical, as a resumed scan has exactly a full scan's
verdicts, or the run latches. It replaces a MAC on the state. Only a passing rescan records the
day, so a failed one is retried by the next trigger.

**Cost:** the forced rescan reads every entry bundle and verifies every seal record once a day,
so its CPU time and subrequests grow with the log; a production deployment sizes `limits.cpu_ms`
for it and watches its duration.

## Configuration

`config.<DEPLOY_ENV>.json`, embedded by `build.rs` (`RPL_PUBLISHER_CONFIG_FILE` overrides the
path), validated with the publisher's own checks against the genesis, which is the sequencer's
`../rpl-log-worker/genesis.<DEPLOY_ENV>.bin` (`RPL_GENESIS_FILE` overrides it), so both Workers
of one environment are built against the same genesis.

```jsonc
{
    "log_url": "https://log.example",              // https, or http to a loopback host
    "origin": "log.example/rpl",                   // the genesis's origin
    "mirror": {
        "api_base": "https://api.github.com",      // https only (loopback http: TEST-ONLY builds)
        "owner": "<owner>",
        "repo": "<mirror repository>",
        "branch": "main"                           // must exist, with at least one commit
    },
    "authorities": [ { "name": "<as in P_tsa_list>", "url": "http://..." } ],
    "options": {},                                 // rpl_publisher::Options, each optional
    "state_prefix": "rpl-publisher/",
    "full_rescan_hour_utc": 3,
    "alert_after_failures": 3,
    "test_only_fake_github": false                 // TEST-ONLY; refused without the feature
}
```

Secrets (`wrangler secret put`): `SEAL_TOKEN` (the sequencer's `POST /seal` and
`POST /seal/nudge`) and `GITHUB_TOKEN` (the mirror's push token).

## GitHub settings (for the CTO to apply)

**The push token** is a fine-grained personal access token of a dedicated machine account with
the repository's **Write** role (not Maintain or Admin):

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
  (`tests/common/fake_github.rs`: content-addressed objects, `base_tree`, and a real
  fast-forward compare-and-swap on the ref): one commit per publish in the mirror format; the
  constant cost at the trusted commit (no listing, the same request count at every mirror size);
  a lost compare-and-swap (`HeadMoved`, nothing written) and a stale `previous`; `SizeTaken`, and
  an existing identical entry kept; a foreign head copy refused and never overwritten (also with a
  forged trusted commit); a stale or missing copy repaired in one commit; a truncated listing
  failing closed; corruption in `checkpoints/`; the token absent from every error and debug
  output, including errors that quote it; a ref update without an answer. Whole triggers against
  `rpl-publisher`'s offline sequencer: a seal, then a resumed run without listing, then idle; a
  safety stop setting the latch, the latch blocking every later run with no request, and runs
  resuming once it is deleted; transient failures counted and alerting at the threshold; a
  missing secret; an unreadable bucket; the forced rescan passing its audit, then catching a
  rewritten scan state; a forced rescan that can't read the saved state, retried; the core and
  `check_mirror` over the GitHub mirror.
- `tests/e2e.rs` (ignored; `scripts/e2e.sh`): the Worker under `wrangler dev` against the local
  sequencer: a seal lands as one commit; the next trigger resumes from the R2 state with no
  listing; an idle trigger writes nothing; a tampered head copy stops with the latch set; the
  latch blocks the next trigger with no request at all; the operator's recovery (the copy put
  back, the latch deleted) resumes sealing.

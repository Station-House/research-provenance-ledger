# Deploying the log and its seal publisher

The operator's runbook for the Research Provenance Ledger's first deployment (SPEC D61): the
sequencer Worker (`crates/rpl-log-worker`) and the seal publisher Worker
(`crates/rpl-publisher-worker`), first on **staging**, then on **production**. Run the steps in
order, in one shell (step 0 sets its variables), with your own `wrangler` login. Nothing in this
repository deploys anything by itself.

Steps that create or change something outside your machine are marked:

- **[CF: creates]** / **[CF: changes]** / **[CF: deletes]**: a Cloudflare resource;
- **[GH: creates]** / **[GH: changes]**: a GitHub resource;
- **[repo: commit]**: a commit to this repository (through a pull request, as usual).

Everything else only reads (`curl`, `git clone`, the local CLIs).

## The two environments

| | Staging | Production |
|---|---|---|
| Purpose | a separate, disposable log for smoke tests | the ledger's log |
| Origin | `rpl-staging.stationhouse.ai/log` | `rpl.stationhouse.ai/log` |
| Served at (Custom Domain) | `https://rpl-staging.stationhouse.ai` | `https://rpl.stationhouse.ai` |
| Genesis (`crates/rpl-log-worker/`) | `genesis.staging.bin` (from `genesis.staging.json`) | `genesis.production.bin` (from `genesis.production.json`), approved by the CTO on 2026-12-10 |
| Genesis pin (entry 0's leaf hash) | `2303a4437df71eb9b845049de689f7ea9a11f55d326816cf2a3128bfef03608f` | `f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893` |
| Log keys | its own throwaway active and standby keys | the active key (an encrypted offline backup the CTO holds) and the offline standby key (D61) |
| Sequencer Worker | `rpl-log-staging` | `rpl-log` |
| Tile bucket (R2, binding `public_<name>`) | `rpl-log-tiles-staging` | `rpl-log-tiles` |
| Dedup cache (KV, binding `cache_<name>`) | created in step S2 | created in step P2 |
| Publisher Worker (cron `*/10 * * * *`) | `rpl-publisher-staging` | `rpl-publisher` |
| Publisher state bucket (R2, private) | `rpl-publisher-state-staging` | `rpl-publisher-state` |
| Checkpoint mirror (GitHub, branch `main`) | `Station-House/rpl-checkpoints-staging` | `Station-House/rpl-checkpoints` |
| `SUBMIT_TOKEN` | set (smoke tests append entries) | **unset**: `POST /add-entry` fails closed; production appends no record entries yet |

Both pin the same six timestamp authorities, with the same CA pins, `P_k_tsa = 3`, no witnesses
and the timestamp-authority bootstrap. D61's values: `P_batch` 5 s (`p_batch_millis`),
`P_seal` 10 min (the cron), `P_seal_max` 15 min, `P_mmd` 60 min (`p_mmd_millis`), `P_k_tsa` 3.
The configuration values and why each was chosen are at the end of this document.

**Never, on a deployed log:** rename the Worker, change `name` in its `config.<env>.json`, remove
a Durable Object class or its binding, delete the Worker (`wrangler delete`), or delete the tile
bucket or its objects. The Sequencer is a Durable Object named by the config's `name` inside the
Worker's namespace, and its storage holds the log's committed state: any of these starts a new,
empty log or destroys the old one, and a log that grows again from an older state can sign two
different trees of one size (equivocation).

## 0. Once, before either environment

1. **Decide the location** (before step S1; it can't be changed afterwards). The Durable Objects
   (`location_hint` in `config.<env>.json`, honoured when the object is first created) and the
   R2 buckets (`--location`, honoured when the bucket is first created) are placed in the same
   region, `enam` (eastern North America), so each sequencing round's R2 writes stay local. To
   choose another region, change `location_hint` in both `config.staging.json` and
   `config.production.json` **[repo: commit]** and use the same value below.
2. **Tools.** Rust stable with the `wasm32-unknown-unknown` target, `worker-build` 0.8.5
   (`cargo install --locked worker-build@0.8.5`), Node, `git`, `curl`, `openssl`, `xxd`, `age`
   (production key only). Then the repository's pinned wrangler and the operator CLIs:

   ```sh
   export REPO="$(git rev-parse --show-toplevel)"     # in a checkout of the commit to deploy
   (cd "$REPO/crates/rpl-log-worker" && npm ci)
   export WR="$REPO/crates/rpl-log-worker/node_modules/.bin/wrangler"
   wlog() { "$WR" --cwd "$REPO/crates/rpl-log-worker" "$@"; }        # the sequencer's config
   wpub() { "$WR" --cwd "$REPO/crates/rpl-publisher-worker" "$@"; }  # the publisher's config
   (cd "$REPO" && cargo build --release -p rpl-ops -p rpl-publisher --features rpl-publisher/native)
   export RPL_PUBLISHER="$REPO/target/release/rpl-publisher"
   ```

   `wlog` and `wpub` run the pinned wrangler as if started in that Worker's directory, so it
   reads that Worker's `wrangler.jsonc` and runs its build there. Run the bucket and KV commands
   with plain `"$WR"` from the repository root, which has no `wrangler.jsonc`.

3. **Account.** The account that holds the `stationhouse.ai` zone (Workers Paid plan: the
   CPU limits below exceed the free plan's). Log in and select it; the repository has no account
   ID:

   ```sh
   "$WR" login
   export CLOUDFLARE_ACCOUNT_ID=<the account's ID>
   "$WR" whoami
   ```

   The zone must have **no DNS record** yet for `rpl-staging.stationhouse.ai` or
   `rpl.stationhouse.ai`: deploying creates each Custom Domain's record and certificate.
4. **A private directory for secrets**, outside the repository, kept for the bootstrap runbooks
   (`STATE_HMAC_KEY` is needed again later):

   ```sh
   umask 077
   export SECRETS=<a directory of your choosing>; mkdir -p "$SECRETS"; chmod 700 "$SECRETS"
   ```

5. **The mirror repositories** exist (public, one README commit on `main`, a ruleset on `main`
   with deletion and force-push blocked and no bypass actors). The Worker's first run needs a
   mirror with no checkpoint in it; the README is fine.
6. **The GitHub push tokens.** For each mirror, a fine-grained personal access token of the
   dedicated machine account (the repository's **Write** role): resource owner `Station-House`,
   **only** that mirror repository, **Contents: Read and write** and nothing else, with an
   expiry and a calendar reminder to rotate it (`wpub secret put GITHUB_TOKEN -e <env>`) before
   it lapses **[GH: creates]**. Keep the two tokens apart: staging's never reaches production.
   See `crates/rpl-publisher-worker/README.md` ("GitHub settings").

## Staging

```sh
cd "$REPO"
export LOG=https://rpl-staging.stationhouse.ai
```

### S1. Buckets

**[CF: creates]** the log's tile bucket and the publisher's state bucket, both private (no
public access, no `r2.dev` URL, no custom domain on either):

```sh
"$WR" r2 bucket create rpl-log-tiles-staging --location enam
"$WR" r2 bucket create rpl-publisher-state-staging --location enam
"$WR" r2 bucket dev-url get rpl-log-tiles-staging         # must say it is disabled
"$WR" r2 bucket dev-url get rpl-publisher-state-staging   # must say it is disabled
```

Clients never read the buckets directly: they read through the log Worker's `GET` routes (see
"What is public" below).

### S2. The dedup cache, and its ID in the repository

**[CF: creates]** the KV namespace:

```sh
"$WR" kv namespace create rpl-log-dedup-staging
```

It prints the namespace's `id`. **[repo: commit]** put it in place of
`REPLACE_WITH_STAGING_KV_ID` in `crates/rpl-log-worker/wrangler.jsonc` (a KV namespace ID isn't a
secret) and commit it; deploy from that commit. Until then `build.rs` refuses every staging build
of the sequencer, so `wrangler deploy -e staging` stops before uploading anything.

### S3. Secrets, generated locally

```sh
openssl rand -hex 32 | tr -d '\n' > "$SECRETS/staging-seal-token"
openssl rand -hex 32 | tr -d '\n' > "$SECRETS/staging-submit-token"
openssl rand -hex 32 > "$SECRETS/staging-state-hmac-key"
printf 'Authorization: Bearer %s\n' "$(cat "$SECRETS/staging-seal-token")" > "$SECRETS/staging-seal.header"
printf 'Authorization: Bearer %s\n' "$(cat "$SECRETS/staging-submit-token")" > "$SECRETS/staging-submit.header"
```

The tokens are written without a newline: the Workers compare them byte for byte. (The HMAC key's
one trailing newline is dropped by both the Worker and the CLI.) `curl -H @file` keeps them off
the command line.

The staging log keys are the two files `rpl-ops keygen --origin rpl-staging.stationhouse.ai/log`
wrote when the staging genesis was built (the active and the standby key, mode 0600, outside the
repository). They are throwaway keys: never the production keys, never in git.

### S4. Deploy the log

**[CF: creates]** the Worker `rpl-log-staging`, its Durable Object classes (migration `v1`) and
the Custom Domain `rpl-staging.stationhouse.ai` (its DNS record and certificate):

```sh
wlog deploy -e staging
curl -sS -o /dev/null -w '%{http_code}\n' "$LOG/checkpoint"        # 404: no log yet
curl -sS -o /dev/null -w '%{http_code}\n' -X POST --data-binary x "$LOG/add-entry"   # 401
```

With no secret set, every gate fails closed and nothing has touched the Sequencer.

### S5. The log's secrets

**[CF: changes]** (each `secret put` deploys a new version of the Worker):

```sh
wlog secret put LOG_SIGNING_KEY -e staging < <the staging active key file>
wlog secret put SEAL_TOKEN -e staging < "$SECRETS/staging-seal-token"
wlog secret put SUBMIT_TOKEN -e staging < "$SECRETS/staging-submit-token"
wlog secret list -e staging          # LOG_SIGNING_KEY, SEAL_TOKEN, SUBMIT_TOKEN
```

### S6. Start the log (genesis only) and check entry 0

> **Needs `rpl-log-worker`'s `POST /init` (a separate pull request) merged first**, and the
> staging sequencer deployed (S4) from a commit that has it. Without it nothing but a first
> `POST /add-entry` starts the log; production has no `SUBMIT_TOKEN`, and staging starts the
> same way as production so that its first seal rehearses production's.

The Sequencer creates the log, queues the genesis as the pool's first entry and starts its
`P_batch` alarm only once it is initialized. **[CF: changes]** initialize it with the operator's
token (idempotent: a repeat call changes nothing):

```sh
curl -fsS -X POST -H @"$SECRETS/staging-seal.header" "$LOG/init" -w '\n%{http_code}\n'
#   200, with the checkpoint's current size (0 until the first round has sequenced the genesis)
sleep 10                                          # at least one P_batch round (5 s)
curl -fsS "$LOG/checkpoint"
```

The checkpoint's first line is `rpl-staging.stationhouse.ai/log`, its second the size `1`, and
its third the root, which for a tree of one leaf is that leaf's hash: the staging pin in base64,
`IwOkQ333Hrm4RQSd5on36poR9V0yaBbPKjEov+8DYI8=`. Then check that leaf 0 is the committed genesis
and its leaf hash the pin:

```sh
curl -fsS "$LOG/tile/0/000.p/1" | xxd -p -c 32
#   2303a4437df71eb9b845049de689f7ea9a11f55d326816cf2a3128bfef03608f
G="$REPO/crates/rpl-log-worker/genesis.staging.bin"
curl -fsS "$LOG/tile/entries/000.p/1" | tail -c +3 | cmp - "$G" && echo 'leaf 0 is the staging genesis'
```

(An entry bundle is each entry's two-byte big-endian length, then its bytes.) Nothing else is
appended until the publisher's first seal (S8) and the smoke test (S9).

### S7. Deploy the publisher, then its secrets

**[CF: creates]** the Worker `rpl-publisher-staging` and its cron; no route:

```sh
wpub deploy -e staging
```

**[CF: changes]** right after it (a trigger that fires first fails on the missing secrets and
counts one failure, which the next successful run resets):

```sh
wpub secret put SEAL_TOKEN -e staging < "$SECRETS/staging-seal-token"
wpub secret put STATE_HMAC_KEY -e staging < "$SECRETS/staging-state-hmac-key"
wpub secret put GITHUB_TOKEN -e staging    # paste staging's push token at the prompt
wpub secret list -e staging   # GITHUB_TOKEN, SEAL_TOKEN, STATE_HMAC_KEY
```

`SEAL_TOKEN` is the same value as the log's.

### S8. Verify the first seal and its mirror commit

The cron runs at every tenth minute (UTC). Watch one run:

```sh
wpub tail -e staging --format pretty
```

**[GH: changes]** (by the Worker): as production's will, the first run seals the tree of size 1
(the genesis alone), the sequencer appends the seal record as leaf 1, and the Worker commits one
mirror entry, `checkpoints/00000000000000000002` (the checkpoint of size 2 that covers the
record), plus the head copy `checkpoint`. Check the mirror and
the Worker's state, read-only:

```sh
git clone https://github.com/Station-House/rpl-checkpoints-staging "$SECRETS/mirror-staging"
git -C "$SECRETS/mirror-staging" log --stat --oneline
"$WR" r2 object get rpl-publisher-state-staging/rpl-publisher/mirror-tip --remote --pipe | head -1
"$WR" r2 object get rpl-publisher-state-staging/rpl-publisher/stopped --remote --pipe   # must not exist
```

Then re-verify the whole mirror against the log with the CLI. Its configuration
(`$SECRETS/publisher-staging.toml`; relative paths are relative to this file, so use absolute
ones):

```toml
log_url = "https://rpl-staging.stationhouse.ai"
origin = "rpl-staging.stationhouse.ai/log"
genesis_file = "<repository>/crates/rpl-log-worker/genesis.staging.bin"
mirror_dir = "<$SECRETS>/mirror-staging"

[options]
tile_concurrency = 6

[[authority]]
name = "digicert"
url = "http://timestamp.digicert.com"
[[authority]]
name = "sectigo"
url = "http://timestamp.sectigo.com"
[[authority]]
name = "globalsign"
url = "http://timestamp.globalsign.com/tsa/r6advanced1"
[[authority]]
name = "microsoft"
url = "http://timestamp.acs.microsoft.com"
[[authority]]
name = "certum"
url = "http://time.certum.pl"
[[authority]]
name = "identrust"
url = "http://timestamp.identrust.com"
```

```sh
"$RPL_PUBLISHER" check-mirror --config "$SECRETS/publisher-staging.toml"
echo "exit $?"     # 0: every mirrored checkpoint verifies, each covers a counted seal record
```

(`check-mirror` only reads, and needs no seal token.)

### S9. Smoke test

**[CF: changes]** append a few entries:

```sh
for i in 1 2 3; do
  curl -fsS -X POST -H @"$SECRETS/staging-submit.header" \
    --data-binary "rpl staging smoke $i $(date -u +%FT%TZ)" "$LOG/add-entry" \
    -D - -o "$SECRETS/staging-receipt-$i" | grep -i '^rpl-leaf-index'
done
curl -fsS "$LOG/receipt/2" | cmp - "$SECRETS/staging-receipt-1" && echo 'receipt served again'
```

Each answers within `P_batch` (5 s) with a receipt; the first is leaf 2 (leaf 1 is the first
seal record), and `GET /receipt/2` serves the same bytes again. After the next cron run (at most 10 minutes),
**[GH: changes]** (by the Worker) the mirror has a second entry above the first:

```sh
git -C "$SECRETS/mirror-staging" pull --ff-only
git -C "$SECRETS/mirror-staging" log --stat --oneline
"$RPL_PUBLISHER" check-mirror --config "$SECRETS/publisher-staging.toml"
echo "exit $?"     # 0, with two seals
```

A run with nothing new to seal is idle: it asks no authority and writes nothing (the mirror
doesn't move). Check in the Worker's logs that no line is at error level (`SAFETY STOP`,
`STOPPED`, `ALERT`).

### S10. Optional: rehearse the stop and the failover on staging

- The latch: write it, watch the next run log `STOPPED`, then clear it with the README's
  runbook (`crates/rpl-publisher-worker/README.md`, "Clearing the latch").
- The failover (SPEC D61): `wlog secret put LOG_SIGNING_KEY -e staging < <the staging standby
  key file>`, append an entry, check that the next seal is mirrored and
  `check-mirror` passes; then put the active key back.

## Production

Production differs from staging in three ways: its log key comes from the CTO's encrypted
backup, `SUBMIT_TOKEN` stays unset, and so nothing but the genesis and seal records is appended.

```sh
export LOG=https://rpl.stationhouse.ai
```

### P1. Buckets

**[CF: creates]**, both private:

```sh
"$WR" r2 bucket create rpl-log-tiles --location enam
"$WR" r2 bucket create rpl-publisher-state --location enam
"$WR" r2 bucket dev-url get rpl-log-tiles          # disabled
"$WR" r2 bucket dev-url get rpl-publisher-state    # disabled
```

### P2. The dedup cache, and its ID in the repository

**[CF: creates]** `"$WR" kv namespace create rpl-log-dedup-production`; **[repo: commit]** its
`id` in place of `REPLACE_WITH_PRODUCTION_KV_ID` in `crates/rpl-log-worker/wrangler.jsonc`, and
deploy from that commit (until then every production build of the sequencer refuses).

### P3. Secrets, generated locally

```sh
openssl rand -hex 32 | tr -d '\n' > "$SECRETS/production-seal-token"
openssl rand -hex 32 > "$SECRETS/production-state-hmac-key"
printf 'Authorization: Bearer %s\n' "$(cat "$SECRETS/production-seal-token")" > "$SECRETS/production-seal.header"
```

No `SUBMIT_TOKEN`. Never reuse a staging value.

### P4. Deploy the log, then its secrets

**[CF: creates]** the Worker `rpl-log`, its Durable Object classes and the Custom Domain
`rpl.stationhouse.ai`:

```sh
wlog deploy -e production
curl -sS -o /dev/null -w '%{http_code}\n' "$LOG/checkpoint"        # 404: no log yet
```

**[CF: changes]** the log key straight from its age-encrypted backup into the secret, never
through a file or the shell's history (age asks for the passphrase on the terminal):

```sh
age -d -i <your age identity> <the active key's backup>.age | wlog secret put LOG_SIGNING_KEY -e production
wlog secret put SEAL_TOKEN -e production < "$SECRETS/production-seal-token"
wlog secret list -e production      # exactly LOG_SIGNING_KEY and SEAL_TOKEN: no SUBMIT_TOKEN
curl -sS -o /dev/null -w '%{http_code}\n' -X POST --data-binary x "$LOG/add-entry"   # 401
```

### P5. Start the log (genesis only) and check entry 0

> **Needs `rpl-log-worker`'s `POST /init` (a separate pull request) merged first**, and the
> production sequencer deployed from a commit that has it. Without it nothing but a first
> `POST /add-entry` starts the log, and production has no `SUBMIT_TOKEN`: don't work around it by
> setting one and appending an entry (production appends no record entries yet).

**[CF: changes]** initialize the Sequencer with the operator's token (idempotent):

```sh
curl -fsS -X POST -H @"$SECRETS/production-seal.header" "$LOG/init" -w '\n%{http_code}\n'
#   200, with the checkpoint's current size (0 until the first round has sequenced the genesis)
sleep 10                                          # at least one P_batch round (5 s)
curl -fsS "$LOG/checkpoint"
```

The checkpoint is `rpl.stationhouse.ai/log`, size `1`, and its root is the genesis's leaf hash,
the production pin in base64, `9+OzLXEK9Jq8ov3RXK6yL4eJNG4Qg5xHOgd8kOIC2JM=` (for a tree of one
leaf the root is that leaf's hash). Then leaf 0 must be the approved genesis, and its leaf hash
the pin:

```sh
curl -fsS "$LOG/tile/0/000.p/1" | xxd -p -c 32
#   f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893
G="$REPO/crates/rpl-log-worker/genesis.production.bin"
curl -fsS "$LOG/tile/entries/000.p/1" | tail -c +3 | cmp - "$G" && echo 'leaf 0 is the approved genesis'
```

### P6. Deploy the publisher, then its secrets

**[CF: creates]** the Worker `rpl-publisher` and its cron, then at once **[CF: changes]** its
secrets:

```sh
wpub deploy -e production
wpub secret put SEAL_TOKEN -e production < "$SECRETS/production-seal-token"
wpub secret put STATE_HMAC_KEY -e production < "$SECRETS/production-state-hmac-key"
wpub secret put GITHUB_TOKEN -e production   # paste production's push token
wpub secret list -e production
```

Keep `$SECRETS/production-state-hmac-key` (mode 0600, and backed up as the CTO's other keys are):
the bootstrap runbook needs it.

### P7. Verify the first seal and its mirror commit

The publisher seals a log that holds only the genesis: entry 0 isn't a seal record, so it counts
as pending (`crates/rpl-publisher/src/seal.rs`, step 5), and
`crates/rpl-publisher/tests/offline.rs` (`the_first_run_seals_the_genesis`) checks that the first
run's seal is of size 1. So the first run after P6 **[GH: changes]** (by the Worker) seals the
tree of size 1, the sequencer appends the seal record as leaf 1, and the mirror gets one commit
adding `checkpoints/00000000000000000002` (the checkpoint of size 2 that covers the record) and
`checkpoint`. Later runs are idle until entries are appended: the only entry past the seal is the
seal record itself.

```sh
wpub tail -e production --format pretty      # one run: sealed, mirrored
git clone https://github.com/Station-House/rpl-checkpoints "$SECRETS/mirror-production"
git -C "$SECRETS/mirror-production" log --stat --oneline
```

and `check-mirror` with `$SECRETS/publisher-production.toml`, the staging file with
`log_url = "https://rpl.stationhouse.ai"`, `origin = "rpl.stationhouse.ai/log"`, the production
genesis and the production clone; exit `0`.

### P8. Alerts

Page on any error-level line from either Worker (Workers Logs is on for both;
`crates/rpl-publisher-worker/README.md` lists the publisher's lines). Workers Logs stores and
queries; it doesn't page by itself, so route the error lines to whatever pages you (a Logpush job
to the alerting system, or a Tail Worker) **[CF: creates]**.

## Stopping, and rolling back

- **Stop the publisher (the latch).** **[CF: changes]** The next trigger reads it first and stops
  before any request to the log, an authority or GitHub:

  ```sh
  printf 'operator stop: %s\n' '<reason>' \
    | "$WR" r2 object put rpl-publisher-state/rpl-publisher/stopped --pipe --remote
  ```

  It logs `STOPPED` at error level on every trigger. Clear it only with the README's runbook
  ("Clearing the latch": read it, check the mirror with `check-mirror`, resolve, bootstrap if
  needed, then delete it). For staging, use the `-staging` bucket.
- **Disable the cron** (no trigger at all). **[CF: changes]** Set `"crons": []` in the
  environment's `triggers` in a local, uncommitted copy of
  `crates/rpl-publisher-worker/wrangler.jsonc` and run `wpub triggers deploy -e production`, or
  delete the trigger in the dashboard (the Worker's Settings, Triggers). Re-enable with the
  committed file (`git checkout` it), then `wpub triggers deploy -e production`. While the cron is off nothing seals;
  receipted entries pass `P_mmd` after 60 minutes.
- **Stop appends.** **[CF: changes]** `wlog secret delete SUBMIT_TOKEN -e <env>` (production
  has none) closes `POST /add-entry`; deleting the log's `SEAL_TOKEN` closes `/seal` and
  `/seal/nudge` (the publisher's runs then fail and page).
- **Stop signing.** **[CF: changes]** `wlog secret delete LOG_SIGNING_KEY -e <env>` restarts the
  Worker without a key: the Sequencer refuses to start and signs nothing, while the `GET` routes
  keep serving what is in the bucket. Putting the same key back resumes from the stored state.
- **Roll back the code.** **[CF: changes]** `wlog deployments list -e <env>`, then
  `wlog rollback <version id> -e <env>` (`wpub` for the publisher). Only to a version built from the same
  `config.<env>.json` `name` and the same genesis; the Durable Objects' storage isn't rolled
  back, and mustn't be.
- **A log key lost or a crash after a failover:** `crates/rpl-log-worker/README.md` ("Several
  genesis log keys, and failover", and its runbook). A compromised key needs a new log and
  genesis (SPEC §21).

## Tearing staging down (staging only)

Staging is disposable. **[CF: deletes]** in this order, and never with `-e production`:
`wpub delete -e staging` (the publisher), `wlog delete -e staging` (the log:
this destroys its Durable Objects, so the staging log), then empty and delete
`rpl-log-tiles-staging` and `rpl-publisher-state-staging`, delete the KV namespace, and revoke
staging's GitHub token **[GH: changes]**. The mirror repository stays (its ruleset blocks
deleting `main`).

## What is public

- **The log's read path is its Worker**, at the Custom Domain, with no authentication:
  `GET /checkpoint` (the latest batch checkpoint, `no-store`), `GET /tile/...` (`tlog-tiles` hash
  tiles and entry bundles, canonical paths only), `GET /receipt/<index>` and
  `GET /receipt-batch/<first index, 20 digits>` (immutable, `max-age=604800`), each with
  `Access-Control-Allow-Origin: *` (`crates/rpl-log-worker/src/frontend.rs`, `serve_object`).
  The Worker reads them from the tile bucket, so **the bucket itself stays private**: public
  bucket access would add a second read path that bypasses the Worker's path checks and headers,
  and serves nothing the Worker doesn't.
- **Writes are gated:** `POST /add-entry` by `SUBMIT_TOKEN` (unset in production), `POST /seal`,
  `/seal/nudge` and `/init` (once merged) by `SEAL_TOKEN`; each fails closed when its secret is
  unset.
- **Seals are public on GitHub:** the mirror repositories are public; relying parties verify
  each mirrored checkpoint against the genesis (SPEC §7.3).
- **The publisher's state bucket is private** and only the publisher Worker is bound to it; its
  objects are authenticated with `STATE_HMAC_KEY` anyway (D64). The publisher has no route and no
  `fetch` handler.
- **The publisher reaches the log over HTTPS at the Custom Domain**, with a plain `fetch`: a
  Worker on a Custom Domain accepts same-zone `fetch` from another Worker without a service
  binding (Cloudflare's Custom Domains documentation, "Worker to Worker communication"; a Worker
  on a route or `workers.dev` would need one). The publisher's `fetch` follows no redirect.
  Same-zone subrequests skip the target hostname's WAF rules, so the log relies on its tokens,
  never on WAF rules, to gate writes.

## The configuration values

Every value in `config.staging.json` and `config.production.json` of both Workers, and in
`wrangler.jsonc`. Staging and production are identical except for names, origins, URLs, buckets,
the KV namespace and the mirror.

### The sequencer (`crates/rpl-log-worker/config.<env>.json`)

| Field | Value | Why |
|---|---|---|
| `name` | `staging`, `production` | names the Durable Objects and the bindings `public_<name>` and `cache_<name>`; fixed for the log's life |
| `origin` | `rpl-staging.stationhouse.ai/log`, `rpl.stationhouse.ai/log` | must equal the genesis's (build.rs and a unit test check it) |
| `logging_level` | `info` | records each seal record and nudge appended and the Sequencer's start-up; about 17 000 rounds a day, within Workers Logs' allowance |
| `p_mmd_millis` | `3600000` | `P_mmd` = 60 min (D61) |
| `p_batch_millis` | `5000` | `P_batch` = 5 s (D61), the README's production floor: a non-empty round signs twice (about 0.6 s in wasm) |
| `max_sequence_skips` | `0` | every round closes, so a receipt comes back within `P_batch`; skipping would delay receipts to save partial tiles a low-volume log hardly makes |
| `sequence_skip_threshold_millis` | `null` | unused without skips |
| `max_entry_size` | `65535` | the `tlog-tiles` maximum; a seal record with six tokens is about 54.4 KB and must fit (SPEC Appendix A) |
| `num_batchers` | `0` | submissions go straight to the Sequencer: the substrate-first log takes no record entries, and batchers add a hop and turn a full pool's `429` into a `503`. Revisit at high submission rates |
| `max_batch_entries` | `256` | unused with no batchers; Azul's default (validated positive) |
| `batch_timeout_millis` | `100` | unused with no batchers; Azul's default |
| `clean_interval_secs` | `600` | the Cleaner deletes partial tiles superseded by full ones; one run cleans up to about 127 000 entries (Azul), so every 10 minutes keeps up with about 200 entries a second, far above this log's rate, at a tenth of the default's R2 operations |
| `location_hint` | `enam` | the Durable Objects next to the buckets (step 0.1); honoured at creation only |
| `test_only_hooks` | `false` | never in a deployed build (build.rs refuses the hooks' feature outside `dev`) |

### The publisher (`crates/rpl-publisher-worker/config.<env>.json`)

| Field | Value | Why |
|---|---|---|
| `log_url` | `https://rpl-staging.stationhouse.ai`, `https://rpl.stationhouse.ai` | the log's Custom Domain; `https://` because `SEAL_TOKEN` travels to it (build.rs refuses anything else outside `dev`) |
| `origin` | as the log's | must equal the genesis's |
| `mirror` | `https://api.github.com`, `Station-House`, `rpl-checkpoints-staging` / `rpl-checkpoints`, `main` | D61's public GitHub mirror; the only API base build.rs accepts outside `dev` |
| `authorities` | digicert `http://timestamp.digicert.com`, sectigo `http://timestamp.sectigo.com`, globalsign `http://timestamp.globalsign.com/tsa/r6advanced1`, microsoft `http://timestamp.acs.microsoft.com`, certum `http://time.certum.pl`, identrust `http://timestamp.identrust.com` | D61's six, in genesis order; plain HTTP is normal for RFC 3161 (tokens are signed, carry the request's nonce, and are verified under the genesis's CA pins); the publisher accepts `http://` authority URLs (`rpl-publisher`'s `check_url`; the build checks them) |
| `options.tsa_timeout_ms` | `10000` | per authority, all asked at once; the default |
| `options.http_timeout_ms` | `30000` | per request to the log, and the backstop on every fetch; the default |
| `options.poll_interval_ms`, `poll_attempts` | `1000`, `60` | the wait for a checkpoint covering the record: 60 s, twelve `P_batch` rounds; the defaults |
| `options.max_entry_size` | `65535` | must equal the sequencer's `max_entry_size` (the record's budget) |
| `options.tile_concurrency` | `6` | the Workers runtime runs at most six outgoing connections per invocation; more would only queue behind them and spend the backstop timeout waiting |
| `state_prefix` | `rpl-publisher/` | the default; each environment has its own bucket |
| `audit` | `4096`, `64`, `128`, `24`, `6` | SPEC Appendix A (D64): entries, seal records and tile fetches per step; the cycle budget's floor and the stall timer, in hours |
| `alert_after_failures` | `3` | SPEC Appendix A: with `P_seal` 10 min and `P_mmd` 60 min, about half of `P_mmd` is left to act |
| `test_only_fake_github` | `false` | never outside `dev` (build.rs refuses it) |

### `wrangler.jsonc`

| Setting | Value | Why |
|---|---|---|
| Worker names | `rpl-log-staging`, `rpl-log`, `rpl-publisher-staging`, `rpl-publisher` | one Worker per role and environment |
| `workers_dev`, `preview_urls` | `false` | no `workers.dev` or preview URL: the log answers only at its Custom Domain, the publisher nowhere |
| Log `routes` | the Custom Domain | the log is the hostname's origin, reachable by the publisher's same-zone `fetch` |
| Publisher `triggers.crons` | `*/10 * * * *` | `P_seal` = 10 min (D61), within `P_seal_max` = 15 min; the Worker's `STEP_INTERVAL_MS` assumes it |
| Log `limits.cpu_ms` | `30000` | the heaviest request is a seal (up to six token verifications and one code-1 signature, about 0.3 s in wasm) and the heaviest alarm a round signing twice; 30 s (the paid plan's default, stated) is wide headroom |
| Publisher `limits.cpu_ms` | `60000` | one run is a seal (token verifications, a scan of the entries since the saved state) plus one audit step (at most 64 seal records, each a composite verification of about 0.6 ms in wasm and up to six token and issuing-CA verifications, and 4096 entries): a few seconds; 60 s is about tenfold headroom under the 5 min ceiling. Waiting on fetches isn't CPU; the cron's wall-clock limit is 15 min |
| `observability.enabled` | `true` | Workers Logs keeps the error-level lines the alerts depend on |
| Buckets | `rpl-log-tiles-staging`, `rpl-log-tiles`; `rpl-publisher-state-staging`, `rpl-publisher-state` | the log's tile bucket, and the publisher's dedicated private bucket (never the tile bucket) |
| KV | `REPLACE_WITH_<ENV>_KV_ID` until steps S2 and P2 | known only once created; `build.rs` refuses that environment's build while it is a placeholder |
| Durable Objects, migration | `Sequencer`, `Batcher`, `Cleaner`; `v1` | as `dev`; never removed on a deployed log |
| Build | `DEPLOY_ENV=<env> worker-build --release` | embeds `config.<env>.json` and `genesis.<env>.bin`; no feature, so no TEST-ONLY code |

# Deploying the log and its seal publisher

The operator's runbook for the Research Provenance Ledger's first deployment (SPEC D61): the
sequencer Worker (`crates/rpl-log-worker`), the seal publisher Worker
(`crates/rpl-publisher-worker`) and the alert Tail Worker that pages for both, first on
**staging**, then on **production**. Run the steps in order, in one shell (step 0 sets its
variables and functions), with your own `wrangler` and `cf` logins. Nothing in this repository
deploys anything by itself.

Steps that create or change something outside your machine are marked:

- **[CF: creates]** / **[CF: changes]** / **[CF: deletes]**: a Cloudflare resource;
- **[CF: zone]**: a setting of the whole `stationhouse.ai` zone, which other services share:
  **needs the CTO's go** before it is applied;
- **[GH: creates]** / **[GH: changes]**: a GitHub resource;
- **[Slack: creates]**: a Slack resource;
- **[HC: creates]**: a check on the outside heartbeat service (Healthchecks.io, P10);
- **[repo: commit]**: a commit to this repository (through a pull request, as usual).

Everything else only reads (`curl`, `git clone`, the local CLIs, `get` and `list` commands).

## The two environments

| | Staging | Production |
|---|---|---|
| Purpose | a separate, disposable log for smoke tests | the ledger's log |
| Origin | `rpl-staging.stationhouse.ai/log` | `rpl.stationhouse.ai/log` |
| Served at (Custom Domain) | `https://rpl-staging.stationhouse.ai` | `https://rpl.stationhouse.ai` |
| Genesis (`crates/rpl-log-worker/`) | `genesis.staging.bin` (from `genesis.staging.json`) | `genesis.production.bin` (from `genesis.production.json`), approved by the CTO on 2026-12-10 |
| Genesis pin (entry 0's leaf hash) | `2303a4437df71eb9b845049de689f7ea9a11f55d326816cf2a3128bfef03608f` | `f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893` |
| Log keys | its own throwaway active and standby keys | the active key (an encrypted offline backup the CTO holds) and the offline standby key (D61) |
| Region (Durable Objects and buckets) | `wnam` | `wnam` |
| Alert Tail Worker | `rpl-alert-staging` | `rpl-alert` |
| Sequencer Worker | `rpl-log-staging` | `rpl-log` |
| Tile bucket (R2, binding `public_<name>`) | `rpl-log-tiles-staging` | `rpl-log-tiles` |
| Dedup cache (KV, binding `cache_<name>`) | created in step S2 | created in step P2 |
| Publisher Worker (cron `*/10 * * * *`) | `rpl-publisher-staging` | `rpl-publisher` |
| Publisher state bucket (R2, private) | `rpl-publisher-state-staging` | `rpl-publisher-state` |
| Checkpoint mirror (GitHub, branch `main`) | `Station-House/rpl-checkpoints-staging` | `Station-House/rpl-checkpoints` |
| `SUBMIT_TOKEN` | set (smoke tests append entries) | **unset**: `POST /add-entry` fails closed; records come only through `POST /add-record` ("Deploying records to production") |

Both pin the same six timestamp authorities, with the same CA pins, `P_k_tsa = 3`, no witnesses
and the timestamp-authority bootstrap. D61's values: `P_batch` 5 s (`p_batch_millis`),
`P_seal` 10 min (the cron), `P_seal_max` 15 min, `P_mmd` 60 min (`p_mmd_millis`), `P_k_tsa` 3.
The configuration values and why each was chosen are at the end of this document.

**Never, on a deployed log:** rename the Worker, change `name` in its `config.<env>.json`, change
a `bucket_name` in its `wrangler.jsonc`, remove a Durable Object class or its binding, delete the
Worker (`wrangler delete`), or delete the tile bucket or its objects. The Sequencer is a Durable
Object named by the config's `name` inside the Worker's namespace, and its storage holds the
log's committed state, while the tile bucket holds the tiles and checkpoints the Sequencer has
published: any of these starts a new, empty log, points the log at an empty bucket, or destroys
the old log, and a log that grows again from an older state can sign two different trees of one
size (equivocation).

**Irreversible once created:** the region of the Durable Objects and of the buckets, the
buckets' names (an R2 bucket can't be renamed; a new name is a new, empty bucket), the Workers'
names and the account they live in. Check each against this document before the step that
creates it.

## 0. Once, before either environment

1. **The region: `wnam` (western North America), decided by the CTO on 2026-12-10.** The Durable
   Objects (`location_hint` in `crates/rpl-log-worker/config.<env>.json`, honoured when the
   object is first created) and the R2 buckets (`--location`, honoured when the bucket is first
   created) are placed in the same region, so each sequencing round's R2 writes stay local. It
   **can't be changed afterwards**: a Durable Object stays where it was created, and a bucket
   can't be moved or renamed. Every `r2 bucket create` below says `--location wnam`; a unit test
   checks that both configs say `"location_hint": "wnam"`.
2. **Tools.** Rust stable with the `wasm32-unknown-unknown` target, `worker-build` 0.8.5
   (`cargo install --locked worker-build@0.8.5`), Node, `git`, `curl`, `openssl`, `xxd`, `age`
   (production key only), the `cf` CLI (the zone steps) and `gh` (one repository secret and one repository variable). Then
   the repository's pinned wrangler and the operator CLIs:

   ```sh
   set -o pipefail   # a pipeline fails if any command in it fails (`age -d | ...`, `curl | ...`)
   unset RPL_CONFIG_FILE RPL_PUBLISHER_CONFIG_FILE RPL_GENESIS_FILE   # local development only
   export REPO="$(git rev-parse --show-toplevel)"     # in a checkout of the commit to deploy
   (cd "$REPO/crates/rpl-log-worker" && npm ci)
   export WR="$REPO/crates/rpl-log-worker/node_modules/.bin/wrangler"
   acct()   { : "${CLOUDFLARE_ACCOUNT_ID:?export CLOUDFLARE_ACCOUNT_ID first (step 0.3)}"; }
   wr()     { acct && "$WR" "$@"; }                                          # buckets, KV, objects
   wlog()   { acct && "$WR" --cwd "$REPO/crates/rpl-log-worker" "$@"; }      # the sequencer
   wpub()   { acct && "$WR" --cwd "$REPO/crates/rpl-publisher-worker" "$@"; }  # the publisher
   walert() { acct && "$WR" --cwd "$REPO/crates/rpl-alert-worker" "$@"; }    # the alert Worker
   (cd "$REPO" && cargo build --release -p rpl-ops -p rpl-publisher --features rpl-publisher/native)
   export RPL_PUBLISHER="$REPO/target/release/rpl-publisher"
   ```

   `wlog`, `wpub` and `walert` run the pinned wrangler as if started in that Worker's directory,
   so it reads that Worker's `wrangler.jsonc` and runs its build there; `wr` runs it from
   wherever you are (run it from the repository root, which has no `wrangler.jsonc`). All four
   refuse to run until `CLOUDFLARE_ACCOUNT_ID` is set (step 0.3). `walert`'s directory is
   `crates/rpl-alert-worker`, the alert Worker, which ships in the same pull request as this
   runbook's alerting steps. The `staging` and `production` builds refuse to run while `RPL_CONFIG_FILE`,
   `RPL_PUBLISHER_CONFIG_FILE` or `RPL_GENESIS_FILE` is set (local development's overrides), so
   the `unset` above is also enforced.

3. **The account: the corporate account that holds the `stationhouse.ai` zone** (Workers Paid
   plan: the CPU limits below exceed the free plan's). Your login may also see other accounts (a
   personal one, say); **never deploy into any of them**. The repository has no account ID; find
   it from the zone:

   ```sh
   "$WR" login
   cf zones list --name stationhouse.ai     # the zone; its account's ID is account.id
   export CLOUDFLARE_ACCOUNT_ID=<that account ID>
   "$WR" whoami                              # that account is listed among yours
   ```

   **Export it in every shell before every step** (a new terminal starts without it, and
   `wr`/`wlog`/`wpub`/`walert` refuse to run without it); wrangler then never asks which account
   to use, and never picks another. Check it with `echo "$CLOUDFLARE_ACCOUNT_ID"` against
   `cf zones list` whenever in doubt.

   The zone must have **no DNS record** yet for `rpl-staging.stationhouse.ai` or
   `rpl.stationhouse.ai`: deploying creates each Custom Domain's record and certificate.
4. **A private directory for secrets**, outside the repository, kept for the bootstrap runbooks
   (`STATE_HMAC_KEY` is needed again later). Give an absolute path, so `$SECRETS` means the same
   directory after any `cd` and in the CLI's configuration files below:

   ```sh
   umask 077
   export SECRETS=<an absolute path of your choosing>; mkdir -p "$SECRETS"; chmod 700 "$SECRETS"
   ```

5. **The mirror repositories** exist (public, one README commit on `main`, a ruleset on `main`
   with deletion and force-push blocked and no bypass actors). The Worker's first run needs a
   mirror with no checkpoint in it; the README is fine.
6. **The GitHub push tokens.** For each mirror, a fine-grained personal access token (for the
   first deployment, decided by the CTO on 2026-12-11, one of the CTO's own account; later a
   dedicated machine account or, preferably, one GitHub App per environment, which needs the
   publisher to mint installation tokens): resource owner `Station-House`,
   **only** that mirror repository, **Contents: Read and write** and nothing else (a
   fine-grained token gets only the permissions ticked on it, whatever its account's own role,
   and the mirror's ruleset has no bypass actors, so an owner's token can't force-push or delete
   either; the mirror commits show that account as their author), with an expiry and a calendar reminder to rotate it (`wpub secret put GITHUB_TOKEN -e <env>`) before
   it lapses **[GH: creates]**. Keep the two tokens apart: staging's never reaches production.
   See `crates/rpl-publisher-worker/README.md` ("GitHub settings").
7. **The zone rule for the two log hostnames** **[CF: zone]**, before the first log is deployed
   (S5). Researchers' tools, monitors, the freshness check and `rpl-publisher check-mirror` are
   automated `GET` clients; a zone-wide challenge (Security Level, I'm Under Attack) or Browser
   Integrity Check (which blocks requests with missing or suspicious headers, such as no
   `User-Agent`) would answer them with a challenge page or a `403` instead of the log. The log's
   reads are public and its writes are gated by tokens, so these checks protect nothing on its
   two hostnames. One **WAF custom rule** (phase `http_request_firewall_custom`) with the **Skip**
   action, matching **only** `rpl.stationhouse.ai` and `rpl-staging.stationhouse.ai`, skips the
   Security Level and Browser Integrity Check products for them (including I'm Under Attack
   mode, should the zone ever turn it on); the rest of the zone is unchanged, and nothing else
   is skipped: DDoS protection, the Free Managed Ruleset, the zone's other custom rules and any
   rate-limiting rule still apply. **Bot Fight Mode is already off on the zone** (checked below, read-only); keep it off,
   since it can't be scoped to hostnames.

   (Why not a configuration rule with `"security_level": "off"`: on the zone's Free plan the API
   refuses it, `not entitled to use the config rule security level off`. The plan goes no lower
   than `essentially_off`, which still challenges the worst-reputation IPs, such as some datacenter
   ranges automated readers run from. The Skip rule skips Security Level entirely, which is what
   `off` would do, and uses one of the Free plan's five custom rules.)

   First, read-only:

   ```sh
   cf bot-management get --zone stationhouse.ai          # fight_mode: false (Bot Fight Mode off)
   cf zones settings get security_level --zone stationhouse.ai   # the zone's own: unchanged by the rule
   cf zones settings get browser_check --zone stationhouse.ai    # the zone's own: unchanged by the rule
   cf rulesets entrypoint get http_request_firewall_custom --zone stationhouse.ai
   #   the zone's custom rules: a ruleset (note its id), or "not found" if it has none
   ```

   The rule (not a secret; written where the other files are). Its expression names the two
   hostnames exactly (`http.host` is the full host, so no other subdomain matches; `lower()`
   because the comparison is case-sensitive and a client may send a mixed-case `Host`); its
   logging is off (a Skip rule logs by default), so every read of the log doesn't become a
   Security Event:

   ```sh
   cat > "$SECRETS/rpl-skip-rule.json" <<'EOF'
   {
     "ref": "rpl_log_hosts_skip_sl_bic",
     "description": "RPL log hostnames: public reads, token-gated writes; skip Security Level and Browser Integrity Check",
     "expression": "lower(http.host) in {\"rpl.stationhouse.ai\" \"rpl-staging.stationhouse.ai\"}",
     "action": "skip",
     "action_parameters": { "products": ["securityLevel", "bic"] },
     "logging": { "enabled": false },
     "enabled": true
   }
   EOF
   ```

   **With the CTO's go**, apply it in one of two ways, depending on the read above. Each command
   takes `--validate-only` first, which checks the request without applying it.

   - The zone already has a `http_request_firewall_custom` ruleset: check it has fewer than five
     rules (the Free plan's limit), then add the rule at its **start**, so that an earlier Skip
     rule that skips the remaining custom rules can't stop evaluation before it. (Its position
     doesn't exempt the two hostnames from the other custom rules: a rule that blocks or
     challenges them still applies, before or after it.)

     ```sh
     cf rulesets rules create <the ruleset's id> --zone stationhouse.ai \
       --body "$(jq '. + {position: {before: ""}}' "$SECRETS/rpl-skip-rule.json")"
     ```

   - It has none: create it with this one rule. Read it again right before (still "not found"):

     ```sh
     cf rulesets entrypoint update http_request_firewall_custom --zone stationhouse.ai \
       --body "{\"rules\": [$(cat "$SECRETS/rpl-skip-rule.json")]}"
     ```

     **Never** run `entrypoint update` on an existing ruleset: it replaces all of its rules.

   Verify, read-only: `cf rulesets entrypoint get http_request_firewall_custom --zone
   stationhouse.ai` lists the rule with that expression and those two products, enabled, and
   nothing else in it changed; once a log is deployed (S5, P5), a request without a
   `User-Agent` reaches the log rather than a `403` (see there).
8. **Alerts: two Slack webhooks and the freshness check's secret.** Paging is a Tail Worker per
   environment (`rpl-alert-staging`, `rpl-alert`, `crates/rpl-alert-worker`) that posts the RPL
   Workers' alert lines to Slack, and a scheduled GitHub Actions workflow in this repository,
   `.github/workflows/rpl-freshness.yml`, that pages when the production log is unreachable or
   leaves an entry unsealed for 30 minutes (`EARLY_PAGE_MINUTES`, so while `P_mmd` = 60 min can
   still be met), so an outage of the Workers or of the cron still pages; its scheduled runs
   also post a weekly heartbeat (Mondays, the first run from 09:00 UTC), so a schedule that
   stopped shows up as a missing post. Both ship in the same pull request as these steps. The CTO
   creates Slack **incoming webhooks** **[Slack: creates]**: one for a **staging** channel and
   one for a **production** channel, or, as for the first deployment (the CTO, 2026-12-11), **one
   webhook for both**, posting to one channel; every message names its environment
   (`[RPL staging]`, `[RPL production]`). Each URL (it starts with
   `https://hooks.slack.com/services/`; neither the alert Worker nor the freshness check posts to
   any other) is a secret: keep it out of files, history and chat, and paste it at each prompt
   below. Staging's goes only into `rpl-alert-staging` (S4); production's into `rpl-alert` (P4)
   and into the repository secret the workflow reads, here. **[GH: changes]** that secret
   (production's webhook: the workflow posts to production's channel only, and runs staging
   checks as dry runs); its schedule stays off until P9:

   ```sh
   gh secret set RPL_SLACK_WEBHOOK_URL --repo Station-House/research-provenance-ledger
   #   paste the PRODUCTION webhook URL at the prompt
   gh secret list --repo Station-House/research-provenance-ledger     # RPL_SLACK_WEBHOOK_URL
   ```

   `docs/ALERTING.md` is the alerting design: what pages, the de-duplication, the freshness rule
   and its own deploy order. Where it and this runbook differ, stop and reconcile them before
   going on.

## Staging

```sh
cd "$REPO"
export LOG=https://rpl-staging.stationhouse.ai
```

### S1. Buckets

**[CF: creates]** the log's tile bucket and the publisher's state bucket, both private (no
public access, no `r2.dev` URL, no custom domain on either). Their names and region are final
(step 0.1): an R2 bucket can't be renamed or moved.

```sh
wr r2 bucket create rpl-log-tiles-staging --location wnam
wr r2 bucket create rpl-publisher-state-staging --location wnam
wr r2 bucket dev-url get rpl-log-tiles-staging         # must say it is disabled
wr r2 bucket dev-url get rpl-publisher-state-staging   # must say it is disabled
```

Clients never read the buckets directly: they read through the log Worker's `GET` routes (see
"What is public" below).

### S2. The dedup cache, and its ID in the repository

**[CF: creates]** the KV namespace:

```sh
wr kv namespace create rpl-log-dedup-staging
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
printf 'Authorization: Bearer %s\n' "$(cat "$SECRETS/staging-submit-token")" > "$SECRETS/staging-submit.header"
```

The tokens are written without a newline: the Workers compare them byte for byte. (The HMAC key's
one trailing newline is dropped by both the Worker and the CLI.) `curl -H @file` keeps them off
the command line.

The staging log keys are the two files `rpl-ops keygen --origin rpl-staging.stationhouse.ai/log`
wrote when the staging genesis was built (the active and the standby key, mode 0600, outside the
repository). They are throwaway keys: never the production keys, never in git.

### S4. Deploy the alert Worker

> The alert Worker (`crates/rpl-alert-worker`) ships in the same pull request as these steps,
> so a checkout that has this runbook has it.

The log and the publisher name `rpl-alert-staging` as their Tail Worker (`tail_consumers` in
their `wrangler.jsonc`), so it is deployed first: a producer can't be deployed naming a Tail
Worker that doesn't exist yet. **[CF: creates]** the Worker (no route, no `workers.dev` URL) and
its one Durable Object class (`AlertState`, the de-duplication state, created by its migration
`v1`; nothing to create beforehand: no KV, no bucket), then at once **[CF: changes]** its secret:

```sh
walert deploy -e staging
walert secret put SLACK_WEBHOOK_URL -e staging     # paste the STAGING webhook URL
walert secret list -e staging                       # SLACK_WEBHOOK_URL
```

`crates/rpl-alert-worker/README.md` says what it posts and how it de-duplicates; S11 checks
that staged alerts reach the staging channel.

### S5. Deploy the log

Before it: the zone rule of step 0.7 is in place (`cf rulesets entrypoint get
http_request_firewall_custom --zone stationhouse.ai`, read-only).

**[CF: creates]** the Worker `rpl-log-staging`, its Durable Object classes (migration `v1`) and
the Custom Domain `rpl-staging.stationhouse.ai` (its DNS record and certificate):

```sh
wlog deploy -e staging
curl -sS -o /dev/null -w '%{http_code}\n' "$LOG/checkpoint"        # 404: no log yet
curl -sS -o /dev/null -w '%{http_code}\n' -A '' "$LOG/checkpoint"  # 404 too, never 403 (step 0.7)
curl -sS -o /dev/null -w '%{http_code}\n' -X POST --data-binary x "$LOG/add-entry"   # 401
```

On the first deploy the Custom Domain's DNS record and certificate can take a minute or so: until
then `curl` fails to connect or to verify the certificate. Wait 30 to 60 seconds and repeat; any
answer from the Worker (the `404` above) means the domain is live.

With no secret set, every gate fails closed and nothing has touched the Sequencer.

### S6. The log's secrets

**[CF: changes]** (each `secret put` deploys a new version of the Worker):

```sh
wlog secret put LOG_SIGNING_KEY -e staging < <the staging active key file>
wlog secret put SEAL_TOKEN -e staging < "$SECRETS/staging-seal-token"
wlog secret put SUBMIT_TOKEN -e staging < "$SECRETS/staging-submit-token"
wlog secret list -e staging          # LOG_SIGNING_KEY, SEAL_TOKEN, SUBMIT_TOKEN
```

### S7. Start the log (genesis only) and check entry 0

> **Needs `rpl-log-worker` 0.4.2 (`sequencer-v0.4.2`) or later**, which added `POST /init`:
> deploy the staging sequencer (S5) from a commit that includes it. Without it nothing but a
> first `POST /add-entry` starts the log; production has no `SUBMIT_TOKEN`, and staging starts
> the same way as production so that its first seal rehearses production's.

The Sequencer creates the log, queues the genesis as the pool's first entry and starts its
`P_batch` alarm only once it is initialized. **[CF: changes]** initialize it with the operator's
token (idempotent: a repeat call changes nothing). As in `crates/rpl-log-worker/README.md`
("Runbook: the first start"), `-i` prints the status line and the header reaches curl on its
standard input (`-K -`; `printf` is a shell builtin), so the token never appears in a process's
arguments:

```sh
printf 'header = "Authorization: Bearer %s"\n' "$(cat "$SECRETS/staging-seal-token")" |
    curl -sS -i -X POST -K - "$LOG/init"
#   HTTP 200 and `initializing: checkpoint size 0` (or `initialized: checkpoint size 1` if the
#   first round has already run); a 503 means the sequencer couldn't initialize (the README)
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

(An entry bundle is each entry's two-byte big-endian length, then its bytes. With step 0.2's
`pipefail`, a failed `curl` fails the whole pipeline instead of handing `xxd` or `cmp` an empty
input.) Nothing else is appended until the publisher's first seal (S9) and the smoke test (S10).

### S8. Deploy the publisher, then its secrets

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

### S9. Verify the first seal and its mirror commit

The cron runs at every tenth minute (UTC). Watch one run:

```sh
wpub tail -e staging --format pretty
```

**[GH: changes]** (by the Worker): as production's will, the first run seals the tree of size 1
(the genesis alone), the sequencer appends the seal record as leaf 1, and the Worker commits one
mirror entry, `checkpoints/00000000000000000002` (the checkpoint of size 2 that covers the
record), plus the head copy `checkpoint`. Check the mirror and the Worker's state, read-only:

```sh
git clone https://github.com/Station-House/rpl-checkpoints-staging "$SECRETS/mirror-staging"
git -C "$SECRETS/mirror-staging" log --stat --oneline
git -C "$SECRETS/mirror-staging" rev-parse HEAD
wr r2 object get rpl-publisher-state-staging/rpl-publisher/mirror-tip --remote --pipe
#   four lines: rpl-publisher-state/v1 <tag>, rpl-publisher-mirror-tip/v1, the commit, the size:
#   the commit must be the rev-parse above, and the size 2
wr r2 object get rpl-publisher-state-staging/rpl-publisher/stopped --remote --pipe   # must not exist
```

(The mirror tip isn't secret: its first line is an HMAC tag over the rest, which proves nothing
without `STATE_HMAC_KEY`.)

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

### S10. Smoke test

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
seal record), and `GET /receipt/2` serves the same bytes again. After the next cron run (at most
10 minutes), **[GH: changes]** (by the Worker) the mirror has a second entry above the first:

```sh
git -C "$SECRETS/mirror-staging" pull --ff-only
git -C "$SECRETS/mirror-staging" log --stat --oneline
"$RPL_PUBLISHER" check-mirror --config "$SECRETS/publisher-staging.toml"
echo "exit $?"     # 0, with two seals
```

A run with nothing new to seal is idle: it asks no authority and writes nothing (the mirror
doesn't move). Check in the Worker's logs that no line is at error level (`SAFETY STOP`,
`STOPPED`, `ALERT`), and that the channel got no alert.

### S11. Alerts, end to end

First the alert Worker's own test (`crates/rpl-alert-worker/README.md`, "Testing an alert end
to end in staging"). **[CF: changes]** set the staging publisher's latch:

```sh
printf 'operator alert test: %s\n' "$(date -u +%FT%TZ)" \
  | wr r2 object put rpl-publisher-state-staging/rpl-publisher/stopped --pipe --remote
```

Within 10 minutes the next run logs `STOPPED` and the **staging** channel gets a `FIRING`
message for `rpl-publisher-staging` quoting it (`STOPPED` is a critical kind: never held back by
the alert Worker's hourly rate cap). **[CF: changes]** remove the test latch (it was set by hand,
for this test only, so the README's "Clearing the latch" investigation isn't needed):

```sh
wr r2 object delete rpl-publisher-state-staging/rpl-publisher/stopped --remote
```

The next clean run posts `CLEARED`. Staging seals nothing for those one or two runs.

Then a real `ALERT` line. **[CF: changes]** take the publisher's seal token away, so its runs
fail:

```sh
wpub secret delete SEAL_TOKEN -e staging
```

Each run now fails, and the third in a row (`alert_after_failures` = 3, so within 30 minutes)
logs `ALERT: 3 consecutive failed runs ...` at error level. **Check that it reaches the staging
Slack channel** through `rpl-alert-staging`, with the environment (staging), the Worker and the
line. (The freshness check doesn't run for staging on a schedule, so it posts nothing here.)
Then put the token back; the next run succeeds and resets the count:

```sh
wpub secret put SEAL_TOKEN -e staging < "$SECRETS/staging-seal-token"
```

The alert Worker de-duplicates: an alert that repeats on every run posts once, not every 10
minutes (its README gives the rule). If the staging channel stays silent, check the alert Worker's own
logs (`walert tail -e staging --format pretty`) before going on: production's paging is the same
code.

### S12. Optional: rehearse the stop and the failover on staging

- The latch, cleared the production way: write it, watch the next run log `STOPPED` (the
  staging channel gets it, as in S11), then clear it with the README's runbook
  (`crates/rpl-publisher-worker/README.md`, "Clearing the latch").
- The failover (SPEC D61): `wlog secret put LOG_SIGNING_KEY -e staging < <the staging standby
  key file>`, then **wait about five minutes** (see the note below), check that the checkpoint
  is now signed by the standby key, append an entry, check that the next seal is mirrored and
  `check-mirror` passes; then put the active key back, and wait and check the same way.

  **The key changes about five minutes after `secret put`, not at once** (rehearsed on staging,
  2026-12-11: both switches took effect 5 min 5 s later). Each `secret put` deploys a new
  version, but Cloudflare defers a code update for an active Durable Object by up to 300 s by
  default (`code_update_strategy` `deferred`), and the Sequencer is never idle long enough to
  hibernate (its `P_batch` alarm), so it keeps running the old version, with the old key, until
  the deferral ends; then it resets, loads the log and logs the warning `the stored checkpoint is
  signed by genesis log key <n>, not the active key (LOG_SIGNING_KEY): a failover`. The same
  holds for the Sequencer's other secrets. Until then the old key keeps signing, which is
  harmless for a lost key. To see which key signs, compare the checkpoint's signature line's key
  ID with each key's:

  ```sh
  curl -fsS "$LOG/checkpoint" | awk '/^— /{print $3}' |
      while read -r s; do printf '%s' "$s" | base64 -d | head -c 4 | xxd -p; done
  #   one of these is the log key's (the others are Azul's grease and timestamp lines); each key's:
  python3 -c 'import sys,hashlib,base64,re; o=sys.argv[1]; pk=base64.b64decode(re.search(r"public_key: (\S+)",open(sys.argv[2]).read()).group(1)); print(hashlib.sha256(o.encode()+b"\n\xffstationhouse.ai/rpl/composite-v1/1\n"+pk).hexdigest()[:8])' \
      rpl-staging.stationhouse.ai/log <the key's .pub.txt>
  ```

## Production

Production differs from staging in three ways: its log key comes from the CTO's encrypted
backup, `SUBMIT_TOKEN` stays unset, and so nothing but the genesis and seal records is appended.
Check `echo "$CLOUDFLARE_ACCOUNT_ID"` once more (step 0.3): production goes into the account that
holds the `stationhouse.ai` zone, and no other.

```sh
export LOG=https://rpl.stationhouse.ai
```

### P1. Buckets

**[CF: creates]**, both private, in `wnam`; names and region are final (step 0.1):

```sh
wr r2 bucket create rpl-log-tiles --location wnam
wr r2 bucket create rpl-publisher-state --location wnam
wr r2 bucket dev-url get rpl-log-tiles          # disabled
wr r2 bucket dev-url get rpl-publisher-state    # disabled
```

### P2. The dedup cache, and its ID in the repository

**[CF: creates]** `wr kv namespace create rpl-log-dedup-production`; **[repo: commit]** its
`id` in place of `REPLACE_WITH_PRODUCTION_KV_ID` in `crates/rpl-log-worker/wrangler.jsonc`, and
deploy from that commit (until then every production build of the sequencer refuses).

### P3. Secrets, generated locally

```sh
openssl rand -hex 32 | tr -d '\n' > "$SECRETS/production-seal-token"
openssl rand -hex 32 > "$SECRETS/production-state-hmac-key"
```

No `SUBMIT_TOKEN`. Never reuse a staging value.

### P4. Deploy the alert Worker

> The alert Worker ships with these steps (as S4). Needs S11's staged alerts seen in the
> staging channel.

**[CF: creates]** `rpl-alert`, then **[CF: changes]** its secret, before the log and the
publisher that name it:

```sh
walert deploy -e production
walert secret put SLACK_WEBHOOK_URL -e production   # paste the PRODUCTION webhook URL
walert secret list -e production                     # SLACK_WEBHOOK_URL
```

### P5. Deploy the log, then its secrets

Before it: the zone rule of step 0.7 is in place (read-only check as in S5).

**[CF: creates]** the Worker `rpl-log`, its Durable Object classes and the Custom Domain
`rpl.stationhouse.ai`:

```sh
wlog deploy -e production
curl -sS -o /dev/null -w '%{http_code}\n' "$LOG/checkpoint"        # 404: no log yet
curl -sS -o /dev/null -w '%{http_code}\n' -A '' "$LOG/checkpoint"  # 404 too, never 403 (step 0.7)
```

As in S5, the new Custom Domain's DNS record and certificate can take 30 to 60 seconds; repeat
the `curl` until the Worker answers.

**[CF: changes]** the log key straight from its age-encrypted backup into the secret, never
through a file or the shell's history. Step 0.2's `set -o pipefail` must be on in this shell
(`set -o | grep pipefail` says `on`), so that a failing `age` (a wrong passphrase, a mistyped
path) fails the pipeline visibly:

```sh
age -d -i <your age identity> <the active key's backup>.age | wlog secret put LOG_SIGNING_KEY -e production
echo "exit $?"     # 0; anything else: age or wrangler failed, so put the key again
wlog secret put SEAL_TOKEN -e production < "$SECRETS/production-seal-token"
wlog secret list -e production      # exactly LOG_SIGNING_KEY and SEAL_TOKEN: no SUBMIT_TOKEN
curl -sS -o /dev/null -w '%{http_code}\n' -X POST --data-binary x "$LOG/add-entry"   # 401
```

age asks for the passphrase on the terminal. If the backup was encrypted with a passphrase
directly (`age -p`) rather than to an identity, **omit `-i <your age identity>`**. Even if a
failed `age` left an empty or wrong secret, the Sequencer refuses to start with a key that isn't
one of the genesis's log keys (`crates/rpl-log-worker/README.md`, "Startup checks"), so it never
signs with it; P6 would show it.

### P6. Start the log (genesis only) and check entry 0

> **Needs `rpl-log-worker` 0.4.2 (`sequencer-v0.4.2`) or later**, which added `POST /init`:
> deploy the production sequencer (P5) from a commit that includes it. Without it nothing but a
> first `POST /add-entry` starts the log, and production has no `SUBMIT_TOKEN`: don't work
> around it by setting one and appending an entry (production appends no record entries yet).

**[CF: changes]** initialize the Sequencer with the operator's token (idempotent; as in S7):

```sh
printf 'header = "Authorization: Bearer %s"\n' "$(cat "$SECRETS/production-seal-token")" |
    curl -sS -i -X POST -K - "$LOG/init"
#   HTTP 200 and `initializing: checkpoint size 0` (or `initialized: checkpoint size 1`)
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

### P7. Deploy the publisher, then its secrets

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

### P8. Verify the first seal and its mirror commit

The publisher seals a log that holds only the genesis: entry 0 isn't a seal record, so it counts
as pending (`crates/rpl-publisher/src/seal.rs`, step 5), and
`crates/rpl-publisher/tests/offline.rs` (`the_first_run_seals_the_genesis`) checks that the first
run's seal is of size 1. So the first run after P7 **[GH: changes]** (by the Worker) seals the
tree of size 1, the sequencer appends the seal record as leaf 1, and the mirror gets one commit
adding `checkpoints/00000000000000000002` (the checkpoint of size 2 that covers the record) and
`checkpoint`. Later runs are idle until entries are appended: the only entry past the seal is the
seal record itself.

```sh
wpub tail -e production --format pretty      # one run: sealed, mirrored
git clone https://github.com/Station-House/rpl-checkpoints "$SECRETS/mirror-production"
git -C "$SECRETS/mirror-production" log --stat --oneline
git -C "$SECRETS/mirror-production" rev-parse HEAD
wr r2 object get rpl-publisher-state/rpl-publisher/mirror-tip --remote --pipe
#   four lines, as in S9: the commit must be the rev-parse above, and the size 2
wr r2 object get rpl-publisher-state/rpl-publisher/stopped --remote --pipe   # must not exist
```

and `check-mirror` with `$SECRETS/publisher-production.toml`, the staging file with
`log_url = "https://rpl.stationhouse.ai"`, `origin = "rpl.stationhouse.ai/log"`, the production
genesis and the production clone; exit `0`.

### P9. Paging is live

- **The Tail Worker** (`rpl-alert`, P4) receives both production Workers' logs: their
  `wrangler.jsonc` name it in `tail_consumers`. S11 proved the same code on staging; nothing is
  staged on production.
- **The freshness check** (`.github/workflows/rpl-freshness.yml`, production) needs the
  repository secret of step 0.8 (production's webhook). Run it once by hand (the repository's
  Actions tab, "Run workflow", or `gh workflow run rpl-freshness.yml --repo
  Station-House/research-provenance-ledger`) **[GH: changes]**: it passes and posts nothing on a
  healthy log (an idle log is healthy; a manual run never posts the heartbeat). Then
  **[GH: changes]** turn its schedule on:

  ```sh
  gh variable set RPL_FRESHNESS_SCHEDULE --body on --repo Station-House/research-provenance-ledger
  gh variable list --repo Station-House/research-provenance-ledger   # RPL_FRESHNESS_SCHEDULE on
  ```

  The first scheduled run (within 15 minutes, plus GitHub's delay) posts the weekly heartbeat
  ("freshness check alive", it has no state yet) to the production channel, which shows the
  schedule, the secret and the channel work; then every Monday from 09:00 UTC. **If a Monday's
  heartbeat doesn't arrive**, the schedule stopped (GitHub disables scheduled workflows in a
  public repository after 60 days without repository activity, and the workflow's own runs
  don't count): re-enable it in the Actions tab and run it by hand.
- Workers Logs (on for both Workers) keeps every line for queries; it doesn't page by itself.

### P10. The outside heartbeat

Both paging paths above depend on something that can fail silently: the Tail Worker runs on
Cloudflare, and GitHub fires the freshness schedule unreliably (the first deployment saw one
scheduled run in about 25 hours). The publisher (0.2.0 on) therefore pings a check on an outside
dead-man's switch, **Healthchecks.io**, after every completed run, and reports a safety stop at
once to the check's `/fail` endpoint (its README, "The outside heartbeat"); the service pages the
project's integrations when the pings stop or on a `/fail`. The account's project read-write API
key and the integrations are the CTO's.

0. **Before the check exists, the integrations must**: they can be added only in the service's
   web UI, and a check created with `"channels": "*"` gets the integrations that exist **at that
   moment**. Read-only, list them:

   ```sh
   HC_KEY_FILE=...   # the project's read-write API key, a file with mode 0600
   printf 'X-Api-Key: %s\n' "$(cat "$HC_KEY_FILE")" |
     curl -fsS -H @- https://healthchecks.io/api/v3/channels/ | jq '[.channels[] | {name, kind}]'
   #   the Slack integration and email, at least
   ```

1. **[HC: creates]** the check, through the REST API, with the API key read from its file on
   standard input (`-H @-`, so the key never reaches the command line or the shell's history).
   It writes the check's ping URL, a secret, to a file with mode `0600` without printing it:

   ```sh
   (umask 077 && printf 'X-Api-Key: %s\n' "$(cat "$HC_KEY_FILE")" |
     curl -fsS -H @- -H 'Content-Type: application/json' https://healthchecks.io/api/v3/checks/ \
       --data '{"name": "rpl-publisher", "slug": "rpl-publisher", "timeout": 600, "grace": 2400,
                "methods": "POST", "channels": "*", "unique": ["name"]}' |
     jq -r .ping_url > "$SECRETS/production-hc-ping-url")
   grep -c '^https://hc-ping.com/' "$SECRETS/production-hc-ping-url"   # 1
   ```

   Period 10 min (`P_seal`), grace 40 min, `POST` only (a `GET` from a link preview or a crawler
   can't ping it), every integration of the project (`"channels": "*"`). With `"unique"`,
   running it again **updates** the existing check with these fields (overwriting changes made
   in the UI) instead of creating a second one.
2. **[CF: changes]** the secret. On a deployment that already runs the publisher (the first
   deployment, upgraded to 0.2.0), put the secret first, then deploy the new code, so no run logs
   "not set":

   ```sh
   wpub secret put HEALTHCHECK_PING_URL -e production < "$SECRETS/production-hc-ping-url"
   wpub deploy -e production
   wpub secret list -e production   # HEALTHCHECK_PING_URL listed
   ```

   On a fresh deployment, run steps 0 and 1 before P7 and put this secret with P7's others.
3. Verify, read-only: the next run's log ends with `heartbeat: pinged`
   (`wpub tail -e production --format pretty`), and the check is `up` with the integrations:

   ```sh
   printf 'X-Api-Key: %s\n' "$(cat "$HC_KEY_FILE")" |
     curl -fsS -H @- https://healthchecks.io/api/v3/checks/ |
     jq '.checks[] | select(.slug == "rpl-publisher") | {status, last_ping, n_pings, channels}'
   ```

   A new check is `new` until its first ping, and pages only once pings have started and then
   stop (or on a `/fail`).
4. The freshness workflow (P9) stays as it is unless the CTO decides otherwise: it checks the
   log's reachability and unsealed entries from GitHub, which the heartbeat covers only through
   the publisher's runs; with the heartbeat live, a missed GitHub schedule is no longer the only
   outside signal.

## Deploying records to production

Records (`rpl-record/v1`; the first kind, `assessment-commitment/1`) are appended only through the
sequencer's `POST /add-record`, by a writer configured in `config.production.json` (`platform`,
kind `assessment-commitment/1`, context `stationhouse/incident-assessments/pilot-1`) and holding
that writer's bearer token, `WRITER_TOKEN_PLATFORM` (`crates/rpl-log-worker/README.md`,
"Records"; the format is normative in `crates/rpl-tlog/src/record.rs`). The platform's side of
the contract, what it sends and when, is [`docs/RECORDS.md`](RECORDS.md). This section takes
production's sequencer from the deployed `rpl-log-worker` 0.4.3 (`deploy-production-v1`) to
0.6.0, which also brings 0.5.0's external-genesis mode (unused here: RPL's own mode is unchanged
by it). **The CTO gives the go for each step marked [CF: …]** and for R5's smoke record.

```sh
export LOG=https://rpl.stationhouse.ai
```

Every record is **public and permanent**: anything appended to the log stays in it forever and
can be read by anyone (the tiles are public, and every seal is mirrored to a public GitHub
repository). Nothing in a record may ever need removing (SPEC §9).

### R0. The commit to deploy

The tag `sequencer-v0.6.0` on `main`, on the merge commit of the records change
(**[GH: creates]** the tag, pushed after the merge, as the earlier `sequencer-v…` tags were).
Check it out in the deploy checkout, redo step 0.2's setup there (its `npm ci`, the CLIs), and
build the receipt checker:

```sh
git -C "$REPO" fetch --tags
git -C "$REPO" checkout --detach sequencer-v0.6.0
git -C "$REPO" describe --exact-match      # sequencer-v0.6.0
grep '^version' "$REPO/crates/rpl-log-worker/Cargo.toml"   # version = "0.6.0"
(cd "$REPO" && cargo build --release -p rpl-tlog --example open_receipt)
export OPEN_RECEIPT="$REPO/target/release/examples/open_receipt"
```

And before anything changes, the log's state, for R4's comparison:

```sh
curl -fsS "$LOG/checkpoint" > "$SECRETS/production-checkpoint-before-records"
head -2 "$SECRETS/production-checkpoint-before-records"   # rpl.stationhouse.ai/log, the size
git -C "$SECRETS/mirror-production" pull --ff-only        # the mirror as it is now, not as last pulled
"$RPL_PUBLISHER" check-mirror --config "$SECRETS/publisher-production.toml"
echo "exit $?"     # 0
```

### R1. The writer's token, generated locally

32 bytes from the system's CSPRNG, hex, into the production secrets directory (mode `0600`
under step 0.4's `umask 077`), **never printed**, as `SEAL_TOKEN` is (P3):

```sh
openssl rand -hex 32 | tr -d '\n' > "$SECRETS/production-writer-token-platform"
wc -c < "$SECRETS/production-writer-token-platform"         # 64
ls -l "$SECRETS/production-writer-token-platform"           # -rw-------
cmp -s "$SECRETS/production-writer-token-platform" "$SECRETS/production-seal-token" &&
    echo 'SAME AS THE SEAL TOKEN: generate again'           # prints nothing
```

A fresh value, never reused: the Worker refuses a writer token equal to `SEAL_TOKEN`'s or
`SUBMIT_TOKEN`'s value, and a value two writers share (`401`, logged).

### R2. The secret

**[CF: changes]** (each `secret put` deploys a new version of the Worker, still the 0.4.3 code,
which doesn't read this secret):

```sh
wlog secret put WRITER_TOKEN_PLATFORM -e production < "$SECRETS/production-writer-token-platform"
wlog secret list -e production   # LOG_SIGNING_KEY, SEAL_TOKEN, WRITER_TOKEN_PLATFORM; no SUBMIT_TOKEN
```

The front end reads the writer's secret on every request, so a version that has it uses it at
once. The Sequencer Durable Object, though, keeps running the previous version for **about five
minutes** after any new version (S12's note: Cloudflare defers an active Durable Object's code
update by up to 300 s). It doesn't read this secret, but R3's code reaches it on that schedule, so
R4 waits for it.

### R3. Deploy the sequencer 0.6.0

First **[CF: changes]** the alert Worker from the same tag, for its new `IGNORED_KINDS` (its code
is unchanged): production now also ignores `writer token is unset`, which the sequencer logs at
error level on every `POST /add-record` while the writer's secret is unset (R7's "stop records";
otherwise anyone could page the operator then). The platform alerts on its own `401`s instead.

```sh
walert deploy -e production
walert deployments list -e production   # the new version on top
```

Then **[CF: changes]** `rpl-log` from the tag (R0), with `config.production.json`'s writer:

```sh
wlog deploy -e production
wlog deployments list -e production   # the new version on top; note the previous one's ID (R7)
```

As before, the build refuses while a local override or a placeholder is set; it also refuses a
`writers` list that breaks the README's rules. Then **wait at least five
minutes** (R2's note), so the Sequencer runs 0.6.0 too.

### R4. Verify, appending nothing

Read-only and refusals only:

```sh
curl -fsS "$LOG/checkpoint" | head -2         # rpl.stationhouse.ai/log, a size at least R0's
"$RPL_PUBLISHER" check-mirror --config "$SECRETS/publisher-production.toml"
echo "exit $?"     # 0: the log still extends the mirror, the same seals count
curl -sS -o /dev/null -w '%{http_code}\n' -X POST --data-binary x "$LOG/add-record"   # 401: no token
curl -sS -o /dev/null -w '%{http_code}\n' -X POST -H 'Authorization: Bearer wrong' \
    --data-binary x "$LOG/add-record"                                                   # 401
printf 'header = "Authorization: Bearer %s"\n' "$(cat "$SECRETS/production-seal-token")" |
    curl -sS -o /dev/null -w '%{http_code}\n' -X POST -K - --data-binary x "$LOG/add-record"  # 401: SEAL_TOKEN never opens it
curl -sS -o /dev/null -w '%{http_code}\n' -X POST --data-binary x "$LOG/add-entry"    # 401: SUBMIT_TOKEN is unset
```

With the writer's token, one request the Worker must refuse before sequencing anything: a body
that isn't a record (`400`). It can't append, whatever the configuration: the route parses the
body as a record (`Record::from_bytes`) before anything else, sequences only the parsed record's
canonical bytes, and `not a record` doesn't parse.

```sh
wauth() { printf 'header = "Authorization: Bearer %s"\n' "$(cat "$SECRETS/production-writer-token-platform")"; }
wauth | curl -sS -o /dev/null -w '%{http_code}\n' -X POST -K - --data-binary 'not a record' "$LOG/add-record"   # 400
curl -fsS "$LOG/checkpoint" | head -2         # the size hasn't moved because of these
```

**No production probe sends a well-formed record**, not even one the writer isn't allowed (the
`403` case): if the deployed configuration were wrong, it would append a permanent record. The
`403` refusals (another writer, kind or context) are covered by the unit tests and
`crates/rpl-log-worker/scripts/e2e.sh` against the same code.

A `401` with the writer's token means the secret isn't set on the running version: check
`wlog secret list` and wait out R2's five minutes. The Worker's logs (`wlog tail -e production
--format pretty`) show no `writer token is unset (WRITER_TOKEN_PLATFORM, writer platform)` line
once it is.

### R5. The smoke record (the CTO decides whether to run it)

**[CF: changes]**, and **permanent**: this appends one record to the production log. It is
public, readable by anyone forever, and can never be removed. It names the writer `platform`,
the pilot context and the incident slug `rpl-smoke-test`, and its commitment is the SHA-256 of
the fixed public string (ASCII, no newline)

    rpl-smoke-test: the production records deploy, rpl-log-worker 0.6.0

so it commits to nothing secret; it is the test vector `production-smoke-test` in
`crates/rpl-tlog/tests/vectors/record-v1.txt`. Its slug is then **reserved for good**: the
platform must never import an incident named `rpl-smoke-test`, whose count check would see this
commitment (docs/RECORDS.md §1, §6). If the CTO declines, skip to R6 and check the
platform's first real record with the same commands instead (its receipt and its bytes).

```sh
C="$(printf '%s' 'rpl-smoke-test: the production records deploy, rpl-log-worker 0.6.0' | shasum -a 256 | cut -c1-64)"
echo "$C"   # 3f0d692e8c79e788fc5aceb92ac7e6c4ad47f5e8f142126442778ac4bc0d1bd9
printf 'rpl-record/v1\nkind assessment-commitment/1\ntier platform-recorded\nwriter platform\ncontext stationhouse/incident-assessments/pilot-1\nincident rpl-smoke-test\ncommitment-version 1\ncommitment %s\n' \
    "$C" > "$SECRETS/production-smoke-record"
{ printf '\0'; cat "$SECRETS/production-smoke-record"; } | shasum -a 256 | cut -c1-64
#   52414518f69262d60c6295b2b0cc25f9bf4a411ae97be6905b43e4905ab1cbd2 (the vector's leaf hash)
wauth | curl -fsS -X POST -K - --data-binary @"$SECRETS/production-smoke-record" \
    -D - -o "$SECRETS/production-smoke-receipt" "$LOG/add-record" | grep -i '^rpl-leaf-index'
"$OPEN_RECEIPT" "$REPO/crates/rpl-log-worker/genesis.production.bin" \
    "$SECRETS/production-smoke-receipt" "$SECRETS/production-smoke-record"
#   receipt ok: origin rpl.stationhouse.ai/log, genesis pin f7e3b32d…d893, leaf <i>,
#   leaf hash 52414518…cbd2, …; entry: record kind assessment-commitment/1, … writer platform,
#   context stationhouse/incident-assessments/pilot-1, incident rpl-smoke-test, …
curl -fsS "$LOG/receipt/<i>" | cmp - "$SECRETS/production-smoke-receipt" && echo 'receipt served again'
```

The answer comes within `P_batch` (5 s); a `503` with `rpl-leaf-index` means the receipt batch
wasn't readable yet: fetch `GET /receipt/<i>` a moment later. Posting the same bytes again is
harmless (the same leaf and receipt while the dedup cache holds them), but there is no need.

Then **the next seal covers it**: a record is an ordinary entry to the publisher, so its next run
(at most 10 minutes) seals a tree that contains it. In the publisher's log
(`wpub tail -e production --format pretty`) the run says `sealed: size=<S> record_index=<j> …`
with `S` greater than the record's leaf `i`; then:

```sh
git -C "$SECRETS/mirror-production" pull --ff-only
"$RPL_PUBLISHER" check-mirror --config "$SECRETS/publisher-production.toml"
echo "exit $?"     # 0, with one more counted seal than in R0
```

Record it in `docs/DEPLOYMENTS.md` **[repo: commit]**: the tag, the smoke record's leaf index and
leaf hash, the covering seal's size and record index, and the mirror commit.

### R6. The platform's side (the platform session does it; for reference only)

Nothing here is done from this repository. In the platform's own repository and production
environment only (never staging or development):

- the **same token value** as a secret of the platform's Worker, from the file of R1, never
  pasted into a chat, a ticket, a log or a command line;
- a **service binding** to `rpl-log` for the platform's production environment only, for example
  `{ "binding": "RPL_LOG", "service": "rpl-log" }`; the platform posts records through it
  (`env.RPL_LOG.fetch(…)` with `POST /add-record`, the token as `Authorization: Bearer`, the
  record as the body). A service binding stays inside the account: the request reaches
  `rpl-log`'s front end without crossing the public Custom Domain, and the token is still
  checked as for any request.

**The platform isn't deployed with wrangler.** Its infrastructure code (Alchemy) rebuilds each
Worker's secrets from the platform repository's GitHub `production` environment on every
deploy, so a `wrangler secret put` on the platform's Worker would be lost at its next deploy.
Instead, each step with the CTO's go:

1. the token into that environment, from the file:
   `gh secret set <its secret name> --env production < "$SECRETS/production-writer-token-platform"`;
2. the platform's production switch for records turned on (a GitHub `production` variable);
3. the platform's workflow that copies those variables to its Workers' builds run;
4. the platform deployed. The `RPL_LOG` binding is in the platform's infrastructure code, for
   production only and only with the switch on; nobody adds it by hand.

The platform repository's `docs/ci-secrets.md` is the reference for these steps. The
platform's own alerts about records (its `401`s, a reveal it keeps holding) post to the same
Slack channel as the log's, prefixed `platform rpl-anchoring:`.

What the platform sends, when, and how it handles each answer is [`docs/RECORDS.md`](RECORDS.md).

### R7. The publisher is not redeployed; rolling back

- **The publisher stays as deployed** (`rpl-publisher-worker` 0.2.0 on `rpl-tlog` 0.6.0). It needs
  no change for records: its scan reads only seal records, so records are ordinary entries to it,
  sealed like any other. Its **next** redeploy, on `rpl-publisher-worker` 0.2.1 or later
  (`rpl-tlog` 0.7.0), changes the saved scan state's verifier line (`rpl-tlog/0.6.0 rpl-tsa/0.1.2`
  → `rpl-tlog/0.7.0 rpl-tsa/0.1.2`), so it **needs `bootstrap-worker-state` first**
  (`crates/rpl-publisher-worker/README.md`, "A verifier upgrade"): run it with the new
  `rpl-publisher` and upload `scan-state` and `mirror-tip` before deploying, or its first run
  scans from leaf 0 in one invocation.
- **Stop records at once.** **[CF: changes]** `wlog secret delete WRITER_TOKEN_PLATFORM -e
  production`: every `/add-record` is then `401` (the route fails closed). The Worker logs
  `writer token is unset (WRITER_TOKEN_PLATFORM, writer platform)` at error level on each
  attempt, but **it doesn't page**: its kind, `writer token is unset`, is in production's
  `IGNORED_KINDS` (R3), so unauthenticated requests can't page the operator while records are
  stopped. The platform alerts on its own `401`s, so an accidentally unset secret is still seen.
  Records already appended stay in the log. The platform must treat the `401` as "not recorded"
  (docs/RECORDS.md).
- **Roll the code back.** **[CF: changes]** redeploy the previous tag: check out
  `deploy-production-v1` (`rpl-log-worker` 0.4.3) in the deploy checkout and `wlog deploy -e
  production`, or `wlog rollback <the previous version's ID from R3> -e production`. 0.4.3 has no
  `/add-record` (`404`) and doesn't reserve `rpl-record/` on `add-entry`, which is closed anyway
  with no `SUBMIT_TOKEN`. The same `name` and genesis, so the Durable Objects' state carries over
  (never roll it back). Records already appended stay, sealed and readable.

## Stopping, and rolling back

- **Stop the publisher (the latch).** **[CF: changes]** The next trigger reads it first and stops
  before any request to the log, an authority or GitHub:

  ```sh
  printf 'operator stop: %s\n' '<reason>' \
    | wr r2 object put rpl-publisher-state/rpl-publisher/stopped --pipe --remote
  ```

  It logs `STOPPED` at error level on every trigger (the alert Worker posts it), and the outside
  heartbeat's check (P10) pages about 50 minutes after the last completed run: pause the check
  in the service's UI for a planned stop, and resume it after. Clear the latch only
  with the README's runbook ("Clearing the latch": read it, check the mirror with
  `check-mirror`, resolve, bootstrap if needed, then delete it). For staging, use the `-staging`
  bucket.
- **Disable the cron** (no trigger at all). **[CF: changes]** Set `"crons": []` in the
  environment's `triggers` in a local, uncommitted copy of
  `crates/rpl-publisher-worker/wrangler.jsonc` and run `wpub triggers deploy -e production`, or
  delete the trigger in the dashboard (the Worker's Settings, Triggers). Re-enable with the
  committed file (`git checkout` it), then `wpub triggers deploy -e production`. While the cron is
  off nothing seals: the freshness check pages once an entry has been unsealed for 30 minutes
  (`EARLY_PAGE_MINUTES`), the outside heartbeat's check about 50 minutes after the last run
  (pause it for a planned stop), and receipted entries pass `P_mmd` after 60.
- **Stop appends.** **[CF: changes]** `wlog secret delete SUBMIT_TOKEN -e <env>` (production
  has none) closes `POST /add-entry`; deleting `WRITER_TOKEN_PLATFORM` closes `POST /add-record`
  (R7); deleting the log's `SEAL_TOKEN` closes `/seal` and `/seal/nudge` (the publisher's runs
  then fail and page).
- **Stop signing.** **[CF: changes]** `wlog secret delete LOG_SIGNING_KEY -e <env>` restarts the
  Worker without a key: the Sequencer refuses to start and signs nothing, while the `GET` routes
  keep serving what is in the bucket. Putting the same key back resumes from the stored state.
- **Roll back the code.** **[CF: changes]** `wlog deployments list -e <env>`, then
  `wlog rollback <version id> -e <env>` (`wpub` for the publisher). Only to a version built from
  the same `config.<env>.json` `name` and the same genesis; the Durable Objects' storage isn't
  rolled back, and mustn't be.
- **A log key lost or a crash after a failover:** `crates/rpl-log-worker/README.md` ("Several
  genesis log keys, and failover", and its runbook). A compromised key needs a new log and
  genesis (SPEC §21).

## Tearing staging down (staging only)

Staging is disposable. **[CF: deletes]** in this order, and never with `-e production`:
`wpub delete -e staging` (the publisher), `wlog delete -e staging` (the log: this destroys its
Durable Objects, so the staging log), then `walert delete -e staging` (the alert Worker, once
nothing names it as a Tail Worker), then empty and delete `rpl-log-tiles-staging` and
`rpl-publisher-state-staging`, delete the KV namespace and **[repo: commit]** put
`REPLACE_WITH_STAGING_KV_ID` back in `crates/rpl-log-worker/wrangler.jsonc` (so a later staging
build refuses until S2 creates a new one), and revoke staging's GitHub token
**[GH: changes]**. The mirror repository stays (its ruleset blocks deleting `main`). The zone
rule of step 0.7 may keep `rpl-staging.stationhouse.ai` in its expression; it matches nothing
once the hostname is gone. Never reuse that hostname for anything else while the rule names it.

## What is public

- **The log's read path is its Worker**, at the Custom Domain, with no authentication:
  `GET /checkpoint` (the latest batch checkpoint, `no-store`), `GET /tile/...` (`tlog-tiles` hash
  tiles and entry bundles, canonical paths only), `GET /receipt/<index>` and
  `GET /receipt-batch/<first index, 20 digits>` (immutable, `max-age=604800`), each with
  `Access-Control-Allow-Origin: *` (`crates/rpl-log-worker/src/frontend.rs`, `serve_object`).
  The Worker reads them from the tile bucket, so **the bucket itself stays private**: public
  bucket access would add a second read path that bypasses the Worker's path checks and headers,
  and serves nothing the Worker doesn't. The zone rule (step 0.7) keeps automated readers from
  being challenged on the two log hostnames.
- **Writes are gated:** `POST /add-entry` by `SUBMIT_TOKEN` (unset in production), `POST /seal`,
  `/seal/nudge` and `/init` by `SEAL_TOKEN`, and `POST /add-record` by each configured writer's
  own token (`WRITER_TOKEN_PLATFORM`), for that writer's records only; each fails closed when its
  secret is unset. The platform reaches `/add-record` through a service binding (R6); its
  records, like every entry, are public and permanent.
- **Seals are public on GitHub:** the mirror repositories are public; relying parties verify
  each mirrored checkpoint against the genesis (SPEC §7.3).
- **The publisher's state bucket is private** and only the publisher Worker is bound to it; its
  objects are authenticated with `STATE_HMAC_KEY` anyway (D64). The publisher has no route and no
  `fetch` handler; nor has the alert Worker a route.
- **The publisher reaches the log over HTTPS at the Custom Domain**, with a plain `fetch`: a
  Worker on a Custom Domain accepts same-zone `fetch` from another Worker without a service
  binding (Cloudflare's Custom Domains documentation, "Worker to Worker communication"; a Worker
  on a route or `workers.dev` would need one). The publisher's `fetch` follows no redirect.
  Same-zone subrequests skip the target hostname's WAF rules, so the log relies on its tokens,
  never on WAF rules, to gate writes.

## The configuration values

Every value in `config.staging.json` and `config.production.json` of both Workers, and in
`wrangler.jsonc`. Staging and production are identical except for names, origins, URLs, buckets,
the KV namespace, the alert Worker and the mirror.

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
| `location_hint` | `wnam` | the CTO's region (2026-12-10); the Durable Objects next to the buckets, created `--location wnam` (step 0.1), so each round's R2 writes stay local. Honoured at creation only; a unit test pins it |
| `test_only_hooks` | `false` | never in a deployed build (build.rs refuses the hooks' feature outside `dev`) |
| `writers` | one: `platform`, secret `WRITER_TOKEN_PLATFORM`, kind `assessment-commitment/1`, context `stationhouse/incident-assessments/pilot-1` | the one writer the records deploy needs (the platform, through its Worker); one kind and one context, the narrowest scope that serves the pilot; its own secret, unset until R2, so the route fails closed until then. Adding a writer, kind or context is a config change and a redeploy |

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
| Log `limits.cpu_ms` | `30000` | measured on staging (2026-12-11): a round that signs (a checkpoint, and a receipt batch when there are entries) uses 2.2 to 2.6 s of CPU, the heaviest; a seal 1.4 s; initialization 1.4 s; an idle `P_batch` alarm about 10 ms; front-end requests under 50 ms. 30 s (the paid plan's default, stated) leaves more than ten times the heaviest |
| Publisher `limits.cpu_ms` | `60000` | measured on staging (2026-12-11): 0.27 to 0.58 s of CPU per run (17 to 20 s of wall time, mostly waiting on the authorities). One run is a seal (token verifications, a scan of the entries since the saved state) plus one audit step (at most 64 seal records, each a composite verification of about 0.6 ms in wasm and up to six token and issuing-CA verifications, and 4096 entries): a few seconds; 60 s is about tenfold headroom under the 5 min ceiling. Waiting on fetches isn't CPU; the cron's wall-clock limit is 15 min |
| `observability.enabled` | `true` | Workers Logs keeps the error-level lines the alerts depend on |
| `tail_consumers` | `rpl-alert-staging`, `rpl-alert` | the alert Tail Worker of the same environment receives each invocation's logs and outcome and posts the alerts to that environment's Slack channel (step 0.8); deployed before the Workers that name it (S4, P4) |
| Buckets | `rpl-log-tiles-staging`, `rpl-log-tiles`; `rpl-publisher-state-staging`, `rpl-publisher-state` | the log's tile bucket, and the publisher's dedicated private bucket (never the tile bucket); final once created |
| KV | `REPLACE_WITH_<ENV>_KV_ID` until steps S2 and P2 | known only once created; `build.rs` refuses that environment's build while it is a placeholder |
| Durable Objects, migration | `Sequencer`, `Batcher`, `Cleaner`; `v1` | as `dev`; never removed on a deployed log |
| Build | `DEPLOY_ENV=<env> worker-build --release` | embeds `config.<env>.json` and `genesis.<env>.bin`; no feature, so no TEST-ONLY code; `build.rs` refuses while `RPL_CONFIG_FILE`, `RPL_PUBLISHER_CONFIG_FILE` or `RPL_GENESIS_FILE` is set (overrides are for `dev` only) |

### Alerting (`crates/rpl-alert-worker`, `tools/rpl-freshness`)

| Setting | Value | Why |
|---|---|---|
| `SLACK_WEBHOOK_URL` (alert Worker secret) | staging's webhook in `rpl-alert-staging`, production's in `rpl-alert` | one Slack channel per environment, so staging's tests never page production's channel |
| `RPL_SLACK_WEBHOOK_URL` (repository secret) | production's webhook | the freshness workflow pages production only; a staging run is always a dry run |
| `PUBLISHER_SCRIPT` | `rpl-publisher-staging`, `rpl-publisher` | whose clean runs clear alerts, and whose `SAFETY STOP` and `STOPPED` (`CRITICAL_KINDS`) are never rate-capped |
| `IGNORED_KINDS` | staging none, production `SUBMIT_TOKEN is unset\|writer token is unset` | production leaves `SUBMIT_TOKEN` unset on purpose and the log logs that at error level on every `POST /add-entry`; likewise a writer's token deleted to stop records (R7), on every `POST /add-record` (the writer alerts on its `401`s instead) |
| `ALERT_REPEAT_HOURS`, `ALERT_QUIET_HOURS` | `6`, `24` | a repeating alert posts again at most every 6 h; a record not seen for 24 h expires |
| `MAX_POSTS_PER_HOUR` | `20` per script | a noisy log can't use up the publisher's budget |
| Freshness schedule | every 15 min (`7,22,37,52 * * * *`), on when `RPL_FRESHNESS_SCHEDULE` = `on` (P9) | off until production is deployed, so an undeployed log doesn't page |
| `EARLY_PAGE_MINUTES` | `30` | 3 × `P_seal`: pages while `P_mmd` can still be met (or at the merge deadline, if earlier) |
| Outside heartbeat check (P10) | `rpl-publisher`: period 600 s, grace 2400 s, `POST` only, every integration | pings after each completed publisher run; the service pages about 50 min after the last one, independently of Cloudflare and GitHub |
| Heartbeat (`HEARTBEAT_WEEKDAY`, `HEARTBEAT_HOUR_UTC`) | Monday, `9` | the first scheduled run from Monday 09:00 UTC posts "freshness check alive"; a missing one means the schedule stopped |

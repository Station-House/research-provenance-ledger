# Review: staging and production deployment configuration (`deploy/config`, `26f4db4`)

**Verdict: Request changes**

One **Major** fail-closed gap in both `build.rs` scripts (env-var config/genesis overrides are not refused outside `DEPLOY_ENV=dev`, despite the `wrangler.jsonc` comments saying they must be unset) and three small **Minor** runbook fixes in `docs/DEPLOY.md`. Everything else — the approved production genesis, staging genesis, guard tests, D61/Appendix A configs, `wrangler.jsonc` environments, placeholder refusal, and public-repo hygiene — is clean and verified.

---

## Findings

### Major

#### M1. `build.rs` does not enforce that `RPL_CONFIG_FILE` / `RPL_PUBLISHER_CONFIG_FILE` / `RPL_GENESIS_FILE` are unset outside `DEPLOY_ENV=dev`

- **Where:**
  - `crates/rpl-log-worker/build.rs:47-50, 67-70` (contradicting `crates/rpl-log-worker/wrangler.jsonc:86, 157`)
  - `crates/rpl-publisher-worker/build.rs:48-51, 68-71` (contradicting `crates/rpl-publisher-worker/wrangler.jsonc:65-66, 106-107`)
- **Problem:** Both `wrangler.jsonc` files comment that `RPL_GENESIS_FILE` and `RPL_CONFIG_FILE` / `RPL_PUBLISHER_CONFIG_FILE` *"must be unset"* for `staging` and `production`, yet neither `build.rs` nor `wrangler.jsonc` enforces it. Local dev instructions (`README.md`, `scripts/e2e.sh`) actively tell operators/developers to set `RPL_GENESIS_FILE` and `RPL_CONFIG_FILE`. If stale overrides remain exported in the shell when running `wlog deploy -e production` or `wpub deploy -e production`, `build.rs` silently embeds the overridden config and/or genesis into the deployed Worker.
  - Verified directly:
    `DEPLOY_ENV=production RPL_PUBLISHER_CONFIG_FILE=config.staging.json RPL_GENESIS_FILE=../rpl-log-worker/genesis.staging.bin cargo check -p rpl-publisher-worker`
    succeeds with exit code `0`, building the production Worker with staging's config and genesis.
  - The same applies to `rpl-log-worker` once the production KV placeholder is filled: a pair of overrides pointing to staging (or a modified config with a wrong `name`, `location_hint`, or `p_batch_millis`) passes `genesis.origin() == config.origin` and silently ships to `rpl-log`.
- **Fix:** In both `build.rs` files, refuse any non-empty override when `deploy_env != "dev"` (before reading the config/genesis):
  - In `crates/rpl-log-worker/build.rs`:
    ```rust
    if deploy_env != "dev" {
        for var in ["RPL_CONFIG_FILE", "RPL_GENESIS_FILE"] {
            assert!(
                env::var(var).is_err_or(|v| v.is_empty()),
                "{var} is allowed only with DEPLOY_ENV=dev, not {deploy_env}"
            );
        }
    }
    ```
  - Same in `crates/rpl-publisher-worker/build.rs` for `["RPL_PUBLISHER_CONFIG_FILE", "RPL_GENESIS_FILE"]`.
  - Both crates already emit `cargo::rerun-if-env-changed` for those variables, so Cargo will re-run `build.rs` whenever they change. Update the `build.rs` module doc comments to match.

---

### Minor

#### m1. `docs/DEPLOY.md` pipes `mirror-tip` to `head -1`, hiding the commit SHA and head size

- **Where:** `docs/DEPLOY.md:250` (staging S8) and `docs/DEPLOY.md:441-449` (production P7).
- **Problem:** `mirror-tip` is a 4-line authenticated object (`crates/rpl-publisher/src/worker_state.rs:150-155, 214-222`):
  1. `rpl-publisher-state/v1 <64-hex HMAC tag>`
  2. `rpl-publisher-mirror-tip/v1`
  3. `<commit sha>`
  4. `<head_size>`
  Piping `r2 object get .../mirror-tip --remote --pipe | head -1` prints only the HMAC line and discards the verified commit SHA and head size (`2`) that the operator should compare against `git log`. In addition, P7 omits the read-only `mirror-tip` and `stopped` bucket checks that S8 performs.
- **Fix:** Drop `| head -1` on `docs/DEPLOY.md:250` (the whole object is 4 short non-secret lines; note `# expect commit == git log and size 2`), and add the matching `mirror-tip` and `stopped` checks to P7 (`docs/DEPLOY.md:445`) against `rpl-publisher-state`.

#### m2. R2 bucket names are not explicitly flagged as irreversible before S1 / P1

- **Where:** `docs/DEPLOY.md:40-45`, `docs/DEPLOY.md:49-54`, `docs/DEPLOY.md:110-120` (S1), `docs/DEPLOY.md:339-348` (P1).
- **Problem:** Worker names, `config.<env>.json` `name`, Durable Object class names/bindings, and region (`location_hint` / `--location`) are all clearly flagged as irreversible before use. R2 bucket names (`rpl-log-tiles`, `rpl-publisher-state`, and `-staging`) are not explicitly called out: R2 buckets cannot be renamed after creation, and changing `bucket_name` on a deployed log Worker points it at an empty bucket (creating the same equivocation hazard as renaming the Sequencer).
- **Fix:** Add *"change `bucket_name` in `wrangler.jsonc`"* to the **"Never, on a deployed log"** paragraph (`docs/DEPLOY.md:40-45`), and note in step 0.1 (`docs/DEPLOY.md:49-54`) or S1/P1 that R2 bucket names cannot be renamed once created.

#### m3. `docs/DEPLOY.md` lacks `set -o pipefail` for `age -d | wlog secret put` and a note for passphrase-only `age` backups

- **Where:** `docs/DEPLOY.md:59-67` (step 0.2) and `docs/DEPLOY.md:376-381` (step P4).
- **Problem:**
  1. Without `set -o pipefail`, if `age -d` fails (wrong passphrase, typo in path, missing identity) in `age -d -i <your age identity> <the active key's backup>.age | wlog secret put LOG_SIGNING_KEY -e production`, the shell hides `age`'s non-zero exit code and pipes empty stdin into `wlog secret put` (likewise `curl ... | xxd` in S6/P5 masks a `curl` failure).
  2. Line 380 hardcodes `-i <your age identity>` while line 377 says *"age asks for the passphrase on the terminal"*. If the backup was encrypted directly with `age -p` rather than to an identity file, `-i` must be omitted.
- **Fix:** Add `set -o pipefail` in step 0.2 (or immediately above step P4's pipeline) and add a brief parenthetical on line 380: *(omit `-i <your age identity>` if the backup is passphrase-encrypted directly)*.

---

### Nit

#### n1. Practical runbook polish in `docs/DEPLOY.md`

- **Where:** `docs/DEPLOY.md:73-84` (step 0.3), `:90` (step 0.4), `:162-164` (S4), `:372-374` (P4).
- **Suggestions:**
  1. Step 0.3 (`:83-84`): add a one-line check that zone-wide Bot Fight Mode / Super Bot Fight Mode / Managed Challenges on `stationhouse.ai` will not challenge automated `GET` clients (researchers, monitors, `rpl-publisher check-mirror`) on `rpl-staging.stationhouse.ai` and `rpl.stationhouse.ai` (matching open question 12).
  2. Step 0.4 (`:90`): say `export SECRETS=<an absolute path of your choosing>` so `$SECRETS` works directly in `publisher-staging.toml` (`:255`) and across any `cd`.
  3. Steps S4 (`:162-163`) and P4 (`:372-373`): note that on first deploy, Custom Domain DNS/certificate issuance can take ~30–60 s before `curl "$LOG/checkpoint"` succeeds.

---

## Checklist Verification

### 1. Production genesis & guard test — Pass
- Verified `crates/rpl-log-worker/genesis.production.bin` and `genesis.production.json` byte-for-byte against SPEC v0.3.9 (`origin/main:SPEC.md` §7.8.1 / D70) and `review/DEPLOYCFG-BRIEF.md`:
  - Format byte `3`, size `5,545` bytes, file SHA-256 `627c6a76f381644c66ec2f5fe59bf686e1b608b4c46b2909db845856a01c22ff`.
  - Genesis pin `SHA-256(0x00 || genesis)`: `f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893`, base64 `9+OzLXEK9Jq8ov3RXK6yL4eJNG4Qg5xHOgd8kOIC2JM=` (matches `docs/DEPLOY.md:403`).
  - Origin: `rpl.stationhouse.ai/log`.
  - Log keys (2, code 1, in order, key-ID domain `stationhouse/rpl-key/1`):
    1. active: `f80289a53cb53496056ffecb24b0ad2fc2917bf230cf12db9d99898ed60432dc`
    2. standby: `379b06169d11afa43f879b9582326ecedd6f77047b63e54d4752a175e5bdaf64`
  - Witnesses: `[]`, `k = 0`; `k_tsa = 3`; `bootstrap = "timestamp-authority"`.
  - Six authorities and issuing-CA pins in exact §7.8.1 order (`digicert`, `sectigo`, `globalsign`, `microsoft`, `certum`, `identrust`).
- Verified `genesis.staging.bin` (`5,553` bytes, format `3`, pin `2303a4437df71eb9b845049de689f7ea9a11f55d326816cf2a3128bfef03608f`, base64 `IwOkQ333Hrm4RQSd5on36poR9V0yaBbPKjEov+8DYI8=`), origin `rpl-staging.stationhouse.ai/log`, two distinct staging keys (`2208c6a7…750f9b`, `00ca9552…1866d8`), identical six authorities/CA pins/`k_tsa`/bootstrap.
- Verified `crates/rpl-ops/src/main.rs:963` (`the_committed_geneses_rebuild_byte_for_byte`): rebuilds `dev`, `staging`, and `production` from their `.json` files via `rpl-ops`'s `build_genesis`, asserts byte equality with `.bin`, asserts `PRODUCTION_PIN`, and checks staging policy parity and key disjointness. Passes in `cargo test`.

### 2. No test-only code in staging/production builds; `dev` unchanged — Pass (modulo M1)
- Neither `env.staging` nor `env.production` in either `wrangler.jsonc` enables `test-only-hooks` or `test-only-fake-github`.
- Both `build.rs` files refuse the `test-only-*` cargo features when `DEPLOY_ENV != "dev"`.
- `config.{staging,production}.json` set `test_only_hooks: false` and `test_only_fake_github: false`, enforced by unit tests in `crates/rpl-log-worker/src/config.rs:160` and `crates/rpl-publisher-worker/src/config.rs:382`.
- `env.dev` in both `wrangler.jsonc` files, `config.dev.json`, and `genesis.dev.*` are completely unchanged; top-level `wrangler.jsonc` build still refuses.
- Closing **M1** ensures no stale shell override can substitute a dev/staging config or genesis into a staging/production build.

### 3. Configs vs D61 and Appendix A — Pass
- Sequencer (`crates/rpl-log-worker/config.{staging,production}.json`): `p_batch_millis = 5000` (5 s), `p_mmd_millis = 3600000` (60 min), `max_entry_size = 65535`, `max_sequence_skips = 0`, `sequence_skip_threshold_millis = null`, `num_batchers = 0`, `max_batch_entries = 256`, `batch_timeout_millis = 100`, `clean_interval_secs = 600`, `location_hint = "enam"`, `logging_level = "info"`, `test_only_hooks = false`. All justified and matching D61 / Appendix A.
- Publisher (`crates/rpl-publisher-worker/config.{staging,production}.json`):
  - `log_url`: `https://rpl-staging.stationhouse.ai` / `https://rpl.stationhouse.ai`.
  - `mirror`: `https://api.github.com`, `Station-House`, `rpl-checkpoints-staging` / `rpl-checkpoints`, `main`.
  - Six `authorities` in exact genesis order with D61's `http://` endpoints; verified accepted by `rpl-publisher`'s `check_url` (`crates/rpl-publisher/src/config.rs:134`) and by `DEPLOY_ENV=staging` / `DEPLOY_ENV=production` `cargo check -p rpl-publisher-worker`.
  - `options`: all explicit (`tsa_timeout_ms: 10000`, `http_timeout_ms: 30000`, `poll_interval_ms: 1000`, `poll_attempts: 60`, `max_entry_size: 65535`, `tile_concurrency: 6`).
  - `audit`: `4096` / `64` / `128` / `24` / `6` (exact Appendix A D64 match); `alert_after_failures: 3` (Appendix A); `state_prefix: "rpl-publisher/"`; `test_only_fake_github: false`.
  - Cron `*/10 * * * *` matches `P_seal = 10 min` and `STEP_INTERVAL_MS = 10 * 60_000` (`crates/rpl-publisher-worker/src/run.rs:111`).

### 4. `wrangler.jsonc` envs and placeholder refusal — Pass (modulo M1)
- Names (`rpl-log-staging`, `rpl-log`, `rpl-publisher-staging`, `rpl-publisher`), `workers_dev: false`, `preview_urls: false`, `observability.enabled: true`.
- Log routes: Custom Domains `rpl-staging.stationhouse.ai` and `rpl.stationhouse.ai`; publisher has no routes, cron `*/10 * * * *` only.
- DO bindings (`SEQUENCER`/`Sequencer`, `BATCHER`/`Batcher`, `CLEANER`/`Cleaner`) and `v1` `new_sqlite_classes` migration match `dev` identically.
- R2 bindings: log uses `public_staging` -> `rpl-log-tiles-staging` and `public_production` -> `rpl-log-tiles` (matching `config.<env>.json` `name`); publisher uses dedicated private `publisher_state` -> `rpl-publisher-state-staging` and `rpl-publisher-state` (never the tile bucket).
- KV bindings: `cache_staging` (`REPLACE_WITH_STAGING_KV_ID`) and `cache_production` (`REPLACE_WITH_PRODUCTION_KV_ID`).
- `limits.cpu_ms`: `30000` (log) and `60000` (publisher) are well-reasoned initial limits.
- **Can a staging/production build succeed with a placeholder?** No: `check_placeholders` (`crates/rpl-log-worker/build.rs:113`, `crates/rpl-publisher-worker/build.rs:102`) runs before config/genesis reads for every `DEPLOY_ENV != "dev"`, emits `cargo::rerun-if-env-changed=DEPLOY_ENV` and `cargo::rerun-if-changed=wrangler.jsonc`, uppercases `DEPLOY_ENV` (preventing macOS case-insensitivity bypasses), and panics if `REPLACE_WITH_<ENV>_` appears anywhere in `wrangler.jsonc`. Verified directly: both `DEPLOY_ENV=staging cargo check -p rpl-log-worker` and `DEPLOY_ENV=production cargo check -p rpl-log-worker` panic with the expected placeholder refusal message.

### 5. `docs/DEPLOY.md` — Pass with fixes (m1, m2, m3, n1)
- Complete, ordered (Step 0 -> S1–S10 -> P1–P8 -> Stop/Rollback -> Staging teardown -> Public read path -> Config table).
- Secrets never appear on the command line or in git (`curl -H @file`, `umask 077`, `chmod 700 "$SECRETS"`, production `LOG_SIGNING_KEY` piped from `age -d` directly to `wlog secret put`, `GITHUB_TOKEN` pasted at prompt, `SEAL_TOKEN` / `SUBMIT_TOKEN` written without trailing newline via `tr -d '\n'` to match `SecretToken::new` and `authorized`, `STATE_HMAC_KEY` kept in 0600 file for `bootstrap-worker-state`).
- Production `SUBMIT_TOKEN` never set (explicitly verified by `wlog secret list -e production` and `POST /add-entry` returning `401`).
- `/init` clearly marked as requiring the separate `rust/log-init` PR merged and deployed first, followed by verification of checkpoint size 1, base64 root = pin, `tile/0/000.p/1` = hex pin, and `tile/entries/000.p/1 | tail -c +3 | cmp` = committed genesis.
- First seal, mirror commit (`checkpoints/00000000000000000002` + `checkpoint`), `check-mirror`, staging smoke test (appending 3 entries, checking receipt 2, second seal, `check-mirror`), and stop/rollback (latch, disabling cron, deleting tokens/key, code rollback) are all well-structured.
- Resource-creating/changing steps are consistently marked `[CF: creates|changes|deletes]`, `[GH: creates|changes]`, `[repo: commit]`.
- Apply **m1**, **m2**, **m3** (and optionally **n1**) before merge.

### 6. Builder's answers (items 4, 5, 7) and open questions — Recommendations

#### Builder's answers
- **Item 4 (Worker-to-Worker):** **Concur.** Cloudflare Custom Domains explicitly permit same-zone Worker-to-Worker `fetch` without a service binding, and same-zone subrequests skip WAF custom/managed rules on the target hostname. Because `rpl-log-worker` authenticates every write with constant-time bearer tokens (`SEAL_TOKEN`, `SUBMIT_TOKEN`, fail-closed) and never relies on WAF rules, plain `fetch` is correct and minimal.
- **Item 5 (Public read path):** **Concur.** Confirmed in `crates/rpl-log-worker/src/frontend.rs:82-88, 605-631`: all public reads (`GET /checkpoint`, `/tile/...`, `/receipt/<i>`, `/receipt-batch/<20 digits>`) flow through the log Worker with canonical path checks, cache headers, and `Access-Control-Allow-Origin: *`. Keeping both R2 tile buckets private avoids an unvalidated second read path; the publisher state bucket stays private and dedicated.
- **Item 7 (First seal & startup):** **Concur.** Confirmed in `crates/rpl-publisher/src/seal.rs:698-706` (entry 0 is not a reserved `rpl-seal-record/` entry, so size 1 is sealed on the first run and becomes `checkpoints/00000000000000000002`) and in `crates/rpl-log-worker/src/sequencer_do.rs:117-124` + `frontend.rs:261-284` (without `POST /init`, a production log with `SUBMIT_TOKEN` unset can never initialize). Starting both staging and production via `POST /init` is clean and exercises production's exact genesis-only first-seal path on staging.

#### Recommendations on the builder's 12 open questions
1. **`POST /init` (`rust/log-init`) ordering:** Merge `rust/log-init` before starting staging S4/S6, and deploy from a commit containing both PRs. Agree with adding a `SUBMIT_TOKEN`-unset init test to `rust/log-init`'s e2e.
2. **Region (`enam`):** **Accept `enam`** unless you have a non-US residency requirement. Co-locating DOs and R2 in `enam` keeps per-round R2 writes local and close to GitHub/North American TSAs. Confirm before S1/P1 (irreversible).
3. **Paging (step P8):** **Decide before production go-live** (does not block staging). Recommended v1 setup: a small Cloudflare **Tail Worker** (or Logpush to your existing alerting sink) paging the CTO on any `error`-level log or uncaught exception from `rpl-log` / `rpl-publisher`, paired with an independent external monitor (e.g., checking mirror head age < `P_mmd` and `GET /checkpoint` reachability) so a Cloudflare-side logging outage still pages.
4. **`P_seal_max` (15 min) vs `*/10 * * * *`:** **Accept the builder's reading** (keep `*/10 * * * *` and `STEP_INTERVAL_MS = 10 min`). `P_seal_max` is the hard upper bound on the *configured* `P_seal` parameter (SPEC §7.5 / Appendix A); `P_mmd` (60 min, with alerting after 3 consecutive failures) bounds the realized window readers tolerate across transient failures.
5. **CPU limits (`30000` / `60000` ms):** **Accept as initial values** and inspect actual CPU times in Workers Logs during staging S8/S9 (including a rolling-audit step) before deploying production.
6. **`logging_level: info`:** **Keep `info` for substrate-first launch.** Even with ~17,280 rounds/day, volume is small relative to Workers Paid Logs' included quota, and the startup/seal audit trail is valuable during initial operation. Revisit if volume grows when record ingestion turns on.
7. **`clean_interval_secs: 600`:** **Accept `600`.** 10x fewer Cleaner invocations with huge headroom (~200 entries/s capacity).
8. **`tile_concurrency: 6`:** **Accept `6`.** Matches the Workers runtime's 6-connection concurrency limit per invocation.
9. **TSA endpoints over HTTP (no redirects):** **Accept as configured.** Treat staging S8 as the live validation of all six authorities from Workers egress; if any begins redirecting `http://` -> `https://`, update its URL in `config.<env>.json` (no genesis change required).
10. **Staging keys:** **Keep only while staging is live** in the local 0700/0600 directory, separate from production backups; delete them when staging is torn down.
11. **KV namespace IDs in the public repo:** **Accept committing them.** They are non-secret resource IDs unusable without Cloudflare credentials, while `CLOUDFLARE_ACCOUNT_ID` stays out of git.
12. **Zone settings on `stationhouse.ai`:** **Check before S4/P4** that Bot Fight Mode / Super Bot Fight Mode / Managed Challenges do not challenge automated `GET` traffic to `rpl-staging.stationhouse.ai` and `rpl.stationhouse.ai` (see **n1**).

### 7. Public-repo hygiene — Pass
- Scanned the full `git diff origin/main...HEAD` and all 5 commit messages: no secrets, no account IDs, no local filesystem paths, and all commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

---

## Checks Run Here

- Genesis binary hashes, format bytes, lengths, RPL key IDs (`stationhouse/rpl-key/1`), and hex/base64 pins verified directly against SPEC v0.3.9 §7.8.1 and `docs/DEPLOY.md`.
- `cargo test -p rpl-ops -p rpl-log-worker --all-features`: all passed (21/21 in `rpl-ops` including `the_committed_geneses_rebuild_byte_for_byte`; 63/63 in `rpl-log-worker` including `config::tests::the_deployed_configs_validate_against_their_geneses`).
- `cargo test -p rpl-publisher-worker --all-features config::tests`: 6/6 passed (including `the_deployed_configs_validate_against_their_geneses`). *(Note: the 23 loopback-HTTP unit tests in `rpl-publisher-worker` and 1 loopback test in `rpl-publisher/tests/cli.rs` bind/connect `127.0.0.1`, which is blocked by this review sandbox; no ports were opened.)*
- `DEPLOY_ENV=staging` and `DEPLOY_ENV=production` `cargo check -p rpl-log-worker`: both refused by `build.rs` on `REPLACE_WITH_<ENV>_`.
- `DEPLOY_ENV=staging` and `DEPLOY_ENV=production` `cargo check -p rpl-publisher-worker`: both passed.
- Reproduced **M1** with `DEPLOY_ENV=production RPL_PUBLISHER_CONFIG_FILE=config.staging.json RPL_GENESIS_FILE=../rpl-log-worker/genesis.staging.bin cargo check -p rpl-publisher-worker` (exited `0`).

# Confirm: deployment configuration fixes (`deploy/config`, `c365439`)

**Verdict: Approve**

All prior findings (**M1**, **m1**, **m2**, **m3**, **n1**) and the CTO's 2026-12-10 decisions (region `wnam`, corporate account handling, hostname-scoped zone configuration rule, `tail_consumers` and alert Worker ordering, and the `298ec2e` merge of `main` with `POST /init` / `sequencer-v0.4.2`) are cleanly implemented and verified. No Blocker, Major, or Minor issues remain.

---

## Resolution of Prior Findings

### M1 (Major) — Resolved
- **Where:** `crates/rpl-log-worker/src/config.rs:23, 36-58`, `crates/rpl-log-worker/build.rs:48-53`; `crates/rpl-publisher-worker/src/config.rs:24, 37-59`, `crates/rpl-publisher-worker/build.rs:50-55`.
- **Verified:**
  - Both `build.rs` scripts call `config::check_overrides` immediately after validating `DEPLOY_ENV` and **before** `check_placeholders` or any config/genesis file read.
  - Uses exact lowercase `deploy_env == "dev"` (so `Dev`/`DEV` are also refused) and `env::var_os(name).is_some_and(|v| !v.is_empty())` (so non-UTF-8 and whitespace values fail closed, while empty string matches the selection branch).
  - `DEPLOY_ENV` itself is restricted to ASCII alphanumeric + `-` (no path traversal), and `cargo::rerun-if-env-changed` is emitted for `DEPLOY_ENV`, `RPL_GENESIS_FILE`, and `RPL_CONFIG_FILE` / `RPL_PUBLISHER_CONFIG_FILE`. No path remains to embed a non-committed config or genesis into a staging or production build.
  - Both `overrides_are_refused_outside_dev` unit tests pass, and direct `cargo check` runs confirmed:
    - `DEPLOY_ENV=production RPL_PUBLISHER_CONFIG_FILE=config.staging.json RPL_GENESIS_FILE=../rpl-log-worker/genesis.staging.bin cargo check -p rpl-publisher-worker` -> refused (`RPL_PUBLISHER_CONFIG_FILE and RPL_GENESIS_FILE are allowed only with DEPLOY_ENV=dev, not production`).
    - `DEPLOY_ENV=staging RPL_GENESIS_FILE=../rpl-log-worker/genesis.production.bin cargo check -p rpl-publisher-worker` -> refused.
    - `DEPLOY_ENV=production RPL_CONFIG_FILE=config.staging.json cargo check -p rpl-log-worker` -> refused on the override **before** the placeholder check.
    - Clean `DEPLOY_ENV=staging` / `DEPLOY_ENV=production` checks pass on `rpl-publisher-worker` and refuse on `REPLACE_WITH_<ENV>_` on `rpl-log-worker`.
  - Module docs, `wrangler.jsonc` comments, READMEs, CHANGELOGs, and `docs/DEPLOY.md` step 0.2 (`unset ...`) all match.

### m1, m2, m3, n1 — Resolved
- **m1:** `docs/DEPLOY.md:399-407` (S9) drops `| head -1`, documents all four lines of `mirror-tip`, compares the commit against `git rev-parse HEAD` and size `2`, and notes the HMAC line is non-secret. `docs/DEPLOY.md:673-676` (P8) adds the matching `rev-parse HEAD`, `mirror-tip`, and `stopped` checks against `rpl-publisher-state`.
- **m2:** `docs/DEPLOY.md:46-58` adds `change a bucket_name in its wrangler.jsonc` to **"Never, on a deployed log"** and adds an explicit **"Irreversible once created"** paragraph covering region, bucket names, Worker names, and account; S1 (`:229-230`), P1 (`:540`), and the `wrangler.jsonc` table (`:822`) flag bucket names before creation.
- **m3:** `docs/DEPLOY.md:75` sets `set -o pipefail` at the start of step 0.2; P5 (`:595-611`) confirms `pipefail`, prints `echo "exit $?"`, notes omitting `-i <your age identity>` for `age -p` passphrase-only backups, and notes the Sequencer fails closed on any non-genesis key.
- **n1:** All three items addressed: Bot Fight Mode + zone-rule checks in step 0.7 (`:134-194`), `<an absolute path of your choosing>` for `SECRETS` in step 0.4 (`:117-123`), and the 30–60 s Custom Domain first-deploy delay in S5 (`:307-309`) and P5 (`:591-592`).

---

## CTO Decisions & Merge Verification

- **Region `wnam`:** Set in `crates/rpl-log-worker/config.{staging,production}.json:14`, pinned by `the_deployed_configs_validate_against_their_geneses` (`crates/rpl-log-worker/src/config.rs:253-257`), used in all `r2 bucket create --location wnam` commands (`docs/DEPLOY.md:233-234, 543-544`), and updated across tables/READMEs/CHANGELOG. No stale `enam` references remain.
- **Account handling:** Step 0.2 (`docs/DEPLOY.md:80-84`) guards `wr`, `wlog`, `wpub`, and `walert` with `acct()`, refusing to run unless `CLOUDFLARE_ACCOUNT_ID` is set; plain `"$WR"` is used only for `login` and `whoami`. Step 0.3 (`:97-113`) explains finding the corporate account ID via `cf zones list --name stationhouse.ai` and warns against deploying into any other account. No account ID in git.
- **Zone configuration rule (step 0.7, `docs/DEPLOY.md:134-194`):** Correctly scoped to `http.host in {"rpl.stationhouse.ai" "rpl-staging.stationhouse.ai"}` in phase `http_config_settings` with `action: "set_config"` and `action_parameters: { "security_level": "off", "bic": false }`; marked **[CF: zone]** (requires the CTO's go); checks Bot Fight Mode (`fight_mode: false`) and current settings read-only first; distinguishes `rulesets rules create` vs `entrypoint update` with an explicit warning never to `entrypoint update` an existing ruleset; verified post-deploy via `curl -A '' "$LOG/checkpoint"` (`404`, never `403`) in S5 (`:303`) and P5 (`:588`).
- **`tail_consumers` & paging:** Added inside `env.staging` (`rpl-alert-staging`) and `env.production` (`rpl-alert`) only (never `dev`, never top-level) in both `crates/rpl-log-worker/wrangler.jsonc:114-118, 194-198` and `crates/rpl-publisher-worker/wrangler.jsonc:94-98, 144-148`. Runbook deploys `rpl-alert-*` first (S4 `:272-290`, P4 `:564-576`, marked as needing `rust/alerting` merged first) and tears it down last (`:733-735`); step 0.8 (`:195-217`) configures the Slack incoming webhook (`https://hooks.slack.com/services/...`), `RPL_SLACK_WEBHOOK_URL`, and `RPL_FRESHNESS_SCHEDULE=on`, pointing to `docs/ALERTING.md`; S11 (`:477-516`) verifies both the latch (`FIRING`/`CLEARED`) and a real `ALERT: 3 consecutive failed runs`.
- **Merge `298ec2e`:** Cleanly resolved the `crates/rpl-log-worker/CHANGELOG.md` 0.4.2 conflict by bumping this branch's `rpl-log-worker` to `0.4.3` (`Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`) above `main`'s tagged `0.4.2` (`POST /init`). S7 (`:324-345`) and P6 (`:613-628`) require `rpl-log-worker` `0.4.2` (`sequencer-v0.4.2`) or later and use the `printf 'header = "Authorization: Bearer %s"\n' ... | curl -sS -i -X POST -K - "$LOG/init"` form from the merged README, removing the unused `*-seal.header` files. All step cross-references (`S1`–`S12`, `P1`–`P9`) are consistent.
- **Public-repo hygiene:** Scanned full diff (`b252755..c365439`) and commit messages: no secrets, no webhook tokens, no account IDs, no local paths.

---

## Remaining Findings

### Nit (non-blocking)

- **CN1:** `crates/rpl-log-worker/wrangler.jsonc:14-15` lists `POST /seal and POST /seal/nudge` for `SEAL_TOKEN` (does not yet mention `POST /init` after the `298ec2e` merge).
- **CN2:** `docs/DEPLOY.md:71` says `gh (one repository secret)` whereas step 0.8 (`:207-213`) now sets one repository secret (`RPL_SLACK_WEBHOOK_URL`) and one repository variable (`RPL_FRESHNESS_SCHEDULE`).

---

## Checks Run Here

- `cargo test -p rpl-ops -p rpl-log-worker --all-features`: all passed (`21/21` in `rpl-ops`, `71/71` in `rpl-log-worker` including `config::tests::overrides_are_refused_outside_dev` and `config::tests::the_deployed_configs_validate_against_their_geneses`).
- `cargo test -p rpl-publisher-worker --all-features config::tests`: `7/7` passed (including `overrides_are_refused_outside_dev` and `the_deployed_configs_validate_against_their_geneses`). *(Loopback-binding tests skipped as in the initial review because this sandbox blocks port binding.)*
- Direct `cargo check` override-refusal and placeholder-refusal checks on both Workers for `staging` and `production`: all behaved as specified.

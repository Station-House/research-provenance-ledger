# Confirmation: Slack alerting fixes (`rust/alerting`, `0771172`)

**Reviewer:** Neon
**Verdict:** **Approve** (0 Blockers, 0 Majors, 0 Minors, 2 optional Nits)

All four Majors (M1–M4), all five Minors (m1–m5), and all five Nits from `review/REVIEW.md` are cleanly resolved with targeted regression tests. The orchestrator's and CTO's decisions (30-minute early paging, weekly Monday heartbeat, two Slack webhooks with staging dry-run-only in the freshness workflow, two CI steps + SC2337 fix in `rust.yml`, and the `docs/DEPLOY.md` / `docs/ALERTING.md` alignment after the conflict-free merge of `origin/main` at `a670f32`) are all sound and consistent.

---

## Check-by-Check Verification

### 1. Review Findings (M1–M4, m1–m5, Nits 1–5)

| ID | Status | Verified In |
|---|---|---|
| **M1** | Resolved | `crates/rpl-alert-worker/src/dedup.rs:129, 195, 272-292`, `object.rs:84`; `tools/rpl-freshness/rpl_freshness.py:323-351`. `prev_posted_ms` is preserved on `Notice` / notice 4-tuple and restored on failed or capped `STILL FIRING`, so retries remain `STILL FIRING` and subsequent clears still post `CLEARED`; `dedup::post_failed` restores `m.suppressed`. Spot-checked `a_failed_still_firing_keeps_the_delivered_firing` (`dedup.rs:482`) and `test_a_failed_still_firing_keeps_the_delivered_firing` (`test_rpl_freshness.py:391`): both unambiguously fail if `unposted()` resets `last_posted_ms` to `None`. |
| **M2** | Resolved | `tools/rpl-freshness/rpl_freshness.py:45, 130, 450, 466, 485-504`. `fetch()` catches `(OSError, http_client.HTTPException)`; `main()` catches `(OSError, http_client.HTTPException, ValueError, ProbeError)`, trims `webhook`, and enforces `--webhook-prefix` (default `https://hooks.slack.com/services/`, constrained to `https://`). Spot-checked `test_http_protocol_errors_are_retried_and_counted` (`test_rpl_freshness.py:256`): fails with uncaught `IncompleteRead`/`BadStatusLine` without the fix. |
| **M3** | Resolved | `crates/rpl-alert-worker/src/classify.rs:56, 164-167`, `slack.rs:33-63, 103-121`. Script names capped at `MAX_SCRIPT_CHARS = 64`; `quote()` clips cleanly between `&amp;`/`&lt;`/`&gt;` escapes and `\n> ` breaks; first notice always renders within `MAX_MESSAGE_CHARS` even when every field is at its bound of all-escaped characters. Spot-checked `one_overlong_notice_still_shows` (`slack.rs:362`): fails with `...and 1 more notice` without the fix. |
| **M4** | Resolved (both halves) | `crates/rpl-alert-worker/src/classify.rs:47, 173-175`, `dedup.rs:85-102, 154-156, 236-264`. Hourly windows are per script (`State.windows`); `CRITICAL_KINDS` (`SAFETY STOP`, `STOPPED`) from `PUBLISHER_SCRIPT` only are never rate-capped, while the sequencer's own lines (even `SAFETY STOP`-tagged) remain capped. Spot-checked `a_noisy_sequencer_never_silences_the_publisher` (`dedup.rs:560`): verifies both halves independently (publisher ordinary alert passes after sequencer hits 20; publisher `STOPPED` passes after publisher hits 20; sequencer `SAFETY STOP` stays capped). |
| **m1** | Resolved | `crates/rpl-alert-worker/src/lib.rs:159-161`, `object.rs:112, 149`; `tools/rpl-freshness/rpl_freshness.py:415-421, 466, 494`. Both redact full bounded error body *before* cutting to 200 chars, strip whitespace on the webhook secret, and redact both full URL and path. Spot-checked `test_slack_error_bodies_are_redacted_before_they_are_cut` (`test_rpl_freshness.py:438`). |
| **m2** | Resolved | `crates/rpl-alert-worker/src/classify.rs:214-218, 231`. Only explicit `Some("ok")` can be a clean run; trace with an `event` and `outcome: None` pages as `unknown`, while empty `TraceItem::default()` stays benign. Tested in `a_missing_outcome_never_clears` (`classify.rs:676`). |
| **m3** | Resolved | `crates/rpl-alert-worker/src/slack.rs:33-41, 146`; `tools/rpl-freshness/rpl_freshness.py:365-376`. Multi-line quotes stay prefixed with `\n> `, backticks in `kind` map to `'`, and freshness details/heartbeats collapse line breaks to spaces. |
| **m4** | Resolved | `.github/workflows/rpl-freshness.yml:103`: `(success() || failure()) && !inputs.dry_run && inputs.environment != 'staging' && hashFiles(env.STATE) != ''`. Clean under `actionlint`. |
| **m5** | Resolved | `crates/rpl-alert-worker/src/classify.rs:158-162, 228-230`. Batch items stably sorted by `event_timestamp` (missing = latest), and a later alert for a script removes it from `clean_runs`. Tested in `a_later_failing_run_cancels_an_earlier_clean_run` (`classify.rs:689`). |
| **Nits 1–5** | Resolved | Nit 1 documented in `object.rs:27-33` and crate README; Nit 2 (`line_chars` includes `[logs truncated]`) at `classify.rs:171`; Nit 3 (bare tag `"ALERT"`) at `classify.rs:296-297`; Nit 4 (`with e:`, ASCII `digits()`, `quote(..., safe='')`) at `rpl_freshness.py:104, 118, 145, 211` (spot-checked `test_http_errors_are_closed` holding a strong reference to `HTTPError` so only explicit `close()` passes); Nit 5 (60-day schedule rule) documented across `docs/ALERTING.md`, `tools/rpl-freshness/README.md`, and `docs/DEPLOY.md`. |

### 2. Early Paging, Weekly Heartbeat, and Staging Dry-Run Logic
- **Early paging (`rpl_freshness.py:60, 280-299`):** `EARLY_PAGE_MINUTES = 30` (3 × `P_seal`); triggers `unsealed-too-long` when `L > M` and `now_ms > min(sequenced_at + early_page_ms, merge_deadline)` (confirmed by mirror re-read). Idle log (`L == M`) returns at `:263` before any receipt read, so no false alarm on an idle log. No leftover `unsealed-past-mmd` or `--early-minutes` references anywhere in the repo.
- **Weekly heartbeat (`rpl_freshness.py:70-71, 379-392, 471-500`; `rpl-freshness.yml:88, 98`):** Slot arithmetic verified across Thursday epoch (`(0 + 3) % 7 == 3`), Monday `08:59:59.999` (returns previous week's Monday `09:00`), Monday `09:00:00.000` (returns current Monday `09:00`), and week wrap. `--heartbeat` is passed only on `github.event_name == 'schedule'` (manual runs cannot hide a disabled schedule). `state["heartbeat_ms"]` is written only after HTTP 2xx (`:499`), so failed posts retry 15 minutes later and missing webhooks/dry runs never record it. Cache eviction (`heartbeat_ms` missing → `0 < slot`) cleanly posts one extra heartbeat without losing alarms.
- **Staging dry-run (`rpl-freshness.yml:22, 86, 103`):** `DRY_RUN: ${{ (inputs.dry_run || inputs.environment == 'staging') && 'yes' || '' }}` and `inputs.environment != 'staging'` on `Save the state` ensure a manual staging run never posts to production's `RPL_SLACK_WEBHOOK_URL` and saves no state.

### 3. `.github/workflows/rust.yml` & `actionlint`
- Checked `git diff 7882d50..0771172 -- .github/`: only `.github/workflows/rpl-freshness.yml` (new) and `.github/workflows/rust.yml` changed.
- In `rust.yml`: exactly the two CTO-approved steps in the existing `check` job (`cargo clippy --target wasm32-unknown-unknown -p rpl-alert-worker --all-features -- -D warnings` at `:55-56`, and `python3 -m unittest discover -s tools/rpl-freshness -p 'test_*.py'` at `:59-60`), plus the SC2337 fix on the two existing `Install worker-build` steps (`:62`, `:88`):
  `grep -qx '0.8.5' <<<"$(worker-build --version 2>/dev/null)" || cargo install worker-build@0.8.5 --locked`.
- Verified live under `bash -eo pipefail` (GitHub Actions' exact runner shell): runs `cargo install` when `worker-build` is missing or a different version, and skips when `0.8.5` is installed — behaviour-preserving and eliminates the `grep -q` SIGPIPE race.
- Ran `actionlint .github/workflows/rpl-freshness.yml .github/workflows/rust.yml`: **clean (0 warnings/errors)**.

### 4. Merge Resolution & Docs Consistency (`docs/DEPLOY.md`, `docs/ALERTING.md`)
- Merge `a670f32` of `origin/main` (`7882d50`) had zero conflicts; `Cargo.lock` retains `rpl-alert-worker` alongside `rpl-log-worker 0.4.3`. Cross-checked all three `wrangler.jsonc` files: `rpl-log-worker` and `rpl-publisher-worker` name `rpl-alert-staging` / `rpl-alert` in `env.staging` / `env.production` (not `dev`), matching `rpl-alert-worker`'s env names and `PUBLISHER_SCRIPT`.
- `docs/DEPLOY.md` and `docs/ALERTING.md` agree on every detail: two webhooks (staging vs production channels), step 0.8 (production webhook in `RPL_SLACK_WEBHOOK_URL`, early paging at 30 min, weekly heartbeat, prefix guard), `RPL_FRESHNESS_SCHEDULE=on` moved to P9, S4/P4 secret prompts clearly labelled STAGING / PRODUCTION, S11/S12 naming the staging channel and critical `STOPPED`, P9 covering the first scheduled heartbeat and the 60-day schedule-disable rule, "Disable the cron" reflecting 30-min page / 60-min `P_mmd`, and the new Alerting settings table.

### 5. Local Tests & Public-Repo Hygiene
- `cargo test -p rpl-alert-worker --all-features`: **38 unit + 1 replay passed**, 0 failed (1 e2e ignored).
- `python3 -m unittest discover -s tools/rpl-freshness -p 'test_*.py' -v`: **38 passed**, 0 failed.
- Full PR diff against main (`git diff 7882d50..0771172`): no secrets, real webhook URLs, workspace/channel names, or local paths.

---

## Remaining Findings

### Blocker / Major / Minor

None.

### Nit (optional, non-blocking)

1. **`crates/rpl-alert-worker/README.md:70`:** Still says `(to be confirmed against the account's plan)` next to the Workers Paid note; Workers Paid is now confirmed.
2. **`docs/ALERTING.md:79`:** Lists `python3 -I tools/rpl-freshness/test_rpl_freshness.py` (which works), whereas `tools/rpl-freshness/README.md:96` and `.github/workflows/rust.yml:60` use `python3 -m unittest discover -s tools/rpl-freshness -p 'test_*.py'`.

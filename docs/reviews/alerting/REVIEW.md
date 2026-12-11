# Review: Slack alerting for the RPL Workers (`rust/alerting`, `b79484d`)

**Reviewer:** Neon
**Verdict:** **Request changes** (0 Blockers, 4 Majors, 5 Minors, 5 Nits)

Overall this is a well-engineered, disciplined implementation. The `worker-build` 0.8.5 `tail` export + `cloudflare:workers` `env` import is sound and verified against the shim generator; classification matches every alert format in both producers and Azul's plain-string `console_log` output; the freshness rule properly handles an idle log without false alarms; the GitHub Actions workflow has strong security hygiene; and public-repo hygiene is clean. Four major edge-case bugs (de-duplication state on failed/capped `STILL FIRING`, unhandled `http.client.HTTPException` in the freshness script, single overlong escaped Slack notice dropping all details, and global rate-cap suppression of `SAFETY STOP`) should be fixed alongside the orchestrator's fix-round decisions.

---

## Findings

### Blocker

None.

### Major

#### M1. `unposted()` wipes `last_posted_ms` to `None` on a failed or rate-capped `STILL FIRING`, silently suppressing a subsequent `CLEARED` notice
- **Where:** `crates/rpl-alert-worker/src/dedup.rs:166-176, 185-196, 219-234`, `crates/rpl-alert-worker/src/object.rs:65-80`, and `tools/rpl-freshness/rpl_freshness.py:295-309`
- **Problem:** When an alert posts `FIRING` at $t = 0$ (`last_posted_ms = Some(0)`), and its 6-hour `STILL FIRING` notice fails to post to Slack (or hits `MAX_POSTS_PER_HOUR` in the Tail Worker), `unposted()` unconditionally sets `last_posted_ms = None`.
  1. If the alert then clears before the next occurrence (a clean publisher run or the mirror catching up), `r.last_posted_ms.is_some()` (`dedup.rs:187`) and `a["last_posted_ms"] is not None` (`rpl_freshness.py:300`) are both **false**, so **`CLEARED` is never posted** even though `FIRING` *was* delivered 6 hours earlier.
  2. If the alert persists on the next occurrence, it re-posts as a brand-new `FIRING` (dropping `first_ms` / `since`) instead of `STILL FIRING`.
  3. Additionally, in `crates/rpl-alert-worker/src/object.rs:65-80`, `dedup::apply` consumes `state.suppressed` (`dedup.rs:212`), and a failed `post()` never adds `m.suppressed` back to `state.suppressed`, silently losing the suppressed-notice count.
- **Fix:**
  - Record `prev_posted_ms: Option<u64>` on `Notice` (`dedup.rs`) and alongside each notice in `rpl_freshness.py` (capturing `last_posted_ms` *before* overwriting it: `None` for `Firing`, `Some(old_t)` for `StillFiring`).
  - In `unposted()`, restore `r.last_posted_ms = n.prev_posted_ms` (and in `rpl_freshness.py`, `state["alarms"][kind]["last_posted_ms"] = prev_posted_ms`). Since `now_ms - old_t >= repeat` still holds, the next occurrence still retries immediately as `STILL FIRING`, while a clean run still sees `Some(old_t)` and emits `CLEARED`.
  - In `object.rs:76`, restore `st.suppressed = st.suppressed.saturating_add(m.suppressed)` on failed `post()`.
  - Add unit tests in both `dedup.rs` and `test_rpl_freshness.py` covering a failed `STILL FIRING` followed by (a) another occurrence (`STILL FIRING`) and (b) a clean run (`CLEARED`).

#### M2. `rpl_freshness.py` does not catch `http.client.HTTPException` (or `ValueError` on malformed webhook URLs), crashing instead of retrying or counting failures
- **Where:** `tools/rpl-freshness/rpl_freshness.py:106` and `tools/rpl-freshness/rpl_freshness.py:407`
- **Problem:** In Python's stdlib, `http.client.HTTPException` (including `BadStatusLine`, `IncompleteRead`, `InvalidURL`, `LineTooLong`) does **not** inherit from `OSError` (`issubclass(http.client.HTTPException, OSError)` is `False`).
  - In `fetch()` (`:106`), catching only `OSError` means a truncated or malformed HTTP response from the log or GitHub API aborts the script with an unhandled traceback instead of retrying, incrementing `failures["log"]` / `failures["mirror"]`, saving state, and eventually paging `log-unreachable` / `mirror-unreadable`.
  - In `main()` (`:407`), catching only `(OSError, ProbeError)` means a `BadStatusLine` / `IncompleteRead` from Slack or a malformed `RPL_SLACK_WEBHOOK_URL` (`ValueError` from `urllib.request.Request`, or `http.client.InvalidURL`) crashes before `unposted()` / `save_state()` and emits an unredacted traceback.
- **Fix:**
  - Import `http.client`.
  - Catch `(OSError, http.client.HTTPException)` in `fetch()` (`:106`).
  - Catch `(OSError, http.client.HTTPException, ValueError, ProbeError)` in `main()` (`:407`). Also validate `webhook` against a `--webhook-prefix` (default `https://hooks.slack.com/services/`, matching the Tail Worker) after `.strip()`, failing cleanly without posting if it doesn't match.
  - Add a test in `test_rpl_freshness.py` raising `http.client.IncompleteRead` / `http.client.BadStatusLine`.

#### M3. A single alert whose escaped block exceeds `MAX_MESSAGE_CHARS` causes `slack::text()` to emit 0 notices (`"...and 1 more notice"`)
- **Where:** `crates/rpl-alert-worker/src/slack.rs:64-83`
- **Problem:** `classify::observe` clips `r.text` to `MAX_LINE_CHARS` (600 chars, or 617 with `" [logs truncated]"`) *before* `slack::escape` (`&` → `&amp;`, 5× expansion; `<`/`>` → `&lt;`/`&gt;`, 4× expansion), and `r.script` is unbounded (`classify.rs:137-140`). A log line heavy in `&`, `<`, or `>` (e.g., an upstream HTML error page or crafted input) can expand `block(n)` past `MAX_MESSAGE_CHARS` (3,500). On the very first notice, `len > MAX_MESSAGE_CHARS` breaks out of the loop at `listed = 0`, producing `[RPL production] 1 alert\n\n...and 1 more notice\n\n_Repeats post at most every 6 h._` — dropping the script, kind, time, and text completely.
- **Fix:** Cap `r.script` in `classify.rs` (e.g., `clip(&script, 64)`), and in `slack::text()` ensure that when `listed == 0` for the first notice, its `r.text` (or the block itself, without splitting `&amp;`/`&lt;`/`&gt;` entities) is clipped to the remaining character budget so at least one notice always renders within `MAX_MESSAGE_CHARS`. Add a unit test in `slack.rs` with 600 `&` characters in `r.text`.

#### M4. Global `MAX_POSTS_PER_HOUR` allows noisy `rpl-log` errors to suppress a brand-new `rpl-publisher` `SAFETY STOP`
- **Where:** `crates/rpl-alert-worker/src/dedup.rs:78-82, 202-216`
- **Problem:** `posts_in_window` (`MAX_POSTS_PER_HOUR = 20`) is a single global counter shared by both scripts (`rpl-log` and `rpl-publisher`) and all severities. If the Internet-facing `rpl-log` emits 20 distinct alert kinds or exception messages within an hour, a brand-new `rpl-publisher` `SAFETY STOP` (the highest-severity safety event in the system) is suppressed for the remainder of the hour (and subsequent `STOPPED` triggers are likewise suppressed until the window rolls over).
- **Fix:** Exempt `SAFETY STOP` (and optionally first-time `STOPPED`) from the rate cap, and/or track the hourly post counter per script so a noisy `rpl-log` can never exhaust `rpl-publisher`'s budget (which runs at most 6 times/hour). Add a unit test verifying `SAFETY STOP` still posts after `rpl-log` hits `MAX_POSTS_PER_HOUR`.

---

### Minor

#### m1. Clip-before-redact in Slack error logging, and missing path redaction in `rpl_freshness.py`
- **Where:** `crates/rpl-alert-worker/src/object.rs:141` and `tools/rpl-freshness/rpl_freshness.py:351-352, 405, 409`
- **Problem:**
  - `object.rs:141` runs `redact(classify::clip(text.trim(), MAX_ERROR_BODY))` — clipping to 200 chars *before* redacting. If an error body contains the webhook URL straddling the 200-char boundary, the truncated secret prefix no longer matches `url` or `path` and is logged unredacted.
  - `rpl_freshness.py:405, 409` similarly slices `body[:200]` before calling `redact(str(e), webhook)`.
  - `rpl_freshness.py:351-352` only redacts the full `url`, not its path (`/services/...`), unlike `crates/rpl-alert-worker/src/lib.rs:145-151`. GitHub Actions masks the exact secret value, not a bare path.
- **Fix:**
  - In `object.rs:141`: redact first, then clip: `classify::clip(&redact(text.trim().to_owned()), MAX_ERROR_BODY)`. Also `.trim()` `url` before prefix check / redaction.
  - In `rpl_freshness.py`: redact the full bounded error body (already capped at 4,096 bytes) before slicing to 200 chars, and update `redact(text, url)` to also strip `urllib.parse.urlsplit(url).path` when `len(path) > 1`.

#### m2. Missing `outcome` (`None`) defaults to `"ok"`, allowing a partial/malformed event to clear active publisher alerts
- **Where:** `crates/rpl-alert-worker/src/classify.rs:185-194`
- **Problem:** `let outcome = item.outcome.as_deref().unwrap_or("ok");` fails open: if a `TraceItem` arrives with `outcome: null` or omitted `outcome`, it neither pages as abnormal nor blocks `clean` (`:194`), so a malformed scheduled trace for `rpl-publisher` would falsely emit `CLEARED`.
- **Fix:** Require `item.outcome.as_deref() == Some("ok")` for `clean` (line 194). Optionally treat missing `outcome` as `"unknown"` when `item.event.is_some()` (while keeping `an_empty_object_parses` benign if desired).

#### m3. Multi-line log text breaks out of Slack `>` blockquotes, and backticks in `kind` break inline code formatting
- **Where:** `crates/rpl-alert-worker/src/slack.rs:95-118` and `tools/rpl-freshness/rpl_freshness.py:326`
- **Problem:** In Slack `mrkdwn`, `> line1\nline2` only quotes `line1`; any `\n` in `r.text` (or `detail` in `rpl_freshness.py`) breaks out of the blockquote and renders subsequent lines as top-level `mrkdwn`. Likewise, a backtick in `r.kind` breaks out of `` `{}` `` on `slack.rs:95`.
- **Fix:** In `slack.rs`, normalize `\r\n`/`\r`/`\n` in `escape(&r.text)` to `\n> ` so every line stays inside the blockquote, and replace `` ` `` in `r.kind` with `'` before wrapping in backticks. In `rpl_freshness.py:326`, collapse `\r`/`\n` in `detail` to spaces.

#### m4. `Save the state` in `.github/workflows/rpl-freshness.yml` uses `always()` instead of `(success() || failure())`
- **Where:** `.github/workflows/rpl-freshness.yml:94`
- **Problem:** `if: always() && !inputs.dry_run && hashFiles(env.STATE) != ''` runs even when the job is **cancelled** (manual cancellation or `timeout-minutes: 10` hit mid-run), potentially saving a restored stale `state.json` under the new `github.run_id` cache key.
- **Fix:** Change line 94 to `if: (success() || failure()) && !inputs.dry_run && hashFiles(env.STATE) != ''` (or quote `"!cancelled() && ..."` so YAML doesn't parse leading `!` as a tag).

#### m5. A coalesced batch containing both a clean run and a failing run for `rpl-publisher` clears its own alert
- **Where:** `crates/rpl-alert-worker/src/classify.rs:134-205` and `crates/rpl-alert-worker/src/dedup.rs:133-198`
- **Problem:** If Cloudflare coalesces two publisher cron invocations into one tail batch (e.g., `[clean_run_T1, failing_run_T2]` after a delivery delay), `observe()` populates both `obs.alerts` and `obs.clean_runs`, and `dedup::apply()` applies `clean_runs` *after* `alerts` — immediately deleting and clearing the alert from `T2` in the same batch.
- **Fix:** In `classify::observe()`, track per-script clean status in chronological order (e.g., remove `script` from `obs.clean_runs` whenever a later item for `script` is not clean / emits an alert).

---

### Nit

1. **`crates/rpl-alert-worker/src/object.rs:58-80` (concurrent DO fetch during `post()`):** Cloudflare DO's automatic input gate serializes across storage operations, not external `fetch()` calls. While a `FIRING` post is awaiting Slack (up to 10 s), a concurrent clean-run request can see `last_posted_ms.is_some()` and post `CLEARED` before `FIRING` finishes (or if `FIRING` fails). Very unlikely with a 10-minute cron; worth a brief code comment noting it as an accepted edge case.
2. **`crates/rpl-alert-worker/src/classify.rs:152`:** When `item.truncated` is true, `format!("{}{truncated}", clip(text, MAX_LINE_CHARS))` produces up to `MAX_LINE_CHARS + 17` chars, whereas the doc on line 91 says "at most `MAX_LINE_CHARS` characters". Clip to `MAX_LINE_CHARS - truncated.len()` when truncated.
3. **`crates/rpl-alert-worker/src/classify.rs:259`:** A bare `"ALERT"` line with no following text yields `"ALERT: "` with a trailing space. Return `t.to_owned()` when `head(rest)` is empty.
4. **`tools/rpl-freshness/rpl_freshness.py:82-83, 94-95, 126, 145, 182`:**
   - Wrap `HTTPError` in `with e:` (`:82-83`, `:94-95`) so sockets close cleanly without `ResourceWarning`.
   - Use `x.isascii() and x.isdigit()` (`:126`, `:145`) so non-ASCII Unicode digits aren't accepted.
   - Use `urllib.parse.quote(cfg.branch, safe="")` (`:182`) so branch names containing `/` are encoded in the query string.
5. **Orchestrator's weekly heartbeat decision (note for the fix round):** Agree with all six orchestrator decisions (`--early-minutes 30`, `RPL_FRESHNESS_SCHEDULE` gate, alert-side `IGNORED_KINDS`, weekly heartbeat, staging check for `unknown`, Workers Paid). One operational note on the weekly heartbeat: it reliably proves the schedule is alive, but a workflow run that posts to Slack does *not* count as git activity toward GitHub's 60-day schedule-disablement clock in public repos — the value of the heartbeat is specifically that the operator notices when the weekly post stops arriving and re-enables the workflow.

---

## Verification Summary

| Check | Result |
|---|---|
| `tail` export (`worker-build 0.8.5`, `cloudflare:workers`) | Verified in `worker-build-0.8.5/src/main.rs:174-199` and `shim.js`: `Entrypoint extends WorkerEntrypoint`, `Entrypoint.prototype.tail = exports.tail`, `cloudflare:workers` externalized by esbuild, `worker-build@0.8.5` pinned in `wrangler.jsonc`. |
| Producer alert coverage | Grepped all `ALERT`/`SAFETY STOP`/`STOPPED`/error/warn lines in `rpl-publisher-worker` (all 9 error formats) and `rpl-log-worker` (all `log::error!` lines); verified Azul's `generic_log_worker/src/obs/logs.rs` uses `console_log` without `color` (plain single string to `console.error`). Verified `rpl-publisher-worker/src/run.rs` re-checks every alert condition before a clean run. |
| `tail_consumers` lines | Correct in `README.md` and report: per-env (non-inheritable), `rpl-alert-staging` / `rpl-alert` matching `rpl-alert-worker/wrangler.jsonc`, omitted from `dev`, deploy-consumer-first order documented. |
| Manual `actionlint`-style review (`.github/workflows/rpl-freshness.yml`) | Valid YAML, valid cron (`7,22,37,52 * * * *`), valid expression typing (`inputs.environment`, `inputs.dry_run`, `vars.RPL_FRESHNESS_SCHEDULE`, `hashFiles(env.STATE)`, `steps.endpoints.outputs.*`), 40-char SHA pins, `permissions: contents: read`, `persist-credentials: false`, sparse checkout, no `pull_request` trigger, no `${{ ... }}` in `run:`, quoted bash vars, `python3 -I`, workflow-command escaping. Only `always()` → `(success() || failure())` (m4). |
| Local tests run | `cargo test -p rpl-alert-worker --all-features`: **27 unit + 1 replay passed** (1 e2e ignored). `python3 -I tools/rpl-freshness/test_rpl_freshness.py -v`: **24 passed**. |
| Public-repo hygiene | Checked full diff: no secrets, no Slack workspace/channel names, no local paths, no Cloudflare account IDs, no edits to `SPEC.md` or producer `wrangler.jsonc`. |

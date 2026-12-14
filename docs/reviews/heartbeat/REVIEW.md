# Review: outside heartbeat (`rpl-publisher-worker` 0.2.0)

**Verdict: Request changes**

Reviewed `git diff base...HEAD` (`609561a`, `rpl-publisher-worker` 0.2.0) against `crates/rpl-publisher-worker`, `crates/rpl-alert-worker`, `crates/rpl-publisher`, and `docs/DEPLOY.md` / `docs/ALERTING.md`.

Checks run offline with vendored dependencies:
- `cargo --config review/vendor-config.toml test -p rpl-publisher-worker --offline -- heartbeat config`: 9 passed, 0 failed.
- `cargo --config review/vendor-config.toml clippy -p rpl-publisher-worker --offline --all-targets -- -D warnings`: clean.
- `cargo --config review/vendor-config.toml clippy --target wasm32-unknown-unknown -p rpl-publisher-worker --offline -- -D warnings`: clean.

---

## Summary by review area

1. **Semantics.** Restricting the success ping to `Verdict::Done` is sound for sealing liveness: every latch (`Verdict::Latched`, `Verdict::Stopped`), unreadable state bucket (`Verdict::NoState` and missing binding in `src/lib.rs:119-127`), setup/verify/seal failure (`Verdict::Failed`), and failed `mirror-tip` save (`src/run.rs:493-500`) skips the ping. A non-safety rolling-audit failure or stall still yields `Verdict::Done` and pings, which is reasonable so transient audit hiccups don't false-page sealing liveness (residual: if Cloudflare's Tail Worker is also down, a permanently stalled audit won't page Healthchecks). Two semantic issues remain: `Level::Warn` heartbeat logs break `rpl-alert-worker`'s clean-run `CLEARED` detection (Major 1), and safety stops wait 50 minutes (or forever on a `new` check) instead of using `/fail` (Minor 2).
2. **Secret handling.** `Zeroizing<String>` (`src/lib.rs:148`), static validation errors (`&'static str`), `RequestRedirect::Manual`, and status-only logging on non-`2xx` responses are good. However, exact-string `replace(url, ...)` on transport errors can still leak the ping URL or its secret path (Major 2), and trimming a blank secret downgrades a misconfigured secret to `Level::Warn` ("not set") instead of `ALERT` (Major 3). `scripts/e2e.sh` and `docs/DEPLOY.md` P10 keep secrets out of process lists, shell history, and world-readable files.
3. **Failure isolation.** `heartbeat::after_run` runs after `trigger.run` without access to R2, so it cannot alter the latch, failure counter, scan state, or mirror. However, logging `Level::Warn` on unset/failed pings breaks failure isolation with `rpl-alert-worker` (Major 1), and reusing `CONFIG.fetch_backstop_ms()` (30 s) couples the ping's timeout to log/mirror I/O (Minor 3).
4. **URL validation.** The refactor of `check_api_base` into `check_url` (`src/config.rs:219-292`) is byte-for-byte behaviour-preserving for `mirror.api_base`, and `check_ping_url` accepts both `https://hc-ping.com/<uuid>` and `https://hc-ping.com/<ping-key>/<slug>`. However, `check_ping_url` also accepts a bare origin with no path (`https://hc-ping.com`, Minor 1).
5. **Tests.** Counting in `tests/e2e.rs` is race-free: `FakeGitHub::serve` increments `heartbeat_pings` before sending `200 OK`, the Worker logs `heartbeat: pinged` only after receiving `200 OK`, and the negative assertions for stopped/latched runs (`tests/e2e.rs:400, 430`) execute only after the next completed run finishes. Some unit and e2e assertions are missing (Minor 5).
6. **Runbook (P10).** The Healthchecks.io v3 API endpoint, auth header, check parameters (`timeout: 600`, `grace: 2400`, `methods: "POST"`, `channels: "*"`, `unique: ["name"]`), `ping_url` extraction, and read-only check query are valid. A few operational sharp edges need tightening (Minor 4, Nit 3).
7. **Docs and public-repo hygiene.** No secrets, real check UUIDs, or account IDs appear in the diff. A few docs are out of sync (Minor 6, Nit 1, Nit 4).

---

## Findings

### Major

#### M1. `Level::Warn` on unset secret and failed pings breaks `rpl-alert-worker` `CLEARED` notices
- **Where:** `crates/rpl-publisher-worker/src/heartbeat.rs:52-58`, `crates/rpl-publisher-worker/src/heartbeat.rs:77-94` (interacting with `crates/rpl-alert-worker/src/classify.rs:185-191`, `crates/rpl-alert-worker/src/classify.rs:231-239`)
- **Problem:** `rpl-alert-worker` marks any publisher invocation that emits a `console.warn` line as `noisy = true` (`classify.rs:189-191`), which disqualifies it from `Observation::clean_runs` (`classify.rs:231`). Previously, a healthy publisher run emitted only `Level::Info`. With this change:
  1. In any environment where `HEALTHCHECK_PING_URL` is intentionally unset — including **staging** (`docs/DEPLOY.md` S8 sets only `SEAL_TOKEN`, `STATE_HMAC_KEY`, and `GITHUB_TOKEN`, never `HEALTHCHECK_PING_URL`) — every completed run logs `Level::Warn` (`heartbeat: the secret HEALTHCHECK_PING_URL is not set`). `rpl-alert-staging` will therefore never see a clean run and never post `CLEARED`, directly breaking `docs/DEPLOY.md` S11 (line 523: *"The next clean run posts `CLEARED`."*) and `crates/rpl-alert-worker/README.md:195`.
  2. In **production**, if Healthchecks.io has an outage or returns a non-`2xx` / times out, every completed run logs `Level::Warn`, so `rpl-alert` cannot post `CLEARED` for resolved publisher alerts until Healthchecks.io recovers. This breaks failure isolation between the outside heartbeat and Cloudflare-side alerting (contradicting README line 171 / CHANGELOG line 13: *"never changes the run's outcome"*).
- **Fix:**
  - Log `Ping::Unconfigured` at `Level::Info` (an optional secret being absent shouldn't dirty every run in environments without a check).
  - For `Ping::Failed`, either also log at `Level::Info` (Healthchecks.io itself is what alerts on missing pings) or keep `Level::Warn` and update `crates/rpl-alert-worker/src/classify.rs` (with a unit test) so `rpl-publisher-worker: heartbeat:` warning lines do not set `noisy = true`.

#### M2. Exact-string `replace(url, ...)` on `HttpError` can leak the secret ping URL or path
- **Where:** `crates/rpl-publisher-worker/src/heartbeat.rs:87-94`
- **Problem:** On a failed `post`, `after_run` logs:
  ```rust
  let why = e.to_string().replace(url, "<the ping URL>");
  ```
  `FetchHttp::fetch` (`src/host.rs:61-83`) only redacts `Authorization` headers, not the URL. `Request::new_with_init` and the Workers `fetch` runtime (`workerd`) can return transport error strings that do **not** match `url` literally while still containing the secret:
  - **Path-only references** (e.g. `/<uuid>` or `/<ping-key>/<slug>`): compare `crates/rpl-alert-worker/src/lib.rs:138-153`, which explicitly redacts the URL's path separately for this reason.
  - **URL normalization** by the WHATWG URL parser / `workerd`: `check_ping_url` accepts uppercase hosts (`https://HC-PING.COM/<uuid>`) and explicit default ports (`https://hc-ping.com:443/<uuid>`), which `Request` / `fetch` normalize to `https://hc-ping.com/<uuid>`, defeating `replace(url, ...)`.
  - **Individual path segments** or a **truncated** URL prefix inside a runtime error message.
- **Fix:** Either stop quoting arbitrary `HttpError::Transport(String)` payloads in the heartbeat log altogether — matching on `HttpError::Timeout` (`"timed out"`), `HttpError::TooLarge { max }` (`"response body exceeds {max} bytes"`), and `HttpError::Transport(_)` (`"transport error"`), which guarantees zero leakage even under truncation or re-encoding — or, if keeping transport text, redact `url`, the full path after authority, and every non-empty path segment (case-insensitively on the host / after URL normalization, and clip length only *after* redaction as `rpl-alert-worker::error_body` does).

#### M3. Empty or whitespace-only `HEALTHCHECK_PING_URL` secret is silently downgraded to `Warn` ("not set") instead of `ALERT`
- **Where:** `crates/rpl-publisher-worker/src/heartbeat.rs:52-58` (and test at `heartbeat.rs:218`)
- **Problem:** `url.map(str::trim).filter(|u| !u.is_empty())` treats `Some("")` and `Some(" \n")` identically to `None` (binding unset). If an operator pipes an empty or whitespace-only file (for example, a failed `curl | jq` without `pipefail`, or an accidental newline) into `wpub secret put HEALTHCHECK_PING_URL`, then:
  - `wpub secret list` shows `HEALTHCHECK_PING_URL` is configured;
  - the Worker logs only `Level::Warn` (`is not set`), so `rpl-alert` does **not** page;
  - a newly created Healthchecks.io check stays in state `new` and does **not** page either.
  That produces a silent total loss of the outside heartbeat.
- **Fix:** Distinguish `None` (`Ping::Unconfigured`) from `Some(raw)`: trim `raw` (to tolerate trailing `\r\n`/`\n` from `jq -r` or accidental outer spaces), and if the trimmed string is empty, reject it via the `Ping::BadUrl` / `Level::Error` (`ALERT: heartbeat: ...`) path rather than `Ping::Unconfigured`. Update the test at `heartbeat.rs:218` accordingly.

---

### Minor

#### m1. `check_ping_url` accepts a bare origin with no path (e.g. `https://hc-ping.com`)
- **Where:** `crates/rpl-publisher-worker/src/config.rs:229-231`, `crates/rpl-publisher-worker/src/config.rs:277-283`
- **Problem:** `check_ping_url` delegates directly to `check_url`, which allows an empty path because `mirror.api_base` (`https://api.github.com`) has none. For a ping URL, omitting the check path (`https://hc-ping.com`) passes validation, then gets `404`/`405`/`301` on every run and logs only `Level::Warn` instead of paging immediately via `ALERT: heartbeat:`.
- **Fix:** In `check_ping_url`, after `check_url(url, allow_loopback_http)?`, require a path component (e.g., verify `rest` after `"://"` contains `'/'`; since `check_url` already rejects trailing `'/'` and empty segments, this guarantees at least one non-empty path segment).

#### m2. Safety stops (`Verdict::Latched`) wait 50 minutes (or forever on a `new` check) instead of pinging `/fail`
- **Where:** `crates/rpl-publisher-worker/src/heartbeat.rs:49-51`
- **Problem:** On `Verdict::Latched` (fork, rollback, tampered state, forbidden mirror commit), skipping the ping delays the outside-Cloudflare page by `timeout + grace = 50 min` (and if the check is still `new` before its first success ping, Healthchecks.io will never page at all). If the Tail Worker or its Slack webhook is broken at the same time, the operator loses immediate notification (Healthchecks.io also pages email).
- **Fix:** Consider sending a best-effort empty `POST` to `{url}/fail` on `Verdict::Latched` (supported by Healthchecks.io for both UUID and `<ping-key>/<slug>` URLs with `methods: "POST"`, and transitions even a `new` check immediately to `down`). Keep `Verdict::Stopped` silent so latched runs still make no outbound requests. If intentionally omitted to stay vendor-neutral across dead-man's switches, document that decision in `src/heartbeat.rs` and `README.md`.

#### m3. Ping reuses `CONFIG.fetch_backstop_ms()` (30 s) instead of a dedicated shorter timeout
- **Where:** `crates/rpl-publisher-worker/src/lib.rs:129-130`, `crates/rpl-publisher-worker/src/lib.rs:149-156`
- **Problem:** `ping_http` is copied from `http` with `backstop_ms = max(http_timeout_ms, tsa_timeout_ms)` (30 s in production). While 30 s is safely inside the 15-minute Cron Trigger wall-clock limit, coupling the heartbeat timeout to the log/mirror `http_timeout_ms` means a blackholed heartbeat endpoint stalls invocation completion for 30 s (or more if `http_timeout_ms` is later raised) and prevents `heartbeat::after_run` from having an explicit bound of its own.
- **Fix:** Define `pub const TIMEOUT_MS: u64 = 10_000;` in `src/heartbeat.rs` (matching `rpl-alert-worker`'s `SLACK_TIMEOUT_MS`) and construct `let ping_http = FetchHttp::new(heartbeat::TIMEOUT_MS);` in `src/lib.rs`.

#### m4. Runbook P10: `"channels": "*"` ordering, `"unique"` update semantics, and fresh-deploy vs upgrade flow
- **Where:** `docs/DEPLOY.md:764-799`
- **Problem:**
  1. In Healthchecks.io, `"channels": "*"` attaches only the integrations that exist in the project **at the time step 1 runs**. If the CTO adds Slack/email integrations *after* step 1, the check has none (or only default email). Step 3 (`GET /api/v3/checks/`) also does not check integrations.
  2. Line 782-783 says `"With 'unique', running it again returns the existing check instead of a second one."` — in Healthchecks v3, `POST /api/v3/checks/` with `"unique": ["name"]` **updates** the existing check with the posted fields (returning HTTP 200), which overwrites manual UI edits if re-run.
  3. Step 2 (`wpub secret put ...` then `wpub deploy -e production`) is the right order for upgrading the existing live 0.1.2 Worker, but on a fresh deployment following P1–P10 in order, P7 already deployed 0.2.0 without `HEALTHCHECK_PING_URL` (so P8/P9 run without it) and P10.2 redundantly redeploys.
- **Fix:**
  - State explicitly before step 1 that the CTO's Slack and email integrations must be added in the Healthchecks.io web UI **before** running step 1, and add a read-only check of `GET https://healthchecks.io/api/v3/channels/` (piped to `jq '[.channels[] | {name, kind}]'`) in step 3 (or step 1) to verify integrations exist.
  - Note that re-running step 1 with `"unique": ["name"]` updates the existing check in place.
  - Clarify in step 2 that `wpub deploy -e production` is for upgrading a pre-0.2.0 deployment (on a fresh deployment, set `HEALTHCHECK_PING_URL` alongside the other secrets in P7).

#### m5. Unit and e2e test coverage gaps
- **Where:** `crates/rpl-publisher-worker/src/heartbeat.rs:180-261`, `crates/rpl-publisher-worker/tests/e2e.rs:298-431`, `crates/rpl-publisher-worker/tests/common/fake_github.rs:412-415`
- **Problem:**
  - `heartbeat.rs` unit tests don't cover: slug-style URLs (`https://hc-ping.example/<ping-key>/<slug>`), bare-origin or trailing-slash URLs, `302` redirect responses, `HttpError::Timeout` / `HttpError::TooLarge`, or transport errors containing only the secret path or a host-normalized URL (`Recorder` at line 149 always interpolates the exact `{url}`).
  - `tests/e2e.rs` never checks that the secret heartbeat path (`/hc/TEST-ONLY-`) is absent from `wrangler.log`, and `fake_github.rs:412-415` doesn't verify that the `POST /hc/...` body is empty and carries no `Authorization` header.
- **Fix:** Add the missing cases to `heartbeat::tests`, assert `!body.is_empty()` fails / `header("authorization").is_none()` in `fake_github.rs` (or record and assert them), and assert `!lines.contains("/hc/")` in `tests/e2e.rs`.

#### m6. Documentation drift across `README.md`, `docs/ALERTING.md`, and `docs/DEPLOY.md`
- **Where:**
  - `crates/rpl-publisher-worker/README.md:147-153`
  - `docs/ALERTING.md:1-18`
  - `docs/DEPLOY.md:242-244`, `docs/DEPLOY.md:810-828`
- **Problem:**
  - `README.md:149-153` says error-level lines *"are exactly:"* and omits the new `ALERT: heartbeat: ...` introduced at line 168.
  - `docs/ALERTING.md` still describes *"Two independent parts"* (Tail Worker + GitHub Actions freshness workflow) with no mention of the outside heartbeat, even though `docs/DEPLOY.md:242-244` instructs operators: *"Where [`docs/ALERTING.md`] and this runbook differ, stop and reconcile them before going on."*
  - `docs/DEPLOY.md:810-828` ("Stopping, and rolling back") mentions Slack and freshness alerts when latching the publisher or disabling the cron, but omits that Healthchecks.io will also page after ~50 min (and how to pause it for planned maintenance).
- **Fix:** Add `ALERT: heartbeat: ...` to `README.md:149-153`; add the outside heartbeat to `docs/ALERTING.md`; note the ~50 min outside heartbeat page under "Stopping, and rolling back" in `docs/DEPLOY.md`.

---

### Nit

#### n1. `README.md:297` points `(below)` to a section that is above
- **Where:** `crates/rpl-publisher-worker/README.md:297`
- **Problem:** *"Optional: `HEALTHCHECK_PING_URL`, the outside heartbeat's ping URL (below)."* — "The outside heartbeat" is at line 155, above "Configuration".
- **Fix:** Change `(below)` to `("The outside heartbeat" above)`.

#### n2. `check_ping_url` error message mentions `test_only_fake_github`
- **Where:** `crates/rpl-publisher-worker/src/config.rs:285-290`
- **Problem:** When `HEALTHCHECK_PING_URL` is set to plain `http://`, the `ALERT: heartbeat:` line quotes `check_url`'s mirror-oriented message `(plain http is allowed only to a loopback host, and only in a TEST-ONLY build (test_only_fake_github with the test-only-fake-github feature))`.
- **Fix:** Drop the parenthetical `test_only_fake_github` reference from `check_url` (or map it in `check_api_base` / `check_ping_url`).

#### n3. Process substitution `-H @<(...)` in ```` ```sh ```` blocks and missing `Content-Type` header in P10
- **Where:** `docs/DEPLOY.md:773-777`, `docs/DEPLOY.md:796-798`
- **Problem:** `-H @<(printf ...)` works in `bash` and `zsh`, but not POSIX `sh`/`dash`; S7 and P6 (`docs/DEPLOY.md:366, 672`) use portable `printf 'header = "..."\n' ... | curl -K -` (or `curl -H @-`). Also, step 1 relies on Healthchecks.io parsing JSON sent with `curl --data`'s default `application/x-www-form-urlencoded` content type.
- **Fix:** Prefer `printf 'X-Api-Key: %s\n' "$(cat "$HC_KEY_FILE")" | curl ... -H @-` (works in POSIX `sh`, `bash`, and `zsh` with the same process-list hygiene) and add `-H 'Content-Type: application/json'` to step 1.

#### n4. Pin `ALERT: heartbeat` kind in `rpl-alert-worker`
- **Where:** `crates/rpl-alert-worker/src/classify.rs:6-9`, `crates/rpl-alert-worker/src/classify.rs:389-440`, `crates/rpl-alert-worker/README.md:19`
- **Problem:** `classify::kind_of` maps `rpl-publisher-worker: ALERT: heartbeat: the secret ...` to `"ALERT: heartbeat"` (cutting at the `:` after `heartbeat`), which deduplicates stably, but `rpl-alert-worker`'s docs and `the_publishers_alert_lines` test don't list it yet.
- **Fix:** Add `ALERT: heartbeat: ...` to `the_publishers_alert_lines` and update the doc list (especially if fixing M1 in `rpl-alert-worker`).

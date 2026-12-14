# Confirmation: outside heartbeat fix round (`rpl-publisher-worker` 0.2.0)

**Verdict: Approve**

Reviewed `git diff HEAD~1 HEAD -- . ':!review'` (`b130048`, `fix round: 425a695`) against every finding in `review/REVIEW.md`.

Checks run offline with vendored dependencies:
- `cargo --config review/vendor-config.toml test -p rpl-publisher-worker --offline -- heartbeat config`: 10 passed, 0 failed.
- `cargo --config review/vendor-config.toml test -p rpl-alert-worker --offline --lib`: 38 passed, 0 failed.
- `cargo --config review/vendor-config.toml clippy -p rpl-publisher-worker -p rpl-alert-worker --offline --all-targets -- -D warnings`: clean.
- `cargo --config review/vendor-config.toml clippy --target wasm32-unknown-unknown -p rpl-publisher-worker -p rpl-alert-worker --offline -- -D warnings`: clean.
- Verified `printf ... | curl -sS -H @- -H 'Content-Type: application/json' --data ...` locally under POSIX `sh`.

---

## Resolution of review findings

### Major

- **M1 — Resolved.** `crates/rpl-publisher-worker/src/heartbeat.rs:79-85` (`Ping::Unconfigured`) and `heartbeat.rs:125-144` (`Ping::Failed`) now log at `Level::Info`, never `Level::Warn`, so completed publisher runs stay clean for `rpl-alert-worker`'s `CLEARED` notices (tested at `heartbeat.rs:307-313, 366-374`; documented in `heartbeat.rs:11-15` and `crates/rpl-publisher-worker/README.md:178-183`).
- **M2 — Resolved.** `crates/rpl-publisher-worker/src/heartbeat.rs:53-62, 135-144` logs request errors strictly by `HttpError` variant (`timed out`, `answer longer than {max} bytes`, `transport error`, `request error`), never interpolating runtime error text. Unit tests (`heartbeat.rs:255-260, 351-375`) verify URL, path-only, and uppercased-host transport errors leak no secret fragment.
- **M3 — Resolved.** `crates/rpl-publisher-worker/src/heartbeat.rs:79-103` separates `None` (`Ping::Unconfigured`, `Level::Info`) from `Some(raw)` whose trimmed value is empty (`Err("it is empty")` → `Ping::BadUrl`, `Level::Error`, `ALERT: heartbeat:`). Verified at `heartbeat.rs:314-340`.

### Minor

- **m1 — Resolved.** `crates/rpl-publisher-worker/src/config.rs:238-248` requires a path segment after the authority (`rest.contains('/')`, combined with `check_url`'s trailing-slash and empty-segment rejections); bare origins with or without port are tested at `heartbeat.rs:321-322`.
- **m2 — Resolved.** `crates/rpl-publisher-worker/src/heartbeat.rs:74-78, 104-124` sends one empty, credential-free `POST` to `{url}/fail` (`Ping::FailSent`) on `Verdict::Latched { .. }` (both `written: true` and `written: false`), while `Verdict::Stopped` returns `Ping::NotDue` and sends nothing. Latch semantics are sound: `Trigger::run` writes the latch and logs `SAFETY STOP` before `after_run` executes, `after_run` has no access to R2 or the mirror, subsequent latched triggers make zero outbound requests, and a failed latch write (`written: false`) safely re-latches on the next trigger (Healthchecks.io deduplicates repeated `/fail` on an already-`down` check).
- **m3 — Resolved.** `crates/rpl-publisher-worker/src/heartbeat.rs:30` defines `TIMEOUT_MS = 10_000` and `crates/rpl-publisher-worker/src/lib.rs:130` constructs a dedicated `FetchHttp::new(heartbeat::TIMEOUT_MS)` for `ping_http`.
- **m4 — Resolved.** `docs/DEPLOY.md:767-816` adds step 0 listing existing integrations via `GET /api/v3/channels/` before creating the check, documents that `"unique"` updates the existing check in place (`792-794`), distinguishes upgrading a pre-0.2.0 deployment from a fresh deployment (`795-805`), and checks `{status, last_ping, n_pings, channels}` in step 3 (`812`).
- **m5 — Resolved.** `crates/rpl-publisher-worker/src/heartbeat.rs:157-375` covers UUID and slug URLs, bare origin, `:443`, trailing slash, `302`/`404`/`500`, `Timeout`, `TooLarge`, and URL/path/host-case transport errors; `tests/common/fake_github.rs:76-81, 465-481` counts `/fail` and unexpected bodies/credentials; `tests/e2e.rs:371-372, 406-410, 441-451` checks `fails()`, `heartbeat_unexpected == 0`, and `!log.contains("/hc/")`.
- **m6 — Resolved.** `crates/rpl-publisher-worker/README.md:147-154` adds `ALERT: heartbeat` to the error-level alert list; `docs/ALERTING.md:3-6, 21-33` documents the outside heartbeat; `docs/DEPLOY.md:832-835, 843-845` notes the ~50 min heartbeat page and pausing instructions under "Stopping, and rolling back".

### Nit

- **n1 — Resolved.** `crates/rpl-publisher-worker/README.md:308-309` now says `("The outside heartbeat", above)`.
- **n2 — Resolved.** `crates/rpl-publisher-worker/src/config.rs:220-228, 302-304` removes `test_only_fake_github` from `check_url` and appends it only in `check_api_base` (asserted in `heartbeat.rs:335-339`).
- **n3 — Resolved.** `docs/DEPLOY.md:773-774, 783-786, 810-812` uses POSIX-portable `-H @-` for all three P10 `curl` commands and adds `-H 'Content-Type: application/json'` to step 1.
- **n4 — Resolved.** `crates/rpl-alert-worker/src/classify.rs:392-397` pins `ALERT: heartbeat: ...` → `"ALERT: heartbeat"` in `the_publishers_alert_lines`, and `crates/rpl-alert-worker/README.md:19` lists it.

---

## E2E `/fail` race check and new findings

The `/fail` counts in `crates/rpl-publisher-worker/tests/e2e.rs` (`371-372, 406-410, 441`) do not race under `wrangler dev --test-scheduled`: Miniflare awaits the `scheduled()` Promise (including `heartbeat::after_run`'s `POST /hc/.../fail`, where `FakeGitHub::heartbeat_reply` increments `heartbeat_fails` before replying `200 OK`) before returning HTTP `200` to `GET /__scheduled`.

No Blockers, Majors, or Minors introduced. Two optional nits for a future cleanup:

### Nit

#### c1. `tests/e2e.rs:363-467` — wait on `"heartbeat: the safety stop was reported"` inside `fire()` instead of `wait_for`
- **Where:** `crates/rpl-publisher-worker/tests/e2e.rs:363, 371, 387, 430, 456-467`
- **Detail:** `wait_for` scans the whole `wrangler.log` from byte 0, so it only synchronizes the first safety stop (at 30); triggers 50 and 70 wait on `"SAFETY STOP"` and rely on `/__scheduled` completing synchronously. Passing `"heartbeat: the safety stop was reported"` as `expect` to `worker.fire(at(30/50/70), ...)` and asserting `lines.contains("SAFETY STOP")` on the returned per-trigger slice (mirroring `done`) synchronizes all three safety stops on their own log slice and removes `wait_for`.

#### c2. `src/lib.rs:144` — stale comment
- **Where:** `crates/rpl-publisher-worker/src/lib.rs:144`
- **Detail:** Comment still says `after a completed run only`, whereas `heartbeat::after_run` now also reports safety stops (`Verdict::Latched`).

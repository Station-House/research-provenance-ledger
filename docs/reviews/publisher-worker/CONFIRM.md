# Confirmation review: `rpl-publisher-worker` fix round (`c6538f7..800f550`)

**Reviewer:** Neon
**Scope:** `git diff c6538f7..800f550` (merge of `origin/main` `28d726d` + `rpl-publisher` 0.2.1 + `rpl-publisher-worker` rework).

## Verdict: Request changes

All blockers (**B1**, **B2**), majors (**M1–M4**), minors (**m1–m5**), and nits (**n1–n5**) from `review/REVIEW.md` are resolved, the merge conflict in `crates/rpl-log-worker/scripts/e2e.sh` (`28d726d`) is clean, and the new architecture (bounded first-parent history walk, HMAC-authenticated R2 state, rolling audit, and bootstrap CLI) is solid and thoroughly tested.

No blockers or majors remain. I am requesting one small final polish pass in this PR for three minor items—including one genuine transient-error-latching bug introduced in `read_path`, the orchestrator's planned Open Question 2 follow-up, and safer key input for `bootstrap-worker-state`—plus a recommendation on the stale-audit alert. No further design rework is needed.

---

## Checklist Verification

### 1. Previous findings and §3 safeguards
- **B1 (oversize `checkpoint` & `published_head`):** **Resolved.** `TreeItem` now carries `size` and `mode` (`github.rs:378-386`); `snapshot_at` (`:959-968`) rejects non-regular `checkpoint` and classifies oversize `checkpoint` as `File::Oversize` → `Copy::Foreign` without fetching the blob; `read_blob` (`:751-754`) and `read_path` (`:777-789`) handle `HttpError::TooLarge` and GitHub's `403 too_large`; `published_now` (`:1260`) returns a non-matching capped buffer so `rpl-publisher` classifies it as `BadHeadCopy` (`ErrorClass::Safety`).
- **B2 & §3(ii) (bounded history walk & allowlist):** **Resolved.**
  - `MAX_CATCHUP_COMMITS = 32` (`github.rs:127`, enforced in `walk` `:930`).
  - Merge commits (`:944`), reaching root without `saved` (`:939`), chains > 32 (`:930`), `Link: rel="next"` pagination (`:840-845`), `files.len() >= 300` (`:858`), missing `files` (`:855`), and commits > 8 MiB (`:827-834`) all return `GitHubError::History` (`is_safety() == true`), called via `mirror.verify_tip` in `Trigger::run` (`run.rs:417-423`) before `seal_once_with_state` and latching directly.
  - `check_files` (`github.rs:470-513`) tracks `max`, rejects renames (`previous_filename.is_some()`), rejects anything outside `checkpoint` (`added`/`modified`) and `checkpoints/<20-digits>` (`added`, at most one per commit, strictly above `max`), and rejects `removed`/`modified`/`changed`/`copied`/other paths.
  - `snapshot_at` (`:955-1015`) verifies `checkpoint` is a regular file (`blob`, `100644`), `checkpoints/<max>` is a regular file at exactly that path (`c.kind == "file" && c.path == file`, rejecting symlinks/submodules/directories), and the two are byte-identical.
  - Mid-run ref movement returns `GitHubError::TipMoved` (`:1024`, retryable) so the next trigger verifies the new tip.
- **M1, M3 & §3(i) (rolling audit & main-path cliff):** **Resolved.**
  - `audit_step` (`rpl-publisher/src/audit.rs:382`) pins `target = main.head` at cycle start (`:485`), proves `L` extends both `target` and saved progress (`:418`, `:422`), bounds each step by `max_entries` (256-aligned), `max_seal_records` (hard bound, stopping mid-bundle if needed), and `max_tile_fetches` (at bundle boundaries, guaranteed forward progress), saves intermediate progress via `TileSet::root_at` + `SealScanner::state_at` (`:595-635`) under the separate `audit-scan-state` key (never touching `scan-state`), latches immediately on any `ScanAlarms` (`:443`, `:582`) or fork/rollback, and at the target proves `L` extends `main.head` (`:468`) and compares binding/verifier/policy and `counted_at` below `min(target, main.head)` plus whole-state equality at equal size (`:508-544`).
  - Unreadable `scan-state` is now `PublishError::ScanStateUnreadable` (`ErrorClass::Transient`, `rpl-publisher/src/seal.rs:355`, `error.rs:171`), and the Worker pre-reads `scan-state` as `StateError::Unreadable` → counted retryable failure (`run.rs:426-429`, `:505`).
- **§3(iii) (bootstrap):** **Resolved.**
  - Emptiness is judged strictly from the root tree (`github.rs:886-892`, never listing `checkpoints/`), checking neither `checkpoint` nor `checkpoints` is present; the empty initial commit is persisted in `mirror-tip` (`run.rs:530`).
  - Non-empty mirror with no `mirror-tip` latches with `GitHubError::NotBootstrapped` naming `bootstrap-worker-state`.
  - `rpl-publisher bootstrap-worker-state` (`bin/rpl-publisher.rs:457-549`) checks clean git clone, runs `check_mirror_with_state`, and writes both authenticated `mirror-tip` and `scan-state` (mode `0600`, `create_new`).
- **M2:** **Resolved.** `Config::check_deploy_env` (`config.rs:260`, called in `build.rs:55`) restricts non-`dev` builds to `https://api.github.com` and `https://` log URLs (and forbids `test_only_fake_github`).
- **M4:** **Resolved.** `AbortOnDrop` (`host.rs:89-109`) aborts `AbortController` on caller drop, `TooLarge`, transport error, or backstop timeout, disarmed only after `read()` returns `Ok`.
- **m1–m5 & n1–n5:** **Resolved.** `FetchHttp` redacts `Authorization` values (whole + bearer token, `host.rs:113-139`); `409 | 422` handled (`github.rs:1105`); `GitHubError::is_safety` + `safety_fault()` latches even if core maps to `Mirror` (`github.rs:329`, `run.rs:450`); all 8 negative test cases addressed (with valid rationale for the 2 now-unreachable ones); README runbooks added; publisher `worker-build` removed from CI `check` job while keeping wasm32 clippy; `.no_proxy()`, `MAX_LATCH_QUOTE = 512`, `add_entry` 200 assertion, and `mode == "100644"` all in place.

---

### 2. Open Question 2 (intermediate entries during the walk)
The orchestrator's proposal is **right and sufficient against a GitHub-only writer**, with two implementation notes:
1. **Strict monotonicity is already implemented:** `check_files` (`github.rs:504-508`) already enforces `size > max` (and at most one entry per commit).
2. **Reading and opening every walked added entry:**
   - Pass `&WitnessPolicy` to `verify_tip` (it is already in `publisher.log().policy()` at `run.rs:417`).
   - For each walked commit that adds `checkpoints/<size>` (excluding `size == max` if you want to avoid reading `checkpoints/<max>` twice—or read every added entry once and reuse the last one for `snapshot_at`, costing **0 extra requests** on a 1-commit catch-up and 1 request per strictly intermediate commit): read it with `self.read_path(&commit, &entry_path(size))` (which checks regular file `c.kind == "file" && c.path == file` and handles `File::Oversize` cleanly!), then open it with `policy.open(&bytes)` and require `cp.checkpoint().size == size`. Any failure returns `GitHubError::Corrupt` (safety latch). Also open `checkpoints/<max>` under `policy.open` in `snapshot_at`.
   - **What this closes vs. what stays for `check-mirror`:** This completely closes planting junk, unsigned, wrong-size, oversize, or symlink entries at intermediate sizes. The only thing a GitHub-only writer (without the log key) can still push is a genuine log-signed **unsealed batch checkpoint** copied from `GET /checkpoint` (which passes `policy.open`), which remains caught by `check-mirror` (`MirroredWithoutSeal`)—the expected §7.3 residual.
   - **Optional extra check:** You can also reject empty commits (`files.is_empty()`) in `check_files` since `GitHubMirror` never creates empty commits (though keeping them bounded by `MAX_CATCHUP_COMMITS = 32` is already safe). Consistency proofs between intermediate walked entries aren't needed against a GitHub-only writer (the log doesn't equivocate without the log key) and `check-mirror` audits full consistency.

---

### 3. HMAC Soundness
- **Domain separation:** Sound (`worker_state.rs:55`, `:77-85`). Fixed NUL-terminated domain string `b"rpl-publisher-worker state object v1\0"` + big-endian `u64` length-prefixed full bucket key (`<prefix>scan-state`, `<prefix>audit-scan-state`, `<prefix>mirror-tip`) + payload. Separates both object kind and prefix cleanly with no framing ambiguity.
- **Constant-time comparison:** Sound (`worker_state.rs:157-160`). Canonical 64-char lowercase hex decoded and verified via `hmac::Mac::verify_slice`.
- **Verified before use & bad tag latches:** Sound. All three trusted objects (`MIRROR_TIP`, `SCAN_STATE`, `AUDIT_STATE`) go through `read_state` → `open_object` before decoding or use; both `Malformed` and `BadTag` map to `StateError::Tampered` → `Trigger::latch` (never discarded).
- **Key never logged:** Sound. `StateKey` wraps `Zeroizing<Vec<u8>>`, `Debug` is `"StateKey(<redacted>)"`, no `Display`, errors never include key bytes.
- **Supplying the key safely to `bootstrap-worker-state`:** See **Remaining Finding F2** below.

---

### 4. New Issues Check (races, loops, latch, transient-latching)
- **Races:** Overlapping triggers are safe: `snapshot()` catches mid-run moves via `TipMoved`; concurrent `PATCH`es lose via `409`/`422` → `HeadMoved`; an idle slower run doesn't overwrite `mirror-tip` (`Some(&tip) != saved` at `run.rs:537`), and if a slower run had walked an intermediate commit and wrote an ancestor `mirror-tip`, the next run walks forward from it safely.
- **Unbounded loops:** None found. `walk` is bounded by `MAX_CATCHUP_COMMITS = 32`; `commit_files` by `MAX_COMMIT_FILES = 300` / `8 MiB`; `read_bounded` guarantees forward progress (`stop > from`) on every step even mid-bundle or when `max_tile_fetches` is already reached; `root_at` is bounded by `MAX_ROOT_ROUNDS = 64`.
- **Latch bypass:** None found (`check_latch` runs first, fails closed on R2 read error).
- **Transient error latching by mistake:** Found one genuine issue—**Remaining Finding F1** below (`read_path` mapping truncated/invalid JSON on `200 OK` to `GitHubError::Corrupt` → safety latch).

---

### 5. Audit Bounds (`max_entries = 4096`, `max_seal_records = 64`, `max_tile_fetches = 128`, `alert_after_hours = 168`)
- **`max_entries = 4096` / `max_tile_fetches = 128`:** Reasonable for Cloudflare Workers Paid plan (1,000 subrequests/invocation; ~20–30 for sealing + ~130–160 for one audit step is well within budget). Note in docs that Paid plan is required (Free plan's 50-subrequest limit will bind).
- **`max_seal_records = 64`:** Reasonable estimate, **must be benchmarked on real wasm32 / Workers** before production deploy: 64 records × (ML-DSA-87 + SLH-DSA + up to 6 RSA-3072/P-384 tokens) in wasm32 could take ~1–3s of CPU, which fits Paid Workers' 30s default `limits.cpu_ms` if configured, but should be measured rather than guessed.
- **`alert_after_hours = 168` (should it scale with log size?):** **Yes (or alert on stall time).** Note a small arithmetic error in `cron-fix-report.md:268`: at 64 seal records/step × 144 triggers/day = 9,216 seals/day (~18,000 entries/day on a slow log where half are seals), 7 days (168 hours) is **~64,512 seals (~126,000 entries)**, *not* 3 million entries (`3M / 18k = 167 days`, not 167 hours). At 144 seals/day (~52,560 seals/year), a fixed 168-hour cycle-age alert will start false-paging every 10 minutes around month 15! See **Remaining Finding F3**.

---

### 6. Tests and E2E
The unit tests (`rpl-publisher/tests/{audit,cli,scan_state}.rs`, `rpl-publisher-worker/src/{tests,config,github}.rs`) and the e2e (`rpl-publisher-worker/tests/e2e.rs`) prove all the new properties cleanly—history walk rejections, `NotBootstrapped`, oversize copies without blob fetches, HMAC tamper detection on all three objects, unreadable `scan-state` retrying without a full scan, multi-step rolling audit + evidence preservation when `stopped` is unwritable, and the full deletion → revert re-latch → bootstrap → resume runbook under `wrangler dev`.

---

## Remaining Findings

### Minors

#### F1. `read_path` maps any JSON parse failure on `200 OK` to `GitHubError::Corrupt` (safety latch)
- **Where:** `crates/rpl-publisher-worker/src/github.rs:792-796`
- **Problem:** To catch directories (which GitHub's Contents API returns as a JSON array `[...]`), line 793 maps every `serde_json::from_slice` error to `GitHubError::Corrupt` (`is_safety() == true`). A transient truncated HTTP `200` body or proxy/CDN HTML error page returned with status `200` would therefore **latch the Worker** instead of retrying as `GitHubError::Malformed`.
- **Concrete fix:** Parse as `serde_json::Value` first:
  - if `serde_json::from_slice::<serde_json::Value>(&resp.body)` fails → return `Err(Self::malformed(&what, "invalid JSON"))` (transient/mirror error, **no latch**);
  - if the parsed value is `Value::Array(_)` → return `Err(not_a_file())` (`GitHubError::Corrupt`, latches);
  - otherwise deserialize `ContentResponse` via `serde_json::from_value`, mapping errors to `Self::malformed(...)`, and keep `if c.kind != "file" || c.path != file { return Err(not_a_file()); }`.
  Add a unit test verifying malformed/truncated JSON on `200` returns `Malformed` (`!is_safety()`), while a JSON array (directory) returns `Corrupt` (`is_safety()`).

#### F2. `bootstrap-worker-state` accepts `STATE_HMAC_KEY` only via env var (shell-history exposure and trailing-newline risk)
- **Where:** `crates/rpl-publisher/src/bin/rpl-publisher.rs:469-479`, `crates/rpl-publisher-worker/README.md:160`
- **Problem:** Reading `STATE_HMAC_KEY` only from the environment encourages inline `STATE_HMAC_KEY=<key> rpl-publisher ...` (leaking the secret to shell history and `/proc/<pid>/environ`), unlike `rpl-ops resign-checkpoint --key <file>`. Also, because `StateKey::new` uses raw bytes without trimming, a trailing `\n` mismatch between a key file and `wrangler secret put` would cause the Worker to latch immediately on `Tampered`.
- **Concrete fix:** Add an optional `--state-key-file <path>` flag to `bootstrap-worker-state` (reading from a file into `Zeroizing<String>`, trimming a single trailing `\r?\n` to match `wrangler secret put` and `$(cat file)`), keep `STATE_HMAC_KEY` as fallback (wrapping `k` in `Zeroizing`), and update `README.md:160` to show `--state-key-file` with `umask 077`.

#### F3. Stale-audit alert (`alert_after_hours = 168`) will false-page after ~1.2 years on a steady log (and report math slip)
- **Where:** `crates/rpl-publisher-worker/src/run.rs:586-599`, `crates/rpl-publisher-worker/README.md:189`, `review/cron-fix-report.md:268`
- **Problem:** Measuring only `scheduled_ms - started_ms >= 168h` guarantees false-positive pages every 10 minutes once the log passes ~64,512 seals (~1.23 years at 144 seals/day) or ~4.1M entries, while taking up to 7 days to notice a genuinely stalled audit on a small log.
- **Concrete fix:** Either (a) add `last_progress_ms` (or check a size-scaled cycle budget: `expected_steps = (target.size.div_ceil(max_entries)).max(main_seals.div_ceil(max_seal_records))`, alerting if `hours >= alert_after_hours.max(expected_hours * 2)`) so the alert scales automatically with log size, or (b) if keeping fixed `alert_after_hours` for v0.1.0, correct the `~126k entries / ~64k seals` (~1.2 years) math in docs and document raising it or switching to a stall timer before year 2.

#### F4. Open Question 2 follow-up: open walked intermediate entries under the genesis policy
- **Where:** `crates/rpl-publisher-worker/src/github.rs:877-918`, `:955-1015`; `crates/rpl-publisher-worker/src/run.rs:417`
- **Concrete fix:** Pass `&WitnessPolicy` to `verify_tip`, read each walked commit's added `checkpoints/<size>` via `read_path` (reusing the final `max` entry in `snapshot_at` to avoid a duplicate request on 1-commit catch-ups), open each note under `policy.open`, and require `cp.checkpoint().size == size` (failing with `GitHubError::Corrupt`, safety latch). Add a unit test pushing a junk intermediate entry followed by a real larger entry and asserting `verify_tip` latches.

---

### Nits

- **N1 (`crates/rpl-publisher/src/audit.rs:559`):** Use `.saturating_add(bounds.max_entries)` on `(from / BUNDLE) * BUNDLE + bounds.max_entries` to avoid overflow if a library caller passes a huge `max_entries`.
- **N2 (`crates/rpl-publisher/src/bin/rpl-publisher.rs:487`):** Pass `--ignored` to `git status --porcelain --untracked-files=all --ignored` so a gitignored stray file inside `checkpoints/` cannot be read by `DirMirror` during `bootstrap-worker-state`.
- **N3 (`crates/rpl-publisher-worker/src/github.rs:840-845`):** Check `l.to_ascii_lowercase().contains("rel=\"next\"") || l.to_ascii_lowercase().contains("rel=next")` on the `Link` header (RFC 8288 permits unquoted `rel=next`).
- **N4 (`crates/rpl-publisher/tests/cli.rs`):** Add a test (or assert in `rpl-publisher/tests/e2e.rs`) exercising a full successful `bootstrap-worker-state` run and verifying both output files open cleanly with `open_object`.

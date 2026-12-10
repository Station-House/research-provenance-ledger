# Cross-model review: `rpl-publisher-worker` 0.1.0 (branch `rust/publisher-worker`, head `c6538f7`)

**Reviewer:** Neon
**Scope:** `git diff origin/main...HEAD` (`crates/rpl-publisher-worker` 0.1.0, e2e wiring, CI steps) against SPEC §7.1, §7.3, §21, Appendix A, and `crates/rpl-publisher/src/{mirror,seal,scan_state,io,error,dir_mirror}.rs`.

## Verdict: Request changes

The Worker architecture is clean, faithful to `rpl-publisher`'s trait boundaries, and well tested on the happy path and core failure modes. Two blockers must be fixed before merge—one in `GitHubMirror`'s handling of oversize foreign `checkpoint` files (which silently downgrades a safety alarm to a retryable mirror error and never sets the latch), and one where a GitHub-only write attacker can delete entries or roll back the mirror tip without triggering an alarm—alongside the planned scaling rework (items 3(i)–(iii)) and several majors/minors below.

---

## Findings

### Blockers

#### B1. Oversize `checkpoint` fails to trigger `ForeignHeadCopy` / safety latch, and `published_head()` misclassifies it as `ErrorClass::Mirror`
- **Where:** `crates/rpl-publisher-worker/src/github.rs:114`, `:307-312`, `:571-586`, `:589-619`, `:646-667`, `:720-747`, `:866-873`, `:938-944`
- **Problem:**
  1. `read_blob` (`github.rs:574`) caps the HTTP response at `MAX_NOTE_RESPONSE` (`1,463,636` bytes, `:114`). With GitHub's 60-character base64 line breaks, any blob larger than ~1.04 MiB exceeds `MAX_NOTE_RESPONSE`, causing `FetchHttp` to abort with `HttpError::TooLarge` before `read_blob` ever parses `b.size`. That propagates as `GitHubError::Http` → `PublishError::Mirror` (`ErrorClass::Mirror`), **not** `MirrorRefusal::ForeignHeadCopy` (`ErrorClass::Safety`). The oversize `Copy::Foreign(len)` branch at `github.rs:577` and `:726-729` is effectively dead code for blobs ≥ ~1.04 MiB, so an attacker who writes a 2 MiB garbage `checkpoint` file never trips the safety latch.
  2. Even in the narrow window (`1,048,577..~1,080,000` bytes) where `read_blob` succeeds and returns `Ok(Err(len))`, `published_now` (`github.rs:941`) returns `Err(MirrorRefusal::ForeignHeadCopy { len }.into())`. Both callers of `Mirror::published_head()` in `rpl-publisher`—`seal_once_with_state` on an empty mirror (`crates/rpl-publisher/src/seal.rs:291`) and `check_mirror` (`seal.rs:895`)—map errors with `mirror_err`, **not** `mirror_write_err`. That converts `ForeignHeadCopy` into `PublishError::Mirror` (`ErrorClass::Mirror`) instead of `PublishError::BadHeadCopy` (`ErrorClass::Safety`). Compare `DirMirror::head_copy` (`dir_mirror.rs:219-222`), which returns `Ok(Some(bytes))` capped at `MAX_NOTE_LEN + 1` bytes.
  3. On real GitHub, `GET /contents/{path}` returns `403` (`too_large`) for files > 1 MB (`1,000,000` bytes, below `1 << 20`). In `fast_snapshot` (`github.rs:652`), a `403` or `HttpError::TooLarge` propagates as a mirror error instead of falling back to listing/verification; in `publish_now` (`github.rs:868`), an oversize file at `checkpoints/<size>` returns `403`/`TooLarge` instead of `MirrorRefusal::SizeTaken(size)`.
- **Concrete fix:**
  1. Add `#[serde(default)] size: Option<u64>` to `TreeItem` (`github.rs:307`) and check `item.size.is_some_and(|n| n > MAX_CHECKPOINT_NOTE_LEN as u64)` in `listed_snapshot` (`:725`) before calling `read_blob`, returning `Copy::Foreign(len)` directly without fetching the blob. In `read_blob` (`:574`), also treat `HttpError::TooLarge` as `Ok(Err(MAX_CHECKPOINT_NOTE_LEN as u64 + 1))`.
  2. In `published_now` (`:940-943`), match `DirMirror::head_copy`: when `(Copy::Foreign(_), None)`, return `Ok(Some(vec![0u8; MAX_CHECKPOINT_NOTE_LEN + 1]))` (or a non-matching buffer > `MAX_CHECKPOINT_NOTE_LEN` bytes) so `seal_once_with_state` (empty mirror) and `check_mirror` classify it as `PublishError::BadHeadCopy` (`ErrorClass::Safety`).
  3. In `fast_snapshot` (`:652`), treat `HttpError::TooLarge` or `403` (`too_large`) on `HEAD_FILE` as `Ok(None)` so the non-fast path handles it; in `publish_now` (`:868`), map `HttpError::TooLarge` (and `403` `too_large`) on `entry_path(size)` to `MirrorRefusal::SizeTaken(size)`.
  4. Update `FakeGitHub` (`tests/common/fake_github.rs:440`) to return `403` (`too_large`) on `GET /contents/` for files > 1,000,000 bytes, and add unit tests for > 1 MiB `checkpoint` on both empty and non-empty mirrors through `Trigger::run` and `check_mirror`.

#### B2. GitHub-only write attacker can silently delete mirrored checkpoints or roll back the branch tip without any alarm or latch
- **Where:** `crates/rpl-publisher-worker/src/github.rs:622-641`, `:714-754`; interaction with `crates/rpl-publisher/src/seal.rs:364-374`
- **Problem:** When `tip != mirror-tip`, `snapshot()` runs `listed_snapshot(tip)`, which inspects only the tip commit's tree and never checks ancestry or append-only monotonicity relative to `mirror-tip`. An attacker with **GitHub write access alone** (e.g., a leaked `GITHUB_TOKEN`, even with branch protection active—fast-forward only, no R2 access, no log key) can push a fast-forward commit that:
  - deletes historical entries `checkpoints/<old>` (leaving the largest entry and `checkpoint` intact), or
  - deletes the newest entries and sets `checkpoint` back to an older mirrored entry (or deletes `checkpoints/` and `checkpoint` completely).
  Because the tip tree is internally consistent (`checkpoint == largest remaining entry`), `listed_snapshot` accepts it and overwrites `mirror-tip` with the attacker's commit. On a rollback, `rpl-publisher`'s `load_state` (`seal.rs:366`) sees `scan_state.head.size > mirror.head.size` and silently discards `scan-state` (info log, not a safety error), after which the Worker publishes a new checkpoint over the rolled-back tree. Earlier mirrored checkpoints remain deleted from the branch tip, and neither the run nor the daily rescan ever latches or alerts.
- **Concrete fix:** Implement the orchestrator's planned change 3(ii) (proving `saved` is a linear ancestor of `tip` and latching on any deletion, modification under `checkpoints/`, or unexpected path change), incorporating the safeguards listed in §3(ii) below—especially running the verification so a history violation sets the safety latch directly rather than being swallowed into `PublishError::Mirror`.

---

### Majors

#### M1. Forced rescan overwrites R2 `scan-state` before `audit()` runs, destroying forensic evidence and masking tamper on latch-write failure
- **Where:** `crates/rpl-publisher-worker/src/run.rs:158-162`, `:212-218`, `:417-450`, `:560-569`
- **Problem:**
  1. During a forced rescan (`forced == true`), `BucketScanState::save` immediately overwrites `scan-state` in R2 during `seal_once_with_state`, **before** `finish_rescan` runs `audit(old_state, store.saved())`. If `audit` detects tampering and `bucket.put(STOPPED)` then fails (`run.rs:560`), the next trigger sees the clean overwritten `scan-state`, `audit` passes, and the tampering is permanently erased (contradicting the log message *"the next run will try again from scratch"*). Even when `stopped` writes cleanly, the tampered `scan-state` bytes in R2 have been destroyed.
  2. In `audit()` (`run.rs:212-218`), `o != n` is checked only when `o.size == n.size`. Whenever the forced rescan seals a new entry (`n.size > o.size`), a tampered `old.head.root` with identical `counted_at` is not checked for consistency against `n`.
- **Concrete fix:**
  - If keeping `BucketScanState` for forced rescans: when `forced == true`, buffer `save()` in memory and write `scan-state` to R2 only after `audit` returns `Ok(true)`.
  - Under the planned rolling audit (3(i)): persist the audit's progress under a separate key (`audit-scan-state`), never let the audit overwrite `scan-state`, and prove consistency between the audit's target checkpoint and `scan-state.head` (not just equal-size equality) in addition to comparing `counted_at` below the target size.

#### M2. Production builds do not restrict `mirror.api_base` to `https://api.github.com` (and `log_url` allows loopback HTTP outside `dev`)
- **Where:** `crates/rpl-publisher-worker/src/config.rs:142-200`, `:228-259`; `crates/rpl-publisher-worker/build.rs:45-54`
- **Problem:** `check_api_base` allows any `https://<host>[:port][/path]` (e.g., `https://ghe.example/api/v3` or any mistyped/hostile HTTPS host) even when `DEPLOY_ENV != "dev"` and `test_only_fake_github == false`. SPEC D61 fixes the mirror to a public GitHub repository (`https://api.github.com`). Likewise, `LogConfig::new` allows `http://localhost` / `127.0.0.1` / `[::1]` regardless of `DEPLOY_ENV`.
- **Concrete fix:** In `build.rs` (via a `Config::validate_for_env(&deploy_env, fake_github)` method in `src/config.rs`), when `deploy_env != "dev"`, require `self.mirror.api_base == "https://api.github.com"` and `self.log_url.starts_with("https://")`. Keep arbitrary HTTPS bases disabled unless explicitly opted in for a future GHES target.

#### M3. Unbounded per-run CPU, memory, and tree-listing cost in the current PR (scaling cliffs)
- **Where:** `crates/rpl-publisher-worker/src/run.rs:403-418`; `crates/rpl-publisher-worker/src/github.rs:554-568`, `:670-754`
- **Problem:**
  1. The daily forced rescan scans from leaf 0 inside one Worker invocation, and `rpl-publisher`'s `Run::tiles` (`crates/rpl-publisher/src/seal.rs:323`) retains every fetched entry bundle and hash tile in memory for the duration of the run. Both CPU time and memory (128 MiB Workers isolate limit) grow linearly with log size.
  2. `listed_snapshot` calls `GET /git/trees/<checkpoints>` which GitHub truncates at 100,000 entries or 7 MB (whichever comes first—7 MB hits around 35–45k entries, under a year at 144 seals/day). Past that cliff, every daily forced rescan fails closed.
- **Concrete fix:** Replace both with the orchestrator's planned changes 3(i)–(iii), **with the fixes in the Scaling review section (§3) below**.

#### M4. `FetchHttp` leaves Workers `fetch` requests and response streams un-aborted on caller cancellation or `TooLarge`
- **Where:** `crates/rpl-publisher-worker/src/host.rs:59-75`, `:96-104`
- **Problem:** `rpl-publisher` applies its own `with_timeout` (`tsa_timeout_ms = 10s`, shorter than `FetchHttp::backstop_ms = 30s`). When `with_timeout` cancels a slow TSA request at 10s, `FetchHttp::fetch` is dropped without calling `controller.abort()`. Likewise, returning `Err(HttpError::TooLarge)` inside `read()` (`host.rs:92`, `:100`) drops the response stream without cancelling/aborting the request. In Cloudflare Workers (limit of 6 concurrent outgoing connections per isolate), un-aborted fetches and uncancelled bodies leak connection slots and can stall subsequent subrequests or trigger runtime warnings.
- **Concrete fix:** Wrap `AbortController` in a small RAII guard (`struct AbortOnDrop(Option<AbortController>)` whose `Drop` calls `controller.abort()`, disarmed only after `read()` returns `Ok`).

---

### Minors

#### m1. `FetchHttp` does not redact `Authorization` header values from `worker::Error` transport strings (affects `SEAL_TOKEN`)
- **Where:** `crates/rpl-publisher-worker/src/host.rs:65`, `:98`; `crates/rpl-publisher/src/log.rs:386-389`
- **Problem:** `GitHubMirror` redacts `GITHUB_TOKEN` from `HttpError::Transport` (tested via `Echo`), but `rpl-publisher`'s `LogClient::post_operator` does not redact `SEAL_TOKEN` from `HttpError::Transport`. While Workers `fetch` errors do not normally quote request headers, redacting at `FetchHttp` closes the gap for both tokens in one place.
- **Concrete fix:** In `FetchHttp::fetch` (`host.rs:61-67`), redact every value passed in an `authorization` header (both the full header value and the token after `"Bearer "`) from `HttpError::Transport` before returning.

#### m2. `PATCH /git/refs/heads/<branch>` handles `422` for CAS loss, not `409 Conflict`
- **Where:** `crates/rpl-publisher-worker/src/github.rs:831-842`
- **Problem:** GitHub documents both `422` and `409` on `PATCH /repos/{owner}/{repo}/git/refs/{ref}` for concurrent ref updates. Currently `409` falls into `_ => self.status_error(...)` rather than re-reading the ref and returning `MirrorRefusal::HeadMoved`. Safe (retryable), but less faithful to GitHub's API.
- **Concrete fix:** Match `409 | 422 =>` at `github.rs:831`.

#### m3. `GitHubError::Corrupt` maps to `ErrorClass::Mirror`, not `ErrorClass::Safety`
- **Where:** `crates/rpl-publisher-worker/src/github.rs:679`, `:689`, `:706`, `:723`; `crates/rpl-publisher/src/seal.rs:121`
- **Problem:** Replacing `checkpoint` with a directory, adding an unexpected file in `checkpoints/`, or corrupting `checkpoints/<largest>` to non-checkpoint bytes returns `GitHubError::Corrupt`, which `seal_once_with_state` wraps into `PublishError::Mirror` (`ErrorClass::Mirror`). It alerts after 3 runs instead of latching immediately.
- **Concrete fix:** Under 3(ii), any commit that introduces non-mirror paths, non-file `checkpoint`, or modified `checkpoints/*` latches before `seal_once_with_state`. In `listed_snapshot` (`:722`), if kept for `check_mirror`/tests, treating a non-blob `HEAD_FILE` as `Copy::Foreign(0)` also aligns it with `BadHeadCopy`.

#### m4. Missing negative tests (and `FakeGitHub` omits GitHub's 1 MB Contents API limit)
- **Where:** `crates/rpl-publisher-worker/src/tests.rs`, `crates/rpl-publisher-worker/tests/common/fake_github.rs:432-447`
- **Problem:** No tests cover:
  1. Oversize `checkpoint` (> 1 MiB, e.g., 1.2 MiB) on empty and non-empty mirrors through `Trigger::run` and `check_mirror` (would have caught B1).
  2. Oversize existing file at `checkpoints/<new_size>` → `MirrorRefusal::SizeTaken`.
  3. `3xx` redirect from GitHub → refused with `Status`, `Authorization` never forwarded.
  4. `409` on `PATCH` with moved ref → `HeadMoved`.
  5. Mirror write failures (`RefUpdateUnknown`, `HeadMoved`, protection `422`) inside `Trigger::run` → no latch, `consecutive-failures` incremented, `mirror-tip` not overwritten.
  6. Empty mirror + foreign `checkpoint` through `Trigger::run` (exercises `seal.rs:291`'s `published_head()` path).
  7. `NotAnExtension` and `NoteMismatch` refusals in `GitHubMirror::publish`.
  8. Forced-rescan audit failure when writing `stopped` fails (would have caught M1).
- **Concrete fix:** Add these cases to `src/tests.rs` and make `FakeGitHub`'s `GET /contents/` return `403` (`too_large`) when `bytes.len() > 1_000_000`.

#### m5. Operator latch-clearing runbook skips inspection and mirror verification before deleting `stopped`
- **Where:** `crates/rpl-publisher-worker/README.md:99-101`
- **Problem:** The README gives `wrangler r2 object delete <bucket>/<prefix>stopped --remote`, but does not list the steps before deleting it.
- **Concrete fix:** Add a short numbered procedure: (1) read the latch (`wrangler r2 object get ...`), (2) inspect the mirror's git log and run `rpl-publisher check-mirror` on a local clone, (3) resolve the root cause (and run bootstrap if `mirror-tip` / `scan-state` must advance), (4) delete `stopped`.

---

### Nits

- **n1. CI steps (`.github/workflows/rust.yml:51-52`, `:60-62`):** Keep `Clippy (wasm32), the publisher Worker` (`:51-52`)—it is cheap (reuses `rpl-log-worker`'s wasm32 cache) and is the only step that lints `rpl-publisher-worker` (and `rpl-publisher` lib) on `wasm32-unknown-unknown` and validates `config.dev.json` without `test-only-fake-github`. The `Worker build (worker-build, dev environment), the publisher` step (`:60-62`) is optional if the CTO wants to trim `check` minutes: `e2e` already runs `worker-build --release` for the publisher (with `--features test-only-fake-github`), though keeping it mirrors `rpl-log-worker` and tests `wasm-bindgen`/`wasm-opt` without the test feature.
- **n2. Loopback test HTTP clients (`src/tests.rs:50-54`, `tests/e2e.rs:218`):** Add `.no_proxy()` to `reqwest::Client::builder()` so tests targeting `127.0.0.1` aren't hijacked if `HTTP_PROXY` is set in the developer's environment.
- **n3. Log truncation on `stopped` (`src/run.rs:478-480`):** Cap the logged latch body (e.g., `.chars().take(512)`) so an unexpectedly large object in `stopped` cannot flood logs.
- **n4. `add_entry` status check (`tests/e2e.rs:177-191`):** Assert `resp.status() == 200` before indexing `resp.headers()["rpl-leaf-index"]` for clearer failure diagnostics.
- **n5. Tree entry mode check (`src/github.rs:307-312`, `:687`):** Git symlinks (`mode: "120000"`) also have `type: "blob"`. Checking `mode == "100644"` in `list_entries` is slightly stricter (harmless today since `entry_note` rejects symlink targets anyway).

---

## Detailed Checklist Assessment

### 1. The `Mirror` contract (`GitHubMirror`)
- **Atomicity:** Holds. `commit()` (`github.rs:758-844`) creates one blob, one tree over `base_tree` pointing `checkpoints/<size>` (when new) and `checkpoint` at that blob, one single-parent commit on `snap.commit`, and updates the ref via `PATCH`. Nothing else is modified and nothing is ever deleted.
- **Compare-and-swap:** Sound under branch protection (no force-push). `check_update`, foreign-copy check, and existing-entry check all run against `snap` (the exact commit passed as `parents: [snap.commit]`), and `PATCH` uses `force: false`. Under fast-forward-only ref updates, any concurrent forward move fails with `422` → `HeadMoved` (see **m2** for also handling `409`). On an unanswered `PATCH`, `RefUpdateUnknown` leaves `trusted` untouched so the next run reads the branch fresh.
- **GitHub eventual consistency:**
  - `snapshot()` caches by immutable commit SHA (`s.commit == tip`), which is safe.
  - A stale `read_ref()` right after a `200` `PATCH` (e.g., between a step-4 catch-up and step-8 publish) either triggers `HeadMoved` in `check_update` (if head size moved) or `422` on `PATCH` (if `repair_head` moved the ref at the same size)—fail-closed, never produces a wrong head or overwritten entry.
  - A stale `read_ref()` right after a `422` sees `now == snap.commit` and returns `GitHubError::Status { status: 422 }` (retryable, fail-closed).
  - `read_path` passes `?ref={commit}` (immutable SHA), so content cannot be stale; a momentary `404` on a brand-new commit in `fast_snapshot` falls back safely to listing.
- **`SizeTaken` and `ForeignHeadCopy`:** Refused for normal-sized files (`<= ~1.04 MiB`), **broken for oversize files** (**B1**). Existing identical checkpoints with different hedged signatures are preserved without rewriting (`github.rs:876`), matching `DirMirror`.
- **`repair_head` and `published_head`:** `repair_head` verifies `snap.head == verified` (`HeadMoved` otherwise), refuses `ForeignHeadCopy`, is a no-op when already equal, and repairs missing/stale copies in one atomic commit. `published_head` has the oversize bug in **B1**.

### 2. The trusted-commit shortcut
- **Under honest R2 + honest GitHub:** Sound. The invariant *"at `c`, either empty, or `checkpoint == checkpoints/<max_size>` where `max_size` is the largest entry"* holds inductively: base case is `listed_snapshot` with `snap.consistent()`; `publish` adds `new_size >= max_size` (by `check_update`) and points `checkpoint` at it atomically; `repair_head` sets `checkpoint` to `max_size` atomically. Empty mirrors are never concluded from `fast_snapshot` (`github.rs:650-654`). So `"head = the largest entry"` holds literally.
- **Attacker with R2 write access alone:** Cannot break the head rule on a branch written exclusively by atomic `GitHubMirror` commits—naming any commit other than the current tip misses the fast path, and naming the current tip only trusts a commit that is already consistent. (Note: R2 write access alone *can* delete `stopped`, suppress the daily rescan via `last-full-scan`, reset `consecutive-failures`, or tamper with `scan-state`, which is already stated as part of the R2 trust boundary.)
- **Attacker with GitHub write access alone:** Any foreign commit changes the tip SHA (`tip != mirror-tip`), defeating the shortcut and forcing `listed_snapshot` (modulo SHA-1 collisions on Git commits). However, **this is where B2 bites**: `listed_snapshot` does not verify append-only ancestry from `mirror-tip`, so a GitHub-only attacker can push a consistent fast-forward commit that deletes entries or rolls the mirror tip back, and the Worker silently accepts and trusts it.
- **Attacker with R2 + GitHub write access (no log key):** Can push an inconsistent commit (e.g., `checkpoints/10`, `checkpoints/20`, `checkpoint = 10`) and write its SHA to `mirror-tip`, breaking `"head = largest entry"`; moreover, subsequent `publish()` calls mark the new commit trusted (`github.rs:825`), propagating the broken invariant until the next listing. Without the log key this cannot inject a forged fork into a healthy log, though it *would* blind the Worker to an accidental log rollback (e.g., DO storage restore) or hide a planted garbage file at a larger size until `SizeTaken` or `check-mirror`.

### 3. Scaling: review of the orchestrator's planned fixes (i)–(iii)

#### (i) Rolling audit instead of daily full rescan
- **Per-run cost bounded?** Almost, with **three gaps to fix**:
  1. **Bound by seal-record / subrequest budget, not just entry count.** Verifying an ordinary entry is a single SHA-256; verifying a seal record runs ML-DSA-87 + SLH-DSA + 3–6 RSA-3072/P-384 verifications plus consistency-tile fetches. A fixed entry count per trigger can still blow Workers CPU or subrequest limits on dense seal-record regions. Bound each audit step by **both** entry count (aligned to 256-entry bundle boundaries so partial bundles aren't re-fetched across triggers) **and** max seal records verified / max tile fetches. Use `rpl_tlog::tiles::TileSet::root_at` (already in `rpl-tlog`) + `SealScanner::state_at` to checkpoint intermediate progress at the authenticated subtree root—no `rpl-tlog` API change needed.
  2. **Avoid chasing a moving head (starvation).** If the audit chases the live `scan-state.head`, sustained log traffic above `chunk_entries / 10 min` prevents it from ever reaching the head. Instead, pin `target = main.head` at the start of an audit cycle, advance `0..target.size`, and upon reaching `target.size`: verify `main.head` extends `target` (consistency proof, or equality if unmoved), verify `policy_digest` matches, and compare `counted_at` restricted to `leaf < target.size` (do **not** require `audit.floor == main.floor` directly if `main.head` moved past `target`, because `main` may have newer seals above `target.size`; equality of `counted_at` below `target.size` already implies equal floor at `target.size`). Then restart with the new `main.head`.
  3. **The main path still has a single-shot full-scan cliff.** In `rpl-publisher/src/seal.rs:346-363`, a transient R2 read error on `scan-state` or a Worker upgrade that bumps `scan_state_verifier()` causes `seal_once_with_state` to discard `scan-state` and scan from leaf 0 in one invocation—which will OOM/timeout on a large log and stall sealing past `P_mmd`. Fix: fail closed/retry on R2 read errors instead of discarding, and have the bootstrap tool (iii) generate and upload `scan-state` alongside `mirror-tip` for upgrades/migrations. (Also note that `SealScanState` itself grows linearly at ~1 MB/year at 144 seals/day—manageable for years, but worth tracking.)
- **Safety properties preserved?**
  - **One important trust-boundary weakening vs. the daily full scan:** Because the rolling audit persists `audit-scan-state` in the **same R2 bucket** as `scan-state`, an attacker with R2 write access can rewrite `audit-scan-state` to match a forged `scan-state` (or reset `audit-scan-state` to suppress completion). Unlike the single-shot daily scan, the rolling audit *does* trust its own saved state in R2.
  - **Recommendation:** Either authenticate R2 state objects (`scan-state`, `audit-scan-state`, `mirror-tip`) with an HMAC-SHA256 keyed by a Worker secret (`STATE_HMAC_KEY`, closing R2-only forgery while keeping the rolling audit for logic/corruption defense-in-depth), OR explicitly state in SPEC §21 that R2 integrity rests on Cloudflare account boundaries + off-Worker `rpl-publisher check-mirror` on a local clone.
  - **Also:** Any `SealAlarm` or `ResumeInconsistent` (fork) hit during an audit step must latch immediately rather than waiting for cycle completion; and a corrupt/unreadable `audit-scan-state` should warn/alert rather than silently resetting forever.

#### (ii) Commit-history ancestry & diff check instead of listing `checkpoints/`
- **Per-run cost bounded?** **Not if the parent walk is unbounded**, and **`GET /compare` has silent truncation limits!**
  1. **Do not rely on `GET /compare/{saved}...{tip}`'s `files` array for safety.** GitHub caps `/compare` at 250 commits and silently truncates `files` at **300 files** (with no pagination for `files` and no `truncated` flag), and `/compare` only shows the *net* diff (masking intermediate rewrites/deletions and merge commits).
  2. **Use a bounded linear first-parent walk.** Walk `parents` backward from `tip` to `saved` with a hard cap (e.g., `MAX_CATCHUP_COMMITS = 16` or `32`). Any merge commit (`parents.len() != 1`), root reached without `saved`, or chain longer than `MAX_CATCHUP_COMMITS` → **Safety latch** (bounded per-run subrequests!).
  3. **Inspect each commit `c_i` via `GET /repos/{owner}/{repo}/commits/{c_i}` with strict allowlist + pagination check:**
     - Fail closed (Safety latch) if a `Link` header contains `rel="next"`, if `files.len() >= 300` (or `files.len() > 2` if strictly single-publish commits), or if `files` is missing/malformed.
     - Allow **only**:
       - `filename == "checkpoints/<20-digit size>"` with `status == "added"` and no `previous_filename` (reject `modified`, `removed`, `renamed`, `changed`, `copied`, and any other path);
       - `filename == "checkpoint"` with `status` in `{"added", "modified"}` (reject `removed`, `renamed`, `changed`, unless missing `checkpoint` is explicitly routed to `repair_head`).
- **Safety properties preserved?** **NO, unless two critical requirements are added:**
  1. **Track `max_size` across added entries to preserve `"head = the largest entry"`!** Checking only that commits *"only add `checkpoints/<size>` entries and update `checkpoint`"* is insufficient: a foreign commit adding `checkpoints/20` while leaving `checkpoint` at `checkpoints/10` (or adding `checkpoints/20` and `checkpoints/30` while pointing `checkpoint` at `20`) passes a path-only check and permanently breaks the head rule once trusted. Track `max_size` from `saved`'s head size across every added `checkpoints/<size>` (requiring `size > max_size` for monotonic commits, or taking `max`), then at `tip` verify `checkpoint` and `checkpoints/<max_size>` are both regular files (`type == "file"`, catching mode changes to symlinks/submodules) and byte-identical (else `repair_head` if stale, or `ForeignHeadCopy` latch if foreign).
  2. **Latch directly on violations.** `rpl-publisher/src/seal.rs:121` converts every `mirror.head()` error into `PublishError::Mirror` (`ErrorClass::Mirror`, non-latching). Run the ancestry + per-commit diff verification in `GitHubMirror::verify_tip()` from `Trigger::run` **before** `seal_once_with_state` so any non-ancestor or forbidden change latches immediately; if the tip moves mid-run during `seal_once_with_state`, fail with `HeadMoved` so the next trigger verifies the new tip.
  3. **Operator recovery note:** If a forbidden commit (e.g., deleting a file in `checkpoints/`) was pushed and then reverted, deleting `stopped` alone will re-latch because the forbidden commit sits between `saved` and `tip`. The operator must verify with `check-mirror` and run bootstrap (iii) to advance `mirror-tip`.

#### (iii) Bootstrap
- **Per-run cost bounded & safe?** Yes, with **two requirements**:
  1. **Check emptiness from the root tree only.** Never call `list_tree` on `checkpoints/` when `mirror-tip` is missing (that hits the 7 MB cliff on a large mirror). Fetch only `GET /git/commits/{tip}` → `GET /git/trees/{root_tree}` (non-recursive, ~1–3 entries): treat the mirror as empty iff `!root.truncated` and neither `checkpoint` nor `checkpoints` appears in the root tree. Any other state (including a foreign `checkpoint` with no `checkpoints/`) fails closed and pages the operator.
  2. **Bootstrap must populate both `mirror-tip` AND `scan-state`.** The operator bootstrap command should run `rpl-publisher check-mirror` on a local clone, confirm the tip commit SHA, and upload both `mirror-tip` and the resulting `SealScanState` to R2. Otherwise, bootstrapping a large mirror still leaves the Worker facing an unbounded full scan from leaf 0 on its next trigger.
  3. **First-run R2-write edge case:** If the mirror starts empty, the first publish lands `C1` on GitHub, and `bucket.put("mirror-tip", C1)` fails, the next trigger sees a non-empty mirror with no `mirror-tip` and fails closed cleanly (safe; operator runs bootstrap). Recording the empty initial commit `C0` in `mirror-tip` on the first empty check is even cleaner so foreign commits before the first seal are caught by (ii).

### 4. Safety latch and alerting
- Every `ErrorClass::Safety` error from `seal_once_with_state` and every failed `audit()` calls `Trigger::latch` (`run.rs:444-452`). No transient/refused/mirror/config error latches by mistake.
- **Gaps found:** **B1** (oversize `checkpoint` downgraded to `ErrorClass::Mirror`), **B2** (mirror deletion/rollback undetected), **M1** (`scan-state` overwritten before `audit`), **m3** (`GitHubError::Corrupt` downgraded to `ErrorClass::Mirror`), and **m5** (runbook steps before deleting `stopped`).
- The latch cannot be bypassed by normal triggers: `check_latch()` (`run.rs:377`, `:459`) runs before `setup()` and fails closed (`Verdict::NoState`, `ALERT`) if R2 is unreadable. Error-level log lines are strictly the page-worthy events (`SAFETY STOP`, `STOPPED`, `ALERT`).

### 5. Secrets
- `GITHUB_TOKEN`: wrapped in `Zeroizing<String>`, redacted in `Debug`, no `Display`, sent only as `Authorization: Bearer` to `api_base` with `RequestRedirect::Manual`, SHA inputs validated by `is_object_name`, and redacted from transport/status/JSON errors.
- `SEAL_TOKEN`: wrapped in `SecretToken` (`Zeroizing`), redacted in `Debug`, sent with `RequestRedirect::Manual`, but `FetchHttp` does not strip `Authorization` values from `worker::Error` strings (**m1**).
- Production API base restriction: **missing** (**M2**).

### 6. Workers runtime
- **Panics:** No panic paths on untrusted input (`CONFIG` LazyLock is pre-validated by `build.rs`; `scheduled_ms` clamp/cast is safe; `usize::try_from` guards 32-bit wasm sizes).
- **Memory:** Bounded on steady-state runs (`FetchHttp::read` enforces `max_len` incrementally); unbounded during the daily forced full rescan (**M3**).
- **Timeouts & cancellation:** `FetchHttp` applies `backstop_ms` via `Delay` + `AbortController`, but leaks un-aborted fetches/streams on caller timeout or `TooLarge` (**M4**).
- **Scheduled handler:** `#[event(scheduled)]` catches all errors internally without panicking and logs cleanly.
- **`getrandom` wasm config:** Properly configured via `rpl-publisher`'s `wasm32-unknown-unknown` dependency on `getrandom 0.4` with `features = ["wasm_js"]`, verified end-to-end under Miniflare.
- **`wrangler.jsonc`:** Dev-only environment, default build fails closed, `workers_dev: false`, cron `*/10 * * * *`, dedicated local R2 binding `publisher_state`, no account/routes/production secrets.

### 7. CI
- See **n1**: keep `Clippy (wasm32), the publisher Worker`; `Worker build (worker-build, dev environment), the publisher` is optional if the CTO wants to trim `check` job minutes.

### 8. Tests
- `FakeGitHub`'s compare-and-swap (`is_ancestor` check on `PATCH` with `force: false`, content-addressed objects, `base_tree` nested updates) is faithful for normal-sized objects, though it omits GitHub's 1 MB `403 too_large` limit on `GET /contents/` (**B1**, **m4**).
- `tests/e2e.rs` + `scripts/e2e.sh` cleanly prove: (1) a seal landing as one commit with 4 TSA calls, (2) a resumed second trigger with zero tree listings, (3) idle no-op, (4) tampered `checkpoint` latching with zero TSA calls and copy preserved, (5) the latch blocking the next trigger with zero GitHub/TSA requests, and (6) operator recovery via `wrangler r2 object delete --local`.
- Missing negative unit tests are listed in **m4**.

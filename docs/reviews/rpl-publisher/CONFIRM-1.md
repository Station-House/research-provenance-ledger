# Confirmation Review: `rpl-publisher` Fix Round & Seal-Floor Nudge (`5397914..6be0f65`)

Reviewed `git diff 5397914 6be0f65` (`4f6a6e6`, `e4c6934`, `6be0f65`) by reading (`cargo` is unavailable in this sandbox).

## Verdict: Request changes

Every finding from `review/REVIEW.md` (M1–M6, m1–m4, and all five nits) is **fixed** and well-tested, and the seal-floor nudge protocol, `fs4` locking, and head-repair safety properties are sound. I am requesting one focused change before merge: **compile-time gating the Worker's TEST-ONLY fault-injection hook** (`N1`, Major), plus three small hardening fixes (`N2`–`N4`, Minor).

---

## Per-Finding Status (`review/REVIEW.md`)

| ID | Summary | Status | Verification |
|---|---|---|---|
| **M1** | `DirMirror::publish` non-atomic CAS under concurrency | **Fixed** | Exclusive non-blocking `fs4::FileExt::try_lock` on `<dir>/.rpl-publisher.lock` (`dir_mirror.rs:278-307`), held across re-read of `largest()`, `check_update`, `create_entry`, and `write_head` (`dir_mirror.rs:370-397`). Tested with held lock and 8-thread race (`tests/dir_mirror.rs`). |
| **M2** | Crash before `write_head` leaves `<dir>/checkpoint` stale/missing on idle log | **Fixed** | Added `Mirror::published_head` and `Mirror::repair_head` (`mirror.rs:109-126`), called at step 1 of `seal_once` after opening `head` under `log.policy()` (`seal.rs:217-221`), re-verified byte-identical to `largest()` under the lock (`dir_mirror.rs:401-416`), reported via `SealOutcome::Idle { head_repaired, .. }`. *(See `N3` below for tampering vs. staleness.)* |
| **M3** | `check-mirror` silently exits 0 on unreadable/missing/forged/forked `<dir>/checkpoint` | **Fixed** | Moved into `check_mirror` via `check_published_head` (`seal.rs:497-527, 587`): requires `published_head` to be byte-identical to the verified largest entry. Missing or earlier verified entry → `StaleHeadCopy` (exit 5); unreadable → `Mirror` (exit 5); anything else (bad/stripped/re-signed sig, fork, garbage, > 1 MiB read via `take(MAX_NOTE_LEN + 1)`) → `BadHeadCopy` (Safety, exit 4). Tested in `tests/check_mirror.rs`. |
| **M4** | `check-mirror` mutates filesystem and exits 0 on missing `mirror_dir` | **Fixed** | `DirMirror::open` refuses missing root (`dir_mirror.rs:158-168`); new `DirMirror::open_existing` requires both root and `checkpoints/` and creates nothing (`dir_mirror.rs:176-186`). CLI maps open failures to exit 5 (`bin/rpl-publisher.rs:245-248, 299-316`). Tested in `tests/cli.rs`. |
| **M5** | `check-mirror` skips `Options` check, panicking on `tile_concurrency = 0` | **Fixed** | `Options::check` is public (`config.rs:313`), called in `load()` (`bin/rpl-publisher.rs:133`) and `check_mirror()` (`seal.rs:546`), and guarded with `.max(1)` in `LogClient::fetch_tiles` (`log.rs:148`). Tested in `tests/check_mirror.rs` and `tests/cli.rs`. |
| **M6** | `DirMirror::temp_file` leaks temp files on error and wedges on PID reuse | **Fixed** | `TempFile` RAII drop guard (`dir_mirror.rs:126-144`), 16-byte `getrandom` suffix (`dir_mirror.rs:312-321`), and stale `.rpl-publisher-tmp-*` sweep under `WriteLock` (`dir_mirror.rs:295-305`). Tested in `tests/dir_mirror.rs`. |
| **m1** | `post_seal` missing body cap check; `5xx`/`429` classified as `Refused` | **Fixed** | `post_operator` enforces `resp.body.len() > MAX_RECEIPT_WIRE_LEN` (`log.rs:281-288`); `429 | 500..=599` (except `503` with `rpl-leaf-index`) map to `LogStatus` (exit 2) for both `post_seal` and `post_nudge` (`log.rs:324-329, 376-379`). Tested in `tests/verification.rs` and `tests/recovery.rs`. |
| **m2** | CLI `fail()` drops per-authority failures on `TokenError::Insufficient` | **Fixed** | `failure_lines`/`fail` prints every `(name, why)` (`bin/rpl-publisher.rs:225-242`) with unit test `insufficient_tokens_list_each_authority`. |
| **m3** | Misleading docs about mirror writes before errors | **Fixed** | Updated `error.rs:47-51`, `seal.rs:207-208`, and `README.md:100`. *(One leftover sentence in `error.rs:24-25`; see Nit below.)* |
| **m4** | Missing tests (503/receipt polling, `verify_sealed`, `check_mirror`, `ReqwestHttp`, CLI) | **Fixed** | Comprehensive coverage added in `tests/verification.rs`, `tests/recovery.rs`, `tests/check_mirror.rs`, `tests/native_http.rs`, `tests/cli.rs`, `tests/dir_mirror.rs`, `tests/e2e.rs`, and `crates/rpl-tlog/tests/v0_4_2.rs`. |
| **Nits** | Dead `Entropy` variant, `RecordNotCounted` reason, URL authority tails, `Zeroizing`, grease comment, e2e `covering` wait | **Fixed** | All five nits addressed (`error.rs`, `seal.rs:468-479`, `config.rs:83-158, 240`, `log.rs:260`, `dir_mirror.rs:385`, `tests/e2e.rs:273`). |

---

## Assessment of the Four Attack Areas

1. **The nudge (`rpl-tlog` 0.4.2, `rpl-log-worker` 0.3.0, `rpl-publisher`):**
   - **No alarms, including in the stale-R2 race:** Sound. `rpl-seal-nudge/v1\n<floor>\n` does not start with `rpl-seal-record/` and carries no kind-3 signature, so `SealScanner` treats it as `NotASealRecord` (cannot count, alarm, or move the floor). `Sealer::nudge` never modifies `rpl_seal_floor` and holds `SealGate`'s `busy` + `pooled` latches via `append_detached` (`crates/rpl-log-worker/src/seal.rs:380, 415`), so it cannot interleave with a seal record in a pool. In the stale-R2 race where the prior seal record `R1` for size `f` was actually sequenced at index `f`, the nudge lands at `f + 1`, `S'` (size `f + 2`) counts `R1`, step 4 catches up the mirror, and the next seal is for `f + 2 > f`: sizes strictly increase and zero alarms fire.
   - **Cannot spam a live log:** Sound. Refused with `404` outside timestamp-authority phase, `401` without `SEAL_TOKEN`, `409` while `SealGate` is held, and `409` whenever `head.size > current`. Even while stuck at `floor`, `rpl-seal-nudge/v1\n<floor>\n` is deterministic per `floor`, so Azul's `enable_dedup: true` (`sequencer_do.rs:81`) deduplicates repeated nudges for the same floor. *(Exception on an empty log with `current == 0`: see `N2`.)*
   - **Auth equal to `/seal`:** Sound. `seal_nudge` (`frontend.rs:318-332`) runs the exact same bootstrap-phase check and fail-closed constant-time `authorized_by(&env, &headers, SEAL_TOKEN_SECRET)` check as `seal`.
   - **Bounded recovery, no loops:** Sound. `seal_once` (`seal.rs:235-244`) is straight-line with no loop: at most 1 `POST /seal/nudge`, at most 2 `fetch_tokens` rounds, at most 2 `POST /seal` calls, polling bounded by `poll_attempts` (`FloorNotPassed`, exit 2), and a second floor refusal stops immediately with `SealRefused` (exit 3). `S'` is checked to extend `S` (`seal.rs:402-404`) and then goes through the full steps 2–8 verification before anything is mirrored. *(See `N4` for checking `prove_extends(refused, now)` before nudging.)*

2. **The TEST-ONLY hook (`crates/rpl-log-worker`):**
   - **Risk if both runtime gates were somehow satisfied in production:** Low impact. Satisfying both gates requires `config.<env>.json` setting `"test_only_hooks": true` AND a genesis whose every TSA name begins with `"test-only-tsa-"` (publicly visible in entry 0), AND triggering it still requires `SEAL_TOKEN` plus a valid `SealRequest` plus the header `rpl-test-only-drop-seal-record: 1`. Even then, the worst effect is a lost seal (liveness delay only, recovered by `POST /seal/nudge`; no fork, no equivocation, no alarm, no secret leak).
   - **Firm recommendation: NOT acceptable in the production binary — make it compile-time only (`N1` below).** A public transparency log's sequencer `.wasm` is an audited trust-critical artifact; shipping a fault-injection hook in production contradicts this repo's own "no TEST-ONLY material in release/wasm builds" discipline, creates an unnecessary audit red flag, and sets a precedent for future (more dangerous) test hooks to piggyback on `test_only_hooks`. Gating it behind an opt-in Cargo feature enabled only for dev/e2e builds is trivial here because `wrangler.jsonc` already controls the `dev` `worker-build` invocation.

3. **Locking and head repair (`DirMirror`):**
   - **Can `repair_head` write a head `largest()` doesn't justify?** No. `seal_once` first opens `mirror.head()` under `log.policy()` (`seal.rs:217-221`), and `repair_head_sync` (`dir_mirror.rs:401-416`) acquires `WriteLock`, re-reads `largest()` under the lock, and refuses with `MirrorRefusal::HeadMoved` unless `largest()` is byte-identical to `verified`.
   - **Is the lock held across the re-read?** Yes. In both `publish_sync` (`dir_mirror.rs:371-397`) and `repair_head_sync` (`dir_mirror.rs:402-416`), `_lock` is taken before `largest()` and held until after `write_head` + `sync_dir` complete. *(See `N3` regarding silently overwriting a tampered `<dir>/checkpoint`.)*

4. **Did any fix weaken a check?**
   - No safety check was weakened; `check_mirror`, `check_url`, `DirMirror::open`, `DirMirror::publish`, and `post_seal` are all strictly stronger. The only slight regression in visibility is `N3` (`repair_head_sync` silently overwriting a tampered `<dir>/checkpoint` as "stale" if `seal-once` runs before `check-mirror`).

---

## New Findings

### Major

#### N1. TEST-ONLY fault-injection hook is compiled into production Worker builds
- **Where:** `crates/rpl-log-worker/src/lib.rs:64-82`, `crates/rpl-log-worker/src/config.rs:68-75`, `crates/rpl-log-worker/src/frontend.rs:303-308`, `crates/rpl-log-worker/src/sequencer_do.rs:141-147`, `crates/rpl-log-worker/src/seal.rs:346-350, 516-525`, `crates/rpl-log-worker/Cargo.toml`, `crates/rpl-log-worker/wrangler.jsonc:25`
- **Issue:** `rpl-test-only-drop-seal-record` and `test_only_hooks` are unconditionally compiled into every release/wasm build of `rpl-log-worker` and disabled only by two runtime checks (`CONFIG.test_only_hooks` and all-`test-only-tsa-*` genesis names). Although the worst-case impact of this specific hook is bounded (a single lost seal, recoverable via nudge, and still gated by `SEAL_TOKEN`), shipping TEST-ONLY fault-injection code in a public transparency log's production binary violates the repo's TEST-ONLY isolation policy, complicates external binary audits, and opens a precedent for future runtime test hooks.
- **Fix:**
  1. Add an opt-in Cargo feature `test-only-hooks = []` (not in `default`) to `crates/rpl-log-worker/Cargo.toml`.
  2. Pass `-- --features test-only-hooks` only in `wrangler.jsonc`'s `env.dev.build.command` (or only from `scripts/e2e.sh`).
  3. Gate `TEST_ONLY_DROP_RECORD_HEADER`, `test_only_hooks()`, the `frontend.rs` / `sequencer_do.rs` header reads, and the `seal.rs:516-525` drop branch behind `#[cfg(any(test, feature = "test-only-hooks"))]`, keeping the runtime genesis check as defense in depth when the feature is enabled.
  4. In `crates/rpl-log-worker/build.rs`, fail the build if `config.test_only_hooks` is `true` while `not(feature = "test-only-hooks")` (or when `DEPLOY_ENV != "dev"`), so a production config can never silently request hooks.

### Minor

#### N2. `Sealer::nudge` does not reject `current == 0` (no floor set) or `head.size == 0`
- **Where:** `crates/rpl-log-worker/src/seal.rs:387-403`
- **Issue:** `current` defaults to `0` when no seal floor has ever been written (`floor.get_floor()?.unwrap_or(0)`), and the guard only checks `if head.size > current`. A stuck floor is always `≥ 1` because `seal_exclusive` rejects `sealed.size == 0` (`seal.rs:462`). On an empty log with a size-0 checkpoint (`head.size == 0`, `current == 0`), `0 > 0` is `false`, so `nudge()` would append a nonsensical `rpl-seal-nudge/v1\n0\n` (Azul's `initial_entry` prevents replacing leaf 0, but `nudge` should never accept an unset floor).
- **Fix:** Change `seal.rs:394` to:
  ```rust
  if current == 0 || head.size == 0 || head.size > current {
      return Err(refuse(409, ...));
  }
  ```
  and add a unit test covering `floor = None` and `head.size == 0`.

#### N3. `DirMirror::repair_head_sync` silently overwrites a tampered/foreign `<dir>/checkpoint` (and `DirMirror::largest()` maps stray `checkpoint` to exit 5 instead of exit 4)
- **Where:** `crates/rpl-publisher/src/dir_mirror.rs:401-416`, `crates/rpl-publisher/src/dir_mirror.rs:268-272`
- **Issue:**
  1. `write_head` uses `sync_all` + atomic `rename`, so an interrupted publish can only leave `<dir>/checkpoint` missing (`None`) or byte-identical to an earlier entry in `checkpoints/`. `check_mirror` (`seal.rs:515-525`) properly treats any other bytes in `<dir>/checkpoint` (fork, corrupted signature, garbage) as `BadHeadCopy` (Safety, exit 4). However, `repair_head_sync` (`dir_mirror.rs:411-415`) checks only `self.head_copy()?.as_deref() == Some(verified)` and otherwise overwrites `<dir>/checkpoint`, printing `"was missing or stale (an interrupted publish)"` and exiting `0` — silently erasing tampering evidence if `seal-once` runs before `check-mirror`.
  2. In `check_mirror` (`seal.rs:565`), when `checkpoints/` is empty and `<dir>/checkpoint` exists, `DirMirror::largest()` (`dir_mirror.rs:268-272`) returns `DirMirrorError::Corrupt`, which `mirror_head` maps to `PublishError::Mirror` (exit 5) before `check_published_head` (`seal.rs:506`) can emit `PublishError::BadHeadCopy` (Safety, exit 4).
- **Fix:**
  1. In `repair_head_sync`, if `head_copy()` is `Some(bytes)` and `bytes` is not byte-identical to `verified` or any earlier entry in `checkpoints/` (checked under `_lock`), refuse with `DirMirrorError::Corrupt` (and surface it as a safety error rather than silently overwriting).
  2. In `DirMirror::largest()`, remove the `HEAD_FILE` existence check (or map `DirMirrorError::Corrupt` to `PublishError::MirrorCorrupt`) so `check_mirror` reaches `check_published_head` and exits 4 (`BadHeadCopy`) consistently for `DirMirror` and `MemMirror`.

#### N4. `Run::recover` posts `POST /seal/nudge` before checking that `now` extends `refused`
- **Where:** `crates/rpl-publisher/src/seal.rs:395-404`
- **Issue:** If the log rolled back (`now.size < refused.size <= floor`) or forked at `now.size <= floor` between `S` and `recover`, `now.checkpoint().size > floor` is `false`, so `recover` posts `POST /seal/nudge` before line 403 checks `prove_extends(refused, next)`. Safety is not broken (line 403 stops before sealing or mirroring), but sending an authenticated mutation to a log already observed to have rolled back or forked is avoidable.
- **Fix:** Call `self.log.prove_extends(refused, now.checkpoint(), &mut self.tiles).await?` immediately after `let now = self.log.checkpoint().await?;` before deciding whether to call `post_nudge` (and still check `prove_extends(now, next)` or `prove_extends(refused, next)` after `past_floor`).

### Nits

- `crates/rpl-publisher/src/error.rs:24-25`: `ErrorClass::Safety` doc comment still reads `"Nothing was mirrored; a person must look..."` instead of `"Nothing was mirrored after it..."` (matching `error.rs:47-51` and `README.md:100`).
- `crates/rpl-publisher/src/log.rs:368-375`: `post_nudge` ignores a malformed `rpl-leaf-index` header or one disagreeing with the `200` receipt's `leaf_index` (harmless since `nudge_index` is only logged, but checking it matches `post_seal`).
- `crates/rpl-publisher/src/dir_mirror.rs:164-166`: Two concurrent first-run calls to `DirMirror::open` can race on `fs::create_dir(&entries)` and fail the second with `Io(AlreadyExists)`; ignoring `AlreadyExists` when `is_dir(&entries)` makes first-run opening idempotent.

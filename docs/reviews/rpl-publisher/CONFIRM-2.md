# Second Confirmation: `rpl-publisher` Fix Round 2 (`6be0f65..b337cb5`)

Reviewed `git diff 6be0f65 b337cb5` (`fe77c11`, `b337cb5`) and `.github/workflows/rust.yml` by reading (`cargo` is unavailable in this sandbox).

## Verdict: Confirm

All four findings (`N1`–`N4`) and all three nits from `review/CONFIRM-1.md` are **fixed** and covered by tests. No production build path enables `test-only-hooks`, no check was weakened, tampering evidence in `<dir>/checkpoint` is never overwritten, and the `Mirror::refusal` contract is clean for future R2 or Git mirrors.

---

## Per-Finding Status (`review/CONFIRM-1.md`)

| ID | Summary | Status | Verification |
|---|---|---|---|
| **N1** | Compile-time gate TEST-ONLY hook in `rpl-log-worker` | **Fixed** | Added non-default `test-only-hooks = []` in `crates/rpl-log-worker/Cargo.toml:16-21`. Every hook symbol (`TEST_ONLY_AUTHORITY_PREFIX`, `test_only_hooks()`, `hooks_allowed()`, `TEST_ONLY_DROP_RECORD_HEADER`, `Sealer::test_only_drop_record`, and the header/drop branches in `frontend.rs:308-316`, `sequencer_do.rs:146-158`, `seal.rs:112, 352, 464, 529`) is strictly behind `#[cfg(any(test, feature = "test-only-hooks"))]`. `config.dev.json` leaves `"test_only_hooks": false`; `build.rs:47-49` and `lib.rs:51` refuse `test_only_hooks: true` without the feature; `scripts/e2e.sh:60-68` enables it via gitignored `.dev/config.json` (`RPL_CONFIG_FILE`) only for `wrangler -e dev dev`; runtime genesis check (`all(test-only-tsa-*)`) stays intact as defense in depth. |
| **N2** | `Sealer::nudge` accepts `current == 0` or `head.size == 0` | **Fixed** | `crates/rpl-log-worker/src/seal.rs:400-405` explicitly refuses `current == 0` and `head.size == 0` with `409` (`no nudge needed`), covered by `a_nudge_is_refused_without_a_floor_or_on_an_empty_log` (`seal.rs:1413-1433`). |
| **N3** | Foreign `<dir>/checkpoint` overwritten on repair; stray copy with empty `checkpoints/` exits 5 instead of 4 | **Fixed** | `DirMirror::head_copy_entry` (`dir_mirror.rs:289-302`) checks under `WriteLock` that `<dir>/checkpoint` is either absent or byte-identical to the entry of the size it states, otherwise returning `MirrorRefusal::ForeignHeadCopy`. Both `publish_sync` (`dir_mirror.rs:401`) and `repair_head_sync` (`dir_mirror.rs:444`) call it before writing. `Mirror::refusal` (`mirror.rs:122-125`, implemented for `DirMirror` at `dir_mirror.rs:475-480`) lets `mirror_write_err` (`seal.rs:145-150`) classify `ForeignHeadCopy` as `PublishError::BadHeadCopy` (Safety, exit 4). `DirMirror::largest()` (`dir_mirror.rs:275-280`) no longer turns a stray copy with empty `checkpoints/` into `Corrupt` (exit 5), so `seal_once` (`seal.rs:236-240`) and `check_mirror` (`seal.rs:503-510`) both stop with `BadHeadCopy` (exit 4) before any network call or write. Tested in `tests/dir_mirror.rs` and `tests/e2e.rs`. |
| **N4** | `Run::recover` posts nudge before proving `now` extends `refused` | **Fixed** | `seal.rs:419-421` runs `prove_extends(refused, now.checkpoint(), &mut self.tiles)` immediately after re-reading `GET /checkpoint`, stopping with `Rollback`/`Inconsistent` (Safety, exit 4) before `post_nudge`. Tested in `a_rollback_or_fork_at_the_floor_gets_no_nudge` (`tests/recovery.rs:301-322`). |
| **Nit 1** | `ErrorClass::Safety` doc comment | **Fixed** | `crates/rpl-publisher/src/error.rs:25-27` now matches `PublishError` and `README.md` (`"Nothing was mirrored after it (a step-4 catch-up ... may have been mirrored before it)"`). |
| **Nit 2** | `post_nudge` `rpl-leaf-index` header check | **Fixed** | `crates/rpl-publisher/src/log.rs:371-385` checks malformed `rpl-leaf-index` and mismatch against the `200` receipt's `leaf_index` (`PublishError::BadReceipt`, Safety, exit 4). Tested in `the_nudge_leaf_index_header_is_checked` (`tests/recovery.rs:326-351`). |
| **Nit 3** | Concurrent first `DirMirror::open` race on `create_dir` | **Fixed** | `crates/rpl-publisher/src/dir_mirror.rs:169-174` tolerates `AlreadyExists` when `is_dir(&entries)`. Tested in `concurrent_first_opens_all_succeed` (`tests/dir_mirror.rs`). |

---

## Adversarial Checks

1. **Could any production build path enable `test-only-hooks`?**
   - **No.** `test-only-hooks` is not in default features, no other crate depends on `rpl-log-worker`, `wrangler.jsonc`'s top-level default build command exits 1, and only the local-only `dev` environment (`workers_dev: false`, local Miniflare IDs) passes `--features test-only-hooks`.
   - In `.github/workflows/rust.yml`, the wasm32 clippy step (`line 47`) and the `worker-build --release` step (`line 54`) both build **without** the feature against `config.dev.json` (`test_only_hooks: false`), verifying the featureless release wasm builds cleanly; `cargo clippy/test --all-features` runs only native checks in CI and produces no deployed artifact.
   - Even if a future environment copied `--features test-only-hooks` by mistake, `test_only_hooks` defaults to `false` and `hooks_allowed` still refuses any real genesis (non-`test-only-tsa-*` authorities).

2. **Did any fix weaken a check or leave tampering evidence overwritable?**
   - **No.** Tampering in `<dir>/checkpoint` (garbage, stripped/corrupt/re-signed signature, fork, oversize > 1 MiB, or stray copy with empty `checkpoints/`) is caught before any write by `seal_once` (step 1 `repair_head` / empty-mirror `published_head` check, and again under `WriteLock` in `publish_sync` before `create_entry` or `write_head`) and by `check_mirror`, exiting 4 (`Safety`) and leaving the file untouched.
   - `head_copy_entry` reads at most `MAX_NOTE_LEN + 1` bytes and does an O(1) exact-byte comparison against `checkpoints/<size>` (verifying `entry(size)?` parses to `size`), so an oversize file or corrupt entry cannot slip through.

3. **Is the `Mirror::refusal` contract clear enough for future R2 or Git mirrors?**
   - **Yes.** The docstrings on `Mirror` (`mirror.rs:24-31`), `MirrorRefusal::ForeignHeadCopy` (`mirror.rs:76-86`), `Mirror::publish` (`mirror.rs:109-116`), `Mirror::refusal` (`mirror.rs:118-125`), and `Mirror::repair_head` (`mirror.rs:139-149`) cleanly separate mirrors without a separate readers' head copy (inherit all defaults) from two-object mirrors like R2 or `DirMirror` (implement `published_head`, `repair_head`, `refusal`, and enforce `ForeignHeadCopy` in `publish` and `repair_head`).

---

## New Findings

None (blocking or minor).

### Nit

- **Optional future-prod guardrail in `build.rs` (`crates/rpl-log-worker/build.rs:47-49`):** Today `build.rs` rejects `test_only_hooks: true` without the `test-only-hooks` feature. When a non-`dev` environment is eventually added to `wrangler.jsonc`, also rejecting `CARGO_FEATURE_TEST_ONLY_HOOKS` whenever `deploy_env != "dev"` would catch an accidental copy-paste of `--features test-only-hooks` into a production `wrangler.jsonc` entry at compile time. Not needed before a non-`dev` environment exists.

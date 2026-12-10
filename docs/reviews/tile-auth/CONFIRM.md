# Confirmation: `rust/tile-auth` fixes (`149734e..a2a544a`)

**Verdict: Approve**

All findings from `review/REVIEW.md` — including both section 4 pitfalls for the `PublishError::TileRead(TileError)` split — are cleanly resolved, no soundness, classification, or API-compatibility issues were introduced, the test-harness knob `corrupt_tiles_after_seal` is strictly confined to integration tests, and the new tests meaningfully pin the fixes.

---

## Verification

### 1. Resolution of `review/REVIEW.md` findings

- **Section 4 (`PublishError::TileRead` & both pitfalls): Resolved.**
  - `PublishError::TileRead(TileError)` (`crates/rpl-publisher/src/error.rs:160-161`) is added to the `#[non_exhaustive]` enum and mapped unconditionally to `ErrorClass::Transient` (`error.rs:242`); `PublishError::Tiles(TileError)` stays `ErrorClass::Safety` unconditionally (`error.rs:248`). Every `PublishError` variant now maps 1-to-1 to a single `ErrorClass`.
  - **Pitfall 1 (classify by `TileError` variant, not call site):** `pub(crate) fn tile_error(e: TileError) -> PublishError` (`crates/rpl-publisher/src/log.rs:79-83`) routes only `TileError::InconsistentRoot | TileError::MalformedBundle` to `PublishError::TileRead(e)` and everything else (`MissingTile`, `InvalidRange`, `Tlog`) to `PublishError::Tiles(e)`. Every tile-read site (`set.prove_consistency` at `log.rs:212`, `ScanError::Tile(e)` at `log.rs:246`, `set.entries` at `log.rs:270`, and `tiles.inclusion_proof` at `seal.rs:505`) goes through `tile_error`, while all planning calls (`consistency_tiles` at `log.rs:205`, `entry_tiles` at `log.rs:232, 267`, `inclusion_tiles` at `seal.rs:502`) and the scan loop guard (`log.rs:242`) map directly to `PublishError::Tiles`.
  - **Pitfall 2 (`crates/rpl-publisher/src/seal.rs:501`, now `:505`):** Updated to `tiles.inclusion_proof(m_cp, index).map_err(tile_error)?`, closing the regression risk on the uncounted-record diagnostic path.
  - `crates/rpl-publisher/CHANGELOG.md` and test assertions (`tests/tile_auth.rs`, `tests/verification.rs`) are updated consistently.
- **Minor 1 (`ConsistencyProofs::consistency_proof` & `ProofCache::insert` docs): Resolved.** `crates/rpl-tlog/src/client.rs:42-56` and `client.rs:178-184` now clearly specify that `Ok(None)` / `None` is a verdict for authenticated non-extension (or an authenticated log's own "no proof" answer) and that data failing authentication must be `Err` and never cached as `None`.
- **Minor 2 (Test coverage gaps): Resolved.** All requested edge cases and secondary paths were added (detailed in §3 below).
- **Minor 3 (`seal_once` docs & persistent exit-2 warning): Resolved.** `crates/rpl-publisher/src/seal.rs:178-183, 207-209, 568-570` distinguish rollback/authenticated fork (`Safety`) from tile read faults (`TileRead`, `Transient`). `crates/rpl-publisher/README.md:99` and `error.rs:17-20, 155-159` explain that monitoring should page on consecutive exit-2 runs and that persistent `TileRead` faults won't clear on their own due to immutable tile caching.
- **Nits 1-3: Resolved.** `crates/rpl-tlog/src/lib.rs:43-49` updated to `v0.4.3` citing `TileSet::prove_consistency`; `crates/rpl-tlog/tests/tiles.rs:672-674` stale comment fixed; `crates/rpl-tlog/src/seal.rs:1453-1458` explains why `consistency_proof` is safe after `root_at` and points callers elsewhere to `prove_consistency`.

### 2. Regressions, API compatibility, and `corrupt_tiles_after_seal`

- **Soundness & classification:** No runtime logic in `rpl-tlog` changed in `149734e..a2a544a`. In `rpl-publisher`, every tile read and planning error is routed consistently and no path can turn unauthenticated tile bytes into `Inconsistent`, `Tiles`, or `Safety`.
- **API compatibility (default features off):** `rpl-tlog` has no API changes in this range; `rpl-publisher` adds only a new variant `PublishError::TileRead(TileError)` to an already `#[non_exhaustive]` enum, and the new unit tests in `crates/rpl-publisher/src/log.rs:516-744` sit inside `#[cfg(test)] mod tests`, so default-features-off library builds remain unaffected.
- **`corrupt_tiles_after_seal` confinement:** Appears only in `crates/rpl-publisher/tests/common/mod.rs:159, 249, 491-497` and `crates/rpl-publisher/tests/tile_auth.rs:199` — strictly confined to integration tests, with zero references in `src/` or any other crate. It resets itself to `false` after firing once and asserts `fresh.len() != 0`, so it cannot silently no-op.

### 3. Quality of new tests

The new tests are thorough and pin every behavior introduced or clarified:
- **`crates/rpl-tlog/tests/v0_4_3.rs`:**
  - `a_tampered_hash_tile_is_a_read_error_not_a_verdict`: adds `(256, 300)` (power-of-2 `old_size`, exercising the `f_n == s_n` / `proof_offset = 0` verifier branch) and verifies forked `old.root` -> `Ok(None)` over authenticated tiles for every size pair.
  - `a_stale_serve_over_a_tampered_tile_is_an_error`: exercises `ClientState::serve` when `cp.size < latest.size` for both honest prefix (`Stale`) and smaller fork (`Alarm::Rollback`) against tampered tiles of `latest`.
  - `compare_and_gate_over_a_tampered_tile_are_errors`: exercises `ClientState::compare` with out-of-order entries (`[301, 300]`) and `ClientState::gate` below (`Act`) and above (`Wait`) `mirror_max`.
  - `a_mirror_fork_needs_authenticated_tiles`: exercises `compare` (`Alarm::MirrorFork`) and `gate` (`Gate::Refuse(Alarm::Clash)`) on tampered vs authenticated fork tiles.
- **`crates/rpl-publisher/src/log.rs`:**
  - `tile_error_classifies_by_variant`: exhaustively checks all 5 `TileError` variants through `tile_error`.
  - `the_same_tampered_tile_is_a_tile_read_in_every_path`: exercises `prove_extends`, `scan`, and `entries` against the same tampered hash tile and malformed bundle (`TileRead`, `Transient`), plus verifies an out-of-range `entries` planning call stays `Tiles(InvalidRange)` (`Safety`).
- **`crates/rpl-publisher/tests/tile_auth.rs`:**
  - `a_malformed_bundle_is_a_read_fault`: end-to-end `seal_once` test for `TileRead(MalformedBundle)` -> exit 2, nothing sent/mirrored, seals after restore.
  - `a_tampered_tile_after_the_seal_stops_before_mirroring_and_the_next_run_catches_up`: end-to-end step-7 (`verify_sealed`) test confirming `M` is not mirrored when its tiles are corrupted after `POST /seal`, and the next run catches up (`SealOutcome::CaughtUp`) without posting a second seal.
  - `tiles_and_tile_read_classes`: pins the 1-to-1 `ErrorClass`, exit code, and `Display` prefix of `TileRead` vs `Tiles` across all `TileError` variants.

---

## Remaining findings

None.

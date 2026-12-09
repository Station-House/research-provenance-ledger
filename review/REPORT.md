# Implementation Report: `rpl-tlog::tiles` (v0.2.1)

Branch: `impl/tiles`

## Summary of Changes

### 1. `crates/rpl-tlog/src/tiles.rs`
Implemented the C2SP `tlog-tiles` (height `H = 8`, full width `256`) planners and tile-backed verifier without altering any v0.2.0 public signature:

- **Planners:**
  - `consistency_tiles(old_size, new_size)`: rejects `old_size > new_size` with `TileError::InvalidRange` and overflowing tree sizes (`stored_hash_count`) with `TileError::Tlog`; returns an empty vector for `old_size == 0` or `old_size == new_size`; otherwise runs `tlog_core::consistency_proof` through `TileHashReader` backed by `tlog_tiles::TlogTileRecorder` and maps the recorded `TlogTile`s to C2SP `tile/<L>/<N>[.p/<W>]` paths.
  - `inclusion_tiles(index, size)`: rejects `index >= size` (including `size == 0`) with `TileError::InvalidRange` and invalid tree sizes with `TileError::Tlog`; returns an empty vector for `size == 1`; otherwise records the required hash tiles via `tlog_core::inclusion_proof` + `TileHashReader` + `TlogTileRecorder`.
  - `entry_bundles(range, size)`: rejects empty/inverted ranges (`range.is_empty()`) or `range.end > size` with `TileError::InvalidRange`, and emits `tile/entries/<N>[.p/<W>]` paths (with `.p/<W>` on a right-edge partial bundle) via `TlogTile::new(0, n, width, Some(PathElem::Entries))`.
  - `entry_tiles(range, size)`: validates `range` and `stored_hash_count(size)`, computes the entry bundles covering `range`, and records the authenticating hash tiles by querying one representative leaf per touched bundle through `TileHashReader` + `TlogTileRecorder` (every leaf in a bundle maps to the same level-0 hash tile and parent chain).
- **`TileSet`:**
  - Uses a private `TileSetReader` implementing `tlog_tiles::TileReader` directly over `&TileSet`, preserving the exact missing `TilePath` for `TileError::MissingTile(path)` and treating wrong-length hash tiles as `TileError::InconsistentRoot` (rather than `TlogError::BadMath`).
  - `TileSet::consistency_proof(old, new)`: validates matching origins, `old.size <= new.size`, and `stored_hash_count(new.size)`. Handles `old.size == 0` (requiring `EMPTY_HASH` for empty trees) and `old.size == new.size` (requiring matching roots). For `0 < old.size < new.size`, computes the proof via `TileHashReader` (authenticating all tiles against `new.root`) and checks `verify_consistency_proof` against `old.root` so forked `old` checkpoints also surface as `TileError::InconsistentRoot`.
  - `TileSet::inclusion_proof(cp, index)`: validates `index < cp.size` and `stored_hash_count(cp.size)`, returning an empty proof for `cp.size == 1` and computing the proof via `TileHashReader` otherwise.
  - `TileSet::entries(cp, range)`: validates `range` and `stored_hash_count(cp.size)`, authenticates the leaf hashes of all touched bundles via `TileHashReader`, fetches each `tile/entries/...` bundle (`MissingTile` if absent), parses exact `width` big-endian `u16` length-prefixed entries (`MalformedBundle` on short data, truncated prefix/payload, or trailing bytes), checks every entry's `record_hash` against its authenticated leaf hash (`InconsistentRoot` on mismatch), and returns the slice covering `range`.
- **`impl ConsistencyProofs for TileSet`:** kept as documented (`Ok(proof) => Ok(Some(proof))`, `Err(TileError::InconsistentRoot) => Ok(None)`, all other errors including `MissingTile` propagate as `Err`).

### 2. `crates/rpl-tlog/src/memlog.rs`
- Added `pub fn tiles_for(&self, size: u64) -> Vec<(TilePath, Vec<u8>)>` on `MemLog`, producing all hash tiles via `TlogTile::new_tiles(0, size)` + `Tile::read_data(self)` and all C2SP `tlog-tiles` entry bundles (`u16` big-endian length-prefixed entries) for `0..size`.

### 3. Tests, Docs, and Version Bump
- Added integration test suite in `crates/rpl-tlog/tests/tiles.rs`.
- Updated status lines in `crates/rpl-tlog/src/lib.rs` and `README.md`.
- Bumped workspace version in `Cargo.toml` (and `Cargo.lock`) from `0.2.0` to `0.2.1`.

## Public Signature Changes

**None.** Every existing v0.2.0 public signature in `rpl-tlog` is unchanged.

Strictly additive public API:
- `MemLog::tiles_for(&self, size: u64) -> Vec<(TilePath, Vec<u8>)>`

## Verification Results

All five required commands passed with zero warnings:

| Command | Result |
|---|---|
| `cargo test --offline --features serde` | **PASS** — 48 tests passed (1 `merkle_vectors`, 19 `model_runs`, 9 `tiles`, 19 `v0_2_0`), 0 failed; `tiles` ran in 0.26s |
| `cargo clippy --offline --all-targets --features serde -- -D warnings` | **PASS** — 0 warnings (pedantic enabled) |
| `cargo fmt --all` (verified with `cargo fmt --all -- --check`) | **PASS** — clean |
| `RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps` | **PASS** — 0 warnings |
| `cargo build --offline --target wasm32-unknown-unknown -p rpl-tlog` | **PASS** — builds cleanly for `wasm32-unknown-unknown` |

(Also verified `cargo test --offline` and `cargo clippy --offline --all-targets -- -D warnings` without `--features serde`: both passed cleanly.)

## Test List (`crates/rpl-tlog/tests/tiles.rs`)

1. `tile_path_formatting_and_partial_tiles` — verifies `MemLog::tiles_for(0)` is empty, exact C2SP `tile/entries/...` and `tile/<L>/...` partial/full path formatting (including `xNNN/NNN` grouping at `N >= 1000`), and level-1 / level-2 partial tile paths.
2. `planners_proofs_and_entries_for_sizes_up_to_1000` — for sizes `1, 2, 3, 255, 256, 257, 511, 513, 1000`: verifies planner path uniqueness, exact sufficiency (computing with only planned tiles inserted), byte-for-byte equality of `TileSet` consistency and inclusion proofs against `MemLog`, entry round-trips across single/partial/full/cross-bundle ranges, and `MissingTile(path)` when any single planned tile is omitted.
3. `level_two_tree_size_65537` — builds a 65,537-entry log (`tile/2/000.p/1`, `tile/1/000`, `tile/0/256.p/1`, `tile/entries/256.p/1`), verifies consistency proofs, inclusion proofs, entries round-trip, exact planned-tile sufficiency, and `MissingTile(path)` on omission at level-2 scale.
4. `failure_corrupted_hash_tiles_and_forked_roots` — verifies single-byte flips in every planned hash tile give `InconsistentRoot` for `consistency_proof`, `inclusion_proof`, and `entries`; verifies truncated/overlong hash tiles give `InconsistentRoot`; verifies forked `old` checkpoints, same-size mismatched roots, and non-`EMPTY_HASH` size-0 roots give `InconsistentRoot` (and `Ok(None)` through `ConsistencyProofs`).
5. `failure_corrupted_and_malformed_entry_bundles` — verifies payload byte flips (both inside and outside the requested subrange of a bundle) give `InconsistentRoot`, and corrupted length prefixes, truncations at multiple offsets, and trailing bytes give `MalformedBundle`.
6. `failure_invalid_ranges` — verifies `InvalidRange` (without panicking) for out-of-order sizes, out-of-bounds leaf indices, empty/inverted/out-of-bounds entry ranges, and mismatched origins across all planners and `TileSet` methods.
7. `failure_overflow_tree_sizes` — verifies `u64::MAX` tree sizes return `TileError::Tlog(_)` without panicking across planners and `TileSet` methods.
8. `entry_edge_cases_empty_and_max_len` — verifies 0-byte entries and `MAX_ENTRY_LEN` (65,535-byte) entries round-trip cleanly through `MemLog::tiles_for` and `TileSet::entries`.
9. `client_state_end_to_end_with_tileset` — runs `ClientState` end-to-end with `TileSet` as its `ConsistencyProofs` source: serves two checkpoints (verifying `MissingTile` leaves state unchanged before fetching planned tiles), compares against a 3-checkpoint mirror to `CompareVerdict::Verified` and `Gate::Act`, and verifies both a genuinely forked branch (valid fork tiles) and a tampered hash tile map `InconsistentRoot` to `Ok(None)` and trigger `Alarm::Rollback`.

## Open Questions & Design Notes

1. **Empty entry ranges (`range.start == range.end`):** The v0.2.0 stub doc comments said `range.start > range.end`, whereas `review/BRIEF.md` specifies that empty ranges return `TileError::InvalidRange`. We followed `BRIEF.md` (`range.is_empty() || range.end > size` returns `InvalidRange`) and updated the doc comments on `entry_bundles`, `entry_tiles`, and `TileSet::entries` to match.
2. **Full-bundle verification in `TileSet::entries`:** When reading a subrange `range` within a bundle of width `W`, `TileSet::entries` parses all `W` entries (checking for trailing bytes) and verifies every entry in the bundle against its authenticated leaf hash in the already-required level-0 hash tile. This catches corruption anywhere in a fetched bundle without requiring any additional tiles. If a future caller needs to read a single small entry from a bundle packed with 255 maximum-size (64 KiB) entries without hashing the other 255 entries, verifying only `range`'s leaf hashes while still validating framing would be a straightforward optimization.
3. **Wrong-length hash tiles:** `TileHashReader` returns `TlogError::BadMath` if a `TileReader` hands it a tile whose byte length is not `width * 32`. `TileSetReader` checks tile length up front and maps mismatches to `TlogError::InconsistentTile` -> `TileError::InconsistentRoot` so that a malicious server returning truncated hash tiles produces `Ok(None)` (an alarmable proof failure) via `ConsistencyProofs` rather than an infinite retry loop.
4. **Forked `old.root` in `TileSet::consistency_proof`:** `TileHashReader` only authenticates tiles against `new.root`. `TileSet::consistency_proof` additionally runs `verify_consistency_proof` against `old.root` and returns `Err(TileError::InconsistentRoot)` if `new`'s tree does not extend `old`, ensuring `TileSet::consistency_proof` never returns a proof inconsistent with `old` and that `ConsistencyProofs::consistency_proof` returns `Ok(None)` just like `MemLog`.

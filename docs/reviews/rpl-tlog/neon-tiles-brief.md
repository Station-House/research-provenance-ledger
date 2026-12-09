# Task: implement `rpl-tlog`'s `tiles` module (API v0.2.0 signatures; bodies are `todo!()` today)

Repository: this clone, branch `impl/tiles`. `tlog_tiles` (Azul, pinned rev) is already added as a dependency. Dependencies are vendored. Commands:

```
export PATH=/opt/homebrew/opt/rustup/bin:$PATH
export CARGO_HOME=$PWD/.cargo-home
cargo test --offline --features serde
cargo clippy --offline --all-targets --features serde -- -D warnings
cargo fmt --all
RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps
cargo build --offline --target wasm32-unknown-unknown -p rpl-tlog
```

All five must pass. The lints are clippy pedantic. Add no crate that isn't vendored.

## What to implement (`crates/rpl-tlog/src/tiles.rs`)

**Keep every public signature as it is** (dependants code against v0.2.0). You may add new public items, but don't change existing ones; if you truly must, explain why in the report.

- **The planners:** `consistency_tiles`, `inclusion_tiles`, `entry_bundles` and `entry_tiles`.
  - They return C2SP `tlog-tiles` paths (`tile/<L>/<N>[.p/<W>]`, `tile/entries/<N>[.p/<W>]`), relative to the log prefix.
  - Read in `review/vendor/tlog_tiles-*/src/tile.rs`:
    - `TlogTile` (`from_index`, `from_leaf_index`, `path`, `with_data_path`);
    - `TileHashReader` (a `HashReader` over tiles that checks them against the tree hash);
    - `TlogTileRecorder` (records which tiles a read needs);
    - `PreloadedTlogTileReader`.
  - The Go `tlog` approach works well: run the proof builder through a `TileHashReader` over a **recording** tile reader to learn which tiles it needs. Partial tiles at the right edge must be named with their width (`.p/<W>`).
  - Invalid arguments return `TileError::InvalidRange` (for example `old_size > new_size`, `index >= size`, an empty range, `range.end > size`). Never panic.
- **`TileSet`:**
  - `consistency_proof(old, new)` and `inclusion_proof(cp, index)` compute proofs from the stored tiles through `TileHashReader`, which verifies the tiles against `cp.root` / `new.root`. A missing tile gives `MissingTile(path)`; tiles that don't hash to the root give `InconsistentRoot`.
  - `entries(cp, range)` parses `tile/entries/...` bundles, where each entry is a big-endian `u16` length-prefixed byte string (C2SP `tlog-tiles`). It checks each entry's leaf hash (`record_hash`) against the hash tiles of `cp`, and returns `MalformedBundle` on a bad prefix or short data.
- **`impl ConsistencyProofs for TileSet`:** read the doc comment that's there and implement it to match (`MissingTile` propagates as `Err`; `InconsistentRoot` maps to `Ok(None)`).

## Tests (`crates/rpl-tlog/tests/tiles.rs`)

- Add a test-support function that **produces** tiles from a `MemLog`. A `pub fn tiles_for(&self, size) -> Vec<(TilePath, Vec<u8>)>` on `memlog::MemLog` is fine: it's the reference log, so this belongs there. Use `TlogTile::new_tiles(0, size)` and `Tile::read_data` with the `MemLog` as `HashReader`, plus the entry bundles.
- For sizes 1, 2, 3, 255, 256, 257, 511, 513, 1000 and 65 537 (the last exercises level-2 tiles; keep the test under a few seconds, so use a smaller set at that size if needed):
  - the planners name exactly the tiles the computations then read: compute with only the planned tiles inserted;
  - proofs from `TileSet` equal `MemLog`'s proofs (`consistency_proof`, `inclusion_proof`);
  - entries round-trip.
- **Failure cases:**
  - a planned tile left out gives `MissingTile` with that path;
  - one byte flipped in a hash tile gives `InconsistentRoot`;
  - a flipped byte in an entry bundle, or a truncated bundle, gives `MalformedBundle` or `InconsistentRoot`, as appropriate;
  - invalid ranges give `InvalidRange`.
- `ClientState` works end to end with a `TileSet` as its proof source: serve two checkpoints, compare against a mirror.
- Update `lib.rs`'s status line and `README.md` (tile reading is implemented; the sequencer comes next). Bump the workspace version to `0.2.1` (additive: no signature changed).

## Report

Write `review/REPORT.md`: what you implemented, the five commands' results, the test list, any signature you had to change (none expected), and open questions. Commit the code and the report on `impl/tiles`. Don't commit `review/vendor`, `.cargo` or `.cargo-home`.

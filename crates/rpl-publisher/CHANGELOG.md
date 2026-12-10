# Changelog

## 0.1.1 (2026-12-10)

A tampered tile is a read fault, not a fork. **Additive, no breaking change:** one new variant on
the `#[non_exhaustive]` `PublishError`, and no signature changes. The one behaviour change is that
a run stopped by a tile that doesn't authenticate is now `TileRead`, exit 2. Before, it was
`Inconsistent` or `Tiles`, both exit 4.

### Added

- `PublishError::TileRead(TileError)`, classed `ErrorClass::Transient` (exit 2) and printed as
  `unauthenticated tile: …`. It covers a tile that doesn't authenticate against the log's signed
  checkpoint (`TileError::InconsistentRoot`) and a malformed entry bundle
  (`TileError::MalformedBundle`): unauthenticated bytes that any party on the path can corrupt,
  so no evidence about the log. It applies on every path that reads tiles: `prove_extends` (the
  head proofs of `seal_once`, the floor recovery and `check_mirror`), the scan, `entries`, and the
  inclusion proof for an uncounted record. Nothing is mirrored after it, and the next run fetches
  the tiles again.
- A persistent `TileRead` is an operator alert. While runs keep failing, receipted entries stay
  unsealed and can pass `P_mmd`, so monitoring should page on consecutive exit-2 runs. It won't
  clear by itself: the log serves tiles as immutable, so a cache keeps a corrupted copy until an
  operator purges it (or repairs the log's storage). The `ErrorClass::Transient` and `TileRead`
  docs and the README's exit-code table say so.

### Changed

- `prove_extends` uses `rpl-tlog` 0.4.3's `TileSet::prove_consistency`.
  `PublishError::Inconsistent`, a fork and a safety stop, now needs tiles authenticated against
  the newer checkpoint's signed root that show another root at the older size.
- `PublishError::Tiles` keeps `ErrorClass::Safety`, now only for tiles that can't be planned or
  read as planned: a tile still missing after it was fetched, an invalid range, a `tlog` error.
  Every read of fetched tile bytes goes through one mapping that classifies by the `TileError`,
  never by the call, so a planning error surfacing from a read stays `Tiles`; calls that only
  plan tile paths map straight to `Tiles`.
- Documentation: `seal_once` (step 2 and the floor recovery) and `check_mirror` now tell a
  rollback or a fork proven from authenticated tiles (safety) from a tile read fault
  (transient).
- Requires `rpl-tlog` 0.4.3.
- Tests:
  - `tests/tile_auth.rs`: each tile of the head proof tampered in turn gives `TileRead`, exit 2,
    with no token fetched and nothing mirrored, and the next run seals. A fork with intact tiles
    is `Inconsistent` (exit 4); with a tampered tile it is `TileRead` (exit 2). `check_mirror`
    over a tampered tile is `TileRead`. A malformed entry bundle is `TileRead(MalformedBundle)`,
    exit 2, with nothing mirrored, and the next run seals. Tiles of `M` corrupted after
    `POST /seal` (step 7) stop the run with `TileRead` before `M` is mirrored, and the next run,
    with the tiles intact, catches up without a second seal. `Tiles` with any payload is exit 4,
    `TileRead` exit 2.
  - `src/log.rs` unit tests: the same tampered hash tile is `TileRead` in each of `prove_extends`,
    the scan and `entries`, and a malformed bundle is too; a planning error from `entries` is
    `Tiles(InvalidRange)`; the mapping sends `InconsistentRoot` and `MalformedBundle` to
    `TileRead` and `MissingTile`, `InvalidRange` and `Tlog` to `Tiles`.
  - `tests/verification.rs`: the corrupt-bundle test expects `TileRead(InconsistentRoot)`,
    transient.

## 0.1.0 (2026-12-10)

The host-agnostic seal publisher core (SPEC §7.1–§7.3, D57, D59, D60).

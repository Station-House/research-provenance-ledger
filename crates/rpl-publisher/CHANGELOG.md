# Changelog

## 0.1.1 (2026-12-10)

A tampered tile is a read fault, not a fork. **Additive, no breaking change:** no type, variant or
signature changes. The one behaviour change is that a run stopped by a tile that doesn't
authenticate is classed `Transient` (exit 2) instead of `Inconsistent` or `Safety` (exit 4).

### Changed

- `prove_extends`, which proves that the log's checkpoint extends the mirror's head or `S`, and
  `check_mirror`'s proofs, now use `rpl-tlog` 0.4.3's `TileSet::prove_consistency`.
  `PublishError::Inconsistent`, a fork and a safety stop, now needs tiles authenticated against
  the newer checkpoint's signed root that show another root at the older size. A tile that
  doesn't authenticate is `PublishError::Tiles(TileError::InconsistentRoot)`. Before, it was
  reported as `Inconsistent`.
- `PublishError::class`: `Tiles(InconsistentRoot)` and `Tiles(MalformedBundle)` are now
  `ErrorClass::Transient` (exit 2) instead of `Safety` (exit 4). Any party on the path can corrupt
  a tile, so a tile that fails authentication is no evidence about the log. The next run
  retries, and nothing is mirrored after the error, as with every error. The other `Tiles`
  errors stay `Safety`: a tile still missing after it was fetched, an invalid range, a `tlog`
  error (planning bugs).
- Requires `rpl-tlog` 0.4.3.
- Tests:
  - `tests/tile_auth.rs`: each tile of the head proof tampered in turn, which is transient, with
    no token fetched and nothing mirrored, and the next run seals; a fork with intact tiles
    (`Inconsistent`, exit 4) and with a tampered tile (exit 2); `check_mirror` with a tampered
    tile.
  - `tests/verification.rs`: the corrupt-bundle test now expects `Tiles(InconsistentRoot)`,
    transient.

## 0.1.0 (2026-12-10)

The host-agnostic seal publisher core (SPEC §7.1–§7.3, D57, D59, D60).

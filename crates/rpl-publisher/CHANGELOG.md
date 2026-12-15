# Changelog

## 0.2.3 (2026-12-14)

Built on `rpl-tlog` 0.7.0 (records, `rpl-record/v1`). The seal
scan reads only seal records, so records are ordinary entries to it (sealed like any other, never
counted, never an alarm), as the end-to-end test shows with records before and between seals.

### Changed

- **The saved scan state's verifier line changes** (`scan_state_verifier()`: `rpl-tlog/0.6.0
  rpl-tsa/0.1.2` → `rpl-tlog/0.7.0 rpl-tsa/0.1.2`), so a scan state saved by a build on
  `rpl-tlog` 0.6.0 isn't resumed by this one: `seal-once --state` scans from leaf 0 once, and a
  deployed publisher Worker needs `bootstrap-worker-state` (with this version) before it is
  redeployed on it (`rpl-publisher-worker`'s README, "A verifier upgrade").

### Added

- `check_mirror_scan` and `MirrorScan`: `check_mirror`'s whole verification (the same code
  path, now shared through a private `verify_mirror`), keeping the complete scan from leaf 0
  (`MirrorScan::scan`: its counted seals and `first_seal_including`) and the log's entries from
  the tiles the scan read and checked (`MirrorScan::entries`), for a reader of the log's records
  that needs exactly `check-mirror`'s verdicts. The whole log's tiles stay in memory.
- `file_config` (`native`): the CLI's configuration file (`FileConfig`, `FileOptions`,
  `FileAuthority`, `Loaded`, `load`), moved from the `rpl-publisher` binary unchanged, so
  `rpl-verify` reads the same file with the same code.

## 0.2.2 (2026-12-10)

### Changed

- `fetch_tokens` verifies each authority's token under the genesis's pin kind
  (`rpl_tsa::verify_token_with_pin_kind`): through its issuing CA, carried in the token, for a
  format-3 genesis (`rpl-tlog` 0.6.0), and through its signing certificate for format 2. A token
  another authority's CA issued fails as `TsaError::NoPinnedIssuer`. The publisher already asks
  with `certReq` (`TimeStampRequest::for_checkpoint`), and each of the six D61 authorities sends
  its issuing CA in the token.

## 0.2.1 (2026-12-10)

For hosts whose invocations are bounded (the seal publisher Worker): no run ever has to scan the
whole log at once. **Additive**: new modules and functions, two new variants on the
`#[non_exhaustive]` `PublishError`, no signature changes. The one behaviour change is that a
saved scan state that can't be read now stops the run (transient, exit 2) instead of falling back
to a scan from leaf 0.

### Changed

- `seal_once_with_state`: a `ScanStateStore::load` error is `PublishError::ScanStateUnreadable`
  (`ErrorClass::Transient`, exit 2), before anything is fetched or sent, and the state is left as
  it was; the next run reads the store again. Before, it was a discard and a scan from leaf 0,
  which on a large log one Worker invocation can't finish (a transient R2 read error would have
  stalled sealing). Only "nothing saved" and bytes that don't decode (or another log's,
  verifier's or policy's state, or one above the mirror's head) still mean a scan from leaf 0.
  `FileScanState`: a file that can't be read (or is over 64 MiB) is therefore exit 2.

### Added

- `audit_step` (`audit` module): **the rolling audit** of the saved scan state, a scan from leaf 0
  in bounded steps (`AuditBounds`: entries per step, a multiple of 256 so no bundle is read twice;
  seal records verified per step, a hard bound; tile fetches per step, checked at bundle
  boundaries; a `max_entries` near `u64::MAX` saturates), its progress an `AuditState`
  (`rpl-publisher-audit-state/v1`: the target, the cycle's start, the time of the last step that
  made progress, `AuditState::last_progress_ms`, for a host's stall alert, and the scan) the host
  keeps apart from the saved state. A cycle pins its target (the saved state's head when it starts);
  every step reads against the log's current checkpoint and proves it extends the target and the
  progress (a fork or rollback: a safety stop at once, as is any scan alarm); at the target it
  proves the log extends the saved state's current head and compares the counted seals below the
  smaller head (and the whole state at an equal one): `PublishError::AuditMismatch`, a safety
  stop, if they differ. `AuditOutcome`: `Progress`, `Completed` or `Waiting`.
- `check_mirror_with_state`: `check_mirror`, also returning the state of its scan from leaf 0 at
  the mirror's head (exactly what `seal_once_with_state` saves there).
- `worker_state`: a Worker host's state objects (`scan-state`, `audit-scan-state`,
  `mirror-tip`), authenticated with HMAC-SHA256 under a host secret (`StateKey`, at least 32
  bytes), domain-separated by the object's full key, verified in constant time
  (`seal_object`, `open_object`); `MirrorTip` (a verified mirror commit and its head's size);
  `key_material` and `StateKey::from_secret`, the one rule for a stored key (exactly one
  trailing `\n` or `\r\n` dropped, nothing else), which the Worker and the CLI both apply.
- The CLI's `bootstrap-worker-state --config <file.toml> --state-prefix <prefix> --out <dir>
  [--state-key-file <file>]`: on a clean `git clone` of a GitHub mirror (`mirror_dir`; untracked
  and ignored files refused), the whole `check-mirror`, then the Worker's `mirror-tip` and
  `scan-state` objects, authenticated with `STATE_HMAC_KEY` (from the key file, at most 4096
  bytes, else the environment), for the operator to upload (a first deployment on an existing
  mirror, after a safety latch, after a verifier upgrade).
- Dependencies: `hmac` 0.13 and `sha2` 0.11 (both already in the workspace, wasm32-clean).

## 0.2.0 (2026-12-10)

Resumed seal scans. The scan of every entry of the log ran twice per run (`S` and `M`), each
from leaf 0, so a run's cost grew with the log. Now the scan of `M` resumes the run's own scan
of `S`, and the scan of `S` can resume the last run's saved scan, reading only the new entries,
with exactly the verdicts of a scan from leaf 0 (`rpl-tlog` 0.5.0's `SealScanState`).

**Breaking** (hence 0.2.0): it builds on `rpl-tlog` 0.5.0, whose types (`SealError`,
`SealAlarm`, `Checkpoint`) appear in `PublishError`. `seal_once`'s signature is unchanged.

### Added

- `ScanStateStore` (async, like `Mirror`): `load`, an atomic `save`, and `event` for the host
  to log what a run did with the state (`ScanStateEvent`: `Discarded`, `Resumed`, `Saved`,
  `SaveFailed`); `NoScanState`, no store.
- `seal_once_with_state(config, http, mirror, store, clock, entropy)`: resumes the scan of `S`
  from the saved state (a consistency proof from the saved head to `S`, then only the new
  entries; the latest counted seal re-verified from its entry if it counted before). A state is
  saved **only for a checkpoint the mirror holds**, from a complete scan of it with no alarm: the
  mirror's head `H` once the scan reaches it clean (before any token is fetched), `S` once a
  catch-up has mirrored it, `M` once it is mirrored; so a token failure, a refused seal, an
  alarm in the scan of `M` or a mirror failure leaves the state at `H`, and with an empty mirror
  nothing is saved until the first checkpoint is mirrored. The saved head is never above the
  mirror's, so a stale checkpoint read behaves as without state. No state, a load failure, an
  undecodable state, another log's, verifier's or policy's, one above the mirror's head or with
  an empty mirror, or a latest seal that doesn't re-verify: a scan from leaf 0. A log that
  doesn't extend the saved head: `PublishError::ScanStateFork`, a safety stop (exit 4). Every
  tile read on the resumed path goes through the `TileRead` mapping: a tampered tile is a read
  fault, never `ScanStateFork`.
- `FileScanState` (`native`): the state in one file, written to a temporary file (created
  new, and removed on failure only if this save created it), synced, renamed over it, and the
  directory synced; at most 64 MiB read.
- The CLI's `seal-once --state <file>` (optional; without it a run scans from leaf 0, as
  before), with what it did with the state on stderr. `check-mirror` takes no state and always
  scans from leaf 0.

### Changed

- `seal_once` scans `M` by resuming its complete scan of `S` with the proof from `S` to `M`
  (every check of step 7 is kept: no alarm, the record at the receipt's index counts, and it is
  exactly `S` with the tokens sent).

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

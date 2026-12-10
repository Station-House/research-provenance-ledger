# Changelog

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
  entries; the latest counted seal re-verified from its entry if it counted before), and saves
  the newest complete scan at the end of a run that hit no safety stop (never after an alarm).
  No state, a load failure, an undecodable state, another log's or verifier's, or a latest seal
  that doesn't re-verify: a scan from leaf 0. A log that doesn't extend the saved head:
  `PublishError::ScanStateFork`, a safety stop (exit 4).
- `FileScanState` (`native`): the state in one file, written to a temporary file, synced,
  renamed over it, and the directory synced; at most 64 MiB read.
- The CLI's `seal-once --state <file>` (optional; without it a run scans from leaf 0, as
  before), with what it did with the state on stderr. `check-mirror` takes no state and always
  scans from leaf 0.

### Changed

- `seal_once` scans `M` by resuming its complete scan of `S` with the proof from `S` to `M`
  (every check of step 7 is kept: no alarm, the record at the receipt's index counts, and it is
  exactly `S` with the tokens sent).

## 0.1.0 (2026-12-10)

First release: `seal_once`, `check_mirror`, `fetch_tokens`, the `Http`, `Clock`, `Entropy` and
`Mirror` traits, `DirMirror` and the CLI (`native`).

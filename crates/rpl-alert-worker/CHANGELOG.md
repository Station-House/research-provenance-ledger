# Changelog

## Unreleased

- A failed checkpoint write to R2 (`Fatal sequencing error couldn't upload checkpoint to object
  storage`) pages only as a burst: 3 within 10 minutes (`BURST_KINDS`, `BURST_COUNT`,
  `BURST_WINDOW_MINUTES`). One alone is made good by the next round and needs no action. In the
  week to 2026-12-22 production had 13, which posted six times; under this rule they post once, at
  the third failure of the burst of 2026-12-16 (`src/dedup.rs` replays them). Every other kind
  still pages at its first occurrence. A `FIRING` notice that counts earlier batches says since
  when. The saved state gains a field; a state saved by either version loads in the other. Takes
  effect on the next `walert deploy -e production` (docs/DEPLOY.md R3).

- `wrangler.jsonc`: production's (and dev's) `IGNORED_KINDS` add `writer token is unset`, the
  kind of the line the sequencer (`rpl-log-worker` 0.6.0) logs at error level on every
  `POST /add-record` while a writer's token is unset: deleting it is how records are stopped
  (docs/DEPLOY.md R7), and anyone could otherwise page the operator. Takes effect on the next
  `walert deploy -e production` (docs/DEPLOY.md R3). Tests: the kind of that line for two
  writers, the ignored kinds, the replay and the end-to-end test.

- `scripts/e2e.sh`: any exit before the script's last line is a failure (exit 1), even when bash
  reports `$?` = 0 to the `EXIT` trap, as it does after a syntax error (which the script used to
  report as a pass).

## 0.1.0 (2026-12-10)

The alerting Tail Worker for the sequencer and the seal publisher. Not deployed.

### Added

- The `tail` handler (a `#[wasm_bindgen]` export that worker-build 0.8.5 makes the entrypoint's
  `tail` method; `env` from `cloudflare:workers`): parses each batch of trace items and, only
  for a batch with an alert or a clean publisher run, hands the observation to the state object.
- Classification (`src/classify.rs`): every error-level line, a line starting with `ALERT`,
  `SAFETY STOP` or `STOPPED` at any level, uncaught exceptions and abnormal outcomes, minus the
  deployment's `IGNORED_KINDS`; a stable kind per line.
- De-duplication (`src/dedup.rs`) in the `AlertState` Durable Object: `FIRING` once,
  `STILL FIRING` at most every 6 hours, `CLEARED` after a clean publisher run, silent expiry
  after 24 quiet hours, a rate cap of 20 messages an hour per script (the publisher's
  `SAFETY STOP` and `STOPPED` never capped) and at most 128 records; a failed or capped post
  restores each record as it was before its notice.
- The Slack payload (`src/slack.rs`): escaped, line breaks kept inside quotes, bounded (always
  listing the first notice), one message per batch; the post has a timeout, follows no
  redirect, and never logs the webhook's URL (redacted before any error text is cut).
- `wrangler.jsonc` with `dev`, `staging` (`rpl-alert-staging`) and `production` (`rpl-alert`).
- Tests: unit tests, a fixture replay (`tests/replay.rs`), and an end-to-end test under
  `wrangler dev` with a TEST-ONLY producer and a fake webhook (`scripts/e2e.sh`,
  `tests/e2e.rs`); the TEST-ONLY `test-only-hooks` feature (`POST /__test/tail`), in the `dev`
  build only.

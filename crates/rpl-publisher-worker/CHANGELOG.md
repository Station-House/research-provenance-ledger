# Changelog

## 0.1.0 (2026-12-10)

The seal publisher as a Cloudflare Cron Trigger Worker, mirroring to a GitHub repository (SPEC
D61). Local development only: nothing is deployed.

### Added

- The scheduled handler (`*/10 * * * *`, `P_seal`): per trigger, the safety latch check, the
  daily forced full rescan decision, one `rpl_publisher::seal_once_with_state`, and the outcome
  recorded in the state bucket (`src/run.rs`).
- `GitHubMirror`, `rpl_publisher::Mirror` over GitHub's REST API (`src/github.rs`): `DirMirror`'s
  mirror format; one commit per publish through the Git Data API (blob, tree with `base_tree`,
  commit on the commit read, `PATCH` of the ref with `force: false`), the ref update as the
  compare-and-swap (`HeadMoved` when the branch moved, a retryable error when the outcome is
  unknown); `SizeTaken` and `ForeignHeadCopy` as the contract says; `repair_head` and
  `published_head` over the head copy; `history` through the trees API, failing closed on a
  truncated listing. The head is the largest entry, read at a constant cost per run through a
  trusted commit (the last commit the mirror made or listed), and by listing otherwise. The token
  is sent only as `Authorization: Bearer` to the configured API base and redacted from every
  error.
- Host I/O (`src/host.rs`): `FetchHttp` (`rpl_publisher::Http` and the mirror's `GitHubHttp`
  through Workers `fetch`: no redirects, the caller's size cap enforced while reading, a backstop
  timeout with `AbortController`), `WorkerClock` (`Date.now()`, `setTimeout`); entropy is
  `rpl_publisher::OsEntropy` (`getrandom`'s `wasm_js` backend).
- The state in a dedicated R2 bucket (`publisher_state`): the scan state (`ScanStateStore`), the
  safety latch, the trusted mirror commit, the consecutive failure count and the last forced
  rescan's day.
- The safety latch: a safety error, or a failed rescan audit, writes `<prefix>stopped`; every
  later trigger only logs until an operator deletes it. Error-level log lines are exactly the
  page-worthy events (`SAFETY STOP`, `STOPPED`, `ALERT`).
- The daily forced full rescan: the first trigger at or after `full_rescan_hour_utc` (03:00 UTC)
  each UTC day ignores the saved state and the trusted commit, and compares the saved state's
  counted seals with the fresh scan's.
- `config.<DEPLOY_ENV>.json` embedded and validated by `build.rs` against the sequencer's genesis
  (`RPL_PUBLISHER_CONFIG_FILE`, `RPL_GENESIS_FILE`); the TEST-ONLY `test-only-fake-github` feature
  (dev builds only) for a loopback GitHub API; `wrangler.jsonc` with a `dev` environment only.
- Tests: unit tests against a fake GitHub with a real fast-forward compare-and-swap, and whole
  triggers against `rpl-publisher`'s offline sequencer; `scripts/e2e.sh` and `tests/e2e.rs` under
  `wrangler dev --test-scheduled`, run from the sequencer's end-to-end script.

# Confirmation round: the outside heartbeat, fix round (`rpl-publisher-worker` 0.2.0)

Your review (`review/REVIEW.md`) requested changes (M1–M3, m1–m6, n1–n4). The fix round is the
commit `fix round: 425a695`: see `git diff HEAD~1 HEAD -- . ':!review'`.

The builder's account:

- **M1:** `Ping::Unconfigured` and every failed request log at `Level::Info` (no warning), so
  publisher runs stay clean for `rpl-alert-worker`'s `CLEARED`; documented in the README and the
  module docs.
- **M2:** request errors logged by kind only (`timed out`, `transport error`, `answer longer
  than N bytes`, `request error` for a future variant); no runtime text.
- **M3:** `Some(blank)` after trim is `Ping::BadUrl` with `ALERT: heartbeat:`; `None` alone is
  `Unconfigured`.
- **m1:** `check_ping_url` requires a path. **m2:** `Verdict::Latched` (written or not) POSTs to
  `<url>/fail` (`Ping::FailSent`); `Stopped` sends nothing. **m3:** `heartbeat::TIMEOUT_MS` = 10 s,
  a separate `FetchHttp`.
- **m4/n3:** DEPLOY.md P10 step 0 lists integrations read-only before creation; "unique"
  updates in place; upgrade vs fresh deploy; `-H @-` and `Content-Type: application/json`.
- **m5:** unit tests (UUID and slug URLs, bare origin, `:443`, trailing slash, 302, timeout,
  oversize, transport texts with the URL, its path or an upper-cased form; the leak check
  covers host and path fragments); fake counts `/fail` and requests with a body or credential;
  e2e asserts `/fail` per safety stop (1 at 30, 2 by 60, 3 at the end), none for the latched
  run, `heartbeat_unexpected == 0`, and no `/hc/` in the Worker's log.
- **m6/n1/n2/n4:** README list and "above"; ALERTING.md section; DEPLOY.md stop section;
  `check_url`'s message without the mirror switch (the mirror's error keeps it via
  `check_api_base`); `rpl-alert-worker` kind test and README.

Builder's evidence: 37 + 38 unit tests pass; clippy native and wasm32 clean; full
`crates/rpl-log-worker/scripts/e2e.sh` passes (twice, the second after a refactor of the fake).

Check each finding is resolved and nothing new is introduced (in particular: is `/fail` on a
safety stop sound with the latch semantics; can the e2e's `/fail` counts race). You may run the
offline tests and clippy. **Write `review/CONFIRM.md`:** per finding Resolved / Not resolved with
file:line, any new finding ranked as before, and a final verdict. Commit only that file. Don't
push.

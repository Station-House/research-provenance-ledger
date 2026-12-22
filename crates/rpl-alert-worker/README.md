# rpl-alert-worker

The Research Provenance Ledger's alerting **Tail Worker**. Cloudflare delivers the log events of
the sequencer (`crates/rpl-log-worker`) and the seal publisher (`crates/rpl-publisher-worker`) to
it; it forwards their alerts to a Slack incoming webhook, de-duplicated. Its independent
counterpart outside Cloudflare is the freshness check, `tools/rpl-freshness` with
`.github/workflows/rpl-freshness.yml`; `docs/ALERTING.md` describes both together.

**Status: in production since 2026-12-11** (`rpl-alert`; [`docs/DEPLOYMENTS.md`](../../docs/DEPLOYMENTS.md)).
`wrangler.jsonc` defines `dev` (local only), `staging` (`rpl-alert-staging`, torn down after
its end-to-end test) and `production` (`rpl-alert`), with no routes and no `workers.dev` URL.

## What pages

`src/classify.rs` decides, for every producer invocation (one `TraceItem`):

| Pages | Why |
|---|---|
| Every **error-level line** (`console.error`) | The publisher logs at error level exactly its operator alerts (`crates/rpl-publisher-worker/src/run.rs`, `src/lib.rs`): `SAFETY STOP: ...`, `STOPPED: ...`, `ALERT: N consecutive failed runs ...`, `ALERT: the state bucket can't be read ...`, `ALERT: the state bucket binding ... is missing ...`, `ALERT: the rolling audit's state ...`, `ALERT: the rolling audit has made no progress ...`, `ALERT: the rolling audit's cycle ...`, `ALERT: heartbeat: ...` (the outside heartbeat's secret is unacceptable), each prefixed `rpl-publisher-worker: `. The sequencer's `log::error!` lines (through Azul's logger, `console.error`): a refusal to start, an unset token, a failed sequencer request, an internal error, a failed receipt batch, and Azul's own errors |
| A line at **any level** starting with `ALERT`, `SAFETY STOP` or `STOPPED` (after a `<name>: ` prefix) | A tag logged at a lower level by mistake still pages |
| Every **uncaught exception** | A Rust panic is `RuntimeError: unreachable` |
| Every **abnormal outcome** | Anything but `ok`, except `canceled` and `responseStreamDisconnected` on a request (the client went away): `exception`, `exceededCpu`, `exceededMemory`, `scriptNotFound`, `unknown`, and any outcome added later. A trace with an event but no outcome counts as `unknown` |
| **Not**: a kind listed in `IGNORED_KINDS` | Production lists `SUBMIT_TOKEN is unset`: production leaves `SUBMIT_TOKEN` unset on purpose (SPEC §7.9, D69) and the sequencer logs that at error level on every `POST /add-entry`, so anyone on the Internet could otherwise page the operator. And `writer token is unset`: the sequencer logs that on every `POST /add-record` while a writer's token is unset, which is how records are stopped (docs/DEPLOY.md R7); the writer alerts on its own `401`s |

Each alert has a **kind**, the de-duplication key: the line without its `<name>: ` prefix, digits
as `#`, long base64 or hex tokens as `…`, cut at the first `(`, `[`, `;` or `:` after the tag
(`ALERT: 5 consecutive failed runs (alert at 3): ...` is `ALERT: # consecutive failed runs`).
`SAFETY STOP` and `STOPPED` are kinds on their own.

## De-duplication (`src/dedup.rs`)

Per (script, kind), in one Durable Object per deployment:

- the **first occurrence** posts `FIRING`;
- **repeats** are counted and post `STILL FIRING` (with the count) at most once per
  `ALERT_REPEAT_HOURS` (6): a publisher alert repeating every trigger (10 min) posts once, then
  every 6 hours, not 36 times;
- a **burst-only kind** (`BURST_KINDS` in `src/classify.rs`) posts only when an occurrence is at
  least the `BURST_COUNT`th (3) within `BURST_WINDOW_MINUTES` (10); before that it is only
  counted. The one such kind is the sequencer's `Fatal sequencing error couldn't upload checkpoint
  to object storage`: a single failed R2 write, which the next round (5 s later) makes good. In an
  R2 outage every round fails, so it pages within a few rounds. **What this gives up:** failures
  that keep coming, but fewer than 3 in any 10 minutes, never page; they are in Workers Logs. Every
  other sequencing error still pages at its first occurrence;
- a **clean publisher run** (a Cron Trigger invocation of `PUBLISHER_SCRIPT` with outcome `ok`,
  no exception, no warning or error, no truncated logs, and no later item of the publisher in
  the same batch that alerts: a batch's items are taken in the order they started) clears the
  publisher's records and posts `CLEARED` for those that were posted. Every publisher alert
  condition is checked again by every run that gets that far, and a run that stops earlier logs
  a warning or an error, so a clean run means the conditions are gone. The sequencer has no
  such signal, so its records (and any record never cleared) **expire silently** after
  `ALERT_QUIET_HOURS` (24) without an occurrence; a later occurrence is a new `FIRING`;
- a **rate cap per script**: at most `MAX_POSTS_PER_HOUR` (20) messages an hour carry a given
  script's notices, so a noisy sequencer (it faces the Internet) can never use up the seal
  publisher's budget; over it, that script's notices are counted and reported in the next
  message, and their records go back to how they were, so the next occurrence posts. The
  publisher's **critical** kinds (`CRITICAL_KINDS`: `SAFETY STOP`, `STOPPED`, its safety latch)
  are never capped; the rule above already bounds them to one notice per 6 hours while the latch
  is set. At most `MAX_RECORDS` (128) records (a new kind evicts the least recently seen);
- a **failed post** puts each record back as it was before the notice (its previous notice
  time, its count) and the suppressed count back too: the next occurrence posts again, as
  `FIRING` if nothing was delivered yet and `STILL FIRING` otherwise, and a clean run after a
  delivered `FIRING` still posts `CLEARED`.

**Why a Durable Object.** A stateless rule can't do it: `STOPPED` repeats every trigger with no
counter in its text, so nothing in the line says "first", and an isolate's memory isn't shared
or kept (isolates are recycled and several can run). KV is eventually consistent (a burst of
errors would read "absent" several times and post several times), has no atomic
read-modify-write, and needs a namespace created and its id committed. A Durable Object
serialises every update, is strongly consistent, and needs no pre-created resource (the
`migrations` entry creates its class on deploy). **What it costs:** the `tail` handler parses
and classifies in memory and calls the object **only** for a batch with an alert or a clean
publisher run: about 144 requests a day (the publisher's triggers) plus one per alerting batch,
each with one small storage write. Every other producer invocation (the sequencer's alarm every
`P_batch` = 5 s, about 17,280 a day, the Cleaner's alarms, every tile or checkpoint read) costs
one Tail Worker invocation of about a millisecond of CPU and nothing else. Tail Workers are a
Workers Paid feature, billed as invocations; about 20,000 to 30,000 a day is well inside the
paid plan's included requests (the account is on Workers Paid, confirmed 2026-12-10).

## Fail-safe

- A Tail Worker runs after the producer's invocation has finished: it can't delay, fail or
  change it.
- Every error here (an unparsable batch, the Durable Object, Slack) is logged once with
  `console.error` and dropped; nothing retries in a loop. A failed post marks its alerts
  unposted, so the next occurrence (normally the next trigger) posts again. A `CLEARED` notice
  that fails is lost (logged).
- The Slack request has a `SLACK_TIMEOUT_MS` (10 s) timeout, never follows a redirect, and
  quotes at most 200 characters of Slack's error body, redacted before it is cut.
- `SLACK_WEBHOOK_URL` is a credential (the URL is the secret). It is never logged and never in an
  error's text (runtime errors that contain it, or its path, are redacted), and it must start
  with the environment's `WEBHOOK_PREFIX` (`https://hooks.slack.com/services/` in staging and
  production), or nothing is posted.
- Everything taken from a log line is escaped for Slack (`&`, `<`, `>`), so a line can't mention
  `@channel` or a user or plant a link; a quoted line's line breaks stay inside the quote, and a
  backtick in a kind is shown as `'` so it can't end the code span. Lines are cut at
  `MAX_LINE_CHARS` (600) characters (including the `[logs truncated]` mark), script names at
  `MAX_SCRIPT_CHARS` (64), and a message at `MAX_MESSAGE_CHARS` (3,500), listing at most
  `MAX_NOTICES` (10) notices and always the first (its quoted line clipped to fit, between
  escapes, if it alone is too long).
- The Tail Worker's own errors don't page (it has no tail consumer of its own). The freshness
  check is the backstop for an outage of the Workers, the cron, or this Worker.

## How the `tail` handler is exported (and why Rust)

workers-rs 0.8.5, the workspace's pinned `worker`, has no `#[event(tail)]`. worker-build 0.8.5
exports every `#[wasm_bindgen]` function of the crate as a method of the Worker's entrypoint
class, so `pub async fn tail(events: JsValue)` (`src/lib.rs`) *is* the `tail(events)` handler.
That method doesn't receive `env`, so the handler reads the bindings from the Workers runtime's
`import { env } from "cloudflare:workers"` (a `#[wasm_bindgen(module = "cloudflare:workers")]`
import). The events are serialised with `JSON.stringify` (the shape Cloudflare documents for
Tail Workers) and parsed with `serde_json`, the same parser the fixtures use. So the Worker is
Rust like the rest of the workspace, with no JavaScript of its own; the end-to-end test runs this
exact handler under `wrangler dev`. (`build.rs` and the `syn` build-dependency only turn on
`syn`'s `full` feature, which worker-macros 0.8.5 needs and doesn't enable.)

## Configuration

| Name | Kind | Value |
|---|---|---|
| `SLACK_WEBHOOK_URL` | secret | The environment's own Slack incoming webhook URL: staging's channel for `rpl-alert-staging`, production's for `rpl-alert` (the CTO creates both). `wrangler -e <env> secret put SLACK_WEBHOOK_URL` |
| `RPL_ENV` | var | `staging`, `production` (`dev` locally): named in every message |
| `PUBLISHER_SCRIPT` | var | `rpl-publisher-staging`, `rpl-publisher`: whose clean runs clear |
| `IGNORED_KINDS` | var | `\|`-separated kinds that never page: production `SUBMIT_TOKEN is unset\|writer token is unset`, staging none |
| `WEBHOOK_PREFIX` | var | `https://hooks.slack.com/services/` (dev: `http://127.0.0.1:`) |
| `ALERT_STATE` | Durable Object | class `AlertState`, one object named `alerts` |

### Attaching it: the producers' `tail_consumers`

Deploy this Worker (and set its secret) **before** the producers that name it: a producer whose
tail consumer doesn't exist can't be deployed (`docs/DEPLOY.md`, S4 and P4). The two RPL
Workers' `wrangler.jsonc` already name it, in each environment:

`crates/rpl-log-worker/wrangler.jsonc`:

```jsonc
// env.staging
"tail_consumers": [{ "service": "rpl-alert-staging" }],
// env.production
"tail_consumers": [{ "service": "rpl-alert" }],
```

`crates/rpl-publisher-worker/wrangler.jsonc`:

```jsonc
// env.staging
"tail_consumers": [{ "service": "rpl-alert-staging" }],
// env.production
"tail_consumers": [{ "service": "rpl-alert" }],
```

`tail_consumers` isn't inherited by environments, so it goes inside each `env` block, and never
in `dev` (the local e2e tests run without it).

## Building and testing

```sh
cargo test -p rpl-alert-worker                     # unit tests and the fixture replay
cargo clippy --target wasm32-unknown-unknown -p rpl-alert-worker -- -D warnings
(cd crates/rpl-alert-worker && worker-build --release)            # as staging and production
crates/rpl-alert-worker/scripts/e2e.sh             # under wrangler dev (PORT, default 8866)
```

- **Unit tests** (`src/*.rs`): line matching for every publisher alert format and the
  sequencer's error lines, kinds stable across repeats, outcomes, clean runs, ignored kinds; the
  de-duplication rule over 13 hours of a repeating alert, clearing, expiry, failed posts
  (including a failed or capped `STILL FIRING`, and the suppressed count), the per-script rate
  cap and critical alerts, the record cap; a missing outcome, a later failing run in the same
  batch as a clean one, bare tags, bounded lines and script names; Slack escaping, quoting,
  formatting and size bounds (one overlong notice still shows); URL redaction, before an error
  body is cut.
- **Fixture replay** (`tests/replay.rs`): the batches in `tests/fixtures` (see its README:
  some recorded under `wrangler dev`, some constructed in a deployed Worker's event shape),
  in order, through parse, classify, de-duplicate and the Slack payload.
- **End to end** (`scripts/e2e.sh`, `tests/e2e.rs`): one `wrangler dev` with a TEST-ONLY producer
  (`tests/e2e-producer`) whose tail consumer is this Worker, and a fake webhook the test serves
  on loopback (no Slack). Through the real `tail` handler: an `ALERT` line posts once, its
  repeat and an ignored kind post nothing, a `<!channel>` line is escaped, an uncaught exception
  posts with its outcome. Through the TEST-ONLY hook (`POST /__test/tail`, compiled only into
  the `dev` build): the deployed-shape fixtures fire, repeat quietly and clear; a webhook
  answering `500` is logged without its URL and the alert posts again on its next occurrence;
  the webhook's secret path never appears in the Worker's output. Miniflare sends no
  `scriptName` and reports a `/__scheduled` trigger as a request, which is why the clean-run
  path is tested through the hook with constructed events.

### Testing an alert end to end in staging

With `rpl-alert-staging` deployed with staging's webhook as its secret, and the staging
producers (which name it in `tail_consumers`) deployed; `docs/DEPLOY.md` S11 is the same test:

1. **Stage an alert** with the publisher's own safety latch (its documented runbook clears it by
   deleting the object):
   ```sh
   printf 'staged alert test, not a real safety stop\n' >latch.txt
   npx wrangler r2 object put rpl-publisher-state-staging/rpl-publisher/stopped \
     --file latch.txt --remote
   ```
   The next trigger (within 10 minutes) logs `STOPPED: ...` at error level and does nothing
   else. The staging channel gets `[RPL staging] 1 alert`, `FIRING rpl-publisher-staging (scheduled):
   STOPPED`, quoting the latch text. The trigger after it is counted, not posted.
2. **Clear it:** `npx wrangler r2 object delete rpl-publisher-state-staging/rpl-publisher/stopped --remote`.
   The next trigger runs normally; if it is clean, Slack gets `CLEARED`. Staging sealing pauses
   for one or two triggers (well inside `P_mmd`).
3. **Re-record the fixtures** from staging while you are there: a staging `wrangler tail
   rpl-publisher-staging --format json` shows the deployed event shape, which the constructed
   fixtures assume.

## Limits and residuals

- A record of the sequencer's never clears with a message (no health signal); it expires after
  24 hours without an occurrence.
- The Durable Object's input gate serialises its storage, not its post to Slack: while one batch
  awaits its post (up to 10 s), another batch can be applied, so a `CLEARED` can overtake the
  `FIRING` it clears, or a failed post can restore a record another batch updated meanwhile.
  This needs two batches of the same script within seconds (the publisher runs every 10
  minutes); the worst outcome is one notice out of order or repeated. Accepted.
- A `CLEARED` notice that fails to post, or that the rate cap suppresses, is lost (logged, or
  counted as suppressed).
- A Cloudflare account compromise or outage can silence this Worker along with the producers;
  the freshness check runs outside Cloudflare for that reason.
- Production's paging rests on one Slack webhook (production's channel), shared by `rpl-alert`
  and the freshness check: a Slack outage, or that webhook revoked, silences both (failed posts
  are logged here and fail the freshness check's job visibly). Staging has its own webhook and
  channel.

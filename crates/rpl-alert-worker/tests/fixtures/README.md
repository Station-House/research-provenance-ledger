# Tail event fixtures

`TraceItem` arrays as the `tail` handler receives them (its `JSON.stringify(events)`).

- `miniflare-*.json`: **recorded** under `wrangler dev` (wrangler 4.172.1, Miniflare) from the
  TEST-ONLY producer (`../e2e-producer`) with a recording tail consumer, trimmed: the request's
  simulated `cf` object and headers removed and the stack's local paths replaced. Miniflare sends
  `scriptName: null`, and reports a `/__scheduled` trigger as a request.
- The others are **constructed** in the shape of a deployed Worker's events
  (`@cloudflare/workers-types`' `TraceItem`: `scriptName`, `entrypoint` for a Durable Object,
  `event.cron` for a Cron Trigger, `event.scheduledTime` for an alarm), with log lines in the
  exact formats of `crates/rpl-publisher-worker/src/run.rs` and `crates/rpl-log-worker/src`.
  Local development can't produce them (no script name, no real Cron Trigger event), so they
  should be re-recorded from staging once it is deployed (the crate README's staging test).

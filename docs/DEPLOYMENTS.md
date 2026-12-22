# Deployments

The record of what is deployed, from which commit, and what was verified. The runbook is
[`DEPLOY.md`](DEPLOY.md); this file only records what happened when it was run.

## Production (live since 2026-12-11, 23:41 UTC)

| | |
|---|---|
| Deployed from | `main` at `a655c4d` (tag `deploy-production-v1`) |
| Origin | `rpl.stationhouse.ai/log`, served at `https://rpl.stationhouse.ai` |
| Workers | `rpl-alert` (2026-12-11; redeployed 2026-12-15 and 2026-12-22, below), `rpl-log` (2026-12-11; 0.6.0 since 2026-12-15, below), `rpl-publisher` (2026-12-11; 0.2.0 since 2026-12-14, below), all in one Cloudflare account, region `wnam` |
| Genesis | `crates/rpl-log-worker/genesis.production.bin`, approved by the CTO on 2026-12-10 (D70) |
| Genesis pin (entry 0's leaf hash) | `f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893` |
| Signing key | genesis log key 0, the active key (note key ID `abdaf196`); key 1, the standby, stays offline |
| `SUBMIT_TOKEN` | unset: `POST /add-entry` answers `401`; only the genesis, seal records and, since 2026-12-15, assessment-commitment records through `POST /add-record` are appended (D69, D74) |
| Checkpoint mirror | [`Station-House/rpl-checkpoints`](https://github.com/Station-House/rpl-checkpoints) |
| First seal | the tree of size 1 (the genesis), sealed by the 2026-12-12 00:00 UTC run with all six timestamp authorities; seal record at leaf 1; mirror commit `255929f` (`checkpoints/00000000000000000002`) |
| Started | `POST /init` on 2026-12-11 at 23:41 UTC; the first checkpoint (size 1) is signed by key 0 |
| Paging | `rpl-alert` (Tail Worker), the freshness workflow, its schedule on since 2026-12-12 00:08 UTC (`RPL_FRESHNESS_SCHEDULE`), and the outside heartbeat since 2026-12-14 23:10 UTC (Healthchecks.io check `rpl-publisher`) |

Verified, as in P5 to P9 of the runbook: entry 0's bytes are the committed genesis and its leaf
hash the pin; the first checkpoint's root is the pin; `rpl-publisher check-mirror` passes (one
checkpoint, head size 2, one counted seal); the state bucket's verified commit is the mirror's
head; no safety latch; the freshness check passes by hand (dry run, then a real run that posts
nothing on a healthy log).

### 2026-12-14: the publisher 0.2.0 and the outside heartbeat

Runbook P10, steps 0 to 3, with the CTO's go for each step that changed anything:

- the Healthchecks.io check `rpl-publisher` created through the API (period 10 min, grace 40 min,
  `POST` only, every integration of the project: Slack and email);
- its ping URL put as the publisher's secret `HEALTHCHECK_PING_URL`, then `rpl-publisher` deployed
  from `main` at `878cca8` (tag `publisher-worker-v0.2.0`);
- verified: the 23:10 UTC run logged `heartbeat: pinged` (and no part of the ping URL), and the
  check went from `new` to `up`.

The sequencer and the alert Worker are unchanged. The freshness workflow (P9) stays as it is
(step 4).

### 2026-12-15: records, the sequencer 0.6.0

The first record kind, assessment commitments (D74, SPEC §9.1, [`RECORDS.md`](RECORDS.md)), by
runbook R0 to R5 ("Deploying records to production"), with the CTO's go for each step that
changed anything (UTC):

- **R0:** deployed from `main` at `252651e` (tag `sequencer-v0.6.0`). Before any change, the log
  was at size 2 and `check-mirror` passed: one checkpoint, head size 2, one counted seal.
- **R1, R2:** the writer's token was generated locally and never printed, then put as
  `WRITER_TOKEN_PLATFORM` at 03:45. The secrets are now `LOG_SIGNING_KEY`, `SEAL_TOKEN` and
  `WRITER_TOKEN_PLATFORM`; there is still no `SUBMIT_TOKEN`.
- **R3:** `rpl-alert` was redeployed at 03:49 (version `3280aa0c`, `IGNORED_KINDS` adding
  `writer token is unset`). Then `rpl-log` 0.6.0 was deployed at 03:50 (version `a47c34a2`; the
  version before it, R2's secret change, is `b37d7944`).
- **R4,** after the Durable Object's five-minute deferral:
  - `/add-record` answers `401` with no token, a wrong token or `SEAL_TOKEN`, and `/add-entry`
    answers `401`.
  - The writer's token with a body that isn't a record gets `400`.
  - The size stayed at 2, and `check-mirror` passed.
- **R5, the smoke record:** leaf 2, sequenced at 03:57:18 (`sequenced_at` 1797307038692).
  - Its leaf hash is `52414518f69262d60c6295b2b0cc25f9bf4a411ae97be6905b43e4905ab1cbd2`, the
    test vector `production-smoke-test`.
  - `open_receipt` accepted its receipt (origin, genesis pin, leaf, leaf hash and every field of
    the entry), and `GET /receipt/2` served the same bytes again.
  - The 04:00 publisher run sealed the tree of size 3, which contains it. That seal record, with
    all six timestamp authorities' tokens, is at leaf 3. Its mirror commit is `72c19b4`
    (`checkpoints/00000000000000000004`).
  - After it, `check-mirror` passes: two checkpoints, head size 4, two counted seals.

The incident slug `rpl-smoke-test` is now reserved for good (`RECORDS.md` §1, §6). The publisher
is unchanged (R7): its next redeploy needs `bootstrap-worker-state` first. The platform's side
(R6) is the platform session's, with the CTO's go for its own Cloudflare steps.

Learned: wrangler's custom build runs `worker-build` from the shell's `PATH`, so `~/.cargo/bin`
must be on it. A first attempt at R3 failed at the build, before anything was uploaded.

### 2026-12-22: the alert Worker, failed checkpoint writes page only as a burst

`rpl-alert` redeployed from `main` at `8063417` (#47) at 01:00 UTC, with the CTO's go: version
`bd47d587`; the version before it, for a rollback, is `3280aa0c`. A failed checkpoint write to R2
now pages only at the third within 10 minutes; every other alert still pages at its first
occurrence. The configuration and the secret are unchanged, and so are the sequencer and the
publisher.

Verified with `wrangler tail` until 01:12 UTC: 151 invocations of the new version, all `ok`, with
no exception and no log line, so the saved state loaded. They include the clean publisher run of
01:10 and one failed checkpoint write at 01:02:43. That one posted nothing, but it doesn't show
the new rule at work: the 6-hour repeat limit after the 00:22 page would have kept it quiet too.

## Staging (2026-12-11, torn down on 2026-12-12)

Origin `rpl-staging.stationhouse.ai/log`, genesis pin
`2303a4437df71eb9b845049de689f7ea9a11f55d326816cf2a3128bfef03608f`, its own throwaway log keys,
deployed from `66fac84`. Steps S1 to S12 all passed:

- the genesis and the first seal as on production; three smoke entries receipted within
  `P_batch` and sealed by the next run; `check-mirror` passing after every seal;
- alerts end to end in Slack: `FIRING` and `CLEARED` for a staged safety latch, and
  `ALERT: 3 consecutive failed runs` (the seal token removed) with its `CLEARED`;
- S12: the latch cleared by the README's runbook (a bootstrap dry run reproduced the live
  `mirror-tip` byte for byte), and a failover to the standby key and back, each key sealing and
  `check-mirror` passing across both (four seals).

Then torn down by the runbook: its Workers, buckets and KV namespace deleted, its log keys and
tokens destroyed. The mirror `Station-House/rpl-checkpoints-staging` stays (its ruleset blocks
deleting `main`), with the staging seals in its history.

## Measured CPU (staging, the same code as production)

| Invocation | CPU | Wall |
|---|---|---|
| Sequencer round that signs a checkpoint | 2.2 to 2.6 s | about 3 s |
| Sequencer seal (six timestamp tokens verified) | 1.4 s | 5.6 s |
| Sequencer initialization | 1.4 to 1.8 s | 2.2 to 3.1 s |
| Idle `P_batch` alarm | about 10 ms | about 0.3 s |
| Front-end requests | under 50 ms | (waits on the round) |
| Publisher run (seal and audit step) | 0.27 to 0.58 s | 17 to 20 s |

The limits stay at 30 s (log) and 60 s (publisher): more than ten times the heaviest.

## Decided on the way

By the CTO, on 2026-12-11:

- **The zone rule is a WAF custom rule with the Skip action**, not a configuration rule: the
  zone's Free plan refuses `security_level: off`. It skips Security Level and Browser Integrity
  Check for exactly the two log hostnames (`DEPLOY.md`, step 0.7).
- **The mirrors' push tokens are fine-grained tokens of the CTO's own account**, each limited to
  one mirror's Contents. The planned replacement is one GitHub App per environment.
- **One Slack webhook serves both environments**; every message names its environment.

Learned, and now in the runbook:

- A `secret put` reaches the Sequencer about five minutes later, when Cloudflare's deferred code
  update for an active Durable Object ends, not at once (`DEPLOY.md`, S12).
- The first cron tick after a publisher's first deploy didn't fire, on both environments; the
  next one did.
- Querying a log hostname before its Custom Domain exists caches "no such host" for up to 30
  minutes (the zone's negative-caching TTL) in local resolvers; query it only after the deploy.

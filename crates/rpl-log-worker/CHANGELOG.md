# Changelog

Earlier versions are recorded in the repository's history and SPEC §7.1's import bullet.

## 0.6.0 (2026-12-14)

**Records** (README, "Records"): `POST /add-record`, a validated route through which configured
writers append records (`rpl-tlog` 0.7.0's `rpl-record/v1`, the kind
`assessment-commitment/1`), each with its own bearer token. Built on `rpl-tlog` 0.7.0.

### Added

- `POST /add-record` (RPL's own mode, any bootstrap phase; `404` in external-genesis mode): the
  writer's token, exactly one `Authorization: Bearer`, compared in constant time over SHA-256
  digests against every configured writer's (no early exit; an unset or empty secret matches
  nothing and is logged as `writer token is unset (<secret>, writer <writer>)`, one alert kind
  for every writer, which production's alert Worker ignores as it does `SUBMIT_TOKEN is unset`,
  so stopping records by deleting the secret doesn't let anyone page the operator; a token two
  writers share, or equal to `SUBMIT_TOKEN`'s or
  `SEAL_TOKEN`'s value, is refused), else `401`; the body 1 to `min(1024, max_entry_size)`
  bytes, else `400`; `rpl_tlog::Record::from_bytes`, strictly, else `400` with a short reason
  that never echoes the body; the record's writer, kind and context the authenticated writer's,
  else `403`; then sequenced and answered exactly as `add-entry` (the same receipt, headers,
  `429`/`503`/`500` and deduplication). Logs the writer, kind and leaf index at `info`, never
  the token.
- `config.<env>.json`: an optional `writers` list (`name`, `secret`, `kinds`, `contexts`;
  default none), validated by `build.rs` and at every startup: names `valid_writer` and
  distinct; secret names `[A-Z][A-Z0-9_]*`, distinct, and none of `LOG_SIGNING_KEY`,
  `SUBMIT_TOKEN` and `SEAL_TOKEN`; kinds this build knows and contexts `valid_context`, each list
  non-empty without duplicates; no writers in external-genesis mode. Every committed config has
  one writer, `platform` (secret `WRITER_TOKEN_PLATFORM`, kind `assessment-commitment/1`,
  context `stationhouse/incident-assessments/pilot-1`); the secret stays unset until the
  records deploy (docs/DEPLOY.md, "Deploying records to production"), so the route fails
  closed. The README's configuration section documents the two rules on the tokens' values.
- Tests: unit tests of every authentication case, every refusal code, the prefix refusals by
  mode, `404` in external-genesis mode and the writers' validation; `scripts/e2e.sh` adds a
  dev writer token and checks the route end to end, with records before and between the seals
  and the seal scan unchanged; `scripts/e2e-external.sh` drops the writers from its derived
  config and checks `/add-record`'s `404` and an `rpl-record/` entry accepted as opaque.

### Changed

- `POST /add-entry` in RPL's own mode also refuses entries starting with `rpl-record/` (`400`,
  "entries starting with rpl-record/ are reserved for records"), beside the seal-record and
  seal-nudge prefixes.
- `scripts/e2e.sh` and `scripts/e2e-external.sh`: any exit before the script's last line is a
  failure (exit 1), even when bash reports `$?` = 0 to the `EXIT` trap, as it does after a syntax
  error (which the scripts used to report as a pass).

## 0.5.0 (2026-12-14)

**External-genesis mode** (README, "External-genesis mode"): the Worker can sequence another
tenant's log, whose leaf 0 is opaque bytes and whose binding and keys come from the
configuration. With no `external_genesis` block (every committed config), RPL's own mode is
unchanged: the same checks, messages, routes and signatures, and every earlier test passes as is.
No change to `rpl-tlog`.

### Added

- `config.<env>.json`: an optional `external_genesis` block (`pin`, `context_prefix`,
  `key_id_domain`, `log_keys`), validated by `build.rs` and again at every component's startup
  (`config::ExternalGenesis::resolve`): leaf 0 of 1 to 65 535 bytes whose `tlog-tiles` leaf hash is
  `pin` (64 lowercase hex); the origin by an RPL genesis's rule; the prefix printable ASCII ending
  with `/` and not only slashes, in no prefix relation with RPL's `stationhouse/rpl/1/`; the
  key-ID domain non-empty printable ASCII and not RPL's `stationhouse/rpl-key/1`; the context
  string within 255 bytes; at least one code-1 key, no duplicates or
  shared signed-note key IDs, none colliding with Azul's grease key IDs. `test_only_hooks` is
  refused in this mode.
- In that mode: checkpoints, receipt batches and the Sequencer's and Cleaner's checkpoint
  verifiers use `LogBinding::new(prefix, domain, origin, pin)` and the configured keys under an
  Unattested policy (no witnesses, no timestamp authorities, so `/seal` and `/seal/nudge` answer
  `404`); `LOG_SIGNING_KEY` must be one of the configured keys; `add-entry` takes opaque entries
  (RPL's reserved seal-record and seal-nudge prefixes aren't reserved there).
- `build.rs`: `RPL_EXTERNAL_DIR`, a directory holding an external-genesis deployment's
  `config.<DEPLOY_ENV>.json`, `genesis.<DEPLOY_ENV>.bin` and `wrangler.jsonc`, so a tenant builds
  from its own repository's files. Refused with `DEPLOY_ENV=dev` and for this crate's own
  environments; a configuration from it must be in external-genesis mode, and this crate's own
  deployed environments must be in RPL's mode (`config::check_external_dir`,
  `Config::check_mode`).
- Tests: unit tests per check (`config::tests::external`), the signer and Cleaner under a
  configured binding, and the separation from RPL's binding in both directions;
  `scripts/e2e-external.sh` with `tests/e2e_external.rs`: a throwaway opaque leaf 0 and keys under
  `wrangler dev`, receipts, checkpoints and tiles verified with an independently built binding
  and `WitnessPolicy::from_parts`, a failover to the second key, and the refusal of an unlisted
  key.

### Known limit

- `rpl-ops resign-checkpoint` (the stall-recovery runbook after a crash in the first round under
  a new key) reads an RPL genesis and signs under RPL's binding: it can't re-sign an
  external-genesis log's checkpoint. Ordinary failover between configured keys works.

### Changed

- Internally, the components read the log (binding, keys, policy, bootstrap phase) through
  `crate::log()` instead of the embedded genesis, which RPL's mode still builds them from
  (`Log::from_genesis`, `WitnessPolicy::from_genesis`, `LogSigner::new`).

## 0.4.3 (2026-12-10)

The staging and production environments (D61). No change to the Worker's code (the deployed
logs start with 0.4.2's `POST /init`).

### Added

- `wrangler.jsonc`: `env.staging` (`rpl-log-staging` at `rpl-staging.stationhouse.ai`) and
  `env.production` (`rpl-log` at `rpl.stationhouse.ai`): a Custom Domain each, `workers_dev` and
  `preview_urls` off, Workers Logs on, `limits.cpu_ms` 30 s, the KV dedup cache, the tile bucket
  (`rpl-log-tiles-staging`, `rpl-log-tiles`), the Durable Objects and migration as `dev` has
  them, and a build with that `DEPLOY_ENV` and no feature. No account ID. `dev` is unchanged; the
  top-level build still refuses.
- `config.staging.json` and `config.production.json` (D61: `P_batch` 5 s, `P_mmd` 60 min; the
  other values are justified in `docs/DEPLOY.md`), `genesis.production.bin` and `.json` (the
  approved production genesis, byte for byte) and `genesis.staging.bin` and `.json` (the
  disposable staging log's, with its own keys). A unit test checks both configurations against
  their geneses, including the region, `location_hint` `wnam` (the CTO's, 2026-12-10).
- `wrangler.jsonc`: each deployed environment names its alert Tail Worker in `tail_consumers`
  (`rpl-alert-staging`, `rpl-alert`), which pages Slack (`docs/DEPLOY.md`).

### Changed

- `build.rs` refuses a build for any `DEPLOY_ENV` but `dev` while `wrangler.jsonc` still holds a
  placeholder `REPLACE_WITH_<ENV>_...` for that environment (the KV namespace IDs, known once the
  operator creates them), so `wrangler deploy` can't send a placeholder to Cloudflare.
- `build.rs` refuses, before reading anything, a build for any `DEPLOY_ENV` but `dev` while
  `RPL_CONFIG_FILE` or `RPL_GENESIS_FILE` is set (`config::check_overrides`, unit-tested): a
  deployed log embeds exactly its committed config and genesis, never an override left in the
  operator's shell.

## 0.4.2 (2026-12-10)

An additive endpoint: **`POST /init`**, so a log that receives no `add-entry` still starts.

### Fixed

- **A log with `SUBMIT_TOKEN` unset never started.** Azul creates the log (its size-0
  checkpoint), queues the genesis and sets the sequencing alarm only in
  `GenericSequencer::initialize`, which runs from its `fetch` or `alarm`; only `add-entry`
  reaches its `fetch` (`/seal` and `/seal/nudge` are the Sequencer's own and refuse with `409`
  while there is no checkpoint), and the alarm is first set by `initialize`. With `SUBMIT_TOKEN`
  unset (`add-entry` fails closed, as in a first production deployment), nothing ever
  initialized the log, and the publisher could never seal. The end-to-end test hid it: its first
  `add-entry` initialized the log.

### Added

- **`POST /init`** (`src/init.rs`), gated by `SEAL_TOKEN` with the same constant-time, fail-closed
  check as `/seal` (`SUBMIT_TOKEN` doesn't open it; two `Authorization` headers, or `SEAL_TOKEN`
  unset, are `401`), in every bootstrap phase. The Sequencer sends Azul's `fetch` an internal
  request for a path Azul doesn't route (`/rpl_init`): Azul runs `initialize` first, then answers
  `404` without reading a body or touching the pool, so `/init` appends nothing but the genesis
  that Azul's own initialization queues on an empty log. Idempotent. It answers `200` with
  `initializing: checkpoint size 0` or `initialized: checkpoint size <n>` (the bucket's
  checkpoint, opened under the genesis as `/seal` reads it), `503` if the sequencer can't be
  reached or initialized, `500` if the checkpoint doesn't open. The README documents it and the
  first-start runbook.
- Tests: `/init`'s gate (no token, a wrong one, `SUBMIT_TOKEN`, two headers, `SEAL_TOKEN` unset
  or empty; a refused request never reaches the sequencer) and its idempotence and status
  (against a model of Azul's `initialize`); the internal path isn't one Azul routes.
- **TEST-ONLY:** `scripts/e2e.sh` starts with **the first start**: on fresh state with
  `SUBMIT_TOKEN` removed from `.dev.vars`, `first_start_with_init` checks that nothing starts the
  log but `POST /init`, that `/init` is idempotent, and that the first round sequences exactly the
  genesis (size 1, leaf 0 the genesis with its pin); then the seal publisher Worker's new
  `publisher_worker_first_start` (its `scripts/e2e.sh` now takes `E2E_TEST` and
  `MIRROR_EXPORT`) seals size 1 into an empty fake mirror in one commit, and
  `rpl-publisher check-mirror` verifies that mirror. The main run also checks `/init` on the
  running log. The existing phases are unchanged.
- Review fixes: once the sequencer reports itself initialized, a missing checkpoint is a `500`
  (a server fault), not `/seal`'s `409` (unit-tested); the first-start runbook's `curl` prints
  the HTTP status and reads the token's header from standard input (`-K -`), off its arguments;
  **TEST-ONLY:** the publisher Worker's `scripts/e2e.sh` requires `SUBMIT_TOKEN` only for tests
  other than `publisher_worker_first_start`, which is no longer passed it.

### Changed

- No other behaviour change: `/add-entry`, `/seal`, `/seal/nudge` (still `409` on a log with no
  checkpoint), the `GET`s and the Cleaner behave as before. Internally, the frontend's secret
  check takes a secret lookup (so `/init`'s gate is unit-tested), and `seal::current_head` is
  shared with `/init`.

## 0.4.1 (2026-12-10)

### Changed

- Builds on `rpl-tlog` 0.6.0: `POST /seal` verifies tokens under the genesis's pin kind, so a
  format-3 genesis counts a token through its issuing CA (carried in the token) and a format-2
  genesis, as before, through its signing certificate. No code change in this crate.
- The committed build-only `genesis.dev.bin` is regenerated as format 3 (`genesis.dev.json`'s
  authorities now `ca_pins`, `rpl-ops` 0.2.0); only its format byte changed.
- **TEST-ONLY:** `scripts/e2e.sh` is unchanged; `rpl-ops dev-setup --test-only-tsa-dir` now pins
  the fixture authorities' issuing CAs, and the tokens the tests mint carry them.

## 0.4.0 (2026-12-10)

A genesis with any number of log keys, and failover to a standby key (SPEC D61). **Behaviour
change:** v0.3.0 opened a stored checkpoint only with the active key (`LOG_SIGNING_KEY`), and its
Cleaner refused to start unless the genesis had exactly one log key.

### Changed

- **Stored checkpoints open under whichever genesis log key signed them.** Azul's
  `tlog_checkpoint::open_checkpoint` requires a valid signature from every verifier in its list,
  so the Sequencer's `CheckpointSource::verifiers` (used when Azul loads the log) and the
  Cleaner's verifier source now read the stored copies first and list the kind-1 verifier of the
  one genesis key that signed them (`signer::GenesisCheckpointKeys`). Fail closed: every line of
  a genesis key on a copy must verify, the lines must name exactly one genesis key, and the
  Sequencer's two copies (Durable Object storage and bucket) must name the same one. A copy
  signed only by a key outside the genesis never opens. Azul still verifies the chosen key's
  signature itself.
- **The Cleaner starts under a genesis with several log keys** (the one-key refusal is gone), and
  reads the bucket's checkpoint once more per run to pick the key.
- **Failover.** With the standby key as `LOG_SIGNING_KEY`, the Worker loads the checkpoint the
  previous key signed and signs the next one, which extends it, with the standby key. Receipt
  batches the previous key wrote are still checked against the genesis policy, and `/seal`'s
  trusted head opens under the genesis policy (both were already so; now tested across a
  failover). The Sequencer logs a warning when it loads a checkpoint signed by a genesis key
  other than the active one.
- The public bucket's R2 adapter moved to `src/storage.rs`, beside the checkpoint-copy readers.
- `build.rs` refuses to embed a genesis with a log key of any algorithm but code 1: the Worker
  decodes `LOG_SIGNING_KEY` as code 1 only, so such a key (a standby key, say) could never sign.
  `rpl-ops genesis` refuses one too.

### Residual

- A crash between Azul's two checkpoint writes in the **first round after a failover** leaves
  the Durable Object copy and the bucket's copy signed by different genesis keys. Azul opens both
  with one verifier list, so the Sequencer refuses to load (fail closed); its error names which
  genesis key signed which copy. The README's **runbook** recovers it by hand: the operator
  re-signs the bucket's own (older, already published) checkpoint with the new key
  (`rpl-ops resign-checkpoint`), puts it back, and Azul's next load replays the staged round. It
  states two hard prohibitions: never roll back the Durable Object's checkpoint, and never copy
  its newer checkpoint to the bucket without the staging replay. Nothing runs it automatically.

### Tests

- Unit tests: Azul's every-listed-key rule; a checkpoint of either genesis key opens; a key outside
  the genesis (and a genesis key under another genesis) is refused; notes with lines of two
  genesis keys (both valid, or disagreeing) are refused; copies of two keys are refused; the
  checkpoint source across a failover; the Cleaner under a two-key genesis across a failover;
  receipt batches and seals across a failover. Negative cases: a genesis key's kind-2 or kind-3
  signature over the checkpoint text; a valid copy beside a tampered one, in either order; a
  line under another name with a genesis key's ID (ignored); a valid and an invalid line of one
  key, in either order; `/seal/nudge` with the bucket's checkpoint signed by the previous key.
- `scripts/e2e.sh` now runs under a two-key genesis and ends with a failover: it restarts
  `wrangler dev` on the same state with the standby key and checks both keys' checkpoints and
  receipts, the publisher's scan from genesis and the mirror. Then it runs the runbook against
  the local state: it simulates the first-round crash (the old key's checkpoint put back into the
  local bucket), checks that the sequencer refuses to load, recovers with
  `rpl-ops resign-checkpoint`, and checks that the log carries on and a seal is mirrored.

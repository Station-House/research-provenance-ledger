# rpl-log-worker

The Research Provenance Ledger's sequencer (SPEC §7.1): a C2SP `tlog-tiles` log on Cloudflare
Workers, built on Cloudflare Azul's generic log Durable Objects (`generic_log_worker`, pinned to
the same rev as the workspace's other Azul crates). It signs checkpoints and per-batch receipts
with the log's composite post-quantum key (`rpl-tlog`, `rpl-sig`; SPEC D51), and its entry 0 is
the deployment's genesis.

**Status: local development only. Nothing here is deployed**, and `wrangler.jsonc` defines only a
`dev` environment with no account and no routes. Key custody (below) must be decided before any
deployment.

## Architecture

```text
 client ── POST /add-entry (Bearer SUBMIT_TOKEN) ──┐
        ── GET /receipt/<i>, /checkpoint,          │
           /tile/..., /receipt-batch/... ───────┐  │
                                                ▼  ▼
                                  ┌──────────────────────────────┐
                                  │ frontend Worker (axum)       │
                                  │  auth, size check, dedup KV, │
                                  │  receipt from batch object   │
                                  └──────┬─────────────▲─────────┘
              PendingLogEntryBlob        │             │ RplSequenceMetadata
              (num_batchers = 0: direct) ▼             │ {leaf_index, timestamp,
                                  ┌──────────────┐     │  old_tree_size}
                                  │ Batcher DOs  │─────┤ (optional)
                                  └──────┬───────┘     │
                                         ▼             │
                ┌────────────────────────────────────────────────────────┐
                │ Sequencer DO (GenericSequencer, one per log)           │
                │  initialize: empty log → genesis is the pool's first   │
                │  alarm every sequence_interval:                        │
                │   1. retry a pending receipt-batch callback            │
                │   2. sequence pool [old, new): tiles → staging,        │
                │      checkpoint (kind-1 composite) + callback record   │
                │      committed to DO storage, tiles + checkpoint → R2  │
                │   3. callback: leaf hashes from R2 hash tiles (checked │
                │      against the new root) → BatchTree → kind-2 signed │
                │      rpl-receipt-batch/v1 → receipt-batch/<old> in R2  │
                │   4. release metadata to waiting add-entry requests    │
                └──────────────────────────┬─────────────────────────────┘
                                           ▼
     R2 public_<name>: checkpoint, tile/<L>/..., tile/entries/..., receipt-batch/<20 digits>
     KV cache_<name>: lookup key (SHA-256 of the entry) → metadata
     Cleaner DO: deletes partial tiles superseded by full ones (verifies the checkpoint first)
```

## HTTP API

| Request | Response |
|---|---|
| `POST /add-entry`, body the raw entry bytes (`application/octet-stream`), header `Authorization: Bearer <token>` | `200`, body the entry's receipt in the wire format `rpl-entry-receipt/v1` (content type `application/vnd.rpl-entry-receipt.v1`), header `rpl-leaf-index` |
| | `400`: empty, or longer than `max_entry_size` |
| | `401`: missing or wrong token, or `SUBMIT_TOKEN` unset (fails closed) |
| | `429`: the sequencer's pool is full (Azul's `RateLimited`); retry later |
| | `503` with `rpl-leaf-index` and `Retry-After`: sequenced, but the receipt batch can't be read yet; retry `GET /receipt/<index>` |
| | `503` without `rpl-leaf-index`: the sequencer or batcher failed (with batchers, a full pool also surfaces here); retry |
| `GET /receipt/<index>` (decimal, no leading zeros) | `200` with the same receipt bytes `add-entry` returned; `400` for a malformed index; `404` if the index isn't sequenced; `503` if it is but its batch isn't written yet |
| `GET /checkpoint` | the signed checkpoint note, `Cache-Control: no-store` |
| `GET /tile/<path>` | a C2SP `tlog-tiles` hash tile or entry bundle (`tile/entries/...`), `Cache-Control: public, max-age=604800, immutable` (full and partial tiles never change) |
| `GET /receipt-batch/<first_index, 20 digits>` | a receipt-batch object (below), immutable |

A resubmitted entry is deduplicated (the full SHA-256 of its bytes is the lookup key, in the
sequencer's memory, its storage ring buffer and the KV namespace) and gets the same receipt
bytes: the batch object is written once and never re-signed.

`SUBMIT_TOKEN` is an **interim operator gate**, not the ledger's authentication: record-level
authentication comes with SPEC §9's records.

## Receipts

Every sequencing round `[old_size, new_size)` with at least one entry gets one `ReceiptBatch`
(`rpl_tlog::receipt`): `first_index = old_size`, `count = new_size − old_size`,
`batch_root` = the RFC 6962 root over the entries' leaf hashes, `sequenced_at` = the round's
timestamp, and `merge_deadline = sequenced_at + p_mmd_millis` (checked addition). An empty round
writes no batch. The batch is signed with the log's key (kind 2) and stored with its leaf hashes.

**The wire receipt** is `rpl-tlog`'s `rpl-entry-receipt/v1`: a header (`rpl-entry-receipt/v1`, the leaf index,
the base64 entry hash, `n`, `n` base64 proof hashes), an empty line, then the signed batch note
verbatim. `rpl_tlog::Receipt::from_wire(bytes, &WitnessPolicy::from_genesis(&genesis))` parses
and verifies it; `rpl-tlog`'s `receipt` module documentation is normative.

**The batch object** is at `receipt-batch/<first_index>`, zero-padded to 20 digits so keys sort in
index order:

```text
rpl-receipt-batch-object/v1
<count>
<base64 leaf_hash[0]>
…
<base64 leaf_hash[count − 1]>

<the signed rpl-receipt-batch/v1 note, verbatim>
```

with the wire format's conventions (newline-terminated lines, decimal without leading zeros,
canonical padded base64 of 32 bytes, one empty line, the note to the end). Any frontend rebuilds
entry `i`'s receipt from it: the proof is the RFC 9162 audit path for `i − first_index` in the
tree over the hashes. `GET /receipt/<i>` finds the batch with an R2 list over at most 2500 keys
(Azul's pool limit, the most entries one round can take) ending at `receipt-batch/<i>`.

**Ordering.** Azul runs the checkpoint callback after the round's tiles and checkpoint are
uploaded and **before** it releases the round's metadata to the waiting `add-entry` requests
(`generic_log_worker::log_ops::sequence_entries`). With `durable_checkpoint_callback = true` it
first commits a retry record together with the new checkpoint, and if the callback fails it
retries it at the next alarm, before sequencing anything else; the metadata is released either
way, so a failed first attempt makes `add-entry` answer `503` and the client retries
`GET /receipt/<index>`. The callback is idempotent: an existing batch object for the same range
and root is kept, and one stating another batch is an error (never overwritten).

## Genesis as entry 0

The deployment's genesis bytes are embedded at build time (`build.rs`, below) and returned by
`LogEntry::initial_entry()`. Azul's sequencer adds the initial entry to the pool of an **empty**
log during `initialize`, which every fetch and alarm runs before touching the pool, so it is the
pool's first entry; and when it sequences index 0 it asserts that the entry is the initial entry
(`log_ops::sequence_entries`). If the first round were lost to a non-fatal error, the next
round's assertion fails and the isolate aborts (stable Rust, `panic = abort`); the Durable Object
restarts, finds the log still empty, and puts the genesis first again. So leaf 0 is the genesis
or nothing.

## Startup checks

The Sequencer refuses to start (it answers every request and alarm with an error and never signs)
unless the configuration is valid, its origin is the genesis's origin, and `LOG_SIGNING_KEY` is
one of the genesis's log keys (`rpl_tlog::LogSigner::new` enforces it). The signer is built once
per Durable Object instance (building a key runs both key generations). The Cleaner runs the same
checks and keeps only the public key; the frontend checks the configuration and origin on every
request. `build.rs` refuses to build a Worker whose config and genesis disagree.

## Configuration

`config.<DEPLOY_ENV>.json`, read and validated by `build.rs` (`src/config.rs` documents every
field). The values in `config.dev.json` are **development values only**:

| Field | Meaning | Dev value |
|---|---|---|
| `name` | Log name: DO names, bindings `public_<name>` (R2) and `cache_<name>` (KV) | `dev` |
| `origin` | Origin line and key name; must equal the genesis's | `rpl-dev.example/log` |
| `logging_level` | Worker log level | `info` |
| `p_mmd_millis` | `P_mmd` in ms: `merge_deadline = sequenced_at + P_mmd` | `60000` |
| `sequence_interval_millis` | Azul's `sequence_interval` | `1000` |
| `max_sequence_skips` | Azul's partial-tile skips | `0` |
| `sequence_skip_threshold_millis` | Azul's skip threshold | `null` |
| `max_entry_size` | Largest entry (1 to 65 535) | `65535` |
| `num_batchers` | Azul's Batcher DOs (0: direct to the sequencer) | `0` |
| `max_batch_entries` | Azul's batcher batch size | `256` |
| `batch_timeout_millis` | Azul's batcher timeout | `100` |
| `clean_interval_secs` | Cleaner period | `60` |
| `location_hint` | DO location hint | `null` |

Not configurable: deduplication is always on; Azul's pool limit (2500 entries per round) is a
constant of `generic_log_worker`.

**Open spec items.** SPEC Appendix A leaves `P_seal` and `P_mmd` TBD; nothing here proposes
values. How `P_seal` maps onto `sequence_interval_millis` (a checkpoint per round) and onto the
mirror's seal cadence is an open spec item.

## Building and running locally

Stable Rust with the `wasm32-unknown-unknown` target, Node, and the crate's pinned wrangler
(`npm ci` here; `package.json` and `package-lock.json`). `worker-build` 0.8.5 is installed by the
wrangler build command if missing, as in Azul.

```sh
cargo run -p rpl-ops -- dev-setup --dir crates/rpl-log-worker   # dev key, genesis, .dev.vars
cd crates/rpl-log-worker
npm ci
RPL_GENESIS_FILE=.dev/genesis.bin npx wrangler -e dev dev       # local only (Miniflare)
./scripts/e2e.sh                                                # the end-to-end test
```

- **Genesis selection.** `build.rs` embeds `RPL_GENESIS_FILE` if set (relative to this crate),
  else `genesis.<DEPLOY_ENV>.bin`. The committed `genesis.dev.bin` (from `genesis.dev.json`) is a
  **build-only** genesis: nobody holds its log key, so a Worker built from it refuses to sign; it
  exists so the workspace builds and lints without a local setup. `rpl-ops dev-setup` writes a
  fresh key and matching genesis to `.dev/` and `.dev.vars`, all gitignored. The dev genesis is in
  the timestamp-authority phase with three **placeholder** authorities (`dev-placeholder-1` to
  `-3`, certificate hashes zero but for the last byte, since a genesis needs distinct hashes).
- **Stable Rust, `panic = abort`.** Azul builds with `--panic-unwind` and legacy exception
  handling, which need nightly. This crate builds on stable without them: a panic aborts the
  isolate, and the Durable Objects recover from their storage (Azul's sequencer is built to
  reload its state).
- `scripts/e2e.sh` regenerates the dev key and genesis, starts `wrangler dev` with fresh state in
  a temporary directory, runs `cargo test -p rpl-log-worker --test e2e -- --ignored`, and stops
  wrangler.

## Security notes

- **What the sequencer trusts.** The Workers runtime and its isolation of secrets; its Durable
  Object storage (checkpoint, staging, dedup ring, callback record) and the R2 bucket it writes;
  the embedded config and genesis (fixed at build time); the runtime's `crypto.getRandomValues`
  for hedged signing (a failing random source panics rather than sign without randomness); and
  Azul's `generic_log_worker` at the pinned rev. It doesn't trust what it reads back from R2 to
  build a batch: the leaf hashes are checked against the checkpoint root it just signed. Clients
  trust none of this: they verify receipts and checkpoints against the genesis.
- **`SUBMIT_TOKEN` is interim**: one shared bearer token, compared in constant time (over SHA-256
  digests), failing closed when unset. It gates who may submit; it says nothing about what an
  entry means. Record-level authentication comes with SPEC §9.
- **Key custody is to be decided before deployment.** Here the composite secret key is a Worker
  secret (`LOG_SIGNING_KEY`, hex of `SigningKey::to_bytes()`, code 1); for dev it lives in
  `.dev.vars` (gitignored, mode 0600). The Worker never logs it; its decoded copies are zeroized
  once the `SigningKey` (which zeroizes itself) is built, but the runtime keeps the secret string
  in the isolate's JS heap, outside the Worker's control. Whether production keys live in Workers
  secrets, a key service or an HSM-backed signer, and who may read or rotate them, is open.
- **Nothing here is deployed**, and nothing in this crate touches a Cloudflare account.
- Signing cost: a code-1 signature takes about 0.3 s in wasm on V8 (`rpl-sig`'s benchmarks), and
  each non-empty round signs twice (checkpoint and batch), so `sequence_interval_millis` should
  stay well above that on real Workers CPUs.

## Attribution

The Durable Object classes and the frontend entrypoint follow the shape of Azul's `ct_worker`
(Copyright (c) 2025 Cloudflare, Inc., BSD-3-Clause), noted in each file; everything else is
Azul's code used as a dependency.
